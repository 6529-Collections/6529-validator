//! EIP-2335 keystores (P53 §5.6): the format Ethereum validators use.
//!
//! - KDF: scrypt (the default for new keystores) or PBKDF2-HMAC-SHA256.
//! - Checksum: `SHA-256(DK[16..32] || cipher.message)`.
//! - Cipher: AES-128-CTR under `DK[0..16]`.
//! - Password: NFKD, then C0, C1 and DEL control codes stripped, then UTF-8
//!   (EIP-2335 "Password requirements").
//!
//! Parsing and decryption are pure; [`Keystore::encrypt_secret_key`] reads OS
//! randomness for the salt, the IV and the UUID.

use crate::bls::{BlsError, SecretKey};
use crate::hex;
use aes::cipher::{KeyIvInit, StreamCipher};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::fmt;
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

type Aes128Ctr = ctr::Ctr128BE<aes::Aes128>;

/// scrypt `n` for new keystores: 2^18, EIP-2335's example and the consensus
/// clients' default.
pub const DEFAULT_SCRYPT_N: u64 = 1 << 18;
pub const DEFAULT_SCRYPT_R: u32 = 8;
pub const DEFAULT_SCRYPT_P: u32 = 1;

/// Upper bound on scrypt's cost accepted from a file, in bytes mixed:
/// `128 · n · r · p`. scrypt holds `128 · n · r` bytes at once, so this also
/// caps its memory at 1 GiB. EIP-2335's parameters (`n = 2^18`, `r = 8`,
/// `p = 1`) cost 256 MiB, a quarter of the bound, so a hostile keystore can
/// make the node spend at most four times the usual work.
pub const MAX_SCRYPT_COST_BYTES: u64 = 1 << 30;
/// Upper bound on PBKDF2 iterations accepted from a file: eight times
/// EIP-2335's `c = 2^18`.
pub const MAX_PBKDF2_C: u32 = 1 << 21;

/// Why a keystore was rejected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeystoreError {
    /// Not JSON, or a field missing or of the wrong type.
    Format(String),
    /// A function or parameter this implementation does not accept.
    Unsupported(String),
    /// The checksum does not match: wrong password or a damaged file.
    WrongPassword,
    /// The secret is not a valid BLS scalar.
    BadSecret,
    /// The stored `pubkey` is not the secret's public key.
    PubkeyMismatch,
    /// The operating system's random source failed.
    Randomness,
}

impl fmt::Display for KeystoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeystoreError::Format(s) => write!(f, "keystore format: {}", s),
            KeystoreError::Unsupported(s) => write!(f, "keystore unsupported: {}", s),
            KeystoreError::WrongPassword => f.write_str("keystore checksum mismatch (wrong password?)"),
            KeystoreError::BadSecret => f.write_str("keystore secret is not a valid BLS key"),
            KeystoreError::PubkeyMismatch => f.write_str("keystore pubkey does not match its secret"),
            KeystoreError::Randomness => f.write_str("OS randomness unavailable"),
        }
    }
}

impl std::error::Error for KeystoreError {}

/// The key derivation function and its parameters. `dklen` is always 32.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Kdf {
    Scrypt { n: u64, r: u32, p: u32, salt: Vec<u8> },
    Pbkdf2 { c: u32, salt: Vec<u8> },
}

/// A parsed EIP-2335 keystore (version 4). This crate's API opens a
/// validator key's keystore only as a [`SecretKey`] and never returns the
/// scalar's bytes (P53 §5.6). Decrypting to bytes is crate-private, and so
/// is encrypting bytes the caller chooses: AES-CTR encrypts by XOR, so 32
/// zero bytes encrypted under a keystore's KDF parameters, password and IV
/// would give its keystream, and with it the scalar.
///
/// The one exception is a session key's Ed25519 seed:
/// [`Keystore::encrypt_seed`] takes the seed but makes its own salt and
/// IV, so it reveals no other keystore's keystream, and
/// [`Keystore::decrypt_seed`] opens a keystore to bytes only if its secret
/// is 64 bytes, the seed and then the public key it stores. A validator
/// key's secret is 32 bytes and the checksum covers it, so a validator
/// key's keystore never opens as a seed, whatever public key it stores.
///
/// ```compile_fail,E0624
/// fn scalar(ks: &keys::keystore::Keystore) {
///     let _ = ks.decrypt("password");
/// }
/// ```
///
/// ```compile_fail,E0624
/// use keys::keystore::Keystore;
/// fn keystream(ks: &Keystore) {
///     let _ = Keystore::encrypt(&[0u8; 32], "password", ks.kdf.clone(), ks.iv, vec![], "", "", None);
/// }
/// ```
///
/// This is a boundary of the crate's API, not a sandbox. The format is
/// public: code that holds a keystore and its password can decrypt it with
/// any EIP-2335 implementation, and code in the same process can read its
/// memory. What the crate ensures is that none of its own functions hands
/// out a validator key's scalar, and that it signs a vote only through the
/// signer state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Keystore {
    pub kdf: Kdf,
    pub checksum: [u8; 32],
    pub iv: [u8; 16],
    pub cipher_message: Vec<u8>,
    /// The public key, as stored (48 bytes for a BLS secret; may be empty).
    pub pubkey: Vec<u8>,
    pub path: String,
    pub uuid: String,
    pub description: Option<String>,
}

/// EIP-2335's password processing: NFKD, control codes stripped, UTF-8.
pub fn normalize_password(password: &str) -> Zeroizing<Vec<u8>> {
    let s: Zeroizing<String> =
        Zeroizing::new(password.nfkd().filter(|&c| !matches!(c as u32, 0x00..=0x1f | 0x7f | 0x80..=0x9f)).collect());
    Zeroizing::new(s.as_bytes().to_vec())
}

fn fmt_err(s: &str) -> KeystoreError {
    KeystoreError::Format(s.into())
}

fn get<'a>(v: &'a Value, key: &str) -> Result<&'a Value, KeystoreError> {
    v.get(key).ok_or_else(|| KeystoreError::Format(format!("missing {}", key)))
}

fn get_str<'a>(v: &'a Value, key: &str) -> Result<&'a str, KeystoreError> {
    get(v, key)?.as_str().ok_or_else(|| KeystoreError::Format(format!("{} is not a string", key)))
}

fn get_u64(v: &Value, key: &str) -> Result<u64, KeystoreError> {
    get(v, key)?.as_u64().ok_or_else(|| KeystoreError::Format(format!("{} is not an unsigned integer", key)))
}

fn get_hex(v: &Value, key: &str) -> Result<Vec<u8>, KeystoreError> {
    hex::decode(get_str(v, key)?).map_err(|e| KeystoreError::Format(format!("{}: {}", key, e)))
}

impl Kdf {
    /// The bounds on work and memory a keystore may ask for
    /// ([`MAX_SCRYPT_COST_BYTES`], [`MAX_PBKDF2_C`]). Checked when a keystore
    /// is parsed and again before any derivation.
    pub fn check_bounds(&self) -> Result<(), KeystoreError> {
        match self {
            Kdf::Scrypt { n, r, p, .. } => {
                if *n < 2 || !n.is_power_of_two() {
                    return Err(KeystoreError::Unsupported("scrypt n must be a power of two above 1".into()));
                }
                let cost = (128u128 * *n as u128).saturating_mul(*r as u128).saturating_mul(*p as u128);
                if *r == 0 || *p == 0 || cost > MAX_SCRYPT_COST_BYTES as u128 {
                    return Err(KeystoreError::Unsupported("scrypt parameters out of bounds".into()));
                }
            }
            Kdf::Pbkdf2 { c, .. } => {
                if *c == 0 || *c > MAX_PBKDF2_C {
                    return Err(KeystoreError::Unsupported("pbkdf2 c out of bounds".into()));
                }
            }
        }
        Ok(())
    }
}

fn derive_key(kdf: &Kdf, password: &[u8]) -> Result<Zeroizing<[u8; 32]>, KeystoreError> {
    kdf.check_bounds()?;
    let mut dk = Zeroizing::new([0u8; 32]);
    match kdf {
        Kdf::Scrypt { n, r, p, salt } => {
            let params = scrypt::Params::new(n.trailing_zeros() as u8, *r, *p, 32)
                .map_err(|_| KeystoreError::Unsupported("scrypt parameters".into()))?;
            scrypt::scrypt(password, salt, &params, dk.as_mut())
                .map_err(|_| KeystoreError::Unsupported("scrypt output length".into()))?;
        }
        Kdf::Pbkdf2 { c, salt } => {
            pbkdf2::pbkdf2_hmac::<Sha256>(password, salt, *c, dk.as_mut());
        }
    }
    Ok(dk)
}

fn checksum(dk: &[u8; 32], cipher_message: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(&dk[16..32]);
    h.update(cipher_message);
    h.finalize().into()
}

fn aes_ctr(dk: &[u8; 32], iv: &[u8; 16], data: &mut [u8]) {
    let mut key = Zeroizing::new([0u8; 16]);
    key.copy_from_slice(&dk[..16]);
    let mut c = Aes128Ctr::new(key.as_ref().into(), iv.into());
    c.apply_keystream(data);
}

/// Random bytes from the operating system.
fn random<const N: usize>() -> Result<[u8; N], KeystoreError> {
    let mut b = [0u8; N];
    getrandom::getrandom(&mut b).map_err(|_| KeystoreError::Randomness)?;
    Ok(b)
}

/// A random (version 4) UUID in its text form.
fn random_uuid() -> Result<String, KeystoreError> {
    let mut b = random::<16>()?;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = hex::encode(&b);
    Ok(format!("{}-{}-{}-{}-{}", &h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..]))
}

/// A new session key's seed: 32 bytes of OS randomness, zeroized when
/// dropped. The crate has no Ed25519; the caller derives the seed's public
/// key and stores both with [`Keystore::encrypt_seed`].
pub fn new_seed() -> Result<Zeroizing<[u8; 32]>, KeystoreError> {
    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(seed.as_mut()).map_err(|_| KeystoreError::Randomness)?;
    Ok(seed)
}

impl Keystore {
    /// Parse an EIP-2335 keystore. Only version 4, `dklen` 32, `sha256` and
    /// `aes-128-ctr` are accepted.
    pub fn from_json(text: &str) -> Result<Self, KeystoreError> {
        let v: Value = serde_json::from_str(text).map_err(|e| KeystoreError::Format(e.to_string()))?;
        if get_u64(&v, "version")? != 4 {
            return Err(KeystoreError::Unsupported("version must be 4".into()));
        }
        let crypto = get(&v, "crypto")?;
        let kdf_v = get(crypto, "kdf")?;
        let params = get(kdf_v, "params")?;
        if get_u64(params, "dklen")? != 32 {
            return Err(KeystoreError::Unsupported("dklen must be 32".into()));
        }
        if !get_str(kdf_v, "message")?.is_empty() {
            return Err(fmt_err("kdf.message must be empty"));
        }
        let salt = get_hex(params, "salt")?;
        let kdf = match get_str(kdf_v, "function")? {
            "scrypt" => Kdf::Scrypt {
                n: get_u64(params, "n")?,
                r: u32::try_from(get_u64(params, "r")?).map_err(|_| fmt_err("r"))?,
                p: u32::try_from(get_u64(params, "p")?).map_err(|_| fmt_err("p"))?,
                salt,
            },
            "pbkdf2" => {
                if get_str(params, "prf")? != "hmac-sha256" {
                    return Err(KeystoreError::Unsupported("pbkdf2 prf must be hmac-sha256".into()));
                }
                Kdf::Pbkdf2 { c: u32::try_from(get_u64(params, "c")?).map_err(|_| fmt_err("c"))?, salt }
            }
            other => return Err(KeystoreError::Unsupported(format!("kdf {}", other))),
        };
        kdf.check_bounds()?;
        let cs = get(crypto, "checksum")?;
        if get_str(cs, "function")? != "sha256" {
            return Err(KeystoreError::Unsupported("checksum must be sha256".into()));
        }
        let checksum = <[u8; 32]>::try_from(get_hex(cs, "message")?.as_slice())
            .map_err(|_| fmt_err("checksum.message must be 32 bytes"))?;
        let ci = get(crypto, "cipher")?;
        if get_str(ci, "function")? != "aes-128-ctr" {
            return Err(KeystoreError::Unsupported("cipher must be aes-128-ctr".into()));
        }
        let iv = <[u8; 16]>::try_from(get_hex(get(ci, "params")?, "iv")?.as_slice())
            .map_err(|_| fmt_err("cipher.params.iv must be 16 bytes"))?;
        let cipher_message = get_hex(ci, "message")?;
        let description = match v.get("description") {
            None => None,
            Some(d) => Some(d.as_str().ok_or_else(|| fmt_err("description is not a string"))?.to_string()),
        };
        Ok(Keystore {
            kdf,
            checksum,
            iv,
            cipher_message,
            pubkey: get_hex(&v, "pubkey")?,
            path: get_str(&v, "path")?.to_string(),
            uuid: get_str(&v, "uuid")?.to_string(),
            description,
        })
    }

    /// The keystore as EIP-2335 JSON.
    pub fn to_json(&self) -> String {
        let (function, params) = match &self.kdf {
            Kdf::Scrypt { n, r, p, salt } => {
                ("scrypt", json!({ "dklen": 32, "n": n, "p": p, "r": r, "salt": hex::encode(salt) }))
            }
            Kdf::Pbkdf2 { c, salt } => {
                ("pbkdf2", json!({ "dklen": 32, "c": c, "prf": "hmac-sha256", "salt": hex::encode(salt) }))
            }
        };
        let mut top = Map::new();
        top.insert(
            "crypto".into(),
            json!({
                "kdf": { "function": function, "params": params, "message": "" },
                "checksum": { "function": "sha256", "params": {}, "message": hex::encode(&self.checksum) },
                "cipher": {
                    "function": "aes-128-ctr",
                    "params": { "iv": hex::encode(&self.iv) },
                    "message": hex::encode(&self.cipher_message),
                },
            }),
        );
        if let Some(d) = &self.description {
            top.insert("description".into(), json!(d));
        }
        top.insert("pubkey".into(), json!(hex::encode(&self.pubkey)));
        top.insert("path".into(), json!(self.path));
        top.insert("uuid".into(), json!(self.uuid));
        top.insert("version".into(), json!(4));
        serde_json::to_string_pretty(&Value::Object(top)).unwrap_or_default()
    }

    /// Check the password and decrypt the secret. Crate-private, like
    /// `SecretKey`'s scalar: outside this crate a keystore opens only as a
    /// [`SecretKey`] ([`Keystore::decrypt_secret_key`]).
    pub(crate) fn decrypt(&self, password: &str) -> Result<Zeroizing<Vec<u8>>, KeystoreError> {
        let pw = normalize_password(password);
        let dk = derive_key(&self.kdf, &pw)?;
        if checksum(&dk, &self.cipher_message) != self.checksum {
            return Err(KeystoreError::WrongPassword);
        }
        let mut out = Zeroizing::new(self.cipher_message.clone());
        aes_ctr(&dk, &self.iv, &mut out);
        Ok(out)
    }

    /// Decrypt a BLS validator key, and check it against the stored `pubkey`
    /// when one is present.
    pub fn decrypt_secret_key(&self, password: &str) -> Result<SecretKey, KeystoreError> {
        let secret = self.decrypt(password)?;
        let sk = SecretKey::from_bytes(&secret).map_err(|_| KeystoreError::BadSecret)?;
        if !self.pubkey.is_empty() && sk.public_key().as_bytes()[..] != self.pubkey[..] {
            return Err(KeystoreError::PubkeyMismatch);
        }
        Ok(sk)
    }

    /// Decrypt a session key's seed ([`Keystore::encrypt_seed`]): the
    /// secret is 64 bytes, the seed and then the 32-byte public key the
    /// keystore stores. Before deriving, a stored public key that isn't 32
    /// bytes is [`KeystoreError::PubkeyMismatch`], and a secret that isn't
    /// 64 bytes is a format error: a validator key's secret is 32 bytes,
    /// under the checksum, so its keystore never opens as a seed, whatever
    /// public key it stores. Once decrypted, a secret whose second half
    /// isn't the stored public key is [`KeystoreError::PubkeyMismatch`]
    /// too. The crate has no Ed25519: the caller checks that the seed's
    /// public key is the stored one.
    pub fn decrypt_seed(&self, password: &str) -> Result<Zeroizing<[u8; 32]>, KeystoreError> {
        if self.pubkey.len() != 32 {
            return Err(KeystoreError::PubkeyMismatch);
        }
        if self.cipher_message.len() != 64 {
            return Err(fmt_err("a seed's cipher.message must be 64 bytes"));
        }
        let secret = self.decrypt(password)?;
        if secret[32..] != self.pubkey[..] {
            return Err(KeystoreError::PubkeyMismatch);
        }
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(&secret[..32]);
        Ok(seed)
    }

    /// Encrypt `secret` with every random input given: deterministic, for
    /// vectors and tests. Crate-private: with chosen bytes and another
    /// keystore's KDF parameters and IV it would reveal that keystore's
    /// keystream (see [`Keystore`]). Outside this crate a keystore is made
    /// only from a [`SecretKey`] ([`Keystore::encrypt_secret_key`]).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn encrypt(
        secret: &[u8],
        password: &str,
        kdf: Kdf,
        iv: [u8; 16],
        pubkey: Vec<u8>,
        path: &str,
        uuid: &str,
        description: Option<String>,
    ) -> Result<Self, KeystoreError> {
        let pw = normalize_password(password);
        let dk = derive_key(&kdf, &pw)?;
        let mut cipher_message = secret.to_vec();
        aes_ctr(&dk, &iv, &mut cipher_message);
        let checksum = checksum(&dk, &cipher_message);
        Ok(Keystore { kdf, checksum, iv, cipher_message, pubkey, path: path.into(), uuid: uuid.into(), description })
    }

    /// Encrypt a new validator key with scrypt at EIP-2335's default cost, a
    /// random salt, IV and UUID, and an empty path (the key is not derived
    /// from a mnemonic).
    pub fn encrypt_secret_key(sk: &SecretKey, password: &str) -> Result<Self, KeystoreError> {
        let kdf = Kdf::Scrypt {
            n: DEFAULT_SCRYPT_N,
            r: DEFAULT_SCRYPT_R,
            p: DEFAULT_SCRYPT_P,
            salt: random::<32>()?.to_vec(),
        };
        Self::encrypt(
            sk.to_bytes().as_ref(),
            password,
            kdf,
            random::<16>()?,
            sk.public_key().to_bytes().to_vec(),
            "",
            &random_uuid()?,
            Some("6529 validator v1 key".into()),
        )
    }

    /// Encrypt a session key's 32-byte seed ([`new_seed`]) with its 32-byte
    /// Ed25519 public key, as [`Keystore::encrypt_secret_key`] encrypts a
    /// validator key: scrypt at EIP-2335's default cost, a random salt, IV
    /// and UUID, and an empty path. The secret is the seed and then the
    /// public key, 64 bytes under the checksum, as no validator key's is;
    /// the public key is stored too, and [`Keystore::decrypt_seed`] checks
    /// the one against the other.
    pub fn encrypt_seed(seed: &[u8; 32], public: &[u8; 32], password: &str) -> Result<Self, KeystoreError> {
        let kdf = Kdf::Scrypt {
            n: DEFAULT_SCRYPT_N,
            r: DEFAULT_SCRYPT_R,
            p: DEFAULT_SCRYPT_P,
            salt: random::<32>()?.to_vec(),
        };
        let mut secret = Zeroizing::new([0u8; 64]);
        secret[..32].copy_from_slice(seed);
        secret[32..].copy_from_slice(public);
        Self::encrypt(
            &secret[..],
            password,
            kdf,
            random::<16>()?,
            public.to_vec(),
            "",
            &random_uuid()?,
            Some("6529 validator session key".into()),
        )
    }
}

impl From<BlsError> for KeystoreError {
    fn from(_: BlsError) -> Self {
        KeystoreError::BadSecret
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // EIP-2335 "Test Cases" (CC0).
    const PASSWORD: &str = "\u{1d531}\u{1d522}\u{1d530}\u{1d531}\u{1d52d}\u{1d51e}\u{1d530}\u{1d530}\u{1d534}\u{1d52c}\u{1d52f}\u{1d521}\u{1f511}";
    const SECRET: &str = "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f";
    const PUBKEY: &str =
        "9612d7a727c9d0a22e185a1c768478dfe919cada9266988cb32359c11f2b7b27f4ae4040902382ae2910c15e2b420d07";

    const SCRYPT_VECTOR: &str = r#"{
    "crypto": {
        "kdf": {
            "function": "scrypt",
            "params": {
                "dklen": 32,
                "n": 262144,
                "p": 1,
                "r": 8,
                "salt": "d4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3"
            },
            "message": ""
        },
        "checksum": {
            "function": "sha256",
            "params": {},
            "message": "d2217fe5f3e9a1e34581ef8a78f7c9928e436d36dacc5e846690a5581e8ea484"
        },
        "cipher": {
            "function": "aes-128-ctr",
            "params": {
                "iv": "264daa3f303d7259501c93d997d84fe6"
            },
            "message": "06ae90d55fe0a6e9c5c3bc5b170827b2e5cce3929ed3f116c2811e6366dfe20f"
        }
    },
    "description": "This is a test keystore that uses scrypt to secure the secret.",
    "pubkey": "9612d7a727c9d0a22e185a1c768478dfe919cada9266988cb32359c11f2b7b27f4ae4040902382ae2910c15e2b420d07",
    "path": "m/12381/60/3141592653/589793238",
    "uuid": "1d85ae20-35c5-4611-98e8-aa14a633906f",
    "version": 4
}"#;

    const PBKDF2_VECTOR: &str = r#"{
    "crypto": {
        "kdf": {
            "function": "pbkdf2",
            "params": {
                "dklen": 32,
                "c": 262144,
                "prf": "hmac-sha256",
                "salt": "d4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3"
            },
            "message": ""
        },
        "checksum": {
            "function": "sha256",
            "params": {},
            "message": "8a9f5d9912ed7e75ea794bc5a89bca5f193721d30868ade6f73043c6ea6febf1"
        },
        "cipher": {
            "function": "aes-128-ctr",
            "params": {
                "iv": "264daa3f303d7259501c93d997d84fe6"
            },
            "message": "cee03fde2af33149775b7223e7845e4fb2c8ae1792e5f99fe9ecf474cc8c16ad"
        }
    },
    "description": "This is a test keystore that uses PBKDF2 to secure the secret.",
    "pubkey": "9612d7a727c9d0a22e185a1c768478dfe919cada9266988cb32359c11f2b7b27f4ae4040902382ae2910c15e2b420d07",
    "path": "m/12381/60/0/0",
    "uuid": "64625def-3331-4eea-ab6f-782f3ed16a83",
    "version": 4
}"#;

    #[test]
    fn password_normalization_vector() {
        assert_eq!(hex::encode(&normalize_password(PASSWORD)), "7465737470617373776f7264f09f9491");
        // Control codes go; space stays.
        assert_eq!(&normalize_password("a\u{0}b\u{7f}c\u{85}d e\n")[..], b"abcd e");
    }

    fn check_vector(text: &str) {
        let ks = Keystore::from_json(text).unwrap();
        let secret = ks.decrypt(PASSWORD).unwrap();
        assert_eq!(hex::encode(&secret), SECRET);
        let sk = ks.decrypt_secret_key(PASSWORD).unwrap();
        assert_eq!(hex::encode(sk.public_key().as_bytes()), PUBKEY);
        assert_eq!(ks.decrypt("testpassword"), Err(KeystoreError::WrongPassword));
        // Re-encrypting with the vector's salt and IV gives its bytes back.
        let again = Keystore::encrypt(
            &secret,
            PASSWORD,
            ks.kdf.clone(),
            ks.iv,
            ks.pubkey.clone(),
            &ks.path,
            &ks.uuid,
            ks.description.clone(),
        )
        .unwrap();
        assert_eq!(again, ks);
        assert_eq!(Keystore::from_json(&again.to_json()).unwrap(), ks);
    }

    #[test]
    fn eip2335_scrypt_vector() {
        check_vector(SCRYPT_VECTOR);
    }

    #[test]
    fn eip2335_pbkdf2_vector() {
        check_vector(PBKDF2_VECTOR);
    }

    #[test]
    fn new_keystore_round_trip_and_rejections() {
        let sk = SecretKey::from_ikm(&[5u8; 32]).unwrap();
        // A cheap KDF, so the test is fast; the default cost is covered by
        // the vectors.
        let ks = Keystore::encrypt(
            sk.to_bytes().as_ref(),
            "pw",
            Kdf::Pbkdf2 { c: 2, salt: vec![1; 32] },
            [2; 16],
            sk.public_key().to_bytes().to_vec(),
            "",
            "00000000-0000-4000-8000-000000000000",
            None,
        )
        .unwrap();
        let back = Keystore::from_json(&ks.to_json()).unwrap();
        assert_eq!(back.decrypt_secret_key("pw").unwrap().public_key(), sk.public_key());

        let mut wrong_pk = back.clone();
        wrong_pk.pubkey = SecretKey::from_ikm(&[6u8; 32]).unwrap().public_key().to_bytes().to_vec();
        assert_eq!(wrong_pk.decrypt_secret_key("pw").unwrap_err(), KeystoreError::PubkeyMismatch);

        for (from, to) in [
            ("\"version\": 4", "\"version\": 3"),
            ("\"aes-128-ctr\"", "\"aes-256-ctr\""),
            ("\"sha256\"", "\"keccak256\""),
            ("\"hmac-sha256\"", "\"hmac-sha512\""),
            ("\"dklen\": 32", "\"dklen\": 16"),
        ] {
            let bad = PBKDF2_VECTOR.replace(from, to);
            assert!(matches!(Keystore::from_json(&bad), Err(KeystoreError::Unsupported(_))), "{}", from);
        }
        let huge = SCRYPT_VECTOR.replace("262144", "8388608");
        assert!(matches!(Keystore::from_json(&huge), Err(KeystoreError::Unsupported(_))));
        assert!(matches!(Keystore::from_json("{}"), Err(KeystoreError::Format(_))));
    }

    /// A hostile keystore cannot ask for more than 1 GiB of scrypt work and
    /// memory, or more than 2^21 PBKDF2 iterations; it is refused when parsed,
    /// before any derivation runs.
    #[test]
    fn kdf_bounds_refuse_hostile_keystores() {
        let scrypt = |n: u64, r: u64, p: u64| {
            SCRYPT_VECTOR
                .replace("\"n\": 262144", &format!("\"n\": {}", n))
                .replace("\"r\": 8", &format!("\"r\": {}", r))
                .replace("\"p\": 1", &format!("\"p\": {}", p))
        };
        // EIP-2335's own parameters, and up to four times their cost.
        for (n, r, p) in [(1 << 18, 8, 1), (1 << 20, 8, 1), (1 << 18, 32, 1), (1 << 18, 8, 4), (1 << 19, 8, 2)] {
            assert!(Keystore::from_json(&scrypt(n, r, p)).is_ok(), "n {} r {} p {}", n, r, p);
        }
        // Beyond 1 GiB: 4 GiB of memory (n 2^20, r 32), 2 GiB (n 2^21, r 8),
        // 2 GiB of work (p 8), and an overflowing product.
        for (n, r, p) in [(1 << 20, 32, 1), (1 << 21, 8, 1), (1 << 18, 8, 8), (1 << 40, 1 << 31, 1 << 31)] {
            assert!(
                matches!(Keystore::from_json(&scrypt(n, r, p)), Err(KeystoreError::Unsupported(_))),
                "n {} r {} p {}",
                n,
                r,
                p
            );
        }
        let ks = Keystore::from_json(SCRYPT_VECTOR).unwrap();
        let mut big = ks.clone();
        big.kdf = Kdf::Scrypt { n: 1 << 20, r: 32, p: 1, salt: vec![0; 32] };
        // Built in code rather than parsed: refused before deriving.
        assert!(matches!(big.decrypt(PASSWORD), Err(KeystoreError::Unsupported(_))));
        let pbkdf2 = |c: u64| PBKDF2_VECTOR.replace("\"c\": 262144", &format!("\"c\": {}", c));
        assert!(Keystore::from_json(&pbkdf2(1 << 21)).is_ok());
        assert!(matches!(Keystore::from_json(&pbkdf2((1 << 21) + 1)), Err(KeystoreError::Unsupported(_))));
        assert!(matches!(Keystore::from_json(&pbkdf2(1 << 24)), Err(KeystoreError::Unsupported(_))));
    }

    #[test]
    fn random_uuid_shape() {
        let u = random_uuid().unwrap();
        assert_eq!(u.len(), 36);
        assert_eq!(&u[14..15], "4");
    }

    /// A session key's seed's keystore under a cheap KDF, laid out as
    /// `Keystore::encrypt_seed` lays one out.
    fn seed_keystore(secret: &[u8], public: &[u8; 32]) -> Keystore {
        Keystore::encrypt(
            secret,
            "pw",
            Kdf::Pbkdf2 { c: 2, salt: vec![1; 32] },
            [2; 16],
            public.to_vec(),
            "",
            "00000000-0000-4000-8000-000000000000",
            None,
        )
        .unwrap()
    }

    /// A new seed reads back from its keystore's JSON, at the default scrypt
    /// cost, under its password only.
    #[test]
    fn a_seed_round_trips() {
        let seed = new_seed().unwrap();
        assert_ne!(*seed, [0u8; 32], "OS randomness");
        let ks = Keystore::encrypt_seed(&seed, &[9; 32], "pw").unwrap();
        assert!(matches!(ks.kdf, Kdf::Scrypt { n: DEFAULT_SCRYPT_N, .. }));
        let back = Keystore::from_json(&ks.to_json()).unwrap();
        assert_eq!(back.pubkey, [9u8; 32]);
        assert_eq!(*back.decrypt_seed("pw").unwrap(), *seed);
        assert!(matches!(back.decrypt_seed("wrong"), Err(KeystoreError::WrongPassword)));
    }

    /// A validator key's keystore never opens as a seed, under its own
    /// password too: it stores its 48-byte public key, or none. Nor does a
    /// keystore whose secret isn't 64 bytes.
    #[test]
    fn a_bls_keystore_doesnt_open_as_a_seed() {
        let ks = Keystore::from_json(PBKDF2_VECTOR).unwrap();
        assert!(matches!(ks.decrypt_seed(PASSWORD), Err(KeystoreError::PubkeyMismatch)));
        let mut none = ks.clone();
        none.pubkey.clear();
        assert!(matches!(none.decrypt_seed(PASSWORD), Err(KeystoreError::PubkeyMismatch)));
        assert!(matches!(seed_keystore(&[7; 33], &[9; 32]).decrypt_seed("pw"), Err(KeystoreError::Format(_))));
    }

    /// Nor does a validator key's keystore whose stored public key is
    /// rewritten to 32 bytes, under its own password: its secret, under
    /// the checksum, is the scalar's 32 bytes, not a seed's 64. Must-fail:
    /// decrypt_seed taking a secret of 32 bytes or more.
    #[test]
    fn a_bls_keystore_whose_key_is_rewritten_doesnt_open_as_a_seed() {
        let text = PBKDF2_VECTOR.replace(PUBKEY, &"09".repeat(32));
        let ks = Keystore::from_json(&text).unwrap();
        assert_eq!(ks.pubkey, [9u8; 32], "rewritten to 32 bytes");
        assert!(matches!(ks.decrypt_seed(PASSWORD), Err(KeystoreError::Format(_))));
        assert!(SecretKey::from_bytes(&ks.decrypt(PASSWORD).unwrap()).is_ok(), "its own password");
    }

    /// A seed's keystore whose stored public key is rewritten doesn't open:
    /// the secret's second half is the public key it was made with.
    /// Must-fail: decrypt_seed without that check.
    #[test]
    fn a_seed_keystore_whose_key_is_rewritten_doesnt_open() {
        let ks = seed_keystore(&[[7u8; 32], [9u8; 32]].concat(), &[9; 32]);
        assert_eq!(*ks.decrypt_seed("pw").unwrap(), [7u8; 32]);
        let text = ks.to_json().replace(&"09".repeat(32), &"08".repeat(32));
        let rewritten = Keystore::from_json(&text).unwrap();
        assert_eq!(rewritten.pubkey, [8u8; 32], "rewritten");
        assert!(matches!(rewritten.decrypt_seed("pw"), Err(KeystoreError::PubkeyMismatch)));
    }

    /// A seed's keystore never opens as a validator key, even where the seed
    /// is a BLS scalar: its secret is 64 bytes, never a scalar's 32.
    #[test]
    fn a_seed_keystore_doesnt_open_as_a_bls_key() {
        assert!(SecretKey::from_bytes(&[7; 32]).is_ok(), "a seed that is a BLS scalar too");
        let ks = seed_keystore(&[[7u8; 32], [9u8; 32]].concat(), &[9; 32]);
        assert_eq!(*ks.decrypt_seed("pw").unwrap(), [7u8; 32]);
        assert!(matches!(ks.decrypt_secret_key("pw"), Err(KeystoreError::BadSecret)));
    }
}
