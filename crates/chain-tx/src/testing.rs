//! Signing for tests and tooling. Wallets and session keys sign their own
//! transactions; the chain and the validator never sign for anyone.

use k256::ecdsa::SigningKey;
use sha2::{Digest, Sha256};

use crate::hash::{address_word, keccak256, B32};
use crate::header::SigEntry;
use crate::ids;
use crate::passkeys::{KEY_TYPE_P256, KEY_TYPE_WEBAUTHN};
use crate::sig::{self, WebAuthnProof};

/// A secp256k1 test wallet.
#[derive(Clone)]
pub struct Wallet {
    key: SigningKey,
}

impl Wallet {
    /// A wallet whose secret is `keccak256(seed)`.
    pub fn from_seed(seed: &[u8]) -> Wallet {
        Wallet::from_secret(keccak256(seed))
    }

    /// A wallet whose secret is `secret`, a scalar from 1 to n - 1 (a
    /// vector's test key).
    pub fn from_secret(secret: B32) -> Wallet {
        Wallet { key: SigningKey::from_slice(&secret).expect("a scalar from 1 to n - 1") }
    }

    pub fn address(&self) -> [u8; 20] {
        let point = self.key.verifying_key().to_encoded_point(false);
        let h = keccak256(&point.as_bytes()[1..]);
        let mut a = [0u8; 20];
        a.copy_from_slice(&h[12..]);
        a
    }

    /// The keyId: the address word.
    pub fn key_id(&self) -> B32 {
        address_word(&self.address())
    }

    /// `r || s || v`: RFC 6979 nonce, low `s`, `v` in {27, 28}.
    pub fn sign(&self, digest: &B32) -> [u8; 65] {
        let (sig, rid) = self.key.sign_prehash_recoverable(digest).expect("signing a 32-byte digest");
        let (sig, odd) = match sig.normalize_s() {
            Some(low) => (low, !rid.is_y_odd()),
            None => (sig, rid.is_y_odd()),
        };
        let mut out = [0u8; 65];
        out[..64].copy_from_slice(&sig.to_bytes());
        out[64] = 27 + odd as u8;
        out
    }

    /// A role-0 signature entry over `tx_id`.
    pub fn entry(&self, tx_id: &B32) -> SigEntry {
        SigEntry { role: 0, key_type: 1, sig: self.sign(tx_id).to_vec(), proof: Vec::new() }
    }

    /// A co-signer's entry over `tx_id` (role 2, CHAIN-SPEC 1.9).
    pub fn cosigner_entry(&self, tx_id: &B32) -> SigEntry {
        SigEntry { role: crate::header::ROLE_COSIGNER, ..self.entry(tx_id) }
    }

    /// A WALLET_COSIGNER entry (role 8, P61 rule version 17) for `wallet`:
    /// keyType 1 over `cosign::message(tx_id, wallet, network_id)`, its
    /// proof the wallet's 20 bytes.
    pub fn wallet_cosigner_entry(&self, tx_id: &B32, wallet: &[u8; 20], network_id: &B32) -> SigEntry {
        let m = crate::cosign::message(tx_id, wallet, network_id);
        SigEntry { role: crate::cosign::ROLE, key_type: 1, sig: self.sign(&m).to_vec(), proof: wallet.to_vec() }
    }
}

/// An Ed25519 test session key.
#[derive(Clone)]
pub struct SessionKey {
    key: ed25519_zebra::SigningKey,
}

impl SessionKey {
    /// A key whose secret seed is `keccak256(seed)`.
    pub fn from_seed(seed: &[u8]) -> SessionKey {
        SessionKey { key: ed25519_zebra::SigningKey::from(keccak256(seed)) }
    }

    /// A key from its 32-byte RFC 8032 secret.
    pub fn from_secret(secret: [u8; 32]) -> SessionKey {
        SessionKey { key: ed25519_zebra::SigningKey::from(secret) }
    }

    pub fn public_key(&self) -> [u8; 32] {
        ed25519_zebra::VerificationKeyBytes::from(&self.key).into()
    }

    /// `H("6529.KeyId.v1", 2, keccak256(publicKey))`.
    pub fn key_id(&self) -> B32 {
        ids::key_id(2, &self.public_key())
    }

    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        self.key.sign(msg).into()
    }

    /// A role-0 signature entry over `tx_id`.
    pub fn entry(&self, tx_id: &B32) -> SigEntry {
        SigEntry { role: 0, key_type: 2, sig: self.sign(tx_id).to_vec(), proof: Vec::new() }
    }
}

/// A P-256 test key: keyType 5's wallet key (a recovery code, a phone's
/// secure hardware), and the key inside a test passkey (`Passkey`).
#[derive(Clone)]
pub struct P256Wallet {
    key: p256::ecdsa::SigningKey,
}

impl P256Wallet {
    /// A key whose secret is `keccak256(seed)`.
    pub fn from_seed(seed: &[u8]) -> P256Wallet {
        P256Wallet::from_secret(keccak256(seed))
    }

    /// A key from its 32-byte secret scalar, big-endian, from 1 to n - 1.
    pub fn from_secret(secret: B32) -> P256Wallet {
        let key = p256::ecdsa::SigningKey::from_slice(&secret).expect("a scalar from 1 to n - 1");
        P256Wallet { key }
    }

    /// keyDesc5: the public key, SEC1 compressed.
    pub fn key_desc(&self) -> [u8; 33] {
        let point = self.key.verifying_key().to_encoded_point(true);
        point.as_bytes().try_into().expect("a compressed point is 33 bytes")
    }

    /// The key address, `ids::key_address(5, keyDesc5)`.
    pub fn address(&self) -> [u8; 20] {
        ids::key_address(KEY_TYPE_P256, &self.key_desc())
    }

    /// The keyId of a wallet at the key address.
    pub fn key_id(&self) -> B32 {
        address_word(&self.address())
    }

    /// `r || s` over the SHA-256 output `e`: RFC 6979 nonce, low `s`.
    pub fn sign_prehash(&self, e: &B32) -> [u8; 64] {
        use p256::ecdsa::signature::hazmat::PrehashSigner;
        let sig: p256::ecdsa::Signature = self.key.sign_prehash(e).expect("signing a 32-byte digest");
        let sig = sig.normalize_s().unwrap_or(sig);
        let mut out = [0u8; 64];
        out.copy_from_slice(&sig.to_bytes());
        out
    }

    /// keyType 5's signature of `tx_id`: ECDSA with `e = SHA-256(txId)`.
    pub fn sign(&self, tx_id: &B32) -> [u8; 64] {
        self.sign_prehash(&Sha256::digest(tx_id).into())
    }

    /// A role-0 signature entry over `tx_id`: keyType 5, its proof
    /// keyDesc5.
    pub fn entry(&self, tx_id: &B32) -> SigEntry {
        SigEntry { role: 0, key_type: KEY_TYPE_P256, sig: self.sign(tx_id).to_vec(), proof: self.key_desc().to_vec() }
    }

    /// A co-signer's entry over `tx_id` (role 2).
    pub fn cosigner_entry(&self, tx_id: &B32) -> SigEntry {
        SigEntry { role: crate::header::ROLE_COSIGNER, ..self.entry(tx_id) }
    }

    /// A WALLET_COSIGNER entry (role 8, P61 rule version 17) for `wallet`:
    /// keyType 5 over `cosign::message(tx_id, wallet, network_id)`, its
    /// proof the wallet's 20 bytes and keyDesc5.
    pub fn wallet_cosigner_entry(&self, tx_id: &B32, wallet: &[u8; 20], network_id: &B32) -> SigEntry {
        let m = crate::cosign::message(tx_id, wallet, network_id);
        SigEntry {
            role: crate::cosign::ROLE,
            key_type: KEY_TYPE_P256,
            sig: self.sign(&m).to_vec(),
            proof: crate::cosign::proof(wallet, &self.key_desc()),
        }
    }
}

/// A test passkey (keyType 6): a P-256 key made for one rpId, and what its
/// authenticator and browser write in an assertion. `new` makes one as
/// Chrome writes it on the rpId's own page: UP and UV set, the key
/// requiring UV, the counter 0, form 1, no port and the tail `}`. Each
/// field may be changed to write another browser's, or a refused, assertion.
#[derive(Clone)]
pub struct Passkey {
    pub key: P256Wallet,
    pub rp_id: Vec<u8>,
    /// keyDesc6's `req` bit 0: the key requires user verification.
    pub uv_required: bool,
    pub flags: u8,
    pub sign_count: u32,
    pub form: u8,
    pub port: u16,
    pub tail: Vec<u8>,
}

impl Passkey {
    pub fn new(seed: &[u8], rp_id: &str) -> Passkey {
        Passkey {
            key: P256Wallet::from_seed(seed),
            rp_id: rp_id.as_bytes().to_vec(),
            uv_required: true,
            flags: sig::auth_flag::UP | sig::auth_flag::UV,
            sign_count: 0,
            form: 1,
            port: 0,
            tail: b"}".to_vec(),
        }
    }

    /// keyDesc6: `Q || req || rpIdLen || rpId`.
    pub fn key_desc(&self) -> Vec<u8> {
        let mut d = self.key.key_desc().to_vec();
        d.push(u8::from(self.uv_required));
        d.push(self.rp_id.len() as u8);
        d.extend_from_slice(&self.rp_id);
        d
    }

    /// The key address, `ids::key_address(6, keyDesc6)`.
    pub fn address(&self) -> [u8; 20] {
        ids::key_address(KEY_TYPE_WEBAUTHN, &self.key_desc())
    }

    /// The keyId of a wallet at the key address.
    pub fn key_id(&self) -> B32 {
        address_word(&self.address())
    }

    /// The proof of an assertion: alone with an empty `batch`, else for a
    /// batch approval.
    pub fn proof(&self, batch: &[B32]) -> WebAuthnProof {
        WebAuthnProof {
            key_desc: self.key_desc(),
            flags: self.flags,
            sign_count: self.sign_count,
            form: self.form,
            port: self.port,
            batch: batch.to_vec(),
            tail: self.tail.clone(),
        }
    }

    /// The authenticator's signature for `proof` over `tx_id`'s challenge,
    /// on a page at `origin`: over `authenticatorData ||
    /// SHA-256(clientDataJSON)`, as a browser writes them. With `origin`
    /// `None`, the origin the chain rebuilds for the rpId and port (or
    /// "https://" and the rpId where it rebuilds none); the batch's
    /// challenge whether or not the chain takes the batch.
    pub fn sign_at(&self, tx_id: &B32, proof: &WebAuthnProof, origin: Option<&[u8]>) -> [u8; 64] {
        let origin = match origin {
            Some(o) => o.to_vec(),
            None => sig::webauthn_origin(&self.rp_id, proof.port)
                .unwrap_or_else(|_| [&b"https://"[..], &self.rp_id[..]].concat()),
        };
        let challenge = if proof.batch.is_empty() { *tx_id } else { sig::batch_challenge(&proof.batch) };
        let client_data = sig::client_data_json(&challenge, &origin, proof.form, &proof.tail);
        let ad = sig::authenticator_data(&self.rp_id, proof.flags, proof.sign_count);
        let mut h = Sha256::new();
        h.update(ad);
        h.update(Sha256::digest(client_data));
        self.key.sign_prehash(&h.finalize().into())
    }

    /// A role-0 entry: keyType 6, the proof of `batch` (empty: the txId
    /// alone) and its signature.
    pub fn entry_in(&self, tx_id: &B32, batch: &[B32]) -> SigEntry {
        let proof = self.proof(batch);
        let sig = self.sign_at(tx_id, &proof, None).to_vec();
        SigEntry { role: 0, key_type: KEY_TYPE_WEBAUTHN, sig, proof: proof.encode() }
    }

    /// A role-0 entry over `tx_id` alone.
    pub fn entry(&self, tx_id: &B32) -> SigEntry {
        self.entry_in(tx_id, &[])
    }

    /// A co-signer's entry over `tx_id` (role 2).
    pub fn cosigner_entry(&self, tx_id: &B32) -> SigEntry {
        SigEntry { role: crate::header::ROLE_COSIGNER, ..self.entry(tx_id) }
    }

    /// A WALLET_COSIGNER entry (role 8, P61 rule version 17) for `wallet`:
    /// keyType 6 with `cosign::message(tx_id, wallet, network_id)` as its
    /// challenge, or, with a `batch`, a batch approval's, which the chain
    /// refuses for role 8; its proof the wallet's 20 bytes and the
    /// assertion's WebAuthnProof.
    pub fn wallet_cosigner_entry_in(
        &self,
        tx_id: &B32,
        wallet: &[u8; 20],
        network_id: &B32,
        batch: &[B32],
    ) -> SigEntry {
        let m = crate::cosign::message(tx_id, wallet, network_id);
        let proof = self.proof(batch);
        let sig = self.sign_at(&m, &proof, None).to_vec();
        SigEntry {
            role: crate::cosign::ROLE,
            key_type: KEY_TYPE_WEBAUTHN,
            sig,
            proof: crate::cosign::proof(wallet, &proof.encode()),
        }
    }

    /// `wallet_cosigner_entry_in` with no batch.
    pub fn wallet_cosigner_entry(&self, tx_id: &B32, wallet: &[u8; 20], network_id: &B32) -> SigEntry {
        self.wallet_cosigner_entry_in(tx_id, wallet, network_id, &[])
    }
}
