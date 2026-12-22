//! The v1 objects of P53 §7 and their CE encodings.
//!
//! Every top-level object implements [`TopLevel`]: `encode` and `decode`
//! with its schema ID and size bound. Decoders accept exactly one encoding
//! per value: BLS points and wallet signatures must be canonical, enums
//! defined, sets strictly ascending, optionals non-zero, duplicated fields
//! consistent. Digests are computed from decoded values (P28 §2.7).

use crate::ce::{get_optional, put_optional, strictly_ascending, Ce, CeError, Reader, TopLevel, Writer};
use crate::schema::*;
use commit::tdh::CycleHeader;
use keys::bls::{PublicKey, SecretKey, Signature};
use keys::digests::{key_id, report_digest, vote_digest, ReportKind, SourceClass};
use keys::eip712::{GrantKey as Eip712Key, ValidatorGrant};
use keys::{keccak256, Address, B32};

// ------------------------------------------------------------ helpers ----

fn put_pubkey(w: &mut Writer, pk: &PublicKey) {
    w.fixed(pk.as_bytes());
}

fn get_pubkey(r: &mut Reader<'_>) -> Result<PublicKey, CeError> {
    PublicKey::from_bytes(&r.fixed::<48>()?).map_err(|_| CeError::Invalid("BLS public key"))
}

fn put_sig(w: &mut Writer, s: &Signature) {
    w.fixed(s.as_bytes());
}

fn get_sig(r: &mut Reader<'_>) -> Result<Signature, CeError> {
    Signature::from_bytes(&r.fixed::<96>()?).map_err(|_| CeError::Invalid("BLS signature"))
}

fn get_class(r: &mut Reader<'_>) -> Result<SourceClass, CeError> {
    SourceClass::from_code(r.u8()?).ok_or(CeError::BadEnum("sourceClass"))
}

fn get_b32(r: &mut Reader<'_>) -> Result<B32, CeError> {
    r.fixed::<32>()
}

impl Ce for SourceClass {
    fn encode_to(&self, w: &mut Writer) -> Result<(), CeError> {
        w.u8(self.code());
        Ok(())
    }
    fn decode_from(r: &mut Reader<'_>) -> Result<Self, CeError> {
        get_class(r)
    }
}

impl Ce for B32 {
    fn encode_to(&self, w: &mut Writer) -> Result<(), CeError> {
        w.fixed(self);
        Ok(())
    }
    fn decode_from(r: &mut Reader<'_>) -> Result<Self, CeError> {
        get_b32(r)
    }
}

/// `t_N = 86,400 N` (P26 §4.1).
pub fn boundary(cycle_day: u32) -> u64 {
    cycle_day as u64 * 86_400
}

// ------------------------------------------------------------- header ----

/// `TdhCycleHeader` (P53 §7.1), 176 bytes. `boundary` must equal
/// `86,400 cycleDay`.
impl Ce for CycleHeader {
    fn encode_to(&self, w: &mut Writer) -> Result<(), CeError> {
        w.u32(self.cycle_day);
        w.u64(self.boundary);
        w.fixed(&self.tdh_rule_id);
        w.u64(self.cutoff_number);
        w.fixed(&self.cutoff_hash);
        w.u64(self.cutoff_timestamp);
        w.fixed(&self.wallet_root);
        w.u32(self.wallet_count);
        w.u32(self.identity_count);
        w.u64(self.total_tdh);
        w.fixed(&self.token_root);
        w.u32(self.token_count);
        Ok(())
    }

    fn decode_from(r: &mut Reader<'_>) -> Result<Self, CeError> {
        let h = CycleHeader {
            cycle_day: r.u32()?,
            boundary: r.u64()?,
            tdh_rule_id: get_b32(r)?,
            cutoff_number: r.u64()?,
            cutoff_hash: get_b32(r)?,
            cutoff_timestamp: r.u64()?,
            wallet_root: get_b32(r)?,
            wallet_count: r.u32()?,
            identity_count: r.u32()?,
            total_tdh: r.u64()?,
            token_root: get_b32(r)?,
            token_count: r.u32()?,
        };
        if h.boundary != boundary(h.cycle_day) {
            return Err(CeError::Invalid("header boundary is not 86,400 cycleDay"));
        }
        Ok(h)
    }
}

/// The root a vote for `header` signs (P53 §4.2; VA1).
pub fn cycle_root(header: &CycleHeader, network_id: &B32) -> B32 {
    keys::provisional::signed_root(header, network_id)
}

// --------------------------------------------------------------- Vote ----

/// A vote (P53 §7.2): 197 bytes of body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vote {
    pub cycle_day: u32,
    pub cycle_root: B32,
    pub source_class: SourceClass,
    pub key_id: B32,
    /// The grant that authorizes `key_id`.
    pub grant_hash: B32,
    /// BLS over `voteDigest`, signature DST.
    pub signature: Signature,
}

impl Vote {
    /// `voteDigest` (P53 §7.2).
    pub fn digest(&self, network_id: &B32) -> B32 {
        vote_digest(network_id, self.cycle_day, &self.cycle_root, self.source_class)
    }

    /// Votes with equal digests are one message: same cycle, root and class.
    pub fn same_message(&self, other: &Vote) -> bool {
        self.cycle_day == other.cycle_day
            && self.cycle_root == other.cycle_root
            && self.source_class == other.source_class
    }
}

impl Ce for Vote {
    fn encode_to(&self, w: &mut Writer) -> Result<(), CeError> {
        w.u32(self.cycle_day);
        w.fixed(&self.cycle_root);
        w.u8(self.source_class.code());
        w.fixed(&self.key_id);
        w.fixed(&self.grant_hash);
        put_sig(w, &self.signature);
        Ok(())
    }

    fn decode_from(r: &mut Reader<'_>) -> Result<Self, CeError> {
        Ok(Vote {
            cycle_day: r.u32()?,
            cycle_root: get_b32(r)?,
            source_class: get_class(r)?,
            key_id: get_b32(r)?,
            grant_hash: get_b32(r)?,
            signature: get_sig(r)?,
        })
    }
}

impl TopLevel for Vote {
    const SCHEMA_ID: u16 = VOTE;
    const MAX_SIZE: usize = VOTE_MAX;
}

// -------------------------------------------------------------- Grant ----

/// One key of a grant, with its possession proof (P53 §7.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantKey {
    pub pubkey: PublicKey,
    /// 1 to 10,000; weights the keys' slices pro rata (P53 §6.4).
    pub share: u16,
    /// BLS over `popDigest(registryDomain, keyId, account)`, PoP DST.
    pub pop: Signature,
}

/// A grant as it travels (P53 §7.3). `purpose` is not on the wire.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grant {
    pub account: Address,
    pub auth_version: u64,
    pub ref_block_number: u64,
    pub ref_block_hash: B32,
    /// 0 to 16 keys; an empty list revokes.
    pub keys: Vec<GrantKey>,
    /// `r || s || v` over the EIP-712 digest.
    pub wallet_signature: [u8; 65],
}

impl Grant {
    /// The EIP-712 message the wallet signed.
    pub fn message(&self) -> ValidatorGrant {
        ValidatorGrant {
            account: self.account,
            auth_version: self.auth_version,
            ref_block_number: self.ref_block_number,
            ref_block_hash: self.ref_block_hash,
            keys: self.keys.iter().map(|k| Eip712Key { pubkey: k.pubkey.to_bytes(), share: k.share }).collect(),
        }
    }

    /// `grantHash`: the EIP-712 digest (P53 §5.2).
    pub fn grant_hash(&self, registry_domain: &B32) -> B32 {
        self.message().digest(registry_domain)
    }
}

impl Ce for Grant {
    fn encode_to(&self, w: &mut Writer) -> Result<(), CeError> {
        w.fixed(&self.account.0);
        w.u64(self.auth_version);
        w.u64(self.ref_block_number);
        w.fixed(&self.ref_block_hash);
        w.count(self.keys.len(), GRANT_KEYS_MAX, "grant keys")?;
        for k in &self.keys {
            put_pubkey(w, &k.pubkey);
            w.u16(k.share);
            put_sig(w, &k.pop);
        }
        keys::eip712::check_encoding(&self.wallet_signature).map_err(|_| CeError::Invalid("wallet signature"))?;
        w.fixed(&self.wallet_signature);
        Ok(())
    }

    fn decode_from(r: &mut Reader<'_>) -> Result<Self, CeError> {
        let account = Address(r.fixed::<20>()?);
        let auth_version = r.u64()?;
        let ref_block_number = r.u64()?;
        let ref_block_hash = get_b32(r)?;
        let n = r.count(GRANT_KEYS_MAX, 48 + 2 + 96, "grant keys")?;
        let mut keys = Vec::with_capacity(n);
        for _ in 0..n {
            keys.push(GrantKey { pubkey: get_pubkey(r)?, share: r.u16()?, pop: get_sig(r)? });
        }
        let wallet_signature = r.fixed::<65>()?;
        keys::eip712::check_encoding(&wallet_signature).map_err(|_| CeError::Invalid("wallet signature"))?;
        Ok(Grant { account, auth_version, ref_block_number, ref_block_hash, keys, wallet_signature })
    }
}

impl TopLevel for Grant {
    const SCHEMA_ID: u16 = GRANT;
    const MAX_SIZE: usize = GRANT_MAX;
}

/// A Grant of schemaVersion 2: a grant that a contract wallet's delegate
/// signs (P53 §5.2, §7.3; proposed with P61 rule version 19). On the wire it
/// is schemaVersion 1's fields and, after `walletSignature`, `uint64
/// delegateSeq`: 8 bytes longer. `walletSignature` is the delegate's, over
/// `ValidatorGrantByDelegate` with that `delegateSeq`, and `grantHash` is
/// that digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DelegateGrant {
    /// schemaVersion 1's fields. `account` is the contract wallet, each
    /// `pop` binds it, and `wallet_signature` is its delegate's.
    pub grant: Grant,
    /// The delegate's term: the `seq` of the chain's
    /// `WalletDelegate[account]` the delegate signed for.
    pub delegate_seq: u64,
}

impl DelegateGrant {
    /// The fields the delegate signed, but for `delegateSeq`.
    pub fn message(&self) -> ValidatorGrant {
        self.grant.message()
    }

    /// `grantHash`: the EIP-712 digest of `ValidatorGrantByDelegate`
    /// (P53 §7.3).
    pub fn grant_hash(&self, registry_domain: &B32) -> B32 {
        self.message().digest_by_delegate(registry_domain, self.delegate_seq)
    }
}

impl Ce for DelegateGrant {
    fn encode_to(&self, w: &mut Writer) -> Result<(), CeError> {
        self.grant.encode_to(w)?;
        w.u64(self.delegate_seq);
        Ok(())
    }

    fn decode_from(r: &mut Reader<'_>) -> Result<Self, CeError> {
        Ok(DelegateGrant { grant: Grant::decode_from(r)?, delegate_seq: r.u64()? })
    }
}

impl TopLevel for DelegateGrant {
    const SCHEMA_ID: u16 = GRANT;
    const MAX_SIZE: usize = GRANT_MAX;
    const VERSION: u16 = GRANT_BY_DELEGATE_VERSION;
}

// -------------------------------------------------------- Certificate ----

/// Certificate flags (P53 §7.4).
pub mod flags {
    pub const CAP_INACTIVE: u8 = 1 << 0;
    pub const LATE: u8 = 1 << 1;
    pub const FINAL: u8 = 1 << 2;
    /// Another root has valid votes.
    pub const SPLIT: u8 = 1 << 3;
    pub const ALL: u8 = CAP_INACTIVE | LATE | FINAL | SPLIT;
}

/// The bytes of a bitfield over `n` roster entries.
pub fn bitfield_len(n: u32) -> usize {
    (n as usize).div_ceil(8)
}

/// Bit `i`: `(byte i >> 3) >> (i & 7) & 1` (P53 §7.4).
pub fn bit(bitfield: &[u8], i: usize) -> bool {
    bitfield.get(i >> 3).is_some_and(|b| (b >> (i & 7)) & 1 == 1)
}

pub fn set_bit(bitfield: &mut [u8], i: usize) {
    bitfield[i >> 3] |= 1 << (i & 7);
}

pub fn clear_bit(bitfield: &mut [u8], i: usize) {
    bitfield[i >> 3] &= !(1 << (i & 7));
}

/// The indices of the set bits.
pub fn set_bits(bitfield: &[u8]) -> Vec<usize> {
    let mut out = Vec::new();
    for (j, b) in bitfield.iter().enumerate() {
        for k in 0..8 {
            if (b >> k) & 1 == 1 {
                out.push(j * 8 + k);
            }
        }
    }
    out
}

/// The signers of one source class (P53 §7.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignerGroup {
    pub source_class: SourceClass,
    /// `ceil(rosterCount / 8)` bytes.
    pub bitfield: Vec<u8>,
    /// Sum of the slices whose bits are set.
    pub weight: u64,
    /// Aggregate of their votes' signatures.
    pub aggregate: Signature,
}

/// A certificate for one root of one cycle (P53 §7.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Certificate {
    pub cycle_day: u32,
    pub header: CycleHeader,
    /// The cycle root of N-1 the weights come from.
    pub weight_basis: B32,
    pub roster_root: B32,
    pub roster_count: u32,
    pub w: u64,
    /// Ascending source class, at most two (D118).
    pub groups: Vec<SignerGroup>,
    pub signed_weight: u64,
    pub raw_signed_tdh: u64,
    pub raw_registered_tdh: u64,
    pub network_tdh: u64,
    pub signing_accounts: u32,
    pub flags: u8,
    /// Cids excluded this cycle, ascending.
    pub excluded_accounts: Vec<B32>,
}

impl Certificate {
    pub fn root(&self, network_id: &B32) -> B32 {
        cycle_root(&self.header, network_id)
    }

    pub fn has(&self, flag: u8) -> bool {
        self.flags & flag != 0
    }

    /// Structural rules a decoder enforces; also checked before encoding.
    fn check_structure(&self) -> Result<(), CeError> {
        if self.cycle_day != self.header.cycle_day {
            return Err(CeError::Invalid("certificate cycleDay differs from its header"));
        }
        if self.roster_count as usize > ROSTER_ENTRIES_MAX {
            return Err(CeError::TooLong("rosterCount"));
        }
        if self.flags & !flags::ALL != 0 {
            return Err(CeError::BadEnum("certificate flags"));
        }
        strictly_ascending(&self.groups, |g| g.source_class, "signer groups")?;
        strictly_ascending(&self.excluded_accounts, |c| *c, "excluded accounts")?;
        let len = bitfield_len(self.roster_count);
        let mut union = vec![0u8; len];
        for g in &self.groups {
            if g.bitfield.len() != len {
                return Err(CeError::Invalid("bitfield length"));
            }
            if g.bitfield.iter().all(|b| *b == 0) {
                return Err(CeError::Invalid("empty signer group"));
            }
            let rem = self.roster_count as usize % 8;
            if rem != 0 && g.bitfield[len - 1] >> rem != 0 {
                return Err(CeError::Invalid("bits beyond rosterCount"));
            }
            for (u, b) in union.iter_mut().zip(&g.bitfield) {
                if *u & b != 0 {
                    return Err(CeError::Invalid("overlapping signer groups"));
                }
                *u |= b;
            }
        }
        Ok(())
    }
}

impl Ce for Certificate {
    fn encode_to(&self, w: &mut Writer) -> Result<(), CeError> {
        self.check_structure()?;
        w.u32(self.cycle_day);
        self.header.encode_to(w)?;
        w.fixed(&self.weight_basis);
        w.fixed(&self.roster_root);
        w.u32(self.roster_count);
        w.u64(self.w);
        w.count(self.groups.len(), CERT_GROUPS_MAX, "signer groups")?;
        for g in &self.groups {
            w.u8(g.source_class.code());
            w.bytes(&g.bitfield, CERTIFICATE_MAX, "bitfield")?;
            w.u64(g.weight);
            put_sig(w, &g.aggregate);
        }
        w.u64(self.signed_weight);
        w.u64(self.raw_signed_tdh);
        w.u64(self.raw_registered_tdh);
        w.u64(self.network_tdh);
        w.u32(self.signing_accounts);
        w.u8(self.flags);
        w.count(self.excluded_accounts.len(), CERT_EXCLUDED_MAX, "excluded accounts")?;
        for c in &self.excluded_accounts {
            w.fixed(c);
        }
        Ok(())
    }

    fn decode_from(r: &mut Reader<'_>) -> Result<Self, CeError> {
        let cycle_day = r.u32()?;
        let header = CycleHeader::decode_from(r)?;
        let weight_basis = get_b32(r)?;
        let roster_root = get_b32(r)?;
        // Bound rosterCount, and each bitfield's length by it, before
        // anything is allocated from them.
        let roster_count = r.u32()?;
        if roster_count as usize > ROSTER_ENTRIES_MAX {
            return Err(CeError::TooLong("rosterCount"));
        }
        let bitfield_bytes = bitfield_len(roster_count);
        let w = r.u64()?;
        let n = r.count(CERT_GROUPS_MAX, CERT_GROUP_FIXED_LEN, "signer groups")?;
        let mut groups = Vec::with_capacity(n);
        for _ in 0..n {
            let source_class = get_class(r)?;
            let bitfield = r.bytes(CERTIFICATE_MAX, "bitfield")?;
            if bitfield.len() != bitfield_bytes {
                return Err(CeError::Invalid("bitfield length"));
            }
            groups.push(SignerGroup {
                source_class,
                bitfield: bitfield.to_vec(),
                weight: r.u64()?,
                aggregate: get_sig(r)?,
            });
        }
        let signed_weight = r.u64()?;
        let raw_signed_tdh = r.u64()?;
        let raw_registered_tdh = r.u64()?;
        let network_tdh = r.u64()?;
        let signing_accounts = r.u32()?;
        let flags = r.u8()?;
        let m = r.count(CERT_EXCLUDED_MAX, 32, "excluded accounts")?;
        let mut excluded_accounts = Vec::with_capacity(m);
        for _ in 0..m {
            excluded_accounts.push(get_b32(r)?);
        }
        let c = Certificate {
            cycle_day,
            header,
            weight_basis,
            roster_root,
            roster_count,
            w,
            groups,
            signed_weight,
            raw_signed_tdh,
            raw_registered_tdh,
            network_tdh,
            signing_accounts,
            flags,
            excluded_accounts,
        };
        c.check_structure()?;
        Ok(c)
    }
}

impl TopLevel for Certificate {
    const SCHEMA_ID: u16 = CERTIFICATE;
    const MAX_SIZE: usize = CERTIFICATE_MAX;
}

// ------------------------------------------------------------ reports ----

/// A NOT_SIGNED reason (P53 §13.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum NotSignedReason {
    WaitingFinality = 1,
    WaitingSource = 2,
    UnknownFormat = 3,
    InputInvalid = 4,
    ReadsMissing = 5,
    DualRunMismatch = 6,
    SignerState = 7,
    NotGranted = 8,
    Excluded = 9,
    Clock = 10,
}

impl NotSignedReason {
    pub fn from_code(c: u8) -> Option<Self> {
        use NotSignedReason::*;
        Some(match c {
            1 => WaitingFinality,
            2 => WaitingSource,
            3 => UnknownFormat,
            4 => InputInvalid,
            5 => ReadsMissing,
            6 => DualRunMismatch,
            7 => SignerState,
            8 => NotGranted,
            9 => Excluded,
            10 => Clock,
            _ => return None,
        })
    }
}

/// A CycleReport's status: `uint8 status` (1 SIGNED, 2 NOT_SIGNED), then
/// `uint8 reason` (0 when signed).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CycleStatus {
    Signed,
    NotSigned(NotSignedReason),
}

/// Which TDH implementations ran (D125): a bit set.
pub mod implementations {
    /// The Rust core (`tdh-core`).
    pub const RUST_CORE: u8 = 1 << 0;
    /// The separately written Rust implementation behind proof program B.
    pub const PROGRAM_B: u8 = 1 << 1;
    /// The optional Python reference.
    pub const PYTHON_REFERENCE: u8 = 1 << 2;
    pub const ALL: u8 = RUST_CORE | PROGRAM_B | PYTHON_REFERENCE;
}

/// The dual-run result (P53 §4.5, §7.5; D125).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum DualRun {
    NotRun = 0,
    Agreed = 1,
    Mismatch = 2,
}

/// The unsigned diagnostics of P53 §4.4.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Diagnostics {
    pub accounting_root: B32,
    pub logs_root: B32,
    pub log_count: u32,
    pub floors_hash: B32,
    pub prev_cutoff_number: u64,
}

impl Ce for Diagnostics {
    fn encode_to(&self, w: &mut Writer) -> Result<(), CeError> {
        w.fixed(&self.accounting_root);
        w.fixed(&self.logs_root);
        w.u32(self.log_count);
        w.fixed(&self.floors_hash);
        w.u64(self.prev_cutoff_number);
        Ok(())
    }
    fn decode_from(r: &mut Reader<'_>) -> Result<Self, CeError> {
        Ok(Diagnostics {
            accounting_root: get_b32(r)?,
            logs_root: get_b32(r)?,
            log_count: r.u32()?,
            floors_hash: get_b32(r)?,
            prev_cutoff_number: r.u64()?,
        })
    }
}

/// Coarse public operator labels (P53 §15.3 tier 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Continent {
    Africa = 1,
    Antarctica = 2,
    Asia = 3,
    Europe = 4,
    NorthAmerica = 5,
    Oceania = 6,
    SouthAmerica = 7,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Infrastructure {
    Home = 1,
    Office = 2,
    Rack = 3,
    OffGrid = 4,
    Sea = 5,
}

impl Ce for Continent {
    fn encode_to(&self, w: &mut Writer) -> Result<(), CeError> {
        w.u8(*self as u8);
        Ok(())
    }
    fn decode_from(r: &mut Reader<'_>) -> Result<Self, CeError> {
        use Continent::*;
        Ok(match r.u8()? {
            1 => Africa,
            2 => Antarctica,
            3 => Asia,
            4 => Europe,
            5 => NorthAmerica,
            6 => Oceania,
            7 => SouthAmerica,
            _ => return Err(CeError::BadEnum("continent")),
        })
    }
}

impl Ce for Infrastructure {
    fn encode_to(&self, w: &mut Writer) -> Result<(), CeError> {
        w.u8(*self as u8);
        Ok(())
    }
    fn decode_from(r: &mut Reader<'_>) -> Result<Self, CeError> {
        use Infrastructure::*;
        Ok(match r.u8()? {
            1 => Home,
            2 => Office,
            3 => Rack,
            4 => OffGrid,
            5 => Sea,
            _ => return Err(CeError::BadEnum("infrastructure")),
        })
    }
}

/// An ISO 3166-1 alpha-2 country code (D126): exactly two ASCII capital
/// letters, such as `DE`. The format is checked, not ISO's list, which
/// changes; like every location label it is self-declared (P53 §15.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Country([u8; 2]);

impl Country {
    /// `None` unless `code` is two ASCII capital letters.
    pub fn new(code: &str) -> Option<Country> {
        Country::from_bytes(code.as_bytes().try_into().ok()?)
    }

    fn from_bytes(b: [u8; 2]) -> Option<Country> {
        b.iter().all(u8::is_ascii_uppercase).then_some(Country(b))
    }

    pub fn as_bytes(&self) -> [u8; 2] {
        self.0
    }

    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.0).unwrap_or_default()
    }

    /// D127 counts this country by state: the form of its ISO 3166-2
    /// subdivision codes, or `None` outside the nine countries.
    pub fn state_code_lengths(&self) -> Option<(usize, usize)> {
        STATE_COUNTRIES.iter().find(|(c, _, _)| *c == self.0).map(|&(_, lo, hi)| (lo, hi))
    }
}

impl Ce for Country {
    fn encode_to(&self, w: &mut Writer) -> Result<(), CeError> {
        w.fixed(&self.0);
        Ok(())
    }
    fn decode_from(r: &mut Reader<'_>) -> Result<Self, CeError> {
        Country::from_bytes(r.fixed::<2>()?).ok_or(CeError::Invalid("country code"))
    }
}

/// The nine countries where D127 counts by state, as ISO 3166-1 alpha-2,
/// with the form of their ISO 3166-2 subdivision codes: capital letters,
/// from the first length to the second (`US-CA`, `AU-NSW`, `MX-CMX`,
/// `AR-C`). Every code ISO 3166-2 lists for these countries has this form.
pub const STATE_COUNTRIES: [([u8; 2], usize, usize); 9] = [
    (*b"US", 2, 2),
    (*b"CA", 2, 2),
    (*b"AU", 2, 3),
    (*b"BR", 2, 2),
    (*b"IN", 2, 2),
    (*b"MX", 3, 3),
    (*b"RU", 2, 3),
    (*b"CN", 2, 2),
    (*b"AR", 1, 1),
];

/// A state or province (D127): an ISO 3166-2 code such as `US-CA`, in one of
/// the nine countries of [`STATE_COUNTRIES`] and of that country's form. A
/// state anywhere else is refused: D127 counts states only there. The
/// code is checked for its form, not against ISO's list.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct State(String);

impl State {
    /// `None` unless `code` is `CC-S` with `CC` one of the nine countries
    /// and `S` capital letters of the length that country's codes have.
    pub fn new(code: &str) -> Option<State> {
        let b = code.as_bytes();
        if b.len() < 4 || b.len() > STATE_CODE_MAX || b[2] != b'-' {
            return None;
        }
        let (lo, hi) = Country::from_bytes([b[0], b[1]])?.state_code_lengths()?;
        let sub = &b[3..];
        ((lo..=hi).contains(&sub.len()) && sub.iter().all(u8::is_ascii_uppercase)).then(|| State(code.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The country it is in.
    pub fn country(&self) -> Country {
        let b = self.0.as_bytes();
        Country([b[0], b[1]])
    }
}

impl Ce for State {
    fn encode_to(&self, w: &mut Writer) -> Result<(), CeError> {
        w.bytes(self.0.as_bytes(), STATE_CODE_MAX, "state")
    }
    fn decode_from(r: &mut Reader<'_>) -> Result<Self, CeError> {
        let b = r.bytes(STATE_CODE_MAX, "state")?;
        std::str::from_utf8(b).ok().and_then(State::new).ok_or(CeError::Invalid("state code"))
    }
}

/// A large metro area (about 1 million people or more) the operator chose
/// from the validator's list (D127), tagged with the list's version: the
/// identifier means what that version of the list says. The identifier is
/// the country in lower case, a hyphen, then lower-case ASCII letters and
/// digits in words joined by single hyphens, at most [`METRO_ID_MAX`] bytes:
/// `us-chicago`, `ru-saint-petersburg`. A city is never derived from the IP.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MetroArea {
    list_version: u16,
    id: String,
}

impl MetroArea {
    /// `None` unless `list_version` is at least 1 and `id` has the form
    /// above.
    pub fn new(list_version: u16, id: &str) -> Option<MetroArea> {
        let b = id.as_bytes();
        let name = b.get(3..)?;
        let ok = list_version >= 1
            && b.len() <= METRO_ID_MAX
            && b[..2].iter().all(u8::is_ascii_lowercase)
            && b[2] == b'-'
            && !name.is_empty()
            && name.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
            && name.split(|c| *c == b'-').all(|word| !word.is_empty());
        ok.then(|| MetroArea { list_version, id: id.to_string() })
    }

    /// The version of the list `id` comes from.
    pub fn list_version(&self) -> u16 {
        self.list_version
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    /// The country it is in, from its identifier.
    pub fn country(&self) -> Country {
        let b = self.id.as_bytes();
        Country([b[0].to_ascii_uppercase(), b[1].to_ascii_uppercase()])
    }
}

impl Ce for MetroArea {
    fn encode_to(&self, w: &mut Writer) -> Result<(), CeError> {
        w.u16(self.list_version);
        w.bytes(self.id.as_bytes(), METRO_ID_MAX, "metro area")
    }
    fn decode_from(r: &mut Reader<'_>) -> Result<Self, CeError> {
        let v = r.u16()?;
        let b = r.bytes(METRO_ID_MAX, "metro area")?;
        std::str::from_utf8(b).ok().and_then(|id| MetroArea::new(v, id)).ok_or(CeError::Invalid("metro area"))
    }
}

/// `historyRoot` and `historyCount` (P53 §4.6): the root over one leaf for
/// every log of the four log-source contracts from deployment through B_N,
/// in `(block, logIndex)` order, and the number of leaves. New validators
/// match a history bundle against the one most of the weight reports (D130,
/// `reports::agreed_history`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct History {
    pub root: B32,
    pub count: u64,
}

impl Ce for History {
    fn encode_to(&self, w: &mut Writer) -> Result<(), CeError> {
        w.fixed(&self.root);
        w.u64(self.count);
        Ok(())
    }
    fn decode_from(r: &mut Reader<'_>) -> Result<Self, CeError> {
        Ok(History { root: get_b32(r)?, count: r.u64()? })
    }
}

fn history_is_zero(h: &History) -> bool {
    h.root == [0; 32] && h.count == 0
}

/// The signed body of a CycleReport (P53 §7.5), schema version 2
/// ([`CYCLE_REPORT_VERSION`]). `reportDigest` binds `keccak256` of its CE
/// encoding.
///
/// The cycle root and `sourceId` are not carried: they are derived from the
/// header and `sourceText`, so carrying them would allow inconsistent
/// encodings.
///
/// **Location.** Per validator, a report carries at most continent and
/// infrastructure class (P53 §15.3, tier 1), and, each only if its operator
/// opted in: the country (D126), the state in the nine countries of D127,
/// and a metro area from the list (D127). No provider is published per
/// validator: D124 shares providers only as totals, so a report has no
/// field for one. Present location fields must name one country; a state
/// or metro area reveals its country even when the country is not
/// published. No report carries an IP address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CycleReportBody {
    pub status: CycleStatus,
    pub header: Option<CycleHeader>,
    pub source_class: Option<SourceClass>,
    /// Up to 64 printable ASCII bytes: the clients and versions for OWN_NODE,
    /// the data server for VERIFIED (D118).
    pub source_text: String,
    pub software_id: B32,
    /// [`implementations`] bits.
    pub implementations: u8,
    pub dual_run: DualRun,
    /// The history behind the header (P53 §4.6; D130). A SIGNED report
    /// carries it (`reports::validate_cycle_report`).
    pub history: Option<History>,
    pub diagnostics: Option<Diagnostics>,
    pub compute_millis: u32,
    pub continent: Option<Continent>,
    pub infrastructure: Option<Infrastructure>,
    /// Opt-in only (D126).
    pub country: Option<Country>,
    /// Opt-in only, in the nine countries of D127.
    pub state: Option<State>,
    /// Opt-in only, chosen from the list (D127).
    pub metro: Option<MetroArea>,
}

impl CycleReportBody {
    /// `sourceId = keccak256(sourceText)`.
    pub fn source_id(&self) -> B32 {
        keccak256(self.source_text.as_bytes())
    }

    /// The country the present location fields name, if any; an error if
    /// they name two.
    pub fn location_country(&self) -> Result<Option<Country>, CeError> {
        let named =
            [self.country, self.state.as_ref().map(State::country), self.metro.as_ref().map(MetroArea::country)];
        let mut it = named.into_iter().flatten();
        let first = it.next();
        if it.any(|c| Some(c) != first) {
            return Err(CeError::Invalid("location fields name different countries"));
        }
        Ok(first)
    }
}

fn header_is_zero(h: &CycleHeader) -> bool {
    h.cycle_day == 0
        && h.boundary == 0
        && h.tdh_rule_id == [0; 32]
        && h.cutoff_number == 0
        && h.cutoff_hash == [0; 32]
        && h.cutoff_timestamp == 0
        && h.wallet_root == [0; 32]
        && h.wallet_count == 0
        && h.identity_count == 0
        && h.total_tdh == 0
        && h.token_root == [0; 32]
        && h.token_count == 0
}

fn diagnostics_is_zero(d: &Diagnostics) -> bool {
    *d == Diagnostics {
        accounting_root: [0; 32],
        logs_root: [0; 32],
        log_count: 0,
        floors_hash: [0; 32],
        prev_cutoff_number: 0,
    }
}

fn check_source_text(s: &[u8]) -> Result<(), CeError> {
    if s.len() > SOURCE_TEXT_MAX || !s.iter().all(|c| (0x20..=0x7e).contains(c)) {
        return Err(CeError::Invalid("sourceText"));
    }
    Ok(())
}

impl Ce for CycleReportBody {
    fn encode_to(&self, w: &mut Writer) -> Result<(), CeError> {
        match self.status {
            CycleStatus::Signed => {
                w.u8(1);
                w.u8(0);
            }
            CycleStatus::NotSigned(r) => {
                w.u8(2);
                w.u8(r as u8);
            }
        }
        put_optional(w, &self.header, header_is_zero, "header")?;
        put_optional(w, &self.source_class, |_| false, "sourceClass")?;
        check_source_text(self.source_text.as_bytes())?;
        w.bytes(self.source_text.as_bytes(), SOURCE_TEXT_MAX, "sourceText")?;
        w.fixed(&self.software_id);
        if self.implementations & !implementations::ALL != 0 {
            return Err(CeError::BadEnum("implementations"));
        }
        w.u8(self.implementations);
        w.u8(self.dual_run as u8);
        put_optional(w, &self.history, history_is_zero, "history")?;
        put_optional(w, &self.diagnostics, diagnostics_is_zero, "diagnostics")?;
        w.u32(self.compute_millis);
        put_optional(w, &self.continent, |_| false, "continent")?;
        put_optional(w, &self.infrastructure, |_| false, "infrastructure")?;
        self.location_country()?;
        put_optional(w, &self.country, |_| false, "country")?;
        put_optional(w, &self.state, |_| false, "state")?;
        put_optional(w, &self.metro, |_| false, "metro area")?;
        Ok(())
    }

    fn decode_from(r: &mut Reader<'_>) -> Result<Self, CeError> {
        let status = match (r.u8()?, r.u8()?) {
            (1, 0) => CycleStatus::Signed,
            (2, c) => CycleStatus::NotSigned(NotSignedReason::from_code(c).ok_or(CeError::BadEnum("reason"))?),
            _ => return Err(CeError::BadEnum("status")),
        };
        let header = get_optional(r, header_is_zero, "header")?;
        let source_class = get_optional(r, |_: &SourceClass| false, "sourceClass")?;
        let text = r.bytes(SOURCE_TEXT_MAX, "sourceText")?;
        check_source_text(text)?;
        let source_text = String::from_utf8(text.to_vec()).map_err(|_| CeError::Invalid("sourceText"))?;
        let software_id = get_b32(r)?;
        let implementations = r.u8()?;
        if implementations & !implementations::ALL != 0 {
            return Err(CeError::BadEnum("implementations"));
        }
        let dual_run = match r.u8()? {
            0 => DualRun::NotRun,
            1 => DualRun::Agreed,
            2 => DualRun::Mismatch,
            _ => return Err(CeError::BadEnum("dualRun")),
        };
        let body = CycleReportBody {
            status,
            header,
            source_class,
            source_text,
            software_id,
            implementations,
            dual_run,
            history: get_optional(r, history_is_zero, "history")?,
            diagnostics: get_optional(r, diagnostics_is_zero, "diagnostics")?,
            compute_millis: r.u32()?,
            continent: get_optional(r, |_: &Continent| false, "continent")?,
            infrastructure: get_optional(r, |_: &Infrastructure| false, "infrastructure")?,
            country: get_optional(r, |_: &Country| false, "country")?,
            state: get_optional(r, |_: &State| false, "state")?,
            metro: get_optional(r, |_: &MetroArea| false, "metro area")?,
        };
        body.location_country()?;
        Ok(body)
    }
}

/// CompareReport status (P53 §7.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum CompareStatus {
    Compared = 1,
    PendingLive = 2,
    LiveGap = 3,
    Skipped = 4,
}

/// A live file used: its Arweave transaction ID and `keccak256` of its bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct LiveSource {
    pub arweave_id: B32,
    pub file_hash: B32,
}

/// Records compared, matched and differing at one level.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RecordCounts {
    pub compared: u32,
    pub matched: u32,
    pub differing: u32,
}

/// The signed body of a CompareReport (P53 §7.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompareReportBody {
    pub status: CompareStatus,
    /// Ascending by Arweave ID.
    pub live_sources: Vec<LiveSource>,
    pub identities: RecordCounts,
    pub wallets: RecordCounts,
    /// Differences by class A, B, C, D.
    pub by_class: [u32; 4],
    /// Cause codes found, ascending (`family * 256 + n`, P38 §2.7).
    pub causes: Vec<u16>,
    pub diff_root: B32,
    pub diff_count: u32,
    pub ours_with_sinks: u64,
    pub ours_without_sinks: u64,
    pub live_with_sinks: u64,
    pub live_without_sinks: u64,
}

impl CompareReportBody {
    /// P38 §2.7's `causesHash`: `keccak256` of the CE `list<uint16>`.
    pub fn causes_hash(&self) -> B32 {
        let mut w = Writer::new();
        w.u32(self.causes.len() as u32);
        for c in &self.causes {
            w.u16(*c);
        }
        keccak256(&w.into_bytes())
    }
}

impl Ce for CompareReportBody {
    fn encode_to(&self, w: &mut Writer) -> Result<(), CeError> {
        w.u8(self.status as u8);
        strictly_ascending(&self.live_sources, |s| s.arweave_id, "live sources")?;
        w.count(self.live_sources.len(), LIVE_SOURCES_MAX, "live sources")?;
        for s in &self.live_sources {
            w.fixed(&s.arweave_id);
            w.fixed(&s.file_hash);
        }
        for c in [&self.identities, &self.wallets] {
            w.u32(c.compared);
            w.u32(c.matched);
            w.u32(c.differing);
        }
        for n in self.by_class {
            w.u32(n);
        }
        strictly_ascending(&self.causes, |c| *c, "causes")?;
        w.count(self.causes.len(), CAUSES_MAX, "causes")?;
        for c in &self.causes {
            w.u16(*c);
        }
        w.fixed(&self.diff_root);
        w.u32(self.diff_count);
        w.u64(self.ours_with_sinks);
        w.u64(self.ours_without_sinks);
        w.u64(self.live_with_sinks);
        w.u64(self.live_without_sinks);
        Ok(())
    }

    fn decode_from(r: &mut Reader<'_>) -> Result<Self, CeError> {
        let status = match r.u8()? {
            1 => CompareStatus::Compared,
            2 => CompareStatus::PendingLive,
            3 => CompareStatus::LiveGap,
            4 => CompareStatus::Skipped,
            _ => return Err(CeError::BadEnum("compare status")),
        };
        let n = r.count(LIVE_SOURCES_MAX, 64, "live sources")?;
        let mut live_sources = Vec::with_capacity(n);
        for _ in 0..n {
            live_sources.push(LiveSource { arweave_id: get_b32(r)?, file_hash: get_b32(r)? });
        }
        strictly_ascending(&live_sources, |s| s.arweave_id, "live sources")?;
        let mut counts = [RecordCounts::default(); 2];
        for c in counts.iter_mut() {
            *c = RecordCounts { compared: r.u32()?, matched: r.u32()?, differing: r.u32()? };
        }
        let mut by_class = [0u32; 4];
        for n in by_class.iter_mut() {
            *n = r.u32()?;
        }
        let m = r.count(CAUSES_MAX, 2, "causes")?;
        let mut causes = Vec::with_capacity(m);
        for _ in 0..m {
            causes.push(r.u16()?);
        }
        strictly_ascending(&causes, |c| *c, "causes")?;
        Ok(CompareReportBody {
            status,
            live_sources,
            identities: counts[0],
            wallets: counts[1],
            by_class,
            causes,
            diff_root: get_b32(r)?,
            diff_count: r.u32()?,
            ours_with_sinks: r.u64()?,
            ours_without_sinks: r.u64()?,
            live_with_sinks: r.u64()?,
            live_without_sinks: r.u64()?,
        })
    }
}

/// A report: `uint32 cycleDay, bytes32 keyId, body, bytes96 signature`,
/// signed over `reportDigest` (P53 §7.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report<B> {
    pub cycle_day: u32,
    pub key_id: B32,
    pub body: B,
    pub signature: Signature,
}

pub type CycleReport = Report<CycleReportBody>;
pub type CompareReport = Report<CompareReportBody>;

/// The body types and their report kinds.
pub trait ReportBody: Ce + Clone {
    const KIND: ReportKind;
}

impl ReportBody for CycleReportBody {
    const KIND: ReportKind = ReportKind::Cycle;
}

impl ReportBody for CompareReportBody {
    const KIND: ReportKind = ReportKind::Compare;
}

impl<B: ReportBody> Report<B> {
    /// `keccak256(CE body)`.
    pub fn body_hash(&self) -> Result<B32, CeError> {
        Ok(keccak256(&self.body.ce_bytes()?))
    }

    /// `reportDigest` (P53 §7.5).
    pub fn digest(&self, network_id: &B32) -> Result<B32, CeError> {
        Ok(report_digest(network_id, self.cycle_day, &self.key_id, B::KIND, &self.body_hash()?))
    }

    /// Sign a report with a validator key (over `reportDigest` for the
    /// key's own keyId).
    pub fn sign(cycle_day: u32, body: B, sk: &SecretKey, network_id: &B32) -> Result<Self, CeError> {
        let key_id = sk.public_key().key_id();
        let body_hash = keccak256(&body.ce_bytes()?);
        Ok(Report { cycle_day, key_id, body, signature: sk.sign_report(network_id, cycle_day, B::KIND, &body_hash) })
    }

    /// The signature verifies with `pk`, whose keyId this report names.
    pub fn verify(&self, pk: &PublicKey, network_id: &B32) -> bool {
        pk.key_id() == self.key_id && self.digest(network_id).is_ok_and(|d| pk.verify(&d, &self.signature))
    }
}

impl<B: ReportBody> Ce for Report<B> {
    fn encode_to(&self, w: &mut Writer) -> Result<(), CeError> {
        w.u32(self.cycle_day);
        w.fixed(&self.key_id);
        self.body.encode_to(w)?;
        put_sig(w, &self.signature);
        Ok(())
    }

    fn decode_from(r: &mut Reader<'_>) -> Result<Self, CeError> {
        Ok(Report { cycle_day: r.u32()?, key_id: get_b32(r)?, body: B::decode_from(r)?, signature: get_sig(r)? })
    }
}

impl TopLevel for CycleReport {
    const SCHEMA_ID: u16 = CYCLE_REPORT;
    const MAX_SIZE: usize = CYCLE_REPORT_MAX;
    const VERSION: u16 = CYCLE_REPORT_VERSION;
}

impl TopLevel for CompareReport {
    const SCHEMA_ID: u16 = COMPARE_REPORT;
    const MAX_SIZE: usize = COMPARE_REPORT_MAX;
}

// ----------------------------------------------------------- Evidence ----

/// Two votes by one key for one cycle with different digests (P53 §7.6).
///
/// No signature covers a vote's `grantHash`, so a relayer can change it.
/// Nothing about evidence therefore depends on it:
/// - the two votes are in ascending `(cycleRoot, sourceClass)` order (P53
///   §7.6). That is also their byte order: a vote's encoding starts with
///   `cycleDay`, `cycleRoot` and `sourceClass`, the day is shared and the
///   pair differs, so `grantHash`, which comes later, never decides it;
/// - evidence is identified, deduplicated and ordered by [`EvidenceId`]:
///   `(keyId, cycleDay, the two voteDigests ascending)`, never by its
///   encoded bytes. A node keeps and forwards one piece per `(keyId,
///   cycleDay)`, the first valid one (P53 §13.1,
///   `exclusion::EvidencePool`);
/// - the key is looked up by `keyId`
///   (`exclusion::verify_evidence_with_grants`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Evidence {
    pub a: Vote,
    pub b: Vote,
}

/// The identity of a piece of evidence (P53 §7.6): `(keyId, cycleDay, the
/// two voteDigests in ascending order)`. Its `Ord` is the order evidence is
/// kept and served in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EvidenceId {
    pub key_id: B32,
    pub cycle_day: u32,
    /// The two `voteDigest`s, ascending.
    pub digests: [B32; 2],
}

impl Evidence {
    /// Put two conflicting votes in ascending `(cycleRoot, sourceClass)`
    /// order. `None` if they are not a double vote: another key or cycle,
    /// or the same message.
    pub fn new(x: Vote, y: Vote) -> Option<Self> {
        if x.key_id != y.key_id || x.cycle_day != y.cycle_day || x.same_message(&y) {
            return None;
        }
        let signed = |v: &Vote| (v.cycle_root, v.source_class);
        Some(if signed(&x) < signed(&y) { Evidence { a: x, b: y } } else { Evidence { a: y, b: x } })
    }

    pub fn key_id(&self) -> B32 {
        self.a.key_id
    }

    pub fn cycle_day(&self) -> u32 {
        self.a.cycle_day
    }

    /// This evidence's identity under `network_id`.
    pub fn id(&self, network_id: &B32) -> EvidenceId {
        let (x, y) = (self.a.digest(network_id), self.b.digest(network_id));
        EvidenceId { key_id: self.key_id(), cycle_day: self.cycle_day(), digests: if x < y { [x, y] } else { [y, x] } }
    }
}

impl Ce for Evidence {
    fn encode_to(&self, w: &mut Writer) -> Result<(), CeError> {
        let ok = Evidence::new(self.a.clone(), self.b.clone()).is_some_and(|e| e == *self);
        if !ok {
            return Err(CeError::Invalid("evidence"));
        }
        self.a.encode_to(w)?;
        self.b.encode_to(w)
    }

    fn decode_from(r: &mut Reader<'_>) -> Result<Self, CeError> {
        let a = Vote::decode_from(r)?;
        let b = Vote::decode_from(r)?;
        let e = Evidence::new(a.clone(), b.clone()).ok_or(CeError::Invalid("evidence"))?;
        if e.a != a {
            return Err(CeError::Unsorted("evidence votes"));
        }
        Ok(e)
    }
}

impl TopLevel for Evidence {
    const SCHEMA_ID: u16 = EVIDENCE;
    const MAX_SIZE: usize = EVIDENCE_MAX;
}

// ------------------------------------------------------------- Roster ----

/// One roster entry (P53 §7.6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RosterEntry {
    pub key_id: B32,
    pub pubkey: PublicKey,
    pub cid: B32,
    /// The key's slice, positive.
    pub weight: u64,
    pub grant_hash: B32,
}

impl RosterEntry {
    /// `rosterLeaf` (P53 §6.5).
    pub fn leaf(&self) -> B32 {
        crate::roster::roster_leaf(&self.key_id, self.weight, &self.cid, &self.grant_hash)
    }
}

/// The Roster object (P53 §7.6), served by its `rosterRoot`.
///
/// **Untrusted when it comes from a peer.** Decoding checks its form and
/// that each keyId is its key's, not that anyone can sign with the keys: a
/// forged entry can hold a rogue key. Certificates are checked against a
/// peer's Roster only with `certificate::verify_with_peer_roster`, which
/// requires a possession proof for every key it aggregates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Roster {
    pub cycle_day: u32,
    pub weight_basis: B32,
    /// Strictly ascending keyId.
    pub entries: Vec<RosterEntry>,
}

impl Roster {
    /// `(rosterRoot, W)` (P53 §6.5). Fails only for a roster no decoder
    /// accepts (a zero weight or a total above `uint64`).
    pub fn root(&self) -> Result<(B32, u64), String> {
        crate::roster::roster_root(&self.entries)
    }

    /// The index of a key: its position (P53 §6.5).
    pub fn index_of(&self, key_id: &B32) -> Option<usize> {
        self.entries.binary_search_by(|e| e.key_id.cmp(key_id)).ok()
    }

    fn check(&self) -> Result<(), CeError> {
        check_roster_form(self.entries.iter().map(|e| (&e.key_id, e.pubkey.as_bytes(), e.weight)))
    }
}

/// A Roster's form, from each entry's keyId, public key bytes and weight:
/// keyIds strictly ascending, each its key's, weights positive and adding
/// up within `uint64`. Nothing here decodes a point.
fn check_roster_form<'a>(entries: impl Iterator<Item = (&'a B32, &'a [u8; 48], u64)> + Clone) -> Result<(), CeError> {
    let ids = entries.clone().map(|(kid, _, _)| kid);
    if ids.clone().zip(ids.skip(1)).any(|(a, b)| a >= b) {
        return Err(CeError::Unsorted("roster entries"));
    }
    for (kid, pk, weight) in entries.clone() {
        if weight == 0 {
            return Err(CeError::Invalid("roster weight zero"));
        }
        if *kid != key_id(pk) {
            return Err(CeError::Invalid("roster keyId is not the key's"));
        }
    }
    if entries.map(|(_, _, w)| w).try_fold(0u64, |s, w| s.checked_add(w)).is_none() {
        return Err(CeError::Invalid("roster weight overflows uint64"));
    }
    Ok(())
}

impl Ce for Roster {
    fn encode_to(&self, w: &mut Writer) -> Result<(), CeError> {
        self.check()?;
        w.u32(self.cycle_day);
        w.fixed(&self.weight_basis);
        w.count(self.entries.len(), ROSTER_ENTRIES_MAX, "roster entries")?;
        for e in &self.entries {
            w.fixed(&e.key_id);
            put_pubkey(w, &e.pubkey);
            w.fixed(&e.cid);
            w.u64(e.weight);
            w.fixed(&e.grant_hash);
        }
        Ok(())
    }

    /// Two passes: the form of every entry is checked on its bytes first
    /// ([`check_roster_form`]), and only then is each public key decoded,
    /// so a hostile Roster whose form is wrong anywhere costs no point
    /// decoding (a full one has 13,796 points, over a second of subgroup
    /// checks: the security review's decode-cost proof of concept).
    fn decode_from(r: &mut Reader<'_>) -> Result<Self, CeError> {
        let cycle_day = r.u32()?;
        let weight_basis = get_b32(r)?;
        let n = r.count(ROSTER_ENTRIES_MAX, ROSTER_ENTRY_LEN, "roster entries")?;
        let mut raw: Vec<(B32, [u8; 48], B32, u64, B32)> = Vec::with_capacity(n);
        for _ in 0..n {
            raw.push((get_b32(r)?, r.fixed::<48>()?, get_b32(r)?, r.u64()?, get_b32(r)?));
        }
        check_roster_form(raw.iter().map(|(kid, pk, _, weight, _)| (kid, pk, *weight)))?;
        let mut entries = Vec::with_capacity(n);
        for (key_id, pk, cid, weight, grant_hash) in raw {
            let pubkey = PublicKey::from_bytes(&pk).map_err(|_| CeError::Invalid("BLS public key"))?;
            entries.push(RosterEntry { key_id, pubkey, cid, weight, grant_hash });
        }
        Ok(Roster { cycle_day, weight_basis, entries })
    }
}

impl TopLevel for Roster {
    const SCHEMA_ID: u16 = ROSTER;
    const MAX_SIZE: usize = ROSTER_MAX;
}

// ------------------------------------------------------------- TProof ----

/// The tag in word 0 of every statement: `TAG("6529.TStatement.v1")`.
pub const TSTATEMENT_TAG: &str = "6529.TStatement.v1";

/// The two words in which the two programs' outputs may differ: each
/// prover walks to an anchor of its own choosing (P53 §4.6, P52 TP1).
const ANCHOR_NUMBER_WORD: usize = 10;
const ANCHOR_HASH_WORD: usize = 11;

/// The program that made a proof (P53 §4.6): `uint8`, 1 for program A, 2
/// for program B; any other value is invalid. The two are written apart
/// (P52 §3.7) and run on different proof systems.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum Program {
    A = 1,
    B = 2,
}

impl Program {
    pub const BOTH: [Program; 2] = [Program::A, Program::B];

    pub fn from_code(c: u8) -> Option<Program> {
        match c {
            1 => Some(Program::A),
            2 => Some(Program::B),
            _ => None,
        }
    }

    pub fn code(self) -> u8 {
        self as u8
    }
}

fn get_program(r: &mut Reader<'_>) -> Result<Program, CeError> {
    Program::from_code(r.u8()?).ok_or(CeError::BadEnum("program"))
}

/// `TStatementV1` (P53 §4.6): the public output each T proof commits, 25
/// ABI words (800 bytes), word 0 the tag. Decoding is as strict as the
/// proven-root contract's (`contracts/src/TStatementV1.sol`): exactly 800
/// bytes, the v1 tag, and every unsigned field within its width.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TStatement {
    pub network_id: B32,
    pub cycle_day: u32,
    pub tdh_rule_id: B32,
    /// B_(N-1).
    pub prev_cut_number: u64,
    pub prev_cut_hash: B32,
    /// B_N.
    pub cut_number: u64,
    pub cut_hash: B32,
    pub cut_timestamp: u64,
    /// hash(B_N + 1).
    pub next_hash: B32,
    /// This proof's own anchor (P52 TP2-TP3).
    pub anchor_number: u64,
    pub anchor_hash: B32,
    pub prev_history_root: B32,
    pub prev_history_count: u64,
    pub history_root: B32,
    pub history_count: u64,
    pub floors_hash: B32,
    pub wallet_root: B32,
    pub wallet_count: u32,
    pub identity_count: u32,
    pub total_tdh: u64,
    pub token_root: B32,
    pub token_count: u32,
    pub accounting_root: B32,
    pub cycle_root: B32,
}

fn word_of(v: u64) -> B32 {
    let mut w = [0u8; 32];
    w[24..].copy_from_slice(&v.to_be_bytes());
    w
}

impl TStatement {
    /// The 800-byte encoding, `abi.encode(TAG, fields...)`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let words: [B32; 25] = [
            keccak256(TSTATEMENT_TAG.as_bytes()),
            self.network_id,
            word_of(self.cycle_day as u64),
            self.tdh_rule_id,
            word_of(self.prev_cut_number),
            self.prev_cut_hash,
            word_of(self.cut_number),
            self.cut_hash,
            word_of(self.cut_timestamp),
            self.next_hash,
            word_of(self.anchor_number),
            self.anchor_hash,
            self.prev_history_root,
            word_of(self.prev_history_count),
            self.history_root,
            word_of(self.history_count),
            self.floors_hash,
            self.wallet_root,
            word_of(self.wallet_count as u64),
            word_of(self.identity_count as u64),
            word_of(self.total_tdh),
            self.token_root,
            word_of(self.token_count as u64),
            self.accounting_root,
            self.cycle_root,
        ];
        words.concat()
    }

    /// Decode exactly 800 bytes; anything else is refused, nothing is
    /// truncated.
    pub fn from_bytes(b: &[u8]) -> Result<Self, CeError> {
        if b.len() != TSTATEMENT_LEN {
            return Err(CeError::Invalid("statement length"));
        }
        let word = |i: usize| -> B32 { b[32 * i..32 * (i + 1)].try_into().expect("32 bytes") };
        let uint = |i: usize, bits: u32| -> Result<u64, CeError> {
            let w = word(i);
            let high = 32 - (bits as usize) / 8;
            if w[..high].iter().any(|x| *x != 0) {
                return Err(CeError::Invalid("statement field wider than its type"));
            }
            Ok(u64::from_be_bytes(w[24..].try_into().expect("8 bytes")))
        };
        if word(0) != keccak256(TSTATEMENT_TAG.as_bytes()) {
            return Err(CeError::Invalid("statement tag"));
        }
        Ok(TStatement {
            network_id: word(1),
            cycle_day: uint(2, 32)? as u32,
            tdh_rule_id: word(3),
            prev_cut_number: uint(4, 64)?,
            prev_cut_hash: word(5),
            cut_number: uint(6, 64)?,
            cut_hash: word(7),
            cut_timestamp: uint(8, 64)?,
            next_hash: word(9),
            anchor_number: uint(ANCHOR_NUMBER_WORD, 64)?,
            anchor_hash: word(ANCHOR_HASH_WORD),
            prev_history_root: word(12),
            prev_history_count: uint(13, 64)?,
            history_root: word(14),
            history_count: uint(15, 64)?,
            floors_hash: word(16),
            wallet_root: word(17),
            wallet_count: uint(18, 32)? as u32,
            identity_count: uint(19, 32)? as u32,
            total_tdh: uint(20, 64)?,
            token_root: word(21),
            token_count: uint(22, 32)? as u32,
            accounting_root: word(23),
            cycle_root: word(24),
        })
    }

    /// The cycle header the statement's fields name (P53 §4.2).
    pub fn header(&self) -> CycleHeader {
        CycleHeader {
            cycle_day: self.cycle_day,
            boundary: boundary(self.cycle_day),
            tdh_rule_id: self.tdh_rule_id,
            cutoff_number: self.cut_number,
            cutoff_hash: self.cut_hash,
            cutoff_timestamp: self.cut_timestamp,
            wallet_root: self.wallet_root,
            wallet_count: self.wallet_count,
            identity_count: self.identity_count,
            total_tdh: self.total_tdh,
            token_root: self.token_root,
            token_count: self.token_count,
        }
    }

    /// `keccak256` of the 800 bytes with the anchor's two words zero: the
    /// same for every proof of one output, whoever proved it, as the
    /// contract's `hashWithoutAnchor`.
    pub fn anchorless_hash(&self) -> B32 {
        let mut b = self.to_bytes();
        b[32 * ANCHOR_NUMBER_WORD..32 * (ANCHOR_HASH_WORD + 1)].fill(0);
        keccak256(&b)
    }

    /// The two outputs are equal byte for byte except the anchor (P53
    /// §4.6).
    pub fn same_output(&self, other: &TStatement) -> bool {
        self.anchorless_hash() == other.anchorless_hash()
    }
}

/// A T proof as it travels (P53 §4.6): on the `proofs` topic and in
/// `/6529/validator/1/sync/proofs` answers. It carries no signature: the
/// proof is its own authority, and anyone may relay it.
/// [`crate::proofs::check`] is what makes one valid.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TProof {
    pub cycle_day: u32,
    pub program: Program,
    /// The program's verifying key, as published with its release.
    pub program_vkey: B32,
    /// `TStatementV1`, carried as `bytes` of exactly 800.
    pub statement: TStatement,
    /// The wrapper proof, as the program's verifier takes it; never empty.
    pub proof: Vec<u8>,
}

impl TProof {
    fn check_structure(&self) -> Result<(), CeError> {
        if self.cycle_day != self.statement.cycle_day {
            return Err(CeError::Invalid("TProof cycleDay differs from its statement"));
        }
        if self.proof.is_empty() {
            return Err(CeError::Invalid("empty proof"));
        }
        Ok(())
    }
}

impl Ce for TProof {
    fn encode_to(&self, w: &mut Writer) -> Result<(), CeError> {
        self.check_structure()?;
        w.u32(self.cycle_day);
        w.u8(self.program.code());
        w.fixed(&self.program_vkey);
        w.bytes(&self.statement.to_bytes(), TSTATEMENT_LEN, "statement")?;
        w.bytes(&self.proof, TPROOF_PROOF_MAX, "proof")
    }

    fn decode_from(r: &mut Reader<'_>) -> Result<Self, CeError> {
        let p = TProof {
            cycle_day: r.u32()?,
            program: get_program(r)?,
            program_vkey: get_b32(r)?,
            statement: TStatement::from_bytes(r.bytes(TSTATEMENT_LEN, "statement")?)?,
            proof: r.bytes(TPROOF_PROOF_MAX, "proof")?.to_vec(),
        };
        p.check_structure()?;
        Ok(p)
    }
}

impl TopLevel for TProof {
    const SCHEMA_ID: u16 = TPROOF;
    const MAX_SIZE: usize = TPROOF_MAX;
}

// ----------------------------------------------------------- dispatch ----

/// Any v1 object, by its schema ID.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    Vote(Vote),
    Grant(Grant),
    /// A Grant of schemaVersion 2, which a contract wallet's delegate signs.
    DelegateGrant(DelegateGrant),
    Certificate(Certificate),
    CycleReport(CycleReport),
    CompareReport(CompareReport),
    Evidence(Evidence),
    Roster(Roster),
    TProof(TProof),
}

impl Message {
    /// Decode by the leading schema ID; unknown schemas are rejected. A
    /// Grant is read by its schema version: 2 is a delegate's, and every
    /// other is read as 1, which refuses it unless it is 1.
    pub fn decode(bytes: &[u8]) -> Result<Self, CeError> {
        if bytes.len() < 2 {
            return Err(CeError::Truncated);
        }
        let id = u16::from_be_bytes([bytes[0], bytes[1]]);
        let by_delegate = bytes.len() >= 4 && u16::from_be_bytes([bytes[2], bytes[3]]) == GRANT_BY_DELEGATE_VERSION;
        Ok(match id {
            VOTE => Message::Vote(Vote::decode(bytes)?),
            GRANT if by_delegate => Message::DelegateGrant(DelegateGrant::decode(bytes)?),
            GRANT => Message::Grant(Grant::decode(bytes)?),
            CERTIFICATE => Message::Certificate(Certificate::decode(bytes)?),
            CYCLE_REPORT => Message::CycleReport(CycleReport::decode(bytes)?),
            COMPARE_REPORT => Message::CompareReport(CompareReport::decode(bytes)?),
            EVIDENCE => Message::Evidence(Evidence::decode(bytes)?),
            ROSTER => Message::Roster(Roster::decode(bytes)?),
            TPROOF => Message::TProof(TProof::decode(bytes)?),
            other => return Err(CeError::UnknownSchema(other)),
        })
    }

    pub fn encode(&self) -> Result<Vec<u8>, CeError> {
        match self {
            Message::Vote(m) => m.encode(),
            Message::Grant(m) => m.encode(),
            Message::DelegateGrant(m) => m.encode(),
            Message::Certificate(m) => m.encode(),
            Message::CycleReport(m) => m.encode(),
            Message::CompareReport(m) => m.encode(),
            Message::Evidence(m) => m.encode(),
            Message::Roster(m) => m.encode(),
            Message::TProof(m) => m.encode(),
        }
    }
}

// --------------------------------------------------------------- peek ----

/// What a receiver can read from an object's first bytes without decoding
/// it: who speaks and for which cycle. The §8.4 spam rule ("TDH is the cost
/// of speaking") can run on it before the full decode, which checks BLS
/// points and so costs a subgroup check per key and signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Peek {
    /// A vote: its cycle and key.
    Vote {
        cycle_day: u32,
        key_id: B32,
    },
    /// A grant, of either schema version: the account it is for and its
    /// `authVersion`.
    Grant {
        account: Address,
        auth_version: u64,
    },
    Certificate {
        cycle_day: u32,
    },
    /// A CycleReport or CompareReport: its cycle and key.
    Report {
        kind: ReportKind,
        cycle_day: u32,
        key_id: B32,
    },
    /// Evidence: the cycle and the key accused.
    Evidence {
        cycle_day: u32,
        key_id: B32,
    },
    Roster {
        cycle_day: u32,
    },
    /// A T proof: its cycle and program. It has no speaker: the proof is its
    /// own authority (P53 §4.6), so the §8.2 limits count proofs per peer.
    TProof {
        cycle_day: u32,
        program: Program,
    },
}

/// Read [`Peek`] from a top-level encoding: the schema ID and version must
/// be known and the length within the schema's bound, and the fields read
/// must be present. Nothing is allocated and no point is decoded, so a
/// `Peek` is not a validity check: the full decode still follows.
pub fn peek(bytes: &[u8]) -> Result<Peek, CeError> {
    let mut r = Reader::new(bytes);
    let id = r.u16()?;
    let max = match id {
        VOTE => VOTE_MAX,
        GRANT => GRANT_MAX,
        CERTIFICATE => CERTIFICATE_MAX,
        CYCLE_REPORT => CYCLE_REPORT_MAX,
        COMPARE_REPORT => COMPARE_REPORT_MAX,
        EVIDENCE => EVIDENCE_MAX,
        ROSTER => ROSTER_MAX,
        TPROOF => TPROOF_MAX,
        other => return Err(CeError::UnknownSchema(other)),
    };
    if bytes.len() > max {
        return Err(CeError::TooLarge { max, got: bytes.len() });
    }
    let v = r.u16()?;
    if !crate::schema::knows(id, v) {
        return Err(CeError::UnknownVersion(v));
    }
    Ok(match id {
        VOTE | EVIDENCE => {
            let cycle_day = r.u32()?;
            let _root = r.fixed::<32>()?;
            get_class(&mut r)?;
            let key_id = get_b32(&mut r)?;
            if id == VOTE {
                Peek::Vote { cycle_day, key_id }
            } else {
                Peek::Evidence { cycle_day, key_id }
            }
        }
        GRANT => Peek::Grant { account: Address(r.fixed::<20>()?), auth_version: r.u64()? },
        CERTIFICATE => Peek::Certificate { cycle_day: r.u32()? },
        CYCLE_REPORT | COMPARE_REPORT => Peek::Report {
            kind: if id == CYCLE_REPORT { ReportKind::Cycle } else { ReportKind::Compare },
            cycle_day: r.u32()?,
            key_id: get_b32(&mut r)?,
        },
        TPROOF => Peek::TProof { cycle_day: r.u32()?, program: get_program(&mut r)? },
        _ => Peek::Roster { cycle_day: r.u32()? },
    })
}
