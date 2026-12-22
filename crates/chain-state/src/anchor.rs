//! The anchor state and the genesis files (CHAIN-SPEC §4.7).
//!
//! ```text
//! genesisFilesRoot = ROOT("6529.ChainGenesisFiles.v1",
//!                         [H("6529.ChainGenesisFile.v1", bytes32 keccak256(name),
//!                            bytes32 keccak256(file)) for each file, ascending by name])
//! Reservations v1  = uint16 0x4113 || uint16 1 || list<ReservationEntry>, at most 1,000,000
//! ReservationEntry = (bytes16 legacyId, string handle (<= 15), list<address> wallets (<= 3),
//!                     bytes32 cid)
//! ```
//!
//! The anchor's app tree holds `Asset[$fake6529]`, its ASSET number, each
//! fee resource's floor in `FeeMarket`, and for each reservation a
//! `LegacyId` with the reservation and, for a non-empty handle, a RESERVED
//! `Handle`. Its registration tree holds the RANDAO records and, from
//! section 8, the roster's. No principal exists and no TDH is applied, so
//! Meta is absent.

use chain_tx::hash::{keccak256, list_root, Abi, B32, ZERO32};
use chain_tx::ids::asset_fake6529;
use chain_tx::schema::{Reader, Value};
use chain_tx::text::is_handle;

use crate::keys;
use crate::records::{write, AccessError};
use crate::state::StateWrite;

/// The Reservations file's schema header.
pub const RESERVATIONS_SCHEMA: u16 = 0x4113;
pub const MAX_RESERVATIONS: u32 = 1_000_000;

/// `LegacyId` kind 1, a 6529.io profile.
pub const LEGACY_PROFILE: u8 = 1;
/// The ASSET number kind (CHAIN-SPEC §1.6).
pub const NUMBER_ASSET: u8 = 2;
/// Handle status RESERVED; Asset kind NATIVE.
pub const HANDLE_RESERVED: u8 = 2;
pub const ASSET_NATIVE: u8 = 1;

/// One reservation of the activation snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reservation {
    pub legacy_id: [u8; 16],
    /// A valid handle, or empty.
    pub handle: String,
    /// Ascending, distinct, non-zero; at most 3.
    pub wallets: Vec<[u8; 20]>,
    pub cid: B32,
}

/// Why a reservations file is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AnchorError {
    /// Not a Reservations v1 file, or bytes that don't decode exactly.
    Encoding,
    /// Entries not strictly ascending by legacyId.
    Order,
    /// A handle that is neither valid nor empty, or one used twice.
    Handle,
    /// Wallets not ascending and distinct, or a zero wallet.
    Wallets,
    /// Two genesis files of one name.
    FileName,
}

impl core::fmt::Display for AnchorError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            AnchorError::Encoding => "not a Reservations v1 file",
            AnchorError::Order => "reservations not ascending by legacyId",
            AnchorError::Handle => "a reservation handle invalid or used twice",
            AnchorError::Wallets => "reservation wallets not ascending, distinct and non-zero",
            AnchorError::FileName => "two genesis files of one name",
        })
    }
}

impl std::error::Error for AnchorError {}

/// Decodes and checks a reservations file. The release tooling refuses a
/// file that breaks a rule, and no release is cut with one; a node checks
/// again.
pub fn decode_reservations(bytes: &[u8]) -> Result<Vec<Reservation>, AnchorError> {
    let e = |_| AnchorError::Encoding;
    let mut r = Reader::new(bytes);
    if r.u16().map_err(e)? != RESERVATIONS_SCHEMA || r.u16().map_err(e)? != 1 {
        return Err(AnchorError::Encoding);
    }
    let n = r.len_prefix(MAX_RESERVATIONS).map_err(e)?;
    let mut out: Vec<Reservation> = Vec::with_capacity(n.min(1 << 16));
    let mut handles = std::collections::BTreeSet::new();
    for _ in 0..n {
        let legacy_id: [u8; 16] = r.take(16).map_err(e)?.try_into().expect("16 bytes");
        let len = r.len_prefix(15).map_err(e)?;
        let handle = String::from_utf8(r.take(len).map_err(e)?.to_vec()).map_err(|_| AnchorError::Encoding)?;
        let w = r.len_prefix(3).map_err(e)?;
        let mut wallets = Vec::with_capacity(w);
        for _ in 0..w {
            wallets.push(<[u8; 20]>::try_from(r.take(20).map_err(e)?).expect("20 bytes"));
        }
        let cid = r.b32().map_err(e)?;
        if out.last().is_some_and(|p| p.legacy_id >= legacy_id) {
            return Err(AnchorError::Order);
        }
        if !handle.is_empty() && (!is_handle(&handle) || !handles.insert(handle.clone())) {
            return Err(AnchorError::Handle);
        }
        if wallets.windows(2).any(|p| p[0] >= p[1]) || wallets.contains(&[0; 20]) {
            return Err(AnchorError::Wallets);
        }
        out.push(Reservation { legacy_id, handle, wallets, cid });
    }
    r.finish().map_err(e)?;
    Ok(out)
}

/// `genesisFilesRoot` over `(name, file)`, in any order: the files are
/// taken ascending by name, and each name once.
pub fn genesis_files_root(files: &[(&str, &[u8])]) -> Result<B32, AnchorError> {
    let mut files = files.to_vec();
    files.sort_by(|a, b| a.0.cmp(b.0));
    if files.windows(2).any(|w| w[0].0 == w[1].0) {
        return Err(AnchorError::FileName);
    }
    let leaves: Vec<B32> = files
        .iter()
        .map(|(name, file)| {
            Abi::tagged("6529.ChainGenesisFile.v1")
                .bytes32(&keccak256(name.as_bytes()))
                .bytes32(&keccak256(file))
                .hash()
        })
        .collect();
    Ok(list_root("6529.ChainGenesisFiles.v1", &leaves))
}

/// What the anchor takes from entry 0 of the schedule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnchorParams {
    /// T0, entry 0's `activationTimeMs`.
    pub t0: u64,
    /// `handleAdoptionWindowMs` (0x060B).
    pub handle_adoption_window_ms: u64,
    /// Each fee resource's id and `minBaseFee`.
    pub fee_floors: Vec<(u8, u128)>,
    /// The wallets the first roster's authorizations name (section 8):
    /// each gets its Receivable record, as a later authorization proves
    /// its wallets (1.10, 4.7), so a credit to a genesis validator's
    /// address account never pends (7.5).
    pub roster_wallets: Vec<[u8; 20]>,
}

/// Writes the anchor's app records and the RANDAO records: the asset and
/// its number, each fee resource's FeeMarket at its floor, each
/// reservation's LegacyId and Handle, and each roster wallet's Receivable.
pub fn write_anchor<S: StateWrite + ?Sized>(
    s: &mut S,
    params: &AnchorParams,
    reservations: &[Reservation],
    mix: &B32,
) -> Result<(), AccessError> {
    let fake = asset_fake6529();
    let b = |x: &[u8]| Value::Bytes(x.to_vec());
    let n = |x: u128| Value::Uint(x);
    write(
        s,
        &keys::asset(&fake),
        vec![
            n(ASSET_NATIVE.into()),
            n(18),
            n(21_000_000_000_000_000_000_000_000_000),
            n(0),
            n(0),
            b(&ZERO32),
            Value::Str("$fake6529".into()),
        ],
    )?;
    write(s, &keys::number_counter(NUMBER_ASSET, &ZERO32), vec![n(2)])?;
    write(s, &keys::number_to_id(NUMBER_ASSET, &ZERO32, 1), vec![b(&fake), n(0)])?;
    write(s, &keys::id_to_number(NUMBER_ASSET, &ZERO32, &fake), vec![n(1), n(0)])?;
    for (id, floor) in &params.fee_floors {
        write(s, &keys::fee_market(*id), vec![n(*floor)])?;
    }
    let until = params
        .t0
        .checked_add(params.handle_adoption_window_ms)
        .ok_or(AccessError::Invariant("T0 plus the adoption window past 2^64"))?;
    for r in reservations {
        // decode_reservations refuses such a handle; a Reservation built by
        // hand could still carry one, which has no Handle key.
        if !r.handle.is_empty() && !is_handle(&r.handle) {
            return Err(AccessError::Invariant("a reserved handle that is not a handle"));
        }
        let reservation = Value::Struct(vec![
            Value::Str(r.handle.clone()),
            Value::List(r.wallets.iter().map(|w| b(w)).collect()),
            b(&r.cid),
            n(until.into()),
        ]);
        write(s, &keys::legacy_id(LEGACY_PROFILE, &r.legacy_id), vec![b(&ZERO32), reservation])?;
        if !r.handle.is_empty() {
            write(
                s,
                &keys::handle(&r.handle),
                vec![b(&ZERO32), n(HANDLE_RESERVED.into()), n(params.t0.into()), n(until.into())],
            )?;
        }
    }
    for w in &params.roster_wallets {
        if *w == [0; 20] {
            return Err(AccessError::Invariant("a roster wallet of address zero"));
        }
        // Only where absent, as every Receivable writer does: a champion's
        // wallet's record (rule version 17) carries its flags at
        // schemaVersion 2, which a version 1 write would drop. The anchor
        // writes into the genesis state, where none is present.
        let k = keys::receivable(w);
        if !crate::records::exists(&*s, &k)? {
            write(s, &k, vec![])?;
        }
    }
    crate::randao::anchor(s, mix)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::State;

    #[test]
    fn a_handle_over_15_bytes_is_an_error_not_a_panic() {
        let params =
            AnchorParams { t0: 1_000, handle_adoption_window_ms: 10, fee_floors: vec![], roster_wallets: vec![] };
        let r = |handle: &str| Reservation {
            legacy_id: [1; 16],
            handle: handle.into(),
            wallets: vec![[2; 20]],
            cid: [3; 32],
        };
        let mut s = State::new();
        assert_eq!(
            write_anchor(&mut s, &params, &[r("abcdefghijklmnop")], &[4; 32]),
            Err(AccessError::Invariant("a reserved handle that is not a handle"))
        );
        let mut s = State::new();
        write_anchor(&mut s, &params, &[r("abcdefghijklmno")], &[4; 32]).unwrap();
        write_anchor(&mut State::new(), &params, &[r("")], &[4; 32]).unwrap();
    }

    #[test]
    fn each_roster_wallet_is_proven() {
        use crate::state::StateView;
        let params = AnchorParams {
            t0: 1_000,
            handle_adoption_window_ms: 10,
            fee_floors: vec![],
            roster_wallets: vec![[5; 20]],
        };
        let mut s = State::new();
        write_anchor(&mut s, &params, &[], &[4; 32]).unwrap();
        assert_eq!(s.get(&keys::receivable(&[5; 20])).unwrap(), Some(vec![0x09, 0x04, 0, 1]));
        let zero = AnchorParams { roster_wallets: vec![[0; 20]], ..params };
        assert_eq!(
            write_anchor(&mut State::new(), &zero, &[], &[4; 32]),
            Err(AccessError::Invariant("a roster wallet of address zero"))
        );
    }
}
