//! The anchor's state from the genesis files (CHAIN-SPEC 2.7, 4.7): the
//! state every node builds, nobody proposes, and the chain's first block
//! (slot 0, height 0) commits.
//!
//! The genesis files are `roster` (8.1's RosterFile, the first roster's
//! authorizations), `schedule` (a ScheduleFile holding entry 0 alone) and,
//! for a first rule version with identities, `reservations` (the genesis
//! snapshot's handle reservations); rule version 1's genesis has the first
//! two alone. `genesisFilesRoot` binds the files, and the anchor's RANDAO
//! mix derives from it (2.3). The anchor writes, in order:
//! 1. its app records and RANDAO records (`chain_state::anchor`): the
//!    $fake6529 asset and its number, each fee resource's FeeMarket at its
//!    floor, each reservation, each roster wallet's Receivable, and
//!    RandaoState and `RandaoMix[0]`;
//! 2. the genesis authorizations and the genesis day's roster
//!    (`consensus::auth::anchor`, 8.1);
//! 3. its StateCommitment: height 0, the activation time, epoch 0, no
//!    history, no TDH day, `ruleScheduleRoot` over entry 0;
//! 4. its header: `parentRoot`, `proposerKeyId`, `randaoReveal` and
//!    `signature` zero, the anchor's StateCommitment, an empty body and
//!    results root, and field 13 at the floors with `used` 0. Its root
//!    gives `chainActivationId` (3.5).
//!
//! A node takes a height-0 header from no peer: it builds its own anchor
//! (`copy::BadCopy::Anchor`).
//!
//! Before the anchor, the node's start check (8.1) runs on the same files
//! ([`build_pinned`]): the files held to the release's pin, then the
//! first account's wallet signature under the registry domain. Its
//! outcome, the domain every AUTH check 4 and 5 takes and the genesis
//! roster's seats, goes with the anchor ([`Anchor::start`]).

use chain_exec::consensus::auth::{self, AnchorRefused, GenesisPin, VerifiedGenesis};
use chain_exec::consensus::cap::groups_v1;
use chain_exec::consensus::roster::Fixed;
use chain_exec::consensus::{randao, Bls, Cx8, NoRosters};
use chain_exec::tdh::HeldLists;
use chain_exec::{Env, EpochClock, ExecError, Params};
use chain_state::anchor::{
    decode_reservations, genesis_files_root, write_anchor, AnchorError, AnchorParams, Reservation,
};
use chain_state::records::AccessError;
use chain_state::state::StateWrite;
use chain_state::{BlockOverlay, State, StateCommitment};
use chain_tx::codes::Reject;
use chain_tx::consensus::RosterFile;
use chain_tx::hash::{B32, ZERO32};
use chain_tx::rules::{Rules, DAY_MS};
use chain_tx::schedule::{decode_schedule_file, Entry, Schedule};

use crate::codec::{Block, BlockBody, ResourceUse, SignedBlockHeader, BODY_ENCODING, EMPTY_BODY_LEN};
use crate::frame::{commit, Beside, Unread};
use crate::roots::{block_root, body_root, chain_activation_id, empty_results_root};

/// The genesis files' names (4.7).
pub const RESERVATIONS: &str = "reservations";
pub const ROSTER: &str = "roster";
pub const SCHEDULE: &str = "schedule";

/// The release's genesis files, each as its bytes.
#[derive(Clone, Copy, Debug)]
pub struct GenesisFiles<'a> {
    /// None for a genesis with no handle reservations, as rule version 1's.
    pub reservations: Option<&'a [u8]>,
    pub roster: &'a [u8],
    pub schedule: &'a [u8],
}

impl<'a> GenesisFiles<'a> {
    /// The files there are, each `(name, bytes)`, as 4.7 names them.
    pub fn named(&self) -> Vec<(&'static str, &'a [u8])> {
        let mut files = vec![(ROSTER, self.roster), (SCHEDULE, self.schedule)];
        if let Some(r) = self.reservations {
            files.push((RESERVATIONS, r));
        }
        files
    }

    /// `genesisFilesRoot` (4.7), over the files there are.
    pub fn root(&self) -> Result<B32, AnchorFault> {
        genesis_files_root(&self.named()).map_err(AnchorFault::Reservations)
    }
}

/// The anchor: its state, its commitment and what the node keeps beside
/// it.
#[derive(Debug)]
pub struct Anchor {
    pub state: State,
    pub commitment: StateCommitment,
    /// The list roots' frontiers, empty at the anchor.
    pub beside: Beside,
    pub genesis_files_root: B32,
    /// The anchor's RANDAO mix (2.3).
    pub mix: B32,
    /// Entry 0, from the schedule file.
    pub entry0: Entry,
    /// The genesis day's roster, whose list the node keeps.
    pub roster: Fixed,
    /// The anchor block's header, its root and `chainActivationId`.
    pub header: SignedBlockHeader,
    pub root: B32,
    pub chain_activation_id: B32,
    /// The node's start check on the files the anchor was built from
    /// (8.1, `auth::verify_genesis_grants`): the registry domain every
    /// AUTH check 4 and 5 takes, and the genesis roster's seats, which
    /// rule version 2's activation writes. Only the start check makes
    /// either; a node keeps them for its life.
    pub start: VerifiedGenesis,
}

impl Anchor {
    /// The anchor block: its header and the empty body.
    pub fn block(&self) -> Block {
        Block { header: self.header.clone(), body: BlockBody { sections: vec![] } }
    }
}

/// The anchor's header (2.7) under entry 0's rule set `rules`, committing
/// to the anchor state's `state_commitment`.
pub fn anchor_header(rules: &Rules, state_commitment: &B32) -> SignedBlockHeader {
    let mut resources: Vec<ResourceUse> = rules
        .fee_resources
        .iter()
        .map(|(id, r)| ResourceUse { resource: *id, used: 0, base_fee: r.min_base_fee })
        .collect();
    resources.sort_by_key(|r| r.resource);
    SignedBlockHeader {
        network_id: rules.network_id,
        rule_version: rules.version,
        slot: 0,
        height: 0,
        parent_root: ZERO32,
        proposer_key_id: ZERO32,
        randao_reveal: [0; 96],
        state_commitment: *state_commitment,
        body_root: body_root(&[]),
        results_root: empty_results_root(),
        body_bytes: EMPTY_BODY_LEN as u32,
        body_encoding: BODY_ENCODING,
        resources,
        signature: [0; 96],
    }
}

/// Why no anchor can be built from the files: a release that carries such
/// files is broken.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AnchorFault {
    /// The schedule file does not decode, holds more or less than entry 0,
    /// or its entry 0 breaks 3.4.
    Schedule(String),
    /// The reservations file breaks 4.7's rules.
    Reservations(AnchorError),
    /// The roster file does not decode (8.1).
    Roster(Reject),
    /// The roster file breaks its own rules, or a genesis authorization
    /// fails a check (8.1).
    Refused(AnchorRefused),
    /// Execution stopped.
    Stop(ExecError),
}

impl From<ExecError> for AnchorFault {
    fn from(e: ExecError) -> AnchorFault {
        AnchorFault::Stop(e)
    }
}

impl From<AccessError> for AnchorFault {
    fn from(e: AccessError) -> AnchorFault {
        AnchorFault::Stop(ExecError::State(e))
    }
}

/// The schedule of the schedule file: entry 0 alone, valid under 3.4.
pub fn schedule_of(network_id: &B32, bytes: &[u8]) -> Result<Schedule, AnchorFault> {
    let entries = decode_schedule_file(bytes).map_err(|e| AnchorFault::Schedule(format!("{e:?}")))?;
    if entries.len() != 1 {
        return Err(AnchorFault::Schedule("the schedule file holds entry 0 alone".into()));
    }
    let sched = Schedule::new(entries, *network_id);
    let faults = sched.check();
    if !faults.is_empty() {
        return Err(AnchorFault::Schedule(faults.join("; ")));
    }
    Ok(sched)
}

/// The anchor of network `network_id` from its genesis files, the start
/// check holding them to their own root ([`build_pinned`]). `bls` checks
/// the genesis authorizations' keys and possession proofs.
/// `registry_domain` is the registryDomain of the network's family (P53
/// 3.1): the main family's, `chain_tx::consensus::registry_domain()`, for
/// the 6529 chain, and a devnet's own for its chain. It isn't committed:
/// every node of a network must be given the same, and a wrong one is
/// refused at the start check, 8.1's check 4 on the first account. From
/// rc.18 it salts a RosterFile v1's chain authorizations as it does a
/// v2's daily grants (8.1); rc.16 salted v1's with
/// the main family's on every network.
pub fn build(
    network_id: &B32,
    registry_domain: &B32,
    files: &GenesisFiles<'_>,
    bls: &dyn Bls,
) -> Result<Anchor, AnchorFault> {
    let root = files.root()?;
    build_at(network_id, registry_domain, files, &root, GenesisPin::FilesRoot(root), bls)
}

/// [`build`], the start check holding the files to `pin`, such as a
/// release's committed `genesisFilesRoot`. In 8.1's order, the start check
/// first (`auth::verify_genesis_grants`): the files against `pin`, before
/// anything is decoded or any signature checked, 0x2C27 GENESIS_FILES field
/// 2 when they aren't the pinned genesis; the roster file decoded, else the
/// codec's refusal (`AnchorFault::Roster`); its first account's wallet
/// signature under `registry_domain`, else check 4's code at field 9. Then
/// the schedule and reservations files, and the anchor, its refusals as
/// `auth::anchor` orders them, under the start check's domain.
pub fn build_pinned(
    network_id: &B32,
    registry_domain: &B32,
    files: &GenesisFiles<'_>,
    pin: GenesisPin,
    bls: &dyn Bls,
) -> Result<Anchor, AnchorFault> {
    build_at(network_id, registry_domain, files, &files.root()?, pin, bls)
}

/// [`build_pinned`], `root` the files' `genesisFilesRoot`.
fn build_at(
    network_id: &B32,
    registry_domain: &B32,
    files: &GenesisFiles<'_>,
    root: &B32,
    pin: GenesisPin,
    bls: &dyn Bls,
) -> Result<Anchor, AnchorFault> {
    let start = auth::verify_genesis_grants(&files.named(), network_id, registry_domain, pin).map_err(|r| match r {
        AnchorRefused::Roster { reject } => AnchorFault::Roster(reject),
        other => AnchorFault::Refused(other),
    })?;
    let sched = schedule_of(network_id, files.schedule)?;
    let reservations = match files.reservations {
        Some(r) => decode_reservations(r).map_err(AnchorFault::Reservations)?,
        None => vec![],
    };
    let roster = RosterFile::decode(files.roster).map_err(AnchorFault::Roster)?;
    assemble(&sched, &reservations, &roster, root, start, bls)
}

/// One genesis account's authorization applied as the anchor applies it,
/// on a state of its own under entry 0: every check of 8.1 that reads no
/// other account. Check 10, a key another account holds, can't fail
/// alone; the whole anchor finds it. The release tooling runs it on each
/// account first, so one run lists every authorization the anchor would
/// refuse.
///
/// The account's chain authorization (RosterFile v1) is signed under the
/// network's NETWORK_ID and `registry_domain`. The start check on a file
/// of this account alone checks its wallet signature there first and
/// gives the token (`auth::verify_genesis_grants`); a signature it
/// refuses is the account's refusal, check 4's code at field 9. Then
/// `auth::apply_genesis` runs under that token. So the tooling's report
/// names check 4 for an account whose signature and checks 1 to 3 both
/// fail, where the anchor would name checks 1 to 3 for any account but
/// the first; either refuses the account, and consensus never runs this.
pub(crate) fn check_alone(
    sched: &Schedule,
    account: &chain_tx::consensus::GenesisAccount,
    tdh_day: u32,
    registry_domain: &B32,
    bls: &dyn Bls,
) -> Result<Result<(), Reject>, AnchorFault> {
    let gap = || AnchorFault::Schedule("no entry 0".into());
    let alone =
        RosterFile { version: chain_tx::consensus::ROSTER_AUTHORIZATIONS, tdh_day, accounts: vec![account.clone()] };
    let bytes = alone.encode().map_err(AnchorFault::Roster)?;
    let files = [(ROSTER, &bytes[..])];
    let pin = GenesisPin::FilesRoot(genesis_files_root(&files).map_err(AnchorFault::Reservations)?);
    let network_id = sched.rules(0).ok_or_else(gap)?.network_id;
    let domain = match auth::verify_genesis_grants(&files, &network_id, registry_domain, pin) {
        Ok(start) => start.domain,
        Err(AnchorRefused::Account { reject, .. }) => return Ok(Err(reject)),
        Err(other) => return Err(AnchorFault::Refused(other)),
    };
    let entry0 = sched.entries().first().ok_or_else(gap)?;
    let rules = sched.rules(0).ok_or_else(gap)?;
    let activation_day = u32::try_from(entry0.activation_time_ms / DAY_MS).map_err(|_| gap())?;
    let params = Params { rules: rules.clone(), activation_day, epochs: EpochClock::of(sched).ok_or_else(gap)? };
    let no_tdh = HeldLists::new();
    let at = chain_exec::Block { height: 0, time_ms: entry0.activation_time_ms };
    let env = Env { block: at, params: &params, tdh: &no_tdh, entry_ordinal: &chain_exec::EntryOrdinal::new() };
    let state = State::new();
    let mut o = BlockOverlay::new(&state);
    let mix = randao::anchor_mix(&rules.network_id, &ZERO32);
    write_state(&mut o, sched, &[], &[account.auth.wallet], &mix)?;
    let cx = Cx8 { slot: 0, parent_slot: 0, parent_root: ZERO32, sched, names: &Unread, bls, rosters: &NoRosters };
    let t0 = entry0.activation_time_ms;
    // The authorization form's accounts (RosterFile v1, `genesis::roster`),
    // signed under the chain's own NETWORK_ID and its registry domain.
    let signed = auth::Signed::Chain;
    Ok(auth::apply_genesis(&mut o, &cx, &env, &domain, &account.auth, account.weight, tdh_day, t0, signed)?.map(|_| ()))
}

/// The anchor from decoded genesis files and their root, its accounts
/// checked under the registry domain of `start`, the start check's
/// outcome ([`build_pinned`]), which it keeps.
pub(crate) fn assemble(
    sched: &Schedule,
    reservations: &[Reservation],
    roster: &RosterFile,
    genesis_files_root: &B32,
    start: VerifiedGenesis,
    bls: &dyn Bls,
) -> Result<Anchor, AnchorFault> {
    let gap = || AnchorFault::Schedule("no entry 0".into());
    let entry0 = sched.entries().first().ok_or_else(gap)?.clone();
    let rules = sched.rules(0).ok_or_else(gap)?;
    let mix = randao::anchor_mix(&rules.network_id, genesis_files_root);
    let wallets: Vec<[u8; 20]> = roster.accounts.iter().map(|a| a.auth.wallet).collect();
    let activation_day = u32::try_from(entry0.activation_time_ms / DAY_MS).map_err(|_| gap())?;
    let params = Params { rules: rules.clone(), activation_day, epochs: EpochClock::of(sched).ok_or_else(gap)? };
    // The anchor reads no TDH: the file's weights stand in for check 9.
    let no_tdh = HeldLists::new();
    let at = chain_exec::Block { height: 0, time_ms: entry0.activation_time_ms };
    let env = Env { block: at, params: &params, tdh: &no_tdh, entry_ordinal: &chain_exec::EntryOrdinal::new() };
    let mut state = State::new();
    let (prepared, roster_fields, fixed) = {
        let mut o = BlockOverlay::new(&state);
        write_state(&mut o, sched, reservations, &wallets, &mix)?;
        let cx = Cx8 { slot: 0, parent_slot: 0, parent_root: ZERO32, sched, names: &Unread, bls, rosters: &NoRosters };
        let fixed = auth::anchor(&mut o, &cx, &env, roster, &groups_v1(), start.domain.domain())?
            .map_err(AnchorFault::Refused)?;
        let fields = commit::roster_fields(&o, sched, 0)?;
        (o.prepare().map_err(AccessError::State)?, fields, fixed)
    };
    let beside = Beside::new();
    // No EthInput at the anchor: ethInputRoot is zero until rule version 13's opening.
    let commitment = commit::commitment(sched, 0, 0, prepared.roots(), &roster_fields, &beside, [0; 32])?;
    state.commit(prepared).map_err(AccessError::State)?;
    let header = anchor_header(rules, &commitment.hash());
    let root = block_root(&header);
    Ok(Anchor {
        state,
        commitment,
        beside,
        genesis_files_root: *genesis_files_root,
        mix,
        entry0,
        roster: fixed,
        chain_activation_id: chain_activation_id(&rules.network_id, &root),
        header,
        root,
        start,
    })
}

/// The start check on a release whose genesis files are `roster` alone,
/// pinned by their own root, under the main family's registry domain: a
/// token for tests that assemble an anchor from decoded files.
#[cfg(any(test, feature = "test-chain"))]
pub(crate) fn start_of(network_id: &B32, roster: &RosterFile) -> VerifiedGenesis {
    let bytes = roster.encode().expect("a roster file that encodes");
    let files = [(ROSTER, &bytes[..])];
    let pin = GenesisPin::FilesRoot(genesis_files_root(&files).expect("one file"));
    auth::verify_genesis_grants(&files, network_id, &chain_tx::consensus::registry_domain(), pin)
        .expect("a roster whose first account signed in the main family's domain")
}

/// Step 1 of the anchor (above): its app records and RANDAO records, under
/// entry 0's values (`handleAdoptionWindowMs` and the fee floors) and its
/// time T0.
pub(crate) fn write_state(
    s: &mut dyn StateWrite,
    sched: &Schedule,
    reservations: &[Reservation],
    roster_wallets: &[[u8; 20]],
    mix: &B32,
) -> Result<(), AnchorFault> {
    let gap = || AnchorFault::Schedule("no entry 0".into());
    let rules = sched.rules(0).ok_or_else(gap)?;
    let params = AnchorParams {
        t0: sched.entries().first().ok_or_else(gap)?.activation_time_ms,
        handle_adoption_window_ms: rules.handle_adoption_window_ms,
        fee_floors: rules.fee_resources.iter().map(|(id, r)| (*id, r.min_base_fee)).collect(),
        roster_wallets: roster_wallets.to_vec(),
    };
    Ok(write_anchor(s, &params, reservations, mix)?)
}

#[cfg(test)]
mod v2_tests {
    //! RosterFile v2 (8.1, the first chain's genesis
    //! by daily grant) through `build`, on the test chain's files: the
    //! form genesis-release and `devnet init --chain` write.
    use super::*;
    use crate::testing::{genesis, grant_roster_file, sched, validator, Keyed, N0, NID};
    use chain_exec::typed::{self, ValidatorAuth};
    use chain_state::keys;
    use chain_tx::consensus::{ROSTER_AUTHORIZATIONS, ROSTER_GRANTS};
    use chain_tx::hash::address_word;
    use chain_tx::schedule::encode_schedule_file;

    fn build_on(roster: &RosterFile) -> Result<Anchor, AnchorFault> {
        let s = sched(vec![]);
        let schedule = encode_schedule_file(&s.entries()[..1]).unwrap();
        let bytes = roster.encode().unwrap();
        build(
            &NID,
            &chain_tx::consensus::registry_domain(),
            &GenesisFiles { reservations: None, roster: &bytes, schedule: &schedule },
            &Keyed,
        )
    }

    #[test]
    fn a_roster_seated_by_daily_grant_builds_an_anchor_at_auth_version_0() {
        // Each account is seated by its grant as given, authVersion 0
        // included, with the file's weights; the roster is the same as the
        // v1 file's chain authorizations give the same accounts.
        let v2 = grant_roster_file(N0 - 1);
        assert_eq!(RosterFile::decode(&v2.encode().unwrap()), Ok(v2.clone()), "v2 round-trips its bytes");
        let a = build_on(&v2).expect("an anchor from daily grants");
        for i in 0..6u8 {
            let k = keys::validator_auth(&address_word(&validator(i).address()));
            let va = typed::get::<ValidatorAuth, _>(&a.state, &k).unwrap();
            assert_eq!((va.auth_version, va.weight), (0, 100 + 10 * u64::from(i)), "validator {i}");
        }
        let v1 = genesis(&sched(vec![]));
        let keys = |x: &Anchor| x.roster.entries.iter().map(|e| (e.key_id, e.account, e.weight)).collect::<Vec<_>>();
        assert_eq!(keys(&a), keys(&v1), "the roster daily grants seat is chain authorizations' roster");
    }

    #[test]
    fn the_anchor_refuses_what_the_core_refuses_of_a_v2_file() {
        // A tdhDay at the genesis day, entry 0's, is refused (TdhDay); a
        // version other than 1 or 2 is refused before anything (Version);
        // daily grants in a v1 file fail its chain signature check.
        let late = grant_roster_file(N0);
        assert_eq!(
            build_on(&late).unwrap_err(),
            AnchorFault::Refused(AnchorRefused::TdhDay { tdh_day: N0, genesis_day: N0 })
        );
        let s = sched(vec![]);
        let three = RosterFile { version: 3, ..grant_roster_file(N0 - 1) };
        let root = [7; 32];
        assert_eq!(
            assemble(&s, &[], &three, &root, start_of(&NID, &grant_roster_file(N0 - 1)), &Keyed).unwrap_err(),
            AnchorFault::Refused(AnchorRefused::Version { version: 3 })
        );
        let mut bytes = grant_roster_file(N0 - 1).encode().unwrap();
        bytes[2..4].copy_from_slice(&3u16.to_be_bytes());
        assert_eq!(RosterFile::decode(&bytes).map(|_| ()), Err(Reject::new(chain_tx::codes::UNKNOWN_SCHEMA)));
        let in_v1 = RosterFile { version: ROSTER_AUTHORIZATIONS, ..grant_roster_file(N0 - 1) };
        assert!(
            matches!(build_on(&in_v1), Err(AnchorFault::Refused(AnchorRefused::Account { index: 0, .. }))),
            "chain checks"
        );
        assert_eq!(grant_roster_file(N0 - 1).version, ROSTER_GRANTS);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::spec_vectors::{b32, bytes, log_rules, network_id, vectors, KeysBls};
    use chain_exec::daily;
    use chain_exec::end::HISTORY_CLASS;
    use chain_state::keys;
    use chain_state::state::StateView;
    use chain_tx::hash::{keccak256, list_root};
    use chain_tx::schedule::{encode_schedule_file, schedule_root};

    #[test]
    fn the_app_tree_and_mix_are_section_4s() {
        // 4.7's anchor vector, under rule set L (appendix A), whose entry
        // 0 the schedule file holds: three reservations, one without a
        // handle, and a stand-in roster of two wallets. genesisFilesRoot
        // binds the three files; the mix derives from it (2.3); the app
        // tree holds the asset, its number, the fee floors, the
        // reservations and the roster wallets' Receivable records, record
        // for record.
        let v = vectors();
        let a = &v["4"]["anchor"];
        let nid = network_id(&v);
        let file = |name: &str| bytes(&a["files"][name]["bytes"]);
        let (res, roster, schedule) = (file(RESERVATIONS), file(ROSTER), file(SCHEDULE));
        let files = GenesisFiles { reservations: Some(&res), roster: &roster, schedule: &schedule };
        let root = files.root().unwrap();
        assert_eq!(root, b32(&a["genesisFilesRoot"]));
        let mix = randao::anchor_mix(&nid, &root);
        assert_eq!(mix, b32(&a["mix"]));
        let sched = Schedule::new_l(decode_schedule_file(&schedule).unwrap(), nid);
        assert!(sched.check().is_empty(), "{:?}", sched.check());
        let reservations = decode_reservations(&res).unwrap();
        let wallets: Vec<[u8; 20]> =
            a["rosterWallets"].as_array().unwrap().iter().map(|w| bytes(w).try_into().unwrap()).collect();
        let mut s = State::new();
        write_state(&mut s, &sched, &reservations, &wallets, &mix).unwrap();
        for r in a["appRecords"].as_array().unwrap() {
            assert_eq!(s.get(&bytes(&r["stateKey"])).unwrap(), Some(bytes(&r["valueBytes"])), "{}", r["stateKey"]);
        }
        assert_eq!(s.len().0, a["appN"].as_u64().unwrap());
        assert_eq!(s.roots().0, b32(&a["appStateRoot"]));
        assert_eq!(chain_state::randao::state(&s).unwrap().mix, mix);
        // Without the reservations file the root is over the other two.
        let two = GenesisFiles { reservations: None, ..files };
        let want = genesis_files_root(&[(ROSTER, &roster[..]), (SCHEDULE, &schedule[..])]).unwrap();
        assert_eq!(two.root(), Ok(want));
        assert_ne!(want, root);
    }

    #[test]
    fn the_anchor_commits_section_8s_genesis() {
        // 8.8's `genesis` on the logs' rule values, with real BLS: the
        // reference's anchor mix comes from the root keccak256("P61
        // consensus genesis"). The genesis authorizations and the roster
        // fix (`auth::anchor`) give the vector's registration tree, record
        // for record. The commitment holds the genesis day's roster root,
        // entry 0 alone, T0, height and epoch 0, and the empty history and
        // export lists.
        let v = vectors();
        let g = &v["8"]["genesis"];
        let nid = network_id(&v);
        let roster = RosterFile::decode(&bytes(&g["rosterFile"])).unwrap();
        assert_eq!(keccak256(&bytes(&g["rosterFile"])), b32(&g["rosterFileHash"]));
        let n0 = g["roster"]["day"].as_u64().unwrap() as u32;
        let t0 = u64::from(n0) * DAY_MS;
        let sched = Schedule::new(vec![Entry::new(1, log_rules(&v, nid).params(), 0, t0)], nid);
        let root = keccak256(b"P61 consensus genesis");
        let a = assemble(&sched, &[], &roster, &root, start_of(&nid, &roster), &KeysBls).unwrap();
        for r in g["registrationRecords"].as_array().unwrap() {
            let k = bytes(&r["stateKey"]);
            assert_eq!(a.state.get(&k).unwrap(), Some(bytes(&r["valueBytes"])), "{}", r["stateKey"]);
        }
        assert_eq!(a.state.roots().1, b32(&g["registrationRoot"]));
        assert_eq!(a.mix, randao::anchor_mix(&nid, &root));
        let rosters_root = b32(&g["roster"]["record"]["rosterRoot"]);
        let want = StateCommitment {
            network_id: nid,
            rule_version: 1,
            height: 0,
            native_time: t0,
            epoch: 0,
            app_state_root: a.state.roots().0,
            registration_root: a.state.roots().1,
            tdh_export_acc: daily::export_acc().root(),
            roster_root: rosters_root,
            tx_history_acc: list_root(HISTORY_CLASS, &[]),
            rule_schedule_root: schedule_root(sched.entries()),
            ..StateCommitment::default()
        };
        assert_eq!(a.commitment, want);
        let entries = g["roster"]["entries"].as_array().unwrap();
        assert_eq!((a.roster.day, a.roster.record.roster_root), (n0, rosters_root));
        assert_eq!(a.roster.entries.len(), entries.len());
        for (e, want) in a.roster.entries.iter().zip(entries) {
            assert_eq!((e.key_id, e.weight), (b32(&want["keyId"]), want["weight"].as_u64().unwrap()));
        }
        // Each roster wallet is proven (4.7, 1.10).
        for w in g["receivables"].as_array().unwrap() {
            let w: [u8; 20] = bytes(w).try_into().unwrap();
            assert!(chain_state::records::exists(&a.state, &keys::receivable(&w)).unwrap());
        }
        assert_eq!(a.entry0, sched.entries()[0]);
        assert_eq!(a.beside, Beside::new());
        // The anchor block commits its state; its root names the chain.
        assert_eq!(a.header, anchor_header(sched.rules(0).unwrap(), &a.commitment.hash()));
        assert_eq!(a.root, block_root(&a.header));
        assert_eq!(a.chain_activation_id, chain_activation_id(&nid, &a.root));
        assert_eq!(a.block().encode().len(), 4 + a.header.encoded_len() + EMPTY_BODY_LEN);
    }

    #[test]
    fn the_anchor_header_is_section_2s() {
        // 2.7 on `vectors.json` "2"'s anchor, whose state commitment is a
        // stand-in: zero parent, proposer, reveal and signature, an empty
        // body of 8 bytes and its roots, the floors with `used` 0; its CE
        // bytes, block root and chainActivationId (3.5).
        let v = vectors();
        let a = &v["2"]["anchor"];
        let nid = b32(&a["header"]["networkId"]);
        let h = anchor_header(&Rules::v1(nid), &b32(&a["header"]["stateCommitment"]));
        assert_eq!(h.encode(), bytes(&a["headerCe"]));
        assert_eq!(block_root(&h), b32(&a["blockRoot"]));
        assert_eq!(chain_activation_id(&nid, &block_root(&h)), b32(&a["chainActivationId"]));
        let block = Block { header: h, body: BlockBody { sections: vec![] } };
        assert_eq!(block.body.encode(), bytes(&a["body"]));
    }

    #[test]
    fn genesis_files_that_break_a_rule_build_no_anchor() {
        // From section 4's reservations, rule version 1's entry 0 at
        // section 4's T0 and 8.8's roster file, which build an anchor: a
        // schedule file with a second entry or none, or rule set L's entry
        // 0, which rule version 1 does not register; reservations out of
        // order; a roster file cut short, and one whose accounts are out of
        // order (8.1's file rules); each refused with its fault.
        let v = vectors();
        let nid = network_id(&v);
        let a = &v["4"]["anchor"];
        let g = &v["8"]["genesis"];
        let (res, l) = (bytes(&a["files"][RESERVATIONS]["bytes"]), bytes(&a["files"][SCHEDULE]["bytes"]));
        let t0 = decode_schedule_file(&l).unwrap()[0].activation_time_ms;
        let schedule = encode_schedule_file(&[Entry::new(1, Rules::v1(nid).params(), 0, t0)]).unwrap();
        let roster = bytes(&g["rosterFile"]);
        let files = GenesisFiles { reservations: Some(&res), roster: &roster, schedule: &schedule };
        assert!(build(&nid, &chain_tx::consensus::registry_domain(), &files, &KeysBls).is_ok());
        let e0 = schedule_of(&nid, &schedule).unwrap().entries()[0].clone();
        let e1 = Entry { activation_slot: 2_880, activation_time_ms: e0.activation_time_ms + DAY_MS, ..e0.clone() };
        for bad in [encode_schedule_file(&[e0.clone(), e1]).unwrap(), encode_schedule_file(&[]).unwrap(), l] {
            let f = GenesisFiles { schedule: &bad, ..files };
            assert!(matches!(
                build(&nid, &chain_tx::consensus::registry_domain(), &f, &KeysBls),
                Err(AnchorFault::Schedule(_))
            ));
        }
        let rs = decode_reservations(&res).unwrap();
        let mut swapped = vec![0x41, 0x13, 0, 1, 0, 0, 0, 2];
        for r in [&rs[1], &rs[0]] {
            swapped.extend_from_slice(&r.legacy_id);
            swapped.extend_from_slice(&(r.handle.len() as u32).to_be_bytes());
            swapped.extend_from_slice(r.handle.as_bytes());
            swapped.extend_from_slice(&(r.wallets.len() as u32).to_be_bytes());
            for w in &r.wallets {
                swapped.extend_from_slice(w);
            }
            swapped.extend_from_slice(&r.cid);
        }
        let f = GenesisFiles { reservations: Some(&swapped), ..files };
        assert_eq!(
            build(&nid, &chain_tx::consensus::registry_domain(), &f, &KeysBls).unwrap_err(),
            AnchorFault::Reservations(AnchorError::Order)
        );
        let f = GenesisFiles { roster: &roster[..roster.len() - 1], ..files };
        assert!(matches!(
            build(&nid, &chain_tx::consensus::registry_domain(), &f, &KeysBls),
            Err(AnchorFault::Roster(_))
        ));
        let mut rf = RosterFile::decode(&roster).unwrap();
        rf.accounts.reverse();
        let reversed = rf.encode().unwrap();
        let f = GenesisFiles { roster: &reversed, ..files };
        assert_eq!(
            build(&nid, &chain_tx::consensus::registry_domain(), &f, &KeysBls).unwrap_err(),
            AnchorFault::Refused(AnchorRefused::File { index: 1 })
        );
    }
}

#[cfg(test)]
mod start_tests {
    //! The node's start check before the anchor (8.1 in
    //! draft A, `build_pinned`): the files held to the pin before any
    //! signature, then the first account's wallet signature under the
    //! registry domain; its token and the genesis seats go with the
    //! anchor.
    use super::*;
    use crate::testing::{roster_file, roster_file_in, sched, Keyed, NID};
    use chain_tx::codes::BAD_SIGNATURE;
    use chain_tx::hash::address_word;
    use chain_tx::schedule::encode_schedule_file;

    fn main() -> B32 {
        chain_tx::consensus::registry_domain()
    }

    fn schedule() -> Vec<u8> {
        encode_schedule_file(&sched(vec![]).entries()[..1]).unwrap()
    }

    fn pinned(roster: &[u8], domain: &B32, pin: GenesisPin) -> Result<Anchor, AnchorFault> {
        let schedule = schedule();
        let files = GenesisFiles { reservations: None, roster, schedule: &schedule };
        build_pinned(&NID, domain, &files, pin, &Keyed)
    }

    fn root_of(roster: &[u8]) -> B32 {
        let schedule = schedule();
        GenesisFiles { reservations: None, roster, schedule: &schedule }.root().unwrap()
    }

    const NOT_GENESIS: AnchorFault = AnchorFault::Refused(AnchorRefused::GenesisFiles { field: 2 });

    #[test]
    fn the_start_check_holds_the_files_to_their_pin_before_any_signature() {
        // The files' root, or on a restart its anchor mix, the chain's
        // genesisMix: either pin passes and gives the same token. Another
        // root or mix is 0x2C27 field 2, before any signature: a roster
        // whose first signature fails is refused for the pin first, and for
        // its signature (0x0201, field 9) once the pin holds.
        let roster = roster_file();
        let root = root_of(&roster);
        let fresh = pinned(&roster, &main(), GenesisPin::FilesRoot(root)).unwrap();
        let mix = randao::anchor_mix(&NID, &root);
        assert_eq!(mix, fresh.mix);
        let restart = pinned(&roster, &main(), GenesisPin::Mix(mix)).unwrap();
        assert_eq!((restart.root, &restart.start), (fresh.root, &fresh.start));
        for pin in [GenesisPin::FilesRoot([9; 32]), GenesisPin::Mix([9; 32]), GenesisPin::FilesRoot(mix)] {
            assert_eq!(pinned(&roster, &main(), pin).unwrap_err(), NOT_GENESIS, "{pin:?}");
        }
        let other = roster_file_in(&[0x5d; 32]);
        assert_eq!(pinned(&other, &main(), GenesisPin::FilesRoot(root)).unwrap_err(), NOT_GENESIS);
        // The pin before the roster is decoded: a file cut short is refused
        // for the pin, and for its codec once the pin holds.
        let short = &roster[..roster.len() - 1];
        assert_eq!(pinned(short, &main(), GenesisPin::FilesRoot(root)).unwrap_err(), NOT_GENESIS);
        let codec = pinned(short, &main(), GenesisPin::FilesRoot(root_of(short))).unwrap_err();
        assert!(matches!(codec, AnchorFault::Roster(_)), "{codec:?}");
        match pinned(&other, &main(), GenesisPin::FilesRoot(root_of(&other))) {
            Err(AnchorFault::Refused(AnchorRefused::Account { index: 0, reject })) => {
                assert_eq!((reject.code, reject.detail >> 16), (BAD_SIGNATURE, 9));
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn the_anchor_keeps_the_start_checks_domain_and_seats() {
        // The token is the domain the node gave, verified on the files'
        // first account; the seats are the roster file's accounts in file
        // order, each its wallet's address word with its refBlockNumber and
        // authVersion, what rule version 2's activation writes.
        let roster = roster_file();
        let a = pinned(&roster, &main(), GenesisPin::FilesRoot(root_of(&roster))).unwrap();
        assert_eq!(a.start.domain.domain(), &main());
        let file = RosterFile::decode(&roster).unwrap();
        let want: Vec<(B32, u64, u64)> = file
            .accounts
            .iter()
            .map(|ga| (address_word(&ga.auth.wallet), ga.auth.ref_block_number, ga.auth.auth_version))
            .collect();
        assert_eq!(a.start.seats.seats(), &want[..]);
        assert_eq!(want.len(), 6);
    }

    #[test]
    fn a_v1_roster_is_checked_in_the_networks_registry_domain() {
        // E: from rc.18 a RosterFile v1's chain authorizations are signed in
        // the network family's registry domain, as a v2's daily grants are
        // (8.1). rc.16 checked a v1 file under the main
        // family's on every network. A file signed in a devnet family's
        // builds under that domain and is refused under the main one at the
        // start check, and the other way round.
        let devnet = [0x5d; 32];
        let theirs = roster_file_in(&devnet);
        let a = pinned(&theirs, &devnet, GenesisPin::FilesRoot(root_of(&theirs))).unwrap();
        assert_eq!(a.start.domain.domain(), &devnet);
        let ours = roster_file();
        for (roster, domain) in [(&theirs, main()), (&ours, devnet)] {
            match pinned(roster, &domain, GenesisPin::FilesRoot(root_of(roster))) {
                Err(AnchorFault::Refused(AnchorRefused::Account { index: 0, reject })) => {
                    assert_eq!((reject.code, reject.detail >> 16), (BAD_SIGNATURE, 9));
                }
                other => panic!("{other:?}"),
            }
        }
    }
}
