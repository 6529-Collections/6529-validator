//! The chain authorization's routes (H13): `GET /chain/authorization`,
//! `POST /chain/authorization/draft` and `POST /chain/authorization`
//! (API-SAMPLES 8 to 10, and chain-fe's contract of 11 Nov).
//!
//! Signing is open exactly while a release has announced the chain's
//! network (`ChainInfo.network_id`): an authorization signs NETWORK_ID, and
//! with none announced there is nothing to sign for. Until then the draft
//! and the submit refuse with `not_open` and keep nothing, and the view
//! answers 404, so the page shows its "not open yet" state.
//!
//! Later commits fill the three in, from the node's handles beside the
//! engine's reads ([`Ports`]): the view from the collected store
//! (`chain_node::collected`) before genesis and from the head state after;
//! the draft with this computer's keys and their proofs; the submit checked
//! by chain-exec (`chain_block::genesis::check_one` before genesis), kept
//! in the collected store or handed to the AUTH pool.

use std::path::PathBuf;
use std::sync::Arc;

use chain_exec::typed::{self, KeyAuth, KeyAuthAt, Roster, ValidatorAuth};
use chain_node::read::ports::Reading;
use chain_state::keys;
use chain_tx::hash::{address_word, B32};
use chain_tx::rules::DAY_MS;
use node_api::chain::{
    AuthorizationState, AuthorizationView, ChainApiError, ChainKey, KeyStatus, LeftOut, LeftOutReason, NamedSeat,
    Refusal, SeatBlock, SeatedKey, WalletTdh,
};
use node_api::hex::{h, key_code};
use node_api::PortError;

use crate::date::date_of;

use crate::chain::ChainInfo;

/// The light client's latest finalized Ethereum block, `(number, hash)`: a
/// draft's `refBlockNumber` and `refBlockHash` (P53 §5.2), as the daily
/// grant's draft takes them.
pub type RefBlockFn = Arc<dyn Fn() -> Result<(u64, B32), PortError> + Send + Sync>;

/// The node's handles the authorization routes use beside the engine's
/// reads.
#[derive(Clone)]
pub struct Ports {
    /// The node's data folder; the collected store is under it.
    pub data_dir: PathBuf,
    pub ref_block: RefBlockFn,
}

/// The announced network an authorization signs for, or the `not_open`
/// refusal.
pub(crate) fn open_network(info: &ChainInfo) -> Result<B32, ChainApiError> {
    info.network_id.ok_or_else(|| ChainApiError::Refused(Refusal::not_open()))
}

/// What the chain holds of a wallet's address account at the head.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seat {
    pub auth_version: u64,
    /// Its last weight and that weight's TDH day (ValidatorAuth).
    pub weight: u64,
    pub weight_day: u32,
    /// Its keys in its list's order, NAMED and DROPPED: pubkey, keyId,
    /// share, and whether it is NAMED.
    pub keys: Vec<([u8; 48], B32, u16, bool)>,
    /// The roster of the head's day lists an entry of it.
    pub on_roster: bool,
    /// That roster's entries of it, pubkey and keyId; `None` when the day
    /// has no Roster record.
    pub roster_keys: Option<Vec<([u8; 48], B32)>>,
    /// Its named keys' seat when one isn't seated today: a key change
    /// ([`named_seat`]).
    pub seating: NamedSeating,
    /// The anchor seated it: its authorization's time is T0, entry 0's
    /// (8.1: `authorizedMs` T0 for each genesis account). A block applies
    /// none at T0, since the first proposed block is at slot 1 or later.
    pub from_genesis: bool,
    /// How many keys its latest authorization names (ValidatorAuth.keys):
    /// 0 after an empty-keys AUTH, the holder taking the account off.
    pub named: u8,
    /// The day its latest authorization took effect (ValidatorAuth.authDay).
    pub auth_day: u32,
    /// Rule version 12's reason the fix leaves its cluster's seat to
    /// another account or none ([`seat_block`]), and with JoinedSinceTdh
    /// the TDH day that counts its binding.
    pub seat_block: Option<chain_exec::consensus::roster::SeatBlock>,
    pub seat_from_tdh_day: Option<u32>,
    /// The node couldn't read that reason: the view's `seat_block` is
    /// `unread`, never absent, which would read as nothing holding it back.
    pub seat_unread: bool,
}

/// Rule version 12's reason for `account` at the head (P61 "Identity
/// validator seat: rule version 12") and, with JoinedSinceTdh, the TDH day
/// that counts its binding: the roster's own rule over its cid
/// (`roster::seat_reason`, `roster::cid_verdict`), on day `day`'s rule set;
/// `(None, None)` before rule version 12. `tdh` is the held lists: with
/// them all seven reasons can come out; with none only the account's own
/// KeyFenced and its identity's NotNamed and NoneNamed.
pub fn seat_block(
    head: &dyn chain_state::state::StateView,
    schedule: &chain_tx::schedule::Schedule,
    tdh: Option<&dyn chain_exec::tdh::TdhInputs>,
    day: u32,
    account: &B32,
) -> Result<(Option<chain_exec::consensus::roster::SeatBlock>, Option<u32>), SeatError> {
    let Some(rules) = rules_at_ms(schedule, u64::from(day) * DAY_MS) else { return Ok((None, None)) };
    if !rules.validator_seat() {
        return Ok((None, None));
    }
    // As the day's roster fix judges: its time for a wallet's fence and
    // the lease, the next day's exclusions.
    let fix_ms = u64::from(day) * DAY_MS + u64::from(rules.roster_fix_ms);
    let at = chain_exec::consensus::roster::SeatAt {
        fence_ms: fix_ms,
        lease_at_ms: fix_ms,
        lease_ms: rules.lease_ms,
        roster_day: day.saturating_add(1),
    };
    chain_exec::consensus::roster::seat_reason(head, tdh, account, at).map_err(|e| SeatError::Read(format!("{e:?}")))
}

/// The page's words for rule version 12's reason ([`seat_block`]).
fn block_word(b: chain_exec::consensus::roster::SeatBlock) -> SeatBlock {
    use chain_exec::consensus::roster::SeatBlock as B;
    match b {
        B::NotNamed => SeatBlock::NotNamed,
        B::NoneNamed => SeatBlock::NoneNamed,
        B::TwoIdentities => SeatBlock::TwoIdentities,
        B::JoinedSinceTdh => SeatBlock::JoinedSinceTdh,
        B::UnboundStale => SeatBlock::UnboundStale,
        B::KeyFenced => SeatBlock::KeyFenced,
        B::ClusterTooLarge => SeatBlock::ClusterTooLarge,
    }
}

/// Why the head's state gave no answer for a wallet: never "no
/// authorization", which is `Ok(None)`. The route answers each with 503,
/// "unknown, retrying".
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SeatError {
    /// A record didn't read.
    Read(String),
    /// The day's Roster record names a list the store lacks.
    NoRosterList(u32),
}

/// The record of type `R` under `key`, or `None` when the key holds none.
fn opt<R: typed::Record>(view: &dyn chain_state::state::StateView, key: &[u8]) -> Result<Option<R>, SeatError> {
    let there = chain_state::records::exists(view, key).map_err(|e| SeatError::Read(format!("{e:?}")))?;
    if !there {
        return Ok(None);
    }
    typed::get::<R, _>(view, key).map(Some).map_err(|e| SeatError::Read(format!("{e:?}")))
}

/// `wallet`'s address account at the head `r`, with the roster of `day`;
/// `None` when no authorization of it applied, at the anchor or since.
pub fn seat(r: &Reading<'_>, day: u32, wallet: &[u8; 20]) -> Result<Option<Seat>, SeatError> {
    let account = address_word(wallet);
    let Some(va) = opt::<ValidatorAuth>(r.head, &keys::validator_auth(&account))? else {
        return Ok(None);
    };
    let mut ks = Vec::new();
    for i in 0..va.listed {
        let Some(at) = opt::<KeyAuthAt>(r.head, &keys::key_auth_at(&account, i))? else {
            continue;
        };
        if let Some(k) = opt::<KeyAuth>(r.head, &keys::key_auth(&at.key_id))? {
            ks.push((k.pubkey.0, at.key_id, k.share, k.status == KeyAuth::NAMED));
        }
    }
    // A day whose Roster record names a list the store lacks can't be
    // read, so it is no answer (503), never "not on the roster".
    let roster_keys = match opt::<Roster>(r.head, &keys::roster(day))? {
        Some(rec) => match r.rosters.list(day, &rec.roster_root) {
            Some(l) => {
                Some(l.iter().filter(|x| x.account == account).map(|x| (x.pubkey, x.key_id)).collect::<Vec<_>>())
            }
            None => return Err(SeatError::NoRosterList(day)),
        },
        None => None,
    };
    let on_roster = roster_keys.as_ref().is_some_and(|l| !l.is_empty());
    // Tomorrow's, once fixed (the day before, at rosterFixMs): its keyIds
    // of the account. A list the store lacks is only unknown here.
    let tomorrow = match opt::<Roster>(r.head, &keys::roster(day.saturating_add(1)))? {
        Some(rec) => r
            .rosters
            .list(day.saturating_add(1), &rec.roster_root)
            .map(|l| l.iter().filter(|x| x.account == account).map(|x| x.key_id).collect::<Vec<_>>()),
        None => None,
    };
    let named: Vec<B32> = ks.iter().filter(|k| k.3).map(|k| k.1).collect();
    let fix_ms = rules_at_ms(r.schedule, va.authorized_ms).map(|x| x.roster_fix_ms);
    let seating = named_seat(&named, day, roster_keys.as_deref(), tomorrow.as_deref(), va.authorized_ms, fix_ms);
    let t0 = r.schedule.entries().first().map(|x| x.activation_time_ms);
    // A reason the node can't read leaves the view whole, never a 503,
    // and says so (`seat_block` unread) rather than reading as no reason.
    // It judges the fix still to come: today's, or tomorrow's once today's
    // has made tomorrow's Roster (`roster::next_fix_day`).
    let judged = chain_exec::consensus::roster::next_fix_day(r.head, day)
        .map_err(|e| SeatError::Read(format!("{e:?}")))
        .and_then(|d| seat_block(r.head, r.schedule, r.tdh, d, &account));
    let ((block, block_from), seat_unread) = match judged {
        Ok(x) => (x, false),
        Err(_) => ((None, None), true),
    };
    Ok(Some(Seat {
        auth_version: va.auth_version,
        weight: va.weight,
        weight_day: va.weight_day,
        keys: ks,
        on_roster,
        roster_keys,
        seating,
        from_genesis: t0 == Some(va.authorized_ms),
        named: va.keys,
        auth_day: va.auth_day,
        seat_block: block,
        seat_from_tdh_day: block_from,
        seat_unread,
    }))
}

/// The rule set in force at `ms`: the latest schedule entry activated by
/// then.
fn rules_at_ms(schedule: &chain_tx::schedule::Schedule, ms: u64) -> Option<&chain_tx::rules::Rules> {
    let i = schedule.entries().iter().rposition(|e| e.activation_time_ms <= ms)?;
    schedule.rules(i)
}

/// A key change's named keys and the roster fix that should seat them
/// ([`named_seat`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NamedSeating {
    /// The first day whose roster seats every named key, while one can be
    /// named: `Pending`'s day, or `Fixed`'s.
    pub from_day: Option<u32>,
    pub seat: Option<NamedSeat>,
    /// With `LeftOut`: the named keys (keyIds) the fix that ran left out.
    pub missing: Vec<B32>,
}

/// The named keys' seat (CHAIN-SPEC 8.1) for an account on day `today`'s
/// roster, which seats `seated_today` of it (pubkey, keyId), with
/// tomorrow's keyIds of it once that roster is fixed, all read from the
/// chain's fixed rosters: no clock, nothing a restart loses. None (the
/// default) when every key in `named` is seated today, when it names none,
/// when the account isn't on today's roster (a new or lapsed account:
/// `joins_day` and the roster's own words say when), with today's roster
/// unread, or with no rule set at the authorization's time. Otherwise a key
/// change:
/// - `Fixed` from tomorrow when tomorrow's fixed roster lists every named
///   key;
/// - `LeftOut` when the fix that follows the authorization's block has run
///   already, today's or a fixed tomorrow's, and didn't list them all (a
///   share or a weight too small for a seat, a full roster, the identity
///   cap), with the named keys the newest fixed roster leaves out,
///   tomorrow's once read, else today's. No day can be promised, though a
///   later fix may seat them once seats free up or the weight grows;
/// - `Pending` until then, from the day after that fix.
///
/// The fix of day D runs at the first epoch start from `fix_ms` into day
/// D - 1, so a block before `fix_ms` into its day (`authorized_ms`) is
/// taken by that day's fix, and one at or after it, to be sure, by the
/// next day's.
pub fn named_seat(
    named: &[B32],
    today: u32,
    seated_today: Option<&[([u8; 48], B32)]>,
    tomorrow: Option<&[B32]>,
    authorized_ms: u64,
    fix_ms: Option<u32>,
) -> NamedSeating {
    let Some(seated) = seated_today.filter(|s| !s.is_empty()) else { return NamedSeating::default() };
    let in_today = |n: &B32| seated.iter().any(|(_, k)| k == n);
    if named.iter().all(in_today) {
        return NamedSeating::default();
    }
    let next = today.saturating_add(1);
    if tomorrow.is_some_and(|t| named.iter().all(|n| t.contains(n))) {
        return NamedSeating { from_day: Some(next), seat: Some(NamedSeat::Fixed), missing: Vec::new() };
    }
    let Some(fix_ms) = fix_ms else { return NamedSeating::default() };
    let fix = authorized_ms - authorized_ms % DAY_MS + u64::from(fix_ms);
    let Ok(by_fix) = u32::try_from(authorized_ms / DAY_MS + if authorized_ms < fix { 1 } else { 2 }) else {
        return NamedSeating::default();
    };
    let left_out = |missing: Vec<B32>| NamedSeating { from_day: None, seat: Some(NamedSeat::LeftOut), missing };
    if by_fix <= today {
        // The newest fixed roster says which keys stay out: tomorrow's
        // once read, else today's.
        return match tomorrow {
            Some(t) => left_out(named.iter().filter(|n| !t.contains(n)).copied().collect()),
            None => left_out(named.iter().filter(|n| !in_today(n)).copied().collect()),
        };
    }
    if let Some(t) = tomorrow.filter(|_| by_fix == next) {
        return left_out(named.iter().filter(|n| !t.contains(n)).copied().collect());
    }
    NamedSeating { from_day: Some(by_fix), seat: Some(NamedSeat::Pending), missing: Vec::new() }
}

/// The view of a wallet the chain holds an authorization of (API-SAMPLES
/// 8). On today's roster it is `in_roster`; applied and not on it,
/// `in_block`. One the anchor seated, by its daily grant or its chain
/// authorization, joined on the genesis day with its full weight there (no
/// first-day probation on the first roster, 8.1), included at height 0
/// with no AUTH item, so the page offers it no first signature.
///
/// Until the node's day lists reach the API, `tdh` is the chain's own
/// record: `counted` the account's weight on its weight day, the weight the
/// chain counts, and `wallet_tdh` null, never a stand-in figure;
/// `other_wallets` is empty (chain-fe's contract, 11 Nov). `name` gives
/// this computer's name of a key it holds.
pub fn seated_view(
    wallet: &[u8; 20],
    s: &Seat,
    genesis_day: Option<u32>,
    name: &dyn Fn(&B32) -> Option<String>,
) -> AuthorizationView {
    // An authorization naming no keys is the holder taking the account
    // off: Left, from its day. A lapse, off the roster with keys named,
    // stays in_block here (the roster's own words say why).
    let left = s.named == 0;
    let state = if left {
        AuthorizationState::Left
    } else if s.on_roster {
        AuthorizationState::InRoster
    } else {
        AuthorizationState::InBlock
    };
    let joined = if s.from_genesis { genesis_day } else { None };
    AuthorizationView {
        wallet: h(wallet),
        state,
        auth_version: Some(s.auth_version),
        tdh: WalletTdh {
            day: s.weight_day,
            date: date_of(s.weight_day),
            wallet_tdh: None,
            counted: Some(s.weight.to_string()),
        },
        other_wallets: vec![],
        keys: s
            .keys
            .iter()
            .map(|(pk, kid, share, named)| ChainKey {
                code: key_code(pk),
                pubkey: h(pk),
                name: name(kid),
                share: *share,
                status: if *named { KeyStatus::Named } else { KeyStatus::Dropped },
                seated: s.roster_keys.as_ref().map(|l| l.iter().any(|(_, k)| k == kid)),
            })
            .collect(),
        joins_day: joined,
        full_weight_day: joined,
        first_spendable_day: None,
        cut_time: None,
        id: None,
        height: s.from_genesis.then_some(0),
        left_day: left.then_some(s.auth_day),
        left_out: None,
        // Seated today and listed nowhere in `keys`: a key a newer
        // authorization left out.
        seated_keys: s.roster_keys.as_ref().map(|l| {
            l.iter()
                .filter(|(_, k)| !s.keys.iter().any(|x| x.1 == *k))
                .map(|(pk, _)| SeatedKey { code: key_code(pk), pubkey: h(pk) })
                .collect()
        }),
        named_from_day: s.seating.from_day,
        named_seat: s.seating.seat,
        named_left_out: (s.seating.seat == Some(NamedSeat::LeftOut)).then(|| {
            s.keys
                .iter()
                .filter(|k| s.seating.missing.contains(&k.1))
                .map(|(pk, ..)| SeatedKey { code: key_code(pk), pubkey: h(pk) })
                .collect()
        }),
        seat_block: if s.seat_unread { Some(SeatBlock::Unread) } else { s.seat_block.map(block_word) },
        seat_from_tdh_day: s.seat_from_tdh_day,
    }
}

/// The genesis left-out file's reason byte (H9's `left-out`, draft A) as
/// the API's: 1 to 9 in the file's order, 10 not on the daily network's
/// final roster (chain-fe's draft B), and any other byte `Other`, which
/// the page shows as the join-later state, never as an error.
pub fn left_out_reason(code: u8) -> LeftOutReason {
    use LeftOutReason as R;
    match code {
        1 => R::ZeroWeight,
        2 => R::NoLeaf,
        3 => R::NoGrant,
        4 => R::NoKey,
        5 => R::Stale,
        6 => R::PooledKey,
        7 => R::Tie,
        8 => R::Void,
        9 => R::Invalid,
        10 => R::NotOnDailyRoster,
        _ => R::Other,
    }
}

/// The view of a wallet the chain holds no authorization of and the
/// genesis left out of its first roster, `left_out` saying why: state
/// none, its TDH day the genesis counted, nothing else known.
pub fn left_out_view(wallet: &[u8; 20], left_out: LeftOut) -> AuthorizationView {
    AuthorizationView {
        wallet: h(wallet),
        state: AuthorizationState::None,
        auth_version: None,
        tdh: WalletTdh { day: left_out.tdh_day, date: date_of(left_out.tdh_day), wallet_tdh: None, counted: None },
        other_wallets: Vec::new(),
        keys: Vec::new(),
        joins_day: None,
        full_weight_day: None,
        first_spendable_day: None,
        cut_time: None,
        id: None,
        height: None,
        left_day: None,
        left_out: Some(left_out),
        seated_keys: None,
        named_from_day: None,
        named_seat: None,
        named_left_out: None,
        seat_block: None,
        seat_from_tdh_day: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::EngineChainApi;
    use node_api::chain::{AuthorizationDraftRequest, ChainApi, SignedDraft, NOT_OPEN};

    /// A node of rc.16 on mainnet: before the start, no network announced,
    /// no genesis.
    fn dormant() -> ChainInfo {
        ChainInfo {
            state: node_api::chain::ChainState::BeforeStart,
            reason: None,
            off_detail: None,
            proposes: false,
            proposes_why: None,
            network_id: None,
            registry_domain: [0x77; 32],
            start_day: None,
            start_ms: None,
            currency: node_api::chain::Currency {
                symbol: "$fake6529".into(),
                asset_id: "0x00".into(),
                decimals: 18,
                test: true,
            },
            switch: None,
            catch_up: None,
            schedule: None,
            sync: None,
            own_turns: Vec::new(),
            own_turns_day: None,
            refetch: None,
            tdh_days: None,
        }
    }

    /// With no network announced, the draft and the submit refuse with
    /// `not_open` and the view answers 404, whatever else the node holds.
    #[test]
    fn signing_waits_for_an_announced_network() {
        let info = dormant();
        let api = EngineChainApi::new(Arc::new(|| None), Arc::new(move || info.clone()));
        fn not_open<T>(r: Result<T, ChainApiError>) -> bool {
            matches!(r, Err(ChainApiError::Refused(f)) if f.code == NOT_OPEN)
        }
        assert!(not_open(api.draft_authorization(AuthorizationDraftRequest { wallet: "0x00".into() })));
        assert!(not_open(api.submit_authorization(SignedDraft {
            draft_id: "a-1".into(),
            signature: "0x00".into(),
            proof: None
        })));
        assert_eq!(api.authorization("0x00"), Err(ChainApiError::NotFound));
    }

    /// The rosters an anchor fixed, by day and root.
    struct Fixed(chain_exec::consensus::roster::Fixed);

    impl chain_node::read::RosterRead for Fixed {
        fn list(&self, day: u32, root: &B32) -> Option<&[chain_exec::consensus::RosterEntry]> {
            (day == self.0.day && *root == self.0.record.roster_root).then_some(&self.0.entries[..])
        }
    }

    /// A validator the first roster seated reads as in the roster from the
    /// genesis day, with its full weight there, included at height 0 and
    /// with no AUTH item, so the page asks it for no first signature. The
    /// genesis is built by the genesis tools (chain_block::genesis::roster,
    /// the anchor's account form, which v2 shares) over the test chain's
    /// validators; a wallet the chain holds no authorization of reads as
    /// none.
    #[test]
    fn a_seated_validator_reads_in_the_roster() {
        use chain_block::genesis::{entry0, roster, WalletList};
        use chain_block::testing::{authorization, validator, Keyed, NID};
        use chain_exec::tdh::TdhLeaf;
        use chain_tx::rules::{Rules, DAY_MS};
        let n0 = 20_769;
        let ws: Vec<_> = (0..3u8).map(validator).collect();
        let auths: Vec<_> =
            ws.iter().zip(0u8..).map(|(w, i)| authorization(w, 1, &[[0x10 + 2 * i; 48], [0x11 + 2 * i; 48]])).collect();
        let mut leaves: Vec<TdhLeaf> = ws
            .iter()
            .map(|w| TdhLeaf {
                wallet: w.address(),
                cid: [w.address()[0]; 32],
                identity_tdh: 100,
                wallet_tdh: 100,
                wallet_count: 1,
            })
            .collect();
        leaves.sort_by_key(|l| l.wallet);
        let schedule = entry0(&Rules::v1(NID), u64::from(n0) * DAY_MS).unwrap();
        let main = chain_tx::consensus::registry_domain();
        let built = roster(&NID, &main, &schedule, &auths, &WalletList { day: n0 - 1, leaves }, &Keyed).unwrap();
        let files = chain_block::anchor::GenesisFiles { reservations: None, roster: &built.bytes, schedule: &schedule };
        let a = chain_block::anchor::build(&NID, &main, &files, &Keyed).unwrap();
        let sched = chain_block::anchor::schedule_of(&NID, &schedule).unwrap();
        let rosters = Fixed(a.roster.clone());
        let r = Reading {
            head: &a.state,
            head_root: a.root,
            finalized: &a.state,
            finalized_root: a.root,
            schedule: &sched,
            rosters: &rosters,
            blocks: &chain_node::read::NoBlocks,
            tdh: None,
        };
        let s = seat(&r, n0, &ws[1].address()).unwrap().expect("seated");
        assert!(s.on_roster && s.from_genesis, "{s:?}");
        let own = |kid: &B32| (*kid == s.keys[0].1).then(|| "Mac mini".to_string());
        let v = seated_view(&ws[1].address(), &s, Some(n0), &own);
        assert_eq!(v.state, AuthorizationState::InRoster);
        assert_eq!((v.joins_day, v.full_weight_day, v.height, v.id), (Some(n0), Some(n0), Some(0), None));
        assert_eq!(v.auth_version, Some(1));
        assert_eq!((v.tdh.day, v.tdh.counted.as_deref(), v.tdh.wallet_tdh), (n0 - 1, Some("100"), None));
        assert_eq!(v.keys.len(), 2);
        assert!(v.keys.iter().all(|k| k.status == KeyStatus::Named && k.share == 1));
        assert_eq!(v.keys[0].name.as_deref(), Some("Mac mini"));
        // Both its keys seated today, none left out, nothing to wait for.
        assert!(v.keys.iter().all(|k| k.seated == Some(true)), "{:?}", v.keys);
        assert_eq!((v.seated_keys, v.named_from_day), (Some(vec![]), None));
        // Off the roster's day (a day with no Roster record), it is applied
        // but not in the roster, and its keys' seats aren't known.
        let later = seat(&r, n0 + 1, &ws[1].address()).unwrap().unwrap();
        assert!(!later.on_roster && later.from_genesis);
        let v = seated_view(&ws[1].address(), &later, Some(n0), &|_| None);
        assert_eq!(v.state, AuthorizationState::InBlock);
        assert!(v.keys.iter().all(|k| k.seated.is_none()));
        assert_eq!((v.seated_keys, v.named_from_day), (None, None));
        // A wallet the chain holds no authorization of.
        assert_eq!(seat(&r, n0, &[0x77; 20]).unwrap(), None);
    }

    /// How the route's node stands: a read or none, the roster lists the
    /// store holds or none, a head the schedule can place or not.
    #[derive(Clone, Copy)]
    struct Node {
        read: bool,
        lists: bool,
        placed: bool,
    }

    const WHOLE: Node = Node { read: true, lists: true, placed: true };

    fn route(with_read: bool) -> (EngineChainApi, Vec<chain_tx::testing::Wallet>, u32) {
        route_on(Node { read: with_read, ..WHOLE })
    }

    /// The route over a network announced at day `n0`, a read whose head is
    /// the anchor at slot 0, and a driver that reads the anchor's state,
    /// as `node` stands.
    fn route_on(node: Node) -> (EngineChainApi, Vec<chain_tx::testing::Wallet>, u32) {
        use chain_block::genesis::{entry0, roster, WalletList};
        use chain_block::testing::{authorization, validator, Keyed, NID};
        use chain_exec::tdh::TdhLeaf;
        use chain_node::read::{ChainRead, Point};
        use chain_tx::rules::{Rules, DAY_MS};
        let n0 = 20_769;
        let ws: Vec<_> = (0..3u8).map(validator).collect();
        let auths: Vec<_> =
            ws.iter().zip(0u8..).map(|(w, i)| authorization(w, 1, &[[0x10 + 2 * i; 48], [0x11 + 2 * i; 48]])).collect();
        let mut leaves: Vec<TdhLeaf> = ws
            .iter()
            .map(|w| TdhLeaf {
                wallet: w.address(),
                cid: [w.address()[0]; 32],
                identity_tdh: 100,
                wallet_tdh: 100,
                wallet_count: 1,
            })
            .collect();
        leaves.sort_by_key(|l| l.wallet);
        let schedule = entry0(&Rules::v1(NID), u64::from(n0) * DAY_MS).unwrap();
        let main = chain_tx::consensus::registry_domain();
        let built = roster(&NID, &main, &schedule, &auths, &WalletList { day: n0 - 1, leaves }, &Keyed).unwrap();
        let files = chain_block::anchor::GenesisFiles { reservations: None, roster: &built.bytes, schedule: &schedule };
        let a = chain_block::anchor::build(&NID, &main, &files, &Keyed).unwrap();
        let sched = Arc::new(chain_block::anchor::schedule_of(&NID, &schedule).unwrap());
        let mut info = dormant();
        info.network_id = Some(NID);
        info.start_day = Some(n0);
        info.state = node_api::chain::ChainState::Live;
        let api_info: crate::InfoFn = Arc::new(move || info.clone());
        if !node.read {
            return (EngineChainApi::new(Arc::new(|| None), api_info), ws, n0);
        }
        let lists: Arc<dyn chain_node::read::RosterRead + Send + Sync> =
            if node.lists { Arc::new(Fixed(a.roster.clone())) } else { Arc::new(NoLists) };
        // A schedule with no entry places no slot.
        let read_sched =
            if node.placed { sched.clone() } else { Arc::new(chain_tx::schedule::Schedule::new(Vec::new(), NID)) };
        let point = Point { root: a.root, slot: 0, height: 0, time_ms: u64::from(n0) * DAY_MS };
        let read = Arc::new(ChainRead {
            head: point,
            finalized: point,
            finalized_epoch: 0,
            finalized_tdh_day: 0,
            safe: point,
            safe_epoch: 0,
            above_final: Default::default(),
            base_fees: Vec::new(),
            schedule: read_sched,
            own: Arc::new(Vec::new()),
            accounts: Vec::new(),
            day: None,
            state_records: 0,
            index: Default::default(),
            at_ms: point.time_ms,
            days: Default::default(),
        });
        let state = Arc::new(a.state);
        let root = a.root;
        let ask: crate::AskFn = Arc::new(move |q| {
            q(&Reading {
                head: &*state,
                head_root: root,
                finalized: &*state,
                finalized_root: root,
                schedule: &sched,
                rosters: &*lists,
                blocks: &chain_node::read::NoBlocks,
                tdh: None,
            });
            true
        });
        (EngineChainApi::new(Arc::new(move || Some(read.clone())), api_info).with_ask(ask), ws, n0)
    }

    /// The cut gate's rule at the route: 404 only for a wallet the head's
    /// state holds no authorization of. With no read yet, or a roster list
    /// the node lacks, the view is unknown (503), so the page retries and
    /// offers a seated validator no first signature.
    #[test]
    fn the_view_is_unknown_without_a_read_and_absent_only_without_an_authorization() {
        let (no_read, ws, _) = route(false);
        let seated = h(&ws[1].address());
        assert_eq!(no_read.authorization(&seated), Err(ChainApiError::Unavailable), "no read: unknown, not 404");
        let (api, ws, n0) = route(true);
        let v = api.authorization(&h(&ws[1].address())).expect("seated");
        assert_eq!((v.state, v.joins_day), (AuthorizationState::InRoster, Some(n0)));
        assert_eq!(api.authorization(&h(&[0x77; 20])), Err(ChainApiError::NotFound), "no authorization: 404");
    }

    /// The gate's other two unknowns at the route: a head the schedule
    /// can't place, and a roster list the store lacks (a seat() error),
    /// each 503, never 404, for a seated validator and for any wallet.
    #[test]
    fn an_unplaced_head_or_a_missing_list_is_unknown_at_the_route() {
        let (unplaced, ws, _) = route_on(Node { placed: false, ..WHOLE });
        assert_eq!(unplaced.authorization(&h(&ws[1].address())), Err(ChainApiError::Unavailable));
        assert_eq!(unplaced.authorization(&h(&[0x77; 20])), Err(ChainApiError::Unavailable));
        let (listless, ws, _) = route_on(Node { lists: false, ..WHOLE });
        assert_eq!(listless.authorization(&h(&ws[1].address())), Err(ChainApiError::Unavailable));
    }

    /// No roster lists at all.
    struct NoLists;

    impl chain_node::read::RosterRead for NoLists {
        fn list(&self, _: u32, _: &B32) -> Option<&[chain_exec::consensus::RosterEntry]> {
            None
        }
    }

    /// A Roster record whose list the store lacks is no answer: 503, never
    /// "not on the roster" (in_block).
    #[test]
    fn a_missing_roster_list_is_unknown() {
        use chain_block::genesis::{entry0, roster, WalletList};
        use chain_block::testing::{authorization, validator, Keyed, NID};
        use chain_exec::tdh::TdhLeaf;
        use chain_tx::rules::{Rules, DAY_MS};
        let n0 = 20_769;
        let ws: Vec<_> = (0..2u8).map(validator).collect();
        let auths: Vec<_> = ws.iter().zip(0u8..).map(|(w, i)| authorization(w, 1, &[[0x10 + 2 * i; 48]])).collect();
        let mut leaves: Vec<TdhLeaf> = ws
            .iter()
            .map(|w| TdhLeaf {
                wallet: w.address(),
                cid: [w.address()[0]; 32],
                identity_tdh: 100,
                wallet_tdh: 100,
                wallet_count: 1,
            })
            .collect();
        leaves.sort_by_key(|l| l.wallet);
        let schedule = entry0(&Rules::v1(NID), u64::from(n0) * DAY_MS).unwrap();
        let main = chain_tx::consensus::registry_domain();
        let built = roster(&NID, &main, &schedule, &auths, &WalletList { day: n0 - 1, leaves }, &Keyed).unwrap();
        let files = chain_block::anchor::GenesisFiles { reservations: None, roster: &built.bytes, schedule: &schedule };
        let a = chain_block::anchor::build(&NID, &main, &files, &Keyed).unwrap();
        let sched = chain_block::anchor::schedule_of(&NID, &schedule).unwrap();
        let r = Reading {
            head: &a.state,
            head_root: a.root,
            finalized: &a.state,
            finalized_root: a.root,
            schedule: &sched,
            rosters: &NoLists,
            blocks: &chain_node::read::NoBlocks,
            tdh: None,
        };
        assert_eq!(seat(&r, n0, &ws[0].address()), Err(SeatError::NoRosterList(n0)), "the genesis day's list");
    }

    /// Why the genesis left a wallet out, at the route: 200 with state
    /// none and left_out for each of the ten reasons; a plain 404 for a
    /// wallet the list doesn't name; 503 first with no read, listed or not;
    /// a seated validator never reads its left_out.
    #[test]
    fn a_wallet_the_genesis_left_out_says_why() {
        use node_api::chain::{LeftOut, LeftOutReason as R};
        let reasons = [
            R::ZeroWeight,
            R::NoLeaf,
            R::NoGrant,
            R::NoKey,
            R::Stale,
            R::PooledKey,
            R::Tie,
            R::Void,
            R::Invalid,
            R::NotOnDailyRoster,
        ];
        let names = [
            "zero_weight",
            "no_leaf",
            "no_grant",
            "no_key",
            "stale",
            "pooled_key",
            "tie",
            "void",
            "invalid",
            "not_on_daily_roster",
        ];
        // The file's bytes 1 to 10 in that order; any other is Other.
        for (code, reason) in (1u8..).zip(reasons) {
            assert_eq!(left_out_reason(code), reason, "{code}");
        }
        for code in [0, 11, 255] {
            assert_eq!(left_out_reason(code), R::Other, "{code}");
        }
        let listed = |reason: R| -> crate::LeftOutFn {
            Arc::new(move |w: &[u8; 20]| {
                (*w == [0x77; 20] || *w == [0x78; 20]).then_some(LeftOut { reason, tdh_day: 20_768 })
            })
        };
        for (reason, name) in reasons.into_iter().zip(names) {
            let (api, _, _) = route(true);
            let api = api.with_left_out(listed(reason));
            let v = api.authorization(&h(&[0x77; 20])).expect("a left-out wallet answers");
            assert_eq!((v.state, v.left_out), (AuthorizationState::None, Some(LeftOut { reason, tdh_day: 20_768 })));
            assert_eq!((v.tdh.day, v.tdh.wallet_tdh.clone(), v.keys.len()), (20_768, None, 0));
            let json = serde_json::to_value(&v).unwrap();
            assert_eq!(json["left_out"], serde_json::json!({ "reason": name, "tdh_day": 20_768 }));
        }
        let (api, ws, _) = route(true);
        let api = api.with_left_out(listed(R::Tie));
        assert_eq!(api.authorization(&h(&[0x99; 20])), Err(ChainApiError::NotFound), "not listed: plain 404");
        assert_eq!(api.authorization(&h(&ws[1].address())).unwrap().left_out, None, "seated");
        // A wallet the genesis left out that an authorization has seated
        // since reads seated, its left_out not looked up (the C2 review's
        // L-c, mutant G5).
        let seated = ws[1].address();
        let (api, _, _) = route(true);
        let both: crate::LeftOutFn =
            Arc::new(move |w: &[u8; 20]| (*w == seated).then_some(LeftOut { reason: R::Stale, tdh_day: 20_768 }));
        let v = api.with_left_out(both).authorization(&h(&seated)).expect("seated");
        assert_eq!((v.state, v.left_out), (AuthorizationState::InRoster, None), "listed and seated: seated");
        let (no_read, _, _) = route(false);
        let no_read = no_read.with_left_out(listed(R::Tie));
        assert_eq!(no_read.authorization(&h(&[0x77; 20])), Err(ChainApiError::Unavailable), "503 first");
    }

    /// An authorization naming no keys is the holder taking the account
    /// off: Left, from the day it took effect. A lapse, off the roster
    /// with keys still named, isn't.
    #[test]
    fn an_empty_authorization_reads_left_and_a_lapse_does_not() {
        let gone = Seat {
            auth_version: 3,
            weight: 0,
            weight_day: 20_770,
            keys: vec![([0x10; 48], [0x10; 32], 10_000, false)],
            on_roster: false,
            roster_keys: None,
            seating: NamedSeating::default(),
            from_genesis: false,
            named: 0,
            auth_day: 20_775,
            seat_block: None,
            seat_from_tdh_day: None,
            seat_unread: false,
        };
        let v = seated_view(&[0x55; 20], &gone, Some(20_769), &|_| None);
        assert_eq!((v.state, v.left_day), (AuthorizationState::Left, Some(20_775)));
        let lapsed = Seat { named: 1, keys: vec![([0x10; 48], [0x10; 32], 10_000, true)], ..gone };
        let v = seated_view(&[0x55; 20], &lapsed, Some(20_769), &|_| None);
        assert_eq!((v.state, v.left_day), (AuthorizationState::InBlock, None));
    }

    /// A key change on the roster's account: the authorization names a
    /// new key while today's roster, fixed the day before, seats the old
    /// one. The view says which key is seated, the old key it no longer
    /// lists, and the day the new one is seated from.
    #[test]
    fn a_new_key_reads_unseated_until_the_roster_seats_it() {
        let (old, new, kept) = ([0x20; 48], [0x21; 48], [0x22; 48]);
        let id = |pk: &[u8; 48]| [pk[0]; 32];
        // On today's roster with the old key and a kept one; the latest
        // authorization names the new key and the kept one, and dropped
        // nothing it lists: the old key is gone from its list.
        let s = Seat {
            auth_version: 4,
            weight: 9,
            weight_day: 20_779,
            keys: vec![(new, id(&new), 5_000, true), (kept, id(&kept), 5_000, true)],
            on_roster: true,
            roster_keys: Some(vec![(old, id(&old)), (kept, id(&kept))]),
            seating: NamedSeating { from_day: Some(20_781), seat: Some(NamedSeat::Pending), missing: vec![] },
            from_genesis: false,
            named: 2,
            auth_day: 20_780,
            seat_block: None,
            seat_from_tdh_day: None,
            seat_unread: false,
        };
        let v = seated_view(&[0x55; 20], &s, Some(20_769), &|_| None);
        assert_eq!(v.state, AuthorizationState::InRoster, "the account is on today's roster");
        let seats: Vec<_> = v.keys.iter().map(|k| (k.pubkey.clone(), k.seated)).collect();
        assert_eq!(seats, [(h(&new), Some(false)), (h(&kept), Some(true))]);
        assert_eq!(v.seated_keys, Some(vec![SeatedKey { code: key_code(&old), pubkey: h(&old) }]));
        assert_eq!(
            (v.named_from_day, v.named_seat, v.named_left_out.clone()),
            (Some(20_781), Some(NamedSeat::Pending), None)
        );
        let j = serde_json::to_value(&v).unwrap();
        assert_eq!((j["keys"][0]["seated"].clone(), j["named_from_day"].clone()), (false.into(), 20_781.into()));
        assert_eq!(j["named_seat"], "pending");
        // A fix after it left the new key out: which one, and no day.
        let left = Seat {
            seating: NamedSeating { from_day: None, seat: Some(NamedSeat::LeftOut), missing: vec![id(&new)] },
            ..s
        };
        let v = seated_view(&[0x55; 20], &left, Some(20_769), &|_| None);
        assert_eq!((v.named_from_day, v.named_seat), (None, Some(NamedSeat::LeftOut)));
        assert_eq!(v.named_left_out, Some(vec![SeatedKey { code: key_code(&new), pubkey: h(&new) }]));
        assert_eq!(serde_json::to_value(&v).unwrap()["named_seat"], "left_out");
        // Rule version 12's reasons reach the view as the page's words;
        // with none, the fields are absent.
        assert!(serde_json::to_value(&v).unwrap().get("seat_block").is_none());
        // A reason the node couldn't read: seat_block unread, never absent.
        let unread = seated_view(&[0x55; 20], &Seat { seat_unread: true, ..left.clone() }, None, &|_| None);
        assert_eq!(serde_json::to_value(&unread).unwrap()["seat_block"], "unread");
        use chain_exec::consensus::roster::SeatBlock as B;
        for (b, word) in [
            (B::NotNamed, "not_named"),
            (B::NoneNamed, "none_named"),
            (B::TwoIdentities, "two_identities"),
            (B::JoinedSinceTdh, "joined_since_tdh"),
            (B::UnboundStale, "unbound_stale"),
            (B::KeyFenced, "key_fenced"),
            (B::ClusterTooLarge, "cluster_too_large"),
        ] {
            let from = (b == B::JoinedSinceTdh).then_some(20_781);
            let v = seated_view(
                &[0x55; 20],
                &Seat { seat_block: Some(b), seat_from_tdh_day: from, ..left.clone() },
                None,
                &|_| None,
            );
            let j = serde_json::to_value(&v).unwrap();
            assert_eq!(j["seat_block"], word);
            assert_eq!(j.get("seat_from_tdh_day").cloned(), from.map(Into::into));
        }
    }

    /// Rule version 12's reason at the head (`seat_block`), from the
    /// roster's own rule over the account's identity: none before rule
    /// version 12; under it, none_named for an identity with a policy and
    /// no seat named, not_named when it names another account, and none
    /// when it names this one or has no policy.
    #[test]
    fn rule_version_12s_reason_reads_the_identitys_records() {
        use chain_exec::consensus::roster::SeatBlock as B;
        use chain_tx::schedule::{Entry, Schedule};
        let nid = chain_tx::ids::NETWORK_ID_VALIDATOR_2;
        let base = Schedule::new(vec![Entry::new(1, chain_tx::rules::Rules::v1(nid).params(), 0, 0)], nid);
        let v12 = base.clone().map_rule_sets(|r| r.clone().into_control_preview(0).with_seat());
        let v11 = base.map_rule_sets(|r| r.clone().into_control_preview(0));
        let (p, w, other) = ([0x61; 32], [0x62; 20], [0x63; 20]);
        let account = address_word(&w);
        let mut s = chain_state::State::new();
        typed::put(&mut s, &keys::meta(), &chain_exec::typed::Meta { tdh_cycle_current: 8 }).unwrap();
        let pr = chain_exec::typed::Principal { kind: 1, status: 1, anchor: w, wallets: 2, ..Default::default() };
        typed::put(&mut s, &keys::principal(&p), &pr).unwrap();
        chain_exec::membership::write_binding_blind(&mut s, &p, &w, chain_exec::membership::VIA_IMPORTED, 0, 1)
            .unwrap();
        chain_exec::membership::write_binding_blind(&mut s, &p, &other, chain_exec::membership::VIA_IMPORTED, 1, 1)
            .unwrap();
        let block = |s: &chain_state::State, sc: &Schedule| seat_block(s, sc, None, 1, &account).unwrap().0;
        assert_eq!(block(&s, &v12), None, "no policy: rule version 2's order");
        // Lists the node holds but can't read for the day Meta names (its
        // TdhDay absent here): an error, which the view says as unread.
        let held = chain_exec::tdh::HeldLists::new();
        let tdh: Option<&dyn chain_exec::tdh::TdhInputs> = Some(&held);
        assert!(seat_block(&s, &v12, tdh, 1, &account).is_err(), "a reason the node can't read");
        let rule = || vec![chain_tx::shared::PolicyNode::new(1, vec![], vec![0])];
        let pol = chain_tx::shared::Policy::from_rules(
            vec![chain_tx::shared::PolicyMember { kind: 1, id: account }],
            vec![(1, rule()), (2, rule())],
        );
        let rec = chain_exec::typed::AccountPolicy { policy: pol, pending: None, seq: 0 };
        chain_exec::policy::put(&mut s, &p, &rec).unwrap();
        assert_eq!(block(&s, &v12), Some(B::NoneNamed));
        assert_eq!(block(&s, &v11), None, "before rule version 12");
        let name = |s: &mut chain_state::State, a: [u8; 20]| {
            let seat = chain_exec::typed::ValidatorSeat { account: address_word(&a), set_height: 3 };
            typed::put(s, &keys::validator_seat(&p), &seat).unwrap();
        };
        name(&mut s, other);
        assert_eq!(block(&s, &v12), Some(B::NotNamed));
        name(&mut s, w);
        assert_eq!(block(&s, &v12), None, "the named account");
    }

    /// The named keys' seat (8.1's fix at rosterFixMs, 22:00 UTC here),
    /// from the rosters alone: none when all are seated today, when it
    /// names none, when the account isn't on today's roster or today's
    /// roster is unread; fixed once tomorrow's fixed roster lists them all;
    /// pending until the fix after the authorization has run, from the day
    /// after it; left out once that fix ran without them, naming which.
    #[test]
    fn the_named_keys_are_pending_fixed_or_left_out_by_the_rosters() {
        let (n, m, k) = ([1; 32], [2; 32], [3; 32]);
        let today = 20_780u32;
        let fix = 79_200_000u32;
        let at = |day: u32, ms: u64| u64::from(day) * DAY_MS + ms;
        let seated = [([0; 48], n)];
        let f = |named: &[B32], seated: Option<&[([u8; 48], B32)]>, tomorrow: Option<&[B32]>, t: u64| {
            let s = named_seat(named, today, seated, tomorrow, t, Some(fix));
            (s.from_day, s.seat, s.missing)
        };
        let none = (None, None, vec![]);
        let pending = |d: u32| (Some(d), Some(NamedSeat::Pending), vec![]);
        let fixed = |d: u32| (Some(d), Some(NamedSeat::Fixed), vec![]);
        let left = |missing: Vec<B32>| (None, Some(NamedSeat::LeftOut), missing);
        assert_eq!(f(&[n], Some(&seated), None, at(today, 0)), none, "seated today");
        assert_eq!(f(&[], Some(&seated), None, at(today, 0)), none, "names none");
        assert_eq!(f(&[m], None, None, at(today, 0)), none, "today's roster unread");
        assert_eq!(f(&[m], Some(&[]), Some(&[m]), at(today, 0)), none, "not on today's roster: no key change");
        // Before tonight's fix: pending, from tomorrow; at or after it,
        // from the day after.
        assert_eq!(f(&[m], Some(&seated), None, at(today, 3_600_000)), pending(today + 1));
        assert_eq!(f(&[m], Some(&seated), None, at(today, u64::from(fix))), pending(today + 2));
        assert_eq!(f(&[m], Some(&seated), None, at(today, 80_000_000)), pending(today + 2));
        // Tomorrow's fixed roster lists it: fixed, from tomorrow.
        assert_eq!(f(&[m], Some(&seated), Some(&[n, m]), at(today, 3_600_000)), fixed(today + 1));
        // Tomorrow fixed without it, after the authorization: left out, the
        // whole key; one key of two named, the missing one alone.
        assert_eq!(f(&[m], Some(&seated), Some(&[n]), at(today, 3_600_000)), left(vec![m]));
        assert_eq!(f(&[m, k], Some(&seated), Some(&[n, k]), at(today, 3_600_000)), left(vec![m]));
        assert_eq!(f(&[m, k], Some(&seated), Some(&[n]), at(today, 3_600_000)), left(vec![m, k]));
        // An authorization after tonight's fix: tomorrow's fixed roster
        // came before it, so pending until the next night's fix; unless
        // that roster lists every named key already (an earlier
        // authorization named them): fixed.
        assert_eq!(f(&[m], Some(&seated), Some(&[n]), at(today, 80_000_000)), pending(today + 2));
        assert_eq!(f(&[m], Some(&seated), Some(&[n, m]), at(today, 80_000_000)), fixed(today + 1));
        // Yesterday's, after its fix: tonight's fix takes it, pending.
        assert_eq!(f(&[m], Some(&seated), None, at(today - 1, 80_000_000)), pending(today + 1));
        // Two days back, before its fix: today's roster saw it and left the
        // key out.
        assert_eq!(f(&[m], Some(&seated), None, at(today - 2, 3_600_000)), left(vec![m]));
        // With tomorrow's fixed roster read, it names the keys that roster
        // leaves out, not today's: one more seated tomorrow (the weight
        // grew), or one fewer (it fell).
        let (n2, n3) = (n, [4; 32]);
        let named3 = [n2, m, n3];
        assert_eq!(f(&named3, Some(&seated), Some(&[n2, m]), at(today - 2, 3_600_000)), left(vec![n3]));
        let seated2 = [([0; 48], n2), ([0; 48], m)];
        assert_eq!(f(&named3, Some(&seated2), Some(&[n2]), at(today - 2, 3_600_000)), left(vec![m, n3]));
        // No rule set at its time: unknown.
        assert_eq!(named_seat(&[m], today, Some(&seated), None, at(today, 0), None), NamedSeating::default());
    }

    /// seat() over a key change written to the head's state: today's
    /// roster seats the old key and a kept one; the authorization, applied
    /// at 01:00 today, names a new key and the kept one and no longer lists
    /// the old. Pending from tomorrow before tonight's fix; fixed once
    /// tomorrow's roster is fixed and lists it; left out when it is fixed
    /// without it, naming it; the same answers read again, as after a
    /// restart. Then an authorization at 23:00, after tonight's fix: pending
    /// from the day after tomorrow, through tomorrow, until that night's
    /// fix lists it.
    #[test]
    fn seat_reads_a_key_change_from_the_state() {
        use chain_block::genesis::entry0;
        use chain_block::testing::NID;
        use chain_exec::consensus::RosterEntry;
        use chain_exec::typed::BlsKey;
        use chain_tx::rules::Rules;
        use std::collections::BTreeMap;
        struct Lists(BTreeMap<u32, (B32, Vec<RosterEntry>)>);
        impl chain_node::read::RosterRead for Lists {
            fn list(&self, day: u32, root: &B32) -> Option<&[RosterEntry]> {
                self.0.get(&day).filter(|(r, _)| r == root).map(|(_, l)| l.as_slice())
            }
        }
        let n0 = 20_769u32;
        let today = n0 + 10;
        let wallet = [0x55; 20];
        let account = address_word(&wallet);
        let (old, new, kept) = ([0x20u8; 48], [0x21u8; 48], [0x22u8; 48]);
        let id = |pk: &[u8; 48]| [pk[0]; 32];
        let mut st = chain_state::State::new();
        let t = u64::from(today) * DAY_MS + 3_600_000;
        let va = ValidatorAuth {
            auth_version: 4,
            auth_day: today,
            keys: 2,
            listed: 2,
            authorized_ms: t,
            ..Default::default()
        };
        typed::put(&mut st, &keys::validator_auth(&account), &va).unwrap();
        for (i, pk) in [new, kept].iter().enumerate() {
            let i = i as u8;
            typed::put(&mut st, &keys::key_auth_at(&account, i), &KeyAuthAt { key_id: id(pk) }).unwrap();
            let ka = KeyAuth {
                account,
                pubkey: BlsKey(*pk),
                share: 5_000,
                status: KeyAuth::NAMED,
                changed_day: today,
                index: i,
            };
            typed::put(&mut st, &keys::key_auth(&id(pk)), &ka).unwrap();
        }
        let entry =
            |pk: &[u8; 48]| RosterEntry { key_id: id(pk), pubkey: *pk, account, weight: 5, first: false, active: true };
        let mut lists = BTreeMap::new();
        let mut roster = |st: &mut chain_state::State, day: u32, l: Vec<RosterEntry>| {
            let root = [day as u8; 32];
            let rec = Roster { roster_root: root, keys: l.len() as u32, w: 10, x: 10, ..Roster::default() };
            typed::put(st, &keys::roster(day), &rec).unwrap();
            lists.insert(day, (root, l));
        };
        roster(&mut st, today, vec![entry(&old), entry(&kept)]);
        let schedule = entry0(&Rules::v1(NID), u64::from(n0) * DAY_MS).unwrap();
        let sched = chain_block::anchor::schedule_of(&NID, &schedule).unwrap();
        let read = |st: &chain_state::State, lists: &Lists| {
            let r = Reading {
                head: st,
                head_root: [0; 32],
                finalized: st,
                finalized_root: [0; 32],
                schedule: &sched,
                rosters: lists,
                blocks: &chain_node::read::NoBlocks,
                tdh: None,
            };
            seat(&r, today, &wallet).unwrap().expect("an authorization")
        };
        let s = read(&st, &Lists(lists.clone()));
        assert!(s.on_roster);
        let seating_of = |s: &Seat| (s.seating.from_day, s.seating.seat, s.seating.missing.clone());
        assert_eq!(seating_of(&s), (Some(today + 1), Some(NamedSeat::Pending), vec![]), "before tonight's fix");
        assert_eq!(read(&st, &Lists(lists.clone())), s, "read again, as after a restart: the same");
        let v = seated_view(&wallet, &s, Some(n0), &|_| None);
        let seats: Vec<_> = v.keys.iter().map(|k| (k.pubkey.clone(), k.seated)).collect();
        assert_eq!(seats, [(h(&new), Some(false)), (h(&kept), Some(true))]);
        assert_eq!(v.seated_keys, Some(vec![SeatedKey { code: key_code(&old), pubkey: h(&old) }]));
        // Tomorrow fixed and listing both named keys: tomorrow.
        let mut fixed = lists.clone();
        fixed.insert(today + 1, ([0xf1; 32], vec![entry(&new), entry(&kept)]));
        let mut st2 = st.fork();
        let rec = Roster { roster_root: [0xf1; 32], keys: 2, w: 10, x: 10, ..Roster::default() };
        typed::put(&mut st2, &keys::roster(today + 1), &rec).unwrap();
        assert_eq!(seating_of(&read(&st2, &Lists(fixed.clone()))), (Some(today + 1), Some(NamedSeat::Fixed), vec![]));
        // Fixed without the new key, after the authorization: the fix left
        // it out, which the view names; no day to promise.
        fixed.insert(today + 1, ([0xf1; 32], vec![entry(&kept)]));
        let s = read(&st2, &Lists(fixed.clone()));
        assert_eq!(seating_of(&s), (None, Some(NamedSeat::LeftOut), vec![id(&new)]));
        let v = seated_view(&wallet, &s, Some(n0), &|_| None);
        assert_eq!(v.named_left_out, Some(vec![SeatedKey { code: key_code(&new), pubkey: h(&new) }]));
        assert_eq!(read(&st2, &Lists(fixed.clone())), s, "read again, as after a restart: the same");
        // An authorization at 23:00, after tonight's fix: tomorrow's roster,
        // fixed at 22:00, came before it and doesn't list the new key.
        let late = ValidatorAuth { authorized_ms: u64::from(today) * DAY_MS + 82_800_000, ..va };
        typed::put(&mut st2, &keys::validator_auth(&account), &late).unwrap();
        let s = read(&st2, &Lists(fixed.clone()));
        assert_eq!(seating_of(&s), (Some(today + 2), Some(NamedSeat::Pending), vec![]), "the day after tomorrow");
        // Tomorrow, before that night's fix: still pending.
        let read_on = |st: &chain_state::State, lists: &Lists, day: u32| {
            let r = Reading {
                head: st,
                head_root: [0; 32],
                finalized: st,
                finalized_root: [0; 32],
                schedule: &sched,
                rosters: lists,
                blocks: &chain_node::read::NoBlocks,
                tdh: None,
            };
            seat(&r, day, &wallet).unwrap().expect("an authorization")
        };
        let mut tomorrow = fixed.clone();
        tomorrow.insert(today + 1, ([0xf1; 32], vec![entry(&old), entry(&kept)]));
        let rec = Roster { roster_root: [0xf1; 32], keys: 2, w: 10, x: 10, ..Roster::default() };
        typed::put(&mut st2, &keys::roster(today + 1), &rec).unwrap();
        let s = read_on(&st2, &Lists(tomorrow.clone()), today + 1);
        assert_eq!(seating_of(&s), (Some(today + 2), Some(NamedSeat::Pending), vec![]));
        // That night's fix lists it: fixed, from the day after tomorrow.
        tomorrow.insert(today + 2, ([0xf2; 32], vec![entry(&new), entry(&kept)]));
        let rec = Roster { roster_root: [0xf2; 32], keys: 2, w: 10, x: 10, ..Roster::default() };
        typed::put(&mut st2, &keys::roster(today + 2), &rec).unwrap();
        let s = read_on(&st2, &Lists(tomorrow), today + 1);
        assert_eq!(seating_of(&s), (Some(today + 2), Some(NamedSeat::Fixed), vec![]));
    }
}
