//! The genesis tools (CHAIN-SPEC 3.5, 4.7 and 8.1): what the release
//! tooling writes rule version 1's two genesis files with.
//!
//! - `entry0`: the file `schedule`, a ScheduleFile v1 holding entry 0
//!   alone (3.5): rule version 1 with every key its rule set registers,
//!   slot 0 at T0, no program IDs. T0 is a whole number of epochs into its
//!   UTC day, before that day's roster fix less one epoch (`t0_fault`).
//! - `roster`: the file `roster`, 8.1's RosterFile v1, from the signed
//!   authorizations and a TDH day's wallet list. The file holds one account
//!   a wallet. Each weight is 8.1's rule over the list, the identity's TDH
//!   (`chain_exec::consensus::weight::address_weight`), and a wallet whose
//!   weight is 0 is left out unchecked, since a GenesisAccount's weight is
//!   positive. The accounts are ascending. Each authorization is first
//!   checked alone, as the anchor applies it, so one run lists every one
//!   refused; the file then goes through the anchor every node builds
//!   (`anchor::build`), which also finds a key two accounts name. So each
//!   authorization meets chain-exec's own checks: 1 to 5 and 10, which 8.1
//!   asks of the release tooling, and the others the anchor applies, and a
//!   file `roster` returns is one every node builds its anchor from.
//! - `left_out`: the genesis file `left-out`, each wallet the daily grants
//!   name that the first roster doesn't seat, with why.
//!
//! Each refuses with the rule its input breaks (`Refusal`). Nothing here
//! reads a clock or a file.

use std::collections::BTreeMap;

use chain_exec::consensus::auth::AnchorRefused;
use chain_exec::consensus::weight::address_weight;
use chain_exec::consensus::Bls;
use chain_exec::tdh::{as_read, DayLists, HeldLists, Lists, TdhInputs, TdhLeaf};
use chain_exec::ExecError;
use chain_tx::codes::{self, Reject};
use chain_tx::consensus::{Authorization, GenesisAccount, RosterFile, MAX_GENESIS_ACCOUNTS};
use chain_tx::hash::{hex, B32};
use chain_tx::rules::{Rules, DAY_MS};
use chain_tx::schedule::{encode_schedule_file, Entry};

use crate::anchor::{self, AnchorFault, GenesisFiles};

/// A TDH day's wallet list (5.2), ascending by wallet: the list the node
/// computes daily, whose root the day's certificate carries.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WalletList {
    pub day: u32,
    pub leaves: Vec<TdhLeaf>,
}

/// Why a wallet that signed an authorization is not in the file: its
/// weight on the list's day is 0. Its authorization is not checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Weightless {
    /// The wallet has no leaf in the list.
    NoLeaf,
    /// The wallet's identity has no TDH on the day, or, when its leaf reads
    /// alone, the wallet has none.
    NoTdh,
}

/// A wallet left out of the file, and why.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LeftOut {
    pub wallet: [u8; 20],
    pub why: Weightless,
}

/// The genesis file `roster` and what the release tooling reports beside
/// it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Roster {
    pub file: RosterFile,
    /// The file's bytes, as the release ships them.
    pub bytes: Vec<u8>,
    /// The wallets whose weight is 0, ascending.
    pub left_out: Vec<LeftOut>,
    /// The wallet list's root (5.2), to compare with the day's certificate.
    pub wallet_root: B32,
    /// The genesis day N0, entry 0's: the file's `tdhDay` is a day before
    /// it, whose TDH is known at the cut.
    pub genesis_day: u32,
    /// The anchor the files give: `genesisFilesRoot` (4.7), the anchor
    /// block's root and `chainActivationId` (3.5).
    pub genesis_files_root: B32,
    pub anchor_root: B32,
    pub chain_activation_id: B32,
}

/// Why an authorization can't be in the first roster (8.1, "The first
/// roster"): no principal exists at the anchor, so every authorization has
/// `principal` zero, names at least one key and has no limited key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotGenesis {
    Principal,
    NoKey,
    LimitedKey,
}

/// Why one authorization is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// The wallet signed two: the file holds one account a wallet, so the
    /// tooling is given the latest.
    TwoForOneWallet,
    /// One the first roster can't hold.
    NotGenesis(NotGenesis),
    /// One the anchor refuses, with P61's code and detail: one of 8.1's
    /// checks, or the AUTH item's bounds.
    Check(Reject),
}

/// One refused authorization: its wallet and why.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fault {
    pub wallet: [u8; 20],
    pub why: Why,
}

/// What a genesis tool refuses, with the rule broken.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Entry 0 is rule version 1 (3.5).
    RuleVersion(u32),
    /// T0 breaks 3.5's rule for it (`t0_fault`).
    BadT0 { t0_ms: u64, why: String },
    /// The schedule file is not entry 0 alone, valid under 3.3 and 3.4:
    /// chain-tx's faults, as the anchor reports them.
    Schedule(String),
    /// The wallet list breaks 5.2: it is not strictly ascending, or a
    /// cluster's leaves are not its `walletCount`.
    Wallets(&'static str),
    /// No authorization has weight: a file with no account gives no
    /// roster.
    NoAccount,
    /// More accounts with weight than RosterFile v1 holds (13,796). The
    /// count refuses before any account is checked, so no account's
    /// finding is listed with it.
    TooManyAccounts { accounts: usize },
    /// The wallet list's day, the file's `tdhDay`, is not a finished day
    /// before the genesis day: the anchor refuses a RosterFile, v1 or v2,
    /// whose `tdhDay` is entry 0's day or later (3.5, the spec lane's
    /// ruling of 11 Nov).
    WalletDay { day: u32, genesis_day: u32 },
    /// Every refused account, ascending by wallet, each once.
    Authorizations(Vec<Fault>),
    /// The anchor stopped for another reason.
    Anchor(String),
}

/// At the anchor, 8.1's check that gives `r`, by its code; `None` for a
/// code no single check gives, such as the AUTH item's bounds. Every
/// genesis authorization names keys, so 0x2C11 AUTH_KEYS there is check
/// 2's; a block's empty list that revokes nothing gives it at check 7.
pub fn check_of(r: &Reject) -> Option<u8> {
    let field = r.detail >> 16;
    Some(match r.code {
        codes::FIELD_RULE if field == 6 => 1,
        codes::FIELD_RULE if field == 8 => 3,
        codes::AUTH_KEYS => 2,
        codes::BAD_SIGNATURE | codes::NONCANONICAL_SIGNATURE => 4,
        codes::AUTH_POP => 5,
        codes::AUTH_ACCOUNT => 6,
        codes::AUTH_VERSION => 7,
        codes::AUTH_DAY => 8,
        codes::AUTH_NO_TDH => 9,
        codes::KEY_NAMED | codes::KEY_CHANGED | codes::KEY_BARRED => 10,
        codes::AUTH_GRANT_SEEN => 11,
        codes::AUTH_LIST_FULL => 12,
        _ => return None,
    })
}

impl std::fmt::Display for Fault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let wallet = hex(&self.wallet);
        match self.why {
            Why::TwoForOneWallet => {
                write!(f, "{wallet}: two authorizations of one wallet; the file holds one account a wallet (8.1)")
            }
            Why::NotGenesis(why) => {
                let rule = match why {
                    NotGenesis::Principal => "an authorization with principal zero",
                    NotGenesis::NoKey => "an authorization that names at least one key",
                    NotGenesis::LimitedKey => "an authorization with no limited key",
                };
                write!(f, "{wallet}: the first roster holds only {rule} (8.1, \"The first roster\")")
            }
            Why::Check(reject) => {
                let (field, item) = (reject.detail >> 16, reject.detail & 0xFFFF);
                match check_of(&reject) {
                    Some(n) => write!(f, "{wallet}: 8.1 check {n}: {reject}, field {field} item {item}"),
                    None => write!(f, "{wallet}: {reject}, field {field} item {item} (8.1, the AUTH item)"),
                }
            }
        }
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refusal::RuleVersion(v) => write!(f, "entry 0 is rule version 1, not {v} (3.5)"),
            Refusal::BadT0 { t0_ms, why } => write!(f, "T0 {t0_ms} ms: {why} (3.5)"),
            Refusal::Schedule(why) => write!(f, "the schedule file is not entry 0 alone under 3.3 and 3.4: {why}"),
            Refusal::Wallets(why) => write!(f, "the wallet list breaks 5.2: {why}"),
            Refusal::NoAccount => {
                write!(f, "no authorization has weight on the list's day, so there is no roster (8.1)")
            }
            Refusal::WalletDay { day, genesis_day } => {
                write!(f, "the wallet list's day {day} is not before the genesis day {genesis_day} (3.5)")
            }
            Refusal::TooManyAccounts { accounts } => {
                write!(f, "{accounts} accounts, past RosterFile v1's {MAX_GENESIS_ACCOUNTS} (8.1)")
            }
            Refusal::Authorizations(faults) => {
                let n = faults.len();
                write!(f, "{n} {} refused", if n == 1 { "authorization" } else { "authorizations" })?;
                for x in faults {
                    write!(f, "; {x}")?;
                }
                Ok(())
            }
            Refusal::Anchor(why) => write!(f, "the anchor stopped: {why}"),
        }
    }
}

impl std::error::Error for Refusal {}

fn schedule_refused(f: AnchorFault) -> Refusal {
    match f {
        AnchorFault::Schedule(why) => Refusal::Schedule(why),
        other => Refusal::Anchor(format!("{other:?}")),
    }
}

fn wallets_refused(e: ExecError) -> Refusal {
    match e {
        ExecError::Input(why) => Refusal::Wallets(why),
        other => Refusal::Anchor(format!("{other:?}")),
    }
}

/// What is wrong with T0 under `rules` (3.5, the lane's ruling of 11 Nov):
/// it is a whole number of epochs (`slotMs` x `slotsPerEpoch`) into its UTC
/// day, so the day's epochs start where a day start's would, and it comes
/// strictly before that day's `rosterFixMs` less one epoch, so the
/// anchor's roster is the day's and the next day's fix runs on it (3.3's
/// rule 2). A day start passes. `None` when T0
/// keeps the rule.
pub fn t0_fault(rules: &Rules, t0_ms: u64) -> Option<String> {
    let epoch = u64::from(rules.slot_ms) * u64::from(rules.slots_per_epoch);
    if epoch == 0 {
        return Some("an epoch of 0 ms".into());
    }
    let into = t0_ms % DAY_MS;
    if !into.is_multiple_of(epoch) {
        return Some(format!("{into} ms into its UTC day, not a whole number of {epoch} ms epochs"));
    }
    let fix = u64::from(rules.roster_fix_ms);
    if into.checked_add(epoch).is_none_or(|end| end >= fix) {
        return Some(format!("{into} ms into its UTC day, not before the day's roster fix at {fix} ms less one epoch"));
    }
    None
}

/// The genesis file `schedule`: a ScheduleFile v1 holding entry 0 alone
/// (3.5), every key `rules` registers at its value, slot 0 at `t0_ms`. A
/// release's `rules` are `Rules::v1(networkId)`, with `issuanceStartDay`
/// T0's day; a devnet may change their values within 3.2's rules. T0 keeps
/// `t0_fault`'s rule, and the file is checked as the anchor checks it, so
/// `Schedule::check`'s faults refuse it too. Until the core crates take
/// the mid-day rule, that check still refuses a T0 that is no day start.
pub fn entry0(rules: &Rules, t0_ms: u64) -> Result<Vec<u8>, Refusal> {
    if rules.version != 1 {
        return Err(Refusal::RuleVersion(rules.version));
    }
    if let Some(why) = t0_fault(rules, t0_ms) {
        return Err(Refusal::BadT0 { t0_ms, why });
    }
    let e = Entry::new(1, rules.params(), 0, t0_ms);
    let bytes = encode_schedule_file(&[e]).map_err(|e| Refusal::Schedule(format!("{e:?}")))?;
    anchor::schedule_of(&rules.network_id, &bytes).map_err(schedule_refused)?;
    Ok(bytes)
}

/// The genesis file `roster` of network `network_id` (8.1) from the
/// signed `authorizations` and the wallet list of a TDH day, whose day is
/// the file's `tdhDay`. `schedule` is the genesis file `schedule`, whose
/// entry 0 gives the rule values the checks read. `bls` checks the keys
/// and their possession proofs, as a node's does. Each authorization is
/// signed under `network_id` and `registry_domain`, the network family's
/// that the network's nodes are given (`anchor::build`): from rc.18 a
/// chain authorization's wallet signature binds both.
pub fn roster(
    network_id: &B32,
    registry_domain: &B32,
    schedule: &[u8],
    authorizations: &[Authorization],
    wallets: &WalletList,
    bls: &dyn Bls,
) -> Result<Roster, Refusal> {
    let sched = anchor::schedule_of(network_id, schedule).map_err(schedule_refused)?;
    let gap = || Refusal::Schedule("no entry 0".into());
    let genesis_day = u32::try_from(sched.entries().first().ok_or_else(gap)?.activation_time_ms / DAY_MS)
        .map_err(|_| Refusal::Schedule("a genesis day past 2^32".into()))?;
    if wallets.day >= genesis_day {
        return Err(Refusal::WalletDay { day: wallets.day, genesis_day });
    }
    let mut held = HeldLists::new();
    let lists = Lists { leaves: wallets.leaves.clone(), ..Lists::default() };
    let day = held.insert_lists(wallets.day, lists).map_err(wallets_refused)?;

    let mut faults = Vec::new();
    let mut by_wallet: BTreeMap<[u8; 20], Vec<&Authorization>> = BTreeMap::new();
    for a in authorizations {
        by_wallet.entry(a.wallet).or_default().push(a);
    }
    // Each wallet's weight first, so a count past the file's bound refuses
    // before any signature is checked.
    let (mut weighted, mut left_out) = (Vec::new(), Vec::new());
    for (wallet, auths) in by_wallet {
        let weight = address_weight(&held, &day, &wallet).map_err(wallets_refused)?;
        if weight == 0 {
            let leaf = held.leaf(&day, &wallet).map_err(wallets_refused)?;
            let why = if leaf.is_none() { Weightless::NoLeaf } else { Weightless::NoTdh };
            left_out.push(LeftOut { wallet, why });
        } else if auths.len() > 1 {
            faults.push(Fault { wallet, why: Why::TwoForOneWallet });
        } else {
            weighted.push(GenesisAccount { auth: auths[0].clone(), weight });
        }
    }
    if weighted.is_empty() && faults.is_empty() {
        return Err(Refusal::NoAccount);
    }
    if weighted.len() + faults.len() > MAX_GENESIS_ACCOUNTS as usize {
        return Err(Refusal::TooManyAccounts { accounts: weighted.len() + faults.len() });
    }
    // Each authorization alone, as the anchor applies it.
    let mut accounts = Vec::with_capacity(weighted.len());
    for ga in weighted {
        let a = &ga.auth;
        let not = if a.principal != [0; 32] {
            Some(NotGenesis::Principal)
        } else if a.keys.is_empty() {
            Some(NotGenesis::NoKey)
        } else if a.limited().is_some() {
            Some(NotGenesis::LimitedKey)
        } else {
            None
        };
        let why = match not {
            Some(n) => Some(Why::NotGenesis(n)),
            None => match a.encode() {
                Err(reject) => Some(Why::Check(reject)),
                Ok(_) => anchor::check_alone(&sched, &ga, wallets.day, registry_domain, bls)
                    .map_err(|f| Refusal::Anchor(format!("{f:?}")))?
                    .err()
                    .map(Why::Check),
            },
        };
        match why {
            Some(why) => faults.push(Fault { wallet: a.wallet, why }),
            None => accounts.push(ga),
        }
    }
    // The whole anchor: what no authorization shows alone, a key another
    // account names (check 10). Each such account is listed and left out,
    // and the anchor runs again on the rest.
    let built = loop {
        if accounts.is_empty() {
            break None;
        }
        let file = RosterFile {
            version: chain_tx::consensus::ROSTER_AUTHORIZATIONS,
            tdh_day: wallets.day,
            accounts: accounts.clone(),
        };
        if let Err(i) = file.check() {
            return Err(Refusal::Anchor(format!("account {i} breaks RosterFile's own rules")));
        }
        let bytes = file.encode().map_err(|r| Refusal::Anchor(format!("the file does not encode: {r}")))?;
        let files = GenesisFiles { reservations: None, roster: &bytes, schedule };
        match anchor::build(network_id, registry_domain, &files, bls) {
            Ok(a) => break Some((file, bytes, a)),
            Err(AnchorFault::Refused(AnchorRefused::Account { index, reject })) => {
                faults.push(Fault { wallet: accounts.remove(index).auth.wallet, why: Why::Check(reject) });
            }
            Err(other) => return Err(Refusal::Anchor(format!("{other:?}"))),
        }
    };
    if !faults.is_empty() {
        faults.sort_by_key(|f| f.wallet);
        return Err(Refusal::Authorizations(faults));
    }
    let (file, bytes, built) = built.ok_or(Refusal::NoAccount)?;
    Ok(Roster {
        file,
        bytes,
        left_out,
        wallet_root: day.wallet_root,
        genesis_day,
        genesis_files_root: built.genesis_files_root,
        anchor_root: built.root,
        chain_activation_id: built.chain_activation_id,
    })
}

/// The first chain's chain ID (1.1).
pub const FIRST_CHAIN_ID: &str = "6529-chain-1";

/// The daily network's genesis commitment (1.1), which the first chain
/// takes unchanged, so its NETWORK_ID carries the TDH pins of the daily
/// network it reads: `H("6529.Genesis.v1", keccak256("6529-validator-2"),
/// uint32 20765, tdhRuleId, historyPin)`, as chain-tx's ids test derives
/// it.
pub const DAILY_GENESIS_COMMITMENT: &str = "0xe97d178382e428ca19ee6db38cd96002a1f7d1d1addb1b04210f7fcfb91b1392";

/// The NETWORK_ID of chain launch `k` (k from 1): `H("6529.Network.v1",
/// keccak256("6529-chain-k"), the daily genesis commitment)` (1.1), never
/// the daily network's. A relaunch takes the next k, so each launch is a
/// chain of its own. The genesis files bind to it through
/// `chainActivationId`. `None` for k 0.
pub fn chain_network_id(k: u32) -> Option<B32> {
    if k == 0 {
        return None;
    }
    let commitment = chain_tx::hash::unhex32(DAILY_GENESIS_COMMITMENT).expect("32 bytes of hex");
    Some(chain_tx::ids::network_id(&format!("6529-chain-{k}"), &commitment))
}

/// The first chain's NETWORK_ID, `chain_network_id(1)`: 6529-chain-1's.
pub fn first_chain_network_id() -> B32 {
    chain_network_id(1).expect("k 1")
}

/// RosterFile v2's version: the first roster in the grant form (4.7, 8.1),
/// the core's `ROSTER_GRANTS`. Its bytes are v1's, version aside.
pub const ROSTER_GRANT_FORM: u16 = chain_tx::consensus::ROSTER_GRANTS;

/// RosterFile v2's bytes: `uint16 0x4116 || uint16 2 || (uint32 tdhDay,
/// list<GenesisAccount> accounts)`, the body v1's (4.7), as the core's
/// `RosterFile::encode` writes a file at version 2.
pub fn encode_v2(file: &RosterFile) -> Result<Vec<u8>, Reject> {
    RosterFile { version: ROSTER_GRANT_FORM, ..file.clone() }.encode()
}

/// A RosterFile v2, as the core's `RosterFile::decode` reads it: another
/// schema, or a v1 file, fails 0x0105.
pub fn decode_v2(bytes: &[u8]) -> Result<RosterFile, Reject> {
    match RosterFile::decode(bytes)? {
        f if f.version == ROSTER_GRANT_FORM => Ok(f),
        _ => Err(Reject::new(codes::UNKNOWN_SCHEMA)),
    }
}

/// The first roster in the grant form and what the tooling reports beside
/// it. Until the anchor accepts v2 (the core lane's cut head) it carries
/// no anchor root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantRoster {
    pub file: RosterFile,
    /// RosterFile v2's bytes, as the release ships them.
    pub bytes: Vec<u8>,
    /// The wallets whose weight is 0, ascending; their grants are not
    /// checked.
    pub left_out: Vec<LeftOut>,
    pub wallet_root: B32,
    pub genesis_day: u32,
    /// The seated accounts whose grant has `authVersion` 0, ascending. In a
    /// RosterFile v2 check 7 does not apply at the anchor: each account is
    /// seated with its grant's version as is, and a later chain AUTH must
    /// exceed it (the spec lane's ruling, 11 Nov). They are listed for the
    /// cut's dry run.
    pub version_zero: Vec<[u8; 20]>,
}

/// A seat's weight in the first roster from the daily grants: `wallet`'s
/// identity's TDH on the day, its leaf's `identityTdh` as execution reads
/// the leaf (`chain_exec::tdh::as_read`), so a leaf of a cluster above 16
/// wallets, a cluster of its own, weighs its own `walletTdh`; 0 for a
/// wallet with no leaf. It is 8.1's weight rule since the reference
/// (rc.16's pin: identity weight in rule version 1, the owner's choice of
/// 11 Nov), the one `address_weight` gives every later fix, so the first
/// roster weighs a seat as the chain does.
fn seat_weight(held: &HeldLists, day: &DayLists, wallet: &[u8; 20]) -> Result<u64, Refusal> {
    Ok(held.leaf(day, wallet).map_err(wallets_refused)?.map_or(0, |l| as_read(l).identity_tdh))
}

/// The first roster of network `network_id` from the daily grants, as
/// RosterFile v2 (4.7, 8.1 at the spec lane's ruling of 11 Nov): one
/// account a wallet, `accounts` each a wallet's latest grant at the list's
/// day in the Authorization form (its account as `wallet`, its keys with
/// their daily PoPs, its wallet signature), each weighed by
/// its identity's TDH on the day (`seat_weight`).
///
/// This builder checks what reads no daily domain: v1's file rules
/// (principal zero, at least one key, no limited key, machineGroup zero),
/// at most `maxValidatorKeysPerAccount` keys of entry 0's rules, each key a
/// BLS public key (`bls`) named once with a share from 1 to 10,000, no key
/// named by two accounts, each weight positive, the accounts within
/// `maxCandidates` (check 12), and the wallet list's day a finished day
/// before the genesis day. Checks 4 and 5 run
/// under the daily domains, the signature over P53 5.2's ValidatorGrant and
/// each PoP over P53 5.1's popDigest, so they are the grant side's, with the
/// grant's place as the wallet's latest (`chain_node::grant_roster`). A
/// wallet whose weight is 0 is left out unchecked. Every refused account
/// is listed in one run, a key two accounts share included whatever else
/// refuses either; a count past the file's bound refuses first, alone.
pub fn roster_from_grants(
    network_id: &B32,
    schedule: &[u8],
    accounts: &[Authorization],
    wallets: &WalletList,
    bls: &dyn Bls,
) -> Result<GrantRoster, Refusal> {
    let sched = anchor::schedule_of(network_id, schedule).map_err(schedule_refused)?;
    let gap = || Refusal::Schedule("no entry 0".into());
    let rules = sched.rules(0).ok_or_else(gap)?;
    let genesis_day = u32::try_from(sched.entries().first().ok_or_else(gap)?.activation_time_ms / DAY_MS)
        .map_err(|_| Refusal::Schedule("a genesis day past 2^32".into()))?;
    if wallets.day >= genesis_day {
        return Err(Refusal::WalletDay { day: wallets.day, genesis_day });
    }
    let mut held = HeldLists::new();
    let lists = Lists { leaves: wallets.leaves.clone(), ..Lists::default() };
    let day = held.insert_lists(wallets.day, lists).map_err(wallets_refused)?;

    let mut faults = Vec::new();
    let mut by_wallet: BTreeMap<[u8; 20], Vec<&Authorization>> = BTreeMap::new();
    for a in accounts {
        by_wallet.entry(a.wallet).or_default().push(a);
    }
    let (mut weighted, mut left_out) = (Vec::new(), Vec::new());
    for (wallet, auths) in by_wallet {
        let weight = seat_weight(&held, &day, &wallet)?;
        if weight == 0 {
            let leaf = held.leaf(&day, &wallet).map_err(wallets_refused)?;
            let why = if leaf.is_none() { Weightless::NoLeaf } else { Weightless::NoTdh };
            left_out.push(LeftOut { wallet, why });
        } else if auths.len() > 1 {
            faults.push(Fault { wallet, why: Why::TwoForOneWallet });
        } else {
            weighted.push(GenesisAccount { auth: auths[0].clone(), weight });
        }
    }
    if weighted.is_empty() && faults.is_empty() {
        return Err(Refusal::NoAccount);
    }
    if weighted.len() + faults.len() > MAX_GENESIS_ACCOUNTS as usize {
        return Err(Refusal::TooManyAccounts { accounts: weighted.len() + faults.len() });
    }
    // Every account's keys, refused ones included, so a key two wallets
    // share shows in the same run as what else refuses either.
    let mut named: BTreeMap<[u8; 48], [u8; 20]> = BTreeMap::new();
    let mut kept = Vec::with_capacity(weighted.len());
    for ga in weighted {
        let a = &ga.auth;
        let why = grant_form_fault(a, rules.max_validator_keys_per_account, bls, &named);
        for k in &a.keys {
            named.entry(k.pubkey).or_insert(a.wallet);
        }
        match why {
            Some(why) => faults.push(Fault { wallet: a.wallet, why }),
            None => kept.push(ga),
        }
    }
    // Check 12: the anchor lists each account as a candidate, at most
    // maxCandidates; the ones past it, ascending, are refused.
    let room = usize::try_from(rules.max_candidates()).unwrap_or(usize::MAX);
    if kept.len() > room {
        for ga in kept.split_off(room) {
            faults.push(Fault { wallet: ga.auth.wallet, why: Why::Check(Reject::field(codes::AUTH_LIST_FULL, 7, 0)) });
        }
    }
    if !faults.is_empty() {
        faults.sort_by_key(|f| f.wallet);
        return Err(Refusal::Authorizations(faults));
    }
    let file = RosterFile { version: chain_tx::consensus::ROSTER_GRANTS, tdh_day: wallets.day, accounts: kept };
    if let Err(i) = file.check() {
        return Err(Refusal::Anchor(format!("account {i} breaks RosterFile's own rules")));
    }
    let bytes = encode_v2(&file).map_err(|r| Refusal::Anchor(format!("the file does not encode: {r}")))?;
    let version_zero = file.accounts.iter().filter(|a| a.auth.auth_version == 0).map(|a| a.auth.wallet).collect();
    Ok(GrantRoster { file, bytes, left_out, wallet_root: day.wallet_root, genesis_day, version_zero })
}

/// Why a grant-form account can't be in the file, from what reads no daily
/// domain; `named` holds each key the accounts before it name, the accounts
/// taken ascending as the anchor applies them.
fn grant_form_fault(
    a: &Authorization,
    max_keys: u16,
    bls: &dyn Bls,
    named: &BTreeMap<[u8; 48], [u8; 20]>,
) -> Option<Why> {
    if a.principal != [0; 32] {
        return Some(Why::NotGenesis(NotGenesis::Principal));
    }
    if a.keys.is_empty() {
        return Some(Why::NotGenesis(NotGenesis::NoKey));
    }
    if a.limited().is_some() {
        return Some(Why::NotGenesis(NotGenesis::LimitedKey));
    }
    if a.machine_group != [0; 32] {
        return Some(Why::Check(Reject::field(codes::FIELD_RULE, 6, 0)));
    }
    if a.keys.len() > usize::from(max_keys) {
        return Some(Why::Check(Reject::field(codes::AUTH_KEYS, 7, 0)));
    }
    if let Err(r) = a.encode() {
        return Some(Why::Check(r));
    }
    let mut own = std::collections::BTreeSet::new();
    for (i, k) in a.keys.iter().enumerate() {
        let item = u32::try_from(i + 1).unwrap_or(u32::MAX);
        let bad = !(1..=10_000).contains(&k.share) || !bls.decodes_pubkey(&k.pubkey) || !own.insert(k.pubkey);
        if bad {
            return Some(Why::Check(Reject::field(codes::AUTH_KEYS, 7, item)));
        }
        if named.contains_key(&k.pubkey) {
            return Some(Why::Check(Reject::field(codes::KEY_NAMED, 7, item)));
        }
    }
    None
}

#[cfg(feature = "forms")]
pub mod forms;
pub mod left_out;

#[cfg(test)]
mod tests;
