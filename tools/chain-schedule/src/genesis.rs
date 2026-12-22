//! The genesis files' writers for the release tooling (CHAIN-SPEC 3.5,
//! 4.7, 8.1), around `chain_block::genesis`: the reports
//! `genesis-schedule` and `genesis-roster` print, and the BLS checks they
//! run with. The input files' forms are `chain_block::genesis::forms`, the
//! one definition the node's exports write too.

use chain_block::anchor::{AnchorFault, GenesisFiles};
use chain_block::genesis::left_out::Reason;
use chain_block::genesis::{self, check_of, Fault, Refusal, WalletList, Weightless, Why};
use chain_exec::consensus::auth::AnchorRefused;
use chain_exec::consensus::{Bls, Counted};
use chain_tx::consensus::Authorization;
use chain_tx::hash::{hex, keccak256, B32};
use chain_tx::rules::{Rules, DAY_MS};
use serde_json::{json, Value};

/// `keys::bls` behind chain-exec's `Bls`, as a node gives it: the checks
/// of the genesis keys and their possession proofs.
pub struct KeysBls;

impl Bls for KeysBls {
    fn decodes_pubkey(&self, pubkey: &[u8; 48]) -> bool {
        keys::bls::PublicKey::from_bytes(pubkey).is_ok()
    }

    fn decodes_signature(&self, sig: &[u8; 96]) -> bool {
        keys::bls::Signature::from_bytes(sig).is_ok()
    }

    fn verify_pop(&self, digest: &B32, pubkey: &[u8; 48], pop: &[u8; 96]) -> bool {
        match (keys::bls::PublicKey::from_bytes(pubkey), keys::bls::Signature::from_bytes(pop)) {
            (Ok(k), Ok(p)) => k.verify_pop(digest, &p),
            _ => false,
        }
    }

    /// The anchor checks no vote, but the trait asks for it: the counted
    /// key sum is each key repeated by its count (8.3).
    fn verify_counted(&self, digest: &B32, counted: &[(&[u8; 48], u16)], sig: &[u8; 96]) -> Counted {
        let Ok(sig) = keys::bls::Signature::from_bytes(sig) else {
            return Counted::Undecodable;
        };
        let mut pks = Vec::new();
        for (k, c) in counted {
            let Ok(pk) = keys::bls::PublicKey::from_bytes(*k) else {
                return Counted::Fails;
            };
            pks.extend(std::iter::repeat_n(pk, usize::from(*c)));
        }
        let refs: Vec<&keys::bls::PublicKey> = pks.iter().collect();
        if keys::bls::fast_aggregate_verify(&refs, digest, &sig) {
            Counted::Verifies
        } else {
            Counted::Fails
        }
    }

    /// The anchor sums no key either: a running counted sum, every key
    /// decoded each time (`keys::bls::key_sum`).
    fn key_sum(&self, start: Option<[u8; 48]>, counted: &[(&[u8; 48], u16)]) -> Option<[u8; 48]> {
        let mut pks = Vec::with_capacity(counted.len());
        for (k, c) in counted {
            pks.push((keys::bls::PublicKey::from_bytes(*k).ok()?, *c));
        }
        let refs: Vec<(&keys::bls::PublicKey, u16)> = pks.iter().map(|(k, c)| (k, *c)).collect();
        keys::bls::key_sum(start, &refs)
    }

    /// As `key_sum`: a signature over a sum `key_sum` gave.
    fn verify_sum(&self, digest: &B32, sum: &[u8; 48], sig: &[u8; 96]) -> Counted {
        let Ok(sig) = keys::bls::Signature::from_bytes(sig) else {
            return Counted::Undecodable;
        };
        if keys::bls::verify_sum(digest, sum, &sig) {
            Counted::Verifies
        } else {
            Counted::Fails
        }
    }

    fn keep_roster(&self, _: &[[u8; 48]]) {}

    fn keep_foreign(&self, _: &[[u8; 48]]) {}
}

/// A refusal's report. Refused authorizations are each listed with their
/// wallet, the 8.1 check (null for none), P61's code and detail, and the
/// words.
fn refused(network_id: &B32, r: &Refusal) -> Value {
    let mut v = json!({ "ok": false, "networkId": hex(network_id), "refusal": r.to_string() });
    if let Refusal::Authorizations(faults) = r {
        let list: Vec<Value> = faults
            .iter()
            .map(|f| {
                let (check, code, detail) = match f.why {
                    Why::Check(reject) => {
                        (check_of(&reject), Some(format!("0x{:04X}", reject.code)), Some(reject.detail))
                    }
                    _ => (None, None, None),
                };
                json!({ "wallet": hex(&f.wallet), "check": check, "code": code, "detail": detail, "words": f.to_string() })
            })
            .collect();
        v["refusals"] = json!(list);
    }
    v
}

/// The validator's devnet network family (node-api's `DEVNET_FAMILY`):
/// every devnet's registry domain is this family's.
pub const DEVNET_FAMILY: &str = "6529-validator-devnet";

/// The registry domain a chain's authorizations are signed under (8.1,
/// from rc.18 a chain authorization's too): a devnet's family's when
/// `devnet`, else the main family's, the 6529 chain's.
pub fn family_domain(devnet: bool) -> B32 {
    if devnet {
        commit::network::registry_domain(DEVNET_FAMILY)
    } else {
        chain_tx::consensus::registry_domain()
    }
}

/// The devnet whose chain ID is `chain_id`, when its NETWORK_ID, as the
/// validator gives a devnet's, is `network_id`.
pub fn is_devnet(network_id: &B32, chain_id: &str) -> bool {
    chain_id.starts_with("6529-validator-devnet-")
        && chain_tx::ids::network_id(chain_id, &crate::networks::devnet_commitment(chain_id)) == *network_id
}

/// `genesis-schedule`: rule version 1's entry 0 of `network_id` at T0, and
/// the report. The file is `None` on a refusal.
pub fn schedule(network_id: &B32, t0_ms: u64) -> (Value, Option<Vec<u8>>) {
    match genesis::entry0(&Rules::v1(*network_id), t0_ms) {
        Ok(file) => {
            let report = json!({
                "ok": true, "networkId": hex(network_id), "t0Ms": t0_ms, "genesisDay": t0_ms / DAY_MS,
                "keccak256": hex(&keccak256(&file)), "bytes": file.len(),
            });
            (report, Some(file))
        }
        Err(r) => (refused(network_id, &r), None),
    }
}

/// `genesis-roster`: the first roster of `network_id` from `auths` and the
/// day's `wallets`, checked through the anchor `schedule` gives, and the
/// report: each account with its weight and keys, each wallet left out and
/// why (its authorization not checked), the genesis day beside the list's
/// day, the files' root and the anchor's. The file is `None` on a refusal.
/// The authorizations are signed under `network_id` and `registry_domain`,
/// the network family's ([`family_domain`]).
pub fn roster(
    network_id: &B32,
    registry_domain: &B32,
    schedule: &[u8],
    auths: &[Authorization],
    wallets: &WalletList,
) -> (Value, Option<Vec<u8>>) {
    match genesis::roster(network_id, registry_domain, schedule, auths, wallets, &KeysBls) {
        Ok(r) => {
            let accounts: Vec<Value> = r
                .file
                .accounts
                .iter()
                .map(|a| json!({ "wallet": hex(&a.auth.wallet), "weight": a.weight.to_string(), "keys": a.auth.keys.len() }))
                .collect();
            let left: Vec<Value> = r
                .left_out
                .iter()
                .map(|l| {
                    let why = match l.why {
                        Weightless::NoLeaf => "no leaf in the wallet list",
                        Weightless::NoTdh => "weight 0 on the day",
                    };
                    json!({ "wallet": hex(&l.wallet), "why": why, "checked": false })
                })
                .collect();
            // The builder refuses a day that isn't before the genesis day,
            // so the two are shown side by side.
            let report = json!({
                "ok": true, "networkId": hex(network_id), "tdhDay": r.file.tdh_day, "genesisDay": r.genesis_day,
                "walletRoot": hex(&r.wallet_root),
                "accounts": accounts, "leftOut": left, "keccak256": hex(&keccak256(&r.bytes)), "bytes": r.bytes.len(),
                "genesisFilesRoot": hex(&r.genesis_files_root), "anchorRoot": hex(&r.anchor_root),
                "chainActivationId": hex(&r.chain_activation_id),
            });
            (report, Some(r.bytes))
        }
        Err(r) => (refused(network_id, &r), None),
    }
}

// ------------------------------------------------- genesis-release

/// What `genesis-release` reads: the chain, T0, the daily network's
/// grants book and registryDomain, the TDH day's list, and for cycle
/// N = tdhDay + 1 its cutoff block B_N and the daily network's roster. The
/// book is a synced node's `node/books/grants.bin` as the node keeps it,
/// its SHA-256 trailer included: a node still syncing may lack grants the
/// daily network honours. The roster is that node's
/// `node/rosters/<rosterRoot>.ce` for cycle N, sealed the same way, with
/// the rosterRoot that cycle N's final certificate names; B_N and that
/// rosterRoot come from the node's record of cycle N
/// ([`read_cycle_record`]).
pub struct ReleaseInput<'a> {
    pub chain_nid: B32,
    pub t0_ms: u64,
    pub registry_domain: B32,
    pub grants_book: &'a [u8],
    pub wallets: &'a WalletList,
    /// B_N, the cutoff block of cycle N = tdhDay + 1: the grants are read
    /// at it.
    pub cutoff_block: u64,
    /// The daily network's roster for cycle N, as a node keeps it, and the
    /// rosterRoot cycle N's final certificate names; `None` only for a
    /// devnet, which has no daily network behind it.
    pub daily_roster: Option<(&'a [u8], B32)>,
    /// The devnet whose chain ID this is, when `chain_nid` is a devnet's.
    pub devnet: Option<&'a str>,
    /// The chain's launch k (6529-chain-k), 1 for the first.
    pub chain_k: u32,
}

/// What the release takes from a node's record of cycle N
/// (`node/cycles/<N>.json`): the cycle, B_N, its header's cutoff block, and
/// the rosterRoot its final certificate names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CycleRecord {
    pub day: u32,
    pub cutoff_block: u64,
    pub roster_root: B32,
}

/// A node's record of a cycle (`node/cycles/<N>.json`, format 1), read for
/// B_N and the certified rosterRoot. A record of another format, one whose
/// header or certificate is another cycle's, and one whose certificate is
/// not final are refused: the cut picks tdhDay so that cycle tdhDay + 1's
/// certificate is final (8.1). The record is read as the node keeps it:
/// the certificate's signatures are not checked here. That is sound for a
/// synced validator's own files, read from two boxes that must agree.
pub fn read_cycle_record(bytes: &[u8]) -> Result<CycleRecord, String> {
    let v: Value = serde_json::from_slice(bytes).map_err(|e| format!("the cycle record is not JSON: {e}"))?;
    if v["format"].as_u64() != Some(1) {
        return Err("the cycle record is not a node's format 1".into());
    }
    let day = v["day"].as_u64().and_then(|d| u32::try_from(d).ok()).ok_or("the cycle record names no day")?;
    let cert = &v["certificate"];
    if v["header"]["cycle_day"].as_u64() != Some(day.into()) || cert["cycle_day"].as_u64() != Some(day.into()) {
        return Err(format!("the record of cycle {day} holds another cycle's header or certificate"));
    }
    if !cert["flags"].as_array().is_some_and(|f| f.iter().any(|x| x == "FINAL")) {
        return Err(format!("cycle {day}'s certificate is not final: take its record once it is"));
    }
    let cutoff_block = v["header"]["cutoff_number"].as_u64().ok_or("the cycle record's header has no cutoff_number")?;
    let roster_root = cert["roster_root"]
        .as_str()
        .and_then(chain_tx::hash::unhex32)
        .ok_or("the cycle record's certificate has no roster_root")?;
    Ok(CycleRecord { day, cutoff_block, roster_root })
}

/// Why `genesis-release` won't write a chain's genesis under `nid`: never
/// the daily network's own NETWORK_ID, since the chain has its own (1.1);
/// otherwise only 6529-chain-k's for the launch `chain_k` given, 1 for the
/// first and the next for a relaunch, unless a devnet is named whose
/// NETWORK_ID it is. `None` when the ID may be written.
pub fn network_fault(nid: &B32, devnet: Option<&str>, chain_k: u32) -> Option<String> {
    if *nid == chain_tx::ids::NETWORK_ID_VALIDATOR_2 {
        return Some(format!("{} is the daily network's NETWORK_ID; the chain has its own (1.1)", hex(nid)));
    }
    match devnet {
        Some(chain_id) if is_devnet(nid, chain_id) => None,
        Some(chain_id) => Some(format!("{} is not devnet {chain_id}'s NETWORK_ID", hex(nid))),
        None => match genesis::chain_network_id(chain_k) {
            None => Some("a chain launch k starts at 1".into()),
            Some(want) if want == *nid => None,
            Some(want) => Some(format!(
                "{} is not 6529-chain-{chain_k}'s NETWORK_ID {}; name another launch by --chain-k, a devnet by --devnet",
                hex(nid),
                hex(&want)
            )),
        },
    }
}

/// The release's genesis files, by the names the slot takes (H11's
/// loader): `network-id`, `schedule`, `roster`, `left-out`, and
/// `genesis.hashes`, what the cut commits.
pub struct ReleaseFiles {
    pub files: Vec<(&'static str, Vec<u8>)>,
}

/// How a cluster execution reads whole breaks what the cut checks of a
/// day's list. Short and MixedCount break what chain-exec's
/// `tdh::cluster_of` and `bindings::Bindings::members` check, so a
/// certified day with one would stop the chain at the first read of it
/// (5.5's cap, the binding step, KEEP_DUE). The reference computation can't
/// produce either; the cut checks each count is 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Malformed {
    /// Its leaves number other than its walletCount.
    Short,
    /// Its leaves carry different walletCounts.
    MixedCount,
    /// Its cid is not P28 2.4's cid of its wallets, ascending: the export
    /// isn't P28's. Execution checks no cid, so this stops nothing; the
    /// cut counts it all the same.
    WrongCid,
}

impl Malformed {
    pub fn name(self) -> &'static str {
        match self {
            Malformed::Short => "short",
            Malformed::MixedCount => "mixed_count",
            Malformed::WrongCid => "wrong_cid",
        }
    }
}

/// The clusters of a day's list that break `Malformed`'s rules, each with
/// the first rule it breaks, by cid.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClusterFaults {
    pub malformed: Vec<(B32, Malformed)>,
}

impl ClusterFaults {
    pub fn count(&self, kind: Malformed) -> usize {
        self.malformed.iter().filter(|(_, m)| *m == kind).count()
    }
}

/// `wallets`' clusters that execution reads whole, each cid with a leaf
/// whose walletCount is 16 or less (5.2; a larger cluster reads each leaf
/// alone), checked against what execution assumes of them: every leaf of
/// the cid carries one walletCount, the leaves number that walletCount, and
/// the cid is `commit::tdh::cid` of their wallets, the daily path's own.
/// Nothing is refused: the report counts them.
pub fn cluster_faults(wallets: &WalletList) -> ClusterFaults {
    let mut by_cid: std::collections::BTreeMap<B32, Vec<&chain_exec::tdh::TdhLeaf>> = Default::default();
    for l in &wallets.leaves {
        by_cid.entry(l.cid).or_default().push(l);
    }
    let mut out = ClusterFaults::default();
    for (cid, leaves) in by_cid {
        if leaves.iter().all(|l| chain_exec::tdh::reads_alone(l)) {
            continue;
        }
        let count = leaves[0].wallet_count;
        let why = if leaves.iter().any(|l| l.wallet_count != count) {
            Some(Malformed::MixedCount)
        } else if leaves.len() != usize::from(count) {
            Some(Malformed::Short)
        } else {
            let mut members: Vec<tdh_core::types::Address> =
                leaves.iter().map(|l| tdh_core::types::Address(l.wallet)).collect();
            members.sort();
            (commit::tdh::cid(&members).ok() != Some(cid)).then_some(Malformed::WrongCid)
        };
        if let Some(why) = why {
            out.malformed.push((cid, why));
        }
    }
    out
}

/// `genesis-release`: rule version 1's entry 0 of the chain at T0, with
/// `issuanceStartDay` T0's day, the first roster from the daily grants
/// (`chain_node::grant_roster`) and the file `left-out` beside it, with
/// the report: every account with its weight, keys and `authVersion`, the
/// authVersion-0 count, every wallet left out and why (the file `left-out`
/// as a list, and its count by reason), every grant that fails P53's
/// checks, the daily roster read (its rosterRoot, W, and the identities on
/// it the first roster seats, with their daily weight), the identities on
/// it whose pick weighs 0, with their daily weight (by identity weight,
/// none should: a daily identity has TDH), and on a refusal every refused
/// wallet with its check.
/// The files are `None` on a refusal. A daily roster whose root is not the
/// certificate's, one of another cycle than tdhDay + 1, or none for a
/// chain that is no devnet, is an input error.
///
/// Before it gives the files, the release builds the anchor from them, as
/// every node does at its start (8.1), under the registryDomain the grants
/// were read under, and refuses files the anchor refuses
/// ([`anchor_refused`]). The 6529 chain's grants are read only under the
/// main network's registryDomain ([`domain_fault`]); a devnet's, under its
/// own, which its nodes are given too.
pub fn release(input: &ReleaseInput<'_>) -> Result<(Value, Option<ReleaseFiles>), String> {
    let nid = &input.chain_nid;
    if let Some(why) = network_fault(nid, input.devnet, input.chain_k) {
        return Err(why);
    }
    if let Some(why) = domain_fault(input.devnet, &input.registry_domain) {
        return Err(why);
    }
    let mut rules = Rules::v1(*nid);
    rules.issuance_start_day = u32::try_from(input.t0_ms / DAY_MS).map_err(|_| "T0 past 2^32 days")?;
    let schedule = match genesis::entry0(&rules, input.t0_ms) {
        Ok(s) => s,
        Err(r) => return Ok((refused(nid, &r), None)),
    };
    let grants = chain_node::grant_roster::read_book(input.grants_book)?;
    let daily = match (input.daily_roster, input.devnet) {
        (Some((bytes, certified)), _) => {
            let d = chain_node::grant_roster::read_daily_roster(bytes)?;
            if d.root != certified {
                return Err(format!(
                    "the daily roster's rosterRoot is {}, not {}, the one its certificate names",
                    hex(&d.root),
                    hex(&certified)
                ));
            }
            let want = input.wallets.day.checked_add(1).ok_or("tdhDay past 2^32")?;
            if d.cycle_day != want {
                return Err(format!(
                    "the daily roster is cycle {}'s; the TDH day {} weighs cycle {want}'s",
                    d.cycle_day, input.wallets.day
                ));
            }
            Some(d)
        }
        (None, Some(_)) => None,
        (None, None) => {
            return Err("genesis-release needs --daily-roster, the daily network's roster for cycle tdhDay + 1 \
                        (a node's node/rosters/<rosterRoot>.ce), unless --devnet names a devnet"
                .into())
        }
    };
    let built = chain_node::grant_roster::roster(
        nid,
        &schedule,
        &grants,
        input.cutoff_block,
        input.wallets,
        daily.as_ref(),
        &input.registry_domain,
        &KeysBls,
    );
    let r = match built {
        Ok(r) => r,
        Err(e) => return Ok((refused(nid, &e), None)),
    };
    let g = &r.roster;
    let files = GenesisFiles { reservations: None, roster: &g.bytes, schedule: &schedule };
    let root = files.root().map_err(|e| format!("the genesis files' root: {e:?}"))?;
    // The anchor every node builds from these files, before any is given
    // out: files it refuses would start no node.
    let anchor = match chain_block::anchor::build(nid, &input.registry_domain, &files, &KeysBls) {
        Ok(a) => a,
        Err(fault) => return Ok((anchor_refused(nid, g, fault), None)),
    };
    if anchor.genesis_files_root != root {
        return Err(format!(
            "the anchor's genesisFilesRoot {} is not the files' {}",
            hex(&anchor.genesis_files_root),
            hex(&root)
        ));
    }
    let left_out = r.left_out_file();
    let left_out_bytes = left_out.encode().ok_or("the left-out file: its wallets out of order")?;
    let hashes = format!(
        "roster {}\nschedule {}\nleftOut {}\ngenesisFilesRoot {}\nnetworkId {}\n",
        hex(&keccak256(&g.bytes)),
        hex(&keccak256(&schedule)),
        hex(&keccak256(&left_out_bytes)),
        hex(&root),
        hex(nid)
    );
    let accounts: Vec<Value> = g
        .file
        .accounts
        .iter()
        .map(|a| {
            json!({ "wallet": hex(&a.auth.wallet), "weight": a.weight.to_string(), "keys": a.auth.keys.len(),
                    "authVersion": a.auth.auth_version.to_string() })
        })
        .collect();
    let left: Vec<Value> =
        left_out.wallets.iter().map(|(w, why)| json!({ "wallet": hex(w), "reason": why.name() })).collect();
    let mut by_reason = serde_json::Map::new();
    for reason in Reason::ALL {
        let n = left_out.wallets.iter().filter(|(_, r)| *r == reason).count();
        by_reason.insert(reason.name().into(), json!(n));
    }
    let invalid: Vec<Value> = r
        .invalid_grants
        .iter()
        .map(|(w, e)| json!({ "wallet": hex(w), "why": format!("a grant fails P53's checks: {e:?}") }))
        .collect();
    let daily_report = daily.as_ref().map_or(Value::Null, |d| daily_report(d, &r, input.wallets));
    let clusters = cluster_faults(input.wallets);
    let malformed: Vec<Value> =
        clusters.malformed.iter().map(|(cid, why)| json!({ "cid": hex(cid), "reason": why.name() })).collect();
    let report = json!({
        "ok": true, "networkId": hex(nid), "t0Ms": input.t0_ms, "genesisDay": g.genesis_day, "tdhDay": g.file.tdh_day,
        "cutoffBlock": input.cutoff_block, "walletRoot": hex(&g.wallet_root), "registryDomain": hex(&input.registry_domain),
        "grants": grants.len(), "accounts": accounts,
        "versionZero": { "count": g.version_zero.len(), "wallets": g.version_zero.iter().map(|w| hex(w)).collect::<Vec<_>>() },
        "leftOut": left, "leftOutByReason": by_reason, "invalidGrants": invalid, "dailyRoster": daily_report,
        "files": {
            "roster": { "keccak256": hex(&keccak256(&g.bytes)), "bytes": g.bytes.len() },
            "schedule": { "keccak256": hex(&keccak256(&schedule)), "bytes": schedule.len() },
            "left-out": { "keccak256": hex(&keccak256(&left_out_bytes)), "bytes": left_out_bytes.len() },
        },
        "genesisFilesRoot": hex(&root), "anchorRoot": hex(&anchor.root),
        "chainActivationId": hex(&anchor.chain_activation_id),
        "clustersShort": clusters.count(Malformed::Short),
        "clustersMixedCount": clusters.count(Malformed::MixedCount),
        "clustersWrongCid": clusters.count(Malformed::WrongCid),
        "clustersMalformed": malformed,
    });
    let files = vec![
        ("network-id", format!("{}\n", hex(nid)).into_bytes()),
        ("schedule", schedule),
        ("roster", g.bytes.clone()),
        ("left-out", left_out_bytes),
        ("genesis.hashes", hashes.into_bytes()),
    ];
    Ok((report, Some(ReleaseFiles { files })))
}

/// Why `genesis-release` won't read grants under `registry_domain`: the
/// 6529 chain, any launch k, anchors only under the main network's
/// registryDomain (P53 3.1), as every node of it checks. A devnet's chain
/// takes the domain its daily network signs under, its own.
pub fn domain_fault(devnet: Option<&str>, registry_domain: &B32) -> Option<String> {
    let main = chain_tx::consensus::registry_domain();
    (devnet.is_none() && *registry_domain != main).then(|| {
        format!(
            "the 6529 chain anchors only under the main network's registryDomain {}, not {}; a devnet's own \
             is for --devnet",
            hex(&main),
            hex(registry_domain)
        )
    })
}

/// The release's refusal when the anchor refuses its files: an account the
/// anchor refuses by its wallet, with 8.1's check, P61's code and the
/// words, or why the anchor stopped.
fn anchor_refused(nid: &B32, g: &chain_block::genesis::GrantRoster, fault: AnchorFault) -> Value {
    let refusal = match fault {
        AnchorFault::Refused(AnchorRefused::Account { index, reject }) => match g.file.accounts.get(index) {
            Some(a) => Refusal::Authorizations(vec![Fault { wallet: a.auth.wallet, why: Why::Check(reject) }]),
            None => Refusal::Anchor(format!("account {index}, which the roster doesn't hold: {reject:?}")),
        },
        other => Refusal::Anchor(format!("{other:?}")),
    };
    let mut report = refused(nid, &refusal);
    report["anchor"] = json!("refused");
    report
}

/// The report's `dailyRoster`: the roster read, the identities on it the
/// first roster seats and those whose pick weighs 0, each count with its
/// daily weight. Weights are decimal strings, as an account's are.
fn daily_report(
    d: &chain_node::grant_roster::DailyRoster,
    r: &chain_node::grant_roster::FromGrants,
    wallets: &WalletList,
) -> Value {
    let cid_of: std::collections::BTreeMap<[u8; 20], B32> = wallets.leaves.iter().map(|l| (l.wallet, l.cid)).collect();
    let on = |cids: std::collections::BTreeSet<B32>| {
        let w: u64 = cids.iter().filter_map(|c| d.identities.get(c)).sum();
        json!({ "identities": cids.iter().filter(|c| d.identities.contains_key(*c)).count(), "dailyWeight": w.to_string() })
    };
    let seated = r.roster.file.accounts.iter().filter_map(|a| cid_of.get(&a.auth.wallet).copied()).collect();
    let zero = r
        .left_out_file()
        .wallets
        .iter()
        .filter(|(_, why)| *why == Reason::ZeroWeight)
        .filter_map(|(w, _)| cid_of.get(w).copied())
        .collect();
    json!({
        "cycleDay": d.cycle_day, "rosterRoot": hex(&d.root), "w": d.w.to_string(), "keys": d.keys,
        "identities": d.identities.len(), "seated": on(seated), "zeroWeightPicks": on(zero),
    })
}

/// The git work tree `dir` lies in, if any: a folder at or above it that
/// holds `.git`. The release's genesis files hold validators' wallets and
/// are never written inside one. `dir` is made absolute first, so a
/// relative path is walked from the folder it names, not from its own
/// first component.
pub fn work_tree_of(dir: &std::path::Path) -> Option<std::path::PathBuf> {
    let abs = std::path::absolute(dir).ok()?;
    let start = std::fs::canonicalize(&abs).ok().or_else(|| {
        // A folder not made yet: its nearest existing parent.
        abs.ancestors().find_map(|a| std::fs::canonicalize(a).ok())
    })?;
    start.ancestors().find(|a| a.join(".git").exists()).map(|a| a.to_path_buf())
}

/// Why `--out-dir dir` is refused, if it is: a `..` component, which a
/// link could turn anywhere, or a place inside a git work tree, relative or
/// absolute. The roster names validators' wallets and never lands in a
/// repository.
pub fn out_dir_fault(dir: &std::path::Path) -> Option<String> {
    if dir.components().any(|c| c == std::path::Component::ParentDir) {
        return Some(format!("--out-dir {}: a `..` component", dir.display()));
    }
    let Ok(abs) = std::path::absolute(dir) else {
        return Some(format!("--out-dir {}: not a path this process can make absolute", dir.display()));
    };
    work_tree_of(&abs).map(|tree| {
        format!(
            "--out-dir {} is inside the git work tree {}: the roster holds validators' wallets",
            dir.display(),
            tree.display()
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The tool's own BLS checks, as the anchor calls them: a key and a
    /// signature that decode, and ones that don't. Four `Bls` impls now
    /// stand over the keys crate (chain-block's and chain-exec's tests',
    /// chain-node's and this one); one shared production impl can wait.
    #[test]
    fn its_bls_decodes_what_the_keys_crate_decodes() {
        let sk = keys::bls::SecretKey::from_ikm(&keccak256(b"P61 test validator key 0")).unwrap();
        let pk = sk.public_key().to_bytes();
        assert!(KeysBls.decodes_pubkey(&pk));
        assert!(!KeysBls.decodes_pubkey(&[0x11; 48]));
        assert!(!KeysBls.decodes_pubkey(&[0; 48]), "infinity is no key");
        let nid = keccak256(b"bls test network");
        let pop = sk.sign_chain_pop(&nid, &keys::Address([3; 20])).to_bytes();
        assert!(KeysBls.decodes_signature(&pop));
        assert!(!KeysBls.decodes_signature(&[0x11; 96]));
        let digest = chain_tx::consensus::pop_digest(&nid, &chain_tx::consensus::validator_key_id(&pk), &[3; 20]);
        assert!(KeysBls.verify_pop(&digest, &pk, &pop));
        assert!(!KeysBls.verify_pop(&keccak256(b"another digest"), &pk, &pop));
    }
}

#[cfg(test)]
mod cluster_tests {
    use super::*;
    use chain_exec::tdh::TdhLeaf;
    use tdh_core::types::Address;

    fn leaf(wallet: u8, cid: B32, count: u8) -> TdhLeaf {
        TdhLeaf { wallet: [wallet; 20], cid, identity_tdh: 10, wallet_tdh: 5, wallet_count: count }
    }

    /// P28 2.4's cid of `wallets`, ascending.
    fn cid_of(wallets: &[u8]) -> B32 {
        let mut a: Vec<Address> = wallets.iter().map(|w| Address([*w; 20])).collect();
        a.sort();
        commit::tdh::cid(&a).unwrap()
    }

    #[test]
    fn each_malformed_cluster_is_counted_and_a_whole_one_is_not() {
        // A whole cluster of two; a short one (walletCount 3, two leaves);
        // one whose leaves carry walletCounts 2 and 3; one with another
        // cid; and a 17-wallet cluster, whose leaves read alone and aren't
        // checked, however many of them the list holds.
        let whole = cid_of(&[1, 2]);
        let short = cid_of(&[3, 4, 5]);
        let mixed = cid_of(&[6, 7]);
        let wrong = [0xee; 32];
        let big = [0xbb; 32];
        // One leaf above 16 wallets beside one at 2: the cid has a leaf
        // execution reads whole, so it is checked, and its counts differ.
        let half = [0xaa; 32];
        let mut leaves = vec![
            leaf(1, whole, 2),
            leaf(2, whole, 2),
            leaf(3, short, 3),
            leaf(4, short, 3),
            leaf(6, mixed, 2),
            leaf(7, mixed, 3),
            leaf(8, wrong, 2),
            leaf(9, wrong, 2),
            leaf(10, big, 17),
            leaf(11, big, 17),
            leaf(12, half, 17),
            leaf(13, half, 2),
        ];
        leaves.sort_by_key(|l| l.wallet);
        let f = cluster_faults(&WalletList { day: 1, leaves });
        let mut want = vec![
            (short, Malformed::Short),
            (mixed, Malformed::MixedCount),
            (wrong, Malformed::WrongCid),
            (half, Malformed::MixedCount),
        ];
        want.sort_by_key(|(cid, _)| *cid);
        assert_eq!(f.malformed, want);
        assert_eq!(
            (f.count(Malformed::Short), f.count(Malformed::MixedCount), f.count(Malformed::WrongCid)),
            (1, 2, 1)
        );
        let clean = WalletList { day: 1, leaves: vec![leaf(1, whole, 2), leaf(2, whole, 2)] };
        assert_eq!(cluster_faults(&clean), ClusterFaults::default());
    }
}
