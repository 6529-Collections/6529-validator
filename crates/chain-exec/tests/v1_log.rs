//! CHAIN-SPEC 5.9's `v1Log` and `v1LogMore` (the reference, chain-tx's
//! copy of the spec's vectors):
//! rule version 1's chain from its anchor, 73 real blocks, replayed root
//! by root through chain-exec's entry points in the order chain-block's
//! frame calls them (2.8, 5.1):
//! 1. slot processing (`consensus::slot::run`), with the naming unread;
//! 2. the slot's proposer (`committees::proposer`) and its reveal
//!    (`randao::check_header`), which gives the mix;
//! 3. the settle and system work (`system::run`), the settle's units
//!    reading the naming over the state so far;
//! 4. SYSTEM (`daily::check_block`, `daily::apply`);
//! 5. VOTES (`consensus::votes::apply`), AUTH (`consensus::auth::apply`)
//!    and FAULTS (`consensus::faults::apply`): v1Log has none, v1LogMore
//!    one block of each;
//! 6. the naming read once, then TXS: steps 1 to 8 at each transaction's
//!    place (`tx::admit_signed_at`), then step 9, the reservation, the
//!    handler and the charge (`tx::execute_charged`);
//! 7. the end of the block (`end::end_of_block`) and 2.6's history leaf
//!    (`end::history_leaf`).
//!
//! Each block's proposer, mix, roster fixes, system work, settle units,
//! roster scan, TDH cycle root, first inclusions, FFG counts, results,
//! field 13, fee-share credits and Finality are the log's, and so are its
//! two tree roots, `rosterRoot`, `nextRosterRoot`, `tdhExportHash`,
//! `tdhExportAcc` and `txHistoryAcc`. After the last block, every record of
//! both trees is the log's. The anchor's records come from the log: the
//! anchor itself is chain-block's (`auth::anchor` builds its roster, vector
//! `genesis`). The block bytes are read by their CE layout (2.4); their
//! codec is chain-block's.
//!
//! v1Log's `scanBudget` runs system work at slot 3121 on the state before
//! that block twice, at the full budget and at 18,000 RU
//! (`system::run_with_budget`): the roster scan takes what the steps before
//! it left (5.1). v1LogMore goes on from v1Log's last block: an AUTH item,
//! a FAULTS item whose double proposal opens an incident with no period,
//! 30 transfers past the byte target, and a transfer at the raised base
//! fee. Its step-9 refusals are judged on v1Log's last state at the next
//! slot, each through `tx::execute_charged`, execution's steps 9 and 10:
//! the nonce, maxFee, x2's reserve, maxWork at 143,199, the block's RU so
//! far against maxWork (0x030B, `fees::block_budget` from the case's
//! `ruBefore`) and the self-transfer's handler (0x2901). One part is the
//! frame's, chain-block's: `refusedOperationBlock`, the bad copy of a block
//! holding an operation rule version 1 refuses (2.8 copy step 2).

mod common;

use std::collections::BTreeMap;

use chain_econ::fees::FeeResource;
use chain_exec::consensus::ffg::{ChainCheckpoint, Finality, Target};
use chain_exec::consensus::naming::Named;
use chain_exec::consensus::{auth, committees, faults, randao, slot, votes, Cx8, RosterEntry, RosterLists};
use chain_exec::daily::{self, ApplyContext, TdhDailyApply};
use chain_exec::end::{self, EndOfBlock};
use chain_exec::fees::{self, BlockFees, FeeRules, FeeStep};
use chain_exec::settle::Names;
use chain_exec::tdh::{Actor, HeldLists, Lists, TdhLeaf};
use chain_exec::typed::{self, Incident, KeyAuth, Meta, Roster, RosterScan, ValidatorAuth};
use chain_exec::{system, tx, Env, ExecError, Fail, Params, TxOutcome};
use chain_state::state::StateWrite;
use chain_state::{keys, Overlay, State};
use chain_tx::consensus::VoteItem;
use chain_tx::hash::{keccak256, list_root, unhex, unhex32, ListAcc, B32, ZERO32};
use chain_tx::rules::{Rules, DAY_MS};
use chain_tx::schedule::{Entry, Schedule};
use chain_tx::sig::Native;
use serde_json::Value as Json;

const SEC_CONTEXT: u16 = 1;
const SEC_SYSTEM: u16 = 2;
const SEC_VOTES: u16 = 3;
const SEC_AUTH: u16 = 4;
const SEC_FAULTS: u16 = 5;
const SEC_TXS: u16 = 6;

fn section_5() -> Json {
    let path = format!("{}/../chain-tx/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    let v: Json = serde_json::from_str(&common::exact(&std::fs::read_to_string(path).unwrap())).unwrap();
    v["5"].clone()
}

fn log() -> Json {
    section_5()["v1Log"].clone()
}

fn b32(v: &Json) -> B32 {
    unhex32(v.as_str().unwrap_or_else(|| panic!("not hex: {v}"))).unwrap()
}

fn bytes(v: &Json) -> Vec<u8> {
    unhex(v.as_str().unwrap_or_else(|| panic!("not hex: {v}"))).unwrap()
}

fn n(v: &Json) -> u64 {
    u64::try_from(common::int(v)).unwrap()
}

fn cp(v: &Json) -> ChainCheckpoint {
    ChainCheckpoint { epoch: n(&v["epoch"]), root: b32(&v["root"]) }
}

fn finality(v: &Json) -> Finality {
    Finality {
        bits: n(&v["bits"]) as u8,
        prev_justified: cp(&v["prevJustified"]),
        curr_justified: cp(&v["currJustified"]),
        finalized: cp(&v["finalized"]),
        prev_target_weight: n(&v["prevTargetWeight"]),
        curr_target_weight: n(&v["currTargetWeight"]),
        oldest_epoch: n(&v["oldestEpoch"]),
    }
}

fn roster_of(r: &Json) -> Roster {
    Roster {
        roster_root: b32(&r["rosterRoot"]),
        top: b32(&r["top"]),
        keys: n(&r["keys"]) as u32,
        accounts: n(&r["accounts"]) as u32,
        w: n(&r["W"]),
        x: n(&r["X"]),
        f: n(&r["F"]),
        flags: n(&r["flags"]) as u8,
    }
}

fn entry(e: &Json) -> Entry {
    let params = e["params"].as_array().unwrap().iter().map(|p| (n(&p["key"]) as u16, bytes(&p["value"]))).collect();
    Entry {
        rule_version: n(&e["ruleVersion"]) as u32,
        params,
        params_hash: b32(&e["paramsHash"]),
        activation_slot: n(&e["activationSlot"]),
        activation_time_ms: n(&e["activationTimeMs"]),
        program_ids_root: b32(&e["programIdsRoot"]),
    }
}

/// A Block v1's sections (2.4), each with its items' bytes: the header's
/// fixed fields, its fee resources and its signature are passed over.
fn sections(block: &[u8]) -> Vec<(u16, Vec<Vec<u8>>)> {
    let mut i = 0usize;
    let mut take = |k: usize| {
        let s = &block[i..i + k];
        i += k;
        s
    };
    let u16_ = |b: &[u8]| u16::from_be_bytes(b.try_into().unwrap());
    let u32_ = |b: &[u8]| u32::from_be_bytes(b.try_into().unwrap());
    assert_eq!((u16_(take(2)), u16_(take(2))), (0x4103, 1), "Block v1");
    assert_eq!((u16_(take(2)), u16_(take(2))), (0x4101, 1), "SignedBlockHeader v1");
    take(32 + 4 + 8 + 8 + 32 + 32 + 96 + 32 + 32 + 32 + 4 + 2);
    let resources = u32_(take(4)) as usize;
    take(resources * 25 + 96);
    assert_eq!((u16_(take(2)), u16_(take(2))), (0x4102, 1), "BlockBody v1, encoding 1");
    let count = u32_(take(4));
    let mut out = Vec::new();
    for _ in 0..count {
        let id = u16_(take(2));
        let items = u32_(take(4));
        let mut v = Vec::new();
        for _ in 0..items {
            let len = u32_(take(4)) as usize;
            v.push(take(len).to_vec());
        }
        out.push((id, v));
    }
    assert_eq!(i, block.len(), "nothing after the last section");
    out
}

/// The roster lists the node keeps beside the state (8.1): the anchor's,
/// then each fix's.
struct Rosters(BTreeMap<u32, Vec<RosterEntry>>);

impl RosterLists for Rosters {
    fn len(&self, day: u32) -> Result<u32, ExecError> {
        self.0.get(&day).map(|l| l.len() as u32).ok_or(ExecError::Invariant("no list of the day"))
    }
    fn entry(&self, day: u32, i: u32) -> Result<RosterEntry, ExecError> {
        self.0.get(&day).and_then(|l| l.get(i as usize)).copied().ok_or(ExecError::Invariant("no entry"))
    }
}

/// What every Cx8 of a block shares, as the frame's.
struct At<'a> {
    slot: u64,
    parent_slot: u64,
    parent_root: B32,
    sched: &'a Schedule,
    rosters: &'a dyn RosterLists,
}

impl At<'_> {
    fn cx<'n>(&'n self, names: &'n dyn Names) -> Cx8<'n> {
        Cx8 {
            slot: self.slot,
            parent_slot: self.parent_slot,
            parent_root: self.parent_root,
            sched: self.sched,
            names,
            bls: &common::bls::KeysBls,
            rosters: self.rosters,
        }
    }
}

/// The naming before its place in the block: a read stops it, as the
/// frame's.
struct Unread;

impl Names for Unread {
    fn namer(&self, _: &B32) -> Result<Option<B32>, ExecError> {
        Err(ExecError::Invariant("a key's naming read outside its places in the block (7.2, 7.3)"))
    }
}

/// A day's lists as TDH_DAILY_APPLY's log gives them.
fn day_lists(l: &Json) -> Lists {
    let leaves = l["wallets"]["leaves"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| TdhLeaf {
            wallet: bytes(&x["wallet"]).try_into().unwrap(),
            cid: b32(&x["cid"]),
            identity_tdh: n(&x["identityTDH"]),
            wallet_tdh: n(&x["walletTDH"]),
            wallet_count: n(&x["walletCount"]) as u8,
        })
        .collect();
    let changes = l["changes"]["addresses"].as_array().unwrap().iter().map(|a| bytes(a).try_into().unwrap()).collect();
    assert!(l["pairs"]["pairs"].as_array().unwrap().is_empty() && l["actors"]["actors"].as_array().unwrap().is_empty());
    let actors: Vec<Actor> = Vec::new();
    Lists { leaves, changes, pairs: Vec::new(), actors }
}

fn fee_rules_of(rules: &Rules) -> FeeRules {
    let resources = rules
        .fee_resources
        .iter()
        .map(|(id, r)| {
            let res = FeeResource {
                kind: r.kind,
                section_id: r.section_id,
                target_per_slot: r.target_per_slot,
                max_per_block: r.max_per_block,
                min_base_fee: r.min_base_fee,
                change_denominator: r.change_denominator,
            };
            (*id, res)
        })
        .collect();
    FeeRules::new(resources).unwrap()
}

/// The chain as a node holds it: its state, the lists beside it, its
/// head, and its start check's token.
struct Chain {
    s: State,
    /// The start check's token (`auth::verify_genesis_grants`) for the
    /// anchor's genesis files under the main family's registry domain, as
    /// a node restarting from a checkpoint takes it, against the chain's
    /// genesisMix: every block's AUTH checks 4 and 5 take it.
    domain: auth::VerifiedRegistryDomain,
    /// The same start check's genesis seats, which slot processing takes.
    seats: auth::GenesisSeats,
    sched: Schedule,
    activation_day: u32,
    rosters: Rosters,
    tdh: HeldLists,
    /// The head: slot, root and height.
    head: (u64, B32, u64),
    history: ListAcc,
    export: ListAcc,
    export_hash: B32,
    /// v1Log's `scanBudget`, run at its slot, and whether it ran.
    scan_budget: Option<(Json, bool)>,
    /// The settle units whose payout above 0 went out by routes, each
    /// after its delivery mode's read (1.13, 7.5).
    payouts: usize,
}

impl Chain {
    fn anchor(log: &Json) -> Chain {
        let a = &log["anchor"];
        let entries: Vec<Entry> = log["entries"].as_array().unwrap().iter().map(entry).collect();
        let nid = b32(&a["header"]["networkId"]);
        let activation_day = (entries[0].activation_time_ms / DAY_MS) as u32;
        let sched = Schedule::new(entries, nid);
        assert_eq!(sched.check(), Vec::<String>::new());
        assert_eq!(sched.rules_at(0), Some(&Rules::v1(nid)), "entry 0 is rule version 1's");
        let mut s = State::new();
        for r in a["appRecords"].as_array().unwrap().iter().chain(a["registrationRecords"].as_array().unwrap()) {
            s.set(&bytes(&r["stateKey"]), bytes(&r["valueBytes"])).unwrap();
        }
        let f = &a["stateCommitmentFields"];
        assert_eq!(s.roots(), (b32(&f["appStateRoot"]), b32(&f["registrationRoot"])), "the anchor's roots");
        let r = &a["roster"];
        let list = r["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| RosterEntry {
                key_id: b32(&e["keyId"]),
                pubkey: bytes(&e["pubkey"]).try_into().unwrap(),
                account: b32(&e["account"]),
                weight: n(&e["weight"]),
                first: n(&e["first"]) == 1,
                active: n(&e["active"]) == 1,
            })
            .collect();
        let (roster, schedule) = (bytes(&a["genesisFiles"]["roster"]), bytes(&a["genesisFiles"]["schedule"]));
        let files = [("roster", &roster[..]), ("schedule", &schedule[..])];
        let main = chain_tx::consensus::registry_domain();
        let genesis = auth::verify_genesis_grants(&files, &nid, &main, auth::GenesisPin::Mix(b32(&a["anchorMix"])))
            .expect("the log's genesis files in the main family, against its genesisMix");
        let fresh = auth::GenesisPin::FilesRoot(b32(&a["genesisFilesRoot"]));
        assert_eq!(auth::verify_genesis_grants(&files, &nid, &main, fresh).as_ref(), Ok(&genesis), "a fresh pin");
        let (domain, seats) = (genesis.domain, genesis.seats);
        let mut tdh = HeldLists::new();
        for b in log["blocks"].as_array().unwrap() {
            if let Some(t) = b.get("tdhDailyApply") {
                let day = n(&t["header"]["cycleDay"]) as u32;
                let d = tdh.insert_lists(day, day_lists(&t["lists"])).unwrap();
                let h = &t["header"];
                assert_eq!(
                    (d.wallet_root, d.changes_root, d.pairs_root, d.actors_root),
                    (b32(&h["walletRoot"]), b32(&h["changesRoot"]), b32(&h["pairsRoot"]), b32(&h["actorsRoot"])),
                    "day {day}'s lists under its header's roots"
                );
            }
        }
        Chain {
            s,
            domain,
            seats,
            sched,
            activation_day,
            rosters: Rosters(BTreeMap::from([(n(&r["day"]) as u32, list)])),
            tdh,
            head: (0, b32(&a["blockRoot"]), 0),
            history: end::history_acc(),
            export: daily::export_acc(),
            export_hash: ZERO32,
            scan_budget: None,
            payouts: 0,
        }
    }

    /// v1Log's `scanBudget` at this block's slot: system work on two copies
    /// of the state after slot processing, at each run's budget, against
    /// the run's settle, raise, binding step, the room the scan has, its
    /// work, the accounts it scanned and `RosterScan.next` after it.
    fn scan_budget(sb: &mut Option<(Json, bool)>, slot: u64, run: &dyn Fn(u64) -> (system::SystemRun, u32)) {
        let Some((x, ran)) = sb else { return };
        if n(&x["slot"]) != slot {
            return;
        }
        let runs = x["runs"].as_array().unwrap();
        assert_eq!(runs.len(), 2);
        for r in runs {
            let budget = n(&r["budget"]);
            let (got, next) = run(budget);
            let before_scan = got.used() - got.roster.work;
            let scanned: Vec<B32> = got.roster.accounts.iter().map(|a| a.0).collect();
            let want: Vec<B32> = r["scanned"].as_array().unwrap().iter().map(b32).collect();
            assert_eq!(
                (got.settle.chunks.work, got.raise_work, got.bindings, budget - before_scan, got.roster.work),
                (n(&r["settle"]), n(&r["classSRaise"]), n(&r["bindingStep"]), n(&r["scanRoom"]), n(&r["rosterScan"])),
                "scanBudget at {budget}"
            );
            assert_eq!((scanned, u64::from(next)), (want, n(&r["scanNext"])), "scanBudget at {budget}: the scan");
        }
        *ran = true;
    }

    fn block(&mut self, b: &Json) {
        let at = b["label"].as_str().unwrap().to_string();
        let h = &b["header"];
        let slot = n(&b["slot"]);
        let (parent_slot, parent_root, parent_height) = self.head;
        let height = n(&h["height"]);
        assert_eq!((height, b32(&h["parentRoot"])), (parent_height + 1, parent_root), "{at}: its parent");
        let sched = &self.sched;
        let rules = sched.rules_at(slot).unwrap().clone();
        let time = sched.slot_start_ms(slot).unwrap();
        let day = sched.cycle_day(slot).unwrap() as u32;
        let params = Params { activation_day: self.activation_day, ..Params::new(rules.clone()) };
        let at_block = chain_exec::Block { height, time_ms: time };
        let env =
            Env { block: at_block, params: &params, tdh: &self.tdh, entry_ordinal: &chain_exec::EntryOrdinal::new() };
        let body = sections(&bytes(&b["block"]));
        let section = |id: u16| body.iter().find(|s| s.0 == id).map_or(&[][..], |s| s.1.as_slice());
        assert!(
            body.iter().all(|s| [SEC_CONTEXT, SEC_SYSTEM, SEC_VOTES, SEC_AUTH, SEC_FAULTS, SEC_TXS].contains(&s.0)),
            "{at}: the sections rule version 1 opens"
        );
        let base_state = &self.s;
        let store = common::OneFork::new(&self.rosters, base_state);
        let committed = slot::Committed::new(base_state, &store);
        let at8 = At { slot, parent_slot, parent_root, sched, rosters: &committed };
        let mut o = Overlay::new(base_state);

        // 1. Slot processing. The rest of the block reads the lists its
        // fixes made through `slot::WithFixed`: the first block of a day
        // draws its proposer from that day's list, fixed here.
        let ran = slot::run(&mut o, &at8.cx(&Unread), &committed, &self.tdh, &self.seats, height).unwrap();
        let lists = slot::WithFixed::new(&committed, &ran.fixes);
        let at8 = At { rosters: &lists, ..at8 };
        let own_weight = ran.weights.last().filter(|w| w.0 == slot).unwrap().1;
        let fixes: Vec<(u32, Roster)> = ran.fixes.iter().map(|f| (f.day, f.record.clone())).collect();
        let want: Vec<(u32, Roster)> = b.get("rosterFixes").map_or(vec![], |x| {
            x.as_array().unwrap().iter().map(|f| (n(&f["day"]) as u32, roster_of(&f["record"]))).collect()
        });
        assert_eq!(fixes, want, "{at}: roster fixes");
        assert_eq!(ran.epochs.len() as u64, n(&b["epochsProcessed"]), "{at}: epochs processed");

        // 2. The proposer and its reveal.
        let proposer = committees::proposer(&o, &at8.cx(&Unread), slot).unwrap();
        assert_eq!(proposer.key_id, b32(&b["proposer"]["keyId"]), "{at}: the proposer");
        assert_eq!(proposer.key_id, b32(&h["proposerKeyId"]), "{at}: field 6");
        let reveal: [u8; 96] = bytes(&h["randaoReveal"]).try_into().unwrap();
        let mix = randao::check_header(&o, &at8.cx(&Unread), &proposer.key_id, &reveal).unwrap().unwrap().mix;
        assert_eq!(mix, b32(&b["blockContext"]["randaoMix"]), "{at}: the mix");

        // 3. The settle and system work, the units reading the naming:
        // first, at scanBudget's slot, on two copies at its budgets.
        let budgets = |budget: u64| {
            let mut copy = Overlay::new(base_state);
            copy.absorb(o.diff().clone());
            let mut here = Overlay::new(base_state);
            here.absorb(o.diff().clone());
            let named = Named { view: &here, rosters: &lists, day, through_bindings: true };
            let run = system::run_with_budget(&mut copy, &env, &at8.cx(&named), budget).unwrap();
            (run, typed::get::<RosterScan, _>(&copy, &keys::roster_scan()).unwrap().next)
        };
        Chain::scan_budget(&mut self.scan_budget, slot, &budgets);
        let system = {
            let mut here = Overlay::new(base_state);
            here.absorb(o.diff().clone());
            let named = Named { view: &here, rosters: &lists, day, through_bindings: true };
            system::run(&mut o, &env, &at8.cx(&named)).unwrap()
        };
        // 1.13: rule version 1 runs AUTO alone, so the settle's units
        // write no AwardDelivery record and no CLAIM_POOL balance (and the
        // block's end below checks the block's whole diff).
        for k in o.diff().keys() {
            assert!(!claim_record(k), "{at}: the settle wrote a record of CLAIM, {}", chain_tx::hash::hex(k));
        }
        let w = &b["systemWork"];
        assert_eq!(
            (system.settle.chunks.work, system.raise_work, system.bindings, system.roster.work),
            (n(&w["settle"]), n(&w["classSRaise"]), n(&w["bindingStep"]), n(&w["rosterScan"])),
            "{at}: system work"
        );
        assert_eq!((system.queue.work, system.merge, system.scan), (0, 0, 0), "{at}: no queue, merge or rating scan");
        match (&system.settle.start, b.get("settleStart")) {
            (Some(st), Some(x)) => assert_eq!(
                (st.day, st.issuance, st.forfeit_pool, st.returned, st.slots, st.vote_total, st.keys, st.work),
                (
                    n(&x["day"]) as u32,
                    common::int(&x["issuance"]),
                    common::int(&x["forfeitPool"]),
                    common::int(&x["returned"]),
                    common::int(&x["slots"]),
                    common::int(&x["voteTotal"]),
                    n(&x["keys"]) as u32,
                    n(&x["work"]),
                ),
                "{at}: the settle's start"
            ),
            (None, None) => {}
            (got, want) => panic!("{at}: the settle's start {got:?}, the log's {want:?}"),
        }
        let units: Vec<u64> = system.settle.chunks.ran.iter().map(|u| u.work).collect();
        let want: Vec<u64> =
            b.get("settleUnits").map_or(vec![], |x| x.as_array().unwrap().iter().map(|u| n(&u["work"])).collect());
        assert_eq!(units, want, "{at}: the settle's units");
        self.payouts += system
            .settle
            .chunks
            .ran
            .iter()
            .flat_map(|r| &r.units)
            .filter(|u| matches!(u, chain_exec::settle::Unit::Settled { credits, .. } if !credits.is_empty()))
            .count();
        let scanned: Vec<(B32, u64, u64)> = system.roster.accounts.clone();
        let want: Vec<(B32, u64, u64)> = b.get("rosterScan").map_or(vec![], |x| {
            x.as_array().unwrap().iter().map(|a| (b32(&a["account"]), n(&a["weight"]), n(&a["work"]))).collect()
        });
        assert_eq!(scanned, want, "{at}: the roster scan");

        // 4. SYSTEM.
        let items: Vec<TdhDailyApply> =
            section(SEC_SYSTEM).iter().map(|i| TdhDailyApply::decode_item(i).unwrap()).collect();
        let current = typed::get::<Meta, _>(&o, &keys::meta()).unwrap().tdh_cycle_current;
        daily::check_block(&items, current, self.activation_day, time, u64::from(rules.tdh_apply_from_ms)).unwrap();
        let mut apply_work = 0;
        for item in section(SEC_SYSTEM) {
            let applied = match daily::apply(&mut o, item, &ApplyContext { params: &params, time_ms: time }) {
                Ok(a) => a,
                Err(e) => panic!("{at}: TDH_DAILY_APPLY {e:?}"),
            };
            assert_eq!(applied.cycle_root, b32(&b["tdhDailyApply"]["cycleRoot"]), "{at}: the cycle root");
            self.export.push(applied.cycle_root);
            self.export_hash = applied.cycle_root;
            apply_work += applied.work;
        }
        assert_eq!(system.used() + apply_work, n(&w["total"]), "{at}: the system work's total");

        // 5. VOTES.
        let vote_items: Vec<VoteItem> = section(SEC_VOTES).iter().map(|i| VoteItem::decode(i).unwrap()).collect();
        // The block's renewals, read once across VOTES and AUTH (8.1).
        let mut renewals = chain_exec::consensus::lapse::Renewals::for_block(&rules);
        let ran_votes = votes::apply(&mut o, &at8.cx(&Unread), &vote_items, &mut renewals).unwrap().unwrap();
        let first: Vec<(u64, B32, u64)> = ran_votes.first.iter().map(|f| (f.slot, f.key_id, f.w)).collect();
        let want: Vec<(u64, B32, u64)> = b.get("firstIncluded").map_or(vec![], |x| {
            x.as_array().unwrap().iter().map(|f| (n(&f["slot"]), b32(&f["keyId"]), n(&f["w"]))).collect()
        });
        assert_eq!(first, want, "{at}: the first inclusions");
        let ffg: Vec<(&str, B32, u64)> = ran_votes
            .ffg
            .iter()
            .map(|c| (if c.target == Target::Current { "current" } else { "previous" }, c.key_id, c.weight))
            .collect();
        let want: Vec<(&str, B32, u64)> = b.get("ffgCounted").map_or(vec![], |x| {
            x.as_array().unwrap().iter().map(|c| (c[0].as_str().unwrap(), b32(&c[1]), n(&c[2]))).collect()
        });
        assert_eq!(ffg, want, "{at}: the FFG counts");

        // 5b. AUTH, then FAULTS, each against the state the items before it
        // left (8.1, 8.5).
        let auth_items: Vec<_> =
            section(SEC_AUTH).iter().map(|i| chain_tx::consensus::decode_auth_item(i).unwrap()).collect();
        let mut listed_before = Vec::new();
        for it in &auth_items {
            let account = chain_exec::consensus::roster::effective(&o, &address_account(&it.wallet), true).unwrap();
            let va = typed::get::<ValidatorAuth, _>(&o, &keys::validator_auth(&account)).unwrap();
            let taken = it
                .keys
                .iter()
                .filter(|k| {
                    let kid = chain_tx::consensus::validator_key_id(&k.pubkey);
                    let rec = typed::get::<KeyAuth, _>(&o, &keys::key_auth(&kid)).unwrap();
                    chain_state::records::exists(&o, &keys::key_auth(&kid)).unwrap() && rec.account != account
                })
                .count() as u64;
            listed_before.push((u64::from(va.listed), taken));
        }
        let applied =
            auth::apply(&mut o, &at8.cx(&Unread), &env, &self.domain, &auth_items, &mut renewals).unwrap().unwrap();
        let want = b.get("auth").map_or(&[][..], |x| x.as_array().unwrap().as_slice());
        assert_eq!(applied.len(), want.len(), "{at}: the AUTH items");
        for ((a, (listed, taken)), w) in applied.iter().zip(&listed_before).zip(want) {
            let list = |v: &Json| v.as_array().unwrap().iter().map(b32).collect::<Vec<_>>();
            let moved: Vec<(B32, B32)> =
                w["moved"].as_array().unwrap().iter().map(|m| (b32(&m["keyId"]), b32(&m["from"]))).collect();
            assert_eq!(
                (a.account, a.weight, &a.moved, &a.named, &a.dropped, &a.deleted),
                (
                    b32(&w["account"]),
                    n(&w["weight"]),
                    &moved,
                    &list(&w["named"]),
                    &list(&w["dropped"]),
                    &list(&w["deleted"])
                ),
                "{at}: the authorization"
            );
            assert_eq!((*listed, *taken), (n(&w["listedBefore"]), n(&w["taken"])), "{at}: listedBefore and taken");
            assert_eq!(a.receivable.is_some(), w.get("receivable").is_some(), "{at}: the Receivable");
        }
        let evidence: Vec<_> =
            section(SEC_FAULTS).iter().map(|i| chain_tx::consensus::decode_fault_item(i).unwrap()).collect();
        let faulted = faults::apply(&mut o, &at8.cx(&Unread), &evidence).unwrap().unwrap().faults();
        let want = b.get("faults").map_or(&[][..], |x| x.as_array().unwrap().as_slice());
        assert_eq!(faulted.len(), want.len(), "{at}: the FAULTS items");
        for (f, w) in faulted.iter().zip(want) {
            let slots: Vec<u64> = w["slots"].as_array().unwrap().iter().map(n).collect();
            assert_eq!((f.key_id, &f.slots, f.work), (b32(&w["keyId"]), &slots, n(&w["work"])), "{at}: the fault");
            let incidents = w["incidents"].as_array().unwrap();
            assert_eq!(f.incidents.len(), incidents.len(), "{at}: its incidents");
            for (d, x) in f.incidents.iter().zip(incidents) {
                // draft A: each incident's ladder step, its period only when
                // it excludes, and the Incident record written.
                let period = d.excludes.then_some((u64::from(d.from_day), u64::from(d.to_day)));
                let want_period = match &x["period"] {
                    Json::Null => None,
                    p => Some((n(&p[0]), n(&p[1]))),
                };
                assert_eq!(
                    (d.account, d.excludes, u64::from(d.step), period),
                    (b32(&x["account"]), x["excludes"].as_bool().unwrap(), n(&x["ladderStep"]), want_period),
                    "{at}: the incident"
                );
                let rec = typed::get::<Incident, _>(&o, &keys::incident(&d.account)).unwrap();
                let r = &x["record"];
                assert_eq!(
                    (
                        rec.from_day,
                        rec.to_day,
                        rec.step,
                        rec.excluded_until_day,
                        rec.last_incident_day,
                        rec.prev_incident_day
                    ),
                    (
                        n(&r["fromDay"]) as u32,
                        n(&r["toDay"]) as u32,
                        n(&r["step"]) as u8,
                        n(&r["excludedUntilDay"]) as u32,
                        n(&r["lastIncidentDay"]) as u32,
                        n(&r["prevIncidentDay"]) as u32,
                    ),
                    "{at}: the Incident record"
                );
            }
        }

        // 6. The naming once, then TXS.
        let mut here = Overlay::new(base_state);
        here.absorb(o.diff().clone());
        let named = Named { view: &here, rosters: &lists, day, through_bindings: true };
        let proposer_account = named.namer(&proposer.key_id).unwrap().unwrap_or(ZERO32);
        let fee_rules = fee_rules_of(&rules);
        let base = fees::base_fees_of(base_state, &fee_rules).unwrap();
        let mut block_fees = BlockFees {
            fee_rules: &fee_rules,
            base_fees: base.clone(),
            ru_so_far: 0,
            proposer: (proposer_account, proposer.key_id),
        };
        let mut results = Vec::new();
        for raw in section(SEC_TXS) {
            let (a, signers) = match tx::admit_signed_at(&o, raw, &rules, &at_block, &Native) {
                Ok(x) => x,
                Err(Fail::Rule(r)) => panic!("{at}: a transaction refused at steps 1 to 8: {r:?}"),
                Err(Fail::Stop(e)) => panic!("{at}: {e:?}"),
            };
            let step = FeeStep::new(&block_fees, signers.fee_allowance, &rules);
            let e = match tx::execute_charged(&o, &env, &a, &signers.cosigners, &step).unwrap() {
                TxOutcome::Executed(e) => e,
                TxOutcome::Inadmissible(r) => panic!("{at}: step 9 refused {r:?}"),
            };
            let charge = e.fee.unwrap();
            block_fees.ru_so_far += charge.ru_used;
            o.absorb(e.diff);
            results.push((a.tx_id, e.code, e.detail, charge.charge, charge.ru_used));
        }
        let want: Vec<(B32, u16, u32, u128, u64)> = b["results"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| {
                (
                    b32(&r["txId"]),
                    n(&r["code"]) as u16,
                    n(&r["detail"]) as u32,
                    common::int(&r["feePaid"]),
                    n(&r["ruUsed"]),
                )
            })
            .collect();
        assert_eq!(results, want, "{at}: the results");

        // 7. The end of the block.
        let section_bytes: Vec<(u16, u64)> =
            body.iter().map(|(id, items)| (*id, items.iter().map(|i| i.len() as u64).sum())).collect();
        let used = fee_rules.block_use(&section_bytes, block_fees.ru_so_far);
        let parent_resources: Vec<u8> =
            sched.rules_at(parent_slot).unwrap().fee_resources.iter().map(|r| r.0).collect();
        let end = EndOfBlock {
            proposer_key: proposer.key_id,
            first: &ran_votes.first,
            slot_weight: own_weight,
            fee_rules: &fee_rules,
            parent_resources: &parent_resources,
            base: &base,
            used: &used,
            mix,
        };
        let ended = {
            let named = Named { view: &here, rosters: &lists, day, through_bindings: true };
            end::end_of_block(&mut o, &at8.cx(&named), &end).unwrap().unwrap()
        };
        let f13: Vec<(u8, u64, u128)> = ended.field13.iter().map(|r| (r.resource, r.used, r.base_fee)).collect();
        let want: Vec<(u8, u64, u128)> = b["field13"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| (n(&r["resource"]) as u8, n(&r["used"]), common::int(&r["baseFee"])))
            .collect();
        assert_eq!(f13, want, "{at}: field 13");
        let want: Vec<(B32, u128)> = b.get("feeShareCredits").map_or(vec![], |x| {
            x.as_array().unwrap().iter().map(|c| (b32(&c["keyId"]), common::int(&c["amount"]))).collect()
        });
        assert_eq!(ended.credits, want, "{at}: the fee-share credits");
        let context = section(SEC_CONTEXT);
        assert_eq!(context.len(), 1, "{at}: one BlockContext");
        let tx_root = b.get("sectionRoots").and_then(|r| r.get("6")).map_or(list_root("6529.BodySection.v1", &[]), b32);
        self.history.push(end::history_leaf(
            height,
            time,
            &keccak256(&context[0]),
            &tx_root,
            section(SEC_TXS).len() as u32,
        ));
        drop(here);

        // The roots and the commitment's fields chain-exec gives.
        let d = o.into_diff();
        self.s.apply(&d).unwrap();
        // 1.13: rule version 1 runs AUTO alone. No block writes an
        // AwardDelivery record or CLAIM_POOL's balance, so no payout joins
        // a claimable and no own bucket pays one.
        for k in d.keys() {
            assert!(!claim_record(k), "{at}: a record of CLAIM written, {}", chain_tx::hash::hex(k));
        }
        // Rule version 1 runs none of the later rule versions' operations,
        // whose grants, handles, pending credits, proposals and holds are
        // every queue item's source (5.8), so no block writes a QueueItem
        // record at all, nor a RatingTotal record: the cost bench measures
        // that system work under rule set L.
        for k in d.keys() {
            assert!(!k.starts_with(&keys::family::RATING_TOTAL.to_be_bytes()), "{at}: a RatingTotal record written");
            assert!(
                !k.starts_with(&keys::family::QUEUE_ITEM.to_be_bytes()),
                "{at}: a QueueItem record written, {}",
                chain_tx::hash::hex(k)
            );
        }
        let f = &b["stateCommitmentFields"];
        assert_eq!(self.s.roots().0, b32(&f["appStateRoot"]), "{at}: appStateRoot");
        assert_eq!(self.s.roots().1, b32(&f["registrationRoot"]), "{at}: registrationRoot");
        assert_eq!(self.export_hash, b32(&f["tdhExportHash"]), "{at}: tdhExportHash");
        assert_eq!(self.export.root(), b32(&f["tdhExportAcc"]), "{at}: tdhExportAcc");
        assert_eq!(self.history.root(), b32(&f["txHistoryAcc"]), "{at}: txHistoryAcc");
        // The frontier the node keeps beside the state gives the same
        // accumulators back.
        for acc in [&self.history, &self.export] {
            let back = ListAcc::decode(acc.root_class(), &acc.encode()).unwrap();
            assert_eq!(back.root(), acc.root(), "{at}: {}'s frontier", acc.root_class());
        }
        let roster = |d: u32| -> Option<B32> {
            let k = keys::roster(d);
            chain_state::records::exists(&self.s, &k)
                .unwrap()
                .then(|| typed::get::<Roster, _>(&self.s, &k).unwrap().roster_root)
        };
        assert_eq!(roster(day), Some(b32(&f["rosterRoot"])), "{at}: rosterRoot");
        assert_eq!(roster(day + 1).unwrap_or(ZERO32), b32(&f["nextRosterRoot"]), "{at}: nextRosterRoot");
        let fin = typed::get::<Finality, _>(&self.s, &keys::finality()).unwrap();
        assert_eq!(fin, finality(&b["finality"]), "{at}: Finality");
        for fx in ran.fixes {
            self.rosters.0.insert(fx.day, fx.entries);
        }
        self.head = (slot, b32(&b["blockRoot"]), height);
    }
}

/// Whether `k` is an AwardDelivery record or a CLAIMABLE balance of any
/// account in any asset (1.13), which rule version 1 never writes.
fn claim_record(k: &[u8]) -> bool {
    let claimable = keys::balance(keys::HolderKind::Claimable, &ZERO32, &ZERO32);
    k.starts_with(&keys::family::AWARD_DELIVERY.to_be_bytes()) || k.starts_with(&claimable[..claimable.len() - 64])
}

/// An address account's id: the wallet's address word.
fn address_account(w: &[u8; 20]) -> B32 {
    let mut a = [0u8; 32];
    a[12..].copy_from_slice(w);
    a
}

/// The records of both trees, as a log lists them after its last block.
fn records_of(x: &Json) -> BTreeMap<Vec<u8>, Vec<u8>> {
    x["finalAppRecords"]
        .as_array()
        .unwrap()
        .iter()
        .chain(x["finalRegistrationRecords"].as_array().unwrap())
        .map(|r| (bytes(&r["stateKey"]), bytes(&r["valueBytes"])))
        .collect()
}

#[test]
fn the_v1_log() {
    let log = log();
    let mut ch = Chain::anchor(&log);
    ch.scan_budget = Some((log["scanBudget"].clone(), false));
    let blocks = log["blocks"].as_array().unwrap();
    assert_eq!(blocks.len(), 73);
    for b in blocks {
        ch.block(b);
    }
    assert_eq!(ch.scan_budget.as_ref().map(|s| s.1), Some(true), "scanBudget's slot is one of v1Log's blocks");
    assert!(ch.payouts > 0, "v1Log's settles pay out, each past the delivery mode's read");
    // Epoch 2 finalized at slot 32, and the last block's state record by
    // record.
    let at_32 = blocks.iter().find(|b| n(&b["slot"]) == 32).unwrap();
    assert!(finality(&at_32["finality"]).finalized.epoch >= 2);
    let want: BTreeMap<Vec<u8>, Vec<u8>> = log["finalAppRecords"]
        .as_array()
        .unwrap()
        .iter()
        .chain(log["finalRegistrationRecords"].as_array().unwrap())
        .map(|r| (bytes(&r["stateKey"]), bytes(&r["valueBytes"])))
        .collect();
    let got: BTreeMap<Vec<u8>, Vec<u8>> = ch.s.entries().unwrap().into_iter().collect();
    assert_eq!(got.len(), want.len(), "the records after the last block");
    for (k, v) in &want {
        assert_eq!(got.get(k), Some(v), "the record at {}", chain_tx::hash::hex(k));
    }
}

/// v1LogMore's `step9Refusals` on v1Log's last state, at the slot after its
/// last block, against the base fees in state (the floors) with no
/// transaction before it: steps 1 to 8 pass (`tx::admit_signed_at`), and
/// steps 9 and 10 (`tx::execute_charged`) give the case's refusal, or for
/// the self-transfer its handler's failure, 0x2901 naming body field 4,
/// with its ruUsed and fee. The block-RU case starts from its `ruBefore`,
/// 19,856,801 RU, so the transaction's maxWork does not fit what is left
/// (0x030B, header field 14).
fn step9_refusals(ch: &Chain, more: &Json) {
    let (slot, root, height) = ch.head;
    let next = &more["blocks"][0];
    assert_eq!((n(&next["slot"]), b32(&next["header"]["parentRoot"])), (slot + 1, root), "the next block's slot");
    let slot = slot + 1;
    let rules = ch.sched.rules_at(slot).unwrap().clone();
    let time = ch.sched.slot_start_ms(slot).unwrap();
    let day = ch.sched.cycle_day(slot).unwrap() as u32;
    let params = Params { activation_day: ch.activation_day, ..Params::new(rules.clone()) };
    let at_block = chain_exec::Block { height: height + 1, time_ms: time };
    let env = Env { block: at_block, params: &params, tdh: &ch.tdh, entry_ordinal: &chain_exec::EntryOrdinal::new() };
    let fee_rules = fee_rules_of(&rules);
    let base = fees::base_fees_of(&ch.s, &fee_rules).unwrap();
    let floors: Vec<u128> = rules.fee_resources.iter().map(|(_, r)| r.min_base_fee).collect();
    assert_eq!(base.iter().map(|b| b.1).collect::<Vec<_>>(), floors, "the base fees at the floors");
    let key = b32(&next["proposer"]["keyId"]);
    let named = Named { view: &ch.s, rosters: &ch.rosters, day, through_bindings: true };
    let proposer = (named.namer(&key).unwrap().unwrap_or(ZERO32), key);
    let cases = more["step9Refusals"].as_array().unwrap();
    assert_eq!(cases.len(), 6);
    let mut ran = 0;
    for c in cases {
        let at = c["name"].as_str().unwrap();
        let raw = bytes(&c["signedTx"]);
        assert_eq!(raw.len() as u64, n(&c["txBytes"]), "{at}");
        let block_fees =
            BlockFees { fee_rules: &fee_rules, base_fees: base.clone(), ru_so_far: n(&c["ruBefore"]), proposer };
        let (a, signers) = match tx::admit_signed_at(&ch.s, &raw, &rules, &at_block, &Native) {
            Ok(x) => x,
            Err(Fail::Rule(r)) => panic!("{at}: refused at steps 1 to 8: {r:?}"),
            Err(Fail::Stop(e)) => panic!("{at}: {e:?}"),
        };
        let step = FeeStep::new(&block_fees, signers.fee_allowance, &rules);
        let code = |v: &Json| u16::from_str_radix(v.as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
        match tx::execute_charged(&ch.s, &env, &a, &signers.cosigners, &step).unwrap() {
            TxOutcome::Inadmissible(r) => {
                assert_eq!((r.code, u64::from(r.detail)), (code(&c["step9Code"]), n(&c["step9Detail"])), "{at}")
            }
            TxOutcome::Executed(e) => {
                assert_eq!(code(&c["step9Code"]), 0, "{at}: step 9 admits it");
                let charge = e.fee.unwrap();
                assert_eq!(
                    (e.code, u64::from(e.detail), charge.ru_used, charge.charge),
                    (code(&c["handlerCode"]), n(&c["handlerDetail"]), n(&c["ruUsed"]), common::int(&c["feePaid"])),
                    "{at}: the handler"
                );
            }
        }
        ran += 1;
    }
    assert_eq!(ran, 6);
}

/// 5.9's `v1LogMore`: v1Log, then four blocks after its last:
/// AUTH, by which g4 names test key 5 in place of key 4; FAULTS, the double
/// proposal at slot 5,791 that opens P's incident with no period under the
/// launch values (8.5); 30 transfers whose bytes pass the byte resource's
/// target; and a transfer at the base fee that raised. Each block's system
/// work, sections, results, field 13 and roots are the log's, and after the
/// last every record of both trees is.
#[test]
fn the_v1_log_more() {
    let five = section_5();
    let (log, more) = (&five["v1Log"], &five["v1LogMore"]);
    let mut ch = Chain::anchor(log);
    for b in log["blocks"].as_array().unwrap() {
        ch.block(b);
    }
    assert_eq!(ch.head.1, b32(&more["parentRoot"]), "v1LogMore follows v1Log's last block");
    step9_refusals(&ch, more);
    let blocks = more["blocks"].as_array().unwrap();
    assert_eq!(blocks.len(), 4);
    for b in blocks {
        ch.block(b);
    }
    let f13 = blocks[3]["field13"].as_array().unwrap();
    assert!(common::int(&f13[0]["baseFee"]) > 160_000_000_000_000, "the byte resource's base fee rose");
    let want = records_of(more);
    let got: BTreeMap<Vec<u8>, Vec<u8>> = ch.s.entries().unwrap().into_iter().collect();
    assert_eq!(got.len(), want.len(), "the records after v1LogMore's last block");
    for (k, v) in &want {
        assert_eq!(got.get(k), Some(v), "the record at {}", chain_tx::hash::hex(k));
    }
}

#[test]
fn the_mid_day_genesis() {
    // 3.3, 3.5 and 7.2's `midDayGenesis`: rule version
    // 1's chain from an anchor at 12:00 of day N0, replayed as v1Log is.
    // The first block comes 3 hours after T0, every slot before it empty,
    // the anchor its parent, and carries day N0's TDH_DAILY_APPLY. The block
    // at 22:00 fixes N0 + 1's roster. Day N0's last slot and N0 + 1's first
    // follow, then N0 + 1's second epoch, where day N0's settle starts over
    // the day's 1,440 slots, from T0, with a full day's issuance.
    let m = section_5()["midDayGenesis"].clone();
    let log = serde_json::json!({
        "entries": [m["entry0"].clone()],
        "anchor": m["anchor"].clone(),
        "blocks": m["blocks"].clone(),
    });
    let mut ch = Chain::anchor(&log);
    let blocks = m["blocks"].as_array().unwrap();
    assert_eq!(blocks.len(), 5);
    assert_eq!(b32(&blocks[0]["header"]["parentRoot"]), b32(&m["anchor"]["blockRoot"]), "the anchor its parent");
    for b in blocks {
        ch.block(b);
    }
    let settle = &blocks[4]["settleStart"];
    assert_eq!((n(&settle["day"]), n(&settle["slots"])), (n(&m["entry0"]["activationTimeMs"]) / DAY_MS, 1_440));
}
