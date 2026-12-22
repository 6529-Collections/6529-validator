//! `v1Log` and `v1LogMore` (CHAIN-SPEC 5.9, `vectors.json` "5", chain-tx's
//! copy at the spec commit the core crates pin, the release): rule version 1's
//! chain from its anchor, the frame's conformance test. The anchor is
//! built from the genesis files (`anchor::build`) and must give the log's
//! records, commitment, block and root, and its roster: the record, X and
//! F among its totals, and each entry's keyId, public key, account, weight,
//! `first` and `active`. Each of the 73 blocks is matched from its bytes
//! (`copy::match_bytes`) and applied (`frame::apply_block`) with real BLS,
//! at its own slot on the node's clock. Each must give the log's results,
//! field 13, system work, StateCommitment, roster fixes (each record, X
//! and F included) and Finality, and the chain's last state every final
//! record of both trees. Each roster list, the anchor's and each fix's,
//! is the one its record commits (`roster::verify_list`), its entries'
//! flags among it.
//!
//! A block that applies a TDH day carries the day's four lists, as a node
//! that computed the day holds them. Each list is checked against its
//! root and the header field that commits it before the lists are held
//! (`HeldLists`), and execution reads them through `TdhInputs`.
//!
//! Then `slotRefusals`: two children of the last block, at its slot and
//! the slot before, each refused at copy step 4's slot rule (0x0415,
//! header field 3) before any signature check or slot processing. And
//! `executionMismatches`: four good copies of the block at slot 5,790,
//! each with one header field changed and signed again, judged on the
//! state of its parent at slot 5,773, that validity step 6 makes invalid:
//! fields 8 and 10 with 0x0417, field 13 with 0x0416.
//!
//! `v1LogMore` goes on from v1Log's last block with four blocks, judged as
//! v1Log's are, and its final records; its `refusedOperationBlock` is a
//! bad copy (copy step 2).
//!
//! Each block also runs with its parent read through the warm copy of the
//! roster fix's candidates (`warm::Warm`), which follows the chain block
//! by block, and must give the same `Applied`, every field of it, metering
//! and work included, as with the parent's state read cold.
//!
//! The test stops at the first difference and says where: for a block
//! whose fields 8, 10 or 13 differ, the StateCommitment fields and the
//! system work of the block's own run.

mod common;

use std::collections::BTreeMap;

use chain_block::anchor::{self, GenesisFiles};
use chain_block::codec::Block;
use chain_block::copy::{match_bytes, BadCopy};
use chain_block::frame::{apply_block, build_block, Beside, Inputs, Invalid, Parent, Verdict};
use chain_block::validity::Invalid as Rule;
use chain_block::warm::Warm;
use chain_exec::consensus::auth::VerifiedGenesis;
use chain_exec::consensus::ffg::Finality;
use chain_exec::consensus::roster::{verify_list, Fixed};
use chain_exec::consensus::{invariant, RosterEntry, RosterStore};
use chain_exec::tdh::{Actor, HeldLists, Lists, TdhLeaf};
use chain_exec::typed;
use chain_exec::ExecError;
use chain_state::state::StateView;
use chain_state::{keys, State, StateCommitment};
use chain_tx::codes::{self, Reject};
use chain_tx::hash::{hex, unhex, unhex32, B32};
use chain_tx::schedule::{Entry, Schedule};
use chain_tx::sig::Native;
use serde_json::Value as Json;

fn log() -> Json {
    common::vectors()["5"]["v1Log"].clone()
}

fn bytes(v: &Json) -> Vec<u8> {
    unhex(v.as_str().expect("hex")).expect("hex")
}

fn b32(v: &Json) -> B32 {
    unhex32(v.as_str().expect("hex")).expect("32 bytes")
}

fn n(v: &Json) -> u64 {
    v.as_u64().expect("an integer within u64")
}

fn entry(e: &Json) -> Entry {
    let params =
        e["params"].as_array().expect("params").iter().map(|p| (n(&p["key"]) as u16, bytes(&p["value"]))).collect();
    let mut x = Entry::new(n(&e["ruleVersion"]) as u32, params, n(&e["activationSlot"]), n(&e["activationTimeMs"]));
    x.program_ids_root = b32(&e["programIdsRoot"]);
    assert_eq!(x.params_hash, b32(&e["paramsHash"]), "entry at slot {}", x.activation_slot);
    x
}

fn commitment(f: &Json) -> StateCommitment {
    StateCommitment {
        network_id: b32(&f["networkId"]),
        rule_version: n(&f["ruleVersion"]) as u32,
        height: n(&f["height"]),
        native_time: n(&f["nativeTime"]),
        epoch: n(&f["epoch"]),
        app_state_root: b32(&f["appStateRoot"]),
        registration_root: b32(&f["registrationRoot"]),
        tdh_accounting_root: b32(&f["tdhAccountingRoot"]),
        tdh_export_hash: b32(&f["tdhExportHash"]),
        tdh_export_acc: b32(&f["tdhExportAcc"]),
        eth_input_root: b32(&f["ethInputRoot"]),
        roster_root: b32(&f["rosterRoot"]),
        next_roster_root: b32(&f["nextRosterRoot"]),
        next_roster_height: n(&f["nextRosterHeight"]),
        outbox_root: b32(&f["outboxRoot"]),
        tx_history_acc: b32(&f["txHistoryAcc"]),
        rule_schedule_root: b32(&f["ruleScheduleRoot"]),
    }
}

/// The roster lists a node keeps beside its state, by day and the
/// rosterRoot of the record each was made under: the anchor's and each
/// fix's.
#[derive(Default)]
struct Held(BTreeMap<(u32, B32), Vec<RosterEntry>>);

impl Held {
    /// Keeps each fix's list. The chain here has one head, so no other
    /// head holds a record its retention deleted, and the lists of a
    /// dropped day go under every root; a node keeping more than one head
    /// drops a (day, root) list only once none of them holds that record.
    fn keep(&mut self, fixes: &[Fixed]) {
        for f in fixes {
            self.0.retain(|(day, _), _| !f.dropped.contains(day));
            self.0.insert((f.day, f.record.roster_root), f.entries.clone());
        }
    }
}

impl RosterStore for Held {
    fn len(&self, day: u32, root: &B32) -> Result<Option<u32>, ExecError> {
        Ok(self.0.get(&(day, *root)).map(|l| l.len() as u32))
    }
    fn entry(&self, day: u32, root: &B32, i: u32) -> Result<RosterEntry, ExecError> {
        let l = self.0.get(&(day, *root)).ok_or(ExecError::Input("no roster list under the root"))?;
        l.get(i as usize).copied().ok_or(ExecError::Invariant("a roster index past the list"))
    }
}

fn address(v: &Json) -> [u8; 20] {
    bytes(v).try_into().expect("20 bytes")
}

fn addresses(v: &Json) -> Vec<[u8; 20]> {
    v.as_array().expect("addresses").iter().map(address).collect()
}

/// Holds the day's lists a TDH_DAILY_APPLY item carries (5.2, 5.3), each
/// checked first against its own root and against the header field that
/// commits it, with its count.
fn hold_day(tdh: &mut HeldLists, item: &Json, label: &str) {
    let (h, l) = (&item["header"], &item["lists"]);
    let leaves = l["wallets"]["leaves"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| TdhLeaf {
            wallet: address(&x["wallet"]),
            cid: b32(&x["cid"]),
            identity_tdh: n(&x["identityTDH"]),
            wallet_tdh: n(&x["walletTDH"]),
            wallet_count: n(&x["walletCount"]) as u8,
        })
        .collect();
    let pairs = l["pairs"]["pairs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| {
            let p = addresses(p);
            (p[0], p[1])
        })
        .collect();
    let actors = l["actors"]["actors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| Actor {
            wallet: address(&a["wallet"]),
            registrations: n(&a["registrations"]) as u32,
            registered_to: addresses(&a["registeredTo"]),
            revoked_from: addresses(&a["revokedFrom"]),
        })
        .collect();
    let changes = addresses(&l["changes"]["addresses"]);
    let day = n(&h["cycleDay"]) as u32;
    let roots = tdh.insert_lists(day, Lists { leaves, changes, pairs, actors }).unwrap();
    let got = [
        ("wallets", roots.wallet_root, roots.wallet_count),
        ("changes", roots.changes_root, roots.changes_count),
        ("pairs", roots.pairs_root, roots.pairs_count),
        ("actors", roots.actors_root, roots.actors_count),
    ];
    for (name, root, count) in got {
        let list = &l[name];
        let field = list["field"].as_str().unwrap();
        assert_eq!(root, b32(&list["root"]), "{label}: the {name} list against its root");
        assert_eq!(root, b32(&h[field]), "{label}: the {name} list against the header's {field}");
        assert_eq!(u64::from(count), n(&list["count"]), "{label}: the {name} list's count");
    }
}

/// The StateCommitment fields where `got` and `want` differ, each with
/// both words.
fn differ(got: &StateCommitment, want: &StateCommitment) -> String {
    const NAMES: [&str; 17] = [
        "networkId",
        "ruleVersion",
        "height",
        "nativeTime",
        "epoch",
        "appStateRoot",
        "registrationRoot",
        "tdhAccountingRoot",
        "tdhExportHash",
        "tdhExportAcc",
        "ethInputRoot",
        "rosterRoot",
        "nextRosterRoot",
        "nextRosterHeight",
        "outboxRoot",
        "txHistoryAcc",
        "ruleScheduleRoot",
    ];
    let (g, w) = (got.words(), want.words());
    (1..18)
        .filter(|i| g[*i] != w[*i])
        .map(|i| format!("{} {} (the log's {})", NAMES[i - 1], hex(&g[i]), hex(&w[i])))
        .collect::<Vec<_>>()
        .join("; ")
}

/// A Roster record's fields, in the log's order.
type Roster = (B32, B32, u32, u32, u64, u64, u64, u8);

fn roster_fields(r: &chain_exec::typed::Roster) -> Roster {
    (r.roster_root, r.top, r.keys, r.accounts, r.w, r.x, r.f, r.flags)
}

fn roster_json(r: &Json) -> Roster {
    (
        b32(&r["rosterRoot"]),
        b32(&r["top"]),
        n(&r["keys"]) as u32,
        n(&r["accounts"]) as u32,
        n(&r["W"]),
        n(&r["X"]),
        n(&r["F"]),
        n(&r["flags"]) as u8,
    )
}

/// Every record in `records` holds its value in `s`.
fn holds(s: &State, records: &Json, what: &str) {
    for r in records.as_array().expect("records") {
        let k = bytes(&r["stateKey"]);
        assert_eq!(s.get(&k).unwrap(), Some(bytes(&r["valueBytes"])), "{what}: {}", r["stateKey"]);
    }
}

/// A chain the replay runs: the head's state and the lists kept beside
/// it, and the TDH and roster lists the node holds.
struct Head {
    state: State,
    /// The warm copy of `state`'s candidates, following the chain.
    warm: Warm,
    beside: Beside,
    root: B32,
    slot: u64,
    height: u64,
    lists: Held,
    tdh: HeldLists,
    /// The start check's outcome on the log's genesis files.
    start: VerifiedGenesis,
}

impl Head {
    fn parent(&self) -> Parent<'_> {
        Parent::new(&self.state, self.root, self.slot, self.height, &self.beside)
    }

    fn inputs<'a>(&'a self, sched: &'a Schedule) -> Inputs<'a, Native> {
        Inputs { sched, tdh: &self.tdh, rosters: &self.lists, bls: &common::KeysBls, secp: &Native, start: &self.start }
    }

    /// One block of a log, matched from its bytes (`copy::match_bytes`)
    /// and applied (`frame::apply_block`) at its own slot on the node's
    /// clock: its results, field 13, system work, StateCommitment,
    /// Finality and roster fixes must be the log's.
    fn block(&mut self, b: &Json, nid: &B32, sched: &Schedule) {
        let label = b["label"].as_str().unwrap();
        if let Some(item) = b.get("tdhDailyApply") {
            hold_day(&mut self.tdh, item, label);
        }
        let m = match_bytes(&bytes(&b["block"]), nid, sched, &common::KeysBls)
            .unwrap_or_else(|e| panic!("{label}: a bad copy, {e}"));
        assert_eq!(m.root(), b32(&b["blockRoot"]), "{label}: the block root");
        let (inputs, parent) = (self.inputs(sched), self.parent());
        let got = apply_block(&parent, &m, n(&b["slot"]), &inputs).unwrap_or_else(|e| panic!("{label}: stops, {e}"));
        // The same block read warm: the same Applied, every field.
        let warm = Parent::warm(&self.state, &self.warm, self.root, self.slot, self.height, &self.beside);
        assert!(warm.is_warm(), "{label}: the warm copy is of the parent's state");
        let hot = apply_block(&warm, &m, n(&b["slot"]), &inputs).unwrap_or_else(|e| panic!("{label}: stops warm, {e}"));
        assert_eq!(format!("{hot:?}"), format!("{got:?}"), "{label}: the block read warm and cold");
        let x = match got {
            Verdict::Valid(x) => *x,
            // Fields 8, 10 or 13 differ: the block's own run, as its
            // proposer runs it, says where.
            Verdict::Invalid(why) => match build_block(&parent, m.block(), m.body_roots(), &inputs) {
                Ok(Verdict::Valid(x)) => {
                    let want = commitment(&b["stateCommitmentFields"]);
                    let s = &x.system;
                    panic!(
                        "{label}: {why:?}\n  the commitment's fields that differ: {}\n  system work (settle, class S, \
                         binding step, roster scan, items): {:?}",
                        differ(&x.commitment, &want),
                        (s.settle.chunks.work, s.raise_work, s.bindings, s.roster.work, x.system_items_work)
                    )
                }
                other => panic!("{label}: {why:?}; its proposer's run: {other:?}"),
            },
            other => panic!("{label}: {other:?}"),
        };
        let results: Vec<(B32, u16, u32, u128, u64)> =
            x.results.iter().map(|r| (r.tx_id, r.code, r.detail, r.fee_paid, r.ru_used)).collect();
        let want: Vec<(B32, u16, u32, u128, u64)> = b["results"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| {
                (
                    b32(&r["txId"]),
                    n(&r["code"]) as u16,
                    n(&r["detail"]) as u32,
                    u128::from(n(&r["feePaid"])),
                    n(&r["ruUsed"]),
                )
            })
            .collect();
        assert_eq!(results, want, "{label}: the results");
        let field13: Vec<(u8, u64, u128)> = x.field13.iter().map(|r| (r.resource, r.used, r.base_fee)).collect();
        let want: Vec<(u8, u64, u128)> = b["field13"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| (n(&r["resource"]) as u8, n(&r["used"]), u128::from(n(&r["baseFee"]))))
            .collect();
        assert_eq!(field13, want, "{label}: field 13");
        let w = &b["systemWork"];
        let s = &x.system;
        let work = (s.settle.chunks.work, s.raise_work, s.bindings, s.roster.work, s.used() + x.system_items_work);
        let want = (n(&w["settle"]), n(&w["classSRaise"]), n(&w["bindingStep"]), n(&w["rosterScan"]), n(&w["total"]));
        assert_eq!(work, want, "{label}: system work (settle, class S, binding step, roster scan, total)");
        assert_eq!(x.commitment, commitment(&b["stateCommitmentFields"]), "{label}: the StateCommitment");
        assert_eq!(x.commitment.hash(), b32(&b["stateCommitment"]), "{label}");
        self.warm.follow(&self.state, &x.prepared);
        self.state.commit(x.prepared).unwrap();
        assert_eq!(self.warm, Warm::build(&self.state).unwrap(), "{label}: the copy follows the chain");
        let f = typed::get::<Finality, _>(&self.state, &keys::finality()).unwrap();
        let fj = &b["finality"];
        let cp = |c: &Json| (n(&c["epoch"]), b32(&c["root"]));
        let got = (f.bits, (f.finalized.epoch, f.finalized.root), (f.curr_justified.epoch, f.curr_justified.root));
        let want = (n(&fj["bits"]) as u8, cp(&fj["finalized"]), cp(&fj["currJustified"]));
        assert_eq!(got, want, "{label}: Finality");
        let fixes: Vec<(u32, Roster)> = x.fixes.iter().map(|f| (f.day, roster_fields(&f.record))).collect();
        let want: Vec<(u32, Roster)> = b.get("rosterFixes").map_or(vec![], |f| {
            f.as_array().unwrap().iter().map(|f| (n(&f["day"]) as u32, roster_json(&f["record"]))).collect()
        });
        assert_eq!(fixes, want, "{label}: the roster fixes");
        // The log gives each fix's record, X and F among it; the list the
        // node keeps is the one that record commits, each entry's flags
        // bound in its leaf.
        for f in &x.fixes {
            assert_eq!(verify_list(f.day, &f.record, &f.entries), Ok(()), "{label}: day {}'s list", f.day);
        }
        assert_eq!(invariant::check(&self.state), Ok(()), "{label}: 8.1's invariant");
        self.lists.keep(&x.fixes);
        self.beside = x.beside;
        self.root = m.root();
        self.slot = n(&b["slot"]);
        self.height += 1;
    }
}

/// The log's anchor from its genesis files, checked against the log, as
/// the head of a chain, with the log's network and schedule.
fn the_anchor(v: &Json) -> (Head, B32, Schedule) {
    let a = &v["anchor"];
    let nid = b32(&a["stateCommitmentFields"]["networkId"]);
    let entries: Vec<Entry> = v["entries"].as_array().unwrap().iter().map(entry).collect();
    let sched = Schedule::new(entries, nid);
    assert!(sched.check().is_empty(), "the log's schedule: {:?}", sched.check());

    // The anchor from its two genesis files.
    let g = &a["genesisFiles"];
    let (roster, schedule) = (bytes(&g["roster"]), bytes(&g["schedule"]));
    let files = GenesisFiles { reservations: None, roster: &roster, schedule: &schedule };
    assert_eq!(files.root().unwrap(), b32(&a["genesisFilesRoot"]));
    let an =
        anchor::build(&nid, &chain_tx::consensus::registry_domain(), &files, &common::KeysBls).expect("the anchor");
    assert_eq!(an.mix, b32(&a["anchorMix"]));
    holds(&an.state, &a["appRecords"], "the anchor's app tree");
    holds(&an.state, &a["registrationRecords"], "the anchor's registration tree");
    assert_eq!(an.commitment, commitment(&a["stateCommitmentFields"]), "the anchor's commitment");
    assert_eq!(an.commitment.hash(), b32(&a["stateCommitment"]));
    assert_eq!(an.block().encode(), bytes(&a["block"]), "the anchor block");
    assert_eq!((an.root, an.chain_activation_id), (b32(&a["blockRoot"]), b32(&a["chainActivationId"])));

    let mut lists = Held::default();
    // The genesis day's roster: its record, F and X among its totals, and
    // each entry with `first` (8.1, fix8b) and `active` (fix8c, the leaf
    // binds both).
    let r = &a["roster"];
    assert_eq!(
        (an.roster.day, roster_fields(&an.roster.record)),
        (n(&r["day"]) as u32, roster_json(&r["record"])),
        "the anchor's roster"
    );
    // The leaf hash does not bind the public key, so the list is checked
    // for it here.
    let entries: Vec<(B32, Vec<u8>, B32, u64, bool, bool)> = an
        .roster
        .entries
        .iter()
        .map(|e| (e.key_id, e.pubkey.to_vec(), e.account, e.weight, e.first, e.active))
        .collect();
    let flag = |v: &Json| match n(v) {
        0 => false,
        1 => true,
        x => panic!("a roster entry's flag is 0 or 1, not {x}"),
    };
    let want: Vec<(B32, Vec<u8>, B32, u64, bool, bool)> = r["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            let (key, pubkey, account) = (b32(&e["keyId"]), bytes(&e["pubkey"]), b32(&e["account"]));
            (key, pubkey, account, n(&e["weight"]), flag(&e["first"]), flag(&e["active"]))
        })
        .collect();
    assert_eq!(entries, want, "the anchor's roster list");
    assert_eq!(verify_list(an.roster.day, &an.roster.record, &an.roster.entries), Ok(()), "the anchor's list");
    assert_eq!(invariant::check(&an.state), Ok(()), "8.1's invariant at the anchor");
    lists.keep(std::slice::from_ref(&an.roster));
    let warm = Warm::build(&an.state).unwrap();
    let head = Head {
        state: an.state,
        warm,
        beside: an.beside,
        root: an.root,
        slot: 0,
        height: 0,
        lists,
        tdh: HeldLists::new(),
        start: an.start,
    };
    (head, nid, sched)
}

#[test]
fn v1_log_from_the_anchor() {
    let v = log();
    let (mut head, nid, sched) = the_anchor(&v);
    // `executionMismatches` are rivals of one block of the log, judged on
    // its parent's state when the replay reaches it.
    let cases = v["executionMismatches"].as_array().unwrap();
    assert_eq!(cases.len(), 4);
    let their_parent = Block::decode(&bytes(&cases[0]["block"])).unwrap().header.parent_root;
    let mut judged = 0;
    for b in v["blocks"].as_array().unwrap() {
        if head.root == their_parent {
            execution_mismatches(&head, cases, &nid, &sched);
            judged += 1;
        }
        head.block(b, &nid, &sched);
    }
    assert_eq!(judged, 1, "the mismatches' parent is a block of the log");
    holds(&head.state, &v["finalAppRecords"], "the final app tree");
    holds(&head.state, &v["finalRegistrationRecords"], "the final registration tree");

    // Copy step 4's slot rule: a child at its parent's slot or below is
    // invalid (0x0415, header field 3), its copy steps 1 to 3 passed, with
    // no signature checked and no slot processing (the clock is the
    // parent's slot, past both).
    let (inputs, parent, root, slot) = (head.inputs(&sched), head.parent(), head.root, head.slot);
    for r in v["slotRefusals"].as_array().unwrap() {
        let name = r["name"].as_str().unwrap();
        assert_eq!((n(&r["parentSlot"]), b32(&r["parentRoot"])), (slot, root), "{name}: the last block");
        let m = match_bytes(&bytes(&r["block"]), &nid, &sched, &common::KeysBls).expect("copy steps 1 to 3 pass");
        assert_eq!(m.root(), b32(&r["blockRoot"]), "{name}");
        let want = reject_of(r);
        match apply_block(&parent, &m, slot, &inputs).unwrap() {
            Verdict::Invalid(why) => {
                assert_eq!(why, Invalid::SlotNotAboveParent(want), "{name}");
                assert_eq!(why.reject(), Some(want), "{name}");
            }
            other => panic!("{name}: {other:?}"),
        }
    }
}

/// 5.9's v1LogMore goes on from v1Log's last block:
/// AUTH, FAULTS with a double proposal (kind 2), 30 transfers past the byte
/// resource's target, and a transfer at the raised base fee, each judged
/// as v1Log's are, then every final record of both trees. Then
/// `refusedOperationBlock`, whose TXS item holds an operation rule version
/// 1 does not accept: a bad copy at copy step 2, as no copy can match the
/// root. Its step-9 refusals are chain-exec's, judged through
/// `tx::execute_charged`.
#[test]
fn v1_log_more() {
    let v = log();
    let more = &common::vectors()["5"]["v1LogMore"];
    let (mut head, nid, sched) = the_anchor(&v);
    for b in v["blocks"].as_array().unwrap() {
        head.block(b, &nid, &sched);
    }
    assert_eq!(head.root, b32(&more["parentRoot"]), "v1LogMore follows v1Log's last block");
    let blocks = more["blocks"].as_array().unwrap();
    assert_eq!(blocks.len(), 4);
    for b in blocks {
        head.block(b, &nid, &sched);
    }
    holds(&head.state, &more["finalAppRecords"], "v1LogMore's final app tree");
    holds(&head.state, &more["finalRegistrationRecords"], "v1LogMore's final registration tree");
    let r = &more["refusedOperationBlock"];
    let why = "TXS item does not decode: operation not accepted by the rule set";
    assert_eq!((r["verdict"].as_str(), r["why"].as_str()), (Some("bad copy"), Some(why)));
    match match_bytes(&bytes(&r["block"]), &nid, &sched, &common::KeysBls) {
        Err(BadCopy::TxDecode { reject, .. }) => assert_eq!(reject.code, codes::UNKNOWN_VERSION, "{reject}"),
        other => panic!("refusedOperationBlock: {other:?}"),
    }
}

/// Validity step 6: v1Log's four `executionMismatches`,
/// good copies of the block after `head` (the log's at slot 5,790), each
/// with one header field execution does not give, signed again. Fields 8
/// and 10 are 0x0417; field 13 is 0x0416 with its entry, bit 0x8000 for a
/// base fee.
fn execution_mismatches(head: &Head, cases: &[Json], nid: &B32, sched: &Schedule) {
    let (inputs, parent) = (head.inputs(sched), head.parent());
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let m = match_bytes(&bytes(&c["block"]), nid, sched, &common::KeysBls).expect("a good copy");
        assert_eq!((m.root(), m.proposal_digest(nid)), (b32(&c["blockRoot"]), b32(&c["proposalDigest"])), "{name}");
        assert_eq!(c["verdict"], "invalid", "{name}");
        match apply_block(&parent, &m, m.block().header.slot, &inputs).unwrap() {
            Verdict::Invalid(
                why @ Invalid::Block(Rule::StateCommitment | Rule::ResultsRoot | Rule::Resources { .. }),
            ) => {
                assert_eq!(why.reject(), Some(reject_of(c)), "{name}");
            }
            other => panic!("{name}: {other:?}"),
        }
    }
}

/// A vector's code, as hex, and its detail.
fn reject_of(c: &Json) -> Reject {
    Reject {
        code: u16::from_str_radix(c["code"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap(),
        detail: n(&c["detail"]) as u32,
    }
}
