//! CHAIN-SPEC section 6's own vectors, `vectors.json` section "6" (from
//! the reference's `fees.py` and `vectors_fees.py`, pinned at the release
//! in `crates/chain-tx/vectors/spec`): every number section 6
//! computes, replayed with this crate's functions. The parts that read
//! state, which balance pays and the records a charge writes, are
//! chain-exec's; here the logs' steps give their payer's balance and, for
//! a KEEP or LEAVE, step 9's work bound, and the FEE budget comes from the
//! grant's record as the log's changes leave it. The mempool's vectors
//! (6.5) are chain-tx's.
//!
//! The file writes amounts past 2^64 as JSON numbers, which serde_json
//! reads only as floats, so the text's long integers are read as strings
//! first (`exact`).

mod common;

use std::collections::BTreeMap;

use chain_econ::fees::{
    encode_resource_uses, FeeResource, FeeRules, Payer, RefundTo, ResourceUse, TxTerms, MAX_RESOURCES,
};
use chain_econ::SUPPLY_CAP;
use chain_tx::envelope::SignedTx;
use chain_tx::hash::{hex, keccak256, Abi};
use common::{exact, int};
use serde_json::Value;

fn vectors() -> Value {
    let path = format!("{}/../chain-tx/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&exact(&std::fs::read_to_string(&path).unwrap())).unwrap()
}

fn six() -> Value {
    vectors()["6"].clone()
}

fn unhex(h: &str) -> Vec<u8> {
    let h = h.trim_start_matches("0x");
    (0..h.len()).step_by(2).map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap()).collect()
}

fn resource(j: &Value) -> FeeResource {
    FeeResource {
        kind: int(&j["kind"]) as u8,
        section_id: int(&j["sectionId"]) as u16,
        target_per_slot: int(&j["targetPerSlot"]) as u64,
        max_per_block: int(&j["maxPerBlock"]) as u64,
        min_base_fee: int(&j["minBaseFee"]),
        change_denominator: int(&j["changeDenominator"]) as u16,
    }
}

/// A rule set's fee resources, `{"id": FeeResource}`.
fn rules(j: &Value) -> FeeRules {
    let mut rs: Vec<(u8, FeeResource)> =
        j.as_object().unwrap().iter().map(|(id, r)| (id.parse().unwrap(), resource(r))).collect();
    rs.sort_by_key(|r| r.0);
    FeeRules::new(rs).unwrap()
}

/// `{"id": n}` as `(id, n)` ascending.
fn by_id(j: &Value) -> Vec<(u8, u128)> {
    let mut out: Vec<(u8, u128)> = j.as_object().unwrap().iter().map(|(id, n)| (id.parse().unwrap(), int(n))).collect();
    out.sort_by_key(|x| x.0);
    out
}

/// FeeMarket records, `[{stateKey, valueBytes}]`: key `0x0A05 ||
/// uint8 resourceId`, value its schema header `0x0A05 0001` and `uint128
/// baseFee` (4.3).
fn fee_market(records: &Value) -> Vec<(u8, u128)> {
    records
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            let key = unhex(r["stateKey"].as_str().unwrap());
            let value = unhex(r["valueBytes"].as_str().unwrap());
            assert_eq!((&key[..2], key.len()), (&[0x0A, 0x05][..], 3));
            assert_eq!((&value[..4], value.len()), (&[0x0A, 0x05, 0x00, 0x01][..], 20));
            (key[2], u128::from_be_bytes(value[4..].try_into().unwrap()))
        })
        .collect()
}

fn field_13(j: &Value) -> Vec<ResourceUse> {
    j.as_array()
        .unwrap()
        .iter()
        .map(|e| ResourceUse {
            resource: int(&e["resource"]) as u8,
            used: int(&e["used"]) as u64,
            base_fee: int(&e["baseFee"]),
        })
        .collect()
}

#[test]
fn the_constants() {
    let all = vectors();
    let v = &all["6"];
    assert_eq!(int(&v["feeCap"]), SUPPLY_CAP);
    assert_eq!(rules(&all["6"]["feeResources"]), FeeRules::v1());
    assert_eq!(v["feePool"].as_str(), Some(common::FEE_POOL));
    // The proposer key's bucket, which takes the tips (6.4, 1.11).
    let b = &v["proposerBucket"];
    let id = |k: &str| -> [u8; 32] { unhex(b[k].as_str().unwrap()).try_into().unwrap() };
    let bucket = Abi::tagged("6529.KeyBucket.v1").bytes32(&id("account")).bytes32(&id("keyId")).hash();
    assert_eq!(hex(&bucket), b["holder"].as_str().unwrap());
}

/// 6.2's update, eleven times: its target and the next base fee.
#[test]
fn base_fee_steps() {
    let steps = six()["baseFeeSteps"].as_array().unwrap().clone();
    assert_eq!(steps.len(), 11);
    for s in &steps {
        let name = s["name"].as_str().unwrap();
        let r = resource(&s["feeResource"]);
        let gap = int(&s["slotsSinceParent"]) as u64;
        assert_eq!(u128::from(r.target(gap).unwrap()), int(&s["target"]), "{name}");
        let next = r.next_base_fee(int(&s["resource"]) as u8, int(&s["baseFee"]), int(&s["used"]) as u64, gap);
        assert_eq!(next, Ok(int(&s["next"])), "{name}");
    }
}

/// Four blocks over FeeMarket records across rule changes: each block's
/// base fees and targets under its rule set, field 13 with its CE bytes
/// and hash, the records after, and the next block's base fees.
#[test]
fn rule_changes() {
    let v = six();
    // The made-up rule versions 2 and 3 register resource 3 and drop it
    // (3.3): each entry's fee resource values decode and pass 3.2's rules.
    let sched = &v["ruleChangeSchedule"];
    for e in sched["entries"].as_array().unwrap() {
        for p in e["params"].as_array().unwrap() {
            let key = int(&p["key"]) as u16;
            if (0x0711..=0x07FF).contains(&key) {
                let r = FeeResource::decode(&unhex(p["value"].as_str().unwrap())).unwrap();
                assert_eq!(r.check(), Ok(()), "key 0x{key:04X}");
            }
        }
    }
    let cases = v["ruleChanges"].as_array().unwrap().clone();
    assert_eq!(cases.len(), 6);
    for c in &cases {
        let name = c["name"].as_str().unwrap();
        let rules = rules(&c["feeResources"]);
        // The rule set's resources are the keys its version registers.
        let registered: Vec<u8> = sched["registeredFeeKeys"][int(&c["ruleVersion"]).to_string()]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| (u16::from_str_radix(k.as_str().unwrap().trim_start_matches("0x"), 16).unwrap() - 0x0710) as u8)
            .collect();
        assert_eq!(rules.resources().iter().map(|r| r.0).collect::<Vec<_>>(), registered, "{name}");
        assert!(rules.resources().len() <= MAX_RESOURCES);
        let gap = int(&c["slotsSinceParent"]) as u64;
        let base = rules.base_fees(&fee_market(&c["feeMarketBefore"])).unwrap();
        assert_eq!(base, by_id(&c["baseFees"]), "{name}");
        let targets: Vec<(u8, u128)> =
            rules.resources().iter().map(|(id, r)| (*id, u128::from(r.target(gap).unwrap()))).collect();
        assert_eq!(targets, by_id(&c["targets"]), "{name}");
        let f13 = field_13(&c["field13"]);
        assert_eq!(f13.iter().map(|u| (u.resource, u.base_fee)).collect::<Vec<_>>(), base, "{name}");
        let used: Vec<(u8, u64)> = f13.iter().map(|u| (u.resource, u.used)).collect();
        assert_eq!(rules.resource_uses(&base, &used).unwrap(), f13, "{name}");
        let ce = encode_resource_uses(&f13);
        assert_eq!(ce, unhex(c["field13Ce"].as_str().unwrap()), "{name}");
        assert_eq!(hex(&keccak256(&ce)), c["field13Hash"].as_str().unwrap(), "{name}");
        let after = rules.fee_market_after(&f13, gap).unwrap();
        assert_eq!(after, fee_market(&c["feeMarketAfter"]), "{name}");
        assert_eq!(rules.base_fees(&after).unwrap(), by_id(&c["nextBaseFees"]), "{name}");
    }
}

/// A block of three transactions one slot after its parent: its use from
/// the items' lengths and `ruUsed` (6.1), field 13 and FeeMarket after.
#[test]
fn field_13_of_a_block() {
    let x = six()["field13"].clone();
    let rules = FeeRules::v1();
    let bytes: u128 = x["txItemLengths"].as_array().unwrap().iter().map(int).sum();
    let ru: u128 = x["txRuUsed"].as_array().unwrap().iter().map(int).sum();
    let used = rules.block_use(&[(6, bytes as u64)], ru as u64);
    assert_eq!(used.iter().map(|(id, n)| (*id, u128::from(*n))).collect::<Vec<_>>(), by_id(&x["used"]));
    let base = rules.base_fees(&fee_market(&x["feeMarketBefore"])).unwrap();
    assert_eq!(base, by_id(&x["baseFees"]));
    let f13 = rules.resource_uses(&base, &used).unwrap();
    assert_eq!(f13, field_13(&x["field13"]));
    let ce = encode_resource_uses(&f13);
    assert_eq!(ce, unhex(x["field13Ce"].as_str().unwrap()));
    assert_eq!(hex(&keccak256(&ce)), x["field13Hash"].as_str().unwrap());
    assert_eq!(rules.fee_market_after(&f13, 1).unwrap(), fee_market(&x["feeMarketAfter"]));
}

/// 6.3's five charges, each part.
#[test]
fn charges() {
    let cases = six()["charges"].as_array().unwrap().clone();
    assert_eq!(cases.len(), 5);
    for c in &cases {
        let name = c["name"].as_str().unwrap();
        let terms =
            TxTerms::new(int(&c["txBytes"]) as u64, int(&c["maxWork"]) as u64, int(&c["maxFee"]), int(&c["tipPerRU"]));
        let f = FeeRules::v1()
            .fee(&[(1, int(&c["b1"])), (2, int(&c["b2"]))], terms, Payer::Principal, u128::MAX, None)
            .unwrap();
        assert_eq!((f.worst(), f.reserve()), (int(&c["worst"]), int(&c["reserve"])), "{name}");
        assert_eq!(f.cover(None), Ok(()), "{name}");
        let x = f.charge(int(&c["ruUsed"]) as u64, 0).unwrap();
        assert_eq!(
            (x.base, x.tip_room, x.tip, x.charge, x.refund),
            (int(&c["base"]), int(&c["tipRoom"]), int(&c["tip"]), int(&c["charge"]), int(&c["refund"])),
            "{name}"
        );
    }
}

/// A grant's FEE budget, `(limit, spent)`, from its Capability record's
/// value (4.3): the schema header, `uint32 version, bytes32 grantor, uint8
/// granteeKind, bytes32 grantee, set<uint16> ops, uint16 flags,
/// list<Scope> scopes, list<GrantBudget> budgets, ...`, each budget
/// `(uint8 kind, bytes32 assetId, uint128 limit, uint128 spent)`, the FEE
/// budget of kind 4.
fn fee_budget(value: &[u8]) -> Option<(u128, u128)> {
    let u32_at = |i: usize| u32::from_be_bytes(value[i..i + 4].try_into().unwrap()) as usize;
    let mut i = 4 + 4 + 32 + 1 + 32;
    i += 4 + 2 * u32_at(i);
    i += 2;
    i += 4 + 34 * u32_at(i);
    let n = u32_at(i);
    i += 4;
    (0..n).map(|k| i + 65 * k).find(|&b| value[b] == 4).map(|b| {
        let at = |j: usize| u128::from_be_bytes(value[j..j + 16].try_into().unwrap());
        (at(b + 33), at(b + 49))
    })
}

/// What one step of a fee log did.
#[derive(Default)]
struct Tally {
    refused: usize,
    charged: usize,
    free: usize,
}

/// One step of a fee log (`feeLog`, `mixedBlock`, `keepLeaveDue`): its
/// terms (`worst`, `reserve`, whether a fee is due and, for a KEEP or
/// LEAVE, `dueAt`), step 9's fee coverage and block budget, and for one
/// admitted the charge's parts, the refund and where it goes. Every
/// refusal in these logs is one of section 6's, so its code and detail are
/// the whole of step 9's. `records` are the log's records as the steps
/// before left them; the step's changes are applied after.
fn replay_step(rules: &FeeRules, s: &Value, records: &mut BTreeMap<Vec<u8>, Vec<u8>>, tally: &mut Tally) {
    let name = s["step"].as_str().unwrap();
    let raw = unhex(s["signedTx"].as_str().unwrap());
    let tx = SignedTx::decode(&raw).unwrap();
    let h = &tx.header;
    assert_eq!(raw.len() as u128, int(&s["txBytes"]), "{name}");
    assert_eq!(
        (h.max_fee, h.tip_per_ru, u128::from(h.max_work)),
        (int(&s["maxFee"]), int(&s["tipPerRU"]), int(&s["maxWork"]))
    );
    let op = u16::from_str_radix(s["opType"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
    assert_eq!(op, tx.op_type, "{name}");
    let payer = match op {
        chain_tx::ops::code::PENDING_CLAIM => Payer::ClaimedTotal,
        chain_tx::ops::code::AWARD_CLAIM => Payer::ClaimedAmount,
        chain_tx::ops::code::AWARD_DELIVERY_SET if h.principal == [0; 32] => Payer::AddressAccount,
        // Rule version 1's transfer from an address, as chain-exec pays it:
        // IDENTITY_CREATE's payer would refund to the new principal.
        chain_tx::ops::code::BALANCE_TRANSFER if h.principal == [0; 32] => Payer::AddressAccount,
        _ if h.principal == [0; 32] => Payer::Address,
        _ => Payer::Principal,
    };
    let keep_or_leave = matches!(op, chain_tx::ops::code::IDENTITY_KEEP | chain_tx::ops::code::IDENTITY_LEAVE);
    let bound = keep_or_leave.then(|| int(&s["workBound"]) as u64);
    let base: Vec<u128> = s["baseFees"].as_array().unwrap().iter().map(int).collect();
    let terms = TxTerms::new(raw.len() as u64, h.max_work, h.max_fee, h.tip_per_ru);
    let f = rules.fee(&[(1, base[0]), (2, base[1])], terms, payer, int(&s["payerBalance"]), bound).unwrap();
    assert_eq!(
        (f.worst(), f.reserve(), f.due()),
        (int(&s["worst"]), int(&s["reserve"]), s["feeDue"].as_bool().unwrap()),
        "{name}"
    );
    if let Some(at) = s.get("dueAt") {
        assert_eq!(f.due_at(), Some(int(at)), "{name}");
    }
    tally.free += usize::from(!f.due());
    // A session key's FEE budget, from its grant's record as the steps
    // before left it.
    let budget = h.is_session_key().then(|| {
        let key = [&[0x03, 0x01][..], &h.auth_ref].concat();
        let (limit, spent) = fee_budget(&records[&key]).expect("a FEE budget");
        limit - spent
    });
    let verdict = f.cover(budget).and_then(|()| rules.check_block_budget(int(&s["ruSoFar"]) as u64, h.max_work));
    let code = u16::from_str_radix(s["code"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
    let detail = int(&s["detail"]) as u32;
    match verdict {
        Err(r) => {
            assert_eq!((r.code, r.detail), (code, detail), "{name}");
            tally.refused += 1;
            return;
        }
        Ok(()) => assert_eq!((code, detail), (0, 0), "{name}"),
    }
    let handler = u16::from_str_radix(s["handlerCode"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
    let c = f.charge(int(&s["ruUsed"]) as u64, handler).unwrap();
    assert_eq!(
        (c.base, c.tip_room, c.tip, c.charge, c.refund),
        (int(&s["base"]), int(&s["tipRoom"]), int(&s["tip"]), int(&s["feePaid"]), int(&s["refund"])),
        "{name}"
    );
    // Where the refund goes: a claim's to the address's holder, which
    // state decides, its principal if bound, else the address.
    let to: &[&str] = match payer.refund_to(handler == 0) {
        RefundTo::Principal | RefundTo::NewPrincipal => &["principal"],
        RefundTo::Address => &["address"],
        RefundTo::ClaimHolder => &["principal", "address"],
        RefundTo::Claimable => &["claimable"],
    };
    if c.refund == 0 {
        assert!(s["refundTo"].is_null(), "{name}");
    } else {
        assert!(to.contains(&s["refundTo"][0].as_str().unwrap()), "{name}");
    }
    for ch in s["changes"].as_array().unwrap() {
        let k = unhex(ch["stateKey"].as_str().unwrap());
        match ch["after"].as_str() {
            Some(v) => records.insert(k, unhex(v)),
            None => records.remove(&k),
        };
    }
    tally.charged += 1;
}

/// A log's starting records.
fn records_of(log: &Value) -> BTreeMap<Vec<u8>, Vec<u8>> {
    log["initialRecords"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| (unhex(r["stateKey"].as_str().unwrap()), unhex(r["valueBytes"].as_str().unwrap())))
        .collect()
}

/// The sum of the balances a step lists, the same after every step that
/// lists them.
fn same_sum(steps: &[Value]) {
    let sums: Vec<u128> = steps
        .iter()
        .filter_map(|s| s["balances"].as_array().map(|b| b.iter().map(|x| int(&x["amount"])).sum()))
        .collect();
    assert!(sums.windows(2).all(|w| w[0] == w[1]), "the sum of all balances moved: {sums:?}");
}

/// The fee log's nineteen transactions, each in a block of its own.
#[test]
fn the_fee_log() {
    let log = six()["feeLog"].clone();
    let rules = FeeRules::v1();
    let mut records = records_of(&log);
    let steps = log["steps"].as_array().unwrap();
    assert_eq!(steps.len(), 19);
    let mut t = Tally::default();
    for s in steps {
        replay_step(&rules, s, &mut records, &mut t);
    }
    same_sum(steps);
    assert_eq!((t.refused, t.charged, t.free), (5, 14, 0));
}

/// One block of a transfer that pays, one whose handler fails (0x1007)
/// and a LEAVE that pays no fee: each step, then field 13 from their item
/// lengths and `ruUsed`, and FeeMarket after it.
#[test]
fn a_mixed_block() {
    let x = six()["mixedBlock"].clone();
    let rules = FeeRules::v1();
    let mut records = records_of(&x);
    let steps = x["steps"].as_array().unwrap();
    assert_eq!(steps.len(), 3);
    let mut t = Tally::default();
    for s in steps {
        replay_step(&rules, s, &mut records, &mut t);
    }
    same_sum(steps);
    assert_eq!((t.refused, t.charged, t.free), (0, 3, 1));
    let bytes: u128 = x["txItemLengths"].as_array().unwrap().iter().map(int).sum();
    let ru: u128 = x["txRuUsed"].as_array().unwrap().iter().map(int).sum();
    assert_eq!(ru, steps.iter().map(|s| int(&s["ruUsed"])).sum::<u128>(), "the LEAVE's ruUsed counts too");
    let used = rules.block_use(&[(6, bytes as u64)], ru as u64);
    assert_eq!(used.iter().map(|(id, n)| (*id, u128::from(*n))).collect::<Vec<_>>(), by_id(&x["used"]));
    let base = by_id(&x["baseFees"]);
    let f13 = rules.resource_uses(&base, &used).unwrap();
    assert_eq!(f13, field_13(&x["field13"]));
    let ce = encode_resource_uses(&f13);
    assert_eq!(ce, unhex(x["field13Ce"].as_str().unwrap()));
    assert_eq!(hex(&keccak256(&ce)), x["field13Hash"].as_str().unwrap());
    assert_eq!(rules.fee_market_after(&f13, 1).unwrap(), fee_market(&x["feeMarketAfter"]));
}

/// 6.3's checks each run on their own, and the code step 9 returns: checks
/// 2, 3 and 4; 3 and 4; 4 alone; and a LEAVE due no fee, which skips them.
#[test]
fn coverage_order() {
    let cases = six()["coverageOrder"].as_array().unwrap().clone();
    assert_eq!(cases.len(), 4);
    let rules = FeeRules::v1();
    for c in &cases {
        let name = c["name"].as_str().unwrap();
        let raw = unhex(c["signedTx"].as_str().unwrap());
        let tx = SignedTx::decode(&raw).unwrap();
        let h = &tx.header;
        let leave = tx.op_type == chain_tx::ops::code::IDENTITY_LEAVE;
        // A LEAVE's work bound, 153,300 at launch for one secp256k1 signer
        // and no policy record (5.4); its payer holds nothing, so any bound
        // gives the same verdict.
        if leave {
            assert_eq!(int(&c["payerBalance"]), 0, "{name}");
        }
        let base: Vec<u128> = c["baseFees"].as_array().unwrap().iter().map(int).collect();
        let terms = TxTerms::new(raw.len() as u64, h.max_work, h.max_fee, h.tip_per_ru);
        let f = rules
            .fee(
                &[(1, base[0]), (2, base[1])],
                terms,
                Payer::Principal,
                int(&c["payerBalance"]),
                leave.then_some(153_300),
            )
            .unwrap();
        assert_eq!(
            (f.worst(), f.reserve(), f.due()),
            (int(&c["worst"]), int(&c["reserve"]), c["feeDue"].as_bool().unwrap()),
            "{name}"
        );
        let budget = c["budgetLeft"]
            .as_str()
            .map(|_| int(&c["budgetLeft"]))
            .or_else(|| c["budgetLeft"].as_u64().map(u128::from));
        let got: Vec<(u8, u16, u32)> =
            f.coverage_faults(budget).into_iter().map(|(n, r)| (n, r.code, r.detail)).collect();
        let want: Vec<(u8, u16, u32)> = c["failingChecks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| {
                let code = u16::from_str_radix(x["code"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
                (int(&x["check"]) as u8, code, int(&x["detail"]) as u32)
            })
            .collect();
        assert_eq!(got, want, "{name}");
        let first = f.cover(budget).err().map_or((0, 0), |r| (r.code, r.detail));
        let code = u16::from_str_radix(c["code"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
        assert_eq!(first, (code, int(&c["detail"]) as u32), "{name}");
    }
}

/// When a KEEP or LEAVE's fee is due: a LEAVE whose payer holds `len x b1 +
/// bound x b2` exactly pays, and one unit less pays nothing; a KEEP with
/// `maxWork` above its bound at that amount is due and short of `reserve`
/// (0x0305, detail 0), and one unit less pays nothing; a KEEP whose
/// principal has an AccountPolicy record, with the policy read in its bound,
/// the same at the bound.
#[test]
fn keep_and_leave_due() {
    let x = six()["keepLeaveDue"].clone();
    let steps = x.as_array().unwrap();
    // The last two with an AccountPolicy record, whose read the bound adds.
    assert_eq!(steps.len(), 6);
    let rules = FeeRules::v1();
    let mut records = BTreeMap::new();
    let mut t = Tally::default();
    for s in steps {
        replay_step(&rules, s, &mut records, &mut t);
    }
    assert_eq!((t.refused, t.charged, t.free), (1, 5, 3));
}

/// 5.9's `step9Order` runs step 9's fee coverage too: each case gives its
/// block's base fees, its terms and its payer's balance, `worst`,
/// `reserve` and whether a fee is due, and lists the fee part's fault when
/// it fails on its own (0x0305). Seven cases are signed by a keyType-1
/// session key, whose grant's FEE budget check 4 reads.
#[test]
fn step_9_orders_fee_part() {
    let path = format!("{}/../chain-tx/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    let v: Value = serde_json::from_str(&exact(&std::fs::read_to_string(&path).unwrap())).unwrap();
    let x = &v["5"]["step9Order"];
    let cases = x["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 37);
    let rules = FeeRules::v1();
    let (mut free, mut faults, mut session) = (0, 0, 0);
    let records = |list: &Value| -> Vec<(Vec<u8>, Option<Vec<u8>>)> {
        list.as_array()
            .unwrap()
            .iter()
            .map(|r| (unhex(r["stateKey"].as_str().unwrap()), r["valueBytes"].as_str().map(unhex)))
            .collect()
    };
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let raw = unhex(c["signedTx"].as_str().unwrap());
        let tx = SignedTx::decode(&raw).unwrap();
        let h = &tx.header;
        // A session key's FEE budget, from its grant's record.
        let budget = h.is_session_key().then(|| {
            let mut state: BTreeMap<Vec<u8>, Vec<u8>> =
                records(&x["initialRecords"]).into_iter().filter_map(|(k, v)| v.map(|v| (k, v))).collect();
            for (k, v) in records(&c["records"]) {
                match v {
                    Some(v) => state.insert(k, v),
                    None => state.remove(&k),
                };
            }
            let (limit, spent) = fee_budget(&state[&[&[0x03, 0x01][..], &h.auth_ref].concat()]).expect("a FEE budget");
            session += 1;
            limit - spent
        });
        assert_eq!(raw.len() as u128, int(&c["txBytes"]), "{name}");
        let payer = match tx.op_type {
            chain_tx::ops::code::PENDING_CLAIM => Payer::ClaimedTotal,
            chain_tx::ops::code::AWARD_CLAIM => Payer::ClaimedAmount,
            chain_tx::ops::code::AWARD_DELIVERY_SET if h.principal == [0; 32] => Payer::AddressAccount,
            chain_tx::ops::code::BALANCE_TRANSFER if h.principal == [0; 32] => Payer::AddressAccount,
            _ if h.principal == [0; 32] => Payer::Address,
            _ => Payer::Principal,
        };
        let keep_or_leave =
            matches!(tx.op_type, chain_tx::ops::code::IDENTITY_KEEP | chain_tx::ops::code::IDENTITY_LEAVE);
        let bound = keep_or_leave.then(|| int(&c["workBound"]) as u64);
        let base: Vec<u128> = c["baseFees"].as_array().unwrap().iter().map(int).collect();
        let terms = TxTerms::new(raw.len() as u64, h.max_work, h.max_fee, h.tip_per_ru);
        let f = rules.fee(&[(1, base[0]), (2, base[1])], terms, payer, int(&c["payerBalance"]), bound).unwrap();
        assert_eq!(
            (f.worst(), f.reserve(), f.due()),
            (int(&c["worst"]), int(&c["reserve"]), c["feeDue"].as_bool().unwrap()),
            "{name}"
        );
        free += usize::from(!f.due());
        let want: Vec<(u16, u32)> = c["faults"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|x| x["part"] == "fee")
            .map(|x| {
                (
                    u16::from_str_radix(x["code"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap(),
                    int(&x["detail"]) as u32,
                )
            })
            .collect();
        let got: Vec<(u16, u32)> = f.cover(budget).err().map(|r| (r.code, r.detail)).into_iter().collect();
        assert_eq!(got, want, "{name}");
        faults += got.len();
    }
    // Seven since draft A: 1.4's session-key order adds five.
    assert_eq!(session, 7, "seven cases signed by a session key");
    assert_eq!((free, faults), (3, 4), "three KEEPs and LEAVEs due no fee, and four uncovered");
}

/// "6".commonFees: four common transactions' fees at rule version 1's
/// floors, each `len x b1 + ruUsed x b2` charged with no tip, and at the
/// earlier RU floor of 1e13. chain-tx's `common_fees` derives each ruUsed
/// from 5.4's prices.
#[test]
fn common_fees() {
    let x = six()["commonFees"].clone();
    let rules = FeeRules::v1();
    let floors = rules.first_base_fees();
    assert_eq!(floors, vec![(1, int(&x["floors"]["bytes"])), (2, int(&x["floors"]["ru"]))]);
    let before = vec![(1, int(&x["before"]["bytesFloor"])), (2, int(&x["before"]["ruFloor"]))];
    let fee = |fees: &[(u8, u128)], len: u128, ru: u128| {
        let ru = ru as u64;
        let f = rules.fee(fees, TxTerms::new(len as u64, ru, u128::MAX, 0), Payer::Principal, u128::MAX, None).unwrap();
        assert_eq!(f.cover(None), Ok(()));
        let c = f.charge(ru, 0).unwrap();
        assert_eq!((c.tip, c.charge), (0, c.base));
        c.charge
    };
    let cases = x["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 4);
    let (mut total, mut total_before) = (0, 0);
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let len = int(&c["txBytes"]);
        let now = fee(&floors, len, int(&c["ruUsed"]));
        assert_eq!(now, int(&c["fee"]), "{name}");
        let then = fee(&before, len, int(&c["before"]["ruUsed"]));
        assert_eq!(then, int(&c["before"]["fee"]), "{name}");
        total += now;
        total_before += then;
    }
    assert_eq!((total, total_before), (int(&x["totalFee"]), int(&x["totalFeeBefore"])));
}

/// The worst fee of rule version 1's BALANCE_TRANSFER sample at the floors
/// (CHAIN-SPEC 1.3 and 5.4), for node-api's samples
/// to check against: its 342 TXS bytes and the least `maxWork`, 185,300
/// RU (55,300 + 90,000 + (236 + 564) x 50), at the floors of 1.6e14 a byte
/// and 1.6e12 an RU: 342 x 1.6e14 + 185,300 x 1.6e12 = 0.3512 $fake6529.
#[test]
fn the_transfer_samples_worst_fee() {
    const TX_BYTES: u64 = 342;
    const MAX_WORK: u64 = 185_300;
    const BYTES_FLOOR: u128 = 160_000_000_000_000;
    const RU_FLOOR: u128 = 1_600_000_000_000;
    let rules = FeeRules::v1();
    let floor = |id: u8| rules.resources().iter().find(|(i, _)| *i == id).unwrap().1.min_base_fee;
    assert_eq!(
        (floor(chain_econ::fees::RESOURCE_BYTES), floor(chain_econ::fees::RESOURCE_RU)),
        (BYTES_FLOOR, RU_FLOOR)
    );
    let r = chain_tx::rules::Rules::v1(chain_tx::ids::NETWORK_ID_VALIDATOR_2);
    let least = r.prices().transfer_op_work()
        + chain_tx::work::SECP256K1_SIG_WORK
        + (236 + 564) * u64::from(r.state_ru_per_byte);
    assert_eq!(least, MAX_WORK);
    let floors = [(chain_econ::fees::RESOURCE_BYTES, BYTES_FLOOR), (chain_econ::fees::RESOURCE_RU, RU_FLOOR)];
    let f =
        rules.fee(&floors, TxTerms::new(TX_BYTES, MAX_WORK, u128::MAX, 0), Payer::Principal, u128::MAX, None).unwrap();
    assert_eq!(f.worst(), 351_200_000_000_000_000, "0.3512 $fake6529");
    assert_eq!(f.worst(), u128::from(TX_BYTES) * BYTES_FLOOR + u128::from(MAX_WORK) * RU_FLOOR);
}
