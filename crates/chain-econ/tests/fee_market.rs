//! Fees by resource: the step's bounds under random blocks, CHAIN-SPEC's
//! own bytes and headers, and the fee market's vectors
//! (`vectors/fee-market.json`, format `6529-fee-market-vectors/6`): format
//! 5 adds the KEEP and LEAVE fee-due cases, the work cases (ruUsed and the
//! bound from its parts) and 1.13's claim table, made here from chain-tx's
//! work and this crate's fees; format 6 a `refused` field, so a file can
//! share the refusals of a rule set and of a block. The Lean lane's own
//! file, in format 6, replays here too.
//!
//! To rewrite the vector file after a deliberate change:
//! `CHAIN_ECON_WRITE_VECTORS=1 cargo test -p chain-econ --test fee_market`.

mod common;

use chain_econ::fees::{
    decode_resource_uses, encode_resource_uses, param_key, FeeResource, FeeRules, Payer, ResourceUse, TxTerms, KIND_RU,
};
use common::{dec, pin, s};
use proptest::prelude::*;
use serde_json::{json, Value};

/// Rule version 1's RU floor; the bytes floor is 100 B.
const B: u128 = 1_600_000_000_000;

fn spec() -> Value {
    let path = format!("{}/../chain-tx/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(h: &str) -> Vec<u8> {
    let h = h.trim_start_matches("0x");
    (0..h.len()).step_by(2).map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap()).collect()
}

/// CHAIN-SPEC's rule set v1 holds the same fee resources, byte for byte:
/// its RuleParams CE carries keys 0x0711 and 0x0712.
#[test]
fn the_spec_rule_parameters() {
    let v = spec();
    let b = unhex(v["3"]["entry0"]["paramsCe"].as_str().unwrap());
    assert_eq!(&b[..4], &[0x41, 0x10, 0, 1]);
    let n = u32::from_be_bytes(b[4..8].try_into().unwrap());
    let mut i = 8;
    let mut found = Vec::new();
    for _ in 0..n {
        let key = u16::from_be_bytes([b[i], b[i + 1]]);
        let len = u32::from_be_bytes(b[i + 2..i + 6].try_into().unwrap()) as usize;
        let value = &b[i + 6..i + 6 + len];
        if let Some((id, r)) = FeeRules::v1().resources().iter().find(|(id, _)| param_key(*id) == key) {
            assert_eq!(value, r.encode(), "key 0x{key:04X}");
            assert_eq!(FeeResource::decode(value), Ok(*r));
            found.push(*id);
        }
        i += 6 + len;
    }
    assert_eq!(i, b.len());
    assert_eq!(found, vec![1, 2]);
    // And the JSON form of the same values.
    for &(id, r) in FeeRules::v1().resources() {
        let j = &v["3"]["ruleSetV1"][format!("feeResource.{id}")];
        assert_eq!(j["kind"].as_u64(), Some(r.kind.into()));
        assert_eq!(j["sectionId"].as_u64(), Some(r.section_id.into()));
        assert_eq!(j["targetPerSlot"].as_u64(), Some(r.target_per_slot));
        assert_eq!(j["maxPerBlock"].as_u64(), Some(r.max_per_block));
        assert_eq!(j["minBaseFee"].as_u64().map(u128::from), Some(r.min_base_fee));
        assert_eq!(j["changeDenominator"].as_u64(), Some(r.change_denominator.into()));
    }
}

/// `"3".ruleV5Floors` (P61 3.2, 6.2): rule version 5's fee resources decode
/// from its key values to chain-tx's `RULE_V5_FEE_RESOURCES`, rule version
/// 1's with each floor 100 times lower. Its first block pays FeeMarket as
/// rule version 4 left it, the old floors, and each empty block one slot
/// after its parent lowers the fee by an eighth: the vector's steps, the
/// 35th the new floor.
#[test]
fn rule_version_5s_floors_are_reached_in_35_empty_blocks() {
    let v = spec();
    let x = &v["3"]["ruleV5Floors"];
    for (id, r) in chain_tx::rules::RULE_V5_FEE_RESOURCES {
        let res = FeeResource::decode(&unhex(x["ruleV5Fees"][format!("feeResource.{id}")]["value"].as_str().unwrap()))
            .unwrap();
        assert_eq!(
            (
                res.kind,
                res.section_id,
                res.target_per_slot,
                res.max_per_block,
                res.min_base_fee,
                res.change_denominator
            ),
            (r.kind, r.section_id, r.target_per_slot, r.max_per_block, r.min_base_fee, r.change_denominator)
        );
        let v1 = FeeRules::v1().resources().iter().find(|(i, _)| *i == id).unwrap().1;
        assert_eq!(res, FeeResource { min_base_fee: v1.min_base_fee / 100, ..v1 });
        let mut b = x["firstBlockBaseFees"][id.to_string()].as_u64().map(u128::from).unwrap();
        assert_eq!(b, v1.min_base_fee);
        let steps = x["emptyBlocksToFloor"][id.to_string()].as_array().unwrap();
        assert_eq!(steps.len(), 35);
        for want in steps {
            b = res.next_base_fee(id, b, 0, 1).unwrap();
            assert_eq!(Some(b), want.as_u64().map(u128::from));
        }
        assert_eq!(b, res.min_base_fee);
    }
}

/// CHAIN-SPEC's anchor and blocks 1 to 3: the anchor writes FeeMarket at
/// the floors; each block's field 13 holds the base fees of the FeeMarket
/// record its parent left (the parent's own step reading the parent's own
/// slots since its parent), and its CE bytes sit in the header's bytes.
#[test]
fn the_spec_headers() {
    let v = spec();
    let rules = FeeRules::v1();
    let uses = |b: &Value| -> Vec<ResourceUse> {
        b["header"]["resources"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| ResourceUse {
                resource: r["resource"].as_u64().unwrap() as u8,
                used: r["used"].as_u64().unwrap(),
                base_fee: r["baseFee"].as_u64().unwrap().into(),
            })
            .collect()
    };
    let chain: Vec<&Value> = ["anchor", "block1", "block2", "block3"].iter().map(|k| &v["2"][k]).collect();
    let slot = |i: usize| chain[i]["header"]["slot"].as_u64().unwrap();
    assert_eq!(uses(chain[0]).iter().map(|u| (u.resource, u.base_fee)).collect::<Vec<_>>(), rules.first_base_fees());
    let mut record = rules.first_base_fees();
    for (i, w) in chain.windows(2).enumerate() {
        if i > 0 {
            record = rules.fee_market_after(&uses(w[0]), slot(i) - slot(i - 1)).unwrap();
        }
        let fees = rules.base_fees(&record).unwrap();
        let child = uses(w[1]);
        assert_eq!(child.iter().map(|u| (u.resource, u.base_fee)).collect::<Vec<_>>(), fees);
        let bytes = encode_resource_uses(&child);
        let header = unhex(w[1]["headerCe"].as_str().unwrap());
        assert!(header.windows(bytes.len()).any(|x| x == bytes.as_slice()), "field 13 in the header's bytes");
        assert_eq!(decode_resource_uses(&bytes), Ok(child));
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(300))]

    /// Over any run of blocks, each with its own slots since its parent:
    /// each base fee stays at or above its floor and moves by at most
    /// max(1, b / 8) a block; a block above its own target never lowers it
    /// and one below never raises it.
    #[test]
    fn the_step_is_bounded(
        blocks in proptest::collection::vec((0u64..=15_760, 0u64..=20_000_000, 1u64..5), 1..200),
    ) {
        let rules = FeeRules::v1();
        let mut fees = rules.first_base_fees();
        for (bytes, ru, slots) in blocks {
            let header = rules.resource_uses(&fees, &[(1, bytes), (2, ru)]).unwrap();
            let next = rules.base_fees(&rules.fee_market_after(&header, slots).unwrap()).unwrap();
            for ((id, r), (u, (_, b2))) in rules.resources().iter().zip(header.iter().zip(&next)) {
                let b = u.base_fee;
                prop_assert!(*b2 >= r.min_base_fee);
                prop_assert!(b2.abs_diff(b) <= (b / 8).max(1), "resource {} from {} to {}", id, b, b2);
                let t = r.target(slots).unwrap();
                if u.used > t { prop_assert!(*b2 > b); }
                if u.used < t { prop_assert!(*b2 <= b); }
                if u.used == t { prop_assert_eq!(*b2, b.max(r.min_base_fee)); }
            }
            fees = next;
        }
    }

    /// 6.3 over any terms step 9 admits (`maxFee >= worst`): the charge
    /// is at most `maxFee` and at most `reserve`, the refund is the rest
    /// of `reserve`, `base` is at most `worst`, and the tip at most what
    /// was asked for the work used.
    #[test]
    fn charges_within_reserve(
        len in 1u64..=4_096,
        max_work in 1u64..=20_000_000,
        ru in 1u64..=20_000_000,
        tip in any::<u64>(),
        extra in any::<u128>(),
        b1 in 160_000_000_000_000u128..=10u128.pow(20),
        b2 in 1_600_000_000_000u128..=10u128.pow(19),
    ) {
        let ru = ru.min(max_work);
        let rules = FeeRules::v1();
        let worst = u128::from(len) * b1 + u128::from(max_work) * b2;
        let max_fee = worst.saturating_add(extra);
        let f = rules
            .fee(&[(1, b1), (2, b2)], TxTerms::new(len, max_work, max_fee, tip.into()), Payer::Principal, u128::MAX, None)
            .unwrap();
        prop_assert_eq!(f.worst(), worst);
        prop_assert_eq!(f.cover(None), Ok(()));
        let c = f.charge(ru, 0).unwrap();
        prop_assert!(c.charge <= max_fee && c.charge <= f.reserve());
        prop_assert_eq!(c.charge + c.refund, f.reserve());
        prop_assert!(c.base <= worst);
        prop_assert!(c.tip <= u128::from(ru) * u128::from(tip));
        prop_assert_eq!(c.base, u128::from(len) * b1 + u128::from(ru) * b2);
        if tip == 0 {
            prop_assert_eq!(f.reserve(), worst);
        }
    }
}

/// The first steps of full and empty blocks, worked by hand from P34
/// §4.4: RU 1.6e12 + 1.6e12 / 8 = 1.8e12, then 2.025e12; bytes 1.6e14 +
/// floor(1.6e14 * 7,568 / 65,536) = 178,476,562,500,000.
#[test]
fn steps_worked_by_hand() {
    let rules = FeeRules::v1();
    let full = rules.resource_uses(&rules.first_base_fees(), &[(1, 15_760), (2, 20_000_000)]).unwrap();
    let f1 = rules.fee_market_after(&full, 1).unwrap();
    assert_eq!(f1, vec![(1, 178_476_562_500_000), (2, 1_800_000_000_000)]);
    let h1 = rules.resource_uses(&f1, &[(1, 15_760), (2, 20_000_000)]).unwrap();
    assert_eq!(rules.fee_market_after(&h1, 1).unwrap()[1], (2, 2_025_000_000_000));
    // From there an empty block one slot after its parent: down 1/8 of
    // each.
    let empty = rules.resource_uses(&f1, &[]).unwrap();
    assert_eq!(rules.fee_market_after(&empty, 1).unwrap(), vec![(1, 160_000_000_000_000), (2, 1_600_000_000_000)]);
    // Both would fall below their floors (156,166,992,187,500 and
    // 1,575,000,000,000), so both stop there.
}

#[test]
fn full_blocks_raise_the_fee_and_empty_ones_bring_it_down() {
    let rules = FeeRules::v1();
    let mut fees = rules.first_base_fees();
    for _ in 0..40 {
        let h = rules.resource_uses(&fees, &[(1, 15_760), (2, 20_000_000)]).unwrap();
        fees = rules.base_fees(&rules.fee_market_after(&h, 1).unwrap()).unwrap();
    }
    assert!(fees[1].1 > 100 * B, "{fees:?}");
    for _ in 0..80 {
        let h = rules.resource_uses(&fees, &[]).unwrap();
        fees = rules.base_fees(&rules.fee_market_after(&h, 1).unwrap()).unwrap();
    }
    assert_eq!(fees, rules.first_base_fees(), "back at the floors");
}

// ------------------------------------------------------- the vectors

fn uses_json(u: &[ResourceUse]) -> Value {
    Value::Array(
        u.iter()
            .map(|x| json!({ "resource": x.resource, "used": x.used.to_string(), "baseFee": s(x.base_fee) }))
            .collect(),
    )
}

fn fees_json(f: &[(u8, u128)]) -> Value {
    Value::Array(f.iter().map(|(id, b)| json!({ "resource": id, "baseFee": s(*b) })).collect())
}

/// A market case under rule version 1: from the parent's field 13 and its
/// own slots since its parent, each block's base fees, its field 13, that
/// field's CE bytes and the FeeMarket record it writes at its end.
fn market(id: &str, note: &str, parent: &[ResourceUse], parent_slots: u64, blocks: &[(u64, u64, u64)]) -> Value {
    let v1 = FeeRules::v1();
    market_under(&v1, &v1, id, note, parent, parent_slots, blocks)
}

/// The same across a rule change: the parent ran under `parent_rules` and
/// the case's blocks run under `rules`. A case carries either as
/// `parentResources` or `resources` when it is not rule version 1's.
fn market_under(
    parent_rules: &FeeRules,
    rules: &FeeRules,
    id: &str,
    note: &str,
    parent: &[ResourceUse],
    parent_slots: u64,
    blocks: &[(u64, u64, u64)],
) -> Value {
    let blocks: Vec<(u64, Vec<(u8, u64)>)> =
        blocks.iter().map(|&(slots, bytes, ru)| (slots, vec![(1, bytes), (2, ru)])).collect();
    market_uses(parent_rules, rules, id, note, parent, parent_slots, &blocks)
}

/// `market_under` with each block's use of any resources, `(id, used)`.
fn market_uses(
    parent_rules: &FeeRules,
    rules: &FeeRules,
    id: &str,
    note: &str,
    parent: &[ResourceUse],
    parent_slots: u64,
    blocks: &[(u64, Vec<(u8, u64)>)],
) -> Value {
    let mut record = parent_rules.fee_market_after(parent, parent_slots).unwrap();
    let mut out = Vec::new();
    for (slots, uses) in blocks {
        let slots = *slots;
        let fees = rules.base_fees(&record).unwrap();
        let used = Value::Array(uses.iter().map(|(r, u)| json!({ "resource": r, "used": u.to_string() })).collect());
        // Format 6: a block this crate refuses ends its case.
        let header = match rules.resource_uses(&fees, uses) {
            Ok(h) => h,
            Err(e) => {
                out.push(json!({
                    "slots": slots.to_string(), "used": used, "baseFees": fees_json(&fees), "refused": format!("{e:?}"),
                }));
                break;
            }
        };
        record = rules.fee_market_after(&header, slots).unwrap();
        out.push(json!({
            "slots": slots.to_string(),
            "used": used,
            "baseFees": fees_json(&fees),
            "resources": uses_json(&header),
            "resourcesCe": format!("0x{}", hex(&encode_resource_uses(&header))),
            "feeMarket": fees_json(&record),
        }));
    }
    let mut c = json!({
        "id": id, "kind": "market", "note": note, "parent": uses_json(parent),
        "parentSlots": parent_slots.to_string(), "blocks": out,
    });
    let listed =
        |rules: &FeeRules| Value::Array(rules.resources().iter().map(|(id, r)| resource_json(*id, r)).collect());
    if *parent_rules != FeeRules::v1() {
        c["parentResources"] = listed(parent_rules);
    }
    if *rules != FeeRules::v1() {
        c["resources"] = listed(rules);
    }
    c
}

/// Rule version 1's resources and a third: section 8's bytes, as a later
/// rule set opening that section might price them. Rule version 1 has no
/// such resource; the cases use it to add and drop one.
fn with_a_third() -> FeeRules {
    let mut rs = FeeRules::v1().resources().to_vec();
    rs.push((
        3,
        FeeResource {
            kind: chain_econ::fees::KIND_BYTES,
            section_id: 8,
            target_per_slot: 4_096,
            max_per_block: 8_192,
            min_base_fee: 160_000_000_000_000,
            change_denominator: 8,
        },
    ));
    FeeRules::new(rs).unwrap()
}

fn at_floor() -> Vec<ResourceUse> {
    FeeRules::v1()
        .first_base_fees()
        .into_iter()
        .map(|(resource, base_fee)| ResourceUse { resource, used: 0, base_fee })
        .collect()
}

/// A charge case (6.3): a transaction of `len` bytes and `max_work` at
/// `fees`, its `max_fee` and `tip`, charged for `ru_used`. Step 9 refuses
/// one whose `maxFee` is below `worst`: `expect` then names the refusal.
#[allow(clippy::too_many_arguments)]
fn charge(
    id: &str,
    note: &str,
    fees: &[(u8, u128)],
    len: u64,
    max_work: u64,
    ru_used: u64,
    max_fee: u128,
    tip: u128,
) -> Value {
    let rules = FeeRules::v1();
    let f = rules.fee(fees, TxTerms::new(len, max_work, max_fee, tip), Payer::Principal, u128::MAX, None).unwrap();
    let expect = match f.cover(None) {
        Ok(()) => {
            let c = f.charge(ru_used, 0).unwrap();
            json!({
                "worst": s(f.worst()), "reserve": s(f.reserve()), "base": s(c.base), "tipRoom": s(c.tip_room),
                "tip": s(c.tip), "charge": s(c.charge), "refund": s(c.refund),
            })
        }
        Err(r) => json!({ "worst": s(f.worst()), "refused": { "code": r.code, "detail": r.detail } }),
    };
    json!({
        "id": id, "kind": "charge", "note": note, "baseFees": fees_json(fees), "txBytes": len.to_string(),
        "maxWork": max_work.to_string(), "ruUsed": ru_used.to_string(), "maxFee": s(max_fee), "tipPerRU": s(tip),
        "expect": expect,
    })
}

fn resource_json(id: u8, r: &FeeResource) -> Value {
    json!({
        "id": id, "key": format!("0x{:04x}", param_key(id)), "kind": r.kind, "sectionId": r.section_id,
        "targetPerSlot": r.target_per_slot.to_string(), "maxPerBlock": r.max_per_block.to_string(),
        "minBaseFee": s(r.min_base_fee), "changeDenominator": r.change_denominator,
        "encoded": format!("0x{}", hex(&r.encode())),
    })
}

/// Format 6: a rule set whose fee resources P61 3.2's rules refuse
/// together, `refused` this crate's error. The case has no parent and no
/// blocks.
fn rules_refused(id: &str, note: &str, resources: Vec<(u8, FeeResource)>) -> Value {
    let e = FeeRules::new(resources.clone()).unwrap_err();
    json!({
        "id": id, "kind": "market", "note": note,
        "resources": resources.iter().map(|(id, r)| resource_json(*id, r)).collect::<Vec<_>>(),
        "refused": format!("{e:?}"),
    })
}

/// A fee resource: kind, section, target, maximum, floor, denominator.
fn fee_resource(kind: u8, section_id: u16, target: u64, max: u64, floor: u128, den: u16) -> FeeResource {
    FeeResource {
        kind,
        section_id,
        target_per_slot: target,
        max_per_block: max,
        min_base_fee: floor,
        change_denominator: den,
    }
}

/// The Lean lane's format 6 refusals (the reference) this
/// file lacked, under their ids and notes, so both files hold them: six
/// blocks over a maximum, among them over both, over resource 239 and one
/// of eight resources, and over a lowered maximum; ten rule sets, the
/// order of 3.2's rules among them (the count first, each resource's id
/// before its own checks, its own checks before a later resource's id).
/// Two of them share an id with a case of this file whose inputs differed;
/// those of ours carry "-core".
fn lean_refusals() -> Vec<Value> {
    let v1 = FeeRules::v1();
    let (bytes, ru) = (v1.resources()[0].1, v1.resources()[1].1);
    let rules = |rs: Vec<(u8, FeeResource)>| FeeRules::new(rs).unwrap();
    let small = |section: u16, floor: u128| fee_resource(1, section, 2_048, 4_096, floor, 8);
    let full = [(1, 15_760), (2, 20_000_000)];
    let mut out = vec![
        market(
            "market/block-over-the-bytes-maximum",
            "A block of 15,761 bytes, one over the maximum: refused.",
            &at_floor(),
            1,
            &[(1, 15_761, 0)],
        ),
        market(
            "market/block-over-the-ru-maximum",
            "Two full blocks, then one of 20,000,001 RU, one over the maximum: refused, at the base fees they raised.",
            &at_floor(),
            1,
            &[(1, 15_760, 20_000_000), (1, 15_760, 20_000_000), (1, 0, 20_000_001)],
        ),
        market(
            "market/block-over-both-maxima",
            "A block over both maxima: refused for resource 1, the first in id order.",
            &at_floor(),
            1,
            &[(1, 15_761, 20_000_001)],
        ),
    ];
    let with_239 = rules(vec![(1, bytes), (2, ru), (239, small(8, 400_000_000_000_000))]);
    out.push(market_uses(
        &v1,
        &with_239,
        "market/block-over-resource-239",
        "A block of 4,097 bytes for resource 239, one over its maximum.",
        &at_floor(),
        1,
        &[(1, vec![(1, 342), (2, 103_200), (239, 4_096)]), (1, vec![(1, 342), (2, 103_200), (239, 4_097)])],
    ));
    let eight_ids = [(3, 1), (17, 2), (64, 3), (128, 4), (200, 5), (239, 7)];
    let eight = rules(
        [(1, bytes), (2, ru)].into_iter().chain(eight_ids.map(|(i, s)| (i, small(s, 1_000_000_000_000)))).collect(),
    );
    let all_full: Vec<(u8, u64)> = full.iter().copied().chain(eight_ids.map(|(i, _)| (i, 4_096))).collect();
    let one_over: Vec<(u8, u64)> = all_full.iter().map(|&(i, u)| (i, if i == 128 { u + 1 } else { u })).collect();
    out.push(market_uses(
        &v1,
        &eight,
        "market/block-over-one-of-eight",
        "Eight resources, all full, then resource 128 one over its maximum.",
        &at_floor(),
        1,
        &[(1, all_full), (1, one_over)],
    ));
    let lowered = rules(vec![(1, bytes), (2, FeeResource { max_per_block: 18_000_000, ..ru })]);
    let full_parent: Vec<ResourceUse> =
        at_floor().into_iter().zip([15_760, 20_000_000]).map(|(u, used)| ResourceUse { used, ..u }).collect();
    out.push(market_uses(
        &v1,
        &lowered,
        "market/block-over-a-lowered-maximum",
        "RU's maximum lowered to 18,000,000 after a parent that used 20,000,000 under rule version 1: a block of 18,000,001 RU is refused.",
        &full_parent,
        1,
        &[(1, vec![(1, 0), (2, 18_000_000)]), (1, vec![(1, 0), (2, 18_000_001)])],
    ));
    let sevens = |ids: [u8; 7], sections: [u16; 7]| -> Vec<(u8, FeeResource)> {
        ids.into_iter().zip(sections).map(|(i, s)| (i, small(s, 1))).collect()
    };
    out.push(rules_refused(
        "market/rules-nine-resources",
        "Nine resources: a rule set has at most eight.",
        [(1, bytes), (2, ru)].into_iter().chain(sevens([3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 5, 7, 8])).collect(),
    ));
    out.push(rules_refused(
        "market/rules-an-id-twice",
        "Resource 1 twice: ids strictly ascending.",
        vec![(1, bytes), (1, ru)],
    ));
    out.push(rules_refused(
        "market/rules-nine-with-id-240",
        "Nine resources, the last with id 240: the count comes first.",
        [(1, bytes), (2, ru)].into_iter().chain(sevens([3, 4, 5, 6, 7, 8, 240], [1, 2, 3, 4, 5, 7, 9])).collect(),
    ));
    out.push(rules_refused(
        "market/rules-nine-not-ascending",
        "Nine resources out of order: the count comes first.",
        sevens([3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 5, 7, 8]).into_iter().chain([(1, bytes), (2, ru)]).collect(),
    ));
    out.push(rules_refused(
        "market/rules-own-check-before-a-later-id",
        "Resource 1's changeDenominator 0, then resource 240: each resource's checks run in turn.",
        vec![(1, FeeResource { change_denominator: 0, ..bytes }), (240, ru)],
    ));
    out.push(rules_refused(
        "market/rules-id-before-own-check",
        "Resource 240 with changeDenominator 0: its id comes before its own checks.",
        vec![(1, bytes), (240, FeeResource { change_denominator: 0, ..ru })],
    ));
    out.push(rules_refused(
        "market/rules-kind-0",
        "A resource of kind 0: its own checks.",
        vec![(1, FeeResource { kind: 0, ..bytes }), (2, ru)],
    ));
    out.push(rules_refused(
        "market/rules-two-bytes-resources",
        "Two bytes resources for section 6.",
        vec![(1, bytes), (2, ru), (3, FeeResource { max_per_block: 16_000, ..bytes })],
    ));
    out.push(rules_refused(
        "market/rules-empty",
        "No resources: section 6 needs a bytes and an RU resource.",
        Vec::new(),
    ));
    out.push(rules_refused(
        "market/rules-no-section-6-bytes",
        "Section 6's RU resource and section 8's bytes.",
        vec![(2, ru), (3, small(8, 1))],
    ));
    out
}

fn invalid(id: &str, note: &str, f: fn(&mut FeeResource)) -> Value {
    invalid_of(id, note, 2, f)
}

/// `invalid` for rule version 1's resource `rid`, 1 bytes or 2 RU.
fn invalid_of(id: &str, note: &str, rid: u8, f: fn(&mut FeeResource)) -> Value {
    let mut r = FeeRules::v1().resources()[usize::from(rid) - 1].1;
    f(&mut r);
    let e = r.check().unwrap_err();
    json!({ "id": id, "kind": "resource", "note": note, "resource": resource_json(rid, &r), "valid": false, "reason": format!("{e:?}") })
}

/// The Lean lane's resource refusals, on rule version 1's
/// bytes resource, under their ids and notes: this file's own five like
/// them are on the RU resource and carry "-core".
fn lean_resource_refusals() -> Vec<Value> {
    vec![
        invalid_of("resource/kind-0", "Kind 0 is not one rule version 1 defines.", 1, |r| r.kind = 0),
        invalid_of("resource/kind-3", "Kind 3 is not one rule version 1 defines.", 1, |r| r.kind = 3),
        invalid_of("resource/target-zero", "targetPerSlot 0.", 1, |r| r.target_per_slot = 0),
        invalid_of("resource/target-above-maximum", "targetPerSlot one above maxPerBlock.", 1, |r| {
            r.target_per_slot = r.max_per_block + 1
        }),
        invalid_of("resource/maximum-above-twice-target", "maxPerBlock one above twice targetPerSlot.", 1, |r| {
            r.max_per_block = 2 * r.target_per_slot + 1
        }),
        invalid_of("resource/floor-zero", "minBaseFee 0.", 1, |r| r.min_base_fee = 0),
        invalid_of("resource/floor-above-the-cap", "minBaseFee one above the supply cap.", 1, |r| {
            r.min_base_fee = 21_000_000_000 * 10u128.pow(18) + 1
        }),
        invalid_of("resource/denominator-zero", "changeDenominator 0.", 1, |r| r.change_denominator = 0),
        invalid_of("resource/kind-and-floor", "Kind 3 and minBaseFee 0: the kind's check comes first.", 1, |r| {
            r.kind = 3;
            r.min_base_fee = 0
        }),
    ]
}

fn build() -> Value {
    let rules = FeeRules::v1();
    let full = (1u64, 15_760u64, 20_000_000u64);
    let empty = (1u64, 0u64, 0u64);
    // A parent at a thousand times the floors that used `bytes` and `ru`.
    let high = |bytes: u64, ru: u64| -> Vec<ResourceUse> {
        at_floor()
            .into_iter()
            .map(|u| ResourceUse { used: if u.resource == 1 { bytes } else { ru }, base_fee: u.base_fee * 1_000, ..u })
            .collect()
    };
    let floors = rules.first_base_fees();
    let mut cases = vec![
        market("market/first-blocks-at-the-floor", "From the anchor at the floors, blocks below their targets leave the base fees at the floors.", &at_floor(), 1, &[(1, 1_560, 120_006), (2, 0, 0)]),
        market("market/full-blocks-raise-the-fees", "Full blocks one slot apart: after each, the RU base fee rises 1/8 (20,000,000 is twice its target) and the bytes base fee by 7,568/65,536 of itself (15,760 against a target of 8,192, rounded down).", &at_floor(), 1, &[full; 12]),
        market("market/empty-blocks-fall-to-the-floor", "From a thousand times the floors, each empty block lowers each base fee by 1/8 until the floor holds it.", &high(0, 0), 1, &[empty; 60]),
        market("market/at-target-holds", "After a block at its targets the base fees stay as they are.", &high(8_192, 10_000_000), 1, &[(1, 8_192, 10_000_000), (1, 8_192, 10_000_000)]),
        market("market/slot-gaps-scale-the-target", "A block's target is the per-slot target times its own slots since its parent, at most the maximum. A full block two slots after its parent keeps both base fees (the target is the maximum, the use equals it); a full block one slot after its parent raises them; after 15,760 bytes and 12,000,000 RU three slots after its parent, the bytes fee holds and the RU fee falls by a twentieth. Changed with the FeeMarket ruling: each gap moved from the child to the block whose step reads it, so the parent and the blocks have new slots; the base fees are as before.", &high(15_760, 20_000_000), 2, &[(1, 15_760, 20_000_000), (3, 15_760, 12_000_000), (1, 0, 0)]),
        market("market/up-and-down", "Bytes full while RU is light, then the other way round, with gaps: each base fee moves by its own resource's use. Changed with the FeeMarket ruling: a block's step now reads its own gap, not its child's, so the fourth and sixth blocks' base fees differ from before.", &at_floor(), 1, &[(1, 15_760, 2_000_000), (1, 15_760, 2_000_000), (1, 1_000, 20_000_000), (4, 1_000, 20_000_000), (1, 0, 19_999_999), (2, 14_000, 0)]),
        {
            // A parent at the supply cap and one a unit below it.
            let cap = chain_econ::SUPPLY_CAP;
            let near = vec![
                ResourceUse { resource: 1, used: 15_760, base_fee: cap },
                ResourceUse { resource: 2, used: 20_000_000, base_fee: cap - 1 },
            ];
            market(
                "market/at-the-cap",
                "Base fees stop at the supply cap, 21e27 per unit (6.2). A parent with the bytes fee at the cap and the RU fee a unit below it, both full: the bytes fee stays at the cap and the RU fee reaches it. A full block holds both there; an empty one lowers each by 1/8. Replaces above-the-cap, whose parent paid more than the cap, which no block can (6.2); a base fee above the cap is now refused.",
                &near,
                1,
                &[(1, 15_760, 20_000_000), (1, 0, 0)],
            )
        },
        {
            // A later rule set cuts RU's maximum to 18,000,000.
            let mut cut = FeeRules::v1().resources().to_vec();
            cut[1].1.max_per_block = 18_000_000;
            market_under(
                &FeeRules::v1(),
                &FeeRules::new(cut).unwrap(),
                "market/a-lowered-maximum",
                "A rule set that cuts RU's maximum to 18,000,000 follows a parent that used 20,000,000 under rule version 1. The parent's step runs under the parent's rules, so its use is within its maximum: the RU fee in FeeMarket rises 1/8, and the next block, under the new rules, pays that. Changed with the FeeMarket ruling: before, the parent's use counted as the new maximum and the RU fee rose 1/10.",
                &high(15_760, 20_000_000),
                1,
                &[(1, 0, 18_000_000), (1, 0, 0)],
            )
        },
        {
            // A later rule set prices section 8's bytes and raises RU's
            // floor to twice rule version 1's.
            let mut next = with_a_third().resources().to_vec();
            next[1].1.min_base_fee = 3_200_000_000_000;
            market_under(
                &FeeRules::v1(),
                &FeeRules::new(next).unwrap(),
                "market/a-new-resource-and-a-raised-floor",
                "A rule set that adds resource 3, section 8's bytes, and doubles RU's floor follows a parent at rule version 1's floors. The first block under it pays resource 3 at its floor, since FeeMarket has no record for it, and RU at the new floor at once; then each moves by its own use.",
                &at_floor(),
                1,
                &[(1, 15_760, 20_000_000), (1, 0, 0)],
            )
        },
        {
            // The rule set before priced resource 3; rule version 1 doesn't.
            let third = with_a_third();
            let parent: Vec<ResourceUse> = third
                .first_base_fees()
                .into_iter()
                .map(|(resource, fee)| ResourceUse { resource, used: if resource == 3 { 8_192 } else { 0 }, base_fee: fee * 1_000 })
                .collect();
            market_under(
                &third,
                &FeeRules::v1(),
                "market/a-dropped-resource",
                "Rule version 1 follows a rule set that also priced resource 3, section 8's bytes. The parent's step writes a FeeMarket record for all three; the next block pays resources 1 and 2 from it, and resource 3's record goes.",
                &parent,
                1,
                &[(1, 0, 0), (1, 0, 0)],
            )
        },
        charge("charge/at-the-floor", "342 bytes and 40,000 RU of a maxWork of 50,000 at the floors, with a tip of 7 a RU that fits: base is the bytes times their base fee plus the RU used times theirs, the tip 7 per RU used, and the refund what reserve, worst plus 7 per RU of maxWork, leaves.", &floors, 342, 50_000, 40_000, u128::MAX, 7),
        charge("charge/tip-capped-by-max-fee", "maxFee is worst plus 179,999: reserve is maxFee, and with all of maxWork used it leaves room for floor(179,999 / 50,000) = 3 per RU of tip, not the 7 asked.", &floors, 342, 50_000, 50_000, 342 * 100 * B + 50_000 * B + 3 * 50_000 + 29_999, 7),
        charge("charge/max-fee-exactly-worst", "maxFee equal to worst and the work all of maxWork: no room for a tip, a charge of worst and no refund.", &floors, 342, 50_000, 50_000, 342 * 100 * B + 50_000 * B, 7),
        charge("charge/max-fee-below-worst", "maxFee a unit below worst: step 9 refuses it, 0x0305 naming header field 13, maxFee.", &floors, 342, 50_000, 40_000, 342 * 100 * B + 50_000 * B - 1, 0),
        charge("charge/no-tip-reserves-worst", "No tip: reserve is worst, and the refund is the base fee of the RU not used.", &floors, 342, 50_000, 1, u128::MAX, 0),
        charge("charge/above-the-floors", "Base fees above the floors, 2e14 and 1.5e13, with a tip that maxFee limits.", &[(1, 200_000_000_000_000), (2, 15_000_000_000_000)], 412, 60_000, 60_000, 412 * 200_000_000_000_000 + 60_000 * 15_000_000_000_000 + 10u128.pow(15), 10u128.pow(12)),
    ];
    cases.push(invalid("resource/target-zero-core", "targetPerSlot must be positive.", |r| r.target_per_slot = 0));
    cases.push(invalid("resource/target-above-maximum-core", "targetPerSlot at most maxPerBlock.", |r| {
        r.target_per_slot = r.max_per_block + 1
    }));
    cases.push(invalid(
        "resource/maximum-above-twice-target-core",
        "maxPerBlock at most twice targetPerSlot (P61 §3.2), so one step is at most max(1, b/den).",
        |r| r.max_per_block = 2 * r.target_per_slot + 1,
    ));
    cases.push(invalid("resource/floor-zero-core", "minBaseFee must be positive.", |r| r.min_base_fee = 0));
    cases.push(invalid("resource/denominator-zero-core", "changeDenominator must be positive.", |r| {
        r.change_denominator = 0
    }));
    cases.push(invalid("resource/kind-undefined", "Rule version 1 defines kinds 1 (stored bytes) and 2 (RU).", |r| {
        r.kind = 3
    }));
    cases.extend(lean_resource_refusals());
    // Format 6's refusals: rule sets 3.2 refuses, each by its first rule
    // in this crate's order, and blocks over a maximum.
    let v1 = FeeRules::v1().resources().to_vec();
    let (bytes, ru) = (v1[0].1, v1[1].1);
    let section = |section_id: u16, r: FeeResource| FeeResource { section_id, ..r };
    let nine: Vec<(u8, FeeResource)> =
        v1.iter().copied().chain((3..=9).map(|i| (i, section(u16::from(i) + 4, bytes)))).collect();
    cases.push(rules_refused(
        "market/rules-nine-resources-core",
        "Nine resources: header field 13 lists at most eight.",
        nine,
    ));
    cases.push(rules_refused(
        "market/rules-id-240",
        "Resource 240: ids run from 1 to 239 (keys 0x0711 to 0x07FF).",
        vec![(1, bytes), (240, ru)],
    ));
    cases.push(rules_refused("market/rules-id-0", "Resource 0, below the first id.", vec![(0, bytes), (2, ru)]));
    cases.push(rules_refused(
        "market/rules-not-ascending",
        "Ids 2 then 1: a rule set lists its resources ascending.",
        vec![(2, ru), (1, bytes)],
    ));
    cases.push(rules_refused(
        "market/rules-an-id-twice-core",
        "Resource 1 twice: ids strictly ascending.",
        vec![(1, bytes), (1, bytes), (2, ru)],
    ));
    cases.push(rules_refused(
        "market/rules-two-ru-resources",
        "Two RU resources for section 6: one of a kind for a section.",
        vec![(1, bytes), (2, ru), (3, ru)],
    ));
    cases.push(rules_refused(
        "market/rules-no-ru",
        "Section 6 with a bytes resource alone: it needs a bytes and an RU resource.",
        vec![(1, bytes)],
    ));
    cases.push(rules_refused(
        "market/rules-a-refused-resource",
        "A rule set whose RU resource has changeDenominator 0: the resource's own rule.",
        vec![(1, bytes), (2, FeeResource { change_denominator: 0, ..ru })],
    ));
    cases.push(market(
        "market/a-block-over-the-ru-maximum",
        "A full block, then one that uses 20,000,001 RU, one over the maximum: refused, and the case ends there.",
        &at_floor(),
        1,
        &[full, (1, 0, 20_000_001)],
    ));
    cases.push(market(
        "market/a-block-over-the-bytes-maximum",
        "A block of 15,761 bytes, one over the maximum: refused.",
        &at_floor(),
        1,
        &[(1, 15_761, 0)],
    ));
    cases.extend(lean_refusals());
    let v = spec();
    cases.extend(due_cases(&v));
    cases.extend(work_cases(&v));
    cases.extend(claim_cases(&v));
    json!({
        "format": "6529-fee-market-vectors/6",
        "ruleVersion": 1,
        "note": "Fees keyed by resource (P61 §3.2 keys 0x0711-0x07FF, ids 1 to 239 and at most 8 a rule set, header field 13; P34 §4.2, §4.4). Top level: `resources`, rule version 1's fee resources ({id, key, kind 1 stored bytes or 2 RU, sectionId, targetPerSlot, maxPerBlock, minBaseFee, changeDenominator, encoded: the 37 CE bytes}); `cases`, each {id, kind, note} and by kind: market {parent: a parent block's field 13 as [{resource, used, baseFee}], parentSlots: the parent's slots since its own parent, blocks: [{slots since its parent, used [{resource, used}], baseFees [{resource, baseFee}] the block pays, resources its field 13, resourcesCe that field's CE bytes, feeMarket [{resource, baseFee}] the FeeMarket record it writes at its end}], and optionally `parentResources`, the rule set the parent ran under, and `resources`, the rule set the blocks run under, each when it is not rule version 1's}; charge {baseFees, txBytes, maxWork, ruUsed, maxFee, tipPerRU, expect {worst, reserve, base, tipRoom, tip, charge, refund} or {worst, refused {code, detail}}}; resource {resource, valid false, reason}; due {opType, baseFees, txBytes, maxWork, maxFee, tipPerRU, payerBalance, bound: the bound's parts, expect {bound, dueAt, due, worst, reserve}}; work {opType, opWork, sigWork, envelopeStateBytes, stateBytes, stateRuPerByte, bound: the bound's parts, expect {ruUsed, bound}}; claim {maxCredits, maxPayoutCredits, maxPendingPerSender, prices {start, routeRead, perRecipient, recipientsCeiling, credit, creditPends}, sigWork, envelopeWorstBytes, stateRuPerByte, txBytes, baseFees, expect {admissionOpWork, leastMaxWork, reserve}}. A market case chains through FeeMarket (P61 4.3, the spec lane's ruling for section 6): at the end of each block, the parent included, under the rule set it ran under, FeeMarket[r] = update(b, U, T) from the base fee b it paid, its use U and its own slots since its parent; the next block pays FeeMarket[r], or r's floor if that is higher, a resource with no record starts at its floor, and a record for a resource the block's rules don't price goes. update: T = min(targetPerSlot x slots, maxPerBlock); above T, b + max(1, floor(b (U - T) / (T den))); otherwise b - floor(b (T - U) / (T den)); never below minBaseFee, never above 21e27, a base fee above which is refused. A charge is P61 6.3's, with b1 and b2 the base fees of resources 1 and 2: worst = txBytes x b1 + maxWork x b2; maxFee below worst is refused, 0x0305 with detail header field 13 (0x010D0000); reserve = min(maxFee, worst + maxWork x tipPerRU); base = txBytes x b1 + ruUsed x b2; tipRoom = floor((maxFee - base) / ruUsed); tip = ruUsed x min(tipPerRU, tipRoom); charge = base + tip; refund = reserve - charge. Format 2 against format 1: a block's step reads its own slots, not its child's; parentSlots, parentResources and feeMarket are new. Format 3 against format 2: charge cases are 6.3's, with txBytes, maxWork and ruUsed in place of usage, and worst, reserve, tipRoom, charge and refund expected; market/at-the-cap replaces market/above-the-cap. Format 4 against format 3: rule version 1's RU resource is CHAIN-SPEC's, a target of 10,000,000 a slot, a maximum of 20,000,000 and a floor of 1.6e12, so every market case's RU uses are twenty times format 3's and the base fees and charges follow the new floor. Format 5 against format 4: three new kinds, made from chain-tx's work and chain-econ's fees at the version in the fixture manifest, every earlier case unchanged. Format 6 against format 5: a `refused` field, so a file can share the refusals of a rule set and of a block, its value the crate's error as it prints (the vocabulary of a resource case's `reason`). Two kinds of earlier case changed with it: five resource ids (resource/target-zero, resource/target-above-maximum, resource/maximum-above-twice-target, resource/floor-zero, resource/denominator-zero) now name the Lean lane's cases on resource 1, and 14 due and work cases' values changed with the 1,000 RU incident move. A market case with `refused` at its top level has `resources`, a rule set P61 3.2's rules refuse together, and no parent or blocks; the rules run in this order: at most 8 resources, ids strictly ascending, then for each resource an id from 1 to 239, its own rules (a resource case's) and no earlier resource of its kind for its section, then a bytes and an RU resource for section 6. A market case's block may carry `refused` in place of `resources`, `resourcesCe` and `feeMarket`: its use of a resource passes that resource's maxPerBlock, OverMaximum(id); it is the case's last block. A bound's parts are {admissionOpWork, sigWork, envelopeWorstBytes 236, handlerBytes, stateRuPerByte, policyRead}, and the bound (5.4) is admissionOpWork + sigWork + (envelopeWorstBytes + handlerBytes) x stateRuPerByte + policyRead, policyRead 48,264 for a principal that holds an AccountPolicy record, else 0. due: an IDENTITY_KEEP or IDENTITY_LEAVE of section 6's keepLeaveDue (6.3, 5.7): dueAt = txBytes x b1 + bound x b2; due when payerBalance >= dueAt; worst as for a charge; reserve as for a charge when due, else 0. work: a metered transaction of keepLeaveDue and of section 1's award delivery logs: ruUsed = opWork + sigWork + (envelopeStateBytes + stateBytes) x stateRuPerByte, and its bound from its parts. claim: 1.13's claim table, an AWARD_CLAIM by one wallet with no policy: c = min(maxCredits, maxPayoutCredits); admissionOpWork = start + min(1 + recipientsCeiling, 1 + c) x (routeRead + perRecipient x 2 x recipientsCeiling) + (c + 1) x credit + min(c, maxPendingPerSender) x creditPends; leastMaxWork = admissionOpWork + sigWork + envelopeWorstBytes x stateRuPerByte; reserve = txBytes x b1 + leastMaxWork x b2. Amounts and counts are decimal strings.",
        "resources": rules.resources().iter().map(|(id, r)| resource_json(*id, r)).collect::<Vec<_>>(),
        "cases": cases,
    })
}

#[test]
fn vectors() {
    let v = build();
    pin("fee-market.json", &v);
    // The pinned cases replay from their JSON alone.
    let differ: Vec<String> = v["cases"].as_array().unwrap().iter().filter_map(|c| replay_case(c).err()).collect();
    assert_eq!(differ, Vec::<String>::new());
    // The RU resource is the one the tip rides on.
    assert_eq!(FeeRules::v1().resources().iter().filter(|r| r.1.kind == KIND_RU).count(), 1);
    // Format 5's kinds: six due cases, two of them with the policy read;
    // the metered transactions; the claim table.
    let count = |k: &str| v["cases"].as_array().unwrap().iter().filter(|c| c["kind"] == k).count();
    assert_eq!((count("due"), count("work"), count("claim")), (6, 33, 4));
    // Format 6's: 18 rule sets refused and 8 blocks, the Lean lane's ten
    // rule sets and six blocks among them (`lean_refusals`).
    let refused = |c: &&Value| c.get("refused").is_some();
    let blocks = |c: &&Value| c["blocks"].as_array().is_some_and(|b| b.iter().any(|b| b.get("refused").is_some()));
    let cases = v["cases"].as_array().unwrap();
    assert_eq!((cases.iter().filter(refused).count(), cases.iter().filter(blocks).count()), (18, 8));
}

/// `same(what, got, want)`: nothing, or what differs.
fn same<T: PartialEq + std::fmt::Debug>(id: &str, what: &str, got: T, want: T) -> Result<(), String> {
    if got == want {
        Ok(())
    } else {
        Err(format!("{id}: {what}: got {got:?}, want {want:?}"))
    }
}

/// One case of a fee-market file (format 5), replayed from its JSON alone
/// with this crate's fees and chain-tx's work: nothing, or the first thing
/// that differs.
fn replay_case(c: &Value) -> Result<(), String> {
    let id = c["id"].as_str().unwrap();
    let rules = FeeRules::v1();
    let err = |e: chain_econ::Error| format!("{id}: {e:?}");
    let read_uses = |x: &Value| -> Vec<ResourceUse> {
        x.as_array()
            .unwrap()
            .iter()
            .map(|u| ResourceUse {
                resource: u["resource"].as_u64().unwrap() as u8,
                used: u["used"].as_str().unwrap().parse().unwrap(),
                base_fee: dec(&u["baseFee"]),
            })
            .collect()
    };
    let read_fees = |x: &Value| -> Vec<(u8, u128)> {
        x.as_array().unwrap().iter().map(|f| (f["resource"].as_u64().unwrap() as u8, dec(&f["baseFee"]))).collect()
    };
    let n = |k: &str| -> u64 { c[k].as_str().unwrap().parse().unwrap() };
    match c["kind"].as_str().unwrap() {
        "market" => {
            let read_rules = |x: &Value| match x.as_array() {
                Some(rs) => FeeRules::new(
                    rs.iter()
                        .map(|r| {
                            let id = r["id"].as_u64().unwrap() as u8;
                            (id, FeeResource::decode(&unhex(r["encoded"].as_str().unwrap())).unwrap())
                        })
                        .collect(),
                ),
                None => Ok(FeeRules::v1()),
            };
            let slots_of = |x: &Value| -> u64 { x.as_str().unwrap().parse().unwrap() };
            // Format 6: a rule set refused, by the first of 3.2's rules.
            if let Some(why) = c.get("refused") {
                let got = read_rules(&c["resources"]).map(|_| ()).map_err(|e| format!("{e:?}"));
                return same(id, "the rule set's refusal", got, Err(why.as_str().unwrap().to_string()));
            }
            let rules = read_rules(&c["resources"]).map_err(err)?;
            let mut record = read_rules(&c["parentResources"])
                .map_err(err)?
                .fee_market_after(&read_uses(&c["parent"]), slots_of(&c["parentSlots"]))
                .map_err(err)?;
            let blocks = c["blocks"].as_array().unwrap();
            for (i, b) in blocks.iter().enumerate() {
                let fees = rules.base_fees(&record).map_err(err)?;
                same(id, &format!("block {i}'s base fees"), &fees, &read_fees(&b["baseFees"]))?;
                // Format 6: a block refused, from its use, ends the case.
                if let Some(why) = b.get("refused") {
                    let used: Vec<(u8, u64)> = b["used"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|u| (u["resource"].as_u64().unwrap() as u8, u["used"].as_str().unwrap().parse().unwrap()))
                        .collect();
                    let got = rules.resource_uses(&fees, &used).map(|_| ()).map_err(|e| format!("{e:?}"));
                    same(id, &format!("block {i}'s refusal"), got, Err(why.as_str().unwrap().to_string()))?;
                    return same(id, "the refused block is the last", i + 1, blocks.len());
                }
                let header = read_uses(&b["resources"]);
                let paid: Vec<(u8, u128)> = header.iter().map(|u| (u.resource, u.base_fee)).collect();
                same(id, &format!("block {i}'s field 13"), &paid, &fees)?;
                same(
                    id,
                    &format!("block {i}'s field 13 bytes"),
                    decode_resource_uses(&unhex(b["resourcesCe"].as_str().unwrap())),
                    Ok(header.clone()),
                )?;
                record = rules.fee_market_after(&header, slots_of(&b["slots"])).map_err(err)?;
                same(id, &format!("block {i}'s FeeMarket"), &record, &read_fees(&b["feeMarket"]))?;
            }
            Ok(())
        }
        "charge" => {
            let fees = read_fees(&c["baseFees"]);
            let terms = TxTerms::new(n("txBytes"), n("maxWork"), dec(&c["maxFee"]), dec(&c["tipPerRU"]));
            let f = rules.fee(&fees, terms, Payer::Principal, u128::MAX, None).map_err(err)?;
            let got = match f.cover(None) {
                Ok(()) => {
                    let x = f.charge(n("ruUsed"), 0).map_err(err)?;
                    json!({
                        "worst": s(f.worst()), "reserve": s(f.reserve()), "base": s(x.base), "tipRoom": s(x.tip_room),
                        "tip": s(x.tip), "charge": s(x.charge), "refund": s(x.refund),
                    })
                }
                Err(r) => json!({ "worst": s(f.worst()), "refused": { "code": r.code, "detail": r.detail } }),
            };
            same(id, "the charge", &got, &c["expect"])
        }
        "due" => {
            let fees = read_fees(&c["baseFees"]);
            let bound = bound_of(&c["bound"]);
            let terms = TxTerms::new(n("txBytes"), n("maxWork"), dec(&c["maxFee"]), dec(&c["tipPerRU"]));
            let f = rules.fee(&fees, terms, Payer::Principal, dec(&c["payerBalance"]), Some(bound)).map_err(err)?;
            let got = json!({
                "bound": bound.to_string(), "dueAt": s(f.due_at().ok_or(format!("{id}: no dueAt"))?), "due": f.due(), "worst": s(f.worst()),
                "reserve": s(f.reserve()),
            });
            same(id, "the fee due", &got, &c["expect"])
        }
        "work" => {
            let ru = chain_tx::work::ru_used(
                n("opWork"),
                n("sigWork"),
                n("envelopeStateBytes") + n("stateBytes"),
                n("stateRuPerByte"),
            );
            let got = json!({ "ruUsed": ru.to_string(), "bound": bound_of(&c["bound"]).to_string() });
            same(id, "the work", &got, &c["expect"])
        }
        "claim" => same(id, "the claim", &claim_from_json(c), &c["expect"]),
        "resource" => {
            let r = &c["resource"];
            let fr = FeeResource::decode(&unhex(r["encoded"].as_str().unwrap())).map_err(err)?;
            same(
                id,
                "targetPerSlot",
                fr.target_per_slot.to_string(),
                r["targetPerSlot"].as_str().unwrap().to_string(),
            )?;
            same(id, "maxPerBlock", fr.max_per_block.to_string(), r["maxPerBlock"].as_str().unwrap().to_string())?;
            same(id, "minBaseFee", fr.min_base_fee, dec(&r["minBaseFee"]))?;
            same(id, "changeDenominator", u64::from(fr.change_denominator), r["changeDenominator"].as_u64().unwrap())?;
            same(id, "kind", u64::from(fr.kind), r["kind"].as_u64().unwrap())?;
            same(id, "valid", c["valid"].as_bool(), Some(false))?;
            same(
                id,
                "the refusal",
                fr.check().map_err(|e| format!("{e:?}")),
                Err(c["reason"].as_str().unwrap().to_string()),
            )
        }
        k => Err(format!("{id}: kind {k}")),
    }
}

// ------------------------------------------------- format 5's new kinds

/// A u64 of the spec's vectors as a decimal string.
fn u64_str(v: &Value) -> String {
    v.as_u64().unwrap_or_else(|| panic!("not a u64: {v}")).to_string()
}

/// A transaction of the spec's vectors, decoded: its operation, sigWork
/// and handler bytes, and its bound's parts (5.4) with the policy read
/// when `policy`.
struct Signed {
    op: chain_tx::ops::Op,
    sig_work: u64,
    parts: Value,
    bound: u64,
}

fn signed(raw: &str, policy: bool) -> Signed {
    use chain_tx::work;
    let tx = chain_tx::envelope::SignedTx::decode(&unhex(raw)).unwrap();
    let op = chain_tx::ops::Op::from_value(tx.op_type, &tx.body).unwrap();
    // KEEP, LEAVE and the award operations: the later rule versions'
    // (CHAIN-SPEC's [L] text).
    let r = chain_tx::Rules::with_later_ops(chain_tx::ids::NETWORK_ID_VALIDATOR_2);
    let sig_work = work::signatures_work(&tx.signatures).unwrap();
    let read = if policy { work::POLICY_READ_MAX } else { 0 };
    let parts = json!({
        "admissionOpWork": work::admission_op_work(&op, &r).unwrap().to_string(),
        "sigWork": sig_work.to_string(),
        "envelopeWorstBytes": work::ENVELOPE_STATE_BYTES.to_string(),
        "handlerBytes": work::handler_bound_bytes(&op).to_string(),
        "stateRuPerByte": r.state_ru_per_byte.to_string(),
        "policyRead": read.to_string(),
    });
    let bound = work::admission_bound(&op, &tx.signatures, &r, policy).unwrap();
    Signed { op, sig_work, parts, bound }
}

/// Each part of a bound against 5.4 as the spec's vectors give it, not only
/// their sum: the admission opWork (section 5's `admissionWork` for the
/// operation, or for an AWARD_CLAIM its table's formula at the body's
/// `maxCredits`), the handler's worst bytes (437 for KEEP, 630 for LEAVE,
/// else 0), the policy read (48,264, `policyRead.admissionRu`) and 236
/// bytes of envelope state.
fn check_parts(v: &Value, t: &Signed, policy: bool) {
    use chain_tx::ops::Op;
    let x = |k: &str| -> u64 { t.parts[k].as_str().unwrap().parse().unwrap() };
    let five = &v["5"];
    let row = |name: &str| -> &Value {
        five["admissionWork"].as_array().unwrap().iter().find(|r| r["name"] == name).unwrap_or_else(|| panic!("{name}"))
    };
    let (op_work, handler) = match &t.op {
        Op::IdentityKeep => (
            row("IDENTITY_KEEP")["admissionOpWork"].as_u64().unwrap(),
            five["keepLeaveAdmission"]["keep"]["handlerWorstBytes"].as_u64().unwrap(),
        ),
        Op::IdentityLeave => (
            row("IDENTITY_LEAVE")["admissionOpWork"].as_u64().unwrap(),
            five["keepLeaveAdmission"]["leave"]["handlerWorstBytes"].as_u64().unwrap(),
        ),
        Op::AwardDeliverySet(_) => (row("AWARD_DELIVERY_SET")["admissionOpWork"].as_u64().unwrap(), 0),
        Op::AwardClaim(c) => {
            // 1.13's table: 10,300, min(59, 1 + k) route reads of 2 x 58
            // recipients, k + 1 credits, min(k, 64) of them pending.
            let k = u64::from(c.max_credits.min(1_024));
            (10_300 + (1 + k).min(59) * (500 + 130 * 116) + (k + 1) * 1_500 + k.min(64) * 2_500, 0)
        }
        other => panic!("no 5.4 row for {other:?}"),
    };
    assert_eq!((x("admissionOpWork"), x("handlerBytes")), (op_work, handler), "{:?}", t.op);
    assert_eq!(x("policyRead"), if policy { v["5"]["policyRead"]["admissionRu"].as_u64().unwrap() } else { 0 });
    assert_eq!(x("envelopeWorstBytes"), 236);
}

/// 5.4's bound from its parts: admission opWork + sigWork + (236 + the
/// handler's bytes) x stateRuPerByte + the policy read.
fn bound_of(p: &Value) -> u64 {
    let x = |k: &str| -> u64 { p[k].as_str().unwrap().parse().unwrap() };
    x("admissionOpWork")
        + x("sigWork")
        + (x("envelopeWorstBytes") + x("handlerBytes")) * x("stateRuPerByte")
        + x("policyRead")
}

/// "due": each IDENTITY_KEEP and IDENTITY_LEAVE of the spec's
/// `keepLeaveDue` (6.3, 5.7): its fee is due only when the payer holds
/// dueAt, `txBytes x b1 + bound x b2`, the bound from its parts, the policy
/// read among them for an identity that holds an AccountPolicy record.
fn due_cases(v: &Value) -> Vec<Value> {
    let rules = FeeRules::v1();
    let rows = v["6"]["keepLeaveDue"].as_array().unwrap();
    rows.iter()
        .enumerate()
        .map(|(i, c)| {
            let t = signed(c["signedTx"].as_str().unwrap(), c.get("policyRead").is_some());
            check_parts(v, &t, c.get("policyRead").is_some());
            assert_eq!(t.bound, c["workBound"].as_u64().unwrap(), "due {i}");
            assert_eq!(bound_of(&t.parts), t.bound);
            assert!(matches!(t.op, chain_tx::ops::Op::IdentityKeep | chain_tx::ops::Op::IdentityLeave));
            let fees: Vec<(u8, u128)> =
                c["baseFees"].as_array().unwrap().iter().enumerate().map(|(j, f)| (j as u8 + 1, u128::from(f.as_u64().unwrap()))).collect();
            let len = c["txBytes"].as_u64().unwrap();
            let max_work = c["maxWork"].as_u64().unwrap();
            let (max_fee, tip) = (u128::from(c["maxFee"].as_u64().unwrap()), u128::from(c["tipPerRU"].as_u64().unwrap()));
            let balance = u128::from(c["payerBalance"].as_u64().unwrap());
            let f = rules.fee(&fees, TxTerms::new(len, max_work, max_fee, tip), Payer::Principal, balance, Some(t.bound)).unwrap();
            let due_at = f.due_at().unwrap();
            assert_eq!(
                (due_at, f.due(), f.reserve()),
                (u128::from(c["dueAt"].as_u64().unwrap()), c["feeDue"].as_bool().unwrap(), u128::from(c["reserve"].as_u64().unwrap())),
                "due {i}"
            );
            let op = format!("0x{:04x}", t.op.code());
            json!({
                "id": format!("due/{i}"), "kind": "due", "note": c["step"], "opType": op, "baseFees": fees_json(&fees),
                "txBytes": len.to_string(), "maxWork": max_work.to_string(), "maxFee": s(max_fee), "tipPerRU": s(tip),
                "payerBalance": s(balance), "bound": t.parts,
                "expect": { "bound": t.bound.to_string(), "dueAt": s(due_at), "due": f.due(), "worst": s(f.worst()), "reserve": s(f.reserve()) },
            })
        })
        .collect()
}

/// "work": each metered transaction of the spec's `keepLeaveDue` and of
/// the award delivery logs (1.13): its ruUsed, `opWork + sigWork +
/// (envelope state + handler state) x stateRuPerByte`, and its bound from
/// its parts, the policy read for a principal that holds a policy.
fn work_cases(v: &Value) -> Vec<Value> {
    use chain_tx::work;
    let mut rows: Vec<(String, &Value, bool, Option<u64>)> = Vec::new();
    for (i, c) in v["6"]["keepLeaveDue"].as_array().unwrap().iter().enumerate() {
        if c.get("opWork").is_some() {
            rows.push((format!("work/keepLeaveDue/{i}"), c, c.get("policyRead").is_some(), c["workBound"].as_u64()));
        }
    }
    let ad = &v["1"]["awardDelivery"];
    // The four award logs: capLog's one claim takes the same bound under
    // its own maxPayoutCredits of 4, its maxCredits 2 below both.
    for (log, l) in [
        ("log", &ad["log"]),
        ("edgeLog", &ad["edgeLog"]),
        ("switchLog", &ad["switchLog"]),
        ("capLog", &ad["capLog"]["log"]),
    ] {
        for (b, step) in l.as_array().unwrap().iter().enumerate().skip(1) {
            for (j, t) in step["txs"]["transactions"].as_array().unwrap().iter().enumerate() {
                if t["code"] == "0x0000" && t["handlerCode"] == "0x0000" {
                    let id = format!("work/awardDelivery.{log}/{b}/{j}");
                    rows.push((id, t, t.get("policyReadBytes").is_some(), t["admissionBound"].as_u64()));
                }
            }
        }
    }
    let per_byte = u64::from(chain_tx::Rules::v1([0; 32]).state_ru_per_byte);
    rows.into_iter()
        .map(|(id, c, policy, bound)| {
            let t = signed(c["signedTx"].as_str().unwrap(), policy);
            check_parts(v, &t, policy);
            assert_eq!(Some(t.bound), bound, "{id}");
            assert_eq!(bound_of(&t.parts), t.bound);
            let (op_work, env, state) =
                (c["opWork"].as_u64().unwrap(), c["envelopeStateBytes"].as_u64().unwrap(), c["stateBytes"].as_u64().unwrap());
            let ru = work::ru_used(op_work, t.sig_work, env + state, per_byte);
            assert_eq!(ru, c["ruUsed"].as_u64().unwrap(), "{id}");
            json!({
                "id": id, "kind": "work", "note": c["step"], "opType": format!("0x{:04x}", t.op.code()),
                "opWork": u64_str(&c["opWork"]), "sigWork": t.sig_work.to_string(), "envelopeStateBytes": u64_str(&c["envelopeStateBytes"]),
                "stateBytes": u64_str(&c["stateBytes"]), "stateRuPerByte": per_byte.to_string(), "bound": t.parts,
                "expect": { "ruUsed": ru.to_string(), "bound": t.bound.to_string() },
            })
        })
        .collect()
}

/// "claim": 1.13's claim table, an identity's AWARD_CLAIM by one wallet with
/// no policy at the launch values and floors: its admission opWork, its
/// least maxWork and its reserve, for maxCredits 0, 2, 1,024 and 2,000,
/// counted as 1,024.
fn claim_cases(v: &Value) -> Vec<Value> {
    use chain_tx::work;
    // AWARD_CLAIM is the later rule versions' (CHAIN-SPEC's [L] text).
    let r = chain_tx::Rules::with_later_ops(chain_tx::ids::NETWORK_ID_VALIDATOR_2);
    let rules = FeeRules::v1();
    let floors = rules.first_base_fees();
    let table = v["1"]["awardDelivery"]["admissionWork"]["awardClaim"].as_array().unwrap();
    let one = [chain_tx::header::SigEntry {
        role: chain_tx::header::ROLE_SIGNER,
        key_type: 1,
        sig: vec![0; 65],
        proof: vec![],
    }];
    [0u16, 2, 1_024, 2_000]
        .into_iter()
        .map(|max| {
            let op = chain_tx::ops::Op::AwardClaim(chain_tx::ops::AwardClaim { amount: 0, max_credits: max });
            let op_work = work::admission_op_work(&op, &r).unwrap();
            let least = work::admission_bound(&op, &one, &r, false).unwrap();
            let len = table[0]["txBytes"].as_u64().unwrap();
            let f = rules.fee(&floors, TxTerms::new(len, least, u128::MAX, 0), Payer::ClaimedAmount, u128::MAX, None).unwrap();
            let row = table.iter().find(|t| t["maxCredits"].as_u64() == Some(u64::from(max.min(r.max_payout_credits))));
            let row = row.unwrap();
            assert_eq!(
                (op_work, least, f.reserve()),
                (row["admissionOpWork"].as_u64().unwrap(), row["leastMaxWork"].as_u64().unwrap(), u128::from(row["reserveAtFloors"].as_u64().unwrap())),
                "claim {max}"
            );
            json!({
                "id": format!("claim/max-credits-{max}"), "kind": "claim",
                "note": format!("AWARD_CLAIM with maxCredits {max}, by one secp256k1 wallet and no policy (1.13's table)."),
                "maxCredits": max.to_string(), "maxPayoutCredits": r.max_payout_credits.to_string(),
                "maxPendingPerSender": r.max_pending_per_sender.to_string(),
                "prices": {
                    "start": work::base_op_work_in(chain_tx::ops::code::AWARD_CLAIM, &r).unwrap().to_string(),
                    // Rule set L's prices, 1.13's.
                    "routeRead": r.prices().route_read().to_string(), "perRecipient": r.prices().route_per_recipient().to_string(),
                    "recipientsCeiling": work::MAX_ROUTE_RECIPIENTS_CEILING.to_string(),
                    "credit": r.prices().credit().to_string(), "creditPends": r.prices().credit_pends().to_string(),
                },
                "sigWork": work::SECP256K1_SIG_WORK.to_string(), "envelopeWorstBytes": work::ENVELOPE_STATE_BYTES.to_string(),
                "stateRuPerByte": r.state_ru_per_byte.to_string(), "txBytes": len.to_string(), "baseFees": fees_json(&floors),
                "expect": { "admissionOpWork": op_work.to_string(), "leastMaxWork": least.to_string(), "reserve": s(f.reserve()) },
            })
        })
        .collect()
}

/// A claim case's figures from its JSON alone: c = min(maxCredits,
/// maxPayoutCredits); admission opWork = start + min(1 + ceiling, 1 + c) x
/// (routeRead + perRecipient x 2 x ceiling) + (c + 1) x credit + min(c,
/// maxPendingPerSender) x creditPends; least maxWork = that + sigWork + 236
/// x stateRuPerByte; reserve = txBytes x b1 + least x b2.
fn claim_from_json(c: &Value) -> Value {
    let x = |v: &Value| -> u64 { v.as_str().unwrap().parse().unwrap() };
    let p = &c["prices"];
    let k = x(&c["maxCredits"]).min(x(&c["maxPayoutCredits"]));
    let ceiling = x(&p["recipientsCeiling"]);
    let routes = (1 + k).min(1 + ceiling);
    let op_work = x(&p["start"])
        + routes * (x(&p["routeRead"]) + x(&p["perRecipient"]) * 2 * ceiling)
        + (k + 1) * x(&p["credit"])
        + k.min(x(&c["maxPendingPerSender"])) * x(&p["creditPends"]);
    let least = op_work + x(&c["sigWork"]) + x(&c["envelopeWorstBytes"]) * x(&c["stateRuPerByte"]);
    let fees = c["baseFees"].as_array().unwrap();
    let reserve =
        u128::from(x(&c["txBytes"])) * dec(&fees[0]["baseFee"]) + u128::from(least) * dec(&fees[1]["baseFee"]);
    json!({ "admissionOpWork": op_work.to_string(), "leastMaxWork": least.to_string(), "reserve": s(reserve) })
}

// ------------------------------------------------- the Lean lane's file

/// The Lean lane's own fee-market vectors (the reference,
/// `vectors/sm/ledger/fee-market.json`, written by its model, format 6 at
/// P61 draft C), copied byte for byte to `vectors/lean/fee-market.json`,
/// its SHA-256 pinned here (`LEAN_FEE_MARKET`), and not under the
/// repository's `vectors/sm`, which CI rewrites. Every one of its 90 cases
/// replays from its JSON alone under this crate's fees and chain-tx's
/// work, the eight-resource rule set, resource 239 and format 6's 14
/// refused rule sets and 6 refused blocks included. Where a case's inputs
/// are the spec's or rule version 1's, they are checked against the spec
/// (`lean_vs_spec`), and all agree: the seven cases that differed at
/// draft D over the incident move now carry it.
#[test]
fn the_lean_lanes_vectors() {
    let v = lean_file();
    assert_eq!(v["format"], "6529-fee-market-vectors/6");
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 90);
    let differ: Vec<String> = cases.iter().filter_map(|c| replay_case(c).err()).collect();
    assert_eq!(differ, Vec::<String>::new());
    // Its rule set's resources are rule version 1's, and its market cases'
    // rule sets reach id 239 and eight resources.
    assert_eq!(v["resources"], build()["resources"]);
    let ids: Vec<u64> =
        cases.iter().filter_map(|c| c["resources"].as_array()).flatten().map(|r| r["id"].as_u64().unwrap()).collect();
    assert!(ids.contains(&239));
    assert!(cases.iter().filter_map(|c| c["resources"].as_array()).any(|r| r.len() == 8));
    let by_kind = |k: &str| cases.iter().filter(|c| c["kind"] == k).count();
    assert_eq!(["market", "charge", "resource", "due", "work", "claim"].map(by_kind), [31, 21, 9, 8, 5, 16]);
    // Against the spec: the seven cases, and nothing else.
    let (got, checked) = lean_vs_spec(&v);
    // 259 comparisons over the 51 cases whose inputs are the spec's or rule
    // version 1's: all but ten market and nine resource cases, which are
    // the model's own and replay above.
    assert_eq!(checked, 259, "{got:#?}");
    assert_eq!(got, Vec::<String>::new());
    // The seven cases that differed now carry the incident
    // move (5.4, 5.7): LEAVE's admission opWork 5.4's 21,000, feeLog's
    // IDENTITY_CREATE the spec's RU.
    let moved = [
        "charge/feeLog/11",
        "due/keepLeaveDue/0",
        "due/keepLeaveDue/1",
        "due/step9Order/35",
        "due/step9Order/37",
        "work/keepLeaveDue/0",
        "work/keepLeaveDue/1",
    ];
    let leave = chain_tx::work::admission_op_work(&chain_tx::ops::Op::IdentityLeave, &v1_rules()).unwrap();
    assert_eq!(leave, 21_000);
    for id in moved {
        let c = cases.iter().find(|c| c["id"] == id).unwrap();
        if id == "charge/feeLog/11" {
            let spec_ru = spec()["6"]["feeLog"]["steps"][11]["ruUsed"].as_u64().unwrap();
            assert_eq!(c["ruUsed"].as_str().unwrap().parse::<u64>().unwrap(), spec_ru, "{id}");
        } else {
            assert_eq!(c["opType"], "0x010e", "{id}");
            assert_eq!(c["bound"]["admissionOpWork"].as_str().unwrap().parse::<u64>().unwrap(), leave, "{id}");
        }
    }
    // Its refusals, each replayed above: 14 rule sets, 6 blocks and 9
    // resources. Ours holds each as the same case: the 25 this file lacked
    // (`lean_refusals`, `lean_resource_refusals`), and four both files
    // had, whose inputs and refusal are the same (the notes are each
    // lane's own).
    let refusals: Vec<&str> = cases
        .iter()
        .filter_map(|c| c["id"].as_str())
        .filter(|id| {
            id.starts_with("market/rules-") || id.starts_with("market/block-over-") || id.starts_with("resource/")
        })
        .collect();
    assert_eq!(refusals.len(), 29);
    let ours = build();
    assert_eq!((lean_refusals().len(), lean_resource_refusals().len()), (16, 9));
    let without_note = |c: &Value| {
        let mut c = c.clone();
        c.as_object_mut().unwrap().remove("note");
        c
    };
    for id in &refusals {
        let lean = cases.iter().find(|c| c["id"] == *id).unwrap();
        let mine = ours["cases"].as_array().unwrap().iter().find(|c| c["id"] == *id);
        assert_eq!(mine.map(without_note), Some(without_note(lean)), "{id}: ours, the same case");
    }
    // No id names one case in this file and another in the Lean lane's:
    // ours whose inputs differ carry "-core".
    for c in ours["cases"].as_array().unwrap() {
        if let Some(lean) = cases.iter().find(|l| l["id"] == c["id"]) {
            assert_eq!(without_note(c), without_note(lean), "{}: one id, two cases", c["id"]);
        }
    }
    let core: Vec<&str> = ours["cases"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|c| c["id"].as_str())
        .filter(|i| i.ends_with("-core"))
        .collect();
    assert_eq!(
        core,
        [
            "resource/target-zero-core",
            "resource/target-above-maximum-core",
            "resource/maximum-above-twice-target-core",
            "resource/floor-zero-core",
            "resource/denominator-zero-core",
            "market/rules-nine-resources-core",
            "market/rules-an-id-twice-core",
        ]
    );
}

/// The SHA-256 of the Lean lane's file (blob
/// draft E). To move to a newer commit,
/// copy the file again and update this and the counts.
const LEAN_FEE_MARKET: &str = "3d8c74cd79faf3936c2fcdef97d2da9bfc3451e28394cc2b48058b3923fa81c6";

fn lean_file() -> Value {
    use sha2::{Digest, Sha256};
    let path = format!("{}/vectors/lean/fee-market.json", env!("CARGO_MANIFEST_DIR"));
    let bytes = std::fs::read(path).unwrap();
    let sha: String = Sha256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(sha, LEAN_FEE_MARKET, "vectors/lean/fee-market.json is the Lean lane's file, byte for byte");
    serde_json::from_slice(&bytes).unwrap()
}

/// The rule set the Lean file's LEAVEs and claims run under: rule version
/// 1's values with the later rule versions' operations (CHAIN-SPEC's [L]
/// text).
fn v1_rules() -> chain_tx::Rules {
    chain_tx::Rules::with_later_ops(chain_tx::ids::NETWORK_ID_VALIDATOR_2)
}

/// Where the Lean lane's cases take their inputs from the spec or rule
/// version 1, what differs from the reference, as "id: what":
/// - section 2's blocks: each block's field 13 and gap;
/// - section 6's `charges` and `feeLog` (the refused step's code and
///   worst; `after-0x1009`, feeLog's first step charged all of its maxWork
///   as 5.4 says, against `Fee::charge` with 0x1009);
/// - `keepLeaveDue`'s due and work cases, against this crate's own cases
///   made from draft C;
/// - section 5's step9Order LEAVEs: the terms, the bound and the fee due;
/// - the claims: 1.13's prices, the signature work of each key type,
///   rule version 1's payout and pending bounds and 50 RU a byte, the
///   admission opWork chain-tx gives, and the one-wallet table's txBytes.
fn lean_vs_spec(v: &Value) -> (Vec<String>, usize) {
    let spec = spec();
    let (mut out, mut checked) = (Vec::new(), 0);
    let mut check = |id: &str, what: &str, theirs: Value, want: Value| {
        checked += 1;
        if theirs != want {
            out.push(format!("{id}: {what}: theirs {theirs}, expected {want}"));
        }
    };
    let ours: std::collections::BTreeMap<String, Value> = build()["cases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| (c["id"].as_str().unwrap().to_string(), c.clone()))
        .collect();
    let fees = |b1: &Value, b2: &Value| json!([{ "resource": 1, "baseFee": u64_str(b1) }, { "resource": 2, "baseFee": u64_str(b2) }]);
    let r = v1_rules();
    for c in v["cases"].as_array().unwrap() {
        let id = c["id"].as_str().unwrap();
        let parts = id.split('/').collect::<Vec<_>>();
        let pick = |x: &Value, keys: &[&str]| -> Value { keys.iter().map(|k| x[*k].clone()).collect() };
        match parts.as_slice() {
            ["market", "section-2-blocks"] => {
                let chain: Vec<&Value> =
                    ["anchor", "block1", "block2", "block3"].iter().map(|k| &spec["2"][k]).collect();
                let field13 = |b: &Value| -> Value {
                    b["header"]["resources"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|u| json!({ "resource": u["resource"], "used": u64_str(&u["used"]), "baseFee": u64_str(&u["baseFee"]) }))
                        .collect()
                };
                check(id, "the parent", c["parent"].clone(), field13(chain[0]));
                for (i, b) in c["blocks"].as_array().unwrap().iter().enumerate() {
                    let gap =
                        chain[i + 1]["header"]["slot"].as_u64().unwrap() - chain[i]["header"]["slot"].as_u64().unwrap();
                    check(id, &format!("block {}'s field 13", i + 1), b["resources"].clone(), field13(chain[i + 1]));
                    check(id, &format!("block {}'s gap", i + 1), b["slots"].clone(), json!(gap.to_string()));
                }
            }
            ["charge", "charges", i] => {
                let x = &spec["6"]["charges"][i.parse::<usize>().unwrap()];
                let keys = ["txBytes", "maxWork", "ruUsed", "maxFee", "tipPerRU"];
                check(id, "the terms", pick(c, &keys), keys.iter().map(|k| json!(u64_str(&x[*k]))).collect());
                check(id, "the base fees", c["baseFees"].clone(), fees(&x["b1"], &x["b2"]));
                let want: serde_json::Map<String, Value> =
                    ["worst", "reserve", "base", "tipRoom", "tip", "charge", "refund"]
                        .iter()
                        .map(|k| (k.to_string(), json!(u64_str(&x[*k]))))
                        .collect();
                check(id, "the charge", c["expect"].clone(), Value::Object(want));
            }
            ["charge", "feeLog", i] => {
                let st = &spec["6"]["feeLog"]["steps"][i.parse::<usize>().unwrap()];
                let keys = ["txBytes", "maxWork", "maxFee", "tipPerRU"];
                check(id, "the terms", pick(c, &keys), keys.iter().map(|k| json!(u64_str(&st[*k]))).collect());
                check(id, "the base fees", c["baseFees"].clone(), fees(&st["baseFees"][0], &st["baseFees"][1]));
                if c["expect"].get("refused").is_some() {
                    let code = u16::from_str_radix(st["code"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
                    check(
                        id,
                        "the refusal",
                        json!([c["expect"]["worst"], c["expect"]["refused"]["code"]]),
                        json!([u64_str(&st["worst"]), code]),
                    );
                } else {
                    check(id, "ruUsed", c["ruUsed"].clone(), json!(u64_str(&st["ruUsed"])));
                    let want = json!({
                        "worst": u64_str(&st["worst"]), "reserve": u64_str(&st["reserve"]), "base": u64_str(&st["base"]),
                        "tipRoom": u64_str(&st["tipRoom"]), "tip": u64_str(&st["tip"]), "charge": u64_str(&st["feePaid"]),
                        "refund": u64_str(&st["refund"]),
                    });
                    check(id, "the charge", c["expect"].clone(), want);
                }
            }
            ["charge", "after-0x1009"] => {
                // feeLog's first step's terms, failing 0x1009: 5.4 charges
                // all of maxWork, whatever was metered.
                let st = &spec["6"]["feeLog"]["steps"][0];
                let keys = ["txBytes", "maxWork", "maxFee", "tipPerRU"];
                check(id, "the terms", pick(c, &keys), keys.iter().map(|k| json!(u64_str(&st[*k]))).collect());
                let fees: Vec<(u8, u128)> =
                    vec![(1, dec(&c["baseFees"][0]["baseFee"])), (2, dec(&c["baseFees"][1]["baseFee"]))];
                let n = |k: &str| -> u64 { c[k].as_str().unwrap().parse().unwrap() };
                let terms = TxTerms::new(n("txBytes"), n("maxWork"), dec(&c["maxFee"]), dec(&c["tipPerRU"]));
                let f = FeeRules::v1().fee(&fees, terms, Payer::Principal, u128::MAX, None).unwrap();
                let x = f.charge(st["ruUsed"].as_u64().unwrap(), 0x1009).unwrap();
                check(id, "ruUsed", c["ruUsed"].clone(), json!(x.ru_used.to_string()));
                check(id, "the charge", c["expect"]["charge"].clone(), s(x.charge));
            }
            ["due", "keepLeaveDue", i] | ["work", "keepLeaveDue", i] => {
                let mine = if parts[0] == "due" { format!("due/{i}") } else { id.to_string() };
                let mut theirs = c.clone();
                let mut want = ours[&mine].clone();
                for x in [&mut theirs, &mut want] {
                    let o = x.as_object_mut().unwrap();
                    o.remove("id");
                    o.remove("note");
                }
                for (k, w) in want.as_object().unwrap() {
                    check(id, k, theirs[k].clone(), w.clone());
                }
            }
            ["due", "step9Order", n] => {
                let n: u64 = n.parse().unwrap();
                let x = spec["5"]["step9Order"]["cases"].as_array().unwrap().iter().find(|x| x["n"] == n).unwrap();
                let keys = ["txBytes", "maxWork", "maxFee", "tipPerRU", "payerBalance"];
                check(id, "the terms", pick(c, &keys), keys.iter().map(|k| json!(u64_str(&x[*k]))).collect());
                check(id, "the base fees", c["baseFees"].clone(), fees(&x["baseFees"][0], &x["baseFees"][1]));
                let e = &c["expect"];
                check(
                    id,
                    "the fee due",
                    json!([e["bound"], e["worst"], e["due"], e["reserve"]]),
                    json!([u64_str(&x["workBound"]), u64_str(&x["worst"]), x["feeDue"], u64_str(&x["reserve"])]),
                );
                let t = signed(x["signedTx"].as_str().unwrap(), true);
                check(id, "the bound's parts", c["bound"].clone(), t.parts);
            }
            ["claim", rest] => {
                let w = chain_tx::work::SECP256K1_SIG_WORK;
                let sig = match *rest {
                    "two-signatures" => 2 * w,
                    "ed25519" => chain_tx::work::ED25519_SIG_WORK,
                    _ => w,
                };
                let max: u16 = c["maxCredits"].as_str().unwrap().parse().unwrap();
                let op = chain_tx::ops::Op::AwardClaim(chain_tx::ops::AwardClaim { amount: 0, max_credits: max });
                let want = json!({
                    "start": chain_tx::work::base_op_work_in(chain_tx::ops::code::AWARD_CLAIM, &v1_rules()).unwrap().to_string(),
                    "routeRead": v1_rules().prices().route_read().to_string(),
                    "perRecipient": v1_rules().prices().route_per_recipient().to_string(),
                    "recipientsCeiling": chain_tx::work::MAX_ROUTE_RECIPIENTS_CEILING.to_string(),
                    "credit": v1_rules().prices().credit().to_string(),
                    "creditPends": v1_rules().prices().credit_pends().to_string(),
                });
                check(id, "the prices", c["prices"].clone(), want);
                let bounds = json!([
                    r.max_payout_credits.to_string(),
                    r.max_pending_per_sender.to_string(),
                    r.state_ru_per_byte.to_string(),
                    chain_tx::work::ENVELOPE_STATE_BYTES.to_string(),
                    sig.to_string()
                ]);
                check(
                    id,
                    "rule version 1's values",
                    pick(
                        c,
                        &["maxPayoutCredits", "maxPendingPerSender", "stateRuPerByte", "envelopeWorstBytes", "sigWork"],
                    ),
                    bounds,
                );
                let op_work = chain_tx::work::admission_op_work(&op, &r).unwrap();
                check(id, "the admission opWork", c["expect"]["admissionOpWork"].clone(), json!(op_work.to_string()));
                if !matches!(*rest, "two-signatures" | "ed25519") {
                    let table = &spec["1"]["awardDelivery"]["admissionWork"]["awardClaim"][0];
                    check(id, "txBytes", c["txBytes"].clone(), json!(u64_str(&table["txBytes"])));
                }
            }
            _ => {}
        }
    }
    (out, checked)
}
