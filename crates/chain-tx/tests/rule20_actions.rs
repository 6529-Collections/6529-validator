//! Reconcile the proposed actions against the installed definitions and the
//! independent rehearsal. A parsed body does not establish executable state.
use chain_tx::{devnet, ids, network, schema, versions, Rules};

mod common;
#[path = "rule20_actions/outside.rs"]
mod outside;

const ITEMS: &[u16] = &[
    0x0b19, 0x0d07, 0x1015, 0x1030, 0x1031, 0x1032, 0x1034, 0x1035, 0x1036, 0x1037, 0x1038, 0x1422, 0x1423, 0x1424,
    0x1425, 0x1426, 0x1428, 0x1429, 0x142a, 0x142b, 0x142c, 0x142d, 0x142e, 0x142f, 0x1435, 0x1436, 0x1447, 0x1448,
    0x1449, 0x144a, 0x1450, 0x1451, 0x1452, 0x1453, 0x1454, 0x1455, 0x1456, 0x1457, 0x145b, 0x1460, 0x1461, 0x1467,
    0x1468,
];

fn structure(ty: &schema::Ty) -> serde_json::Value {
    use schema::Ty;
    use serde_json::json;
    match ty {
        Ty::Struct(name) => serde_json::Value::Array(
            schema::devnet_registry().fields(name).unwrap().iter().map(|(k, v)| json!([k, structure(v)])).collect(),
        ),
        Ty::List(t, n) => json!({"list": structure(t), "max":n}),
        Ty::Set(t, n) => json!({"set": structure(t), "max":n}),
        Ty::Opt(t) => json!({"optional": structure(t)}),
        t => json!(format!("{t:?}")),
    }
}

#[test]
fn proposal_and_signed_frames_have_separate_routes() {
    let mut rules = Rules::v1(ids::NETWORK_ID_CHAIN_1);
    let trial = Rules::rule19_devnet([7; 32]);
    let foreign = Rules::rule19_devnet([0x93; 32]);
    assert!(trial.private_full_19());
    assert!(!foreign.private_full_19());
    assert_eq!(ITEMS.len(), 43);
    assert!(ITEMS.windows(2).all(|w| w[0] < w[1]));
    for ver in 1..=20 {
        rules.version = ver;
        rules.define(versions::definition(ver).unwrap());
        if let Some(params) = versions::entry_params(ver) {
            rules.apply_params(&params).unwrap();
        }
        for &code in ITEMS {
            let proposal = code == chain_tx::actions::REGISTER_END;
            assert_eq!(network::listed(&rules, (code, 1)), ver == 20 && proposal);
            for form in 1..=5 {
                let revision = chain_tx::actions::HIGH_FILLS.contains(&(code, form))
                    || chain_tx::beyond::VERSIONS.contains(&(code, form));
                let expected = ver == 20 && !proposal && (form == 1 || revision);
                assert_eq!(rules.runs(code, form), expected, "{code:04x}/{form} under {ver}");
                let available = expected && !matches!(code, 0x1435 | 0x1436);
                assert_eq!(rules.accepts_op(code, form), available, "{code:04x}/{form} under {ver}");
            }
        }
    }
    let mut total = [0; 3];
    for &code in ITEMS {
        let row = devnet::ROWS.iter().find(|r| r.code == code);
        assert!(!foreign.accepts_op(code, 1));
        assert!(!network::listed(&foreign, (code, 1)));
        let direct = trial.accepts_op(code, 1);
        let proposal = network::listed(&trial, (code, 1));
        assert!(!direct || !proposal);
        assert_eq!(proposal, code == 0x0d07);
        assert_eq!(direct, row.is_some());
        let (kind, name, fields) = if let Some(x) = row {
            total[0] += 1;
            let body = x.fields().unwrap();
            assert!(!body.is_empty());
            ("rehearsal", x.primary, body)
        } else if proposal {
            total[1] += 1;
            let x = network::names((code, 1)).unwrap();
            ("proposal", x.body, schema::registry().fields(x.body).unwrap().clone())
        } else {
            total[2] += 1;
            ("other", "", vec![])
        };
        let tree: Vec<_> = fields.iter().map(|(k, ty)| serde_json::json!([k, structure(ty)])).collect();
        println!("SHAPE|{code:04X}|{}", serde_json::json!(tree));
        let fields: Vec<_> = fields.iter().map(|(k, ty)| format!("{k}:{ty:?}")).collect();
        println!("ACTION|{code:04X}|{kind}|{name}|{}", fields.join(";"));
    }
    assert_eq!(total, [38, 1, 4]);
}

fn first_chain_at(last: u32) -> Rules {
    let mut r = Rules::v1(ids::NETWORK_ID_CHAIN_1);
    for version in 1..=last {
        r.version = version;
        r.define(versions::definition(version).unwrap());
        if let Some(params) = versions::entry_params(version) {
            r.apply_params(&params).unwrap();
        }
    }
    r
}

#[test]
fn a_market_reserve_is_zero_or_at_least_the_first_price_step() {
    use chain_tx::{
        actions, codes,
        codes::Reject,
        nft_ops::{self, binding, gift, numbering, role, sale, supply, variation, ClassAdd},
    };
    const FLOOR: u128 = 1_000_000_000_000_000;
    let mut class = ClassAdd {
        work_id: [1; 32],
        role: role::EDITION,
        variation: variation::IDENTICAL,
        numbering: numbering::AT_MINT,
        supply_rule: supply::MARKET,
        start_ms: 1,
        end_ms: 2,
        binding: binding::FREE,
        sale_handler: sale::UNIFORM,
        gift_rule: gift::FREE,
        ..Default::default()
    };
    let before = first_chain_at(19);
    let ordinary = first_chain_at(20);
    let fixture = actions::rules(&Rules::v1(actions::NET));
    for price in [0, 1, FLOOR - 1, FLOOR, FLOOR + 1] {
        class.price = price;
        let check = |r| nft_ops::check_class_add(&class, r);
        let want = |code| if (1..FLOOR).contains(&price) { Err(Reject::field(code, 13, 0)) } else { Ok(()) };
        assert_eq!(check(&before), Err(Reject::field(codes::BAD_ENUM, 4, 0)));
        assert_eq!(check(&fixture), want(codes::FIELD_RULE), "fixture reserve {price}");
        assert_eq!(check(&ordinary), want(codes::FIELD_BOUND), "first-chain reserve {price}");
    }
}

#[test]
fn only_the_beacon_fixture_accepts_seeded_classes_and_seed_clauses() {
    use chain_tx::{
        actions, codes,
        codes::Reject,
        header::TxHeader,
        market_ext,
        nft_ops::{self, gift, numbering, role, sale, supply, variation, ClassAdd},
        nft_works::seed,
        schema::Value::{self, List, Struct, Uint},
    };
    let ordinary = first_chain_at(20);
    let fixture = actions::rules(&Rules::v1(actions::NET));
    assert!(!seed::available(&ordinary));
    assert!(seed::available(&fixture));
    for code in [0x1435, 0x1436] {
        assert!(ordinary.runs(code, 1));
        assert!(!ordinary.accepts_op(code, 1));
        assert!(fixture.accepts_op(code, 1));
    }
    let mut class = ClassAdd {
        work_id: [1; 32],
        role: role::EDITION,
        variation: 2,
        numbering: 3,
        supply_rule: supply::FIXED,
        cap: 10,
        binding: 1,
        sale_handler: sale::NONE,
        gift_rule: gift::FREE,
        ..Default::default()
    };
    assert_eq!(nft_ops::check_class_add(&class, &fixture), Ok(()));
    assert_eq!(nft_ops::check_class_add(&class, &ordinary), Err(Reject::field(codes::BAD_ENUM, 3, 0)));
    class.variation = variation::IDENTICAL;
    assert_eq!(nft_ops::check_class_add(&class, &ordinary), Err(Reject::field(codes::BAD_ENUM, 10, 0)));
    class.numbering = numbering::AT_MINT;
    assert_eq!(nft_ops::check_class_add(&class, &ordinary), Ok(()));

    let header = TxHeader { rule_version: ordinary.version, key_type: 1, ..Default::default() };
    let clause = |kind| Struct(vec![Uint(kind), Uint(0), Uint(0), Uint(1)]);
    let offer = |kind| {
        Struct(vec![
            Value::b32(&[1; 32]),
            Uint(1),
            Uint(1),
            Uint(1),
            Value::b32(&ordinary.currency_asset),
            Uint(1000),
            Value::b32(&[0; 32]),
            Struct(vec![Value::b32(&[0; 32]), Uint(0), Uint(0)]),
            Value::b32(&[2; 32]),
            List(vec![clause(1), clause(kind)]),
        ])
    };
    assert_eq!(market_ext::check(0x142d, &offer(6), &header, &fixture), Ok(()));
    assert_eq!(market_ext::check(0x142d, &offer(6), &header, &ordinary), Err(Reject::field(codes::BAD_ENUM, 10, 2)));
    assert_eq!(market_ext::check(0x142d, &offer(2), &header, &ordinary), Ok(()));
}

#[test]
fn mint_reserves_the_seed_snapshot_only_where_the_class_can_exist() {
    use chain_tx::{
        actions, beyond, hash,
        nft_ops::{self, recipient, MintEntry, NftMint},
        ops::Op,
        work,
    };
    let prior = first_chain_at(19);
    let ordinary = first_chain_at(20);
    let fixture = actions::rules(&Rules::v1(actions::NET));
    let quote = |op: &Op, rules: &Rules| {
        (work::admission_op_work(op, rules).unwrap(), work::handler_bound_bytes_under(op, rules))
    };
    for (count, quantity) in [(1u8, 1), (1, 16), (16, 1), (16, nft_ops::MAX_QUANTITY)] {
        let mint = NftMint {
            work_id: [3; 32],
            class_index: 1,
            mints: (1..=count)
                .map(|n| MintEntry {
                    recipient_kind: recipient::ADDRESS,
                    recipient: hash::address_word(&[n; 20]),
                    quantity,
                })
                .collect(),
            ..Default::default()
        };
        for r in [&prior, &ordinary, &fixture] {
            nft_ops::check_mint(&mint, r).unwrap();
        }
        let units = work::nft::mint_units_most(&mint);
        let snapshot = (103 + 3 * units) * ordinary.prices().read();
        let records = 297 * units + 150;
        let original = Op::NftMint(mint);
        let mut fields = original.to_value().as_struct().unwrap().to_vec();
        fields.push(beyond::authority::empty());
        let authorized = Op::Devnet(devnet::Body::work_revision(0x1408, 2, &schema::Value::Struct(fields)).unwrap());
        let older = quote(&original, &prior);
        for op in [&original, &authorized] {
            let (normal, bytes) = quote(op, &ordinary);
            let extra = if op.version() == 1 { records } else { 0 };
            assert_eq!(quote(op, &fixture), (normal + snapshot, bytes + extra));
            assert!(normal >= older.0 && bytes >= older.1);
            println!("MINT|{}|{count}|{quantity}|{normal}|{bytes}|{snapshot}|{extra}", op.version());
        }
    }
}

#[test]
fn keep_every_historical_pair_and_its_authority_class() {
    use chain_tx::actions;
    let original = first_chain_at(19);
    let ordinary = first_chain_at(20);
    let combined = actions::rules(&Rules::v1(actions::NET));
    assert_eq!(original.ops.len(), 213);
    assert_eq!(combined.ops.len(), 308);
    assert_eq!(ordinary.ops, combined.ops);
    assert!(actions::active(&ordinary));
    assert_eq!(
        network::listed_pairs(&ordinary).collect::<Vec<_>>(),
        network::listed_pairs(&combined).collect::<Vec<_>>()
    );
    assert_ne!(original.network_id, combined.network_id);
    let changed: Vec<_> = original
        .ops
        .iter()
        .copied()
        .filter(|&(c, v)| {
            let prior = original.accepts_op(c, v);
            let now = combined.accepts_op(c, v);
            if !combined.runs(c, v) || now != prior {
                println!("PARITY|{c:04X}|{v}|{prior}|{now}");
                true
            } else {
                false
            }
        })
        .collect();
    assert!(changed.is_empty(), "different accepted forms: {changed:x?}");
    let old = versions::definition(19).unwrap();
    let mut restored = actions::definition().clone();
    restored.ops.retain(|pair| {
        !actions::direct(pair.0) && !actions::HIGH_FILLS.contains(pair) && !chain_tx::beyond::VERSIONS.contains(pair)
    });
    for entries in
        [&mut restored.principal_zero_ops, &mut restored.principal_zero_only_ops, &mut restored.wallet_only_ops]
    {
        entries.retain(|c| !actions::direct(*c));
    }
    assert_eq!(restored.ops, old.ops);
    assert_eq!(restored.digest(), old.digest());
    assert_eq!(combined.currency_asset, original.currency_asset);
    assert_eq!(combined.max_tx_work, original.max_tx_work);
    assert_eq!(combined.max_tx_bytes, original.max_tx_bytes);
    for c in 0..=u16::MAX {
        let yes = network::listed(&original, (c, 1));
        let expected = yes || c == actions::REGISTER_END || c == network::OUTBOUND.0;
        assert_eq!(network::listed(&combined, (c, 1)), expected, "NETWORK {c:04X}");
    }
}

#[test]
fn missing_or_added_form_cannot_select_the_combined_profile() {
    use chain_tx::actions;
    let combined = actions::rules(&Rules::v1(actions::NET));
    for &item in actions::DIRECT.iter().chain(chain_tx::beyond::DIRECT) {
        let mut partial = combined.clone();
        partial.ops.retain(|e| e.0 != item);
        assert!(!actions::active(&partial));
        assert!(!network::listed(&partial, (actions::REGISTER_END, 1)));
        for &c in actions::DIRECT.iter().chain(chain_tx::beyond::DIRECT) {
            assert!(!partial.accepts_op(c, 1), "{c:04X} without {item:04X}");
        }
    }
    for network in [ids::NETWORK_ID_CHAIN_1, [7; 32], [0x93; 32]] {
        let wrong = Rules { network_id: network, ..combined.clone() };
        assert!(!actions::active(&wrong));
        assert!(!network::listed(&wrong, (actions::REGISTER_END, 1)));
        for &c in actions::DIRECT.iter().chain(chain_tx::beyond::DIRECT) {
            assert!(!wrong.accepts_op(c, 1), "{c:04X} on a different network");
        }
    }
    let mut extra = combined;
    extra.ops.push((0x1033, 1));
    assert!(!actions::active(&extra));
    for &c in actions::DIRECT.iter().chain(chain_tx::beyond::DIRECT) {
        assert!(!extra.accepts_op(c, 1));
    }
}

/// Count transaction types separately from revisions and governance payloads.
/// A type enabled in this table can still require an active service or listing.
#[test]
fn account_for_every_form_on_both_clocks() {
    use chain_tx::actions;
    use std::collections::BTreeSet;
    let released = first_chain_at(19);
    let clock = actions::rules(&Rules::v1(actions::NET));
    let ordinary = first_chain_at(20);
    let mut extra = BTreeSet::new();
    for (name, r, count, classes, nested) in [
        ("released", &released, 213, 199, 8),
        ("combined", &clock, 308, 277, 10),
        ("ordinary", &ordinary, 308, 277, 10),
    ] {
        let mut codes = BTreeSet::new();
        let mut forms = BTreeSet::new();
        for &(code, v) in &r.ops {
            assert!(forms.insert((code, v)));
            codes.insert(code);
            let on = r.accepts_op(code, v);
            println!("FORM|{name}|{code:04X}|{v}|direct|{on}");
            assert!(!network::listed(r, (code, v)));
            if !released.runs(code, v) && !chain_tx::beyond::VERSIONS.contains(&(code, v)) {
                extra.insert(code);
            }
        }
        let proposals: BTreeSet<_> = network::listed_pairs(r).collect();
        for &(code, v) in &proposals {
            assert!(!codes.contains(&code));
            assert!(!r.accepts_op(code, v));
            println!("FORM|{name}|{code:04X}|{v}|proposal|true");
            if !network::listed(&released, (code, v)) {
                extra.insert(code);
            }
        }
        assert_eq!((forms.len(), codes.len(), proposals.len()), (count, classes, nested));
        for code in 0..=u16::MAX {
            assert_eq!(network::listed(r, (code, 1)), proposals.contains(&(code, 1)));
        }
    }
    let mut expected = BTreeSet::from_iter(ITEMS.iter().copied());
    expected.extend(chain_tx::beyond::DIRECT);
    expected.insert(0x140e);
    expected.insert(network::OUTBOUND.0);
    assert_eq!(extra, expected);
}

#[test]
fn work_forms_need_the_complete_definition_and_keep_their_signed_types_separate() {
    use chain_tx::{actions, beyond, schema};
    use std::collections::BTreeSet;
    let a = actions::calendar(&Rules::v1(actions::NET));
    let slot = a.entries().last().unwrap().activation_slot;
    let before = a.rules_at(slot - 1).unwrap();
    let after = a.rules_at(slot).unwrap();
    let prior = first_chain_at(19);
    let reg = schema::extended_work_registry();
    let mut names = BTreeSet::new();
    assert_eq!(beyond::DIRECT.len(), 36);
    let cases = beyond::DIRECT.iter().map(|&code| (code, 1)).chain(beyond::VERSIONS.iter().copied());
    for (code, version) in cases {
        assert!(after.accepts_op(code, version), "{code:04x}/{version}");
        assert!(!before.accepts_op(code, version));
        assert!(!prior.runs(code, version));
        assert!(!network::listed(after, (code, version)));
        let name = reg.primary_type(code, version).unwrap();
        assert!(names.insert(name));
        assert!(!reg.fields(&format!("{name}Body")).unwrap().is_empty());
        let mut altered = after.clone();
        altered.ops.retain(|pair| *pair != (code, version));
        assert!(!actions::active(&altered));
        for &(op, v) in beyond::VERSIONS {
            assert!(!altered.accepts_op(op, v));
        }
        if version > 1 {
            assert_ne!(reg.primary_type(code, 1).unwrap(), name);
            if matches!(code, 0x1452 | 0x1454) {
                assert!(actions::DIRECT.contains(&code));
                assert!(!prior.ops.iter().any(|p| p.0 == code));
                assert!(after.accepts_op(code, 1));
            } else {
                assert!(prior.ops.iter().any(|p| p.0 == code), "{code:04x}");
            }
        }
        println!("WORKFORM|{code:04X}|{version}|{name}");
    }
    assert_eq!(names.len(), 51);
    assert_eq!(reg.fields("ClassAdd2Body").unwrap().len(), 41);
}
