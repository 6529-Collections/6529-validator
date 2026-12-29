//! The usual calendar charges only for the transaction. This separate
//! schedule also charges the creating address when a new record is issued.
//! In both cases the principal must still pay for the signed request.
use super::*;
use chain_state::records;
use chain_tx::{
    params::{ASSET_CREATE_FEE, COLLECTION_CREATE_FEE},
    schedule::Entry,
};

const FEE: u128 = BAL / 2;

pub(crate) const CASE: Case = Case {
    name: "CREATE_FEES",
    calendar: with_fees,
    anchor: accounts,
    votes: None,
    volatile: &[0, 4, 8],
    durable: &[1, 3, 5, 7, 9, 11],
    blocks: 241,
    requests: run,
};

fn with_fees() -> Schedule {
    let mut entries = calendar().entries().to_vec();
    let row = entries.pop().unwrap();
    let mut params = row.params;
    for key in [ASSET_CREATE_FEE, COLLECTION_CREATE_FEE] {
        params.retain(|(k, _)| *k != key);
        params.push((key, FEE.to_be_bytes().to_vec()));
    }
    params.sort_by_key(|(k, _)| *k);
    entries.push(Entry::new(row.rule_version, params, row.activation_slot, row.activation_time_ms));
    let s = Schedule::action_clock(entries);
    assert!(s.check().is_empty(), "{:?}", s.check());
    let before = s.rules_at(row.activation_slot - 1).unwrap();
    let after = s.rules_at(row.activation_slot).unwrap();
    assert_eq!((before.asset_create_fee, before.collection_create_fee), (0, 0));
    assert_eq!((after.asset_create_fee, after.collection_create_fee), (FEE, FEE));
    s
}

fn cash(life: &Story<'_>, i: u8) -> u128 {
    money::balance(&life.chain.state, HolderKind::Address, &addr(i), &life.cur()).unwrap()
}

fn transfer(life: &mut Story<'_>, sender: u8, to: u8, amount: u128) {
    assert_ne!(amount, 0);
    let before = cash(life, to);
    let op = Op::BalanceTransfer(ops::BalanceTransfer {
        asset_id: life.cur(),
        amount,
        recipient_kind: ops::RECIPIENT_ADDRESS,
        recipient: addr(to),
        memo: ZERO32,
    });
    let order = transaction(&life.chain, life.next(), sender, ZERO32, (op.code(), 1), op.to_value(), 0);
    life.submit_signed(order, ZERO32, (amount, 0));
    assert_eq!(cash(life, to), before + amount);
}

fn run(life: &mut Story<'_>, cut: u64) {
    life.before(cut - 1);
    transfer(life, 1, 5, FEE);
    let issue = Op::AssetCreate(AssetCreate {
        symbol: "DYE".into(),
        decimals: 0,
        cap: 150,
        supply_mode: asset_ops::supply::FIXED,
        initial_supply: 150,
        metadata_cid: vec![],
    });
    charge(life, 2, (issue.code(), 1), issue.to_value());
    let mut f = CollectionCreate { conservation_tier: tier::CONSERVATION_WAIVED, delay_days: 7, ..Default::default() }
        .to_fields();
    charge(life, 3, (0x1405, 1), S(f.clone()));
    f.push(N(1));
    charge(life, 4, (0x1405, 2), S(f));
}

// These slots carry no votes. Only the tip goes to the producer. The
// base fee and any proceeds from creation go to the fee pool.
fn submit(life: &mut Story<'_>, pair: (u16, u16), body: Value, expected: u16) -> B32 {
    let order = transaction(&life.chain, life.next(), 1, person(1), pair, body, expected);
    let rules = life.chain.sched.rules_at(life.next()).unwrap();
    let h = SignedTx::decode_admitted(&order.bytes, rules).unwrap().header;
    let block = life.chain.draft(life.next(), Body { txs: vec![order.bytes.clone()], ..Body::default() });
    let receipt = verdict(life.chain.run_draft(&block));
    let [result] = &receipt.results[..] else { panic!("one creation per request") };
    assert_eq!((result.tx_id, result.code), (order.id, expected));
    assert!(result.fee_paid < h.max_fee);
    let tip = u128::from(result.ru_used) * h.tip_per_ru;
    let base = result.fee_paid - tip;
    let pool = |x: &Story<'_>| {
        money::balance(&x.chain.state, HolderKind::System, &chain_exec::fees::fee_pool(), &x.cur()).unwrap()
    };
    let (balance, available) = (pool(life), cash(life, 1));
    let id = life.submit_signed(order, person(1), (0, 0));
    let charge = available - cash(life, 1);
    assert_eq!(charge, if expected == codes::OK { FEE } else { 0 });
    assert_eq!(pool(life) - balance, base + charge);
    println!("CREATE_FEES_CHARGE|{:04X}|{}|{expected:04X}|{available}|{charge}|{base}|{tip}", pair.0, pair.1);
    id
}

// Test the smallest difference the ledger can represent. The top-up
// changes the balance without changing the issuer or the terms.
fn charge(life: &mut Story<'_>, sender: u8, pair: (u16, u16), body: Value) {
    transfer(life, sender, 1, FEE - 1 - cash(life, 1));
    let is_asset = pair.0 == 0x1401;
    let family = if is_asset { kind::ASSET } else { kind::COLLECTION };
    assert_eq!(cash(life, 1), FEE - 1);
    let refused = object_id(&submit(life, pair, body.clone(), codes::INSUFFICIENT_BALANCE), 0, family);
    assert_eq!(cash(life, 1), FEE - 1);
    absent(life, refused, is_asset);
    transfer(life, sender, 1, 1);
    assert_eq!(cash(life, 1), FEE);
    let id = object_id(&submit(life, pair, body, codes::OK), 0, family);
    assert_ne!(id, refused);
    assert_eq!(cash(life, 1), 0);
    absent(life, refused, is_asset);
    if is_asset {
        let asset: Asset = typed::get(&life.chain.state, &keys::asset(&id)).unwrap();
        let meta: AssetMeta = typed::get(&life.chain.state, &keys::asset_meta(&id)).unwrap();
        assert_eq!((asset.issued, asset.cap, meta.creator), (150, 150, person(1)));
        assert_eq!(money::balance(&life.chain.state, HolderKind::Address, &addr(1), &id).unwrap(), 150);
    } else {
        let row: Collection = typed::get(&life.chain.state, &keys::collection(&id)).unwrap();
        assert_eq!((row.creator, row.controller, row.work_count), (person(1), person(1), 0));
        assert_eq!(chain_exec::handlers::nft_rights::pool::opted(&life.chain.state, &id).unwrap(), pair.1 == 2);
    }
}

fn absent(life: &Story<'_>, id: B32, is_asset: bool) {
    let s = &life.chain.state;
    if is_asset {
        assert!(!records::exists(s, &keys::asset(&id)).unwrap());
        assert!(!records::exists(s, &keys::asset_meta(&id)).unwrap());
        assert_eq!(money::balance(s, HolderKind::Address, &addr(1), &id).unwrap(), 0);
    } else {
        assert!(!records::exists(s, &keys::collection(&id)).unwrap());
        assert!(!chain_exec::handlers::nft_rights::pool::opted(s, &id).unwrap());
    }
}
