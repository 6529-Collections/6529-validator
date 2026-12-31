//! Shared synthetic funding, owners and lot for transaction and block replay.
use chain_exec::{
    membership, money, numbers,
    typed::{self, Holding, NftClass, Owned, Principal, Resale, Split, Work},
    Params,
};
use chain_state::{
    keys::{self, HolderKind},
    records, State,
};
use chain_tx::{
    hash::{address_word, B32, ZERO32},
    nft_ops as no,
    schema::Value::{self, Struct as S, Uint as N},
    testing::Wallet,
};

pub(super) const W: B32 = [42; 32];
pub(super) const BAL: u128 = 500_000_000_000_000_000_000;

/// The mandate case uses disposable signers and the original version
/// table at a fixed test time. Never select the trial extension here.
#[allow(dead_code)]
pub(super) fn mandate_rules(version: u32) -> chain_tx::Rules {
    use chain_tx::{ids, rules::FIRST_CHAIN_SWITCH_RULE_VERSION, versions, Rules};
    assert!((19..=FIRST_CHAIN_SWITCH_RULE_VERSION).contains(&version));
    let mut r = Rules::v1(ids::NETWORK_ID_CHAIN_1);
    for v in 1..=version {
        r.version = v;
        r.define(versions::definition(v).unwrap());
        if let Some(values) = versions::entry_params(v) {
            r.apply_params(&values).unwrap();
        }
        if v == FIRST_CHAIN_SWITCH_RULE_VERSION {
            r.currency_asset = ids::asset_6529();
            r.min_tx_rule_version = v;
        }
    }
    r
}
pub(super) fn b(id: B32) -> Value {
    Value::b32(&id)
}
pub(super) fn z() -> Value {
    b(ZERO32)
}
pub(super) fn fee() -> Value {
    S(vec![z(), N(0), N(0)])
}
pub(super) fn wallet(i: u8) -> Wallet {
    Wallet::from_seed(&[0x43, 7, 4, i])
}
pub(super) fn addr(i: u8) -> B32 {
    address_word(&wallet(i).address())
}
pub(super) fn person(i: u8) -> B32 {
    [i + 64; 32]
}

pub(super) fn people(s: &mut State, p: &Params, n: u8) {
    typed::put(
        s,
        &keys::identity_import(),
        &typed::IdentityImport { file_hash: [1; 32], count: 2, next: 2, start_ms: 0, done_height: 2 },
    )
    .unwrap();
    typed::put(
        s,
        &keys::waves_import(),
        &typed::WavesImport { file_hash: [2; 32], count: 1, next: 1, start_ms: 0, done_height: 3 },
    )
    .unwrap();
    numbers::assign(s, numbers::kind::ASSET, &ZERO32, &p.currency_asset, 0).unwrap();
    for i in 1..=n {
        let a = wallet(i).address();
        let id = person(i);
        typed::put(
            s,
            &keys::principal(&id),
            &Principal { kind: Principal::PERSON, status: Principal::ACTIVE, anchor: a, ..Default::default() },
        )
        .unwrap();
        membership::bind(s, &id, &a, membership::VIA_JOINED, 0, 1, p.ptdh()).unwrap();
        records::write(s, &keys::receivable(&a), vec![]).unwrap();
        for (k, h) in [(HolderKind::Address, addr(i)), (HolderKind::Principal, id)] {
            money::credit(s, k, &h, &p.currency_asset, BAL).unwrap();
        }
    }
}
pub(super) fn lot(s: &mut State, currency: B32, at: u64, id: B32, i: u8, q: u64) -> B32 {
    let w = Work { birth_currency: currency, status: Work::OPEN, ..Default::default() };
    let c = NftClass {
        binding: no::binding::FREE,
        numbering: no::numbering::NONE,
        resale: Resale { base: no::resale_base::PRICE, rate_bps: 1000, ..Default::default() },
        ..Default::default()
    };
    typed::put(s, &keys::work(&id), &w).unwrap();
    typed::put(s, &keys::nft_class(&id, 1), &c).unwrap();
    let split =
        Split { shares: vec![no::Share { recipient_kind: no::recipient::ADDRESS, recipient: addr(5), bps: 10000 }] };
    typed::put(s, &keys::split(&id, no::split::RESALE), &split).unwrap();
    typed::put(
        s,
        &keys::holding(&id, 1, &addr(i)),
        &Holding { quantity: q, avg_acquired_ms: at - 1, last_update_ms: at - 1, avg_basis: 1, ..Default::default() },
    )
    .unwrap();
    typed::put(
        s,
        &keys::owned(Owned::WORK, &id, &addr(i)),
        &Owned { quantity: q.into(), avg_acquired_ms: at - 1, last_update_ms: at - 1, ..Default::default() },
    )
    .unwrap();
    chain_exec::handlers::market::work_bind(&id, &w)
}
