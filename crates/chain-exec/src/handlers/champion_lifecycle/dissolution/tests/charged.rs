//! Only the repository's in-memory test wallet. A signed notice has no
//! destination field. The source of the fee depends on the whole reserve.
use super::*;
use crate::{
    fees::{self, BlockFees, FeeRules, FeeStep, Payer},
    money, tx, EntryOrdinal, Env, TxOutcome,
};
use chain_state::keys::HolderKind as H;
use chain_tx::{envelope::SignedTx, sig::Native, testing::Wallet};

const PAYER: B32 = [81; 32];
const BYTE_PRICE: u128 = 160_000_000_000_000;
const RU_PRICE: u128 = 1_600_000_000_000;
const MAX_FEE: u128 = 100_000_000_000_000_000_000;

fn world(wallet: &Wallet) -> State {
    let mut s = state();
    let charter = initial();
    for party in [ID, FOUNDER, HUMAN, charter.destination, charter.recipient, charter.elector] {
        assert_ne!(party, PAYER);
    }
    actor(&mut s, PAYER, wallet.address(), 0);
    crate::champions::prove(&mut s, &wallet.address()).unwrap();
    let done = typed::IdentityImport { file_hash: [1; 32], count: 4, next: 4, start_ms: 0, done_height: 2 };
    let waves = typed::WavesImport { file_hash: [2; 32], count: 3, next: 3, start_ms: 0, done_height: 2 };
    typed::put(&mut s, &keys::identity_import(), &done).unwrap();
    typed::put(&mut s, &keys::waves_import(), &waves).unwrap();
    s
}

fn signed(p: &Params, wallet: &Wallet, nonce: u64, version: u32) -> SignedTx {
    let mut t = SignedTx {
        network_id: p.rules.network_id,
        header: TxHeader {
            principal: PAYER,
            key_id: wallet.key_id(),
            nonce,
            not_before: DUE - 2,
            expires_at: DUE + 60_000,
            max_fee: MAX_FEE,
            max_work: p.rules.max_tx_work,
            tip_per_ru: 0,
            ..header(p)
        },
        op_type: ch::DISSOLVE,
        op_version: 1,
        body: operation(version).to_value(),
        signatures: vec![],
    };
    t.signatures.push(wallet.entry(&t.tx_id().unwrap()));
    t
}

fn price(size: usize, work: u64) -> u128 {
    size as u128 * BYTE_PRICE + u128::from(work) * RU_PRICE
}

fn fund(s: &mut State, p: &Params, w: &Wallet, account: u128, wallet: u128) {
    let cur = &p.rules.currency_asset;
    money::credit(s, H::Principal, &PAYER, cur, account).unwrap();
    money::credit(s, H::Address, &w.key_id(), cur, wallet).unwrap();
    for other in [ID, FOUNDER, HUMAN, TARGET] {
        money::credit(s, H::Principal, &other, cur, MAX_FEE).unwrap();
    }
}

fn check(s: &mut State, p: &Params, t: &SignedTx, at: u64, expected: u16, payer: Payer) {
    let block = Block { time_ms: at, ..BLOCK };
    let env = Env { block, params: p, tdh: &testkit::NO_TDH, entry_ordinal: &EntryOrdinal::new() };
    let wire = t.encode().unwrap();
    let cur = &p.rules.currency_asset;
    let key_id = t.header.key_id;
    let nonce = t.header.nonce;
    let balances = |s: &State| {
        let get = |kind, id: &B32| money::balance(s, kind, id, cur).unwrap();
        (get(H::Principal, &PAYER), get(H::Address, &key_id), get(H::System, &fees::fee_pool()))
    };
    let (account, wallet, pool) = balances(s);
    let reserve = price(wire.len(), t.header.max_work);
    assert!(reserve <= MAX_FEE);
    let roots = s.roots();
    assert_eq!(crate::nonce::expected(s, &PAYER, &key_id, 0).unwrap(), nonce);
    let (a, signers) = tx::admit_signed_at(s, &wire, &p.rules, &block, &Native).unwrap();
    assert_eq!(a.tx_id, t.tx_id().unwrap());
    assert_eq!((a.op.code(), a.op.version()), (ch::DISSOLVE, 1));
    assert_eq!(a.size, wire.len());
    assert!(signers.cosigners.is_empty());
    assert!(SignedTx::decode_admitted(&wire, &params(18).rules).is_err());
    let prices = FeeRules::v1();
    let fees = BlockFees {
        fee_rules: &prices,
        base_fees: prices.first_base_fees(),
        ru_so_far: 0,
        proposer: ([0xb0; 32], [0xb1; 32]),
    };
    assert_eq!(fees.base_fees, vec![(1, BYTE_PRICE), (2, RU_PRICE)]);
    let step = FeeStep::new(&fees, signers.fee_allowance, &p.rules);
    let outcome = tx::execute_charged(s, &env, &a, &signers.cosigners, &step).unwrap();
    assert_eq!(s.roots(), roots);
    let terms = step.terms().unwrap();
    assert_eq!(terms.payer(), payer);
    assert_eq!(terms.reserve(), reserve);
    assert_eq!(step.wallet().as_ref().map(address_word), (payer == Payer::AddressAccount).then_some(key_id));
    let result = match outcome {
        TxOutcome::Inadmissible(r) => {
            assert_eq!(expected, codes::FEE_UNCOVERED);
            assert_eq!((r.code, r.detail), (codes::FEE_UNCOVERED, 0));
            assert!(account < reserve && wallet < reserve && account + wallet >= reserve);
            assert_eq!(crate::nonce::expected(s, &PAYER, &key_id, 0).unwrap(), nonce);
            assert!(!current(s, &ID).unwrap().dissolved);
            return;
        }
        TxOutcome::Executed(e) => e,
    };
    assert_ne!(expected, codes::FEE_UNCOVERED);
    assert_eq!(result.code, expected);
    assert!(result.op_work >= 290_700 && result.ru_used <= t.header.max_work);
    let paid = result.fee.unwrap();
    assert_eq!(paid, terms.charge(result.ru_used, result.code).unwrap());
    let actual = price(wire.len(), result.ru_used);
    assert!(actual > 0 && actual < reserve);
    assert_eq!((paid.base, paid.tip, paid.charge, paid.refund), (actual, 0, actual, reserve - actual));
    assert_eq!(result.handler_bytes, if expected == codes::OK { 542 } else { 0 });
    let before = current(s, &ID).unwrap();
    let notice = key(NOTICE, &ID, &[]);
    let old = s.get(&notice).unwrap();
    for k in writes(before.version) {
        assert_eq!(result.diff.contains_key(&k), expected == codes::OK);
    }
    s.apply(&result.diff).unwrap();
    let (next_account, next_wallet, next_pool) = balances(s);
    let debit = if payer == Payer::Principal { (actual, 0) } else { (0, actual) };
    assert_eq!((account - next_account, wallet - next_wallet), debit);
    assert_eq!(next_pool - pool, actual);
    assert_eq!(next_account + next_wallet + next_pool, account + wallet + pool);
    assert_eq!(typed::get::<typed::FeeShares, _>(s, &keys::fee_shares()).unwrap().unassigned, next_pool);
    assert_eq!(crate::nonce::expected(s, &PAYER, &key_id, 0).unwrap(), nonce + 1);
    for other in [ID, FOUNDER, HUMAN, TARGET] {
        assert_eq!(money::balance(s, H::Principal, &other, cur).unwrap(), MAX_FEE);
    }
    if expected == codes::OK {
        assert!(old.is_none() && current(s, &ID).unwrap().dissolved);
        let receipt = read(s, &notice).unwrap().unwrap();
        assert_eq!(&receipt[36..68], &TARGET);
        assert_eq!(&receipt[92..], &a.tx_id);
    } else {
        assert_eq!(current(s, &ID).unwrap(), before);
        assert_eq!(s.get(&notice).unwrap(), old);
    }
}

#[test]
fn signed_notice_debits_one_whole_payer_and_never_combines_two_short_sources() {
    let w = Wallet::from_seed(b"synthetic 1110 reserve boundary");
    for p in [params(19), params(chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION)] {
        let t = signed(&p, &w, 0, 1);
        let reserve = price(t.encode().unwrap().len(), t.header.max_work);
        for (account, wallet, payer, code) in [
            (reserve, reserve, Payer::Principal, codes::OK),
            (reserve - 1, reserve, Payer::AddressAccount, codes::OK),
            (reserve - 1, reserve - 1, Payer::AddressAccount, codes::FEE_UNCOVERED),
        ] {
            let mut s = world(&w);
            fund(&mut s, &p, &w, account, wallet);
            check(&mut s, &p, &t, DUE, code, payer);
        }
    }
}

#[test]
fn signed_early_then_due_then_duplicate_notices_consume_exactly_their_own_fees() {
    let w = Wallet::from_seed(b"synthetic 1110 ordinary payer");
    for p in [params(19), params(chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION)] {
        let mut s = world(&w);
        fund(&mut s, &p, &w, 3 * MAX_FEE, 3 * MAX_FEE);
        for (nonce, when, code) in [(0, DUE - 1, 0x3105), (1, DUE, codes::OK), (2, DUE + 1, codes::TARGET_INACTIVE)] {
            let t = signed(&p, &w, nonce, 1);
            check(&mut s, &p, &t, when, code, Payer::Principal);
        }
    }
}

#[test]
fn signed_request_cannot_redirect_a_disclosed_destination_or_use_an_unbound_wallet() {
    let w = Wallet::from_seed(b"synthetic 1110 immutable charter");
    for p in [params(19), params(chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION)] {
        let mut s = world(&w);
        fund(&mut s, &p, &w, MAX_FEE, MAX_FEE);
        let t = signed(&p, &w, 0, 1);
        let mut input = t.clone();
        let Struct(fields) = &mut input.body else { unreachable!() };
        fields.push(Value::b32(&PAYER));
        assert_eq!(ch::parse(ch::DISSOLVE, &input.body).unwrap_err().code, codes::MALFORMED);
        assert!(input.encode().is_err());
        let block = Block { time_ms: DUE, ..BLOCK };
        let stranger = Wallet::from_seed(b"synthetic 1110 unbound");
        let unbound = signed(&p, &stranger, 0, 1);
        let roots = s.roots();
        let denied = tx::admit_signed_at(&s, &unbound.encode().unwrap(), &p.rules, &block, &Native);
        assert_eq!(code_of(denied.map(|_| ())), codes::KEY_NOT_BOUND);
        assert_eq!(s.roots(), roots);
        // Even a well-formed notice cannot accept an unauthorized change to
        // the current record. The original commitment is still present.
        let altered = Charter { destination: PAYER, ..initial() };
        reveal(&mut s, 2, altered, initial().commitment(), 1);
        let valid = signed(&p, &w, 0, 2);
        check(&mut s, &p, &valid, DUE, codes::TARGET_INACTIVE, Payer::Principal);
        assert!(s.get(&key(NOTICE, &ID, &[])).unwrap().is_none());
        let history = read(&s, &history(1)).unwrap().unwrap();
        assert_eq!(Life::decode(&history).unwrap().rules.destination, TARGET);
    }
}
