//! Compare the actual positive state delta of each path against its
//! expected records. Deletions never offset a new payment or receipt.
use super::*;

// State family, encoded key length, encoded value length. The value
// includes its four-byte family/version header.
type Row = (u16, usize, usize);

fn account<T>(
    s: &mut State,
    p: &Params,
    label: &str,
    expected: &[Row],
    total: u64,
    op: impl FnOnce(&mut dyn StateWrite) -> Result<T, Fail>,
) -> T {
    let base = Reads { base: s, calls: Cell::new(0) };
    let mut overlay = Overlay::new(&base);
    let price = u64::from(p.rules.state_ru_per_byte);
    let meter = Meter::new(u64::MAX, 0, price);
    let result = op(&mut Metered::new(&mut overlay, &base, &meter))
        .unwrap_or_else(|error| panic!("champion {label} rule={} failed {error:?}", p.rules.version));
    let calls = base.calls.get();
    let writes = overlay.into_diff();
    let mut actual = Vec::new();
    for (k, value) in &writes {
        let Some(v) = value else { continue };
        if let Some(old) = StateView::get(s, k).unwrap() {
            assert_eq!(old.len(), v.len(), "{label} changed a fixed-width record");
        } else {
            let family = u16::from_be_bytes([k[0], k[1]]);
            actual.push((family, k.len(), v.len()));
        }
    }
    let mut want = expected.to_vec();
    want.sort_unstable();
    actual.sort_unstable();
    let bytes = meter.handler_bytes();
    let ru = meter.ru_used();
    eprintln!("champion {label} v{} reads={calls} bytes={bytes} growth_ru={ru} rows={actual:?}", p.rules.version);
    assert_eq!(actual, want, "{label} growth records");
    let physical: usize = actual.iter().map(|&(_, k, v)| k + v + 64).sum();
    assert_eq!(physical as u64, bytes, "{label} measured vs physical");
    assert_eq!(bytes, total, "{label} growth");
    assert_eq!(ru, total * price, "{label} growth fee");
    s.apply(&writes).unwrap();
    result
}

const PAYMENT: &[Row] = &[
    (keys::family::NUMBER_COUNTER, 35, 12),
    (keys::family::NUMBER_TO_ID, 43, 44),
    (keys::family::ID_TO_NUMBER, 67, 20),
    (keys::family::BALANCE, 67, 20),
    (0xe155, 44, 36),
    (0xe157, 34, 82),
    (0xe166, 66, 78),
    (DONE, 34, 36),
];
const USAGE: Row = (PENDING, 3, 24);

#[test]
fn first_fee_opens_pair_once_and_cold_immediate_payment_sizes_match_the_meter() {
    for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        let p = profile(version);
        let (mut s, list) = setup(64, &p);
        context(&p, &list, |cx| {
            let selection = roster::select(&s, cx, &ID).unwrap();
            let d = candidate(cx, &selection);
            budget::seed(&mut s, &d.bill, CEILING, NOW..NOW + 10_000, 0, 0, &p).unwrap();
            let committee = [
                (HISTORY, 38, 4004),
                (HISTORY, 39, 3170),
                (LATEST, 34, 8),
                (ACTS, 75, 20),
                (0xe156, 42, 20),
                (keys::family::BALANCE, 67, 20),
                (keys::family::FEE_SHARES, 2, 36),
            ];
            authority::fixture::with_committee(cx, &d, &selection, || {
                let at = account(&mut s, &p, "cold key", &committee, 8_023, |s| install(s, cx, &d));
                assert_eq!(at, d.at);
            });
            let a = transfer(&s, cx, &d, 1, 0);
            prepare(&mut s, &p, &a, 0, NOW + 500);
            let mut rows = PAYMENT.to_vec();
            rows.extend([(ACTS, 45, 36), (ACTS, 35, 36)]);
            authority::fixture::with_act(cx, &a, &d, None, || {
                account(&mut s, &p, "cold immediate", &rows, 1_510, |s| act(s, cx, &a, None));
            });
            assert_eq!(paid(&s, &p), PAY);
            let left = CEILING - d.bill.amount - a.charge.amount - PAY;
            assert_eq!(budget::remaining(&s, &d.bill).unwrap(), left);
        });
    }
}

#[test]
fn settlement_discard_and_hold_count_the_fresh_receipt_and_only_cold_rows() {
    for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        let p = pending_capacity_fixture(version);
        let (mut s, list) = setup(5, &p);
        context(&p, &list, |cx| {
            let d = activate_fixture(&mut s, cx);
            let a = transfer(&s, cx, &d, 1, 200_000);
            prepare(&mut s, &p, &a, 200_000, NOW + 500);
            let proposal = snapshot(a.request.digest, lifecycle::ACT);
            let pending = [
                (ACTS, 45, 36),
                (ACTS, 35, 36),
                (ACTS, 35, 136),
                (PENDING, 35, 763),
                (PENDING, 3, 16),
                (PENDING, 7, 60),
                (BINDING, 34, 98),
                (0xe161, 34, 242),
            ];
            authority::fixture::with_act(cx, &a, &d, Some(&proposal.ballot), || {
                account(&mut s, &p, "pending", &pending, 2_127, |s| act(s, cx, &a, Some(&proposal)));
            });
            let env = at(cx, 504, NOW + 10);
            let mut discard = s.fork();
            let sizes = [(DONE, 34, 36), USAGE];
            let close = |s: &mut dyn StateWrite| run_due(s, &env, 1, WORK);
            assert_eq!(account(&mut discard, &p, "discard", &sizes, 225, close), (1, WORK));
            assert_eq!(paid(&discard, &p), 0);
            assert_eq!(read_word(&discard, &receipt(&a.request.digest)).unwrap(), Some(ZERO32));

            account(&mut s, &p, "vote", &[(0xe162, 66, 5)], 135, |s| vote(s, cx, &cast(&a.request.digest, 1)));
            let mut deferred = s.fork();
            let mut rows = PAYMENT.to_vec();
            rows.push(USAGE);
            // The previous unpaired path also had to create the 126-byte
            // spend record at service. Its 1,447-byte estimate includes a
            // full 32-byte result, even if that result is all zeroes.
            let spend = KeyBuilder::new(0xe156).b32(&ID).u64(a.request.wake).build();
            assert_eq!(read_word(&s, &spend).unwrap(), Some(0u128.to_be_bytes()));
            assert_eq!(1_321 + spend.len() + 20 + 64, 1_447);
            assert_eq!(account(&mut s, &p, "cold direct", &rows, 1_321, close), (1, WORK));
            assert_eq!(paid(&s, &p), PAY);
            assert_eq!(read_word(&s, &receipt(&a.request.digest)).unwrap(), Some(a.request.digest));

            frozen_until(&mut deferred, NOW + 40);
            let holds =
                [(PENDING, 35, 68), (PENDING, 35, 68), (PENDING, 3, 16), (PENDING, 7, 60), (PENDING, 35, 8), USAGE];
            assert_eq!(account(&mut deferred, &p, "first hold", &holds, 746, close), (1, WORK));
            assert_eq!(paid(&deferred, &p), 0);
            let resume = |s: &mut dyn StateWrite| run_due(s, &at(cx, 505, NOW + 40), 1, WORK);
            assert_eq!(account(&mut deferred, &p, "resume", PAYMENT, 1_230, resume), (1, WORK));
            assert_eq!(paid(&deferred, &p), PAY);
            let left = CEILING - d.bill.amount - a.charge.amount - budget::hold_cost(&s, &p).unwrap() - PAY;
            assert_eq!(budget::remaining(&deferred, &d.bill).unwrap(), left);
        });
    }
}
