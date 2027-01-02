//! A market or mirror trial first exercises the native limit. A wallet
//! adds room for execution. Only the original request is signed and paid.
use super::*;
use chain_tx::{codes, ids::NETWORK_ID_CHAIN_1, work};

pub(super) fn check(
    v: &Views,
    a: &envelope::Admitted,
    receipt: TxOutcome,
    profile: &str,
    market: Option<&str>,
    mirror: Option<&str>,
) -> bool {
    if market.is_none() && mirror.is_none() {
        return false;
    }
    let r = v.schedule.rules_at(v.head.at.slot + 1).unwrap();
    let tx = &a.tx;
    let (code, version) = (tx.op_type, tx.op_version);
    assert_eq!((tx.network_id, tx.header.key_type, tx.header.fee_mode), (NETWORK_ID_CHAIN_1, 1, 3));
    assert_eq!(tx.signatures.len(), 1);
    let stored = chain_exec::tx::stored_for_admission(&v.head.state, &a.op, &tx.header.principal).unwrap();
    let bound = work::admission_bound_for_header(&a.op, &tx.signatures, r, false, &stored, &tx.header).unwrap();
    let block = chain_exec::Block { height: v.head.at.height + 1, time_ms: v.made_ms };
    let (original, paid) = submission::execute(&v.head.state, block, r, &tx.encode().unwrap());
    assert_eq!(original.tx_id, a.tx_id);
    assert_eq!((paid.code, paid.detail, paid.ru_used), (receipt.code, receipt.detail, receipt.ru_used));
    assert_eq!(paid.fee.unwrap().charge, receipt.fee_paid);
    if let Some(row) = mirror {
        assert!(market.is_none());
        assert_eq!(version, 1);
        if profile == "mandate" {
            assert_eq!((r.version, receipt.code), (SWITCH, 0));
            assert!(chain_tx::r19_bridge::prior_mirror_exit(code, r));
        } else {
            assert_eq!((profile, r.version), ("registered-bridge", 20));
            assert!(r.nft_bridge_settings());
        }
        let expected = match code {
            0x1460 => 297_700 + work::bridge::prepay(r),
            0x1461 => 456_650,
            0x1467 => 141_650,
            0x1468 => 187_450,
            _ => panic!("unexpected mirror operation {code:04X}"),
        };
        assert_eq!(bound, expected);
        assert_eq!(
            row,
            format!("{code:04X}|{:04X}|{}|{bound}|{}|{}", paid.code, paid.op_work, paid.ru_used, h32(&a.tx_id))
        );
    } else {
        assert_eq!((profile, r.version), ("first-chain", 20));
        assert!(work::market::catalogue::active(r));
        assert_eq!(market.unwrap(), format!("{code:04X}|{version}|{bound}"));
        assert!(matches!((code, version), (0x140e | 0x142c, 2) | (0x1422..=0x1426 | 0x1428..=0x142f, 1)));
        if code == 0x142c {
            assert_eq!(bound, 1_829_900);
            if paid.code == codes::WORK_EXHAUSTED {
                // A stored split wider than the current limit exhausts
                // even the ceiling. The wallet already chose the ceiling.
                assert_eq!(paid.ru_used, tx.header.max_work);
                assert_eq!(paid.handler_bytes, 0);
                if tx.header.max_work == r.max_tx_work {
                    assert_eq!((version, r.max_tx_work), (2, 6_150_000));
                    println!("BASKET_CEILING|142C|2|{bound}|{}|{}", paid.ru_used, h32(&a.tx_id));
                    return false;
                }
            } else {
                assert_eq!(paid.code, 0);
            }
        } else {
            assert_eq!(paid.code, 0);
            // The signed request deliberately used the admission minimum.
            // Rebuild from the wallet fields alone, including a fresh
            // nonce lookup and fee estimate against the same balances.
            let signer = word_address(&tx.header.key_id).unwrap();
            let typed = send::draft_data(tx, r).unwrap();
            let (fresh, price) = crate::api_mode::tests::wallet_actions::market_default(
                v,
                code,
                version,
                &signer,
                &typed["message"]["body"],
                bound,
            );
            assert_eq!(fresh.body, tx.body);
            assert_eq!(fresh.header.nonce, tx.header.nonce);
            assert_ne!(fresh.tx_id().unwrap(), a.tx_id);
            assert_eq!(price.terms().tx_bytes(), a.size as u64);
            let projected = price.charge(receipt.ru_used, receipt.code).unwrap();
            assert_eq!(projected.charge, receipt.fee_paid);
            println!(
                "MARKET_DEFAULT|{code:04X}|{version}|{bound}|{}|{}|{}|{}|{}|{}",
                fresh.header.max_work,
                fresh.header.max_fee,
                price.reserve(),
                receipt.ru_used,
                projected.charge,
                h32(&a.tx_id)
            );
        }
    }
    assert_eq!(bound, tx.header.max_work);
    true
}

pub(super) fn quote(v: &Views, a: &envelope::Admitted, made: &J, next: u64) {
    let bound = a.tx.header.max_work;
    let (code, version) = (a.tx.op_type, a.tx.op_version);
    let room = if code == 0x142c { 6_150_000 } else { bound + 150_000 };
    assert_eq!(next, room);
    let id = first_chain::verify_unsigned(v, a, made, next);
    println!("PRICE_QUOTE|{code:04X}|{version}|{bound}|{next}|{}|{}", h32(&a.tx_id), h32(&id));
}
