//! Independent example requests against the combined test clock.
use chain_tx::{
    devnet,
    envelope::SignedTx,
    hash::ZERO32,
    header::TxHeader,
    network::{self, NetworkAction, NetworkCreate},
    schema::Value,
    testing::Wallet,
    Rules,
};
pub(super) const NOW: u64 = 1_800_000_000_000;

pub(super) fn vectors(r: &Rules) -> Vec<(u16, &'static str, Value)> {
    use Value::{Bytes as b, List as l, Struct as s, Uint as u};
    let mut wallet = [3; 32];
    wallet[..12].fill(0);
    vec![
        (0x0D07, "boundary", s(vec![u(1), b(vec![1; 20]), u(1), u(1)])),
        (0x1030, "boundary", s(vec![u(1), b(vec![1; 2048]), b(vec![1; 64]), b(vec![0; 32])])),
        (
            0x1031,
            "boundary",
            s(vec![l(vec![s(vec![
                Value::b32(&r.currency_asset),
                u(1),
                u(1),
                b(vec![1; 32]),
                b(vec![
                    1, 85, 18, 32, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
                    1, 1, 1, 1,
                ]),
                b(vec![]),
            ])])]),
        ),
        (
            0x1032,
            "boundary",
            s(vec![l(vec![s(vec![
                b(vec![1; 32]),
                u(4),
                l(vec![u(1), u(1), u(1), u(1), u(1), u(1), u(1), u(1), u(1), u(1), u(1), u(1), u(1), u(1), u(1)]),
                u(32767),
                l(vec![
                    b(vec![0; 64]),
                    b(vec![0; 64]),
                    b(vec![0; 64]),
                    b(vec![0; 64]),
                    b(vec![0; 64]),
                    b(vec![0; 64]),
                    b(vec![0; 64]),
                    b(vec![0; 64]),
                    b(vec![0; 64]),
                    b(vec![0; 64]),
                    b(vec![0; 64]),
                    b(vec![0; 64]),
                    b(vec![0; 64]),
                    b(vec![0; 64]),
                    b(vec![0; 64]),
                ]),
            ])])]),
        ),
        (0x1035, "boundary", s(vec![b(vec![1; 32]), u(1), l(vec![b(vec![2; 32])])])),
        (0x1036, "boundary", s(vec![l(vec![]), u(1)])),
        (
            0x1037,
            "boundary",
            s(vec![
                b(vec![1; 32]),
                u(65535),
                b(vec![2; 32]),
                b(vec![
                    1, 85, 18, 32, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17,
                    17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17,
                ]),
            ]),
        ),
        (0x1038, "boundary", s(vec![u(65535)])),
        (
            0x1422,
            "boundary",
            s(vec![
                u(1),
                Value::b32(&r.currency_asset),
                u(1),
                u(1),
                u(1),
                u(1),
                Value::b32(&r.currency_asset),
                u(1800000000000),
                u(1800000000001),
                s(vec![b(vec![0; 32]), u(0), u(0)]),
                Value::b32(&wallet),
                u(1),
            ]),
        ),
        (0x1423, "boundary", s(vec![b(vec![1; 32]), u(1), s(vec![b(vec![0; 32]), u(0), u(0)])])),
        (0x1424, "boundary", s(vec![b(vec![1; 32])])),
        (
            0x1425,
            "boundary",
            s(vec![Value::b32(&r.currency_asset), u(1), u(127), u(1), u(1), s(vec![b(vec![0; 32]), u(0), u(0)])]),
        ),
        (0x1426, "boundary", s(vec![Value::b32(&r.currency_asset), u(1), l(vec![b(vec![1; 32])])])),
        (0x1428, "boundary", s(vec![b(vec![1; 32]), b(vec![2; 32]), u(1)])),
        (
            0x1429,
            "boundary",
            s(vec![b(vec![1; 32]), Value::b32(&wallet), u(1), s(vec![b(vec![0; 32]), u(0), u(0)]), b(vec![0; 32])]),
        ),
        (0x142A, "boundary", s(vec![b(vec![1; 32]), l(vec![Value::b32(&wallet)])])),
        (
            0x142B,
            "boundary",
            s(vec![
                u(1),
                b(vec![1; 32]),
                u(1),
                l(vec![u(1), u(2)]),
                u(2),
                u(1),
                Value::b32(&r.currency_asset),
                l(vec![s(vec![b(vec![2; 32]), u(1), u(1), u(1), u(1)])]),
                u(1800000000000),
                Value::b32(&wallet),
                s(vec![b(vec![0; 32]), u(0), u(0)]),
                b(vec![3; 32]),
                u(1),
            ]),
        ),
        (
            0x142C,
            "boundary",
            s(vec![
                Value::b32(&r.currency_asset),
                l(vec![u(1)]),
                l(vec![u(1)]),
                l(vec![u(1)]),
                u(1),
                s(vec![b(vec![0; 32]), u(0), u(0)]),
            ]),
        ),
        (
            0x142D,
            "boundary",
            s(vec![
                b(vec![1; 32]),
                u(1),
                u(1),
                u(1),
                Value::b32(&r.currency_asset),
                u(1800000000000),
                Value::b32(&wallet),
                s(vec![b(vec![0; 32]), u(0), u(0)]),
                b(vec![2; 32]),
                l(vec![s(vec![u(1), u(0), u(1), u(1)])]),
            ]),
        ),
        (0x142E, "boundary", s(vec![b(vec![1; 32]), u(1), u(1), s(vec![b(vec![0; 32]), u(0), u(0)])])),
        (
            0x142F,
            "boundary",
            s(vec![l(vec![
                s(vec![u(1), b(vec![1; 32])]),
                s(vec![u(1), b(vec![2; 32])]),
                s(vec![u(1), b(vec![3; 32])]),
                s(vec![u(1), b(vec![4; 32])]),
                s(vec![u(1), b(vec![5; 32])]),
                s(vec![u(1), b(vec![6; 32])]),
                s(vec![u(1), b(vec![7; 32])]),
                s(vec![u(1), b(vec![8; 32])]),
                s(vec![u(2), b(vec![1; 32])]),
                s(vec![u(2), b(vec![2; 32])]),
                s(vec![u(2), b(vec![3; 32])]),
                s(vec![u(2), b(vec![4; 32])]),
                s(vec![u(2), b(vec![5; 32])]),
                s(vec![u(2), b(vec![6; 32])]),
                s(vec![u(2), b(vec![7; 32])]),
                s(vec![u(2), b(vec![8; 32])]),
            ])]),
        ),
        (
            0x1435,
            "boundary",
            s(vec![b(vec![7; 32]), u(1), u(1), b(vec![9; 32]), u(29), b(vec![11; 32]), u(1), b(vec![13; 32])]),
        ),
        (0x1436, "boundary", s(vec![b(vec![1; 32]), u(255), l(vec![u(1)])])),
        (
            0x1447,
            "boundary",
            s(vec![b(vec![1; 32]), u(1), u(1), u(3), b(vec![2; 32]), u(1), u(0), u(9007199254740991)]),
        ),
        (
            0x1448,
            "boundary",
            s(vec![b(vec![1; 32]), u(1), u(1), u(3), b(vec![2; 32]), u(1), u(0), u(9007199254740991)]),
        ),
        (0x1449, "boundary", s(vec![b(vec![1; 32]), u(1), u(1), u(255), b(vec![2; 32]), u(1), u(1)])),
        (0x144A, "boundary", s(vec![b(vec![1; 32]), u(1), u(1), u(255)])),
        (
            0x1450,
            "boundary",
            s(vec![b(vec![1; 32]), u(1), Value::b32(&r.currency_asset), u(9007199254740991), u(1), u(1)]),
        ),
        (
            0x1451,
            "boundary",
            s(vec![l(vec![
                s(vec![b(vec![1; 32]), u(1)]),
                s(vec![b(vec![1; 32]), u(2)]),
                s(vec![b(vec![1; 32]), u(3)]),
                s(vec![b(vec![1; 32]), u(4)]),
                s(vec![b(vec![1; 32]), u(5)]),
                s(vec![b(vec![1; 32]), u(6)]),
                s(vec![b(vec![1; 32]), u(7)]),
                s(vec![b(vec![1; 32]), u(8)]),
                s(vec![b(vec![1; 32]), u(9)]),
                s(vec![b(vec![1; 32]), u(10)]),
                s(vec![b(vec![1; 32]), u(11)]),
                s(vec![b(vec![1; 32]), u(12)]),
                s(vec![b(vec![1; 32]), u(13)]),
                s(vec![b(vec![1; 32]), u(14)]),
                s(vec![b(vec![1; 32]), u(15)]),
                s(vec![b(vec![1; 32]), u(16)]),
            ])]),
        ),
        (
            0x1452,
            "boundary",
            s(vec![
                b(vec![1; 32]),
                u(1),
                u(1),
                Value::b32(&r.currency_asset),
                u(1),
                u(1),
                u(1),
                u(1),
                u(1800000000000),
                u(0),
                u(10000),
                u(2),
                Value::b32(&wallet),
                b(vec![0; 32]),
            ]),
        ),
        (0x1453, "boundary", s(vec![b(vec![1; 32]), u(2), u(1), u(0), u(0), b(vec![0; 32]), u(0)])),
        (0x1454, "boundary", s(vec![b(vec![1; 32]), u(2), u(9007199254740991), u(0)])),
        (0x1455, "boundary", s(vec![b(vec![1; 32]), u(5)])),
        (
            0x1456,
            "boundary",
            s(vec![Value::b32(&r.currency_asset), u(1), u(1), s(vec![u(1), u(1), u(1), u(1), u(1), u(1800000000000)])]),
        ),
        (0x1457, "boundary", s(vec![b(vec![1; 32]), u(2), u(1), b(vec![2; 32])])),
        (0x1460, "boundary", s(vec![u(3), b(vec![1; 32]), u(255), u(0), u(9007199254740991), Value::b32(&wallet)])),
        (
            0x1461,
            "boundary",
            s(vec![
                u(1),
                b(vec![1; 32]),
                u(1),
                u(1),
                u(1),
                Value::b32(&wallet),
                Value::b32(&wallet),
                u(1),
                u(0),
                u(0),
                b(vec![0; 32]),
            ]),
        ),
        (0x1467, "boundary", s(vec![u(3)])),
        (0x1468, "boundary", s(vec![u(3), u(1)])),
        (0x0D07, "ordinary", s(vec![u(1), b(vec![1; 20]), u(0), u(0)])),
        (0x1030, "ordinary", s(vec![u(3), b(vec![0; 0]), b(vec![0; 0]), b(vec![0; 32])])),
        (
            0x1031,
            "ordinary",
            s(vec![l(vec![s(vec![
                b(vec![0; 32]),
                u(0),
                u(0),
                b(vec![1; 32]),
                b(vec![
                    1, 85, 18, 32, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
                    1, 1, 1, 1,
                ]),
                b(vec![]),
            ])])]),
        ),
        (
            0x1032,
            "ordinary",
            s(vec![l(vec![s(vec![
                Value::b32(&r.currency_asset),
                u(1),
                l(vec![u(1), u(1), u(1), u(1), u(1)]),
                u(31),
                l(vec![b(vec![0; 64]), b(vec![0; 64]), b(vec![0; 64]), b(vec![0; 64]), b(vec![0; 64])]),
            ])])]),
        ),
        (0x1035, "ordinary", s(vec![b(vec![1; 32]), u(0), l(vec![b(vec![2; 32])])])),
        (0x1036, "ordinary", s(vec![l(vec![Value::b32(&r.currency_asset)]), u(0)])),
        (
            0x1037,
            "ordinary",
            s(vec![
                b(vec![0; 32]),
                u(0),
                b(vec![1; 32]),
                b(vec![
                    1, 85, 18, 32, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                    0, 0, 0, 0,
                ]),
            ]),
        ),
        (0x1038, "ordinary", s(vec![u(0)])),
        (
            0x1422,
            "ordinary",
            s(vec![
                u(1),
                b(vec![1; 32]),
                u(1),
                u(0),
                u(1),
                u(1),
                Value::b32(&r.currency_asset),
                u(1800000000000),
                u(1800000000001),
                s(vec![b(vec![0; 32]), u(0), u(0)]),
                b(vec![1; 32]),
                u(0),
            ]),
        ),
        (0x1423, "ordinary", s(vec![b(vec![77; 32]), u(500), s(vec![b(vec![0; 32]), u(0), u(0)])])),
        (0x1424, "ordinary", s(vec![b(vec![77; 32])])),
        (
            0x1425,
            "ordinary",
            s(vec![Value::b32(&r.currency_asset), u(1), u(0), u(1), u(1), s(vec![b(vec![0; 32]), u(0), u(0)])]),
        ),
        (0x1426, "ordinary", s(vec![Value::b32(&r.currency_asset), u(2), l(vec![b(vec![77; 32])])])),
        (0x1428, "ordinary", s(vec![b(vec![1; 32]), b(vec![1; 32]), u(1)])),
        (
            0x1429,
            "ordinary",
            s(vec![b(vec![77; 32]), Value::b32(&wallet), u(500), s(vec![b(vec![0; 32]), u(0), u(0)]), b(vec![0; 32])]),
        ),
        (0x142A, "ordinary", s(vec![b(vec![1; 32]), l(vec![])])),
        (
            0x142B,
            "ordinary",
            s(vec![
                u(1),
                b(vec![1; 32]),
                u(1),
                l(vec![]),
                u(1),
                u(1),
                Value::b32(&r.currency_asset),
                l(vec![]),
                u(0),
                b(vec![0; 32]),
                s(vec![b(vec![0; 32]), u(0), u(0)]),
                b(vec![1; 32]),
                u(0),
            ]),
        ),
        (
            0x142C,
            "ordinary",
            s(vec![
                Value::b32(&r.currency_asset),
                l(vec![]),
                l(vec![]),
                l(vec![]),
                u(0),
                s(vec![b(vec![0; 32]), u(0), u(0)]),
            ]),
        ),
        (
            0x142D,
            "ordinary",
            s(vec![
                b(vec![1; 32]),
                u(1),
                u(1),
                u(1),
                Value::b32(&r.currency_asset),
                u(1800000000000),
                Value::b32(&wallet),
                s(vec![b(vec![0; 32]), u(0), u(0)]),
                b(vec![1; 32]),
                l(vec![]),
            ]),
        ),
        (0x142E, "ordinary", s(vec![b(vec![1; 32]), u(1), u(0), s(vec![b(vec![0; 32]), u(0), u(0)])])),
        (0x142F, "ordinary", s(vec![l(vec![s(vec![u(1), Value::b32(&r.currency_asset)])])])),
        (
            0x1435,
            "ordinary",
            s(vec![b(vec![1; 32]), u(1), u(1), b(vec![1; 32]), u(0), b(vec![0; 32]), u(0), b(vec![0; 32])]),
        ),
        (0x1436, "ordinary", s(vec![Value::b32(&wallet), u(1), l(vec![u(0)])])),
        (0x1447, "ordinary", s(vec![b(vec![1; 32]), u(1), u(1), u(3), b(vec![1; 32]), u(1), u(0), u(1)])),
        (0x1448, "ordinary", s(vec![b(vec![1; 32]), u(1), u(1), u(2), b(vec![1; 32]), u(1), u(2), u(1)])),
        (0x1449, "ordinary", s(vec![b(vec![1; 32]), u(1), u(1), u(1), b(vec![1; 32]), u(1), u(2)])),
        (0x144A, "ordinary", s(vec![Value::b32(&r.currency_asset), u(1), u(1), u(1)])),
        (0x1450, "ordinary", s(vec![b(vec![1; 32]), u(1), Value::b32(&r.currency_asset), u(1), u(0), u(0)])),
        (0x1451, "ordinary", s(vec![l(vec![s(vec![b(vec![1; 32]), u(1)])])])),
        (
            0x1452,
            "ordinary",
            s(vec![
                b(vec![1; 32]),
                u(1),
                u(1),
                Value::b32(&r.currency_asset),
                u(1),
                u(1),
                u(1),
                u(0),
                u(0),
                u(0),
                u(0),
                u(0),
                b(vec![0; 32]),
                b(vec![0; 32]),
            ]),
        ),
        (0x1453, "ordinary", s(vec![b(vec![1; 32]), u(1), u(1), u(0), u(0), b(vec![0; 32]), u(0)])),
        (0x1454, "ordinary", s(vec![Value::b32(&r.currency_asset), u(3), u(0), u(0)])),
        (0x1455, "ordinary", s(vec![b(vec![1; 32]), u(1)])),
        (
            0x1456,
            "ordinary",
            s(vec![b(vec![1; 32]), u(1), u(1), s(vec![u(0), u(0), u(0), u(0), u(0), u(1800000000000)])]),
        ),
        (0x1457, "ordinary", s(vec![b(vec![1; 32]), u(3), u(0), b(vec![0; 32])])),
        (0x1460, "ordinary", s(vec![u(1), b(vec![1; 32]), u(1), u(0), u(1), Value::b32(&wallet)])),
        (
            0x1461,
            "ordinary",
            s(vec![
                u(1),
                b(vec![1; 32]),
                u(1),
                u(0),
                u(1),
                b(vec![1; 32]),
                Value::b32(&wallet),
                u(1),
                u(0),
                u(0),
                b(vec![0; 32]),
            ]),
        ),
        (0x1467, "ordinary", s(vec![u(1)])),
        (0x1468, "ordinary", s(vec![u(1), u(1)])),
        (
            0x1456,
            "corrected-boundary",
            s(vec![Value::b32(&r.currency_asset), u(1), u(1), s(vec![u(1), u(1), u(0), u(1), u(1), u(1800000000000)])]),
        ),
        (
            0x142D,
            "corrected-ordinary",
            s(vec![
                b(vec![1; 32]),
                u(1),
                u(1),
                u(1),
                Value::b32(&r.currency_asset),
                u(1800000000000),
                Value::b32(&wallet),
                s(vec![b(vec![0; 32]), u(0), u(0)]),
                b(vec![1; 32]),
                l(vec![s(vec![u(1), u(0), u(1), u(100)])]),
            ]),
        ),
        (
            0x1456,
            "corrected-ordinary",
            s(vec![b(vec![1; 32]), u(1), u(1), s(vec![u(0), u(0), u(0), u(0), u(0), u(0)])]),
        ),
    ]
}

pub(super) fn frame(r: &Rules, w: &Wallet, code: u16, mut body: Value, nonce: u64) -> SignedTx {
    let (op_type, op_version, principal) = if code == 0x0d07 {
        let action = NetworkAction { pair: (code, 1), body };
        let create = NetworkCreate {
            account: network::account(),
            expires_at: NOW + 86_400_000,
            action,
            creator_indices: vec![1],
        };
        body = Value::Struct(create.fields());
        (0x0108, 2, [17; 32])
    } else {
        let named_mirror = matches!(code, 0x1460 | 0x1461 | 0x1467 | 0x1468) && r.nft_bridge_settings();
        (code, 1, if devnet::row(code).unwrap().wallet && !named_mirror { ZERO32 } else { [17; 32] })
    };
    let header = TxHeader {
        rule_version: r.version,
        principal,
        key_type: 1,
        key_id: w.key_id(),
        nonce,
        not_before: NOW - 1000,
        expires_at: NOW + 60_000,
        fee_mode: 3,
        max_fee: 20_000_000_000_000_000_000,
        max_work: r.max_tx_work,
        ..Default::default()
    };
    SignedTx { network_id: r.network_id, header, op_type, op_version, body, signatures: vec![] }
}

// Synthetic bytes prove only envelope handling. The execution fixtures
// construct and validate the corresponding records and signed evidence.
pub(super) fn next_vectors(r: &Rules) -> Vec<(u16, &'static str, Value)> {
    use chain_tx::{actions::*, hash::address_word};
    use Value::{Bytes as b, Struct as s, Uint as u};
    let id = |n| Value::b32(&[n; 32]);
    let wallet = Value::b32(&address_word(&[3; 20]));
    let cid = [&[1, 0x55, 0x12, 0x20][..], &[5; 32]].concat();
    let mut v = vec![];
    for (n, k) in [(1, "short"), (2, "long")] {
        let ladder: u32 = if n == 1 { 0 } else { 32 };
        let tickets: u32 = if n == 1 { 0 } else { 2048 };
        let inc = [&[1; 40][..], &ladder.to_be_bytes(), &vec![2; 32 * ladder as usize]].concat();
        let signed = [
            &[n; 168][..],
            &36u32.to_be_bytes(),
            &cid,
            &[3; 32],
            &(1u64 << 20).to_be_bytes(),
            &[2; 64],
            &tickets.to_be_bytes(),
            &vec![n; tickets as usize],
            &96u32.to_be_bytes(),
            &[2; 96],
        ]
        .concat();
        v.push((FOLLOW, k, s(vec![id(1), b(signed), b(inc)])));
        v.push((POST, k, s(vec![id(n), id(8), b(cid.clone()), u(u128::from(NOW) + u128::from(n))])));
        v.push((FAULT, k, s(vec![u(n.into()), b(vec![n; 120]), b(vec![1; 64]), b(vec![5; 120]), b(vec![2; 64])])));
        let role = if n == 1 { 3 } else { 6 };
        v.push((
            CLAIM,
            k,
            s(vec![
                id(n),
                u(role),
                u(role - 3),
                id(5),
                id(if n == 1 { 0 } else { 6 }),
                id(17),
                wallet.clone(),
                wallet.clone(),
                u(0),
            ]),
        ));
    }
    assert_eq!(r.network_id, NET);
    v
}
