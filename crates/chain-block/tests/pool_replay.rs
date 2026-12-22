//! Pool handler replay against the independent P61 reference. The wire
//! fixtures carry an unsigned TXS section only. Feed synthetic account
//! identities directly to the handlers. No signature, fee or consensus
//! checks are implied by matching the handler-state roots.
use chain_block::{
    codec::{BlockBody, Section, SEC_TXS},
    roots,
};
use chain_exec::{
    consensus::NoRosters,
    handlers::{self, Cx},
    meter::UNMETERED,
    money, numbers,
    params::{Block, Params},
    signer::Signer,
    tdh::HeldLists,
    typed::{self, Asset},
    EntryOrdinal,
};
use chain_state::{keys, state::StateWrite, State};
use chain_tx::{
    asset_ops::kind,
    envelope::SignedTx,
    hash::{address_word, hex, keccak256, word_address, B32, ZERO32},
    header::TxHeader,
    ids::asset_fake6529,
    ops::Op,
    pool_ops::{pool_id, PoolCreate, PoolSwap},
    rules::Rules,
};

const NID: B32 = [7; 32];
const MEME: B32 = [51; 32];
const ONE: u128 = 1_000_000_000_000_000_000;

fn start() -> State {
    let mut s = State::new();
    for (id, k, symbol) in [(asset_fake6529(), kind::NATIVE, "FAKE"), (MEME, kind::TEMPLATE, "MEME")] {
        let a = Asset {
            kind: k,
            decimals: 18,
            cap: 21_000_000_000 * ONE,
            issued: 44_000 * ONE,
            burned: 0,
            controller: ZERO32,
            symbol: symbol.into(),
        };
        typed::put(&mut s, &keys::asset(&id), &a).unwrap();
        numbers::assign(&mut s, numbers::kind::ASSET, &ZERO32, &id, 0).unwrap();
        for i in 1..=44 {
            money::credit_unbound(&mut s, &[i; 20], &id, 1000 * ONE, 0).unwrap();
        }
    }
    s
}

fn item(i: u8, op: Op) -> Vec<u8> {
    SignedTx {
        network_id: NID,
        header: TxHeader {
            rule_version: 19,
            key_type: 1,
            key_id: address_word(&[i; 20]),
            fee_mode: 3,
            max_work: 400_000,
            ..TxHeader::default()
        },
        op_type: op.code(),
        op_version: op.version(),
        body: op.to_value(),
        signatures: vec![],
    }
    .encode()
    .unwrap()
}

// Each row pins the bytes fed to the two decoders, the transaction
// leaves' body root and the application roots before and after clearing.
fn play(s: &mut State, height: u64, items: Vec<Vec<u8>>, expected: [&str; 4]) -> B32 {
    let encoded = BlockBody { sections: vec![Section { id: SEC_TXS, items }] }.encode();
    let [wire, body_root, held, after] = expected;
    assert_eq!(hex(&keccak256(&encoded)), wire);
    let body = BlockBody::decode(&encoded).unwrap();
    assert_eq!(body.encode(), encoded);
    let rules = Rules::rule19_preview(NID);
    let params = Params::new(rules.clone());
    let block = Block { height, time_ms: 1_800_000_000_000 };
    let mut decoded = vec![];
    let roots = roots::body_roots(&body, |_, raw| {
        let t = SignedTx::decode_admitted(raw, &rules).unwrap();
        assert_eq!(t.encode().unwrap(), raw);
        assert_eq!(t.network_id, NID);
        assert_eq!(t.header.rule_version, rules.version);
        assert!(t.signatures.is_empty());
        let id = t.tx_id().unwrap();
        let leaf = t.tx_leaf(&id);
        decoded.push((t, id));
        Ok::<_, ()>(leaf)
    })
    .unwrap();
    assert_eq!(hex(&roots.body_root), body_root);
    let first = decoded[0].1;
    let ordinal = EntryOrdinal::new();
    for (t, id) in decoded {
        let signer = Signer::PreIdentity { address: word_address(&t.header.key_id).unwrap() };
        let cx = Cx {
            header: &t.header,
            tx_id: &id,
            signer: &signer,
            block: &block,
            params: &params,
            tdh: &HeldLists::new(),
            rosters: &NoRosters,
            meter: &UNMETERED,
            fee: None,
            entry_ordinal: &ordinal,
            cosigners: &[],
            signer_key: None,
            signed: &[],
        };
        let op = Op::from_value(t.op_type, &t.body).unwrap();
        handlers::run(s, &cx, &op).unwrap();
    }
    assert_eq!(hex(&s.roots().0), held);
    handlers::pool::clear(s, &params, &block, &[7; 32]).unwrap();
    assert_eq!(hex(&s.roots().0), after);
    first
}

#[test]
fn pool_wire_and_settlement_match_the_reference_in_both_orders() {
    let fake = asset_fake6529();
    let (lo, hi) = (fake.min(MEME), fake.max(MEME));
    let mut s = start();
    assert_eq!(hex(&s.roots().0), "0x43ad5af23efe2428ac917680dc3f1601323b94655f9e9e2f04be19ad3a8addbb");
    let open = item(
        1,
        Op::PoolCreate(PoolCreate { asset_a: lo, asset_b: hi, amount_a: 100 * ONE, amount_b: 100 * ONE, fee_bps: 30 }),
    );
    let pid = pool_id(&play(
        &mut s,
        1,
        vec![open],
        [
            "0x0a64104e19621f141d73f182a6157603806a2809780cad4c792a85589a3d322d",
            "0xd0832b6708423194bb2ca134ac37ba1e5c54bdab7c21acfd72ff72430f0ff251",
            "0xa9c7cb23ac11be411f4a3ab1ee29da34549d29b578fe97b46f71b3b24f977337",
            "0xa9c7cb23ac11be411f4a3ab1ee29da34549d29b578fe97b46f71b3b24f977337",
        ],
    ));
    let swaps: Vec<_> = (2..=44)
        .map(|i| {
            item(
                i,
                Op::PoolSwap(PoolSwap {
                    pool_id: pid,
                    asset_in: if i % 2 == 0 { lo } else { hi },
                    amount_in: ONE,
                    min_out: if i == 7 { 10 * ONE } else { 1 },
                }),
            )
        })
        .collect();
    let mut forward = State::new();
    for (k, v) in s.entries().unwrap() {
        forward.set(&k, v).unwrap();
    }
    play(
        &mut forward,
        2,
        swaps.clone(),
        [
            "0x37557e401ea8e962a93d7456c8d1eb3680eafa766e1aa1fc39660d58b45ef147",
            "0x3495f4bbc7ac075e9ce570bb0acade173f8404247d1088d6629073fb2cc90106",
            "0x5b3371cfbc474651c0c198c1b3ad8f2962e4de906e35be3d79b1d660199a5336",
            "0x94adf2bd9d33901d15d8beaa8227f9e9337a6b1c9c26da697750d0772376f591",
        ],
    );
    // SwapListAt records the order. Changing it changes the roots even
    // when all balances and all fills are identical.
    play(
        &mut s,
        2,
        swaps.into_iter().rev().collect(),
        [
            "0x6c79f51839b7b6130acd9687918f5b6da198adffaddcd1f4f95f83fb557a54b2",
            "0x0890e89c4b3f915d4fd2a50f43523379c9561616f6f980ac8209452b35cffb1f",
            "0x1bd5bd5c73ab86ef7dcde88c4e4e1edc98bcc15b7494fa190f057179e4e6d2a6",
            "0x3439799098e93d09feb8066445d50194dde7249532e0d37b5188cc1f1c99b227",
        ],
    );
    let economic_records = |s: &State| {
        let mut rows = s.entries().unwrap();
        rows.retain(|(k, _)| keys::family_of(k) != Some(keys::family::SWAP_LIST_AT));
        rows.sort_unstable();
        rows
    };
    assert_eq!(economic_records(&s), economic_records(&forward));
}
