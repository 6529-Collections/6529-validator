//! The transaction topic's pool items (CHAIN-SPEC 6.5): P61's `poolItems`
//! vector (8.9), the refusals of a whole list, the pools' keys and the
//! shell's own lists.

use chain_block::roots::item_leaf;
use chain_node::shell::items::{
    fault_key, list_reject, pack, read, wrap, Kind, ListRefused, SCHEMA_FAULT_POOL_ITEM, TOPIC_MAX_BYTES,
    TOPIC_MAX_FAULTS, TOPIC_MAX_ITEMS,
};
use chain_node::sm::mempool::pools::Key;
use chain_tx::codes::{FAULT_KIND, FIELD_RULE};
use chain_tx::consensus::{encode_fault_item, ChainVote, Description, Evidence, EvidenceVote};
use chain_tx::hash::{keccak256, unhex};

fn vector() -> serde_json::Value {
    let path = format!("{}/vectors/spec/p61-pool-items.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn hex(v: &serde_json::Value) -> Vec<u8> {
    unhex(v.as_str().unwrap()).unwrap()
}

/// One of the vector's pool items: its kind, its bytes, its section, the
/// block item it carries and that item's body leaf.
type VItem = (String, Vec<u8>, u16, Vec<u8>, Option<Vec<u8>>);

/// The vector's three pool items, by kind: SignedTx, AUTH, FAULTS.
fn items() -> Vec<VItem> {
    vector()["poolItems"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| {
            (
                i["kind"].as_str().unwrap().to_string(),
                hex(&i["poolItem"]),
                i["section"].as_u64().unwrap() as u16,
                hex(&i["blockItem"]),
                i.get("leaf").map(hex),
            )
        })
        .collect()
}

fn list(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = (parts.len() as u32).to_be_bytes().to_vec();
    for p in parts {
        out.extend_from_slice(&(p.len() as u32).to_be_bytes());
        out.extend_from_slice(p);
    }
    out
}

#[test]
fn the_vectors_pool_items_carry_their_block_items_and_no_root_sees_the_wrapper() {
    // 8.9's poolItems: each pool item with the block item it carries and that item's body leaf; the pool
    // item's own bytes give another leaf, so the network-only IDs reach no root (6.5).
    let all = items();
    assert_eq!(all.iter().map(|i| i.0.as_str()).collect::<Vec<_>>(), ["SignedTx", "AUTH", "FAULTS"]);
    for (kind, pool_item, section, block_item, leaf) in &all {
        let l = list(&[pool_item]);
        let got = read(&l).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].block_item, &block_item[..], "{kind}");
        assert_eq!(got[0].id, keccak256(pool_item));
        let want = match kind.as_str() {
            "SignedTx" => Kind::Tx,
            "AUTH" => Kind::Auth,
            _ => Kind::Fault(u16::from_be_bytes([block_item[0], block_item[1]])),
        };
        assert_eq!(got[0].kind, want);
        // Wrapping the block item gives the pool item back.
        assert_eq!(wrap(want, block_item), *pool_item);
        if let Some(leaf) = leaf {
            assert_eq!(item_leaf(*section, block_item).to_vec(), *leaf, "{kind}");
            assert_ne!(item_leaf(*section, pool_item).to_vec(), *leaf, "{kind}");
        }
    }
}

#[test]
fn the_vectors_messages_are_taken_or_refused() {
    // 8.9's poolItems messages: one of each kind and four evidence items are taken; five evidence items, an
    // item with a RosterFile's schema ID and an AUTH pool item of version 2 are refused.
    let v = vector();
    assert_eq!(v["poolItems"]["faultsMaxItems"], 4);
    let all = items();
    let (tx, au, fa) = (&all[0].1, &all[1].1, &all[2].1);
    let mut roster = au.clone();
    roster[..2].copy_from_slice(&0x4116u16.to_be_bytes());
    let mut v2 = au.clone();
    v2[2..4].copy_from_slice(&2u16.to_be_bytes());
    let cases: Vec<(&str, Vec<u8>, Result<usize, ListRefused>)> = vec![
        ("one of each kind", list(&[tx, au, fa]), Ok(3)),
        ("four evidence items", list(&[fa, fa, fa, fa]), Ok(4)),
        ("five evidence items", list(&[fa, fa, fa, fa, fa]), Err(ListRefused::TooManyFaults(5))),
        ("a RosterFile's schema ID", list(&[&roster]), Err(ListRefused::Schema(0))),
        ("an AUTH pool item of version 2", list(&[&v2]), Err(ListRefused::Version(0))),
    ];
    let messages = v["poolItems"]["messages"].as_array().unwrap();
    assert_eq!(messages.len(), cases.len());
    for (m, (name, bytes, want)) in messages.iter().zip(cases) {
        assert_eq!(m["name"], name);
        assert_eq!(m["items"].as_u64().unwrap() as usize, u32::from_be_bytes(bytes[..4].try_into().unwrap()) as usize);
        let got = read(&bytes).map(|x| x.len());
        assert_eq!(got, want, "{name}");
        assert_eq!(m["outcome"].as_str().unwrap().starts_with("taken"), want.is_ok(), "{name}");
    }
}

#[test]
fn a_fault_pool_item_of_kind_three_or_four_refuses_the_list() {
    // 6.5: "A node refuses a list with ... a FaultPoolItem of kind 3 or 4."
    for kind in [3u16, 4, 0, 9] {
        let item = wrap(Kind::Fault(kind), &[&kind.to_be_bytes()[..], &[0; 10]].concat());
        assert_eq!(read(&list(&[&item])), Err(ListRefused::FaultKind(0)), "kind {kind}");
    }
    assert_eq!(list_reject(ListRefused::FaultKind(0)).code, FAULT_KIND);
    assert_eq!(list_reject(ListRefused::Schema(2)).code, FIELD_RULE);
}

#[test]
fn a_list_past_its_caps_or_its_frame_is_refused() {
    let tx = [&0x4001u16.to_be_bytes()[..], &[7; 30]].concat();
    let many: Vec<&[u8]> = (0..=TOPIC_MAX_ITEMS).map(|_| &tx[..]).collect();
    assert_eq!(read(&list(&many)), Err(ListRefused::TooManyItems(TOPIC_MAX_ITEMS + 1)));
    assert_eq!(read(&list(&many[..TOPIC_MAX_ITEMS])).map(|x| x.len()), Ok(TOPIC_MAX_ITEMS));
    // 16,384 bytes of items fit; one more byte doesn't.
    let big = [&0x4001u16.to_be_bytes()[..], &vec![1; TOPIC_MAX_BYTES - 2]].concat();
    assert_eq!(read(&list(&[&big])).map(|x| x.len()), Ok(1));
    let bigger = [&big[..], &[1]].concat();
    assert_eq!(read(&list(&[&bigger])), Err(ListRefused::TooManyBytes(TOPIC_MAX_BYTES + 1)));
    // A frame cut short, or bytes after its last item.
    let ok = list(&[&tx]);
    assert_eq!(read(&ok[..ok.len() - 1]), Err(ListRefused::Frame));
    assert_eq!(read(&[&ok[..], &[0]].concat()), Err(ListRefused::Frame));
    assert_eq!(read(&[0, 0]), Err(ListRefused::Frame));
    // An item too short for a schema ID.
    assert_eq!(read(&list(&[&[0x40]])), Err(ListRefused::Schema(0)));
}

#[test]
fn packing_keeps_each_list_within_its_caps() {
    let fault = wrap(Kind::Fault(2), &[0, 2, 9, 9]);
    let tx = [&0x4001u16.to_be_bytes()[..], &[1; 998]].concat();
    let mut items = vec![fault.clone(); 9];
    items.extend(vec![tx.clone(); 40]);
    let lists = pack(&items);
    let mut seen = 0;
    for l in &lists {
        let got = read(l).unwrap();
        assert!(got.len() <= TOPIC_MAX_ITEMS);
        assert!(got.iter().filter(|i| matches!(i.kind, Kind::Fault(_))).count() <= TOPIC_MAX_FAULTS);
        assert!(
            got.iter().map(|i| i.block_item.len() + 4 * usize::from(i.kind != Kind::Tx)).sum::<usize>()
                <= TOPIC_MAX_BYTES
        );
        seen += got.len();
    }
    assert_eq!(seen, items.len());
    // In order.
    let flat: Vec<Vec<u8>> = lists.iter().flat_map(|l| read(l).unwrap().into_iter().map(|i| i.id.to_vec())).collect();
    assert_eq!(flat, items.iter().map(|i| keccak256(i).to_vec()).collect::<Vec<_>>());
    assert_eq!(fault[..2], SCHEMA_FAULT_POOL_ITEM.to_be_bytes());
}

fn vote(slot: u64, target: u64) -> ChainVote {
    let mut v = ChainVote { slot, ..ChainVote::default() };
    v.target.epoch = target;
    v.head = [slot as u8; 32];
    v
}

/// A native vote: its signers by bit in an 8-key roster list, inline.
fn ev(v: ChainVote, bits: u8, sig: u8) -> Box<EvidenceVote> {
    Box::new(EvidenceVote {
        vote: v,
        signature: [sig; 96],
        parts: vec![],
        desc: Description { bits: vec![bits], above: vec![], foreign: vec![] },
    })
}

#[test]
fn one_fault_has_one_key_whatever_its_encoding() {
    // The pools' dedupe by content: the order of a and b, and the votes' descriptions, don't change the fault.
    let (x, y) = (vote(10, 3), vote(11, 3));
    let key_id = [5; 32];
    let one = Evidence::Votes { key_id, a: ev(x, 0b10, 1), b: ev(y, 0b10, 2) };
    let swapped = Evidence::Votes { key_id, a: ev(y, 0b10010, 3), b: ev(x, 0b10, 4) };
    let k1 = fault_key(&encode_fault_item(&one).unwrap()).unwrap();
    let k2 = fault_key(&encode_fault_item(&swapped).unwrap()).unwrap();
    assert_eq!(k1, k2);
    assert!(matches!(k1, Key::Fault { kind: 1, .. }));
    // Another key, or another vote, is another fault.
    let other_key = Evidence::Votes { key_id: [6; 32], a: ev(x, 0b10, 1), b: ev(y, 0b10, 2) };
    assert_ne!(fault_key(&encode_fault_item(&other_key).unwrap()).unwrap(), k1);
    let other_vote = Evidence::Votes { key_id, a: ev(x, 0b10, 1), b: ev(vote(12, 3), 0b10, 2) };
    assert_ne!(fault_key(&encode_fault_item(&other_vote).unwrap()).unwrap(), k1);
    // Two headers in either order.
    let p = Evidence::Proposals { a: vec![1, 2, 3], b: vec![4, 5] };
    let q = Evidence::Proposals { a: vec![4, 5], b: vec![1, 2, 3] };
    let (kp, kq) =
        (fault_key(&encode_fault_item(&p).unwrap()).unwrap(), fault_key(&encode_fault_item(&q).unwrap()).unwrap());
    assert_eq!(kp, kq);
    assert!(matches!(kp, Key::Fault { kind: 2, .. }));
    assert_ne!(kp, k1);
}

#[test]
fn the_vectors_authorization_is_keyed_by_its_address_account() {
    // 8.1: principal zero is the wallet's own address account, its address as a word.
    let au = &items()[1];
    let key = chain_node::shell::items::auth_key(&au.3, &chain_tx::rules::Rules::v1([0; 32])).unwrap();
    let mut account = [0u8; 32];
    account[12..].copy_from_slice(&au.3[2..22]);
    match key {
        Key::Auth { account: a, auth_version } => {
            assert_eq!(a, account);
            assert!(auth_version >= 1);
        }
        k => panic!("{k:?}"),
    }
}

#[test]
fn a_full_queue_is_refused_in_the_pages_words() {
    use chain_node::shell::{Refused, FULL_WORDS};
    use chain_tx::codes::{Reject, PENDING_CAP};
    let r = Refused::new(Reject::new(PENDING_CAP));
    assert_eq!(r.words, "This validator's queue for the chain is full. Try again in a few minutes. Nothing was sent.");
    assert_eq!(r.words, FULL_WORDS);
    // Other codes carry the API's words, not the shell's.
    assert_eq!(Refused::new(Reject::new(0x2C16)).words, "");
}

#[test]
fn a_staging_item_has_no_pool_key() {
    // Kinds 3 and 4 decode now, as a block's staging items, and the pools refuse them (6.5).
    use chain_tx::consensus::ForeignKeyReg;
    let keys = Evidence::Keys(vec![ForeignKeyReg { pubkey: [1; 48], wallet: [2; 20], pop: [3; 96] }]);
    let part = Evidence::Part(vec![9; 10]);
    for e in [keys, part] {
        let bytes = encode_fault_item(&e).unwrap();
        assert_eq!(fault_key(&bytes), Err(chain_tx::codes::Reject::new(FAULT_KIND)));
    }
}
