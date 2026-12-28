//! A quorum can approve the term, but every incoming holder must
//! endorse a key that can sign storage requests.
use super::*;
use chain_block::roots::TxResult;
use chain_state::{keys::KeyBuilder, StateView};
use chain_tx::codes;

fn signed(mut tx: SignedTx) -> Vec<u8> {
    tx.signatures.push(wallet(POSTER[0]).entry(&tx.tx_id().unwrap()));
    tx.encode().unwrap()
}

fn source(tx: &SignedTx) -> B32 {
    tx.body.as_struct().unwrap()[6].as_b32().unwrap()
}

// Change only the incoming endorsement. Keep the outgoing approval
// and both committees' actual seat tables bound to the original source.
fn partial(mut tx: SignedTx, old: &First, draw: &First) -> Vec<u8> {
    let digest = Abi::tagged("6529.ChampionFlexTermEndorsement.v1").bytes32(&source(&tx)).uint(1).hash();
    let (index, omitted) = draw.holders.iter().enumerate().min_by_key(|(_, h)| h.count).unwrap();
    let retained = draw.policy.seats - omitted.count;
    assert!(retained >= draw.policy.threshold && retained < draw.policy.seats);
    let mut signers = draw.clone();
    signers.holders.remove(index);
    let Struct(fields) = &mut tx.body else { panic!("appointment body") };
    let Bytes(wire) = &mut fields[7] else { panic!("appointment endorsements") };
    let mask = draft::bits(draw);
    let sig = wire.len() - 96 - draft::bits(old).len() - 96;
    let from = sig - mask.len();
    assert_eq!(wire[from..sig], mask);
    assert_eq!(wire[sig..sig + 96], aggregate(draw, &digest));
    wire[from + index / 8] &= !(1 << (index % 8));
    wire[sig..sig + 96].copy_from_slice(&aggregate(&signers, &digest));
    println!("RESHARE_QUORUM|{}|{}|{}|{}", signers.holders.len(), draw.holders.len(), retained, draw.policy.threshold);
    signed(tx)
}

// Check the storage key, latest approved revision, both decisions and
// both draws byte for byte. A grant made in advance remains intact.
fn committee(c: &Chain, grant: &B32) -> Vec<Option<Vec<u8>>> {
    let revision = |n| KeyBuilder::new(0xe170).b32(&ID).u32(n).build();
    let draw = |n| KeyBuilder::new(0xe17b).u8(2).b32(&ID).u32(n).u8(0).build();
    let keys = [
        KeyBuilder::new(0xe14e).b32(&ID).build(),
        KeyBuilder::new(0xe171).b32(&ID).build(),
        revision(1),
        draw(1),
        keys::principal(&ID),
        keys::champion_term_key(&ID, 0),
        keys::champion_term_key(&ID, 1),
        keys::capability(grant),
        revision(2),
        draw(2),
    ];
    keys.into_iter().map(|k| c.state().get(&k).unwrap()).collect()
}

fn terminal(c: &Chain, id: &B32) -> Option<Vec<u8>> {
    let key = KeyBuilder::new(0xe173).u8(4).b32(id).build();
    c.state().get(&key).unwrap()
}

fn receipt(paid: &TxResult, height: u64) -> Vec<u8> {
    let mut row = vec![0xe1, 0x73, 0, 1, 2];
    row.extend(0x1112u16.to_be_bytes());
    row.extend(paid.tx_id);
    row.extend(ID);
    row.extend(height.to_be_bytes());
    row.extend([0; 8]); // First transaction, first operation.
    row.extend(0u128.to_be_bytes());
    row.extend(paid.fee_paid.to_be_bytes());
    row
}

fn relay(c: &Chain) -> (u128, u128, u64) {
    let key = wallet(POSTER[0]).key_id();
    let asset = c.next_rules().currency_asset;
    (
        money::balance(c.state(), HolderKind::Address, &key, &asset).unwrap(),
        money::balance(c.state(), HolderKind::Principal, &POSTER, &asset).unwrap(),
        nonce::expected(c.state(), &POSTER, &key, 0).unwrap(),
    )
}

#[test]
fn missing_storage_holder_keeps_only_the_charge() {
    let day = schedule().entries()[19].activation_time_ms / DAY + 1;
    let (create, _) = stored::create(day);
    let mut route = Route::installed(true, create.cid());
    stored::creation(&mut route, create);
    let c = &mut route.chain;
    c.plan_renewal(true);
    let (draw, evidence) = prepare(c, &route.draw, true);
    let grant = evidence().grant_id;
    let before = committee(c, &grant);
    assert!(before[..8].iter().all(Option::is_some));
    assert!(before[8..].iter().all(Option::is_none));

    let mut complete = appointment(c, &route.draw, &draw, evidence());
    let id = source(&complete);
    assert_eq!(terminal(c, &id), None);
    assert_eq!(c.preview(&signed(complete.clone())).code, 0);
    let bytes = partial(complete.clone(), &route.draw, &draw);
    let (funds, from, to) = balances(c);
    let (address, principal, nonce) = relay(c);
    let preview = c.preview(&bytes);
    assert_eq!((preview.code, preview.detail), (codes::NOT_RELEASED, 0));
    assert_eq!((preview.fee_paid, preview.ru_used), (93_337_472_000_000_000, 5_682_692));
    let paid = c.submit(bytes.clone());
    assert_eq!(paid, preview);
    let failed = c.height();
    assert_eq!((c.slot(), failed), (144_000, 3265));
    let expected = Some(receipt(&paid, failed));
    let check = |c: &Chain| {
        assert_eq!(terminal(c, &id), expected);
        assert_eq!(committee(c, &grant), before);
        assert_eq!(balances(c), (funds - paid.fee_paid, from, to));
        assert_eq!(relay(c), (address, principal, nonce + 1));
    };
    check(c);
    c.cold();
    check(c);
    c.reject_tx(&bytes, codes::Reject::header(codes::NONCE, 7));
    // The committee approved the same statement. Even a complete
    // endorsement at the next relay nonce cannot bill that source twice.
    assert!(c.next_ms() < complete.header.expires_at);
    complete.header.nonce += 1;
    c.reject_tx(&signed(complete), codes::Reject::new(codes::ALREADY_EXISTS));
    check(c);
    println!("RESHARE_REFUSED|{failed}|{}|{}|{}|{}", hex(&id), hex(&paid.tx_id), paid.fee_paid, paid.ru_used);

    successor(c, &route.draw, &draw, evidence());
    c.cold();
    let now = c.sched().slot_start_ms(c.slot()).unwrap();
    let fresh = draft::current(c.state(), &ID, now);
    assert_eq!((fresh.approval.height, fresh.grant_id), (failed + 1, grant));
    assert_ne!(fresh.approval.source, id);
    assert_eq!(terminal(c, &id), expected);
    let after = committee(c, &grant);
    assert!(after.iter().all(Option::is_some));
    assert_eq!(after[2..8], before[2..8]);
    assert_ne!(after[0], before[0]);
    assert_ne!(after[1], before[1]);
    assert_eq!(relay(c), (address, principal, nonce + 2));
}
