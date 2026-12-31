//! Sign a two-member custody statement and open a seal on an issued identity-bound unit.
use super::*;
use chain_tx::{
    envelope::domain_separator,
    hash::keccak256_parts,
    nft_rights::{CUSTODY, OPEN, SET},
};

const AUDIT_HASH: B32 = [12; 32];
const OPENING: B32 = [7; 32];
const SALT: B32 = [3; 32];
const VALID_UNTIL: u64 = T + DAY;
const APPROVE_UNTIL: u64 = T + 1000;

fn approval(x: &Run, id: B32, set: B32) -> Value {
    let item = chain_exec::handlers::market::unit_id(&id, 1, 1);
    let payload = Abi::tagged("6529.NftCustody.v1")
        .bytes32(&id)
        .uint(1)
        .uint(1)
        .uint(T.into())
        .uint(VALID_UNTIL.into())
        .bytes32(&AUDIT_HASH)
        .uint(1)
        .hash();
    let message =
        Abi::tagged("NftSetAct(bytes32 setId,uint8 act,bytes32 subject,bytes32 payloadHash,uint64 validUntilMs)")
            .bytes32(&set)
            .uint(1)
            .bytes32(&item)
            .bytes32(&payload)
            .uint(APPROVE_UNTIL.into())
            .hash();
    let digest = keccak256_parts(&[&[0x19, 1], &domain_separator(&x.p.network_id), &message]);
    // The second member signs the statement. The first signs the containing transaction.
    let signature = wallet(3).sign(&digest);
    S(vec![
        N(1),
        Value::Bytes(signature[..32].to_vec()),
        Value::Bytes(signature[32..64].to_vec()),
        N(signature[64].into()),
    ])
}

fn sealed_class(id: B32, set: B32) -> Value {
    let digest = Abi::tagged("6529.NftSeal.v1").bytes32(&id).uint(1).bytes32(&OPENING).bytes32(&SALT).hash();
    let S(mut fields) = builders::terms(id, false, false) else { unreachable!() };
    fields[10] = N(binding::IDENTITY.into());
    fields[26] = N(1);
    fields[27] = b(set);
    fields[28] = N(DAY.into());
    fields[29] = N(1);
    fields[31] = N(VALID_UNTIL.into());
    fields[33] = b(digest);
    S(fields)
}

#[test]
fn custody_requires_both_attestors_and_the_seal_requires_time_and_the_original_salt() {
    let mut x = Run::new();
    let members = |other| S(vec![N(2), L(vec![b(person(2)), b(person(other))]), Value::Bytes(vec![])]);
    let set_id = |tx| ids::object_id(&tx, 0, keys::family::ATTESTOR_SET);
    let failed = set_id(x.attempt(2, SET, members(11), codes::TARGET_INACTIVE));
    assert!(!records::exists(&x.s, &keys::attestor_set(&failed)).unwrap());
    let set = set_id(x.pay(2, SET, members(3)));
    let row = records::read(&x.s, &keys::attestor_set(&set)).unwrap();
    assert_eq!(
        row,
        vec![N(1), N(2), b(person(2)), N(T.into()), L(vec![b(person(2)), b(person(3))]), Value::Bytes(vec![])]
    );

    let id = create_work(&mut x, draft(mutability::FROZEN, &[]));
    x.request(1, person(1), (0x1411, 2), sealed_class(id, failed), codes::NOT_FOUND);
    assert!(!records::exists(&x.s, &keys::class_world(&id, 1)).unwrap());
    assert_eq!(work(&x, id).class_count, 0);
    x.request(1, person(1), (0x1411, 2), sealed_class(id, set), 0);
    creator(&mut x, 1, accept_work(id, 1), 0);
    creator(&mut x, 1, builders::mint(id, 1, addr(1), 1), 0);
    let initial = x.unit(id, 1);
    assert_eq!((initial.status, initial.holder), (Unit::HELD, addr(1)));
    let claim = |hash, signatures| {
        S(vec![
            b(id),
            N(1),
            N(1),
            N(T.into()),
            N(VALID_UNTIL.into()),
            b(hash),
            N(1),
            N(APPROVE_UNTIL.into()),
            L(signatures),
        ])
    };
    let co = approval(&x, id, set);
    x.attempt(2, CUSTODY, claim(AUDIT_HASH, vec![]), codes::SET_APPROVAL);
    x.attempt(2, CUSTODY, claim([13; 32], vec![co.clone()]), codes::SET_APPROVAL);
    let audit = keys::custody(&id, 1, 1);
    assert!(!records::exists(&x.s, &audit).unwrap());
    assert_eq!(x.unit(id, 1), initial);
    let valid = claim(AUDIT_HASH, vec![co]);
    x.pay(2, CUSTODY, valid.clone());
    let record = records::read(&x.s, &audit).unwrap();
    assert_eq!(record, vec![N(T.into()), N(VALID_UNTIL.into()), b(AUDIT_HASH), N(1), b(person(2))]);
    let audited = x.unit(id, 1);
    assert_ne!(audited.history_root, initial.history_root);
    x.attempt(2, CUSTODY, valid, codes::STALE_VERSION);
    assert_eq!(records::read(&x.s, &audit).unwrap(), record);
    assert_eq!(x.unit(id, 1), audited);

    let open = |salt| S(vec![b(id), N(1), b(OPENING), b(salt)]);
    let world = |x: &Run| records::read(&x.s, &keys::class_world(&id, 1)).unwrap();
    let sealed = world(&x);
    assert_eq!(sealed[..6], [N(1), b(set), N(DAY.into()), N(1), z(), N(VALID_UNTIL.into())]);
    assert_eq!(sealed[8..], [N(0), z()]);
    x.now = VALID_UNTIL - 1;
    x.attempt(4, OPEN, open(SALT), codes::SEAL_NOT_DUE);
    x.now = VALID_UNTIL;
    x.attempt(4, OPEN, open(ZERO32), codes::SEAL_MISMATCH);
    assert_eq!(world(&x), sealed);
    let before = work(&x, id).provenance_root;
    x.pay(4, OPEN, open(SALT));
    let opened = world(&x);
    assert_eq!(opened[..8], sealed[..8]);
    assert_eq!(opened[8..], [N(VALID_UNTIL.into()), b(OPENING)]);
    assert_ne!(work(&x, id).provenance_root, before);
    x.attempt(4, OPEN, open(SALT), codes::SEAL_STATE);
    assert_eq!(world(&x), opened);
    assert_eq!(x.unit(id, 1), audited);
}
