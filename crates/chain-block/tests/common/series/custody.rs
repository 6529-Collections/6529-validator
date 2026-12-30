//! Two people confirm custody of an issued unit. Their approval names that
//! unit alone. Each class has its own opening date and seal.
use super::*;
use chain_exec::handlers::nft;
use chain_state::{records, state::StateView};
use chain_tx::{
    codes,
    envelope::domain_separator,
    hash::keccak256_parts,
    nft_rights::{CUSTODY, OPEN, SET},
    ops::code,
};

pub(crate) const CASE: Case = Case {
    name: "CUSTODY",
    calendar,
    anchor: accounts,
    votes: None,
    volatile: &[1, 3, 7, 10, 13, 16, 20, 22],
    durable: &[4, 12, 15, 17, 19, 23],
    blocks: 253,
    requests: run,
};

const OPENING: B32 = [7; 32];
const SALT: B32 = [3; 32];

fn submit(life: &mut Story<'_>, i: u8, kind: (u16, u16), body: Value, result: u16) -> B32 {
    let order = transaction(&life.chain, life.next(), i, person(i), kind, body, result);
    life.submit_signed(order, person(i), (0, 0))
}

fn create(life: &mut Story<'_>, op: Op) -> B32 {
    submit(life, 1, (op.code(), op.version()), op.to_value(), 0)
}

fn attestors(life: &mut Story<'_>) -> (B32, B32) {
    let members = |i| L(vec![b(person(2)), b(person(i))]);
    let body = |i| S(vec![N(2), members(i), Value::Bytes(vec![])]);
    let registered = |id| object_id(&id, 0, keys::family::ATTESTOR_SET);
    let failed = registered(submit(life, 2, (SET, 1), body(11), codes::TARGET_INACTIVE));
    assert!(!records::exists(&life.chain.state, &keys::attestor_set(&failed)).unwrap());
    let at = life.time();
    let set = registered(submit(life, 2, (SET, 1), body(3), 0));
    let row = records::read(&life.chain.state, &keys::attestor_set(&set)).unwrap();
    assert_eq!(row, [N(1), N(2), b(person(2)), N(at.into()), members(3), Value::Bytes(vec![])]);
    (set, failed)
}

fn seal(id: B32, class: u8) -> B32 {
    Abi::tagged("6529.NftSeal.v1").bytes32(&id).uint(class.into()).bytes32(&OPENING).bytes32(&SALT).hash()
}

fn declaration(id: B32, class: u8, set: B32, due: u64) -> Value {
    let S(mut fields) = terms(id, false, false) else { unreachable!() };
    fields[10] = N(binding::IDENTITY.into());
    fields[26] = N(1);
    fields[27] = b(set);
    fields[28] = N(DAY.into());
    fields[29] = N(1);
    fields[31] = N(due.into());
    fields[33] = b(seal(id, class));
    S(fields)
}

fn read_work(life: &Story<'_>, id: B32) -> Work {
    typed::get(&life.chain.state, &keys::work(&id)).unwrap()
}

fn world(life: &Story<'_>, id: B32, class: u8) -> Vec<Value> {
    records::read(&life.chain.state, &keys::class_world(&id, class)).unwrap()
}

fn draft(life: &mut Story<'_>) -> B32 {
    let mut body = work(addr(1));
    let Op::WorkCreate(data) = &mut body else { unreachable!() };
    data.no_export = 1;
    data.mutability = mutability::FROZEN;
    object_id(&create(life, body), 0, chain_tx::ids::kind::WORK)
}

fn issue(life: &mut Story<'_>, id: B32, set: B32, failed: B32, due: [u64; 2]) {
    let add = (code::CLASS_ADD, 2);
    submit(life, 1, add, declaration(id, 1, failed, due[0]), codes::NOT_FOUND);
    assert_eq!(read_work(life, id).class_count, 0);
    assert!(!records::exists(&life.chain.state, &keys::class_world(&id, 1)).unwrap());
    for (class, at) in [(1, due[0]), (2, due[1])] {
        submit(life, 1, add, declaration(id, class, set, at), 0);
        assert_eq!(
            world(life, id, class),
            [N(1), b(set), N(DAY.into()), N(1), z(), N(at.into()), z(), b(seal(id, class)), N(0), z()]
        );
    }
    create(
        life,
        Op::CreatorAccept(CreatorAccept {
            work_id: id,
            manifest_hash: MANIFEST,
            class_count: 2,
            floor: floor::ALWAYS_RECORDED,
            accept: accept::ACCEPT,
        }),
    );
    for c in [1, 2] {
        create(life, mint(id, c, addr(1), 1));
        let unit = life.unit(id, c, 1);
        assert_eq!((unit.status, unit.holder), (Unit::HELD, addr(1)));
    }
}

#[derive(Clone, Copy)]
struct Audit {
    id: B32,
    class: u8,
    at: u64,
    until: u64,
    hash: B32,
    count: u64,
    expiry: u64,
}

impl Audit {
    fn approval(self, set: B32, index: u8) -> Value {
        let unit = market::unit_id(&self.id, self.class, 1);
        let payload = Abi::tagged("6529.NftCustody.v1")
            .bytes32(&self.id)
            .uint(self.class.into())
            .uint(1)
            .uint(self.at.into())
            .uint(self.until.into())
            .bytes32(&self.hash)
            .uint(self.count.into())
            .hash();
        let message =
            Abi::tagged("NftSetAct(bytes32 setId,uint8 act,bytes32 subject,bytes32 payloadHash,uint64 validUntilMs)")
                .bytes32(&set)
                .uint(1)
                .bytes32(&unit)
                .bytes32(&payload)
                .uint(self.expiry.into())
                .hash();
        let digest = keccak256_parts(&[&[0x19, 1], &domain_separator(&actions::NET), &message]);
        let sig = wallet(2 + index).sign(&digest);
        S(vec![
            N(index.into()),
            Value::Bytes(sig[..32].to_vec()),
            Value::Bytes(sig[32..64].to_vec()),
            N(sig[64].into()),
        ])
    }

    fn record(self, life: &mut Story<'_>, signer: u8, approvals: Vec<Value>, expected: u16) {
        let id = self.id;
        let key = keys::custody(&id, self.class, 1);
        let body = S(vec![
            b(id),
            N(self.class.into()),
            N(1),
            N(self.at.into()),
            N(self.until.into()),
            b(self.hash),
            N(self.count.into()),
            N(self.expiry.into()),
            L(approvals),
        ]);
        let at = life.time();
        let mut unit = life.unit(id, self.class, 1);
        let before = read_work(life, id);
        let row = life.chain.state.get(&key).unwrap();
        let tx = submit(life, signer, (CUSTODY, 1), body, expected);
        if expected == 0 {
            let values = records::read(&life.chain.state, &key).unwrap();
            assert_eq!(
                values,
                [N(self.at.into()), N(self.until.into()), b(self.hash), N(self.count.into()), b(person(signer))]
            );
            unit.history_root = nft::event_root(
                &unit.history_root,
                54,
                at,
                &tx,
                &person(signer),
                &self.hash,
                nft::class_quantity(self.class, 0),
                self.until.into(),
            );
        } else {
            assert_eq!(life.chain.state.get(&key).unwrap(), row);
        }
        assert_eq!(life.unit(id, self.class, 1), unit);
        assert_eq!(read_work(life, id), before);
    }
}

fn audits(life: &mut Story<'_>, id: B32, set: B32) {
    let at = life.time();
    let first = Audit { id, class: 1, at, until: at + DAY, hash: [12; 32], count: 1, expiry: at + DAY };
    let other = Audit { class: 2, ..first };
    let co = first.approval(set, 1);
    let denied = codes::SET_APPROVAL;
    first.record(life, 2, vec![], denied);
    Audit { hash: [13; 32], ..first }.record(life, 2, vec![co.clone()], denied);
    other.record(life, 2, vec![co.clone()], denied);
    let expired = Audit { expiry: life.time(), ..first };
    expired.record(life, 2, vec![expired.approval(set, 1)], codes::EXPIRED_AT_EXECUTION);
    assert!(!records::exists(&life.chain.state, &keys::custody(&id, 1, 1)).unwrap());
    first.record(life, 2, vec![co.clone()], 0);
    first.record(life, 2, vec![co], codes::STALE_VERSION);

    // Either member can submit the next audit. A third party needs both signatures.
    let next = Audit { count: 2, hash: [14; 32], at: life.time(), ..first };
    let overlong = Audit { until: next.at + DAY + 1, ..next };
    overlong.record(life, 3, vec![overlong.approval(set, 0)], codes::CUSTODY_TERM);
    next.record(life, 3, vec![next.approval(set, 0)], 0);
    other.record(life, 5, vec![other.approval(set, 0)], denied);
    other.record(life, 5, vec![other.approval(set, 0), other.approval(set, 1)], 0);
}

fn open(life: &mut Story<'_>, id: B32, class: u8, opening: B32, salt: B32, expected: u16) {
    let mut record = world(life, id, class);
    let mut work = read_work(life, id);
    let units = |life: &Story<'_>| [1, 2].map(|c| life.unit(id, c, 1));
    let before = units(life);
    let at = life.time();
    let body = S(vec![b(id), N(class.into()), b(opening), b(salt)]);
    let tx = submit(life, 4, (OPEN, 1), body, expected);
    if expected == 0 {
        record[8] = N(at.into());
        record[9] = b(opening);
        work.provenance_root =
            nft::event_root(&work.provenance_root, 55, at, &tx, &person(4), &opening, nft::class_quantity(class, 0), 0);
    }
    assert_eq!(world(life, id, class), record);
    assert_eq!(read_work(life, id), work);
    assert_eq!(units(life), before);
}

fn run(life: &mut Story<'_>, cut: u64) {
    life.before(cut - 1);
    let id = draft(life);
    let (set, failed) = attestors(life);
    let due = [cut + 19, cut + 20].map(|s| life.chain.sched.slot_start_ms(s).unwrap());
    issue(life, id, set, failed, due);
    assert_eq!(life.next(), cut + 8);
    let seals = |life: &Story<'_>| [1, 2].map(|class| world(life, id, class));
    let sealed = seals(life);
    audits(life, id, set);
    assert_eq!(seals(life), sealed);
    let records =
        |life: &Story<'_>| [1, 2].map(|class| records::read(&life.chain.state, &keys::custody(&id, class, 1)).unwrap());
    let before = records(life);
    assert_eq!(life.next(), cut + 18);
    open(life, id, 1, OPENING, SALT, codes::SEAL_NOT_DUE);
    assert_eq!(life.time(), due[0]);
    open(life, id, 1, OPENING, SALT, 0);
    assert_eq!(world(life, id, 2), sealed[1]);
    let first = world(life, id, 1);
    assert_eq!(life.time(), due[1]);
    open(life, id, 2, OPENING, ZERO32, codes::SEAL_MISMATCH);
    open(life, id, 2, [9; 32], SALT, codes::SEAL_MISMATCH);
    open(life, id, 2, OPENING, SALT, 0);
    open(life, id, 2, OPENING, SALT, codes::SEAL_STATE);
    assert_eq!(world(life, id, 1), first);
    assert_eq!(records(life), before);
}
