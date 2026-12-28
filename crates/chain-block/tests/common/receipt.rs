//! Replay one signed request on a compact witness and on the block's full input.
use super::*;
use chain_block::frame::{judge::NextSlot, slot_step, Invalid};
use chain_state::{
    state::{Diff, Recorder, StateView},
    Overlay, State,
};
use chain_tx::codes;

// Record the keys the operation reads. Independently replay it with only
// these keys and proof of all writes, and recompute both state roots.
pub(super) fn replay<T: Eq + std::fmt::Debug>(
    prefix: &State,
    execute: impl Fn(&dyn StateView) -> (Diff, T),
) -> (Diff, T, usize, usize) {
    let record = Recorder::new(prefix);
    let full = execute(&record);
    let mut keys = record.keys();
    keys.extend(full.0.keys().cloned());
    let (app, registration) = prefix.roots();
    let proof = prefix.witness(&keys).encode_witness();
    let mut witness = State::decode_witness(&proof, &app, &registration).unwrap();
    let replay = execute(&witness);
    assert_eq!(full, replay);
    let mut next = prefix.fork();
    next.apply(&full.0).unwrap();
    witness.apply(&replay.0).unwrap();
    assert_eq!(next.roots(), witness.roots());

    (full.0, full.1, keys.len(), proof.len())
}

// These blocks have one signed transaction and no other user sections.
// Check the same item on the full prefix and on the keys it reads.
pub(super) fn check_item(label: &str, c: &Chain, slot: u64, order: &Order, version: u16) -> u128 {
    check_retry(label, c, slot, order, version, codes::Reject::header(codes::NONCE, 7))
}

// A successful operation can release a signer, occupy an index or set a
// hold. Those checks then have precedence over the consumed nonce.
pub(super) fn check_retry(
    label: &str,
    c: &Chain,
    slot: u64,
    order: &Order,
    version: u16,
    repeated: codes::Reject,
) -> u128 {
    let (parent, inputs) = (c.parent(), c.inputs());
    let step = slot_step(&parent, slot, &inputs).unwrap();
    let check = NextSlot::new(&parent, &step, &inputs).unwrap().unwrap();
    let mut prefix = c.state.fork();
    prefix.apply(check.state(&parent).unwrap().diff()).unwrap();
    let (diff, work, keys, size) = item(c, &check, &prefix, order, repeated, 0);

    let proposed = c.draft(slot, Body { txs: vec![order.bytes.clone()], ..Body::default() });
    let applied = verdict(c.run_draft(&proposed));
    let [receipt] = &applied.results[..] else { panic!("missing receipt") };
    assert_eq!(
        (receipt.tx_id, receipt.code, receipt.ru_used),
        (order.id, order.expected, work),
        "code {:04X} at slot {slot} returned {:04X}",
        order.code,
        receipt.code
    );
    // The charge survives a refusal. No write to a work, its terms, an
    // outbound entry or its jobs can survive with it.
    for (k, value) in &diff {
        if matches!(k.first(), Some(0x17 | 0x1b))
            || matches!(k.as_slice(), [0xe1, 0xbc, ..] | [0x0b, 2, ..] | [0x0f, 1 | 3 | 5 | 8 | 9, ..])
        {
            assert_eq!(receipt.code, codes::OK);
            if matches!(order.code, 0x140e | 0x1421) && matches!(k.as_slice(), [0x17, 0x29..=0x2b, ..]) {
                // The transaction reserves a fill. End-of-block clearing consumes it.
                assert!(value.is_some() && !applied.fills.is_empty());
                assert_eq!(applied.prepared.diff().get(k), Some(&None));
            } else {
                assert_eq!(applied.prepared.diff().get(k), Some(value));
            }
        }
    }
    println!("{label}_ITEM|{slot}|{:04X}|{}|{:04X}|{}|{}", order.code, version, receipt.code, keys, size);
    receipt.fee_paid
}

fn item(
    c: &Chain,
    check: &NextSlot,
    prefix: &State,
    order: &Order,
    repeated: codes::Reject,
    prior: u64,
) -> (Diff, u64, usize, usize) {
    let (parent, inputs) = (c.parent(), c.inputs());
    let execute = |view: &dyn StateView| {
        let mut writes = Overlay::new(view);
        let mut ru = prior;
        check.tx(&mut writes, &parent, &inputs, &order.bytes, false, &mut ru).unwrap().unwrap();
        let after = writes.diff().clone();
        let mut again = ru;
        let reject = check.tx(&mut writes, &parent, &inputs, &order.bytes, false, &mut again).unwrap().unwrap_err();
        assert_eq!(reject, repeated);
        assert_eq!(again, ru);
        assert_eq!(writes.diff(), &after);
        (writes.into_diff(), ru.checked_sub(prior).unwrap())
    };
    replay(prefix, execute)
}

// A bid at the closing slot can fail in the very block that closes
// the auction. The settlement sees its predecessor's debit and nonce.
pub(in super::super) fn ordered(c: &Chain, slot: u64, orders: &[Order]) -> Vec<u64> {
    if orders.is_empty() {
        return vec![];
    }
    let (parent, inputs) = (c.parent(), c.inputs());
    let step = slot_step(&parent, slot, &inputs).unwrap();
    let check = NextSlot::new(&parent, &step, &inputs).unwrap().unwrap();
    let mut prefix = c.state.fork();
    prefix.apply(check.state(&parent).unwrap().diff()).unwrap();
    let mut prior = 0u64;
    let repeated = codes::Reject::header(codes::NONCE, 7);
    let mut charges = Vec::new();
    for order in orders {
        let (diff, work, keys, size) = item(c, &check, &prefix, order, repeated, prior);
        let tx = SignedTx::decode_admitted(&order.bytes, c.sched.rules_at(slot).unwrap()).unwrap();
        assert_eq!(tx.tx_id().unwrap(), order.id);
        assert_eq!(tx.encode().unwrap(), order.bytes);
        println!("ORDER_ITEM|{slot}|{:04X}|{}|{:04X}|{keys}|{size}", order.code, tx.op_version, order.expected);
        prefix.apply(&diff).unwrap();
        charges.push(work);
        prior = prior.checked_add(work).unwrap();
    }
    charges
}

impl Story<'_> {
    pub(super) fn reject_signed(&self, order: Order, why: u16) {
        let c = &self.chain;
        let slot = self.next();
        let (parent, inputs) = (c.parent(), c.inputs());
        let step = slot_step(&parent, slot, &inputs).unwrap();
        let check = NextSlot::new(&parent, &step, &inputs).unwrap().unwrap();
        let mut prefix = c.state.fork();
        prefix.apply(check.state(&parent).unwrap().diff()).unwrap();
        let (diff, reason, keys, size) = replay(&prefix, |view| {
            let mut writes = Overlay::new(view);
            let mut ru = 0;
            let refusal = check.tx(&mut writes, &parent, &inputs, &order.bytes, false, &mut ru).unwrap().unwrap_err();
            assert_eq!(ru, 0);
            (writes.into_diff(), refusal)
        });
        assert!(diff.is_empty());
        let roots = c.state.roots();
        // A refusal can precede body admission. Read the operation and
        // version from the original envelope before submitting the block.
        let mut reader = chain_tx::schema::Reader::new(&order.bytes);
        assert_eq!((reader.u16().unwrap(), reader.u16().unwrap()), (0x4001, 1));
        let rules = c.sched.rules_at(slot).unwrap();
        assert_eq!(reader.b32().unwrap(), rules.network_id);
        let _ = TxHeader::decode(&mut reader).unwrap();
        assert_eq!(reader.u16().unwrap(), order.code);
        let version = reader.u16().unwrap();
        let draft = c.draft(slot, Body { txs: vec![order.bytes], ..Body::default() });
        let Invalid::Tx { reject, .. } = invalid_of(c.run_draft(&draft)) else {
            panic!("expected refusal before charge")
        };
        assert_eq!(reject, reason);
        assert_eq!(reject.code, why);
        assert_eq!(roots, c.state.roots());
        println!(
            "{}_DENIED|{slot}|{:04X}|{version}|{why:04X}|{keys}|{size}|{}|{}",
            self.label,
            order.code,
            chain_tx::hash::hex(&order.id),
            rules.version,
        );
    }

    pub(super) fn submit_signed(&mut self, order: Order, principal: B32, (debit, credit): (u128, u128)) -> B32 {
        let c = &self.chain;
        let slot = self.next();
        let i = order.signer;
        let rules = c.sched.rules_at(slot).unwrap();
        let signed = SignedTx::decode_admitted(&order.bytes, rules).unwrap();
        let op = (signed.op_type, signed.op_version);
        let (kind, owner) = if principal == ZERO32 {
            (HolderKind::Address, addr(i))
        } else {
            assert_eq!(principal, person(i));
            (HolderKind::Principal, principal)
        };
        assert_eq!(signed.header.principal, principal);
        assert_eq!(signed.tx_id().unwrap(), order.id);
        assert_eq!(signed.encode().unwrap(), order.bytes);
        if chain_tx::beyond::VERSIONS.contains(&op) || chain_tx::beyond::DIRECT.contains(&op.0) {
            let cut = c.sched.entries().last().unwrap().activation_slot;
            let prior = c.sched.rules_at(cut - 1).unwrap();
            assert!(!prior.accepts_op(op.0, op.1));
            assert!(SignedTx::decode_admitted(&order.bytes, prior).is_err());
        }
        let id = order.id;
        let charge = check_item(self.label, c, slot, &order, signed.op_version);
        let asset = self.cur();
        let cash = |c: &Chain| money::balance(&c.state, kind, &owner, &asset).unwrap();
        let before = cash(c);
        let repeated = order.bytes.clone();
        self.block(slot, Some(order));
        let c = &self.chain;
        assert_eq!(cash(c) + charge + debit, before + credit);
        assert_eq!(nonce::expected(&c.state, &principal, &wallet(i).key_id(), 0).unwrap(), signed.header.nonce + 1);
        // The same signed item is still within its time window next slot.
        let roots = c.state.roots();
        let again = c.draft(slot + 1, Body { txs: vec![repeated], ..Body::default() });
        let Invalid::Tx { reject, .. } = invalid_of(c.run_draft(&again)) else {
            panic!("expected a transaction refusal")
        };
        assert_eq!(reject.code, codes::NONCE);
        assert_eq!(roots, c.state.roots());
        id
    }
}
