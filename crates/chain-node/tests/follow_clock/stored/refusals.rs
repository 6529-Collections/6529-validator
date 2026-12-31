//! Refusals that spend a fee and nonce. Reopen the signed branch before
//! retrying, then read each refusal again from the finalized history.
use super::*;
use chain_block::roots::{block_root, results_root, TxResult};
use chain_state::StateProof;
use chain_tx::block::HEADER_VERSION;

const STORE_NUMBER: u8 = 15;

struct Attempt {
    height: u64,
    root: B32,
    request: Vec<u8>,
    receipt: TxResult,
    store: B32,
}

impl Attempt {
    fn reopen(c: &mut Chain, request: Vec<u8>, receipt: TxResult, store: B32) -> Self {
        assert_eq!(receipt.code, 0x2b24);
        assert!(receipt.fee_paid > 0 && receipt.ru_used > 0);
        let this = Self { height: c.height(), root: c.root(), request, receipt, store };
        c.cold();
        assert_eq!((c.height(), c.root()), (this.height, this.root));
        this.retained(c);
        this
    }

    fn retained(&self, c: &Chain) {
        c.history(c.next_slot(), |_, _, b| {
            let (before, _, _) = b.snapshot(self.height - 1).unwrap();
            let (after, header, fields) = b.snapshot(self.height).unwrap();
            assert_eq!(block_root(header), self.root);
            let [bytes] = b.txs(self.height).unwrap() else { panic!("expected one charged attempt") };
            assert_eq!(bytes, &self.request);
            let tx = envelope::admit(bytes, c.sched().rules_at(header.slot).unwrap()).unwrap();
            let row = self.receipt;
            assert_eq!(tx.tx_id, row.tx_id);
            assert_eq!(results_root(&[row]), header.results_root);
            // At the live tip only the transaction and its signed result
            // root are visible. Once finalized, read every result field
            // from the historical frame as well.
            if c.height() > self.height {
                let items = b.items();
                let frames = b.frames(&items).unwrap();
                let frame = frames.iter().find(|f| f.header == header).unwrap();
                let [item] = frame.items else { panic!("missing historical receipt") };
                assert_eq!(item.bytes, self.request);
                assert_eq!((item.code, item.detail), (row.code, row.detail));
                assert_eq!((item.fee_paid, item.ru_used), (row.fee_paid, row.ru_used));
            }
            let cheaper = TxResult { fee_paid: row.fee_paid - 1, ..row };
            assert_ne!(results_root(&[cheaper]), header.results_root);
            let key = keys::st_store(&self.store);
            let proof = StateProof {
                header_version: HEADER_VERSION,
                header_fields_hash: header.fields_hash(),
                fields: fields.clone(),
                proof: after.prove(&key).unwrap(),
            };
            let decoded = StateProof::decode(&proof.encode()).unwrap();
            decoded.verify(&self.root).unwrap();
            assert_eq!(decoded.proof.state_key, key);
            assert_eq!(decoded.proof.value, before.get(&key).unwrap());
            assert_eq!(decoded.proof.value.is_some(), tx.tx.op_type == actions::FOLLOW);
            println!(
                "STORED_RETAINED|{}|{:04X}|{}|{:04X}|{}|{}|{}|{}",
                self.height,
                tx.tx.op_type,
                tx.tx.op_version,
                row.code,
                row.fee_paid,
                row.ru_used,
                hex(&row.tx_id),
                hex(&self.root)
            );
        });
    }
}

// The release commits to the next day's store. A genuine committee
// signature cannot move the opening to today. Roll back the child and
// its carrier payment together, charging only the attempt.
fn early(route: &mut Route, mut signed: SignedCreate) -> Attempt {
    let request = route.direct();
    let c = &route.chain;
    let tx = envelope::admit(&request, c.next_rules()).unwrap();
    assert_eq!((tx.tx.op_type, tx.tx.op_version), (0x1103, 3));
    let digest = signed.digest(&tx, &c.root(), c.height() + 1, route.authority());
    signed.signature = route.sign_all(&digest);
    let inner = Abi::tagged("6529.Trial.StoreTransaction.v1").bytes32(&digest).hash();
    let store = object_id(&inner, 0, keys::family::STORE);
    let attachment = store_sidecar::creation(&signed);
    let before = balances(c);
    let child = [&[0x0b, 0x1b][..], &store].concat();
    let empty = |c: &Chain| {
        for key in [keys::st_store(&store), child.clone(), keys::id_to_number(STORE_NUMBER, &ZERO32, &store)] {
            assert!(c.state().get(&key).unwrap().is_none());
        }
        assert_eq!(numbers::next(c.state(), STORE_NUMBER, &ZERO32).unwrap(), 1);
    };
    empty(c);
    let c = &mut route.chain;
    let paid = c.submit_with_sidecar(request.clone(), attachment.clone());
    let charged = (before.0 - paid.fee_paid, before.1, before.2);
    assert_eq!(balances(c), charged);
    empty(c);
    let failed = Attempt::reopen(c, request, paid, store);
    assert_eq!(balances(c), charged);
    empty(c);
    c.reject_attachment(&failed.request, &attachment);
    assert_eq!(c.header(ID, tx.tx.header.key_id).nonce, tx.tx.header.nonce + 1);
    failed
}

fn unposted(route: &mut Route, id: B32, first: B32, mut body: Value) -> Attempt {
    let (_, other) = signed_leaf(route, route.chain.next_ms() / DAY, 10, first);
    let Struct(ref mut fields) = body else { panic!("FOLLOW body") };
    assert_ne!(fields[1], Bytes(other.clone()));
    fields[1] = Bytes(other);
    let c = &mut route.chain;
    let request = poster(c, POSTER, c.next_ms(), actions::FOLLOW, body);
    let tx = envelope::admit(&request, c.next_rules()).unwrap();
    assert_eq!((tx.tx.op_type, tx.tx.op_version), (0x0b19, 1));
    let payer =
        |c: &Chain| money::balance(c.state(), HolderKind::Principal, &POSTER, &c.next_rules().currency_asset).unwrap();
    let starting = payer(c);
    let key = keys::st_store(&id);
    let old = c.state().get(&key).unwrap().unwrap();
    let hot = c.preview(&request);
    let paid = c.submit(request.clone());
    assert_eq!(paid, hot);
    assert_eq!(starting, payer(c) + paid.fee_paid);
    assert_eq!(c.state().get(&key).unwrap().unwrap(), old);
    let failed = Attempt::reopen(c, request, paid, id);
    assert_eq!(c.state().get(&key).unwrap().unwrap(), old);
    assert_eq!(starting, payer(c) + paid.fee_paid);
    c.reject_plain(&failed.request);
    assert_eq!(c.header(POSTER, tx.tx.header.key_id).nonce, tx.tx.header.nonce + 1);
    failed
}

#[test]
fn paid_early_create_and_unposted_follow_leave_the_store_unchanged() {
    let day = schedule().entries()[19].activation_time_ms / DAY + 2;
    let (signed, first) = create(day);
    let mut route = Route::installed(true, signed.cid());
    assert_eq!(route.chain.next_ms() / DAY, day - 1);
    let early = early(&mut route, signed.clone());

    // Use the same committed body and committee on the intended day,
    // signed over the new carrier, height and parent.
    let start = route.chain.sched().slot_at_ms(day * DAY).unwrap();
    route.chain.advance(start);
    let (id, _) = creation(&mut route, signed);
    assert_ne!(id, early.store);
    assert_eq!(numbers::number_of(route.chain.state(), STORE_NUMBER, &ZERO32, &id).unwrap(), Some(1));
    let carrier = route.chain.height();
    let (previous, follow) = submit_anchor(&mut route, id, first);
    let unposted = unposted(&mut route, id, first, follow);

    // This clock opens a wake only immediately after its posting. The next
    // morning's leaf follows the previous posted wake, while its store
    // predecessor is still the original version. Reuse the same roster.
    let (hash, follow) = post(&mut route, id, carrier, 11, previous, first);
    assert_ne!(previous, hash);
    let c = &mut route.chain;
    let request = poster(c, POSTER, c.next_ms(), actions::FOLLOW, follow);
    let paid = c.submit(request.clone());
    assert_eq!(paid.code, 0);
    assert_ne!(paid.tx_id, unposted.receipt.tx_id);
    c.reject_plain(&request);
    let record = records::read(c.state(), &keys::st_store(&id)).unwrap();
    assert_eq!(record[4], Uint(2));
    assert_eq!(record[12], Value::b32(&hash));
    assert_eq!(record[13], Uint((day + 2).into()));
    c.finalize_follow(&id, paid);
    early.retained(c);
    unposted.retained(c);
}
