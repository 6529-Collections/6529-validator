//! Follow an existing store after a new committee has taken office.
//! The paid creation and its two appointments remain on the same branch.
use super::*;
use chain_block::store_sidecar;
use chain_exec::handlers::standing::follow::{retained::branch::trial::Wake, Checkpoint};
use chain_state::records;
use chain_tx::{
    champion_anchor,
    champion_keys::{switch_opens, term_start},
    hash::{hex, list_root},
    schema::Value::{self, Bytes, Struct, Uint},
};

#[path = "turn/refusal.rs"]
mod refusal;

fn prepare(c: &mut Chain, old: &First, changed: bool) -> (First, impl Fn() -> draft::Evidence) {
    let opening = switch_opens(old.release_ms, 0).unwrap();
    let start = term_start(old.release_ms, 1).unwrap();
    assert_eq!((opening, start), (old.release_ms + 27 * DAY, old.release_ms + 30 * DAY));
    let trigger = c.sched().slot_at_ms(opening).unwrap();
    let epoch = c.sched().epoch(trigger).unwrap();
    // Include both adjacent signed blocks across switch opening. Ordinary
    // finality must cover them before the timeline can prove the new draw.
    c.advance(trigger - 96);
    c.advance(c.sched().epoch_first_slot(epoch + 6).unwrap() - 1);
    let (draw, floor) = c.timeline(|t, store| {
        let draw = t.committee_draw(store, &ID, 1, 0).unwrap();
        // Validator 55 remains active in the roster. A change here is a
        // different draw from authenticated weights, not a missing voter.
        let count = store.len(draw.draw_day, &draw.draw_root).unwrap().unwrap();
        assert_eq!(count, 6);
        let mut weights = std::collections::BTreeMap::new();
        for i in 0..count {
            let row = store.entry(draw.draw_day, &draw.draw_root, i).unwrap();
            assert!(row.active && !row.first);
            assert_eq!(weights.insert(owner(&row.pubkey), row.weight), None);
        }
        println!("RESHARE_WEIGHTS|{}|{:?}", draw.draw_day, weights);
        // With one unit left below the 1,999 bps cap (8.1 step 3),
        // T = 10,000 / (10,000 - 5 * 1,999) = 2,000. Each capped
        // account counts floor(2,000 * 1,999 / 10,000) = 399.
        let peers = if changed { 399 } else { 10_000 };
        for i in VALIDATORS {
            assert_eq!(weights[&i], if changed && i == 55 { 1 } else { peers });
        }
        (draw, draft::first_attempt(t, &ID, 1).0)
    });
    assert_eq!((draw.trigger_slot, draw.term), (trigger, 1));
    assert_eq!((draw.release_slot, draw.release_ms), (old.release_slot, old.release_ms));
    assert_eq!(draw.first_attempt_slot, c.sched().epoch_first_slot(epoch + 5).unwrap());
    assert_eq!(draw.seat_keys.len(), 32);
    assert_ne!(draw.table, old.table);
    assert_ne!(draw.seat_keys, old.seat_keys);
    println!(
        "RESHARE_DRAW|{}|{}|{}|{}|{}",
        c.height(),
        trigger,
        old.holders.len(),
        draw.holders.len(),
        hex(&draw.table)
    );
    let transport = ceremony::Transport::new(&draw, floor);
    let (first_id, first_digest) = c.list(&draw, 1, transport.first);
    assert_eq!(c.timeline(|t, _| draft::first_attempt(t, &ID, 1).1), None);
    c.advance(c.sched().epoch_first_slot(epoch + 9).unwrap() - 1);
    assert_eq!(c.timeline(|t, _| draft::first_attempt(t, &ID, 1).1), Some(c.next_slot()));
    let (second_id, second_digest) = c.list(&draw, 2, transport.second);
    assert_eq!(c.timeline(|t, _| draft::first_attempt(t, &ID, 1).2), None);
    c.advance(c.sched().epoch_first_slot(epoch + 12).unwrap() - 1);
    assert_eq!(c.timeline(|t, _| draft::first_attempt(t, &ID, 1).2), Some(c.next_slot()));

    // The grant is prepared within the switch window. It cannot serve
    // before the term starts, and the appointment cannot precede that slot.
    let o = transport.outcome;
    let (grant_id, installed_ms) = c.grant_at(o, start);
    assert!((opening..start).contains(&installed_ms));
    let evidence = move || draft::Evidence {
        first_id,
        first_digest,
        second_id,
        second_digest,
        group_key: o.group_key,
        transcript: o.transcript,
        floor: o.floor,
        round1s: o.round1s,
        grant_id,
        installed_ms,
    };
    let begins = c.sched().slot_at_ms(start).unwrap();
    c.advance(c.slot() + 32);
    c.advance(begins - 1);
    assert_eq!(c.next_ms(), start);
    (draw, evidence)
}

fn appointment(c: &Chain, old: &First, draw: &First, evidence: draft::Evidence) -> SignedTx {
    let header = c.header(POSTER, wallet(POSTER[0]).key_id());
    let p = draft::Position { parent: c.state(), height: c.height() + 1, rules: c.next_rules(), header: &header };
    let body = draft::successor(p, old, draw, evidence, aggregate);
    SignedTx { network_id: NET, header, op_type: 0x1112, op_version: 3, body, signatures: vec![] }
}

fn successor(c: &mut Chain, old: &First, draw: &First, evidence: draft::Evidence) {
    let (grant_id, transcript) = (evidence.grant_id, evidence.transcript);
    let w = wallet(POSTER[0]);
    let mut tx = appointment(c, old, draw, evidence);
    let start = c.next_ms();
    assert_eq!(tx.header.not_before, start);
    check_both_roles(c, &tx, old, &w);
    tx.signatures.push(w.entry(&tx.tx_id().unwrap()));
    let bytes = tx.encode().unwrap();
    let before = balances(c);
    let preview = c.preview(&bytes);
    c.paid(bytes);
    assert_eq!(balances(c), (before.0 - preview.fee_paid, before.1, before.2));
    let original = draft::installed(c.state(), &ID);
    let next = draft::current(c.state(), &ID, start);
    assert_eq!(next.grant_id, grant_id);
    assert_ne!(next.key_id, original.key_id);
    assert_ne!(next.grant_id, original.grant_id);
    let approved = next.approval;
    assert_eq!(approved.height, c.height());
    assert_eq!(approved.transaction, 0);
    assert_eq!((approved.revision.term, approved.revision.revision), (1, 2));
    assert_eq!(approved.revision.transcript, transcript);
    assert_ne!(approved.revision.transcript, original.approval.revision.transcript);
    assert_ne!(approved.source, original.approval.source);
    println!(
        "RESHARE_PAID|{}|{}|{}|{}|{}",
        c.slot(),
        approved.height,
        hex(&approved.source),
        preview.fee_paid,
        preview.ru_used
    );
}

// A valid incoming endorsement cannot also speak for the previous
// committee, even when the same six validators happened to win seats.
fn check_both_roles(c: &Chain, tx: &SignedTx, previous: &First, wallet: &Wallet) {
    let mut reused = tx.clone();
    let Struct(fields) = &mut reused.body else { panic!("appointment body") };
    let Bytes(wire) = &mut fields[7] else { panic!("appointment endorsements") };
    let outgoing = wire.len() - 96;
    let incoming = outgoing - draft::bits(previous).len() - 96;
    assert_ne!(wire[incoming..incoming + 96], wire[outgoing..]);
    wire.copy_within(incoming..incoming + 96, outgoing);
    reused.signatures.push(wallet.entry(&reused.tx_id().unwrap()));
    let bytes = reused.encode().unwrap();
    chain_tx::envelope::admit(&bytes, c.next_rules()).unwrap();
    let old = balances(c);
    c.reject_plain(&bytes);
    assert_eq!(balances(c), old);
}

struct Creation {
    appointment: Authorizer,
    carrier: u64,
    store: B32,
    leaf: B32,
    day: u64,
}

fn post(c: &mut Chain, draw: &First, created: &Creation) -> (B32, Value) {
    const MINUTE: u64 = 60_000;
    let time = (c.next_ms() / DAY + 1) * DAY;
    let slot = c.sched().slot_at_ms(time).unwrap();
    c.advance(slot);
    let key = draft::current(c.state(), &ID, time).approval;
    let original = created.appointment;
    assert!(original.height < created.carrier && created.carrier < key.height && key.height < c.height());
    let start = Checkpoint {
        network: NET,
        rule_version: c.next_rules().version,
        height: c.height(),
        root: c.root(),
        time_ms: c.sched().slot_start_ms(c.slot()).unwrap(),
        slot_ms: c.next_rules().slot_ms,
    };
    assert_eq!(start.time_ms, time);
    assert_eq!(time / DAY, created.day + 31);
    let (hash, mut bytes) = stored::leaf(time / DAY, 9, created.leaf);
    let digest = Abi::tagged("6529.AI.SignedLeaf.v1").bytes32(&NET).bytes32(&ID).bytes32(&hash).hash();
    bytes.extend(96u32.to_be_bytes());
    bytes.extend(aggregate(draw, &digest));
    let minute = u32::try_from(time / MINUTE).unwrap();
    let mut path = minute.to_be_bytes().to_vec();
    path.extend(wallet(POSTER[0]).key_id());
    path.extend(0u64.to_be_bytes());
    let follow = Struct(vec![Value::b32(&created.store), Bytes(bytes.clone()), Bytes(path.clone())]);
    let body =
        [&created.store[..], &(bytes.len() as u32).to_be_bytes(), &bytes, &(path.len() as u32).to_be_bytes(), &path]
            .concat();
    let mut wake = Wake { body: &body, start_signature: [0; 96] };
    assert_ne!(wake.digest(start, original), wake.digest(start, key));
    wake.start_signature = aggregate(draw, &wake.digest(start, key));
    let root = list_root("6529.AI.ChampionRoot.v1", &[hash]);
    let post = Struct(vec![
        Uint(3),
        Uint(minute.into()),
        Uint(2),
        Uint(65535),
        Value::b32(&root),
        Uint(1),
        Uint(0),
        Uint(0),
        Bytes(wake.cid(start, key)),
    ]);
    let signed = stored::poster(c, ZERO32, time + MINUTE, champion_anchor::CODE, post);
    let payer = |c: &Chain| {
        money::balance(c.state(), HolderKind::Address, &wallet(POSTER[0]).key_id(), &c.next_rules().currency_asset)
            .unwrap()
    };
    let before = payer(c);
    c.skip(1);
    let attachment =
        |renewal| store_sidecar::posting_after(original.height, created.carrier, renewal, start.height, &wake);
    c.reject_attachment(&signed, &attachment(original.height));
    c.reject_attachment(&signed, &attachment(start.height));
    let paid = c.submit_with_sidecar(signed, attachment(key.height));
    assert_eq!(paid.code, 0, "POST detail {:08x}", paid.detail);
    assert_eq!(before, payer(c) + paid.fee_paid);
    assert_eq!((c.slot(), c.height()), (slot + 2, start.height + 1));
    println!(
        "RESHARE_WAKE|{}|{}|{}|{}|{}|{}|{}|{}",
        original.height,
        created.carrier,
        key.height,
        start.height,
        c.height(),
        hex(&hash),
        paid.fee_paid,
        paid.ru_used
    );
    (hash, follow)
}

#[test]
fn follow_across_appointment() {
    follow(false);
}

#[test]
fn follow_with_new_signers() {
    follow(true);
}

// Keep the leaf, minute, path and wallet binding. Substitute an actual
// signature by the original committee on that same leaf. The leaf alone
// has no term field, so only different holders change the signature.
fn first_signers(c: &Chain, prior: &First, hash: B32, mut proof: Value, changed: bool) {
    let Struct(fields) = &mut proof else { panic!("FOLLOW body") };
    let Bytes(leaf) = &mut fields[1] else { panic!("signed leaf") };
    let digest = Abi::tagged("6529.AI.SignedLeaf.v1").bytes32(&NET).bytes32(&ID).bytes32(&hash).hash();
    let old = aggregate(prior, &digest);
    let sig = leaf.last_chunk_mut::<96>().unwrap();
    assert_eq!(*sig != old, changed);
    if changed {
        *sig = old;
        let bytes = stored::poster(c, POSTER, c.next_ms(), actions::FOLLOW, proof);
        let denied = c.preview(&bytes);
        assert_eq!(denied.code, 0x2b26);
        println!(
            "RESHARE_OLD_SIGNATURE|{:04X}|{}|{}|{}",
            denied.code,
            hex(&denied.tx_id),
            denied.fee_paid,
            denied.ru_used
        );
    }
}

fn follow(changed: bool) {
    let day = schedule().entries()[19].activation_time_ms / DAY + 1;
    let (signed, leaf) = stored::create(day);
    let mut route = Route::installed(true, signed.cid());
    let appointment = route.authority();
    let (store, _) = stored::creation(&mut route, signed);
    let c = &mut route.chain;
    let created = Creation { appointment, carrier: c.height(), store, leaf, day };
    let old = records::read(c.state(), &keys::st_store(&store)).unwrap();
    c.plan_renewal(changed);
    let (draw, evidence) = prepare(c, &route.draw, changed);
    successor(c, &route.draw, &draw, evidence());
    let voters = |d: &First| d.holders.iter().map(|h| owner(&h.pubkey)).collect::<std::collections::BTreeSet<_>>();
    assert_eq!(voters(&route.draw), VALIDATORS.collect());
    let expected = VALIDATORS.filter(|i| !changed || *i != 55).collect();
    println!("RESHARE_HOLDERS|{}|{:?}|{:?}", changed, voters(&route.draw), voters(&draw));
    assert_eq!(voters(&draw), expected);
    let (hash, proof) = post(c, &draw, &created);
    assert_eq!(records::read(c.state(), &keys::st_store(&store)).unwrap(), old);
    first_signers(c, &route.draw, hash, proof.clone(), changed);
    let body = stored::poster(c, POSTER, c.next_ms(), actions::FOLLOW, proof);
    let hot = c.preview(&body);
    assert_eq!(hot.code, 0, "FOLLOW detail {:08x}", hot.detail);
    let before = (c.root(), c.height(), c.state().roots());
    c.cold();
    assert_eq!(before, (c.root(), c.height(), c.state().roots()));
    let payer =
        |c: &Chain| money::balance(c.state(), HolderKind::Principal, &POSTER, &c.next_rules().currency_asset).unwrap();
    let funds = payer(c);
    let paid = c.submit(body.clone());
    assert_eq!(paid, hot);
    assert_eq!(funds, payer(c) + paid.fee_paid);
    let current = records::read(c.state(), &keys::st_store(&store)).unwrap();
    assert_eq!(old[4], Uint(1));
    assert_eq!(current[4], Uint(2));
    assert_eq!(old[5], current[6]);
    assert_eq!(old[12], Value::b32(&leaf));
    assert_eq!(current[12], Value::b32(&hash));
    assert_eq!(current[13], Uint((day + 31).into()));
    c.cold();
    c.reject_plain(&body);
    assert_eq!(records::read(c.state(), &keys::st_store(&store)).unwrap(), current);
    assert_eq!(funds, payer(c) + paid.fee_paid);
    println!(
        "RESHARE_FOLLOW|{}|{}|{}|{}|{}|{}",
        c.height(),
        hex(&store),
        hex(&paid.tx_id),
        hex(&c.root()),
        paid.fee_paid,
        paid.ru_used
    );
}
