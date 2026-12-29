//! A later parent must prove the same original wake after an ordinary
//! block, a paid refusal and a restart from a finalized checkpoint.
use super::*;

fn payer(c: &Chain) -> u128 {
    money::balance(c.state(), HolderKind::Principal, &POSTER, &c.next_rules().currency_asset).unwrap()
}

fn request(c: &Chain, body: &Value) -> Vec<u8> {
    poster(c, POSTER, c.next_ms(), actions::FOLLOW, body.clone())
}

#[test]
fn delayed_follow_recovers_the_paid_post_and_charges_each_attempt() {
    let day = schedule().entries()[19].activation_time_ms / DAY + 1;
    let (signed, first) = create(day);
    let mut route = Route::installed(true, signed.cid());
    let (id, _) = creation(&mut route, signed);
    let (hash, follow) = submit_anchor(&mut route, id, first);
    let (other_hash, alternative) = signed_leaf(&route, day + 1, 10, first);
    assert_ne!(hash, other_hash);
    let c = &mut route.chain;
    let (post, post_slot) = (c.height(), c.slot());
    let store = keys::st_store(&id);
    let initial = records::read(c.state(), &store).unwrap();
    assert_eq!(initial[12], Value::b32(&first));
    let balance = payer(c);

    c.advance(c.slot() + 1);
    assert_eq!(c.height(), post + 1);
    let original = request(c, &follow);
    let hot = c.preview(&original);
    assert_eq!(hot.code, 0);
    c.cold();
    assert_eq!(request(c, &follow), original);
    assert_eq!(c.preview(&original), hot);

    // The alternate leaf also has a valid committee signature, but was
    // never in the paid post. The failed request spends only its fee.
    let mut other = follow.clone();
    let Struct(fields) = &mut other else { panic!("FOLLOW body") };
    fields[1] = Bytes(alternative);
    let wrong = request(c, &other);
    let failed = c.submit(wrong.clone());
    assert_eq!(failed.code, 0x2b24);
    assert_ne!(failed.tx_id, hot.tx_id);
    assert_eq!(payer(c) + failed.fee_paid, balance);
    assert_eq!(records::read(c.state(), &store).unwrap(), initial);
    c.reject_plain(&wrong);
    c.reject_plain(&original);

    let retry = request(c, &follow);
    let preview = c.preview(&retry);
    assert_eq!(preview.code, 0);
    assert_ne!(preview.tx_id, hot.tx_id);
    c.cold();
    assert_eq!(c.preview(&retry), preview);

    // The same paid post is now below the node's finalized base.
    c.advance(c.slot() + 32);
    c.cold();
    let finality: consensus::ffg::Finality = typed::get(c.state(), &keys::finality()).unwrap();
    assert!(c.sched().epoch_first_slot(finality.finalized.epoch).unwrap() > post_slot);
    assert_eq!(c.next_ms() / DAY, day + 1);
    assert_eq!(payer(c) + failed.fee_paid, balance);
    assert_eq!(records::read(c.state(), &store).unwrap(), initial);
    let bytes = request(c, &follow);
    let expected = c.preview(&bytes);
    let done = c.submit(bytes.clone());
    assert_eq!(done, expected);
    assert_eq!(done.code, 0);
    assert_ne!(done.tx_id, failed.tx_id);
    c.reject_plain(&bytes);
    let moved = records::read(c.state(), &store).unwrap();
    assert_eq!(moved[4], Uint(2));
    assert_eq!(moved[6], initial[5]);
    assert_eq!(moved[12], Value::b32(&hash));
    assert_eq!(moved[13], Uint((day + 1).into()));
    c.cold();
    assert_eq!(records::read(c.state(), &store).unwrap(), moved);
    assert_eq!(c.preview(&request(c, &follow)).code, 0x2b1d);
    assert_eq!(payer(c) + failed.fee_paid + done.fee_paid, balance);
    println!(
        "DELAYED_FOLLOW|{post}|{}|{}|{}|{:04X}|{}|{}|{}|{}|{}|{}",
        c.height(),
        hex(&id),
        hex(&hash),
        failed.code,
        failed.fee_paid,
        failed.ru_used,
        done.fee_paid,
        done.ru_used,
        hex(&done.tx_id),
        hex(&c.root())
    );
    c.finalize_follow(&id, done);
}

// A second address can pay for its own minute root at the next slot.
// Its signed notice names a real parent, but not the midnight parent.
fn later_notice(route: &mut Route, carrier: u64, id: B32, first: B32) -> (B32, Value) {
    let c = &route.chain;
    let key = route.authority();
    let start = Checkpoint {
        network: NET,
        rule_version: c.next_rules().version,
        height: c.height(),
        root: c.root(),
        time_ms: c.sched().slot_start_ms(c.slot()).unwrap(),
        slot_ms: c.next_rules().slot_ms,
    };
    assert_eq!(start.time_ms % DAY, MINUTE);
    let actor = wallet(46);
    let (hash, bytes) = signed_leaf(route, start.time_ms / DAY, 10, first);
    let minute = u32::try_from(start.time_ms / MINUTE - 1).unwrap();
    let mut path = minute.to_be_bytes().to_vec();
    path.extend(actor.key_id());
    path.extend(0u64.to_be_bytes());
    let body =
        [&id[..], &(bytes.len() as u32).to_be_bytes(), &bytes, &(path.len() as u32).to_be_bytes(), &path].concat();
    let mut wake = Wake { body: &body, start_signature: [0; 96] };
    wake.start_signature = route.sign_all(&wake.digest(start, key));
    let root = list_root("6529.AI.ChampionRoot.v1", &[hash]);
    assert_eq!(wake.subject(), Some((ID, actor.key_id(), minute, root)));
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
    let header = c.header(ZERO32, actor.key_id());
    let mut tx = SignedTx {
        network_id: NET,
        header,
        op_type: champion_anchor::CODE,
        op_version: 1,
        body: post,
        signatures: vec![],
    };
    tx.signatures.push(actor.entry(&tx.tx_id().unwrap()));
    let attachment = store_sidecar::posting(key.height, carrier, start.height, &wake);
    let result = route.chain.submit_with_sidecar(tx.encode().unwrap(), attachment);
    assert_eq!(result.code, 0);
    (hash, Struct(vec![Value::b32(&id), Bytes(bytes), Bytes(path)]))
}

#[test]
fn a_later_paid_anchor_cannot_replace_the_midnight_wake() {
    let day = schedule().entries()[19].activation_time_ms / DAY + 1;
    let (signed, first) = create(day);
    let mut route = Route::installed(true, signed.cid());
    let (id, _) = creation(&mut route, signed);
    let carrier = route.chain.height();
    let (hash, follow) = submit_anchor(&mut route, id, first);
    let posted = route.chain.height();
    let (other, alternative) = later_notice(&mut route, carrier, id, first);
    assert_ne!(hash, other);
    let c = &mut route.chain;
    assert_eq!(c.height(), posted + 1);
    let old = records::read(c.state(), &keys::st_store(&id)).unwrap();
    let before = payer(c);
    c.cold();
    let rejected = c.submit(request(c, &alternative));
    assert_eq!(rejected.code, 0x2b24);
    assert_eq!(records::read(c.state(), &keys::st_store(&id)).unwrap(), old);
    let done = c.submit(request(c, &follow));
    assert_eq!(done.code, 0);
    c.cold();
    assert_eq!(payer(c) + rejected.fee_paid + done.fee_paid, before);
    let new = records::read(c.state(), &keys::st_store(&id)).unwrap();
    assert_eq!(new[12], Value::b32(&hash));
    assert_eq!(new[4], Uint(2));
    println!(
        "ORIGINAL_FOLLOW|{posted}|{}|{}|{}|{}|{}",
        c.height(),
        hex(&hash),
        hex(&other),
        hex(&done.tx_id),
        hex(&c.root())
    );
}
