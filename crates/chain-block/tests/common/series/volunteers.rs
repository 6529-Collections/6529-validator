//! A volunteer pays to relay a list from a position in the current roster.
//! The position can relay once per window, even if its wallet holds two keys.
use super::*;
use chain_state::records;
use chain_tx::{champion_keys as ck, champions, codes, hash::address_word, ids::kind, ops};

pub(crate) const CASE: Case = Case {
    name: "VOLUNTEERS",
    calendar,
    anchor: wallets,
    votes: Some(delivery::voter_lists),
    volatile: &[0, 2, 7, 9, 29],
    durable: &[1, 3, 8, 11, 30],
    blocks: 476,
    requests: run,
};

// Start with funded wallets and no identities. The node checks each
// identity's number and creation height from the last Rule 18 block.
fn wallets(s: &Schedule) -> chain_block::anchor::Anchor {
    let mut a = funded(s, 0);
    let r = s.rules_at(0).unwrap();
    for address in validator_wallets().into_iter().chain([wallet(1).address(), wallet(2).address()]) {
        records::write(&mut a.state, &keys::receivable(&address), vec![]).unwrap();
        money::credit(&mut a.state, HolderKind::Address, &address_word(&address), &r.currency_asset, BAL).unwrap();
    }
    (a.commitment.app_state_root, a.commitment.registration_root) = a.state.roots();
    a.header = chain_block::anchor::anchor_header(r, &a.commitment.hash());
    a.root = chain_block::roots::block_root(&a.header);
    a.chain_activation_id = chain_block::roots::chain_activation_id(&actions::NET, &a.root);
    a
}

fn identities(life: &mut Story<'_>) -> (B32, B32) {
    use chain_exec::numbers;
    assert_eq!(life.chain.sched.rules_at(life.next()).unwrap().version, 18);
    let make =
        Op::IdentityCreate(ops::IdentityCreate { legacy_id: [0; 16], handle: String::new(), profile_doc_cid: vec![] });
    let [owner, champion] = [1, 2].map(|i| {
        let o = transaction(&life.chain, life.next(), i, ZERO32, (make.code(), make.version()), make.to_value(), 0);
        let id = object_id(&life.submit_signed(o, ZERO32, (0, 0)), 0, kind::PRINCIPAL);
        let p = typed::get::<typed::Principal, _>(&life.chain.state, &keys::principal(&id)).unwrap();
        assert_eq!((p.anchor, p.created_height), (wallet(i).address(), life.chain.height));
        let n = numbers::number_of(&life.chain.state, numbers::kind::PRINCIPAL, &ZERO32, &id).unwrap();
        assert_eq!(n, Some(u64::from(i)));
        id
    });
    // Only a shared account can receive this payment. With no balance
    // on the new identity, the founder's wallet pays each later fee.
    let amount = 100 * 10u128.pow(18);
    let asset_id = life.cur();
    let pay = Op::BalanceTransfer(ops::BalanceTransfer {
        asset_id,
        amount,
        recipient_kind: ops::RECIPIENT_PRINCIPAL,
        recipient: owner,
        memo: ZERO32,
    });
    let o = transaction(
        &life.chain,
        life.next(),
        2,
        ZERO32,
        (pay.code(), pay.version()),
        pay.to_value(),
        codes::TARGET_INACTIVE,
    );
    life.submit_signed(o, ZERO32, (0, 0));
    assert_eq!(money::balance(&life.chain.state, HolderKind::Principal, &owner, &asset_id).unwrap(), 0);
    (owner, champion)
}

fn before_switch(life: &mut Story<'_>, cut: u64) -> (B32, B32) {
    let change = life.chain.sched.entries().iter().find(|e| e.rule_version == 19).unwrap().activation_slot;
    life.voting_prefix(change - 5);
    let pair = identities(life);
    // Finalize a real checkpoint under Rule 19 before the node opens
    // the history for the first list.
    let start = cut - 40;
    life.voting_prefix_from(change, start + 1);
    life.block(start, None);
    let mut roots = vec![life.chain.root];
    for slot in start..cut - 1 {
        life.include_votes(slot);
        roots.push(life.chain.root);
    }
    let finality: chain_exec::consensus::ffg::Finality = typed::get(&life.chain.state, &keys::finality()).unwrap();
    let slot = life.chain.sched.epoch_first_slot(finality.finalized.epoch).unwrap();
    assert!((start..cut).contains(&slot));
    assert_eq!(finality.finalized.root, roots[(slot - start) as usize]);
    pair
}

fn founder(life: &mut Story<'_>, owner: B32, op: Op) {
    let o = transaction(&life.chain, life.next(), 1, owner, (op.code(), op.version()), op.to_value(), 0);
    charged(life, o, owner, addr(1));
}

fn create(life: &mut Story<'_>, owner: B32, champion: B32) {
    let charter_hash = [21; 32];
    let daily_out_cap = 200 * 10u128.pow(18);
    let digest = champions::consent_digest(&actions::NET, &champion, &owner, &charter_hash, daily_out_cap).unwrap();
    let consent = wallet(2).sign(&digest).to_vec();
    founder(
        life,
        owner,
        Op::ChampionCreate(champions::ChampionCreate { champion, charter_hash, daily_out_cap, consent }),
    );
    let made = typed::get::<typed::Champion, _>(&life.chain.state, &keys::champion(&champion)).unwrap();
    assert_eq!((made.founder, made.charter_hash), (owner, charter_hash));
}

// The wallet signs the whole transaction. The message inside uses the same
// test keys as the votes. This checks relay admission only. A list cannot
// install a term key by itself.
fn message(life: &Story<'_>, day: u32, champion: B32, term: u32) -> ck::ChampionList {
    let seats = life.chain.list(day);
    let n = seats.len();
    let pair = [0, n - 1];
    let mut list = ck::ChampionList {
        champion,
        term,
        seat_table: [32; 32],
        attempt: 0,
        step: 1,
        turn: 0,
        digest: [33; 32],
        mark: 0,
        sender_day: day,
        sender_index: 0,
        seats: signer_bits(n, &pair),
        out: signer_bits(n, &[]),
        endorsers: signer_bits(n, &pair),
        signature: vec![],
    };
    let digest = ck::list_digest(&actions::NET, &list);
    list.signature = chain_block::testing::sign(&digest, &pair.map(|i| (&seats[i].pubkey, 1))).to_vec();
    list
}

fn relay(life: &mut Story<'_>, index: usize, list: &ck::ChampionList, expected: u16) {
    let day = (life.time() / DAY) as u32;
    let entry = &life.chain.list(day)[index];
    assert!(entry.active);
    let signer = holder_of(entry);
    let a = signer.key_id();
    assert_eq!(entry.account, a);
    let op = Op::ChampionList(Box::new(list.clone()));
    let slot = life.next();
    let o = by_wallet(
        &life.chain,
        slot,
        (index as u8, &signer),
        ZERO32,
        (op.code(), op.version()),
        op.to_value(),
        expected,
    );
    charged(life, o, ZERO32, a);
}

fn charged(life: &mut Story<'_>, o: Order, principal: B32, signer: B32) {
    let slot = life.next();
    let rules = life.chain.sched.rules_at(slot).unwrap();
    let tx = SignedTx::decode_admitted(&o.bytes, rules).unwrap();
    assert_eq!(tx.tx_id().unwrap(), o.id);
    assert_eq!(tx.encode().unwrap(), o.bytes);
    assert_eq!((tx.header.principal, tx.header.key_id), (principal, signer));
    let asset = life.cur();
    let cash = |c: &Chain| money::balance(&c.state, HolderKind::Address, &signer, &asset).unwrap();
    let nonce = |c: &Chain| nonce::expected(&c.state, &principal, &signer, 0).unwrap();
    let before = (cash(&life.chain), nonce(&life.chain));
    let charge = receipt::check_item(life.label, &life.chain, slot, &o, tx.op_version);
    life.block(slot, Some(o));
    assert_eq!((cash(&life.chain) + charge, nonce(&life.chain)), (before.0, before.1 + 1));
    if principal != ZERO32 {
        assert_eq!(money::balance(&life.chain.state, HolderKind::Principal, &principal, &asset).unwrap(), 0);
    }
}

fn check(life: &Story<'_>, champion: B32, day: u32, indices: &[usize]) {
    let s = &life.chain.state;
    let key = keys::champion_list_last(&champion);
    assert!(!records::exists(s, &keys::champion_term_key(&champion, 0)).unwrap());
    if indices.is_empty() {
        assert!(!records::exists(s, &key).unwrap());
    } else {
        let sent = signer_bits(life.chain.list(day).len(), indices);
        let window = ck::list_window(life.chain.slot);
        assert_eq!(
            typed::get::<typed::ChampionListLast, _>(s, &key).unwrap(),
            typed::ChampionListLast { window, day, sent }
        );
    }
}

fn run(life: &mut Story<'_>, cut: u64) {
    let (owner, champion) = before_switch(life, cut);
    assert_eq!(life.next(), cut);
    assert_eq!(cut % ck::LIST_WINDOW_SLOTS, 0);
    let day = (life.time() / DAY) as u32;
    let seats = life.chain.list(day);
    assert_eq!(seats.len(), 12);
    let other = seats.len() - 1;
    assert_ne!(seats[0].account, seats[other].account);
    let same = seats.iter().rposition(|s| s.account == seats[0].account).unwrap();
    assert_ne!(same, 0);
    let mut list = message(life, day, champion, 0);
    let key = keys::champion_release(&champion);
    relay(life, 0, &list, codes::TARGET_INACTIVE);
    create(life, owner, champion);
    relay(life, 0, &list, codes::NOT_RELEASED);
    check(life, champion, day, &[]);
    assert!(!records::exists(&life.chain.state, &key).unwrap());
    let release = typed::ChampionRelease { slot: life.next(), time_ms: life.time() };
    founder(life, owner, Op::ChampionRelease(ck::ChampionRelease { champion }));
    assert_eq!(typed::get::<typed::ChampionRelease, _>(&life.chain.state, &key).unwrap(), release);

    relay(life, 0, &message(life, day, champion, 1), codes::TERM_CLOSED);
    relay(life, 0, &ck::ChampionList { sender_day: day - 1, ..list.clone() }, codes::LIST_SENDER);
    relay(life, 0, &ck::ChampionList { sender_index: 12, ..list.clone() }, codes::LIST_SENDER);
    relay(life, other, &list, codes::LIST_SENDER);
    check(life, champion, day, &[]);
    relay(life, 0, &list, 0);
    check(life, champion, day, &[0]);
    relay(life, 0, &list, codes::LIST_SENT);
    check(life, champion, day, &[0]);
    list.sender_index = same as u32;
    relay(life, same, &list, 0);
    check(life, champion, day, &[0, same]);
    list.sender_index = other as u32;
    relay(life, other, &list, 0);
    check(life, champion, day, &[0, same, other]);

    life.before(cut + ck::LIST_WINDOW_SLOTS - 1);
    relay(life, other, &list, codes::LIST_SENT);
    check(life, champion, day, &[0, same, other]);
    relay(life, other, &list, 0);
    check(life, champion, day, &[other]);
    assert_eq!(typed::get::<typed::ChampionRelease, _>(&life.chain.state, &key).unwrap(), release);
}
