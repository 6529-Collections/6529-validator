//! Champion key creation (rule version 18) in a draft: the draft's bound
//! is step 9's, so its least maxWork is never below what admission takes.
//! A CHAMPION_LIST counts its new state at the maxRosterKeys in force,
//! and a term key's grant at a champion counts step 9's champion terms,
//! through the functions step 9 calls.

use chain_tx::champion_keys::ChampionList;
use chain_tx::header::{SigEntry, ROLE_SIGNER};
use chain_tx::ops::Op;

use super::entry0::drafted;
use super::*;

/// The test rule set with the champions and champion key creation opened
/// over it (`champions::opened`, then `champion_keys::opened`, as
/// chain-block's `list_sched` opens them).
fn opened() -> Rules {
    chain_tx::champion_keys::opened(chain_tx::champions::opened(Rules::v1(NID).into_row6_preview()))
}

/// The views of `s` with `rules` in force at every slot.
fn views_under(s: &State, rules: Rules) -> Views {
    let network = rules.network_id;
    let mut v = views_with(s, None, schedule().map_rule_sets(move |_| rules.clone()));
    v.network_id = network;
    v
}

/// `req` at maxWork `least` less 1 is refused, 400, as too low: `least`
/// is the least maxWork the draft takes.
fn below_is_refused(hub: &Hub, req: &J, least: u64) {
    let mut low = req.clone();
    low["maxWork"] = json!((least - 1).to_string());
    let r = post(hub, "/v1/draft", &low);
    let message = r.json()["error"]["message"].as_str().unwrap_or("").to_string();
    assert_eq!(r.status, 400, "{message}");
    let says = format!("maxWork {} is too low: this transaction needs at least {least}.", least - 1);
    assert!(message.starts_with(&says), "{message}");
}

/// A list's draft counts the list's new state at the maxRosterKeys in
/// force, once, as step 9 does (chain-exec's `tx::least_of`). Drafted at
/// 13,796 keys and at the bound, 32,000, its default maxWork rises by 50
/// RU a byte for the 2,275 bytes more the list can hold, 113,750; at the
/// bound it is at least chain-tx's bound and the list's 205,900. One below
/// it is refused.
#[test]
fn a_list_draft_counts_its_new_state() {
    let list = ChampionList {
        champion: [0x5c; 32],
        term: 0,
        seat_table: [0x22; 32],
        attempt: 1,
        step: 1,
        turn: 1,
        digest: [0x33; 32],
        mark: 0,
        sender_day: 0,
        sender_index: 0,
        seats: vec![0xff],
        out: vec![0x01],
        endorsers: vec![0xff],
        signature: vec![0xaa; 96],
    };
    let op = Op::ChampionList(Box::new(list));
    let req = json!({ "opType": "CHAMPION_LIST", "signer": h(&wallet(8)), "body": super::passkeys::body_json(&op) });
    // Use the complete rule set, including the champion gates and actual roster bound.
    let at = |keys: u16| Rules { max_roster_keys: keys, ..crate::tests_tx_ops::joint_fixture(19) };
    let hub = Hub::open(&dir("champion-list-draft")).unwrap();
    hub.set_views(views_under(&state(), at(13_796)));
    let today = max_work_of(&drafted(&hub, &req));
    hub.set_views(views_under(&state(), at(32_000)));
    let most = max_work_of(&drafted(&hub, &req));
    let more = chain_tx::work::champions::list_bytes(32_000) - chain_tx::work::champions::list_bytes(13_796);
    assert_eq!((more, at(32_000).state_ru_per_byte), (2_275, 50));
    assert_eq!(most.checked_sub(today), Some(113_750), "the list's new state, counted once");
    let rules = at(32_000);
    let sigs = [SigEntry { role: ROLE_SIGNER, key_type: 1, sig: vec![0; 65], proof: vec![] }];
    let stored = chain_tx::work::Stored::most(&rules);
    let plain = chain_tx::work::admission_bound_for(&op, true, &sigs, &rules, false, &stored).unwrap();
    assert!(most >= plain + 205_900, "{most}: chain-tx's bound {plain} and the list's 205,900");
    below_is_refused(&hub, &req, most);
}

/// A term key's grant's draft counts step 9's champion terms
/// (chain-exec's `champions::terms`): at C, a champion, by its one wallet,
/// `BoundAt[(C, 0)]`, a CAPABILITY_GRANT with granteeKeyType 2 has the
/// same grant's default maxWork with key type 1 plus 15,000, the term
/// key's reads and its record (`term_key_least`). One below it is refused.
/// The key-type-1 body, a 32-byte key, is one step 6 would refuse. The
/// draft doesn't run step 6 for a grant, and the test compares bounds
/// only.
#[test]
fn a_term_key_grants_draft_counts_15_000() {
    let (c, w) = (pid(2), wallet(3));
    let mut s = state();
    let pr: Principal = typed::get(&s, &keys::principal(&c)).unwrap();
    let flags = pr.flags | chain_tx::champions::PRINCIPAL_CHAMPION;
    typed::put(&mut s, &keys::principal(&c), &Principal { flags, ..pr }).unwrap();
    assert_eq!(chain_exec::champions::one_wallet(&s, &c).unwrap(), w, "BoundAt[(C, 0)]");
    let v = views_under(&s, opened());
    let head_ms = v.head.at.time_ms;
    let hub = Hub::open(&dir("champion-grant-draft")).unwrap();
    hub.set_views(v);
    let grant = |key_type: u8| {
        let body = json!({
            "granteeKind": chain_tx::ops::GRANTEE_KEY, "grantee": h32(&[0x6b; 32]), "granteeKeyType": key_type,
            "granteePublicKey": h(&[0x6b; 32]), "ops": [chain_tx::ops::code::PROFILE_REPLACE], "flags": 0,
            "scopes": [], "budgets": [], "notBefore": 0, "expiresAt": head_ms + 30 * 86_400_000,
            "acceptMode": chain_tx::ops::ACCEPT_NONE,
        });
        json!({ "opType": "CAPABILITY_GRANT", "signer": h(&w), "principal": h32(&c), "body": body })
    };
    let two = max_work_of(&drafted(&hub, &grant(2)));
    let one = max_work_of(&drafted(&hub, &grant(1)));
    assert_eq!(two.checked_sub(one), Some(15_000), "the term key's reads and its record");
    below_is_refused(&hub, &grant(2), two);
}

/// A key type 2 draft at a champion counts the one-key rule's reads, 9,800,
/// as step 9's bound does (chain-exec's `champions::terms`, which takes
/// the draft's keyType): a session key's PROFILE_REPLACE at C, its own
/// champion, has the same draft's default maxWork under the champions
/// alone plus 9,800 once champion key creation is opened. Of the draft's
/// terms only the one-key rule reads that.
#[test]
fn a_session_key_draft_at_a_champion_counts_9_800() {
    let c = pid(2);
    let mut s = state();
    let pr: Principal = typed::get(&s, &keys::principal(&c)).unwrap();
    let flags = pr.flags | chain_tx::champions::PRINCIPAL_CHAMPION;
    typed::put(&mut s, &keys::principal(&c), &Principal { flags, ..pr }).unwrap();
    let cid = format!("0x01551220{}", "07".repeat(32));
    let req = json!({
        "opType": "PROFILE_REPLACE", "principal": h32(&c), "keyType": 2, "keyId": h32(&[0x66; 32]),
        "authRef": h32(&[0x67; 32]), "body": { "expectedVersion": 0, "docCid": cid },
    });
    let hub = Hub::open(&dir("champion-key-draft")).unwrap();
    hub.set_views(views_under(&s, chain_tx::champions::opened(Rules::v1(NID).into_row6_preview())));
    let alone = max_work_of(&drafted(&hub, &req));
    hub.set_views(views_under(&s, opened()));
    let with_keys = max_work_of(&drafted(&hub, &req));
    assert_eq!(chain_tx::work::champions::ONE_KEY_READS, 9_800);
    assert_eq!(with_keys.checked_sub(alone), Some(9_800), "the one-key rule's reads");
}
