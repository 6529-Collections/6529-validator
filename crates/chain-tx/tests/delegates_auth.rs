//! P61 "A contract wallet's delegate: rule version 19" (proposed), "A
//! delegate's validator authorization": AUTH kinds 5 and 6 and check 7's
//! top, against the spec's vectors (`vectors-delegates.json`, the copy
//! that delegates_spec_vectors holds to its sha256), in chain-tx:
//! - the two forms a delegate signs, their encodeType and typeHash;
//! - group `authorization`'s first case and group `grant`'s first case:
//!   the wallet's own digest, the delegate's under seq 1, which the file's
//!   signature recovers to D, and another under seq 2;
//! - the two kinds' bytes: 212 and 147 with no key and 146 a key, 8 above
//!   kinds 1 and 2; decoded back where rule version 19 runs, and 0x2C10
//!   AUTH_KIND under rule version 18, for kind 6 outside the join rules
//!   and for kind 4; a short `delegateSeq` refused at its own field;
//! - group `authVersionTop`, every case: check 7's tests of `authVersion`
//!   (`check_auth_version_under`), and kinds 5 and 6 under rule version 18
//!   at decoding;
//! - the prices: a kind 5 or kind 6 item's row and AUTH's two bounds.
//!
//! chain-exec's auth tests run the signer, check 7's order and the writes.

use chain_tx::approvals::{self as ap, APPROVALS_CONTRACT};
use chain_tx::codes::{self, Reject};
use chain_tx::consensus::{
    check_auth_version_under, decode_auth_item_under, encode_auth_item, encode_by_delegate_item,
    encode_grant_by_delegate_item, encode_grant_item, registry, registry_domain, AuthItem, AuthKey, Authorization,
    GrantAuthorization, AUTH_KIND_BY_DELEGATE, AUTH_KIND_GRANT_BY_DELEGATE, AUTH_VERSION_FAR, AUTH_VERSION_TOP,
    DELEGATE_SEQ_BYTES, DELEGATE_SEQ_FIELD,
};
use chain_tx::cosign;
use chain_tx::hash::{unhex, unhex32, B32, ZERO32};
use chain_tx::ids::{self, NETWORK_ID_CHAIN_1};
use chain_tx::rules::Rules;
use chain_tx::sig::recover_secp256k1;
use chain_tx::wallet_delegates as wd;
use chain_tx::work;
use serde_json::Value as Json;

const FILE: &[u8] = include_bytes!("../vectors/spec/vectors-delegates.json");

fn file() -> Json {
    serde_json::from_slice(FILE).unwrap()
}

fn s(j: &Json) -> &str {
    j.as_str().unwrap_or_else(|| panic!("not a string: {j}"))
}

fn n(j: &Json) -> u64 {
    j.as_u64().unwrap_or_else(|| panic!("not a number: {j}"))
}

fn b32(j: &Json) -> B32 {
    unhex32(s(j)).unwrap_or_else(|| panic!("not 32 bytes: {j}"))
}

fn a20(j: &Json) -> [u8; 20] {
    unhex(s(j)).and_then(|b| b.try_into().ok()).unwrap_or_else(|| panic!("not 20 bytes: {j}"))
}

fn sig65(j: &Json) -> [u8; 65] {
    unhex(s(j)).and_then(|b| b.try_into().ok()).unwrap_or_else(|| panic!("not 65 bytes: {j}"))
}

/// A hex word of the file, "0x2C2A" or "0x00030000".
fn word(j: &Json) -> u32 {
    u32::from_str_radix(s(j).trim_start_matches("0x"), 16).unwrap_or_else(|_| panic!("not a hex word: {j}"))
}

/// A case's code and detail word, `Ok` for code 0.
fn want(c: &Json) -> Result<(), (u16, u32)> {
    match u16::try_from(word(&c["code"])).unwrap() {
        0 => Ok(()),
        code => Err((code, word(&c["detail"]))),
    }
}

fn got(r: Result<(), Reject>) -> Result<(), (u16, u32)> {
    r.map_err(|r| (r.code, r.detail))
}

/// Rule version 18's rule set as the approvals' vectors compose it: the
/// champions' preview, co-signing, and the approvals with the gate open.
fn rules18() -> Rules {
    let r = Rules::champions_preview(NETWORK_ID_CHAIN_1);
    let r = cosign::opened(Rules { version: cosign::FROM_RULE_VERSION, ..r }, cosign::FROM_RULE_VERSION);
    ap::opened(Rules { version: ap::RULE_VERSION, ..r }, APPROVALS_CONTRACT)
}

/// Rule version 19's: rule version 18's with the delegates.
fn rules19() -> Rules {
    let r = wd::opened(Rules { version: wd::RULE_VERSION, ..rules18() }, APPROVALS_CONTRACT);
    assert!(r.wallet_delegates() && r.grant_join_open());
    r
}

/// Group `authorization`'s first case, a kind 5's fields, as an
/// authorization.
fn authorization0(f: &Json) -> Authorization {
    let c = &f["authorization"][0];
    assert_eq!(n(&c["kind"]), u64::from(AUTH_KIND_BY_DELEGATE));
    assert_eq!(c["keys"].as_array().map(Vec::len), Some(0), "no key");
    Authorization {
        wallet: a20(&c["wallet"]),
        principal: b32(&c["principal"]),
        auth_version: n(&c["authVersion"]),
        ref_block_number: n(&c["refBlockNumber"]),
        ref_block_hash: b32(&c["refBlockHash"]),
        machine_group: ZERO32,
        keys: vec![],
        limited_key: None,
        wallet_signature: sig65(&c["walletSignature"]),
    }
}

/// Group `grant`'s first case, a kind 6's fields, as a daily grant.
fn grant0(f: &Json) -> GrantAuthorization {
    let c = &f["grant"][0];
    assert_eq!(n(&c["kind"]), u64::from(AUTH_KIND_GRANT_BY_DELEGATE));
    assert_eq!(c["keys"].as_array().map(Vec::len), Some(0), "no key");
    GrantAuthorization {
        wallet: a20(&c["account"]),
        auth_version: n(&c["authVersion"]),
        ref_block_number: n(&c["refBlockNumber"]),
        ref_block_hash: b32(&c["refBlockHash"]),
        keys: vec![],
        wallet_signature: sig65(&c["walletSignature"]),
    }
}

/// Each form's encodeType and typeHash, the file's: the wallet's own with
/// `delegateSeq` at its end.
#[test]
fn the_forms_a_delegate_signs() {
    let f = file();
    let t = &f["types"]["types"];
    for name in ["ValidatorAuthorizationByDelegate", "ValidatorGrantByDelegate"] {
        assert_eq!(registry().encode_type(name), s(&t[name]["encodeType"]), "{name}");
        assert_eq!(registry().type_hash(name), b32(&t[name]["typeHash"]), "{name}");
    }
    assert_eq!(
        registry().type_hash("ValidatorAuthorizationByDelegate"),
        unhex32("0x1d9cc729ba51381fff9ebfeb4ccd5e9701e8dfdc830aefc31287a130d2f87fa2").unwrap()
    );
    assert_eq!(
        registry().type_hash("ValidatorGrantByDelegate"),
        unhex32("0x2610975f6245a5322baa4b9108bb1c6ef5711c9498b3391a76ee40dfbdc4065f").unwrap()
    );
    for (own, by) in
        [("ValidatorAuthorization", "ValidatorAuthorizationByDelegate"), ("ValidatorGrant", "ValidatorGrantByDelegate")]
    {
        let (o, b) = (registry().encode_type(own), registry().encode_type(by));
        let head = |e: &str| e.split_once(')').map(|(h, _)| h.to_string()).unwrap();
        assert_eq!(head(b), format!("{}{},uint64 delegateSeq", by, &head(o)[own.len()..]));
    }
}

/// Group `authorization`'s first case: W's own digest, D's in the
/// delegate's form under seq 1, which the file's signature recovers to D,
/// and the form under seq 2, each its own.
#[test]
fn a_delegates_authorization_digest() {
    let f = file();
    let c = &f["authorization"][0];
    let (nid, rd) = (b32(&f["networkId"]), registry_domain());
    assert_eq!(nid, NETWORK_ID_CHAIN_1);
    let it = authorization0(&f);
    assert_eq!(it.wallet, a20(&f["parties"]["W"]));
    let seq = n(&c["delegateSeq"]);
    assert_eq!(seq, 1);
    let own = it.try_digest(&nid, &rd).unwrap();
    let by = it.delegate_digest(&nid, &rd, seq).unwrap();
    assert_eq!(own, b32(&c["digestOfTheWalletsOwnForm"]));
    assert_eq!(by, b32(&c["digest"]));
    let d = a20(&f["parties"]["D"]);
    assert_eq!(a20(&c["recovered"]), d);
    assert_eq!(recover_secp256k1(&by, &it.wallet_signature), Ok(d));
    assert_ne!(recover_secp256k1(&own, &it.wallet_signature), Ok(d), "not the wallet's own form");
    let two = it.delegate_digest(&nid, &rd, 2).unwrap();
    assert!(two != by && two != own, "the seq is in the digest");
    assert_ne!(recover_secp256k1(&two, &it.wallet_signature), Ok(d));
    // Refused as the wallet's own digest is: past 64 keys.
    let key = AuthKey { pubkey: [1; 48], share: 1, pop: [2; 96] };
    let many = Authorization { keys: vec![key; 65], ..it };
    assert_eq!(many.delegate_digest(&nid, &rd, 1), Err(Reject::field(codes::FIELD_BOUND, 7, 0)));
}

/// Group `grant`'s first case, which the grant groups' tests read too:
/// the account's own daily grant digest, and D's under seq 1, the file's
/// `grantHash`, which the file's signature recovers to D.
#[test]
fn a_delegates_grant_digest() {
    let f = file();
    let c = &f["grant"][0];
    let rd = registry_domain();
    let g = grant0(&f);
    assert_eq!(g.wallet, a20(&f["parties"]["W"]));
    let it = g.authorization();
    let own = it.grant_digest(&rd).unwrap();
    let by = it.delegate_grant_digest(&rd, n(&c["delegateSeq"])).unwrap();
    assert_eq!(own, b32(&c["digestOfTheAccountsOwnForm"]));
    assert_eq!(by, b32(&c["grantHash"]));
    let d = a20(&f["parties"]["D"]);
    assert_eq!(a20(&c["recovered"]), d);
    assert_eq!(recover_secp256k1(&by, &g.wallet_signature), Ok(d));
    // Each of the four forms its own digest over the same fields.
    let chain = authorization0(&f);
    let nid = b32(&f["networkId"]);
    let mut all = vec![
        own,
        by,
        it.delegate_grant_digest(&rd, 2).unwrap(),
        chain.try_digest(&nid, &rd).unwrap(),
        chain.delegate_digest(&nid, &rd, 1).unwrap(),
    ];
    all.sort();
    all.dedup();
    assert_eq!(all.len(), 5);
}

/// A kind 5 item is `uint16 5 || Authorization || uint64 delegateSeq`, 212
/// bytes with no key, and a kind 6 `uint16 6 || GrantAuthorization ||
/// uint64 delegateSeq`, 147: 8 above kinds 1 and 2, and 146 a key. Rule
/// version 19 decodes both back; rule version 18 holds neither, kind 6
/// runs only where the join rules run, and kind 4 is no kind. A short
/// `delegateSeq` is refused at its own field, 10 or 7.
#[test]
fn kinds_5_and_6_bytes() {
    let f = file();
    let (r18, r19) = (rules18(), rules19());
    let closed = Rules { currency_asset: ids::asset_6529(), ..r19.clone() };
    assert!(closed.wallet_delegates() && !closed.grant_join_open());
    let no_kind: Result<AuthItem, Reject> = Err(Reject::new(codes::AUTH_KIND));
    let (five, six) = (AUTH_KIND_BY_DELEGATE.to_be_bytes(), AUTH_KIND_GRANT_BY_DELEGATE.to_be_bytes());
    let key = AuthKey { pubkey: [1; 48], share: 1, pop: [2; 96] };
    for k in 0..=2usize {
        let a = Authorization { keys: vec![key; k], ..authorization0(&f) };
        let g = GrantAuthorization { keys: vec![key; k], ..grant0(&f) };
        let (k1, k5) = (encode_auth_item(&a).unwrap(), encode_by_delegate_item(&a, 7).unwrap());
        let (k2, k6) = (encode_grant_item(&g).unwrap(), encode_grant_by_delegate_item(&g, 7).unwrap());
        assert_eq!((k5.len(), k6.len()), (212 + 146 * k, 147 + 146 * k), "{k} keys");
        let more = DELEGATE_SEQ_BYTES as usize;
        assert_eq!((k5.len() - k1.len(), k6.len() - k2.len()), (more, more));
        assert_eq!((&k5[..2], &k6[..2]), (&five[..], &six[..]));
        assert_eq!((&k5[2..k1.len()], &k6[2..k2.len()]), (&k1[2..], &k2[2..]), "the earlier kind's body first");
        let by = AuthItem::ByDelegate(Box::new(a.clone()), 7);
        let grant_by = AuthItem::GrantByDelegate(g.clone(), 7);
        assert_eq!(decode_auth_item_under(&k5, &r19), Ok(by.clone()));
        assert_eq!(decode_auth_item_under(&k6, &r19), Ok(grant_by));
        assert_eq!(decode_auth_item_under(&k5, &closed), Ok(by));
        assert_eq!(decode_auth_item_under(&k6, &closed), no_kind, "kind 6 outside the join rules");
        assert_eq!(decode_auth_item_under(&k5, &r18), no_kind, "kind 5 under rule version 18");
        assert_eq!(decode_auth_item_under(&k6, &r18), no_kind, "kind 6 under rule version 18");
        assert_eq!(decode_auth_item_under(&k1, &r19), Ok(AuthItem::Authorization(Box::new(a))));
        let four = [&[0u8, 4][..], &k1[2..]].concat();
        assert_eq!(decode_auth_item_under(&four, &r19), no_kind, "kind 4");
        // A short delegateSeq, at its own field.
        let field = |r: Result<AuthItem, Reject>| r.unwrap_err().detail >> 16;
        assert_eq!(field(decode_auth_item_under(&k5[..k5.len() - 1], &r19)), DELEGATE_SEQ_FIELD);
        assert_eq!(field(decode_auth_item_under(&k6[..k6.len() - 1], &r19)), 7);
        let past = [&k5[..], &[0u8][..]].concat();
        assert!(decode_auth_item_under(&past, &r19).is_err(), "a byte past the item");
    }
    // AUTH's maxBytes, 6,144 and at 3.2's bound 9,800, holds eight kind 6
    // items naming 34 and 59 keys between them, as eight kind 2 items.
    let g = grant0(&f);
    let k2 = encode_grant_item(&g).unwrap().len();
    let k6 = encode_grant_by_delegate_item(&g, 1).unwrap().len();
    for k in [k2, k6] {
        assert_eq!(((6_144 - 8 * k) / 146, (9_800 - 8 * k) / 146), (34, 59), "{k} bytes");
    }
}

/// Group `authVersionTop`, every case: check 7's tests of `authVersion`
/// in their order (`check_auth_version_under`), a kind 2's or kind 6's
/// refusal at its own field 2 as chain-exec reports it. The rest of check
/// 7 follows them: where the file gives 0x2C11 or 0x2C28 for a case that
/// is within the top, these tests pass it on. Kinds 5 and 6 under rule
/// version 18 are refused at decoding.
#[test]
fn check_7s_top() {
    let f = file();
    let (r18, r19) = (rules18(), rules19());
    let cases = f["authVersionTop"].as_array().unwrap();
    let mut far = 0;
    for c in cases {
        let name = s(&c["case"]);
        let kind = u16::try_from(n(&c["kind"])).unwrap();
        let rules = match n(&c["ruleVersion"]) {
            18 => &r18,
            19 => &r19,
            v => panic!("a rule version the file doesn't use: {v}"),
        };
        let mut expect = want(c);
        let answer = if c.get("authVersion").is_none() {
            assert!(matches!(kind, 5 | 6) && rules.version == 18, "{name}");
            let a = authorization0(&f);
            let bytes = match kind {
                5 => encode_by_delegate_item(&a, 1),
                _ => encode_grant_by_delegate_item(&grant0(&f), 1),
            };
            got(decode_auth_item_under(&bytes.unwrap(), rules).map(|_| ()))
        } else {
            let grant = matches!(kind, 2 | 6);
            let applied = c["applied"].as_u64();
            assert!(applied.is_some() || c["applied"].is_null(), "{name}");
            let r = check_auth_version_under(n(&c["authVersion"]), applied, grant, rules);
            let at = if grant { 2 } else { 3 };
            let later = |code: u16| code == codes::AUTH_KEYS || code == codes::AUTH_REF_BLOCK;
            if expect.is_err_and(|(code, _)| later(code)) {
                let flag = |k: &str| c[k].as_bool() == Some(true);
                assert!(flag("keysEmpty") || flag("refBlockOutOfReach"), "{name}");
                expect = Ok(());
            }
            got(r.map_err(|r| Reject::field(r.code, at, r.detail & 0xFFFF)))
        };
        far += usize::from(expect.is_err_and(|(code, _)| code == AUTH_VERSION_FAR));
        assert_eq!(answer, expect, "{name}");
    }
    assert!(cases.len() >= 40 && far >= 12, "{} cases, {far} over the top", cases.len());
    // The top itself, and its first part, at the edges.
    let top = |av: u64, applied: Option<u64>, grant: bool| check_auth_version_under(av, applied, grant, &r19);
    assert_eq!(top(7 + AUTH_VERSION_TOP, Some(7), false), Ok(()));
    assert_eq!(top(8 + AUTH_VERSION_TOP, Some(7), false), Err(Reject::field(AUTH_VERSION_FAR, 3, 0)));
    assert_eq!(top(u64::MAX, Some(u64::MAX - 1), true), Ok(()));
    assert_eq!(top(0, None, true), Ok(()));
    assert_eq!(top(0, None, false), Err(Reject::field(codes::AUTH_VERSION, 3, 0)));
    assert_eq!(check_auth_version_under(u64::MAX, Some(7), false, &r18), Ok(()), "rule version 18");
}

/// A kind 5 or kind 6 item's row is its earlier kind's and one read, the
/// WalletDelegate record: 78,400 + 3,700 = 82,100 RU. AUTH's state work
/// is then at most 18,744,200 RU at 16 keys and 61,436,700 at 64.
#[test]
fn a_delegates_row_and_auths_bounds() {
    let f = file();
    let p = &f["prices"];
    let a = rules19().prices().auth();
    // Kinds 1 and 2: the item's row, AuthSource's read and write and the
    // TDH header's read (rule version 2), and the wallet's record's read
    // (rule version 12).
    let row = work::auth_work_bound_joined_at(a, 0, 0, 0, 0) + a.read();
    assert_eq!(row, n(&p["authItem"]));
    let by_delegate = row + a.read();
    assert_eq!(by_delegate, n(&p["authItemDelegate"]));
    // Eight items, each its row, 16 wallets' cap reads and `walked` old
    // entries, and the `keys` they name and take between them.
    let state = |row: u64, walked: u64, keys: u64| {
        8 * (row + 16 * a.bound_wallet() + walked * a.bound_walked()) + keys * (a.bound_named() + a.bound_taken())
    };
    assert_eq!((state(row, 48, 34), state(row, 192, 59)), (18_714_600, 61_407_100));
    let w = &p["authStateWorkDelegate"];
    assert_eq!(state(by_delegate, 48, 34), n(&w["at16Keys"]));
    assert_eq!(state(by_delegate, 192, 59), n(&w["at64Keys"]));
    assert!(state(by_delegate, 48, 34) <= 19_900_000 && state(by_delegate, 192, 59) <= 61_920_300);
}
