//! `validator identity`: what the command line reads and writes, on
//! made-up answers of the validator's identity routes. Every wallet,
//! handle and id here is synthetic.

use super::*;
use crate::api_client::tests::{answer, serve_routes};
use serde_json::json;

const W1: &str = "0x5eed000000000000000000000000000000000001";
const W2: &str = "0x5eed000000000000000000000000000000000002";
const W3: &str = "0x5eed000000000000000000000000000000000003";
const PID: &str = "0xa000000000000000000000000000000000000000000000000000000000000001";

/// Two made-up wallets' secrets: the identity's and a joining one.
const SECRET_A: [u8; 32] = [0x11; 32];
const SECRET_B: [u8; 32] = [0x22; 32];

fn addr(secret: &[u8; 32]) -> String {
    keys::eip712::address_of_secret(secret).unwrap().to_string().to_ascii_lowercase()
}

fn sig(secret: &[u8; 32], tx_id: &str) -> String {
    let d = word32(tx_id).unwrap();
    hex_bytes(&keys::eip712::sign(secret, &d).unwrap())
}

#[test]
fn who_is_a_wallet_an_id_or_a_handle() {
    assert_eq!(who_of(&W1.to_ascii_uppercase().replacen("0X", "0x", 1)).unwrap(), Who::Wallet(W1.into()));
    assert_eq!(who_of(PID).unwrap(), Who::Principal(PID.into()));
    assert_eq!(who_of("@SAMPLE_HOLDER").unwrap(), Who::Handle("sample_holder".into()));
    assert_eq!(Who::Handle("sample_holder".into()).route(), "identities/by-handle/sample_holder");
    assert_eq!(Who::Wallet(W1.into()).route(), format!("identities/by-wallet/{W1}"));
    for bad in ["ab", "0x12", "a handle", "sixteen_letters_", ""] {
        assert!(who_of(bad).is_err(), "{bad}");
    }
    assert!(address_of("0x0000000000000000000000000000000000000000", "--wallet").is_err());
}

#[test]
fn use_cases_and_collections_are_nftdelegations() {
    assert_eq!(use_case_of("2").unwrap(), 2);
    assert_eq!(use_case_of("minting").unwrap(), 2);
    assert_eq!(use_case_of("Primary").unwrap(), 997);
    assert_eq!(use_case_of("998").unwrap(), 998);
    for bad in ["0", "18", "999", "consolidation", "x"] {
        assert!(use_case_of(bad).is_err(), "{bad}");
    }
    assert_eq!(use_case_name(3), "Airdrops");
    assert_eq!(use_case_name(500), "Use case 500");
    assert_eq!(USE_CASES.len(), 19);
    assert_eq!(collection_of("any").unwrap(), ALL_COLLECTIONS);
    assert_eq!(collection_of("ALL").unwrap(), ALL_COLLECTIONS);
    assert_eq!(collection_of("memes").unwrap(), COLLECTIONS[1].2);
    assert_eq!(collection_of(W3).unwrap(), W3);
    assert!(collection_of("punks").is_err());
    assert_eq!(collection_name(&ALL_COLLECTIONS.to_ascii_uppercase().replacen("0X", "0x", 1)), "Any collection");
    assert_eq!(collection_name(W3), W3);
}

#[test]
fn token_ids_expiry_and_amounts_read_as_the_chain_keeps_them() {
    assert_eq!(token_of("1").unwrap(), format!("0x{}1", "0".repeat(63)));
    assert_eq!(token_of("256").unwrap(), format!("0x{}100", "0".repeat(61)));
    assert_eq!(token_of("0xFF").unwrap(), format!("0x{}ff", "0".repeat(62)));
    // 2^256 - 1 fits; 2^256 doesn't.
    let max = "115792089237316195423570985008687907853269984665640564039457584007913129639935";
    assert_eq!(token_of(max).unwrap(), format!("0x{}", "f".repeat(64)));
    assert!(token_of("115792089237316195423570985008687907853269984665640564039457584007913129639936").is_err());
    assert!(token_of("-1").is_err() && token_of("0x").is_err() && token_of("1.5").is_err());
    assert_eq!(expiry_of("never").unwrap(), NEVER);
    assert_eq!(expiry_of("2027-01-01").unwrap(), 1_798_761_600);
    assert!(expiry_of("soon").is_err());
    assert_eq!(expiry_text(NEVER), "no end");
    assert_eq!(expiry_text(1_798_761_600), "until 2027-01-01");
    assert_eq!(units_of("2", 18).unwrap(), 2_000_000_000_000_000_000);
    assert_eq!(units_of("0.5", 18).unwrap(), 500_000_000_000_000_000);
    assert_eq!(units_of("1,000.25", 18).unwrap(), 1_000_250_000_000_000_000_000);
    for bad in ["0", "", ".", "1.2.3", "-1", "1e3", "0.0000000000000000001"] {
        assert!(units_of(bad, 18).is_err(), "{bad}");
    }
    // A comma only groups thousands. 1,5 is never read as 15.
    assert_eq!(units_of("1,234,567", 0).unwrap(), 1_234_567);
    for bad in ["1,5", "0,5", "1,50", "1,0000", "1000,000", ",5", "1,", ",100", "1,,000", "1.5,0", "1,000,00.5"] {
        assert!(units_of(bad, 18).is_err(), "{bad}");
    }
    for (text, value) in [("500", 500), ("-20", -20), ("+5", 5), ("1,500", 1_500), ("-1,234,567", -1_234_567)] {
        assert_eq!(rating_of(text).unwrap(), value, "{text}");
    }
    assert_eq!(budget_of("10,000", "--rep-budget").unwrap(), 10_000);
    // A plus sign may stand before grouped digits, as before plain ones.
    for (text, value) in [("+1000", 1_000), ("+1,000", 1_000), ("+1,234,567", 1_234_567)] {
        assert_eq!(rating_of(text).unwrap(), value, "{text}");
        assert_eq!(budget_of(text, "--rep-budget").unwrap(), value as u128, "{text}");
    }
    for bad in ["1,5", "1,50", "1000,000", ",5", "5,", "1.5", "", "+", "+1,5", "+,100", "++5", "++1,000", "+-5", "-+5"]
    {
        assert!(rating_of(bad).is_err() && budget_of(bad, "--nic-budget").is_err(), "{bad}");
    }
    assert!(rating_of("-1,5").is_err() && rating_of("--5").is_err() && budget_of("-1", "--nic-budget").is_err());
    assert!(budget_of("-1,000", "--nic-budget").is_err() && rating_of("--1,000").is_err());
    assert_eq!(amount_text(1_234_567_000_000_000_000_000, 18), "1,234.56");
    assert_eq!(amount_text(9_999_999_999_999_999, 18), "0.00");
    assert_eq!(signed_text("-1234567"), "-1,234,567");
}

#[test]
fn a_signature_is_65_bytes_and_a_wallets_v_moves_up() {
    let base = format!("0x{}", "ab".repeat(64));
    assert_eq!(signature_of(&format!("{base}1b")).unwrap()[64], 27);
    assert_eq!(signature_of(&format!("{base}00")).unwrap()[64], 27);
    assert_eq!(signature_of(&format!("{base}01")).unwrap()[64], 28);
    assert!(signature_of(&format!("{base}05")).is_err());
    assert!(signature_of(&base).is_err());
    assert!(signature_of("0xzz").is_err());
}

#[test]
fn refusals_say_what_they_mean_and_keep_the_code() {
    assert_eq!(
        refusal_words("0x2101 ADDRESS_BOUND, detail 1"),
        "That wallet already belongs to an identity. (0x2101 ADDRESS_BOUND)"
    );
    assert!(refusal_words("0x210D IMPORT_RUNNING, detail 0").starts_with("Identities open when the import"));
    assert!(refusal_words("0x210E REJOIN_WAIT, detail 1").starts_with("That wallet left an identity too recently"));
    assert!(refusal_words("0x2110 LAST_WALLET, detail 0").contains("last wallet"));
    assert_eq!(refusal_words("something else"), "something else");
}

/// The draft a node gives for a join of W2 to PID, signed by W1.
fn join_draft(tx_id: &str, signer: &str, joiner: &str) -> J {
    json!({
        "txId": tx_id,
        "opType": 271,
        "opName": "IDENTITY_JOIN",
        "opVersion": 1,
        "typedData": {
            "domain": { "name": "6529 Chain", "version": "1", "salt": format!("0x{}", "42".repeat(32)) },
            "primaryType": "IdentityJoin",
            "types": {},
            "message": { "header": { "principal": PID, "maxFee": "1000" }, "body": { "wallet": joiner } },
        },
        "unsigned": "0x0102",
        "envelope": { "networkId": "0x42", "header": { "principal": PID, "expiresAt": "4102444800000" } },
        "signatures": [
            { "role": 0, "keyType": 1, "signer": signer },
            { "role": 4, "keyType": 1, "signer": joiner },
        ],
        "fee": { "maxWork": "1", "worst": "1", "maxFee": "2000000000000000", "sizeBytes": 300 },
        "readAt": 7,
    })
}

fn join_op(signer: &str, joiner: &str) -> Op {
    Op {
        op: "IDENTITY_JOIN".into(),
        principal: Some(PID.into()),
        signer: signer.into(),
        joiner: Some(joiner.into()),
        body: json!({ "wallet": joiner }),
        what: "add a wallet".into(),
        valid_ms: Some(JOIN_VALID_MS),
    }
}

#[test]
fn a_draft_is_checked_against_what_was_asked() {
    let tx = format!("0x{}", "7a".repeat(32));
    let op = join_op(W1, W2);
    assert!(check_draft(&op, &join_draft(&tx, W1, W2)).is_ok());
    // Another wallet joining, another signer, another identity, another
    // operation, no txId: each refused before any wallet sees it.
    assert!(check_draft(&op, &join_draft(&tx, W1, W3)).is_err());
    assert!(check_draft(&op, &join_draft(&tx, W3, W2)).is_err());
    let mut d = join_draft(&tx, W1, W2);
    d["envelope"]["header"]["principal"] = json!(format!("0x{}", "0".repeat(64)));
    assert!(check_draft(&op, &d).is_err());
    let mut d = join_draft(&tx, W1, W2);
    d["opName"] = json!("IDENTITY_REMOVE");
    assert!(check_draft(&op, &d).is_err());
    let mut d = join_draft(&tx, W1, W2);
    d["txId"] = json!("0x12");
    assert!(check_draft(&op, &d).is_err());
    // A body the typed data writes its own way still matches.
    assert!(same(&json!("64060588800"), &json!("64060588800")));
    assert!(same(&json!(2), &json!("2")) && same(&json!("2"), &json!(2)));
    assert!(same(&json!(W1.to_ascii_uppercase().replacen("0X", "0x", 1)), &json!(W1)));
    assert!(same(&json!([258, 1793]), &json!([258, 1793])));
    assert!(same(&json!([{ "kind": 4, "limit": "5" }]), &json!([{ "kind": 4, "assetId": "0x01", "limit": 5 }])));
    assert!(same(&json!(null), &json!("0")), "an absent optional is the chain's default");
    assert!(!same(&json!(2), &json!(3)) && !same(&json!([1]), &json!([1, 2])) && !same(&json!("a"), &json!(1)));
}

#[test]
fn a_join_holds_the_first_signature_until_the_second() {
    let (a, b) = (addr(&SECRET_A), addr(&SECRET_B));
    let tx = format!("0x{}", "3c".repeat(32));
    let mut f = DraftFile {
        kind: DRAFT_KIND.into(),
        what: "add a wallet".into(),
        op: "IDENTITY_JOIN".into(),
        signer: a.clone(),
        joiner: Some(b.clone()),
        draft: join_draft(&tx, &a, &b),
        signatures: Vec::new(),
        sent: None,
    };
    assert_eq!(f.missing(), vec![(ROLE_SIGNER, a.clone()), (ROLE_JOINER, b.clone())]);
    // The joining wallet first: it takes the joiner's role.
    assert_eq!(f.add(&sig(&SECRET_B, &tx)).unwrap(), (ROLE_JOINER, b.clone()));
    assert_eq!(f.missing(), vec![(ROLE_SIGNER, a.clone())]);
    // A wallet the draft doesn't need is refused, and nothing changes.
    let other = [0x33; 32];
    let e = f.add(&sig(&other, &tx)).unwrap_err();
    assert!(e.msg.contains(&addr(&other)) && e.msg.contains(&a), "{}", e.msg);
    // A signature over another draft recovers to someone else.
    assert!(f.add(&sig(&SECRET_A, &format!("0x{}", "3d".repeat(32)))).is_err());
    assert_eq!(f.add(&sig(&SECRET_A, &tx)).unwrap(), (ROLE_SIGNER, a.clone()));
    assert!(f.missing().is_empty());
    let body = f.submit_body();
    assert_eq!(body["unsigned"], "0x0102");
    let roles: Vec<u64> = body["signatures"].as_array().unwrap().iter().map(|s| s["role"].as_u64().unwrap()).collect();
    assert_eq!(roles, vec![0, 4], "the signer's first, then the joiner's");
    assert_eq!(f.expires_ms(), 4_102_444_800_000);
    // The file round-trips.
    let back: DraftFile = serde_json::from_str(&serde_json::to_string(&f).unwrap()).unwrap();
    assert_eq!(back, f);
}

fn identity_json() -> J {
    json!({
        "principalId": PID, "kind": "person", "status": "active", "createdHeight": 3,
        "handle": "sample_holder", "anchor": W1, "primary": W2, "primarySource": "delegation",
        "wallets": [W1, W2, W3], "profile": null,
        "rep": { "total": "1500", "raters": 3 }, "nic": { "total": "-20", "raters": 1 },
        "xtdh": "1234",
        "level": { "level": 8, "raw": "3500", "rep": "1500", "tdh": "2000", "tdhDay": 20780 },
    })
}

#[test]
fn show_says_the_identity_its_ratings_and_delegations() {
    let shown = Shown {
        identity: identity_json(),
        totals: json!({ "data": [
            { "matter": "rep", "category": { "id": "0xff", "name": null }, "total": "1500", "raters": 3 },
            { "matter": "rep", "category": { "id": "0x01", "name": "Builder" }, "total": "1000", "raters": 2 },
            { "matter": "rep", "category": { "id": "0x02", "name": "Art" }, "total": "500", "raters": 1 },
            { "matter": "nic", "category": { "id": "0x00", "name": null }, "total": "-20", "raters": 1 },
        ] }),
        delegations: vec![json!({
            "scope": "identity", "holder": PID, "collection": ALL_COLLECTIONS, "delegate": W2, "useCase": 997,
            "allTokens": true, "tokenId": format!("0x{}", "0".repeat(64)), "expiry": NEVER.to_string(),
            "expired": false, "source": "set",
        })],
        wallet_delegations: vec![json!({
            "scope": "wallet", "holder": W1, "collection": COLLECTIONS[1].2, "delegate": W3, "useCase": 2,
            "allTokens": false, "tokenId": format!("0x{}7", "0".repeat(63)), "expiry": "1798761600",
            "expired": false, "source": "imported",
        })],
        balance: 2_500_000_000_000_000_000,
        holdings: None,
        rules_v7: false,
        marks: None,
        own_wallet: Some(W1.into()),
    };
    let text = render(&shown, "$fake6529", 18);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines[0], "Identity sample_holder");
    // A level is REP and TDH (rule version 6): no xTDH in it, even where
    // the identity carries a frozen xTDH.
    assert!(text.contains("  level       8   (3,500 = REP 1,500 + TDH 2,000)\n"), "{text}");
    assert!(!text.to_ascii_lowercase().contains("xtdh"), "{text}");
    assert!(text.contains("  wallets     3 of 16\n"), "{text}");
    assert!(text.contains(&format!("    {W1}  this validator's wallet\n")), "{text}");
    assert!(text.contains(&format!("    {W2}  primary\n")), "{text}");
    assert!(text.contains("  balance     2.50 $fake6529  (pays the fees of its changes)\n"), "{text}");
    // Rule version 7: each wallet once, with what it holds; the first
    // wallet marked from `anchor` (not `primary`); what they hold together,
    // and what is left in the identity when anything is; no balance that
    // pays fees.
    let mut seven = shown.clone();
    seven.rules_v7 = true;
    let holdings = |left: &str| {
        json!({ "total": "12750000000000000000", "identity": left, "wallets": [
            { "address": W1, "amount": "10000000000000000000" },
            { "address": W2, "amount": "2500000000000000000" },
            { "address": W3, "amount": "0" },
        ] })
    };
    seven.holdings = Some(holdings("250000000000000000"));
    let t7 = render(&seven, "$fake6529", 18);
    let want = format!(
        "  wallets     3 of 16\n    {W1}  10.00 $fake6529  first wallet, this validator's wallet\n    {W2}  2.50 \
         $fake6529  primary\n    {W3}  0.00 $fake6529\n  holds       12.75 $fake6529, of which 0.25 $fake6529 left \
         over in the identity\n"
    );
    assert!(t7.contains(&want), "{t7}");
    let holds = t7.split("  holds").nth(1).and_then(|r| r.split("\nREP").next()).unwrap_or("");
    assert!(!holds.contains("0x"), "each wallet once, on its own line: {t7}");
    assert!(!t7.contains("balance") && !t7.contains("pays the fees"), "{t7}");
    seven.holdings = Some(holdings("0"));
    let t7 = render(&seven, "$fake6529", 18);
    assert!(t7.contains("  holds       12.75 $fake6529\n") && !t7.contains("left over"), "{t7}");
    // A wallet joined at the newest block, not final yet: listed with its
    // amount, as the amounts were read; one left since isn't.
    let w4 = "0x5eed000000000000000000000000000000000004";
    seven.holdings = Some(json!({ "total": "3000000000000000000", "identity": "0", "wallets": [
        { "address": W1, "amount": "1000000000000000000" },
        { "address": w4, "amount": "2000000000000000000" },
    ] }));
    let t7 = render(&seven, "$fake6529", 18);
    let want = format!(
        "  wallets     2 of 16\n    {W1}  1.00 $fake6529  first wallet, this validator's wallet\n    {w4}  2.00 \
         $fake6529\n  holds       3.00 $fake6529\n"
    );
    assert!(t7.contains(&want), "{t7}");
    // The marks come from the identity at the newest block when it is
    // given: there W1 left and the first wallet is now w4, its primary too.
    seven.marks = Some(json!({ "anchor": w4, "primary": w4, "wallets": [w4] }));
    seven.own_wallet = Some(w4.into());
    let t7 = render(&seven, "$fake6529", 18);
    let want =
        format!("    {W1}  1.00 $fake6529\n    {w4}  2.00 $fake6529  first wallet, primary, this validator's wallet\n");
    assert!(t7.contains(&want), "{t7}");
    // Under rule version 6 no first wallet is marked.
    assert!(!text.contains("first wallet"), "{text}");
    assert!(text.contains("REP 1,500 from 3 raters\n  Builder  1,000\n  Art      500\n"), "{text}");
    assert!(text.contains("NIC -20 from 1 rater\n"), "{text}");
    assert!(text.contains("Delegations (2)\n"), "{text}");
    assert!(
        text.contains(&format!("  Primary Address for Any collection: {W2} no end, this identity, set on the chain\n")),
        "{text}"
    );
    assert!(
        text.contains(&format!(
            "  Minting / Allowlist for The Memes, token 0x{}7: {W3} until 2027-01-01, wallet {W1}, imported\n",
            "0".repeat(63)
        )),
        "{text}"
    );
    // No level read yet, no handle, no delegations.
    let mut bare = shown.clone();
    bare.identity["level"] = J::Null;
    bare.identity["handle"] = J::Null;
    bare.delegations.clear();
    bare.wallet_delegations.clear();
    let text = render(&bare, "$fake6529", 18);
    assert!(text.starts_with("Identity with no handle\n"));
    assert!(text.contains("level       not read yet"));
    assert!(text.contains("Delegations (0)\n  none\n"));
}

#[test]
fn a_transactions_state_in_words() {
    assert!(!tx_words(None).1);
    assert!(tx_words(None).0.contains("doesn't know"));
    let result = json!({ "code": "0x2110", "name": "LAST_WALLET", "detail": 0 });
    let at = |status: &str| json!({ "data": { "status": status, "height": 12345, "result": result } });
    assert_eq!(tx_words(Some(&at("pending"))), ("Waiting for a block in this validator's pool.".into(), false));
    assert_eq!(tx_words(Some(&at("in_block"))), ("In block 12,345. Final in about 10 minutes.".into(), false));
    assert_eq!(tx_words(Some(&at("final"))), ("Final, in block 12,345.".into(), true));
    let (w, done) = tx_words(Some(&at("failed")));
    assert!(done && w.starts_with("It failed in block 12,345 and paid its fee: An identity's last wallet"), "{w}");
}

fn ops_answer(with_identities: bool) -> Vec<u8> {
    let mut ops = vec![json!({ "opType": 1537, "name": "BALANCE_TRANSFER" })];
    if with_identities {
        ops.push(json!({ "opType": 271, "name": "IDENTITY_JOIN" }));
    }
    let rv = if with_identities { 6 } else { 5 };
    let asset = format!("0x{}", "c1".repeat(32));
    let v = json!({ "read": null, "data": { "ruleVersion": rv, "currencyAsset": asset, "ops": ops } });
    answer(200, &v.to_string())
}

fn membership_answer(next: u64, count: u64) -> Vec<u8> {
    let v = json!({ "data": { "import": { "next": next, "count": count, "completed": count > 0 && next == count } } });
    answer(200, &v.to_string())
}

const CHAIN: &str = r#"{"currency":{"symbol":"$fake6529","decimals":18}}"#;

#[test]
fn identities_open_only_with_row_6_and_the_import_done() {
    let state = |routes: Vec<(String, Vec<u8>)>| {
        let (url, _) = serve_routes("tok", routes);
        open_state(&Api::new(&url, "tok").unwrap()).unwrap()
    };
    assert_eq!(state(vec![]), IdState::NoChain);
    let chain = ("/api/v1/chain".to_string(), answer(200, CHAIN));
    assert_eq!(
        state(vec![chain.clone(), ("/api/v1/chain/id/ops".into(), ops_answer(false))]),
        IdState::NotYet { rule_version: 5 }
    );
    let importing = state(vec![
        chain.clone(),
        ("/api/v1/chain/id/ops".into(), ops_answer(true)),
        ("/api/v1/chain/id/membership".into(), membership_answer(25, 100)),
    ]);
    assert_eq!(importing, IdState::Importing { next: 25, count: 100 });
    assert_eq!(
        closed_words(&importing).unwrap(),
        "Identities open when the import of 6529.io's identities finishes (25% done)."
    );
    let open = state(vec![
        chain,
        ("/api/v1/chain/id/ops".into(), ops_answer(true)),
        ("/api/v1/chain/id/membership".into(), membership_answer(100, 100)),
    ]);
    assert_eq!(open, IdState::Open { currency: format!("0x{}", "c1".repeat(32)) });
    assert!(closed_words(&open).is_none());
}

/// A join drafted through the validator, written with its typed data,
/// signed by both wallets in turn and sent.
#[test]
fn a_join_drafts_signs_twice_and_sends() {
    let (a, b) = (addr(&SECRET_A), addr(&SECRET_B));
    let tx = format!("0x{}", "5f".repeat(32));
    let draft = json!({ "read": null, "data": join_draft(&tx, &a, &b) });
    let sent = json!({ "read": null, "data": { "txId": tx, "accepted": true, "eligibleAt": 1, "opType": 271 } });
    let (url, rx) = serve_routes(
        "tok",
        vec![
            ("/api/v1/chain/id/draft".into(), answer(200, &draft.to_string())),
            ("/api/v1/chain/id/submit".into(), answer(200, &sent.to_string())),
            ("/api/v1/chain".into(), answer(200, CHAIN)),
            (format!("/api/v1/chain/account/{PID}"), answer(200, r#"{"available":"500000000000000000"}"#)),
        ],
    );
    let api = Api::new(&url, "tok").unwrap();
    let dir = std::env::temp_dir().join(format!("validator-identity-join-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let out = dir.join("join.json");
    let p = Parsed { values: vec![("--out".into(), out.display().to_string())], ..Parsed::default() };
    let path = draft_to(&p, &api, join_op(&a, &b), false).unwrap();
    assert_eq!(path, out);
    let typed: J = serde_json::from_slice(&std::fs::read(dir.join("join.typed.json")).unwrap()).unwrap();
    assert_eq!(typed["primaryType"], "IdentityJoin");
    let mut f = load(&out).unwrap();
    assert_eq!(f.missing().len(), 2);
    f.add(&sig(&SECRET_A, &tx)).unwrap();
    save(&out, &f).unwrap();
    // Kept: the second wallet signs later, from the file.
    let mut f = load(&out).unwrap();
    assert_eq!(f.missing(), vec![(ROLE_JOINER, b.clone())]);
    f.add(&sig(&SECRET_B, &tx)).unwrap();
    send(&api, &out, &mut f, false).unwrap();
    assert_eq!(load(&out).unwrap().sent.as_deref(), Some(tx.as_str()));
    let asked: Vec<String> = rx.try_iter().collect();
    assert!(asked.contains(&"POST /api/v1/chain/id/draft HTTP/1.1".to_string()), "{asked:?}");
    assert!(asked.contains(&"POST /api/v1/chain/id/submit HTTP/1.1".to_string()), "{asked:?}");
    assert!(asked.iter().all(|l| l.contains(" /api/v1/")), "only the validator's own API: {asked:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A draft that names another wallet than the one asked for is never
/// written.
#[test]
fn a_draft_for_something_else_is_never_written() {
    let tx = format!("0x{}", "6e".repeat(32));
    let draft = json!({ "read": null, "data": join_draft(&tx, W1, W3) });
    let (url, _) = serve_routes("tok", vec![("/api/v1/chain/id/draft".into(), answer(200, &draft.to_string()))]);
    let api = Api::new(&url, "tok").unwrap();
    let dir = std::env::temp_dir().join(format!("validator-identity-else-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let out = dir.join("join.json");
    let p = Parsed { values: vec![("--out".into(), out.display().to_string())], ..Parsed::default() };
    let e = draft_to(&p, &api, join_op(W1, W2), false).unwrap_err();
    assert!(e.msg.contains("drafted something else"), "{}", e.msg);
    assert!(!out.exists());
    // The chain's refusal of a draft, in words.
    let refused =
        json!({ "read": null, "error": { "code": "inadmissible", "message": "0x210D IMPORT_RUNNING, detail 0" } });
    let (url, _) = serve_routes("tok", vec![("/api/v1/chain/id/draft".into(), answer(422, &refused.to_string()))]);
    let e = draft_to(&p, &Api::new(&url, "tok").unwrap(), join_op(W1, W2), false).unwrap_err();
    assert!(e.msg.starts_with("Identities open when the import"), "{}", e.msg);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_grants_id_comes_from_its_operation() {
    let tx = format!("0x{}", "12".repeat(32));
    let g = grant_id_of(&tx).unwrap();
    assert_eq!(g.len(), 66);
    assert_eq!(g, hex_bytes(&chain_tx::ids::object_id(&word32(&tx).unwrap(), 0, chain_tx::ids::kind::CAPABILITY)));
    assert!(grant_id_of("0x12").is_none());
}

#[test]
fn the_typed_datas_file_sits_beside_the_draft() {
    assert_eq!(
        typed_name(Path::new("d/identity-join-1a2b3c4d.json")),
        Path::new("d/identity-join-1a2b3c4d.typed.json")
    );
}

/// A wallet out of every identity joins another once the chain's rejoin
/// wait is over (a day at row 6, whatever the chain says), and the one it
/// left at once.
#[test]
fn a_removed_wallet_waits_the_chains_rejoin_wait_for_another_identity() {
    let left_ms: u64 = 1_800_000_000_000;
    let m = json!({ "wallet": W2, "principalId": null, "leftAt": { "leftMs": left_ms, "from": PID } });
    let (hour, day) = (3_600_000, 86_400_000);
    assert_eq!(REJOIN_WAIT_DEFAULT_MS, day, "row 6's rejoinWaitMs");
    let when = rejoin_from(&m, None, left_ms + hour, day).expect("waiting");
    assert_eq!(when, common::time_of((left_ms + day) / 1000));
    let other = format!("0x{}", "b".repeat(64));
    assert!(rejoin_from(&m, Some(&other), left_ms + 23 * hour, day).is_some());
    assert!(rejoin_from(&m, Some(PID), left_ms + hour, day).is_none(), "its own identity at once");
    assert!(rejoin_from(&m, Some(&other), left_ms + day, day).is_none(), "the day is over");
    // the wait is the chain's: a longer one keeps it waiting
    assert!(rejoin_from(&m, Some(&other), left_ms + 2 * day, 30 * day).is_some());
    assert!(rejoin_from(&json!({ "wallet": W2, "principalId": null, "leftAt": null }), None, left_ms, day).is_none());
    assert!(rejoin_from(&json!({ "wallet": W2, "principalId": PID, "wallets": [W2] }), None, left_ms, day).is_none());
    assert_eq!(wait_words(day), "a day");
    assert_eq!(wait_words(30 * day), "30 days");
    assert_eq!(wait_words(hour), "an hour");
    assert_eq!(wait_words(6 * hour), "6 hours");
    assert_eq!(wait_words(90 * 60_000), "90 minutes");
    assert_eq!(wait_words(60_000), "a minute");
}

/// A join stays signable for 23 hours by default and at most: the chain
/// refuses a draft whose window passes a day (row 6's maxValidityMs), and
/// the node's draft starts the window a minute or more early (never more
/// than a day before its end).
#[test]
fn a_joins_window_fits_inside_the_chains_day() {
    assert_eq!(JOIN_VALID_MS, 23 * 3_600_000);
    assert_eq!(hours_ms("1").unwrap(), 3_600_000);
    assert_eq!(hours_ms(" 23 ").unwrap(), JOIN_VALID_MS);
    assert!(hours_ms("23").unwrap() + DRAFT_EARLY_MS < chain_tx::rules::DAY_MS);
    let e = hours_ms("24").unwrap_err();
    assert_eq!(e.msg, "A join stays signable for at most 23 hours.");
    assert_eq!(hours_ms("168").unwrap_err().msg, e.msg);
    for bad in ["0", "-1", "1.5", "a day", ""] {
        assert!(hours_ms(bad).is_err(), "{bad}");
    }
}

/// A session key's grant lives its `--days` from its own notBefore, a
/// minute before this computer's time: at `--days 365` exactly the chain's
/// longest lifetime, so chain-tx's grant rules take it with the draft's
/// header starting hours earlier (a head behind the node's clock), where
/// the same end with a body notBefore of 0, measured from that header, is
/// refused (field 10). More days are capped.
#[test]
fn a_session_grant_lives_its_days_from_its_own_start() {
    use chain_tx::codes::{Reject, FIELD_RULE};
    use chain_tx::ops::{budget, BudgetLimit, CapabilityGrant, Op, ACCEPT_NONE, GRANTEE_KEY};
    let now = 1_800_000_000_000;
    let rules = chain_tx::rules::Rules::with_later_ops([0; 32]);
    let most = rules.max_session_lifetime_ms;
    let start = now - SESSION_EARLY_MS;
    assert_eq!(session_window(now, 365), (start, start + most));
    assert_eq!(session_window(now, 30), (start, start + 30 * 86_400_000));
    assert_eq!(session_window(now, 366), (start, start + most));
    // RFC 8032's first test key, a key a grant can enroll.
    let pk = word32("0xd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a").unwrap();
    let (not_before, expires_at) = session_window(now, 365);
    let grant = CapabilityGrant {
        grantee_kind: GRANTEE_KEY,
        grantee: chain_tx::ids::key_id(2, &pk),
        grantee_key_type: 2,
        grantee_public_key: pk.to_vec(),
        ops: vec![chain_tx::ops::code::PROFILE_REPLACE],
        flags: 0,
        scopes: Vec::new(),
        budgets: vec![BudgetLimit { kind: budget::FEE, asset_id: rules.currency_asset, limit: 1 }],
        not_before,
        expires_at,
        accept_mode: ACCEPT_NONE,
    };
    let header =
        chain_tx::header::TxHeader { principal: [9; 32], not_before: now - 5 * 3_600_000, ..Default::default() };
    assert_eq!(Op::CapabilityGrant(grant.clone()).check(&header, &rules), Ok(()));
    let from_header = Op::CapabilityGrant(CapabilityGrant { not_before: 0, ..grant });
    assert_eq!(from_header.check(&header, &rules), Err(Reject::field(FIELD_RULE, 10, 0)));
}

/// `identity remove` takes out the signing wallet alone: `--remove` naming
/// another wallet is refused before the identity is read or anything
/// drafted, in plain words that say what to do; the node's refusal, if one
/// came, says the same.
#[test]
fn a_wallet_removes_only_itself() {
    let me = "0x5eed00000000000000000000000000000000a1b2";
    let other = "0x3c9e0000000000000000000000000000000071d4";
    let p = |w: &str| Parsed { values: vec![("--remove".into(), w.into())], ..Parsed::default() };
    assert_eq!(leaving_wallet(&p(me), me).unwrap(), me);
    assert_eq!(leaving_wallet(&p("0x5EED00000000000000000000000000000000A1B2"), me).unwrap(), me);
    let e = leaving_wallet(&p(other), me).unwrap_err();
    assert_eq!(e.code, Fail::usage("").code);
    assert_eq!(
        e.msg,
        format!(
            "{other} isn't the signing wallet, {me}. This command removes the signing wallet. \
             Sign with the wallet you want to remove (--wallet {other})."
        )
    );
    assert!(leaving_wallet(&Parsed::default(), me).is_err());
    let want = "Sign this request with the wallet you want to remove.";
    let words = refusal_words(&format!("0x2112 REMOVE_NOT_SELF, detail 65536: {want}"));
    assert!(words.starts_with(want), "{words}");
}

// ------------------------------------------------------------ rule version 7's money

fn asset() -> String {
    format!("0x{}", "c1".repeat(32))
}

/// The node's draft of a BALANCE_TRANSFER of 1 from `signer`'s address
/// account to `to`, a recipient of kind `kind`, at rule version `rv`.
fn transfer_draft(tx_id: &str, signer: &str, rv: u64, kind: u64, to: &str) -> J {
    let zero = format!("0x{}", "0".repeat(64));
    json!({
        "txId": tx_id,
        "opType": 1537,
        "opName": "BALANCE_TRANSFER",
        "opVersion": 1,
        "typedData": {
            "domain": { "name": "6529 Chain", "version": "1", "salt": format!("0x{}", "42".repeat(32)) },
            "primaryType": "BalanceTransfer",
            "types": {},
            "message": {
                "header": { "principal": zero, "maxFee": "1000" },
                "body": {
                    "assetId": asset(), "amount": "1000000000000000000", "recipientKind": kind, "recipient": to,
                    "memo": zero,
                },
            },
        },
        "unsigned": "0x0102",
        "envelope": {
            "networkId": "0x42",
            "header": { "principal": zero, "expiresAt": "4102444800000", "ruleVersion": rv },
        },
        "signatures": [{ "role": 0, "keyType": 1, "signer": signer }],
        "fee": { "maxWork": "1", "worst": "1", "maxFee": "10000000000000000", "sizeBytes": 200 },
        "feePayer": { "kind": "wallet", "account": signer },
        "readAt": 7,
    })
}

/// A validator's answers at rule version `rv` (`None`: a node whose
/// `GET /chain` doesn't say), its draft `draft`.
fn money_routes(rv: Option<u64>, draft: &J) -> Vec<(String, Vec<u8>)> {
    let mut chain = json!({ "currency": { "symbol": "$fake6529", "decimals": 18 } });
    if let Some(v) = rv {
        chain["rule_version"] = json!(v);
    }
    let alpha = json!({ "read": null, "data": { "principalId": PID, "handle": "alpha" } });
    let sent = json!({ "read": null, "data": { "txId": draft["txId"], "accepted": true, "eligibleAt": 1 } });
    vec![
        ("/api/v1/chain".into(), answer(200, &chain.to_string())),
        (format!("/api/v1/chain/id/identities/by-wallet/{W1}?at=head"), answer(200, &alpha.to_string())),
        ("/api/v1/chain/id/draft".into(), answer(200, &json!({ "read": null, "data": draft }).to_string())),
        ("/api/v1/chain/id/submit".into(), answer(200, &sent.to_string())),
    ]
}

fn posts(rx: &std::sync::mpsc::Receiver<String>) -> Vec<String> {
    rx.try_iter().filter(|l| l.starts_with("POST ")).collect()
}

#[test]
fn handle_lookups_require_the_whole_canonical_name_before_drafting() {
    let route = |name: &str| format!("/api/v1/chain/id/identities/by-handle/{name}");
    let head = |name: &str| format!("{}?at=head", route(name));
    let reply = |handle: J| answer(200, &json!({ "data": { "principalId": PID, "handle": handle } }).to_string());
    // Rule 6 keeps the legacy fund path open. Ratings use the same head lookup.
    let mut routes = money_routes(Some(6), &J::Null);
    for (requested, returned) in [("test_123", "t-test_123"), ("t-test_123", "test_123")] {
        routes.push((route(requested), reply(json!(requested))));
        routes.push((head(requested), reply(json!(returned))));
    }
    routes.push((head("t-other_12"), reply(J::Null)));
    routes.push((head("ordinary"), answer(200, &json!({ "data": { "principalId": PID } }).to_string())));
    routes.push((head("t-valid_13"), reply(json!("t-valid_12"))));
    routes.push((head("t-valid_12"), reply(json!("t-valid_12"))));
    routes.push((format!("/api/v1/chain/id/identities/{PID}?at=head"), reply(J::Null)));
    let (url, rx) = serve_routes("tok", routes);
    let api = Api::new(&url, "tok").unwrap();
    for name in ["T-test_123", "TEST_123"] {
        let who = who_of(name).unwrap();
        assert_eq!(who.lookup(&api, "").unwrap().unwrap()["data"]["principalId"], PID);
        let p = Parsed {
            values: vec![("--wallet".into(), W1.into()), ("--to".into(), name.into()), ("--amount".into(), "1".into())],
            ..Parsed::default()
        };
        assert_eq!(
            fund(&p, &api, &asset()).unwrap_err().msg,
            format!("The validator did not confirm {}.", who.words())
        );
    }
    for name in ["t-other_12", "ordinary", "t-valid_13"] {
        assert!(who_of(name).unwrap().target(&api).unwrap_err().msg.contains("did not confirm"));
    }
    assert_eq!(who_of("T-VALID_12").unwrap().target(&api).unwrap()["data"]["handle"], "t-valid_12");
    assert_eq!(who_of(W1).unwrap().target(&api).unwrap()["data"]["handle"], "alpha");
    assert_eq!(who_of(PID).unwrap().target(&api).unwrap()["data"]["principalId"], PID);
    assert!(who_of("nobody").unwrap().lookup(&api, "").unwrap().is_none());
    assert!(posts(&rx).is_empty());
}

/// P61 1.15, 6.3: from rule version 7 nothing goes into an identity.
/// `identity fund`, `identity draft` of a transfer to a PRINCIPAL recipient
/// (its kind written any way the draft takes it) and the sending of one
/// drafted before are refused in the same words, before anything is
/// drafted, written or sent. Rule version 6, and a node that doesn't say,
/// go on as before; a transfer to a wallet's address is drafted at every
/// rule version.
#[test]
fn from_rule_version_7_nothing_is_sent_into_an_identity() {
    let dir = std::env::temp_dir().join(format!("validator-identity-rv7-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let out = dir.join("fund.json");
    let typed = dir.join("fund.typed.json");
    let tx = format!("0x{}", "7c".repeat(32));
    let into = |rv: u64| transfer_draft(&tx, W1, rv, 1, PID);
    let api = |rv: Option<u64>, draft: &J| {
        let (url, rx) = serve_routes("tok", money_routes(rv, draft));
        (Api::new(&url, "tok").unwrap(), rx)
    };
    let flags = |more: &[(&str, String)]| {
        let mut values = vec![("--wallet".to_string(), W1.to_string()), ("--out".into(), out.display().to_string())];
        values.extend(more.iter().map(|(k, v)| ((*k).to_string(), v.clone())));
        Parsed { values, switches: vec!["--json".into(), "--no-identity".into()], ..Parsed::default() }
    };
    let fund_p = flags(&[("--amount", "1".into())]);
    let clear = || {
        let _ = std::fs::remove_file(&out);
        let _ = std::fs::remove_file(&typed);
    };

    // Rule version 6, and a node that doesn't say: `identity fund` drafts.
    for rv in [Some(6), None] {
        let (a, rx) = api(rv, &into(6));
        fund(&fund_p, &a, &asset()).unwrap();
        assert_eq!(posts(&rx), vec!["POST /api/v1/chain/id/draft HTTP/1.1".to_string()], "rule version {rv:?}");
        assert!(out.exists() && typed.exists(), "rule version {rv:?}");
        clear();
    }
    // The ruled words, word for word.
    assert_eq!(NO_FUND_WORDS, "Identities don't hold money; send to one of its wallets.");
    // Rule version 7 and on: refused before the identity is read, nothing
    // drafted or written. Under 6 the identity is read first.
    let (a, rx) = api(Some(6), &into(6));
    fund(&fund_p, &a, &asset()).unwrap();
    let by_wallet = format!("GET /api/v1/chain/id/identities/by-wallet/{W1}?at=head HTTP/1.1");
    assert!(rx.try_iter().any(|l| l == by_wallet));
    clear();
    for rv in [7, 8] {
        let (a, rx) = api(Some(rv), &into(rv));
        let e = fund(&fund_p, &a, &asset()).unwrap_err();
        assert_eq!(
            (e.code, e.msg.as_str()),
            (Fail::failed("").code, "Identities don't hold money; send to one of its wallets."),
            "rule version {rv}"
        );
        let asked: Vec<String> = rx.try_iter().collect();
        assert_eq!(asked, vec!["GET /api/v1/chain HTTP/1.1".to_string()], "rule version {rv}: the rule version alone");
        assert!(!out.exists() && !typed.exists());
    }

    // `identity draft --op BALANCE_TRANSFER` to an identity, its kind as a
    // number, digits or hex: refused at 7. Drafted at 6.
    let body = |kind: J, to: &str| {
        json!({ "assetId": asset(), "amount": "1000000000000000000", "recipientKind": kind, "recipient": to })
            .to_string()
    };
    let draft_p = |kind: J| flags(&[("--op", "balance_transfer".into()), ("--body", body(kind, PID))]);
    for kind in [json!(1), json!("1"), json!("0x01")] {
        let (a, rx) = api(Some(7), &into(7));
        assert_eq!(draft_op(&draft_p(kind.clone()), &a).unwrap_err().msg, NO_FUND_WORDS, "{kind}");
        assert!(posts(&rx).is_empty() && !out.exists(), "{kind}");
    }
    let (a, rx) = api(Some(6), &into(6));
    draft_op(&draft_p(json!(1)), &a).unwrap();
    assert_eq!(posts(&rx).len(), 1);
    clear();
    // To one of its wallets' addresses: drafted at rule version 7.
    let word = format!("0x{}{}", "0".repeat(24), &W2[2..]);
    let p = flags(&[("--op", "BALANCE_TRANSFER".into()), ("--body", body(json!(2), &word))]);
    let (a, rx) = api(Some(7), &transfer_draft(&tx, W1, 7, 2, &word));
    draft_op(&p, &a).unwrap();
    assert_eq!(posts(&rx).len(), 1);
    clear();

    // A transfer into an identity drafted under rule version 6: sent at 6,
    // refused at 7 before it is sent.
    let file = DraftFile {
        kind: DRAFT_KIND.into(),
        what: "send 1.00 $fake6529 to alpha".into(),
        op: "BALANCE_TRANSFER".into(),
        signer: W1.into(),
        joiner: None,
        draft: into(6),
        signatures: Vec::new(),
        sent: None,
    };
    let (a, rx) = api(Some(7), &into(6));
    let mut f = file.clone();
    assert_eq!(send(&a, &out, &mut f, false).unwrap_err().msg, NO_FUND_WORDS);
    assert!(posts(&rx).is_empty() && f.sent.is_none() && !out.exists());
    let (a, rx) = api(Some(6), &into(6));
    let mut f = file;
    send(&a, &out, &mut f, false).unwrap();
    assert_eq!(posts(&rx), vec!["POST /api/v1/chain/id/submit HTTP/1.1".to_string()]);
    assert_eq!(f.sent.as_deref(), Some(tx.as_str()));

    // What counts as into an identity.
    assert!(into_identity("BALANCE_TRANSFER", &json!({ "recipientKind": 1 })));
    assert!(!into_identity("BALANCE_TRANSFER", &json!({ "recipientKind": 2 })));
    assert!(!into_identity("BALANCE_TRANSFER", &json!({})));
    assert!(!into_identity("IDENTITY_JOIN", &json!({ "recipientKind": 1 })));
    let _ = std::fs::remove_dir_all(&dir);
}

/// The fee line from rule version 7 says who pays, as the draft's
/// `feePayer` names it: a wallet, the identity's leftover, or for a claim
/// (null) the claimed amount. Under rule version 6, and from a node whose
/// draft doesn't say, the words before it.
#[test]
fn the_fee_line_names_who_pays_from_rule_version_7() {
    let by_id = Op {
        op: "PROFILE_REPLACE".into(),
        principal: Some(PID.into()),
        signer: W1.into(),
        joiner: None,
        body: json!({}),
        what: "change the profile".into(),
        valid_ms: None,
    };
    let by_address = Op { op: "BALANCE_TRANSFER".into(), principal: None, ..by_id.clone() };
    let claim = Op { op: "AWARD_CLAIM".into(), principal: None, ..by_id.clone() };
    let pending = Op { op: "PENDING_CLAIM".into(), ..by_id.clone() };
    let draft = |rv: u64, payer: Option<J>| {
        let fee = json!({ "maxFee": "10000000000000000" });
        let mut d = json!({ "envelope": { "header": { "ruleVersion": rv } }, "fee": fee });
        if let Some(p) = payer {
            d["feePayer"] = p;
        }
        d
    };
    let line = |op: &Op, d: &J| {
        fee_words(op, d, Whose::Own, "$fake6529", 18, |pid| {
            assert_eq!(pid, PID);
            2_500_000_000_000_000_000
        })
    };
    let wallet = |a: &str| Some(json!({ "kind": "wallet", "account": a }));
    let identity = Some(json!({ "kind": "identity", "account": PID }));
    let most = "The fee is at most 0.01 $fake6529";
    let before_id = format!("{most}, paid from the identity's balance (2.50 $fake6529).");
    let before_address = format!("{most}, paid from {W1}'s own balance.");

    // Rule version 7 and on: who the draft names; a principal named by
    // hand (a shared account, say) is never "your identity".
    assert_eq!(line(&by_id, &draft(7, wallet(W2))), format!("{most}. Paid by wallet {W2}."));
    assert_eq!(line(&by_id, &draft(7, identity.clone())), format!("{most}. Paid from your identity's leftover."));
    let named = |whose| fee_words(&by_id, &draft(7, identity.clone()), whose, "$fake6529", 18, |_| 0);
    assert_eq!(named(Whose::Person), format!("{most}. Paid from {PID}'s leftover."));
    assert_eq!(named(Whose::Other), format!("{most}. Paid from {PID}'s own balance."));
    assert_eq!(line(&by_address, &draft(8, wallet(W1))), format!("{most}. Paid by wallet {W1}."));
    for op in [&claim, &pending] {
        assert_eq!(line(op, &draft(7, Some(J::Null))), format!("{most}. Paid from the claimed amount."), "{}", op.op);
    }
    // A draft that doesn't say, or says null for anything but a claim: as before.
    assert_eq!(line(&by_id, &draft(7, None)), before_id);
    assert_eq!(line(&by_id, &draft(7, Some(J::Null))), before_id);
    assert_eq!(line(&by_address, &draft(7, Some(json!({ "kind": "someone" })))), before_address);
    // Rule version 6: as before, whatever the draft names.
    assert_eq!(line(&by_id, &draft(6, identity)), before_id);
    assert_eq!(line(&by_id, &draft(6, wallet(W2))), before_id);
    assert_eq!(line(&by_address, &draft(6, wallet(W1))), before_address);
    assert_eq!(line(&claim, &draft(6, Some(J::Null))), before_address);
}

/// Rule version 7 refuses a session key's tip when a wallet pays its fee
/// (0x0305, detail 0x010F0000). The command line never signs with a session
/// key and never sets a tip: every draft it asks for names a wallet as its
/// signer and no tipPerRu, so the node drafts a tip of 0, and every
/// signature it sends is a wallet's (keyType 1). The refusal, if one came,
/// says so in plain words, apart from FEE_UNCOVERED's others.
#[test]
fn no_tip_and_no_session_key_from_the_command_line() {
    let op = Op {
        op: "PROFILE_REPLACE".into(),
        principal: Some(PID.into()),
        signer: W1.into(),
        joiner: None,
        body: json!({ "expectedVersion": 2 }),
        what: "change the profile".into(),
        valid_ms: Some(60_000),
    };
    let r = op.request();
    let mut keys: Vec<&str> = r.as_object().unwrap().keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(keys, ["body", "opType", "principal", "signer", "validForMs"]);
    let mut f = DraftFile {
        kind: DRAFT_KIND.into(),
        what: "x".into(),
        op: "PROFILE_REPLACE".into(),
        signer: W1.into(),
        joiner: None,
        draft: json!({ "unsigned": "0x01" }),
        signatures: Vec::new(),
        sent: None,
    };
    f.signatures.push(Signed { role: ROLE_SIGNER, wallet: W1.into(), sig: "0x11".into() });
    assert_eq!(f.submit_body()["signatures"], json!([{ "role": ROLE_SIGNER, "keyType": 1, "sig": "0x11" }]));
    let tip = "0x0305 FEE_UNCOVERED, detail 17760256: A session key can't add a tip when your wallet pays its fee.";
    assert_eq!(
        refusal_words(tip),
        "A session key can't add a tip when the identity's first wallet pays its fee. Send it with no tip, or sign \
         it with a wallet. (0x0305 FEE_UNCOVERED)"
    );
    assert!(refusal_words("0x0305 FEE_UNCOVERED, detail 0").starts_with("The balance that pays this fee"));
    assert!(refusal_words("0x0305 FEE_UNCOVERED, detail 177602560").starts_with("The balance that pays this fee"));
}

/// Whose fee line a draft gets: the signing wallet's own identity unless
/// one is named with --identity; one named so, when its account pays, as
/// the node's identity view says: the signer's own (its wallets include
/// the signer) is "your identity", another person's is a person's, a
/// shared account (or none the node knows) another account's.
#[test]
fn the_fee_lines_owner_from_the_identity_view() {
    let shared = format!("0x{}", "5a".repeat(32));
    let other = format!("0x{}", "b0".repeat(32));
    let view = |pid: &str, kind: &str, wallets: &[&str]| {
        let v = json!({ "read": null, "data": { "principalId": pid, "kind": kind, "wallets": wallets } });
        (format!("/api/v1/chain/id/identities/{pid}?at=head"), answer(200, &v.to_string()))
    };
    let (url, _) = serve_routes(
        "tok",
        vec![view(PID, "person", &[W2, W1]), view(&other, "person", &[W3]), view(&shared, "shared", &[])],
    );
    let api = Api::new(&url, "tok").unwrap();
    let op = |pid: &str| Op {
        op: "PROFILE_REPLACE".into(),
        principal: Some(pid.into()),
        signer: W1.into(),
        joiner: None,
        body: json!({}),
        what: "x".into(),
        valid_ms: None,
    };
    let pays = |kind: &str| json!({ "feePayer": { "kind": kind, "account": PID } });
    assert_eq!(whose_of(&api, &op(PID), false, &pays("identity")), Whose::Own);
    assert_eq!(whose_of(&api, &op(PID), true, &pays("identity")), Whose::Own);
    assert_eq!(whose_of(&api, &op(&other), true, &pays("identity")), Whose::Person);
    assert_eq!(whose_of(&api, &op(&shared), true, &pays("identity")), Whose::Other);
    // A shared account with the signer among its wallets is still another
    // account, never "your identity".
    let signed = format!("0x{}", "5b".repeat(32));
    let (url, _) = serve_routes("tok", vec![view(&signed, "shared", &[W1])]);
    let api2 = Api::new(&url, "tok").unwrap();
    assert_eq!(whose_of(&api2, &op(&signed), true, &pays("identity")), Whose::Other);
    let unknown = format!("0x{}", "c4".repeat(32));
    assert_eq!(whose_of(&api, &op(&unknown), true, &pays("identity")), Whose::Other);
    // A wallet pays: the identity view isn't read for it.
    assert_eq!(whose_of(&api, &op(&other), true, &pays("wallet")), Whose::Other);
}

/// The first wallet in --fee-budget's words is the chain's anchor rule from
/// rule version 7: once the wallet the identity was created with leaves,
/// the remaining wallet with the lowest address (chain-exec's
/// IDENTITY_REMOVE and membership::lowest_bound), not the earliest bound.
#[test]
fn the_first_wallet_is_the_remaining_one_with_the_lowest_address() {
    let h = crate::cli::FEE_BUDGET_HELP;
    let rule = "the one it was created with or, once that one leaves, the remaining wallet with the lowest address";
    assert!(h.contains(rule), "{h}");
    assert!(!h.contains("earliest") && !h.contains("longest") && !h.contains("comes back"), "{h}");
}

// ------------------------------------------------------------ rule version 8's handle limits

/// The node's draft of `op` with `body`, for `principal` (zero when
/// `None`), signed by `signer`.
fn op_draft(tx_id: &str, op: &str, principal: Option<&str>, signer: &str, body: J) -> J {
    let zero = format!("0x{}", "0".repeat(64));
    let principal = principal.map_or(zero, str::to_string);
    json!({
        "txId": tx_id,
        "opType": 0,
        "opName": op,
        "opVersion": 1,
        "typedData": { "domain": {}, "primaryType": "X", "types": {}, "message": { "header": {}, "body": body } },
        "unsigned": "0x0102",
        "envelope": {
            "networkId": "0x42",
            "header": { "principal": principal, "expiresAt": "4102444800000", "ruleVersion": 8 },
        },
        "signatures": [{ "role": 0, "keyType": 1, "signer": signer }],
        "fee": { "maxWork": "1", "worst": "1", "maxFee": "10000000000000000", "sizeBytes": 200 },
        "readAt": 7,
    })
}

/// A validator's answers for a create or a claim: `GET /chain` at rule
/// version `rv`, W1's identity (with `claim` as its handleClaim) when
/// `claim` is given, and `draft`.
/// [`handle_routes`] with the handle `want` held by another identity.
fn taken_routes(claim: J, draft: &J, want: &str) -> Vec<(String, Vec<u8>)> {
    let mut r = handle_routes(8, Some(claim), draft);
    let other = format!("0x{}", "b0".repeat(32));
    let h = json!({ "read": null, "data": { "available": false, "principalId": other, "status": "taken" } });
    r.push((format!("/api/v1/chain/id/handles/{want}?at=head"), answer(200, &h.to_string())));
    r
}

/// [`handle_routes`] whose draft the node refuses with `message`.
fn refused_routes(claim: J, message: &str) -> Vec<(String, Vec<u8>)> {
    let mut r = handle_routes(8, Some(claim), &J::Null);
    let refused = json!({ "read": null, "error": { "code": "inadmissible", "message": message } });
    for (path, a) in &mut r {
        if path == "/api/v1/chain/id/draft" {
            *a = answer(422, &refused.to_string());
        }
    }
    r
}

fn handle_routes(rv: u64, claim: Option<J>, draft: &J) -> Vec<(String, Vec<u8>)> {
    let chain = json!({ "currency": { "symbol": "$fake6529", "decimals": 18 }, "rule_version": rv });
    let mut r = vec![
        ("/api/v1/chain".to_string(), answer(200, &chain.to_string())),
        ("/api/v1/chain/id/draft".into(), answer(200, &json!({ "read": null, "data": draft }).to_string())),
    ];
    if let Some(c) = claim {
        let mut id = identity_json();
        id["handle"] = json!("tester_one");
        if !c.is_null() {
            id["handleClaim"] = c;
        }
        let v = json!({ "read": null, "data": id });
        r.push((format!("/api/v1/chain/id/identities/by-wallet/{W1}?at=head"), answer(200, &v.to_string())));
    }
    r
}

#[test]
fn rule_21_test_names_keep_their_prefix_in_lookup_review_and_the_saved_message() {
    let suffix = "test_123";
    let mention = format!("@T-{suffix}");
    let too_short = format!("@t-{}", &suffix[..7]);
    for name in [mention.as_str(), "t-test_123", "T-TEST_123"] {
        let who = who_of(name).unwrap();
        assert_eq!(who.route(), "identities/by-handle/t-test_123");
        assert_eq!(who.words(), "the handle T-test_123");
    }
    let mut shown = Shown { identity: identity_json(), ..Default::default() };
    shown.identity["handle"] = json!("t-test_123");
    assert!(render(&shown, "$fake6529", 18).starts_with("Identity T-test_123\n"));
    assert_eq!(named(&Some("t-test_123".into()), PID), "T-test_123");
    for name in [too_short.as_str(), "T-test_123456789", "T-abcd-xyz"] {
        assert!(who_of(name).is_err());
    }
    let low = json!({"eligible":false, "level":0, "minLevel":6, "reason":"level",
                     "testPrefix":"t-", "testEligible":true, "shortNamesOpen":false});
    assert!(claim_open(&low, "t-test_123"));
    assert!(!claim_open(&low, "test_123"));
    assert_eq!(claim_facts(&low), " This identity is Level 0.");
    let mut wait = low.clone();
    wait["reason"] = json!("wait");
    wait["testEligible"] = json!(false);
    assert!(!claim_open(&wait, "t-test_123"));
    let out = std::env::temp_dir().join(format!("validator-identity-rv21-{}.json", std::process::id()));
    let parsed = |name: &str| Parsed {
        values: vec![
            ("--wallet".into(), W1.into()),
            ("--handle".into(), name.into()),
            ("--out".into(), out.display().to_string()),
        ],
        switches: vec!["--json".into()],
        ..Parsed::default()
    };
    let tx = format!("0x{}", "8a".repeat(32));
    let claim = |handle: &str| {
        let mut d =
            op_draft(&tx, "HANDLE_CLAIM", Some(PID), W1, json!({"handle":handle,"expectedCurrent":"tester_one"}));
        d["envelope"]["header"]["ruleVersion"] = json!(21);
        d
    };
    let api = |rv, limits, d: &J| {
        let (url, rx) = serve_routes("tok", handle_routes(rv, Some(limits), d));
        (Api::new(&url, "tok").unwrap(), rx)
    };
    let draft = claim("t-test_123");
    let (a, rx) = api(20, json!({"eligible":true}), &draft);
    assert!(claim_handle(&parsed("T-test_123"), &a).unwrap_err().msg.contains("does not offer"));
    assert!(posts(&rx).is_empty());
    let (a, rx) = api(21, low.clone(), &draft);
    assert!(claim_handle(&parsed("T-Test_123"), &a).is_err());
    assert!(posts(&rx).is_empty());
    let mut unchecked = claim("test_123");
    unchecked["handleClaimTdh"] = json!("Level checked when the transaction runs");
    assert_eq!(claim_note(&unchecked), Some(LEVEL_AT_RUN_WORDS));
    let (a, _) = api(21, low.clone(), &unchecked);
    assert!(claim_handle(&parsed("test_123"), &a).unwrap_err().msg.contains("last Level was too low"));
    // Never sign the displayed spelling or treat the unprefixed name as equivalent.
    for wrong in ["T-test_123", "test_123"] {
        let (a, _) = api(21, low.clone(), &claim(wrong));
        assert!(claim_handle(&parsed("T-test_123"), &a).unwrap_err().msg.contains("its handle"));
        assert!(!out.exists());
    }
    for name in [mention.as_str(), "t-test_123"] {
        let (a, rx) = api(21, low.clone(), &draft);
        claim_handle(&parsed(name), &a).unwrap();
        let asked: Vec<_> = rx.try_iter().collect();
        assert_eq!(asked.iter().filter(|l| l.starts_with("POST ")).count(), 1);
        assert!(asked.iter().any(|l| l.contains("/handles/t-test_123?at=head")));
        let file = load(&out).unwrap();
        assert_eq!(file.what, "change the handle tester_one to T-test_123");
        assert_eq!(typed_body(&file.draft)["handle"], "t-test_123");
        let typed: J = serde_json::from_slice(&std::fs::read(typed_name(&out)).unwrap()).unwrap();
        assert_eq!(typed, file.draft["typedData"]);
        assert!(file.signatures.is_empty() && file.sent.is_none());
        std::fs::remove_file(&out).unwrap();
        std::fs::remove_file(typed_name(&out)).unwrap();
    }
}

#[test]
fn a_release_draft_binds_the_exact_current_test_name() {
    let out = std::env::temp_dir().join(format!("validator-rv21-release-{}.json", std::process::id()));
    let p = Parsed {
        values: vec![
            ("--wallet".into(), W1.into()),
            ("--identity".into(), PID.into()),
            ("--op".into(), "HANDLE_RELEASE".into()),
            ("--body".into(), json!({"expectedCurrent":"T-test_123"}).to_string()),
            ("--out".into(), out.display().to_string()),
        ],
        switches: vec!["--json".into()],
        ..Parsed::default()
    };
    let tx = format!("0x{}", "8a".repeat(32));
    for current in ["T-test_123", "test_123", "t-test_123"] {
        let mut d = op_draft(&tx, "HANDLE_RELEASE", Some(PID), W1, json!({"expectedCurrent":current}));
        d["envelope"]["header"]["ruleVersion"] = json!(21);
        let (url, _rx) = serve_routes("tok", handle_routes(21, None, &d));
        let result = draft_op(&p, &Api::new(&url, "tok").unwrap());
        if current == "t-test_123" {
            result.unwrap();
            assert_eq!(typed_body(&load(&out).unwrap().draft)["expectedCurrent"], current);
            std::fs::remove_file(&out).unwrap();
            std::fs::remove_file(typed_name(&out)).unwrap();
        } else {
            assert!(result.unwrap_err().msg.contains("its expectedCurrent"));
            assert!(!out.exists() && !typed_name(&out).exists());
        }
    }
}

/// P61's handle limits from rule version 8. `identity create --handle` is
/// refused before anything is read or drafted, and a create without one
/// drafts; under rule version 7 a create with a handle drafts as before.
/// `identity handle` reads the identity's handleClaim: a short handle while
/// short handles are closed, a second claim too soon and too little
/// seasoned TDH skip the handle's lookup and get the node's draft refusal
/// in its own words and figures, with what the view adds, and nothing is
/// written; with the claim open, or no field, it drafts.
#[test]
fn from_rule_version_8_names_are_claimed_after_and_within_the_limits() {
    let dir = std::env::temp_dir().join(format!("validator-identity-rv8-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let out = dir.join("d.json");
    let tx = format!("0x{}", "8a".repeat(32));
    let parsed = |handle: Option<&str>| {
        let mut values = vec![("--wallet".to_string(), W1.to_string()), ("--out".into(), out.display().to_string())];
        values.extend(handle.map(|h| ("--handle".to_string(), h.to_string())));
        Parsed { values, switches: vec!["--json".into()], ..Parsed::default() }
    };
    let api = |routes| {
        let (url, rx) = serve_routes("tok", routes);
        (Api::new(&url, "tok").unwrap(), rx)
    };
    let create_draft =
        |h: &str| op_draft(&tx, "IDENTITY_CREATE", None, W1, json!({ "handle": h, "profileDocCid": "0x" }));

    // identity create: --handle refused from 8 after GET /chain alone.
    assert_eq!(
        CREATE_NO_HANDLE_WORDS,
        "Create the identity first, without --handle, then claim a handle with validator identity handle."
    );
    for rv in [8, 9] {
        let (a, rx) = api(handle_routes(rv, None, &create_draft("sample_holder")));
        let e = create(&parsed(Some("sample_holder")), &a).unwrap_err();
        assert_eq!(e.msg, CREATE_NO_HANDLE_WORDS, "rule version {rv}");
        assert_eq!(rx.try_iter().collect::<Vec<_>>(), vec!["GET /api/v1/chain HTTP/1.1".to_string()]);
    }
    let (a, rx) = api(handle_routes(8, None, &create_draft("")));
    create(&parsed(None), &a).unwrap();
    assert_eq!(posts(&rx), vec!["POST /api/v1/chain/id/draft HTTP/1.1".to_string()]);
    let (a, rx) = api(handle_routes(7, None, &create_draft("sample_holder")));
    create(&parsed(Some("sample_holder")), &a).unwrap();
    assert_eq!(posts(&rx).len(), 1);
    let _ = std::fs::remove_file(&out);

    // identity handle: the claim's limits, from the identity's handleClaim.
    let claim_draft =
        |h: &str| op_draft(&tx, "HANDLE_CLAIM", Some(PID), W1, json!({ "handle": h, "expectedCurrent": "tester_one" }));
    let open = json!({ "eligible": true, "seasonedTdh": "3000", "minTdh": "1000", "nextClaimAt": null,
        "shortNamesOpen": false, "reason": null });
    let mut wait = open.clone();
    wait["eligible"] = json!(false);
    wait["reason"] = json!("wait");
    wait["nextClaimAt"] = json!(4_102_444_800_000u64);
    let mut low = open.clone();
    low["eligible"] = json!(false);
    low["reason"] = json!("tdh");
    low["seasonedTdh"] = json!("300");
    let wait_facts = format!(" The next one opens {}.", common::time_of(4_102_444_800));
    let tdh_facts = " This identity has 300 TDH.".to_string();
    let refusals = [
        (open.clone(), "ally", "0x2130 HANDLE_TOO_SHORT, detail 65536: Short handles open later.", String::new()),
        (wait, "sample_holder", "0x2131 HANDLE_CLAIM_WAIT, detail 0: One handle change per 30 days.", wait_facts),
        (low, "sample_holder", "0x2132 HANDLE_TDH_LOW, detail 0: Handles need 1,000 TDH.", tdh_facts),
    ];
    for (claim, want, node, facts) in refusals {
        let (a, rx) = api(refused_routes(claim, node));
        let (code, words) = node.split_once(": ").unwrap();
        let code = code.split(',').next().unwrap();
        let e = claim_handle(&parsed(Some(want)), &a).unwrap_err();
        assert_eq!(e.msg, format!("{words}{facts} ({code})"), "{want}");
        let asked: Vec<String> = rx.try_iter().collect();
        assert!(asked.iter().all(|l| !l.contains("/handles/")), "no lookup: {asked:?}");
        assert_eq!(asked.iter().filter(|l| l.starts_with("POST ")).count(), 1, "the draft alone: {asked:?}");
        assert!(!out.exists());
    }
    // The view says no, and the draft passes all the same: nothing is
    // signed or written. With the TDH unreadable now, the claim stops; with
    // the handle taken, the lookup the passing draft leads to stops it. A
    // failure that isn't the handler's carries none of the view's facts.
    let mut low = open.clone();
    low["eligible"] = json!(false);
    low["reason"] = json!("tdh");
    low["seasonedTdh"] = json!("300");
    let mut unread = claim_draft("sample_holder");
    unread["handleClaimTdh"] = json!("TDH checked when the transaction runs");
    let (a, rx) = api(handle_routes(8, Some(low.clone()), &unread));
    assert_eq!(claim_handle(&parsed(Some("sample_holder")), &a).unwrap_err().msg, TDH_UNREAD_WORDS);
    let asked: Vec<String> = rx.try_iter().collect();
    assert_eq!(asked.iter().filter(|l| l.starts_with("POST ")).count(), 1, "the probe alone: {asked:?}");
    assert!(asked.iter().all(|l| !l.contains("/handles/")) && !out.exists(), "{asked:?}");
    let mut waited = open.clone();
    waited["eligible"] = json!(false);
    waited["reason"] = json!("wait");
    waited["nextClaimAt"] = json!(4_102_444_800_000u64);
    let (a, rx) = api(taken_routes(waited.clone(), &claim_draft("sample_holder"), "sample_holder"));
    let e = claim_handle(&parsed(Some("sample_holder")), &a).unwrap_err();
    assert_eq!(e.msg, "the handle sample_holder is taken; pick another");
    let asked: Vec<String> = rx.try_iter().collect();
    assert_eq!(asked.iter().filter(|l| l.starts_with("POST ")).count(), 1, "the probe alone: {asked:?}");
    assert!(!out.exists());
    let (a, _) = api(refused_routes(waited.clone(), "0x0105 SOMETHING_ELSE, detail 0: Not this."));
    let e = claim_handle(&parsed(Some("sample_holder")), &a).unwrap_err();
    assert!(!e.msg.contains("next one opens"), "{}", e.msg);
    // The wait over by the time of the draft: drafted and written.
    let (a, rx) = api(handle_routes(8, Some(waited), &claim_draft("sample_holder")));
    claim_handle(&parsed(Some("sample_holder")), &a).unwrap();
    let asked: Vec<String> = rx.try_iter().collect();
    assert_eq!(asked.iter().filter(|l| l.starts_with("POST ")).count(), 2, "the probe, then the draft: {asked:?}");
    assert!(asked.iter().any(|l| l.contains("/handles/sample_holder?at=head")) && out.exists(), "{asked:?}");
    let _ = std::fs::remove_file(&out);
    // Open: a long name; a short one once short names open; no field at all.
    let mut short_open = open.clone();
    short_open["shortNamesOpen"] = json!(true);
    for (claim, want) in [(open, "sample_holder"), (short_open, "ally"), (J::Null, "ally")] {
        let (a, rx) = api(handle_routes(8, Some(claim.clone()), &claim_draft(want)));
        claim_handle(&parsed(Some(want)), &a).unwrap();
        assert_eq!(posts(&rx).len(), 1, "{claim} {want}");
        let _ = std::fs::remove_file(&out);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// The claim check alone: which claims go as asked, what the view adds to
/// a refusal (the next claim's minute rounded up, the TDH held), the
/// node's own words passed through with their code, words with no figure
/// when the node's aren't there, and the short-handle rule.
#[test]
fn a_claims_limits_in_words() {
    let c = |eligible: bool, reason: J| json!({ "eligible": eligible, "shortNamesOpen": true, "reason": reason });
    for reason in ["short", "wait", "tdh"] {
        assert!(!claim_open(&c(false, json!(reason)), "alice"), "{reason}");
    }
    assert!(claim_open(&c(false, json!("something_new")), "alice"));
    assert!(claim_open(&c(true, json!("tdh_unchecked")), "alice"));
    assert!(claim_open(&c(false, json!("tdh_unchecked")), "alice"), "never refused on TDH unread here");
    assert!(claim_open(&J::Null, "ally") && claim_open(&c(true, J::Null), "ally"));
    let closed = json!({ "eligible": true, "shortNamesOpen": false, "reason": null });
    assert!(!claim_open(&closed, "ally") && claim_open(&closed, "alice"));
    // The next claim's minute, rounded up; the TDH held; nothing else.
    let mut wait = c(false, json!("wait"));
    wait["nextClaimAt"] = json!(4_102_444_800_001u64);
    assert_eq!(claim_facts(&wait), format!(" The next one opens {}.", common::time_of(4_102_444_860)));
    let mut low = c(false, json!("tdh"));
    low["seasonedTdh"] = json!("12345");
    assert_eq!(claim_facts(&low), " This identity has 12,345 TDH.");
    assert_eq!(claim_facts(&c(false, json!("short"))), "");
    assert_eq!(with_facts("Words. (0x2131 HANDLE_CLAIM_WAIT)", " More."), "Words. More. (0x2131 HANDLE_CLAIM_WAIT)");
    assert_eq!(with_facts("Words.", " More."), "Words. More.");
    let f = |m: &str| with_claim_facts(Fail::failed(m), &wait).msg;
    assert!(f("Wait. (0x2131 HANDLE_CLAIM_WAIT)").contains("next one opens"));
    assert_eq!(f("the validator isn't running"), "the validator isn't running");
    // TDH unchecked here: said to be checked when the claim runs.
    assert_eq!(TDH_AT_RUN_WORDS, "The TDH a handle needs is checked when the claim runs.");
    let draft = json!({ "handleClaimTdh": "TDH checked when the transaction runs" });
    assert_eq!(claim_note(&draft), Some(TDH_AT_RUN_WORDS));
    assert_eq!(claim_note(&json!({ "handleClaimTdh": null })), None);
    // The node's own words, whatever figures they carry, then the code.
    for m in [
        "0x2130 HANDLE_TOO_SHORT, detail 65536: Short names open later.",
        "0x2131 HANDLE_CLAIM_WAIT, detail 0: One name change per 14 days.",
        "0x2132 HANDLE_TDH_LOW, detail 0: Names need 2,500 TDH from wallets in the identity 30 days.",
    ] {
        let (code, words) = m.split_once(": ").unwrap();
        assert_eq!(refusal_words(m), format!("{words} ({})", code.split(',').next().unwrap()));
    }
    // A failed operation's code alone: words with no figure.
    assert_eq!(
        refusal_words("0x2131 HANDLE_CLAIM_WAIT, detail 0"),
        "This identity claimed a handle too recently. (0x2131 HANDLE_CLAIM_WAIT)"
    );
    let tdh = refusal_words("0x2132 HANDLE_TDH_LOW, detail 0");
    assert!(tdh.starts_with("This identity's wallets hold too little TDH"), "{tdh}");
    assert!(handle_ok_now("ally", true) && !handle_ok_now("ally", false) && handle_ok_now("alice", false));
    assert!(!handle_ok_now("al", true) && handle_ok("ally"));
}
