//! 6529 AI's founder-run champions vectors (its champions page at
//! the AI client draft A, the minimal set; P61 "Founder-run champions:
//! rule version 17", proposed), replayed through the pipeline: chain-tx's
//! `vectors/ai/chain-champions-stage2a-vectors.json` (the fixture manifest). 31
//! in sequence, each on the state the ones before it leave.
//!
//! **The rule set** is `Rules::champions_preview` on the file's network:
//! the table's rows through 16 with the champions opened at rule version
//! 17, with the file's currency as its own. The page's devnet names its
//! currency keccak256("6529 devnet currency asset"), not $fake6529's
//! DerivedId, and every transfer and the daily cap count that asset.
//!
//! **The world** is the file's generator's: each person an ACTIVE identity
//! with its one wallet bound (M with two), 100 in the currency at the
//! identity and 200 at its wallet, every wallet but N's having signed; each
//! person's TDH a cluster of its own on one TDH day; the identity import
//! completed.
//!
//! **The steps.** Each transaction is held to the outcome the file names:
//! steps 1 to 6 from the bytes alone (`envelope::admit`), steps 7 and 8 and
//! step 9's signer part from `tx::admit_signed_at`, step 9's other checks
//! and the handler from `tx::execute_signed`. The file charges no fee, so
//! no fee step runs, and balances move by the handlers alone. After each,
//! the Champion's fields, the champion's REP total and level, and its
//! wallet's balance as the file gives them; at the end the file's final
//! Champion and stores.
//!
//! **Departures** (`DEPARTURES`), where P61's champions differ from the
//! page:
//! - an identity whose one wallet has never signed can be marked: the
//!   consent is the wallet's signature, and CHAMPION_CREATE writes its
//!   Receivable at schemaVersion 2. The page refuses it 0x3153. Vector 3
//!   so succeeds; its writes are checked and dropped here but the nonce's,
//!   which the page's failure keeps, so the sequence goes on from the
//!   page's state;
//! - the daily cap at step 9 counts `outToday` and `maxFee`; the amount a
//!   transaction moves counts after its handler, which fails DAILY_OUT,
//!   charged, past the cap. The page refuses at step 9 on the body's
//!   amount. Vector 9 so executes and fails; its writes are dropped here;
//! - details: step 9's DAILY_OUT names header field 13, `maxFee`;
//!   STORE_GAP and NOT_FOUNDER name field 1. The page gives detail 0
//!   (vectors 11, 13 and 27);
//! - `outDay` is the UTC day, the block's time over 86,400,000; the page
//!   counts days from the devnet's genesis. The two differ by one
//!   constant across the file;
//! - the champion's wallet is found by its Receivable at schemaVersion 2,
//!   `flags` bit 0, and its champion by the wallet's AddressBinding, where
//!   the page writes a ChampionWallet record; no vector reads that record;
//! - a rating's version is the height that last set it, which a
//!   RATING_SET names as `priorVersion` (check 3, 0x1001 naming field 7).
//!   The page keeps no versions: D's second rating (vector 23) names 0.
//!   Before it, D's rating is set back to version 0 here, its value kept,
//!   so it runs as the page's.

use chain_exec::tdh::{HeldLists, Lists, TdhLeaf};
use chain_exec::typed::{
    self, put, AddressBinding, Balance, BoundAt, Champion, ChampionStore, IdentityImport, Meta, Rating,
};
use chain_exec::{levels, tx, Block, EntryOrdinal, Env, Fail, Params, TxOutcome};
use chain_state::keys::{self, HolderKind};
use chain_state::State;
use chain_tx::codes::Reject;
use chain_tx::envelope;
use chain_tx::hash::{address_word, hex, unhex, B32};
use chain_tx::rules::Rules;
use chain_tx::sig::Native;
use serde_json::Value as Json;

fn file() -> Json {
    let path = format!("{}/../chain-tx/vectors/ai/chain-champions-stage2a-vectors.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn s(v: &Json) -> &str {
    v.as_str().unwrap_or_else(|| panic!("not a string: {v}"))
}

fn x(v: &Json) -> Vec<u8> {
    unhex(s(v)).unwrap_or_else(|| panic!("not hex: {v}"))
}

fn b32(v: &Json) -> B32 {
    x(v).try_into().unwrap()
}

fn addr(v: &Json) -> [u8; 20] {
    x(v).try_into().unwrap()
}

fn n(v: &Json) -> u64 {
    v.as_u64().unwrap_or_else(|| panic!("not a number: {v}"))
}

/// A number the file writes as a JSON integer, at most 2^128 - 1: its
/// digits where they parse whole, else the float serde_json reads past
/// 2^64, which every amount the replay compares holds exactly.
fn big(v: &Json) -> u128 {
    if let Some(x) = v.as_u64() {
        return u128::from(x);
    }
    if let Ok(x) = v.to_string().parse::<u128>() {
        return x;
    }
    let f = v.as_f64().unwrap_or_else(|| panic!("not an amount: {v}"));
    assert!(f.fract() == 0.0 && f < 2f64.powi(100), "an amount past an exact float: {v}");
    f as u128
}

fn code_of(v: &Json) -> u16 {
    u16::from_str_radix(s(v).trim_start_matches("0x"), 16).unwrap()
}

/// The TDH day the world's lists are on.
const DAY: u32 = 20_800;
const E18: u128 = 1_000_000_000_000_000_000;

/// The generator's second wallet of M, the identity with two.
fn m_second_wallet(f: &Json) -> [u8; 20] {
    // The only bound wallet the file doesn't name: anvil9's address.
    let w = unhex("0xa0ee7a142d267c1f36714e4a8f75612f20a79720").unwrap();
    assert!(f["persons"].as_object().unwrap().values().all(|p| addr(&p["address"]).to_vec() != w));
    w.try_into().unwrap()
}

fn world(f: &Json, currency: &B32, held: &mut HeldLists) -> State {
    let mut st = State::new();
    let mut leaves = Vec::new();
    for (name, p) in f["persons"].as_object().unwrap() {
        let id = b32(&p["id"]);
        let w = addr(&p["address"]);
        let mut wallets = vec![w];
        if name == "M" {
            wallets.push(m_second_wallet(f));
        }
        let pr = typed::Principal {
            kind: 1,
            status: 1,
            anchor: w,
            wallets: u8::try_from(wallets.len()).unwrap(),
            ..typed::Principal::default()
        };
        put(&mut st, &keys::principal(&id), &pr).unwrap();
        for (i, a) in wallets.iter().enumerate() {
            put(&mut st, &keys::bound_at(&id, u8::try_from(i).unwrap()), &BoundAt { address: *a }).unwrap();
            let b = AddressBinding { principal_id: id, via: 1, ..AddressBinding::default() };
            put(&mut st, &keys::address_binding(a), &b).unwrap();
            if name != "N" {
                chain_exec::champions::prove(&mut st, a).unwrap();
            }
            put(
                &mut st,
                &keys::balance(HolderKind::Address, &address_word(a), currency),
                &Balance { amount: 200 * E18 },
            )
            .unwrap();
        }
        put(&mut st, &keys::balance(HolderKind::Principal, &id, currency), &Balance { amount: 100 * E18 }).unwrap();
        let tdh = n(&p["tdh"]);
        if tdh > 0 {
            let mut cid = [0xc0; 32];
            cid[..20].copy_from_slice(&w);
            leaves.push(TdhLeaf { wallet: w, cid, identity_tdh: tdh, wallet_tdh: tdh, wallet_count: 1 });
        }
    }
    leaves.sort_by_key(|l| l.wallet);
    let d = held.insert_lists(DAY, Lists { leaves, ..Lists::default() }).unwrap();
    put(&mut st, &keys::tdh_day(DAY), &d.tdh_day()).unwrap();
    put(&mut st, &keys::meta(), &Meta { tdh_cycle_current: DAY }).unwrap();
    let done = IdentityImport { file_hash: [1; 32], count: 1, next: 1, start_ms: 1, done_height: 1 };
    put(&mut st, &keys::identity_import(), &done).unwrap();
    st
}

/// Why a vector is held to something other than the file's expectation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Why {
    /// A wallet that never signed is marked: a success, its Receivable
    /// written at schemaVersion 2, its writes dropped here but the nonce's,
    /// which the page's failure at step 10 keeps, so the page's sequence
    /// goes on.
    NeverSigned,
    /// The amount counts after the handler, which fails DAILY_OUT, charged:
    /// executed, its writes dropped here so the page's sequence goes on.
    CapAfterHandler,
    /// The file's code with this detail.
    Detail(u32),
    /// The page names `priorVersion` 0 for a rating already set: the
    /// rating's version is set to it before the vector runs, its value kept.
    RatingVersion,
}

/// Header field 13, `maxFee`.
const MAX_FEE: u32 = (0x100 + 13) << 16;
/// Body field 1.
const FIELD_1: u32 = 1 << 16;

const DEPARTURES: [(&str, Why); 6] = [
    ("CHAMPION_CREATE of an identity whose wallet has never signed", Why::NeverSigned),
    ("16 sent today with fees; 33.5 and a base unit more, plus maxFee, passes the cap of 50", Why::CapAfterHandler),
    ("the cap reached: a store update's maxFee alone passes it", Why::Detail(MAX_FEE)),
    ("store 0, version 2, 30 minutes later", Why::Detail(FIELD_1)),
    ("CHAMPION_UPDATE by someone not the founder", Why::Detail(FIELD_1)),
    ("RATING_SET by D: -7,000 REP, so REP is 1,000", Why::RatingVersion),
];

/// Whether a vector's writes are dropped, so the page's sequence goes on.
fn dropped(v: &Json) -> bool {
    matches!(departure(v), Some(Why::NeverSigned | Why::CapAfterHandler))
}

fn departure(v: &Json) -> Option<Why> {
    DEPARTURES.iter().find(|(name, _)| *name == s(&v["name"])).map(|(_, why)| *why)
}

/// What a vector expects: `None` for a success, else (step, the code and
/// its detail). A handler's failure is step 10.
fn want(v: &Json) -> Option<(u64, Reject)> {
    let e = &v["expected"];
    let r = || Reject { code: code_of(&e["code"]), detail: u32::try_from(n(&e["detail"])).unwrap() };
    match (e["admitted"].as_bool(), e["result"].as_str()) {
        (Some(false), _) => Some((n(&e["refusedAtStep"]), r())),
        (Some(true), Some("success")) => None,
        (Some(true), Some("failure")) => Some((10, r())),
        other => panic!("an expectation of no form: {other:?}"),
    }
}

/// Sets the rating a RATING_SET vector names to the version its body
/// gives, its value kept (`Why::RatingVersion`).
fn rating_version(st: &mut State, v: &Json) {
    let (h, b) = (&v["header"], &v["body"]);
    let byte = |x: &Json| u8::try_from(n(x)).unwrap();
    let (rater, target, category) = (b32(&h["principal"]), b32(&b["target"]), b32(&b["category"]));
    let k = keys::rating(&rater, byte(&b["matter"]), byte(&b["targetKind"]), &target, &category);
    assert!(chain_state::records::exists(&*st, &k).unwrap(), "{}: a rating already set", s(&v["name"]));
    let mut rating = typed::get::<Rating, _>(&*st, &k).unwrap();
    let prior = n(&b["priorVersion"]);
    assert_ne!(rating.updated_height, prior, "{}: the page's version is behind", s(&v["name"]));
    rating.updated_height = prior;
    put(st, &k, &rating).unwrap();
}

/// Runs one vector on `st`; returns what it got, and applies its writes.
fn run(st: &mut State, r: &Rules, held: &HeldLists, v: &Json) -> Option<(u64, Reject)> {
    if departure(v) == Some(Why::RatingVersion) {
        rating_version(st, v);
    }
    let raw = x(&v["tx"]["signedTx"]);
    let block = Block { height: n(&v["block"]["height"]), time_ms: n(&v["block"]["timeMs"]) };
    if let Err(got) = envelope::admit(&raw, r) {
        return Some((6, got));
    }
    let (a, signers) = match tx::admit_signed_at(&*st, &raw, r, &block, &Native) {
        Ok(ok) => ok,
        Err(Fail::Rule(got)) => return Some((9, got)),
        Err(Fail::Stop(e)) => panic!("{}: stopped in admission: {e:?}", s(&v["name"])),
    };
    let params = Params::new(r.clone());
    let ordinal = EntryOrdinal::new();
    let env = Env { block, params: &params, tdh: held, entry_ordinal: &ordinal };
    match tx::execute_signed(&*st, &env, &a, &signers.cosigners).unwrap() {
        TxOutcome::Inadmissible(got) => Some((9, got)),
        TxOutcome::Executed(e) => {
            if let (Some(Why::NeverSigned), chain_tx::ops::Op::ChampionCreate(o)) = (departure(v), &a.op) {
                // The wallet's Receivable at schemaVersion 2, `flags` bit 0;
                // the wallet is bound to the identity marked.
                let w = typed::get::<BoundAt, _>(&*st, &keys::bound_at(&o.champion, 0)).unwrap().address;
                assert!(!chain_state::records::exists(&*st, &keys::receivable(&w)).unwrap(), "it never signed");
                let rv = e.diff.get(&keys::receivable(&w)).cloned().flatten().expect("a Receivable written");
                assert_eq!(chain_state::records::schema_version_of(&rv), Some(2));
                assert_eq!(&rv[4..], &[chain_tx::champions::RECEIVABLE_CHAMPION_WALLET]);
                let b = typed::get::<AddressBinding, _>(&*st, &keys::address_binding(&w)).unwrap();
                assert_eq!(b.principal_id, o.champion);
            }
            if !dropped(v) {
                st.apply(&e.diff).unwrap();
            } else if departure(v) == Some(Why::NeverSigned) {
                // The page fails this handler at step 10, so its envelope's
                // nonce stands: that write alone is kept.
                let h = &a.tx.header;
                let k = keys::nonce(&h.principal, &h.key_id, h.nonce_lane);
                let mut nonce = e.diff.clone();
                nonce.retain(|key, _| *key == k);
                assert_eq!(nonce.len(), 1, "{}: the nonce written", s(&v["name"]));
                st.apply(&nonce).unwrap();
            }
            (e.code != 0).then_some((10, Reject { code: e.code, detail: e.detail }))
        }
    }
}

fn champion(st: &State, c: &B32) -> Champion {
    typed::get::<Champion, _>(st, &keys::champion(c)).unwrap()
}

/// The Champion's fields against the file's, `outDay` by the one offset
/// between the UTC day and the page's day (`offset`, set at the first).
fn same_champion(name: &str, got: &Champion, want: &Json, offset: &mut Option<i64>) {
    assert_eq!(hex(&got.founder), s(&want["founder"]), "{name}: founder");
    assert_eq!(hex(&got.charter_hash), s(&want["charterHash"]), "{name}: charterHash");
    assert_eq!(got.daily_out_cap, big(&want["dailyOutCap"]), "{name}: dailyOutCap");
    assert_eq!(got.out_today, big(&want["outToday"]), "{name}: outToday");
    assert_eq!(u64::from(got.paused), n(&want["paused"]), "{name}: paused");
    assert_eq!(got.frozen_since_ms, n(&want["frozenSinceMs"]), "{name}: frozenSinceMs");
    assert_eq!(got.clear_at_ms, n(&want["clearAtMs"]), "{name}: clearAtMs");
    let theirs = i64::try_from(n(&want["outDay"])).unwrap();
    if got.out_day == 0 {
        assert_eq!(theirs, 0, "{name}: outDay before any transaction");
        return;
    }
    let d = i64::from(got.out_day) - theirs;
    assert_eq!(*offset.get_or_insert(d), d, "{name}: outDay, the UTC day, one offset from the page's");
}

#[test]
fn the_pages_31_vectors() {
    let f = file();
    let net = b32(&f["networkId"]);
    let mut r = Rules::champions_preview(net);
    assert!(r.champions());
    // The page's rule version, 16, one below P61's, the preview's, which
    // accepts a header at 16.
    assert_eq!((n(&f["ruleVersion"]), chain_tx::champions::RULE_VERSION), (16, 17), "the page's, and P61's");
    assert!(r.accepts_rule_version(16), "a header at the page's rule version");
    let currency = b32(&f["vectors"][5]["body"]["assetId"]);
    assert_eq!(currency, chain_tx::hash::keccak256(b"6529 devnet currency asset"), "the page's devnet currency");
    assert_ne!(currency, r.currency_asset);
    r.currency_asset = currency;
    let mut held = HeldLists::new();
    let mut st = world(&f, &currency, &mut held);
    let c = b32(&f["champion"]);
    let k_wallet = addr(&f["persons"]["K"]["address"]);
    let mut offset = None;
    let vectors = f["vectors"].as_array().unwrap();
    assert_eq!(vectors.len(), 31);
    for v in vectors {
        let name = s(&v["name"]);
        let got = run(&mut st, &r, &held, v);
        let expected = match departure(v) {
            Some(Why::NeverSigned) => {
                assert_eq!(want(v).map(|(_, r)| r.code), Some(chain_tx::codes::CHAMPION_WALLET), "{name}");
                None
            }
            Some(Why::CapAfterHandler) => {
                assert_eq!(want(v).map(|(step, r)| (step, r.code)), Some((9, chain_tx::codes::DAILY_OUT)), "{name}");
                Some((10, Reject::new(chain_tx::codes::DAILY_OUT)))
            }
            Some(Why::Detail(d)) => {
                let (step, r) = want(v).unwrap_or_else(|| panic!("{name}: a success in the file"));
                assert_eq!(r.detail, 0, "{name}: the page's detail");
                Some((step, Reject { detail: d, ..r }))
            }
            Some(Why::RatingVersion) | None => want(v),
        };
        // Steps 1 to 6 are one stage here, as are 7, 8 and 9's.
        let stage = |w: Option<(u64, Reject)>| w.map(|(step, r)| (if step <= 6 { 6 } else { step.max(9) }, r));
        assert_eq!(stage(got), stage(expected), "{name}");
        let after = &v["after"];
        if after.is_null() {
            continue;
        }
        if after.get("championWalletBalance").is_some() {
            let k = keys::balance(HolderKind::Address, &address_word(&k_wallet), &currency);
            let bal = typed::get::<Balance, _>(&st, &k).unwrap().amount;
            assert_eq!(bal, big(&after["championWalletBalance"]), "{name}: the champion's wallet");
        }
        if after.get("founder").is_some() {
            same_champion(name, &champion(&st, &c), after, &mut offset);
        }
        if let Some(rep) = after.get("repTotal") {
            let live = levels::inputs_now(&st, &held, &c).unwrap();
            assert_eq!(live.rep, i128::from(rep.as_i64().unwrap()), "{name}: REP");
            assert_eq!(u64::from(live.level()), n(&after["level"]), "{name}: level");
        }
    }
    same_champion("the final Champion", &champion(&st, &c), &f["finalChampion"], &mut offset);
    for (store, want) in f["finalStores"].as_object().unwrap() {
        let k = keys::champion_store(&c, store.parse().unwrap());
        let got = typed::get::<ChampionStore, _>(&st, &k).unwrap();
        assert_eq!(hex(&got.cid), s(&want["cid"]), "store {store}: cid");
        assert_eq!(u64::from(got.flags), n(&want["flags"]), "store {store}: flags");
        assert_eq!(got.size_bytes, n(&want["sizeBytes"]), "store {store}: sizeBytes");
        assert_eq!(got.updated_ms, n(&want["updatedMs"]), "store {store}: updatedMs");
        assert_eq!(u64::from(got.version), n(&want["version"]), "store {store}: version");
    }
    // The champion's marks, and the list.
    let pr = typed::get::<typed::Principal, _>(&st, &keys::principal(&c)).unwrap();
    assert!(pr.is_champion());
    assert!(chain_exec::champions::is_champion_wallet(&st, &k_wallet).unwrap());
    let list: Vec<String> = f["championList"].as_array().unwrap().iter().map(|x| s(x).to_string()).collect();
    for (i, want) in list.iter().enumerate() {
        let at = typed::get::<typed::ChampionAt, _>(&st, &keys::champion_at(u32::try_from(i).unwrap())).unwrap();
        assert_eq!(&hex(&at.champion), want);
    }
    let scan = typed::get::<typed::ChampionScan, _>(&st, &keys::champion_scan()).unwrap();
    assert_eq!(scan.count as usize, list.len());
}
