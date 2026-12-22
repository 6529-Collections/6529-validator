//! Replay a signed public curation against synthetic finalized checkpoints.

use super::*;
use crate::api_mode::waves::history::{Action, Admission, Consent, Ledger};
use chain_tx::{
    hash::keccak256,
    testing::{SessionKey, Wallet},
};
use node_api::docs::{cid, PROFILE_DOC_START};
use wave_events::{
    cjson::{canonical_serde, Mode},
    eth,
    event::{body_commitment, Fields},
    grant::{self, Terms},
    revocation::SignedRevocation,
};

fn view(s: &State, height: u64) -> Views {
    let mut v = post_views(s, None, NID);
    let mut side = complete_side(s);
    side.at.height = height;
    side.at.slot = height;
    side.at.time_ms = schedule().slot_start_ms(height).unwrap();
    let binding = side.binding.as_mut().unwrap();
    binding.fields.height = height;
    binding.fields.native_time = side.at.time_ms;
    let proof = StateProof {
        header_version: 1,
        header_fields_hash: [9; 32],
        fields: binding.fields.clone(),
        proof: s.prove(&keys::wave(&W)).unwrap(),
    };
    side.at.root = proof.block_root();
    v.finalized = side;
    v
}
const PARENT: B32 = [0x24; 32];
const UUID: [u8; 16] = [0x47; 16];
fn imported() -> B32 {
    chain_tx::ids::legacy_object_id(&UUID, chain_tx::ids::kind::WAVE)
}
const ROOT_DOC: &[u8] = b"{\"admin_drop_deletion_enabled\":false,\"chat\":{\"enabled\":true,\"links_disabled\":false},\"created_at\":1800000000000,\"description\":[],\"kind\":\"wave\",\"name\":\"Sample\",\"v\":1}\n";
const LEAF_DOC: &[u8] = b"{\"admin_drop_deletion_enabled\":false,\"chat\":{\"enabled\":true,\"links_disabled\":false},\"created_at\":1800000000000,\"description\":[],\"kind\":\"wave\",\"name\":\"Sample\",\"parent_wave\":\"0x2424242424242424242424242424242424242424242424242424242424242424\",\"v\":1}\n";
const PARENT_DOC: &[u8] = b"{\"admin_drop_deletion_enabled\":false,\"chat\":{\"enabled\":true,\"links_disabled\":false},\"created_at\":1800000000000,\"description\":[],\"kind\":\"wave\",\"name\":\"Sample\",\"parent_wave\":\"47474747-4747-4747-4747-474747474747\",\"v\":1}\n";
const LEGACY_DOC: &[u8] = b"{\"admin_drop_deletion_enabled\":false,\"chat\":{\"enabled\":true,\"links_disabled\":false},\"created_at\":1800000000000,\"description\":[],\"kind\":\"wave\",\"legacy_id\":\"47474747-4747-4747-4747-474747474747\",\"name\":\"Sample\",\"parent_wave\":null,\"serial_no\":3,\"v\":1}\n";
const DOCS: &[&[u8]] = &[LEAF_DOC, PARENT_DOC, LEGACY_DOC];

fn ledger<'a>(v: &'a Views, h: &'a HeldLists) -> Ledger<'a> {
    Ledger::bind(v, NID, v.finalized.at.root, W, h).unwrap().with_documents(DOCS)
}
fn owner() -> Wallet {
    Wallet::from_seed(b"curation controller")
}
fn author() -> Wallet {
    Wallet::from_seed(b"curation writer")
}
fn consent(l: &Ledger<'_>, act: Action, post: &B32, n: u8) -> Consent {
    let wallet = if n == 1 { owner() } else { author() };
    Consent { principal: pid(n), signature: wallet.sign(&l.challenge(act, post, &pid(n))) }
}
fn field(out: &mut Vec<u8>, b: &[u8]) {
    out.extend((b.len() as u32).to_be_bytes());
    out.extend(b)
}
fn document(selection: Option<&str>, wallet: &Wallet) -> Vec<u8> {
    let mut b = PROFILE_DOC_START.to_vec();
    b.extend(pid(1));
    b.extend(1_u32.to_be_bytes());
    field(&mut b, b"");
    b.extend([4; 32]);
    b.extend((1 + u32::from(selection.is_some())).to_be_bytes());
    field(&mut b, b"bio");
    field(&mut b, b"Keep me");
    if let Some(s) = selection {
        field(&mut b, b"profileCuration");
        field(&mut b, s.as_bytes());
    }
    let digest = crate::docs::profile_document_digest(&NID, &pid(1), 1, &keccak256(&b));
    let mut signature = vec![1];
    signature.extend(wallet.key_id());
    field(&mut signature, &wallet.sign(&digest));
    field(&mut b, &signature);
    b
}
fn envelope(text: &str, n: u64) -> Vec<u8> {
    let device = SessionKey::from_seed(b"curation event");
    let wallet = author();
    let terms = Terms {
        device_key: device.public_key(),
        scopes: ["post", "edit", "delete", "react"].map(String::from).to_vec(),
        expires_at_seconds: 1807876800,
    };
    let host = grant::APP_GRANT_DOMAINS[0];
    let message=format!("https://{host} wants you to sign in with your Ethereum account:\n{}\n\n{}\n\nURI: https://{host}\nVersion: 1\nChain ID: 1\nNonce: abcdef0123456789\nIssued At: 2026-10-12T12:00:00.000Z\nExpiration Time: 2026-10-12T12:05:00.000Z\nResources:\n- {}",eth::checksum(&wallet.address()),grant::signin_statement(&terms),grant::device_grant_urn(&terms));
    let auth_ref = eth::eip191_hash(message.as_bytes());
    let body=canonical_serde(&json!({"network":h32(&NID),"wave_id":h32(&W),"drop_type":"CHAT","title":"Sample","parts":[{"content":text,"media":[]}],"reply_to":null}),Mode::Strict).unwrap();
    let (body_hash, body_size) = body_commitment(Some(&body));
    let fields = Fields {
        kind: 1,
        kind_version: 1,
        wave: h32(&W),
        author: wallet.address(),
        key_type: 2,
        device_key: device.public_key(),
        auth_ref,
        seq: n,
        anchor: 0,
        claimed_time: T0,
        refs: vec![],
        body_hash,
        body_size,
    };
    let id = fields.event_id();
    let v = json!({"network":h32(&NID),"v":1,"kind":"curation-post","event":{
 "kind":1,"kind_version":1,"wave":h32(&W),"author":h(&wallet.address()),"key_type":2,"device_key":h32(&device.public_key()),"auth_ref":h32(&auth_ref),"seq":n,"anchor":0,"claimed_time":T0,"refs":[],"body":body,"body_hash":h32(&body_hash),"body_size":body_size,"id":h32(&id),"signature":h(&device.sign(&id))},
 "grant":{"message":message,"wallet_signature":h(&wallet.sign(&auth_ref))}});
    format!("{}\n", canonical_serde(&v, Mode::Strict).unwrap()).into_bytes()
}
fn post_id(bytes: &[u8]) -> B32 {
    cid(bytes)[4..].try_into().unwrap()
}
const META: &[u8] = b"{\"kind\":\"curation\",\"name\":\"Fixture\",\"v\":1}\n";
fn initial() -> State {
    let mut s = State::new();
    identity(&mut s, &pid(1), &[owner().address()], "creator");
    identity(&mut s, &pid(2), &[author().address()], "writer");
    let wave = Wave {
        metadata_cid: cid(LEAF_DOC).to_vec(),
        version: 1,
        controller: pid(1),
        wave_type: wave::CHAT,
        status: wave::OPEN,
        policy_version: 1,
        origin: origin::NATIVE,
        ..Wave::default()
    };
    typed::put(&mut s, &keys::wave(&W), &wave).unwrap();
    let parent = Wave { metadata_cid: cid(PARENT_DOC).to_vec(), controller: pid(2), ..wave.clone() };
    typed::put(&mut s, &keys::wave(&PARENT), &parent).unwrap();
    let root = Wave { metadata_cid: cid(LEGACY_DOC).to_vec(), origin: origin::LEGACY, ..wave };
    typed::put(&mut s, &keys::wave(&imported()), &root).unwrap();
    typed::put(
        &mut s,
        &keys::legacy_id(chain_tx::ids::legacy::WAVE, &UUID),
        &LegacyId { object_id: imported(), reservation: None },
    )
    .unwrap();
    let group =
        Group { version: 1, controller: pid(1), visibility: group::PUBLIC, active_from: T0, origin: origin::NATIVE };
    typed::put(&mut s, &keys::group(&G), &group).unwrap();
    let def = GroupDef {
        predicate_mode: group::LIST_ONLY,
        includes: vec![Member { kind: group::PRINCIPAL, value: pid(1) }],
        activation_height: 1,
        ..GroupDef::default()
    };
    typed::put(&mut s, &keys::group_def(&G, 1), &def).unwrap();
    let q = Curation {
        wave_id: W,
        version: 1,
        curators: GroupRef { group_id: G, version: 0 },
        metadata_cid: cid(META).to_vec(),
        order_key: key(0x40),
        status: status::OPEN,
        entry_count: 0,
        origin: origin::NATIVE,
    };
    typed::put(&mut s, &keys::curation(&Q1), &q).unwrap();
    s
}
fn declare(s: &mut State) {
    let v = view(s, 10);
    let lists = held_lists();
    let l = ledger(&v, &lists);
    assert!(l.declare(&consent(&l, Action::Declare, &ZERO32, 2)).is_err());
    let update = l.declare(&consent(&l, Action::Declare, &ZERO32, 1)).unwrap();
    update.apply(&l, s).unwrap()
}
fn set_profile(s: &mut State, b: &[u8]) {
    typed::put(s, &keys::profile(&pid(1)), &Profile { version: 1, doc_cid: cid(b).to_vec(), updated_height: 11 })
        .unwrap();
}
fn link() -> String {
    format!("{}:{}", h32(&W), h32(&Q1))
}
fn admit(s: &mut State, bytes: &[u8]) {
    let v = view(s, 11);
    let lists = held_lists();
    let l = ledger(&v, &lists);
    let post = post_id(bytes);
    let c = consent(&l, Action::Publish, &post, 2);
    assert!(l.admit(bytes, &consent(&l, Action::Publish, &post, 1)).is_err());
    let Admission::Accepted(u) = l.admit(bytes, &c).unwrap() else { panic!("first admission forked") };
    let stale = l.admit(bytes, &c).unwrap();
    u.apply(&l, s).unwrap();
    let Admission::Accepted(stale) = stale else { panic!("inconsistent replay") };
    assert!(stale.apply(&l, s).is_err());
}
#[test]
fn profile_requires_the_exact_signed_controller_document_and_active_public_root() {
    let h = held_lists();
    let mut s = initial();
    declare(&mut s);
    for (value, result) in [
        (None, J::Null),
        (Some("none"), json!("none")),
        (Some(&link()), json!({"waveId":h32(&W),"curationId":h32(&Q1)})),
    ] {
        let b = document(value, &owner());
        set_profile(&mut s, &b);
        let v = view(&s, 11);
        let l = ledger(&v, &h);
        assert_eq!(l.profile(&l, &pid(1), &b).unwrap()["selection"], result);
        assert!(l.profile(&l, &pid(2), &b).is_err());
        assert!(l.profile(&l, &pid(1), &document(Some("other"), &owner())).is_err());
    }
    for b in [
        document(Some("bad"), &owner()),
        document(Some(&link()), &author()),
        document(Some(&link().to_uppercase()), &owner()),
    ] {
        set_profile(&mut s, &b);
        let v = view(&s, 11);
        let l = ledger(&v, &h);
        assert!(l.profile(&l, &pid(1), &b).is_err());
    }
}

fn act(s: &mut State, at: u64, post: &B32, action: Action, actor: u8) {
    let v = view(s, at);
    let lists = held_lists();
    let l = ledger(&v, &lists);
    l.moderate(post, action, &consent(&l, action, post, actor)).unwrap().apply(&l, s).unwrap();
}
fn revocation(bytes: &[u8], cutoff: u64, at: u64) -> SignedRevocation {
    let event: J = serde_json::from_slice(bytes).unwrap();
    let mut r = SignedRevocation {
        grant_id: event["event"]["auth_ref"].as_str().unwrap().into(),
        seq_cutoff: cutoff,
        revoked_at: at,
        wallet_signature: String::new(),
    };
    r.wallet_signature = h(&author().sign(&r.terms().unwrap().digest()));
    r
}

fn revoke(s: &mut State, height: u64, bytes: &[u8], cutoff: u64) {
    let v = view(s, height);
    let lists = held_lists();
    let l = ledger(&v, &lists);
    let envelope: J = serde_json::from_slice(bytes).unwrap();
    let g = &envelope["grant"];
    let msg = g["message"].as_str().unwrap();
    let sig = g["wallet_signature"].as_str().unwrap();
    let r = revocation(bytes, cutoff, v.finalized.at.time_ms);
    let mut invalid = r.clone();
    invalid.seq_cutoff += 1;
    assert!(l.revoke(msg, sig, &invalid).is_err());
    assert!(l.revoke(msg, sig, &revocation(bytes, cutoff, v.finalized.at.time_ms + 1)).is_err());
    l.revoke(msg, sig, &r).unwrap().apply(&l, s).unwrap();
}

#[test]
fn stale_authority_private_or_unknown_wave_and_noncanonical_event_deny() {
    let mut s = initial();
    let bytes = envelope("First", 1);
    let post = post_id(&bytes);
    let lists = held_lists();
    let v = view(&s, 10);
    let l = ledger(&v, &lists);
    assert!(l.admit(&bytes, &consent(&l, Action::Publish, &post, 2)).is_err());
    declare(&mut s);
    let v = view(&s, 11);
    let l = ledger(&v, &lists);
    assert!(Ledger::bind(&v, NID, [0; 32], W, &lists).is_err());
    let other = Ledger::bind(&v, NID, v.finalized.at.root, Q2, &lists).unwrap();
    assert!(other.admit(&bytes, &consent(&other, Action::Publish, &post, 2)).is_err());
    let mut tampered: J = serde_json::from_slice(&bytes).unwrap();
    tampered["event"]["id"] = json!(h32(&Q1));
    let mut injected: J = serde_json::from_slice(&bytes).unwrap();
    injected["relay"] = json!(true);
    for b in [
        bytes[..bytes.len() - 1].to_vec(),
        vec![0; 65537],
        envelope("Zero", 0),
        format!("{}\n", canonical_serde(&tampered, Mode::Strict).unwrap()).into_bytes(),
        format!("{}\n", canonical_serde(&injected, Mode::Strict).unwrap()).into_bytes(),
    ] {
        assert!(l.admit(&b, &consent(&l, Action::Publish, &post_id(&b), 2)).is_err());
    }
    let mut w: Wave = typed::get(&s, &keys::wave(&W)).unwrap();
    w.post_group = GroupRef { group_id: G, version: 1 };
    typed::put(&mut s, &keys::wave(&W), &w).unwrap();
    let v = view(&s, 11);
    let l = ledger(&v, &lists);
    assert!(l.admit(&bytes, &consent(&l, Action::Publish, &post, 2)).is_err());
    w.read_group = w.post_group;
    typed::put(&mut s, &keys::wave(&W), &w).unwrap();
    let v = view(&s, 11);
    let l = ledger(&v, &lists);
    assert!(l.declare(&consent(&l, Action::Declare, &ZERO32, 1)).is_err());
}
#[test]
fn conflicting_sequences_tombstones_and_revocations_are_not_public() {
    let mut s = initial();
    declare(&mut s);
    let bytes = envelope("First", 1);
    let post = post_id(&bytes);
    admit(&mut s, &bytes);
    let lists = held_lists();
    let v = view(&s, 12);
    let l = ledger(&v, &lists);
    l.history(&post).unwrap();
    assert!(l.admit(&bytes, &consent(&l, Action::Publish, &post, 2)).is_err());
    let second = envelope("Second", 1);
    let other = post_id(&second);
    let Admission::Fork(update) = l.admit(&second, &consent(&l, Action::Publish, &other, 2)).unwrap() else {
        panic!("fork accepted")
    };
    let mut fork = s.fork();
    update.apply(&l, &mut fork).unwrap();
    let branch = view(&fork, 13);
    let split = ledger(&branch, &lists);
    for p in [post, other] {
        assert!(split.history(&p).is_err())
    }
    assert!(Ledger::bind(&branch, NID, v.finalized.at.root, W, &lists).is_err());
    assert!(l.moderate(&post, Action::Delete, &consent(&l, Action::Delete, &post, 1)).is_err());
    assert!(l.moderate(&post, Action::Hide, &consent(&l, Action::Hide, &post, 2)).is_err());
    let mut deleted = s.fork();
    act(&mut deleted, 12, &post, Action::Delete, 2);
    let latest = view(&deleted, 13);
    let current = ledger(&latest, &lists);
    assert!(current.history(&post).is_err());
    assert!(current.moderate(&post, Action::Restore, &consent(&current, Action::Restore, &post, 1)).is_err());
    let mut revoked = s.fork();
    revoke(&mut revoked, 12, &bytes, 0);
    assert!(ledger(&view(&revoked, 13), &lists).history(&post).is_err());
    revoke(&mut s, 12, &bytes, 2);
    let latest = view(&s, 13);
    let current = ledger(&latest, &lists);
    let next = envelope("After", 2);
    assert!(current.admit(&next, &consent(&current, Action::Publish, &post_id(&next), 2)).is_err());
    assert_eq!(current.history(&post).unwrap().0["status"]["grant"]["cutoff"], 2);
}

// Exercise the native typed handler under a synthetic verified principal.
// The transaction draft and actual envelope are tested by the API driver.
fn curate(s: &mut State, post: B32) {
    use chain_exec::{
        handlers::{curation::post_set, Cx},
        params::{Block, Params},
        signer::Signer,
    };
    use chain_tx::{
        curation::{act, CurationPostSet},
        header::TxHeader,
    };
    let address = owner().address();
    let header = TxHeader { principal: pid(1), key_type: 1, key_id: address_word(&address), ..TxHeader::default() };
    let cx = Cx {
        header: &header,
        tx_id: &[8; 32],
        signer: &Signer::Wallet { address },
        block: &Block { height: 12, time_ms: schedule().slot_start_ms(12).unwrap() },
        params: &Params::new(Rules::with_later_ops(NID)),
        tdh: &held_lists(),
        rosters: &chain_exec::consensus::NoRosters,
        meter: &chain_exec::meter::UNMETERED,
        fee: None,
        entry_ordinal: &chain_exec::EntryOrdinal::new(),
        cosigners: &[],
        signer_key: None,
        signed: &[],
    };
    let op = CurationPostSet {
        curation_id: Q1,
        expected_curation_version: 1,
        post_id: post,
        act: act::SET,
        expected_version: 0,
        order_key: key(0x40),
    };
    chain_tx::curation::check_post_set(&op).unwrap();
    post_set(s, &cx, &op).unwrap();
    assert!(post_set(s, &cx, &op).is_err());
}

fn stage(v: &Views, label: &str) -> J {
    let side = &v.finalized;
    let (app, reg) = side.state.roots();
    let pairs: Vec<_> = side.state.entries().unwrap().into_iter().map(|(k, v)| json!([h(&k), h(&v)])).collect();
    let binding = side.binding.as_ref().unwrap();
    let proof = StateProof {
        header_version: binding.header_version,
        header_fields_hash: binding.header_fields_hash,
        fields: binding.fields.clone(),
        proof: side.state.prove(&keys::wave(&W)).unwrap(),
    };
    proof.verify(&side.at.root).unwrap();
    json!({"label":label,"height":side.at.height,"timeMs":side.at.time_ms,"block":h32(&side.at.root),"app":h32(&app),"registration":h32(&reg),"pairs":pairs,"waveProof":h(&proof.encode())})
}
#[test]
fn replay_signed_profile_admission_moderation_revocation_and_mixed_page() {
    let mut s = initial();
    let lists = held_lists();
    let start = view(&s, 10);
    declare(&mut s);
    let b = document(Some(&link()), &owner());
    set_profile(&mut s, &b);
    let published = view(&s, 11);
    let bytes = envelope("First", 1);
    let post = post_id(&bytes);
    admit(&mut s, &bytes);
    curate(&mut s, post);
    let admitted = view(&s, 12);
    let l = ledger(&admitted, &lists);
    let stale = consent(&l, Action::Hide, &post, 1);
    l.history(&post).unwrap();
    act(&mut s, 12, &post, Action::Hide, 1);
    let hidden = view(&s, 13);
    assert!(ledger(&hidden, &lists).history(&post).is_err());
    act(&mut s, 13, &post, Action::Restore, 1);
    let restored = view(&s, 14);
    let r = ledger(&restored, &lists);
    assert!(r.moderate(&post, Action::Hide, &stale).is_err());
    r.history(&post).unwrap();
    revoke(&mut s, 14, &bytes, 1);
    let final_view = view(&s, 15);
    let read = ledger(&final_view, &lists);
    let (records, pins) = read.history(&post).unwrap();
    let link = read.profile(&ledger(&published, &lists), &pid(1), &b).unwrap();
    let scope =
        Snapshot::bind(&final_view.finalized, NID, final_view.finalized.at.root).unwrap().scope(&W, &Q1).unwrap();
    assert_eq!(scope["postCount"], 1);
    let stages = [
        stage(&start, "genesis"),
        stage(&published, "declared"),
        stage(&admitted, "admitted"),
        stage(&hidden, "hidden"),
        stage(&restored, "restored"),
        stage(&final_view, "revoked"),
    ];
    let controls=[(&start,Action::Declare,ZERO32,1),(&published,Action::Publish,post,2),(&admitted,Action::Hide,post,1),(&hidden,Action::Restore,post,1)].map(|(v,a,p,n)|{
 let l=ledger(v,&lists);let c=consent(&l,a,&p,n);
 json!({"action":a as u8,"principal":h32(&c.principal),"subject":h32(&p),"signature":h(&c.signature),"digest":h32(&l.challenge(a,&p,&c.principal))})
 });
    let hub = Hub::open(&dir("signed-post-history")).unwrap();
    hub.set_views(final_view);
    let page = ok(&hub, &format!("/v1/curations/{}/items?at=finalized&proof=1", h32(&Q1)));
    assert_eq!(page["data"]["posts"][0]["postId"], h32(&post));
    assert_eq!(page["read"]["root"], pins["current"]["block"]);
    let ancestry: Vec<_> = [W, PARENT, imported()]
        .iter()
        .zip(DOCS)
        .map(|(id, doc)| json!({"waveId":h32(id),"cid":h(&cid(doc)),"bytes":h(doc)}))
        .collect();
    let package = json!({"ancestry":ancestry,"records":records,"pins":pins,"scope":scope,"page":page,"profile":link["profile"],"selection":link["selection"],
 "postId":h32(&post),"post":h(&bytes),"metadata":h(META),"document":h(&b),"stages":stages,"controls":controls,"revocation":revocation(&bytes,1,restored.finalized.at.time_ms)});
    let wire = format!("{package}\n");
    assert_eq!(h32(&post_id(wire.as_bytes())), "0xfbb465faaf260a89b33882b8cd9b3912288cf262c7bc11abcabeecb8e0944375");
    println!("CURATION_HISTORY={package}");
}

#[test]
fn a_new_block_with_unchanged_trees_invalidates_pending_approvals() {
    let mut s = initial();
    let before = view(&s, 10);
    let after = view(&s, 11);
    let lists = held_lists();
    let start = ledger(&before, &lists);
    let latest = ledger(&after, &lists);
    let approval = consent(&start, Action::Declare, &ZERO32, 1);
    let pending = start.declare(&approval).unwrap();
    assert!(pending.apply(&latest, &mut s).is_err());
    assert!(latest.declare(&approval).is_err());
    assert_eq!(s.roots(), before.finalized.state.roots());
}

#[test]
fn wallet_consent_cannot_replace_a_valid_device_event_or_live_grant() {
    let mut s = initial();
    declare(&mut s);
    let bytes = envelope("First", 1);
    let lists = held_lists();
    let v = view(&s, 11);
    let l = ledger(&v, &lists);
    for (key, field, value) in [
        ("event", "signature", json!(h(&[1; 64]))),
        ("grant", "wallet_signature", json!(h(&[1; 65]))),
        ("event", "anchor", json!(1)),
        ("event", "author", json!(h(&owner().address()))),
        ("event", "body", json!("{}")),
    ] {
        let mut altered: J = serde_json::from_slice(&bytes).unwrap();
        altered[key][field] = value;
        let raw = format!("{}\n", canonical_serde(&altered, Mode::Strict).unwrap()).into_bytes();
        let c = consent(&l, Action::Publish, &post_id(&raw), 2);
        assert!(l.admit(&raw, &c).is_err());
    }
    let expired = view(&s, 300000);
    let late = ledger(&expired, &lists);
    let c = consent(&late, Action::Publish, &post_id(&bytes), 2);
    assert!(late.admit(&bytes, &c).is_err());
}

#[test]
fn privacy_and_authority_changes_disable_an_old_admission() {
    let mut s = initial();
    declare(&mut s);
    let bytes = envelope("First", 1);
    admit(&mut s, &bytes);
    let post = post_id(&bytes);
    let lists = held_lists();
    let w: Wave = typed::get(&s, &keys::wave(&W)).unwrap();
    for changed in [
        Wave { read_group: GroupRef { group_id: G, version: 1 }, ..w.clone() },
        Wave { controller: pid(2), ..w.clone() },
        Wave { policy_version: 2, ..w },
    ] {
        let mut branch = s.fork();
        typed::put(&mut branch, &keys::wave(&W), &changed).unwrap();
        let latest = view(&branch, 13);
        assert!(ledger(&latest, &lists).history(&post).is_err());
    }
}

fn replace_doc(s: &mut State, id: B32, bytes: &[u8]) {
    let mut w: Wave = typed::get(s, &keys::wave(&id)).unwrap();
    w.metadata_cid = cid(bytes).to_vec();
    typed::put(s, &keys::wave(&id), &w).unwrap();
}
fn declaration_allowed(s: &State, docs: &[&[u8]]) -> bool {
    let v = view(s, 10);
    let lists = held_lists();
    let l = ledger(&v, &lists).with_documents(docs);
    l.declare(&consent(&l, Action::Declare, &ZERO32, 1)).is_ok()
}
fn reference(parent: J) -> Vec<u8> {
    let mut doc: J = serde_json::from_slice(ROOT_DOC).unwrap();
    doc["parent_wave"] = parent;
    format!("{}\n", canonical_serde(&doc, Mode::Strict).unwrap()).into_bytes()
}
#[test]
fn ancestry_requires_real_documents_for_every_parent_until_a_verified_root() {
    let mut s = initial();
    assert!(declaration_allowed(&s, DOCS));
    assert!(!declaration_allowed(&s, &[]));
    assert!(!declaration_allowed(&s, &DOCS[..2]));
    assert!(!declaration_allowed(&s, &[LEAF_DOC, ROOT_DOC]));
    assert!(!declaration_allowed(&s, &[LEAF_DOC, PARENT_DOC, ROOT_DOC]));
    assert!(!declaration_allowed(&s, &[LEAF_DOC, PARENT_DOC, LEGACY_DOC, ROOT_DOC]));
    replace_doc(&mut s, W, ROOT_DOC);
    assert!(declaration_allowed(&s, &[ROOT_DOC]));
    let explicit = reference(J::Null);
    replace_doc(&mut s, W, &explicit);
    assert!(declaration_allowed(&s, &[&explicit]));
    let mut w: Wave = typed::get(&s, &keys::wave(&W)).unwrap();
    w.metadata_cid.clear();
    typed::put(&mut s, &keys::wave(&W), &w).unwrap();
    assert!(!declaration_allowed(&s, &[ROOT_DOC]));
}
#[test]
fn refuse_self_cycles_long_cycles_missing_objects_and_ambiguous_roots() {
    let mut s = initial();
    let back = reference(json!(h32(&W)));
    replace_doc(&mut s, PARENT, &back);
    assert!(!declaration_allowed(&s, &[LEAF_DOC, &back, LEAF_DOC]));
    replace_doc(&mut s, W, &back);
    assert!(!declaration_allowed(&s, &[&back, &back]));
    let mut alias: J = serde_json::from_slice(ROOT_DOC).unwrap();
    alias["parent_wave_id"] = json!(h32(&PARENT));
    for bytes in [
        reference(json!(h32(&Q2))),
        reference(json!("")),
        reference(json!(h32(&ZERO32))),
        format!("{}\n", canonical_serde(&alias, Mode::Strict).unwrap()).into_bytes(),
        ROOT_DOC[..ROOT_DOC.len() - 1].to_vec(),
    ] {
        replace_doc(&mut s, W, &bytes);
        assert!(!declaration_allowed(&s, &[&bytes]));
    }
}
#[test]
fn a_legacy_parent_requires_both_the_import_mapping_and_the_derived_id() {
    let mut s = initial();
    let k = keys::legacy_id(chain_tx::ids::legacy::WAVE, &UUID);
    records::remove(&mut s, &k).unwrap();
    assert!(!declaration_allowed(&s, DOCS));
    typed::put(&mut s, &k, &LegacyId { object_id: W, reservation: None }).unwrap();
    assert!(!declaration_allowed(&s, DOCS));
}
#[test]
fn any_parent_can_restrict_reads_and_a_changed_chain_requires_fresh_consent() {
    let mut s = initial();
    declare(&mut s);
    let b = document(Some(&link()), &owner());
    set_profile(&mut s, &b);
    let published = view(&s, 11);
    let bytes = envelope("First", 1);
    admit(&mut s, &bytes);
    let lists = held_lists();
    let post = post_id(&bytes);
    for id in [PARENT, imported()] {
        let w: Wave = typed::get(&s, &keys::wave(&id)).unwrap();
        for changed in [
            Wave { read_group: GroupRef { group_id: G, version: 1 }, ..w.clone() },
            Wave { status: wave::CLOSED, ..w.clone() },
            Wave { policy_version: 2, ..w.clone() },
        ] {
            let mut branch = s.fork();
            typed::put(&mut branch, &keys::wave(&id), &changed).unwrap();
            let current = view(&branch, 13);
            let l = ledger(&current, &lists);
            assert!(l.history(&post).is_err());
            assert!(l.profile(&ledger(&published, &lists), &pid(1), &b).is_err());
            let another = envelope("Second", 2);
            assert!(l.admit(&another, &consent(&l, Action::Publish, &post_id(&another), 2)).is_err());
        }
    }
    // A new valid direct root cannot be substituted for the old parent
    // even when the child Wave did not change.
    replace_doc(&mut s, PARENT, ROOT_DOC);
    let v = view(&s, 14);
    let direct: &[&[u8]] = &[LEAF_DOC, ROOT_DOC];
    let l = ledger(&v, &lists).with_documents(direct);
    assert!(l.history(&post).is_err());
    l.declare(&consent(&l, Action::Declare, &ZERO32, 1)).unwrap().apply(&l, &mut s).unwrap();
    assert!(ledger(&view(&s, 15), &lists).with_documents(direct).history(&post).is_err());
}

#[test]
fn ancestry_depth_is_bounded_without_truncating_a_private_tail() {
    for depth in [16_u8, 17] {
        let mut s = initial();
        let template: Wave = typed::get(&s, &keys::wave(&W)).unwrap();
        let mut docs = Vec::new();
        for i in 0..depth {
            let id = if i == 0 { W } else { [i; 32] };
            let doc = if i + 1 == depth { ROOT_DOC.to_vec() } else { reference(json!(h32(&[i + 1; 32]))) };
            let w = Wave { metadata_cid: cid(&doc).to_vec(), ..template.clone() };
            typed::put(&mut s, &keys::wave(&id), &w).unwrap();
            docs.push(doc);
        }
        let path: Vec<_> = docs.iter().map(Vec::as_slice).collect();
        assert_eq!(declaration_allowed(&s, &path), depth == 16);
        assert!(!declaration_allowed(&s, &path[..path.len() - 1]));
    }
}
