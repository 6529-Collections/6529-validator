//! Arweave verification, offline: a synthetic format 2 transaction over the
//! generated wallet fixture, signed with a throwaway key
//! (`tests/fixtures/README.md`), runs the header checks, the chunk tree and
//! the fetch path end to end. The real uploads' transactions are checked by
//! the opt-in network test (`tests/network.rs`), which downloads them.

mod common;

use compare::arweave::{chunk_ranges, data_root, data_root_of_chunks, ArweaveAddress, ArweaveError, TxHeader};
use compare::class::{AlertLevel, Class};
use compare::engine::{compare, CompareOptions, LiveInput};
use compare::fetch::{
    ArweaveId, ArweaveSource, FetchError, FetchedFile, Fetcher, Gateways, Pause, Politeness, ProcessRandom, Request,
};
use compare::hash::{b64url, b64url_decode, keccak256, sha256, ReportedHash};
use compare::notes::NoteSet;
use compare::upload::UploadKind;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

fn fixture(name: &str) -> Vec<u8> {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(name);
    std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {}", p.display(), e))
}

const SYNTHETIC: &str = "arweave/synthetic-tx-wallet-20261014.json";

/// The synthetic header, its id and its signer.
fn synthetic() -> (Vec<u8>, TxHeader, ArweaveId, ArweaveAddress) {
    let bytes = fixture(SYNTHETIC);
    let h = TxHeader::parse(&bytes).unwrap();
    let id = ArweaveId::parse(&h.id).unwrap();
    let owner = ArweaveAddress::of_owner(&h.owner);
    (bytes, h, id, owner)
}

#[test]
fn the_synthetic_transaction_signs_the_wallet_fixture() {
    let (_, h, id, owner) = synthetic();
    let v = h.verify(&id, &owner).unwrap();
    assert_eq!((v.content_type(), v.owner()), (Some("text/csv"), &owner));
    let body = fixture("wallet-20261014.csv");
    assert_eq!(v.data_size(), body.len() as u64);
    assert_eq!(chunk_ranges(body.len() as u64).len(), 2);
    assert_eq!(data_root(&body).to_vec(), h.data_root);
    v.check_data(&body).unwrap();
    let mut other = body.clone();
    other[1000] ^= 1;
    assert!(matches!(v.check_data(&other), Err(ArweaveError::Data(_))));
    assert!(matches!(v.check_data(&body[..body.len() - 1]), Err(ArweaveError::Data(_))));
    // Not the uploader of 6529.io's files.
    assert!(matches!(h.verify(&id, &ArweaveAddress::known_uploader()), Err(ArweaveError::NotUploader { .. })));
    assert_eq!(b64url_decode(&h.id).unwrap().len(), 32);
}

#[test]
fn forged_headers_are_refused() {
    let (_, good, id, owner) = synthetic();
    // Another data_root (a gateway passing off another file).
    let mut h = good.clone();
    h.data_root[0] ^= 1;
    assert!(matches!(h.verify(&id, &owner), Err(ArweaveError::Signature(_))));
    // Another size.
    let mut h = good.clone();
    h.data_size = "397913".into();
    assert!(matches!(h.verify(&id, &owner), Err(ArweaveError::Signature(_))));
    // Another tag.
    let mut h = good.clone();
    h.tags[0].1 = b"text/plain".to_vec();
    assert!(matches!(h.verify(&id, &owner), Err(ArweaveError::Signature(_))));
    // A signature bit flipped: the id no longer is its hash.
    let mut h = good.clone();
    h.signature[5] ^= 1;
    assert!(matches!(h.verify(&id, &owner), Err(ArweaveError::Id(_))));
    // ... and with the id recomputed, the signature fails.
    h.id = b64url(&sha256(&h.signature));
    let forged_id = ArweaveId::parse(&h.id).unwrap();
    assert!(matches!(h.verify(&forged_id, &owner), Err(ArweaveError::Signature(_))));
    // The header served for another id.
    let other_id = ArweaveId::parse("p1ZpChcxNbFasJyZKLplZbDO4ZLm3KB7C5NceNzrmjI").unwrap();
    assert!(matches!(good.verify(&other_id, &owner), Err(ArweaveError::Id(_))));
    // A genuine signature by another key than the expected uploader's.
    assert!(matches!(good.verify(&id, &ArweaveAddress::known_uploader()), Err(ArweaveError::NotUploader { .. })));
    // Format 1 is not checked.
    let mut h = good.clone();
    h.format = 1;
    assert!(matches!(h.verify(&id, &owner), Err(ArweaveError::Format(1))));
}

#[test]
fn the_chunk_tree_gives_the_signed_data_root() {
    let (_, h, _, _) = synthetic();
    let body = fixture("wallet-20261014.csv");
    let ranges = chunk_ranges(body.len() as u64);
    let chunks: Vec<([u8; 32], u64)> =
        ranges.iter().map(|r| (sha256(&body[r.0 as usize..r.1 as usize]), r.1)).collect();
    assert_eq!(data_root_of_chunks(&chunks).to_vec(), h.data_root);
    // One hash changed: another root.
    let mut bad = chunks.clone();
    bad[1].0[0] ^= 1;
    assert_ne!(data_root_of_chunks(&bad).to_vec(), h.data_root);
}

/// Serves canned bodies by URL.
#[derive(Default)]
struct Mock {
    bodies: BTreeMap<String, Vec<u8>>,
    log: RefCell<Vec<String>>,
}

impl Fetcher for Mock {
    fn fetch(&self, request: &Request) -> Result<Vec<u8>, FetchError> {
        self.log.borrow_mut().push(request.url.clone());
        self.bodies.get(&request.url).cloned().ok_or(FetchError::Status(404))
    }
}

struct NoPause;

impl Pause for NoPause {
    fn pause(&mut self, _d: Duration) {}
}

fn source<'a>(m: &'a Mock, uploader: ArweaveAddress) -> ArweaveSource<'a> {
    ArweaveSource::new(
        m,
        Gateways::new(&["https://a.example", "https://b.example"]).unwrap(),
        uploader,
        Politeness::generic(),
        Box::new(NoPause),
        Box::new(ProcessRandom::seeded(3)),
    )
}

/// Review finding (no data_root, signature or owner check; any one
/// matching reported hash accepted): the verified body is required and
/// accepted with no reported hash; reported hashes that disagree with it
/// are conflicts, which the comparison reports with AL2; a tampered body is
/// refused whatever peers report; another key's transaction is refused.
#[test]
fn fetching_verifies_against_the_transaction() {
    let (header, _, id, owner) = synthetic();
    let body = fixture("wallet-20261014.csv");
    let mut tampered = body.clone();
    tampered[2000] ^= 1;
    let mut m = Mock::default();
    for g in ["https://a.example", "https://b.example"] {
        m.bodies.insert(format!("{}/tx/{}", g, id), header.clone());
    }
    m.bodies.insert(format!("https://a.example/{}", id), tampered.clone());
    m.bodies.insert(format!("https://b.example/{}", id), body.clone());
    let t = common::token(20_740);

    // No reported hash: the verified body.
    let f = source(&m, owner.clone()).fetch(&t, &id, &[]).unwrap();
    assert!(f.source().arweave_verified());
    assert_eq!(f.source().served_by(), "https://b.example");
    assert!(f.source().peer_conflicts().is_empty());

    // Peers that report the tampered file, and one that reports the real
    // one: the verified body, with the tampered report as a conflict.
    let fake = ReportedHash::Keccak256(keccak256(&tampered));
    let real = ReportedHash::Sha256(sha256(&body));
    let f = source(&m, owner.clone()).fetch(&t, &id, &[fake, real]).unwrap();
    assert!(f.source().arweave_verified());
    assert_eq!((f.source().peer_reports(), f.source().peer_reports_matched()), (2, 1));
    assert_eq!(f.source().peer_conflicts(), &[fake][..]);

    // The comparison reports the conflict (AL2), and its sources are the
    // ones the fetch recorded.
    let opened = f.open_as(&t, UploadKind::Wallet).unwrap();
    assert!(opened.source().arweave_verified());
    let c13 = common::token(20_739);
    assert!(opened.raw_for_storage(&c13).is_err());
    let (reg, input) = common::load("23-identity-sums.json");
    let out = common::run(&input, &reg);
    let c =
        common::render(&common::rows(&out, UploadKind::Consolidated), UploadKind::Consolidated, "20261014", 26_187_014);
    let live = LiveInput::admit(&t, common::open(&t, &c), opened).unwrap();
    let snap = common::snapshot(20_740, &out, &input, false);
    let r = compare(&snap, None, &live, &NoteSet::empty(20_740), &reg, &CompareOptions::default()).unwrap();
    assert!(r.alerts.iter().any(|a| a.level == AlertLevel::AL2 && a.reason.contains("another file")), "{:?}", r.alerts);
    assert!(r.count(Class::D) > 0); // the wallet fixture is not vector 23's
    assert_eq!(r.sources.iter().map(|s| s.arweave_verified()).collect::<Vec<_>>(), vec![false, true]);

    // Every gateway serves the tampered body: nothing is accepted, even
    // with a peer hash that matches it.
    let mut m2 = Mock::default();
    for g in ["https://a.example", "https://b.example"] {
        m2.bodies.insert(format!("{}/tx/{}", g, id), header.clone());
        m2.bodies.insert(format!("{}/{}", g, id), tampered.clone());
    }
    let e = source(&m2, owner.clone()).fetch(&t, &id, &[fake]).unwrap_err();
    assert!(e.to_string().contains("data_root"), "{}", e);

    // The transaction is genuine but not the expected uploader's: refused
    // before any body is fetched.
    let e = source(&m, ArweaveAddress::known_uploader()).fetch(&t, &id, &[real]).unwrap_err();
    assert!(matches!(e, FetchError::Arweave(ArweaveError::NotUploader { .. })), "{}", e);

    // No header anywhere: only agreeing reports accept an unverified body.
    let mut m3 = Mock::default();
    m3.bodies.insert(format!("https://a.example/{}", id), body.clone());
    m3.bodies.insert(format!("https://b.example/{}", id), body.clone());
    let f = source(&m3, owner.clone()).fetch(&t, &id, &[real]).unwrap();
    assert!(!f.source().arweave_verified());
    assert!(source(&m3, owner.clone()).fetch(&t, &id, &[]).is_err());
    assert!(source(&m3, owner).fetch(&t, &id, &[real, fake]).is_err());
}

/// The verifier's probe `n4` on the synthetic transaction: a gateway that
/// alters one digit of a value, or serves the header of another id, gets
/// nothing past the checks.
#[test]
fn gateways_cannot_feed_a_fabricated_upload() {
    let (header, _, id, owner) = synthetic();
    let body = fixture("wallet-20261014.csv");
    // One digit of a TDH value changed: still a valid upload.
    let text = String::from_utf8(body.clone()).unwrap();
    let line = text.split('\n').nth(1).unwrap();
    let at = text.find(line).unwrap() + line.find(",26187014,20261014,").unwrap() + ",26187014,20261014,".len();
    let mut forged = body.clone();
    let k = (at..).find(|&i| forged[i].is_ascii_digit() && forged[i] != b'9').unwrap();
    forged[k] += 1;
    let t = common::token(20_740);
    let f = FetchedFile::from_bytes(&t, forged.clone(), None, "check").unwrap();
    assert!(f.open(&t).is_ok(), "the forged file parses");
    fn three<'a>(m: &'a Mock, owner: &ArweaveAddress) -> ArweaveSource<'a> {
        ArweaveSource::new(
            m,
            Gateways::new(&["https://a.example", "https://b.example", "https://c.example"]).unwrap(),
            owner.clone(),
            Politeness::generic(),
            Box::new(NoPause),
            Box::new(ProcessRandom::seeded(11)),
        )
    }
    let gw = |m| three(m, &owner);
    // a: forged, b: genuine, c: down. The genuine body, verified.
    let mut m = Mock::default();
    for g in ["a", "b", "c"] {
        m.bodies.insert(format!("https://{}.example/tx/{}", g, id), header.clone());
    }
    m.bodies.insert(format!("https://a.example/{}", id), forged.clone());
    m.bodies.insert(format!("https://b.example/{}", id), body.clone());
    let f = gw(&m).fetch(&t, &id, &[]).unwrap();
    assert!(f.source().arweave_verified());
    assert_eq!(f.source().served_by(), "https://b.example");
    // Every gateway forged, with colluding peer hashes: refused.
    let mut m = Mock::default();
    for g in ["a", "b", "c"] {
        m.bodies.insert(format!("https://{}.example/tx/{}", g, id), header.clone());
        m.bodies.insert(format!("https://{}.example/{}", g, id), forged.clone());
    }
    let colluding = [ReportedHash::Sha256(sha256(&forged)), ReportedHash::Keccak256(keccak256(&forged))];
    assert!(gw(&m).fetch(&t, &id, &colluding).is_err());
    // The header withheld everywhere: with no reported hash nothing is
    // accepted; a colluding peer hash accepts the body unverified, and it
    // is labelled so (P53 §12 item 2's peer-hash rule).
    let mut m = Mock::default();
    for g in ["a", "b", "c"] {
        m.bodies.insert(format!("https://{}.example/{}", g, id), forged.clone());
    }
    assert!(gw(&m).fetch(&t, &id, &[]).unwrap_err().to_string().contains("no reported hash"));
    let f = gw(&m).fetch(&t, &id, &colluding[..1]).unwrap();
    assert!(!f.source().arweave_verified());
}

/// The verifier's probe `n3` (report integrity): a file built from bytes
/// the node holds could be relabelled as Arweave-verified, with matching
/// peer reports, before it was opened, and the comparison's sources then
/// claimed a check that never ran. A source is set by the fetching code
/// only (`tests/ui/source_is_read_only.rs` shows the relabelling no longer
/// compiles); bytes the node holds are unverified, whatever id they name.
#[test]
fn local_bytes_never_claim_an_arweave_check() {
    let (_, _, id, _) = synthetic();
    let t = common::token(20_740);
    let f = FetchedFile::from_bytes(&t, fixture("wallet-20261014.csv"), Some(id.clone()), "local").unwrap();
    let s = f.source().clone();
    assert_eq!((s.arweave_id(), s.served_by(), s.arweave_verified()), (Some(&id), "local", false));
    assert_eq!((s.peer_reports(), s.peer_reports_matched()), (0, 0));
    let o = f.open(&t).unwrap();
    assert!(!o.source().arweave_verified());
    assert_eq!(o.source().digest(), s.digest());
}
