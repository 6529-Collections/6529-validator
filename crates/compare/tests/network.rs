//! Opt-in network test: the real uploads, downloaded from Arweave.
//!
//! Nothing of the real uploads is committed (`tests/fixtures/README.md`).
//! This test fetches all three historical files by
//! their Arweave ids, from the default gateways, and checks:
//!
//! - each transaction header verifies under the uploader's known address
//!   (`id` is the hash of the signature, RSA-PSS over the deep hash, owner
//!   address), with the size and content type pinned here;
//! - each body is the signed data (`data_root`, size) and has the pinned
//!   SHA-256 and Keccak-256;
//! - each opens through the blind gate for its own cycle only, and L1
//!   recomputes every one of its rows from the row's own inputs;
//! - each historical extract has its original digest and every row matches its full file, with
//!   `consolidation_display` redacted and the addresses replaced by one
//!   order-preserving mapping to the `0x5eed` pseudonyms, the sinks kept.
//!
//! About 135 MB are downloaded. Python 3 regenerates the extracts in memory. Run it with
//! `cargo test -p compare --features http --test network -- --ignored`.

#![cfg(feature = "http")]

#[path = "common/upload_cases.rs"]
mod cases;
mod common;

use compare::arweave::{ArweaveAddress, TxHeader};
use compare::fetch::{
    ArweaveId, ArweaveSource, FetchedFile, Fetcher, Gateways, Method, OpenError, Politeness, ProcessRandom, Request,
    ThreadPause, MAX_HEADER_BYTES,
};
use compare::hash::{hex, parse_digest, ReportedHash};
use compare::l1::{self, eligibility_for_meme_count};
use compare::record::Level;
use compare::upload::{Upload, UploadKind};
use compare::BlindError;
use std::collections::BTreeMap;
use std::io::Write;
use std::process::{Command, Stdio};
use std::time::Duration;
use tdh_core::registry::Registry;

/// One signed historical upload and its checked digests.
struct Pinned {
    id: &'static str,
    kind: UploadKind,
    fixture: &'static str,
    cycle_day: u32,
    block: u64,
    rows: usize,
    bytes: u64,
    sha256: &'static str,
    keccak256: &'static str,
    eligible_memes: u64,
}

const UPLOADS: [Pinned; 3] = [
    Pinned {
        id: "5V7lje2GIOEr6opL7J6j7KPcBiZDeGFNSrUtkRPpQI8",
        kind: UploadKind::Consolidated,
        fixture: "consolidated-20261014.csv",
        cycle_day: 20_740,
        block: 26_187_014,
        rows: 10_282,
        bytes: 44_645_249,
        sha256: "a37ea6d61d81398a301d0f7c8c4dfda68846f3dc9d505b0542953c06f85ca275",
        keccak256: "ac0d5e49f860c0ecbc150b6f1c7cef86b859381951bf6503305d1b10b68de9c4",
        eligible_memes: 560,
    },
    Pinned {
        id: "p1ZpChcxNbFasJyZKLplZbDO4ZLm3KB7C5NceNzrmjI",
        kind: UploadKind::Wallet,
        fixture: "wallet-20261014.csv",
        cycle_day: 20_740,
        block: 26_187_014,
        rows: 11_133,
        bytes: 46_423_585,
        sha256: "70f68be96b6519f4a0657f9518d30ff36c362b28e833f9ede7620bdabd9497d2",
        keccak256: "aed2cc247c6422b3f61ac88bf01e9334f7e2f018c88ad4b23bdcdcc884e1c1c7",
        eligible_memes: 560,
    },
    Pinned {
        id: "250Amm_PGfsFZ_79ZX0_FcV7B6IR7xlwcsG7KRyXank",
        kind: UploadKind::Consolidated,
        fixture: "consolidated-20261013.csv",
        cycle_day: 20_739,
        block: 26_179_841,
        rows: 10_279,
        bytes: 44_627_889,
        sha256: "8b3475fcddb470b112111b5f13e755d130aa7c2dc0d918d9791d16a129a35136",
        keccak256: "66b28b07662b25f1dd1deacfbeb79bd54b5517fa22b50dd93865d95835a1eb4c",
        eligible_memes: 559,
    },
];

fn polite() -> Politeness {
    let mut p = Politeness::generic();
    p.min_delay = Duration::from_millis(100);
    p.max_delay = Duration::from_millis(500);
    p
}

/// The header of `id` from the first gateway that serves one.
fn header(fetcher: &dyn Fetcher, id: &str) -> TxHeader {
    let mut errors = Vec::new();
    for g in Gateways::default_list().list() {
        let req = Request {
            method: Method::Get,
            url: format!("{}/tx/{}", g, id),
            user_agent: polite().user_agent,
            max_bytes: MAX_HEADER_BYTES,
        };
        match fetcher.fetch(&req).map(|b| TxHeader::parse(&b)) {
            Ok(Ok(h)) => return h,
            Ok(Err(e)) => errors.push(format!("{}: {}", g, e)),
            Err(e) => errors.push(format!("{}: {}", g, e)),
        }
    }
    panic!("no gateway served the header of {}: {:?}", id, errors)
}

const ADDRESS_LEN: usize = 42;

/// The lowercase addresses in a line, in order, with their positions.
fn addresses(line: &str) -> Vec<(usize, &str)> {
    let b = line.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(at) = line[i..].find("0x").map(|a| a + i) {
        let end = (at + 2..b.len()).find(|&j| !matches!(b[j], b'0'..=b'9' | b'a'..=b'f')).unwrap_or(b.len());
        if end - at == ADDRESS_LEN {
            out.push((at, &line[at..end]));
        }
        i = end.max(at + 2);
    }
    out
}

/// The line with every address replaced by a placeholder.
fn shape(line: &str) -> String {
    let mut s = String::with_capacity(line.len());
    let mut last = 0;
    for (at, _) in addresses(line) {
        s.push_str(&line[last..at]);
        s.push_str("0x?");
        last = at + ADDRESS_LEN;
    }
    s.push_str(&line[last..]);
    s
}

/// A consolidated row with its `consolidation_display` (the second field,
/// quoted when it holds a comma or a quote) replaced by `redacted`, as
/// `tests/fixtures/trim.py` does.
fn redact_display(line: &str) -> String {
    let start = line.find(',').unwrap() + 1;
    let b = line.as_bytes();
    let end = if b[start] == b'"' {
        let mut i = start + 1;
        loop {
            let q = i + line[i..].find('"').unwrap();
            if b.get(q + 1) == Some(&b'"') {
                i = q + 2;
            } else {
                break q + 1;
            }
        }
    } else {
        start + line[start..].find(',').unwrap()
    };
    format!("{}redacted{}", &line[..start], &line[end..])
}

/// Check that every fixture row is a row of the full file under one
/// address mapping, which is extended here.
fn check_fixture_rows(p: &Pinned, full: &str, fx: &str, mapping: &mut BTreeMap<String, String>) {
    let (fx_head, fx_rows) = fx.split_once('\n').unwrap();
    let (head, rows) = full.split_once('\n').unwrap();
    assert_eq!(fx_head, head, "{}: the header", p.fixture);
    let mut by_shape: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for line in rows.split('\n') {
        let line = if p.kind == UploadKind::Consolidated { redact_display(line) } else { line.to_string() };
        by_shape.entry(shape(&line)).or_default().push(line);
    }
    for row in fx_rows.split('\n') {
        let mine: Vec<&str> = addresses(row).into_iter().map(|(_, a)| a).collect();
        let candidates =
            by_shape.get(&shape(row)).unwrap_or_else(|| panic!("{}: a row not in the full file", p.fixture));
        let consistent = candidates.iter().find(|real| {
            let theirs: Vec<&str> = addresses(real).into_iter().map(|(_, a)| a).collect();
            theirs.len() == mine.len()
                && theirs.iter().zip(&mine).all(|(r, f)| mapping.get(*r).map(|m| m == f).unwrap_or(true))
        });
        let real = consistent.unwrap_or_else(|| panic!("{}: no row maps consistently", p.fixture));
        for ((_, r), f) in addresses(real).into_iter().zip(mine) {
            mapping.insert(r.to_string(), f.to_string());
        }
    }
}

/// The mapping is a bijection that keeps the order of addresses, maps the
/// sinks to themselves and every other address to `0x5eed` and its rank.
fn check_mapping(mapping: &BTreeMap<String, String>) {
    let sinks = ["0x0000000000000000000000000000000000000000", "0x000000000000000000000000000000000000dead"];
    let real: Vec<&String> = mapping.keys().filter(|a| !sinks.contains(&a.as_str())).collect();
    for (rank, a) in real.iter().enumerate() {
        assert_eq!(mapping[*a], format!("0x5eed{:036x}", rank + 1), "{}", a);
    }
    for s in sinks {
        if let Some(m) = mapping.get(s) {
            assert_eq!(m, s);
        }
    }
}

/// Derive the three original extracts from verified uploads, entirely in memory.
/// Python must consume all three length-prefixed inputs before it writes output.
fn check_historical_samples(fulls: &[String], mapping: &mut BTreeMap<String, String>) {
    assert_eq!(fulls.len(), UPLOADS.len());
    let python = if cfg!(windows) { "python" } else { "python3" };
    let mut child = Command::new(python)
        .args(["-I", "-B", "tests/fixtures/trim.py", "--stream"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("the historical test needs Python 3");
    {
        let mut input = child.stdin.take().unwrap();
        for full in fulls {
            input.write_all(&(full.len() as u64).to_be_bytes()).unwrap();
            input.write_all(full.as_bytes()).unwrap();
        }
    }
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success(), "historical selection failed");
    let mut cursor = output.stdout.as_slice();
    let bodies = std::array::from_fn(|_| {
        let len = u64::from_be_bytes(cursor[..8].try_into().unwrap());
        let (body, rest) = cursor[8..].split_at(usize::try_from(len).unwrap());
        cursor = rest;
        body
    });
    assert!(cursor.is_empty());
    let samples = cases::Samples {
        bodies,
        hashes: [
            "cf7e1663093858ae1014bb4fa723de1c538224db7dc671eca88963e90c018882",
            "90fb8cca72d4b9a366a5deae024f02236319098949996348c43014d6c1fd66ec",
            "b8126ba36c25292189aa1f3c9092cdb7aa59d5c1067fe6a3058fcfb5f1f55747",
        ],
    };
    cases::fixtures_are_the_recorded_bytes(&samples);
    cases::fixtures_hold_only_pseudonyms_and_sinks(&samples);
    cases::uploads_parse(&samples);
    cases::l1_reproduces_every_row(&samples);
    cases::malformed_rows_are_refused(&samples);
    cases::a_file_opens_only_for_its_own_cycle(&samples);
    cases::the_open_cycles_upload_stays_out(&samples);
    for ((p, full), body) in UPLOADS.iter().zip(fulls).zip(samples.bodies) {
        check_fixture_rows(p, full, std::str::from_utf8(body).unwrap(), mapping);
    }
}

#[test]
#[ignore]
fn the_real_uploads_from_arweave() {
    let fetcher = compare::http::UreqFetcher::new(Duration::from_secs(900));
    let uploader = ArweaveAddress::known_uploader();
    let reg = Registry::v1_0();
    let mut mapping: BTreeMap<String, String> = BTreeMap::new();
    let mut opened: Vec<Upload> = Vec::new();
    let mut fulls: Vec<String> = Vec::new();
    for p in &UPLOADS {
        let id = ArweaveId::parse(p.id).unwrap();
        // The header: the uploader's signature over the pinned size.
        let h = header(&fetcher, p.id);
        let v = h.verify(&id, &uploader).unwrap_or_else(|e| panic!("{}: {}", p.id, e));
        assert_eq!((v.data_size(), v.content_type()), (p.bytes, Some("text/csv")), "{}", p.id);
        // The body, through the source that checks it against the header,
        // with the pinned SHA-256 as the one reported hash.
        let mut src = ArweaveSource::new(
            &fetcher,
            Gateways::default_list(),
            uploader.clone(),
            polite(),
            Box::new(ThreadPause),
            Box::new(ProcessRandom::new()),
        );
        let token = common::token(p.cycle_day);
        let want = ReportedHash::Sha256(parse_digest(p.sha256).unwrap());
        let f = src.fetch(&token, &id, &[want]).unwrap_or_else(|e| panic!("{}: {}", p.id, e));
        let s = f.source().clone();
        assert!(s.arweave_verified(), "{}", p.id);
        assert_eq!((s.peer_reports_matched(), s.peer_conflicts().len()), (1, 0));
        assert_eq!(
            (hex(&s.digest().sha256), hex(&s.digest().keccak256), s.digest().bytes),
            (p.sha256.to_string(), p.keccak256.to_string(), p.bytes)
        );
        // Another day's token refuses it by its date column.
        let other = common::token(p.cycle_day + 1);
        let g = src.fetch(&other, &id, &[want]).unwrap();
        assert_eq!(
            g.open(&other).unwrap_err(),
            OpenError::Blind(BlindError::CycleMismatch { token: p.cycle_day + 1, data: p.cycle_day })
        );
        let o = f.open_as(&token, p.kind).unwrap_or_else(|e| panic!("{}: {}", p.id, e));
        let full = String::from_utf8(o.raw_for_storage(&token).unwrap().to_vec()).unwrap();
        let u = o.into_parts().0;
        assert_eq!((u.cycle_day(), u.block(), u.rows().len()), (p.cycle_day, p.block, p.rows), "{}", p.id);
        opened.push(u);
        fulls.push(full);
    }
    check_historical_samples(&fulls, &mut mapping);
    check_mapping(&mapping);
    assert_eq!(mapping.len(), 69 + 2, "the README's 69 pseudonyms and the two sinks");
    // L1 on every row of the full files (layer 1 of the P26 replay).
    let wallets = opened[1].by_key();
    for (i, (level, merge)) in
        [(Level::Identity, true), (Level::Wallet, false), (Level::Identity, false)].into_iter().enumerate()
    {
        let p = &UPLOADS[i];
        let elig = eligibility_for_meme_count(p.eligible_memes, &reg);
        let s = l1::check_upload(
            opened[i].rows(),
            level,
            if merge { Some(&wallets) } else { None },
            Some(&elig),
            &reg,
            None,
        );
        assert_eq!((s.rows, s.consistent), (p.rows as u64, p.rows as u64), "{}: {:?}", p.id, s.examples);
    }
    // The bytes the fixtures came from: a local copy opened by the gate.
    let t = common::token(20_740);
    let f = FetchedFile::from_bytes(
        &t,
        fulls[0].clone().into_bytes(),
        Some(ArweaveId::parse(UPLOADS[0].id).unwrap()),
        "copy",
    )
    .unwrap();
    assert!(!f.source().arweave_verified());
}
