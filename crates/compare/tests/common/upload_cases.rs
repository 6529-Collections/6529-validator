//! The same checks run on generated examples and on historical extracts.

use crate::common;
use compare::blind::{BlindToken, KeyCycleState, KeyId, SignerStateView};
use compare::fetch::{FetchedFile, OpenError};
use compare::hash::{hex, sha256};
use compare::l1::{self, eligibility_for_meme_count};
use compare::record::Level;
use compare::upload::{ParseErrorKind, RowKey, Upload, UploadKind};
use compare::BlindError;
use tdh_core::registry::Registry;

pub struct Samples<'a> {
    pub bodies: [&'a [u8]; 3],
    pub hashes: [&'a str; 3],
}

fn fixture(samples: &Samples<'_>, name: &str) -> Vec<u8> {
    let index = match name {
        C14 => 0,
        W14 => 1,
        C13 => 2,
        _ => panic!("unexpected upload name"),
    };
    samples.bodies[index].to_vec()
}

const C14: &str = "consolidated-20261014.csv";
const W14: &str = "wallet-20261014.csv";
const C13: &str = "consolidated-20261013.csv";

pub fn fixtures_are_the_recorded_bytes(samples: &Samples<'_>) {
    for (name, want) in [(C14, samples.hashes[0]), (W14, samples.hashes[1]), (C13, samples.hashes[2])] {
        assert_eq!(hex(&sha256(&fixture(samples, name))), want, "{} has the wrong digest", name);
    }
}

/// No real wallet address is committed: every address in the fixtures is a
/// pseudonym (`0x5eed` and a rank) or one of the two sinks, and the
/// pseudonyms are the ranks 1 to 69 of one mapping for the three files.
pub fn fixtures_hold_only_pseudonyms_and_sinks(samples: &Samples<'_>) {
    let sinks = ["0x0000000000000000000000000000000000000000", "0x000000000000000000000000000000000000dead"];
    let mut ranks = std::collections::BTreeSet::new();
    for name in [C14, W14, C13] {
        let text = String::from_utf8(fixture(samples, name)).unwrap();
        let b = text.as_bytes();
        let mut i = 0;
        while let Some(at) = text[i..].find("0x").map(|a| a + i) {
            let end = (at + 2..b.len()).find(|&j| !b[j].is_ascii_hexdigit()).unwrap_or(b.len());
            let word = &text[at..end];
            i = end.max(at + 2);
            if word.len() < 42 {
                continue;
            }
            assert_eq!(word.len(), 42, "{}: {}", name, word);
            if sinks.contains(&word) {
                continue;
            }
            assert!(word.starts_with("0x5eed"), "{}: {} is not a pseudonym", name, word);
            ranks.insert(u64::from_str_radix(&word[6..], 16).unwrap());
        }
    }
    assert_eq!(ranks, (1..=69).collect());
}

/// Open a fixture through the gate with the token of `day`.
fn open(samples: &Samples<'_>, name: &str, day: u32, kind: UploadKind) -> Result<Upload, OpenError> {
    let t = common::token(day);
    let f = FetchedFile::from_bytes(&t, fixture(samples, name), None, "fixture").unwrap();
    f.open_as(&t, kind).map(|o| o.into_parts().0)
}

fn parsed(samples: &Samples<'_>) -> (Upload, Upload, Upload) {
    (
        open(samples, C14, 20_740, UploadKind::Consolidated).unwrap(),
        open(samples, W14, 20_740, UploadKind::Wallet).unwrap(),
        open(samples, C13, 20_739, UploadKind::Consolidated).unwrap(),
    )
}

/// Open edited fixture bytes with the 2026-10-14 token.
fn try_open(bytes: Vec<u8>) -> Result<Upload, OpenError> {
    let t = common::token(20_740);
    FetchedFile::from_bytes(&t, bytes, None, "edited").unwrap().open(&t).map(|o| o.into_parts().0)
}

fn parse_error(bytes: Vec<u8>) -> compare::upload::ParseError {
    match try_open(bytes) {
        Err(OpenError::Parse(e)) => e,
        other => panic!("expected a parse error, got {:?}", other.map(|u| u.rows().len())),
    }
}

pub fn uploads_parse(samples: &Samples<'_>) {
    let (c, w, c13) = parsed(samples);
    assert_eq!(
        (c.kind(), c.date(), c.cycle_day(), c.block(), c.rows().len()),
        (UploadKind::Consolidated, "20261014", 20_740, 26_187_014, 42)
    );
    assert_eq!(
        (w.kind(), w.date(), w.cycle_day(), w.block(), w.rows().len()),
        (UploadKind::Wallet, "20261014", 20_740, 26_187_014, 62)
    );
    assert_eq!((c13.date(), c13.cycle_day(), c13.block(), c13.rows().len()), ("20261013", 20_739, 26_179_841, 35));
    // Identities of one, two and three wallets, the two sinks, and every
    // collection.
    let sizes: Vec<usize> = c
        .rows()
        .iter()
        .map(|r| match &r.key {
            RowKey::Identity { wallets, .. } => wallets.len(),
            RowKey::Wallet(_) => 0,
        })
        .collect();
    for n in 1..=3 {
        assert!(sizes.contains(&n), "an identity of {} wallets", n);
    }
    let keys: Vec<String> = c.rows().iter().map(|r| r.key.text()).collect();
    assert!(keys.contains(&"0x0000000000000000000000000000000000000000".to_string()));
    assert!(keys.contains(&"0x000000000000000000000000000000000000dead".to_string()));
    for i in 0..3 {
        assert!(c.rows().iter().any(|r| !r.tokens[i].is_empty()));
    }
    // NextGen ids are uint256 values from JSON strings.
    let ng = c.rows().iter().flat_map(|r| r.tokens[2].iter()).next().unwrap();
    assert!(ng.id > tdh_core::bignum::U256::from_u128(10_000_000_000));
    // Zero-day copies: fewer day entries than copies.
    assert!(c
        .rows()
        .iter()
        .flat_map(|r| r.tokens[0].iter())
        .any(|t| (t.days_held_per_edition.len() as u64) < t.balance));
    // The wallet upload holds every member of the kept identities.
    let wallets = w.by_key();
    for r in c.rows() {
        if let RowKey::Identity { wallets: ws, .. } = &r.key {
            for a in ws {
                assert!(wallets.contains_key(&a.to_string()) || r.tokens.iter().all(Vec::is_empty), "{}", a);
            }
        }
    }
    // The header decides the kind.
    assert_eq!(try_open(fixture(samples, W14)).unwrap().kind(), UploadKind::Wallet);
    match open(samples, C14, 20_740, UploadKind::Wallet) {
        Err(OpenError::Parse(e)) => assert_eq!(e.kind, ParseErrorKind::Kind),
        other => panic!("{:?}", other.map(|u| u.kind())),
    }
}

pub fn l1_reproduces_every_row(samples: &Samples<'_>) {
    // Compare the row against its own inputs: every base, final, sum,
    // merge and boost follows from the row's own inputs. 560 Memes were
    // eligible on 2026-10-14 and 559 on 2026-10-13 (README).
    let reg = Registry::v1_0();
    let (c, w, c13) = parsed(samples);
    let rows = w.by_key();
    for (u, level, n, merge) in
        [(&c, Level::Identity, 560, true), (&w, Level::Wallet, 560, false), (&c13, Level::Identity, 559, false)]
    {
        let elig = eligibility_for_meme_count(n, &reg);
        let s = l1::check_upload(u.rows(), level, if merge { Some(&rows) } else { None }, Some(&elig), &reg, None);
        assert_eq!(s.consistent, s.rows, "{} {:?}: {:?}", u.date(), level, s.examples);
        assert!(s.tokens > 1000);
    }
    // With the wrong Meme count the boosts of full-set holders no longer
    // follow (season 17 is not yet listed): an input difference, which L1
    // reports and does not classify.
    let elig = eligibility_for_meme_count(550, &reg);
    let s = l1::check_upload(c.rows(), Level::Identity, Some(&rows), Some(&elig), &reg, None);
    assert!(s.input_only > 0 && s.outside_rule == 0 && s.our_arithmetic == 0);
}

fn edit(samples: &Samples<'_>, name: &str, from: &str, to: &str) -> Vec<u8> {
    let text = String::from_utf8(fixture(samples, name)).unwrap();
    assert!(text.contains(from), "{} not in {}", from, name);
    text.replacen(from, to, 1).into_bytes()
}

pub fn malformed_rows_are_refused(samples: &Samples<'_>) {
    let line_of = |bytes: &[u8], pat: &str| {
        let text = std::str::from_utf8(bytes).unwrap();
        text[..text.find(pat).unwrap()].matches('\n').count() + 1
    };
    let raw = fixture(samples, C14);
    // A rate in a form JavaScript never prints.
    let e = parse_error(edit(samples, C14, "\"\"hodl_rate\"\":3.94,", "\"\"hodl_rate\"\":3.940,"));
    assert_eq!(
        (e.kind, e.line, e.column.as_deref()),
        (ParseErrorKind::Number, line_of(&raw, "\"\"hodl_rate\"\":3.94,"), Some("memes"))
    );
    // An unknown key in a token object.
    assert_eq!(parse_error(edit(samples, C14, "\"\"rank\"\":", "\"\"rnk\"\":")).kind, ParseErrorKind::Token);
    // A missing column.
    let e = parse_error(edit(samples, C14, ",boost_breakdown", ""));
    assert_eq!((e.kind, e.column.as_deref()), (ParseErrorKind::Header, Some("boost_breakdown")));
    // An address that is not lowercase.
    assert_eq!(parse_error(edit(samples, W14, "\n0x", "\n0X")).kind, ParseErrorKind::Address);
    // A truncated file.
    let e = parse_error(raw[..raw.len() - 100].to_vec());
    assert!(matches!(e.kind, ParseErrorKind::Csv | ParseErrorKind::FieldCount | ParseErrorKind::Json), "{}", e);
    // CRLF line ends.
    let crlf = String::from_utf8(raw.clone()).unwrap().replace('\n', "\r\n");
    assert_eq!(parse_error(crlf.into_bytes()).kind, ParseErrorKind::Csv);
    // A line end after the last row, which json2csv never writes.
    let mut lf = raw.clone();
    lf.push(b'\n');
    assert_eq!(parse_error(lf).kind, ParseErrorKind::Csv);
    // Whitespace inside a JSON column.
    assert_eq!(parse_error(edit(samples, C14, "\"\"rank\"\":", "\"\"rank\"\": ")).kind, ParseErrorKind::Json);
    // Rows of another cycle mixed in.
    let other = fixture(samples, C13);
    let other_row = std::str::from_utf8(&other).unwrap().split('\n').nth(1).unwrap().to_string();
    let mixed = format!("{}\n{}", String::from_utf8(raw).unwrap(), other_row);
    assert_eq!(parse_error(mixed.into_bytes()).kind, ParseErrorKind::Cycle);
}

pub fn a_file_opens_only_for_its_own_cycle(samples: &Samples<'_>) {
    let t39 = common::token(20_739);
    let t40 = common::token(20_740);
    let f = FetchedFile::from_bytes(&t40, fixture(samples, C13), None, "fixture").unwrap();
    assert!(matches!(f.open(&t40), Err(OpenError::Blind(BlindError::CycleMismatch { token: 20_740, data: 20_739 }))));
    let f = FetchedFile::from_bytes(&t39, fixture(samples, C13), None, "fixture").unwrap();
    let opened = f.open(&t39).unwrap();
    assert_eq!(opened.upload().cycle_day(), 20_739);
    assert_eq!(hex(&opened.source().digest().sha256), samples.hashes[2]);
    assert_eq!(opened.raw_for_storage(&t39).unwrap(), &fixture(samples, C13)[..]);
    assert!(opened.raw_for_storage(&t40).is_err());
}

/// Cycle 20,740 is open for the node's key; 20,739 is closed.
struct OpenFor20740;

impl SignerStateView for OpenFor20740 {
    fn node_keys(&self) -> Result<Vec<KeyId>, String> {
        Ok(vec![[7; 32]])
    }

    fn key_state(&self, _key: &KeyId, cycle_day: u32) -> Result<KeyCycleState, String> {
        Ok(if cycle_day < 20_740 { KeyCycleState::Voted } else { KeyCycleState::Open })
    }
}

/// Review probe `gate_bypass_by_relabelling_the_upload`: the probe parsed
/// the open cycle's uploads with the public parsers, relabelled them as
/// 20,739 and admitted them with that cycle's token, and read a fetched
/// file's bytes without the date check. The parsers are private and the
/// fields read-only now (`tests/ui`, checked by `tests/compile_fail.rs`); at run
/// time the only way in refuses the file.
pub fn the_open_cycles_upload_stays_out(samples: &Samples<'_>) {
    assert!(matches!(BlindToken::issue(&OpenFor20740, 20_740), Err(BlindError::StillOpen { .. })));
    let t39 = BlindToken::issue(&OpenFor20740, 20_739).unwrap();
    for (name, kind) in [(C14, UploadKind::Consolidated), (W14, UploadKind::Wallet)] {
        let f = FetchedFile::from_bytes(&t39, fixture(samples, name), None, "gateway").unwrap();
        assert!(!format!("{:?}", f).contains("26187014"), "the bytes are not shown");
        let e = f.open_as(&t39, kind).unwrap_err();
        assert_eq!(e, OpenError::Blind(BlindError::CycleMismatch { token: 20_739, data: 20_740 }));
    }
    // Verifier probe `n9`: the last row's block changed, so the file no
    // longer parses. Under 20,739's token it was parsed first, and the
    // parse error, quoting 20,740's values, came back as 20,739's
    // PARSE_FAILED. The date column is checked first: refused by cycle.
    let mut cb = fixture(samples, C14);
    let pat = b",26187014,20261014,";
    let last = cb.windows(pat.len()).rposition(|w| w == pat).unwrap();
    cb[last + 8] = b'5';
    let f = FetchedFile::from_bytes(&t39, cb.clone(), None, "gateway").unwrap();
    assert_eq!(f.open(&t39).unwrap_err(), OpenError::Blind(BlindError::CycleMismatch { token: 20_739, data: 20_740 }));
    // Under its own cycle's token the same bytes are a parse error.
    let t40 = common::token(20_740);
    let f = FetchedFile::from_bytes(&t40, cb, None, "gateway").unwrap();
    assert!(matches!(f.open(&t40), Err(OpenError::Parse(e)) if e.kind == ParseErrorKind::Cycle));
}
