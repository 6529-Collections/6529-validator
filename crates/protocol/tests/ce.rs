//! CE round trips of every v1 object, and the decoder's rejections (P28
//! §2.6, P53 §7.1).

mod common;

use common::{bls, grant, samples, vote_sig, wallet};
use keys::digests::{ReportKind, SourceClass};
use keys::keccak256;
use protocol::ce::{CeError, TopLevel};
use protocol::messages::*;
use protocol::schema;

fn bytes_of(m: &Message) -> Vec<u8> {
    m.encode().unwrap()
}

fn sample(pred: impl Fn(&Message) -> bool) -> Message {
    samples().into_iter().find(pred).unwrap()
}

#[test]
fn every_object_round_trips() {
    for m in samples() {
        let b = bytes_of(&m);
        let back = Message::decode(&b).unwrap();
        assert_eq!(back, m);
        assert_eq!(back.encode().unwrap(), b);
        let bound = match m {
            Message::Vote(_) => schema::VOTE_MAX,
            Message::Grant(_) | Message::DelegateGrant(_) => schema::GRANT_MAX,
            Message::Certificate(_) => schema::CERTIFICATE_MAX,
            Message::CycleReport(_) => schema::CYCLE_REPORT_MAX,
            Message::CompareReport(_) => schema::COMPARE_REPORT_MAX,
            Message::Evidence(_) => schema::EVIDENCE_MAX,
            Message::Roster(_) => schema::ROSTER_MAX,
            Message::TProof(_) => schema::TPROOF_MAX,
        };
        assert!(b.len() <= bound);
    }
    // The vote is P53's "about 200 bytes".
    let v = bytes_of(&sample(|m| matches!(m, Message::Vote(_))));
    assert_eq!(v.len(), 4 + 197);
}

#[test]
fn trailing_bytes_and_every_truncation_are_rejected() {
    for m in samples() {
        let b = bytes_of(&m);
        let mut t = b.clone();
        t.push(0);
        assert!(matches!(Message::decode(&t), Err(CeError::Trailing) | Err(CeError::TooLarge { .. })));
        for n in 0..b.len() {
            assert!(Message::decode(&b[..n]).is_err(), "prefix {} of {:?} accepted", n, &b[..4]);
        }
    }
}

#[test]
fn schema_version_and_size() {
    let mut v = bytes_of(&sample(|m| matches!(m, Message::Vote(_))));
    assert!(Vote::decode(&v).is_ok());
    v[3] = 2;
    assert_eq!(Vote::decode(&v), Err(CeError::UnknownVersion(2)));
    v[3] = 1;
    v[1] = 0x02;
    assert_eq!(Vote::decode(&v), Err(CeError::WrongSchema { expected: 0x5301, got: 0x5302 }));
    v[1] = 0x99;
    assert_eq!(Message::decode(&v), Err(CeError::UnknownSchema(0x5399)));
    v[1] = 0x09;
    assert_eq!(Message::decode(&v), Err(CeError::UnknownSchema(0x5309)));
    assert!(matches!(
        Vote::decode(&[0x53, 0x01, 0, 1].iter().copied().chain([0u8; 253]).collect::<Vec<_>>()),
        Err(CeError::TooLarge { .. })
    ));
}

#[test]
fn vote_rejections() {
    let v = bytes_of(&sample(|m| matches!(m, Message::Vote(_))));
    // sourceClass at offset 40: 0 and 3 (PROVIDER, retired by D118) are
    // undefined.
    for c in [0u8, 3, 255] {
        let mut b = v.clone();
        b[40] = c;
        assert_eq!(Vote::decode(&b), Err(CeError::BadEnum("sourceClass")));
    }
    let mut b = v.clone();
    b[40] = SourceClass::Verified.code();
    assert!(Vote::decode(&b).is_ok());
    // The signature at 105..201: compression flag cleared, then infinity.
    let mut b = v.clone();
    b[105] &= 0x7f;
    assert_eq!(Vote::decode(&b), Err(CeError::Invalid("BLS signature")));
    let mut b = v.clone();
    b[105..201].fill(0);
    b[105] = 0xc0;
    assert_eq!(Vote::decode(&b), Err(CeError::Invalid("BLS signature")));
}

#[test]
fn grant_rejections() {
    let rd = keys::provisional::registry_domain();
    let Message::Grant(g) = sample(|m| matches!(m, Message::Grant(_))) else { unreachable!() };
    let b = g.encode().unwrap();
    let n = b.len();
    // v outside {27, 28}.
    let mut x = b.clone();
    x[n - 1] = 29;
    assert_eq!(Grant::decode(&x), Err(CeError::Invalid("wallet signature")));
    // High s: s' = n - s, v flipped: the other encoding of one signature.
    const N: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xba, 0xae,
        0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
    ];
    let mut x = b.clone();
    let s0 = n - 33;
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let d = N[i] as i16 - b[s0 + i] as i16 - borrow;
        x[s0 + i] = d.rem_euclid(256) as u8;
        borrow = (d < 0) as i16;
    }
    x[n - 1] ^= 27 ^ 28;
    assert_eq!(Grant::decode(&x), Err(CeError::Invalid("wallet signature")));
    // A key count above 16.
    let k = bls("many");
    let (ws, _) = wallet("many");
    let mut big = grant(&ws, 1, 1, &[(&k, 1)], &rd);
    big.keys = vec![big.keys[0].clone(); 17];
    assert_eq!(big.encode(), Err(CeError::TooLong("grant keys")));
    let mut x = b.clone();
    // keys count at 4 + 20 + 8 + 8 + 32 = 72.
    assert_eq!(&x[72..76], &[0, 0, 0, 2]);
    x[75] = 17;
    assert_eq!(Grant::decode(&x), Err(CeError::TooLong("grant keys")));
    // A public key with its compression flag cleared (first key at 76).
    let mut x = b.clone();
    x[76] &= 0x7f;
    assert_eq!(Grant::decode(&x), Err(CeError::Invalid("BLS public key")));
}

/// Offsets in the sample certificate (two groups of one bitfield byte each,
/// two excluded accounts). No `independentWeight` (D118).
mod cert_off {
    pub const DAY: usize = 4;
    pub const BOUNDARY: usize = 12;
    pub const ROSTER_COUNT: usize = 248;
    pub const GROUPS: usize = 260;
    pub const G0_CLASS: usize = 264;
    pub const G0_BITS: usize = 269;
    pub const G1_CLASS: usize = 374;
    pub const G1_BITS: usize = 379;
    pub const FLAGS: usize = 520;
    pub const EXCLUDED: usize = 525;
}

#[test]
fn certificate_rejections() {
    use cert_off::*;
    let Message::Certificate(c) = sample(|m| matches!(m, Message::Certificate(_))) else { unreachable!() };
    let b = c.encode().unwrap();
    assert_eq!(b.len(), 589);
    assert_eq!(b.len(), schema::CERT_FIXED_LEN + 2 * (schema::CERT_GROUP_FIXED_LEN + 1) + 2 * 32);
    assert_eq!(b[FLAGS], c.flags);
    assert_eq!((b[G0_CLASS], b[G0_BITS], b[G1_CLASS], b[G1_BITS]), (1, 0b001, 2, 0b100));
    let bad = |f: &dyn Fn(&mut Vec<u8>)| {
        let mut x = b.clone();
        f(&mut x);
        Certificate::decode(&x)
    };
    assert_eq!(bad(&|x| x[FLAGS] |= 0x10), Err(CeError::BadEnum("certificate flags")));
    assert_eq!(bad(&|x| x.swap(G0_CLASS, G1_CLASS)), Err(CeError::Unsorted("signer groups")));
    assert_eq!(bad(&|x| x[G1_CLASS] = 1), Err(CeError::Unsorted("signer groups")));
    assert_eq!(bad(&|x| x[G1_BITS] = 0b101), Err(CeError::Invalid("overlapping signer groups")));
    assert_eq!(bad(&|x| x[G0_BITS] = 0b1001), Err(CeError::Invalid("bits beyond rosterCount")));
    assert_eq!(bad(&|x| x[G0_BITS] = 0), Err(CeError::Invalid("empty signer group")));
    assert_eq!(bad(&|x| x[DAY + 3] ^= 1), Err(CeError::Invalid("certificate cycleDay differs from its header")));
    assert_eq!(bad(&|x| x[BOUNDARY + 7] ^= 1), Err(CeError::Invalid("header boundary is not 86,400 cycleDay")));
    assert_eq!(
        bad(&|x| {
            let (a, rest) = x[EXCLUDED..].split_at_mut(32);
            a.swap_with_slice(&mut rest[..32]);
        }),
        Err(CeError::Unsorted("excluded accounts"))
    );
    // A rosterCount whose bitfields would need another byte.
    assert_eq!(bad(&|x| x[ROSTER_COUNT + 3] = 9), Err(CeError::Invalid("bitfield length")));
    // Encoding refuses what decoding refuses.
    let mut c2 = c.clone();
    c2.groups.swap(0, 1);
    assert!(c2.encode().is_err());
    let mut c3 = c.clone();
    c3.flags = 0x80;
    assert!(c3.encode().is_err());
}

#[test]
fn report_rejections() {
    let reports: Vec<CycleReport> =
        samples().into_iter().filter_map(|m| if let Message::CycleReport(r) = m { Some(r) } else { None }).collect();
    let signed = reports[0].encode().unwrap();
    let not_signed = reports[1].encode().unwrap();
    // Body starts at 4 + 4 + 32 = 40: status, reason.
    assert_eq!((signed[40], signed[41]), (1, 0));
    assert_eq!((not_signed[40], not_signed[41]), (2, 1));
    let bad = |src: &Vec<u8>, f: &dyn Fn(&mut Vec<u8>)| {
        let mut x = src.clone();
        f(&mut x);
        CycleReport::decode(&x)
    };
    assert_eq!(bad(&signed, &|x| x[41] = 1), Err(CeError::BadEnum("status")));
    assert_eq!(bad(&not_signed, &|x| x[41] = 0), Err(CeError::BadEnum("reason")));
    assert_eq!(bad(&not_signed, &|x| x[41] = 11), Err(CeError::BadEnum("reason")));
    assert_eq!(bad(&signed, &|x| x[40] = 3), Err(CeError::BadEnum("status")));
    // The header's presence byte, then a present all-zero header.
    assert_eq!(bad(&signed, &|x| x[42] = 2), Err(CeError::BadBool));
    assert_eq!(bad(&signed, &|x| x[43..43 + 176].fill(0)), Err(CeError::ZeroOptional("header")));
    // sourceText at 43 + 176 + 2 + 4 = 225: a non-ASCII byte.
    assert_eq!(&signed[225..229], b"reth");
    assert_eq!(bad(&signed, &|x| x[225] = 0x80), Err(CeError::Invalid("sourceText")));
    assert_eq!(bad(&signed, &|x| x[225] = 0x0a), Err(CeError::Invalid("sourceText")));
    // The history after the dual-run result: present, then present and zero.
    let h = 225 + 27 + 32 + 2;
    assert_eq!(&signed[h + 1..h + 33], &keccak256(b"history root"));
    assert_eq!(bad(&signed, &|x| x[h] = 2), Err(CeError::BadBool));
    assert_eq!(bad(&signed, &|x| x[h + 1..h + 41].fill(0)), Err(CeError::ZeroOptional("history")));
    // A lowercase country code: the country, then no state, no metro area.
    let n = not_signed.len();
    assert_eq!(&not_signed[n - 96 - 5..n - 96], &[1, b'D', b'E', 0, 0]);
    assert_eq!(bad(&not_signed, &|x| x[n - 99] = b'e'), Err(CeError::Invalid("country code")));
    assert_eq!(bad(&not_signed, &|x| x[n - 100] = b'1'), Err(CeError::Invalid("country code")));
    assert_eq!(bad(&not_signed, &|x| x[n - 98] = 2), Err(CeError::BadBool));
    // The signed sample's state and metro area close its body.
    let s = signed.len();
    assert_eq!(&signed[s - 96 - 28..s - 96], b"\x00\x01\x00\x00\x00\x05US-IL\x01\x00\x01\x00\x00\x00\x0aus-chicago");
    let (state, metro) = (s - 96 - 27, s - 96 - 17);
    assert_eq!(bad(&signed, &|x| x[state + 5] = b'u'), Err(CeError::Invalid("state code")));
    assert_eq!(bad(&signed, &|x| x[metro + 2] = 0), Err(CeError::Invalid("metro area")));
    assert_eq!(bad(&signed, &|x| x[metro + 7] = b'U'), Err(CeError::Invalid("metro area")));
    // A state of another country than the metro area's.
    assert_eq!(
        bad(&signed, &|x| x[state + 5..state + 10].copy_from_slice(b"CA-ON")),
        Err(CeError::Invalid("location fields name different countries"))
    );
    // The signature binds the body.
    let nid = keys::provisional::network_id();
    let pk = bls("sample 1").public_key();
    assert!(reports[0].verify(&pk, &nid));
    let mut tampered = reports[0].clone();
    tampered.body.compute_millis += 1;
    assert!(!tampered.verify(&pk, &nid));
    assert!(!reports[0].verify(&bls("sample 2").public_key(), &nid));
}

/// D130 and D127 changed the CycleReport's body, so its schema version is
/// 2 and version 1 is refused, by the decoder and by the peek. A Grant has
/// two versions: 1, the account's own, and 2, a delegate's. Every other
/// object stays at version 1.
#[test]
fn cycle_report_is_schema_version_2() {
    assert_eq!(schema::CYCLE_REPORT_VERSION, 2);
    assert_eq!(<CycleReport as TopLevel>::VERSION, 2);
    assert_eq!(<Grant as TopLevel>::VERSION, 1);
    assert_eq!(<DelegateGrant as TopLevel>::VERSION, 2);
    for m in samples() {
        let b = bytes_of(&m);
        let id = u16::from_be_bytes([b[0], b[1]]);
        let v = u16::from_be_bytes([b[2], b[3]]);
        assert!(schema::knows(id, v));
        let delegate = matches!(m, Message::DelegateGrant(_));
        assert_eq!(delegate, v != schema::version(id).unwrap());
        assert_eq!(v, if id == schema::CYCLE_REPORT || delegate { 2 } else { 1 });
        for other in [0u16, 1, 2, 3] {
            // A Grant's other known version is another body.
            if schema::knows(id, other) {
                continue;
            }
            let mut x = b.clone();
            x[2..4].copy_from_slice(&other.to_be_bytes());
            assert_eq!(Message::decode(&x), Err(CeError::UnknownVersion(other)));
            assert_eq!(peek(&x), Err(CeError::UnknownVersion(other)));
        }
    }
    assert_eq!(schema::version(schema::TPROOF), Some(1));
    assert_eq!(schema::version(0x5309), None);
    let grant = [0u16, 1, 2, 3].map(|v| schema::knows(schema::GRANT, v));
    assert_eq!(grant, [false, true, true, false]);
    let others = [(schema::VOTE, 2u16), (schema::CYCLE_REPORT, 1), (0x5309, 1)].map(|(id, v)| schema::knows(id, v));
    assert_eq!(others, [false; 3]);
}

/// A Grant of schemaVersion 2 is schemaVersion 1's fields and
/// `delegateSeq`: 8 bytes more. Each version's bytes under the other's
/// header are refused, and so is a third version.
#[test]
fn a_delegate_grant_is_eight_bytes_more() {
    let Message::DelegateGrant(d) = sample(|m| matches!(m, Message::DelegateGrant(_))) else { unreachable!() };
    let b = d.encode().unwrap();
    let own = d.grant.encode().unwrap();
    assert_eq!(b.len(), own.len() + 8);
    assert_eq!(b[..2], own[..2]);
    assert_eq!((b[2..4].to_vec(), own[2..4].to_vec()), (vec![0, 2], vec![0, 1]));
    assert_eq!(b[4..own.len()], own[4..]);
    assert_eq!(b[own.len()..], d.delegate_seq.to_be_bytes());
    assert_eq!(Message::decode(&b), Ok(Message::DelegateGrant(d.clone())));
    assert_eq!(Grant::decode(&b), Err(CeError::UnknownVersion(2)));
    assert_eq!(DelegateGrant::decode(&own), Err(CeError::UnknownVersion(1)));
    // The delegate's bytes under version 1, and the account's under 2.
    let mut x = b.clone();
    x[3] = 1;
    assert_eq!(Message::decode(&x), Err(CeError::Trailing));
    let mut x = own.clone();
    x[3] = 2;
    assert_eq!(Message::decode(&x), Err(CeError::Truncated));
    for v in [0u8, 3] {
        let mut x = b.clone();
        x[3] = v;
        assert_eq!(Message::decode(&x), Err(CeError::UnknownVersion(v as u16)));
        assert_eq!(peek(&x), Err(CeError::UnknownVersion(v as u16)));
    }
    // The peek names the account either way.
    let p = Peek::Grant { account: d.grant.account, auth_version: d.grant.auth_version };
    assert_eq!(peek(&b), Ok(p));
    // The signature covers delegateSeq: a delegate's grant and the same
    // fields as the account's own have different hashes.
    let rd = keys::provisional::registry_domain();
    assert_ne!(d.grant_hash(&rd), d.grant.grant_hash(&rd));
    let next = DelegateGrant { delegate_seq: d.delegate_seq + 1, ..d.clone() };
    assert_ne!(next.grant_hash(&rd), d.grant_hash(&rd));
}

/// The opt-in location labels are checked strictly (D126, D127): a country
/// is two capital letters; a state is an ISO 3166-2 code of one of the nine
/// countries, in that country's form; a metro area is a version-tagged
/// identifier from the list.
#[test]
fn location_labels_are_strict() {
    for ok in ["DE", "US", "XK", "ZZ"] {
        assert_eq!(Country::new(ok).unwrap().as_str(), ok);
    }
    for bad in ["", "D", "de", "De", "DEU", "D1", "D-", " D", "Ü"] {
        assert_eq!(Country::new(bad), None, "{:?}", bad);
    }
    let good_states = [
        "US-CA", "US-DC", "CA-ON", "AU-NSW", "AU-SA", "BR-SP", "IN-MH", "IN-TS", "MX-CMX", "RU-MOW", "RU-AD", "CN-BJ",
        "AR-C", "AR-X",
    ];
    for ok in good_states {
        let s = State::new(ok).unwrap();
        assert_eq!((s.as_str(), s.country().as_str()), (ok, &ok[..2]));
    }
    // Outside the nine countries, the wrong form for the country, lower
    // case, digits, other separators.
    for bad in [
        "DE-BY", "GB-ENG", "FR-IDF", "JP-13", "US-CAL", "US-C", "CA-O", "AU-N", "AU-NSWX", "BR-S", "IN-M", "MX-CM",
        "MX-CMXX", "RU-M", "RU-MOWW", "CN-B", "CN-11", "CN-BJX", "AR-CA", "AR-", "us-CA", "US-ca", "US_CA", "USCA",
        "US-C1", "", "US", "US-",
    ] {
        assert_eq!(State::new(bad), None, "{:?}", bad);
    }
    assert_eq!(schema::STATE_CODE_MAX, "AU-NSW".len());
    let longest = format!("ru-{}", "a".repeat(schema::METRO_ID_MAX - 3));
    for (v, ok) in [(1, "us-chicago"), (7, "ru-saint-petersburg"), (65_535, "in-thiruvananthapuram"), (1, "jp-x1")] {
        let m = MetroArea::new(v, ok).unwrap();
        assert_eq!((m.list_version(), m.id()), (v, ok));
    }
    assert_eq!(MetroArea::new(2, &longest).unwrap().country().as_str(), "RU");
    for (v, bad) in [
        (0, "us-chicago"),
        (1, "US-chicago"),
        (1, "us-Chicago"),
        (1, "us_chicago"),
        (1, "uschicago"),
        (1, "us-"),
        (1, "us--chicago"),
        (1, "us-chicago-"),
        (1, "us-new--york"),
        (1, "u-chicago"),
        (1, "usa-chicago"),
        (1, "1s-chicago"),
        (1, "us-chi cago"),
        (1, "us-chicagö"),
        (1, ""),
        (1, &format!("{}a", longest)),
    ] {
        assert_eq!(MetroArea::new(v, bad), None, "{} {:?}", v, bad);
    }
}

/// Present location fields name one country, whether or not the country
/// itself is published; each is optional on its own.
#[test]
fn location_fields_name_one_country() {
    let nid = keys::provisional::network_id();
    let k = bls("sample 2");
    let Message::CycleReport(r) = samples().into_iter().nth(5).unwrap() else { unreachable!() };
    let with = |country: Option<&str>, state: Option<&str>, metro: Option<&str>| {
        let mut b = r.body.clone();
        b.country = country.map(|c| Country::new(c).unwrap());
        b.state = state.map(|s| State::new(s).unwrap());
        b.metro = metro.map(|m| MetroArea::new(3, m).unwrap());
        b
    };
    let differ = Err(CeError::Invalid("location fields name different countries"));
    for (c, s, m, ok) in [
        (None, None, None, true),
        (Some("US"), None, None, true),
        (None, Some("US-NY"), None, true),
        (None, None, Some("jp-tokyo"), true),
        (Some("US"), Some("US-NY"), Some("us-new-york"), true),
        (Some("JP"), None, Some("jp-tokyo"), true),
        (Some("DE"), Some("US-NY"), None, false),
        (Some("DE"), None, Some("us-new-york"), false),
        (None, Some("US-NY"), Some("ca-toronto"), false),
        (Some("US"), Some("US-NY"), Some("ca-toronto"), false),
    ] {
        let b = with(c, s, m);
        assert_eq!(b.location_country().is_ok(), ok, "{:?} {:?} {:?}", c, s, m);
        match Report::sign(r.cycle_day, b.clone(), &k, &nid) {
            Ok(x) => {
                assert!(ok);
                assert_eq!(CycleReport::decode(&x.encode().unwrap()).unwrap(), x);
            }
            Err(e) => {
                assert!(!ok);
                assert_eq!(Err(e), differ);
            }
        }
    }
    // A decoder refuses the same disagreement: the country bytes of a
    // consistent report rewritten.
    let x = Report::sign(r.cycle_day, with(Some("US"), Some("US-NY"), None), &k, &nid).unwrap();
    let mut b = x.encode().unwrap();
    let n = b.len();
    // country presence, "US", state presence, length 5, "US-NY", no metro.
    let at = n - 96 - 14;
    assert_eq!(&b[at..n - 96], b"\x01US\x01\x00\x00\x00\x05US-NY\x00");
    b[at + 1..at + 3].copy_from_slice(b"CA");
    assert_eq!(CycleReport::decode(&b), differ);
}

/// The largest CycleReport, every optional present and every string at its
/// maximum, is `schema::CYCLE_REPORT_LARGEST` bytes, within P53's 2 KiB.
#[test]
fn largest_cycle_report_encodes() {
    let nid = keys::provisional::network_id();
    let Message::CycleReport(r) = samples().into_iter().nth(4).unwrap() else { unreachable!() };
    let mut b = r.body.clone();
    b.source_text = "x".repeat(schema::SOURCE_TEXT_MAX);
    b.country = Some(Country::new("AU").unwrap());
    b.state = Some(State::new("AU-NSW").unwrap());
    b.metro = Some(MetroArea::new(u16::MAX, &format!("au-{}", "s".repeat(schema::METRO_ID_MAX - 3))).unwrap());
    assert!(b.header.is_some() && b.source_class.is_some() && b.history.is_some() && b.diagnostics.is_some());
    assert!(b.continent.is_some() && b.infrastructure.is_some());
    let x = Report::sign(r.cycle_day, b, &bls("sample 1"), &nid).unwrap();
    let bytes = x.encode().unwrap();
    assert_eq!(bytes.len(), schema::CYCLE_REPORT_LARGEST);
    assert!(bytes.len() <= schema::CYCLE_REPORT_MAX);
    assert_eq!(CycleReport::decode(&bytes).unwrap(), x);
    // A longer sourceText is over its bound.
    let mut y = x.clone();
    y.body.source_text.push('x');
    assert_eq!(y.encode(), Err(CeError::Invalid("sourceText")));
}

#[test]
fn compare_report_sets() {
    let Message::CompareReport(r) = sample(|m| matches!(m, Message::CompareReport(_))) else { unreachable!() };
    let mut x = r.clone();
    x.body.causes.reverse();
    assert_eq!(x.encode(), Err(CeError::Unsorted("causes")));
    let mut x = r.clone();
    x.body.live_sources.swap(0, 1);
    assert_eq!(x.encode(), Err(CeError::Unsorted("live sources")));
    // P38 §2.7's causesHash is keccak256 of the CE list<uint16>.
    assert_eq!(r.body.causes_hash(), keys::keccak256(&[0, 0, 0, 2, 0x01, 0x02, 0x02, 0x01]));
}

#[test]
fn evidence_rejections() {
    let Message::Evidence(e) = sample(|m| matches!(m, Message::Evidence(_))) else { unreachable!() };
    let b = e.encode().unwrap();
    // Swapped votes are the other order: rejected.
    let mut x = b[..4].to_vec();
    x.extend_from_slice(&b[4 + 197..]);
    x.extend_from_slice(&b[4..4 + 197]);
    assert_eq!(Evidence::decode(&x), Err(CeError::Unsorted("evidence votes")));
    // The same vote twice is no evidence.
    let mut x = b[..4 + 197].to_vec();
    x.extend_from_slice(&b[4..4 + 197]);
    assert_eq!(Evidence::decode(&x), Err(CeError::Invalid("evidence")));
    assert!(Evidence::new(e.a.clone(), e.a.clone()).is_none());
    let mut other = e.b.clone();
    other.key_id = [9; 32];
    assert!(Evidence::new(e.a.clone(), other).is_none());
}

#[test]
fn roster_rejections() {
    let Message::Roster(r) = sample(|m| matches!(m, Message::Roster(_))) else { unreachable!() };
    let b = r.encode().unwrap();
    // Entries start at 4 + 4 + 32 + 4 = 44, 152 bytes each.
    let e0 = 44;
    let len = schema::ROSTER_ENTRY_LEN;
    let mut x = b.clone();
    let (a, rest) = x[e0..].split_at_mut(len);
    a.swap_with_slice(&mut rest[..len]);
    assert_eq!(Roster::decode(&x), Err(CeError::Unsorted("roster entries")));
    // Weight zero: at 32 + 48 + 32 = 112 into the entry.
    let mut x = b.clone();
    x[e0 + 112..e0 + 120].fill(0);
    assert_eq!(Roster::decode(&x), Err(CeError::Invalid("roster weight zero")));
    // A keyId that is not its key's (kept ascending).
    let mut x = b.clone();
    x[e0 + 31] ^= 1;
    assert!(Roster::decode(&x).is_err());
}

#[test]
fn report_validation() {
    use protocol::reports::{validate_compare_report, validate_cycle_report, ReportError};
    let nid = keys::provisional::network_id();
    let k1 = bls("sample 1");
    let k2 = bls("sample 2");
    let reports: Vec<CycleReport> =
        samples().into_iter().filter_map(|m| if let Message::CycleReport(r) = m { Some(r) } else { None }).collect();
    assert_eq!(validate_cycle_report(&reports[0], &k1.public_key(), &nid), Ok(()));
    assert_eq!(validate_cycle_report(&reports[1], &k2.public_key(), &nid), Ok(()));
    assert_eq!(validate_cycle_report(&reports[0], &k2.public_key(), &nid), Err(ReportError::BadSignature));
    let resign = |r: &CycleReport, f: &dyn Fn(&mut CycleReportBody), k: &keys::bls::SecretKey| {
        let mut b = r.body.clone();
        f(&mut b);
        Report::sign(r.cycle_day, b, k, &nid).unwrap()
    };
    // D125: SIGNED needs both built-in implementations, agreeing.
    let x = resign(&reports[0], &|b| b.dual_run = DualRun::Mismatch, &k1);
    assert_eq!(validate_cycle_report(&x, &k1.public_key(), &nid), Err(ReportError::DualRun));
    let x = resign(&reports[0], &|b| b.implementations = implementations::RUST_CORE, &k1);
    assert_eq!(validate_cycle_report(&x, &k1.public_key(), &nid), Err(ReportError::DualRun));
    let x = resign(&reports[0], &|b| b.implementations |= implementations::PYTHON_REFERENCE, &k1);
    assert_eq!(validate_cycle_report(&x, &k1.public_key(), &nid), Ok(()));
    let x = resign(&reports[0], &|b| b.header = None, &k1);
    assert_eq!(validate_cycle_report(&x, &k1.public_key(), &nid), Err(ReportError::SignedWithoutHeader));
    // D130: a SIGNED report carries the history behind its root; a report
    // that did not sign need not.
    let x = resign(&reports[0], &|b| b.history = None, &k1);
    assert_eq!(validate_cycle_report(&x, &k1.public_key(), &nid), Err(ReportError::SignedWithoutHistory));
    assert_eq!(reports[1].body.history, None);
    let x = resign(&reports[1], &|b| b.status = CycleStatus::NotSigned(NotSignedReason::DualRunMismatch), &k2);
    assert_eq!(validate_cycle_report(&x, &k2.public_key(), &nid), Err(ReportError::DualRun));
    let x = resign(
        &reports[1],
        &|b| {
            b.status = CycleStatus::NotSigned(NotSignedReason::DualRunMismatch);
            b.dual_run = DualRun::Mismatch;
        },
        &k2,
    );
    assert_eq!(validate_cycle_report(&x, &k2.public_key(), &nid), Ok(()));

    let Message::CompareReport(c) = sample(|m| matches!(m, Message::CompareReport(_))) else { unreachable!() };
    assert_eq!(validate_compare_report(&c, &k1.public_key(), &nid), Ok(()));
    let mut b = c.body.clone();
    b.wallets.matched -= 1;
    let x = Report::sign(c.cycle_day, b, &k1, &nid).unwrap();
    assert_eq!(validate_compare_report(&x, &k1.public_key(), &nid), Err(ReportError::Counts));
}

/// D118 leaves two source classes: a certificate has at most two groups,
/// and any class but 1 and 2 is invalid wherever it appears.
#[test]
fn d118_two_classes_two_groups() {
    use cert_off::*;
    let Message::Certificate(c) = sample(|m| matches!(m, Message::Certificate(_))) else { unreachable!() };
    let b = c.encode().unwrap();
    assert_eq!(schema::CERT_GROUPS_MAX, 2);
    // A count of three groups is refused at the count.
    let mut x = b.clone();
    x[GROUPS + 3] = 3;
    assert_eq!(Certificate::decode(&x), Err(CeError::TooLong("signer groups")));
    // A third group can only repeat a class, which encoding refuses too.
    let mut three = c.clone();
    three.groups.push(three.groups[1].clone());
    assert!(three.encode().is_err());
    // Class 3 (the draft's PROVIDER), 0 and 255 in a group.
    for code in [0u8, 3, 255] {
        let mut x = b.clone();
        x[G1_CLASS] = code;
        assert_eq!(Certificate::decode(&x), Err(CeError::BadEnum("sourceClass")));
    }
    // And in a CycleReport: the sourceClass presence byte is at 43 + 176,
    // the class right after it.
    let Message::CycleReport(r) = sample(|m| matches!(m, Message::CycleReport(_))) else { unreachable!() };
    let rb = r.encode().unwrap();
    assert_eq!((rb[43 + 176], rb[44 + 176]), (1, SourceClass::OwnNode.code()));
    for code in [0u8, 3, 255] {
        let mut x = rb.clone();
        x[44 + 176] = code;
        assert_eq!(CycleReport::decode(&x), Err(CeError::BadEnum("sourceClass")));
    }
}

/// A hostile rosterCount is refused before anything is allocated from it,
/// and every bitfield must have the length it implies.
#[test]
fn certificate_roster_count_is_bounded() {
    use cert_off::*;
    let Message::Certificate(c) = sample(|m| matches!(m, Message::Certificate(_))) else { unreachable!() };
    let b = c.encode().unwrap();
    for n in [u32::MAX, schema::ROSTER_ENTRIES_MAX as u32 + 1] {
        let mut x = b.clone();
        x[ROSTER_COUNT..ROSTER_COUNT + 4].copy_from_slice(&n.to_be_bytes());
        assert_eq!(Certificate::decode(&x), Err(CeError::TooLong("rosterCount")));
    }
    let mut big = c.clone();
    big.roster_count = schema::ROSTER_ENTRIES_MAX as u32 + 1;
    assert_eq!(big.encode(), Err(CeError::TooLong("rosterCount")));
}

/// The largest certificate the protocol builds encodes: two full bitfields
/// over the largest roster and the most excluded accounts listed.
#[test]
fn largest_certificate_encodes() {
    let Message::Certificate(c) = sample(|m| matches!(m, Message::Certificate(_))) else { unreachable!() };
    let n = schema::ROSTER_ENTRIES_MAX;
    let len = n.div_ceil(8);
    let mut big = c.clone();
    big.roster_count = n as u32;
    let mut b0 = vec![0x55u8; len];
    let mut b1 = vec![0xaau8; len];
    let rem = n % 8;
    if rem != 0 {
        b0[len - 1] &= (1u8 << rem) - 1;
        b1[len - 1] &= (1u8 << rem) - 1;
    }
    big.groups[0].bitfield = b0;
    big.groups[1].bitfield = b1;
    big.excluded_accounts = (0..schema::CERT_EXCLUDED_MAX as u32).map(|i| keccak256(&i.to_be_bytes())).collect();
    big.excluded_accounts.sort();
    let bytes = big.encode().unwrap();
    assert!(bytes.len() <= schema::CERTIFICATE_MAX);
    assert_eq!(Certificate::decode(&bytes).unwrap(), big);
    // One more excluded account is over the count bound.
    big.excluded_accounts.push([0xff; 32]);
    assert_eq!(big.encode(), Err(CeError::TooLong("excluded accounts")));
}

/// Evidence identity (P53 §7.6): `grantHash` is not signed, so two copies
/// that differ only in it are one piece of evidence.
#[test]
fn evidence_identity_ignores_grant_hash() {
    let nid = keys::provisional::network_id();
    let k = bls("evidence identity");
    let day = 20_737u32;
    let vote = |root: &[u8], gh: [u8; 32]| {
        let r = keccak256(root);
        Vote {
            cycle_day: day,
            cycle_root: r,
            source_class: SourceClass::OwnNode,
            key_id: k.public_key().key_id(),
            grant_hash: gh,
            signature: vote_sig(&k, &nid, day, &r, SourceClass::OwnNode),
        }
    };
    let (x, y) = (b"root x".as_slice(), b"root y".as_slice());
    let (rx, ry) = (keccak256(x), keccak256(y));
    let (lo, hi) = if rx < ry { (x, y) } else { (y, x) };
    // A relayer rewrites the grantHash fields: other bytes, the same
    // evidence.
    let e1 = Evidence::new(vote(lo, [0x00; 32]), vote(hi, [0x80; 32])).unwrap();
    let e2 = Evidence::new(vote(hi, [0x80; 32]), vote(lo, [0xff; 32])).unwrap();
    assert_ne!(e1.encode().unwrap(), e2.encode().unwrap());
    assert_eq!(e1.a.cycle_root, keccak256(lo));
    assert_eq!(e2.a.cycle_root, keccak256(lo));
    assert_eq!(Evidence::decode(&e2.encode().unwrap()).unwrap(), e2);
    // One identity: (keyId, cycleDay, the two voteDigests ascending).
    let id = e1.id(&nid);
    assert_eq!(id, e2.id(&nid));
    let d = [e1.a.digest(&nid), e1.b.digest(&nid)];
    assert_eq!(id.digests, if d[0] < d[1] { d } else { [d[1], d[0]] });
    assert_eq!((id.key_id, id.cycle_day), (k.public_key().key_id(), day));
    // Another pair of roots is other evidence, with another identity; the
    // pool keeps only one of them (tests/exclusion.rs).
    let e3 = Evidence::new(vote(b"root z", [1; 32]), vote(x, [1; 32])).unwrap();
    let id3: EvidenceId = e3.id(&nid);
    assert_ne!(id3, id);
    assert_eq!((id3.key_id, id3.cycle_day), (id.key_id, id.cycle_day));
}

/// Inside an Evidence object the two votes are in ascending (cycleRoot,
/// sourceClass) order, which equals their byte order (P53 §7.6): for two
/// roots and for one root under both classes, whichever order they are
/// given in and whatever their grantHash fields say. Encoders and decoders
/// refuse the other order.
#[test]
fn evidence_votes_in_ascending_root_and_class_order() {
    let nid = keys::provisional::network_id();
    let k = bls("evidence order");
    let day = 20_737u32;
    let vote = |root: [u8; 32], class: SourceClass, gh: [u8; 32]| Vote {
        cycle_day: day,
        cycle_root: root,
        source_class: class,
        key_id: k.public_key().key_id(),
        grant_hash: gh,
        signature: vote_sig(&k, &nid, day, &root, class),
    };
    let classes = [SourceClass::OwnNode, SourceClass::Verified];
    let mut rng = common::Rng(53);
    let mut same_root = 0;
    for t in 0..48u64 {
        let r1 = keccak256(&rng.bytes(8));
        let (r2, c1, c2) = if t % 3 == 0 {
            same_root += 1;
            (r1, SourceClass::Verified, SourceClass::OwnNode)
        } else {
            (keccak256(&rng.bytes(8)), classes[rng.below(2) as usize], classes[rng.below(2) as usize])
        };
        let (g1, g2): ([u8; 32], [u8; 32]) = (keccak256(&rng.bytes(8)), keccak256(&rng.bytes(8)));
        let (x, y) = (vote(r1, c1, g1), vote(r2, c2, g2));
        let lower = if (r1, c1) < (r2, c2) { &x } else { &y };
        for (p, q) in [(x.clone(), y.clone()), (y.clone(), x.clone())] {
            let e = Evidence::new(p, q).unwrap();
            assert_eq!(&e.a, lower);
            assert!((e.a.cycle_root, e.a.source_class) < (e.b.cycle_root, e.b.source_class));
            // The stated order is the byte order of the two votes.
            let b = e.encode().unwrap();
            let (va, vb) = b[4..].split_at((b.len() - 4) / 2);
            assert!(va < vb);
            assert_eq!(Evidence::decode(&b).unwrap(), e);
            // The other order is refused both ways.
            let mut swapped = b[..4].to_vec();
            swapped.extend_from_slice(vb);
            swapped.extend_from_slice(va);
            assert_eq!(Evidence::decode(&swapped), Err(CeError::Unsorted("evidence votes")));
            assert_eq!(Evidence { a: e.b.clone(), b: e.a.clone() }.encode(), Err(CeError::Invalid("evidence")));
        }
    }
    assert_eq!(same_root, 16);
}

/// The pre-check reads who speaks without decoding a single point, so the
/// §8.4 spam rule can run before the full decode.
#[test]
fn peek_reads_the_speaker_first() {
    for m in samples() {
        let b = m.encode().unwrap();
        let p = peek(&b).unwrap();
        match (&m, p) {
            (Message::Vote(v), Peek::Vote { cycle_day, key_id }) => {
                assert_eq!((cycle_day, key_id), (v.cycle_day, v.key_id))
            }
            (Message::Grant(g), Peek::Grant { account, auth_version }) => {
                assert_eq!((account, auth_version), (g.account, g.auth_version))
            }
            (Message::DelegateGrant(d), Peek::Grant { account, auth_version }) => {
                assert_eq!((account, auth_version), (d.grant.account, d.grant.auth_version))
            }
            (Message::Certificate(c), Peek::Certificate { cycle_day }) => assert_eq!(cycle_day, c.cycle_day),
            (Message::CycleReport(r), Peek::Report { kind, cycle_day, key_id }) => {
                assert_eq!((kind, cycle_day, key_id), (ReportKind::Cycle, r.cycle_day, r.key_id))
            }
            (Message::CompareReport(r), Peek::Report { kind, cycle_day, key_id }) => {
                assert_eq!((kind, cycle_day, key_id), (ReportKind::Compare, r.cycle_day, r.key_id))
            }
            (Message::Evidence(e), Peek::Evidence { cycle_day, key_id }) => {
                assert_eq!((cycle_day, key_id), (e.cycle_day(), e.key_id()))
            }
            (Message::Roster(r), Peek::Roster { cycle_day }) => assert_eq!(cycle_day, r.cycle_day),
            (Message::TProof(t), Peek::TProof { cycle_day, program }) => {
                assert_eq!((cycle_day, program), (t.cycle_day, t.program))
            }
            (m, p) => panic!("{:?} peeked as {:?}", m, p),
        }
    }
    // A grant whose keys are not curve points: the full decode refuses it,
    // the peek still names the account, so a spam rule can drop it first.
    let Message::Grant(g) = sample(|m| matches!(m, Message::Grant(_))) else { unreachable!() };
    let mut b = g.encode().unwrap();
    b[76] &= 0x7f;
    assert!(Grant::decode(&b).is_err());
    assert_eq!(peek(&b), Ok(Peek::Grant { account: g.account, auth_version: g.auth_version }));
    // Unknown schemas, versions, sizes and short inputs are refused.
    assert_eq!(peek(&[0x53, 0x99, 0, 1]), Err(CeError::UnknownSchema(0x5399)));
    assert_eq!(peek(&[0x53, 0x01, 0, 2]), Err(CeError::UnknownVersion(2)));
    assert_eq!(peek(&[0x53, 0x04, 0, 1]), Err(CeError::UnknownVersion(1)));
    assert_eq!(peek(&[0x53, 0x01, 0, 1, 0]), Err(CeError::Truncated));
    let mut long = vec![0x53, 0x01, 0, 1];
    long.resize(schema::VOTE_MAX + 1, 0);
    assert!(matches!(peek(&long), Err(CeError::TooLarge { .. })));
    // A vote's undefined class is refused by the peek too.
    let Message::Vote(v) = sample(|m| matches!(m, Message::Vote(_))) else { unreachable!() };
    let mut b = v.encode().unwrap();
    b[40] = 3;
    assert_eq!(peek(&b), Err(CeError::BadEnum("sourceClass")));
}
