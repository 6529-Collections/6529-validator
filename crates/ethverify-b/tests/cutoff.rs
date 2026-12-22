//! P26 §4.2's cutoff check on the real pair, shifted times, and the cutoff
//! cases of the shared TDH vectors.

mod support;

use ethverify_b::{
    boundary_of, check_cutoff, check_cutoff_at, find_cutoff, keccak256, rebuild_header, verify_chain, CutoffError,
    Error, Registry, VerifiedHeader,
};
use std::path::PathBuf;
use support::json::Json;
use support::*;

fn real_chain() -> Vec<VerifiedHeader> {
    let raws = cutoff_raw_headers();
    let anchor = keccak256(raws.last().unwrap());
    verify_chain(&raws, &anchor, &Registry::mainnet()).unwrap()
}

#[test]
fn the_real_pair_is_the_cutoff_of_2026_10_11() {
    let chain = real_chain();
    let (b, next) = (&chain[2], &chain[3]);
    let c = check_cutoff(CUTOFF_DAY, b, next).unwrap();
    assert_eq!(c.boundary, 1_791_676_800);
    assert_eq!(c.number, CUTOFF_NUMBER);
    assert_eq!(c.hash, block(CUTOFF_NUMBER).reported_hash);
    assert_eq!(c.timestamp, 1_791_676_799, "23:59:59");
    assert_eq!(c.next_timestamp, 1_791_676_811, "00:00:11");
    // Found by search in the verified segment, with B_N + 1 finalized.
    assert_eq!(find_cutoff(CUTOFF_DAY, &chain, CUTOFF_BLOCKS[3]).unwrap(), c);
    // Not before B_N + 1 is finalized.
    assert_eq!(
        find_cutoff(CUTOFF_DAY, &chain, CUTOFF_NUMBER).unwrap_err(),
        Error::Cutoff(CutoffError::NotFinalized { next: CUTOFF_BLOCKS[3], finalized: CUTOFF_NUMBER })
    );
}

#[test]
fn shifted_boundaries_are_rejected() {
    let chain = real_chain();
    let (b, next) = (&chain[2], &chain[3]);
    let ts = b.timestamp();
    let next_ts = next.timestamp();
    // The boundary may sit anywhere in (ts(b), ts(b + 1)].
    assert!(check_cutoff_at(ts + 1, b, next).is_ok());
    assert!(check_cutoff_at(next_ts, b, next).is_ok());
    // A block stamped exactly at the boundary belongs to the next cycle.
    assert_eq!(
        check_cutoff_at(ts, b, next).unwrap_err(),
        Error::Cutoff(CutoffError::BlockNotBeforeBoundary { timestamp: ts, boundary: ts })
    );
    assert_eq!(
        check_cutoff_at(next_ts + 1, b, next).unwrap_err(),
        Error::Cutoff(CutoffError::NextBeforeBoundary { timestamp: next_ts, boundary: next_ts + 1 })
    );
    // A day earlier or later.
    assert!(matches!(
        check_cutoff(CUTOFF_DAY - 1, b, next),
        Err(Error::Cutoff(CutoffError::BlockNotBeforeBoundary { .. }))
    ));
    assert!(matches!(
        check_cutoff(CUTOFF_DAY + 1, b, next),
        Err(Error::Cutoff(CutoffError::NextBeforeBoundary { .. }))
    ));
    // A shift of one block: B_N - 1 is not the cutoff, nor is B_N + 1.
    assert!(matches!(
        check_cutoff(CUTOFF_DAY, &chain[1], &chain[2]),
        Err(Error::Cutoff(CutoffError::NextBeforeBoundary { .. }))
    ));
    let r = Registry::mainnet();
    let after = rebuild_header(block(CUTOFF_BLOCKS[3]).header, &block(CUTOFF_BLOCKS[3]).reported_hash, &r).unwrap();
    assert!(check_cutoff(CUTOFF_DAY, &chain[3], &after).is_err());
    // Unlinked or reversed pairs.
    assert_eq!(check_cutoff(CUTOFF_DAY, &chain[1], next).unwrap_err(), Error::Cutoff(CutoffError::NotLinked));
    assert_eq!(check_cutoff(CUTOFF_DAY, next, b).unwrap_err(), Error::Cutoff(CutoffError::NotLinked));
}

#[test]
fn shifted_header_times_are_rejected() {
    // Moving B_N's timestamp to the boundary or B_N + 1's before it changes
    // the header hash, so the shifted header no longer links.
    let r = Registry::mainnet();
    let chain = real_chain();
    let (b, next) = (&chain[2], &chain[3]);
    let boundary = boundary_of(CUTOFF_DAY);

    let mut late = b.header().clone();
    late.timestamp = boundary;
    let late = self_verified(&late, &r);
    assert_eq!(check_cutoff(CUTOFF_DAY, &late, next).unwrap_err(), Error::Cutoff(CutoffError::NotLinked));

    // B_N is stamped 23:59:59, so B_N + 1 moved before the boundary is
    // stamped no later than its parent. It still names B_N as parent, so the
    // pair links, but the times fail...
    for shifted in [boundary - 1, b.timestamp() - 12] {
        let mut early = next.header().clone();
        early.timestamp = shifted;
        let early = self_verified(&early, &r);
        assert_eq!(
            check_cutoff(CUTOFF_DAY, b, &early).unwrap_err(),
            Error::Cutoff(CutoffError::TimestampsNotIncreasing)
        );
        // ...and the forged header does not reach the anchor.
        let raws: Vec<Vec<u8>> = vec![b.raw().to_vec(), early.raw().to_vec()];
        assert!(verify_chain(&raws, next.hash(), &r).is_err());
    }

    // B_N moved earlier keeps the inequality, but no longer links.
    let mut earlier = b.header().clone();
    earlier.timestamp -= 6;
    let earlier = self_verified(&earlier, &r);
    assert_eq!(check_cutoff(CUTOFF_DAY, &earlier, next).unwrap_err(), Error::Cutoff(CutoffError::NotLinked));
}

/// Days from 1970-01-01 to a `YYYYMMDD` date (proleptic Gregorian).
fn day_number(date: &str) -> u32 {
    let y: i64 = date[..4].parse().unwrap();
    let m: i64 = date[4..6].parse().unwrap();
    let d: i64 = date[6..].parse().unwrap();
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    u32::try_from(era * 146_097 + doe - 719_468).unwrap()
}

/// Offset added to the vectors' small block numbers, so the synthetic
/// headers fall under the post-merge schema their timestamps select.
const OFFSET: u64 = 26_000_000;

/// A linked chain of real-shaped headers with the vector's numbers and
/// timestamps (its `headers` object, in ascending block order).
fn synthetic_chain(headers: &Json) -> Vec<VerifiedHeader> {
    let Json::Obj(members) = headers else { panic!("headers is an object") };
    let mut rows: Vec<(u64, u64)> =
        members.iter().map(|(k, v)| (k.parse().unwrap(), v.to_compact().parse().unwrap())).collect();
    rows.sort();
    let r = Registry::mainnet();
    let template = block(CUTOFF_BLOCKS[0]).decoded();
    let mut out: Vec<VerifiedHeader> = Vec::new();
    for (n, ts) in rows {
        let mut h = template.header().clone();
        h.number = OFFSET + n;
        h.timestamp = ts;
        h.parent_hash = out.last().map_or(template.header().parent_hash, |p| *p.hash());
        out.push(self_verified(&h, &r));
    }
    out
}

fn vector(name: &str) -> Json {
    // The shared TDH vectors at the repository root (vectors/tdh).
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors/tdh").join(name);
    Json::parse(&std::fs::read_to_string(&path).unwrap()).unwrap()
}

#[test]
fn tdh_vector_cutoff_cases() {
    for name in ["15-cutoff-and-days.json", "34-cutoff-edges.json"] {
        let v = vector(name);
        let c = v.at("cutoff");
        let day = day_number(c.at("date").str());
        let chain = synthetic_chain(c.at("headers"));
        let finalized = OFFSET + c.at("finalized").to_compact().parse::<u64>().unwrap();
        let got = find_cutoff(day, &chain, finalized).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        let expected = c.at("expected");
        assert_eq!(got.number - OFFSET, expected.at("block").to_compact().parse::<u64>().unwrap(), "{name}");
        assert_eq!(got.timestamp, expected.at("timestamp").to_compact().parse::<u64>().unwrap(), "{name}");
        // Every invalid case yields no result.
        for (i, bad) in v.get("cutoff_invalid").and_then(Json::as_arr).unwrap_or(&[]).iter().enumerate() {
            let day = day_number(bad.at("date").str());
            let chain = synthetic_chain(bad.at("headers"));
            let finalized = OFFSET + bad.at("finalized").to_compact().parse::<u64>().unwrap();
            let err = find_cutoff(day, &chain, finalized).unwrap_err();
            assert!(matches!(err, Error::Cutoff(_)), "{name} case {i}: {err:?}");
        }
    }
    // Vector 15 names the real cycle: B_N = 26,165,481 at 23:59:59.
    let v = vector("15-cutoff-and-days.json");
    assert_eq!(day_number("20261011"), CUTOFF_DAY);
    let real = check_cutoff(CUTOFF_DAY, &real_chain()[2], &real_chain()[3]).unwrap();
    assert_eq!(real.number, v.at("cycle").at("block").to_compact().parse::<u64>().unwrap());
    assert_eq!(real.timestamp, v.at("cycle").at("timestamp").to_compact().parse::<u64>().unwrap());
}
