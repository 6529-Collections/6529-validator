//! The only writer runs after a successful 1112 approval, in its child
//! overlay. The stored original seats and accounts are immutable. At every
//! subsequent signature check we still resolve ownership, duties, active
//! keys and grants from the ordered state at that point of use.

use super::*;
use crate::handlers::champion_governance::{
    draw_history::{Holder, Policy},
    invariant, read, write,
};
use chain_state::keys::KeyBuilder;
use chain_tx::{
    hash::{keccak256_parts, Abi},
    schema::Reader,
};

const FAMILY: u16 = 0xe17b;
const DATA: usize = 4096 - 4;
const LEGACY_SEATS: usize = 128;
const ROW: usize = 48 + 32 + 8 + 2;
const FIXED: usize = 32 + 32 + 32 + 32 + 8 + 4 + 8 + 2;
const _: () = assert!(FIXED + JOINT_SEATS * (1 + ROW) + 32 <= DATA);
#[cfg(test)]
const HEADER: usize = FIXED + LEGACY_SEATS;

fn seats(d: &Committee) -> Option<usize> {
    let n = usize::from(d.draw_seats);
    ((n == JOINT_SEATS && usize::from(d.threshold) == JOINT_QUORUM) || (n == LEGACY_SEATS && d.threshold == 86))
        .then_some(n)
}

fn key(d: &Committee, page: u8) -> Vec<u8> {
    KeyBuilder::new(FAMILY).u8(2).b32(&d.champion).u32(d.revision).u8(page).build()
}

fn encode(d: &Committee, tx: &B32, installed: u64, f: &First, entries: &[RosterEntry]) -> Option<Vec<u8>> {
    let count = seats(d)?;
    if d.at.ordinal != 0
        || *tx == ZERO32
        || installed == 0
        || d.source == ZERO32
        || d.network != f.network
        || d.champion != f.champion
        || d.term != f.term
        || d.authority != f.authority()
        || f.seat_keys.len() != count
        || d.draw_seats != f.policy.seats
        || d.threshold != f.policy.threshold
        || !(1..=count).contains(&f.holders.len())
    {
        return None;
    }
    let mut raw = Vec::with_capacity(FIXED + count + f.holders.len() * ROW + 32);
    raw.extend(d.network);
    raw.extend(d.champion);
    raw.extend(d.source);
    raw.extend(tx);
    raw.extend(d.at.height.to_be_bytes());
    raw.extend(d.at.transaction.to_be_bytes());
    raw.extend(installed.to_be_bytes());
    raw.extend(u16::try_from(f.holders.len()).ok()?.to_be_bytes());
    let mut counts = [0u16; LEGACY_SEATS];
    for seat in &f.seat_keys {
        let i = f.holders.binary_search_by_key(seat, |h| h.key_id).ok()?;
        raw.push(u8::try_from(i).ok()?);
        counts[i] += 1;
    }
    let mut last = ZERO32;
    for (i, h) in f.holders.iter().enumerate() {
        let row = entries.get(entries.binary_search_by_key(&h.key_id, |v| v.key_id).ok()?)?;
        if h.key_id <= last
            || h.key_id != validator_key_id(&h.pubkey)
            || row.pubkey != h.pubkey
            || !row.active
            || row.first
            || row.account == ZERO32
            || row.weight == 0
            || h.count == 0
            || h.count != counts[i]
        {
            return None;
        }
        raw.extend(row.pubkey);
        raw.extend(row.account);
        raw.extend(row.weight.to_be_bytes());
        raw.extend(h.count.to_be_bytes());
        last = h.key_id;
    }
    raw.extend(keccak256_parts(&[b"6529/champion/accepted-setup/v1", &raw]));
    Some(raw)
}

pub(in super::super) fn retain(s: &mut dyn StateWrite, cx: &Cx<'_>, checked: &VerifiedApproval) -> Result<(), Fail> {
    let d = checked.committee();
    let p = cx.fee.and_then(|v| v.champion_position()).ok_or_else(missing)?;
    require(
        checked.action().is_none()
            && checked.matches(cx)
            && checked.claims().source == d.source
            && p.tx_id == checked.claims().tx_id
            && p.op == chain_tx::champion_governance::RESHARE,
        codes::NOT_RELEASED,
    )?;
    let issued = p.timeline().and_then(|t| t.issued(&d.source)).ok_or_else(missing)?;
    let raw = encode(d, &p.tx_id, p.time_ms, issued.draw(), issued.entries()).ok_or_else(invariant)?;
    if seats(d) != Some(JOINT_SEATS) || raw.len() > DATA || read(s, &key(d, 0))?.is_some() {
        return Err(invariant());
    }
    write(s, &key(d, 0), &raw)?;
    if chain_tx::actions::active(&cx.params.rules) {
        crate::handlers::champion_governance::storage_key::install(s, cx, d, p, issued.draw())?;
    }
    Ok(())
}

struct Snapshot {
    tx: B32,
    installed: u64,
    holders: Vec<Holder>,
    entries: Vec<RosterEntry>,
    seat_keys: Vec<B32>,
}

// Both the signature verifier and the optional disqualification check read
// the same committed production rows. A request supplies no holder data.
fn snapshot(d: &Committee, raw: &[u8]) -> Option<Snapshot> {
    let (bytes, hash) = raw.split_at_checked(raw.len().checked_sub(32)?)?;
    if keccak256_parts(&[b"6529/champion/accepted-setup/v1", bytes]) != hash {
        return None;
    }
    let mut r = Reader::new(bytes);
    if r.b32().ok()? != d.network || r.b32().ok()? != d.champion || r.b32().ok()? != d.source {
        return None;
    }
    let tx = r.b32().ok()?;
    if tx == ZERO32 || r.u64().ok()? != d.at.height || r.u32().ok()? != d.at.transaction {
        return None;
    }
    let installed = r.u64().ok()?;
    if installed == 0 {
        return None;
    }
    let n = usize::from(r.u16().ok()?);
    let seat_count = seats(d)?;
    if !(1..=seat_count).contains(&n) || r.remaining() != seat_count + n * ROW {
        return None;
    }
    let order = r.take(seat_count).ok()?;
    let mut holders = Vec::with_capacity(n);
    let mut entries = Vec::with_capacity(n);
    let mut last = ZERO32;
    for _ in 0..n {
        let pubkey: [u8; 48] = r.take(48).ok()?.try_into().ok()?;
        let key_id = validator_key_id(&pubkey);
        let account = r.b32().ok()?;
        let weight = r.u64().ok()?;
        let count = r.u16().ok()?;
        if key_id <= last || account == ZERO32 || weight == 0 || count == 0 {
            return None;
        }
        last = key_id;
        holders.push(Holder { key_id, pubkey, count });
        entries.push(RosterEntry { key_id, pubkey, account, weight, active: true, first: false });
    }
    let mut counts = [0u16; LEGACY_SEATS];
    let mut seat_keys = Vec::with_capacity(seat_count);
    for &index in order {
        let i = usize::from(index);
        seat_keys.push(holders.get(i)?.key_id);
        counts[i] += 1;
    }
    if holders.iter().zip(counts).any(|(h, count)| h.count != count) {
        return None;
    }
    Some(Snapshot { tx, installed, holders, entries, seat_keys })
}

pub(crate) fn review_rows(s: &dyn StateWrite, d: &Committee, at: u64) -> Result<Vec<RosterEntry>, Fail> {
    require(seats(d) == Some(JOINT_SEATS) && d.at.ordinal == 0, codes::TERM_CLOSED)?;
    let raw = read(s, &key(d, 0))?.ok_or_else(missing)?;
    let rows = snapshot(d, &raw).ok_or_else(invariant)?;
    require(rows.installed <= at, codes::TERM_CLOSED)?;
    Ok(rows.entries)
}

fn decode(
    d: &Committee,
    s: &v3::Statement,
    tx: B32,
    installed: u64,
    first_attempt_slot: u64,
    raw: &[u8],
) -> Option<Cohort> {
    if !matches_record(s, d) || s.source().ok()? != d.source || tx == ZERO32 || d.at.ordinal != 0 {
        return None;
    }
    let known = snapshot(d, raw)?;
    if known.tx != tx || known.installed != installed {
        return None;
    }
    let Snapshot { holders, entries, seat_keys, .. } = known;
    let table = Abi::tagged("6529.ChampionSeatTable.v1")
        .bytes32(&s.network)
        .bytes32(&s.champion)
        .uint(s.term.into())
        .uint(s.draw_day.into())
        .bytes32(&s.mix)
        .hash_with_words(&seat_keys);
    if table != s.table {
        return None;
    }
    let first = First {
        network: s.network,
        rule: s.rule,
        champion: s.champion,
        term: s.term,
        trigger_slot: s.trigger_slot,
        trigger_epoch: s.trigger_epoch,
        release_slot: s.release_slot,
        release_ms: s.release_ms,
        anchor_height: s.anchor_height,
        anchor_root: s.anchor_root,
        policy: Policy { binding: s.policy, seats: s.seats, threshold: s.threshold },
        draw_epoch: s.draw_epoch,
        draw_day: s.draw_day,
        draw_root: s.draw_root,
        mix: s.mix,
        table,
        first_attempt_slot,
        seat_keys,
        holders,
    };
    (first.authority() == d.authority).then_some(Cohort { first, entries, excluded: Vec::new() })
}

pub(super) fn load(
    t: &Timeline<'_>,
    d: &Committee,
    s: &v3::Statement,
    tx: B32,
    installed: u64,
) -> Result<Cohort, Fail> {
    if seats(d) != Some(JOINT_SEATS) {
        return Err(missing());
    }
    let raw = read(t.state(), &key(d, 0))?.ok_or_else(missing)?;
    if raw.is_empty() || raw.len() > DATA {
        return Err(invariant());
    }
    let first = s.draw_epoch.checked_add(3).and_then(|e| t.schedule().epoch_first_slot(e)).ok_or_else(invariant)?;
    let mut stored = decode(d, s, tx, installed, first, &raw).ok_or_else(invariant)?;
    let (_, _, _, id, list) = t.first_round(&s.champion, s.term, s.attempt, 1).ok_or_else(missing)?;
    require(
        id == s.first_id && list.seat_table == s.table && list.out.len() == stored.first.holders.len().div_ceil(8),
        codes::NOT_RELEASED,
    )?;
    stored.excluded = list.out.clone();
    Ok(stored)
}

#[cfg(test)]
pub(crate) use tests::test_review_term;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handlers::champion_governance::budget::Charge;

    fn fixture(n: usize) -> (v3::Statement, Committee, First, Vec<RosterEntry>) {
        shape(n, 128)
    }
    fn shape(n: usize, size: u16) -> (v3::Statement, Committee, First, Vec<RosterEntry>) {
        let mut s = v3::vectors::sample(false);
        if size == 32 {
            s.seats = 32;
            s.threshold = 22;
            s.floor = 31;
        }
        let mut entries = (1..=n)
            .map(|i| {
                let pubkey = [i as u8; 48];
                RosterEntry {
                    pubkey,
                    key_id: validator_key_id(&pubkey),
                    weight: i as u64,
                    active: true,
                    first: false,
                    account: [i as u8; 32],
                }
            })
            .collect::<Vec<_>>();
        entries.sort_by_key(|r| r.key_id);
        let holders = entries
            .iter()
            .enumerate()
            .map(|(i, r)| Holder {
                pubkey: r.pubkey,
                key_id: r.key_id,
                count: if i == 0 { size + 1 - n as u16 } else { 1 },
            })
            .collect::<Vec<_>>();
        let seat_keys =
            holders.iter().flat_map(|h| std::iter::repeat_n(h.key_id, usize::from(h.count))).collect::<Vec<_>>();
        s.table = Abi::tagged("6529.ChampionSeatTable.v1")
            .bytes32(&s.network)
            .bytes32(&s.champion)
            .uint(s.term.into())
            .uint(s.draw_day.into())
            .bytes32(&s.mix)
            .hash_with_words(&seat_keys);
        let f = First {
            network: s.network,
            rule: s.rule,
            champion: s.champion,
            term: s.term,
            trigger_slot: s.trigger_slot,
            trigger_epoch: s.trigger_epoch,
            release_slot: s.release_slot,
            release_ms: s.release_ms,
            anchor_height: s.anchor_height,
            anchor_root: s.anchor_root,
            policy: Policy { binding: s.policy, seats: s.seats, threshold: s.threshold },
            draw_epoch: s.draw_epoch,
            draw_day: s.draw_day,
            draw_root: s.draw_root,
            mix: s.mix,
            table: s.table,
            first_attempt_slot: 100,
            seat_keys,
            holders,
        };
        s.authority = f.authority();
        let source = s.source().unwrap();
        let bill = Charge {
            champion: s.champion,
            subject: source,
            budget: ZERO32,
            quote: ZERO32,
            op: chain_tx::champion_governance::RESHARE,
            amount: s.terms.max_fee,
            term: s.term,
            revision: s.revision,
        };
        let d = Committee {
            network: s.network,
            champion: s.champion,
            term: s.term,
            revision: s.revision,
            day: s.draw_day,
            draw_seats: s.seats,
            floor: s.floor,
            threshold: s.threshold,
            roster_root: s.draw_root,
            group_key: s.group_key,
            key_id: s.key_id,
            grant_id: s.grant_id,
            authority: s.authority,
            transcript: s.transcript,
            commitments: s.round1s,
            source,
            at: Point { height: 222, transaction: 4, ordinal: 0 },
            bill,
        };
        (s, d, f, entries)
    }

    pub(crate) fn test_review_term(
        state: &mut dyn StateWrite,
        network: B32,
        id: B32,
        installed: u64,
        term: u32,
        accounts: &[B32],
    ) {
        let (_, mut d, mut first, mut entries) = shape(accounts.len(), 32);
        for (row, account) in entries.iter_mut().zip(accounts) {
            row.account = *account;
        }
        first.network = network;
        first.champion = id;
        first.term = term;
        d.network = network;
        d.champion = id;
        d.term = term;
        d.revision = term + 1;
        d.authority = first.authority();
        d.at.height = u64::from(d.revision);
        d.group_key = [term as u8 + 2; 32];
        d.key_id = chain_tx::ids::key_id(2, &d.group_key);
        d.grant_id = [term as u8 + 3; 32];
        d.commitments = [term as u8 + 4; 32];
        d.transcript = [term as u8 + 5; 32];
        d.source = [term as u8 + 6; 32];
        d.bill.champion = id;
        d.bill.term = term;
        d.bill.revision = d.revision;
        d.bill.subject = d.source;
        d.bill.amount = 1;
        decisions::install_review_term(state, &d).unwrap();
        let raw = encode(&d, &[31; 32], installed, &first, &entries).unwrap();
        write(state, &key(&d, 0), &raw).unwrap();
    }

    #[test]
    fn compact_assignment_stays_one_page_and_distinct_from_legacy() {
        for n in [1, 2, 21, 22, 23, 31, 32] {
            let (s, d, f, entries) = shape(n, 32);
            let raw = encode(&d, &[31; 32], s.valid_from_ms, &f, &entries).unwrap();
            assert_eq!(raw.len(), FIXED + 32 + n * ROW + 32);
            assert!(raw.len() <= DATA);
            let r = decode(&d, &s, [31; 32], s.valid_from_ms, f.first_attempt_slot, &raw).unwrap();
            assert_eq!(r.first, f);
            for n in [31, 33, 64, 128] {
                let mut wrong = d;
                wrong.draw_seats = n;
                wrong.threshold = n * 2 / 3 + 1;
                assert!(encode(&wrong, &[31; 32], s.valid_from_ms, &f, &entries).is_none());
                assert!(decode(&wrong, &s, [31; 32], s.valid_from_ms, f.first_attempt_slot, &raw).is_none());
            }
        }
    }

    #[test]
    fn stored_credit_counts_are_exact_across_each_page_boundary() {
        for n in [1, 3, 41, 42, 43, 87, 88, 128] {
            let (s, d, f, entries) = fixture(n);
            let raw = encode(&d, &[31; 32], s.valid_from_ms, &f, &entries).unwrap();
            assert_eq!(raw.len(), HEADER + n * ROW + 32);
            assert!(raw.chunks(DATA).count() <= 3);
            let recovered = decode(&d, &s, [31; 32], s.valid_from_ms, f.first_attempt_slot, &raw).unwrap();
            assert_eq!(recovered.first, f);
            assert_eq!(recovered.entries, entries);
            assert!(decode(&d, &s, [32; 32], s.valid_from_ms, f.first_attempt_slot, &raw).is_none());
            assert!(decode(&d, &s, [31; 32], s.valid_from_ms + 1, f.first_attempt_slot, &raw).is_none());
            let mut moved = d;
            moved.at.transaction += 1;
            assert!(decode(&moved, &s, [31; 32], s.valid_from_ms, f.first_attempt_slot, &raw).is_none());
            for i in [0, 32, 64, 96, 128, HEADER - 1, HEADER, raw.len() - 1] {
                let mut changed = raw.clone();
                changed[i] ^= 1;
                assert!(decode(&d, &s, [31; 32], s.valid_from_ms, f.first_attempt_slot, &changed).is_none());
            }
        }
    }

    #[test]
    fn repeated_or_reordered_seats_and_malformed_counts_reject_even_with_new_checksum() {
        let (s, d, f, entries) = fixture(128);
        let raw = encode(&d, &[31; 32], s.valid_from_ms, &f, &entries).unwrap();
        for mode in 0..4 {
            let mut bytes = raw[..raw.len() - 32].to_vec();
            match mode {
                0 => bytes[HEADER - 1] = bytes[HEADER - 2],
                1 => bytes.swap(HEADER - 1, HEADER - 2),
                2 => bytes[HEADER + ROW - 1] = 2,
                _ => bytes.copy_within(HEADER..HEADER + ROW, HEADER + ROW),
            }
            bytes.extend(keccak256_parts(&[b"6529/champion/accepted-setup/v1", &bytes]));
            assert!(decode(&d, &s, [31; 32], s.valid_from_ms, f.first_attempt_slot, &bytes).is_none());
        }
    }
}
