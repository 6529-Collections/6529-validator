//! The committee draw.
//!
//! At each key creation every node computes the same seat table from chain
//! data alone: the active entries of one roster day, ascending by keyId,
//! each with its weight, and a mix nobody knew when the draw was triggered
//! (the RANDAO mix of the epoch two after the triggering block). For seat
//! `j`, `H("6529.ChampionSeats.v1", NETWORK_ID, championId, term,
//! rosterDay, mix, j)`, taken modulo the active weight, picks the entry
//! whose share of the weight holds it, as the proposer draw does. The draw
//! is with replacement: a key can hold several seats, and its holder runs
//! one FROST participant per seat.

use chain_tx::hash::{Abi, B32};

use crate::{Error, Seat, MAX_SEATS};

/// The tag of a seat's draw hash.
pub const SEATS_TAG: &str = "6529.ChampionSeats.v1";
/// The tag of the seat table's hash, a part of the transcript hash.
pub const SEAT_TABLE_TAG: &str = "6529.ChampionSeatTable.v1";

/// The bound on the total active weight. Under it the modulo below needs no
/// more than 128 bits, and no sum of weights overflows.
pub const MAX_TOTAL_WEIGHT: u128 = 1 << 120;

/// One active roster entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RosterEntry {
    pub key_id: B32,
    pub weight: u128,
}

/// What fixes a draw.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DrawInput {
    pub network_id: B32,
    pub champion_id: B32,
    pub term: u64,
    pub roster_day: u64,
    pub mix: B32,
}

/// The threshold for a committee of `seats`: two thirds plus one, the share
/// of weight the chain needs to finalize a block. 86 of 128, 11 of 16.
pub fn threshold_for(seats: u16) -> u16 {
    // 2 * 1024 / 3 + 1 fits a u16 with room to spare; the cast is exact.
    (u32::from(seats) * 2 / 3 + 1) as u16
}

/// Seat `j`'s draw hash.
pub fn seat_hash(input: &DrawInput, j: Seat) -> B32 {
    Abi::tagged(SEATS_TAG)
        .bytes32(&input.network_id)
        .bytes32(&input.champion_id)
        .uint(u128::from(input.term))
        .uint(u128::from(input.roster_day))
        .bytes32(&input.mix)
        .uint(u128::from(j))
        .hash()
}

/// A 256-bit big-endian number modulo `m`, for `0 < m <= 2^120`.
fn mod_weight(x: &B32, m: u128) -> Option<u128> {
    if m == 0 || m > MAX_TOTAL_WEIGHT {
        return None;
    }
    let mut r: u128 = 0;
    for b in x {
        // r < m <= 2^120, so r * 256 + 255 < 2^128.
        r = r.checked_mul(256)?.checked_add(u128::from(*b))? % m;
    }
    Some(r)
}

/// The seat table: for each seat, the index in `entries` of the entry that
/// holds it. `entries` are the roster day's active entries, strictly
/// ascending by keyId, each of weight above 0, at most 2^120 in all.
pub fn draw(input: &DrawInput, entries: &[RosterEntry], seats: u16) -> Result<Vec<usize>, Error> {
    if seats == 0 || seats > MAX_SEATS {
        return Err(Error::Params("seat count"));
    }
    if entries.is_empty() {
        return Err(Error::Params("no active entries"));
    }
    let mut ends = Vec::with_capacity(entries.len());
    let mut total: u128 = 0;
    let mut previous: Option<&B32> = None;
    for e in entries {
        if e.weight == 0 {
            return Err(Error::Params("an entry of weight 0"));
        }
        if previous.is_some_and(|p| e.key_id <= *p) {
            return Err(Error::Params("entries not strictly ascending by keyId"));
        }
        previous = Some(&e.key_id);
        total = total
            .checked_add(e.weight)
            .filter(|t| *t <= MAX_TOTAL_WEIGHT)
            .ok_or(Error::Params("total weight above 2^120"))?;
        ends.push(total);
    }
    let mut table = Vec::with_capacity(usize::from(seats));
    for j in 0..seats {
        let point = mod_weight(&seat_hash(input, j), total).ok_or(Error::Params("total weight"))?;
        // The first entry whose cumulative weight passes the point. The last
        // entry's is the total, above every point, so one always does.
        let index = ends.partition_point(|end| *end <= point);
        if index >= entries.len() {
            return Err(Error::Params("draw"));
        }
        table.push(index);
    }
    Ok(table)
}

/// The keyId of each seat's holder, in seat order.
pub fn seat_keys(entries: &[RosterEntry], table: &[usize]) -> Result<Vec<B32>, Error> {
    table.iter().map(|i| entries.get(*i).map(|e| e.key_id).ok_or(Error::Params("seat table"))).collect()
}

/// The seat table's hash: the draw's inputs and the keyId of every seat's
/// holder, in seat order.
pub fn seat_table_hash(input: &DrawInput, keys: &[B32]) -> B32 {
    Abi::tagged(SEAT_TABLE_TAG)
        .bytes32(&input.network_id)
        .bytes32(&input.champion_id)
        .uint(u128::from(input.term))
        .uint(u128::from(input.roster_day))
        .bytes32(&input.mix)
        .hash_with_words(keys)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(mix: u8) -> DrawInput {
        DrawInput { network_id: [1; 32], champion_id: [2; 32], term: 3, roster_day: 20_400, mix: [mix; 32] }
    }

    fn entries(weights: &[u128]) -> Vec<RosterEntry> {
        weights
            .iter()
            .enumerate()
            .map(|(i, w)| {
                let mut key_id = [0u8; 32];
                key_id[31] = i as u8;
                RosterEntry { key_id, weight: *w }
            })
            .collect()
    }

    #[test]
    fn thresholds_are_two_thirds_plus_one() {
        assert_eq!(threshold_for(128), 86);
        assert_eq!(threshold_for(16), 11);
        assert_eq!(threshold_for(1024), 683);
        assert_eq!(threshold_for(3), 3);
    }

    #[test]
    fn the_modulo_is_the_256_bit_number_s() {
        let mut x = [0u8; 32];
        x[31] = 200;
        x[30] = 1;
        assert_eq!(mod_weight(&x, 7), Some(456 % 7));
        assert_eq!(mod_weight(&[0xff; 32], 1), Some(0));
        // 2^256 - 1 mod 2^120 is 2^120 - 1.
        assert_eq!(mod_weight(&[0xff; 32], MAX_TOTAL_WEIGHT), Some(MAX_TOTAL_WEIGHT - 1));
        assert_eq!(mod_weight(&x, 0), None);
        assert_eq!(mod_weight(&x, MAX_TOTAL_WEIGHT + 1), None);
    }

    #[test]
    fn the_draw_is_a_function_of_its_inputs() {
        let e = entries(&[5, 1, 9, 3]);
        let a = draw(&input(7), &e, 128).unwrap();
        assert_eq!(a, draw(&input(7), &e, 128).unwrap());
        assert_eq!(a.len(), 128);
        assert!(a.iter().all(|i| *i < e.len()));
        assert_ne!(a, draw(&input(8), &e, 128).unwrap(), "another mix, another table");
        let keys = seat_keys(&e, &a).unwrap();
        assert_eq!(seat_table_hash(&input(7), &keys), seat_table_hash(&input(7), &keys));
        assert_ne!(seat_table_hash(&input(7), &keys), seat_table_hash(&input(8), &keys));
    }

    #[test]
    fn seats_follow_weight() {
        // Weights 1:2:3:4 over 40 draws of 1,024 seats: each entry's share
        // of seats is within two points of its share of weight.
        let e = entries(&[1, 2, 3, 4]);
        let mut counts = [0usize; 4];
        for mix in 0..40u8 {
            for i in draw(&input(mix), &e, 1024).unwrap() {
                counts[i] += 1;
            }
        }
        let total: usize = counts.iter().sum();
        for (i, c) in counts.iter().enumerate() {
            // In thousandths.
            let share = c * 1000 / total;
            let want = (i + 1) * 100;
            assert!(share.abs_diff(want) < 20, "entry {i}: {share} thousandths of seats for {want} of weight");
        }
    }

    #[test]
    fn bad_rosters_are_refused() {
        let e = entries(&[1, 2]);
        assert_eq!(draw(&input(1), &[], 16), Err(Error::Params("no active entries")));
        assert_eq!(draw(&input(1), &e, 0), Err(Error::Params("seat count")));
        assert_eq!(draw(&input(1), &e, MAX_SEATS + 1), Err(Error::Params("seat count")));
        assert_eq!(draw(&input(1), &entries(&[1, 0]), 16), Err(Error::Params("an entry of weight 0")));
        let mut unsorted = entries(&[1, 2]);
        unsorted.swap(0, 1);
        assert_eq!(draw(&input(1), &unsorted, 16), Err(Error::Params("entries not strictly ascending by keyId")));
        let repeated = [e[0], e[0]];
        assert_eq!(draw(&input(1), &repeated, 16), Err(Error::Params("entries not strictly ascending by keyId")));
        assert_eq!(
            draw(&input(1), &entries(&[MAX_TOTAL_WEIGHT, 1]), 16),
            Err(Error::Params("total weight above 2^120"))
        );
        assert!(draw(&input(1), &entries(&[MAX_TOTAL_WEIGHT]), 16).is_ok());
    }
}
