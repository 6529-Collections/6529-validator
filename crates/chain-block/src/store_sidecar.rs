//! The block body commits to one bounded item under the storage rules.
//! The 1103 and 1020 signatures retain their ordinary forms.
//! Data in this section has no authority by itself.
use crate::codec::{BlockBody, SEC_TXS};
use chain_exec::handlers::standing::follow::{producer::SignedCreate, retained::branch::trial::Wake};
use chain_tx::{actions, champion_anchor, champion_lifecycle, envelope, Rules};

const CREATE: [u8; 4] = [0x0b, 0x17, 0, 1];
const POST: [u8; 4] = [0x10, 0x20, 0, 1];
const POST_AFTER: [u8; 4] = [0x10, 0x20, 0, 2];

pub enum Notice<'a> {
    Create(SignedCreate),
    Post(u64, u64, Option<u64>, u64, Wake<'a>),
}

pub fn creation(signed: &SignedCreate) -> Vec<u8> {
    [&CREATE[..], &signed.body, &signed.signature].concat()
}

/// Heights are lookup hints. Reopening the signed frames verifies both
/// payments, the authorized signer and the receipt for the created store.
pub fn posting(appointment: u64, carrier: u64, height: u64, wake: &Wake<'_>) -> Vec<u8> {
    [
        &POST[..],
        &appointment.to_be_bytes(),
        &carrier.to_be_bytes(),
        &height.to_be_bytes(),
        &wake.start_signature,
        wake.body,
    ]
    .concat()
}

/// The original appointment authorizes creation. A later appointment
/// must independently authorize the first minute of this wake.
pub fn posting_after(appointment: u64, carrier: u64, renewal: u64, height: u64, wake: &Wake<'_>) -> Vec<u8> {
    [
        &POST_AFTER[..],
        &appointment.to_be_bytes(),
        &carrier.to_be_bytes(),
        &renewal.to_be_bytes(),
        &height.to_be_bytes(),
        &wake.start_signature,
        wake.body,
    ]
    .concat()
}

#[derive(Debug, PartialEq, Eq)]
struct Positions {
    first: u64,
    carrier: u64,
    next: Option<u64>,
    start: u64,
}

fn heights(bytes: &[u8]) -> Option<(Positions, &[u8])> {
    let renew = bytes.starts_with(&POST_AFTER);
    let tail = bytes.strip_prefix(if renew { &POST_AFTER } else { &POST })?;
    let first = u64::from_be_bytes(tail.get(..8)?.try_into().ok()?);
    let carrier = u64::from_be_bytes(tail.get(8..16)?.try_into().ok()?);
    let tail = tail.get(16..)?;
    let (next, tail) =
        if renew { (Some(u64::from_be_bytes(tail.get(..8)?.try_into().ok()?)), tail.get(8..)?) } else { (None, tail) };
    let start = u64::from_be_bytes(tail.get(..8)?.try_into().ok()?);
    if first >= carrier || carrier >= start || next.is_some_and(|n| n <= carrier || n >= start) {
        return None;
    }
    Some((Positions { first, carrier, next, start }, tail.get(8..)?))
}

pub fn decode(bytes: &[u8]) -> Option<Notice<'_>> {
    if bytes.len() > actions::STORE_CAP.max_bytes as usize {
        return None;
    }
    if let Some(tail) = bytes.strip_prefix(&CREATE) {
        let body = tail.get(..154)?.try_into().ok()?;
        let signature = tail.get(154..)?.try_into().ok()?;
        return Some(Notice::Create(SignedCreate { body, signature }));
    }
    let (p, tail) = heights(bytes)?;
    let start_signature = tail.get(..96)?.try_into().ok()?;
    let wake = Wake { body: tail.get(96..)?, start_signature };
    wake.subject()?;
    Some(Notice::Post(p.first, p.carrier, p.next, p.start, wake))
}

pub(crate) fn matches(body: &BlockBody, rules: &Rules, bytes: &[u8]) -> bool {
    let Some(txs) = body.section(SEC_TXS) else { return false };
    let [raw] = txs.items.as_slice() else { return false };
    matches_transaction(raw, rules, bytes)
}

/// Check the canonical envelope and its attachment together before
/// retaining either. The executor still checks signatures and authority.
pub fn matches_transaction(raw: &[u8], rules: &Rules, bytes: &[u8]) -> bool {
    if raw.len() > rules.max_tx_bytes || !actions::store_profile(rules) {
        return false;
    }
    let Ok(admitted) = envelope::admit(raw, rules) else { return false };
    let tx = &admitted.tx;
    match (decode(bytes), tx.op_type, tx.op_version) {
        (Some(Notice::Create(_)), champion_lifecycle::ACT, 3) => tx.header.key_type == 2,
        (Some(Notice::Post(_, _, _, _, wake)), champion_anchor::CODE, 1) => {
            let Some((_, poster, minute, root)) = wake.subject() else { return false };
            let Ok(anchor) = champion_anchor::parse(&tx.body, &tx.header, rules) else { return false };
            tx.header.key_id == poster && anchor.minute == minute && anchor.root == root && anchor.count == 1
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chain_tx::rules::SectionCap;

    #[test]
    fn only_the_storage_rules_open_the_exact_attachment_format() {
        let first = actions::clock_genesis();
        let storage = actions::store_calendar();
        let slot = storage.entries().last().unwrap().activation_slot;
        let enabled = storage.rules_at(slot).unwrap();
        assert_eq!(actions::STORE_SECTION, 13);
        assert_eq!(actions::STORE_TRIAL_SECTION, 12);
        assert_eq!(actions::store_section(enabled), 12);
        assert_eq!(enabled.section_cap(12), SectionCap { max_items: 1, max_bytes: 4096, max_ru: 0 });
        assert_eq!(enabled.section_cap(13), SectionCap::default());
        assert!(actions::store_profile(enabled));
        assert!(!actions::store_profile(storage.rules_at(slot - 1).unwrap()));
        assert!(!actions::store_profile(&actions::rules(&first)));

        let mut changed = enabled.clone();
        changed.section_caps[usize::from(actions::store_section(enabled) - 1)].max_bytes += 1;
        assert!(!actions::store_profile(&changed));
        let signed = SignedCreate { body: [21; 154], signature: [27; 96] };
        let mut wire = creation(&signed);
        assert_eq!(wire.len(), 254);
        assert!(matches!(decode(&wire), Some(Notice::Create(item)) if item == signed));
        for n in 0..wire.len() {
            assert!(decode(&wire[..n]).is_none());
        }
        wire[3] = 2;
        assert!(decode(&wire).is_none());
        wire[3] = 1;
        wire.push(0);
        assert!(decode(&wire).is_none());
    }

    #[test]
    fn a_new_authority_must_follow_creation_and_precede_the_wake() {
        let wake = Wake { body: &[99; 3], start_signature: [88; 96] };
        let old = posting(2, 4, 10, &wake);
        let new = posting_after(2, 4, 6, 10, &wake);
        let (first, a) = heights(&old).unwrap();
        let (next, b) = heights(&new).unwrap();
        assert_eq!(first, Positions { first: 2, carrier: 4, next: None, start: 10 });
        assert_eq!(next, Positions { next: Some(6), ..first });
        assert_eq!(a, b);
        assert_eq!(a, [&[88; 96][..], &[99; 3]].concat());
        for n in [0, 2, 3, 4, 10, 11, u64::MAX] {
            assert!(heights(&posting_after(2, 4, n, 10, &wake)).is_none());
        }
        for len in 0..36 {
            assert!(heights(&new[..len]).is_none());
        }
        assert!(heights(&posting_after(2, 2, 6, 10, &wake)).is_none());
        assert!(heights(&posting(4, 2, 10, &wake)).is_none());
        assert!(decode(&old).is_none());
        assert!(decode(&new).is_none());
    }
}
