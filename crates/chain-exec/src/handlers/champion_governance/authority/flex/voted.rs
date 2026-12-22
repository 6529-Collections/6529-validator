//! Verify one committee decision for one ordered voted action. The
//! transport key cannot approve an OPEN or PAY on the committee's behalf.
//! The caller still authenticates each service verdict and voting policy.
use super::*;
use chain_tx::champion_lifecycle::{voted as wire, ACT};

fn live_phase(body: &wire::Body, now: u64) -> bool {
    body.session_start <= now
        && body.issued_at <= now
        && now < body.session_end
        && now < body.deadline
        && now < body.expires
        && match body.phase {
            wire::OPEN => now < body.closes,
            wire::PAY => body.closes <= now,
            _ => false,
        }
}

fn joint_profile(d: &Committee) -> bool {
    usize::from(d.draw_seats) == chain_tx::champion_keys::JOINT_SEATS
        && usize::from(d.threshold) == chain_tx::champion_keys::JOINT_QUORUM
}

fn same_term(d: &Committee, b: &wire::Body, h: &TxHeader, network: &B32, height: u64) -> bool {
    d.network == *network
        && d.champion == b.champion
        && d.term == b.term
        && d.revision == b.revision
        && d.term.checked_add(1) == Some(d.revision)
        && d.source == b.committee_source
        && d.source != b.source
        && d.roster_root == b.roster_root
        && match b.phase {
            wire::OPEN => h.principal != d.champion && h.key_type == 1 && h.auth_ref == ZERO32,
            wire::PAY => {
                h.principal == d.champion && h.key_type == 2 && d.key_id == h.key_id && d.grant_id == h.auth_ref
            }
            _ => false,
        }
        && d.at.height == b.authority_height
        && d.at.height > 0
        && d.at.height < height
        && d.at.transaction == b.authority_item
        && d.at.ordinal == 0
}

pub(crate) fn voted(s: &dyn StateWrite, cx: &Cx<'_>, body: &wire::Body) -> Result<Committee, Fail> {
    let p = cx.fee.and_then(|f| f.champion_position()).ok_or_else(missing)?;
    require(!p.is_member_draft() && !p.is_wallet_preview(), codes::NOT_RELEASED)?;
    let (d, endorsement) = prepare_voted(s, cx, body)?;
    endorsement.verify(p.bls)?;
    Ok(d)
}

pub(super) fn prepare_voted(
    s: &dyn StateWrite,
    cx: &Cx<'_>,
    body: &wire::Body,
) -> Result<(Committee, Endorsement), Fail> {
    let p = cx.fee.and_then(|f| f.champion_position()).ok_or_else(missing)?;
    let h = cx.header;
    let rules = &cx.params.rules;
    require(
        p.matches(cx)
            && p.timeline().is_some()
            && p.op == ACT
            && p.op_version() == wire::VERSION
            && p.ordinal == 0
            && p.parent_root != ZERO32
            && p.network == rules.network_id
            && p.tx_id != ZERO32
            && rules.joint_19()
            && rules.accepts_op(ACT, wire::VERSION),
        codes::NOT_RELEASED,
    )?;
    let raw = p.admitted_body();
    let projected = if p.is_member_draft() {
        wire::check_draft(raw, h, rules).map_err(Fail::Rule)?;
        wire::parse_draft(raw)
    } else {
        wire::check(raw, h, rules).map_err(Fail::Rule)?;
        wire::parse(raw)
    };
    require(projected.map_err(Fail::Rule)? == *body, codes::FIELD_RULE)?;
    require(
        p.wire_size() > 0 && p.wire_size() <= body.max_bytes as usize && body.max_bytes as usize <= rules.max_tx_bytes,
        codes::LIMIT,
    )?;
    require(h.not_before <= p.time_ms && p.time_ms < h.expires_at && live_phase(body, p.time_ms), codes::TERM_CLOSED)?;
    if body.phase == wire::OPEN {
        decisions::approved_payer(s, h, cx.signer)?;
    } else {
        decisions::personal::session(cx)?;
        crate::handlers::champion_lifecycle::admission(s, h, rules, p.time_ms)?;
    }
    let d = decisions::immutable_flex(p, &body.champion, body.term, body.revision)?.ok_or_else(missing)?;
    // Keep older records readable without treating a larger committee as
    // an authorization within the joint transaction's measured work.
    require(joint_profile(&d), codes::NOT_RELEASED)?;
    require(same_term(&d, body, h, &p.network, p.height), codes::TERM_CLOSED)?;
    decisions::installed_term(s, &d)?;
    // Both checks independently derive the active term from the release
    // timestamp and check the actual key, grant, freeze and activation.
    decisions::immutable_key(p, &d)?;
    decisions::current_key(s, cx, &d)?;
    let actors = body.proofs.iter().map(|p| (p.act.runner, p.act.auditor)).collect::<Vec<_>>();
    let proof = v3::Proof { bits: body.bitmap.to_vec(), aggregate: body.aggregate };
    let endorsement = prior_endorsement(s, cx, &d, &body.source, &proof, &actors)?;
    Ok((d, endorsement))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handlers::champion_governance::budget::Charge;

    // Deliberately empty verdicts. These tests isolate the term and clock
    // comparisons. The entry point first parses all signed evidence.
    fn subject() -> wire::Body {
        wire::Body {
            phase: wire::OPEN,
            source: [1; 32],
            action: [2; 32],
            policy: [3; 32],
            plan: [4; 32],
            vote: ZERO32,
            cut: ZERO32,
            winner: ZERO32,
            session: [7; 32],
            assignment: [8; 32],
            session_ordinal: 41,
            session_start: 50,
            session_end: 360,
            opens: 100,
            closes: 200,
            expires: 350,
            issued_at: 95,
            deadline: 320,
            mode: 3,
            quorum_bps: 500,
            term: 1,
            revision: 2,
            committee_source: [9; 32],
            roster_root: [10; 32],
            authority_height: 17,
            authority_item: 3,
            champion: [11; 32],
            version: 3,
            proofs: Vec::new(),
            asset: [6; 32],
            max_fee: 100,
            max_work: 500,
            fee_expires: 145,
            max_bytes: 1500,
            bitmap: [1; 16],
            aggregate: [2; 96],
            group: [12; 32],
            group_version: 6,
            exclude_shared: false,
            exclude_champions: true,
            bound: 7,
        }
    }

    #[test]
    fn action_bound_to_one_installed_key_and_approval() {
        let mut b = subject();
        b.phase = wire::PAY;
        let n = [12; 32];
        let h = TxHeader {
            principal: b.champion,
            key_type: 2,
            key_id: [13; 32],
            auth_ref: [14; 32],
            ..TxHeader::default()
        };
        let d = Committee {
            network: n,
            champion: b.champion,
            term: 1,
            revision: 2,
            day: 8,
            draw_seats: 32,
            floor: 31,
            threshold: 22,
            roster_root: b.roster_root,
            group_key: [15; 32],
            key_id: h.key_id,
            grant_id: h.auth_ref,
            authority: [16; 32],
            transcript: [17; 32],
            commitments: [18; 32],
            source: b.committee_source,
            at: Point { height: 17, transaction: 3, ordinal: 0 },
            bill: Charge {
                champion: b.champion,
                op: 0x1112,
                term: 1,
                revision: 2,
                subject: b.committee_source,
                quote: ZERO32,
                budget: ZERO32,
                amount: 100,
            },
        };
        assert!(joint_profile(&d));
        for (draw_seats, threshold) in [(32, 21), (32, 23), (33, 23), (64, 43), (65, 44), (128, 86)] {
            assert!(!joint_profile(&Committee { draw_seats, threshold, ..d }));
        }
        assert!(same_term(&d, &b, &h, &n, 18));
        assert!(!same_term(&d, &b, &h, &n, 17));
        for i in 0..12 {
            let mut other = d;
            match i {
                0 => other.network[0] ^= 1,
                1 => other.champion[0] ^= 1,
                2 => other.term += 1,
                3 => other.revision += 1,
                4 => other.source[0] ^= 1,
                5 => other.roster_root[0] ^= 1,
                6 => other.key_id[0] ^= 1,
                7 => other.grant_id[0] ^= 1,
                8 => other.at.height -= 1,
                9 => other.at.transaction += 1,
                10 => other.at.ordinal = 1,
                _ => other.at.height = 0,
            }
            assert!(!same_term(&other, &b, &h, &n, 18), "field {i}");
        }
        let mut replay = b.clone();
        replay.source = d.source;
        assert!(!same_term(&d, &replay, &h, &n, 18));
        let opening = subject();
        let payer = TxHeader { key_type: 1, principal: [50; 32], key_id: [51; 32], ..TxHeader::default() };
        assert!(same_term(&d, &opening, &payer, &n, 18));
        assert!(!same_term(&d, &opening, &h, &n, 18));
        assert!(!same_term(&d, &b, &payer, &n, 18));
    }

    #[test]
    fn opening_and_payment_windows_do_not_overlap() {
        let mut body = subject();
        for t in 0..400 {
            assert_eq!(live_phase(&body, t), (95..200).contains(&t));
        }
        body.phase = wire::PAY;
        body.issued_at = 200;
        for t in 0..400 {
            assert_eq!(live_phase(&body, t), (200..320).contains(&t));
        }
        body.session_end = 219;
        assert!(live_phase(&body, 218));
        assert!(!live_phase(&body, 219));
        body.session_start = 211;
        assert!(!live_phase(&body, 210));
        body.phase = 0;
        assert!(!live_phase(&body, 211));
    }
}
