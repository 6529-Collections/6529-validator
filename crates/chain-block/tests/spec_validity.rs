//! CHAIN-SPEC 2.9's judged copies and blocks, header rules, BLS verdicts
//! and invalid bodies, through the copy check (`copy`) and the stateless
//! validity rules (`validity`).
//!
//! The vectors judge each block by 2.8's stateless steps against a parent
//! state with no session key, the proposer of each slot fixed by the
//! vector (2.9: block 1's slot by test key 0, block 2's by test key 1).
//! Two parts of that are the frame's, and this file stands in for them:
//! - field 6 and the reveal (2.8 step 2), which chain-exec's
//!   `randao::check_header` runs after slot processing: here the vector's
//!   proposer and `bls::verify_one`;
//! - every TXS item admissible at its position (2.8 step 4): here 1.5's
//!   steps 1 to 8 through chain-tx, with the session keys a
//!   CAPABILITY_GRANT earlier in the block enrolls, as the reference's
//!   `check_block_stateless` runs them.

mod common;

use std::collections::BTreeMap;

use chain_block::bls::{verify_one, Counted};
use chain_block::codec::{Block, BlockBody, BlockContext, DecodeError, SignedBlockHeader, SEC_TXS};
use chain_block::copy::{self, BadCopy, RuleVersions};
use chain_block::roots::{randao_digest, randao_mix_next};
use chain_block::validity::{check_body, check_header, check_size, Invalid, Parent};
use chain_tx::codes::{self, Reject};
use chain_tx::envelope::{check_window, verify_signature};
use chain_tx::hash::B32;
use chain_tx::rules::Rules;
use chain_tx::schedule::{Entry, Schedule};
use chain_tx::sig::Native;
use chain_tx::{admit, Op};
use common::{b32, b48, b96, bytes, header, nid, s2, u64_, KeysBls};

/// The rule schedule the vectors run on: entry 0 of rule version 1 at slot
/// 0, its time block 1's context less 121 slots.
fn sched() -> Schedule {
    let c = &s2()["block1"]["context"];
    let t0 = u64_(&c["timeMs"]) - u64_(&c["slot"]) * 30_000;
    Schedule::new_l(vec![Entry::new(1, Rules::with_later_ops(nid()).params(), 0, t0)], nid())
}

/// The vectors' parents: the anchor, and block 1, with the mix after each.
fn parent_of(height: u64) -> (SignedBlockHeader, B32) {
    match height {
        1 => (header(&s2()["anchor"]["header"]), b32(&s2()["anchor"]["randaoMix"])),
        2 => (header(&s2()["block1"]["header"]), b32(&s2()["block1"]["mixAfter"])),
        h => panic!("no parent for height {h} in the vectors"),
    }
}

/// The slot's proposer as the vectors fix it: its public key and keyId.
fn proposer_of(slot: u64) -> ([u8; 48], B32) {
    let p = match slot {
        121 => &s2()["block1"]["proposer"],
        123 => &s2()["block2"]["proposer"],
        s => panic!("no proposer for slot {s} in the vectors"),
    };
    (b48(&p["publicKey"]), b32(&p["keyId"]))
}

/// A verdict in the reference's words (`blocks.py`).
#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    Ok,
    BadCopy(String),
    Invalid(String),
}

fn why_bad(b: BadCopy) -> String {
    match b {
        BadCopy::TxNetwork { .. } => "TXS item carries another NETWORK_ID".into(),
        BadCopy::TxDecode { reject, .. } => {
            let why = match reject.code {
                0x0101 => "present optional holds zero",
                0x0105 => "unknown schema",
                0x0107 => "operation not accepted by the rule set",
                0x0109 => "length above maximum",
                c => panic!("no reason in the vectors for 0x{c:04X}"),
            };
            format!("TXS item does not decode: {why}")
        }
        BadCopy::Decode(DecodeError::TrailingBytes) => "bytes after the last section".into(),
        BadCopy::Decode(DecodeError::BodyEncodingMismatch) => "the body's encoding differs from header field 12".into(),
        BadCopy::BodyRoot => "body does not hash to bodyRoot".into(),
        other => panic!("{other:?} is not among the vectors' reasons"),
    }
}

fn why_invalid(e: Invalid) -> String {
    match e {
        Invalid::NetworkId => "networkId".into(),
        Invalid::RuleVersion => "ruleVersion is the one in force at the slot".into(),
        Invalid::Slot => "slot above the parent's".into(),
        Invalid::Height => "height is the parent's plus one".into(),
        Invalid::ParentRoot => "parentRoot is the parent's block root".into(),
        Invalid::BodyBytes => "bodyBytes is the body's length".into(),
        Invalid::TooLarge => "Block v1 above blockMaxBytes".into(),
        Invalid::SectionOrder { .. } => "sections strictly ascending".into(),
        Invalid::SectionClosed { id } => format!("section {id} not open in this rule version"),
        Invalid::SectionEmpty { id } => format!("section {id} empty"),
        Invalid::SectionItems { id } => format!("section {id} above maxItems"),
        Invalid::SectionBytes { id } => format!("section {id} above maxBytes"),
        Invalid::ContextCount => "exactly one BlockContext".into(),
        Invalid::Context => "BlockContext differs (0x0410)".into(),
        Invalid::ResourceShape => "one resource entry per fee resource, ascending".into(),
        other => panic!("{other:?} is not among the vectors' reasons"),
    }
}

/// 1.5's steps 1 to 8 for each TXS item in order, at the block's time,
/// with the session keys the parent holds (none) and those each
/// CAPABILITY_GRANT before it enrolls: the frame's admission, without the
/// state-reading step 9. The first refusal, as the item's index and code.
fn admit_items(body: &BlockBody, rules: &Rules, tau: u64) -> Result<(), (usize, u16)> {
    let mut sessions: BTreeMap<B32, [u8; 32]> = BTreeMap::new();
    let Some(txs) = body.section(SEC_TXS) else { return Ok(()) };
    for (i, item) in txs.items.iter().enumerate() {
        let a = admit(item, rules).map_err(|r| (i, r.code))?;
        check_window(&a.tx.header, tau).map_err(|r| (i, r.code))?;
        verify_signature(&a, sessions.get(&a.tx.header.key_id), &Native).map_err(|r| (i, r.code))?;
        if let Op::CapabilityGrant(g) = &a.op {
            if g.grantee_key_type == 2 {
                sessions.insert(g.grantee, g.grantee_public_key.clone().try_into().expect("a 32-byte key"));
            }
        }
    }
    Ok(())
}

/// 2.8 in order, as far as it reads no state, on a block's bytes.
fn judge(raw: &[u8]) -> Verdict {
    let (n, sched) = (nid(), sched());
    // The copy check, steps 1 to 3, then step 4 under the slot's proposer.
    let m = match copy::match_bytes(raw, &n, &sched, &KeysBls) {
        Ok(m) => m,
        Err(b) => return Verdict::BadCopy(why_bad(b)),
    };
    let h = &m.block().header;
    let (pk, key_id) = proposer_of(h.slot);
    if let Err(b) = m.check_signature(&n, &pk, &KeysBls) {
        return Verdict::BadCopy(why_bad(b));
    }
    // Validity. Step 1, slot processing, is the frame's; the rule set in
    // force at the slot is entry 0's.
    let rules = sched.rules_at(h.slot).expect("a rule set at the slot");
    let (parent, parent_mix) = parent_of(h.height);
    let parent = Parent::of(&parent);
    // Step 2.
    if let Err(e) = check_header(m.block(), &parent, rules) {
        return Verdict::Invalid(why_invalid(e));
    }
    let epoch = sched.epoch(h.slot).unwrap();
    assert_eq!(h.proposer_key_id, key_id, "field 6 names the vector's proposer");
    let reveal = verify_one(&KeysBls, &randao_digest(&n, epoch), &pk, &h.randao_reveal);
    assert_eq!(reveal, Counted::Verifies, "the reveal verifies");
    // Step 2's last rule, the size, after fields 6 and 7.
    if let Err(e) = check_size(m.block(), rules) {
        return Verdict::Invalid(why_invalid(e));
    }
    // Step 3, with the context the frame recomputes.
    let items = match check_body(&m.block().body, rules) {
        Ok(items) => items,
        Err(e) => return Verdict::Invalid(why_invalid(e)),
    };
    let expected = BlockContext {
        slot: h.slot,
        time_ms: sched.slot_start_ms(h.slot).unwrap(),
        epoch,
        cycle_day: sched.cycle_day(h.slot).unwrap() as u32,
        rule_version: rules.version,
        parent_root: parent.root,
        proposer_key_id: key_id,
        randao_mix: randao_mix_next(&parent_mix, &h.randao_reveal),
    };
    if let Err(e) = items.check_context(&expected) {
        return Verdict::Invalid(why_invalid(e));
    }
    // Step 4's admission of each TXS item.
    if let Err((i, code)) = admit_items(&m.block().body, rules, expected.time_ms) {
        return Verdict::Invalid(format!("transaction {i} inadmissible: 0x{code:04X}"));
    }
    Verdict::Ok
}

#[test]
fn the_vectors_clock_is_the_schedules() {
    // The contexts of blocks 1 to 3 are the schedule's slot start, epoch
    // and day.
    let sched = sched();
    for b in ["block1", "block2", "block3"] {
        let c = common::context(&s2()[b]["context"]);
        assert_eq!(sched.slot_start_ms(c.slot), Some(c.time_ms), "{b}");
        assert_eq!(sched.epoch(c.slot), Some(c.epoch), "{b}");
        assert_eq!(sched.cycle_day(c.slot), Some(u64::from(c.cycle_day)), "{b}");
    }
}

#[test]
fn the_eighteen_judged_copies_and_blocks() {
    // 2.9: blocks 1 and 2 as built; eight bad copies; five invalid
    // blocks; a valid block whose transactions take the reserve; a 16-byte
    // handle (a bad copy) beside an upper-case one (an invalid block).
    let judged = s2()["judged"].as_array().unwrap();
    assert_eq!(judged.len(), 18);
    let mut counts = BTreeMap::new();
    for c in judged {
        let name = c["name"].as_str().unwrap();
        let want = match c["verdict"].as_str().unwrap() {
            "ok" => Verdict::Ok,
            "bad copy" => Verdict::BadCopy(c["why"].as_str().unwrap().into()),
            "invalid" => Verdict::Invalid(c["why"][0].as_str().unwrap().into()),
            v => panic!("{name}: verdict {v}"),
        };
        assert_eq!(judge(&bytes(&c["block"])), want, "{name}");
        *counts.entry(c["verdict"].as_str().unwrap()).or_insert(0) += 1;
    }
    assert_eq!(counts, BTreeMap::from([("bad copy", 9), ("invalid", 6), ("ok", 3)]));
}

/// A judged case's bytes, by name.
fn judged(name: &str) -> Vec<u8> {
    let c = s2()["judged"].as_array().unwrap().iter().find(|c| c["name"] == name).expect(name);
    bytes(&c["block"])
}

#[test]
fn a_bad_copy_names_the_txs_item() {
    // 2.8 copy step 2: which item failed, counted from 0 among the TXS
    // items, with step 1's code.
    let (n, s) = (nid(), sched());
    let at = |name: &str| copy::match_bytes(&judged(name), &n, &s, &KeysBls).unwrap_err();
    assert_eq!(at("T1's carried NETWORK_ID rewritten in transit"), BadCopy::TxNetwork { index: 0 });
    let index_code = |b: BadCopy| match b {
        BadCopy::TxDecode { index, reject } => (index, reject.code),
        other => panic!("{other:?}"),
    };
    assert_eq!(index_code(at("T4's opVersion rewritten to 2 in transit")), (3, 0x0107));
    assert_eq!(index_code(at("T2's schema version rewritten to 2 in transit")), (1, 0x0105));
    assert_eq!(index_code(at("T4's absent memo made a present zero in transit")), (3, 0x0101));
    assert_eq!(
        index_code(at("a VOTE_SET, which rule version 1 does not accept: no copy can match the root")),
        (0, 0x0107)
    );
    assert_eq!(index_code(at("a 16-byte handle (step 1): no copy can match the root")), (0, 0x0109));
}

#[test]
fn a_txs_item_decodes_to_exactly_its_length() {
    // 2.4: an item must decode to exactly its length. T4 with one byte
    // more inside its length prefix: 1.5 step 1's trailing bytes.
    let raw = bytes(&s2()["block1"]["block"]);
    let block = Block::decode(&raw).unwrap();
    let mut longer = block.clone();
    longer.body.sections[1].items[3].push(0);
    let got = copy::match_bytes(&longer.encode(), &nid(), &sched(), &KeysBls).unwrap_err();
    assert!(matches!(got, BadCopy::TxDecode { index: 3, reject } if reject.code == 0x0102), "{got:?}");
}

#[test]
fn the_signature_is_checked_after_the_root() {
    // 2.3: the root leaves the signature out, so a copy with another
    // signature has the same root and is a bad copy (step 4), never an
    // invalid block. A signature that is no BLS encoding fails step 1's
    // decoding (1.2).
    let (n, s) = (nid(), sched());
    let raw = bytes(&s2()["block2"]["block"]);
    let (pk, _) = proposer_of(123);
    let good = copy::check(&raw, &n, &s, &pk, &KeysBls).unwrap();
    assert_eq!(good.root(), b32(&s2()["block2"]["blockRoot"]));
    assert_eq!(good.proposal_digest(&n), b32(&s2()["block2"]["proposalDigest"]));
    assert!(good.tx_ids().is_empty());

    let mut block = good.block().clone();
    // Block 2's digest signed by test key 0 (2.9's BLS verdicts).
    block.header.signature = b96(&s2()["blsChecks"][1]["signature"]);
    let m = copy::match_bytes(&block.encode(), &n, &s, &KeysBls).unwrap();
    assert_eq!(m.root(), good.root());
    assert_eq!(m.check_signature(&n, &pk, &KeysBls), Err(BadCopy::Signature));
    // Under test key 0 it would verify: the proposer's key decides.
    let (key0, _) = proposer_of(121);
    assert_eq!(m.check_signature(&n, &key0, &KeysBls), Ok(()));
    // A signature that is no BLS encoding fails step 1, in match_bytes,
    // before any proposer key is known.
    block.header.signature = [0; 96];
    assert_eq!(copy::match_bytes(&block.encode(), &n, &s, &KeysBls), Err(BadCopy::SignatureEncoding));
    assert_eq!(copy::check(&block.encode(), &n, &s, &pk, &KeysBls), Err(BadCopy::SignatureEncoding));
    // A signature over another network's digest.
    assert_eq!(good.check_signature(&[0; 32], &pk, &KeysBls), Err(BadCopy::Signature));
}

#[test]
fn txs_items_need_a_rule_version_this_release_knows() {
    // 2.8 copy step 2 reads TXS items under the header's rule version; a
    // version the release does not know leaves them unreadable. A block
    // with no transactions matches whatever its version: validity step 2
    // then judges the version.
    let n = nid();
    let v2 = Rules { version: 2, ..Rules::with_later_ops(n) };
    let block1 = bytes(&s2()["block1"]["block"]);
    assert_eq!(copy::match_bytes(&block1, &n, &v2, &KeysBls), Err(BadCopy::RuleVersion(1)));
    assert!(copy::match_bytes(&bytes(&s2()["block2"]["block"]), &n, &v2, &KeysBls).is_ok());
    let s = sched();
    assert!(s.rules_of(1).is_some());
    assert!(s.rules_of(2).is_none());
    // Block 1's four txIds, in order, are its results'.
    let m = copy::match_bytes(&block1, &n, &s, &KeysBls).unwrap();
    let want: Vec<B32> = s2()["block1"]["results"].as_array().unwrap().iter().map(|r| b32(&r["txId"])).collect();
    assert_eq!(m.tx_ids(), want);
    assert_eq!(m.body_roots().txs_root(), b32(&s2()["block1"]["sectionRoots"]["6"]));
}

#[test]
fn a_height_0_header_is_never_a_proposal() {
    // 2.7: a node builds the anchor itself and decodes none of its zero
    // fields as BLS values; a height-0 block from a peer is dropped, never
    // marked invalid, even when it is the anchor's bytes.
    let a = &s2()["anchor"];
    let anchor = Block { header: header(&a["header"]), body: BlockBody::default() };
    assert_eq!(copy::match_bytes(&anchor.encode(), &nid(), &sched(), &KeysBls), Err(BadCopy::Anchor));
}

#[test]
fn the_seven_header_rules() {
    // 2.9: one fault each in block 2's header against block 1, field 13's
    // shape among step 2's rules. Each case's verdict,
    // code and detail: 0x0416 naming the field, field
    // 3's 0x0415, and field 5 naming another block a stop with no code.
    let cases = s2()["headerRules"].as_array().unwrap();
    assert_eq!(cases.len(), 7);
    let (s, parent) = (sched(), Parent::of(&header(&s2()["block1"]["header"])));
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let h = SignedBlockHeader::decode(&bytes(&c["headerCe"])).expect(name);
        let block = Block { header: h, body: BlockBody::decode(&bytes(&c["body"])).expect(name) };
        let rules = s.rules_at(block.header.slot).unwrap();
        let failed: Vec<Invalid> = check_header(&block, &parent, rules).err().into_iter().collect();
        let got: Vec<String> = failed.iter().map(|e| why_invalid(*e)).collect();
        let want: Vec<String> = c["failures"].as_array().unwrap().iter().map(|f| f.as_str().unwrap().into()).collect();
        assert_eq!(got, want, "{name}");
        let code = u16::from_str_radix(c["code"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
        let want = Reject { code, detail: u64_(&c["detail"]) as u32 };
        match c["verdict"].as_str().unwrap() {
            "invalid" => assert_eq!(failed[0].reject(), Some(want), "{name}"),
            "stop" => {
                assert_eq!((failed[0], failed[0].reject()), (Invalid::ParentRoot, None), "{name}");
                assert_eq!(want, Reject::new(codes::OK), "{name}");
            }
            v => panic!("{name}: verdict {v}"),
        }
    }
    // Block 2 itself passes.
    let b2 = Block::decode(&bytes(&s2()["block2"]["block"])).unwrap();
    assert_eq!(check_header(&b2, &parent, s.rules_at(123).unwrap()), Ok(()));
}

#[test]
fn the_four_bls_verdicts() {
    // 2.9, judged by the validator's keys crate: block 2's signature and
    // reveal verify; test key 0's signature over block 2's digest (a bad
    // copy) and a reveal for the next epoch (an invalid block) do not.
    let cases = s2()["blsChecks"].as_array().unwrap();
    assert_eq!(cases.len(), 4);
    for c in cases {
        let got = verify_one(&KeysBls, &b32(&c["digest"]), &b48(&c["publicKey"]), &b96(&c["signature"]));
        let want = if c["valid"].as_bool().unwrap() { Counted::Verifies } else { Counted::Fails };
        assert_eq!(got, want, "{}", c["name"]);
    }
    // 1.2: bytes that are no compressed, canonical signature do not decode.
    let c = &cases[0];
    let (d, pk) = (b32(&c["digest"]), b48(&c["publicKey"]));
    let mut flag_off = b96(&c["signature"]);
    flag_off[0] &= 0x7f;
    assert_eq!(verify_one(&KeysBls, &d, &pk, &flag_off), Counted::Undecodable);
    assert_eq!(verify_one(&KeysBls, &d, &pk, &[0; 96]), Counted::Undecodable);
    assert_eq!(verify_one(&KeysBls, &d, &pk, &[0xff; 96]), Counted::Undecodable);
}

#[test]
fn the_seven_invalid_bodies() {
    // 2.9: each body breaks a container rule; the first broken is the
    // vector's first failure.
    let cases = s2()["invalidBodies"].as_array().unwrap();
    assert_eq!(cases.len(), 7);
    let rules = Rules::with_later_ops(nid());
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let body = BlockBody::decode(&bytes(&c["body"])).expect(name);
        let got = check_body(&body, &rules).map(|_| ()).map_err(why_invalid);
        assert_eq!(got, Err(c["failures"][0].as_str().unwrap().into()), "{name}");
    }
}

#[test]
fn every_block_of_the_vectors_passes_its_body_rules() {
    // Blocks 1 to 3 hold a BlockContext and transactions only.
    let rules = Rules::with_later_ops(nid());
    for b in ["block1", "block2", "block3"] {
        let block = Block::decode(&bytes(&s2()[b]["block"])).unwrap();
        let items = check_body(&block.body, &rules).unwrap();
        assert_eq!(items.context, common::context(&s2()[b]["context"]), "{b}");
        assert!(items.system.is_empty() && items.votes.is_empty() && items.auth.is_empty() && items.faults.is_empty());
    }
}
