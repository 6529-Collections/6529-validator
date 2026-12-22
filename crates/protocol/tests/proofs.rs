//! T proofs on the network (P53 §4.6, §8.2, §8.3; D119): the statement's
//! strict encoding, the TProof object, its validity, the `proofs` topic's
//! forwarding rule and the sync/proofs answer.

mod common;

use common::{header, statement};
use keys::keccak256;
use protocol::ce::{CeError, TopLevel};
use protocol::messages::*;
use protocol::proofs::{check, Admission, ProofError, ProofPool, ProofRange, ProofRules, ProofVerifier};
use protocol::{schema, B32};
use std::collections::BTreeSet;

const DAY: u32 = 20_737;

fn nid() -> B32 {
    keys::provisional::network_id()
}

fn proof(day: u32, program: Program, anchor: u64) -> TProof {
    let hdr = header(day, "A", 2_061_888_816);
    TProof {
        cycle_day: day,
        program,
        program_vkey: vkey(program),
        statement: statement(&hdr, &nid(), anchor),
        proof: proof_bytes(program, anchor),
    }
}

fn vkey(program: Program) -> B32 {
    keccak256(&[b"vkey ".as_slice(), &[program.code()]].concat())
}

fn proof_bytes(program: Program, anchor: u64) -> Vec<u8> {
    keccak256(&[[program.code()].as_slice(), &anchor.to_be_bytes()].concat()).to_vec()
}

/// Accepts exactly the proofs [`proof`] builds, as a stand-in for SP1 and
/// RISC Zero: the proof bytes are bound to the program and the anchor, and
/// the statement must be one of [`proof`]'s.
struct Stub;

impl ProofVerifier for Stub {
    fn verify(&self, program: Program, vkey_: &B32, statement: &[u8], p: &[u8]) -> bool {
        let Ok(s) = TStatement::from_bytes(statement) else { return false };
        *vkey_ == vkey(program) && p == proof_bytes(program, s.anchor_number).as_slice()
    }
}

fn rule_of(day: u32) -> Option<B32> {
    (day <= DAY + 1).then(|| keccak256(b"rule"))
}

fn with_rules<T>(f: impl FnOnce(&ProofRules<'_>) -> T) -> T {
    let vkeys: BTreeSet<(Program, B32)> = Program::BOTH.iter().map(|p| (*p, vkey(*p))).collect();
    let rules = ProofRules { network_id: nid(), rule_id: &rule_of, vkeys: &vkeys, verifier: &Stub };
    f(&rules)
}

#[test]
fn the_statement_is_25_words_and_decodes_strictly() {
    let s = proof(DAY, Program::A, 26_165_490).statement;
    let b = s.to_bytes();
    assert_eq!(b.len(), schema::TSTATEMENT_LEN);
    assert_eq!(&b[..32], &keccak256(b"6529.TStatement.v1"));
    assert_eq!(TStatement::from_bytes(&b), Ok(s.clone()));
    // Word 2 is cycleDay, right-aligned; word 24 the cycle root.
    assert_eq!(&b[64 + 28..96], &DAY.to_be_bytes());
    assert_eq!(&b[768..], &s.cycle_root);
    // The length is exact.
    assert_eq!(TStatement::from_bytes(&b[..799]), Err(CeError::Invalid("statement length")));
    assert_eq!(TStatement::from_bytes(&[b.as_slice(), &[0]].concat()), Err(CeError::Invalid("statement length")));
    // Another tag.
    let mut t = b.clone();
    t[0] ^= 1;
    assert_eq!(TStatement::from_bytes(&t), Err(CeError::Invalid("statement tag")));
    // Every unsigned word within its width: uint32 at words 2, 18, 19 and
    // 22, uint64 at 4, 6, 8, 10, 13, 15 and 20; a bytes32 word takes any
    // value.
    for (word, bits) in
        [(2, 32), (4, 64), (6, 64), (8, 64), (10, 64), (13, 64), (15, 64), (18, 32), (19, 32), (20, 64), (22, 32)]
    {
        let mut t = b.clone();
        t[32 * word + 31 - bits / 8] = 1;
        assert_eq!(TStatement::from_bytes(&t), Err(CeError::Invalid("statement field wider than its type")), "{word}");
        let mut t = b.clone();
        t[32 * word] = 0x80;
        assert!(TStatement::from_bytes(&t).is_err(), "{word}");
    }
    let mut t = b.clone();
    t[32 * 17] ^= 0xff; // walletRoot
    assert!(TStatement::from_bytes(&t).is_ok());
}

#[test]
fn the_two_programs_outputs_differ_only_in_the_anchor() {
    let a = proof(DAY, Program::A, 26_165_490).statement;
    let b = proof(DAY, Program::B, 26_170_000).statement;
    assert_ne!(a, b);
    assert!(a.same_output(&b));
    assert_eq!(a.anchorless_hash(), b.anchorless_hash());
    // The contract's hashWithoutAnchor: words 10 and 11 zeroed.
    let mut bytes = a.to_bytes();
    bytes[320..384].fill(0);
    assert_eq!(a.anchorless_hash(), keccak256(&bytes));
    let mut c = a.clone();
    c.total_tdh += 1;
    assert!(!a.same_output(&c));
}

#[test]
fn a_tproof_round_trips_and_its_decoder_is_strict() {
    let p = proof(DAY, Program::B, 26_165_490);
    let b = p.encode().unwrap();
    assert_eq!(&b[..4], &[0x53, 0x08, 0, 1]);
    assert_eq!(b.len(), schema::TPROOF_FIXED_LEN + 32);
    assert_eq!(TProof::decode(&b), Ok(p.clone()));
    assert_eq!(Message::decode(&b), Ok(Message::TProof(p.clone())));
    assert_eq!(peek(&b), Ok(Peek::TProof { cycle_day: DAY, program: Program::B }));
    // program at offset 8: 0 and 3 are undefined.
    for c in [0u8, 3, 255] {
        let mut x = b.clone();
        x[8] = c;
        assert_eq!(TProof::decode(&x), Err(CeError::BadEnum("program")));
        assert_eq!(peek(&x), Err(CeError::BadEnum("program")));
    }
    // cycleDay must be the statement's.
    let mut x = b.clone();
    x[4..8].copy_from_slice(&(DAY + 1).to_be_bytes());
    assert_eq!(TProof::decode(&x), Err(CeError::Invalid("TProof cycleDay differs from its statement")));
    // The statement is exactly 800 bytes, its length prefix at 41.
    let mut x = b.clone();
    x[41..45].copy_from_slice(&801u32.to_be_bytes());
    assert_eq!(TProof::decode(&x), Err(CeError::TooLong("statement")));
    let mut short = p.clone();
    short.proof.clear();
    assert_eq!(short.encode(), Err(CeError::Invalid("empty proof")));
    // The proof takes what is left of the 4 KiB bound, no more.
    let mut big = p.clone();
    big.proof = vec![1; schema::TPROOF_PROOF_MAX];
    let bb = big.encode().unwrap();
    assert_eq!(bb.len(), schema::TPROOF_MAX);
    assert_eq!(TProof::decode(&bb), Ok(big.clone()));
    big.proof.push(1);
    assert_eq!(big.encode(), Err(CeError::TooLong("proof")));
}

#[test]
fn validity_is_checked_as_a_verifier_does() {
    with_rules(|rules| {
        let ok = proof(DAY, Program::A, 26_165_490);
        assert_eq!(check(&ok, rules), Ok(()));
        // Another network.
        let mut p = ok.clone();
        p.statement.network_id[0] ^= 1;
        assert_eq!(check(&p, rules), Err(ProofError::OtherNetwork));
        // A cycleRoot that is not the header's.
        let mut p = ok.clone();
        p.statement.total_tdh += 1;
        assert_eq!(check(&p, rules), Err(ProofError::RootMismatch));
        // Another rule version, or a cycle whose rule the node does not know.
        let mut p = ok.clone();
        p.statement.tdh_rule_id = keccak256(b"another rule");
        p.statement.cycle_root = p.statement.header().root(&nid());
        assert_eq!(check(&p, rules), Err(ProofError::OtherRule));
        let p = proof(DAY + 2, Program::A, 26_180_000);
        assert_eq!(check(&p, rules), Err(ProofError::OtherRule));
        // A key no release published, or program B's key on program A.
        let mut p = ok.clone();
        p.program_vkey = vkey(Program::B);
        assert_eq!(check(&p, rules), Err(ProofError::UnknownKey));
        // A proof that does not verify.
        let mut p = ok.clone();
        p.statement.anchor_number += 1;
        assert_eq!(check(&p, rules), Err(ProofError::Unproven));
        assert!(ProofError::Unproven.is_fault() && ProofError::OtherNetwork.is_fault());
        assert!(!ProofError::OtherRule.is_fault() && !ProofError::UnknownKey.is_fault());
    })
}

#[test]
fn the_first_proof_per_statement_is_forwarded_four_per_peer_per_cycle() {
    with_rules(|rules| {
        let mut pool: ProofPool<&str> = ProofPool::new();
        // The node's own certificate roots: cycle DAY's only.
        let own_root = proof(DAY, Program::A, 1).statement.cycle_root;
        let mut verified = 0;
        // The receiver is in cycle DAY + 1.
        let mut admit = |pool: &mut ProofPool<&str>, peer: &'static str, p: TProof| {
            let own = (p.cycle_day == DAY).then_some(own_root);
            pool.admit(&peer, p, DAY + 1, own, |p| {
                verified += 1;
                check(p, rules)
            })
        };
        assert_eq!(admit(&mut pool, "x", proof(DAY, Program::A, 26_165_490)), Admission::Forward { alarm: false });
        // Another prover's proof of the same output (another anchor) is a
        // duplicate, and is not verified.
        assert_eq!(admit(&mut pool, "y", proof(DAY, Program::A, 26_170_000)), Admission::Duplicate);
        // Program B's proof of it is forwarded.
        assert_eq!(admit(&mut pool, "y", proof(DAY, Program::B, 26_170_000)), Admission::Forward { alarm: false });
        // An invalid one is judged and not held.
        let mut bad = proof(DAY, Program::A, 7);
        bad.statement.network_id = [1; 32];
        assert_eq!(admit(&mut pool, "y", bad), Admission::Invalid(ProofError::OtherNetwork));
        // A proof of another root: forwarded once, with an alarm.
        let mut other = proof(DAY, Program::B, 9);
        other.statement.wallet_root = [7; 32];
        other.statement.cycle_root = other.statement.header().root(&nid());
        other.proof = proof_bytes(Program::B, 9);
        assert_eq!(admit(&mut pool, "y", other.clone()), Admission::Forward { alarm: true });
        // Peer y has relayed four for this cycle: the fifth is not looked at.
        assert_eq!(admit(&mut pool, "y", other.clone()), Admission::OverPeerLimit);
        assert_eq!(admit(&mut pool, "z", other.clone()), Admission::Duplicate);
        // The next cycle has a budget of its own.
        assert_eq!(admit(&mut pool, "y", proof(DAY + 1, Program::A, 5)), Admission::Forward { alarm: false });
        // A cycle after the receiver's: no proof can exist yet; ignored
        // unchecked and uncounted.
        assert_eq!(admit(&mut pool, "y", proof(DAY + 2, Program::A, 5)), Admission::OutOfRange);
        assert_eq!(verified, 5, "duplicates and proofs over the limit or out of range cost no verification");

        // The first valid proof per program and cycle is what sync serves.
        assert_eq!(pool.held(DAY, Program::A).map(|p| p.statement.anchor_number), Some(26_165_490));
        assert_eq!(pool.held(DAY, Program::B).map(|p| p.statement.anchor_number), Some(26_170_000));
        let served: Vec<(u32, Program)> =
            pool.serve(ProofRange::new(DAY - 5, DAY + 5).unwrap()).iter().map(|p| (p.cycle_day, p.program)).collect();
        assert_eq!(served, vec![(DAY, Program::A), (DAY, Program::B), (DAY + 1, Program::A)]);
        assert_eq!(pool.serve(ProofRange::one(DAY + 1)).len(), 1);
        assert!(pool.serve(ProofRange::one(DAY - 1)).is_empty());
        pool.prune_before(DAY + 1);
        assert!(pool.held(DAY, Program::A).is_none());
        assert_eq!(pool.serve(ProofRange::new(0, 63).unwrap()).len(), 0);
        assert_eq!(pool.serve(ProofRange::one(DAY + 1)).len(), 1);
        // A pruned cycle takes no proof again, unchecked, and the floor
        // never moves back.
        let again = |pool: &mut ProofPool<&str>| {
            pool.admit(&"w", proof(DAY, Program::A, 26_165_490), DAY + 1, None, |_| panic!("checked"))
        };
        assert_eq!(again(&mut pool), Admission::OutOfRange);
        pool.prune_before(DAY - 10);
        assert_eq!(again(&mut pool), Admission::OutOfRange);
        assert!(pool.held(DAY, Program::A).is_none());
    })
}

#[test]
fn a_sync_request_names_at_most_64_cycles() {
    assert!(ProofRange::new(100, 163).is_some());
    assert!(ProofRange::new(100, 164).is_none());
    assert!(ProofRange::new(101, 100).is_none());
    assert_eq!(ProofRange::one(7), ProofRange::new(7, 7).unwrap());
    assert!(ProofRange::new(u32::MAX - 63, u32::MAX).is_some());
}

#[test]
fn a_statement_follows_the_one_accepted_for_the_cycle_before() {
    let prev = proof(DAY - 1, Program::A, 1).statement;
    let mut next = proof(DAY, Program::A, 2).statement;
    assert!(!next.follows(&prev));
    next.prev_cut_number = prev.cut_number;
    next.prev_cut_hash = prev.cut_hash;
    next.prev_history_root = prev.history_root;
    next.prev_history_count = prev.history_count;
    assert!(next.follows(&prev));
    // Each of the four fields, and the cycle, must match.
    for f in 0..5 {
        let mut n = next.clone();
        match f {
            0 => n.prev_cut_number += 1,
            1 => n.prev_cut_hash[0] ^= 1,
            2 => n.prev_history_root[0] ^= 1,
            3 => n.prev_history_count += 1,
            _ => n.cycle_day += 1,
        }
        assert!(!n.follows(&prev), "{f}");
    }
}
