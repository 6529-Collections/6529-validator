//! Deterministic fixtures shared by the integration tests.

#![allow(dead_code)]

use commit::tdh::CycleHeader;
use keys::bls::{SecretKey, Signature};
use keys::digests::{vote_digest, SourceClass};
use keys::{eip712, keccak256, Address, B32};
use protocol::messages::*;

/// One valid instance of every top-level object, for round trips and as the
/// seed corpus of the decoding fuzz test. Points are real; aggregates are
/// not checked by decoding, so the certificate's need not verify.
pub fn samples() -> Vec<Message> {
    let nid = keys::provisional::network_id();
    let rd = keys::provisional::registry_domain();
    let day = 20_737u32;
    let hdr = header(day, "A", 2_061_888_575);
    let root = cycle_root(&hdr, &nid);
    let k1 = bls("sample 1");
    let k2 = bls("sample 2");
    let k3 = bls("sample 3");
    let (ws, _) = wallet("sample");
    let g = grant(&ws, 3, 26_165_000, &[(&k1, 6_000), (&k2, 4_000)], &rd);
    let gh = g.grant_hash(&rd);
    let vote = |sk: &SecretKey, r: B32, class: SourceClass| Vote {
        cycle_day: day,
        cycle_root: r,
        source_class: class,
        key_id: sk.public_key().key_id(),
        grant_hash: gh,
        signature: vote_sig(sk, &nid, day, &r, class),
    };
    let v1 = vote(&k1, root, SourceClass::OwnNode);
    let v1b = vote(&k1, keccak256(b"other root"), SourceClass::OwnNode);
    let ev = Evidence::new(v1.clone(), v1b).unwrap();

    let mut entries: Vec<RosterEntry> = [(&k1, 600u64), (&k2, 400), (&k3, 1_000)]
        .iter()
        .map(|(k, w)| RosterEntry {
            key_id: k.public_key().key_id(),
            pubkey: k.public_key(),
            cid: keccak256(b"cid"),
            weight: *w,
            grant_hash: gh,
        })
        .collect();
    entries.sort_by_key(|e| e.key_id);
    let roster = Roster { cycle_day: day, weight_basis: keccak256(b"basis"), entries };
    let (rroot, w) = roster.root().unwrap();
    let cert = Certificate {
        cycle_day: day,
        header: hdr.clone(),
        weight_basis: roster.weight_basis,
        roster_root: rroot,
        roster_count: 3,
        w,
        groups: vec![
            SignerGroup {
                source_class: SourceClass::OwnNode,
                bitfield: vec![0b001],
                weight: roster.entries[0].weight,
                aggregate: v1.signature,
            },
            SignerGroup {
                source_class: SourceClass::Verified,
                bitfield: vec![0b100],
                weight: roster.entries[2].weight,
                aggregate: raw_sign(&k3, &[1; 32]),
            },
        ],
        signed_weight: 1_000,
        raw_signed_tdh: 5_000,
        raw_registered_tdh: 9_000,
        network_tdh: 2_061_888_575,
        signing_accounts: 1,
        flags: flags::SPLIT | flags::FINAL,
        excluded_accounts: vec![[1; 32], [2; 32]],
    };
    let body = CycleReportBody {
        status: CycleStatus::Signed,
        header: Some(hdr.clone()),
        source_class: Some(SourceClass::OwnNode),
        source_text: "reth/2.7.0+lighthouse/8.2.3".into(),
        software_id: keccak256(b"release manifest"),
        implementations: implementations::RUST_CORE | implementations::PROGRAM_B,
        dual_run: DualRun::Agreed,
        history: Some(History { root: keccak256(b"history root"), count: 4_212_345 }),
        diagnostics: Some(Diagnostics {
            accounting_root: [3; 32],
            logs_root: [4; 32],
            log_count: 1_234,
            floors_hash: [5; 32],
            prev_cutoff_number: 26_158_281,
        }),
        compute_millis: 612,
        continent: Some(Continent::NorthAmerica),
        infrastructure: Some(Infrastructure::Home),
        country: None,
        state: Some(State::new("US-IL").unwrap()),
        metro: Some(MetroArea::new(1, "us-chicago").unwrap()),
    };
    let not_signed = CycleReportBody {
        status: CycleStatus::NotSigned(NotSignedReason::WaitingFinality),
        header: None,
        source_class: None,
        source_text: String::new(),
        software_id: [9; 32],
        implementations: 0,
        dual_run: DualRun::NotRun,
        history: None,
        diagnostics: None,
        compute_millis: 0,
        continent: None,
        infrastructure: Some(Infrastructure::Rack),
        country: Some(Country::new("DE").unwrap()),
        state: None,
        metro: None,
    };
    let cmp = CompareReportBody {
        status: CompareStatus::Compared,
        live_sources: vec![
            LiveSource { arweave_id: [1; 32], file_hash: [2; 32] },
            LiveSource { arweave_id: [3; 32], file_hash: [4; 32] },
        ],
        identities: RecordCounts { compared: 10_280, matched: 10_278, differing: 2 },
        wallets: RecordCounts { compared: 11_130, matched: 11_127, differing: 3 },
        by_class: [1, 1, 0, 0],
        causes: vec![0x0102, 0x0201],
        diff_root: [7; 32],
        diff_count: 5,
        ours_with_sinks: 2_100_000_000,
        ours_without_sinks: 2_061_888_575,
        live_with_sinks: 2_100_000_241,
        live_without_sinks: 2_061_888_816,
    };
    vec![
        Message::Vote(v1),
        Message::Grant(g.clone()),
        Message::Grant(grant(&ws, 4, 26_165_001, &[], &rd)),
        Message::Certificate(cert),
        Message::CycleReport(Report::sign(day, body, &k1, &nid).unwrap()),
        Message::CycleReport(Report::sign(day, not_signed, &k2, &nid).unwrap()),
        Message::CompareReport(Report::sign(day, cmp, &k1, &nid).unwrap()),
        Message::Evidence(ev),
        Message::Roster(roster),
        Message::TProof(TProof {
            cycle_day: day,
            program: Program::A,
            program_vkey: keccak256(b"program A vkey"),
            statement: statement(&hdr, &nid, 26_165_490),
            proof: vec![0x5a; 260],
        }),
        Message::DelegateGrant(delegate_grant(
            &wallet("sample delegate").0,
            wallet("sample contract").1,
            5,
            26_165_002,
            &[(&k1, 6_000), (&k3, 4_000)],
            3,
            &rd,
        )),
    ]
}

/// The statement of the cycle `hdr` heads on network `nid`, anchored at
/// `anchor` (P53 §4.6): its `cycleRoot` is `hdr`'s root.
pub fn statement(hdr: &CycleHeader, nid: &B32, anchor: u64) -> TStatement {
    let h = |s: &str| keccak256(format!("{} {}", hdr.cycle_day, s).as_bytes());
    let prev = |s: &str| keccak256(format!("{} {}", hdr.cycle_day - 1, s).as_bytes());
    TStatement {
        network_id: *nid,
        cycle_day: hdr.cycle_day,
        tdh_rule_id: hdr.tdh_rule_id,
        prev_cut_number: hdr.cutoff_number - 7_200,
        prev_cut_hash: prev("cut hash"),
        cut_number: hdr.cutoff_number,
        cut_hash: hdr.cutoff_hash,
        cut_timestamp: hdr.cutoff_timestamp,
        next_hash: h("next hash"),
        anchor_number: anchor,
        anchor_hash: keccak256(&anchor.to_be_bytes()),
        prev_history_root: prev("history root"),
        prev_history_count: 414_000,
        history_root: h("history root"),
        history_count: 414_007,
        floors_hash: h("floors"),
        wallet_root: hdr.wallet_root,
        wallet_count: hdr.wallet_count,
        identity_count: hdr.identity_count,
        total_tdh: hdr.total_tdh,
        token_root: hdr.token_root,
        token_count: hdr.token_count,
        accounting_root: h("accounting root"),
        cycle_root: hdr.root(nid),
    }
}

/// SplitMix64: a small deterministic generator for tests.
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub fn below(&mut self, n: u64) -> u64 {
        if n == 0 {
            0
        } else {
            self.next() % n
        }
    }

    pub fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }

    pub fn shuffle<T>(&mut self, v: &mut [T]) {
        for i in (1..v.len()).rev() {
            let j = self.below(i as u64 + 1) as usize;
            v.swap(i, j);
        }
    }
}

/// Sign a digest under the signature DST outside any signer state. The
/// tests play every validator, equivocators included, so they sign with
/// blst directly, reading the scalar through `keys::test_utils` (the
/// `test-utils` feature); the crates sign votes only through
/// `keys::signer::SignerState`.
pub fn raw_sign(sk: &SecretKey, digest: &B32) -> Signature {
    let raw = blst::min_pk::SecretKey::from_bytes(keys::test_utils::secret_bytes(sk).as_ref()).unwrap();
    Signature::from_bytes(&raw.sign(digest, keys::bls::SIG_DST, &[]).compress()).unwrap()
}

/// A vote signature, signed outside any signer state ([`raw_sign`]).
pub fn vote_sig(sk: &SecretKey, network_id: &B32, day: u32, root: &B32, class: SourceClass) -> Signature {
    raw_sign(sk, &vote_digest(network_id, day, root, class))
}

/// A BLS validator key from a label.
pub fn bls(label: &str) -> SecretKey {
    SecretKey::from_ikm(&keccak256(format!("protocol test bls {}", label).as_bytes())).unwrap()
}

/// A secp256k1 wallet secret and its address.
pub fn wallet(label: &str) -> ([u8; 32], Address) {
    let s = keccak256(format!("protocol test wallet {}", label).as_bytes());
    (s, eip712::address_of_secret(&s).unwrap())
}

/// A grant signed by `secret`'s wallet, with PoPs for each key.
pub fn grant(
    secret: &[u8; 32],
    auth_version: u64,
    ref_block: u64,
    keys: &[(&SecretKey, u16)],
    registry_domain: &B32,
) -> Grant {
    let account = eip712::address_of_secret(secret).unwrap();
    let keys: Vec<GrantKey> = keys
        .iter()
        .map(|(sk, share)| GrantKey {
            pubkey: sk.public_key(),
            share: *share,
            pop: sk.sign_pop(registry_domain, &account),
        })
        .collect();
    let mut g = Grant {
        account,
        auth_version,
        ref_block_number: ref_block,
        ref_block_hash: keccak256(&ref_block.to_be_bytes()),
        keys,
        wallet_signature: [0u8; 65],
    };
    g.wallet_signature = eip712::sign(secret, &g.grant_hash(registry_domain)).unwrap();
    g
}

/// A grant for `account` that its delegate, `secret`'s wallet, signs in
/// term `delegate_seq`: a Grant of schemaVersion 2. The PoPs bind
/// `account`.
pub fn delegate_grant(
    secret: &[u8; 32],
    account: Address,
    auth_version: u64,
    ref_block: u64,
    keys: &[(&SecretKey, u16)],
    delegate_seq: u64,
    registry_domain: &B32,
) -> DelegateGrant {
    let keys: Vec<GrantKey> = keys
        .iter()
        .map(|(sk, share)| GrantKey {
            pubkey: sk.public_key(),
            share: *share,
            pop: sk.sign_pop(registry_domain, &account),
        })
        .collect();
    let grant = Grant {
        account,
        auth_version,
        ref_block_number: ref_block,
        ref_block_hash: keccak256(&ref_block.to_be_bytes()),
        keys,
        wallet_signature: [0u8; 65],
    };
    let mut g = DelegateGrant { grant, delegate_seq };
    g.grant.wallet_signature = eip712::sign(secret, &g.grant_hash(registry_domain)).unwrap();
    g
}

/// A cycle header for `day` whose content varies with `salt`.
pub fn header(day: u32, salt: &str, total_tdh: u64) -> CycleHeader {
    let h = |s: &str| keccak256(format!("{} {} {}", day, salt, s).as_bytes());
    CycleHeader {
        cycle_day: day,
        boundary: day as u64 * 86_400,
        tdh_rule_id: keccak256(b"rule"),
        cutoff_number: (26_165_481 + (day as i64 - 20_737) * 7_200) as u64,
        cutoff_hash: h("cutoff"),
        cutoff_timestamp: day as u64 * 86_400 - 1,
        wallet_root: h("wallet root"),
        wallet_count: 11_130,
        identity_count: 10_280,
        total_tdh,
        token_root: h("token root"),
        token_count: 559,
    }
}
