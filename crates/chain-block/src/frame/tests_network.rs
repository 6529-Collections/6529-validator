//! A NETWORK proposal relayed through signed blocks on the synthetic clock.
use crate::testing::*;
use chain_exec::{
    handlers::{network::approvals, proposal_actions},
    money,
    typed::{self, Decision, MainStage, NetworkVotes, Proposal, StoredProposal},
};
use chain_state::keys::{self, HolderKind};
use chain_tx::{
    envelope::SignedTx,
    hash::{B32, ZERO32},
    header::TxHeader,
    ids,
    network::{self, ApprovalEntry, NetworkCreate, ProposalApprove2},
    ops::Op,
    rules::Rules,
    testing::Wallet,
};

const TARGET: B32 = [0x31; 32];
const ONE: u128 = 1_000_000_000_000_000_000;

fn fixture(select_rules: fn(B32) -> Rules) -> Chain {
    // Day four's fix includes active keys from both prior epochs.
    let mut c = Chain::new(v5_sched());
    let wallets = (0..6).map(|i| validator(i).address()).collect::<Vec<_>>();
    for day in 0..4 {
        let system = vec![tdh_day_with(&mut c, N0 + day, tdh_lists_of(&wallets, 90000)).system_item()];
        let slot = u64::from(day) * 4 + 1;
        let votes = if day == 3 { vec![c.vote_all(12, c.root)] } else { vec![] };
        c.apply(&c.build(slot, Body { system, votes, ..Body::default() }));
        if day == 2 {
            let votes = vec![c.vote_all(10, c.root)];
            c.apply(&c.build(11, Body { votes, ..Body::default() }));
        }
    }
    for slot in [15, 16] {
        c.apply(&c.build(slot, Body::default()));
    }
    let votes = vec![c.vote(16, 0, c.root)];
    let day = tdh_day_with(&mut c, V5_DAY, tdh_lists_of(&wallets, 100000));
    let system = vec![attest_all(&c, &day, V5_DAY).system_item(), day.system_item()];
    c.apply(&c.build(17, Body { votes, system, ..Body::default() }));
    c.apply(&c.build(18, Body::default()));
    c.sched = c.sched.map_rule_sets(|r| if r.version == 5 { logs_clock(select_rules(NID)) } else { r.clone() });
    for i in 0..6 {
        money::credit(&mut c.state, HolderKind::Address, &validator(i).key_id(), &ids::asset_fake6529(), 100 * ONE)
            .unwrap();
    }
    typed::put(&mut c.state, &keys::decision(&TARGET), &Decision { status: 2, ..Decision::default() }).unwrap();
    c
}

fn signed(w: &Wallet, op: Op, slot: u64, nonce: u64) -> (Vec<u8>, B32) {
    let at = T0 + slot * SLOT_MS;
    let header = TxHeader {
        rule_version: 19,
        principal: ZERO32,
        key_type: 1,
        key_id: w.key_id(),
        nonce,
        not_before: at,
        expires_at: at + 60000,
        fee_mode: 3,
        max_fee: 10 * ONE,
        max_work: 3000000,
        tip_per_ru: 1_000_000_000,
        ..TxHeader::default()
    };
    let mut tx = SignedTx {
        network_id: NID,
        header,
        op_type: op.code(),
        op_version: op.version(),
        body: op.to_value(),
        signatures: vec![],
    };
    let id = tx.tx_id().unwrap();
    tx.signatures.push(w.entry(&id));
    (tx.encode().unwrap(), id)
}

#[test]
fn signed_network_replay() {
    replay(Rules::rule19_preview);
}

#[test]
fn signed_network_replay_on_combined_devnet() {
    replay(Rules::rule19_devnet);
}

fn replay(select_rules: fn(B32) -> Rules) {
    let chain = || fixture(select_rules);
    let mut writer = chain();
    let mut peer = chain();
    let roster = writer.list(V5_DAY).to_vec();
    let index = roster.iter().position(|e| e.active).unwrap();
    let w = holder_of(&roster[index]);
    let create = NetworkCreate {
        account: network::account(),
        action: network::NetworkAction::main_stage(TARGET),
        expires_at: T0 + 55 * SLOT_MS,
        creator_indices: vec![index as u32],
    };
    let (bytes, tx) = signed(&w, Op::NetworkCreate(create), 19, 0);
    let b = writer.build(19, Body { txs: vec![bytes], ..Body::default() });
    let mut old = chain();
    old.sched = old.sched.map_rule_sets(|r| {
        if r.version != 19 {
            return r.clone();
        }
        let mut before = Rules { version: 18, ..r.clone() };
        before.define(chain_tx::versions::definition(18).unwrap());
        before
    });
    assert!(matches!(old.judge(&b), super::Verdict::Invalid(_) | super::Verdict::BadCopy(_)));
    let applied = writer.apply(&b);
    assert_eq!(applied.results[0].code, 0, "{:?}", applied.results);
    peer.apply(&b);
    let id = ids::proposal_id(&tx);
    let proposal = |chain: &Chain| match proposal_actions::read(&chain.state, &id).unwrap().unwrap() {
        StoredProposal::V2(p) => p,
        _ => panic!("wrong proposal schema"),
    };
    let p = proposal(&writer);
    assert_eq!(p.snapshot_day, V5_DAY);
    let digest = approvals::direct_digest(&NID, &id, &p);
    let entries = |digest: B32| {
        (0..6)
            .map(|i| {
                let signer = validator(i);
                let account = signer.key_id();
                let indices =
                    roster.iter().enumerate().filter(|(_, e)| e.account == account).map(|(i, _)| i as u32).collect();
                ApprovalEntry { form: 1, account, indices, proof: signer.sign(&digest).to_vec(), co_proofs: vec![] }
            })
            .filter(|e| !e.indices.is_empty())
            .collect()
    };
    let vote = |digest| Op::ProposalApprove2(ProposalApprove2 { proposal_id: id, entries: entries(digest) });
    let approve = vote(digest);
    let other = vote(approvals::direct_digest(&NID, &[9; 32], &p));
    let mut blocks = vec![b];
    // A relayer resubmits proofs for a different proposal, then submits
    // the intended votes twice after the day and its roster change.
    for (slot, nonce, op) in
        [(20, 1, other), (24, 2, approve.clone()), (25, 3, approve), (26, 4, Op::ProposalExecute2(id))]
    {
        let (bytes, _) = signed(&w, op, slot, nonce);
        let b = writer.build(slot, Body { txs: vec![bytes], ..Body::default() });
        let a = writer.apply(&b);
        assert_eq!(a.results[0].code, 0, "{:?}", a.results);
        peer.apply(&b);
        assert_eq!(peer.state.roots(), writer.state.roots());
        let q = proposal(&writer);
        assert_eq!(q.snapshot_root, p.snapshot_root);
        if slot == 20 {
            assert_eq!(q, p);
            blocks.push(b);
            continue;
        }
        assert_ne!(
            typed::get::<typed::Roster, _>(&writer.state, &keys::roster(V5_DAY + 1)).unwrap().top,
            p.snapshot_root
        );
        assert_eq!(q.sums[0].sum, u128::from(p.snapshot_active));
        assert_eq!(q.approvals, roster.iter().filter(|e| e.active).count() as u32);
        let votes: NetworkVotes = typed::get(&writer.state, &keys::network_votes(&id)).unwrap();
        assert_eq!(q.approvals, votes.bits.iter().map(|b| b.count_ones()).sum::<u32>());
        blocks.push(b);
    }
    assert_eq!(proposal(&writer).status, Proposal::EXECUTED);
    assert_eq!(typed::get::<MainStage, _>(&writer.state, &keys::main_stage()).unwrap().decision_id, TARGET);
    let mut recovered = chain();
    for b in &blocks {
        recovered.apply(b);
    }
    assert_eq!(writer.root, recovered.root);
    assert_eq!(writer.state.roots(), recovered.state.roots());
}
