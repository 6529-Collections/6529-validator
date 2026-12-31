use super::*;
use chain_exec::{
    handlers::{
        ai_audit::verdict_digest,
        ai_payments::{bond, put_bond, Bond},
    },
    items,
    typed::{ModelEntry, RatingTotal},
};
use chain_state::{queue, Overlay};
use chain_tx::{
    ai_audit::{self, JOIN, UPDATE},
    ids::{category_id, derived_id},
    testing::SessionKey,
};

const MODEL: B32 = [90; 32];
const C: B32 = [91; 32];
const NET: B32 = actions::NET;

impl Run {
    pub(super) fn queue(&mut self, now: u64) -> items::QueueRun {
        self.due(now, false)
    }
    fn due(&mut self, now: u64, market: bool) -> items::QueueRun {
        let run_queue = if market { items::run_market_queue } else { items::run_queue };
        let run = self.system(now, |s, env| run_queue(s, env, 64, 50_000_000).unwrap());
        if !run.ran.is_empty() {
            assert!(run.work > 0)
        }
        run
    }
    pub(super) fn system<R: std::fmt::Debug + Eq>(
        &mut self,
        now: u64,
        step: impl Fn(&mut dyn chain_state::state::StateWrite, &Env<'_>) -> R,
    ) -> R {
        assert!(self.now <= now);
        self.now = now;
        let env = Env {
            params: &self.p,
            block: Block { height: self.height, time_ms: now },
            tdh: &HeldLists::new(),
            entry_ordinal: &EntryOrdinal::new(),
        };
        let recorded = Recorder::new(&self.s);
        let mut out = Overlay::new(&recorded);
        let apply = |s: &mut dyn chain_state::state::StateWrite| step(s, &env);
        let run = apply(&mut out);
        let diff = out.into_diff();
        let mut touched = recorded.keys();
        touched.extend(diff.keys().cloned());
        let (a, r) = self.s.roots();
        let mut compact = State::decode_witness(&self.s.witness(&touched).encode_witness(), &a, &r).unwrap();
        assert_eq!(apply(&mut compact), run);
        self.s.apply(&diff).unwrap();
        assert_eq!(compact.roots(), self.s.roots());
        self.height += 1;
        run
    }
    fn producer(&mut self) {
        let provider = addr(1);
        let cur = self.cur();
        typed::put(
            &mut self.s,
            &keys::provider(&provider),
            &typed::Provider { status: 1, version: 1, ..Default::default() },
        )
        .unwrap();
        put_bond(
            &mut self.s,
            &provider,
            &cur,
            &Bond { bond: 100, bond_required: 100, status: 1, ..Default::default() },
        )
        .unwrap();
        money::credit(&mut self.s, HolderKind::Bond, &provider, &cur, 100).unwrap();
    }

    fn auditor(&mut self, i: u8) {
        let p = person(i);
        typed::put(
            &mut self.s,
            &keys::rating_total(1, &p, 1, &category_id("AI auditor")),
            &RatingTotal { sum: 1, raters: 1 },
        )
        .unwrap();
        let verify = SessionKey::from_seed(&p).public_key();
        self.pay(i, JOIN, S(vec![b(verify), N(5), L(vec![b(MODEL)])]));
        assert_eq!(self.principal_cash(i), BAL - 5);
    }

    fn attest(&mut self) {
        self.producer();
        let audit = chain_tx::ai_models::AuditRef {
            int_files_root: [1; 32],
            int_spec_sha256: [2; 32],
            intref_build: [3; 32],
            commit_scheme: 1,
            prover_config_root: [4; 32],
            max_context: 1024,
            decode_modes: 1,
            proof_kinds: vec![1],
        };
        typed::put(
            &mut self.s,
            &keys::model_entry(&MODEL),
            &ModelEntry { status: 1, audit_ref: vec![audit], ..Default::default() },
        )
        .unwrap();
        for i in 3..=37 {
            self.auditor(i)
        }
        let post = || S(vec![b(MODEL), N(2), b(C), cid()]);
        self.pay(1, ai_audit::REGISTER, post());
        self.attempt(1, ai_audit::REGISTER, post(), 0x304f);
        self.attempt(1, ai_audit::RETIRE, S(vec![N(2)]), 0x304d);
        let id = derived_id(&C, 2, 0x1207);
        let votes = self.ballot(T, 4, id, C);
        self.now = T + DAY;
        self.pay(1, ai_audit::VERDICT, votes.clone());
        self.attempt(1, ai_audit::VERDICT, votes, 0x3045);
        assert!(!self.p.rules.runs(ai_audit::APPEAL, 1));
        let result = self.queue(T + 5 * DAY);
        assert_eq!(result.ran.len(), 2);
        let bonded = bond(&self.s, &addr(1), &self.cur()).unwrap();
        assert!(bonded.commitments.contains(&C));
    }

    // Compute the ordered panel independently from the retained epoch mix.
    // No participant has TDH, so the ordinary zero-weight fallback applies.
    fn ballot(&mut self, start: u64, vote: u8, id: B32, proof: B32) -> Value {
        self.panel_ballot(3, 1, start, vote, id, proof)
    }
    pub(super) fn panel_ballot(&mut self, first: u8, round: u8, start: u64, vote: u8, id: B32, proof: B32) -> Value {
        let (size, quorum) = match round {
            1 => (7, 5),
            4 => (21, 15),
            _ => unreachable!(),
        };
        let epoch = self.p.epochs.epoch_at(start) + 2;
        chain_state::randao::block_end(&mut self.s, epoch, &[42; 32], epoch).unwrap();
        let mut panel = vec![];
        for i in 0..64 * size {
            let h = Abi::tagged("6529.AI.Panel.v1")
                .bytes32(&[42; 32])
                .bytes32(&id)
                .uint(round.into())
                .uint(i as u128)
                .hash();
            let pos = h.into_iter().fold(0usize, |r, x| (r * 256 + usize::from(x)) % 35);
            let p = person(first + pos as u8);
            if !panel.contains(&p) {
                panel.push(p)
            }
            if panel.len() == size {
                break;
            }
        }
        assert_eq!(panel.len(), size);
        let hash = verdict_digest(&self.p.rules.network_id, &id, round, vote, &proof, start);
        let sigs =
            panel[..quorum].iter().map(|p| Value::Bytes(SessionKey::from_seed(p).sign(&hash).to_vec())).collect();
        S(vec![L(vec![S(vec![
            b(id),
            N(round.into()),
            L(vec![N(vote.into()); quorum]),
            N((1 << quorum) - 1),
            L(sigs),
        ])])])
    }
}
fn cid() -> Value {
    let mut bytes = vec![1, 0x55, 0x12, 32];
    bytes.extend([9; 32]);
    Value::Bytes(bytes)
}

#[test]
fn advertisement_keeps_its_nonce_when_the_deposit_profile_is_unavailable() {
    use chain_tx::codes::{self, Reject};

    let mut x = Run::new();
    let body = S(vec![b([16; 32]), b([17; 32]), cid(), N((T + DAY).into())]);
    let tx = x.signed_request(1, person(1), (actions::POST, 1), body);
    let id = tx.tx_id().unwrap();
    let before = (x.s.roots(), x.height, x.person_paid[1]);
    let active = x.p.rules.clone();
    let reject = Reject::new(codes::UNKNOWN_OP);
    for (asset, custody) in [(ids::asset_6529(), true), (ids::asset_fake6529(), false)] {
        x.p.rules.currency_asset = asset;
        x.p.rules.held_money = custody;
        assert!(!actions::active(&x.p.rules));
        assert_eq!(x.submit_signed(1, tx.clone(), Expected::Uncharged(reject), None, reject), id);
        assert_eq!((x.s.roots(), x.height, x.person_paid[1]), before);
    }
    // The same signed bytes remain usable under their original rules.
    x.p.rules = active;
    assert_eq!(x.submit_signed(1, tx, Some(0), None, Reject::header(codes::NONCE, 7)), id);
    assert!(x.person_paid[1] > 0);
    assert_eq!(x.principal_cash(1), BAL - 100_000_000_000_000_000);
}

#[test]
fn advertisement_refunds_the_original_deposit_on_the_expiry_queue() {
    let mut x = Run::new();
    let req = |expires: u64| S(vec![b([2; 32]), b([3; 32]), cid(), N(expires.into())]);
    x.attempt(1, 0x1015, req(T), 0x3016);
    x.attempt(1, 0x1015, req(T + DAY + 1), 0x3016);
    let tx = x.pay(1, 0x1015, req(T + DAY));
    let id = ids::object_id(&tx, 0, 0x1206);
    let k = [&[0x12u8, 6][..], &id].concat();
    let post = x.s.get(&k).unwrap().unwrap();
    assert_eq!(&post[4..36], &person(1));
    assert_eq!(&post[36..68], &[2; 32]);
    let amount = 100_000_000_000_000_000;
    x.attempt(1, 0x1015, req(T + DAY), 0x3036);
    assert!(x.queue(T + DAY - 1).ran.is_empty());
    assert_eq!(x.principal_cash(1), BAL - amount);
    assert_eq!(held_money::held(&x.s, &id, &x.cur()).unwrap(), amount);
    let ended = x.expiry_branch(0x0f54);
    assert_eq!(ended.principal_cash(1), BAL);
    assert!(ended.s.get(&k).unwrap().is_none());
    assert_eq!(held_money::held(&ended.s, &id, &ended.cur()).unwrap(), 0);
    assert_eq!(x.queue(T + 2 * DAY).ran.len(), 1);
    assert_eq!(x.s.roots(), ended.s.roots());
    assert_eq!(held_money::held(&x.s, &id, &x.cur()).unwrap(), 0);
    assert_eq!(x.principal_cash(1), BAL);
    assert!(x.s.get(&k).unwrap().is_none());
    assert!(x.queue(T + 3 * DAY).ran.is_empty());
    assert_eq!(x.principal_cash(1), BAL);
    x.pay(1, 0x1015, req(T + 4 * DAY));
}

#[test]
fn abandoned_auction_releases_and_returns_held_bids() {
    let mut x = Run::new();
    let id = x.listing(1, T + 900_000);
    x.pay(2, 0x1423, S(vec![b(id), N(100), fee()]));
    assert_eq!(x.cash(2), BAL - 200);
    let ended = x.expiry_branch(0x0f88);
    assert_eq!(ended.cash(2), BAL);
    assert_eq!(ended.holding(W, 1).locked, 0);
    assert_eq!(held_money::held(&ended.s, &id, &ended.cur()).unwrap(), 0);
    assert!(!x.due(T + 40 * DAY, true).ran.is_empty());
    assert_eq!(x.cash(2), BAL);
    assert_eq!(x.holding(W, 1).locked, 0);
    assert_eq!(held_money::held(&x.s, &id, &x.cur()).unwrap(), 0);
}

#[test]
fn auditor_exit_observes_the_withdrawal_period() {
    let mut x = Run::new();
    typed::put(&mut x.s, &keys::model_entry(&MODEL), &ModelEntry { status: 1, ..Default::default() }).unwrap();
    x.auditor(3);
    let different = SessionKey::from_seed(&person(4)).public_key();
    x.attempt(3, JOIN, S(vec![b(different), N(5), L(vec![b(MODEL)])]), chain_tx::codes::ALREADY_EXISTS);
    x.pay(3, UPDATE, S(vec![L(vec![]), N(1)]));
    x.attempt(3, UPDATE, S(vec![L(vec![]), N(1)]), 0x305c);
    assert_eq!(queue::head(&x.s, queue::EXPIRY).unwrap().pending, 1);
    assert_eq!(x.principal_cash(3), BAL - 5);
    let ended = x.expiry_branch(0x0f39);
    assert_eq!(ended.principal_cash(3), BAL);
    assert_eq!(x.queue(T + 16 * DAY).ran.len(), 1);
    assert_eq!(x.s.roots(), ended.s.roots());
    assert_eq!(x.principal_cash(3), BAL);
}

#[test]
fn signed_receipt_challenge_answer_independent_panel_and_retirement() {
    let mut x = Run::with_wallets(37);
    x.attest();
    let start = x.now;
    let (id, challenge) = receipt(&mut x.s, &wallet(1), start);
    x.pay(2, ai_audit::CHALLENGE, challenge.clone());
    x.attempt(2, ai_audit::CHALLENGE, challenge, 0x3044);
    let proof = [92; 32];
    let response = S(vec![L(vec![S(vec![b(id), N(1), N(2), b(proof), cid(), Value::Bytes(vec![])])])]);
    x.attempt(2, ai_audit::RESPONSE, response.clone(), chain_tx::codes::NOT_AUTHORIZED_FOR_OBJECT);
    x.pay(1, ai_audit::RESPONSE, response.clone());
    x.attempt(1, ai_audit::RESPONSE, response, 0x3041);
    let ballot = x.ballot(start, 1, id, proof);
    x.now += DAY / 4;
    x.pay(2, ai_audit::VERDICT, ballot);
    assert!(!x.queue(start + 5 * DAY).ran.is_empty());
    let before = bond(&x.s, &addr(1), &x.cur()).unwrap();
    assert_eq!((before.bond, before.open_audits), (100, 0));
    x.pay(1, ai_audit::RETIRE, S(vec![N(2)]));
    let after = bond(&x.s, &addr(1), &x.cur()).unwrap();
    assert!(after.commitments.is_empty());
    assert_eq!(after.last_retired, x.now);
    x.attempt(1, ai_audit::RETIRE, S(vec![N(2)]), 0x304d);
}

fn receipt(s: &mut State, w: &Wallet, at: u64) -> (B32, Value) {
    indexed_receipt(s, w, at, 0, 8)
}

#[path = "../common/action_receipt.rs"]
pub(super) mod example;
fn indexed_receipt(s: &mut State, w: &Wallet, at: u64, index: u32, result: u8) -> (B32, Value) {
    let k = SessionKey::from_seed(b"synthetic receipt");
    typed::put(
        s,
        &keys::serving_key(&w.key_id(), 0),
        &typed::ServingKey { public_key: k.public_key(), active_from: 1, retired_at: 0 },
    )
    .unwrap();
    example::signed_receipt(w, at, index, result)
}

#[test]
fn two_signed_hour_statements_have_one_order_independent_result() {
    use chain_tx::schema::Ty;
    let mut x = Run::new();
    x.producer();
    let k = SessionKey::from_seed(b"offline hour");
    typed::put(
        &mut x.s,
        &keys::serving_key(&addr(1), 0),
        &typed::ServingKey { public_key: k.public_key(), active_from: 1, retired_at: 0 },
    )
    .unwrap();
    let reg = ai_audit::signed_types();
    let leaf = |root: u8, hour: u64| {
        let f = S(vec![b(addr(1)), N(0), N(hour.into()), N(3), b([root; 32]), N(5)]);
        let raw = reg.encode_vec(&Ty::Struct("AiHourLeaf"), &f).unwrap();
        let hash = ai_audit::digest(&NET, &reg.hash_struct("AiHourLeaf", &f).unwrap());
        (Value::Bytes(raw), Value::Bytes(k.sign(&hash).to_vec()), hash)
    };
    let hour = T / 3_600_000 - 1;
    let proof = |left, right, at| {
        let (a, x, _) = leaf(left, hour);
        let (b, y, _) = leaf(right, at);
        S(vec![N(2), a, x, b, y])
    };
    x.attempt(2, 0x1034, proof(12, 12, hour), 0x304b);
    x.attempt(2, 0x1034, proof(12, 13, hour - 1), 0x304b);
    assert_eq!(bond(&x.s, &addr(1), &x.cur()).unwrap().bond, 100);
    x.pay(2, 0x1034, proof(12, 13, hour));
    let a = leaf(12, hour).2;
    let c = leaf(13, hour).2;
    let id = Abi::tagged("6529.AI.FaultId.v1").uint(2).bytes32(&a.min(c)).bytes32(&a.max(c)).hash();
    let key = [&[0x12, 0x0a][..], &id].concat();
    let bytes = x.s.get(&key).unwrap().unwrap();
    assert_eq!(&bytes[4..36], &addr(1));
    let after = bond(&x.s, &addr(1), &x.cur()).unwrap();
    assert_eq!((after.bond, after.status, after.suspended_until), (50, 3, T + 30 * DAY));
    assert_eq!(x.principal_cash(2), BAL + 25);
    x.attempt(3, 0x1034, proof(13, 12, hour), 0x304c);
    assert_eq!(x.queue(T + 401 * DAY).ran.len(), 1);
    assert_eq!(x.s.get(&key).unwrap().unwrap(), [0x12, 0x0a, 0, 1]);
    x.attempt(3, 0x1034, proof(12, 13, hour), 0x304c);
    assert_eq!(bond(&x.s, &addr(1), &x.cur()).unwrap().bond, 50);
    assert_eq!(x.principal_cash(3), BAL);
}

#[test]
fn two_receipts_for_one_request_need_the_same_serving_position() {
    let mut x = Run::new();
    x.producer();
    let mut message = |index, result| {
        let (_, value) = indexed_receipt(&mut x.s, &wallet(1), T, index, result);
        let fields = value.as_struct().unwrap();
        (fields[1].clone(), fields[2].clone())
    };
    let a = message(29, 8);
    let next = message(30, 34);
    let other = message(29, 34);
    let pair =
        |a: &(Value, Value), b: &(Value, Value)| S(vec![N(1), a.0.clone(), a.1.clone(), b.0.clone(), b.1.clone()]);
    x.attempt(2, 0x1034, pair(&a, &next), 0x304b);
    x.attempt(2, 0x1034, pair(&a, &a), 0x304b);
    assert_eq!(bond(&x.s, &addr(1), &x.cur()).unwrap().bond, 100);
    x.pay(2, 0x1034, pair(&a, &other));
    x.attempt(3, 0x1034, pair(&other, &a), 0x304c);
    assert_eq!(x.principal_cash(2), BAL + 25);
    assert_eq!(x.principal_cash(3), BAL);
    assert_eq!(bond(&x.s, &addr(1), &x.cur()).unwrap().bond, 50);
}
