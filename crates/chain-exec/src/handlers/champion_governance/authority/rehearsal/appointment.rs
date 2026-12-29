use super::*;
use chain_tx::{
    ids,
    ops::{budget, BudgetLimit, CapabilityGrant, GRANTEE_KEY},
};

// These unit tests use two fixed draws. Other block histories must
// build a fresh transcript for the exact table they reconstruct.
fn cached(draw: &First, floor: u16, voted: bool) -> &'static ceremony::Transport {
    type Entry = (B32, u64, ceremony::Transport);
    static C: OnceLock<Entry> = OnceLock::new();
    static VOTED: OnceLock<Entry> = OnceLock::new();
    let (table, first, result) = (if voted { &VOTED } else { &C })
        .get_or_init(|| (draw.table, draw.first_attempt_slot, ceremony::Transport::new(draw, floor)));
    assert_eq!((*table, *first, result.outcome.floor), (draw.table, draw.first_attempt_slot, floor));
    result
}

pub(super) fn bits(d: &First) -> Vec<u8> {
    let mut v = vec![0; d.holders.len().div_ceil(8)];
    for i in 0..d.holders.len() {
        v[i / 8] |= 1 << (i % 8);
    }
    v
}

fn aggregate(d: &First, digest: &B32) -> [u8; 96] {
    selected(d, digest, &bits(d))
}

fn selected(d: &First, digest: &B32, bits: &[u8]) -> [u8; 96] {
    use blst::min_pk::AggregateSignature;
    let signatures: Vec<_> = d
        .holders
        .iter()
        .enumerate()
        .filter(|(i, _)| bits[i / 8] & (1 << (i % 8)) != 0)
        .map(|(_, h)| secret(owner(&h.pubkey)).sign(digest, ::keys::bls::SIG_DST, &[]))
        .collect();
    let refs: Vec<_> = signatures.iter().collect();
    AggregateSignature::aggregate(&refs, true).unwrap().to_signature().compress()
}

pub(crate) fn sign_all(lab: &Lab, digest: &B32) -> [u8; 96] {
    aggregate(&lab.setup.as_ref().unwrap().0, digest)
}

pub(crate) fn installed(daemon: bool, cid: Vec<u8>) -> Lab {
    let mut lab = Lab::new();
    lab.enrol(cid, daemon);
    let body = lab.appointment();
    let bytes = lab.wrapper(body);
    let result = lab.submit(&bytes);
    assert_eq!(result.code, 0, "appointment {:04x} detail {:08x}", result.code, result.detail);
    lab.finalize();
    lab
}

enum Authority {
    Current,
    OtherSource,
    NextTerm,
}

impl Lab {
    fn list(&mut self, d: &First, step: u8, digest: B32) -> (B32, B32) {
        let index = usize::from(step - 1);
        let sender = owner(&self.day.0[index].pubkey);
        let mut body = ck::ChampionList {
            champion: ID,
            term: 0,
            attempt: 0,
            step,
            turn: if step == 1 { 0 } else { 64 },
            seat_table: d.table,
            digest,
            mark: 0,
            seats: vec![255; 4],
            out: if step == 1 { vec![0; d.holders.len().div_ceil(8)] } else { vec![] },
            sender_day: schedule().cycle_day(self.slot()).unwrap() as u32,
            sender_index: index as u32,
            endorsers: bits(d),
            signature: vec![],
        };
        let hash = ck::list_digest(&NET, &body);
        body.signature = aggregate(d, &hash).to_vec();
        let tx_id = self.send([sender; 32], Op::ChampionList(Box::new(body)));
        assert_eq!(self.blocks.last().unwrap().list.as_ref().unwrap().outs(), Some(&[][..]));
        self.finalize();
        (tx_id, hash)
    }

    pub(super) fn terms(&self, h: &TxHeader) -> profile::Terms {
        profile::Terms {
            asset: self.p.currency_asset,
            max_fee: h.max_fee,
            max_work: h.max_work,
            max_bytes: 4096,
            expires_at: h.expires_at,
            tip_per_ru: 0,
        }
    }

    fn offer(&self) -> TxHeader {
        self.header(POSTER, wallet(POSTER[0]).key_id())
    }

    pub(super) fn wrapper(&self, body: Value) -> Vec<u8> {
        let mut header = self.offer();
        let fields = body.as_struct().unwrap();
        let s = profile::prefix(fields[7].as_bytes().unwrap()).unwrap();
        header.max_work = s.terms.max_work;
        let mut tx = SignedTx { network_id: NET, header, op_type: 0x1112, op_version: 3, body, signatures: vec![] };
        tx.signatures.push(wallet(POSTER[0]).entry(&tx.tx_id().unwrap()));
        tx.encode().unwrap()
    }

    pub(super) fn appointment(&mut self) -> Value {
        self.approval(self.p.rules.max_tx_work, false)
    }

    fn approval(&mut self, max_work: u64, partial: bool) -> Value {
        let (d, floor) =
            self.timeline(|t| (t.committee_draw(&self.store, &ID, 0, 0).unwrap(), t.attempt(&ID, 0, 0).unwrap().floor));
        let transport = cached(&d, floor, self.ballot.is_some());
        self.at(d.first_attempt_slot + 8);
        let (first_id, first_digest) = self.list(&d, 1, transport.first);
        let round2 = self.timeline(|t| t.attempt(&ID, 0, 0).unwrap().round2.unwrap());
        self.at(round2.max(self.slot()) + 1);
        let (second_id, second_digest) = self.list(&d, 2, transport.second);
        let results = self.timeline(|t| t.attempt(&ID, 0, 0).unwrap().results_start.unwrap());
        self.at(results.max(self.slot()) + 1);
        let outcome = transport.outcome;
        let key_id = ids::key_id(2, &outcome.group_key);
        let installed_ms = self.now;
        let grant = Op::CapabilityGrant(CapabilityGrant {
            grantee_kind: GRANTEE_KEY,
            grantee: key_id,
            grantee_key_type: 2,
            grantee_public_key: outcome.group_key.to_vec(),
            ops: vec![ch::ACT],
            flags: 0,
            scopes: vec![],
            budgets: vec![BudgetLimit { kind: budget::FEE, asset_id: self.p.currency_asset, limit: 200 * ONE }],
            not_before: 0,
            expires_at: self.now + 20 * DAY,
            accept_mode: 1,
        });
        let grant_id = ids::object_id(&self.send(ID, grant), 0, ids::kind::CAPABILITY);
        self.finalize();
        let terms = self.terms(&TxHeader { max_work, ..self.offer() });
        let statement = profile::Statement {
            network: NET,
            rule: d.rule,
            champion: ID,
            release_slot: d.release_slot,
            release_ms: d.release_ms,
            anchor_height: d.anchor_height,
            anchor_root: d.anchor_root,
            policy: d.policy.binding,
            trigger_slot: d.trigger_slot,
            trigger_epoch: d.trigger_epoch,
            draw_epoch: d.draw_epoch,
            draw_day: d.draw_day,
            draw_root: d.draw_root,
            mix: d.mix,
            table: d.table,
            authority: d.authority(),
            seats: d.policy.seats,
            threshold: d.policy.threshold,
            attempt: 0,
            first_id,
            first_digest,
            second_id,
            second_digest,
            group_key: outcome.group_key,
            transcript: outcome.transcript,
            floor: outcome.floor,
            round1s: outcome.round1s,
            key_id,
            grant_id,
            installed_ms,
            old_source: ZERO32,
            old_height: 0,
            old_tx: 0,
            old_ordinal: 0,
            old_term: 0,
            old_revision: 0,
            old_key_id: ZERO32,
            old_grant_id: ZERO32,
            old_transcript: ZERO32,
            old_authority: ZERO32,
            term: 0,
            revision: 1,
            terms,
            valid_from_ms: self.now,
            expires_ms: terms.expires_at,
        };
        let digest = statement.digest(profile::DRAW).unwrap();
        let mut wire = statement.encode();
        let mut signers = bits(&d);
        if partial {
            let (i, h) = d.holders.iter().enumerate().min_by_key(|(_, h)| h.count).unwrap();
            assert!(d.policy.seats - h.count >= d.policy.threshold);
            signers[i / 8] ^= 1 << (i % 8);
        }
        wire.extend(&signers);
        wire.extend(selected(&d, &digest, &signers));
        let body = Struct(vec![
            Value::b32(&ID),
            Uint(0),
            Uint(1),
            Uint(d.draw_day.into()),
            Value::b32(&key_id),
            Value::b32(&outcome.round1s),
            Value::b32(&statement.source().unwrap()),
            Value::Bytes(wire),
        ]);
        self.setup = Some((d, transport));
        body
    }

    pub(crate) fn direct(&self) -> Vec<u8> {
        self.payment(self.p.rules.max_tx_work, Authority::Current)
    }

    fn payment(&self, max_work: u64, authority: Authority) -> Vec<u8> {
        use crate::handlers::champion_governance::budget::Charge;
        use decisions::{Action, Payment, Point, Request};
        let (d, transport) = self.setup.as_ref().unwrap();
        let (key, seats) = decisions::previous(&self.s, &ID, 1).unwrap().unwrap();
        assert!(seats.is_empty());
        let (term, revision, committee_source) = match authority {
            Authority::Current => (key.term, key.revision, key.source),
            Authority::OtherSource => (key.term, key.revision, [0x33; 32]),
            Authority::NextTerm => (key.term + 1, key.revision + 1, key.source),
        };
        let header = TxHeader { key_type: 2, auth_ref: key.grant_id, max_work, ..self.header(ID, key.key_id) };
        let terms = self.terms(&header);
        let version = 1;
        let act = ch::Act {
            wake: self.now / DAY,
            index: 0,
            kind: 1,
            recipient: RECIPIENT,
            amount: ONE,
            leaf: crate::handlers::champion_lifecycle::memory(&self.s, &ID).unwrap(),
            runner: RUNNER,
            auditor: ZERO32,
            expires: terms.expires_at,
            mandate: 0,
        };
        let digest = act.digest(&NET, &terms.asset, &ID, version);
        let request = Request {
            network: NET,
            champion: ID,
            digest,
            version,
            source: ZERO32,
            at: Point { height: self.height, transaction: 0, ordinal: 0 },
            authority_at: key.at,
            committee_source,
            term,
            revision,
            roster_root: key.roster_root,
            wake: act.wake,
            index: act.index,
            leaf: act.leaf,
            runner: RUNNER,
            auditor: ZERO32,
            expires: act.expires,
        };
        let charge = Charge {
            champion: ID,
            budget: ZERO32,
            quote: ZERO32,
            op: ch::ACT,
            term,
            revision,
            subject: digest,
            amount: terms.max_fee,
        };
        let hold = Charge { op: 0x0f20, amount: 0, ..charge };
        let mut a = Action {
            request,
            asset: terms.asset,
            charge,
            hold,
            payments: vec![Payment { recipient: RECIPIENT, amount: ONE, mandate: 0 }],
        };
        a.request.source = profile::action_source(d.rule, &a, None, &terms).unwrap();
        let approve = profile::action_digest(d.rule, &a, None, &terms).unwrap();
        let compact = decisions::actions::flex_preimage(&a).unwrap();
        let row = Struct(vec![
            Value::b32(&ID),
            Uint(version.into()),
            Uint(act.wake.into()),
            Uint(0),
            Uint(1),
            Value::b32(&RECIPIENT),
            Uint(ONE),
            Value::b32(&act.leaf),
            Value::b32(&RUNNER),
            Value::b32(&ZERO32),
            Uint(act.expires.into()),
            Uint(0),
            Uint(0),
            Uint(0),
            Value::Bytes(service().sign(&digest).to_vec()),
            Value::Bytes(vec![0; 64]),
        ]);
        let body = Struct(vec![
            Value::b32(&a.request.source),
            Value::List(vec![row]),
            Value::Bytes(bits(d)),
            Value::Bytes(sign_all(self, &approve).to_vec()),
            Value::Bytes(compact),
            Struct(vec![
                Value::b32(&terms.asset),
                Uint(terms.max_fee),
                Uint(terms.max_work.into()),
                Uint(terms.expires_at.into()),
                Uint(0),
                Uint(terms.max_bytes.into()),
            ]),
        ]);
        let mut tx = SignedTx { network_id: NET, header, op_type: ch::ACT, op_version: 3, body, signatures: vec![] };
        tx.signatures.push(transport.entry(&tx.tx_id().unwrap()));
        tx.encode().unwrap()
    }
}

#[test]
fn signed_payment() {
    let mut lab = installed(false, [&[1, 85, 18, 32][..], &[9; 32]].concat());
    assert!(super::super::super::storage_key(&lab.s, &lab.p, &ID, lab.now).is_err());
    let before = balances(&lab);
    // Both versions have fresh threshold signatures over the altered
    // position. Neither can borrow the installed committee's authority.
    for claim in [Authority::OtherSource, Authority::NextTerm] {
        let wrong = lab.payment(lab.p.rules.max_tx_work, claim);
        assert!(matches!(lab.evaluate(&lab.s, &wrong), TxOutcome::Inadmissible(_)));
        assert_eq!(balances(&lab), before);
        assert_eq!(addresses(&lab), (1000 * ONE, 1000 * ONE));
    }
    let b = lab.direct();
    let result = lab.submit(&b);
    assert_eq!(result.code, 0, "paid act {:04x}, detail {:08x}", result.code, result.detail);
    assert_eq!(balances(&lab), (before.0 - result.fee.unwrap().charge, before.1));
    assert_eq!(addresses(&lab), (999 * ONE, 1001 * ONE));
    // A new envelope and sequence cannot pay twice for the same wake.
    let again = lab.direct();
    assert_ne!(again, b);
    assert!(matches!(lab.evaluate(&lab.s, &again), TxOutcome::Inadmissible(_)));
    assert_eq!(addresses(&lab), (999 * ONE, 1001 * ONE));
}

fn addresses(lab: &Lab) -> (u128, u128) {
    let get = |i| money::balance(&lab.s, HolderKind::Address, &wallet(i).key_id(), &lab.p.currency_asset).unwrap();
    (get(ID[0]), get(RECIPIENT[0]))
}

fn balances(lab: &Lab) -> (u128, u128) {
    let get = |id| money::balance(&lab.s, HolderKind::Principal, id, &lab.p.currency_asset).unwrap();
    (get(&ID), get(&RECIPIENT))
}

#[test]
fn appointment_without_all_storage_endorsers_keeps_only_the_charge() {
    let mut lab = Lab::new();
    lab.enrol([&[1, 85, 18, 32][..], &[9; 32]].concat(), true);
    let body = lab.approval(lab.p.rules.max_tx_work, true);
    let before = balances(&lab);
    let result = lab.submit(&lab.wrapper(body));
    assert_eq!(result.code, chain_tx::codes::NOT_RELEASED);
    assert_eq!(balances(&lab), (before.0 - result.fee.unwrap().charge, before.1));
    assert!(decisions::previous(&lab.s, &ID, 1).unwrap().is_none());
    assert!(super::super::super::storage_key(&lab.s, &lab.p, &ID, lab.now).is_err());
    assert_eq!(typed::get::<Principal, _>(&lab.s, &keys::principal(&ID)).unwrap().kind, Principal::PERSON);
}

#[test]
fn underfunded_payment_refused_before_reservation() {
    let lab = installed(false, [&[1, 85, 18, 32][..], &[9; 32]].concat());
    let before = balances(&lab);
    let TxOutcome::Executed(reference) = lab.evaluate(&lab.s, &lab.direct()) else { panic!() };
    assert_eq!(reference.code, 0);
    let b = lab.payment(reference.ru_used - 1, Authority::Current);
    assert_eq!(
        lab.evaluate(&lab.s, &b),
        TxOutcome::Inadmissible(chain_tx::codes::Reject::header(chain_tx::codes::WORK_EXHAUSTED, 14))
    );
    assert_eq!(balances(&lab), before);
    assert_eq!(addresses(&lab), (1000 * ONE, 1000 * ONE));
}
