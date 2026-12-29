//! Distinct approvals bind each change and its cancellation. Neither the
//! courier nor a copied approval can redirect the resulting change.
use super::*;

struct Council {
    w: B32,
    set: B32,
    until: u64,
}

impl Council {
    fn authorize(
        &self,
        op: (u16, u16),
        power: u8,
        seq: u64,
        field: u32,
        body: impl Fn(Value) -> Value,
    ) -> (Value, Value, B32) {
        let ballot = |votes| S(vec![N(2), N(0), z(), N(seq.into()), N(self.until.into()), L(votes)]);
        let act = wire::act_hash(&self.w, op.0, op.1, power, &body(ballot(vec![])), field).unwrap();
        let digest = wire::set_digest(&actions::NET, &self.set, &self.w, &act, self.until);
        let sign = |n: u8| {
            let sig = wallet(2 + n).sign(&digest);
            S(vec![
                N(n.into()),
                Value::Bytes(sig[..32].to_vec()),
                Value::Bytes(sig[32..64].to_vec()),
                N(sig[64].into()),
            ])
        };
        let first = sign(0);
        (ballot(vec![first.clone()]), ballot(vec![first, sign(1)]), act)
    }
}

impl Story<'_> {
    fn offices(&mut self, set: B32) {
        use chain_tx::content_ops::{act, object_kind, HOLDER_PATH};
        let S(mut fields) = declaration(5, PartyIn { kind: 2, reference: set, ..Default::default() }) else {
            unreachable!()
        };
        fields[7] = N(mutability::PROPOSE.into());
        let L(powers) = &mut fields[11] else { unreachable!() };
        for p in [power::EDIT, power::CONSERVE, power::BIND_RELEASE] {
            powers.push(S(vec![N(p.into()), N(5), N(0), N(1)]));
        }
        let tx = self.checked(1, (code::WORK_CREATE, 2), S(fields), 0);
        let w = object_id(&tx, 0, chain_tx::ids::kind::WORK);
        self.numbered(w);
        self.publish(w);
        let council = Council { w, set, until: self.time() + DAY };
        let conserve = (0x1437, 2);
        let care = |role, a| {
            S(vec![
                b(w),
                N(1),
                N(0),
                N(0),
                b([81; 32]),
                b([82; 32]),
                Value::Bytes(vec![]),
                N(role),
                N(0),
                N(0),
                N(0),
                N(0),
                a,
            ])
        };
        let (_, signed, hash) = council.authorize(conserve, power::CONSERVE, 1, 13, |a| care(1, a));
        self.checked(6, conserve, care(1, wire::empty()), 0x3803);
        self.checked(6, conserve, care(1, signed.clone()), 0);
        self.checked(7, conserve, care(1, signed), 0x3804);
        assert!(self.chain.state.get(&auth::spent_key(&w, &hash)).unwrap().is_some());
        self.checked(6, conserve, care(2, wire::empty()), codes::NOT_AUTHORIZED_FOR_OBJECT);
        self.checked(1, conserve, care(2, wire::empty()), 0);
        let change = (0x140b, 2);
        let offer = |a| S(vec![b(w), N(act::OFFER.into()), b([74; 32]), b([75; 32]), Value::Bytes(vec![]), z(), a]);
        let (_, approved, _) = council.authorize(change, power::EDIT, 2, 7, offer);
        self.checked(1, change, offer(wire::empty()), 0x3803);
        self.checked(6, change, offer(approved), 0);
        let v: typed::ContentVersion = typed::get(&self.chain.state, &keys::content_version(&w, 2)).unwrap();
        assert_eq!((v.offered_by, v.manifest_hash), (person(6), [74; 32]));
        let (_, early, hash) = council.authorize(change, power::EDIT, 3, 7, offer);
        self.checked(6, change, offer(early), codes::OFFER_EARLY);
        assert!(self.chain.state.get(&auth::spent_key(&w, &hash)).unwrap().is_none());

        let end = (0x1406, 2);
        let give_up = |a| S(vec![N(object_kind::WORK.into()), b(w), N(power::EDIT.into()), N(HOLDER_PATH.into()), a]);
        let (_, approved, hash) = council.authorize(end, power::EDIT, 4, 5, give_up);
        self.checked(6, end, give_up(wire::empty()), 0x3803);
        let due = self.time() + 7 * DAY;
        self.checked(6, end, give_up(approved.clone()), 0);
        let row: Covenant = typed::get(&self.chain.state, &keys::covenant(&w)).unwrap();
        let power = row.powers.iter().find(|e| e.power == power::EDIT).unwrap();
        assert_eq!((power.ends_ms, power.act_by, power.act_wallet), (due, set, ZERO32));
        assert!(self.chain.state.get(&auth::spent_key(&w, &hash)).unwrap().is_some());
        self.checked(7, end, give_up(approved), 0x3804);
    }

    // A signed submission alone is not a decided outcome. No daily credit
    // file or award is supplied to this chain.
    pub(super) fn await_decision(&mut self) {
        use chain_tx::{ids::kind, wave_ops as wo};
        let prior = |s: &mut Self, op: Op| s.checked(1, (op.code(), op.version()), op.to_value(), 0);
        let create = Op::WaveCreate(wo::WaveCreate { wave_type: 1, ..Default::default() });
        let wave_id = object_id(&prior(self, create), 0, kind::WAVE);
        let first_result = self.time() + DAY;
        let config = wo::DecisionConfig {
            kind: 1,
            credit_source: 1,
            credit_scope: 1,
            credit_mode: 1,
            min_vote: -1000,
            max_vote: 1000,
            first_result,
            gaps: vec![DAY],
            rolling: true,
            time_lock: 3_600_000,
            winners_per_result: 1,
            max_entries_per_author: 3,
            outcome_template_hash: [81; 32],
            ballots: 1,
            ..Default::default()
        };
        let draft = Op::DecisionCreate(Box::new(wo::DecisionCreate {
            wave_id,
            expected_version: 1,
            decision: Box::new(config),
            ..Default::default()
        }));
        let decision_id = object_id(&prior(self, draft), 0, kind::DECISION);
        let open = Op::DecisionOpen(wo::DecisionOpen { decision_id, expected_config_version: 1, ..Default::default() });
        prior(self, open);
        let w =
            self.drafted(3, PartyIn { kind: 3, reference: decision_id, a: 1, min_score: 333, ..Default::default() });
        self.numbered(w);
        self.publish(w);
        let until = first_result + DAY;
        let mint =
            |time: u64, id| issue(w, 7, 1, S(vec![N(3), N(time.into()), b(id), N(8), N(until.into()), L(vec![])]));
        let act = wire::act_hash(&w, code::NFT_MINT, 2, power::MINT, &mint(0, ZERO32), 7).unwrap();
        let proposal = |expected_config_version| {
            let mut f = wo::SubmissionCreate {
                decision_id,
                expected_config_version,
                manifest_hash: [2; 32],
                content_cid: [&[1, 0x55, 0x12, 0x20][..], &[2; 32]].concat(),
            }
            .to_fields();
            f.push(b(act));
            S(f)
        };
        let op = (code::SUBMISSION_CREATE, 2);
        let bad = self.checked(2, op, proposal(2), codes::STALE_VERSION);
        assert!(self.chain.state.get(&keys::entry(&object_id(&bad, 0, kind::ENTRY))).unwrap().is_none());
        let id = object_id(&self.checked(2, op, proposal(1), 0), 0, kind::ENTRY);
        let entry: typed::Entry = typed::get(&self.chain.state, &keys::entry(&id)).unwrap();
        assert_eq!((entry.decision_id, entry.act_hash), (decision_id, Some(act)));
        self.checked(6, (code::NFT_MINT, 2), mint(first_result, id), 0x3805);
        assert!(self.chain.state.get(&auth::spent_key(&w, &act)).unwrap().is_none());
        assert!(self.chain.state.get(&keys::unit(&w, 1, 1)).unwrap().is_none());
    }

    fn collective_changes(&mut self, set: B32) {
        let S(mut fields) = declaration(5, PartyIn { kind: 2, reference: set, ..Default::default() }) else {
            unreachable!()
        };
        let L(powers) = &mut fields[11] else { unreachable!() };
        powers.push(S(vec![N(12), N(5), N(0), N(1)]));
        fields[18] = N(0x13ff);
        let tx = self.checked(1, (code::WORK_CREATE, 2), S(fields), 0);
        let w = object_id(&tx, 0, chain_tx::ids::kind::WORK);
        self.checked(1, (code::CLASS_ADD, 3), S(Self::serial(w)), 0);
        let mut bound = Self::extended(w);
        bound[10] = N(binding::IDENTITY.into());
        bound[24] = N(4);
        bound[41] = N(DAY.into());
        self.checked(1, (code::CLASS_ADD, 3), S(bound), 0);
        self.publish(w);
        let council = Council { w, set, until: self.time() + DAY };
        let close = |a| S(vec![b(w), N(1), a]);
        let stop = (0x1412, 2);
        let cancel = (0x1415, 3);
        let resume = |a| S(vec![N(1), b(w), N(2), N(1), N(255), a, z()]);
        let (_, yes, act) = council.authorize(stop, power::MINT, 41, 3, close);
        let (_, undo, revocation) = council.authorize(cancel, power::MINT, 42, 6, resume);
        let spent = |c: &Chain, k| c.state.get(&auth::spent_key(&w, &k)).unwrap().is_some();
        self.checked(7, cancel, resume(undo.clone()), codes::ACT_NOT_PENDING);
        assert!(!spent(&self.chain, revocation));
        self.checked(7, stop, close(wire::empty()), 0x3803);
        let until = self.time() + 7 * DAY;
        self.checked(7, stop, close(yes.clone()), 0);
        let row = |c: &Chain| typed::get::<NftClass, _>(&c.state, &keys::nft_class(&w, 1)).unwrap();
        let first = row(&self.chain);
        assert_eq!((first.close_by, first.close_wallet, first.closes_ms), (set, ZERO32, until));
        assert!(spent(&self.chain, act));
        self.checked(6, cancel, resume(undo), 0);
        assert_eq!(row(&self.chain).closes_ms, 0);
        assert!(spent(&self.chain, revocation));
        assert_eq!(self.work_at(w).unbounded_classes, 1);
        self.checked(7, stop, close(yes), 0x3804);

        let release = (0x1446, 2);
        let allow = |a| S(vec![b(w), N(2), N(255), N(1), N(0), a]);
        let (_, yes, act) = council.authorize(release, 12, 43, 6, allow);
        let terms = |c: &Chain| c.state.get(&keys::class_terms(&w, 2)).unwrap().unwrap();
        let before = terms(&self.chain);
        let tx = self.checked(1, release, allow(yes.clone()), 0);
        assert!(spent(&self.chain, act));
        let pending = terms(&self.chain);
        assert_eq!(&pending[79..111], &set);
        assert_eq!(&pending[111..143], &ZERO32);
        assert_eq!(&pending[164..], &tx);
        self.checked(5, release, allow(yes), 0x3804);
        let back = |id, a| S(vec![N(1), b(w), N(7), N(2), N(255), a, b(id)]);
        let (_, undo, revocation) = council.authorize(cancel, 12, 44, 6, |a| back(tx, a));
        self.checked(5, cancel, back([42; 32], undo.clone()), codes::SET_APPROVAL);
        assert!(!spent(&self.chain, revocation));
        assert_eq!(terms(&self.chain), pending);
        self.checked(5, cancel, back(tx, undo.clone()), 0);
        assert!(spent(&self.chain, revocation));
        assert_eq!(terms(&self.chain), before);
        self.checked(1, cancel, back(tx, undo), 0x3804);
    }

    pub(super) fn shared_minter(&mut self) {
        let tx = self.checked(
            1,
            (0x1464, 1),
            S(vec![N(2), L(vec![b(person(2)), b(person(3)), b(person(4))]), Value::Bytes(vec![])]),
            0,
        );
        let set = object_id(&tx, 0, 0x1767);
        let w = self.drafted(5, PartyIn { kind: 2, reference: set, ..Default::default() });
        let Op::ClassAdd(mut data) = class(w, false) else { unreachable!() };
        data.numbering = numbering::AT_MINT;
        data.resale.base = resale_base::PRICE;
        data.resale.rate_bps = 1000;
        self.checked(1, (code::CLASS_ADD, 1), S(data.to_fields()), 0);
        self.publish(w);
        self.checked(1, (code::NFT_MINT, 1), mint(w, 1, addr(5), 1).to_value(), 0x3803);
        let council = Council { w, set, until: self.time() + DAY };
        let op = (code::NFT_MINT, 2);
        let (one, two, act) = council.authorize(op, power::MINT, 65, 7, |a| issue(w, 5, 1, a));
        let key = auth::spent_key(&w, &act);
        let before = self.work_at(w).provenance_root;
        self.checked(1, op, issue(w, 5, 1, one), codes::SET_APPROVAL);
        self.checked(1, op, issue(w, 4, 1, two.clone()), codes::SET_APPROVAL);
        assert!(self.chain.state.get(&key).unwrap().is_none());
        assert_eq!(self.work_at(w).provenance_root, before);
        let now = self.time();
        let tx = self.checked(1, op, issue(w, 5, 1, two.clone()), 0);
        let event = nft::event_root(&before, 83, now, &tx, &set, &act, 1 + 256 * 5, 2);
        assert_eq!(self.work_at(w).provenance_root, event);
        assert_eq!(self.unit(w, 1, 1).holder, addr(5));
        let used = self.chain.state.get(&key).unwrap().unwrap();
        self.checked(5, op, issue(w, 5, 1, two), 0x3804);
        assert_eq!(self.chain.state.get(&key).unwrap().unwrap(), used);
        assert_eq!(self.work_at(w).provenance_root, event);
        assert!(self.chain.state.get(&keys::unit(&w, 1, 2)).unwrap().is_none());
        self.auction_pledged_title(w);
        self.collective_changes(set);
        self.offices(set);
    }
}
