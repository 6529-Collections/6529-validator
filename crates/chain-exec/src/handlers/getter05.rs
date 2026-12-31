// Include inside handlers/decisions.rs::tests::mixed_controls only.
// Unsigned parser and state-bound handler witness, never a paid quote.
#[cfg(test)]
mod getter05 {
    use super::*;
    use crate::meter::Metered;
    use crate::typed::{AddressBinding, Rating, VoterBudget};
    use chain_state::state::StateView;
    use chain_state::{StateCommitment, StateProof};
    use chain_tx::envelope::{check_header, check_window, SignedTx};
    use chain_tx::hash::{address_word, ZERO32};
    use serde_json::{json, Value as J};

    fn hex(bytes: &[u8]) -> String {
        let mut text = String::with_capacity(2 + 2 * bytes.len());
        text.push_str("0x");
        for b in bytes {
            use std::fmt::Write;
            write!(text, "{b:02x}").unwrap();
        }
        text
    }

    struct Selected<'a> {
        state: &'a State,
        params: &'a Params,
        lists: &'a HeldLists,
        binding: StateProof,
        header: chain_tx::block::SignedBlockHeader,
        root: B32,
        ordinal: u32,
    }

    impl Selected<'_> {
        fn check(&self, tx: &SignedTx, signer: &Signer) -> Result<(), &'static str> {
            let fields = &self.binding.fields;
            let rules = &self.params.rules;
            let h = &tx.header;
            if self.state.roots() != (fields.app_state_root, fields.registration_root)
                || fields.height.checked_add(1) != Some(BLOCK.height)
                || fields.native_time.checked_add(u64::from(rules.slot_ms)) != Some(BLOCK.time_ms)
                || fields.network_id != rules.network_id
                || tx.network_id != rules.network_id
                || fields.rule_version != rules.version
                || h.rule_version != rules.version
                || rules.version != 19
                || !rules.joint_19()
            {
                return Err("view");
            }
            if self.header.network_id != fields.network_id
                || self.header.height != fields.height
                || self.header.rule_version != fields.rule_version
                || self.header.state_commitment != fields.hash()
                || self.header.fields_hash() != self.binding.header_fields_hash
                || self.header.block_root() != self.root
                || self.header.signature != [0; 96]
                || self.binding.header_version != chain_tx::block::HEADER_VERSION
            {
                return Err("proof");
            }
            self.binding.verify(&self.root).map_err(|_| "proof")?;
            let Signer::Wallet { address } = signer else { return Err("signer") };
            if self.binding.proof.state_key != keys::address_binding(address)
                || *address == [0; 20]
                || h.key_id != address_word(address)
                || h.key_type != 1
                || h.auth_ref != ZERO32
                || h.principal == ZERO32
                || h.fee_mode != 3
                || h.sponsor_ref != ZERO32
            {
                return Err("signer");
            }
            if !tx.signatures.is_empty() || (tx.op_type, tx.op_version) != (0x0702, 1) || !rules.accepts_op(0x0702, 1) {
                return Err("outside private fixture");
            }
            check_header(tx, rules).map_err(|_| "header")?;
            check_window(h, BLOCK.time_ms).map_err(|_| "window")?;
            crate::nonce::check_in(self.state, &h.principal, &h.key_id, h.nonce_lane, h.nonce).map_err(|_| "nonce")?;
            let owner = typed::get::<Principal, _>(self.state, &keys::principal(&h.principal)).map_err(|_| "owner")?;
            let link =
                typed::get::<AddressBinding, _>(self.state, &keys::address_binding(address)).map_err(|_| "link")?;
            if owner.kind != Principal::PERSON
                || owner.status != Principal::ACTIVE
                || owner.is_champion()
                || link.principal_id != h.principal
            {
                return Err("person");
            }
            Ok(())
        }

        fn get(&self, tx: &SignedTx, signer: &Signer) -> Result<J, &'static str> {
            self.check(tx, signer)?;
            let rules = &self.params.rules;
            let h = &tx.header;
            let op = Op::from_value(tx.op_type, &tx.body).ok_or("body")?;
            let Op::MixedRequest(request) = &op else { return Err("wrong op") };
            if op.to_value() != tx.body {
                return Err("canonical");
            }
            let unsigned = tx.unsigned_bytes().map_err(|_| "unsigned")?;
            let tx_id = tx.tx_id().map_err(|_| "tx id")?;
            let signed_size = unsigned.len().checked_add(79).ok_or("overflow")?;
            if signed_size > rules.max_tx_bytes
                || signed_size > rules.block_max_bytes as usize
                || h.max_work == 0
                || h.max_work > rules.max_tx_work
            {
                return Err("limits");
            }
            let mut body = vec![];
            registry().encode(&Ty::Struct("MixedRequestBody"), &tx.body, &mut body).map_err(|_| "schema")?;
            if !unsigned.ends_with(&body) || unsigned.len() != 181 + body.len() {
                return Err("frame");
            }
            let ord = crate::EntryOrdinal::new();
            ord.reset(self.ordinal);
            let meter = Meter::unlimited();
            let c =
                Cx { tdh: self.lists, entry_ordinal: &ord, meter: &meter, tx_id: &tx_id, ..cx(h, signer, self.params) };
            let mut trial = Overlay::new(self.state);
            let outcome = mixed(&mut trial, &c, request);
            let (kind, code, detail) = match &outcome {
                Ok(items) => {
                    if !items.iter().copied().eq(request.entries.iter().enumerate().map(|(k, o)| (k, o.code()))) {
                        return Err("applied order");
                    }
                    ("handler-success", 0, 0)
                }
                Err(Verdict::Denied(e)) => ("preflight-denied", e.code, e.detail),
                Err(Verdict::Attempt(Fail::Rule(e))) => ("handler-failure", e.code, e.detail),
                Err(Verdict::Attempt(Fail::Stop(_))) => return Err("incomplete execution"),
            };
            if outcome.is_err() && (!trial.diff().is_empty() || ord.mark() != self.ordinal) {
                return Err("rollback");
            }
            // The batch trial counts extra handler work only. Independently run
            // the existing scalar handlers against the same state, metering each
            // write against the pre-trial state. No paid envelope was executed.
            let mut direct = Overlay::new(self.state);
            let cursor = crate::EntryOrdinal::new();
            cursor.reset(self.ordinal);
            let work = Meter::new(u64::MAX, 0, u64::from(rules.state_ru_per_byte));
            let dc = Cx { entry_ordinal: &cursor, meter: &work, ..c };
            let mut rows = Vec::new();
            let mut direct_error = None;
            if !matches!(&outcome, Err(Verdict::Denied(_))) {
                for (index, child) in request.entries.iter().enumerate() {
                    let before = observe(&direct, &h.principal, child)?;
                    let start = work.op_work();
                    let mark = cursor.mark();
                    let result = crate::handlers::run(&mut Metered::new(&mut direct, self.state, &work), &dc, child);
                    let after = observe(&direct, &h.principal, child)?;
                    rows.push(json!({"index":index,"opType":child.code(),
                        "before":before,"tentativeAfter":after,"handlerPassed":result.is_ok(),
                        "extra":(work.op_work()-start).to_string(),
                        "ordinalStart":mark,"tentativeOrdinal":cursor.mark()}));
                    match result {
                        Ok(()) => (),
                        Err(Fail::Stop(_)) => return Err("scalar stop"),
                        Err(Fail::Rule(e)) => {
                            direct_error = Some(chain_tx::mixed::at_item(e, index).ok_or("detail")?);
                            break;
                        }
                    }
                }
                match (&outcome, direct_error) {
                    (Ok(_), None) if trial.diff() == direct.diff() && ord.mark() == cursor.mark() => (),
                    (Err(Verdict::Attempt(Fail::Rule(e))), Some(actual)) if actual == *e => (),
                    _ => return Err("direct mismatch"),
                }
            }
            if work.op_work() != meter.op_work() {
                return Err("handler work mismatch");
            }
            let mut projected = self.state.fork();
            projected.apply(trial.diff()).map_err(|_| "state diff")?;
            let (app, registration) = self.state.roots();
            let (next_app, next_registration) = projected.roots();
            let (base, admission, bound) = request.bounds(rules).ok_or("bounds")?;
            let item = detail & 0xffff;
            let index = item.checked_sub(1);
            let Signer::Wallet { address } = signer else { return Err("wallet") };
            let mut receipt = json!({
                "fixture":true,"slot":self.header.slot,"verifiedHeader":false,"txSignatures":0,"canSubmit":false,"authenticated":false,
                "ruleVersion":rules.version,"network":hex(&rules.network_id),
                "block":hex(&self.root),"stateRoot":hex(&app),"registrationRoot":hex(&registration),
                "readAt":self.binding.fields.height.to_string(),"nativeTime":self.binding.fields.native_time.to_string(),
                "evalHeight":BLOCK.height.to_string(),"evalTime":BLOCK.time_ms.to_string(),
                "handlerStateRoot":hex(&next_app),"handlerRegistrationRoot":hex(&next_registration),
                "txId":hex(&tx_id),"unsigned":hex(&unsigned),"bodyCe":hex(&body),"sizeBytes":signed_size,
                "signed":false
            });
            receipt["request"] = json!({
                "principal":hex(&h.principal),"wallet":hex(address),"keyType":h.key_type,"keyId":hex(&h.key_id),
                "authRef":hex(&h.auth_ref),"nonce":h.nonce.to_string(),"nonceLane":h.nonce_lane,
                "notBefore":h.not_before.to_string(),"expiresAt":h.expires_at.to_string(),
                "feeMode":h.fee_mode,"maxWork":h.max_work.to_string(),"maxFee":h.max_fee.to_string(),
                "tipPerRu":h.tip_per_ru.to_string()
            });
            receipt["trial"] = json!({
                "kind":kind,"code":code,"detail":detail,"field":detail>>16,"index":index,
                "ordinalBefore":self.ordinal,"ordinalAfter":ord.mark(),"persisted":false,
                "handlerExtra":meter.op_work().to_string(),"attemptedHandlerGrowth":work.handler_bytes().to_string(),
                "scalarExtraAndGrowthRU":work.ru_used().to_string(),"childBaseSum":base.to_string(),
                "childAdmissionSum":admission.to_string(),"childGrowthBound":bound.to_string(),
                "attempts":rows,"executionWork":null,"feePaid":null,"feePayer":null
            });
            Ok(receipt)
        }
    }

    fn observe<S: StateView>(s: &S, p: &B32, op: &Op) -> Result<J, &'static str> {
        match op {
            Op::RatingSet(o) => {
                let key = keys::rating(p, o.matter, o.target_kind, &o.target, &o.category);
                let x = typed::get::<Rating, _>(s, &key).map_err(|_| "rating")?;
                Ok(json!({"value":x.value.to_string(),"version":x.updated_height.to_string()}))
            }
            Op::VoteSet(o) => {
                let k = keys::vote(p, &o.decision_id, &o.entry_id);
                let x = typed::get::<Vote, _>(s, &k).map_err(|_| "vote")?;
                let b =
                    typed::get::<VoterBudget, _>(s, &keys::voter_budget(p, &o.decision_id)).map_err(|_| "budget")?;
                let d = typed::get::<Decision, _>(s, &keys::decision(&o.decision_id)).map_err(|_| "decision")?;
                Ok(json!({"value":x.value.to_string(),"version":x.updated_height.to_string(),
                    "decisionKind":d.config.kind,"status":d.status,"scope":d.config.credit_scope,
                    "configVersion":d.config_version,"activeVotes":b.active_votes,"spent":b.spent.to_string()}))
            }
            _ => Err("unsupported"),
        }
    }

    fn head<'a>(s: &'a State, p: &'a Params, lists: &'a HeldLists) -> Selected<'a> {
        let (app_state_root, registration_root) = s.roots();
        let fields = StateCommitment {
            network_id: p.rules.network_id,
            rule_version: p.rules.version,
            height: BLOCK.height - 1,
            native_time: BLOCK.time_ms - u64::from(p.rules.slot_ms),
            app_state_root,
            registration_root,
            ..StateCommitment::default()
        };
        // The structural descriptor has no signature. It cannot establish finality.
        // Only fields_hash and block_root are compared against the state proof.
        let header = chain_tx::block::SignedBlockHeader {
            network_id: fields.network_id,
            rule_version: fields.rule_version,
            slot: fields.height,
            height: fields.height,
            parent_root: ZERO32,
            proposer_key_id: ZERO32,
            randao_reveal: [0; 96],
            state_commitment: fields.hash(),
            body_root: ZERO32,
            results_root: ZERO32,
            body_bytes: 0,
            body_encoding: 0,
            resources: vec![],
            signature: [0; 96],
        };
        let binding = StateProof {
            header_version: chain_tx::block::HEADER_VERSION,
            header_fields_hash: header.fields_hash(),
            fields,
            proof: s.prove(&keys::address_binding(&ADDR)).unwrap(),
        };
        Selected { state: s, params: p, lists, binding, root: header.block_root(), header, ordinal: 1 }
    }

    fn unsigned(selected: &Selected<'_>, request: &MixedRequest) -> SignedTx {
        let rules = &selected.params.rules;
        let mut header = wallet_header();
        header.rule_version = rules.version;
        header.nonce = crate::nonce::expected(selected.state, &header.principal, &header.key_id, 0).unwrap();
        header.not_before = BLOCK.time_ms - 1;
        header.expires_at = BLOCK.time_ms + 60_000;
        header.fee_mode = 3;
        header.max_work = rules.max_tx_work;
        // Deliberately zero fee cap: a negative admission control, never a quote.
        header.max_fee = 0;
        SignedTx {
            network_id: rules.network_id,
            header,
            op_type: 0x0702,
            op_version: 1,
            body: Op::MixedRequest(request.clone()).to_value(),
            signatures: vec![],
        }
    }

    // Include in mixed_controls::getter05, behind cfg(test), in a SEPARATE projection.
    // Financial consequences on a forked deterministic fixture, never admission.
    #[cfg(test)]
    mod reversible06 {
        use super::*;
        use crate::handlers::batch_trial::preview_check;
        use crate::{fees, money, work};
        use chain_econ::fees::{FeeResource, FeeRules, Payer, TxTerms};
        use chain_state::{keys::HolderKind, records};
        use chain_tx::work as costs;
        use std::collections::BTreeMap;

        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        enum Estimate {
            // No mixed tariff exists. Compare independent bounds without a pooled walk.
            Maximum,
            Ordered,
            Scalar,
        }
        struct Attempt {
            next: State,
            info: J,
            code: u16,
            detail: u32,
            ru: u64,
            fee: u128,
            ordinal: u32,
        }

        // Same projection as chain-node/src/read.rs::fee_rules_of. No fixture rates.
        fn prices(p: &Params) -> FeeRules {
            let resources = p
                .rules
                .fee_resources
                .iter()
                .map(|(id, r)| {
                    (
                        *id,
                        FeeResource {
                            kind: r.kind,
                            section_id: r.section_id,
                            target_per_slot: r.target_per_slot,
                            max_per_block: r.max_per_block,
                            min_base_fee: r.min_base_fee,
                            change_denominator: r.change_denominator,
                        },
                    )
                })
                .collect();
            FeeRules::new(resources).unwrap()
        }

        fn setup() -> (State, HeldLists, MixedRequest, Params) {
            let (mut s, lists, request) = sample();
            let p = config_for(19);
            // A test-only already-receivable direct wallet. No signature is provided,
            // checked or simulated. The nonce is the only envelope state growth.
            records::write(&mut s, &keys::receivable(&ADDR), vec![]).unwrap();
            money::credit(&mut s, HolderKind::Principal, &P, &p.rules.currency_asset, 10u128.pow(27)).unwrap();
            (s, lists, request, p)
        }

        #[test]
        fn mixed_trial_costs_state_selected_counts_and_distinct_decisions() {
            use chain_tx::work::{admission_op_work_stored, Stored};
            let (_, _, sample_request) = sample();
            for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
                let p = config_for(version);
                let r = &p.rules;
                let cap = u32::from(r.max_votes_per_voter);
                assert!(cap > 2);
                let other = [0x71; 32];
                let vote = |decision_id, byte, amount| {
                    Op::VoteSet(wo::VoteSet { decision_id, entry_id: [byte; 32], ..body(amount, 0) })
                };
                let req = MixedRequest {
                    entries: vec![
                        vote(D, 1, 3),
                        vote(D, 2, 0),
                        vote(other, 1, -2),
                        sample_request.entries[0].clone(),
                        vote(D, 3, -1),
                        vote(other, 2, 1),
                        vote(D, 4, 2),
                    ],
                };
                let mut h = wallet_header();
                h.rule_version = version;
                req.check(&h, r).unwrap();
                let (base, worst, bytes) = req.bounds(r).unwrap();
                for n in [0, 1, cap - 2, cap - 1, cap] {
                    let mut seen = Vec::new();
                    let actual = req
                        .stored_bounds(r, |op| {
                            let Op::VoteSet(v) = op else { panic!() };
                            seen.push(v.decision_id);
                            Some(Stored { active_votes: if v.decision_id == D { n } else { 2 }, live_pauses: 0 })
                        })
                        .unwrap();
                    assert_eq!(seen, [D, other]);
                    use chain_tx::header::{SigEntry, ROLE_SIGNER};
                    use chain_tx::work::mixed_admission_bound_for as bound;
                    let sig = SigEntry { role: ROLE_SIGNER, key_type: 1, sig: vec![], proof: vec![] };
                    let sigs = std::slice::from_ref(&sig);
                    let op = Op::MixedRequest(req.clone());
                    let mut visited = Vec::new();
                    let priced = bound(&op, false, sigs, r, false, |item| {
                        let Op::VoteSet(v) = item else { panic!() };
                        visited.push(v.decision_id);
                        Some(Stored { active_votes: if v.decision_id == D { n } else { 2 }, live_pauses: 0 })
                    })
                    .unwrap();
                    assert_eq!(visited, seen);
                    let fixed = chain_tx::work::sig_work(1).unwrap()
                        + (chain_tx::work::ENVELOPE_STATE_BYTES + actual.2) * u64::from(r.state_ru_per_byte);
                    assert_eq!(priced, fixed + actual.1);
                    assert_eq!(bound(&op, false, sigs, r, false, |_| None), None);
                    assert_eq!(bound(&op, false, sigs, r, true, |_| panic!()), None);
                    assert_eq!(bound(&op, true, sigs, r, false, |_| panic!()), None);
                    assert_eq!(bound(&op, false, &[], r, false, |_| panic!()), None);
                    assert_eq!(bound(&req.entries[0], false, sigs, r, false, |_| panic!()), None);

                    let expected = [n, n + 1, 2, 0, n + 1, 3, n + 2];
                    let total = req
                        .entries
                        .iter()
                        .zip(expected)
                        .map(|(o, count)| {
                            let stored = Stored { active_votes: count.min(cap), live_pauses: 0 };
                            admission_op_work_stored(o, r, &stored).unwrap()
                        })
                        .sum::<u64>();
                    assert_eq!(actual, (base, total, bytes));
                    assert!(total <= worst);
                }
                assert!(req.stored_bounds(r, |_| None).is_none());
                assert!(req
                    .stored_bounds(r, |op| match op {
                        Op::VoteSet(v) if v.decision_id == D => Some(Stored::default()),
                        _ => None,
                    })
                    .is_none());
                assert!(req.stored_bounds(r, |_| Some(Stored { active_votes: cap + 1, live_pauses: 0 })).is_none());
                let single = MixedRequest { entries: vec![sample_request.entries[0].clone()] };
                assert_eq!(single.stored_bounds(r, |_| panic!()), single.bounds(r));
            }
        }

        fn profile(view: &Selected<'_>, req: &MixedRequest, kind: Estimate) -> (u64, u64, u64, u64) {
            let r = &view.params.rules;
            let (base, worst, growth) = req.bounds(r).unwrap();
            let mut prior: BTreeMap<B32, u32> = BTreeMap::new();
            let mut ordered = 0u64;
            for item in &req.entries {
                let mut stored = crate::tx::stored_for_admission(view.state, item, &P).unwrap();
                if let Op::VoteSet(v) = item {
                    let n = prior.entry(v.decision_id).or_default();
                    assert!(stored.active_votes <= u32::from(r.max_votes_per_voter));
                    // A successful previous nonzero vote can add at most one entry.
                    // Do not subtract earlier removals or assume a free rescan.
                    stored.active_votes = (stored.active_votes + *n).min(u32::from(r.max_votes_per_voter));
                    *n += u32::from(v.amount != 0);
                }
                ordered = ordered.checked_add(costs::admission_op_work_stored(item, r, &stored).unwrap()).unwrap();
            }
            assert!(ordered <= worst);
            // The experiment above is the independent scalar oracle. Select
            // each stored count from exactly this parent state and actor.
            let selected =
                req.stored_bounds(r, |item| crate::tx::stored_for_admission(view.state, item, &P).ok()).unwrap();
            assert_eq!(selected, (base, ordered, growth));
            let ordered = selected.1;
            let fixed = costs::ENVELOPE_STATE_BYTES
                .checked_add(growth)
                .unwrap()
                .checked_mul(u64::from(r.state_ru_per_byte))
                .unwrap()
                .checked_add(costs::sig_work(1).unwrap())
                .unwrap();
            let least = (if kind == Estimate::Maximum { worst } else { ordered }).checked_add(fixed).unwrap();
            (base, least, worst.checked_add(fixed).unwrap(), growth)
        }

        #[derive(Clone)]
        struct Plan {
            parent: B32,
            account: B32,
            unsigned: SignedTx,
            shape: Estimate,
            expected_rates: (u128, u128),
            prior_block_ru: u64,
        }
        fn plan(view: &Selected<'_>, a: &MixedRequest, shape: Estimate) -> Plan {
            plan_cap(view, a, shape, None)
        }
        fn plan_cap(view: &Selected<'_>, a: &MixedRequest, shape: Estimate, cap: Option<u64>) -> Plan {
            let mut tx = unsigned(view, a);
            let policy = prices(view.params);
            let market = fees::base_fees_of(view.state, &policy).unwrap();
            let expected_rates = policy.txs_base_fees(&market).unwrap();
            if cap.is_some() {
                assert_eq!(shape, Estimate::Scalar);
            }
            tx.header.max_work = cap.unwrap_or_else(|| profile(view, a, shape).1.min(view.params.rules.max_tx_work));
            // Use the calculated bound up to the work ceiling, no tip. This cap is an isolated
            // fixture input, never an override of a user's cap.
            let len = framed(a, &tx, shape).unsigned_bytes().unwrap().len() + 79;
            tx.header.max_fee = policy
                .fee(
                    &market,
                    TxTerms::new(len as u64, tx.header.max_work, u128::MAX, 0),
                    Payer::Principal,
                    u128::MAX,
                    None,
                )
                .unwrap()
                .worst();
            Plan { parent: view.root, account: P, unsigned: tx, shape, expected_rates, prior_block_ru: 0 }
        }

        // Scalar controls run a direct child with its own independent frame.
        fn framed(a: &MixedRequest, t: &SignedTx, shape: Estimate) -> SignedTx {
            if shape != Estimate::Scalar {
                return t.clone();
            }
            assert_eq!(a.entries.len(), 1);
            let child = &a.entries[0];
            SignedTx { op_type: child.code(), op_version: child.version(), body: child.to_value(), ..t.clone() }
        }

        #[allow(clippy::too_many_lines)]
        fn evaluate(view: &Selected<'_>, plan: &Plan) -> Result<Attempt, &'static str> {
            let p = view.params;
            let rules = &p.rules;
            let cur = &rules.currency_asset;
            let t = &plan.unsigned;
            let h = &t.header;
            let w = wallet();
            if plan.parent != view.root || plan.account != h.principal || h.principal != P {
                return Err("stale selection");
            }
            view.check(t, &w)?;
            if h.tip_per_ru != 0 {
                return Err("tip outside fixture");
            }
            if !matches!(crate::approvals::side_of(view.state, &ADDR).unwrap(), Some(crate::approvals::Side::Key))
                || crate::champions::of_signer(view.state, rules, &P, Some(ADDR)).unwrap().is_some()
            {
                return Err("ordinary key required");
            }
            let op = Op::from_value(t.op_type, &t.body).ok_or("body")?;
            let Op::MixedRequest(a) = &op else { return Err("operation") };
            if op.to_value() != t.body {
                return Err("canonical");
            }
            if plan.shape == Estimate::Scalar && a.entries.len() != 1 {
                return Err("one scalar");
            }
            let tx = framed(a, t, plan.shape);
            let subject = if plan.shape == Estimate::Scalar { &a.entries[0] } else { &op };
            check_header(&tx, rules).map_err(|_| "header")?;
            if plan.shape == Estimate::Scalar && !rules.accepts_op(tx.op_type, tx.op_version) {
                return Err("unknown scalar");
            }
            let tx_id = tx.tx_id().map_err(|_| "tx id")?;
            let wire = tx.unsigned_bytes().map_err(|_| "frame")?;
            let len = wire.len().checked_add(79).ok_or("size")?;
            if len > rules.max_tx_bytes || len > rules.block_max_bytes as usize || h.max_work > rules.max_tx_work {
                return Err("Network limits");
            }
            let ord = crate::EntryOrdinal::new();
            ord.reset(view.ordinal);
            let sig = costs::sig_work(1).ok_or("missing work")?;
            let rate = u64::from(rules.state_ru_per_byte);
            let meter = Meter::new(h.max_work, sig, rate);
            let c = Cx { tdh: view.lists, entry_ordinal: &ord, meter: &meter, tx_id: &tx_id, ..cx(h, &w, p) };
            preview_check(view.state, &c, a).map_err(|_| "preflight")?;
            let (base, least, worst, growth) = profile(view, a, plan.shape);
            let feeset = prices(p);
            let market = fees::base_fees_of(view.state, &feeset).unwrap();
            let rates = feeset.txs_base_fees(&market).unwrap();
            if plan.expected_rates != rates {
                return Err("price drift");
            }
            let start = money::balance(view.state, HolderKind::Principal, &P, cur).unwrap();
            let terms = TxTerms::new(len as u64, h.max_work, h.max_fee, 0);
            let fee = feeset.fee(&market, terms, Payer::Principal, start, None).map_err(|_| "fees")?;
            if fees::wallet_payer(view.state, rules, h, subject, start, fee.reserve(), BLOCK.time_ms, &|| Some(ADDR))
                .map_err(|_| "payer")?
                .is_some()
            {
                return Err("payer changed");
            }
            fee.cover(None).map_err(|_| "coverage")?;
            fees::check(view.state, &P, false, rules, BLOCK.time_ms).map_err(|_| "allowance")?;
            costs::check_bound(h.max_work, least).map_err(|_| "work bound")?;
            feeset.check_block_budget(plan.prior_block_ru, h.max_work).map_err(|_| "block full")?;
            // Standalone econ control. This is not a forced runtime exhaustion.
            assert_eq!(fee.charge(1, codes::WORK_EXHAUSTED).unwrap().ru_used, h.max_work);
            let mut reserved = Overlay::new(view.state);
            crate::nonce::consume_in(&mut reserved, &P, &h.key_id, h.nonce_lane, h.nonce).unwrap();
            let envelope = reserved.diff().clone();
            let envelope_bytes = work::new_state_bytes(view.state, &envelope).unwrap();
            let mut before = Overlay::new(view.state);
            before.absorb(envelope);
            money::debit(&mut reserved, HolderKind::Principal, &P, cur, fee.reserve()).unwrap();
            meter.envelope(envelope_bytes).unwrap();
            meter.add(base).unwrap();
            let mut inner = Overlay::new(&reserved);
            let mut error = None;
            let mut attempts = vec![];
            let mut sweeps = crate::handlers::decisions::rank_trial::Sweeps::default();
            for (index, child) in a.entries.iter().enumerate() {
                let start_extra = meter.op_work();
                let observed = observe(&inner, &P, child)?;
                let mut sink = Metered::new(&mut inner, &before, &meter);
                if matches!(child, Op::RatingSet(_)) {
                    sweeps = crate::handlers::decisions::rank_trial::Sweeps::default();
                }
                let result = match (plan.shape, child) {
                    (Estimate::Scalar, _) => crate::handlers::run(&mut sink, &c, child),
                    (_, Op::RatingSet(r)) => crate::handlers::rating::set(&mut sink, &c, r),
                    (_, Op::VoteSet(v)) => {
                        crate::handlers::decisions::rank_trial::set(&mut sink, &c, v, &mut sweeps).map(|_| ())
                    }
                    _ => return Err("unsupported child"),
                };
                attempts.push(json!({"index":index,"before":observed,"op":child.code(),
                "extra":(meter.op_work()-start_extra).to_string(),"ordinal":ord.mark(),
                "tentativeBytes":meter.handler_bytes().to_string()}));
                if meter.out_of_work() {
                    break;
                }
                match result {
                    Ok(()) => (),
                    Err(Fail::Rule(e)) => {
                        error = Some(if plan.shape == Estimate::Scalar {
                            e
                        } else {
                            chain_tx::mixed::at_item(e, index).ok_or("detail")?
                        });
                        break;
                    }
                    Err(Fail::Stop(_)) => return Err("stop"),
                }
            }
            let (code, detail, ru) = if meter.out_of_work() {
                (codes::WORK_EXHAUSTED, 0, h.max_work)
            } else if let Some(e) = error {
                (e.code, e.detail, work::ru_used(meter.op_work(), sig, envelope_bytes, rate))
            } else {
                (codes::OK, 0, meter.ru_used())
            };
            if code != codes::OK {
                ord.reset(view.ordinal)
            }
            if plan.shape != Estimate::Scalar && !meter.out_of_work() {
                // Compare the native batch result before any durable projection.
                let mut replay = Overlay::new(&reserved);
                let trial_ord = crate::EntryOrdinal::new();
                trial_ord.reset(view.ordinal);
                let extra = Meter::unlimited();
                let native = Cx { entry_ordinal: &trial_ord, meter: &extra, ..c };
                match mixed(&mut replay, &native, a) {
                    Ok(_) if code == codes::OK => assert_eq!(replay.diff(), inner.diff()),
                    Err(Verdict::Attempt(Fail::Rule(e))) if (e.code, e.detail) == (code, detail) => {
                        assert!(replay.diff().is_empty());
                    }
                    _ => return Err("batch replay mismatch"),
                }
                assert_eq!(extra.op_work() + base, meter.op_work());
                assert_eq!(trial_ord.mark(), ord.mark());
            }
            let writes = inner.into_diff();
            if code == codes::OK {
                assert_eq!(meter.handler_bytes(), work::new_state_bytes(&before, &writes).unwrap());
            }
            if code == codes::OK {
                reserved.absorb(writes)
            }
            let charge = fee.charge(ru, code).map_err(|_| "charge")?;
            assert_eq!(charge.tip, 0);
            assert_eq!(charge.charge + charge.refund, fee.reserve());
            assert_eq!(charge.charge, (len as u128) * rates.0 + u128::from(ru) * rates.1);
            let pool_start = money::balance(view.state, HolderKind::System, &fees::fee_pool(), cur).unwrap();
            fees::pool_add(&mut reserved, cur, charge.base).unwrap();
            if charge.refund != 0 {
                money::credit(&mut reserved, HolderKind::Principal, &P, cur, charge.refund).unwrap();
            }
            // The fixed ordinary wallet has no policy and fee allowance is false.
            fees::spend(&mut reserved, &P, false, charge.charge, BLOCK.time_ms).unwrap();
            let mut next = view.state.fork();
            next.apply(reserved.diff()).unwrap();
            let after = money::balance(&next, HolderKind::Principal, &P, cur).unwrap();
            let pool_after = money::balance(&next, HolderKind::System, &fees::fee_pool(), cur).unwrap();
            assert_eq!(start - after, charge.charge);
            assert_eq!(pool_after - pool_start, charge.base);
            assert_eq!(crate::nonce::expected(&next, &P, &h.key_id, h.nonce_lane).unwrap(), h.nonce + 1);
            assert_eq!(crate::nonce::expected(view.state, &P, &h.key_id, h.nonce_lane).unwrap(), h.nonce);
            if code != codes::OK {
                // Compare the ENTIRE failed post-state with a clean no-handler reconstruction.
                let mut expected = view.state.fork();
                crate::nonce::consume_in(&mut expected, &P, &h.key_id, h.nonce_lane, h.nonce).unwrap();
                money::debit(&mut expected, HolderKind::Principal, &P, cur, charge.charge).unwrap();
                fees::pool_add(&mut expected, cur, charge.base).unwrap();
                assert_eq!(next.roots(), expected.roots());
            }
            let mut info = json!({
                "testOnly":true,"admitted":false,"authorityVerified":false,"canSubmit":false,
                "model":format!("{:?}",plan.shape),"parent":hex(&plan.parent),"stateRoot":hex(&view.state.roots().0),
                "txId":hex(&tx_id),"unsigned":hex(&wire),"size":len,"nonce":h.nonce.to_string(),
                "nonceAfter":(h.nonce+1).to_string(),"feeAsset":hex(cur),"payer":hex(&P),
                "code":code,"detail":detail,"ordinalBefore":view.ordinal,"ordinalAfter":ord.mark(),
                "attempts":attempts
            });
            info["work"] = json!({
                "sig":sig,"childBase":base,"extras":meter.op_work()-base,
                "stateRate":rate,"envelopeGrowth":envelope_bytes,
                "tentativeGrowth":meter.handler_bytes(),"chargedGrowth":if code==codes::OK {meter.handler_bytes()}else{0},
                "growthBound":growth,"required":least,"allMax":worst,"limit":h.max_work,"used":ru
            });
            info["fee"] = json!({
                "bytePrice":rates.0.to_string(),"workPrice":rates.1.to_string(),
                "cap":h.max_fee.to_string(),"worst":fee.worst().to_string(),
                "reserve":fee.reserve().to_string(),"paid":charge.charge.to_string(),
                "byteCost":((len as u128)*rates.0).to_string(),"workCost":(u128::from(ru)*rates.1).to_string(),
                "tip":"0","refund":charge.refund.to_string()
            });
            Ok(Attempt { next, info, code, detail, ru, fee: charge.charge, ordinal: ord.mark() })
        }

        // The paired OFF control uses the prior tree and refuses the same bytes.
        const TRIAL_MIXED_REGISTERED: bool = true;

        fn structured(plan: &Plan) -> SignedTx {
            let mut tx = plan.unsigned.clone();
            // Wire size and parser fixture only. No key material or authorization.
            tx.signatures.push(chain_tx::header::SigEntry {
                role: chain_tx::header::ROLE_SIGNER,
                key_type: 1,
                sig: vec![0; 65],
                proof: vec![],
            });
            tx
        }

        #[test]
        fn mixed_execution_profile_and_envelope_are_both_required() {
            let (s, lists, batch, _) = setup();
            for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
                let p = config_for(version);
                let view = head(&s, &p, &lists);
                let tx = structured(&plan(&view, &batch, Estimate::Ordered));
                let bytes = tx.encode().unwrap();
                assert_eq!(bytes.len(), 641);
                assert_eq!(p.rules.accepts_op(0x0702, 1), TRIAL_MIXED_REGISTERED);
                assert!(SignedTx::decode(&bytes).is_err());
                let admitted = chain_tx::envelope::admit(&bytes, &p.rules);
                if !TRIAL_MIXED_REGISTERED {
                    assert!(matches!(admitted.unwrap_err().code, codes::UNKNOWN_OP | codes::UNKNOWN_VERSION));
                    continue;
                }
                let parsed = admitted.unwrap();
                assert_eq!(parsed.op, Op::MixedRequest(batch.clone()));
                assert_eq!(parsed.size, bytes.len());
                assert_eq!(parsed.tx_id, tx.tx_id().unwrap());
                for mut prior in [tx.clone(), tx.clone()].into_iter().enumerate() {
                    if prior.0 == 0 {
                        prior.1.header.rule_version = version - 1;
                    } else {
                        prior.1.header.auth_ref = [7; 32];
                    }
                    if prior.1.header.rule_version < 19 {
                        assert!(prior.1.encode().is_err());
                        // 2-byte schema + 2-byte version + B32 network, then TxHeader.ruleVersion.
                        let mut incompatible = bytes.clone();
                        assert_eq!(&incompatible[36..40], &version.to_be_bytes());
                        incompatible[36..40].copy_from_slice(&(version - 1).to_be_bytes());
                        assert!(chain_tx::envelope::admit(&incompatible, &p.rules).is_err());
                    } else {
                        assert!(chain_tx::envelope::admit(&prior.1.encode().unwrap(), &p.rules).is_err());
                    }
                }
            }
        }

        fn set_imports(s: &mut State, identity: Option<bool>, waves: Option<bool>) {
            use crate::typed::{self, IdentityImport, WavesImport};
            if let Some(identity) = identity {
                typed::put(
                    s,
                    &keys::identity_import(),
                    &IdentityImport {
                        file_hash: [1; 32],
                        count: 3,
                        next: if identity { 3 } else { 1 },
                        start_ms: 0,
                        done_height: if identity { 2 } else { 0 },
                    },
                )
                .unwrap();
            }
            if let Some(waves) = waves {
                typed::put(
                    s,
                    &keys::waves_import(),
                    &WavesImport {
                        file_hash: [2; 32],
                        count: 3,
                        next: if waves { 3 } else { 1 },
                        start_ms: 0,
                        done_height: if waves { 2 } else { 0 },
                    },
                )
                .unwrap();
            }
        }

        #[test]
        fn mixed_execution_obeys_identity_then_child_wave_gates_before_fees() {
            use crate::tx::{execute_charged, TxOutcome};
            use chain_tx::codes::Reject;
            for (identity, waves, expected) in [
                (None, None, codes::IMPORT_RUNNING),
                (None, Some(true), codes::IMPORT_RUNNING),
                (Some(false), Some(false), codes::IMPORT_RUNNING),
                (Some(false), Some(true), codes::IMPORT_RUNNING),
                (Some(true), None, codes::WAVES_IMPORT_RUNNING),
                (Some(true), Some(false), codes::WAVES_IMPORT_RUNNING),
            ] {
                let (mut s, lists, batch, p) = setup();
                set_imports(&mut s, identity, waves);
                let baseline = s.roots();
                let view = head(&s, &p, &lists);
                let tx = structured(&plan(&view, &batch, Estimate::Ordered));
                let parsed = chain_tx::envelope::admit(&tx.encode().unwrap(), &p.rules);
                if !TRIAL_MIXED_REGISTERED {
                    assert!(parsed.is_err());
                    continue;
                }
                let admitted = parsed.unwrap();
                let prices = prices(&p);
                let block = fees::BlockFees {
                    fee_rules: &prices,
                    base_fees: fees::base_fees_of(&s, &prices).unwrap(),
                    ru_so_far: 0,
                    proposer: ([0xb0; 32], [0xb1; 32]),
                };
                let ordinal = crate::EntryOrdinal::new();
                ordinal.reset(view.ordinal);
                let env = crate::params::Env { block: BLOCK, params: &p, tdh: &lists, entry_ordinal: &ordinal };
                let fee = fees::FeeStep::new(&block, false, &p.rules);
                assert!(matches!(crate::tx::check_mixed_for_draft(&s, &tx, &p.rules, &batch),
                Err(crate::error::Fail::Rule(reason)) if reason == Reject::new(expected)));
                assert_eq!(
                    execute_charged(&s, &env, &admitted, &[], &fee).unwrap(),
                    TxOutcome::Inadmissible(Reject::new(expected))
                );
                assert_eq!(ordinal.mark(), view.ordinal);
                assert_eq!(s.roots(), baseline);
                assert_eq!(crate::nonce::expected(&s, &P, &tx.header.key_id, 0).unwrap(), 0);
            }
        }

        #[test]
        fn mixed_execution_uses_the_charged_state_and_resets_the_ordinal() {
            use crate::tx::{execute_charged, TxOutcome};
            let (mut s, lists, mut batch, p) = setup();
            set_imports(&mut s, Some(true), Some(true));
            let baseline = s.roots();
            let view = head(&s, &p, &lists);
            let prices = prices(&p);
            let block = fees::BlockFees {
                fee_rules: &prices,
                base_fees: fees::base_fees_of(&s, &prices).unwrap(),
                ru_so_far: 0,
                proposer: ([0xb0; 32], [0xb1; 32]),
            };
            let ordinal = crate::EntryOrdinal::new();
            let env = crate::params::Env { block: BLOCK, params: &p, tdh: &lists, entry_ordinal: &ordinal };
            for stale in [false, true] {
                if stale {
                    batch.entries[3] = Op::VoteSet(wo::VoteSet { entry_id: B, ..body(2, 5) });
                }
                let quote = plan(&view, &batch, Estimate::Ordered);
                let tx = structured(&quote);
                let parsed = chain_tx::envelope::admit(&tx.encode().unwrap(), &p.rules);
                if !TRIAL_MIXED_REGISTERED {
                    assert!(!p.rules.accepts_op(0x0702, 1));
                    assert!(parsed.is_err());
                    assert!(crate::handlers::batch_trial::check(&s, &tx, &p.rules, &batch).is_err());
                    continue;
                }
                let admitted = parsed.unwrap();
                let execute = |a: &chain_tx::envelope::Admitted| {
                    ordinal.reset(view.ordinal);
                    let fee = fees::FeeStep::new(&block, false, &p.rules);
                    execute_charged(&s, &env, a, &[], &fee).unwrap()
                };
                let mut low = tx.clone();
                low.header.max_work -= 1;
                let short = chain_tx::envelope::admit(&low.encode().unwrap(), &p.rules).unwrap();
                assert_eq!(
                    execute(&short),
                    TxOutcome::Inadmissible(chain_tx::codes::Reject::header(codes::WORK_EXHAUSTED, 14))
                );
                assert_eq!(ordinal.mark(), view.ordinal);
                let TxOutcome::Executed(applied) = execute(&admitted) else { panic!("eligible mixed fixture refused") };
                let expected =
                    if stale { (codes::STALE_VERSION, 0x50004, 467_700, 1) } else { (codes::OK, 0, 675_400, 3) };
                assert_eq!((applied.code, applied.detail, applied.ru_used, ordinal.mark()), expected);
                let charge = applied.fee.unwrap();
                assert_eq!(charge.charge + charge.refund, tx.header.max_fee);
                let mut next = s.fork();
                next.apply(&applied.diff).unwrap();
                assert_eq!(crate::nonce::expected(&next, &P, &tx.header.key_id, 0).unwrap(), 1);
                assert_eq!(applied.handler_bytes, if stale { 0 } else { 4006 });
                for item in &batch.entries {
                    let old = observe(&s, &P, item).unwrap();
                    let new = observe(&next, &P, item).unwrap();
                    assert_eq!(old == new, stale);
                }
                assert_eq!(s.roots(), baseline);
            }
        }
        #[test]
        fn mixed_trial_costs_ordered_and_scalars() {
            let (s, lists, a, p) = setup();
            let original = s.roots();
            let selected = head(&s, &p, &lists);
            let planned = plan(&selected, &a, Estimate::Ordered);
            let first = evaluate(&selected, &planned).unwrap();
            assert_eq!(first.code, codes::OK);
            assert_eq!(first.ordinal, 3);
            assert_eq!(first.info, evaluate(&selected, &planned).unwrap().info);
            println!("CHARGE06_OK {}", first.info);
            // No savings are assumed in the all-max profile.
            let maximum = plan(&selected, &a, Estimate::Maximum);
            let (_, bound, _, _) = profile(&selected, &a, Estimate::Maximum);
            if bound > p.rules.max_tx_work {
                assert_eq!(evaluate(&selected, &maximum).err().unwrap(), "work bound");
            } else {
                let all = evaluate(&selected, &maximum).unwrap();
                assert_eq!(all.next.roots(), first.next.roots());
                assert_eq!(all.fee, first.fee);
            }
            // Separate scalar benchmark. Each is a different unsigned, independently
            // priced frame on its own snapshot with a new nonce and meter.
            let mut state = s.fork();
            let mut total = 0u128;
            let mut work = 0u64;
            let mut ordinal = selected.ordinal;
            let mut block_bytes = 0usize;
            for (index, child) in a.entries.iter().enumerate() {
                let mut step = head(&state, &p, &lists);
                step.ordinal = ordinal;
                let req = MixedRequest { entries: vec![child.clone()] };
                let mut one = plan(&step, &req, Estimate::Scalar);
                one.prior_block_ru = work;
                if index == 0 {
                    let exhausted = evaluate(&step, &one).unwrap();
                    assert_eq!(
                        (exhausted.code, exhausted.detail, exhausted.ru, exhausted.ordinal),
                        (codes::WORK_EXHAUSTED, 0, one.unsigned.header.max_work, ordinal)
                    );
                    println!("CHARGE06_EXHAUSTED {}", exhausted.info);
                }
                // Quote a separate synthetic scalar frame at the profile ceiling.
                // Only actual charged work carries forward to the next block budget check.
                let mut one = plan_cap(&step, &req, Estimate::Scalar, Some(p.rules.max_tx_work));
                one.prior_block_ru = work;
                let paid = evaluate(&step, &one).unwrap();
                assert_eq!(paid.code, codes::OK);
                assert_eq!(one.unsigned.header.nonce, index as u64);
                println!("CHARGE06_SCALAR_{index} {}", paid.info);
                total += paid.fee;
                work += paid.ru;
                block_bytes += paid.info["size"].as_u64().unwrap() as usize;
                assert!(block_bytes <= p.rules.block_max_bytes as usize);
                ordinal = paid.ordinal;
                state = paid.next;
            }
            assert_eq!(ordinal, first.ordinal);
            for child in &a.entries {
                assert_eq!(observe(&state, &P, child).unwrap(), observe(&first.next, &P, child).unwrap());
            }
            assert!(total > first.fee && work > first.ru);
            println!("CHARGE06_TOTAL {total} {work} {} {}", first.fee, first.ru);
            assert_eq!(s.roots(), original);
        }

        #[test]
        fn mixed_trial_costs_failure_and_rejections() {
            let (s, lists, mut a, p) = setup();
            let pre = s.roots();
            let selected = head(&s, &p, &lists);
            let valid = plan(&selected, &a, Estimate::Ordered);
            let mut miss = valid.clone();
            miss.unsigned.header.max_fee -= 1;
            assert_eq!(evaluate(&selected, &miss).err().unwrap(), "coverage");
            miss = valid.clone();
            miss.unsigned.header.nonce += 1;
            assert_eq!(evaluate(&selected, &miss).err().unwrap(), "nonce");
            miss = valid.clone();
            miss.expected_rates.0 += 1;
            assert_eq!(evaluate(&selected, &miss).err().unwrap(), "price drift");
            miss = valid.clone();
            miss.prior_block_ru = u64::MAX - p.rules.max_tx_work;
            assert_eq!(evaluate(&selected, &miss).err().unwrap(), "block full");
            miss = valid.clone();
            miss.parent[0] ^= 1;
            assert_eq!(evaluate(&selected, &miss).err().unwrap(), "stale selection");
            let (_, least, _, _) = profile(&selected, &a, Estimate::Ordered);
            miss = valid.clone();
            miss.unsigned.header.max_work = least - 1;
            assert_eq!(evaluate(&selected, &miss).err().unwrap(), "work bound");
            miss.unsigned.header.max_work = least;
            assert_eq!(evaluate(&selected, &miss).unwrap().code, codes::OK);
            let mut short = s.fork();
            money::debit(&mut short, HolderKind::Principal, &P, &p.rules.currency_asset, 10u128.pow(27)).unwrap();
            let another = head(&short, &p, &lists);
            assert_eq!(evaluate(&another, &valid).err().unwrap(), "stale selection");
            let current = plan(&another, &a, Estimate::Ordered);
            assert_eq!(evaluate(&another, &current).err().unwrap(), "payer changed");
            a.entries[3] = Op::VoteSet(wo::VoteSet { entry_id: B, ..body(2, 5) });
            let last = plan(&selected, &a, Estimate::Ordered);
            let failed = evaluate(&selected, &last).unwrap();
            assert_eq!((failed.code, failed.detail), (codes::STALE_VERSION, 0x50004));
            assert_eq!(failed.ordinal, selected.ordinal);
            assert!(failed.fee > 0 && failed.ru > 0);
            assert_eq!(failed.info["work"]["chargedGrowth"], 0);
            assert!(failed.info["work"]["tentativeGrowth"].as_u64().unwrap() > 0);
            println!("CHARGE06_STALE {}", failed.info);
            a.entries[1] = a.entries[0].clone();
            let dupe = plan(&selected, &a, Estimate::Ordered);
            assert_eq!(evaluate(&selected, &dupe).err().unwrap(), "preflight");
            assert_eq!(s.roots(), pre);
        }
    }

    #[test]
    fn mixed_trial_getter_ordered_receipts() {
        let (s, lists, mut a) = sample();
        let roots = s.roots();
        let p = config_for(19);
        let selection = head(&s, &p, &lists);
        let w = wallet();
        let tx = unsigned(&selection, &a);
        let ok = selection.get(&tx, &w).unwrap();
        assert_eq!(ok["sizeBytes"], 641);
        assert!(p.rules.accepts_op(0x0702, 1));
        assert!(SignedTx::decode(&tx.encode().unwrap()).is_err());
        assert!(chain_tx::envelope::admit(&tx.encode().unwrap(), &p.rules).is_err());
        assert_eq!(ok["trial"]["kind"], "handler-success");
        assert_eq!(ok["trial"]["ordinalAfter"], 3);
        assert!(ok["trial"]["executionWork"].is_null());
        assert_eq!(ok["trial"]["attempts"][3]["before"]["activeVotes"], 1);
        assert_ne!(ok["handlerStateRoot"], ok["stateRoot"]);
        assert_eq!(selection.get(&tx, &w).unwrap(), ok);
        println!("GETTER05_OK {ok}");

        let mut five = a.clone();
        let Op::RatingSet(mut fifth) = five.entries[0].clone() else { unreachable!() };
        fifth.target = [0xb2; 32];
        // Fresh test state and proof for the extra target.
        let mut expanded = s.fork();
        typed::put(
            &mut expanded,
            &keys::principal(&fifth.target),
            &Principal { kind: Principal::PERSON, status: Principal::ACTIVE, ..Default::default() },
        )
        .unwrap();
        five.entries.push(Op::RatingSet(fifth));
        let larger = head(&expanded, &p, &lists);
        let big = larger.get(&unsigned(&larger, &five), &w).unwrap();
        assert_eq!(big["sizeBytes"], 738);
        assert_eq!(big["trial"]["kind"], "handler-success");
        assert_ne!(big["stateRoot"], ok["stateRoot"]);
        println!("GETTER05_FIVE {big}");

        a.entries[3] = Op::VoteSet(wo::VoteSet { entry_id: B, ..body(2, 5) });
        let stale = selection.get(&unsigned(&selection, &a), &w).unwrap();
        assert_eq!(stale["trial"]["kind"], "handler-failure");
        assert_eq!(stale["trial"]["code"], codes::STALE_VERSION);
        assert_eq!(stale["trial"]["detail"], 0x50004);
        assert_eq!(stale["trial"]["index"], 3);
        assert_eq!(stale["trial"]["ordinalAfter"], 1);
        assert_eq!(stale["trial"]["attempts"][2]["tentativeOrdinal"], 2);
        assert_eq!(stale["handlerStateRoot"], stale["stateRoot"]);
        assert_ne!(stale["txId"], ok["txId"]);
        println!("GETTER05_STALE {stale}");

        a.entries[1] = a.entries[0].clone();
        let denied = selection.get(&unsigned(&selection, &a), &w).unwrap();
        assert_eq!(denied["trial"]["kind"], "preflight-denied");
        assert_eq!(denied["trial"]["index"], 1);
        assert_eq!(denied["trial"]["attempts"], json!([]));
        assert_eq!(denied["trial"]["ordinalAfter"], 1);
        assert_eq!(denied["trial"]["handlerExtra"], "0");
        assert_eq!(denied["handlerStateRoot"], denied["stateRoot"]);
        println!("GETTER05_DENIED {denied}");
        assert_eq!(s.roots(), roots);
    }

    #[test]
    fn mixed_trial_getter_refuses_drift() {
        let (s, lists, a) = sample();
        let p = config_for(19);
        let mut h = head(&s, &p, &lists);
        let tx = unsigned(&h, &a);
        let w = wallet();
        let mut bad = tx.clone();
        bad.header.nonce += 1;
        assert_eq!(h.get(&bad, &w), Err("nonce"));
        bad = tx.clone();
        bad.header.expires_at = BLOCK.time_ms;
        assert_eq!(h.get(&bad, &w), Err("window"));
        bad = tx.clone();
        bad.header.not_before = BLOCK.time_ms + 1;
        assert_eq!(h.get(&bad, &w), Err("window"));
        bad = tx.clone();
        bad.header.nonce_lane = 16;
        assert_eq!(h.get(&bad, &w), Err("header"));
        bad = tx.clone();
        bad.header.principal = [0xb1; 32];
        assert_eq!(h.get(&bad, &w), Err("person"));
        assert_eq!(h.get(&tx, &Signer::Wallet { address: [0x88; 20] }), Err("signer"));
        bad = tx.clone();
        bad.header.fee_mode = 2;
        assert_eq!(h.get(&bad, &w), Err("signer"));
        bad = tx.clone();
        bad.header.max_work = p.rules.max_tx_work + 1;
        let rejection = chain_tx::codes::Reject::header(codes::WORK_TOO_HIGH, 14);
        assert_eq!((rejection.code, rejection.detail), (0x030a, 0x010e0000));
        assert_eq!(check_header(&bad, &p.rules), Err(rejection));
        assert!(codes::is_inadmissible_signed(0x0702, 1, rejection.code));
        for child in &a.entries {
            let scalar =
                SignedTx { op_type: child.code(), op_version: child.version(), body: child.to_value(), ..bad.clone() };
            assert_eq!(check_header(&scalar, &p.rules), Err(rejection));
            assert!(codes::is_inadmissible_signed(child.code(), 1, rejection.code));
        }
        assert_eq!(h.get(&bad, &w), Err("header"));
        bad.header.max_work = 0;
        assert!(check_header(&bad, &p.rules).is_ok());
        assert_eq!(h.get(&bad, &w), Err("limits"));
        h.root[0] ^= 1;
        assert_eq!(h.get(&tx, &w), Err("proof"));
        h.root[0] ^= 1;
        h.header.slot += 1;
        assert_eq!(h.get(&tx, &w), Err("proof"));
        h.header.slot -= 1;
        h.binding.fields.registration_root[0] ^= 1;
        assert_eq!(h.get(&tx, &w), Err("view"));
        h.binding.fields.registration_root[0] ^= 1;
        h.binding.fields.app_state_root[0] ^= 1;
        assert_eq!(h.get(&tx, &w), Err("view"));
    }
}
