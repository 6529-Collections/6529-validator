use super::*;

impl HistoricalProof for Lab {
    fn proof_at(&self, at: &Checkpoint, key: &[u8]) -> Option<chain_state::StateProof> {
        let row = self.blocks.iter().find(|r| r.point == *at)?;
        Archive::witness(&row.header, &row.fields, &row.state, key).ok()
    }
}

impl Lab {
    pub(crate) fn timeline<R>(&self, f: impl FnOnce(&Timeline<'_>) -> R) -> R {
        let parent = self.blocks.last().unwrap().point;
        let view = self.archive.view(parent).unwrap().with_proofs(self);
        self.using_view(&view, f)
    }

    pub(crate) fn using_view<R>(
        &self,
        view: &crate::handlers::standing::follow::retained::View<'_>,
        f: impl FnOnce(&Timeline<'_>) -> R,
    ) -> R {
        let parent = self.blocks.last().unwrap().point;
        let first = schedule().entries()[18].activation_slot;
        let rows = &self.blocks[1..];
        let items: Vec<_> = rows
            .iter()
            .map(|row| {
                row.tx
                    .iter()
                    .map(|(bytes, r)| Item {
                        bytes,
                        list: row.list.as_ref(),
                        code: r.code,
                        detail: r.detail,
                        ru_used: r.ru_used,
                        fee_paid: r.fee.as_ref().unwrap().charge,
                    })
                    .collect::<Vec<_>>()
            })
            .collect();
        let frames: Vec<_> = rows
            .iter()
            .zip(&items)
            .take_while(|(r, _)| r.point.height <= self.finalized)
            .map(|(r, items)| Frame { header: &r.header, sections: &r.sections, items })
            .collect();
        let t = Timeline::open(view, parent, &self.s, self.now, first, &frames).expect("retained timeline");
        f(&t)
    }

    fn run_at<R>(
        &self,
        v: &dyn StateView,
        bytes: &[u8],
        f: impl FnOnce(&Env<'_>, &Admitted, FeeStep<'_>, &dyn RosterLists, &[[u8; 20]]) -> R,
    ) -> R {
        let r = &self.p.rules;
        let block = Block { height: self.height, time_ms: self.now };
        let env = Env { params: &self.p, block, tdh: self.lists.as_ref(), entry_ordinal: &EntryOrdinal::new() };
        let (a, signers, listed) = tx::admit_listed(v, bytes, r, &block, &Native).unwrap_or_else(|e| {
            panic!("h{} admission {:04x}: {:?}", self.height, envelope::admit(bytes, r).unwrap().tx.op_type, e)
        });
        assert!(listed.is_empty());
        let rates = self.rates();
        let prices = BlockFees {
            fee_rules: &rates,
            base_fees: fees::base_fees_of(&self.s, &rates).unwrap(),
            ru_so_far: 0,
            proposer: (self.day.0[0].account, self.day.0[0].key_id),
        };
        let parent = self.blocks.last().unwrap().point;
        let step = FeeStep::new(&prices, signers.fee_allowance, r)
            .at_slot(chain_tx::private_groups::RefSlots::uniform(self.slot(), u64::from(r.slot_ms)))
            .at_champion_item((&self.s, parent.root, parent.height), &block, 0, &a, &Verifier);
        if Timeline::needs_candidate(&a) {
            self.timeline(|t| {
                let selected = t.for_candidate_checked(&self.store, &a).unwrap();
                let step = step.with_champion_history(&selected, self.clock).unwrap();
                f(&env, &a, step, self, &signers.cosigners)
            })
        } else {
            f(&env, &a, step, self, &signers.cosigners)
        }
    }

    pub(crate) fn rates(&self) -> fees::FeeRules {
        let r = &self.p.rules;
        fees::FeeRules::new(
            r.fee_resources
                .iter()
                .map(|(k, r)| {
                    (
                        *k,
                        chain_econ::fees::FeeResource {
                            kind: r.kind,
                            section_id: r.section_id,
                            target_per_slot: r.target_per_slot,
                            max_per_block: r.max_per_block,
                            min_base_fee: r.min_base_fee,
                            change_denominator: r.change_denominator,
                        },
                    )
                })
                .collect(),
        )
        .unwrap()
    }

    pub(crate) fn with_ready<R>(
        &self,
        bytes: &[u8],
        f: impl FnOnce(&Env<'_>, &Admitted, FeeStep<'_>, &dyn RosterLists, &[[u8; 20]]) -> R,
    ) -> R {
        self.run_at(&self.s, bytes, f)
    }

    pub(crate) fn evaluate(&self, v: &dyn StateView, bytes: &[u8]) -> TxOutcome {
        self.run_at(v, bytes, |env, a, step, rosters, co| {
            let outcome = if crate::ordered::needs_in(a, &env.params.rules) {
                self.ordered(v, env, a, co, &step)
            } else {
                tx::execute_charged_in(v, env, rosters, a, co, &[], &step).unwrap()
            };
            if let TxOutcome::Executed(ref result) = outcome {
                let (bp, wp) = step.block.fee_rules.txs_base_fees(&step.block.base_fees).unwrap();
                let charge = result.fee.as_ref().unwrap();
                assert_eq!(charge.charge, bp * bytes.len() as u128 + wp * u128::from(result.ru_used));
                assert_eq!(charge.charge + charge.refund, step.terms().unwrap().reserve());
                if result.code != 0 {
                    assert_eq!(result.handler_bytes, 0);
                }
            }
            outcome
        })
    }

    pub(crate) fn submit(&mut self, bytes: &[u8]) -> tx::Executed {
        let a = envelope::admit(bytes, &self.p.rules).unwrap();
        let rec = Recorder::new(&self.s);
        let actual = self.evaluate(&rec, bytes);
        let TxOutcome::Executed(result) = actual else { panic!("{:04x} {actual:?}", a.tx.op_type) };
        let mut touched = rec.keys();
        touched.extend(result.diff.keys().cloned());
        let (app, reg) = self.s.roots();
        let proof = self.s.witness(&touched).encode_witness();
        let mut state = State::decode_witness(&proof, &app, &reg).unwrap();
        assert_eq!(self.evaluate(&state, bytes), TxOutcome::Executed(result.clone()));
        state.apply(&result.diff).unwrap();
        let mut next = self.s.fork();
        next.apply(&result.diff).unwrap();
        assert_eq!(next.roots(), state.roots());
        let pool =
            |s: &State| money::balance(s, HolderKind::System, &fees::fee_pool(), &self.p.rules.currency_asset).unwrap();
        let fee = result.fee.as_ref().unwrap().charge;
        assert_eq!(pool(&next), pool(&self.s) + fee);
        assert!(fee > 0);
        if matches!(a.tx.op_type, 0x1020 | 0x1103 | 0x1112 | 0x1113 | 0x1114 | 0x1136) {
            self.reopen(bytes, &result);
            use chain_tx::hash::hex;
            let (post_app, post_reg) = state.roots();
            println!(
                "ROOT|{:04X}|{:04X}|{}|{}|{}|{}|{}|{}|{}|{}",
                a.tx.op_type,
                result.code,
                hex(&a.tx_id),
                self.height,
                hex(&app),
                hex(&reg),
                hex(&post_app),
                hex(&post_reg),
                touched.len(),
                result.diff.len()
            );
            println!(
                "SEEN|{:04X}|{}|{:04X}|{}|{}|{}",
                a.tx.op_type,
                a.tx.op_version,
                result.code,
                hex(&a.tx_id),
                fee,
                self.height
            );
            self.check_wallet_record(&a, bytes, &touched, &result);
        }
        self.append(next, Some((bytes.to_vec(), result.clone())));
        result
    }

    fn reopen(&self, bytes: &[u8], out: &tx::Executed) {
        use chain_state::{state::Diff, store::FileStore};
        use std::{
            fs,
            sync::atomic::{AtomicUsize, Ordering},
        };
        static COUNT: AtomicUsize = AtomicUsize::new(0);
        let root = std::env::temp_dir();
        let dir =
            root.join(format!("champion-replay-{}-{}", std::process::id(), COUNT.fetch_add(1, Ordering::Relaxed)));
        fs::create_dir(&dir).unwrap();
        let raw = read_back(&dir, bytes, out);
        let bytes = raw.as_slice();
        let seed: Diff = self.s.entries().unwrap().into_iter().map(|(k, v)| (k, Some(v))).collect();
        FileStore::open(&dir).unwrap().commit(self.height - 1, &seed).unwrap();
        let mut db = FileStore::open(&dir).unwrap();
        assert_eq!(db.state().roots(), self.s.roots());
        assert_eq!(self.evaluate(db.state(), bytes), TxOutcome::Executed(out.clone()));
        let prepared = db.state().prepare(out.diff.clone()).unwrap();
        let roots = prepared.roots();
        db.commit_prepared(self.height, prepared).unwrap();
        db.compact().unwrap();
        drop(db);
        let db = FileStore::open(&dir).unwrap();
        assert_eq!(db.height(), Some(self.height));
        assert_eq!(db.cut_bytes(), 0);
        assert_eq!(db.state().roots(), roots);
        assert_eq!(
            self.evaluate(db.state(), bytes),
            TxOutcome::Inadmissible(chain_tx::codes::Reject::header(chain_tx::codes::NONCE, 7))
        );
        assert_eq!(db.state().roots(), roots);
        drop(db);
        assert_eq!(dir.canonicalize().unwrap().parent(), Some(root.canonicalize().unwrap().as_path()));
        for entry in fs::read_dir(&dir).unwrap() {
            let e = entry.unwrap();
            assert!(e.file_type().unwrap().is_file());
            fs::remove_file(e.path()).unwrap();
        }
        fs::remove_dir(dir).unwrap();
    }

    pub(crate) fn slot(&self) -> u64 {
        schedule().slot_at_ms(self.now).unwrap()
    }
    pub(crate) fn at(&mut self, slot: u64) {
        self.now = schedule().slot_start_ms(slot).unwrap();
        assert!(self.blocks.last().is_none_or(|b| b.point.time_ms < self.now));
    }

    pub(crate) fn append(&mut self, mut state: State, tx: Option<(Vec<u8>, tx::Executed)>) {
        let slot = self.slot();
        let epoch = schedule().epoch(slot).unwrap();
        let rules = self.clock.rules_at(slot).unwrap();
        let parent_root = self.blocks.last().map_or([7; 32], |r| r.point.root);
        let mut sections = vec![];
        let mut body = vec![];
        let mut results = vec![];
        let mut size = 0;
        let admitted = tx.as_ref().map(|(bytes, out)| {
            let a = envelope::admit(bytes, rules).unwrap();
            let root = list_root("6529.BodySection.v1", &[a.tx.tx_leaf(&a.tx_id)]);
            sections.push((6, root));
            body.push(Abi::tagged("6529.BodySectionLeaf.v1").uint(6).bytes32(&root).hash());
            results.push(
                Abi::tagged("6529.TxResult.v1")
                    .bytes32(&a.tx_id)
                    .uint(out.code.into())
                    .uint(out.detail.into())
                    .uint(out.fee.as_ref().unwrap().charge)
                    .uint(out.ru_used.into())
                    .hash(),
            );
            size = bytes.len().try_into().unwrap();
            a
        });
        let i = VALIDATORS.start;
        let key = secret(i).sk_to_pk().compress();
        let reveal = sign(i, &randao::digest(&NET, epoch));
        assert!(randao::verify_reveal(&Verifier, &NET, epoch, &key, &reveal));
        let old = chain_state::randao::state(&state).unwrap();
        let mix = randao::next_mix(&old.mix, &reveal);
        chain_state::randao::block_end(&mut state, epoch, &mix, epoch.saturating_sub(512)).unwrap();
        let (app_state_root, registration_root) = state.roots();
        let day = schedule().cycle_day(slot).unwrap() as u32;
        let roster_root = typed::get::<typed::Roster, _>(&state, &keys::roster(day)).unwrap().roster_root;
        let fields = StateCommitment {
            network_id: NET,
            rule_version: rules.version,
            height: self.height,
            native_time: self.now,
            epoch,
            app_state_root,
            registration_root,
            roster_root,
            rule_schedule_root: schedule_root(self.clock.activated(slot)),
            ..Default::default()
        };
        let mut header = SignedBlockHeader {
            network_id: NET,
            rule_version: rules.version,
            height: self.height,
            slot,
            parent_root,
            proposer_key_id: validator_key_id(&key),
            randao_reveal: reveal,
            state_commitment: fields.hash(),
            body_root: list_root("6529.BodyRoot.v1", &body),
            results_root: list_root("6529.TxResults.v1", &results),
            body_bytes: size,
            body_encoding: 0,
            resources: vec![],
            signature: [0; 96],
        };
        header.signature = sign(i, &header.proposal_digest(&NET));
        assert!(matches!(
            Verifier.verify_sum(&header.proposal_digest(&NET), &key, &header.signature),
            crate::consensus::Counted::Verifies
        ));
        let list = admitted.as_ref().filter(|a| matches!(a.op, Op::ChampionList(_))).map(|a| {
            self.timeline(|t| {
                let code = tx.as_ref().unwrap().1.code;
                t.replay_list(&self.store, &header, 0, a, code, &Verifier).unwrap()
            })
        });
        let point = self.archive.append(&header, &fields).unwrap();
        self.s = state.fork();
        self.blocks.push(Row { header, point, fields, state, sections, tx, list });
        self.height += 1;
        self.at(slot + 1);
    }

    pub(crate) fn empty(&mut self, slot: u64) {
        self.at(slot);
        self.append(self.s.fork(), None);
    }

    pub(crate) fn finalize(&mut self) {
        let target = self.blocks.last().unwrap();
        let epoch = schedule().epoch(target.header.slot).unwrap();
        let epoch = epoch + u64::from(schedule().epoch_first_slot(epoch).unwrap() < target.header.slot);
        self.finalized = target.point.height;
        let mut next = self.s.fork();
        let cp = ChainCheckpoint { epoch, root: target.point.root };
        let f = Finality { finalized: cp, ..Default::default() };
        typed::put(&mut next, &keys::finality(), &f).unwrap();
        self.at(schedule().epoch_first_slot(epoch + 2).unwrap());
        self.append(next, None);
    }
}
