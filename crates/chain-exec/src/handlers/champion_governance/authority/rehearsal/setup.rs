use super::*;

fn fund(s: &mut State, p: &Params, i: u8) {
    let w = wallet(i);
    let id = [i; 32];
    let address = w.address();
    let who = Principal {
        kind: Principal::PERSON,
        status: Principal::ACTIVE,
        wallets: 1,
        anchor: address,
        created_height: 1,
        ..Default::default()
    };
    typed::put(s, &keys::principal(&id), &who).unwrap();
    typed::put(s, &keys::bound_at(&id, 0), &typed::BoundAt { address }).unwrap();
    typed::put(
        s,
        &keys::address_binding(&address),
        &typed::AddressBinding { principal_id: id, via: 1, ..Default::default() },
    )
    .unwrap();
    numbers::assign(s, numbers::kind::PRINCIPAL, &ZERO32, &id, 1).unwrap();
    crate::champions::prove(s, &address).unwrap();
    money::credit(s, HolderKind::Principal, &id, &p.currency_asset, 1000 * ONE).unwrap();
    money::credit(s, HolderKind::Address, &w.key_id(), &p.currency_asset, 1000 * ONE).unwrap();
}

fn electors(s: &mut State, first: u64, slot: u64) -> (Day, Store) {
    let mut rows: Vec<_> = VALIDATORS
        .map(|i| {
            let k = secret(i);
            let pubkey = k.sk_to_pk().compress();
            let key_id = validator_key_id(&pubkey);
            let owner = wallet(i);
            let d = pop_digest(&NET, &key_id, &owner.address());
            let pop = k.sign(&d, ::keys::bls::POP_DST, &[]).compress();
            assert!(Verifier.verify_pop(&d, &pubkey, &pop));
            RosterEntry { account: owner.key_id(), key_id, pubkey, weight: u64::from(i), active: true, first: false }
        })
        .collect();
    rows.sort_by_key(|row| row.key_id);
    let mut store = Store::default();
    let (top, w) = roster::sum_top(&rows.iter().map(roster::leaf).collect::<Vec<_>>()).unwrap();
    let n = rows.len() as u32;
    for d in schedule().cycle_day(first).unwrap()..=schedule().cycle_day(slot).unwrap() + 4 {
        let day = d as u32;
        let root = roster::root(day, n, &top, w, w, 0);
        let rec = typed::Roster { roster_root: root, top, keys: n, accounts: n, w, x: w, f: 0, flags: 0 };
        roster::verify_list(day, &rec, &rows).unwrap();
        typed::put(s, &keys::roster(day), &rec).unwrap();
        store.0.insert((day, root), rows.clone());
    }
    (Day(rows), store)
}

impl Lab {
    pub(super) fn new() -> Self {
        Self::genesis(false)
    }

    pub(super) fn genesis(counted: bool) -> Self {
        let sched = if counted {
            crate::handlers::champion_governance::draw_history::issuance::counted_schedule()
        } else {
            schedule()
        };
        let first = sched.entries()[18].activation_slot - 1;
        let slot = sched.entries()[19].activation_slot;
        let p = Params { epochs: EpochClock::of(sched).unwrap(), ..Params::new(sched.rules_at(slot).unwrap().clone()) };
        let mut s = State::new();
        let mut count = 0;
        for i in (40..=46).chain(VALIDATORS) {
            fund(&mut s, &p, i);
            count += 1;
        }
        let mut lists = HeldLists::new();
        if counted {
            // Synthetic complete import cursors, derived from the real schedule.
            for kind in crate::import::kinds() {
                let mut file_hash = ZERO32;
                let mut start_ms = 0;
                for row in sched.entries() {
                    if let Some((_, bytes)) = row.params.iter().find(|(key, _)| *key == kind.hash_key()) {
                        let file: B32 = bytes.as_slice().try_into().unwrap();
                        if file != file_hash {
                            file_hash = file;
                            start_ms = row.activation_time_ms;
                        }
                    }
                }
                if file_hash != ZERO32 {
                    kind.put_cursor(
                        &mut s,
                        &typed::IdentityImport { file_hash, count, next: count, start_ms, done_height: 2 },
                    )
                    .unwrap();
                }
            }
            let n = (sched.slot_start_ms(slot).unwrap() / DAY + 1) as u32;
            let voter = crate::tdh::TdhLeaf {
                wallet: wallet(44).address(),
                cid: [44; 32],
                identity_tdh: 37,
                wallet_tdh: 37,
                wallet_count: 1,
            };
            lists.insert(n, vec![voter], vec![]).unwrap();
            typed::put(&mut s, &keys::tdh_day(n), &lists.roots(n).unwrap().tdh_day()).unwrap();
            typed::put(&mut s, &keys::meta(), &typed::Meta { tdh_cycle_current: n }).unwrap();
        } else {
            typed::put(
                &mut s,
                &keys::identity_import(),
                &typed::IdentityImport {
                    file_hash: p.rules.import_file_hash,
                    count,
                    next: count,
                    start_ms: 0,
                    done_height: 2,
                },
            )
            .unwrap();
        }
        let (day, store) = electors(&mut s, first, slot);
        let mut lab = Self {
            s: State::new(),
            p,
            now: sched.slot_start_ms(first).unwrap(),
            height: 100,
            archive: Archive::new(sched).unwrap(),
            blocks: vec![],
            day,
            store: Weighted(store),
            finalized: 0,
            lists: std::sync::Arc::new(lists),
            ballot: None,
            clock: sched,
            setup: None,
        };
        let before = sched.epoch(first).unwrap() - 2;
        let f = Finality { finalized: ChainCheckpoint { epoch: before, root: [9; 32] }, ..Default::default() };
        typed::put(&mut s, &keys::finality(), &f).unwrap();
        chain_state::randao::anchor(&mut s, &randao::anchor_mix(&NET, &[3; 32])).unwrap();
        lab.append(s, None);
        lab.at(slot);
        lab
    }

    fn charter(&mut self, cid: Vec<u8>, daemon: bool) {
        let document = if let Some(terms) = self.ballot {
            terms.document(&NET, &FOUNDER, &self.p.currency_asset, &RECIPIENT, ONE, 5 * ONE).unwrap()
        } else {
            crate::handlers::champion_governance::decisions::actions::direct_document(
                &NET,
                &FOUNDER,
                &self.p.currency_asset,
                &RECIPIENT,
                ONE,
                5 * ONE,
            )
            .unwrap()
        };
        let constitution = if daemon {
            Abi::tagged("6529.ChampionStorageClock.v1").bytes32(&NET).bytes32(&ID).hash()
        } else {
            [4; 32]
        };
        let terms = ch::Charter {
            document,
            constitution,
            kind: 1,
            mutable: true,
            post_limit: 10,
            per_act: ONE,
            per_day: 5 * ONE,
            recipient: RECIPIENT,
            dissolve_at: self.now + 60 * DAY,
            destination: [46; 32],
            elector: [44; 32],
        };
        let charter_hash = terms.commitment();
        let cap = 50 * ONE;
        let digest = consent_digest(&NET, &ID, &FOUNDER, &charter_hash, cap).unwrap();
        self.send(
            FOUNDER,
            Op::ChampionCreate(ChampionCreate {
                champion: ID,
                charter_hash,
                daily_out_cap: cap,
                consent: wallet(ID[0]).sign(&digest).to_vec(),
            }),
        );
        let reveal = Op::from_value(
            ch::CHARTER,
            &Struct(vec![
                Value::b32(&ID),
                Uint(0),
                Value::b32(&terms.document),
                Value::b32(&terms.constitution),
                Uint(terms.kind.into()),
                Bool(terms.mutable),
                Uint(terms.post_limit.into()),
                Uint(terms.per_act),
                Uint(terms.per_day),
                Value::b32(&terms.recipient),
                Uint(terms.dissolve_at.into()),
                Value::b32(&terms.destination),
                Value::b32(&terms.elector),
            ]),
        )
        .unwrap();
        self.send(FOUNDER, reveal);
        self.send(ID, Op::StoreRootSet(StoreRootSet { store: 0, flags: 0, version: 1, cid, size_bytes: 32 }));
    }

    pub(crate) fn register_provider(&mut self, i: u8, key: &SessionKey) {
        use chain_tx::ai_ops::{self as ai, ProviderRegister, ServingGrant, ServingGrantOwn};
        let w = wallet(i);
        let account = w.address();
        let pk = key.public_key();
        let post_before = self.now + 3_600_000;
        let register = Op::ProviderRegister(ProviderRegister {
            offers: ai::offer::VM,
            classes: 0,
            doc_cid: vec![],
            doc_hash: ZERO32,
            contact: vec![[&[0xbd, 0x03][..], &[i; 32], &[0, 0, 3, 0x11, 0xb1]].concat()],
        });
        let grant = Op::ServingGrant(ServingGrant::Own(ServingGrantOwn {
            account,
            auth_version: 1,
            keys: vec![pk],
            key_count: 1,
            key_proofs: vec![key.sign(&ai::pop_digest(&NET, &pk, &account)).to_vec()],
            post_before,
            post_before_seconds: ai::secs(post_before),
        }));
        let bond = Op::from_value(0x1006, &Struct(vec![Uint(ONE)])).unwrap();
        for op in [register, grant, bond] {
            let code = op.code();
            let bytes = self.signed_as(ZERO32, i, op);
            let out = self.submit(&bytes);
            assert_eq!(out.code, 0, "runner {code:04x}, detail {:08x}", out.detail);
        }
    }

    fn register_runner(&mut self) {
        self.register_provider(RUNNER[0], &service());
        self.at(schedule().slot_at_ms(self.now + 3 * 3_600_000).unwrap());
        let role = Op::from_value(ch::RUNNER, &Struct(vec![Value::b32(&ID), Uint(0), Bool(true)])).unwrap();
        self.send(RUNNER, role);
    }

    pub(super) fn enrol(&mut self, cid: Vec<u8>, daemon: bool) {
        self.charter(cid, daemon);
        self.register_runner();
        let slot = schedule().slot_at_ms((self.now / DAY + 1) * DAY).unwrap();
        self.at(slot);
        self.send(FOUNDER, Op::ChampionRelease(ck::ChampionRelease { champion: ID }));
        let draw = schedule().epoch(slot).unwrap() + 2;
        self.empty(schedule().epoch_first_slot(draw + 1).unwrap());
        self.finalize();
    }
}
