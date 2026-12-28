//! All setup is paid by the appropriate independent wallet. Every step
//! below becomes the sole transaction of one signed block.
use super::*;
use chain_tx::{
    champion_keys as ck, champion_lifecycle as ch,
    champions::{consent_digest, ChampionCreate, StoreRootSet},
    envelope::{self, SignedTx},
    ids,
    ops::{budget, BudgetLimit, CapabilityGrant, Op, GRANTEE_KEY},
    schema::Value::{self, Bool, Struct, Uint},
    Rules, TxHeader,
};

impl Chain {
    pub(super) fn next_ms(&self) -> u64 {
        self.sched().slot_start_ms(self.next_slot()).unwrap()
    }
    pub(super) fn next_rules(&self) -> &Rules {
        self.sched().rules_at(self.next_slot()).unwrap()
    }

    // The original grants authorize unbound validator addresses. A
    // committee endorser must also have a live, non-recused PERSON
    // identity. Create it on this branch before soliciting approvals.
    pub(super) fn identify(&mut self) {
        for i in VALIDATORS {
            let address = wallet(i).address();
            assert!(chain_exec::bindings::binding_of(self.state(), &address).unwrap().is_none());
            let op = Op::IdentityCreate(chain_tx::ops::IdentityCreate {
                legacy_id: [0; 16],
                handle: String::new(),
                profile_doc_cid: vec![],
            });
            self.paid(self.signed_as(ZERO32, i, op));
            let bound = chain_exec::bindings::binding_of(self.state(), &address).unwrap().unwrap();
            let person = typed::get::<Principal, _>(self.state(), &keys::principal(&bound.principal_id)).unwrap();
            assert_eq!((person.kind, person.status, person.anchor), (Principal::PERSON, Principal::ACTIVE, address));
        }
    }

    pub(super) fn header(&self, principal: B32, key_id: B32) -> TxHeader {
        TxHeader {
            rule_version: self.next_rules().version,
            principal,
            key_id,
            key_type: 1,
            nonce: nonce::expected(self.state(), &principal, &key_id, 0).unwrap(),
            not_before: self.next_ms(),
            expires_at: self.next_ms() + 120_000,
            fee_mode: 3,
            max_fee: MAX_FEE,
            max_work: self.next_rules().max_tx_work,
            ..Default::default()
        }
    }

    pub(super) fn signed(&self, who: B32, op: Op) -> Vec<u8> {
        self.signed_as(who, who[0], op)
    }

    pub(super) fn signed_as(&self, who: B32, signer: u8, op: Op) -> Vec<u8> {
        let w = wallet(signer);
        let mut tx = SignedTx {
            network_id: NET,
            header: self.header(who, w.key_id()),
            op_type: op.code(),
            op_version: op.version(),
            body: op.to_value(),
            signatures: vec![],
        };
        tx.signatures.push(w.entry(&tx.tx_id().unwrap()));
        tx.encode().unwrap()
    }

    pub(super) fn paid(&mut self, bytes: Vec<u8>) -> B32 {
        let tx = envelope::admit(&bytes, self.next_rules()).unwrap();
        let result = self.submit(bytes);
        assert_eq!(
            (result.tx_id, result.code),
            (tx.tx_id, 0),
            "paid {:04x}.{} slot {} detail {:08x}",
            tx.tx.op_type,
            tx.tx.op_version,
            self.slot(),
            result.detail
        );
        assert!(result.fee_paid > 0 && result.ru_used > 0);
        eprintln!(
            "BLOCK_PAYMENT|{:04X}|{}|{}|{}|{}|{}",
            tx.tx.op_type,
            tx.tx.op_version,
            self.slot(),
            self.height(),
            result.fee_paid,
            result.ru_used
        );
        tx.tx_id
    }

    fn send(&mut self, who: B32, op: Op) -> B32 {
        self.paid(self.signed(who, op))
    }

    fn charter(&mut self, cid: Vec<u8>, daemon: bool, document: B32) {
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
            dissolve_at: self.next_ms() + 60 * DAY,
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

    pub(super) fn register_provider(&mut self, i: u8, key: &SessionKey) {
        use chain_tx::ai_ops::{self as ai, ProviderRegister, ServingGrant, ServingGrantOwn};
        let w = wallet(i);
        let account = w.address();
        let pk = key.public_key();
        let post_before = self.next_ms() + 3_600_000;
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
            let bytes = self.signed_as(ZERO32, i, op);
            self.paid(bytes);
        }
    }

    fn register_runner(&mut self) {
        self.register_provider(RUNNER[0], &service());
        self.advance(self.sched().slot_at_ms(self.next_ms() + 3 * 3_600_000).unwrap() - 1);
        let role = Op::from_value(ch::RUNNER, &Struct(vec![Value::b32(&ID), Uint(0), Bool(true)])).unwrap();
        self.send(RUNNER, role);
    }

    pub(super) fn release(&mut self, cid: Vec<u8>, daemon: bool) -> u64 {
        assert!(actions::store_profile(self.next_rules()));
        let document = draft::document(&FOUNDER, &self.next_rules().currency_asset, &RECIPIENT, ONE, 5 * ONE);
        self.release_with(cid, daemon, document)
    }

    pub(super) fn release_with(&mut self, cid: Vec<u8>, daemon: bool, document: B32) -> u64 {
        self.charter(cid, daemon, document);
        self.register_runner();
        let release = self.sched().slot_at_ms((self.next_ms() / DAY + 1) * DAY).unwrap();
        self.advance(release - 1);
        self.send(FOUNDER, Op::ChampionRelease(ck::ChampionRelease { champion: ID }));
        assert_eq!(self.slot(), release);
        release
    }

    pub(super) fn list(&mut self, d: &First, step: u8, digest: B32) -> (B32, B32) {
        let index = u32::from(step - 1);
        let day = self.sched().cycle_day(self.slot() + 1).unwrap() as u32;
        let roster = typed::get::<typed::Roster, _>(self.state(), &keys::roster(day)).unwrap();
        let row = self.timeline(|_, store| store.entry(day, &roster.roster_root, index).unwrap());
        let sender = owner(&row.pubkey);
        assert_eq!(row.account, wallet(sender).key_id());
        let mut body = ck::ChampionList {
            champion: ID,
            term: d.term,
            attempt: 0,
            step,
            turn: if step == 1 { 0 } else { 64 },
            seat_table: d.table,
            digest,
            mark: 0,
            seats: vec![255; 4],
            out: if step == 1 { vec![0; d.holders.len().div_ceil(8)] } else { vec![] },
            sender_day: day,
            sender_index: index,
            endorsers: draft::bits(d),
            signature: vec![],
        };
        let hash = ck::list_digest(&NET, &body);
        body.signature = aggregate(d, &hash).to_vec();
        let bytes = self.signed_as(ZERO32, sender, Op::ChampionList(Box::new(body)));
        let tx_id = self.paid(bytes);
        (tx_id, hash)
    }

    pub(super) fn grant(&mut self, outcome: champion_keys::dkg::Outcome) -> (B32, u64) {
        self.grant_at(outcome, 0)
    }

    pub(super) fn grant_at(&mut self, outcome: champion_keys::dkg::Outcome, not_before: u64) -> (B32, u64) {
        let key_id = ids::key_id(2, &outcome.group_key);
        let installed_ms = self.next_ms();
        let grant = Op::CapabilityGrant(CapabilityGrant {
            grantee_kind: GRANTEE_KEY,
            grantee: key_id,
            grantee_key_type: 2,
            grantee_public_key: outcome.group_key.to_vec(),
            ops: vec![ch::ACT],
            flags: 0,
            scopes: vec![],
            budgets: vec![BudgetLimit {
                kind: budget::FEE,
                asset_id: self.next_rules().currency_asset,
                limit: 200 * ONE,
            }],
            not_before,
            expires_at: self.next_ms() + 20 * DAY,
            accept_mode: 1,
        });
        let grant_id = ids::object_id(&self.send(ID, grant), 0, ids::kind::CAPABILITY);
        (grant_id, installed_ms)
    }
}
