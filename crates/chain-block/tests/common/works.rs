//! Start with funded identities and empty books. Replay each signed work
//! and its later actions on two chains, then compare receipts and roots.
use super::*;
#[path = "work_actions.rs"]
mod actions_on_work;
#[path = "work_creators.rs"]
mod creators;
#[path = "work_funds.rs"]
mod funds;
#[path = "work_group.rs"]
mod group;
#[path = "work_titles.rs"]
mod titles;
use chain_block::frame::Invalid;
use chain_exec::{
    handlers::{
        beyond::{authority as auth, roles::records as life},
        nft,
    },
    typed::{Covenant, NftClass},
};
use chain_state::state::StateView;
use chain_tx::{
    beyond::authority::{self as wire, PartyIn},
    codes,
    ops::code,
};

pub(crate) fn accounts(s: &Schedule) -> chain_block::anchor::Anchor {
    funded(s, 7)
}

pub(crate) fn run(mut record: impl FnMut(&Chain, &[u8])) {
    let s = calendar();
    let other = Schedule::action_clock(decode_schedule_file(&encode_schedule_file(s.entries()).unwrap()).unwrap());
    let cut = s.entries().last().unwrap().activation_slot;
    let mut life = Story {
        label: "WORK",
        chain: Chain::anchored(s.clone(), accounts(&s)),
        other: Chain::anchored(other.clone(), accounts(&other)),
        observe: &mut record,
        ok: BTreeSet::new(),
        refused: BTreeSet::new(),
        calls: 0,
    };
    assert_eq!(life.chain.root, life.other.root);
    life.before(cut);
    assert!(!actions::active(s.rules_at(cut - 1).unwrap()));
    assert!(actions::active(s.rules_at(cut).unwrap()));
    life.two_signatures();
    life.subscriptions();
    life.work_actions();
    life.declared_minter();
    life.shared_minter();
    life.renew_and_settle();
    life.award();
    life.await_decision();
    let forms = chain_tx::beyond::VERSIONS.iter().map(|(op, _)| op);
    for op in chain_tx::beyond::DIRECT.iter().chain(forms) {
        assert!(life.ok.contains(op), "no successful {op:04X}");
        assert!(life.refused.contains(op), "no charged refusal for {op:04X}");
    }
    println!(
        "WORKS|{}|{}|{}|{}|{}",
        life.chain.height,
        life.calls,
        life.ok.len(),
        life.refused.len(),
        chain_tx::hash::hex(&life.chain.root)
    );
}

fn declaration(holder: u8, p: PartyIn) -> Value {
    let Op::WorkCreate(mut common) = work(addr(1)) else { unreachable!() };
    common.mutability = mutability::FROZEN;
    let mut fields = common.to_fields();
    fields[11] = L(vec![S(vec![N(1), N(holder.into()), N(0), N(1)]), S(vec![N(2), N(1), N(1), N(0)])]);
    fields.extend([N(1), N(0x03ff), L(vec![S(p.to_fields())])]);
    S(fields)
}

fn issue(w: B32, to: u8, n: u64, a: Value) -> Value {
    let Op::NftMint(data) = mint(w, 1, addr(to), n) else { unreachable!() };
    let mut fields = data.to_fields();
    fields.push(a);
    S(fields)
}

impl Story<'_> {
    fn checked(&mut self, i: u8, op: (u16, u16), body: Value, rc: u16) -> B32 {
        self.checked_flow(i, op, body, rc, (0, 0))
    }

    fn checked_flow(&mut self, i: u8, op: (u16, u16), body: Value, rc: u16, movement: (u128, u128)) -> B32 {
        let principal = if chain_tx::devnet::row(op.0).is_some_and(|r| r.wallet) { ZERO32 } else { person(i) };
        let order = transaction(&self.chain, self.next(), i, principal, op, body, rc);
        self.submit(order, movement)
    }

    fn submit(&mut self, order: Order, movement: (u128, u128)) -> B32 {
        let principal =
            if chain_tx::devnet::row(order.code).is_some_and(|r| r.wallet) { ZERO32 } else { person(order.signer) };
        self.submit_signed(order, principal, movement)
    }

    fn work_at(&self, w: B32) -> Work {
        typed::get(&self.chain.state, &keys::work(&w)).unwrap()
    }

    fn drafted(&mut self, holder: u8, party: PartyIn) -> B32 {
        let tx = self.checked(1, (code::WORK_CREATE, 2), declaration(holder, party.clone()), 0);
        let w = object_id(&tx, 0, chain_tx::ids::kind::WORK);
        let stored = auth::terms(&self.chain.state, &w).unwrap();
        assert_eq!((stored.profile, stored.features), (1, 0x03ff));
        assert_eq!(stored.parties, [auth::Party::from(&party)]);
        assert_eq!(self.work_at(w).status, Work::DRAFT);
        let covenant: Covenant = typed::get(&self.chain.state, &keys::covenant(&w)).unwrap();
        assert_eq!(covenant.powers[0].reference, uint_word(1));
        w
    }

    fn numbered(&mut self, w: B32) {
        let Op::ClassAdd(mut data) = class(w, false) else { unreachable!() };
        data.numbering = numbering::AT_MINT;
        self.checked(1, (code::CLASS_ADD, 1), S(data.to_fields()), 0);
    }

    pub(super) fn extended(w: B32) -> Vec<Value> {
        let S(mut fields) = terms(w, false, false) else { unreachable!() };
        assert_eq!(fields.len(), 41);
        fields.resize(75, N(0));
        fields[49] = N(255);
        fields[54] = S(vec![N(0), z(), N(0), N(0), N(0), N(0)]);
        fields[58] = wire::empty();
        fields[68] = L(vec![]);
        fields[70] = z();
        fields[74] = L(vec![]);
        fields
    }

    fn serial(w: B32) -> Vec<Value> {
        let mut fields = Self::extended(w);
        fields[1] = N(16);
        fields[3] = N(chain_tx::beyond::classes::SERIAL.into());
        fields[4] = N(0);
        fields[17] = N(2);
        fields[52] = N(DAY.into());
        fields[53] = N(2);
        fields
    }

    fn limited(&mut self, w: B32, supply: u8) {
        let op = (code::CLASS_ADD, 3);
        let mut fields = Self::extended(w);
        fields[52] = N(DAY.into());
        fields[53] = N(2);
        let key = life::class_life(&w, 1);
        // A fixed class cannot use perMintMax. This refusal predates
        // charging even though the body and signature both decode.
        let mut malformed = fields.clone();
        malformed[17] = N(2);
        let c = &self.chain;
        let slot = self.next();
        let signed = transaction(c, slot, 1, person(1), op, S(malformed), codes::FIELD_RULE);
        let roots = c.state.roots();
        let rejected = c.draft(slot, Body { txs: vec![signed.bytes], ..Body::default() });
        let Invalid::Tx { reject, .. } = invalid_of(c.run_draft(&rejected)) else { panic!("expected a class refusal") };
        assert_eq!(reject, codes::Reject::field(codes::FIELD_RULE, 18, 0));
        assert_eq!(c.state.roots(), roots);
        if supply == chain_tx::beyond::classes::SERIAL {
            fields = Self::serial(w);
        } else {
            assert_eq!(supply, supply::FIXED);
        }
        self.checked(2, op, S(fields.clone()), codes::NOT_AUTHORIZED_FOR_OBJECT);
        // This work has no authority to declare terms of expiry.
        fields[41] = N(1);
        self.checked(1, op, S(fields.clone()), 0x3801);
        assert_eq!(self.work_at(w).class_count, 0);
        assert!(self.chain.state.get(&key).unwrap().is_none());
        fields[41] = N(0);
        let now = self.time();
        self.checked(1, op, S(fields), 0);
        let row = life::load::<life::ClassLife>(&self.chain.state, &key).unwrap().unwrap();
        assert_eq!((row.period_ms, row.max_per_period, row.period_anchor_ms), (DAY, 2, now));
    }

    fn approval(&self, w: B32, answer: u8) -> Vec<Value> {
        CreatorAccept {
            work_id: w,
            manifest_hash: MANIFEST,
            class_count: self.work_at(w).class_count,
            floor: floor::ALWAYS_RECORDED,
            accept: answer,
        }
        .to_fields()
    }

    fn publish(&mut self, w: B32) {
        self.checked(1, (code::CREATOR_ACCEPT, 2), self.approved_draft(w), 0);
        assert_eq!(self.work_at(w).status, Work::OPEN);
    }

    fn declared_minter(&mut self) {
        let missing = declaration(5, PartyIn { kind: 2, reference: [0x77; 32], ..Default::default() });
        let balance = |c: &Chain| {
            money::balance(&c.state, HolderKind::Address, &addr(1), &c.sched.rules_at(c.slot).unwrap().currency_asset)
                .unwrap()
        };
        let before = balance(&self.chain);
        let tx = self.checked(1, (code::WORK_CREATE, 2), missing, codes::NOT_FOUND);
        let failed = object_id(&tx, 0, chain_tx::ids::kind::WORK);
        assert_eq!(balance(&self.chain), before);
        for key in [keys::work(&failed), keys::covenant(&failed), auth::terms_key(&failed)] {
            assert!(self.chain.state.get(&key).unwrap().is_none());
        }
        let w = self.drafted(9, PartyIn { kind: 1, reference: person(2), ..Default::default() });
        let fee = self.chain.sched.rules_at(self.chain.slot).unwrap().work_create_fee;
        assert_eq!(balance(&self.chain) + fee, before);
        self.limited(w, chain_tx::beyond::classes::SERIAL);
        let op = (code::NFT_MINT, 2);
        let request = issue(w, 3, 2, wire::empty());
        self.checked(2, op, request.clone(), codes::WORK_NOT_OPEN);
        self.publish(w);
        self.checked(1, (code::NFT_MINT, 1), mint(w, 1, addr(3), 2).to_value(), codes::BAD_ENUM);
        self.checked(1, op, request.clone(), codes::POWER_NOT_HELD);
        assert!(self.chain.state.get(&keys::unit(&w, 1, 1)).unwrap().is_none());
        self.checked(2, op, request, 0);
        self.checked(2, op, issue(w, 3, 1, wire::empty()), 0x380d);
        let row = life::load::<life::ClassLife>(&self.chain.state, &life::class_life(&w, 1)).unwrap().unwrap();
        assert_eq!(row.period_minted, 2);
        for n in 1..=2 {
            assert_eq!(self.unit(w, 1, n).holder, addr(3));
        }
        let class: NftClass = typed::get(&self.chain.state, &keys::nft_class(&w, 1)).unwrap();
        assert_eq!(class.minted, 2);
        let holding: Holding = typed::get(&self.chain.state, &keys::holding(&w, 1, &addr(3))).unwrap();
        assert_eq!(holding.quantity, 2);
    }
}
