//! Signed appointments by a shared account. Only the first-chain rule
//! table and network ID admit this form of authority. All keys, times,
//! balances, genesis and the Ethereum starting point are test inputs.
use super::*;
use chain_block::{anchor::Anchor, copy::match_bytes, frame};
use chain_exec::policy;
use chain_state::state::StateView;
use chain_tx::{
    champion_lifecycle as life, champions as ch, codes,
    hash::{hex, keccak256_parts},
    ids::{self, NETWORK_ID_CHAIN_1 as FIRST},
    ops::{BalanceTransfer, RECIPIENT_PRINCIPAL},
    rules::FIRST_CHAIN_SWITCH_RULE_VERSION as SWITCH,
    schedule::{rule_entry, with_eth_start, Entry, TEST_ETH_START},
    shared::{class, node, Policy, PolicyMember, PolicyNode, MEMBER_WALLET},
};
#[path = "mandate/appointments.rs"]
mod appointments;
#[path = "mandate/blocks.rs"]
mod blocks;

const COIN: u128 = 10u128.pow(18);
const CAPITAL: u128 = 60 * COIN;
const REFUSED: u16 = 0x311d;
const SLOTS: u64 = 2880;
pub(crate) const OPEN: u64 = 18 * SLOTS;
pub(crate) const CHANGE: u64 = 19 * SLOTS;

// Schedule::new selects the original definitions. A new reader gets only
// the encoded entries and the independently chosen network ID.
pub(crate) fn calendar() -> Schedule {
    let r = Rules::v1(FIRST);
    let day = r.issuance_start_day;
    let mut rows = vec![Entry::new(1, r.params(), 0, u64::from(day) * DAY)];
    for v in 2..SWITCH {
        let prior = Schedule::new(rows.clone(), FIRST);
        assert_eq!(prior.check(), Vec::<String>::new());
        let row = rule_entry(&prior, v, Some(day + v - 1)).unwrap();
        rows.push(if v == 13 { with_eth_start(row, &TEST_ETH_START) } else { row });
    }
    let s = Schedule::new(rows, FIRST);
    assert_eq!(s.check(), Vec::<String>::new());
    // This calendar ends at the last ordinary entry. The currency
    // switch has a rule definition but no schedulable entry here.
    assert_eq!(s.entries().last().unwrap().rule_version, 21);
    assert!(rule_entry(&s, SWITCH, Some(day + SWITCH - 1)).is_err());
    for (i, row) in s.entries().iter().enumerate() {
        let rule = s.rules(i).unwrap();
        assert_eq!(row.activation_slot, i as u64 * SLOTS);
        assert_eq!(rule.version, i as u32 + 1);
        // The first chain opens the mandate one row before the additional actions.
        let opened = matches!(rule.version, 20 | 21);
        assert_eq!(actions::active(rule), opened);
        assert_eq!(rule.accepts_op(actions::FOLLOW, 1), opened);
        assert_eq!(rule.actions_since_ms, if opened { u64::from(day + 19) * DAY } else { 0 });
        assert!(!rule.private_base_19() && !rule.private_full_19());
        assert_eq!(rule.accepts_op(life::MANDATE, 2), rule.version >= 19);
        assert_eq!(rule.currency_asset, ids::asset_fake6529());
    }
    s
}

pub(crate) fn anchor(s: &Schedule) -> Anchor {
    let mut a = genesis(s);
    let params = Params::lone(s.rules_at(0).unwrap().clone());
    people(&mut a.state, &params, 8);
    (a.commitment.app_state_root, a.commitment.registration_root) = a.state.roots();
    a.header = chain_block::anchor::anchor_header(&params.rules, &a.commitment.hash());
    a.root = chain_block::roots::block_root(&a.header);
    a.chain_activation_id = chain_block::roots::chain_activation_id(&params.network_id, &a.root);
    a
}

struct History<'a> {
    first: Chain,
    second: Chain,
    observe: &'a mut dyn FnMut(&Chain, &[u8]),
    counts: [u32; 2],
    fees: u128,
}

impl History<'_> {
    fn label(&self) -> &'static str {
        match self.rules().network_id {
            FIRST => "MANDATE_FIRST",
            actions::NET => "MANDATE_COMBINED",
            _ => panic!("unexpected test network"),
        }
    }
    fn next(&self) -> u64 {
        self.first.slot + 1
    }
    fn now(&self) -> u64 {
        self.first.sched.slot_start_ms(self.next()).unwrap()
    }
    fn rules(&self) -> &Rules {
        self.first.sched.rules_at(self.next()).unwrap()
    }
    fn cash(&self, principal: B32) -> u128 {
        money::balance(&self.first.state, HolderKind::Principal, &principal, &self.rules().currency_asset).unwrap()
    }
    fn raw(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.first.state.get(key).unwrap()
    }
    fn wallet(&mut self, i: u8, op: Op, amount: u128) -> B32 {
        let t = transaction(&self.first, self.next(), i, person(i), (op.code(), op.version()), op.to_value(), 0);
        self.pay(t, amount)
    }

    fn shared(&mut self) -> B32 {
        let mut members = [6, 7].map(|i| PolicyMember { kind: MEMBER_WALLET, id: addr(i) });
        members.sort_by_key(|m| m.id);
        let rule = |kind| {
            vec![
                PolicyNode::new(node::MEMBER, vec![], vec![0]),
                PolicyNode::new(node::MEMBER, vec![], vec![1]),
                PolicyNode::new(kind, vec![0, 1], vec![]),
            ]
        };
        let policy = Policy::from_rules(
            members.to_vec(),
            vec![(class::MONEY, rule(node::ANY)), (class::POLICY, rule(node::ALL))],
        );
        let tx = self.wallet(5, Op::SharedCreate(policy), 0);
        let account = object_id(&tx, 0, ids::kind::PRINCIPAL);
        assert_eq!(self.cash(account), 0);
        let payment = BalanceTransfer {
            asset_id: self.rules().currency_asset,
            amount: CAPITAL,
            recipient_kind: RECIPIENT_PRINCIPAL,
            recipient: account,
            memo: ZERO32,
        };
        self.wallet(5, Op::BalanceTransfer(payment), CAPITAL);
        assert_eq!(self.cash(account), CAPITAL);
        account
    }

    fn disclose(&mut self, account: B32) -> B32 {
        let r = self.rules();
        let document = keccak256_parts(&[
            b"6529/champion/shared-payment-policy/v1",
            &r.network_id,
            &person(1),
            &[2],
            &account,
            &r.currency_asset,
            &1u16.to_be_bytes(),
            &[0],
            &person(4),
            &COIN.to_be_bytes(),
            &(10 * COIN).to_be_bytes(),
        ]);
        let terms = life::Charter {
            document,
            constitution: ZERO32,
            kind: 4,
            mutable: true,
            post_limit: 10,
            per_act: COIN,
            per_day: 10 * COIN,
            recipient: person(4),
            dissolve_at: self.now() + 9 * DAY,
            destination: person(5),
            elector: person(3),
        };
        let text = life::TextOpening {
            founder_edits: true,
            donation_sale: [61; 32],
            dissolution_rule: [62; 32],
            sealed_opening: [63; 32],
            fixed_terms: [64; 32],
            original_text: [65; 32],
        };
        let cap = 200 * COIN;
        let draft = text.prepare(r.network_id, person(1), person(2), cap, terms).unwrap();
        let consent = wallet(2).sign(&draft.consent_digest()).to_vec();
        let charter_hash = draft.creation_hash();
        self.wallet(
            1,
            Op::ChampionCreate(ch::ChampionCreate { champion: person(2), charter_hash, daily_out_cap: cap, consent }),
            0,
        );
        let t = transaction(&self.first, self.next(), 1, person(1), (life::CHARTER, 1), draft.reveal(), 0);
        self.pay(t, 0);
        let saved = chain_exec::handlers::champion_lifecycle::current(&self.first.state, &person(2)).unwrap();
        assert_eq!((saved.version, saved.charter, saved.rules.recipient), (1, charter_hash, person(4)));
        charter_hash
    }
}

pub(crate) fn run(mut observe: impl FnMut(&Chain, &[u8])) {
    let s = calendar();
    let rows = encode_schedule_file(s.entries()).unwrap();
    let other = Schedule::new(decode_schedule_file(&rows).unwrap(), FIRST);
    let mut history = History::new(s, other, &mut observe);
    history.before(OPEN - 2);
    let account = history.shared();
    assert_eq!(history.next(), OPEN);
    let charter = history.disclose(account);
    history.appointments(account, charter);
    assert_eq!((history.first.height, history.first.slot), (241, CHANGE + 3));
    println!(
        "FIRST_MANDATE_HISTORY|{}|{}|{}|{}|{}|{}",
        history.first.height,
        history.first.slot,
        history.counts[0],
        history.counts[1],
        history.fees,
        hex(&history.first.root)
    );
}

pub(crate) fn combined(mut observe: impl FnMut(&Chain, &[u8])) -> Owned {
    let s = super::super::calendar();
    let rows = encode_schedule_file(s.entries()).unwrap();
    let other = Schedule::action_clock(decode_schedule_file(&rows).unwrap());
    let mut h = History::new(s, other, &mut observe);
    h.before(CHANGE - 2);
    let account = h.shared();
    let charter = h.disclose(account);
    assert_eq!((h.first.height, h.first.slot), (232, CHANGE + 1));
    h.closed(account, charter)
}
