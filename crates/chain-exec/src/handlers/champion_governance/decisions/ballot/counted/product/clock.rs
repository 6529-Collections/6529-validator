//! Private clock signer input. The sender reads the actual committee
//! and committed fee market before collecting the two signatures. This
//! helper cannot install a grant, open a vote or write a count.
use super::*;
use crate::{
    handlers::{champion_governance::decisions, champion_lifecycle::vote_terms::Terms},
    typed,
};
use chain_state::State;
use chain_tx::{
    actions::NET,
    champion_lifecycle::{self as ch, voted as wire},
    envelope::SignedTx,
    schedule::Schedule,
    schema::Value::{self, Bool, Bytes, List, Struct, Uint},
    Rules, TxHeader,
};

// Synthetic accounts shared with the retained-branch and signed block tests.
const FOUNDER: B32 = [40; 32];
const ID: B32 = [41; 32];
const RECIPIENT: B32 = [42; 32];
const RUNNER: B32 = [43; 32];
const POSTER: B32 = [45; 32];
const ONE: u128 = 1_000_000_000_000_000_000;
const DAY: u64 = 86_400_000;

pub struct Ballot {
    pub(super) d: Domain,
    pub funds: u128,
    pub bound: u64,
}

impl Ballot {
    pub fn id(&self) -> B32 {
        digest(&self.d).unwrap()
    }
    pub fn closes(&self) -> u64 {
        self.d.binding.closes
    }
    pub fn vault(&self) -> B32 {
        vault(&NET, &self.id())
    }
    pub fn observed(&self, s: &State) -> u64 {
        Cursor::read(s, &self.d, &self.id()).unwrap().tally.counts().1
    }
    pub fn weights(&self, s: &State) -> (u128, u128, u128) {
        Cursor::read(s, &self.d, &self.id()).unwrap().tally.clock_weights()
    }
    pub fn won(&self, s: &State) -> bool {
        matches!(Cursor::read(s,&self.d,&self.id()).unwrap().outcome,Decision::Winner(w) if w == self.d.action)
    }
}

fn terms(group: B32, r: &Rules) -> Terms {
    Terms::registered(group, 1, 1, Some(2 * u64::from(r.slot_ms)), Some(500), true, true).unwrap()
}

pub fn document(group: B32, r: &Rules) -> B32 {
    terms(group, r).document(&NET, &FOUNDER, &r.currency_asset, &RECIPIENT, ONE, 5 * ONE).unwrap()
}

fn rates(r: &Rules) -> fees::FeeRules {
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

pub struct Draft<'a> {
    pub schedule: &'a Schedule,
    pub group: B32,
    pub slot: u64,
    pub mask: Vec<u8>,
    pub stale: bool,
}

impl Draft<'_> {
    pub fn prepare(
        self,
        s: &State,
        header: TxHeader,
        pay: Option<(&Ballot, B32)>,
        at: impl FnOnce(u64) -> u64,
        runner: impl FnOnce(&B32) -> [u8; 64],
        authorize: impl FnOnce(&B32) -> [u8; 96],
    ) -> (SignedTx, Ballot) {
        let slot = self.slot;
        let now = self.schedule.slot_start_ms(slot).unwrap();
        let r = self.schedule.rules_at(slot).unwrap();
        assert!(chain_tx::actions::active(r));
        assert_eq!(header.not_before, now);
        let asset = r.currency_asset;
        let charter = terms(self.group, r);
        let (c, _) = decisions::previous(s, &ID, 1).unwrap().unwrap();
        let release = typed::get::<typed::ChampionRelease, _>(s, &keys::champion_release(&ID)).unwrap().time_ms;
        let installed = at(c.at.height);
        let grant = typed::get::<typed::Capability, _>(s, &keys::capability(&c.grant_id)).unwrap();
        let key = typed::get::<typed::ChampionTermKey, _>(s, &keys::champion_term_key(&ID, c.term)).unwrap();
        let (window, assignment) =
            session::terminal::series::history::fixture(&c, release, installed, &grant, &key).unwrap();
        let terms = charter.document(&NET, &FOUNDER, &asset, &RECIPIENT, ONE, 5 * ONE).unwrap();
        let policy = membership::ClosePolicy { terms, exclude_shared: true, exclude_champions: true }.commitment();
        let b = Value::b32;
        let (opens, closes, deadline, plan, funds, bound, vote, cut, mut h, phase) = if let Some((q, cut)) = pay {
            let d = &q.d;
            assert_eq!(
                (header.principal, header.key_id, header.key_type, header.auth_ref),
                (ID, c.key_id, 2, c.grant_id)
            );
            (
                d.binding.opens,
                d.binding.closes,
                d.binding.expires,
                d.plan,
                q.funds,
                q.bound,
                digest(d).unwrap(),
                cut,
                header,
                wire::PAY,
            )
        } else {
            let bound = counter_end(s).unwrap() + 4 * u64::from(r.section_cap(chain_tx::rules::SECTION_TXS).max_items);
            let rates = rates(r);
            let (bp, wp) = rates.txs_base_fees(&fees::base_fees_of(s, &rates).unwrap()).unwrap();
            let (plan, funds, _) = voted_funding_quote(r, POSTER, bound, slot + 2, slot + 10, bp, wp).unwrap();
            assert_eq!((header.principal, header.key_type), (POSTER, 1));
            (
                now,
                now + charter.duration_ms,
                self.schedule.slot_start_ms(slot + 10).unwrap(),
                plan,
                funds,
                bound,
                ZERO32,
                ZERO32,
                header,
                wire::OPEN,
            )
        };
        h.expires_at = deadline;
        let act = ch::Act {
            wake: opens / DAY,
            index: 0,
            kind: 1,
            recipient: RECIPIENT,
            amount: ONE,
            leaf: crate::handlers::champion_lifecycle::memory(s, &ID).unwrap(),
            runner: RUNNER,
            auditor: ZERO32,
            expires: deadline,
            mandate: 0,
        };
        let action = act.digest(&NET, &asset, &ID, 1);
        let winner = if pay.is_some() { action } else { ZERO32 };
        let row = Struct(vec![
            b(&ID),
            Uint(1),
            Uint(act.wake.into()),
            Uint(0),
            Uint(1),
            b(&RECIPIENT),
            Uint(ONE),
            b(&act.leaf),
            b(&RUNNER),
            b(&ZERO32),
            Uint(deadline.into()),
            Uint(0),
            Uint(0),
            Uint(0),
            Bytes(runner(&action).to_vec()),
            Bytes(vec![0; 64]),
        ]);
        let fee = Struct(vec![
            b(&asset),
            Uint(h.max_fee),
            Uint(h.max_work.into()),
            Uint(h.expires_at.into()),
            Uint(0),
            Uint(4096),
        ]);
        let mut mask = self.mask;
        mask.resize(16, 0);
        let mut body = vec![
            Uint(phase.into()),
            b(&[1; 32]),
            b(&action),
            b(&policy),
            b(&plan),
            b(&vote),
            b(&cut),
            b(&winner),
            b(&window.id),
            b(&assignment),
            Uint(window.ordinal.into()),
            Uint(window.starts.into()),
            Uint(window.ends.into()),
            Uint(opens.into()),
            Uint(closes.into()),
            Uint(deadline.into()),
            Uint(now.into()),
            Uint(deadline.into()),
            Uint(1),
            Uint(500),
            Uint(c.term.into()),
            Uint(c.revision.into()),
            b(&c.source),
            b(&c.roster_root),
            Uint((c.at.height - u64::from(self.stale)).into()),
            Uint(c.at.transaction.into()),
            List(vec![row]),
            fee,
            Bytes(mask),
            Bytes(vec![0; 96]),
            b(&charter.group),
            Uint(1),
            Bool(true),
            Bool(true),
            Uint(bound.into()),
        ];
        let source = wire::parse_draft(&Struct(body.clone())).unwrap().expect_source(&NET, &h);
        body[1] = b(&source);
        body[29] = Bytes(authorize(&source).to_vec());
        let tx = SignedTx {
            network_id: NET,
            header: h,
            op_type: ch::ACT,
            op_version: wire::VERSION,
            body: Struct(body),
            signatures: vec![],
        };
        let d = Domain {
            network: NET,
            binding: Binding { champion: ID, version: 1, source, op: ch::ACT, opens, closes, expires: deadline },
            action,
            policy,
            plan,
            kind: 1,
            mode: 1,
            quorum_bps: 500,
            ranked: vec![],
        };
        (tx, Ballot { d, funds, bound })
    }
}

/// The only values a volunteer can carry in the next count request.
/// Expected progress comes from branch recovery. Publication always goes
/// through a new transaction and through the node's own historical reads.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Next {
    pub vote: B32,
    pub cut: B32,
    pub index: u64,
    pub prior: B32,
    pub finished: bool,
}

impl Ballot {
    pub fn next(
        &self,
        s: &State,
        env: &crate::Env<'_>,
        roster: &dyn crate::consensus::RosterStore,
        probe: &[u8],
        archive: &ordinary::Recovery<'_>,
    ) -> Next {
        let r = &env.params.rules;
        assert!(crate::handlers::champion_governance::clock_drafts::imports::profile(r));
        let rosters = crate::consensus::slot::Committed::new(s, roster);
        let (a, signers, listed) = crate::tx::admit_listed(s, probe, r, &env.block, &chain_tx::sig::Native).unwrap();
        assert_eq!((a.tx.op_type, a.tx.op_version, a.tx.header.key_type), (0x1113, 1, 1));
        assert!(signers.cosigners.is_empty());
        let signed = crate::wallet_delegates::signed(s, r, &a, &listed).unwrap();
        let signer = crate::signer::resolve(s, &a, env.block.time_ms).unwrap();
        let meter = crate::meter::Meter::new(r.max_tx_work, 0, u64::from(r.state_ru_per_byte));
        let cx = Cx {
            header: &a.tx.header,
            tx_id: &a.tx_id,
            signer: &signer,
            block: &env.block,
            params: env.params,
            tdh: env.tdh,
            rosters: &rosters,
            meter: &meter,
            fee: None,
            entry_ordinal: env.entry_ordinal,
            cosigners: &signers.cosigners,
            signer_key: None,
            signed: &signed,
        };
        let p = ordinary::preview_count(s, &cx, &self.id(), archive).unwrap();
        let Expected { vote, cut, index, prior } = p.expected;
        Next { vote, cut, index, prior, finished: p.finished }
    }
}
