//! Voted ACT payment at the exact ordered entry. Neither a stored ballot
//! nor a fee envelope carries a payment permission on its own.
mod economic;
use super::*;
use crate::handlers::champion_governance::decisions::{self, fees::aggregate::Before, Point, Request};
use crate::ordered::Evidence;
use chain_tx::champion_lifecycle::{self as lifecycle, voted as wire};
pub(crate) use economic::{economic, wallet_economic};

fn ensure(ok: bool) -> Result<(), Fail> {
    require(ok, codes::FIELD_RULE)
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Site {
    generation: u64,
    step: B32,
    branch: B32,
    parent: B32,
    body: B32,
    txs: B32,
    index: u16,
    height: u64,
    time: u64,
    work: u64,
}

impl Site {
    fn at(e: &Evidence<'_>) -> Result<Self, Fail> {
        ensure(
            e.generation != 0
                && e.branch != ZERO32
                && e.step != ZERO32
                && e.parent != ZERO32
                && e.from < e.to
                && usize::from(e.item) == e.prior.len()
                && !e.base.is_witness(),
        )?;
        Ok(Self {
            generation: e.generation,
            step: e.step,
            branch: e.branch,
            parent: e.parent,
            body: e.body,
            txs: e.txs,
            index: e.item,
            height: e.parent_height.checked_add(1).ok_or_else(invariant)?,
            time: e.schedule.slot_start_ms(e.to).ok_or_else(invariant)?,
            work: e.prior_ru,
        })
    }

    fn position(self, tx: B32, roots: (B32, B32)) -> Position {
        Position {
            parent: self.parent,
            branch: self.branch,
            item: self.index,
            tx,
            height: self.height,
            at: self.time,
            roots,
            stage: Stage::BeforeEnvelope,
        }
    }
}

// A routing handle, not an authorization. The ordered driver supplies the
// exact admitted item and a freshly materialized transaction prefix.
#[must_use]
pub(crate) struct Terminal<'a> {
    item: &'a Admitted,
    site: Site,
}

pub(crate) struct Inputs<'a> {
    item: &'a Admitted,
    site: Site,
    state: &'a State,
    evidence: &'a Evidence<'a>,
}

pub(crate) fn bind<'a>(e: &Evidence<'_>, item: &'a Admitted) -> Result<Terminal<'a>, Fail> {
    let h = &item.tx.header;
    ensure(
        item.tx_id != ZERO32
            && item.tx.op_type == lifecycle::ACT
            && item.op.code() == item.tx.op_type
            && item.tx.op_version == wire::VERSION
            && item.op.version() == wire::VERSION
            && item.tx.signatures.len() == 1
            && h.key_type == 2
            && h.key_id != ZERO32
            && h.auth_ref != ZERO32
            && h.principal != ZERO32
            && h.fee_mode == 3
            && h.sponsor_ref == ZERO32
            && h.tip_per_ru == 0,
    )?;
    let b = wire::parse(&item.tx.body).map_err(Fail::Rule)?;
    ensure(b.phase == wire::PAY && h.principal == b.champion)?;
    Ok(Terminal { item, site: Site::at(e)? })
}

impl Terminal<'_> {
    pub(crate) fn accepts(&self, item: &Admitted) -> bool {
        std::ptr::eq(self.item, item)
    }

    pub(crate) fn inputs<'b>(&'b self, e: &'b Evidence<'b>, s: &'b State) -> Result<Inputs<'b>, Fail> {
        ensure(!s.is_witness() && self.site == Site::at(e)?)?;
        Ok(Inputs { item: self.item, site: self.site, state: s, evidence: e })
    }
}

// PAY must bind both the funded count and this fresh payment. The digest
// of a fresh wake is not the original winning action's digest.
pub(in super::super) fn current(network: B32, height: u64, item: u16, body: &wire::Body) -> Result<Action, Fail> {
    let [proof] = body.proofs.as_slice() else {
        return Err(Fail::field(codes::FIELD_RULE, 0));
    };
    let act = &proof.act;
    let digest = act.digest(&network, &body.asset, &body.champion, body.version);
    ensure(
        body.phase == wire::PAY
            && digest != ZERO32
            && body.authority_height < height
            && act.kind == 1
            && act.mandate == 0
            && act.amount != 0
            && act.runner != ZERO32
            && act.auditor == ZERO32
            && proof.auditor_key == 0
            && proof.auditor_sig == [0; 64],
    )?;
    let request = Request {
        network,
        champion: body.champion,
        digest,
        version: body.version,
        source: body.source,
        at: Point { height, transaction: u32::from(item), ordinal: 0 },
        authority_at: Point { height: body.authority_height, transaction: body.authority_item, ordinal: 0 },
        committee_source: body.committee_source,
        term: body.term,
        revision: body.revision,
        roster_root: body.roster_root,
        wake: act.wake,
        index: act.index,
        leaf: act.leaf,
        runner: act.runner,
        auditor: act.auditor,
        expires: act.expires,
    };
    let charge = decisions::budget::Charge {
        champion: request.champion,
        budget: ZERO32,
        quote: ZERO32,
        op: lifecycle::ACT,
        term: request.term,
        revision: request.revision,
        subject: digest,
        amount: body.max_fee,
    };
    let hold = decisions::budget::Charge { op: decisions::APPLY, amount: 0, ..charge };
    let pay = decisions::Payment { recipient: act.recipient, amount: act.amount, mandate: act.mandate };
    ensure(decisions::payment::body(&request, &pay) == *act)?;
    Ok(Action { request, asset: body.asset, charge, hold, payments: vec![pay] })
}

fn timing(closes: u64, deadline: u64, start: u64, end: u64, issued: u64, now: u64) -> Result<(), Fail> {
    ensure(closes.max(start) <= issued && issued <= now && now < end.min(deadline))
}

fn work(read: u64, write: u64) -> Result<u64, Fail> {
    // One checkpoint and at most three custody/duty reads. Terminal
    // discharge can shrink two pages. No per-payment audit or queue work.
    read.checked_mul(4).and_then(|r| r.checked_add(write.checked_mul(2)?)).ok_or_else(invariant)
}

#[must_use]
pub(crate) struct Payment<'a, 'ctx> {
    state: &'a State,
    cx: &'a Cx<'ctx>,
    head: Position,
    inner: super::Payment<'a, 'ctx>,
}

pub(crate) fn payment<'a, 'ctx>(
    input: &'a Inputs<'_>,
    item: &'a Admitted,
    cx: &'a Cx<'ctx>,
) -> Result<Payment<'a, 'ctx>, Fail> {
    let s = input.state;
    let e = input.evidence;
    let head = input.site.position(item.tx_id, s.roots());
    head.check(s, cx, Stage::BeforeEnvelope)?;
    let step = cx.fee.ok_or_else(invariant)?;
    ensure(
        std::ptr::eq(item, input.item)
            && std::ptr::eq(cx.header, &item.tx.header)
            && input.site == Site::at(e)?
            && step.block.ru_so_far == e.prior_ru
            && e.schedule.rules_at(e.to) == Some(&cx.params.rules)
            && !cx.meter.out_of_work(),
    )?;
    wire::check(&item.tx.body, cx.header, &cx.params.rules).map_err(Fail::Rule)?;
    let body = wire::parse(&item.tx.body).map_err(Fail::Rule)?;
    timing(body.closes, body.deadline, body.session_start, body.session_end, body.issued_at, cx.block.time_ms)?;
    let (d, p, rate, terms) = admission::indexed::load(s, cx, &body.vote)?;
    ensure(
        body.phase == wire::PAY
            && d.network == cx.params.network_id
            && d.binding.champion == body.champion
            && d.plan == body.plan
            && body.bound != 0
            && body.bound < u64::MAX
            && p.bound == body.bound
            && digest(&d)? == body.vote,
    )?;
    let prices = cx.params.rules.prices();
    cx.meter.add(work(prices.read().max(prices.absent()), prices.commit())?)?;
    let progress = checkpoint(s, &d, &body.cut)?;
    ensure(progress.finished && progress.expected.vote == body.vote && progress.expected.cut == body.cut)?;
    let archive = e.archive.ok_or_else(|| Fail::field(codes::NOT_RELEASED, 0))?;
    let snapshot = super::super::ordinary::completed(s, cx, archive, &body.vote, &body.cut)?;
    let history = terminal::series::history::issue(s, cx, e, &d, progress.expected, &body.winner)?;
    let observed = history.observe(s, cx, &d)?;
    let current = current(d.network, head.height, head.item, &body)?;
    let proof = approved::issuer::issue(
        s,
        item,
        cx,
        head.branch,
        &d,
        approved::issuer::Inputs { observed: &observed, current, body: &body },
    )?;
    let inner = super::payment(
        s,
        item,
        cx,
        head,
        CountInputs { domain: &d, plan: &p, rate, reservation: &terms, snapshot: &snapshot },
        &observed,
        Some(&proof),
    )?;
    Ok(Payment { state: s, cx, head, inner })
}

impl Payment<'_, '_> {
    pub(crate) fn envelope_bytes(&self, baseline: &Diff) -> Result<u64, Fail> {
        self.inner.envelope_bytes(baseline)
    }

    // Called after nonce and fee reservation in a fresh discardable child.
    // The pre-reserve proof is retained. Recheck current effects and spend
    // at the same entry before touching either address.
    pub(crate) fn apply(&self, s: &mut dyn StateWrite, cx: &Cx<'_>) -> Result<(), Fail> {
        ensure(std::ptr::addr_eq(self.cx, cx))?;
        self.head.check(self.state, cx, Stage::BeforeEnvelope)?;
        let a = self.inner.action();
        let r = &a.request;
        let [p] = a.payments.as_slice() else { return Err(invariant()) };
        let env = crate::Env { block: *cx.block, params: cx.params, tdh: cx.tdh, entry_ordinal: cx.entry_ordinal };
        let (spent, paid) = Before::load(s, &r.champion, cx.block.time_ms, &a.asset)?.totals();
        let reserve = cx.fee.and_then(|step| step.terms()).ok_or_else(invariant)?.reserve();
        let checked = decisions::payment::direct(s, cx, &env, a, spent, paid, reserve)?;
        // The terminal ledger books principal and measured fee just once.
        decisions::payment::transfer(s, &env, a, &r.digest, p, &checked, false)
    }

    pub(crate) fn settle(self, baseline: &Diff, done: Executed) -> Result<Executed, Fail> {
        self.head.check(self.state, self.cx, Stage::BeforeEnvelope)?;
        self.inner.settle(&self.head, baseline, done)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paid_at_close_if_open_but_never_at_session_or_payment_end() {
        assert!(timing(50, 100, 20, 70, 50, 50).is_ok());
        assert!(timing(50, 100, 20, 70, 49, 50).is_err());
        assert!(timing(50, 100, 20, 70, 50, 69).is_ok());
        assert!(timing(50, 100, 20, 70, 50, 70).is_err());
        assert!(timing(50, 100, 20, 70, 50, 1000).is_err());
        assert!(timing(50, 100, 80, 130, 79, 90).is_err());
        assert!(timing(50, 100, 80, 130, 80, 79).is_err());
        assert!(timing(50, 100, 80, 130, 80, 99).is_ok());
        assert!(timing(50, 100, 80, 130, 80, 100).is_err());
        assert!(timing(50, 100, 80, 130, 80, 101).is_err());
    }

    #[test]
    fn pay_job_binds_ordered_entry_and_cannot_enter_charged_phase_early() {
        let site = Site {
            generation: 1,
            step: [1; 32],
            branch: [2; 32],
            parent: [3; 32],
            body: [4; 32],
            txs: [5; 32],
            index: u16::MAX,
            height: 9,
            time: 100,
            work: 8,
        };
        let root = ([6; 32], [7; 32]);
        let tx = [8; 32];
        let entry = site.position(tx, root);
        assert!(entry.payment_item(9, 65535, 0).is_ok());
        assert!(entry.payment_item(9, 65536, 0).is_err());
        assert!(entry.point(true, root, tx, 9, 100, Stage::Charged).is_err());
        for other in [
            Site { step: [11; 32], ..site },
            Site { branch: [12; 32], ..site },
            Site { generation: 2, ..site },
            Site { parent: [13; 32], ..site },
            Site { body: [14; 32], ..site },
            Site { txs: [15; 32], ..site },
            Site { index: 0, ..site },
            Site { work: 9, ..site },
        ] {
            assert!(other != site);
        }
    }

    #[test]
    fn vote_terminal_precharges_checkpoint_and_bounded_discharge() {
        assert_eq!(work(3700, 6900).unwrap(), 28600);
        assert!(work(u64::MAX / 4 + 1, 0).is_err());
        assert!(work(0, u64::MAX / 2 + 1).is_err());
        assert!(work(u64::MAX / 4, 2).is_err());
    }
}
