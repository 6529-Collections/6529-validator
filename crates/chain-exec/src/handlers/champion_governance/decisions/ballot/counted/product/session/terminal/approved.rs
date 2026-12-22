//! Bind an independently authorized voted ACT to the current fee envelope.
//! The completed count, a direct NONE approval, a relayer and the setup
//! committee cannot confer this permission. There is no grant constructor
//! here. In the absence of a verified voted mandate admission stays closed.
use super::*;
#[cfg(test)]
use crate::handlers::champion_governance::p61_flex;

pub(in super::super::super) mod issuer;
use crate::handlers::{
    champion_governance::decisions::{self, Action, Committee},
    champion_lifecycle as life,
};

// The external verifier must bind the exact pre-envelope state and branch,
// both ACT preimages, order and election, authority over this current ACT,
// its authenticated issue time and unspent liability at this position.
// It needs a separate current committee approval of this exact voted use,
// plus all ordinary authorizations of the original spending source. The
// session transports the request. Neither a direct ACT approval nor a
// bare grant can be converted into this type. Only issuer::issue can supply this transition.
pub(in super::super::super) struct VerifiedVote {
    point: PointOfUse,
    seal: Seal,
    first: Session,
    original: lifecycle::Act,
    action: Action,
    committee: Committee,
    spending: SpendingSource,
    issued: u64,
    remaining: u128,
}

// An independently approved original charter identity, retained by
// VerifiedVote. Equality to a live charter is necessary, never sufficient.
// The vote policy is a separate commitment and cannot be substituted for
// the actual payment document. No new wire interpretation is assumed.
#[derive(Clone, Copy, PartialEq, Eq)]
struct SpendingSource {
    founder: B32,
    protected: u32,
    charter: B32,
    document: B32,
}

impl SpendingSource {
    fn compare(&self, current: Self, direct: B32) -> Result<(), Fail> {
        require(
            *self == current
                && self.protected == 1
                && self.founder != ZERO32
                && self.charter != ZERO32
                && self.document != ZERO32
                && direct != ZERO32
                && self.document != direct,
            codes::NOT_AUTHORIZED_FOR_OBJECT,
        )
    }

    // payment_terms reads seven records in each accepted view. Refuse
    // incomplete or superseded snapshots before using the current bounds.
    fn limits(&self, parent: &dyn StateView, current: &dyn StateView, offer: &Offer) -> Result<(u128, u128), Fail> {
        let id = &offer.champion;
        let original = life::amendments::payment_terms(parent, id)?;
        let present = life::amendments::payment_terms(current, id)?;
        require(original == present, codes::STALE_VERSION)?;
        let (protected, founder, state) = present;
        let rules = &state.rules;
        let payment = offer.payment;
        require(
            founder != *id
                && offer.revision != 0
                && offer.revision == state.version
                && !state.resigned
                && !state.dissolved
                && rules.valid()
                && rules.kind == 1
                && rules.commitment() == state.charter
                && rules.constitution == state.constitution
                && rules.recipient == payment.recipient
                && payment.mandate == 0
                && payment.amount != 0
                && payment.amount <= rules.per_act
                && payment.amount <= rules.per_day,
            codes::NOT_AUTHORIZED_FOR_OBJECT,
        )?;
        let direct = decisions::actions::direct_document(
            &offer.network,
            &founder,
            &offer.asset,
            &rules.recipient,
            rules.per_act,
            rules.per_day,
        )?;
        self.compare(Self { founder, protected, charter: state.charter, document: rules.document }, direct)?;
        Ok((rules.per_act, rules.per_day))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct PointOfUse {
    position: admission::Position,
    roots: (B32, B32),
}

impl PointOfUse {
    fn compare(&self, now: Self) -> Result<(), Fail> {
        valid(
            now.position.branch != ZERO32
                && now.position.tx != ZERO32
                && now.position.principal != ZERO32
                && *self == now,
        )
    }
}

// Compare the complete prior grant, including the independent register
// roots. Reusing the vote id with larger ceilings must confer nothing.
fn same_seal(a: &Seal, b: &Seal) -> Result<(), Fail> {
    let x = &a.opening;
    let y = &b.opening;
    let l = x.limits;
    let r = y.limits;
    valid(
        a.expected == b.expected
            && a.roots == b.roots
            && x.offer == y.offer
            && x.original == y.original
            && x.deadline == y.deadline
            && x.envelope_expires == y.envelope_expires
            && l.per_act == r.per_act
            && l.per_day == r.per_day
            && l.total_out == r.total_out
            && l.max_fee == r.max_fee
            && l.bytes == r.bytes
            && l.work == r.work,
    )
}

// The execution digest is for a fresh ACT. Compare its economic effect,
// not its new wake, memory leaf, service pair or position, to the winner.
fn same_effect(offer: &Offer, act: &lifecycle::Act) -> Result<(), Fail> {
    let p = offer.payment;
    valid(
        p.recipient != ZERO32
            && p.recipient != offer.champion
            && p.amount > 0
            && p.mandate == 0
            && act.kind == 1
            && act.mandate == 0
            && act.recipient == p.recipient
            && act.amount == p.amount
            && act.runner != p.recipient
            && act.auditor != p.recipient,
    )
}

fn window(
    binding: &Binding,
    prior: &Opening,
    first: Session,
    current: Session,
    issued: u64,
    now: u64,
    (expires, grant_expires): (u64, u64),
) -> Result<u64, Fail> {
    let begin = binding.closes.max(first.starts);
    let end = binding.expires.min(prior.deadline).min(first.ends).min(expires).min(grant_expires);
    valid(
        first == current
            && first.id != ZERO32
            && ((first == prior.original && binding.closes < prior.original.ends)
                || (first.id != prior.original.id && first.ordinal > prior.original.ordinal))
            && begin <= issued
            && issued <= now
            && now < end
            && issued / DAY_MS == now / DAY_MS,
    )?;
    Ok(end)
}

// Read the terminal winner at the same position as both spend keys.
// The full election, plan and ledger are checked again in prepare.
fn available(s: &dyn StateWrite, d: &Domain, expected: Expected, source: B32, winner: B32) -> Result<(), Fail> {
    valid(
        expected.vote == digest(d)?
            && expected.cut != ZERO32
            && source != ZERO32
            && source != d.binding.source
            && source != expected.vote,
    )?;
    let key = DecisionKey { network: d.network, champion: d.binding.champion, vote: expected.vote };
    unused(s, key, &source)?;
    let row = Cursor::read(s, d, &expected.vote)?;
    valid(
        row.cut == expected.cut
            && row.outcome == Decision::Winner(winner)
            && row.checkpoint(expected.vote, expected.cut).expected == expected,
    )
}

#[must_use]
pub(in super::super::super) struct Accepted<'a, 'ctx> {
    domain: &'a Domain,
    base: &'a State,
    item: &'a Admitted,
    cx: &'a Cx<'ctx>,
    evidence: &'a VerifiedVote,
}

impl Accepted<'_, '_> {
    pub(in super::super::super) fn original(&self) -> &lifecycle::Act {
        &self.evidence.original
    }

    pub(in super::super::super) fn action(&self) -> &Action {
        &self.evidence.action
    }
}

pub(in super::super::super) fn accepted_at<'a, 'ctx>(
    s: &'a State,
    a: &'a Admitted,
    cx: &'a Cx<'ctx>,
    branch: B32,
    d: &'a Domain,
    proof: Option<&'a VerifiedVote>,
) -> Result<Accepted<'a, 'ctx>, Fail> {
    let v = proof.ok_or_else(|| Fail::field(codes::NOT_RELEASED, 0))?;
    let now = cx.block.time_ms;
    let h = cx.header;
    v.point.compare(PointOfUse {
        roots: s.roots(),
        position: admission::Position {
            branch,
            height: cx.block.height,
            at: now,
            tx: *cx.tx_id,
            principal: h.principal,
        },
    })?;
    let expected = v.seal.expected;
    let b = &d.binding;
    let offer = &v.seal.opening.offer;
    let r = &v.action.request;
    valid(
        std::ptr::eq(h, &a.tx.header)
            && a.tx_id == *cx.tx_id
            && a.tx.op_type == lifecycle::ACT
            && a.op.code() == lifecycle::ACT
            && a.tx.op_version == lifecycle::voted::VERSION
            && a.op.version() == a.tx.op_version
            && a.tx.network_id == d.network
            && d.network == cx.params.network_id
            && expected.vote == digest(d)?
            && expected.cut != ZERO32
            && h.principal == b.champion
            && d.kind == 1
            && offer.champion == b.champion
            && offer.revision == b.version
            && offer.network == d.network
            && offer.vote == expected.vote
            && offer.policy == d.policy
            && r.champion == b.champion
            && r.network == d.network
            && r.version == b.version
            && v.action.asset == offer.asset
            && offer.asset == cx.params.currency_asset
            && r.source != ZERO32
            && r.source != b.source
            && r.source != expected.vote
            && v.action.payments.as_slice() == [offer.payment],
    )?;
    available(s, d, expected, r.source, offer.winner)?;
    same_effect(offer, &v.original)?;
    valid(v.original.digest(&d.network, &offer.asset, &b.champion, b.version) == offer.winner)?;
    Ok(Accepted { domain: d, base: s, item: a, cx, evidence: v })
}

// Check the current grant read from state in full, including scopes,
// status, version and budgets. A prior live copy is insufficient.
fn grant_window(
    live: &crate::typed::Capability,
    signer: &crate::typed::Capability,
    issued: u64,
    now: u64,
) -> Result<u64, Fail> {
    require(live == signer && issued <= now && live.live_at(issued) && live.live_at(now), codes::GRANT_INACTIVE)?;
    Ok(live.expires_at)
}

// Match the admitted single-payment ACT to the opaque approval. The
// compact decision and signed action source cover different fields.
// Neither confers the voted permission required by this adapter.
#[cfg(test)]
fn rebind(
    rule: u32,
    action: &Action,
    terms: &p61_flex::Terms,
    decision: &[u8],
    source: B32,
    act: &lifecycle::Act,
) -> Result<(), Fail> {
    let r = &action.request;
    let [p] = action.payments.as_slice() else {
        return Err(Fail::field(codes::FIELD_RULE, 0));
    };
    valid(
        r.source == source
            && source != ZERO32
            && r.digest != ZERO32
            && r.authority_at.height < r.at.height
            && decisions::payment::body(r, p) == *act
            && decisions::actions::flex_preimage(action)?.as_slice() == decision
            && p61_flex::action_source(rule, action, None, terms) == Ok(source),
    )
}

fn disposable(s: &dyn StateWrite, a: &Action) -> Result<(), Fail> {
    use decisions::schedule;
    let r = &a.request;
    for key in
        [schedule::slot(r), schedule::history(&r.digest), schedule::pending(&r.digest), schedule::done(&r.digest)]
    {
        require(read_action(s, &key)?.is_none(), 0x3118)?;
    }
    Ok(())
}

impl PaymentAuthority for Accepted<'_, '_> {
    fn authorized(
        &self,
        s: &dyn StateWrite,
        cx: &Cx<'_>,
        a: &Admitted,
        seal: &Seal,
        first: &Session,
    ) -> Result<(Current, lifecycle::Act), Fail> {
        let base: &dyn StateWrite = self.base;
        // An equivalent-looking new fee context or a child overlay is not
        // the exact pre-envelope input at which the mandate was verified.
        valid(std::ptr::addr_eq(base, s) && std::ptr::eq(self.item, a) && std::ptr::addr_eq(self.cx, cx))?;
        let v = self.evidence;
        let action = self.action();
        let r = &action.request;
        let now = cx.block.time_ms;
        let h = cx.header;
        let offer = seal.opening.offer;
        same_seal(&v.seal, seal)?;
        let crate::Signer::SessionKey { key_id, grant_id, grant } = cx.signer else {
            return Err(Fail::field(codes::KEY_TYPE_NOT_ALLOWED, 0));
        };
        valid(v.committee.key_id == *key_id && v.committee.grant_id == *grant_id)?;
        let live = typed::get::<crate::typed::Capability, _>(s, &keys::capability(grant_id))?;
        let grant_expires = grant_window(&live, grant, v.issued, now)?;
        window(&self.domain.binding, &seal.opening, v.first, *first, v.issued, now, (r.expires, grant_expires))?;

        // This entry has its own committee statement and an exact admitted
        // position. A direct (NONE) authorization can never enter here.
        life::admission(s, h, &cx.params.rules, now)?;
        let pos = cx.fee.and_then(|f| f.champion_position()).ok_or_else(invariant)?;
        let t = lifecycle::voted::parse(pos.admitted_body()).map_err(Fail::Rule)?;
        let source = t.source;
        valid(
            pos.matches(cx)
                && pos.op == lifecycle::ACT
                && pos.network == r.network
                && pos.tx_id == a.tx_id
                && pos.height == r.at.height
                && pos.transaction == r.at.transaction
                && r.at.ordinal == 0
                && r.authority_at.height < r.at.height
                && r.authority_at.ordinal == 0
                && pos.time_ms == now
                && source == r.source
                && source == t.expect_source(&r.network, h)
                && pos.wire_size() == a.size
                && pos.admitted_body() == &a.tx.body
                && pos.op_version() == a.tx.op_version
                && pos.op_version() == lifecycle::voted::VERSION
                && t.phase == lifecycle::voted::PAY
                && t.champion == r.champion
                && t.version == r.version
                && t.asset == action.asset
                && t.vote == seal.expected.vote
                && t.cut == seal.expected.cut
                && t.winner == offer.winner
                && t.deadline == seal.opening.deadline
                && t.session == first.id
                && t.session_ordinal == first.ordinal
                && t.session_start == first.starts
                && t.session_end == first.ends
                && t.issued_at == v.issued
                && t.max_work == h.max_work
                && t.max_fee == h.max_fee
                && t.fee_expires == h.expires_at
                && u32::try_from(a.size).is_ok_and(|n| n <= t.max_bytes)
                && r.expires <= t.fee_expires,
        )?;
        let act = decisions::payment::body(r, &offer.payment);
        same_effect(&offer, &act)?;
        let [proof] = t.proofs.as_slice() else {
            return Err(invariant());
        };
        valid(
            proof.act == act
                && r.digest != ZERO32
                && r.digest == act.digest(&r.network, &action.asset, &r.champion, r.version),
        )?;

        let id = &r.champion;
        decisions::execution::live(s, cx, id)?;
        decisions::committee::term_at(s, r, &v.committee)?;
        decisions::current_key(s, cx, &v.committee)?;
        disposable(s, action)?;
        let env = crate::Env { block: *cx.block, params: cx.params, tdh: cx.tdh, entry_ordinal: cx.entry_ordinal };
        let pairs = decisions::verdicts::check(s, cx, action, decisions::verdicts::Evidence::Verdicts(&t.proofs))?;
        let [pair] = pairs.as_slice() else {
            return Err(invariant());
        };
        life::service::recheck(s, &env, id, &act, pair)?;

        // All quantities that can change independently of the authorized
        // budget are read at this same state. Fees come from FeeStep only.
        cx.meter.add(cx.params.rules.prices().read().checked_mul(14).ok_or_else(invariant)?)?;
        let (per_act, per_day) = v.spending.limits(pos.parent_state, s, &offer)?;
        check_fee(cx)?;
        let f = cx.fee.and_then(|step| step.terms()).ok_or_else(invariant)?;
        let asset = &action.asset;
        let (spent, paid) = Before::load(s, id, now, asset)?.totals();
        decisions::payment::direct(s, cx, &env, action, spent, paid, f.reserve())?;
        let champion = typed::get::<crate::typed::Champion, _>(s, &keys::champion(id))?;
        let from = typed::get::<Principal, _>(s, &keys::principal(id))?;
        let limits = Limits {
            per_act,
            per_day,
            total_out: champion.daily_out_cap,
            max_fee: t.max_fee,
            work: t.max_work,
            bytes: t.max_bytes,
        };
        let current = Current {
            offer,
            source,
            session: first.id,
            issued: v.issued,
            wake: r.wake,
            expires: r.expires,
            grant_expires,
            payer: h.principal,
            limits,
            spent,
            fees: paid,
            remaining: v.remaining,
            address_funds: money::balance(s, HolderKind::Address, &address_word(&from.anchor), asset)?,
            fee_funds: money::balance(s, HolderKind::Principal, id, asset)?,
            wire_bytes: u32::try_from(a.size).map_err(|_| invariant())?,
            byte_price: f.b1(),
            ru_price: f.b2(),
            tip: h.tip_per_ru,
            service_charge: 0,
        };
        Ok((current, act))
    }
}

// These controls do not construct VerifiedVote. They exercise the actual
// typed comparisons and read-only checks before the executor can settle.
#[cfg(test)]
mod tests {
    use super::super::super::super::tests::with_completed;
    use super::*;
    use crate::handlers::champion_governance::budget::Charge;
    use crate::typed::Capability;

    fn input() -> (Action, lifecycle::Act, p61_flex::Terms, Vec<u8>) {
        let terms = p61_flex::Terms {
            asset: [6; 32],
            max_fee: 100,
            max_work: 35,
            expires_at: 2 * DAY_MS,
            tip_per_ru: 0,
            max_bytes: 1049,
        };
        let act = lifecycle::Act {
            wake: 1,
            index: 3,
            kind: 1,
            recipient: [7; 32],
            amount: 25,
            mandate: 0,
            leaf: [8; 32],
            runner: [9; 32],
            auditor: [10; 32],
            expires: terms.expires_at,
        };
        let network = [1; 32];
        let champion = [2; 32];
        let version = 7;
        let id = act.digest(&network, &terms.asset, &champion, version);
        let request = decisions::Request {
            network,
            champion,
            digest: id,
            version,
            source: ZERO32,
            at: decisions::Point { height: 50, transaction: 2, ordinal: 0 },
            authority_at: decisions::Point { height: 49, transaction: 3, ordinal: 0 },
            committee_source: [4; 32],
            term: 3,
            revision: 4,
            roster_root: [5; 32],
            wake: act.wake,
            index: act.index,
            leaf: act.leaf,
            runner: act.runner,
            auditor: act.auditor,
            expires: act.expires,
        };
        let charge = Charge {
            op: lifecycle::ACT,
            term: 3,
            revision: 4,
            champion,
            budget: ZERO32,
            quote: ZERO32,
            subject: id,
            amount: terms.max_fee,
        };
        let mut action = Action {
            request,
            asset: terms.asset,
            charge,
            hold: Charge { op: decisions::APPLY, amount: 0, ..charge },
            payments: vec![Payment { recipient: act.recipient, amount: act.amount, mandate: 0 }],
        };
        action.request.source = p61_flex::action_source(19, &action, None, &terms).unwrap();
        let bytes = decisions::actions::flex_preimage(&action).unwrap();
        (action, act, terms, bytes)
    }

    #[test]
    fn current_source_must_match_the_original_controller_and_protected_charter() {
        let source = SpendingSource { founder: [1; 32], protected: 1, charter: [2; 32], document: [3; 32] };
        let direct = [4; 32];
        source.compare(source, direct).unwrap();
        for n in 0..4 {
            let mut changed = source;
            match n {
                0 => changed.founder[0] ^= 1,
                1 => changed.protected += 1,
                2 => changed.charter[0] ^= 1,
                _ => changed.document[0] ^= 1,
            }
            assert!(source.compare(changed, direct).is_err());
        }
        for weak in [
            SpendingSource { founder: ZERO32, ..source },
            SpendingSource { protected: 0, ..source },
            SpendingSource { protected: 2, ..source },
            SpendingSource { charter: ZERO32, ..source },
            SpendingSource { document: ZERO32, ..source },
        ] {
            assert!(weak.compare(weak, direct).is_err());
        }
    }

    #[test]
    fn identical_direct_none_document_still_cannot_authorize_a_voted_use() {
        let (a, act, _, _) = input();
        let founder = [20; 32];
        let direct = decisions::actions::direct_document(
            &a.request.network,
            &founder,
            &a.asset,
            &act.recipient,
            act.amount,
            act.amount,
        )
        .unwrap();
        let source = SpendingSource { founder, protected: 1, charter: [21; 32], document: direct };
        assert!(matches!(
            source.compare(source, direct),
            Err(Fail::Rule(e)) if e.code == codes::NOT_AUTHORIZED_FOR_OBJECT
        ));
    }

    #[test]
    fn absent_protected_record_never_supplies_the_remaining_payment_limits() {
        let (a, _, _, _) = input();
        let offer = Offer {
            network: a.request.network,
            champion: a.request.champion,
            revision: a.request.version,
            policy: [14; 32],
            vote: [15; 32],
            winner: [16; 32],
            asset: a.asset,
            payment: a.payments[0],
        };
        let source = SpendingSource { founder: [20; 32], protected: 1, charter: [21; 32], document: [22; 32] };
        let empty = State::new();
        let prior = empty.roots();
        assert!(source.limits(&empty, &empty, &offer).is_err());
        assert_eq!(empty.roots(), prior);
    }

    #[test]
    fn absent_voted_mandate_is_not_filled_by_the_completed_count() {
        use chain_tx::{
            envelope::SignedTx,
            header::TxHeader,
            ops::{Op, ProfileReplace},
        };
        with_completed(|_, cx, d, _, _, _, _| {
            // Inert, unsigned, unrelated envelope. No admitted position is
            // manufactured to reach the positive authorization branch.
            let op = Op::ProfileReplace(ProfileReplace { expected_version: 0, doc_cid: vec![1; 36] });
            let tx = SignedTx {
                network_id: d.network,
                header: TxHeader::default(),
                op_type: op.code(),
                op_version: op.version(),
                body: op.to_value(),
                signatures: vec![],
            };
            let a = Admitted { tx, op, tx_id: [7; 32], size: 100 };
            let empty = State::new();
            let before = empty.roots();
            assert!(
                matches!(accepted_at(&empty,&a,cx,[3;32],d,None),Err(Fail::Rule(e)) if e.code==codes::NOT_RELEASED)
            );
            assert_eq!(before, empty.roots());
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn another_branch_or_either_changed_root_removes_the_point_of_use() {
        let position = admission::Position { branch: [1; 32], height: 77, at: DAY_MS, tx: [2; 32], principal: [3; 32] };
        let p = PointOfUse { position, roots: State::new().roots() };
        p.compare(p).unwrap();
        for i in 0..7 {
            let mut q = p;
            match i {
                0 => q.roots.0[0] ^= 1,
                1 => q.roots.1[0] ^= 1,
                2 => q.position.branch[0] ^= 1,
                3 => q.position.tx[0] ^= 1,
                4 => q.position.height += 1,
                5 => q.position.at += 1,
                _ => q.position.principal[0] ^= 1,
            }
            assert!(p.compare(q).is_err());
        }
        let removed = PointOfUse { position: admission::Position { branch: ZERO32, ..position }, ..p };
        assert!(removed.compare(removed).is_err());
    }

    #[test]
    fn current_capability_must_match_even_while_the_old_copy_is_live() {
        let g = Capability {
            version: 1,
            status: Capability::ACTIVE,
            not_before: 20,
            expires_at: 40,
            grantor: [1; 32],
            grantee: [2; 32],
            grantee_kind: chain_tx::ops::GRANTEE_KEY,
            ops: vec![lifecycle::ACT],
            ..Default::default()
        };
        assert_eq!(grant_window(&g, &g, 20, 39).unwrap(), 40);
        for i in 0..6 {
            let mut now = g.clone();
            match i {
                0 => now.version += 1,
                1 => now.expires_at += 1,
                2 => now.status = Capability::REVOKED,
                3 => now.ops.clear(),
                4 => now.grantee = [3; 32],
                _ => now.grantor = [4; 32],
            }
            assert!(grant_window(&now, &g, 20, 21).is_err());
        }
        assert!(grant_window(&g, &g, 19, 21).is_err());
        assert!(grant_window(&g, &g, 20, 40).is_err());
        assert!(grant_window(&g, &g, 25, 24).is_err());
    }

    #[test]
    fn exact_decision_and_source_are_both_required_for_the_fresh_act() {
        let (a, act, t, mut raw) = input();
        let src = a.request.source;
        rebind(19, &a, &t, &raw, src, &act).unwrap();
        assert!(rebind(20, &a, &t, &raw, src, &act).is_err());
        assert!(rebind(19, &a, &t, &raw, [17; 32], &act).is_err());
        let mut changed = act.clone();
        changed.recipient = [18; 32];
        assert!(rebind(19, &a, &t, &raw, src, &changed).is_err());
        let mut changed = t;
        changed.max_bytes -= 1;
        assert!(rebind(19, &a, &changed, &raw, src, &act).is_err());
        for i in 0..raw.len() {
            raw[i] ^= 1;
            assert!(rebind(19, &a, &t, &raw, src, &act).is_err());
            raw[i] ^= 1;
        }
    }

    #[test]
    fn altered_scope_committee_or_fee_cannot_reuse_the_current_source() {
        let (a, act, t, raw) = input();
        for i in 0..10 {
            let mut b = a.clone();
            match i {
                0 => b.request.version += 1,
                1 => b.request.network = [31; 32],
                2 => b.request.authority_at.transaction += 1,
                3 => b.request.authority_at.height = b.request.at.height,
                4 => b.request.roster_root = [32; 32],
                5 => b.request.committee_source = [33; 32],
                6 => b.hold.amount = 1,
                7 => b.charge.amount += 1,
                8 => b.payments.push(a.payments[0]),
                _ => b.asset = [34; 32],
            }
            assert!(rebind(19, &b, &t, &raw, a.request.source, &act).is_err());
        }
    }

    #[test]
    fn any_changed_order_cut_offer_or_ceiling_invalidates_the_seal() {
        with_completed(|s, cx, d, p, _, ledger, cut| {
            let w = u64::from(cx.params.slot_ms);
            let (mut seal, first, _) = super::super::tests::seed(
                s,
                cx,
                d,
                p,
                ledger,
                cut,
                ([52; 32], p.session_start * w, (p.cutoff + 2) * w, p.cutoff * w),
            )?;
            let _register = super::super::tests::registry(d, &mut seal, first);
            same_seal(&seal, &seal)?;
            for i in 0..18 {
                let mut next = seal;
                match i {
                    0 => next.roots.0[0] ^= 1,
                    1 => next.roots.1[0] ^= 1,
                    2 => next.expected.index ^= 1,
                    3 => next.expected.cut[0] ^= 1,
                    4 => next.expected.prior[0] ^= 1,
                    5 => next.opening.original.id[0] ^= 1,
                    6 => next.opening.deadline += 1,
                    7 => next.opening.envelope_expires += 1,
                    8 => next.opening.offer.winner[0] ^= 1,
                    9 => next.opening.offer.policy[0] ^= 1,
                    10 => next.opening.offer.payment.amount += 1,
                    11 => next.opening.offer.payment.recipient[0] ^= 1,
                    12 => next.opening.limits.max_fee += 1,
                    13 => next.opening.limits.work += 1,
                    14 => next.opening.limits.bytes += 1,
                    15 => next.opening.limits.per_day += 1,
                    16 => next.opening.limits.per_act += 1,
                    _ => next.opening.limits.total_out += 1,
                }
                assert!(same_seal(&seal, &next).is_err());
            }
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn same_active_session_still_requires_a_fresh_authorization_after_close() {
        with_completed(|s, cx, d, p, _, ledger, cut| {
            let w = u64::from(cx.params.slot_ms);
            let (mut seal, first, _) = super::super::tests::seed(
                s,
                cx,
                d,
                p,
                ledger,
                cut,
                ([52; 32], p.session_start * w, (p.cutoff + 2) * w, p.cutoff * w),
            )?;
            let t = d.binding.closes;
            seal.opening.original.ends = t + 5;
            let old = seal.opening.original;
            let check = |row, issued, now, exp| window(&d.binding, &seal.opening, old, row, issued, now, (exp, t + 6));
            assert_eq!(check(old, t, t, t + 8)?, t + 5);
            assert!(check(old, t - 1, t, t + 8).is_err());
            assert!(check(old, t, t + 5, t + 8).is_err());
            assert!(check(old, t, t + 1, t + 1).is_err());
            assert!(check(first, t, t, t + 8).is_err());
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn first_eligible_session_cannot_be_relabelled_or_extended() {
        with_completed(|s, cx, d, p, _, ledger, cut| {
            let w = u64::from(cx.params.slot_ms);
            let (seal, first, _) = super::super::tests::seed(
                s,
                cx,
                d,
                p,
                ledger,
                cut,
                ([52; 32], p.session_start * w, (p.cutoff + 2) * w, p.cutoff * w),
            )?;
            let now = cx.block.time_ms;
            let test = |session, issued, at, expires, grant| {
                window(&d.binding, &seal.opening, first, session, issued, at, (expires, grant))
            };
            assert_eq!(test(first, now, now, now + 2, now + 1)?, now + 1);
            assert!(test(first, now, now, now + 2, now).is_err());
            assert!(test(first, now, now, now, now + 2).is_err());
            assert!(test(first, now + 1, now, now + 5, now + 5).is_err());
            let end = seal.opening.deadline;
            assert!(test(first, end, end, end + 2, end + 2).is_err());
            for late in [
                Session { ordinal: first.ordinal + 1, ..first },
                Session { id: [89; 32], ..first },
                Session { starts: first.starts + 1, ..first },
                Session { ends: first.ends + 1, ..first },
            ] {
                assert!(test(late, now, now, now + 2, now + 2).is_err());
            }
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn a_new_wake_does_not_change_the_voted_economic_effect() {
        let (a, act, _, _) = input();
        let offer = Offer {
            network: a.request.network,
            champion: a.request.champion,
            revision: a.request.version,
            policy: [14; 32],
            vote: [15; 32],
            winner: [16; 32],
            asset: a.asset,
            payment: a.payments[0],
        };
        let mut next = act;
        next.wake += 1;
        next.index = 0;
        next.leaf = [88; 32];
        next.expires += DAY_MS;
        same_effect(&offer, &next).unwrap();
        for i in 0..6 {
            let mut wrong = next.clone();
            match i {
                0 => wrong.kind = 2,
                1 => wrong.amount += 1,
                2 => wrong.recipient = [99; 32],
                3 => wrong.mandate = 1,
                4 => wrong.runner = wrong.recipient,
                _ => wrong.auditor = wrong.recipient,
            }
            assert!(same_effect(&offer, &wrong).is_err());
        }
    }

    #[test]
    fn occupied_execution_slots_and_pending_or_finished_actions_are_not_disposable() {
        use decisions::schedule;
        let (a, _, _, _) = input();
        let r = &a.request;
        let base = State::new();
        disposable(&base, &a).unwrap();
        for key in
            [schedule::slot(r), schedule::history(&r.digest), schedule::pending(&r.digest), schedule::done(&r.digest)]
        {
            let mut child = Overlay::new(&base);
            decisions::write(&mut child, &key, &r.digest).unwrap();
            assert!(matches!(disposable(&child,&a),Err(Fail::Rule(e)) if e.code==0x3118));
        }
        disposable(&base, &a).unwrap();
    }

    #[test]
    fn completed_winner_and_unused_pair_are_required_together() {
        with_completed(|s, _, d, _, _, _, cut| {
            let e = checkpoint(s, d, &cut)?.expected;
            let src = [59; 32];
            let win = d.ranked[1];
            available(s, d, e, src, win)?;
            assert!(available(s, d, e, src, d.ranked[0]).is_err());
            let mut stale = e;
            stale.prior[0] ^= 1;
            assert!(available(s, d, stale, src, win).is_err());
            stale = e;
            stale.cut[0] ^= 1;
            assert!(available(s, d, stale, src, win).is_err());
            for (key, retry, direct) in [
                (subkey(&e.vote, VOTE), [60; 32], false),
                (subkey(&src, SOURCE), src, false),
                (KeyBuilder::new(ACTS).u8(4).b32(&src).build(), src, true),
            ] {
                let mut child = Overlay::new(&*s);
                if direct {
                    decisions::write(&mut child, &key, &[0])?;
                } else {
                    let mut raw = tag(PENDING).to_vec();
                    raw.push(0);
                    child.set(&key, raw).unwrap();
                }
                assert!(
                    matches!(available(&child,d,e,retry,win),Err(Fail::Rule(err)) if err.code==codes::ALREADY_EXISTS)
                );
            }
            available(s, d, e, src, win)
        })
        .unwrap();
    }
}
