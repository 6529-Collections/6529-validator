//! A voted payment has two distinct committee decisions. A ballot opens
//! against an ordered set of service verdicts. PAY carries a fresh single
//! verdict and commits to the original vote, its cut and winning payment.
use super::{codes, Fields, Proof, Reject, Rules, TxHeader, Ty, Value, ACT, B32, FEE_TERMS, ZERO32};
use crate::hash::keccak256_parts;

pub const VERSION: u16 = 4;
pub const OPEN: u8 = 1;
pub const PAY: u8 = 2;

// OPEN and PAY share a single operation row. Price the more expensive
// fixed path. The ordinary meter separately charges the envelope's actual
// proof, policy and state growth, the changed prefix at OPEN and the
// accepted close and variable session history at PAY.
use crate::{
    champion_keys::{JOINT_QUORUM, JOINT_SEATS},
    work,
};

const OPTIONS: u64 = 8;
const WALLETS: u64 = 16;
const _: () = assert!(JOINT_SEATS == 32 && JOINT_QUORUM == 22);

// Book, cursor, origin, index, funding receipt, binding, pending entry and
// escrow. Add the ordered evidence and the largest two-page duty delta,
// including the continuation key, typed header and leaf overhead.
const ENROLL: u64 = 898 + 401 + 168 + 339 + 258 + 196 + 143 + 151;
const EVIDENCE: u64 = 35 + 423 + 168 * OPTIONS + 64;
const DUTY: u64 = 32 + 8 + 1 + 65 * OPTIONS + 35 + 4 + 64;
const OPEN_BYTES: u64 = ENROLL + EVIDENCE + DUTY;
// Cold address transfer, paired vote/source spends and first daily totals.
const PAY_BYTES: u64 = 1510 + 402 + 285;
pub const STATE_BYTES: u64 = if OPEN_BYTES > PAY_BYTES { OPEN_BYTES } else { PAY_BYTES };

const fn common(p: &work::Prices, seats: u64) -> u64 {
    // Immutable and installed appointment, both term keys, grant, three
    // timeline lookups and the one stored 32-seat cohort page.
    let term = 2 + 2 + 7 + 7 + 7 + 3 + 1;
    // The release and both duty pages, eight ballots of eight pairs, the
    // day and roster lookups. Resolve even non-voting holders against two
    // bindings, two principals, current status and the actual roster.
    let conflicts = 3 + 8 * OPTIONS * 2 + 2 + 2 + seats * (2 * 2 + 1 + 1);
    let f = p.faults();
    let aggregate = f.vote() + seats * (f.signer() + (f.key() - f.vote()));
    // W1 list compute for appointment, roster, ordered terms and evidence.
    (term + conflicts) * p.read() + aggregate + 4 * work::champions::LIST_COMPUTE
}

const fn open_work(p: &work::Prices) -> u64 {
    // Per verdict, serving and evidence include all eight former aliases.
    // Up to three further owner/status points per runner for recusal.
    let reviews = OPTIONS * (20 + 8 + 3);
    // Census at issue, verify and authorize. The parent document plus
    // three protected views, both group versions, champion and payer.
    // Ordered publication validates both counter pins and six import
    // cursors again after certification. The delta meter covers the walk.
    let authority = 3 + 7 + 3 * 7 + 4 + 1 + 2 + 2 + 6;
    let service = 2 + 5 + 2 * WALLETS + 4;
    // Store evidence and admit duties. Enrollment's own work is paid
    // once by the signed plan, independently of these two records.
    let reads = reviews + authority + service + 2 + 3;
    work::champions::ENVELOPE
        + reads * p.read()
        + 3 * p.commit()
        + OPTIONS * work::ED25519_SIG_WORK
        + WALLETS * work::RATING_PER_CAP_WALLET
}

const fn pay_work(p: &work::Prices) -> u64 {
    // Current runner, available spends and cut, grant, both admission
    // passes, active decision, term, live key, four disposable markers,
    // verdict reference, full service review and its settlement recheck.
    let review = 3 + 4 + 1 + 1 + 2 * 7 + 3 + 2 + 7 + 4 + 1 + 28 + 23;
    // Repeat the direct checks and day totals before transfer. Include
    // all wallet references and both payer balances in the approved view.
    let direct = 2 * (13 + 5 + 2 * WALLETS) + 2 * 4 + 4;
    // Four funds snapshots, four spend checks, movement and outflow,
    // selected result, book and cursor, daily settlement and transfer.
    let terminal = 4 * 7 + 4 * 3 + 4 + 1 + 6 + 3 + 13 + 5;
    // Three nonce checks, both baseline growth passes and the final
    // receipt and transfer growth comparisons. Duty release is metered.
    let publication = 3 + 2 * 3 + 7 + 8;
    work::champions::LIST_ENVELOPE
        + (review + direct + terminal + publication) * p.read()
        + (5 + 8) * p.commit()
        + work::ED25519_SIG_WORK
        + 2 * WALLETS * work::RATING_PER_CAP_WALLET
}

const fn combined(p: &work::Prices, seats: u64) -> u64 {
    let first = open_work(p);
    let last = pay_work(p);
    common(p, seats) + if first > last { first } else { last }
}

pub(crate) const fn nominal(p: &work::Prices) -> u64 {
    combined(p, JOINT_SEATS as u64)
}

pub fn base(rules: &Rules) -> Option<u64> {
    let p = rules.joint_quotes()?.prices();
    if !matches!(rules.joint_version(), 19 | 20)
        || !rules.joint_19()
        || !rules.champion_keys()
        || !rules.network()
        || p.absent() > p.read()
        || u64::from(rules.max_wallets_per_identity) > WALLETS
        || rules.max_merged_aliases > 8
    {
        return None;
    }
    // The minimum supported envelope is the current session's. The
    // ordinary admission path uses the actual envelope and policy.
    let growth = (STATE_BYTES + work::ENVELOPE_STATE_BYTES).checked_mul(u64::from(rules.state_ru_per_byte))?;
    let quote = nominal(p);
    let minimum = quote.checked_add(work::ED25519_SIG_WORK)?.checked_add(growth)?;
    (minimum <= rules.max_tx_work).then_some(quote)
}

pub fn fields() -> Fields {
    use Ty::{BytesN as B, Uint as U};
    vec![
        ("phase", U(8)),
        ("source", B(32)),
        ("action", B(32)),
        ("policy", B(32)),
        ("plan", B(32)),
        ("vote", B(32)),
        ("cut", B(32)),
        ("winner", B(32)),
        ("session", B(32)),
        ("assignment", B(32)),
        ("sessionOrdinal", U(64)),
        ("sessionStart", U(64)),
        ("sessionEnd", U(64)),
        ("opens", U(64)),
        ("closes", U(64)),
        ("expires", U(64)),
        ("issuedAt", U(64)),
        ("deadline", U(64)),
        ("mode", U(8)),
        ("quorumBps", U(16)),
        ("term", U(32)),
        ("revision", U(32)),
        ("committeeSource", B(32)),
        ("rosterRoot", B(32)),
        ("authorityHeight", U(64)),
        ("authorityItem", U(32)),
        ("serviceVerdicts", Ty::List(Box::new(Ty::Struct("ChampionActVerdict")), 8)),
        ("terms", Ty::Struct(FEE_TERMS)),
        ("bitmap", Ty::Bytes(16)),
        ("aggregate", Ty::Bytes(96)),
        ("group", B(32)),
        ("groupVersion", U(32)),
        ("excludeShared", Ty::Bool),
        ("excludeChampions", Ty::Bool),
        ("bound", U(64)),
    ]
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Body {
    pub phase: u8,
    pub source: B32,
    pub action: B32,
    pub policy: B32,
    pub plan: B32,
    pub vote: B32,
    pub cut: B32,
    pub winner: B32,
    pub session: B32,
    pub assignment: B32,
    pub session_ordinal: u64,
    pub session_start: u64,
    pub session_end: u64,
    pub opens: u64,
    pub closes: u64,
    pub expires: u64,
    pub issued_at: u64,
    pub deadline: u64,
    pub mode: u8,
    pub quorum_bps: u16,
    pub term: u32,
    pub revision: u32,
    pub committee_source: B32,
    pub roster_root: B32,
    pub authority_height: u64,
    pub authority_item: u32,
    pub champion: B32,
    pub version: u32,
    pub proofs: Vec<Proof>,
    pub asset: B32,
    pub max_fee: u128,
    pub max_work: u64,
    pub fee_expires: u64,
    pub max_bytes: u32,
    pub bitmap: [u8; 16],
    pub aggregate: [u8; 96],
    pub group: B32,
    pub group_version: u32,
    pub exclude_shared: bool,
    pub exclude_champions: bool,
    pub bound: u64,
}

fn malformed() -> Reject {
    Reject::new(codes::MALFORMED)
}
fn valid(ok: bool) -> Result<(), Reject> {
    if ok {
        Ok(())
    } else {
        Err(Reject::new(codes::FIELD_RULE))
    }
}

/// Identifies the exact opening and the original authorization window.
pub struct FundedScope<'a> {
    pub network: &'a B32,
    pub champion: &'a B32,
    pub version: u32,
    pub source: &'a B32,
    pub action: &'a B32,
    pub policy: &'a B32,
    pub closes: u64,
    pub deadline: u64,
    pub original: &'a B32,
    pub ordinal: u64,
    pub starts: u64,
    pub ends: u64,
}

/// Bind count capacity to a specific opening and authorization series.
/// Its lifetime only bounds the service reservation. It neither identifies
/// nor predicts a later payment appointment.
pub fn funded_scope(scope: FundedScope<'_>) -> B32 {
    let FundedScope {
        network,
        champion,
        version,
        source,
        action,
        policy,
        closes,
        deadline,
        original,
        ordinal,
        starts,
        ends,
    } = scope;
    keccak256_parts(&[
        b"6529/champion/funded-series/v1",
        network,
        champion,
        &version.to_be_bytes(),
        source,
        action,
        policy,
        &closes.to_be_bytes(),
        &deadline.to_be_bytes(),
        original,
        &ordinal.to_be_bytes(),
        &starts.to_be_bytes(),
        &ends.to_be_bytes(),
    ])
}

impl Body {
    /// Use only on the verified OPEN. The PAY must recover this value
    /// from the original issuance and independently prove the current row.
    pub fn funded_session(&self, network: &B32) -> B32 {
        funded_scope(FundedScope {
            network,
            champion: &self.champion,
            version: self.version,
            source: &self.source,
            action: &self.action,
            policy: &self.policy,
            closes: self.closes,
            deadline: self.deadline,
            original: &self.session,
            ordinal: self.session_ordinal,
            starts: self.session_start,
            ends: self.session_end,
        })
    }

    pub fn parse(value: &Value) -> Result<Self, Reject> {
        parse(value)
    }

    pub fn actions(&self, network: &B32) -> Vec<B32> {
        self.proofs.iter().map(|p| p.act.digest(network, &self.asset, &self.champion, self.version)).collect()
    }

    pub fn opening_action(&self, network: &B32) -> Result<B32, Reject> {
        valid(self.phase == OPEN)?;
        let rows = self.actions(network);
        valid(rows.iter().enumerate().all(|(i, d)| *d != ZERO32 && !rows[..i].contains(d)))?;
        match self.mode {
            1 | 2 if rows.len() == 1 => Ok(rows[0]),
            3 if (1..=8).contains(&rows.len()) => {
                Ok(keccak256_parts(&[b"6529/champion/voted-actions/v1", &[rows.len() as u8], &rows.concat()]))
            }
            _ => Err(malformed()),
        }
    }

    /// Fixed-width commitment after structural validation. Bitmap and
    /// aggregate attest this source. The ordinary transaction separately
    /// binds those bytes, the nonce and the submitted verdict proofs.
    pub fn expect_source(&self, network: &B32, h: &TxHeader) -> B32 {
        let mut b = b"6529/champion/voted-act/v4".to_vec();
        b.extend(ACT.to_be_bytes());
        b.extend(VERSION.to_be_bytes());
        b.extend(h.rule_version.to_be_bytes());
        b.extend(network);
        b.push(h.key_type);
        b.extend(h.principal);
        b.extend(h.key_id);
        b.extend(h.auth_ref);
        b.extend(self.champion);
        b.extend(self.version.to_be_bytes());
        b.push(self.phase);
        for x in [self.action, self.policy, self.plan, self.vote, self.cut, self.winner, self.session, self.assignment]
        {
            b.extend(x);
        }
        for t in [
            self.session_ordinal,
            self.session_start,
            self.session_end,
            self.opens,
            self.closes,
            self.expires,
            self.issued_at,
            self.deadline,
        ] {
            b.extend(t.to_be_bytes());
        }
        b.push(self.mode);
        b.extend(self.quorum_bps.to_be_bytes());
        b.extend(self.term.to_be_bytes());
        b.extend(self.revision.to_be_bytes());
        b.extend(self.committee_source);
        b.extend(self.roster_root);
        b.extend(self.authority_height.to_be_bytes());
        b.extend(self.authority_item.to_be_bytes());
        b.push(self.proofs.len() as u8);
        for (proof, digest) in self.proofs.iter().zip(self.actions(network)) {
            b.extend(digest);
            b.extend(proof.runner_key.to_be_bytes());
            b.extend(proof.auditor_key.to_be_bytes());
        }
        b.extend(self.asset);
        b.extend(self.max_fee.to_be_bytes());
        b.extend(self.max_work.to_be_bytes());
        b.extend(self.fee_expires.to_be_bytes());
        b.extend(0u128.to_be_bytes());
        b.extend(self.max_bytes.to_be_bytes());
        b.extend(self.group);
        b.extend(self.group_version.to_be_bytes());
        b.push(u8::from(self.exclude_shared));
        b.push(u8::from(self.exclude_champions));
        b.extend(self.bound.to_be_bytes());
        keccak256_parts(&[&b])
    }

    fn validate(&self, evidence: Evidence) -> Result<(), Reject> {
        let x = self;
        valid(
            ![
                x.source,
                x.action,
                x.policy,
                x.plan,
                x.session,
                x.assignment,
                x.committee_source,
                x.roster_root,
                x.champion,
                x.asset,
                x.group,
            ]
            .contains(&ZERO32)
                && x.version != 0
                && x.group_version != 0
                && (1..=3).contains(&x.mode)
                && (1..=10_000).contains(&x.quorum_bps)
                && x.opens < x.closes
                && x.closes < x.deadline
                && x.deadline <= x.expires
                && x.session_start <= x.issued_at
                && x.issued_at < x.session_end
                && x.issued_at < x.fee_expires
                && x.max_fee > 0
                && x.max_work > 0
                && x.max_bytes > 0
                && x.bitmap != [0; 16]
                && match evidence {
                    Evidence::Signed => x.aggregate != [0; 96],
                    Evidence::Proposal => x.aggregate == [0; 96],
                }
                && (1..=8).contains(&x.proofs.len()),
        )?;
        match x.phase {
            OPEN => valid(
                x.vote == ZERO32
                    && x.cut == ZERO32
                    && x.winner == ZERO32
                    && x.issued_at <= x.opens
                    && x.opens < x.session_end
                    && (x.mode == 3 || x.proofs.len() == 1),
            )?,
            PAY => valid(
                ![x.vote, x.cut, x.winner].contains(&ZERO32)
                    && x.source != x.vote
                    && x.closes <= x.issued_at
                    && x.issued_at < x.deadline
                    && x.proofs.len() == 1,
            )?,
            _ => return Err(malformed()),
        }
        let first = &x.proofs[0].act;
        for p in &x.proofs {
            let a = &p.act;
            valid(
                a.kind == 1
                    && a.mandate == 0
                    && a.amount != 0
                    && a.wake == first.wake
                    && a.index == first.index
                    && a.leaf == first.leaf
                    && a.runner == first.runner
                    && a.expires == first.expires
                    && a.recipient != x.champion
                    && a.recipient != a.runner
                    && a.runner != ZERO32
                    && p.runner_sig != [0; 64]
                    && a.auditor == ZERO32
                    && p.auditor_key == 0
                    && p.auditor_sig == [0; 64]
                    && x.issued_at < a.expires
                    && if x.phase == OPEN {
                        x.expires <= a.expires
                    } else {
                        a.expires <= x.deadline && a.expires <= x.fee_expires
                    },
            )?;
        }
        Ok(())
    }
}

fn num<N: TryFrom<u128>>(v: &Value) -> Result<N, Reject> {
    v.as_uint().and_then(|x| x.try_into().ok()).ok_or_else(malformed)
}

enum Evidence {
    Signed,
    Proposal,
}

pub fn parse(body: &Value) -> Result<Body, Reject> {
    read(body, Evidence::Signed)
}

/// Inspection only. Proposal bytes must have empty signature storage.
/// The proposed signer bitmap and every service proof remain mandatory.
pub fn parse_draft(body: &Value) -> Result<Body, Reject> {
    read(body, Evidence::Proposal)
}

pub fn shape_draft(body: &Value) -> bool {
    parse_draft(body).is_ok()
}

fn read(body: &Value, evidence: Evidence) -> Result<Body, Reject> {
    let f = body.as_struct().filter(|f| f.len() == 35).ok_or_else(malformed)?;
    let id = |i: usize| f[i].as_b32().ok_or_else(malformed);
    let rows = f[26].as_list().filter(|r| (1..=8).contains(&r.len())).ok_or_else(malformed)?;
    let mut proofs = Vec::with_capacity(rows.len());
    let mut common = None;
    for row in rows {
        let row = super::parse(ACT, row)?;
        let subject = (row.id, row.version);
        valid(common.is_none_or(|prior| prior == subject))?;
        common = Some(subject);
        let super::Change::Act(p) = row.change else { return Err(malformed()) };
        proofs.push(*p);
    }
    let (champion, version) = common.ok_or_else(malformed)?;
    let Some([asset, fee, work, expiry, tip, size]) = f[27].as_struct() else {
        return Err(malformed());
    };
    valid(tip.as_uint() == Some(0))?;
    let x = Body {
        phase: num(&f[0])?,
        source: id(1)?,
        action: id(2)?,
        policy: id(3)?,
        plan: id(4)?,
        vote: id(5)?,
        cut: id(6)?,
        winner: id(7)?,
        session: id(8)?,
        assignment: id(9)?,
        session_ordinal: num(&f[10])?,
        session_start: num(&f[11])?,
        session_end: num(&f[12])?,
        opens: num(&f[13])?,
        closes: num(&f[14])?,
        expires: num(&f[15])?,
        issued_at: num(&f[16])?,
        deadline: num(&f[17])?,
        mode: num(&f[18])?,
        quorum_bps: num(&f[19])?,
        term: num(&f[20])?,
        revision: num(&f[21])?,
        committee_source: id(22)?,
        roster_root: id(23)?,
        authority_height: num(&f[24])?,
        authority_item: num(&f[25])?,
        champion,
        version,
        proofs,
        asset: asset.as_b32().ok_or_else(malformed)?,
        max_fee: num(fee)?,
        max_work: num(work)?,
        fee_expires: num(expiry)?,
        max_bytes: num(size)?,
        bitmap: f[28].as_bytes().and_then(|x| x.try_into().ok()).ok_or_else(malformed)?,
        group: id(30)?,
        group_version: num(&f[31])?,
        exclude_shared: f[32].as_bool().ok_or_else(malformed)?,
        exclude_champions: f[33].as_bool().ok_or_else(malformed)?,
        bound: num(&f[34])?,
        aggregate: f[29].as_bytes().and_then(|x| x.try_into().ok()).ok_or_else(malformed)?,
    };
    x.validate(evidence)?;
    Ok(x)
}

pub fn shape(body: &Value) -> bool {
    parse(body).is_ok()
}

pub fn check(body: &Value, h: &TxHeader, rules: &Rules) -> Result<(), Reject> {
    check_body(body, h, rules, parse(body)?)
}

/// For the member's independent verification before a committee vote.
/// This cannot authorize relay or execution.
pub fn check_draft(body: &Value, h: &TxHeader, rules: &Rules) -> Result<(), Reject> {
    check_body(body, h, rules, parse_draft(body)?)
}

fn check_body(body: &Value, h: &TxHeader, rules: &Rules, x: Body) -> Result<(), Reject> {
    let first = &body.as_struct().ok_or_else(malformed)?[26].as_list().ok_or_else(malformed)?[0];
    if x.phase == OPEN {
        // Ordinary person wallet pays and funds the count. The executor
        // must check the payer, approved plan and independent committee.
        valid(
            h.key_type == 1
                && h.auth_ref == ZERO32
                && h.key_id != ZERO32
                && h.principal != ZERO32
                && h.principal != x.champion
                && h.fee_mode == 3
                && h.sponsor_ref == ZERO32,
        )?;
    } else {
        super::check(ACT, first, h, rules)?;
    }
    valid(
        matches!(rules.joint_version(), 19 | 20)
            && rules.joint_19()
            && rules.network_id != ZERO32
            && h.rule_version == rules.version
            && rules.network()
            && rules.champion_keys()
            && x.asset == rules.currency_asset
            && x.max_fee == h.max_fee
            && x.max_work == h.max_work
            && x.max_work <= rules.max_tx_work
            && h.tip_per_ru == 0
            && x.fee_expires == h.expires_at
            && x.issued_at < h.expires_at
            && h.not_before < h.expires_at
            && x.expect_source(&rules.network_id, h) == x.source,
    )?;
    if x.phase == OPEN {
        valid(x.opening_action(&rules.network_id)? == x.action)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Structural test bytes only. No committee or service approval is issued.
    fn row(n: u128) -> Value {
        use Value::{Bytes, Struct, Uint as U};
        let id = |n| Bytes(vec![n; 32]);
        Struct(vec![
            id(1),
            U(3),
            U(4),
            U(0),
            U(1),
            id(2),
            U(n),
            id(3),
            id(4),
            id(0),
            U(350),
            U(0),
            U(0),
            U(0),
            Bytes(vec![11; 64]),
            Bytes(vec![0; 64]),
        ])
    }

    fn draft() -> Vec<Value> {
        use Value::{Bool, Bytes, List, Struct, Uint as U};
        let id = |n| Bytes(vec![n; 32]);
        vec![
            U(1),
            id(1),
            id(2),
            id(3),
            id(4),
            id(0),
            id(0),
            id(0),
            id(7),
            id(8),
            U(41),
            U(50),
            U(360),
            U(100),
            U(200),
            U(350),
            U(95),
            U(320),
            U(3),
            U(500),
            U(1),
            U(2),
            id(9),
            id(10),
            U(17),
            U(3),
            List(vec![row(7), row(12)]),
            Struct(vec![id(6), U(100), U(500), U(145), U(0), U(1500)]),
            Bytes(vec![1; 16]),
            Bytes(vec![2; 96]),
            id(12),
            U(6),
            Bool(false),
            Bool(true),
            U(4097),
        ]
    }

    fn profile(version: u32) -> Rules {
        let mut r = Rules::v1(crate::ids::NETWORK_ID_CHAIN_1);
        for n in 1..=version {
            r.version = n;
            r.define(crate::versions::definition(n).unwrap());
            if let Some(entries) = crate::versions::entry_params(n) {
                r.apply_params(&entries).unwrap();
            }
        }
        if version == crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
            r.currency_asset = crate::ids::asset_6529();
            r.issuance_start_day = 20_810;
            r.min_tx_rule_version = crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
        }
        r
    }

    #[test]
    fn proposals_and_signed_actions_are_disjoint() {
        let mut v = draft();
        assert!(!shape_draft(&Value::Struct(v.clone())));
        v[29] = Value::Bytes(vec![0; 96]);
        let body = Value::Struct(v.clone());
        assert!(!shape(&body));
        assert!(shape_draft(&body));
        assert_eq!(parse_draft(&body).unwrap().bitmap, [1; 16]);
        for (field, len) in [(28, 16), (29, 95), (29, 97)] {
            let mut wrong = v.clone();
            wrong[field] = Value::Bytes(vec![0; len]);
            assert!(!shape_draft(&Value::Struct(wrong)));
        }
        let Value::List(rows) = &mut v[26] else { unreachable!() };
        let Value::Struct(fields) = &mut rows[0] else { unreachable!() };
        fields[14] = Value::Bytes(vec![0; 64]);
        assert!(!shape_draft(&Value::Struct(v)));
    }

    #[test]
    fn both_cold_paths_include_duties_and_terminal_growth() {
        assert_eq!((ENROLL, EVIDENCE, DUTY), (2554, 1866, 664));
        assert_eq!((OPEN_BYTES, PAY_BYTES, STATE_BYTES), (5084, 2197, 5084));
        let r = profile(19);
        let f = r.prices().faults();
        let aggregate = f.vote() + 32 * (f.key() - f.vote() + f.signer());
        assert_eq!(aggregate, 1_286_976);
        assert_eq!(common(r.prices(), 32), 356 * 3700 + aggregate + 41_200);
        assert_eq!(open_work(r.prices()), 342 * 3700 + 3 * 6900 + 22_000 + 160_000 + 16_000);
        assert_eq!(pay_work(r.prices()), 299 * 3700 + 13 * 6900 + 27_000 + 20_000 + 32_000);
        assert_eq!(nominal(r.prices()), 4_129_476);
    }

    #[test]
    fn ordinary_admission_prices_each_envelope_and_fails_below_the_floor() {
        use crate::{devnet::Body as Wire, header::SigEntry, ops::Op, rules::PriceTable};
        const BASE: u64 = 4_129_476;
        let open = Op::Devnet(Wire::voted_act_v4(&Value::Struct(draft())).unwrap());
        let wallet = [SigEntry { role: 0, key_type: 1, sig: vec![0; 65], proof: vec![] }];
        assert_eq!(base(&profile(18)), None);
        for v in [19, crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
            let mut r = profile(v);
            assert_eq!(base(&r), Some(BASE));
            assert_eq!(work::operation_base(&open, &r), Some(BASE));
            let min = work::admission_bound(&open, &wallet, &r, false).unwrap();
            assert_eq!(min, BASE + work::SECP256K1_SIG_WORK + (236 + STATE_BYTES) * 50);
            assert_eq!(work::admission_bound(&open, &wallet, &r, true), Some(min + work::POLICY_READ_MAX));
            assert!(work::check_bound(min - 1, min).is_err());
            assert!(work::check_bound(min, min).is_ok());
            r.max_tx_work = BASE + work::ED25519_SIG_WORK + (236 + STATE_BYTES) * 50;
            assert_eq!(base(&r), Some(BASE));
            r.max_tx_work -= 1;
            assert_eq!(base(&r), None);
            r.max_tx_work += 1;
            r.price_table = PriceTable::L;
            assert_eq!(base(&r), None);
        }
    }

    #[test]
    fn active_profile_fits_both_examples_without_claiming_all_prefixes_fit() {
        // The changed prefix and accepted history are charged as traversed.
        // These examples cover a quiet prefix and one current term only.
        let p = profile(19).prices();
        let opening = |seats| {
            combined(p, seats) + 90_000 + 48_264 + (236 + OPEN_BYTES) * 50 + 162_000 + (2 + 4 + 14 + 13) * p.read()
        };
        let payment = |seats| {
            let rows = 3 + 4 + 1 + 3 + 32 + 7 + 26 + 13 + 14 + 2 * 7 + 2 + 6 + 2;
            combined(p, seats) + 20_000 + 48_264 + (236 + PAY_BYTES) * 50 + rows * p.read() + 2 * p.commit()
        };
        let cap = profile(19).max_tx_work;
        assert_eq!(cap, 6_150_000);
        assert_eq!((opening(32), payment(32)), (4_817_840, 4_803_090));
        assert!(opening(32) < cap && payment(32) < cap);
        assert!(opening(64) > cap && payment(64) > cap);
        let extra = (cap - opening(32)) / p.read();
        assert!(opening(32) + extra * p.read() <= cap);
        assert!(opening(32) + (extra + 1) * p.read() > cap);
    }

    fn set_payment_values(pay: &mut [Value]) {
        for (i, field) in pay[5..=7].iter_mut().enumerate() {
            *field = Value::b32(&[(i + 5) as u8; 32]);
        }
        pay[16] = Value::Uint(200);
        pay[17] = Value::Uint(350);
        pay[26] = Value::List(vec![row(7)]);
    }

    #[test]
    fn one_role_wire_size_covers_all_choices_and_the_single_winner() {
        // Exercise the selected encoder on structural fixtures. The size
        // of a one-entry list includes both length words and empty proof.
        let encoded = |fields: Vec<Value>, auth_ref: B32, bytes: usize| {
            let value = Value::Struct(fields);
            assert!(shape(&value));
            let mut body = Vec::new();
            crate::schema::voted_act_registry().encode(&Ty::Struct("ChampionAct4Body"), &value, &mut body).unwrap();
            let mut h = Vec::new();
            TxHeader { auth_ref, ..TxHeader::default() }.encode(&mut h);
            let framing = 2 + 2 + 32 + 2 + 2;
            let list = 4 + 1 + 1 + 4 + bytes + 4;
            (body.len(), framing + h.len() + body.len() + list)
        };
        let limit = profile(19).max_tx_bytes;
        for n in 1usize..=8 {
            let mut v = draft();
            v[26] = Value::List((1..=n).map(|i| row(i as u128)).collect());
            let Value::Struct(terms) = &mut v[27] else { unreachable!() };
            terms[5] = Value::Uint(limit as u128);
            let expected = 694 + 344 * n;
            let (body, total) = encoded(v, ZERO32, 65);
            assert_eq!((body, total), (expected, expected + 260));
            assert!(total <= limit);
            if n == 8 {
                assert_eq!(total, 3706);
            }
        }
        let mut pay = draft();
        pay[0] = Value::Uint(2);
        set_payment_values(&mut pay);
        let Value::Struct(terms) = &mut pay[27] else { unreachable!() };
        terms[3] = Value::Uint(350);
        assert_eq!(encoded(pay, [1; 32], 64), (1038, 1329));
    }

    #[test]
    fn no_optional_audit_proof_or_charge_by_default() {
        let v = draft();
        assert_eq!(v.len(), fields().len());
        assert!(shape(&Value::Struct(v.clone())));
        for (at, value) in [
            (9, Value::b32(&[18; 32])),
            (13, Value::Uint(1)),
            (15, Value::Bytes(vec![1; 64])),
            (14, Value::Bytes(vec![0; 64])),
        ] {
            let mut bad = v.clone();
            let Value::List(rows) = &mut bad[26] else { unreachable!() };
            let Value::Struct(fields) = &mut rows[0] else { unreachable!() };
            fields[at] = value;
            assert!(!shape(&Value::Struct(bad)));
        }
        let mut bad = v;
        let Value::Struct(terms) = &mut bad[27] else { unreachable!() };
        terms[4] = Value::Uint(1);
        assert!(!shape(&Value::Struct(bad)));
    }

    #[test]
    fn every_voted_choice_is_ordered_and_unique() {
        let mut v = draft();
        let net = [5; 32];
        v[26] = Value::List((1..=8).map(row).collect());
        let mut b = parse(&Value::Struct(v.clone())).unwrap();
        let original = b.opening_action(&net).unwrap();
        let source = b.expect_source(&net, &TxHeader::default());
        b.proofs.swap(0, 7);
        assert_ne!(b.opening_action(&net).unwrap(), original);
        assert_ne!(b.expect_source(&net, &TxHeader::default()), source);
        b.proofs[2] = b.proofs[1].clone();
        assert!(b.opening_action(&net).is_err());
        v[26] = Value::List((1..=9).map(row).collect());
        assert!(!shape(&Value::Struct(v)));
    }

    #[test]
    fn funding_is_pinned_to_the_opening_and_not_a_future_session() {
        let x = parse(&Value::Struct(draft())).unwrap();
        let net = [5; 32];
        let funded = x.funded_session(&net);
        for i in 0..8 {
            let mut y = x.clone();
            match i {
                0 => y.session_ordinal += 1,
                1 => y.session_start += 1,
                2 => y.session_end += 1,
                3 => y.source[0] ^= 1,
                4 => y.session[0] ^= 1,
                5 => y.policy[0] ^= 1,
                6 => y.closes += 1,
                _ => y.deadline -= 1,
            }
            assert_ne!(funded, y.funded_session(&net));
        }
        let mut wallet = TxHeader { key_type: 1, principal: [8; 32], ..TxHeader::default() };
        let before = x.expect_source(&net, &wallet);
        wallet.principal[0] ^= 1;
        assert_ne!(before, x.expect_source(&net, &wallet));
    }

    #[test]
    fn census_bound_has_an_explicit_checked_width() {
        let mut v = draft();
        v.pop();
        assert!(!shape(&Value::Struct(v.clone())));
        v.push(Value::Uint(u128::from(u64::MAX)));
        assert_eq!(parse(&Value::Struct(v.clone())).unwrap().bound, u64::MAX);
        v[34] = Value::Uint(u128::from(u64::MAX) + 1);
        assert!(!shape(&Value::Struct(v)));
    }

    #[test]
    fn no_cross_phase_cast_or_group_reinterpretation() {
        let v = draft();
        let x = parse(&Value::Struct(v.clone())).unwrap();
        let h = TxHeader::default();
        let expected = x.expect_source(&[8; 32], &h);
        for i in 0..11 {
            let mut y = x.clone();
            match i {
                0 => y.session_ordinal += 1,
                1 => y.session_start += 1,
                2 => y.session_end += 1,
                3 => y.assignment[0] ^= 1,
                4 => y.group[0] ^= 1,
                5 => y.group_version += 1,
                6 => y.exclude_shared = !y.exclude_shared,
                7 => y.exclude_champions = !y.exclude_champions,
                8 => y.max_fee += 1,
                9 => y.bound += 1,
                _ => y.deadline -= 1,
            }
            assert_ne!(expected, y.expect_source(&[8; 32], &h));
        }
        let mut pay = v;
        pay[0] = Value::Uint(2);
        assert!(!shape(&Value::Struct(pay.clone())));
        set_payment_values(&mut pay);
        let Value::Struct(t) = &mut pay[27] else { unreachable!() };
        t[3] = Value::Uint(350);
        assert!(shape(&Value::Struct(pay.clone())));
        pay[16] = Value::Uint(350);
        assert!(!shape(&Value::Struct(pay)));
    }
}
