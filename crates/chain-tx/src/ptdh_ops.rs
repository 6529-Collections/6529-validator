//! The pTDH row's operation bodies (P65, proxy TDH, sections 2 and 10 at
//! the reference draft A): PTDH_GRANT, PTDH_REVOKE,
//! PTDH_END_SET and PTDH_RATE, the scope a grant names (`GrantScope`), and
//! their step-6 rules. Each body is its schema's fields in order
//! (`schema.rs`), with `from_fields` and `to_fields` for `ops::Op`.
//!
//! Step 6 reads the body, the header and the rules only. Details follow P40
//! 2.6: a field's number, and a list item's 1-based position. A scope's
//! items are numbered in one flat order across its four lists
//! (categories, then repWaves, then waves, then decisions, from 1), so a
//! detail names the item wherever it sits.

use crate::codes::{self, Reject};
use crate::hash::{keccak256, word_address, Abi, B32, ZERO32};
use crate::ops::RatingSet;
use crate::rules::Rules;
use crate::schema::{registry, Ty, Value};
use crate::wave_ops::{body, list_field, BodyField, ALL};

/// `GrantScope.flags` (section 2). UNLIMITED stands alone; REP, WAVE_REP
/// and DECISIONS each exclude the list they would make redundant.
pub mod scope {
    pub const UNLIMITED: u8 = 1;
    pub const NIC: u8 = 1 << 1;
    pub const REP: u8 = 1 << 2;
    pub const DECISIONS: u8 = 1 << 3;
    pub const WAVE_REP: u8 = 1 << 4;
    /// Bits 5 to 7: zero in every scope, so a later row can give them a
    /// meaning without a scope of today's changing what it covers.
    pub const RESERVED: u8 = 0xE0;
}

/// A grant's vote keys (section 2): kind and id. Kinds 2 to 4 are reserved
/// and never written, so a key's kind alone says how wide it is.
pub mod key {
    /// Every decision; id zero. The UNLIMITED scope's key.
    pub const UNLIMITED: u8 = 1;
    /// Every wave decision; id zero.
    pub const ALL_DECISIONS: u8 = 5;
    /// Every decision of a wave; id the waveId.
    pub const WAVE: u8 = 6;
    /// One decision; id the decisionId.
    pub const DECISION: u8 = 7;
}

/// A grantee's kind, and a holder's (P61 1.6's holder kinds 1 and 2).
pub mod grantee {
    pub const PRINCIPAL: u8 = 1;
    /// An address word: a wallet, bound to an identity or not.
    pub const ADDRESS: u8 = 2;
}

/// The domain tag of a scope's id (section 2; appendix B).
pub const SCOPE_TAG: &str = "6529.PtdhScope.v1";

/// Each scope list's CE maximum: 3.2's most `maxScopeItems`, so one list
/// can hold every item a scope may carry and the bound in force is step
/// 6's (0x0109), never the decoder's.
pub const MAX_SCOPE_LIST: u32 = 8;
/// PTDH_GRANT's `grantees` and `amounts` CE maximum: 3.2's most
/// `maxGranteesPerTx`.
pub const MAX_GRANTEES: u32 = 128;
/// PTDH_REVOKE's `grantIds` CE maximum: 3.2's most `maxRevokesPerTx`.
pub const MAX_REVOKES: u32 = 16;

/// `list<bytes32>`: a scope's lists and PTDH_REVOKE's ids.
impl BodyField for Vec<B32> {
    fn from_value(v: &Value) -> Option<Vec<B32>> {
        v.as_list()?.iter().map(<B32 as BodyField>::from_value).collect()
    }
    fn to_value(&self) -> Value {
        Value::List(self.iter().map(BodyField::to_value).collect())
    }
}

body! {
    /// What a grant covers (section 2). Stored once per distinct scope
    /// (`PtdhScope[scopeId]`), shared by every grant that names it.
    #[derive(PartialOrd, Ord, Hash)]
    GrantScope {
        flags: u8 = "flags",
        categories: Vec<B32> = "categories",
        rep_waves: Vec<B32> = "repWaves",
        waves: Vec<B32> = "waves",
        decisions: Vec<B32> = "decisions",
    }
}

body! {
    /// A grantee (section 10): an identity, or a wallet's address word.
    #[derive(Copy, PartialOrd, Ord, Hash)]
    PtdhGrantee {
        kind: u8 = "kind",
        id: B32 = "id",
    }
}

list_field!(PtdhGrantee);

/// The families a scope counts in (section 2). REP, NIC and wave REP are
/// the budget families; a scope with no decision family is ratings-only.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Families {
    pub rep: bool,
    pub nic: bool,
    pub wave_rep: bool,
    pub decisions: bool,
}

impl Families {
    /// Whether the scope counts in any budget family.
    pub fn budget(&self) -> bool {
        self.rep || self.nic || self.wave_rep
    }

    /// Whether the scope has no decision family: its grants have no `in`
    /// and no `held`, and are ACTIVE from their block (section 3).
    pub fn ratings_only(&self) -> bool {
        !self.decisions
    }
}

/// A scope's list, by its place in the flat item order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScopeList {
    Categories,
    RepWaves,
    Waves,
    Decisions,
}

impl GrantScope {
    fn has(&self, bit: u8) -> bool {
        self.flags & bit != 0
    }

    /// The families this scope counts in (section 2).
    pub fn families(&self) -> Families {
        let all = self.has(scope::UNLIMITED);
        Families {
            rep: all || self.has(scope::REP) || !self.categories.is_empty(),
            nic: all || self.has(scope::NIC),
            wave_rep: all || self.has(scope::WAVE_REP) || !self.rep_waves.is_empty(),
            decisions: all || self.has(scope::DECISIONS) || !self.waves.is_empty() || !self.decisions.is_empty(),
        }
    }

    /// The vote keys a grant of this scope holds its decision side under,
    /// in the scope's order (section 2, "Order"): UNLIMITED or
    /// ALL_DECISIONS alone, else each wave ascending, then each decision
    /// ascending. Empty for a ratings-only scope.
    pub fn vote_keys(&self) -> Vec<(u8, B32)> {
        if self.has(scope::UNLIMITED) {
            return vec![(key::UNLIMITED, ZERO32)];
        }
        if self.has(scope::DECISIONS) {
            return vec![(key::ALL_DECISIONS, ZERO32)];
        }
        let waves = self.waves.iter().map(|w| (key::WAVE, *w));
        waves.chain(self.decisions.iter().map(|d| (key::DECISION, *d))).collect()
    }

    /// The items of the four lists together.
    pub fn item_count(&self) -> usize {
        self.categories.len() + self.rep_waves.len() + self.waves.len() + self.decisions.len()
    }

    /// Every list item in the flat order step 6 and the handler's details
    /// name: (its item number from 1, its list, its id).
    pub fn items(&self) -> impl Iterator<Item = (u32, ScopeList, &B32)> + '_ {
        self.categories
            .iter()
            .map(|id| (ScopeList::Categories, id))
            .chain(self.rep_waves.iter().map(|id| (ScopeList::RepWaves, id)))
            .chain(self.waves.iter().map(|id| (ScopeList::Waves, id)))
            .chain(self.decisions.iter().map(|id| (ScopeList::Decisions, id)))
            .enumerate()
            .map(|(i, (list, id))| (i as u32 + 1, list, id))
    }

    /// The flat item number of `decisions[k]`, for a detail.
    pub fn decision_item(&self, k: usize) -> u32 {
        (self.categories.len() + self.rep_waves.len() + self.waves.len() + k + 1) as u32
    }

    /// The flat item number of `waves[k]`, for a detail.
    pub fn wave_item(&self, k: usize) -> u32 {
        (self.categories.len() + self.rep_waves.len() + k + 1) as u32
    }

    /// The scope's CE bytes, under GrantScope's schema.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        registry()
            .encode(&Ty::Struct("GrantScope"), &self.to_value(), &mut out)
            .expect("a scope step 6 passed fits its schema");
        out
    }

    /// `scopeId = H("6529.PtdhScope.v1", bytes32 keccak256(CE(GrantScope)))`
    /// (section 2): the key of the one record every grant of this scope
    /// shares.
    pub fn scope_id(&self) -> B32 {
        Abi::tagged(SCOPE_TAG).bytes32(&keccak256(&self.encode())).hash()
    }
}

body! {
    /// PTDH_GRANT (0x0801): one grant per grantee, each of the shared
    /// amount or its own (`amounts` of one entry, or one per grantee).
    PtdhGrant {
        scope: GrantScope = "scope",
        end_day: u32 = "endDay",
        grantees: Vec<PtdhGrantee> = "grantees",
        amounts: Vec<u64> = "amounts",
    }
}

impl PtdhGrant {
    /// The i-th grantee's amount (i from 0), once step 6 has passed.
    pub fn amount(&self, i: usize) -> u64 {
        match self.amounts.as_slice() {
            [one] => *one,
            each => each[i],
        }
    }

    /// A, the sum of the per-grantee amounts (section 4), in u128.
    pub fn total(&self) -> u128 {
        (0..self.grantees.len()).map(|i| u128::from(self.amount(i))).sum()
    }
}

body! {
    /// PTDH_REVOKE (0x0802).
    PtdhRevoke {
        grant_ids: Vec<B32> = "grantIds",
    }
}

body! {
    /// PTDH_END_SET (0x0803): a new end day, or 0 for an indefinite grant.
    PtdhEndSet {
        grant_id: B32 = "grantId",
        end_day: u32 = "endDay",
    }
}

/// PTDH_RATE (0x0804, section 6): RATING_SET's seven fields with their
/// numbers, then `grantId` as field 8. The rating is written as the
/// grantor's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PtdhRate {
    pub rating: RatingSet,
    pub grant_id: B32,
}

impl PtdhRate {
    /// The schema's field names, in order.
    pub const FIELDS: &'static [&'static str] =
        &["matter", "targetKind", "target", "category", "categoryName", "value", "priorVersion", "grantId"];

    /// The body from its decoded fields; `None` when they don't fit.
    pub fn from_fields(f: &[Value]) -> Option<PtdhRate> {
        let [matter, target_kind, target, category, name, value, prior, grant] = f else { return None };
        Some(PtdhRate {
            rating: RatingSet {
                matter: <u8 as BodyField>::from_value(matter)?,
                target_kind: <u8 as BodyField>::from_value(target_kind)?,
                target: <B32 as BodyField>::from_value(target)?,
                category: <B32 as BodyField>::from_value(category)?,
                category_name: name.as_str()?.to_owned(),
                value: <i64 as BodyField>::from_value(value)?,
                prior_version: <u64 as BodyField>::from_value(prior)?,
            },
            grant_id: <B32 as BodyField>::from_value(grant)?,
        })
    }

    /// The fields in schema order.
    pub fn to_fields(&self) -> Vec<Value> {
        let r = &self.rating;
        vec![
            r.matter.to_value(),
            r.target_kind.to_value(),
            r.target.to_value(),
            r.category.to_value(),
            Value::Str(r.category_name.clone()),
            r.value.to_value(),
            r.prior_version.to_value(),
            self.grant_id.to_value(),
        ]
    }
}

// ------------------------------------------------------------- step 6

fn rule(field: u32, item: u32) -> Reject {
    Reject::field(codes::FIELD_RULE, field, item)
}

/// A scope's step 6 (section 10, field 1), its checks in P65's order: a
/// reserved flag bit (0x010A); UNLIMITED with anything else, or a flag with
/// the list it covers (0x010D); an empty scope (0x010D); more than
/// `maxScopeItems` items (0x0109, the first item past the limit); then each
/// item in flat order: a zero id, a category of ALL, or an id not above the
/// one before it in its list (0x010D, that item). `field` is the scope's
/// field number in the body.
pub fn check_scope(s: &GrantScope, field: u32, rules: &Rules) -> Result<(), Reject> {
    if s.flags & scope::RESERVED != 0 {
        return Err(Reject::field(codes::BAD_ENUM, field, 0));
    }
    let lists_empty = s.item_count() == 0;
    let has = |bit: u8| s.flags & bit != 0;
    let overlap = (has(scope::UNLIMITED) && (s.flags != scope::UNLIMITED || !lists_empty))
        || (has(scope::REP) && !s.categories.is_empty())
        || (has(scope::WAVE_REP) && !s.rep_waves.is_empty())
        || (has(scope::DECISIONS) && (!s.waves.is_empty() || !s.decisions.is_empty()));
    if overlap {
        return Err(rule(field, 0));
    }
    if s.flags == 0 && lists_empty {
        return Err(rule(field, 0));
    }
    let most = usize::from(rules.max_scope_items);
    if s.item_count() > most {
        return Err(Reject::field(codes::FIELD_BOUND, field, most as u32 + 1));
    }
    let mut before: Option<(ScopeList, &B32)> = None;
    for (item, list, id) in s.items() {
        let ascending = match before {
            Some((l, prev)) if l == list => id > prev,
            _ => true,
        };
        if *id == ZERO32 || (list == ScopeList::Categories && *id == ALL) || !ascending {
            return Err(rule(field, item));
        }
        before = Some((list, id));
    }
    Ok(())
}

/// PTDH_GRANT's step 6 (section 10), in field order. Field 2, `endDay`, has
/// no step-6 rule: the handler's 0x280C judges it against the day.
///
/// Field 3: 1 to `maxGranteesPerTx` grantees (0x0109, item 0); then each
/// grantee in order: its kind 1 or 2 (0x010A), a non-zero id and, for kind
/// 2, an address word (0x010D), and no repeat of an earlier grantee
/// (0x010D, the later item). Field 4: one amount, or one per grantee
/// (0x010D, item 0), each at least `minGrantAmount` (0x0109, its item).
pub fn check_grant(o: &PtdhGrant, rules: &Rules) -> Result<(), Reject> {
    check_scope(&o.scope, 1, rules)?;
    let n = o.grantees.len();
    if n == 0 || n > usize::from(rules.max_grantees_per_tx) {
        return Err(Reject::field(codes::FIELD_BOUND, 3, 0));
    }
    for (k, g) in o.grantees.iter().enumerate() {
        let item = k as u32 + 1;
        if !matches!(g.kind, grantee::PRINCIPAL | grantee::ADDRESS) {
            return Err(Reject::field(codes::BAD_ENUM, 3, item));
        }
        if g.id == ZERO32 || (g.kind == grantee::ADDRESS && word_address(&g.id).is_none()) {
            return Err(rule(3, item));
        }
        if o.grantees[..k].contains(g) {
            return Err(rule(3, item));
        }
    }
    if o.amounts.len() != 1 && o.amounts.len() != n {
        return Err(rule(4, 0));
    }
    if let Some(k) = o.amounts.iter().position(|a| *a < rules.min_grant_amount) {
        return Err(Reject::field(codes::FIELD_BOUND, 4, k as u32 + 1));
    }
    Ok(())
}

/// PTDH_REVOKE's step 6 (section 10): 1 to `maxRevokesPerTx` ids (0x0109,
/// field 1); each non-zero and above the one before it (0x010D, field 1 and
/// the item).
pub fn check_revoke(o: &PtdhRevoke, rules: &Rules) -> Result<(), Reject> {
    let n = o.grant_ids.len();
    if n == 0 || n > usize::from(rules.max_revokes_per_tx) {
        return Err(Reject::field(codes::FIELD_BOUND, 1, 0));
    }
    for (k, id) in o.grant_ids.iter().enumerate() {
        if *id == ZERO32 || (k > 0 && *id <= o.grant_ids[k - 1]) {
            return Err(rule(1, k as u32 + 1));
        }
    }
    Ok(())
}

/// PTDH_END_SET's step 6 (section 10): `grantId` non-zero (0x010D, field
/// 1). The day is the handler's (0x280C), which knows the current day.
pub fn check_end_set(o: &PtdhEndSet) -> Result<(), Reject> {
    if o.grant_id == ZERO32 {
        return Err(rule(1, 0));
    }
    Ok(())
}

/// PTDH_RATE's step 6 (section 6): RATING_SET's for fields 1 to 7 but its
/// "`target` not p", since the rater is the grant's grantor, which step 6
/// cannot know (the handler's check 6 decides it); then `grantId` non-zero
/// (0x010D, field 8). A wave target outside a rule set with waves is
/// refused there as RATING_SET's is.
pub fn check_rate(o: &PtdhRate, rules: &Rules) -> Result<(), Reject> {
    crate::ops::check_rating_fields(&o.rating, None, rules)?;
    if o.grant_id == ZERO32 {
        return Err(rule(8, 0));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::address_word;
    use crate::ops::{Op, TARGET_PRINCIPAL, TARGET_WAVE};

    fn rules() -> Rules {
        Rules::ptdh_preview([1; 32])
    }

    fn field(code: u16, f: u32, i: u32) -> Result<(), Reject> {
        Err(Reject::field(code, f, i))
    }

    fn id(n: u8) -> B32 {
        [n; 32]
    }

    fn scope(flags: u8, categories: &[u8], rep_waves: &[u8], waves: &[u8], decisions: &[u8]) -> GrantScope {
        let ids = |l: &[u8]| l.iter().map(|n| id(*n)).collect::<Vec<_>>();
        GrantScope {
            flags,
            categories: ids(categories),
            rep_waves: ids(rep_waves),
            waves: ids(waves),
            decisions: ids(decisions),
        }
    }

    /// Every pTDH body survives its schema value: the zero body and a full
    /// one, through `Op`.
    #[test]
    fn every_body_round_trips() {
        let r = registry();
        for code in crate::ptdh::OPS {
            let body = format!("{}Body", r.primary_type(code, 1).unwrap());
            let zero = r.zero(&Ty::Struct(r.struct_names().find(|n| *n == body).unwrap()));
            let op = Op::from_value(code, &zero).unwrap_or_else(|| panic!("0x{code:04X} has no typed body"));
            assert_eq!((op.code(), op.to_value()), (code, zero), "0x{code:04X}");
        }
        let full = [
            Op::PtdhGrant(Box::new(PtdhGrant {
                scope: scope(scope::NIC, &[1], &[2, 3], &[4], &[5]),
                end_day: 20_800,
                grantees: vec![PtdhGrantee { kind: 1, id: id(6) }, PtdhGrantee { kind: 2, id: address_word(&[7; 20]) }],
                amounts: vec![10, 20],
            })),
            Op::PtdhRevoke(PtdhRevoke { grant_ids: vec![id(1), id(2)] }),
            Op::PtdhEndSet(PtdhEndSet { grant_id: id(3), end_day: 9 }),
            Op::PtdhRate(PtdhRate {
                rating: RatingSet {
                    matter: 1,
                    target_kind: 1,
                    target: id(4),
                    category: id(5),
                    category_name: "art".into(),
                    value: -7,
                    prior_version: 8,
                },
                grant_id: id(9),
            }),
        ];
        for op in full {
            let mut out = Vec::new();
            let code = op.code();
            let body = format!("{}Body", r.primary_type(code, 1).unwrap());
            let ty = Ty::Struct(r.struct_names().find(|n| *n == body).unwrap());
            r.encode(&ty, &op.to_value(), &mut out).unwrap();
            assert_eq!(Op::from_value(code, &op.to_value()), Some(op), "0x{code:04X}");
        }
        let names = |s: &str| r.fields(s).unwrap().iter().map(|(n, _)| *n).collect::<Vec<_>>();
        assert_eq!(PtdhRate::FIELDS, names("PtdhRateBody"));
        assert_eq!(PtdhGrant::FIELDS, names("PtdhGrantBody"));
        assert_eq!(PtdhRevoke::FIELDS, names("PtdhRevokeBody"));
        assert_eq!(PtdhEndSet::FIELDS, names("PtdhEndSetBody"));
        assert_eq!(GrantScope::FIELDS, names("GrantScope"));
        assert_eq!(PtdhGrantee::FIELDS, names("PtdhGrantee"));
    }

    /// P65 10's CE maxima (`ptdhLists`): a 9th item in a scope list, a
    /// 129th grantee or amount and a 17th grant id fail decoding at step 1,
    /// 0x0109; the list at its maximum decodes. No signer encodes the longer
    /// list, so its bytes are the maximal one's with the count raised and
    /// one more item.
    #[test]
    fn the_lists_ce_maxima() {
        use crate::schema::Reader;
        let r = registry();
        // The maximal value's CE, then the list at `count_at` one longer.
        let one_more = |ty: &str, v: Value, count_at: usize, item: &[u8]| {
            let t = Ty::Struct(r.struct_names().find(|n| *n == ty).unwrap());
            let mut ce = Vec::new();
            r.encode(&t, &v, &mut ce).unwrap();
            assert!(r.decode(&t, &mut Reader::new(&ce)).is_ok(), "{ty} at its maximum");
            let n = u32::from_be_bytes(ce[count_at..count_at + 4].try_into().unwrap());
            ce[count_at..count_at + 4].copy_from_slice(&(n + 1).to_be_bytes());
            ce.splice(count_at + 4..count_at + 4, item.iter().copied());
            r.decode(&t, &mut Reader::new(&ce)).map(|_| ())
        };
        let ids = |n: u8| (1..=n).map(|i| [i; 32]).collect::<Vec<B32>>();
        // GrantScope: flags, then `categories`' count at byte 1.
        let sc = GrantScope { categories: ids(8), ..GrantScope::default() };
        assert_eq!(one_more("GrantScope", sc.to_value(), 1, &[0xee; 32]), Err(codes::FIELD_BOUND));
        // PtdhRevokeBody: `grantIds`' count first.
        let rv = PtdhRevoke { grant_ids: (1..=16u32).map(|i| [i as u8; 32]).collect() };
        assert_eq!(one_more("PtdhRevokeBody", rv.to_value(), 0, &[0xee; 32]), Err(codes::FIELD_BOUND));
        // PtdhGrantBody: the scope (a flag, four empty lists), endDay, then
        // `grantees`' count; `amounts`' after the 128 grantees.
        let who: Vec<PtdhGrantee> =
            (0..128u32).map(|i| PtdhGrantee { kind: 1, id: [(i as u8).wrapping_add(1); 32] }).collect();
        let g = PtdhGrant {
            scope: GrantScope { flags: scope::NIC, ..GrantScope::default() },
            end_day: 0,
            grantees: who,
            amounts: vec![1; 128],
        };
        let grantees_at = 1 + 4 * 4 + 4;
        let extra = [&[1u8][..], &[0xee; 32]].concat();
        assert_eq!(one_more("PtdhGrantBody", g.to_value(), grantees_at, &extra), Err(codes::FIELD_BOUND));
        let amounts_at = grantees_at + 4 + 128 * 33;
        assert_eq!(one_more("PtdhGrantBody", g.to_value(), amounts_at, &[0; 8]), Err(codes::FIELD_BOUND));
    }

    /// Section 2's families and vote keys, in the scope's order.
    #[test]
    fn families_and_vote_keys() {
        let f = |rep, nic, wave_rep, decisions| Families { rep, nic, wave_rep, decisions };
        let none: Vec<(u8, B32)> = vec![];
        let cases = [
            (scope(scope::UNLIMITED, &[], &[], &[], &[]), f(true, true, true, true), vec![(key::UNLIMITED, ZERO32)]),
            (
                scope(scope::DECISIONS, &[], &[], &[], &[]),
                f(false, false, false, true),
                vec![(key::ALL_DECISIONS, ZERO32)],
            ),
            (scope(scope::NIC, &[], &[], &[], &[]), f(false, true, false, false), none.clone()),
            (scope(scope::REP, &[], &[], &[], &[]), f(true, false, false, false), none.clone()),
            (scope(0, &[1, 2], &[], &[], &[]), f(true, false, false, false), none.clone()),
            (scope(scope::WAVE_REP, &[], &[], &[], &[]), f(false, false, true, false), none.clone()),
            (scope(0, &[], &[3], &[], &[]), f(false, false, true, false), none),
            (
                scope(scope::NIC, &[], &[3], &[4, 5], &[6]),
                f(false, true, true, true),
                vec![(key::WAVE, id(4)), (key::WAVE, id(5)), (key::DECISION, id(6))],
            ),
        ];
        for (i, (s, fam, keys)) in cases.into_iter().enumerate() {
            assert_eq!(s.families(), fam, "case {i}");
            assert_eq!(s.vote_keys(), keys, "case {i}");
            assert_eq!(s.families().ratings_only(), s.vote_keys().is_empty(), "case {i}");
        }
        let s = scope(0, &[1, 2], &[3], &[4, 5], &[6]);
        let items: Vec<(u32, ScopeList)> = s.items().map(|(i, l, _)| (i, l)).collect();
        assert_eq!(items[0], (1, ScopeList::Categories));
        assert_eq!(items[2], (3, ScopeList::RepWaves));
        assert_eq!(items[5], (6, ScopeList::Decisions));
        assert_eq!((s.wave_item(1), s.decision_item(0)), (5, 6));
    }

    /// The scope's id is H over keccak256 of its CE, so two scopes that
    /// differ anywhere differ in id, and the same scope always has the same
    /// one (section 2).
    #[test]
    fn the_scope_id() {
        let a = scope(scope::NIC, &[1], &[], &[4], &[]);
        let b = scope(scope::NIC, &[1], &[], &[], &[4]);
        assert_eq!(a.scope_id(), a.clone().scope_id());
        assert_ne!(a.scope_id(), b.scope_id(), "the same id in another list is another scope");
        let want = Abi::tagged("6529.PtdhScope.v1").bytes32(&keccak256(&a.encode())).hash();
        assert_eq!(a.scope_id(), want);
        // CE: flags, then each list as a 4-byte count and its ids.
        let ce = a.encode();
        assert_eq!(ce.len(), 1 + 4 + 32 + 4 + 4 + 32 + 4);
        assert_eq!(&ce[..5], &[scope::NIC, 0, 0, 0, 1]);
        // Check the CE hash and scopeId against each `ptdhScope` encoding.
        let cases = [
            (
                scope(scope::UNLIMITED, &[], &[], &[], &[]),
                "0xc3f0c95f87261184bd80af154bb8f0a547822bcb02eb060b15ddbd518b4378ab",
                "0xed48cd3d3dcb9c28d7c05a8874723877b451997a3a7ded78e86dc9ff5145d575",
            ),
            (
                scope(scope::NIC | scope::REP, &[], &[], &[], &[]),
                "0xacf43e234cf6c0123cedcb4bec73162cb67d66b0244f35a5e1399ab63777ebdd",
                "0xec3a106d7659ffe4df1f888dcad1dfd7b754a9936b1233e1b9cbcf300a8fc8f0",
            ),
        ];
        let rep_waves = GrantScope {
            rep_waves: vec![
                crate::hash::unhex32("0x8fc7b9cb7e5361cfbc2177f02ce38818d2ff0fa05eb5b2c02ea9ce89fff812d3").unwrap(),
                crate::hash::unhex32("0xedb1dab4ab26fb90ba2cda70b54f60d6fe6e03fe0289814e4a670891ea3b0e1c").unwrap(),
            ],
            ..GrantScope::default()
        };
        let cases = [
            cases[0].clone(),
            cases[1].clone(),
            (
                rep_waves,
                "0x05f681d261412b6293e387f03e3dc45bafe33c9ae42bd8682e2d05ede88d650c",
                "0xfaaaabbf0aafb7b2493148c1122842cd729546900d73eb3eaa98444b81d1b282",
            ),
        ];
        for (sc, ce_hash, id) in cases {
            assert_eq!(crate::hash::hex(&keccak256(&sc.encode())), ce_hash);
            assert_eq!(crate::hash::hex(&sc.scope_id()), id);
        }
    }

    /// P65's `ptdhScope` step-6 faults of field 1, in their order.
    #[test]
    fn scope_step_6() {
        let r = rules();
        let check = |s: GrantScope| check_scope(&s, 1, &r);
        assert_eq!(check(scope(scope::UNLIMITED, &[], &[], &[], &[])), Ok(()));
        let four = scope::NIC | scope::REP | scope::WAVE_REP | scope::DECISIONS;
        assert_eq!(check(scope(four, &[], &[], &[], &[])), Ok(()));
        assert_eq!(check(scope(scope::NIC, &[1, 2], &[3], &[4], &[5])), Ok(()));
        // 1: a reserved bit, before anything else.
        for bit in [0x20, 0x40, 0x80] {
            assert_eq!(check(scope(bit | scope::UNLIMITED, &[0], &[], &[], &[])), field(codes::BAD_ENUM, 1, 0));
        }
        // 2: UNLIMITED with anything; a flag with the list it covers.
        assert_eq!(check(scope(scope::UNLIMITED | scope::NIC, &[], &[], &[], &[])), field(codes::FIELD_RULE, 1, 0));
        assert_eq!(check(scope(scope::UNLIMITED, &[], &[], &[1], &[])), field(codes::FIELD_RULE, 1, 0));
        assert_eq!(check(scope(scope::REP, &[1], &[], &[], &[])), field(codes::FIELD_RULE, 1, 0));
        assert_eq!(check(scope(scope::WAVE_REP, &[], &[1], &[], &[])), field(codes::FIELD_RULE, 1, 0));
        assert_eq!(check(scope(scope::DECISIONS, &[], &[], &[1], &[])), field(codes::FIELD_RULE, 1, 0));
        assert_eq!(check(scope(scope::DECISIONS, &[], &[], &[], &[1])), field(codes::FIELD_RULE, 1, 0));
        // A flag with another family's list is fine.
        assert_eq!(check(scope(scope::REP, &[], &[1], &[2], &[3])), Ok(()));
        // 3: nothing at all.
        assert_eq!(check(scope(0, &[], &[], &[], &[])), field(codes::FIELD_RULE, 1, 0));
        // 4: past maxScopeItems (8), naming the first item past it.
        assert_eq!(check(scope(0, &[1, 2], &[3, 4], &[5, 6], &[7, 8])), Ok(()));
        assert_eq!(check(scope(0, &[1, 2], &[3, 4], &[5, 6], &[7, 8, 9])), field(codes::FIELD_BOUND, 1, 9));
        let small = Rules { max_scope_items: 1, ..r.clone() };
        assert_eq!(check_scope(&scope(0, &[], &[], &[1, 2], &[]), 1, &small), field(codes::FIELD_BOUND, 1, 2));
        // `ptdhScope`'s case: 5 categories and 4 waves, the 9th item past.
        assert_eq!(check(scope(0, &[1, 2, 3, 4, 5], &[], &[6, 7, 8, 9], &[])), field(codes::FIELD_BOUND, 1, 9));
        // The bound comes before the items' own rules.
        assert_eq!(check(scope(0, &[0; 9], &[], &[], &[])), field(codes::FIELD_BOUND, 1, 9));
        // 5: each item in flat order: zero, ALL among categories, or not
        // above the one before it in its own list.
        assert_eq!(check(scope(0, &[1], &[0], &[], &[])), field(codes::FIELD_RULE, 1, 2));
        assert_eq!(check(scope(0, &[0xff], &[], &[], &[])), field(codes::FIELD_RULE, 1, 1));
        assert_eq!(check(scope(0, &[], &[0xff], &[], &[])), Ok(()), "ALL is a category's rule alone");
        assert_eq!(check(scope(0, &[2, 1], &[], &[], &[])), field(codes::FIELD_RULE, 1, 2));
        assert_eq!(check(scope(0, &[1], &[2], &[3, 3], &[])), field(codes::FIELD_RULE, 1, 4));
        assert_eq!(check(scope(0, &[], &[], &[5], &[4])), Ok(()), "each list ascends on its own");
        assert_eq!(check(scope(0, &[], &[], &[5], &[4, 6, 6])), field(codes::FIELD_RULE, 1, 4));
        // The first failing item wins.
        assert_eq!(check(scope(0, &[2, 1], &[0], &[], &[])), field(codes::FIELD_RULE, 1, 2));
    }

    fn grant(grantees: Vec<PtdhGrantee>, amounts: Vec<u64>) -> PtdhGrant {
        PtdhGrant { scope: scope(scope::NIC, &[], &[], &[], &[]), end_day: 0, grantees, amounts }
    }

    fn who(kind: u8, n: u8) -> PtdhGrantee {
        match kind {
            grantee::ADDRESS => PtdhGrantee { kind, id: address_word(&[n; 20]) },
            _ => PtdhGrantee { kind, id: id(n) },
        }
    }

    /// PTDH_GRANT's step 6, fields 1, 3 and 4 in order (section 10).
    #[test]
    fn grant_step_6() {
        let r = rules();
        let ok = grant(vec![who(1, 1), who(2, 2)], vec![5]);
        assert_eq!(check_grant(&ok, &r), Ok(()));
        assert_eq!(check_grant(&grant(vec![who(1, 1), who(2, 2)], vec![5, 6]), &r), Ok(()));
        // Field 2 has no step-6 rule.
        assert_eq!(check_grant(&PtdhGrant { end_day: 1, ..ok.clone() }, &r), Ok(()));
        // Field 1 first.
        let bad_scope = PtdhGrant { scope: scope(0, &[], &[], &[], &[]), grantees: vec![], ..ok.clone() };
        assert_eq!(check_grant(&bad_scope, &r), field(codes::FIELD_RULE, 1, 0));
        // Field 3: 1 to maxGranteesPerTx (20, the owner's case with R2's
        // end day).
        assert_eq!(check_grant(&grant(vec![], vec![5]), &r), field(codes::FIELD_BOUND, 3, 0));
        let most: Vec<PtdhGrantee> = (1..=20).map(|n| who(1, n)).collect();
        assert_eq!(check_grant(&grant(most.clone(), vec![1]), &r), Ok(()));
        let more = [most, vec![who(1, 21)]].concat();
        assert_eq!(check_grant(&grant(more, vec![1]), &r), field(codes::FIELD_BOUND, 3, 0));
        // Each grantee: its kind, its id, an address word for kind 2.
        assert_eq!(check_grant(&grant(vec![who(1, 1), who(3, 2)], vec![1]), &r), field(codes::BAD_ENUM, 3, 2));
        assert_eq!(check_grant(&grant(vec![who(0, 2)], vec![1]), &r), field(codes::BAD_ENUM, 3, 1));
        let zero = PtdhGrantee { kind: 1, id: ZERO32 };
        assert_eq!(check_grant(&grant(vec![who(1, 1), zero], vec![1]), &r), field(codes::FIELD_RULE, 3, 2));
        let not_word = PtdhGrantee { kind: 2, id: id(5) };
        assert_eq!(check_grant(&grant(vec![not_word], vec![1]), &r), field(codes::FIELD_RULE, 3, 1));
        let zero_word = PtdhGrantee { kind: 2, id: ZERO32 };
        assert_eq!(check_grant(&grant(vec![zero_word], vec![1]), &r), field(codes::FIELD_RULE, 3, 1));
        // A repeat names the later item; the same id as the other kind is
        // another grantee.
        let rep = grant(vec![who(1, 1), who(2, 2), who(1, 1)], vec![1]);
        assert_eq!(check_grant(&rep, &r), field(codes::FIELD_RULE, 3, 3));
        let word = address_word(&[4; 20]);
        let two_kinds = vec![PtdhGrantee { kind: 1, id: word }, PtdhGrantee { kind: 2, id: word }];
        assert_eq!(check_grant(&grant(two_kinds, vec![1]), &r), Ok(()));
        // Field 4: one amount or one per grantee, each at least
        // minGrantAmount (1).
        let three = vec![who(1, 1), who(1, 2), who(1, 3)];
        assert_eq!(check_grant(&grant(three, vec![1, 2]), &r), field(codes::FIELD_RULE, 4, 0));
        assert_eq!(check_grant(&grant(vec![who(1, 1)], vec![]), &r), field(codes::FIELD_RULE, 4, 0));
        assert_eq!(check_grant(&grant(vec![who(1, 1), who(1, 2)], vec![3, 0]), &r), field(codes::FIELD_BOUND, 4, 2));
        let dear = Rules { min_grant_amount: 10, ..r.clone() };
        assert_eq!(check_grant(&grant(vec![who(1, 1)], vec![9]), &dear), field(codes::FIELD_BOUND, 4, 1));
        assert_eq!(check_grant(&grant(vec![who(1, 1)], vec![10]), &dear), Ok(()));
        // Field 3 before field 4.
        assert_eq!(check_grant(&grant(vec![who(3, 1)], vec![]), &r), field(codes::BAD_ENUM, 3, 1));
        // A shared amount counts once a grantee.
        let g = grant(vec![who(1, 1), who(1, 2), who(1, 3)], vec![u64::MAX]);
        assert_eq!(g.total(), 3 * u128::from(u64::MAX));
        assert_eq!(grant(vec![who(1, 1), who(1, 2)], vec![4, 6]).total(), 10);
    }

    /// PTDH_REVOKE's and PTDH_END_SET's step 6 (section 10).
    #[test]
    fn revoke_and_end_set_step_6() {
        let r = rules();
        let revoke = |ids: &[u8]| check_revoke(&PtdhRevoke { grant_ids: ids.iter().map(|n| id(*n)).collect() }, &r);
        assert_eq!(revoke(&[1, 2, 3]), Ok(()));
        assert_eq!(revoke(&[]), field(codes::FIELD_BOUND, 1, 0));
        let sixteen: Vec<u8> = (1..=16).collect();
        assert_eq!(revoke(&sixteen), Ok(()));
        assert_eq!(revoke(&(1..=17).collect::<Vec<u8>>()), field(codes::FIELD_BOUND, 1, 0));
        assert_eq!(revoke(&[0, 1]), field(codes::FIELD_RULE, 1, 1));
        assert_eq!(revoke(&[1, 1]), field(codes::FIELD_RULE, 1, 2));
        assert_eq!(revoke(&[1, 3, 2]), field(codes::FIELD_RULE, 1, 3));
        assert_eq!(check_end_set(&PtdhEndSet { grant_id: id(1), end_day: 0 }), Ok(()));
        assert_eq!(check_end_set(&PtdhEndSet { grant_id: ZERO32, end_day: 5 }), field(codes::FIELD_RULE, 1, 0));
    }

    fn rate_base() -> PtdhRate {
        PtdhRate {
            rating: RatingSet {
                matter: 1,
                target_kind: TARGET_PRINCIPAL,
                target: id(4),
                category: crate::ids::category_id("art"),
                category_name: "art".into(),
                value: 3,
                prior_version: 0,
            },
            grant_id: id(9),
        }
    }

    /// PTDH_RATE's step 6 (section 6): RATING_SET's for fields 1 to 7 but
    /// the self-rating, then `grantId`.
    #[test]
    fn rate_step_6() {
        let r = rules();
        let base = rate_base();
        assert_eq!(check_rate(&base, &r), Ok(()));
        let with = |f: fn(&mut PtdhRate)| {
            let mut o = rate_base();
            f(&mut o);
            check_rate(&o, &r)
        };
        assert_eq!(with(|o| o.rating.matter = 3), field(codes::BAD_ENUM, 1, 0));
        assert_eq!(with(|o| o.rating.target_kind = 3), field(codes::BAD_ENUM, 2, 0));
        assert_eq!(with(|o| o.rating.target = ZERO32), field(codes::FIELD_RULE, 3, 0));
        assert_eq!(with(|o| o.rating.category = [0xff; 32]), field(codes::FIELD_RULE, 4, 0));
        assert_eq!(with(|o| o.rating.category_name = "art@".into()), field(codes::BAD_TEXT, 5, 0));
        assert_eq!(with(|o| o.rating.value = i64::MAX), field(codes::FIELD_BOUND, 6, 0));
        assert_eq!(with(|o| o.grant_id = ZERO32), field(codes::FIELD_RULE, 8, 0));
        // Fields 1 to 7 come first.
        let both = |o: &mut PtdhRate| {
            o.rating.matter = 0;
            o.grant_id = ZERO32;
        };
        assert_eq!(with(both), field(codes::BAD_ENUM, 1, 0));
        // A wave rating: matter 1, category zero allowed, as RATING_SET's.
        let wave = |o: &mut PtdhRate| {
            o.rating.target_kind = TARGET_WAVE;
            o.rating.category = ZERO32;
            o.rating.category_name = String::new();
        };
        assert_eq!(with(wave), Ok(()));
        let wave_nic = |o: &mut PtdhRate| {
            o.rating.target_kind = TARGET_WAVE;
            o.rating.matter = 2;
            o.rating.category = ZERO32;
            o.rating.category_name = String::new();
        };
        assert_eq!(with(wave_nic), field(codes::FIELD_RULE, 2, 0));
        // Without the waves row a wave target fails as RATING_SET's does.
        let no_waves = Rules::row6_preview([1; 32]);
        let mut w = base.clone();
        w.rating.target_kind = TARGET_WAVE;
        assert_eq!(check_rate(&w, &no_waves), field(codes::FIELD_RULE, 2, 0));
    }

    /// The self-rating is the handler's for PTDH_RATE, so a target equal to
    /// the signer's principal passes step 6, while RATING_SET's own step 6
    /// still refuses it.
    #[test]
    fn rate_leaves_the_self_rating_to_the_handler() {
        let r = rules();
        let h = crate::header::TxHeader { principal: id(4), ..Default::default() };
        let rating = RatingSet {
            matter: 2,
            target_kind: TARGET_PRINCIPAL,
            target: id(4),
            category: ZERO32,
            category_name: String::new(),
            value: 1,
            prior_version: 0,
        };
        assert_eq!(Op::RatingSet(rating.clone()).check(&h, &r), field(codes::FIELD_RULE, 3, 0));
        assert_eq!(Op::PtdhRate(PtdhRate { rating, grant_id: id(1) }).check(&h, &r), Ok(()));
    }
}
