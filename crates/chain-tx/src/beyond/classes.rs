//! Extended declarations use a separate signed type.
//! Held positions have a single zero byte. The earlier 41 fields keep
//! their existing types and order.
use super::authority;
use crate::{
    codes::{self, Reject},
    hash::{B32, ZERO32},
    header::TxHeader,
    nft_ops::{self as no, ClassAdd},
    ops::code::{CLASS_ADD, POWER_CANCEL},
    rules::Rules,
    schema::{Fields, Ty::*, Value},
};

pub const EARNED: u8 = 7;
pub const SEATS: u8 = 9;
pub const SERIAL: u8 = 10;
pub const GATED: u8 = 5;
pub const CAPPED: u8 = 6;
pub const ISSUE: u8 = 0xff;
const COUNT: usize = 75;

/// NF4.4 checks both the static binding pair and a minimum of one.
/// The caller includes any buyer fee above the declared allowance in
/// required. A face-based cap can exceed u128. Split the face before
/// scaling and clamp only the final comparison to the largest request.
pub fn cap_covers(price: u128, arg: u64, reference: &B32, required: u128, max: u128) -> bool {
    let minimum = required.max(1);
    if price == 0 {
        let fixed = u128::from_be_bytes(reference[16..].try_into().unwrap());
        return arg == 0 && reference[..16] == [0; 16] && (minimum..=max).contains(&fixed);
    }
    if price > max || *reference != ZERO32 {
        return false;
    }
    let k = u128::from(arg);
    let whole = (price / 10_000).saturating_mul(k);
    let fraction = (price % 10_000) * k / 10_000;
    whole.saturating_add(fraction) >= minimum
}

pub fn fields(code: u16) -> Option<Fields> {
    if code == POWER_CANCEL {
        let mut fields = crate::schema::registry().fields("PowerCancelBody")?.clone();
        fields.push(("auth", Struct("NftAuth")));
        fields.push(("releaseTxId", BytesN(32)));
        return Some(fields);
    }
    if code == crate::nft_works::CLASS_CLOSE {
        let mut fields = crate::nft_works::fields(code)?;
        fields.push(("auth", Struct("NftAuth")));
        return Some(fields);
    }
    if code != CLASS_ADD {
        return None;
    }
    let mut fields = crate::schema::declaration_registry().fields("ClassAdd2Body")?.clone();
    assert_eq!(fields.len(), 41);
    fields.extend([
        ("termMs", Uint(64)),
        ("termEndMs", Uint(64)),
        ("gridMs", Uint(64)),
        ("graceMs", Uint(64)),
        ("renewPrice", Uint(128)),
        ("renewBy", Uint(8)),
        ("renewTo", Uint(8)),
        ("maxRenewals", Uint(32)),
        ("termOnState", Uint(8)),
        ("expiredFlags", Uint(8)),
        ("seats", Uint(64)),
        ("periodMs", Uint(64)),
        ("maxPerPeriod", Uint(64)),
        ("earn", Struct("NftEarn")),
        ("gridAnchorMs", Uint(64)),
        ("lifeFlags", Uint(8)),
        ("reserved58", Uint(8)),
        ("auth", Struct("NftAuth")),
        ("reserved60", Uint(8)),
        ("reserved61", Uint(8)),
        ("reserved62", Uint(8)),
        ("reserved63", Uint(8)),
        ("maxHolders", Uint(32)),
        ("maxPerHolder", Uint(64)),
        ("minLot", Uint(64)),
        ("perIdentityCap", Uint(64)),
        ("maxPurchasers", Uint(32)),
        ("control", List(Box::new(Uint(16)), 3)),
        ("movedLimit", Uint(64)),
        ("consenter", BytesN(32)),
        ("proceeds", Uint(8)),
        ("feeder", Uint(8)),
        ("noticeMs", Uint(64)),
        ("categories", List(Box::new(Struct("NftCategory")), 4)),
    ]);
    Some(fields)
}

pub fn nested() -> Vec<(&'static str, Fields)> {
    vec![
        (
            "NftEarn",
            vec![
                ("kind", Uint(8)),
                ("ref", BytesN(32)),
                ("arg", Uint(64)),
                ("classIndex", Uint(8)),
                ("state", Uint(8)),
                ("party", Uint(8)),
            ],
        ),
        ("NftCategory", vec![("tag", Uint(8)), ("maxHolders", Uint(32))]),
    ]
}

pub fn bounds(code: u16) -> Option<(u64, u64)> {
    if code == POWER_CANCEL {
        // Pending class closure or a court change, with one possible ActSpent.
        return Some((48_800, 176));
    }
    if code == crate::nft_works::CLASS_CLOSE {
        // One approval may append a spent act.
        return Some((crate::nft_works::op_work(code)?, 176));
    }
    // Includes the work, class, limits, life, dates and distribution records.
    (code == CLASS_ADD).then_some((130_000, 4096))
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Earn {
    pub kind: u8,
    pub reference: B32,
    pub arg: u64,
    pub class: u8,
    pub state: u8,
    pub party: u8,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Life {
    pub term_ms: u64,
    pub term_end_ms: u64,
    pub grid_ms: u64,
    pub grace_ms: u64,
    pub renew_price: u128,
    pub renew_by: u8,
    pub renew_to: u8,
    pub max_renewals: u32,
    pub term_on_state: u8,
    pub expired_flags: u8,
    pub seats: u64,
    pub period_ms: u64,
    pub max_per_period: u64,
    pub earn: Earn,
    pub grid_anchor_ms: u64,
    pub life_flags: u8,
}
impl Default for Life {
    fn default() -> Self {
        Self {
            term_ms: 0,
            term_end_ms: 0,
            grid_ms: 0,
            grace_ms: 0,
            renew_price: 0,
            renew_by: 0,
            renew_to: 0,
            max_renewals: 0,
            term_on_state: ISSUE,
            expired_flags: 0,
            seats: 0,
            period_ms: 0,
            max_per_period: 0,
            earn: Earn::default(),
            grid_anchor_ms: 0,
            life_flags: 0,
        }
    }
}

pub struct Declaration<'a> {
    pub common: ClassAdd,
    pub binding_arg: u64,
    pub binding_ref: B32,
    pub fee_cap: Option<u128>,
    pub compose: u16,
    pub no_grant: u8,
    pub pot: u8,
    pub terms_hash: B32,
    pub life: Life,
    pub limits: &'a [Value],
}

fn fail(code: u16, field: u32) -> Reject {
    Reject::field(code, field, 0)
}
fn need(ok: bool, field: u32) -> Result<(), Reject> {
    if ok {
        Ok(())
    } else {
        Err(fail(codes::FIELD_RULE, field))
    }
}
fn numeric<T: TryFrom<u128>>(v: &Value, i: u32) -> Result<T, Reject> {
    v.as_uint().and_then(|x| x.try_into().ok()).ok_or_else(|| fail(codes::FIELD_BOUND, i))
}

struct Body<'a>(&'a [Value]);
impl<'a> Body<'a> {
    fn at(&self, i: u32) -> &'a Value {
        &self.0[i as usize - 1]
    }
    fn n<T: TryFrom<u128>>(&self, i: u32) -> Result<T, Reject> {
        numeric(self.at(i), i)
    }
    fn word(&self, i: u32) -> Result<B32, Reject> {
        self.at(i).as_b32().ok_or_else(|| fail(codes::FIELD_RULE, i))
    }
    fn list(&self, i: u32) -> Result<&'a [Value], Reject> {
        self.at(i).as_list().ok_or_else(|| fail(codes::FIELD_RULE, i))
    }
    fn binding(&self, c: &ClassAdd, r: &Rules) -> Result<(u64, B32), Reject> {
        let arg = self.n::<u64>(21)?;
        let reference = self.word(22)?;
        if c.binding == GATED {
            // NF4.4 fixes a group version at birth. Zero would follow
            // the group's next edit. This profile has no step or release.
            need(c.role == no::role::EDITION, 2)?;
            need(c.variation == no::variation::IDENTICAL, 3)?;
            need(matches!(c.supply_rule, no::supply::FIXED | no::supply::WINDOW | no::supply::DECISION), 4)?;
            need(c.gift_rule == no::gift::FREE, 14)?;
            need(self.n::<u32>(21)? != 0, 21)?;
            need(reference != ZERO32, 22)?;
            return Ok((arg, reference));
        }
        if c.binding != CAPPED {
            need(arg == 0, 21)?;
            need(reference == ZERO32, 22)?;
            return Ok((arg, reference));
        }
        // The cap applies here to numbered issuer and window mints. The primary
        // MARKET auction does not apply the resale check.
        need(
            matches!(c.supply_rule, no::supply::FIXED | no::supply::WINDOW) && c.numbering == no::numbering::AT_MINT,
            11,
        )?;
        need(c.gift_rule == no::gift::NONE, 14)?;
        need(self.word(19)? == ZERO32, 21)?;
        need((arg == 0) == (c.price == 0), 21)?;
        let covers = |v| cap_covers(c.price, arg, &reference, v, r.max_amount);
        need(c.price == 0 || reference == ZERO32, 22)?;
        need(covers(1), if c.price == 0 { 22 } else { 21 })?;
        need(covers(c.sale_floor), 16)?;
        need(covers(c.resale.min_per_sale), 17)?;
        Ok((arg, reference))
    }
    fn fee_cap(&self, c: &ClassAdd, r: &Rules) -> Result<Option<u128>, Reject> {
        let flag = self.n::<u8>(40)?;
        if flag > 1 {
            return Err(fail(codes::BAD_ENUM, 40));
        }
        need(flag == 0 || c.binding == CAPPED, 40)?;
        let allowance = self.n::<u128>(41)?;
        if allowance > r.max_amount {
            return Err(fail(codes::FIELD_BOUND, 41));
        }
        need(flag == 1 || allowance == 0, 41)?;
        Ok((flag == 1).then_some(allowance))
    }
    fn life(&self, c: &ClassAdd, r: &Rules) -> Result<Life, Reject> {
        let term_ms = self.n::<u64>(42)?;
        let term_end_ms = self.n::<u64>(43)?;
        need(term_ms == 0 || (term_end_ms == 0 && c.numbering != no::numbering::NONE), 42)?;
        let grid_ms = self.n::<u64>(44)?;
        if grid_ms != 0 {
            need(term_ms % grid_ms == 0 && (1..=4).contains(&(term_ms / grid_ms)), 44)?;
        } else {
            need(c.supply_rule != SEATS || term_ms == 0, 44)?;
        }
        let grace_ms = self.n(45)?;
        need((term_ms != 0 || grace_ms == 0) && (grid_ms == 0 || grace_ms <= term_ms), 45)?;
        let renew_price = self.n(46)?;
        if renew_price > r.max_amount {
            return Err(fail(codes::FIELD_BOUND, 46));
        }
        let renew_by = self.n(47)?;
        need(
            matches!(renew_by, 0..=16 | 0x80)
                && (renew_by == 0 || term_ms != 0)
                && (!matches!(renew_by, 1..=16) || renew_price == 0),
            47,
        )?;
        let renew_to = self.n(48)?;
        let max_renewals = self.n(49)?;
        let term_on_state = self.n(50)?;
        need(term_ms != 0 || term_on_state == ISSUE, 50)?;
        let expired_flags = self.n::<u8>(51)?;
        need(expired_flags <= 7 && (term_ms != 0 || term_end_ms != 0 || expired_flags == 0), 51)?;
        let seats = self.n(52)?;
        need(if c.supply_rule == SEATS { (1..=no::MAX_QUANTITY).contains(&seats) } else { seats == 0 }, 52)?;
        let period_ms = self.n::<u64>(53)?;
        let max_per_period = self.n::<u64>(54)?;
        need((period_ms == 0) == (max_per_period == 0) && (period_ms == 0 || c.supply_rule != no::supply::MARKET), 54)?;
        let [kind, reference, arg, class, state, party] =
            self.at(55).as_struct().ok_or_else(|| fail(codes::FIELD_RULE, 55))?
        else {
            return Err(fail(codes::FIELD_RULE, 55));
        };
        let earn = Earn {
            kind: numeric(kind, 55)?,
            reference: reference.as_b32().ok_or_else(|| fail(codes::FIELD_RULE, 55))?,
            arg: numeric(arg, 55)?,
            class: numeric(class, 55)?,
            state: numeric(state, 55)?,
            party: numeric(party, 55)?,
        };
        if c.supply_rule != EARNED {
            need(earn == Earn::default(), 55)?
        } else {
            let valid = match earn.kind {
                1 => {
                    earn.reference != ZERO32
                        && (1..=u32::MAX as u64).contains(&earn.arg)
                        && (earn.class, earn.state, earn.party) == (0, 0, 0)
                }
                2 => {
                    (1..=16).contains(&earn.party)
                        && (earn.reference, earn.arg, earn.class, earn.state) == (ZERO32, 0, 0, 0)
                }
                3 => earn.class != 0 && (earn.reference, earn.arg, earn.party) == (ZERO32, 0, 0),
                _ => return Err(fail(codes::BAD_ENUM, 55)),
            };
            need(valid, 55)?;
        }
        let grid_anchor_ms = self.n(56)?;
        need(grid_ms != 0 || grid_anchor_ms == 0, 56)?;
        let life_flags = self.n::<u8>(57)?;
        need(life_flags == 0 || (c.supply_rule == EARNED && life_flags == 1), 57)?;
        Ok(Life {
            term_ms,
            term_end_ms,
            grid_ms,
            grace_ms,
            renew_price,
            renew_by,
            renew_to,
            max_renewals,
            term_on_state,
            expired_flags,
            seats,
            period_ms,
            max_per_period,
            earn,
            grid_anchor_ms,
            life_flags,
        })
    }

    fn limits(&self, compose: u16, pot: u8) -> Result<(), Reject> {
        let max_holders: u32 = self.n(64)?;
        let max_per_holder: u64 = self.n(65)?;
        let min_lot: u64 = self.n(66)?;
        need(max_per_holder == 0 || min_lot <= max_per_holder, 66)?;
        let cap: u64 = self.n(67)?;
        let max_buyers: u32 = self.n(68)?;
        let control = self.list(69)?;
        if control.len() > 3 {
            return Err(fail(codes::FIELD_BOUND, 69));
        }
        let mut last = 0;
        for x in control {
            let bps: u16 = numeric(x, 69)?;
            if !(1..=10_000).contains(&bps) {
                return Err(fail(codes::FIELD_BOUND, 69));
            }
            need(bps > last, 69)?;
            last = bps;
        }
        let moved: u64 = self.n(70)?;
        let consenter = self.word(71)?;
        let proceeds: u8 = self.n(72)?;
        let feeder: u8 = self.n(73)?;
        let notice: u64 = self.n(74)?;
        let categories = self.list(75)?;
        need(consenter != ZERO32 || (last == 0 && moved == 0 && categories.is_empty()), 71)?;
        need((feeder != 0) == (pot == 3), 73)?;
        need(feeder != 0 || notice == 0, 74)?;
        if categories.len() > 4 {
            return Err(fail(codes::FIELD_BOUND, 75));
        }
        let mut previous = None;
        for row in categories {
            let [tag, count] = row.as_struct().ok_or_else(|| fail(codes::FIELD_RULE, 75))? else {
                return Err(fail(codes::FIELD_RULE, 75));
            };
            let tag: u8 = numeric(tag, 75)?;
            numeric::<u32>(count, 75)?;
            need(previous.is_none_or(|n| n < tag), 75)?;
            previous = Some(tag);
        }
        let limited = (max_holders, max_per_holder, min_lot, cap, max_buyers, consenter, proceeds, feeder)
            != (0, 0, 0, 0, 0, ZERO32, 0, 0);
        need(!limited || compose == 0, 24)
    }
}

/// Check the ordinary field bounds and pairs against the existing matrix.
/// Each new supply still has its own cap, numbering and per-mint rules.
fn check_common(c: &ClassAdd, r: &Rules) -> Result<(), Reject> {
    let mut profile = no::Open {
        roles: &[1, 2, 3, 4, 5, 6, 7, 8, 10, 11, 12, 13, 14, 15, 16, 17, 18],
        bindings: if c.numbering == no::numbering::AT_MINT {
            &[no::binding::FREE, no::binding::IDENTITY, GATED, CAPPED]
        } else {
            &[no::binding::FREE, no::binding::IDENTITY, CAPPED]
        },
        gift_rules: if c.binding == CAPPED { no::Open::TIER_1.gift_rules } else { no::Open::of(r).gift_rules },
        resale_bases: no::Open::of(r).resale_bases,
        ..no::Open::TIER_1
    };
    if c.resale.base == no::resale_base::NEW_HIGH
        && c.numbering == no::numbering::NONE
        && c.supply_rule == no::supply::FIXED
    {
        profile.resale_bases = no::Open::TIER_1.resale_bases;
    }
    if matches!(c.supply_rule, EARNED | SEATS | SERIAL) {
        // Validate the common no-sale, no-window, no-decision columns.
        // These adjusted values never enter the signed or stored record.
        let mut base = c.clone();
        base.supply_rule = no::supply::FIXED;
        base.cap = base.cap.max(1);
        if c.supply_rule == SERIAL {
            if c.per_mint_max > u32::from(r.max_mint_units) {
                return Err(fail(codes::FIELD_BOUND, 18));
            }
            base.per_mint_max = 0;
        }
        no::check_class_add_in(&base, r, &profile)?;
        need(!matches!(c.role, no::role::ORIGINAL | no::role::OPEN), 4)?;
        if c.supply_rule == SERIAL {
            need(c.cap == 0, 5)?;
            need(c.per_mint_max > 0, 18)?;
        }
        need(c.supply_rule == EARNED || c.numbering == no::numbering::AT_MINT, 10)?;
    } else {
        no::check_class_add_in(c, r, &profile)?;
    }
    need(!matches!(c.role, 12 | 16..=18) || c.numbering == no::numbering::AT_MINT, 10)?;
    need(!matches!(c.role, 11 | 12 | 17 | 18) || c.binding == no::binding::IDENTITY, 11)
}

impl<'a> Declaration<'a> {
    pub fn parse(body: &'a Value, r: &Rules) -> Result<Self, Reject> {
        if !crate::actions::active(r) {
            return Err(Reject::new(codes::UNKNOWN_VERSION));
        }
        let f = Body(body.as_struct().filter(|f| f.len() == COUNT).ok_or_else(|| Reject::new(codes::MALFORMED))?);
        let common = ClassAdd::from_fields(&f.0[..18]).ok_or_else(|| Reject::new(codes::MALFORMED))?;
        if common.supply_rule == no::supply::RECIPE {
            // Keep the output restrictions of the existing recipe profile.
            // The signed and stored supply and sale tags remain RECIPE.
            let prefix = Value::Struct(f.0[..41].to_vec());
            need(crate::nft_rights::Declaration::parse(&prefix, r)?.recipe, 4)?;
        } else {
            check_common(&common, r)?;
        }
        // Other assets, scheduled bindings, twins and seals use separate
        // checks. Refuse them here before a declaration can drop their data.
        let (binding_arg, binding_ref) = f.binding(&common, r)?;
        for i in [19, 20, 28, 31, 33, 34] {
            need(f.word(i)? == ZERO32, i)?;
        }
        for i in [26, 27, 29, 30, 32, 36, 37] {
            need(f.n::<u128>(i)? == 0, i)?;
        }
        for i in [23, 39] {
            need(f.list(i)?.is_empty(), i)?;
        }
        let compose: u16 = f.n(24)?;
        need(compose <= 1 && (compose == 0 || common.binding == no::binding::FREE), 24)?;
        let no_grant: u8 = f.n(25)?;
        need(no_grant == 0 || (no_grant & !0x3e == 0 && common.binding == no::binding::IDENTITY), 25)?;
        let pot: u8 = f.n(35)?;
        if !matches!(pot, 0 | 2 | 3) {
            return Err(fail(codes::BAD_ENUM, 35));
        }
        need(common.role != 14 || pot == 2, 2)?;
        need(compose == 0 || pot == 0, 35)?;
        let terms_hash = f.word(38)?;
        need(pot != 0 || terms_hash == ZERO32, 38)?;
        let fee_cap = f.fee_cap(&common, r)?;
        let life = f.life(&common, r)?;
        need(f.n::<u8>(58)? == 0, 58)?;
        authority::check_auth(f.at(59), 59)?;
        for i in 60..=63 {
            need(f.n::<u8>(i)? == 0, i)?;
        }
        f.limits(compose, pot)?;
        Ok(Self {
            common,
            binding_arg,
            binding_ref,
            fee_cap,
            compose,
            no_grant,
            pot,
            terms_hash,
            life,
            limits: &f.0[63..],
        })
    }
}

pub fn check(code: u16, body: &Value, _h: &TxHeader, r: &Rules) -> Result<(), Reject> {
    if code == POWER_CANCEL {
        return cancellation(body, r).map(|_| ());
    }
    if code == crate::nft_works::CLASS_CLOSE {
        return closing(body, r).map(|_| ());
    }
    if code != CLASS_ADD {
        return Err(Reject::new(codes::UNKNOWN_OP));
    }
    Declaration::parse(body, r).map(|_| ())
}

pub fn closing(body: &Value, r: &Rules) -> Result<(B32, u8), Reject> {
    if !crate::actions::active(r) {
        return Err(Reject::new(codes::UNKNOWN_VERSION));
    }
    let malformed = Reject::new(codes::MALFORMED);
    let f = body.as_struct().filter(|v| v.len() == 3).ok_or(malformed)?;
    let basic = Value::Struct(f[..2].to_vec());
    let crate::nft_works::Action::Close(id, index) = crate::nft_works::action(crate::nft_works::CLASS_CLOSE, &basic)?
    else {
        return Err(malformed);
    };
    authority::check_auth(&f[2], 3)?;
    Ok((id, index))
}

/// A release cancellation must name its origin even with a collective
/// approval. Other slots have no such origin and require a zero word.
pub fn cancellation(body: &Value, r: &Rules) -> Result<crate::content_ops::PowerCancel, Reject> {
    use crate::content_ops::{self, object_kind, slot, PowerCancel, HOLDER_PATH};
    if !crate::actions::active(r) {
        return Err(Reject::new(codes::UNKNOWN_VERSION));
    }
    let fields = body.as_struct().filter(|v| v.len() == 7).ok_or(Reject::new(codes::MALFORMED))?;
    let o = PowerCancel::from_fields(&fields[..5]).ok_or(Reject::new(codes::MALFORMED))?;
    if matches!(o.slot, slot::CLASS_CLOSE | slot::MODE_FREEZE) {
        content_ops::check_power_cancel(&o, r)?;
    } else {
        need(o.object_kind == object_kind::WORK, 1)?;
        need(o.object_id != ZERO32, 2)?;
        if o.slot == slot::POWER {
            if !(1..=no::power::LAST).contains(&o.index) {
                return Err(fail(codes::BAD_ENUM, 4));
            }
            need(o.index != no::power::ADD_WORK, 4)?;
            need(o.creator == HOLDER_PATH || content_ops::STANDING_POWERS.contains(&o.index), 5)?;
        } else {
            need(matches!(o.slot, 7 | 8), 3)?;
            // The court checks the scope index against the pending record.
            if o.slot == 7 && o.index == 0 {
                return Err(fail(codes::FIELD_BOUND, 4));
            }
            need(o.creator == HOLDER_PATH, 5)?;
        }
    }
    authority::check_auth(&fields[5], 6)?;
    let origin = fields[6].as_b32().ok_or(Reject::new(codes::MALFORMED))?;
    need((origin != ZERO32) == (o.slot == 7), 7)?;
    Ok(o)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn static_caps_reject_mixed_pairs_and_compare_the_full_product() {
        let max = crate::rules::SUPPLY_CAP;
        let mut fixed = ZERO32;
        fixed[16..].copy_from_slice(&max.to_be_bytes());
        assert!(cap_covers(0, 0, &fixed, max, max));
        assert!(!cap_covers(0, 1, &fixed, 1, max));
        assert!(!cap_covers(0, 0, &fixed, 1, max - 1));
        assert!(!cap_covers(1, 10_000, &fixed, 1, max));
        fixed[0] = 1;
        assert!(!cap_covers(0, 0, &fixed, 1, max));
        assert!(!cap_covers(0, 0, &ZERO32, 0, max));
        assert!(!cap_covers(9_999, 1, &ZERO32, 0, max));
        assert!(cap_covers(10_000, 1, &ZERO32, 1, max));
        assert!(cap_covers(19_999, 2, &ZERO32, 3, max));
        assert!(!cap_covers(19_999, 2, &ZERO32, 4, max));
        // The product overflows u128 even where the final cap fits.
        let exact = (max / 10_000) * 100_000_000_000;
        assert!(cap_covers(max, 100_000_000_000, &ZERO32, exact, max));
        assert!(!cap_covers(max, 100_000_000_000, &ZERO32, exact + 1, max));
        assert!(cap_covers(max, u64::MAX, &ZERO32, u128::MAX, max));
    }
}
