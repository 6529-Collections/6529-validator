//! Rule 19 rehearsal. Native NFT address holders only, as in NFT_TRANSFER.
use crate::codes::{self, Reject};
use crate::hash::{word_address, B32, ZERO32};
use crate::header::TxHeader;
use crate::rules::Rules;
use crate::schema::{
    Fields, Reader,
    Ty::{Bytes, BytesN, List, Set, Struct, Uint},
    Value,
};

mod declarations;
pub use declarations::{declarations_enabled, writer_domain};

/// Reads of the work, class, other terms, list and counter when creating a class.
pub fn class_reads(vaultable: bool) -> u64 {
    if vaultable {
        8
    } else {
        10
    }
}

/// The earlier writer's separate vaultable flag and ClassWorld.
pub const DECLARATION_BYTES: u64 = 103 + 289;
pub fn declaration_cleanup_reads(classes: u64) -> u64 {
    2 * classes + 2
}

/// Free editions, custody, seals and recipe outputs. The common body passes NF1's existing FIXED checks. Only
/// a verified recipe changes the supply and sale tags after those checks.
pub struct Declaration {
    pub no_grant: u8,
    pub common: crate::nft_ops::ClassAdd,
    pub recipe: bool,
    pub vaultable: bool,
    /// An open distribution in a free edition. None in previous declarations.
    pub distribution: Option<B32>,
    pub set: B32,
    pub term: u64,
    pub seal_at: u64,
    pub plain: B32,
}
impl Declaration {
    pub fn parse(value: &Value, rules: &Rules) -> Result<Self, Reject> {
        use crate::nft_ops as no;
        if !declarations_enabled(rules) {
            return Err(Reject::new(codes::UNKNOWN_VERSION));
        }
        let f = value.as_struct().filter(|a| a.len() == 41).ok_or_else(malformed)?;
        let mut common = no::ClassAdd::from_fields(&f[..18]).ok_or_else(malformed)?;
        require(common.role == no::role::EDITION, 0x010a, 2)?;
        require(common.variation == no::variation::IDENTICAL, 0x010a, 3)?;
        let recipe = common.supply_rule == no::supply::RECIPE;
        require(recipe || common.supply_rule == no::supply::FIXED, 0x010a, 4)?;
        // Free editions have separate immutable flags in the existing 41-field
        // declaration. A distribution and custody can never share a class.
        let free = !recipe && common.binding == no::binding::FREE && crate::actions::active(rules);
        require(
            common.numbering == no::numbering::AT_MINT || free && common.numbering == no::numbering::NONE,
            0x010a,
            10,
        )?;
        let mut distribution = None;
        if free {
            let pot: u8 = uint(&f[34])?;
            require(matches!(pot, 0 | 2), 0x010a, 35)?;
            if pot == 2 {
                distribution = Some(word(&f[37])?);
            }
        }
        let identity = !free
            && rules.private_identity_class()
            && !(composition_profile(rules) && recipe && common.binding == no::binding::FREE);
        let binding = if identity { no::binding::IDENTITY } else { no::binding::FREE };
        require(common.binding == binding, 0x010a, 11)?;
        require(!identity || !recipe, 0x010a, 4)?;
        if recipe {
            require(common.sale_handler == no::sale::RECIPE, 0x010d, 12)?;
            common.supply_rule = no::supply::FIXED;
            common.sale_handler = no::sale::NONE;
        }
        require(common.gift_rule == no::gift::FREE, 0x010a, 14)?;
        require(common.resale == no::ResaleTerms::default(), 0x010d, 17)?;
        if identity {
            // Open field 11 on this exact version only. No widening of the v1 matrix.
            let open = no::Open { bindings: &[no::binding::IDENTITY], ..*no::Open::of(rules) };
            no::check_class_add_in(&common, rules, &open)?;
        } else {
            no::check_class_add(&common, rules)?;
        }
        for i in [19, 20, 22, 31, 33, 38] {
            if i == 38 && distribution.is_some() {
                continue;
            }
            require(word(&f[i - 1])? == ZERO32, 0x010d, i as u32)?;
        }
        let no_grant: u8 = uint(&f[24])?;
        require(if identity { no_grant & !0x3e == 0 } else { no_grant == 0 }, 0x010d, 25)?;
        for i in [21, 26, 35, 36, 37, 40, 41] {
            if i == 35 && distribution.is_some() {
                continue;
            }
            require(f[i - 1].as_uint() == Some(0), 0x010d, i as u32)?;
        }
        for i in [23, 39] {
            require(f[i - 1].as_list().is_some_and(|a| a.is_empty()), 0x010d, i as u32)?;
        }
        let compose: u16 = uint(&f[23])?;
        require(compose <= 1 && (!recipe || compose == 0), 0x010d, 24)?;
        let twin: u8 = uint(&f[26])?;
        require(twin <= 1 && (!recipe || twin == 0), 0x010a, 27)?;
        let set = word(&f[27])?;
        require((set != ZERO32) == (twin == 1), 0x010d, 28)?;
        let term: u64 = uint(&f[28])?;
        if twin == 1 {
            require(
                (86_400_000..=if rules.joint_19() { rules.custody_max_ms } else { 34_560_000_000 }).contains(&term),
                0x0109,
                29,
            )?;
        } else {
            require(term == 0, 0x010d, 29)?;
        }
        let seal: u8 = uint(&f[29])?;
        require(seal <= 1 && (!recipe || seal == 0), 0x010a, 30)?;
        let seal_at: u64 = uint(&f[31])?;
        require(seal == 1 || seal_at == 0, 0x010d, 32)?;
        let plain = word(&f[33])?;
        require((plain != ZERO32) == (seal == 1), 0x010d, 34)?;
        if free {
            require(compose == 1 || distribution.is_some(), 0x010d, 24)?;
            require(compose == 0 || distribution.is_none(), 0x010d, 35)?;
            require(twin == 0, 0x010d, 27)?;
            require(seal == 0, 0x010d, 30)?;
            return Ok(Self {
                common,
                recipe,
                vaultable: compose == 1,
                distribution,
                set,
                term,
                seal_at,
                plain,
                no_grant,
            });
        }
        if identity {
            require(compose == 0, 0x010d, 24)?;
            require(twin == 0 || (rules.joint_19() && rules.runs(CUSTODY, 1)), 0x010d, 27)?;
            require(seal == 0 || (rules.joint_19() && rules.runs(OPEN, 1)), 0x010d, 30)?;
            return Ok(Self {
                common,
                recipe,
                distribution: None,
                vaultable: false,
                set,
                term,
                seal_at,
                plain,
                no_grant,
            });
        }
        // A class without a declaration uses the original version.
        require(recipe || compose == 1 || twin == 1 || seal == 1, 0x010d, 24)?;
        Ok(Self { common, recipe, distribution: None, vaultable: compose == 1, set, term, seal_at, plain, no_grant })
    }
}

pub const GRANT: u16 = 0x1440;
pub const END: u16 = 0x1441;
pub const LOCK: u16 = 0x1442;
pub const UNLOCK: u16 = 0x1443;

pub const DEPOSIT: u16 = 0x1447;
pub const WITHDRAW: u16 = 0x1448;
pub const EQUIP: u16 = 0x1449;
pub const REMOVE: u16 = 0x144a;
pub const LIEN_SET: u16 = 0x1452;
pub const LIEN_FUND: u16 = 0x1453;
pub const LIEN_SETTLE: u16 = 0x1454;
pub const LIEN_RELEASE: u16 = 0x1455;
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Offer {
    pub item: Item,
    pub asset: B32,
    pub principal: u128,
    pub repay: u128,
    pub cap: u128,
    pub term: u64,
    pub offer_end: u64,
    pub window: u64,
    pub bps: u16,
    pub lender_kind: u8,
    pub lender: B32,
    pub bind: B32,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Loan {
    Offer(Offer),
    Fund { mode: u8, pay: u128, min: u128, round: u32, bind: B32, max_right: u128 },
    Settle { mode: u8, max_pay: u128, max_right: u128 },
    Release(u8),
}
pub const DISTRIBUTE: u16 = 0x1450;
pub const CLAIM: u16 = 0x1451;
pub const APPROVAL_OPEN: u16 = 0x1456;
pub const APPROVAL_SIGN: u16 = 0x1457;
pub const DECLARE: u16 = 0x144d;
pub const RUN: u16 = 0x144b;
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recipe {
    pub inputs: Vec<(Item, u64)>,
    pub outputs: Vec<(u8, u64)>,
    pub start: u64,
    pub end: u64,
    pub max: u64,
    pub runs: u64,
    pub shares: Vec<u16>,
}
pub const COMPOSE: u16 = 0x144c;
pub const CITE: u16 = 0x144e;
pub const SET: u16 = 0x1464;
pub const CUSTODY: u16 = 0x1465;
pub const OPEN: u16 = 0x1466;
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Statement {
    pub item: Item,
    pub audit: u64,
    pub until: u64,
    pub hash: B32,
    pub count: u64,
    pub expiry: u64,
    pub approvals: Vec<(u8, [u8; 65])>,
}
pub fn identity(code: u16) -> bool {
    matches!(
        code,
        LIEN_SET
            ..=LIEN_RELEASE
                | DISTRIBUTE
                | APPROVAL_OPEN
                | APPROVAL_SIGN
                | DECLARE
                | COMPOSE
                | CITE
                | SET
                | CUSTODY
                | OPEN
    )
}
pub type Slot = (u8, Vec<(B32, u8)>);
pub fn nested() -> Vec<(&'static str, Fields)> {
    vec![
        // A CE bytes65 is r || s || v. Typed data only supports bytes1..32.
        ("NftSetApproval", vec![("member", Uint(8)), ("r", BytesN(32)), ("s", BytesN(32)), ("v", Uint(8))]),
        (
            "NftRecipeIn",
            vec![
                ("kind", Uint(8)),
                ("workId", BytesN(32)),
                ("classIndex", Uint(8)),
                ("serial", Uint(64)),
                ("quantity", Uint(64)),
            ],
        ),
        ("NftRecipeOut", vec![("classIndex", Uint(8)), ("quantity", Uint(64))]),
        ("NftClaim", vec![("workId", BytesN(32)), ("classIndex", Uint(8))]),
        ("NftClassRef", vec![("workId", BytesN(32)), ("classIndex", Uint(8))]),
        ("NftSlot", vec![("slot", Uint(8)), ("accepts", List(Box::new(Struct("NftClassRef")), 4))]),
        ("NftCite", vec![("relation", Uint(8)), ("parent", BytesN(32))]),
        (
            "NftGrant",
            vec![
                ("right", Uint(8)),
                ("use", Uint(8)),
                ("mode", Uint(8)),
                ("mayEnd", Uint(8)),
                ("grantee", BytesN(32)),
                ("fromMs", Uint(64)),
                ("endMs", Uint(64)),
                ("epoch", Uint(32)),
                ("quantity", Uint(64)),
            ],
        ),
    ]
}
pub fn fields(code: u16) -> Option<Fields> {
    let mut f = vec![("workId", BytesN(32)), ("classIndex", Uint(8)), ("serial", Uint(64))];
    match code {
        DEPOSIT | WITHDRAW => f.extend([
            ("kind", Uint(8)),
            ("id", BytesN(32)),
            ("childClass", Uint(8)),
            ("childSerial", Uint(64)),
            ("amount", Uint(128)),
        ]),
        EQUIP => {
            f.extend([("slot", Uint(8)), ("childWork", BytesN(32)), ("childClass", Uint(8)), ("childSerial", Uint(64))])
        }
        REMOVE => f.push(("slot", Uint(8))),
        LIEN_SET => f.extend([
            ("asset", BytesN(32)),
            ("principal", Uint(128)),
            ("repay", Uint(128)),
            ("repayCap", Uint(128)),
            ("termMs", Uint(64)),
            ("offerEndMs", Uint(64)),
            ("refiMs", Uint(64)),
            ("refiMaxBps", Uint(16)),
            ("lenderKind", Uint(8)),
            ("lender", BytesN(32)),
            ("bind", BytesN(32)),
        ]),
        LIEN_FUND => {
            return Some(vec![
                ("holdId", BytesN(32)),
                ("mode", Uint(8)),
                ("pay", Uint(128)),
                ("minRepay", Uint(128)),
                ("round", Uint(32)),
                ("bind", BytesN(32)),
                ("maxRight", Uint(128)),
            ])
        }
        LIEN_SETTLE => {
            return Some(vec![
                ("holdId", BytesN(32)),
                ("mode", Uint(8)),
                ("maxPay", Uint(128)),
                ("maxRight", Uint(128)),
            ])
        }
        LIEN_RELEASE => return Some(vec![("holdId", BytesN(32)), ("mode", Uint(8))]),
        DISTRIBUTE => {
            return Some(vec![
                ("workId", BytesN(32)),
                ("classIndex", Uint(8)),
                ("asset", BytesN(32)),
                ("amount", Uint(128)),
                ("minUnits", Uint(64)),
                ("maxUnits", Uint(64)),
            ])
        }
        CLAIM => return Some(vec![("claims", Set(Box::new(Struct("NftClaim")), 16))]),
        APPROVAL_OPEN => {
            return Some(vec![
                ("workId", BytesN(32)),
                ("kind", Uint(8)),
                ("classIndex", Uint(8)),
                ("resale", Struct("ResaleTerms")),
            ])
        }
        APPROVAL_SIGN => {
            return Some(vec![
                ("approvalId", BytesN(32)),
                ("mode", Uint(8)),
                ("creators", Uint(64)),
                ("termsHash", BytesN(32)),
            ])
        }
        DECLARE => {
            return Some(vec![
                ("workId", BytesN(32)),
                ("inputs", List(Box::new(Struct("NftRecipeIn")), 16)),
                ("outputs", List(Box::new(Struct("NftRecipeOut")), 8)),
                ("startMs", Uint(64)),
                ("endMs", Uint(64)),
                ("maxRuns", Uint(64)),
                ("basisBps", List(Box::new(Uint(16)), 8)),
            ])
        }
        RUN => {
            return Some(vec![
                ("workId", BytesN(32)),
                ("recipeIndex", Uint(8)),
                ("serials", List(Box::new(Uint(64)), 16)),
            ])
        }
        COMPOSE => {
            return Some(vec![
                ("workId", BytesN(32)),
                ("slots", List(Box::new(Struct("NftSlot")), 16)),
                ("deriveBps", Uint(16)),
            ])
        }
        CITE => return Some(vec![("workId", BytesN(32)), ("cites", List(Box::new(Struct("NftCite")), 16))]),
        CUSTODY => f.extend([
            ("auditMs", Uint(64)),
            ("validUntilMs", Uint(64)),
            ("reportHash", BytesN(32)),
            ("count", Uint(64)),
            ("approvalsUntilMs", Uint(64)),
            ("approvals", List(Box::new(Struct("NftSetApproval")), 32)),
        ]),
        OPEN => {
            return Some(vec![
                ("workId", BytesN(32)),
                ("classIndex", Uint(8)),
                ("opening", BytesN(32)),
                ("salt", BytesN(32)),
            ])
        }
        SET => {
            return Some(vec![
                ("threshold", Uint(8)),
                ("members", Set(Box::new(BytesN(32)), 32)),
                ("metadataCid", Bytes(64)),
            ])
        }
        GRANT => f.extend([
            ("quantity", Uint(64)),
            ("right", Uint(8)),
            ("use", Uint(8)),
            ("granteeKind", Uint(8)),
            ("grantee", BytesN(32)),
            ("endMs", Uint(64)),
            ("mode", Uint(8)),
            ("mayEnd", Uint(8)),
        ]),
        END => f.extend([("holder", BytesN(32)), ("entry", Struct("NftGrant"))]),
        LOCK => f.extend([
            ("quantity", Uint(64)),
            ("lockerKind", Uint(8)),
            ("locker", BytesN(32)),
            ("untilMs", Uint(64)),
            ("votes", Uint(8)),
            ("ref", BytesN(32)),
        ]),
        UNLOCK => return Some(vec![("holdId", BytesN(32))]),
        _ => return None,
    }
    Some(f)
}
pub fn op_work(code: u16) -> Option<u64> {
    op_work_at(code, crate::work::TrialQuotes::W1)
}

pub(crate) fn op_work_at(code: u16, quotes: crate::work::TrialQuotes) -> Option<u64> {
    Some(match code {
        DEPOSIT => 29200,
        WITHDRAW | REMOVE => 21200,
        EQUIP => 30700,
        LIEN_SET => quotes.lien_set,
        LIEN_FUND => 20200,
        LIEN_SETTLE => 98500,
        LIEN_RELEASE => quotes.lien_release,
        DISTRIBUTE => 16700,
        CLAIM => 98300,
        APPROVAL_OPEN => 23200,
        APPROVAL_SIGN => 26100,
        DECLARE => 54200,
        RUN => 385200,
        COMPOSE => 141200,
        CITE => 69200,
        CUSTODY => 2941200,
        OPEN => quotes.seal_open,
        SET => 26300,
        GRANT => 18700,
        END => quotes.right_end,
        LOCK => quotes.lock,
        UNLOCK => 14200,
        _ => return None,
    })
}
pub fn state_bytes(code: u16) -> Option<u64> {
    Some(match code {
        // First vault: key 43, header and counters 17, entry 108, overhead 70.
        DEPOSIT | EQUIP => 238,
        WITHDRAW | REMOVE => 683,
        LIEN_SET => 535,
        LIEN_FUND => 151,
        LIEN_SETTLE => 5793,
        LIEN_RELEASE => 0,
        DISTRIBUTE => 151,
        CLAIM => 2416,
        APPROVAL_OPEN => 2465,
        APPROVAL_SIGN => 0,
        DECLARE => 1136,
        RUN => 9836,
        COMPOSE => 2267,
        CITE => 632,
        CUSTODY => 199,
        OPEN => 0,
        SET => 697,
        GRANT => 211,
        LOCK => 412,
        END | UNLOCK => 0,
        _ => return None,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Item {
    pub work: B32,
    pub class: u8,
    pub serial: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Grant {
    pub right: u8,
    pub usage: u8,
    pub mode: u8,
    pub may_end: u8,
    pub grantee: B32,
    pub from: u64,
    pub end: u64,
    pub epoch: u32,
    pub quantity: u64,
}

impl Grant {
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.extend([self.right, self.usage, self.mode, self.may_end]);
        out.extend(self.grantee);
        out.extend(self.from.to_be_bytes());
        out.extend(self.end.to_be_bytes());
        out.extend(self.epoch.to_be_bytes());
        out.extend(self.quantity.to_be_bytes());
    }
    pub fn read(r: &mut Reader<'_>) -> Result<Self, u16> {
        Ok(Self {
            right: r.u8()?,
            usage: r.u8()?,
            mode: r.u8()?,
            may_end: r.u8()?,
            grantee: r.b32()?,
            from: r.u64()?,
            end: r.u64()?,
            epoch: r.u32()?,
            quantity: r.u64()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Loan(B32, Loan),
    Distribute(B32, u8, B32, u128, u64, u64),
    Claim(Vec<(B32, u8)>),
    ApprovalOpen(B32, u8, crate::nft_ops::ResaleTerms),
    ApprovalSign(B32, u8, u64, B32),
    Declare(B32, Recipe),
    Run(B32, u8, Vec<u64>),
    Vault { parent: Item, child: Option<Item>, slot: u8, quantity: u64, deposit: bool },
    Custody(Statement),
    Open(B32, u8, B32, B32),
    Compose(B32, Vec<Slot>, u16),
    Cite(B32, Vec<(u8, B32)>),
    Set(u8, Vec<B32>),
    Grant(Item, Grant),
    End(Item, B32, Grant),
    Lock { item: Item, quantity: u64, locker: B32, until: u64, votes: u8, reference: B32 },
    Unlock(B32),
}
pub fn malformed() -> Reject {
    Reject::new(codes::MALFORMED)
}
pub fn require(ok: bool, code: u16, field: u32) -> Result<(), Reject> {
    if ok {
        Ok(())
    } else {
        Err(Reject::field(code, field, 0))
    }
}
pub fn uint<T: TryFrom<u128>>(v: &Value) -> Result<T, Reject> {
    v.as_uint().and_then(|n| n.try_into().ok()).ok_or_else(malformed)
}
pub fn word(v: &Value) -> Result<B32, Reject> {
    v.as_b32().ok_or_else(malformed)
}
pub fn nz(v: &Value, field: u32) -> Result<B32, Reject> {
    let w = word(v)?;
    require(w != ZERO32, codes::FIELD_RULE, field)?;
    Ok(w)
}
fn party(kind: u8, v: &Value, f: u32) -> Result<B32, Reject> {
    require(matches!(kind, 0 | 2), codes::BAD_ENUM, f - 1)?;
    let w = word(v)?;
    require(if kind == 0 { w == ZERO32 } else { w != ZERO32 && word_address(&w).is_some() }, codes::FIELD_RULE, f)?;
    Ok(w)
}

fn pair(v: &Value) -> Result<&[Value], Reject> {
    v.as_struct().filter(|x| x.len() == 2).ok_or_else(malformed)
}
fn bounded(v: &Value, min: usize, max: usize) -> Result<&[Value], Reject> {
    let l = v.as_list().ok_or_else(malformed)?;
    require((min..=max).contains(&l.len()), 0x0109, 2)?;
    Ok(l)
}
fn ordered<T: Ord>(l: &mut Vec<T>, x: T, i: usize, err: u16) -> Result<(), Reject> {
    if l.last().is_some_and(|prev| prev >= &x) {
        return Err(Reject::field(err, 2, i as u32 + 1));
    }
    l.push(x);
    Ok(())
}
pub fn parse(code: u16, body: &Value) -> Result<Action, Reject> {
    parse_mode(code, body, false)
}

pub fn book_profile(rules: &Rules) -> bool {
    rules.private_book()
}

/// Body-only validation. Entry is independently gated by header, rule and signer.
pub fn parse_book(code: u16, body: &Value) -> Result<Action, Reject> {
    if !matches!(code, GRANT | END) {
        return Err(Reject::new(codes::UNKNOWN_OP));
    }
    let action = parse_mode(code, body, true)?;
    // The carried holding is addressed by wallet. No principal-backed pool
    // exists here. Issuing or surrendering a pooled right would alias owners.
    match &action {
        Action::Grant(item, _) | Action::End(item, _, _) if item.serial != 0 => Ok(action),
        _ => Err(Reject::field(codes::FIELD_RULE, 3, 0)),
    }
}

pub fn lock_profile(r: &Rules, code: u16) -> bool {
    matches!(code, LOCK | UNLOCK) && r.joint_19() && r.private_book() && r.accepts_op(code, 1) && r.runs(code, 1)
}

pub fn parse_lock(code: u16, body: &Value) -> Result<Action, Reject> {
    if !matches!(code, LOCK | UNLOCK) {
        return Err(Reject::new(codes::UNKNOWN_OP));
    }
    let action = parse_mode(code, body, true)?;
    if matches!(&action, Action::Lock { item, .. } if item.serial == 0) {
        return Err(Reject::field(codes::FIELD_RULE, 3, 0));
    }
    Ok(action)
}

fn parse_mode(code: u16, body: &Value, book: bool) -> Result<Action, Reject> {
    let schema = fields(code).ok_or_else(|| Reject::new(codes::UNKNOWN_OP))?;
    let v = body.as_struct().filter(|v| v.len() == schema.len()).ok_or_else(malformed)?;
    if code == SET {
        let mut members = vec![];
        for (i, x) in bounded(&v[1], 1, 16)?.iter().enumerate() {
            ordered(&mut members, nz(x, 2)?, i, 0x010c)?
        }
        let threshold: u8 = uint(&v[0])?;
        require((1..=members.len()).contains(&(threshold as usize)), 0x0109, 1)?;
        require(v[2].as_bytes().ok_or_else(malformed)?.is_empty(), 0x0111, 3)?;
        return Ok(Action::Set(threshold, members));
    }
    if code == CLAIM {
        let claims = v[0].as_list().ok_or_else(malformed)?;
        require((1..=16).contains(&claims.len()), 0x0109, 1)?;
        let mut items = vec![];
        for (i, e) in claims.iter().enumerate() {
            let a = pair(e)?;
            let item = (word(&a[0])?, uint(&a[1])?);
            if items.last().is_some_and(|last| last >= &item) {
                return Err(Reject::field(0x010c, 1, i as u32 + 1));
            }
            items.push(item);
        }
        // Check set order before field rules. Each field error names its claim.
        for (i, (work, class)) in items.iter().enumerate() {
            if *work == ZERO32 {
                return Err(Reject::field(codes::FIELD_RULE, 1, i as u32 + 1));
            }
            if *class == 0 {
                return Err(Reject::field(codes::FIELD_BOUND, 1, i as u32 + 1));
            }
        }
        return Ok(Action::Claim(items));
    }
    let work = nz(&v[0], 1)?;
    if (LIEN_SET..=LIEN_RELEASE).contains(&code) {
        let mode = uint(&v[1])?;
        const MAX: u128 = 21 * 10u128.pow(27);
        let op = match code {
            LIEN_SET => {
                require(mode != 0, 0x0109, 2)?;
                let item = Item { work, class: mode, serial: uint(&v[2])? };
                require(item.serial != 0, 0x010d, 3)?;
                let asset = nz(&v[3], 4)?;
                let principal = uint(&v[4])?;
                require((1..=MAX).contains(&principal), 0x0109, 5)?;
                let repay = uint(&v[5])?;
                require(repay <= MAX, 0x0109, 6)?;
                require(principal <= repay, 0x010d, 6)?;
                let cap = uint(&v[6])?;
                require(cap <= MAX, 0x0109, 7)?;
                require(repay <= cap, 0x010d, 7)?;
                let bps = uint(&v[10])?;
                require(bps <= 10000, 0x0109, 11)?;
                let lender_kind = uint(&v[11])?;
                require(lender_kind <= 2, 0x010a, 12)?;
                let lender = word(&v[12])?;
                require(
                    (lender == ZERO32) == (lender_kind == 0) && (lender_kind != 2 || word_address(&lender).is_some()),
                    0x010d,
                    13,
                )?;
                Loan::Offer(Offer {
                    item,
                    asset,
                    principal,
                    repay,
                    cap,
                    term: uint(&v[7])?,
                    offer_end: uint(&v[8])?,
                    window: uint(&v[9])?,
                    bps,
                    lender_kind,
                    lender,
                    bind: word(&v[13])?,
                })
            }
            LIEN_FUND => {
                require(matches!(mode, 1 | 2), 0x010a, 2)?;
                let pay = uint(&v[2])?;
                require((1..=MAX).contains(&pay), 0x0109, 3)?;
                Loan::Fund {
                    mode,
                    pay,
                    min: uint(&v[3])?,
                    round: uint(&v[4])?,
                    bind: word(&v[5])?,
                    max_right: uint(&v[6])?,
                }
            }
            LIEN_SETTLE => {
                require(matches!(mode, 2..=4), 0x010a, 2)?;
                let max_pay = uint(&v[2])?;
                let max_right = uint(&v[3])?;
                if mode == 2 {
                    require((1..=MAX).contains(&max_pay), 0x0109, 3)?
                } else {
                    require(max_pay == 0, 0x010d, 3)?
                }
                require(mode == 4 || max_right == 0, 0x010d, 4)?;
                Loan::Settle { mode, max_pay, max_right }
            }
            _ => {
                require(matches!(mode, 1 | 5), 0x010a, 2)?;
                Loan::Release(mode)
            }
        };
        return Ok(Action::Loan(work, op));
    }
    if code == DISTRIBUTE {
        let c = uint(&v[1])?;
        require(c != 0, 0x0109, 2)?;
        let asset = nz(&v[2], 3)?;
        let amount = uint(&v[3])?;
        require((1..=21 * 10u128.pow(27)).contains(&amount), 0x0109, 4)?;
        let min = uint(&v[4])?;
        let max = uint(&v[5])?;
        require(max == 0 || min <= max, 0x010d, 6)?;
        return Ok(Action::Distribute(work, c, asset, amount, min, max));
    }
    if code == APPROVAL_OPEN {
        require(uint::<u8>(&v[1])? == 1, 0x010a, 2)?;
        let class = uint(&v[2])?;
        require(class != 0, 0x0109, 3)?;
        let terms = v[3].as_struct().and_then(crate::nft_ops::ResaleTerms::from_fields).ok_or_else(malformed)?;
        let simple = Value::Struct(vec![v[0].clone(), v[2].clone(), v[3].clone()]);
        crate::market_ext::validate(0x1427, &simple).map_err(|e| Reject::field(e.code, 4, 0))?;
        return Ok(Action::ApprovalOpen(work, class, terms));
    }
    if code == APPROVAL_SIGN {
        let mode = uint(&v[1])?;
        require((1..=3).contains(&mode), 0x010a, 2)?;
        let bits = uint(&v[2])?;
        let hash = word(&v[3])?;
        require((bits == 0) == (mode == 3), 0x010d, 3)?;
        require((hash == ZERO32) == (mode == 3), 0x010d, 4)?;
        return Ok(Action::ApprovalSign(work, mode, bits, hash));
    }
    if code == RUN {
        let idx = uint(&v[1])?;
        require(idx != 0, 0x0109, 2)?;
        let serials = bounded(&v[2], 0, 16)?.iter().map(uint).collect::<Result<Vec<u64>, _>>()?;
        require(!serials.contains(&0), 0x010d, 3)?;
        return Ok(Action::Run(work, idx, serials));
    }
    if code == DECLARE {
        let mut inputs = Vec::<(Item, u64)>::new();
        let mut outputs = Vec::<(u8, u64)>::new();
        let start = uint(&v[3])?;
        let end = uint(&v[4])?;
        let max = uint(&v[5])?;
        for x in bounded(&v[1], 1, 8)? {
            let a = x.as_struct().filter(|s| s.len() == 5).ok_or_else(malformed)?;
            let kind: u8 = uint(&a[0])?;
            require(matches!(kind, 1 | 2), 0x010a, 2)?;
            let item = Item { work: nz(&a[1], 2)?, class: uint(&a[2])?, serial: uint(&a[3])? };
            let q = uint(&a[4])?;
            require(item.class != 0 && q > 0 && (kind == 1) == (item.serial == 0) && (kind == 1 || q == 1), 0x010d, 2)?;
            require(!inputs.iter().any(|(i, _)| i.work == item.work && i.class == item.class), 0x010d, 2)?;
            require(kind == 1 || max == 1, 0x010d, 6)?;
            inputs.push((item, q));
        }
        for x in bounded(&v[2], 1, 4)? {
            let a = pair(x)?;
            let c = uint(&a[0])?;
            let q = uint(&a[1])?;
            require(c != 0 && (1..=i64::MAX as u64).contains(&q), 0x0109, 3)?;
            require(outputs.last().is_none_or(|e| e.0 < c), 0x010d, 3)?;
            outputs.push((c, q));
        }
        require(start < end || start == 0 && end == 0, 0x010d, 5)?;
        let shares = bounded(&v[6], 0, 4)?.iter().map(uint).collect::<Result<Vec<u16>, _>>()?;
        require(shares.is_empty() || shares.len() == outputs.len(), 0x010d, 7)?;
        require(shares.iter().all(|v| *v <= 10000), 0x0109, 7)?;
        require(shares.iter().map(|v| u32::from(*v)).sum::<u32>() <= 10000, 0x010d, 7)?;
        return Ok(Action::Declare(work, Recipe { inputs, outputs, start, end, max, runs: 0, shares }));
    }
    if code == COMPOSE {
        let mut slots = Vec::<Slot>::new();
        for (i, x) in bounded(&v[1], 0, 16)?.iter().enumerate() {
            let a = pair(x)?;
            let k = uint(&a[0])?;
            if k == 0 || slots.last().is_some_and(|s| s.0 >= k) {
                return Err(Reject::field(0x010d, 2, i as u32 + 1));
            }
            let mut refs = vec![];
            for y in bounded(&a[1], 1, 4)? {
                let r = pair(y)?;
                let c = uint(&r[1])?;
                require(c != 0, 0x010d, 2)?;
                ordered(&mut refs, (nz(&r[0], 2)?, c), i, 0x010d)?
            }
            slots.push((k, refs))
        }
        let bps = uint(&v[2])?;
        require(bps <= 10000, 0x0109, 3)?;
        return Ok(Action::Compose(work, slots, bps));
    }
    if code == CITE {
        let mut cites = vec![];
        for (i, x) in bounded(&v[1], 1, 16)?.iter().enumerate() {
            let a = pair(x)?;
            let rel = uint(&a[0])?;
            let parent = nz(&a[1], 2)?;
            require((1..=4).contains(&rel), 0x010a, 2)?;
            require(parent != work, 0x010d, 2)?;
            ordered(&mut cites, (rel, parent), i, 0x010d)?
        }
        return Ok(Action::Cite(work, cites));
    }
    if code == UNLOCK {
        return Ok(Action::Unlock(work));
    }
    let class = uint(&v[1])?;
    require(class != 0, codes::FIELD_BOUND, 2)?;
    if code == OPEN {
        return Ok(Action::Open(work, class, nz(&v[2], 3)?, word(&v[3])?));
    }
    let item = Item { work, class, serial: uint(&v[2])? };
    if matches!(code, DEPOSIT | WITHDRAW | EQUIP | REMOVE) {
        require(item.serial != 0, 0x0109, 3)?;
        let mode: u8 = uint(&v[3])?;
        let slotted = matches!(code, EQUIP | REMOVE);
        if slotted {
            require(mode != 0, 0x0109, 4)?
        } else {
            require(matches!(mode, 2 | 3), 0x010a, 4)?
        }
        let slot = if slotted { mode } else { 0 };
        let mut quantity = 1;
        let child = if code == REMOVE {
            None
        } else {
            let child = Item { work: nz(&v[4], 5)?, class: uint(&v[5])?, serial: uint(&v[6])? };
            require(child.class != 0, 0x0109, 6)?;
            require((child.serial == 0) == (!slotted && mode == 3) && child != item, 0x010d, 7)?;
            if !slotted {
                quantity = uint(&v[7])?;
                require((1..=i64::MAX as u64).contains(&quantity) && (mode != 2 || quantity == 1), 0x0109, 8)?
            }
            Some(child)
        };
        return Ok(Action::Vault { parent: item, child, slot, quantity, deposit: matches!(code, DEPOSIT | EQUIP) });
    }
    if code == CUSTODY {
        let audit = uint(&v[3])?;
        let until = uint(&v[4])?;
        require(until > audit, 0x010d, 5)?;
        let hash = nz(&v[5], 6)?;
        let count = uint(&v[6])?;
        require(count != 0, 0x0109, 7)?;
        let expiry = uint(&v[7])?;
        let mut approvals = Vec::<(u8, [u8; 65])>::new();
        for (i, entry) in bounded(&v[8], 0, 32)?.iter().enumerate() {
            let a = entry.as_struct().filter(|a| a.len() == 4).ok_or_else(malformed)?;
            let member = uint(&a[0])?;
            if approvals.last().is_some_and(|e| e.0 >= member) {
                return Err(Reject::field(0x010d, 9, i as u32 + 1));
            }
            let mut sig = [0; 65];
            sig[..32].copy_from_slice(&word(&a[1])?);
            sig[32..64].copy_from_slice(&word(&a[2])?);
            sig[64] = uint(&a[3])?;
            approvals.push((member, sig));
        }
        return Ok(Action::Custody(Statement { item, audit, until, hash, count, expiry, approvals }));
    }
    if code == END {
        let owner = word(&v[3])?;
        require((owner == ZERO32) == (item.serial != 0), codes::FIELD_RULE, 4)?;
        let g = v[4].as_struct().filter(|a| a.len() == 9).ok_or_else(malformed)?;
        return Ok(Action::End(
            item,
            owner,
            Grant {
                right: uint(&g[0])?,
                usage: uint(&g[1])?,
                mode: uint(&g[2])?,
                may_end: uint(&g[3])?,
                grantee: nz(&g[4], 5)?,
                from: uint(&g[5])?,
                end: uint(&g[6])?,
                epoch: uint(&g[7])?,
                quantity: uint(&g[8])?,
            },
        ));
    }
    let quantity = uint(&v[3])?;
    require((1..=i64::MAX as u64).contains(&quantity), codes::FIELD_BOUND, 4)?;
    require(item.serial == 0 || quantity == 1, codes::FIELD_RULE, 4)?;
    if code == LOCK {
        let kind = uint(&v[4])?;
        let locker = if book {
            require(kind <= 2, codes::BAD_ENUM, 5)?;
            let party = word(&v[5])?;
            require((kind == 0) == (party == ZERO32), codes::FIELD_RULE, 6)?;
            party
        } else {
            party(kind, &v[5], 6)?
        };
        let until = uint(&v[6])?;
        let votes = uint(&v[7])?;
        require(votes <= 1, codes::FIELD_BOUND, 8)?;
        require(votes == 0 || locker != ZERO32, codes::FIELD_RULE, 8)?;
        return Ok(Action::Lock { item, quantity, locker, until, votes, reference: word(&v[8])? });
    }
    let right = uint(&v[4])?;
    require((1..=5).contains(&right), codes::BAD_ENUM, 5)?;
    let usage = uint(&v[5])?;
    require(usage <= 7, codes::FIELD_BOUND, 6)?;
    require(right == 3 || usage == 0, codes::FIELD_RULE, 6)?;
    let kind = uint(&v[6])?;
    let grantee = if book && kind == 1 {
        nz(&v[7], 8)?
    } else {
        require(kind == 2, codes::BAD_ENUM, 7)?;
        party(kind, &v[7], 8)?
    };
    let end = uint(&v[8])?;
    let mode = uint(&v[9])?;
    require(matches!(mode, 1 | 3), codes::BAD_ENUM, 10)?;
    require(mode == 3 || item.serial != 0, codes::FIELD_RULE, 10)?;
    let may_end = uint(&v[10])?;
    require(may_end <= 1, codes::FIELD_BOUND, 11)?;
    require(mode == 3 || may_end == 1, codes::FIELD_RULE, 11)?;
    // Only the canonical book checks the binding of the actual unit.
    // Earlier rehearsals retain their exact gate.
    require(book || right != 4 || mode != 3, codes::BAD_ENUM, 5)?;
    Ok(Action::Grant(item, Grant { right, usage, mode, may_end, grantee, from: 0, end, epoch: 0, quantity }))
}
pub fn composition_profile(r: &Rules) -> bool {
    r.joint_19()
        && r.runs(RUN, 1)
        && r.max_slots_per_work <= 16
        && r.max_recipes_per_work != 0
        && (1..=8).contains(&r.max_recipe_inputs)
        && (1..=4).contains(&r.max_recipe_outputs)
        && (1..=16).contains(&r.max_citations)
}

pub fn enabled(rules: &Rules) -> bool {
    matches!(rules.joint_version(), 19 | 20) && rules.network()
}
pub fn check(code: u16, body: &Value, h: &TxHeader, rules: &Rules) -> Result<(), Reject> {
    if rules.joint_19() && matches!(code, CUSTODY | OPEN) {
        if !rules.accepts_op(code, 1) || !rules.runs(code, 1) {
            return Err(Reject::new(codes::UNKNOWN_OP));
        }
        if h.rule_version != rules.version
            || h.principal == ZERO32
            || h.key_type != 1
            || h.auth_ref != ZERO32
            || h.key_id == ZERO32
            || word_address(&h.key_id).is_none()
        {
            return Err(Reject::new(codes::KEY_TYPE_NOT_ALLOWED));
        }
        if h.fee_mode != 3 {
            return Err(Reject::header(codes::FEE_MODE_NOT_ALLOWED, 11));
        }
        if h.sponsor_ref != ZERO32 {
            return Err(Reject::header(codes::HEADER_RULE, 12));
        }
        return parse(code, body).map(|_| ());
    }
    if rules.private_set() && code == SET {
        return attestor::check(body, h, rules);
    }
    let book = rules.private_book() && !(crate::actions::active(rules) && crate::actions::direct(code));
    if book {
        let composition = matches!(code, RUN | COMPOSE | DECLARE | CITE) && composition_profile(rules);
        if !(composition || matches!(code, GRANT | END) || lock_profile(rules, code))
            || !rules.accepts_op(code, 1)
            || !rules.runs(code, 1)
        {
            return Err(Reject::new(codes::UNKNOWN_OP));
        }
        if h.rule_version != rules.version
            || h.principal == ZERO32
            || h.key_type != 1
            || h.auth_ref != ZERO32
            || h.key_id == ZERO32
            || word_address(&h.key_id).is_none()
        {
            return Err(Reject::new(codes::KEY_TYPE_NOT_ALLOWED));
        }
        if h.fee_mode != 3 {
            return Err(Reject::header(codes::FEE_MODE_NOT_ALLOWED, 11));
        }
        if h.sponsor_ref != ZERO32 {
            return Err(Reject::header(codes::HEADER_RULE, 12));
        }
        if composition {
            return match parse(code, body)? {
                Action::Declare(_, r) => {
                    require(r.inputs.len() <= usize::from(rules.max_recipe_inputs), 0x0109, 2)?;
                    require(r.outputs.len() <= usize::from(rules.max_recipe_outputs), 0x0109, 3)
                }
                Action::Compose(_, slots, _) => {
                    require(slots.len() <= usize::from(rules.max_slots_per_work), 0x0109, 2)
                }
                Action::Cite(_, cites) => require(cites.len() <= usize::from(rules.max_citations), 0x0109, 2),
                Action::Run(..) => Ok(()),
                _ => Err(Reject::new(codes::UNKNOWN_OP)),
            };
        }
        if lock_profile(rules, code) {
            return parse_lock(code, body).map(|_| ());
        }
        return parse_book(code, body).map(|_| ());
    }
    let selected = rules.private_display() && matches!(code, GRANT | END) && rules.accepts_op(code, 1);
    if selected && (h.fee_mode != 3 || h.nonce_lane != 0 || h.sponsor_ref != ZERO32 || h.tip_per_ru != 0) {
        return Err(Reject::new(codes::HEADER_RULE));
    }
    if !enabled(rules) && !selected {
        return Err(Reject::new(codes::UNKNOWN_OP));
    }
    if h.rule_version != rules.version
        || !crate::devnet::wallet_entry(code, h, rules)
        || (h.principal != ZERO32) != identity(code)
        || h.key_id == ZERO32
        || word_address(&h.key_id).is_none()
    {
        return Err(Reject::new(codes::KEY_TYPE_NOT_ALLOWED));
    }
    let action = parse(code, body)?;
    if display_domain(&rules.network_id) && matches!(code, GRANT | END) {
        if h.key_type != 1 || h.auth_ref != ZERO32 || h.principal != ZERO32 {
            return Err(Reject::new(codes::KEY_TYPE_NOT_ALLOWED));
        }
        display_check(&action, rules)?;
    }
    Ok(())
}

/// Explicit rehearsal only. Never select on a claimed header or operation number alone.
pub fn narrow_domain(net: &B32) -> bool {
    cfg!(feature = "test-clock")
        && *net
            == [
                223, 63, 149, 232, 30, 142, 106, 229, 51, 245, 220, 54, 44, 28, 148, 233, 134, 116, 18, 84, 242, 232,
                51, 33, 252, 193, 35, 11, 8, 168, 152, 37,
            ]
}

pub fn display_replacement_work() -> u64 {
    crate::work::TrialQuotes::W1.display_replacement
}

pub fn display_domain(net: &B32) -> bool {
    narrow_domain(net)
        || cfg!(feature = "test-clock")
            && *net
                == [
                    189, 8, 210, 180, 183, 153, 14, 164, 254, 17, 45, 158, 86, 33, 30, 4, 166, 46, 12, 201, 181, 144,
                    168, 7, 197, 41, 101, 255, 150, 234, 31, 28,
                ]
}
pub fn display_profile(r: &Rules) -> bool {
    r.private_display()
        || display_domain(&r.network_id)
            && r.joint_version() == 19
            && r.private_full_19()
            && r.runs(GRANT, 1)
            && r.runs(END, 1)
}
/// The display right attaches to a single numbered unit and ends at transfer.
pub fn display_entry(g: &Grant) -> bool {
    g.right == 2
        && g.usage == 0
        && g.quantity == 1
        && g.mode == 1
        && g.may_end == 1
        && g.grantee != ZERO32
        && word_address(&g.grantee).is_some()
        && g.end > g.from
}
pub fn display_check(a: &Action, r: &Rules) -> Result<(), Reject> {
    if !display_profile(r) {
        return Err(Reject::new(codes::UNKNOWN_VERSION));
    }
    require(
        match a {
            Action::Grant(item, g) => r.runs(GRANT, 1) && item.serial != 0 && display_entry(g),
            Action::End(item, owner, g) => {
                item.serial != 0
                    && *owner == ZERO32
                    && display_entry(g)
                    && g.epoch != 0
                    && g.epoch != u32::MAX
                    && g.from != 0
            }
            _ => false,
        },
        codes::FIELD_RULE,
        5,
    )
}

pub mod attestor;

pub mod pool;

#[cfg(test)]
mod claim_positions {
    use super::*;

    fn claims(items: &[(u8, u8)]) -> Result<Action, Reject> {
        let entries = items
            .iter()
            .map(|&(work, class)| Value::Struct(vec![Value::b32(&[work; 32]), Value::Uint(class.into())]))
            .collect();
        parse(CLAIM, &Value::Struct(vec![Value::List(entries)]))
    }

    #[test]
    fn zero_work_names_the_first_claim() {
        for class in [0, 1, u8::MAX] {
            assert_eq!(claims(&[(0, class), (1, 1)]), Err(Reject::field(0x010d, 1, 1)));
        }
    }

    #[test]
    fn zero_class_names_its_one_based_position() {
        let ordered: Vec<_> = (1..=16).map(|work| (work, 1)).collect();
        for i in 0..ordered.len() {
            let mut items = ordered.clone();
            items[i].1 = 0;
            assert_eq!(claims(&items), Err(Reject::field(0x0109, 1, i as u32 + 1)));
        }
    }

    #[test]
    fn duplicates_and_out_of_order_pairs_precede_value_checks() {
        for items in [[(1, 1), (1, 1)], [(1, 1), (0, 1)], [(1, 1), (1, 0)], [(1, 0), (1, 0)]] {
            assert_eq!(claims(&items), Err(Reject::field(0x010c, 1, 2)));
        }
        assert_eq!(claims(&[(0, 1), (2, 1), (1, 1)]), Err(Reject::field(0x010c, 1, 3)));
    }

    #[test]
    fn malformed_claims_fail_before_value_checks() {
        for bad in [
            Value::Struct(vec![]),
            Value::Struct(vec![Value::Uint(1), Value::Uint(1)]),
            Value::Struct(vec![Value::b32(&[1; 32]), Value::Uint(256)]),
        ] {
            let zero = Value::Struct(vec![Value::b32(&ZERO32), Value::Uint(1)]);
            for entries in [vec![bad.clone()], vec![zero, bad]] {
                let body = Value::Struct(vec![Value::List(entries)]);
                assert_eq!(parse(CLAIM, &body), Err(Reject::new(codes::MALFORMED)));
            }
        }
    }

    #[test]
    fn count_and_valid_multi_class_payloads_are_unchanged() {
        for items in [vec![], (1..=17).map(|work| (work, 1)).collect()] {
            assert_eq!(claims(&items), Err(Reject::field(0x0109, 1, 0)));
        }
        let items = [(1, 1), (1, 255), (2, 1)];
        assert_eq!(claims(&items), Ok(Action::Claim(vec![([1; 32], 1), ([1; 32], 255), ([2; 32], 1)])));
        let full: Vec<_> = (1..=16).map(|work| (work, 1)).collect();
        assert!(matches!(claims(&full), Ok(Action::Claim(v)) if v.len() == 16));
        assert_eq!(claims(&[(1, 1)]), Ok(Action::Claim(vec![([1; 32], 1)])));
    }
}
