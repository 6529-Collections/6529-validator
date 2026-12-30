//! NFT accounts hold one asset. Only an opening sets the withdrawal rules.
use super::authority::check_auth;
use crate::{
    codes::{self, Reject},
    hash::ZERO32,
    header::TxHeader,
    rules::Rules,
    schema::{Fields, Ty, Value},
};
use Ty::{BytesN as B, List, Set, Struct, Uint as U};

const MAX: u128 = 21_000_000_000_000_000_000_000_000_000;

pub fn nested() -> Vec<(&'static str, Fields)> {
    vec![
        ("NftOut", vec![("accountIndex", U(8)), ("minOut", U(128))]),
        ("NftCondition", vec![("kind", U(8)), ("use", U(8)), ("arg", U(64)), ("ref", B(32))]),
        ("NftCover", vec![("classIndex", U(8)), ("weight", U(128))]),
        (
            "NftPayStep",
            vec![
                ("kind", U(8)),
                ("group", U(8)),
                ("stateMask", U(32)),
                ("payeeKind", U(8)),
                ("payee", B(32)),
                ("amount", U(128)),
                ("bps", U(16)),
                ("firstDueMs", U(64)),
                ("everyMs", U(64)),
                ("leadMs", U(64)),
                ("cap", U(128)),
            ],
        ),
    ]
}

pub fn fields(code: u16) -> Option<Fields> {
    if matches!(code, 0x1452 | 0x1454) {
        let mut f = crate::nft_rights::fields(code)?;
        if code == 0x1452 {
            f.extend([("senior", B(32)), ("noJunior", U(8))]);
        }
        return Some(f);
    }
    let auth = ("auth", Struct("NftAuth"));
    let i = ("accountIndex", U(8));
    let c = ("classIndex", U(8));
    let asset = ("asset", B(32));
    let amount = ("amount", U(128));
    let mode = ("mode", U(8));
    let serials = ("serials", Set(Box::new(U(64)), 16));
    let qty = ("quantity", U(64));
    let mut v = vec![("workId", B(32))];
    v.extend(match code {
        0x1880 => vec![
            i,
            c,
            ("kind", U(8)),
            asset,
            ("out", U(16)),
            ("required", U(128)),
            ("requiredByMs", U(64)),
            ("drawer", B(32)),
            ("drawerParty", U(8)),
            ("drawAfterPower", U(8)),
            ("drawDelayMs", U(64)),
            ("drawCap", U(128)),
            ("redeemPerUnit", U(128)),
            ("redeemFromMs", U(64)),
            ("redeemStateMask", U(32)),
        ],
        0x1881 | 0x1887 | 0x1888 => vec![i, asset, amount],
        0x1882 => vec![i, mode, amount],
        0x1883 => vec![c, mode, qty, serials, ("outs", Set(Box::new(Struct("NftOut")), 16))],
        0x1884 => vec![
            i,
            mode,
            asset,
            ("settleByMs", U(64)),
            ("conditions", List(Box::new(Struct("NftCondition")), 8)),
            ("releaseKind", U(8)),
            ("releaseTo", B(32)),
            ("drawTo", B(32)),
            ("advanceBps", U(16)),
            ("bondBy", B(32)),
            ("minRaise", U(128)),
            ("maxRaise", U(128)),
            ("raiseEndMs", U(64)),
            ("covers", Set(Box::new(Struct("NftCover")), 8)),
            ("refundKeeps", U(8)),
            ("refundEdge", U(8)),
            ("onSettled", U(8)),
            ("onRefunding", U(8)),
            ("out", U(16)),
        ],
        0x1885 => vec![i, c, qty, asset, amount],
        0x1886 => vec![i, ("index", U(8)), ("docHash", B(32)), auth.clone()],
        0x1889 => vec![i, ("to", U(8))],
        0x188a => vec![i, c, mode, qty, serials, ("of", B(32)), ("minOut", U(128))],
        0x188b => vec![
            i,
            ("graceMs", U(64)),
            ("onLate", U(8)),
            ("onDefault", U(8)),
            ("onCure", U(8)),
            ("steps", List(Box::new(Struct("NftPayStep")), 16)),
            auth.clone(),
        ],
        0x188c => vec![i, ("run", U(32)), ("maxSteps", U(8))],
        0x188d => vec![
            c,
            mode,
            ("holderKind", U(8)),
            ("holder", B(32)),
            ("maxQty", U(64)),
            ("overLimit", U(8)),
            ("untilMs", U(64)),
            ("tag", U(8)),
        ],
        0x188e => vec![
            c,
            ("serial", U(64)),
            ("holdId", B(32)),
            ("withOwn", U(8)),
            ("reserve", U(128)),
            ("endMs", U(64)),
            ("asIs", U(8)),
        ],
        _ => return None,
    });
    if matches!(code, 0x1880 | 0x1884) {
        v.extend([
            ("pauseMs", U(64)),
            ("pauseBudgetMs", U(64)),
            ("pauseGapMs", U(64)),
            ("courtReach", U(8)),
            ("courtCap", U(128)),
            ("termsHash", B(32)),
            auth,
        ]);
    }
    Some(v)
}

pub fn bounds(code: u16) -> Option<(u64, u64)> {
    Some(match code {
        0x1452 => (crate::nft_rights::op_work(code)? + 4_000, 824),
        0x1454 => (crate::nft_rights::op_work(code)? + 26_000, 5793),
        0x1880 => (36_200, 855),
        0x1881 | 0x1887 | 0x1888 => (
            match code {
                0x1881 => 17_200,
                0x1887 => 15_200,
                _ => 29_700,
            },
            151,
        ),
        0x1882 => (33_700, 151),
        0x1883 => (830_400, 2416),
        0x1884 => (39_200, 2082),
        0x1885 => (109_200, 470),
        0x1886 => (14_200, 176),
        0x1889 => (142_500, 4983),
        0x188a => (1_721_900, 12_800),
        0x188b => (63_200, 2672),
        0x188c => (297_800, 2776),
        0x188d => (crate::work::NftQuotes::W1.tag_limit, 185),
        0x188e => (770_000, 1800),
        _ => return None,
    })
}

/// Dynamic work charged in addition to the ordinary fixed operation price.
/// The upper bound includes returns folded during a payment and a failed
/// hook that has to fall back to a burn. A pooled burn checks once.
pub fn admission_extra(code: u16, v: &Value) -> u64 {
    const LEAVE: u64 = 38_000;
    const LIMIT: u64 = 4_000;
    // Meter the numbered title, binding release and paired-hold reads.
    let read = crate::work::COLD_PRESENT_READ;
    let burn = LEAVE + crate::work::NftQuotes::W1.unit_gone + LIMIT + 3 * read;
    const WORK_HOOK: u64 = 44_700;
    const UNIT_HOOK: u64 = 91_700;
    // One pot entry plus the dated receipt work it can queue.
    let pot = 1_000 + crate::work::nft::DATED_RECEIPT_END;
    let entries = |i: usize| {
        v.as_struct().and_then(|f| f.get(i - 1)).and_then(Value::as_list).map_or(1, |a| a.len().clamp(1, 16)) as u64
    };
    match code {
        0x1452 => LEAVE + read,
        0x1453 | 0x1454 => LEAVE + LIMIT + 69_000 + 6_000 + 2 * read + pot,
        0x1883 => pot + entries(5) * burn,
        0x1885 => 30_000,
        0x1889 => 8 * pot + WORK_HOOK,
        0x188a => match v.as_struct().and_then(|f| f.get(3)).and_then(Value::as_uint) {
            Some(2) => WORK_HOOK,
            Some(3) => pot + 2_000,
            _ => WORK_HOOK + pot + entries(6) * (UNIT_HOOK + burn + read),
        },
        0x188c => 32 * pot + 2 * WORK_HOOK,
        // R4a allows a lender who fails a current taking test to sell.
        0x188e => LEAVE + LIMIT + 69_000 + 2 * read,
        _ => 0,
    }
}

/// Only the new TAKE authorizes a payment to senior lenders.
/// Keep the old SET terms and their shape errors byte for byte.
pub fn ranked(code: u16, value: &Value) -> Result<(crate::hash::B32, crate::nft_rights::Loan), Reject> {
    use crate::nft_rights::{self as nft, Action, Loan};
    let a = value.as_struct().ok_or_else(nft::malformed)?;
    match (code, a.len()) {
        (nft::LIEN_SET, 16) => {
            let Action::Loan(id, op) = nft::parse(code, &Value::Struct(a[..14].to_vec()))? else {
                return Err(nft::malformed());
            };
            nft::word(&a[14])?;
            range(nft::uint::<u8>(&a[15])? <= 1, 16)?;
            Ok((id, op))
        }
        (nft::LIEN_SETTLE, 4) => {
            let id = nft::nz(&a[0], 1)?;
            let mode = nft::uint(&a[1])?;
            kind(matches!(mode, 2..=4), 2)?;
            let max_pay = nft::uint(&a[2])?;
            let max_right = nft::uint(&a[3])?;
            range(max_pay <= MAX && (mode != 2 || max_pay != 0), 3)?;
            test(mode != 3 || max_pay == 0, 3)?;
            test(mode == 4 || max_right == 0, 4)?;
            Ok((id, Loan::Settle { mode, max_pay, max_right }))
        }
        _ => Err(nft::malformed()),
    }
}

fn need(ok: bool, code: u16, field: usize, pos: usize) -> Result<(), Reject> {
    if ok {
        Ok(())
    } else {
        Err(Reject::field(code, field as u32, pos as u32))
    }
}

fn test(ok: bool, field: usize) -> Result<(), Reject> {
    need(ok, codes::FIELD_RULE, field, 0)
}
fn range(ok: bool, field: usize) -> Result<(), Reject> {
    need(ok, codes::FIELD_BOUND, field, 0)
}
fn kind(ok: bool, field: usize) -> Result<(), Reject> {
    need(ok, codes::BAD_ENUM, field, 0)
}

#[derive(Clone, Copy)]
struct F<'a>(&'a [Value]);
impl<'a> F<'a> {
    fn n(self, i: usize) -> u128 {
        self.0[i - 1].as_uint().unwrap_or_default()
    }
    fn w(self, i: usize) -> [u8; 32] {
        self.0[i - 1].as_b32().unwrap_or_default()
    }
    fn rows(self, i: usize) -> &'a [Value] {
        self.0[i - 1].as_list().unwrap_or_default()
    }
    fn nonzero(self, i: usize) -> bool {
        self.w(i) != ZERO32
    }
    fn auth(self, i: usize) -> Result<(), Reject> {
        check_auth(&self.0[i - 1], i as u32)
    }
    fn court(self, out: usize, base: usize) -> Result<(), Reject> {
        let pause = self.n(base);
        let budget = self.n(base + 1);
        let reach = self.n(base + 3);
        let cap = self.n(base + 4);
        kind(reach <= 2 && (reach != 1 || out == 20), base + 3)?;
        if self.n(out) & 16 == 0 {
            test((base..=base + 4).all(|i| self.n(i) == 0), out)?
        } else {
            test(pause > 0 && budget >= pause || reach != 0, out)?
        }
        test(pause != 0 || budget == 0 && self.n(base + 2) == 0, base)?;
        test((reach == 0) == (cap == 0) && (reach != 1 || self.nonzero(11)), base + 3)?;
        range(cap <= MAX, base + 4)
    }
    fn cover(self, i: usize, weight: bool) -> Result<(), Reject> {
        let mut last = 0;
        for (pos, v) in self.rows(i).iter().enumerate() {
            let f = F(v.as_struct().ok_or(Reject::new(codes::MALFORMED))?);
            need(f.n(1) > 0 && (!weight || (1..=MAX).contains(&f.n(2))), codes::FIELD_BOUND, i, pos + 1)?;
            need(f.n(1) > last, codes::UNSORTED_SET, i, pos + 1)?;
            last = f.n(1);
        }
        Ok(())
    }
    fn serials(self, i: usize) -> Result<(), Reject> {
        let mut last = 0;
        for (pos, v) in self.rows(i).iter().enumerate() {
            let n = v.as_uint().unwrap_or_default();
            need(n > last, codes::UNSORTED_SET, i, pos + 1)?;
            last = n;
        }
        Ok(())
    }
}

fn indexed(b: &[u8; 32]) -> bool {
    b[..31] == [0; 31] && b[31] != 0
}

fn account(f: F<'_>) -> Result<(), Reject> {
    kind(matches!(f.n(4), 1 | 3), 4)?;
    test(f.nonzero(5), 5)?;
    let out = f.n(6);
    test(out != 0 && out & !0x5f == 0, 6)?;
    test(f.n(4) != 3 || out & !0x58 == 0 && f.n(3) == 0, 6)?;
    test(out & 6 == 0 || f.n(3) != 0, 3)?;
    test(if out & 4 != 0 { f.n(14) > 0 } else { (14..=16).all(|i| f.n(i) == 0) }, 6)?;
    test(if out & 8 != 0 { f.nonzero(9) ^ (f.n(10) > 0) } else { !f.nonzero(9) && (10..=13).all(|i| f.n(i) == 0) }, 6)?;
    range(f.n(11) <= 13, 11)?;
    f.court(6, 17)?;
    test(f.n(7) != 0 || f.n(8) == 0, 7)?;
    for i in [7, 13, 14] {
        range(f.n(i) <= MAX, i)?
    }
    f.auth(23)
}

fn escrow(f: F<'_>) -> Result<(), Reject> {
    let mode = f.n(3);
    kind((1..=3).contains(&mode), 3)?;
    test(f.nonzero(4), 4)?;
    let mut uses = 0;
    let mut raised = false;
    for (pos, v) in f.rows(6).iter().enumerate() {
        let k = F(v.as_struct().ok_or(Reject::new(codes::MALFORMED))?);
        let (t, u, a, r) = (k.n(1), k.n(2), k.n(3), k.w(4));
        let valid = match t {
            1 => (1..=255).contains(&a) && r == ZERO32,
            2 => r != ZERO32 && r[..28] == [0; 28],
            3 => r == ZERO32,
            4 | 6 => {
                raised = true;
                a == 0 && r == ZERO32 && (t == 4 || u == 4)
            }
            7 => (1..=13).contains(&a) && r == ZERO32 && u == 1,
            _ => false,
        };
        need(
            valid
                && (1..=15).contains(&u)
                && (u & 4 == 0 || u == 4 && (matches!(t, 3 | 6) || t == 2 && a == 0))
                && (u & 8 == 0 || u == 8 && t == 2 && mode != 3),
            codes::FIELD_RULE,
            6,
            pos + 1,
        )?;
        uses |= u;
    }
    test(uses & 1 != 0 || mode == 3 && f.n(5) != 0, 6)?;
    let target = match f.n(7) {
        0 => mode == 3 && !f.nonzero(8),
        1 => mode != 3 && f.nonzero(8),
        2 => mode != 3 && indexed(&f.w(8)),
        3 => mode != 3 && !f.nonzero(8),
        _ => false,
    };
    test(target, 7)?;
    range(f.n(10) <= 10000, 10)?;
    test(
        if f.nonzero(9) {
            mode != 3 && f.w(11) == f.w(9)
        } else {
            f.n(10) == 0 && uses & 2 == 0 && f.nonzero(11) == (mode == 3)
        },
        3,
    )?;
    for i in [12, 13] {
        range(f.n(i) <= MAX, i)?
    }
    test(
        if mode == 2 {
            f.n(14) > 0 && f.n(14) < f.n(5) && (f.n(13) == 0 || f.n(13) >= f.n(12)) && (!raised || f.n(12) > 0)
        } else {
            !raised && (12..=14).all(|i| f.n(i) == 0)
        },
        3,
    )?;
    test(f.rows(15).is_empty() == (mode == 3), 15)?;
    f.cover(15, true)?;
    range(f.n(16) <= 1, 16)?;
    test(f.n(16) == 0 || mode == 1, 3)?;
    test(f.n(16) != 0 || f.n(17) == 0, 16)?;
    test(f.n(20) & !0x50 == 0 && (mode != 2 || f.n(20) & 0x40 == 0), 20)?;
    f.court(20, 21)?;
    f.auth(27)
}

fn steps(f: F<'_>) -> Result<(), Reject> {
    let rows = f.rows(7);
    range(!rows.is_empty(), 7)?;
    let mut groups = [false; 256];
    let mut last = 0;
    let mut mask = 0;
    for (pos, v) in rows.iter().enumerate() {
        let k = F(v.as_struct().ok_or(Reject::new(codes::MALFORMED))?);
        let (t, g, st, p, b, amt, bps, every, lead) =
            (k.n(1), k.n(2) as usize, k.n(3), k.n(4), k.w(5), k.n(6), k.n(7), k.n(9), k.n(10));
        let require = |ok, code| need(ok, code, 7, pos + 1);
        require((1..=4).contains(&t) && (1..=5).contains(&p), codes::BAD_ENUM)?;
        require(b != ZERO32 && (p == 1 || indexed(&b)), codes::FIELD_RULE)?;
        require(amt <= MAX && k.n(11) <= MAX, codes::FIELD_BOUND)?;
        match t {
            1 => {
                require(amt > 0, codes::FIELD_BOUND)?;
                require(bps == 0 && (every == 0 || lead <= every), codes::FIELD_RULE)?
            }
            2 => {
                require((1..=10000).contains(&bps), codes::FIELD_BOUND)?;
                require(amt == 0, codes::FIELD_RULE)?
            }
            3 => {
                require(amt > 0, codes::FIELD_BOUND)?;
                require(p == 2 && bps == 0 && k.n(11) == 0, codes::FIELD_RULE)?
            }
            _ => require(amt == 0 && bps == 0, codes::FIELD_RULE)?,
        }
        require(t == 1 || g == 0 && k.n(8) == 0 && every == 0 && lead == 0, codes::FIELD_RULE)?;
        if g != 0 {
            require(if last == g { mask == st } else { !groups[g] }, codes::FIELD_RULE)?;
            groups[g] = true;
        }
        last = g;
        mask = st;
        if pos + 1 == rows.len() {
            test(t == 4 && k.n(11) == 0 && st == 0 && (1..=3).contains(&p), 7)?
        }
    }
    f.auth(8)
}

pub fn check(code: u16, body: &Value, _h: &TxHeader, _r: &Rules) -> Result<(), Reject> {
    let shape = fields(code).ok_or(Reject::new(codes::UNKNOWN_OP))?;
    let row = body.as_struct().filter(|v| v.len() == shape.len()).ok_or(Reject::new(codes::MALFORMED))?;
    // CE normally performs these checks. Also refuse ill-typed local calls.
    for ((_, ty), v) in shape.iter().zip(row) {
        crate::schema::devnet_registry().encode_vec(ty, v).map_err(|_| Reject::new(codes::MALFORMED))?;
    }
    if matches!(code, 0x1452 | 0x1454) {
        return ranked(code, body).map(|_| ());
    }
    let f = F(row);
    test(f.nonzero(1), 1)?;
    range(f.n(2) > 0, 2)?;
    match code {
        0x1880 => account(f),
        0x1881 | 0x1887 | 0x1888 => {
            test(f.nonzero(3), 3)?;
            range((1..=MAX).contains(&f.n(4)), 4)
        }
        0x1882 => {
            kind((1..=3).contains(&f.n(3)), 3)?;
            test((f.n(3) == 1) == (f.n(4) > 0), 3)?;
            range(f.n(4) <= MAX, 4)
        }
        0x1883 => {
            kind(matches!(f.n(3), 1 | 2), 3)?;
            f.serials(5)?;
            test((f.n(4) == 0) != f.rows(5).is_empty(), 4)?;
            range(!f.rows(6).is_empty(), 6)?;
            f.cover(6, false)
        }
        0x1884 => escrow(f),
        0x1885 => {
            range(f.n(3) > 0, 3)?;
            range(f.n(4) > 0, 4)?;
            test(f.nonzero(5), 5)?;
            range((1..=MAX).contains(&f.n(6)), 6)
        }
        0x1886 => {
            range(f.n(3) < 8, 3)?;
            test(f.nonzero(4), 4)?;
            f.auth(5)
        }
        0x1889 => kind(matches!(f.n(3), 2 | 3), 3),
        0x188a => {
            range(f.n(3) > 0, 3)?;
            kind((1..=3).contains(&f.n(4)), 4)?;
            f.serials(6)?;
            test(
                match f.n(4) {
                    1 => !f.nonzero(7) && (f.n(5) == 0) != f.rows(6).is_empty(),
                    2 => f.n(5) == 0 && f.rows(6).is_empty() && f.nonzero(7),
                    _ => f.n(5) > 0 && f.rows(6).is_empty() && f.nonzero(7) && f.n(8) == 0,
                },
                4,
            )
        }
        0x188b => steps(f),
        0x188c => range((1..=16).contains(&f.n(4)), 4),
        0x188d => {
            kind((1..=3).contains(&f.n(3)), 3)?;
            range(f.n(7) <= 1, 7)?;
            let who = matches!(f.n(4), 1 | 2)
                && f.nonzero(5)
                && (f.n(4) == 1 || crate::hash::word_address(&f.w(5)).is_some());
            test(
                match f.n(3) {
                    1 => who && f.n(9) == 0,
                    2 => f.n(4) == 0 && !f.nonzero(5) && (6..=9).all(|i| f.n(i) == 0),
                    _ => who && (6..=8).all(|i| f.n(i) == 0),
                },
                3,
            )
        }
        0x188e => {
            range(f.n(3) > 0, 3)?;
            range(f.n(5) <= 1, 5)?;
            range((1..=MAX).contains(&f.n(6)), 6)?;
            range(f.n(8) <= 1, 8)?;
            test(if f.nonzero(4) { f.n(7) == 0 } else { f.n(5) == 0 && f.n(8) == 0 && f.n(7) > 0 }, 4)
        }
        _ => Err(Reject::new(codes::UNKNOWN_OP)),
    }
}
