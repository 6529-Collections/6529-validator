use crate::schema::{Fields, Ty};
use Ty::{BytesN as B, Struct as S, Uint as U};

fn list(t: Ty, max: u32) -> Ty {
    Ty::List(Box::new(t), max)
}

pub fn nested() -> Vec<(&'static str, Fields)> {
    vec![
        (
            "NftScope",
            vec![
                ("power", U(8)),
                ("classIndex", U(8)),
                ("off", U(8)),
                ("needsHold", U(8)),
                ("refund", U(8)),
                ("amount", U(128)),
                ("account", U(8)),
                ("minBps", U(16)),
                ("windowMs", U(64)),
                ("lengthMs", U(64)),
                ("gapMs", U(64)),
                ("takeMs", U(64)),
                ("next", U(8)),
            ],
        ),
        ("NftTarget", vec![("classIndex", U(8)), ("serial", U(64)), ("principal", B(32)), ("quantity", U(64))]),
        ("NftChild", vec![("classIndex", U(8)), ("serial", U(64))]),
        ("NftStrip", vec![("kind", U(8)), ("id", B(32))]),
        ("NftRevokeStrip", vec![("target", U(8)), ("kind", U(8)), ("id", B(32))]),
    ]
}

pub fn fields(code: u16) -> Option<Fields> {
    let work = ("workId", B(32));
    let reason = ("reasonHash", B(32));
    let auth = ("auth", S("NftAuth"));
    let targets = ("targets", list(S("NftTarget"), 16));
    let accounts = ("accounts", list(U(8), 16));
    let children = ("children", list(S("NftChild"), 16));
    let cut = ("cut", list(B(32), 4));
    let cut_after = ("cutAfterMs", U(64));
    let class = ("classIndex", U(8));
    let serial = ("serial", U(64));
    let holder = ("holder", B(32));
    let entries = ("vaultEntries", U(16));
    Some(match code {
        0x1840 => vec![
            work,
            ("courtParty", U(8)),
            ("courtMay", U(16)),
            ("stopsUse", U(8)),
            ("stopMs", U(64)),
            ("stopBudgetMs", U(64)),
            ("stopGapMs", U(64)),
            ("pauseMs", U(64)),
            ("pauseBudgetMs", U(64)),
            ("pauseGapMs", U(64)),
            ("scopes", list(S("NftScope"), 32)),
        ],
        0x1841 => vec![work, ("target", U(8)), ("index", U(8)), ("field", U(8)), ("value", U(128)), auth],
        0x1842 | 0x184a => vec![work, reason, ("ms", U(64)), targets, auth],
        0x1843 => vec![work, reason, targets, ("parts", U(8)), ("issue", U(8)), accounts, auth],
        0x1844 => vec![
            work,
            reason,
            ("target", S("NftTarget")),
            children,
            cut,
            ("recipientKind", U(8)),
            ("recipient", B(32)),
            auth,
            cut_after,
        ],
        0x1845 => vec![
            work,
            class,
            serial,
            holder,
            ("quantity", U(64)),
            children,
            cut,
            ("strip", list(S("NftStrip"), 16)),
            entries,
            cut_after,
        ],
        0x1846 => vec![work, reason, ("ms", U(64)), ("issue", U(8)), accounts, auth],
        0x1847 => vec![
            work,
            reason,
            ("accountIndex", U(8)),
            ("recipientKind", U(8)),
            ("recipient", B(32)),
            ("amount", U(128)),
            auth,
        ],
        0x1848 => vec![work, class, serial, ("status", U(8)), ("claimHash", B(32)), ("ref", B(32)), auth],
        0x1849 => vec![
            work,
            reason,
            targets,
            ("days", list(U(32), 16)),
            ("refunds", list(U(128), 16)),
            ("strip", list(S("NftRevokeStrip"), 16)),
            entries,
            auth,
        ],
        0x184b => vec![work, class, serial, holder, ("early", U(8)), auth],
        _ => return None,
    })
}

/// The handler charges for list work and authority checks.
/// These bounds include the state an order can create before a vault return.
pub fn bounds(code: u16) -> Option<(u64, u64)> {
    Some(match code {
        0x1840 => (532_200, 2_005),
        0x1841 => (43_200, 369),
        0x1842 => (203_200, 5_792),
        0x1843 => (198_200, 176),
        0x1844 => (100_700, 527),
        0x1845 => (145_200, 1_356),
        0x1846 => (91_200, 176),
        0x1847 => (38_700, 327),
        0x1848 => (38_200, 396),
        0x1849 => (1_291_600, 2_592),
        0x184a => (218_200, 5_792),
        0x184b => (33_200, 176),
        _ => return None,
    })
}

/// Extra work for the strip and return lists. A caller pays for
/// the number it declares, and execution checks that it covered every return.
pub fn execution_extra(code: u16, body: &crate::schema::Value) -> (u64, u64) {
    let Some(v) = body.as_struct() else { return (0, 0) };
    let count = |i: usize| v.get(i).and_then(|x| x.as_list()).map_or(0, |xs| xs.len() as u64);
    let n = |i: usize| v.get(i).and_then(|x| x.as_uint()).unwrap_or(0).min(612) as u64;
    let q = crate::work::NftQuotes::W1;
    match code {
        0x1845 => (q.child * count(5) + q.rewrite * (count(7) + n(8)), 683 * n(8)),
        0x1849 => (q.rewrite * (count(5) + n(6)), 683 * n(6)),
        _ => (0, 0),
    }
}

/// A burn can read a term and the active votes. The role handler charges
/// each of those reads separately, only for classes that need them.
pub fn admission_extra(code: u16, body: &crate::schema::Value) -> (u64, u64) {
    let (mut work, bytes) = execution_extra(code, body);
    let dated = crate::work::nft::DATED_RECEIPT_END;
    if code == 0x1845 {
        work += dated;
    }
    if code == 0x1849 {
        if let Some(targets) = body.as_struct().and_then(|v| v.get(2)).and_then(|x| x.as_list()) {
            work += (crate::work::NftQuotes::W1.unit_gone + dated) * targets.len() as u64;
        }
    }
    (work, bytes)
}
