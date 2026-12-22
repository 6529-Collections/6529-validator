//! Counts a chain store's finalized state by record family, to see what
//! grows: the node gives only the total (`GET /chain` `state_records`).
//!
//!     cargo run -p chain-node --example state_families -- <store> [<store>]
//!
//! `<store>` is a copy of a node's `chain/<tag>/` folder, never a live
//! node's: opening a store can finish a write it was cut off in. With two
//! copies, taken some time apart, it prints each family's change from the
//! first to the second, the families that grew first.

use std::collections::BTreeMap;
use std::path::Path;
use std::process::ExitCode;

use chain_node::store::disk::DiskStore;
use chain_node::store::Store;

/// The finalized block's height, the state's two tree sizes, and its
/// records by family.
struct Counted {
    height: u64,
    trees: (u64, u64),
    by_family: BTreeMap<u16, u64>,
    /// Balance records by holder kind (the key's byte after the family).
    balances: BTreeMap<u8, u64>,
}

fn count(dir: &Path) -> Result<Counted, String> {
    let store = DiskStore::open(dir).map_err(|e| format!("{}: the store doesn't open: {e}", dir.display()))?;
    let height = store.finalized().map_or(0, |f| f.height);
    let state = store.finalized_state();
    let mut by_family = BTreeMap::new();
    let mut balances = BTreeMap::new();
    for (key, _) in state.entries().map_err(|e| format!("{}: the state doesn't read: {e:?}", dir.display()))? {
        let family = match key.as_slice() {
            [a, b, ..] => u16::from_be_bytes([*a, *b]),
            _ => return Err(format!("{}: a key shorter than its family", dir.display())),
        };
        *by_family.entry(family).or_insert(0u64) += 1;
        if family == chain_state::keys::family::BALANCE {
            if let Some(kind) = key.get(2) {
                *balances.entry(*kind).or_insert(0u64) += 1;
            }
        }
    }
    Ok(Counted { height, trees: state.len(), by_family, balances })
}

fn name(family: u16) -> &'static str {
    chain_state::records::family(family).map_or("(not in the registry)", |d| d.name)
}

fn main() -> ExitCode {
    let dirs: Vec<String> = std::env::args().skip(1).collect();
    if dirs.is_empty() || dirs.len() > 2 {
        eprintln!("usage: state_families <store copy> [<later store copy>]");
        return ExitCode::from(2);
    }
    let mut counted = Vec::new();
    for d in &dirs {
        match count(Path::new(d)) {
            Ok(c) => counted.push(c),
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::from(1);
            }
        }
    }
    for (d, c) in dirs.iter().zip(&counted) {
        let total: u64 = c.by_family.values().sum();
        println!("{d}: finalized height {}, {total} records (app {}, registration {})", c.height, c.trees.0, c.trees.1);
    }
    match counted.as_slice() {
        [one] => {
            for (f, n) in &one.by_family {
                println!("{f:#06x} {:<28} {n}", name(*f));
            }
        }
        [a, b] => {
            let blocks = b.height.saturating_sub(a.height);
            println!("{blocks} finalized blocks between the two");
            let families: std::collections::BTreeSet<u16> =
                a.by_family.keys().chain(b.by_family.keys()).copied().collect();
            let mut rows: Vec<(i64, u16, u64, u64)> = families
                .into_iter()
                .map(|f| {
                    let (x, y) = (a.by_family.get(&f).copied().unwrap_or(0), b.by_family.get(&f).copied().unwrap_or(0));
                    (y as i64 - x as i64, f, x, y)
                })
                .collect();
            rows.sort_by(|p, q| q.0.cmp(&p.0).then(p.1.cmp(&q.1)));
            for (d, f, x, y) in rows {
                println!("{f:#06x} {:<28} {x:>8} -> {y:>8}  {d:+}", name(f));
            }
        }
        _ => unreachable!("one or two copies"),
    }
    // Balance by holder kind (chain-state keys::HolderKind: 1 Principal,
    // 2 Address, 3 Unvested, 4 FeeAccrual, 5 Escrow, ...).
    let kinds: std::collections::BTreeSet<u8> = counted.iter().flat_map(|c| c.balances.keys().copied()).collect();
    for k in kinds {
        let row: Vec<String> = counted.iter().map(|c| c.balances.get(&k).copied().unwrap_or(0).to_string()).collect();
        println!("  Balance, holder kind {k}: {}", row.join(" -> "));
    }
    ExitCode::SUCCESS
}
