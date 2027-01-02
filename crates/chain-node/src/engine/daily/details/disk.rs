//! The optional calculation inputs. Derive membership and record totals
//! from the verified wallet list and token inputs, and re-check the token
//! root. As on a live day, only the exported figures are chain commitments.

use super::*;
use crate::engine::daily::days::{token_root, TokenRow};
use crate::engine::daily::profiles::Source;
use crate::store::file;
use chain_exec::tdh::{cluster_of, HeldLists};
use chain_tx::schema::Reader;
use std::path::{Path, PathBuf};

const MAGIC: &[u8; 8] = b"6529FIGS";
const MAX: usize = 128 << 20;

fn path(dir: &Path, day: u32) -> PathBuf {
    dir.join(format!("figures-{}.bin", day % 2))
}

impl Details {
    pub(in crate::engine::daily) fn save(&self, dir: &Path, source: &Source) -> Option<()> {
        if !self.matches(&source.roots.wallet_root, &source.token_root) {
            return None;
        }
        let mut out = source.root.to_vec();
        for wallet in self.wallets.values() {
            wallet.write(&mut out)?;
        }
        for group in self.clusters.values().filter(|g| g.wallets.len() > 1) {
            group.write(&mut out)?;
        }
        file::write_checked(&path(dir, source.day), MAGIC, 1, &out).ok()
    }

    pub(in crate::engine::daily) fn load(dir: &Path, source: &Source, lists: &HeldLists) -> Option<Arc<Self>> {
        let (1, raw) = file::read_bounded(&path(dir, source.day), MAGIC, MAX).ok()?? else { return None };
        let mut input = Reader::new(&raw);
        if input.b32().ok()? != source.root || lists.roots(source.day)? != source.roots {
            return None;
        }
        let mut wallets = BTreeMap::new();
        let mut groups = BTreeMap::new();
        for leaf in lists.leaves(source.day)? {
            let f = Figures::read(&mut input, vec![Address(leaf.wallet)])?;
            if f.final_tdh != u128::from(leaf.wallet_tdh) {
                return None;
            }
            wallets.insert(leaf.wallet, f);
            groups.entry(leaf.cid).or_insert(leaf);
        }
        let mut clusters = BTreeMap::new();
        let mut tokens = Vec::new();
        for (cid, first) in groups {
            let members = cluster_of(lists, &source.roots, first).ok()?;
            let group = if members.len() == 1 {
                wallets.get(&first.wallet)?.clone()
            } else {
                Figures::read(&mut input, members.iter().map(|m| Address(m.wallet)).collect())?
            };
            if members.iter().any(|l| u128::from(l.identity_tdh) != group.final_tdh) {
                return None;
            }
            tokens.extend(group.tokens.iter().filter(|t| t.final_tdh > 0).map(|t| TokenRow {
                cid,
                contract: t.contract.0,
                token_id: t.id.0,
                token_tdh: t.final_tdh,
            }));
            clusters.insert(cid, group);
        }
        input.finish().ok()?;
        tokens.sort_unstable_by_key(|t| (t.cid, t.contract, t.token_id));
        if token_root(&tokens) != source.token_root {
            return None;
        }
        Some(Arc::new(Self { wallet_root: source.roots.wallet_root, token_root: source.token_root, wallets, clusters }))
    }
}

impl Figures {
    fn write(&self, out: &mut Vec<u8>) -> Option<()> {
        let b = &self.boost;
        for n in [
            self.max_edition,
            b.sets,
            b.seasons_u,
            b.additional_sets_u,
            b.genesis_u,
            b.nakamoto_u,
            b.gradients,
            b.counted_gradients,
            b.gradients_u,
        ] {
            out.extend(u64::try_from(n).ok()?.to_be_bytes());
        }
        out.extend(u16::try_from(self.season_ids.len()).ok()?.to_be_bytes());
        for &id in &self.season_ids {
            out.extend(u32::try_from(id).ok()?.to_be_bytes());
        }
        out.extend(u32::try_from(self.tokens.len()).ok()?.to_be_bytes());
        for t in &self.tokens {
            out.push(match t.collection {
                Collection::Memes => 1,
                Collection::Gradients => 2,
                Collection::NextGen => 3,
            });
            out.extend(t.contract.0);
            out.extend(t.id.0);
            for value in [t.balance, t.positive_copies, t.raw, t.base, t.denominator] {
                out.extend(value.to_be_bytes());
            }
            out.extend(t.rate_cents.to_be_bytes());
            if out.len() > MAX {
                return None;
            }
        }
        (out.len() <= MAX).then_some(())
    }

    fn read(r: &mut Reader<'_>, wallets: Vec<Address>) -> Option<Arc<Self>> {
        let max_edition = u128::from(r.u64().ok()?);
        let boost = BoostParts {
            sets: r.u64().ok()?.into(),
            seasons_u: r.u64().ok()?.into(),
            additional_sets_u: r.u64().ok()?.into(),
            genesis_u: r.u64().ok()?.into(),
            nakamoto_u: r.u64().ok()?.into(),
            gradients: r.u64().ok()?.into(),
            counted_gradients: r.u64().ok()?.into(),
            gradients_u: r.u64().ok()?.into(),
            complete_seasons: r.u16().ok()?.into(),
        };
        let mut season_ids = Vec::new();
        for _ in 0..boost.complete_seasons {
            season_ids.push(r.u32().ok()? as usize);
        }
        let beta = boost.beta();
        let mut f = Self {
            wallets,
            max_edition,
            boost,
            season_ids,
            beta,
            tokens: Vec::new(),
            balance: 0,
            raw: 0,
            base: 0,
            final_tdh: 0,
            rate_e4: 0,
        };
        for _ in 0..r.u32().ok()? {
            let collection = match r.u8().ok()? {
                1 => Collection::Memes,
                2 => Collection::Gradients,
                3 => Collection::NextGen,
                _ => return None,
            };
            let contract = Address(r.take(20).ok()?.try_into().ok()?);
            let id = U256(r.b32().ok()?);
            let balance = r.u64().ok()?;
            let positive_copies = r.u64().ok()?;
            let raw = r.u64().ok()?;
            let base = r.u64().ok()?;
            let denominator = r.u64().ok()?;
            let rate_cents = r.u128().ok()?;
            if denominator == 0
                || positive_copies > balance
                || u128::from(base).checked_mul(beta)? >= 1 << 53
                || f.tokens.last().is_some_and(|t| (t.collection, t.id) >= (collection, id))
            {
                return None;
            }
            // For a group, base is the sum of its members' rounded bases.
            // Rounding the group's aggregate raw days here would change it.
            let amount = tdh_core::arith::final_tdh(base, beta.try_into().ok()?);
            let rate = rate_cents.checked_mul(positive_copies.into())?.checked_mul(beta)?;
            f.balance += u128::from(balance);
            f.raw += u128::from(raw);
            f.base += u128::from(base);
            f.final_tdh += amount;
            f.rate_e4 = f.rate_e4.checked_add(rate)?;
            f.tokens.push(Token {
                collection,
                contract,
                id,
                balance,
                positive_copies,
                raw,
                base,
                final_tdh: amount.try_into().ok()?,
                denominator,
                rate_cents,
            });
        }
        Some(Arc::new(f))
    }
}

#[test]
fn profiles_restart_preserves_the_exact_wallet_and_group_calculations() {
    use chain_exec::tdh::TdhLeaf;
    use commit::tdh::{build_export, rule_id, CycleHeader, Sinks};
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/tdh/23-identity-sums.json");
    let (registry, input) = tdh_core::vectors::load_cycle(&p).unwrap().unwrap();
    let output = tdh_core::snapshot::compute(&input, &registry).unwrap();
    let export = build_export(&output, &registry, Sinks::Kept).unwrap();
    let day = 20_771;
    let rule = rule_id(tdh_core::RULE_VERSION, &registry.registry_hash());
    let cutoff = (input.cutoff_block, [3; 32], input.cutoff_timestamp);
    let header = CycleHeader::new(day, rule, cutoff, &export).unwrap();
    let computed = ComputedInput {
        header: &header,
        output: &output,
        registry: &registry,
        sinks: Sinks::Kept,
        events: &input.delegation_events,
        prev_cutoff: 0,
    };
    let original = Details::capture(&computed, &export).unwrap();
    assert!(original.clusters.values().any(|v| v.wallets.len() > 1));
    let mut lists = HeldLists::new();
    let leaves = export
        .wallet_leaves
        .iter()
        .map(|l| TdhLeaf {
            wallet: l.wallet.0,
            cid: l.cid,
            identity_tdh: l.identity_tdh,
            wallet_tdh: l.wallet_tdh,
            wallet_count: l.wallet_count,
        })
        .collect();
    lists.insert(day, leaves, vec![]).unwrap();
    let src = Source {
        root: [1; 32],
        app_state_root: [2; 32],
        registration_root: [3; 32],
        network_id: [4; 32],
        day,
        height: 10,
        slot: 13,
        time_ms: 100,
        roots: lists.roots(day).unwrap(),
        token_root: export.token_root,
    };
    let dir = std::env::temp_dir().join(format!("c1-profile-figures-{}", std::process::id()));
    file::make_dir(&dir).unwrap();
    original.save(&dir, &src).unwrap();
    let read = Details::load(&dir, &src, &lists).unwrap();
    assert_eq!(read.wallets, original.wallets);
    assert_eq!(read.clusters, original.clusters);
    for different in [Source { root: [2; 32], ..src }, Source { token_root: [6; 32], ..src }] {
        assert!(Details::load(&dir, &different, &lists).is_none());
    }
    let file = path(&dir, day);
    let mut contents = std::fs::read(&file).unwrap();
    contents.pop();
    std::fs::write(&file, contents).unwrap();
    assert!(Details::load(&dir, &src, &lists).is_none());
    let _ = std::fs::remove_dir_all(dir);
}
