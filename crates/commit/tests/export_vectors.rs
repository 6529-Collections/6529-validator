//! The P28 export, token tree and cycle root over every scenario vector of
//! `vectors/tdh` that has a result: the leaves agree with the TDH v1.4
//! records, the sums close, and the build is deterministic.

use commit::network::v1_network_id;
use commit::tdh::{build_export, rule_id, CycleHeader, Sinks};
use commit::{accounting, hex32};
use std::collections::BTreeMap;
use std::path::Path;
use tdh_core::snapshot;
use tdh_core::vectors::{load_cycle, vector_files};

#[test]
fn export_matches_records_on_every_vector() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/tdh");
    let (mut built, mut four) = (0, 0);
    for f in vector_files(&dir).unwrap() {
        let Ok(Ok((reg, input))) = load_cycle(&f) else { continue };
        let Ok(out) = snapshot::compute(&input, &reg) else { continue };
        let ex = build_export(&out, &reg, Sinks::Left).unwrap();
        let name = f.file_name().unwrap().to_string_lossy().to_string();

        // Leaves ascend by address and carry the records' values.
        assert!(ex.wallet_leaves.windows(2).all(|w| w[0].wallet < w[1].wallet), "{}", name);
        for leaf in &ex.wallet_leaves {
            let rec = &out.wallets[&leaf.wallet];
            assert_eq!(leaf.wallet_tdh as u128, rec.final_tdh, "{}", name);
            let ident = &out.identities[&out.clusters.identity_key(&leaf.wallet)];
            assert_eq!(leaf.identity_tdh as u128, ident.final_tdh, "{}", name);
            assert_eq!(leaf.wallet_count as usize, ident.wallets.len(), "{}", name);
            // P28 §4.3: 1 to 4 under tdh-v1.4 (D136); a vector's registry
            // may allow more (vector 103 has consolidation_max_wallets 5).
            assert!((1..=reg.consolidation_max_wallets).contains(&u32::from(leaf.wallet_count)), "{}", name);
            four += usize::from(leaf.wallet_count == 4);
        }
        // Identity TDH sums to the header's total; token TDH sums to it too.
        let per_cid: BTreeMap<_, _> = ex.wallet_leaves.iter().map(|l| (l.cid, l.identity_tdh)).collect();
        assert_eq!(per_cid.values().sum::<u64>(), ex.total_tdh, "{}", name);
        assert_eq!(ex.token_leaves.iter().map(|l| l.token_tdh).sum::<u64>(), ex.total_tdh, "{}", name);
        assert_eq!(per_cid.len() as u32, ex.identity_count, "{}", name);
        assert!(ex.token_leaves.iter().all(|l| l.token_tdh > 0), "{}", name);

        // Deterministic.
        let again = build_export(&out, &reg, Sinks::Left).unwrap();
        assert_eq!(again.wallet_root, ex.wallet_root);
        assert_eq!(again.token_root, ex.token_root);
        let a1 = accounting::accounting_root(&input, &reg).unwrap();
        assert_eq!(a1, accounting::accounting_root(&input, &reg).unwrap());

        let header = CycleHeader::new(
            20_737,
            rule_id(tdh_core::RULE_VERSION, &reg.registry_hash()),
            (input.cutoff_block, [0x42; 32], input.cutoff_timestamp),
            &ex,
        )
        .unwrap();
        let _ = header.root(&v1_network_id());
        built += 1;
    }
    assert!(built >= 20, "only {} vectors built an export", built);
    // D136's four-wallet identities (vectors 89 and on) reach the export.
    assert!(four >= 4, "no four-wallet identity in any export");
}

/// Golden values for the full raw-log cycle of vector 25, so any change
/// in the TDH core, the trees or the cycle root shows here. Regenerate
/// only with a reviewed reason.
#[test]
fn raw_log_cycle_golden_roots() {
    let f = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/tdh/25-raw-log-cycle.json");
    let (reg, input) = load_cycle(&f).unwrap().unwrap();
    let out = snapshot::compute(&input, &reg).unwrap();
    let ex = build_export(&out, &reg, Sinks::Left).unwrap();
    let header = CycleHeader::new(
        20_737,
        rule_id(tdh_core::RULE_VERSION, &reg.registry_hash()),
        (input.cutoff_block, [0x42; 32], input.cutoff_timestamp),
        &ex,
    )
    .unwrap();
    let got = format!(
        "wallets {} identities {} total {} tokens {}\nwalletRoot {}\ntokenRoot {}\naccountingRoot {}\ncycleRoot {}",
        ex.wallet_leaves.len(),
        ex.identity_count,
        ex.total_tdh,
        ex.token_leaves.len(),
        hex32(&ex.wallet_root),
        hex32(&ex.token_root),
        hex32(&accounting::accounting_root(&input, &reg).unwrap()),
        hex32(&header.root(&v1_network_id())),
    );
    let golden_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/25-raw-log-cycle.txt");
    match std::fs::read_to_string(&golden_path) {
        Ok(want) => assert_eq!(got.trim(), want.trim(), "golden values changed"),
        Err(_) => {
            std::fs::create_dir_all(golden_path.parent().unwrap()).unwrap();
            std::fs::write(&golden_path, format!("{}\n", got)).unwrap();
            panic!("wrote new golden file {}; review and commit it", golden_path.display());
        }
    }
}

/// D168: keeping the sinks changes only what is theirs. On every vector,
/// the export with the zero and dead addresses kept has every leaf of the
/// export without them, byte for byte, plus one wallet leaf per sink wallet
/// record and the sinks' token leaves; `identityCount` grows by the sink
/// identities; `totalTDH` becomes `total_final`; and the vote weights
/// (identity TDH and wallets by cid) are the same.
#[test]
fn keeping_the_sinks_changes_only_the_sink_leaves() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/tdh");
    let (mut built, mut with_sinks) = (0, 0);
    for f in vector_files(&dir).unwrap() {
        let Ok(Ok((reg, input))) = load_cycle(&f) else { continue };
        let Ok(out) = snapshot::compute(&input, &reg) else { continue };
        let name = f.file_name().unwrap().to_string_lossy().to_string();
        let left = build_export(&out, &reg, Sinks::Left).unwrap();
        let kept = build_export(&out, &reg, Sinks::Kept).unwrap();
        let sink_ids: Vec<_> = out
            .identities
            .values()
            .filter(|r| r.wallets.len() == 1 && reg.is_sink(&r.wallets[0]))
            .map(|r| commit::tdh::cid(&r.wallets).unwrap())
            .collect();

        // Every leaf of the export without sinks is in the export with them.
        let extra_wallets: Vec<_> = kept.wallet_leaves.iter().filter(|l| !left.wallet_leaves.contains(l)).collect();
        assert_eq!(kept.wallet_leaves.len(), left.wallet_leaves.len() + extra_wallets.len(), "{}", name);
        assert!(extra_wallets.iter().all(|l| reg.is_sink(&l.wallet) && l.wallet_count == 1), "{}", name);
        let sink_wallet_records = out.wallets.keys().filter(|w| reg.is_sink(w)).count();
        assert_eq!(extra_wallets.len(), sink_wallet_records, "{}", name);
        let extra_tokens: Vec<_> = kept.token_leaves.iter().filter(|l| !left.token_leaves.contains(l)).collect();
        assert_eq!(kept.token_leaves.len(), left.token_leaves.len() + extra_tokens.len(), "{}", name);
        assert!(extra_tokens.iter().all(|l| sink_ids.contains(&l.cid)), "{}", name);

        // The counts and the total.
        assert_eq!(kept.identity_count, left.identity_count + sink_ids.len() as u32, "{}", name);
        assert_eq!(kept.total_tdh as u128, out.totals.final_tdh, "{}", name);
        assert_eq!(left.total_tdh as u128, out.totals.final_excluding_sinks, "{}", name);
        assert_eq!(kept.token_leaves.iter().map(|l| l.token_tdh).sum::<u64>(), kept.total_tdh, "{}", name);
        let per_cid: BTreeMap<_, _> = kept.wallet_leaves.iter().map(|l| (l.cid, l.identity_tdh)).collect();
        assert_eq!(per_cid.values().sum::<u64>(), kept.total_tdh, "{}", name);

        // The weights do not move.
        assert_eq!(kept.identity_tdh, left.identity_tdh, "{}", name);
        assert_eq!(kept.identity_wallets, left.identity_wallets, "{}", name);
        assert!(sink_ids.iter().all(|c| !kept.identity_tdh.contains_key(c)), "{}", name);

        // Without a sink record, the two exports are the same.
        if sink_wallet_records == 0 {
            assert_eq!(kept.wallet_root, left.wallet_root, "{}", name);
            assert_eq!(kept.token_root, left.token_root, "{}", name);
        } else {
            assert_ne!(kept.wallet_root, left.wallet_root, "{}", name);
            with_sinks += 1;
        }
        built += 1;
    }
    assert!(built >= 20, "only {} vectors built an export", built);
    assert!(with_sinks >= 5, "only {} vectors hold a sink record", with_sinks);
}

/// Golden values of vector 8 (burns to the zero and dead addresses) under
/// both rules: what chain 1 signed and what chain 2 signs (D168). Program
/// B's test `burns_vector_with_sinks_kept` checks the same values from its
/// own implementation.
#[test]
fn burns_vector_golden_roots_both_rules() {
    let f = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/tdh/08-burns.json");
    let (reg, input) = load_cycle(&f).unwrap().unwrap();
    let out = snapshot::compute(&input, &reg).unwrap();
    let line = |sinks: Sinks| {
        let ex = build_export(&out, &reg, sinks).unwrap();
        let header = CycleHeader::new(
            20_765,
            rule_id(tdh_core::RULE_VERSION, &reg.registry_hash()),
            (input.cutoff_block, [0x42; 32], input.cutoff_timestamp),
            &ex,
        )
        .unwrap();
        format!(
            "{:?}: wallets {} identities {} total {} tokens {} walletRoot {} tokenRoot {} cycleRoot(v1) {}",
            sinks,
            ex.wallet_leaves.len(),
            ex.identity_count,
            ex.total_tdh,
            ex.token_leaves.len(),
            hex32(&ex.wallet_root),
            hex32(&ex.token_root),
            hex32(&header.root(&v1_network_id())),
        )
    };
    let got = format!("{}\n{}", line(Sinks::Left), line(Sinks::Kept));
    let golden_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/08-burns-sinks.txt");
    match std::fs::read_to_string(&golden_path) {
        Ok(want) => assert_eq!(got.trim(), want.trim(), "golden values changed"),
        Err(_) => {
            std::fs::create_dir_all(golden_path.parent().unwrap()).unwrap();
            std::fs::write(&golden_path, format!("{}\n", got)).unwrap();
            panic!("wrote new golden file {}; review and commit it", golden_path.display());
        }
    }
}
