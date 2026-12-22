//! Print the P28 export roots and the P53 cycle root of each scenario
//! vector, one JSON object per line, for `scripts/xcheck_export.py` to
//! compare with the Python reference.
//!
//! `export-roots <vector.json>...`. The cycle root uses cycle day 20,737
//! and the placeholder cutoff hash `0x42..42`, as the golden test does.

use commit::network::v1_network_id;
use commit::tdh::{build_export, rule_id, CycleHeader, Sinks};
use commit::{accounting, hex32};
use std::path::Path;
use std::process::ExitCode;
use tdh_core::snapshot;
use tdh_core::vectors::load_cycle;

fn main() -> ExitCode {
    for arg in std::env::args().skip(1) {
        let path = Path::new(&arg);
        let name = path.file_stem().unwrap_or_default().to_string_lossy().to_string();
        let result = load_cycle(path).and_then(|loaded| {
            let (reg, input) = loaded?;
            let out = snapshot::compute(&input, &reg)?;
            let ex = build_export(&out, &reg, Sinks::Left)?;
            let rid = rule_id(tdh_core::RULE_VERSION, &reg.registry_hash());
            let header = CycleHeader::new(20_737, rid, (input.cutoff_block, [0x42; 32], input.cutoff_timestamp), &ex)?;
            Ok(format!(
                "{{\"name\":\"{}\",\"walletCount\":{},\"identityCount\":{},\"totalTDH\":{},\"tokenCount\":{},\"walletRoot\":\"{}\",\"tokenRoot\":\"{}\",\"accountingRoot\":\"{}\",\"cycleRoot\":\"{}\"}}",
                name,
                ex.wallet_leaves.len(),
                ex.identity_count,
                ex.total_tdh,
                ex.token_leaves.len(),
                hex32(&ex.wallet_root),
                hex32(&ex.token_root),
                hex32(&accounting::accounting_root(&input, &reg)?),
                hex32(&header.root(&v1_network_id())),
            ))
        });
        // A vector without a result prints its error; the comparing script
        // skips vectors that have no expected values.
        match result {
            Ok(line) => println!("{}", line),
            Err(e) => println!("{{\"name\":\"{}\",\"error\":{:?}}}", name, e),
        }
    }
    ExitCode::SUCCESS
}
