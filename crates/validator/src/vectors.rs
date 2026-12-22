//! `validator vectors [DIR]` (ARCHITECTURE.md, "The CLI"; D125, VX6): the
//! TDH v1.4 conformance vectors through both built-in implementations.
//!
//! - **The Rust core** (program A's port, `tdh-core`) runs each vector with
//!   its own runner, [`tdh_core::vectors::run_file`]: every normative block
//!   against the vector's expected values (1,336 checks over the 108).
//! - **Program B** (`tdh-b`, clean room) runs each block too. Its inputs
//!   are read from the vector's JSON here, by this module, at their types
//!   (a value outside its type is an input with no result), the way
//!   `tdh-b`'s own vector reader reads them; this module computes nothing.
//!   Its cycles, cutoffs, days and registry hashes are compared with the
//!   core's value by value, in the canonical lines of `tools/difftest`
//!   (every identity and wallet record, every token, rate, edition, cluster
//!   and total), and its arithmetic and log decoding with the vector's
//!   expected values.
//! - **Files that are no vector** must each fail as no vector, with one
//!   vector error, before any value is read ([`tdh_core::vectors`]'s reader,
//!   which feeds both implementations here; `tdh-b`'s own reader is tested
//!   by `cargo test -p tdh-b`).
//!
//! Without DIR the vectors embedded in the binary are used.

use crate::cli::Parsed;
use crate::common::{self, Fail, Res};
use crate::vectors_embedded;
use serde_json::json;
use std::path::{Path, PathBuf};
use tdh_core::json::{self, Value};

/// Which implementations run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Impls {
    /// Both, compared.
    Both,
    /// The Rust core only.
    Core,
    /// Program B only.
    B,
}

/// One vector's result.
#[derive(Clone, Debug, Default)]
pub struct VectorResult {
    /// The file name.
    pub name: String,
    /// The core's checks against expected values, and its failures.
    pub core_checks: usize,
    /// The core's failures.
    pub core_failures: Vec<String>,
    /// Program B's checks (against expected values, and against the core).
    pub b_checks: usize,
    /// Program B's failures.
    pub b_failures: Vec<String>,
    /// Values on which the two implementations were compared.
    pub compared: usize,
}

impl VectorResult {
    /// Passed: no failure, and something checked.
    pub fn passed(&self, impls: Impls) -> bool {
        let core = self.core_failures.is_empty() && (impls == Impls::B || self.core_checks > 0);
        let b = self.b_failures.is_empty() && (impls == Impls::Core || self.b_checks > 0);
        core && b
    }
}

// ------------------------------------------------- program B's inputs ----

mod b {
    //! A vector's inputs as program B's types, each value read at its type
    //! (the vector format's "Types"): an integer in canonical form (no sign,
    //! fraction or exponent, no `-0`), a map key the canonical decimal of
    //! its integer. A value outside its type is an input with no result.

    use std::collections::BTreeMap;
    use tdh_b::decode::{DelegationEvent, DelegationKind, RawLog, Transfer};
    use tdh_b::primitives::{b256_from_hex, from_hex, Address, B256};
    use tdh_b::tdh::CycleInput;
    use tdh_b::{Registry, U256};
    use tdh_core::json::Value;

    type R<T> = Result<T, String>;

    fn out(field: &str, ty: &str) -> String {
        format!("malformed input: {field} is not a {ty}")
    }

    fn digits(v: &Value) -> Option<&str> {
        v.number_text().filter(|s| !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()))
    }

    pub fn u256(v: &Value, f: &str) -> R<U256> {
        digits(v).and_then(U256::from_dec_str).ok_or_else(|| out(f, "uint256"))
    }

    pub fn u64(v: &Value, f: &str) -> R<u64> {
        u256(v, f).ok().and_then(|x| x.to_u64()).ok_or_else(|| out(f, "uint64"))
    }

    pub fn u32(v: &Value, f: &str) -> R<u32> {
        u64(v, f).ok().and_then(|x| u32::try_from(x).ok()).ok_or_else(|| out(f, "uint32"))
    }

    pub fn i64(v: &Value, f: &str) -> R<i64> {
        let t = v.number_text().ok_or_else(|| out(f, "int64"))?;
        let mag = t.strip_prefix('-').unwrap_or(t);
        if mag.is_empty() || !mag.bytes().all(|c| c.is_ascii_digit()) || t == "-0" {
            return Err(out(f, "int64"));
        }
        t.parse().map_err(|_| out(f, "int64"))
    }

    pub fn address(v: &Value, f: &str) -> R<Address> {
        v.as_str().and_then(Address::from_hex).ok_or_else(|| out(f, "address"))
    }

    pub fn b256(v: &Value, f: &str) -> R<B256> {
        v.as_str().filter(|s| s.starts_with("0x")).and_then(b256_from_hex).ok_or_else(|| out(f, "bytes32"))
    }

    fn bytes(v: &Value, f: &str) -> R<Vec<u8>> {
        v.as_str().filter(|s| s.starts_with("0x")).and_then(from_hex).ok_or_else(|| out(f, "hex bytes"))
    }

    fn quantity(v: &Value, f: &str) -> R<u64> {
        v.as_str()
            .filter(|s| s.starts_with("0x"))
            .and_then(U256::from_hex_str)
            .and_then(|x| x.to_u64())
            .ok_or_else(|| out(f, "uint64 quantity"))
    }

    fn list<T>(v: &Value, f: &str, item: impl Fn(&Value, &str) -> R<T>) -> R<Vec<T>> {
        v.as_array().ok_or_else(|| out(f, "JSON array"))?.iter().map(|x| item(x, f)).collect()
    }

    fn field<'a>(v: &'a Value, k: &str) -> R<&'a Value> {
        v.get(k).ok_or_else(|| format!("no {k}"))
    }

    fn canonical_key(k: &str) -> bool {
        !k.is_empty() && k.bytes().all(|c| c.is_ascii_digit()) && (k == "0" || !k.starts_with('0'))
    }

    /// The registry of `tdh-v1.4` with a vector's `params`.
    pub fn registry(params: Option<&Value>) -> R<Registry> {
        let mut reg = Registry::tdh_v1_4();
        let Some(p) = params else { return Ok(reg) };
        let members = p.as_object().ok_or("params is not an object")?;
        for (k, v) in members {
            let n = format!("params.{k}");
            let n = n.as_str();
            match k.as_str() {
                "memes" => reg.memes = address(v, n)?,
                "gradients" => reg.gradients = address(v, n)?,
                "nextgen" => reg.nextgen = address(v, n)?,
                "nextgen_collection_divisor" => reg.nextgen_collection_divisor = u64(v, n)?,
                "sinks" => reg.sinks = list(v, n, address)?,
                "eligibility_min_age_s" => reg.eligibility_min_age_s = u32(v, n)?,
                "day_s" => reg.day_s = u32(v, n)?,
                "firstgm_id" => reg.firstgm_id = u256(v, n)?,
                "firstgm_edition_adjustment" => reg.firstgm_edition_adjustment = i64(v, n)?,
                "firstgm_burn_tx" => reg.firstgm_burn_tx = b256(v, n)?,
                "edition_floor_cap" => reg.edition_floor_cap = u64(v, n)?,
                "edition_floor_threshold" => reg.edition_floor_threshold = u64(v, n)?,
                "manifold_lazy_claim" => reg.manifold_lazy_claim = address(v, n)?,
                "gradient_rate_minimum" => reg.gradient_rate_minimum = u32(v, n)?,
                "delegation" => reg.delegation = address(v, n)?,
                "consolidation_use_case" => reg.consolidation_use_case = u256(v, n)?,
                "consolidation_collections" => reg.consolidation_collections = list(v, n, address)?,
                "consolidation_max_wallets" => reg.consolidation_max_wallets = u32(v, n)?,
                "consolidation_ungated_max_wallets" => reg.consolidation_ungated_max_wallets = u32(v, n)?,
                "consolidation_gate_activation_s" => reg.consolidation_gate_activation_s = u64(v, n)?,
                "season_bonus" => reg.season_bonus = u32(v, n)?,
                "last_boosted_season" => reg.last_boosted_season = u32(v, n)?,
                "additional_set_first" => reg.additional_set_first = u32(v, n)?,
                "additional_set_ratio" => reg.additional_set_ratio = u32(v, n)?,
                "genesis_ids" => reg.genesis_ids = list(v, n, u256)?,
                "genesis_bonus" => reg.genesis_bonus = u32(v, n)?,
                "nakamoto_ids" => reg.nakamoto_ids = list(v, n, u256)?,
                "nakamoto_bonus" => reg.nakamoto_bonus = u32(v, n)?,
                "gradient_bonus" => reg.gradient_bonus = u32(v, n)?,
                "gradient_max_count" => reg.gradient_max_count = u32(v, n)?,
                "season_starts" => reg.season_starts = list(v, n, u256)?,
                other => return Err(format!("unknown registry parameter {other}")),
            }
        }
        Ok(reg)
    }

    fn contract(name: &str, reg: &Registry) -> Option<Address> {
        match name {
            "memes" => Some(reg.memes),
            "gradients" => Some(reg.gradients),
            "nextgen" => Some(reg.nextgen),
            other => Address::from_hex(other),
        }
    }

    fn collection(name: &str, reg: &Registry) -> Option<Address> {
        match name {
            "memes" => Some(reg.memes),
            "all" => Address::from_hex("0x8888888888888888888888888888888888888888"),
            other => Address::from_hex(other),
        }
    }

    /// A transfer and its amount, `None` for `2^64` or more.
    fn transfer(v: &Value, reg: &Registry) -> R<(Transfer, Option<u64>)> {
        let n = |k: &str| u64(field(v, k)?, &format!("transfers.{k}"));
        let c = field(v, "contract")?.as_str().and_then(|c| contract(c, reg)).ok_or("a transfer's contract")?;
        let amount = u256(field(v, "amount")?, "transfers.amount")?.to_u64();
        let t = Transfer {
            block: n("block")?,
            tx_index: n("tx_index")?,
            log_index: n("log_index")?,
            batch_pos: n("batch_pos")?,
            timestamp: n("timestamp")?,
            tx_hash: b256(field(v, "tx")?, "transfers.tx")?,
            contract: c,
            token_id: u256(field(v, "token")?, "transfers.token")?,
            from: address(field(v, "from")?, "transfers.from")?,
            to: address(field(v, "to")?, "transfers.to")?,
            amount: amount.unwrap_or(u64::MAX),
        };
        Ok((t, amount))
    }

    pub fn kind(v: &Value) -> Option<DelegationKind> {
        match v.as_str() {
            Some("REGISTER") => Some(DelegationKind::Register),
            Some("REVOKE") => Some(DelegationKind::Revoke),
            _ => None,
        }
    }

    fn event(v: &Value, reg: &Registry) -> R<DelegationEvent> {
        let n = |k: &str| u64(field(v, k)?, &format!("consolidation_events.{k}"));
        Ok(DelegationEvent {
            block: n("block")?,
            tx_index: n("tx_index")?,
            log_index: n("log_index")?,
            kind: kind(field(v, "kind")?).ok_or("an event's kind")?,
            w1: address(field(v, "from")?, "consolidation_events.from")?,
            w2: address(field(v, "to")?, "consolidation_events.to")?,
            collection: field(v, "collection")?
                .as_str()
                .and_then(|c| collection(c, reg))
                .ok_or_else(|| out("consolidation_events.collection", "collection name or address"))?,
            use_case: match v.get("use_case") {
                None => reg.consolidation_use_case,
                Some(u) => u256(u, "consolidation_events.use_case")?,
            },
            timestamp: match v.get("timestamp") {
                None => None,
                Some(t) => Some(u64(t, "consolidation_events.timestamp")?),
            },
        })
    }

    pub fn raw_log(v: &Value) -> R<RawLog> {
        let q = |k: &str| quantity(field(v, k)?, &format!("raw_logs.{k}"));
        Ok(RawLog {
            address: address(field(v, "address")?, "raw_logs.address")?,
            topics: list(field(v, "topics")?, "raw_logs.topics", b256)?,
            data: bytes(field(v, "data")?, "raw_logs.data")?,
            block: q("blockNumber")?,
            tx_index: q("transactionIndex")?,
            log_index: q("logIndex")?,
            tx_hash: b256(field(v, "transactionHash")?, "raw_logs.transactionHash")?,
            removed: match v.get("removed") {
                None => false,
                Some(r) => r.as_bool().ok_or_else(|| out("raw_logs.removed", "JSON boolean"))?,
            },
        })
    }

    pub fn block_map(v: &Value, name: &str) -> R<BTreeMap<u64, u64>> {
        let m = v.as_object().ok_or_else(|| format!("{name} is not an object"))?;
        let mut out_map = BTreeMap::new();
        for (k, t) in m {
            if !canonical_key(k) {
                return Err(out(&format!("{name} key"), "canonical decimal block number"));
            }
            let b =
                U256::from_dec_str(k).and_then(|x| x.to_u64()).ok_or_else(|| out(&format!("{name} key"), "uint64"))?;
            out_map.insert(b, u64(t, name)?);
        }
        Ok(out_map)
    }

    pub fn timestamps(v: Option<&Value>) -> R<BTreeMap<u64, u64>> {
        v.map_or(Ok(BTreeMap::new()), |m| block_map(m, "timestamps"))
    }

    fn claim_max(v: Option<&Value>) -> R<BTreeMap<U256, u32>> {
        let Some(m) = v else { return Ok(BTreeMap::new()) };
        let m = m.as_object().ok_or("claim_max is not an object")?;
        let mut claims = BTreeMap::new();
        for (k, t) in m {
            let id = canonical_key(k)
                .then(|| U256::from_dec_str(k))
                .flatten()
                .ok_or_else(|| out("claim_max key", "token id"))?;
            claims.insert(id, u32(t, "claim_max")?);
        }
        Ok(claims)
    }

    /// A cycle vector's input. `Err` is an input with no result.
    pub fn cycle_input(v: &Value, reg: &Registry) -> R<CycleInput> {
        let cycle = field(v, "cycle")?;
        let mut input = CycleInput {
            cutoff_block: u64(field(cycle, "block")?, "cycle.block")?,
            cutoff_timestamp: u64(field(cycle, "timestamp")?, "cycle.timestamp")?,
            ..CycleInput::default()
        };
        let items = |k: &str| -> &[Value] { v.get(k).and_then(Value::as_array).unwrap_or(&[]) };
        for t in items("transfers") {
            match transfer(t, reg)? {
                (t, Some(_)) => input.transfers.push(t),
                (t, None) if t.block > input.cutoff_block => {}
                (t, None) => {
                    return Err(format!(
                        "a transfer {:?} with an amount of 2^64 or more (the TDH v1.4 specification, section 3.2)",
                        t.key()
                    ))
                }
            }
        }
        for e in items("consolidation_events") {
            input.delegation_events.push(event(e, reg)?);
        }
        input.claim_max = claim_max(v.get("claim_max"))?;
        let ts = timestamps(v.get("timestamps"))?;
        let logs: Vec<RawLog> = items("raw_logs").iter().map(raw_log).collect::<R<_>>()?;
        input.add_logs(&logs, &ts, reg).map_err(|e| e.to_string())?;
        Ok(input)
    }

    /// A cutoff case: (B, T), or no cutoff.
    pub fn cutoff(c: &Value) -> R<(u64, u64)> {
        let n = c
            .get("date")
            .and_then(Value::as_str)
            .and_then(tdh_b::cutoff::cycle_day_from_yyyymmdd)
            .ok_or("not a cycle date")?;
        let headers: Vec<(u64, u64)> = block_map(field(c, "headers")?, "headers")?.into_iter().collect();
        let finalized = u64(field(c, "finalized")?, "finalized")?;
        tdh_b::cutoff::find_cutoff(&headers, finalized, tdh_b::cutoff::boundary(n)).map_err(|e| e.to_string())
    }
}

// --------------------------------------------------- canonical lines ----

fn lines_core(o: &tdh_core::snapshot::CycleOutput) -> Vec<String> {
    use tdh_core::types::token_label;
    fn record(kind: &str, id: &str, r: &tdh_core::scores::Record, out: &mut Vec<String>) {
        out.push(format!("{kind} {id} {} {} {} {} {} {}", r.balance, r.raw, r.base, r.beta, r.final_tdh, r.rate_e4));
        for (k, v) in &r.tokens {
            let fin = r.token_finals.get(k).copied().unwrap_or(0);
            out.push(format!("{kind}-token {id} {} {} {} {} {fin}", token_label(k), v.balance, v.raw, v.base));
        }
    }
    let e = &o.eligibility;
    let mut v = vec![format!("H {}", e.h)];
    for (i, x) in &e.editions {
        v.push(format!("edition {i} {x}"));
    }
    for k in &e.eligible {
        let r = e.rates.get(k).map(|r| r.to_string()).unwrap_or_else(|| "none".into());
        v.push(format!("rate {} {r}", token_label(k)));
    }
    for c in &o.clusters.clusters {
        let mut c = c.clone();
        c.sort();
        v.push(format!("cluster {}", c.iter().map(|a| a.to_string()).collect::<Vec<_>>().join("-")));
    }
    for (a, r) in &o.wallets {
        record("wallet", &a.to_string(), r, &mut v);
    }
    for (key, r) in &o.identities {
        let ws = r.wallets.iter().map(|a| a.to_string()).collect::<Vec<_>>().join(",");
        v.push(format!("identity-wallets {key} {ws}"));
        record("identity", key, r, &mut v);
    }
    let t = &o.totals;
    v.push(format!("totals {} {} {} {}", t.final_tdh, t.final_excluding_sinks, t.base, t.raw));
    v
}

fn lines_b(o: &tdh_b::CycleResult, reg: &tdh_b::Registry) -> Vec<String> {
    use tdh_b::tdh::{Record, TokenKey};
    fn label(k: &TokenKey, reg: &tdh_b::Registry) -> String {
        let c = if k.0 == reg.memes {
            "memes".to_string()
        } else if k.0 == reg.gradients {
            "gradients".to_string()
        } else if k.0 == reg.nextgen {
            "nextgen".to_string()
        } else {
            k.0.to_hex()
        };
        format!("{c}#{}", k.1)
    }
    fn record(kind: &str, id: &str, r: &Record, reg: &tdh_b::Registry, out: &mut Vec<String>) {
        out.push(format!("{kind} {id} {} {} {} {} {} {}", r.balance, r.raw, r.base, r.beta, r.final_tdh, r.rate_e4));
        for (k, v) in &r.tokens {
            out.push(format!("{kind}-token {id} {} {} {} {} {}", label(k, reg), v.balance, v.raw, v.base, v.final_tdh));
        }
    }
    let mut v = vec![format!("H {}", o.h)];
    for (i, x) in &o.editions {
        v.push(format!("edition {i} {x}"));
    }
    for (k, r) in &o.rates {
        let r = r.map(|r| r.to_string()).unwrap_or_else(|| "none".into());
        v.push(format!("rate {} {r}", label(k, reg)));
    }
    for c in &o.clusters {
        v.push(format!("cluster {}", tdh_b::CycleResult::key_of(c)));
    }
    for (a, r) in &o.wallets {
        record("wallet", &a.to_hex(), r, reg, &mut v);
    }
    for (ws, r) in &o.identities {
        let key = tdh_b::CycleResult::key_of(ws);
        let list = r.wallets.iter().map(|a| a.to_hex()).collect::<Vec<_>>().join(",");
        v.push(format!("identity-wallets {key} {list}"));
        record("identity", &key, r, reg, &mut v);
    }
    let t = &o.totals;
    v.push(format!("totals {} {} {} {}", t.final_tdh, t.final_excluding_sinks, t.base, t.raw));
    v
}

/// The first differences between two sets of lines, in order.
fn differences(a: &[String], b: &[String], max: usize) -> Vec<String> {
    use std::collections::BTreeSet;
    let sa: BTreeSet<&String> = a.iter().collect();
    let sb: BTreeSet<&String> = b.iter().collect();
    let mut out = Vec::new();
    for l in a.iter().filter(|l| !sb.contains(l)).take(max) {
        out.push(format!("core only: {l}"));
    }
    for l in b.iter().filter(|l| !sa.contains(l)).take(max.saturating_sub(out.len())) {
        out.push(format!("program B only: {l}"));
    }
    out
}

fn lenient_u64(v: &Value) -> Option<u64> {
    v.as_u64().or_else(|| {
        let s = v.as_str()?;
        match s.strip_prefix("0x") {
            Some(h) => u64::from_str_radix(h, 16).ok(),
            None => s.parse().ok(),
        }
    })
}

/// Program B on one parsed vector, compared with the core.
fn run_b(name: &str, root: &Value, impls: Impls, r: &mut VectorResult) {
    let fail = |r: &mut VectorResult, m: String| r.b_failures.push(m);
    let reg = match b::registry(root.get("params")) {
        Ok(reg) => Some(reg),
        Err(e) => {
            // A malformed registry: no hash and no cycle (vectors 68, 70).
            r.b_checks += 1;
            if root.get("expected").is_some() && root.get("expected_invalid").is_none() {
                fail(r, format!("program B refused the registry ({e}) of a vector that has a result"));
            }
            None
        }
    };
    let compare = impls == Impls::Both;
    if let Some(reg) = &reg {
        // Registry hashes.
        for c in root.get("registry_hashes").and_then(Value::as_array).unwrap_or(&[]) {
            r.b_checks += 1;
            let want = c.get("hash").and_then(Value::as_str).unwrap_or("");
            match b::registry(c.get("params")) {
                Ok(rg) if tdh_b::primitives::to_hex(&rg.hash()) == want => {}
                Ok(rg) => fail(r, format!("registry hash {} (want {want})", tdh_b::primitives::to_hex(&rg.hash()))),
                Err(e) => fail(r, format!("registry hash case: {e}")),
            }
        }
        // Arithmetic.
        if let Some(a) = root.get("arithmetic").and_then(Value::as_object) {
            for (k, cases) in a {
                for c in cases.as_array().unwrap_or(&[]) {
                    r.b_checks += 1;
                    let n = |f: &str| c.get(f).and_then(lenient_u64);
                    let want = n("expected");
                    let got: Option<u64> = match k.as_str() {
                        "rate_cents" => {
                            let min = c.get("minimum_one").and_then(Value::as_bool).unwrap_or(false).then_some(100);
                            n("n")
                                .zip(n("d"))
                                .and_then(|(x, y)| tdh_b::arith::rate(x, y, min))
                                .and_then(|v| u64::try_from(v).ok())
                        }
                        "base_tdh" => n("rate_c")
                            .zip(n("raw"))
                            .and_then(|(x, y)| tdh_b::arith::base(x.into(), y.into()))
                            .and_then(|v| u64::try_from(v).ok()),
                        "final_tdh" => n("base")
                            .zip(n("beta_c"))
                            .and_then(|(x, y)| u64::try_from(tdh_b::arith::final_tdh(x, y)).ok()),
                        "additional_sets_u" => n("sets").map(|s| {
                            tdh_b::arith::additional_sets_u(
                                s.into(),
                                u64::from(reg.additional_set_first),
                                u64::from(reg.additional_set_ratio),
                            )
                        }),
                        other => {
                            fail(r, format!("unknown arithmetic block {other}"));
                            continue;
                        }
                    };
                    if got != want {
                        fail(r, format!("{k}: got {got:?}, expected {want:?}"));
                    }
                }
            }
        }
        // Log decoding.
        if root.get("logs").is_some() || root.get("malformed_logs").is_some() {
            decode_checks(root, reg, r);
        }
        // Whole days.
        for d in root.get("days").and_then(Value::as_array).unwrap_or(&[]) {
            r.b_checks += 1;
            let (Some(t), Some(a), want) = (
                d.get("T").and_then(lenient_u64),
                d.get("acquired").and_then(lenient_u64),
                d.get("expected").and_then(lenient_u64),
            ) else {
                fail(r, "a days case without T or acquired".into());
                continue;
            };
            let got = tdh_b::cutoff::whole_days(t, a, u64::from(reg.day_s));
            if Some(got) != want {
                fail(r, format!("days T {t} acquired {a}: got {got}, expected {want:?}"));
            }
        }
    }
    // Cutoffs: against the expected values and the core.
    if let Some(c) = root.get("cutoff") {
        r.b_checks += 1;
        let want =
            c.get("expected").and_then(|e| Some((lenient_u64(e.get("block")?)?, lenient_u64(e.get("timestamp")?)?)));
        let got = b::cutoff(c);
        if got.as_ref().ok() != want.as_ref() {
            fail(r, format!("cutoff: got {got:?}, expected {want:?}"));
        }
        if compare {
            r.compared += 1;
            let core = tdh_core::vectors::load_cutoff(c).ok().and_then(Result::ok);
            if core != got.ok() {
                fail(r, format!("cutoff: the core gives {core:?}"));
            }
        }
    }
    for c in root.get("cutoff_invalid").and_then(Value::as_array).unwrap_or(&[]) {
        r.b_checks += 1;
        if let Ok(bt) = b::cutoff(c) {
            fail(
                r,
                format!(
                    "cutoff_invalid {:?}: program B found a cutoff {bt:?}",
                    c.get("reason").and_then(Value::as_str)
                ),
            );
        }
        if compare {
            r.compared += 1;
            if let Ok(Ok(bt)) = tdh_core::vectors::load_cutoff(c) {
                fail(r, format!("cutoff_invalid: the core found a cutoff {bt:?}"));
            }
        }
    }
    // The cycle.
    if root.get("expected").is_some() || root.get("expected_invalid").is_some() {
        r.b_checks += 1;
        let b_out = match &reg {
            Some(reg) => {
                b::cycle_input(root, reg).and_then(|i| tdh_b::compute_cycle(&i, reg).map_err(|e| e.to_string()))
            }
            None => Err("malformed registry".into()),
        };
        let invalid = root.get("expected_invalid").is_some();
        match (&b_out, invalid) {
            (Ok(_), true) => fail(r, "program B has a result for an input that has none".into()),
            (Err(e), false) => fail(r, format!("program B has no result: {e}")),
            _ => {}
        }
        if compare {
            let core = match tdh_core::vectors::load_cycle_root(root) {
                Ok(Ok((reg, input))) => tdh_core::snapshot::compute(&input, &reg).map(|o| lines_core(&o)),
                Ok(Err(e)) => Err(e),
                Err(e) => Err(format!("vector error: {e}")),
            };
            match (core, &b_out, &reg) {
                (Ok(mut a), Ok(bo), Some(reg)) => {
                    // The lines are a set: each implementation lists its
                    // maps in its own key order.
                    let mut bl = lines_b(bo, reg);
                    a.sort();
                    bl.sort();
                    r.compared += a.len().max(bl.len());
                    if a != bl {
                        let mut d = differences(&a, &bl, 8);
                        if d.is_empty() {
                            d.push("a value listed twice by one of them".into());
                        }
                        fail(r, format!("the implementations differ on {name}: {}", d.join("; ")));
                    }
                }
                (Err(_), Err(_), _) => r.compared += 1,
                (Ok(_), Err(e), _) => fail(r, format!("the core has a result, program B none ({e})")),
                (Err(e), Ok(_), _) => fail(r, format!("program B has a result, the core none ({e})")),
                (Ok(_), Ok(_), None) => {}
            }
        }
    }
}

fn decode_checks(root: &Value, reg: &tdh_b::Registry, r: &mut VectorResult) {
    use tdh_b::decode::{decode_log, Decoded};
    let ts = match b::timestamps(root.get("timestamps")) {
        Ok(t) => t,
        Err(e) => {
            r.b_checks += 1;
            r.b_failures.push(format!("timestamps: {e}"));
            return;
        }
    };
    let mut transfers = Vec::new();
    let mut kept = Vec::new();
    for l in root.get("logs").and_then(Value::as_array).unwrap_or(&[]) {
        let decoded = b::raw_log(l).map_err(|e| e.to_string()).and_then(|log| {
            let t = ts.get(&log.block).copied().ok_or("no timestamp for the log's block")?;
            decode_log(&log, t, reg).map_err(|e| e.to_string())
        });
        match decoded {
            Ok(Decoded::Ignored) => {}
            Ok(Decoded::Transfers(t)) => transfers.extend(t),
            Ok(Decoded::Delegation(e)) => {
                if e.is_kept(reg) {
                    kept.push(e);
                }
            }
            Err(e) => {
                r.b_checks += 1;
                r.b_failures.push(format!("a log was refused: {e}"));
            }
        }
    }
    transfers.sort_by_key(|t| t.key());
    let want_t = root.get("expected_transfers").and_then(Value::as_array).unwrap_or(&[]);
    r.b_checks += 1;
    if transfers.len() != want_t.len() {
        r.b_failures.push(format!("{} transfers decoded, {} expected", transfers.len(), want_t.len()));
    }
    for (t, w) in transfers.iter().zip(want_t) {
        r.b_checks += 1;
        let w = w.as_array().unwrap_or(&[]);
        let s = |i: usize| w.get(i).and_then(Value::as_str).unwrap_or("").to_ascii_lowercase();
        let n = |i: usize| w.get(i).and_then(lenient_u64);
        let ok = w.len() == 11
            && (Some(t.block), Some(t.tx_index), Some(t.log_index), Some(t.batch_pos), Some(t.timestamp))
                == (n(0), n(1), n(2), n(3), n(4))
            && tdh_b::primitives::to_hex(&t.tx_hash) == s(5)
            && t.contract.to_hex() == s(6)
            && w.get(7).and_then(|x| x.number_text().map(str::to_string).or_else(|| x.as_str().map(str::to_string)))
                == Some(t.token_id.to_string())
            && t.from.to_hex() == s(8)
            && t.to.to_hex() == s(9)
            && n(10) == Some(t.amount);
        if !ok {
            r.b_failures.push(format!("transfer {:?} differs from the expected one", t.key()));
        }
    }
    let want_e = root.get("expected_events").and_then(Value::as_array).unwrap_or(&[]);
    r.b_checks += 1;
    if kept.len() != want_e.len() {
        r.b_failures.push(format!("{} kept events decoded, {} expected", kept.len(), want_e.len()));
    }
    for (e, w) in kept.iter().zip(want_e) {
        r.b_checks += 1;
        let n = |k: &str| w.get(k).and_then(lenient_u64);
        let a = |k: &str| w.get(k).and_then(Value::as_str).map(str::to_ascii_lowercase);
        let ok = (Some(e.block), Some(e.tx_index), Some(e.log_index)) == (n("block"), n("tx_index"), n("log_index"))
            && w.get("kind").and_then(b::kind) == Some(e.kind)
            && a("from") == Some(e.w1.to_hex())
            && a("to") == Some(e.w2.to_hex());
        if !ok {
            r.b_failures.push(format!("event at {:?} differs from the expected one", e.position()));
        }
    }
    for l in root.get("malformed_logs").and_then(Value::as_array).unwrap_or(&[]) {
        r.b_checks += 1;
        let refused = match b::raw_log(l) {
            Err(_) => true,
            Ok(log) => {
                let t = ts.get(&log.block).copied().unwrap_or(0);
                decode_log(&log, t, reg).is_err()
            }
        };
        if !refused {
            r.b_failures.push("a malformed log was decoded".into());
        }
    }
}

// ------------------------------------------------------------- running --

/// Every vector of a set: (name, bytes).
pub type Files = Vec<(String, Vec<u8>)>;

/// The `*.json` files of `dir`, sorted by name.
///
/// # Errors
///
/// The directory cannot be read.
pub fn files_of(dir: &Path) -> Res<Files> {
    let paths = tdh_core::vectors::vector_files(dir).map_err(Fail::failed)?;
    let mut out = Vec::new();
    for p in paths {
        let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        out.push((name, std::fs::read(&p).map_err(|e| Fail::failed(format!("{}: {e}", p.display())))?));
    }
    Ok(out)
}

fn embedded(set: &[(&str, &[u8])]) -> Files {
    let mut v: Files = set.iter().map(|(n, b)| (n.to_string(), b.to_vec())).collect();
    // By name, bytewise, as a directory's files are.
    v.sort();
    v
}

/// A temporary directory holding `files`, removed when dropped (the core's
/// runner reads files by path).
struct TempSet {
    dir: PathBuf,
}

impl TempSet {
    fn new(files: &Files) -> Res<Self> {
        let mut r = [0u8; 8];
        getrandom::getrandom(&mut r).map_err(|e| Fail::failed(e.to_string()))?;
        let dir =
            std::env::temp_dir().join(format!("validator-vectors-{}-{}", std::process::id(), keys::hex::encode(&r)));
        std::fs::create_dir_all(&dir).map_err(|e| Fail::failed(format!("{}: {e}", dir.display())))?;
        for (n, b) in files {
            std::fs::write(dir.join(n), b).map_err(|e| Fail::failed(format!("{n}: {e}")))?;
        }
        Ok(TempSet { dir })
    }
}

impl Drop for TempSet {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Runs every vector of `files` through `impls`.
///
/// # Errors
///
/// The files could not be staged for the core's runner.
pub fn run_vectors(files: &Files, impls: Impls) -> Res<Vec<VectorResult>> {
    let staged = TempSet::new(files)?;
    let mut out = Vec::new();
    for (name, bytes) in files {
        let mut r = VectorResult { name: name.clone(), ..VectorResult::default() };
        if impls != Impls::B {
            let rep = tdh_core::vectors::run_file(&staged.dir.join(name), false);
            r.core_checks = rep.checks;
            r.core_failures = rep.failures;
        }
        if impls != Impls::Core {
            match std::str::from_utf8(bytes).map_err(|e| format!("not UTF-8: {e}")).and_then(json::parse) {
                Ok(root) => match tdh_core::vectors::check_vector_format(&root) {
                    Ok(()) => run_b(name, &root, impls, &mut r),
                    Err(e) => {
                        r.b_checks += 1;
                        r.b_failures.push(format!("vector error: {e}"));
                    }
                },
                Err(e) => {
                    r.b_checks += 1;
                    r.b_failures.push(format!("vector error: {e}"));
                }
            }
        }
        out.push(r);
    }
    Ok(out)
}

/// Runs the files that are no vector: each must fail as no vector, with
/// one vector error and nothing else. Returns the names that did not.
///
/// # Errors
///
/// The files could not be staged.
pub fn run_no_vector(files: &Files) -> Res<Vec<String>> {
    let staged = TempSet::new(files)?;
    let mut wrong = Vec::new();
    for (name, _) in files {
        let p = staged.dir.join(name);
        let rep = tdh_core::vectors::run_file(&p, false);
        let as_no_vector = rep.failures.len() == 1 && rep.failures[0].starts_with("vector error: ") && rep.checks == 1;
        if rep.passed() || !as_no_vector || tdh_core::vectors::load_cycle(&p).is_ok() {
            wrong.push(name.clone());
        }
    }
    Ok(wrong)
}

/// `validator vectors`.
pub fn run(p: &Parsed) -> Res<()> {
    let impls = match p.get("--impl").unwrap_or("both") {
        "both" => Impls::Both,
        "core" => Impls::Core,
        "b" => Impls::B,
        other => return Err(Fail::usage(format!("--impl {other:?}: both, core or b"))),
    };
    let (files, source) = match p.positional.first() {
        Some(d) => (files_of(Path::new(d))?, d.clone()),
        None => (embedded(vectors_embedded::TDH), "embedded".to_string()),
    };
    if files.is_empty() {
        return Err(Fail::usage(format!("no *.json vectors in {source}")));
    }
    let no_vector = match p.get("--no-vector") {
        Some(d) => files_of(Path::new(d))?,
        None if p.positional.is_empty() => embedded(vectors_embedded::NO_VECTOR),
        None => vec![],
    };
    let results = run_vectors(&files, impls)?;
    let wrong = run_no_vector(&no_vector)?;
    let passed = results.iter().filter(|r| r.passed(impls)).count();
    let core_checks: usize = results.iter().map(|r| r.core_checks).sum();
    let b_checks: usize = results.iter().map(|r| r.b_checks).sum();
    let compared: usize = results.iter().map(|r| r.compared).sum();
    let all_ok = passed == results.len() && wrong.is_empty();
    if p.has("--json") {
        common::print_json(&json!({
            "ok": all_ok,
            "source": source,
            "impl": p.get("--impl").unwrap_or("both"),
            "vectors": results.len(),
            "passed": passed,
            "core_checks": core_checks,
            "b_checks": b_checks,
            "values_compared": compared,
            "no_vector_files": no_vector.len(),
            "no_vector_not_refused": wrong,
            "failures": results.iter().filter(|r| !r.passed(impls)).map(|r| json!({
                "vector": r.name, "core": r.core_failures, "b": r.b_failures,
            })).collect::<Vec<_>>(),
        }));
    } else {
        for r in &results {
            let ok = r.passed(impls);
            if ok && !p.has("--verbose") {
                continue;
            }
            println!(
                "{}  {:<40} core {:>4} checks, B {:>3} checks, {:>4} values compared",
                if ok { "PASS" } else { "FAIL" },
                r.name,
                r.core_checks,
                r.b_checks,
                r.compared
            );
            for f in &r.core_failures {
                println!("      core: {f}");
            }
            for f in &r.b_failures {
                println!("      program B: {f}");
            }
        }
        for w in &wrong {
            println!("FAIL  {w}: a file that is no vector was not refused as no vector");
        }
        // Three counts of three things, each said as what it counts (round
        // 5's operator: "the core made 1336 checks, program B 221, and the
        // two agreed on 1332 values" read as four values disagreeing).
        println!("{passed} of {} vectors passed ({source}).", results.len());
        println!(
            "  Expected values checked: {core_checks} by the core, {b_checks} by program B (it computes fewer of \
             them)."
        );
        println!("  Values the two programs both compute, compared with each other: {compared}.");
        if !no_vector.is_empty() {
            println!(
                "{} of {} files that are no vector were refused as no vector.",
                no_vector.len() - wrong.len(),
                no_vector.len()
            );
        }
        println!("{}", if all_ok { "Result: conforms." } else { "Result: DOES NOT conform." });
    }
    if all_ok {
        Ok(())
    } else {
        Err(Fail::failed(""))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn repo_dir(sub: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors").join(sub)
    }

    /// The embedded vectors are the repository's, byte for byte.
    #[test]
    fn the_embedded_vectors_are_the_repositorys() {
        for (set, sub, n) in [(vectors_embedded::TDH, "tdh", 108), (vectors_embedded::NO_VECTOR, "tdh-no-vector", 17)] {
            let files = files_of(&repo_dir(sub)).unwrap();
            assert_eq!(files.len(), n);
            assert_eq!(embedded(set), files, "{sub}");
        }
    }

    /// VX6: all 108 through both implementations, which agree everywhere;
    /// the 17 files that are no vector are refused.
    #[test]
    fn every_vector_passes_both_implementations_and_they_agree() {
        let results = run_vectors(&embedded(vectors_embedded::TDH), Impls::Both).unwrap();
        let failing: Vec<String> = results
            .iter()
            .filter(|r| !r.passed(Impls::Both))
            .map(|r| format!("{}: core {:?} B {:?}", r.name, r.core_failures, r.b_failures))
            .collect();
        assert!(failing.is_empty(), "{}", failing.join("\n"));
        assert_eq!(results.iter().map(|r| r.core_checks).sum::<usize>(), 1336, "the core's check count");
        assert!(results.iter().map(|r| r.compared).sum::<usize>() > 1000, "values compared");
        assert!(run_no_vector(&embedded(vectors_embedded::NO_VECTOR)).unwrap().is_empty());
    }

    /// A vector whose expected values are wrong fails, and a difference
    /// between the two implementations is reported.
    #[test]
    fn a_wrong_expectation_fails_and_differences_are_named() {
        let (name, bytes) = vectors_embedded::TDH.iter().find(|(n, _)| n.starts_with("02-")).unwrap();
        let text = String::from_utf8(bytes.to_vec()).unwrap();
        let root = json::parse(&text).unwrap();
        let h = root.get("expected").and_then(|e| e.get("H")).and_then(Value::as_u64).unwrap();
        let broken = text.replacen(&format!("\"H\": {h}"), &format!("\"H\": {}", h + 1), 1);
        assert_ne!(broken, text, "the vector states H");
        let r = run_vectors(&vec![(name.to_string(), broken.into_bytes())], Impls::Both).unwrap();
        assert!(!r[0].passed(Impls::Both));
        assert!(!r[0].core_failures.is_empty());
        let d = differences(&["a".into(), "b".into()], &["a".into(), "c".into()], 8);
        assert_eq!(d, vec!["core only: b".to_string(), "program B only: c".to_string()]);
    }

    #[test]
    fn program_b_reads_values_at_their_types() {
        let v = json::parse(r#"{"a": 1, "b": -0, "c": 1.5, "d": "7", "e": 18446744073709551616}"#).unwrap();
        assert_eq!(b::u64(v.get("a").unwrap(), "a"), Ok(1));
        assert!(b::i64(v.get("b").unwrap(), "b").is_err());
        assert!(b::u64(v.get("c").unwrap(), "c").is_err());
        assert!(b::u64(v.get("d").unwrap(), "d").is_err(), "a string is not an integer");
        assert!(b::u64(v.get("e").unwrap(), "e").is_err());
        assert!(b::u256(v.get("e").unwrap(), "e").is_ok());
    }
}
