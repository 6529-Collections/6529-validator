//! The NETWORK_IDs chains have used, and the check that a new genesis
//! takes one no chain used before.
//!
//! Transfers sign NETWORK_ID (the "6529 Network" domain's salt) and chain
//! authorizations name it, so two chains on one NETWORK_ID would take each
//! other's signed items. A relaunch from new genesis files therefore needs
//! a new NETWORK_ID. `used-network-ids.json`, beside this crate's
//! Cargo.toml, lists every NETWORK_ID used so far, devnets included, and
//! the tool reads it at build time, so a check never runs without it.
//!
//! Each entry's `genesis` is one of:
//! - `"held"`: no the network genesis yet; the network is kept for one first
//!   genesis, which `genesis-record` then writes in;
//! - `"closed"`: no genesis may use the ID: chain 1's, which signed TDH and
//!   has no the network, a published example's, a devnet name anyone may
//!   run, or a chain given up;
//! - the genesis files root (CHAIN-SPEC 4.7) of the one genesis the network
//!   has. The same files pass again, so every release can check the
//!   genesis it ships; any other files are refused.
//!
//! The files must also be genesis files of the ID: the roster's wallets
//! signed their authorizations over it. A plain check passes only a
//! genesis the built-in list records, whatever other lists say; a first
//! genesis passes only when asked for, as `genesis-record` does. A list that is written must hold the built-in
//! list's every entry at least as strictly (`covers`), so records land in
//! the repository's list.
//!
//! `judge_genesis` is a pure function; `main.rs` reads the files.

use chain_tx::consensus::RosterFile;
use chain_tx::hash::{hex, keccak256, unhex32, B32};
use chain_tx::schedule::{decode_schedule_file, Schedule};
use chain_tx::sig::recover_secp256k1;
use serde_json::{json, Value};

/// The list in the repository, as the tool was built with it.
pub const BUILT_IN: &str = include_str!("../used-network-ids.json");

/// The genesis files' names (CHAIN-SPEC 4.7), as chain-block's anchor
/// names them.
pub const ROSTER: &str = "roster";
pub const SCHEDULE: &str = "schedule";
pub const RESERVATIONS: &str = "reservations";

/// What a used network allows a genesis.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Genesis {
    /// Kept for one first genesis.
    Held,
    /// No genesis may use it.
    Closed,
    /// It has this genesis, whose files have this root.
    Files(B32),
}

impl Genesis {
    fn to_json(self) -> String {
        match self {
            Genesis::Held => "held".into(),
            Genesis::Closed => "closed".into(),
            Genesis::Files(root) => hex(&root),
        }
    }
}

/// One entry of the list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsedNetwork {
    pub network_id: B32,
    pub chain_id: String,
    pub genesis: Genesis,
    pub note: String,
}

/// A parsed list: its `about` lines and its networks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsedList {
    pub about: Vec<String>,
    pub networks: Vec<UsedNetwork>,
}

fn hex32_field(v: &Value, what: &str) -> Result<B32, String> {
    let s = v.as_str().ok_or_else(|| format!("{what}: not a string"))?;
    let digits = s.strip_prefix("0x").ok_or_else(|| format!("{what}: no 0x"))?;
    if digits.len() != 64 || !digits.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return Err(format!("{what}: not 0x and 64 lower-case hex digits"));
    }
    unhex32(s).ok_or_else(|| format!("{what}: not 32 bytes of hex"))
}

fn string_field(v: &Value, key: &str, n: usize) -> Result<String, String> {
    v[key].as_str().map(str::to_string).ok_or_else(|| format!("network {n}: {key} is not a string"))
}

/// Reads a list. Every field is required and no other is allowed, and a
/// NETWORK_ID appears once.
pub fn parse_used(text: &str) -> Result<UsedList, String> {
    let v: Value = serde_json::from_str(text).map_err(|e| format!("not JSON: {e}"))?;
    let top = v.as_object().ok_or("not a JSON object")?;
    if let Some(k) = top.keys().find(|k| *k != "about" && *k != "networks") {
        return Err(format!("unknown field {k}"));
    }
    let about = v["about"]
        .as_array()
        .ok_or("about: not a list")?
        .iter()
        .map(|l| l.as_str().map(str::to_string).ok_or("about: a line that is not a string"))
        .collect::<Result<Vec<_>, _>>()?;
    let mut networks: Vec<UsedNetwork> = Vec::new();
    for (n, e) in v["networks"].as_array().ok_or("networks: not a list")?.iter().enumerate() {
        let obj = e.as_object().ok_or_else(|| format!("network {n}: not an object"))?;
        if let Some(k) = obj.keys().find(|k| !["networkId", "chainId", "genesis", "note"].contains(&k.as_str())) {
            return Err(format!("network {n}: unknown field {k}"));
        }
        let network_id = hex32_field(&e["networkId"], &format!("network {n}: networkId"))?;
        let genesis = match e["genesis"].as_str() {
            Some("held") => Genesis::Held,
            Some("closed") => Genesis::Closed,
            _ => Genesis::Files(hex32_field(&e["genesis"], &format!("network {n}: genesis"))?),
        };
        let chain_id = string_field(e, "chainId", n)?;
        if chain_id.is_empty() {
            return Err(format!("network {n}: chainId is empty"));
        }
        if networks.iter().any(|u| u.network_id == network_id) {
            return Err(format!("NETWORK_ID {} is listed twice", hex(&network_id)));
        }
        networks.push(UsedNetwork { network_id, chain_id, genesis, note: string_field(e, "note", n)? });
    }
    Ok(UsedList { about, networks })
}

/// A list's text: two-space JSON, keys in a fixed order, a final newline.
/// The repository's file is in this form, so a record changes only its
/// own lines.
pub fn to_text(list: &UsedList) -> String {
    let s = |t: &str| Value::String(t.to_string()).to_string();
    let about: Vec<String> = list.about.iter().map(|l| format!("    {}", s(l))).collect();
    let nets: Vec<String> = list
        .networks
        .iter()
        .map(|u| {
            format!(
                "    {{\n      \"networkId\": {},\n      \"chainId\": {},\n      \"genesis\": {},\n      \"note\": {}\n    }}",
                s(&hex(&u.network_id)),
                s(&u.chain_id),
                s(&u.genesis.to_json()),
                s(&u.note)
            )
        })
        .collect();
    format!("{{\n  \"about\": [\n{}\n  ],\n  \"networks\": [\n{}\n  ]\n}}\n", about.join(",\n"), nets.join(",\n"))
}

/// The lists as one: a NETWORK_ID in two lists takes the stricter genesis
/// (closed over a root over held). Two different roots, or two chain IDs,
/// for one NETWORK_ID are an error.
pub fn merge(lists: &[&UsedList]) -> Result<Vec<UsedNetwork>, String> {
    let mut out: Vec<UsedNetwork> = Vec::new();
    for u in lists.iter().flat_map(|l| &l.networks) {
        let Some(have) = out.iter_mut().find(|h| h.network_id == u.network_id) else {
            out.push(u.clone());
            continue;
        };
        let id = hex(&u.network_id);
        if have.chain_id != u.chain_id {
            return Err(format!("the lists name NETWORK_ID {id} both {} and {}", have.chain_id, u.chain_id));
        }
        match (have.genesis, u.genesis) {
            (Genesis::Files(a), Genesis::Files(b)) if a != b => {
                return Err(format!(
                    "the lists give NETWORK_ID {id} two genesis files roots, {} and {}",
                    hex(&a),
                    hex(&b)
                ))
            }
            (Genesis::Closed, _) | (Genesis::Files(_), Genesis::Held) | (Genesis::Files(_), Genesis::Files(_)) => {}
            (_, Genesis::Closed) | (Genesis::Held, _) => *have = u.clone(),
        }
    }
    Ok(out)
}

/// A genesis's files, each as the release ships it.
pub struct GenesisFiles<'a> {
    pub roster: &'a [u8],
    pub schedule: &'a [u8],
    /// None for a genesis without handle reservations, as rule version 1's.
    pub reservations: Option<&'a [u8]>,
}

/// Why the files are not genesis files of `network_id`, if they are not:
/// the roster decodes as a RosterFile v1 and each account's wallet
/// signature recovers to its wallet over the authorization's digest under
/// `network_id` (CHAIN-SPEC 8.1), so a roster signed for another network
/// is refused; the schedule file holds entry 0 alone and passes the
/// schedule check; the reservations decode. The anchor's own checks (each
/// key and its possession proof) are chain-block's `anchor::build`.
///
/// From rc.18 the digest binds the network family's registry domain too.
/// A 6529-chain-k launch's roster is checked in the main family's domain
/// alone, the only one its nodes anchor under (`chain_node::genesis::chain_k`).
/// Any other network's may be in either family's, the main one or the
/// devnets' (`genesis::family_domain`): the check binds its NETWORK_ID, and
/// the anchor holds its roster to the one domain its nodes are given.
fn file_faults(network_id: &B32, files: &GenesisFiles<'_>) -> Vec<String> {
    let mut faults = Vec::new();
    match RosterFile::decode(files.roster) {
        Err(e) => faults.push(format!("the roster file is not a RosterFile v1: {e:?}")),
        Ok(roster) => {
            let main = crate::genesis::family_domain(false);
            let domains = match chain_node::genesis::chain_k(network_id) {
                Some(_) => vec![main],
                None => vec![main, crate::genesis::family_domain(true)],
            };
            for (i, a) in roster.accounts.iter().enumerate() {
                let signed = |rd: &B32| {
                    a.auth.try_digest(network_id, rd).ok().map(|d| recover_secp256k1(&d, &a.auth.wallet_signature))
                };
                if !domains.iter().any(|rd| signed(rd) == Some(Ok(a.auth.wallet))) {
                    faults.push(format!(
                        "roster account {i}: wallet {}'s signature is not over NETWORK_ID {}: the roster is for another network",
                        hex(&a.auth.wallet),
                        hex(network_id)
                    ));
                }
            }
        }
    }
    match decode_schedule_file(files.schedule) {
        Err(e) => faults.push(format!("the schedule file is not a ScheduleFile v1: {e:?}")),
        Ok(entries) if entries.len() != 1 => {
            faults.push(format!("the schedule file holds {} entries, not entry 0 alone", entries.len()))
        }
        Ok(entries) => {
            for f in Schedule::new(entries, *network_id).check() {
                faults.push(format!("the schedule file: {f}"));
            }
        }
    }
    if let Some(r) = files.reservations {
        if let Err(e) = chain_state::anchor::decode_reservations(r) {
            faults.push(format!("the reservations file does not decode: {e:?}"));
        }
    }
    faults
}

/// The names of the files there are, as the root binds them.
fn names(files: &GenesisFiles<'_>) -> Vec<&'static str> {
    let mut n = vec![ROSTER, SCHEDULE];
    if files.reservations.is_some() {
        n.push(RESERVATIONS);
    }
    n
}

/// `genesisFilesRoot` (CHAIN-SPEC 4.7) over the files there are.
pub fn files_root(files: &GenesisFiles<'_>) -> Result<B32, String> {
    let mut named = vec![(ROSTER, files.roster), (SCHEDULE, files.schedule)];
    if let Some(r) = files.reservations {
        named.push((RESERVATIONS, r));
    }
    chain_state::anchor::genesis_files_root(&named).map_err(|e| format!("genesisFilesRoot: {e:?}"))
}

/// The report on a genesis of `network_id` from `files`, against the used
/// networks (`used`, every list merged) and the list the tool was built
/// with (`built_in`). `finding` is `new` (no chain used the ID), `held`
/// (the network's first genesis), `recorded` (the network's own genesis
/// again), `taken` (another genesis has the ID) or `closed`. `ok` is false
/// when the ID is taken or closed, when the files are not genesis files of
/// the ID, and, unless `first_genesis`, when the built-in list does not
/// record this genesis: only a genesis the repository's list records
/// passes a plain check. A `--used` list can add a refusal, never a pass.
pub fn judge_genesis(
    built_in: &[UsedNetwork],
    used: &[UsedNetwork],
    network_id: &B32,
    files: &GenesisFiles<'_>,
    first_genesis: bool,
) -> Value {
    let id = hex(network_id);
    let mut refusals = file_faults(network_id, files);
    let root = match files_root(files) {
        Ok(r) => r,
        Err(e) => {
            refusals.push(e);
            return json!({ "ok": false, "networkId": id, "files": names(files), "genesisFilesRoot": null,
                "listed": null, "finding": null, "refusals": refusals });
        }
    };
    let listed = used.iter().find(|u| &u.network_id == network_id);
    let chain = listed.map_or("", |u| u.chain_id.as_str());
    let finding = match listed.map(|u| u.genesis) {
        None => "new",
        Some(Genesis::Held) => "held",
        Some(Genesis::Files(r)) if r == root => "recorded",
        Some(Genesis::Files(r)) => {
            refusals.push(format!(
                "NETWORK_ID {id} is {chain}'s, whose genesis files root is {}, not {}: a new genesis needs a new NETWORK_ID",
                hex(&r),
                hex(&root)
            ));
            "taken"
        }
        Some(Genesis::Closed) => {
            refusals.push(format!(
                "NETWORK_ID {id} was used by {chain} and is closed to any genesis: a new genesis needs a new NETWORK_ID"
            ));
            "closed"
        }
    };
    let in_built_in = built_in.iter().any(|u| &u.network_id == network_id && u.genesis == Genesis::Files(root));
    if !in_built_in && !first_genesis && matches!(finding, "new" | "held" | "recorded") {
        let why = if finding == "recorded" { "it is recorded only in a --used list" } else { finding };
        refusals.push(format!(
            "NETWORK_ID {id}'s genesis is not recorded in the list this tool was built with ({why}): record it with genesis-record, merge the list and rebuild, or check a first genesis with --first-genesis"
        ));
    }
    json!({
        "ok": refusals.is_empty(),
        "networkId": id,
        "files": names(files),
        "genesisFilesRoot": hex(&root),
        "listed": listed.map(|u| json!({ "chainId": u.chain_id, "genesis": u.genesis.to_json(), "note": u.note })),
        "finding": finding,
        "recordedInBuiltIn": in_built_in,
        "refusals": refusals,
    })
}

/// A devnet's genesis commitment, `keccak256("<chainId> no genesis")`, from
/// which its NETWORK_ID follows (the validator's devnet networks): a
/// devnet's ID is fixed by its name, so each new genesis of a devnet takes
/// a new name.
pub fn devnet_commitment(chain_id: &str) -> B32 {
    keccak256(format!("{chain_id} no genesis").as_bytes())
}

/// How strict a genesis is: held, then a root, then closed.
fn strictness(g: Genesis) -> u8 {
    match g {
        Genesis::Held => 0,
        Genesis::Files(_) => 1,
        Genesis::Closed => 2,
    }
}

/// Whether `target` holds every entry of `built_in` at least as strictly:
/// the same chain ID, and held, the same root, or closed above it. A list
/// a record or a close writes must, so it is the repository's list or one
/// ahead of it, never a scratch file or a stale copy.
pub fn covers(target: &UsedList, built_in: &UsedList) -> Result<(), String> {
    for b in &built_in.networks {
        let id = hex(&b.network_id);
        let Some(t) = target.networks.iter().find(|t| t.network_id == b.network_id) else {
            return Err(format!("it lacks NETWORK_ID {id} ({}), which the built-in list holds", b.chain_id));
        };
        let behind = strictness(t.genesis) < strictness(b.genesis)
            || matches!((t.genesis, b.genesis), (Genesis::Files(x), Genesis::Files(y)) if x != y);
        if t.chain_id != b.chain_id || behind {
            return Err(format!(
                "it gives NETWORK_ID {id} as {} {}, behind the built-in list's {} {}",
                t.chain_id,
                t.genesis.to_json(),
                b.chain_id,
                b.genesis.to_json()
            ));
        }
    }
    Ok(())
}

/// A list's hash, for the report: keccak256 of its text with line ends as
/// LF.
pub fn list_hash(text: &str) -> B32 {
    keccak256(text.replace("\r\n", "\n").as_bytes())
}

/// The chain ID and commitment of an entry `record` or `close` adds: the
/// chain ID is required, and NETWORK_ID must be
/// `network_id(chain_id, commitment)`, the commitment given or else a
/// devnet's.
fn new_entry_id(network_id: &B32, chain_id: Option<&str>, commitment: Option<&B32>) -> Result<String, String> {
    let id = hex(network_id);
    let chain_id = chain_id.filter(|c| !c.is_empty()).ok_or("a NETWORK_ID not in the list needs --chain-id")?;
    let commitment = commitment.copied().unwrap_or_else(|| devnet_commitment(chain_id));
    if chain_tx::ids::network_id(chain_id, &commitment) != *network_id {
        return Err(format!(
            "NETWORK_ID {id} is not {chain_id}'s under genesis commitment {}: give the chain's --genesis-commitment",
            hex(&commitment)
        ));
    }
    Ok(chain_id.to_string())
}

/// `list` with the genesis of `network_id` written in: a held entry takes
/// the root, keeping its chain ID and its note unless `note` is given; a
/// new NETWORK_ID is added at the end with `chain_id` and `note`, both
/// required, checked against its commitment (`new_entry_id`). Any other
/// state of the entry is an error: the caller records only after
/// `judge_genesis` finds `new` or `held`.
pub fn record(
    list: &UsedList,
    network_id: &B32,
    chain_id: Option<&str>,
    commitment: Option<&B32>,
    root: &B32,
    note: Option<&str>,
) -> Result<UsedList, String> {
    let mut out = list.clone();
    let id = hex(network_id);
    match out.networks.iter_mut().find(|u| &u.network_id == network_id) {
        Some(u) if u.genesis == Genesis::Held => {
            if let Some(c) = chain_id.filter(|c| *c != u.chain_id) {
                return Err(format!("NETWORK_ID {id} is listed as {}, not {c}", u.chain_id));
            }
            u.genesis = Genesis::Files(*root);
            if let Some(n) = note {
                u.note = n.to_string();
            }
        }
        Some(u) => return Err(format!("NETWORK_ID {id} is not held but {}", u.genesis.to_json())),
        None => {
            let note = note.filter(|n| !n.is_empty()).ok_or("a new NETWORK_ID needs --note")?;
            let chain_id = new_entry_id(network_id, chain_id, commitment)?;
            out.networks.push(UsedNetwork {
                network_id: *network_id,
                chain_id,
                genesis: Genesis::Files(*root),
                note: note.to_string(),
            });
        }
    }
    Ok(out)
}

/// `list` with `network_id` closed to any genesis, for a chain that is
/// given up or a devnet name that is spent. `chain_id` is required and
/// must be the listed entry's, so a mistyped ID closes nothing: a listed
/// entry is closed whatever it was; an unlisted one is added, checked as
/// `record` checks it. `note` replaces the entry's note, and says why.
pub fn close(
    list: &UsedList,
    network_id: &B32,
    chain_id: &str,
    commitment: Option<&B32>,
    note: &str,
) -> Result<UsedList, String> {
    if note.is_empty() {
        return Err("closing a NETWORK_ID needs --note".into());
    }
    if chain_id.is_empty() {
        return Err("closing a NETWORK_ID needs --chain-id".into());
    }
    let mut out = list.clone();
    let id = hex(network_id);
    match out.networks.iter_mut().find(|u| &u.network_id == network_id) {
        Some(u) => {
            if u.chain_id != chain_id {
                return Err(format!("NETWORK_ID {id} is listed as {}, not {chain_id}", u.chain_id));
            }
            u.genesis = Genesis::Closed;
            u.note = note.to_string();
        }
        None => {
            let chain_id = new_entry_id(network_id, Some(chain_id), commitment)?;
            out.networks.push(UsedNetwork {
                network_id: *network_id,
                chain_id,
                genesis: Genesis::Closed,
                note: note.to_string(),
            });
        }
    }
    Ok(out)
}
