//! `validator verify cert FILE` (P53 §9.4; ARCHITECTURE.md, "The CLI"):
//! a certificate checked from scratch, trusting no peer.
//!
//! The roster comes from `--roster` (else the node store) and is untrusted:
//! `protocol::certificate::verify_with_peer_roster` requires, for every key
//! whose bit is set, a grant that lists it with a verified possession proof
//! (from `--grants`, else the store's grants book), before any aggregate is
//! trusted. Each grant's wallet signature is checked here; its reference
//! block cannot be checked offline.
//!
//! `--full` compares the certificate with this node's own computation of
//! the cycle (its header and root, the weight basis and networkTDH of its
//! own weights), and rebuilds Roster_N from this node's weights, grants and
//! the votes it holds (the lease), then checks the certificate against that
//! roster with `verify_with_local_roster`, rawSignedTDH and
//! rawRegisteredTDH included.

use crate::cli::Parsed;
use crate::common::{self, percent, short_hex, thousands, Fail, Res};
use node_api::hex::h32;
use node_api::ports::{BookKind, ObjectKind, Store};
use node_api::{DataDir, NetworkParams, PortError, B32};
use protocol::ce::{Ce, Reader, TopLevel};
use protocol::certificate::{level, verify_with_local_roster, verify_with_peer_roster, Level, Verified};
use protocol::grants::{resolve_cycle_with, validate_grant, GrantBook};
use protocol::lease::LeaseBook;
use protocol::messages::{flags, Certificate, Grant, Roster, Vote};
use protocol::schema::GRANT;
use serde_json::json;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// The grants of the node store's grants book, in node-core's encoding
/// (`node::books::Grants`: a format byte, a count, then each grant's CE
/// with its length). Each is validated again as the node does when it
/// reads the book; one that no longer validates is left out.
///
/// # Errors
///
/// A malformed book.
pub fn grants_of_book(b: &[u8], registry_domain: &B32) -> Result<Vec<Grant>, String> {
    let (g, _dropped) = node::books::Grants::decode(b, registry_domain)?;
    Ok(g.held.into_values().map(|h| h.grant).collect())
}

/// Grants from bytes: one top-level `Grant` CE, several in a row, or a
/// `uint32` count, then each grant's CE.
///
/// # Errors
///
/// Bytes that are none of these.
pub fn grants_from_bytes(b: &[u8]) -> Result<Vec<Grant>, String> {
    let mut r = Reader::new(b);
    let count = if b.len() >= 2 && u16::from_be_bytes([b[0], b[1]]) == GRANT {
        None
    } else {
        Some(r.u32().map_err(|e| format!("grants: {e}"))?)
    };
    let mut out = Vec::new();
    loop {
        if count.is_some_and(|n| out.len() as u64 >= u64::from(n)) || (count.is_none() && r.remaining() == 0) {
            break;
        }
        let id = r.u16().map_err(|e| format!("grant {}: {e}", out.len()))?;
        if id != GRANT {
            return Err(format!("grant {}: schema 0x{id:04x}, not a grant", out.len()));
        }
        let v = r.u16().map_err(|e| format!("grant {}: {e}", out.len()))?;
        if v != Grant::VERSION {
            return Err(format!("grant {}: schema version {v}", out.len()));
        }
        out.push(Grant::decode_from(&mut r).map_err(|e| format!("grant {}: {e}", out.len()))?);
    }
    if r.remaining() != 0 {
        return Err(format!("{} bytes after the grants", r.remaining()));
    }
    Ok(out)
}

/// A book of the grants that validate (wallet signature and possession
/// proofs; the reference block is not checked offline), and how many did
/// not.
pub fn grant_book(grants: &[Grant], registry_domain: &B32) -> (GrantBook, Vec<String>) {
    let mut book = GrantBook::new();
    let mut bad = Vec::new();
    for g in grants {
        match validate_grant(g, registry_domain, true) {
            Ok(v) => {
                book.insert(v);
            }
            Err(e) => bad.push(format!("a grant of {} (authVersion {}): {e}", g.account, g.auth_version)),
        }
    }
    (book, bad)
}

fn level_name(l: Level) -> &'static str {
    match l {
        Level::Strong => "STRONG",
        Level::Majority => "MAJORITY",
        Level::Weak => "WEAK",
    }
}

fn flag_names(f: u8) -> Vec<&'static str> {
    let mut v = vec![];
    for (bit, name) in
        [(flags::CAP_INACTIVE, "CAP_INACTIVE"), (flags::LATE, "LATE"), (flags::FINAL, "FINAL"), (flags::SPLIT, "SPLIT")]
    {
        if f & bit != 0 {
            v.push(name);
        }
    }
    v
}

fn store_fail(e: PortError, what: &str) -> Fail {
    match e {
        PortError::NotYet(w) => Fail::not_yet(format!("the node store is not in this build yet ({w}): pass {what}")),
        other => Fail::failed(format!("the node store: {other}")),
    }
}

/// The network of `--network`, else the data directory's configuration,
/// else mainnet.
fn network_of(p: &Parsed, data: &DataDir) -> Res<NetworkParams> {
    match p.get("--network") {
        Some("mainnet") => {
            if p.get("--devnet-genesis").is_some() {
                return Err(Fail::usage("--devnet-genesis is for --network devnet"));
            }
            Ok(NetworkParams::mainnet())
        }
        Some("devnet") => {
            let g =
                p.get("--devnet-genesis").ok_or_else(|| Fail::usage("--network devnet needs --devnet-genesis FILE"))?;
            common::read_genesis(Path::new(g))?.network().map_err(Fail::usage)
        }
        Some(other) => Err(Fail::usage(format!("--network {other:?}: mainnet or devnet"))),
        None if p.get("--devnet-genesis").is_some() => Err(Fail::usage("--devnet-genesis needs --network devnet")),
        None if data.config().exists() => Ok(common::load(data, None)?.network),
        None => Ok(NetworkParams::mainnet()),
    }
}

/// What `--full` found.
#[derive(Debug, Default)]
pub struct FullCheck {
    /// (what, ok, detail).
    pub checks: Vec<(String, bool, String)>,
    /// (what, why): checks this node could not run, for want of its own
    /// computation of a day (round 6's operator: a joiner that took its
    /// history from day one's agreement said "FAIL weights" and "Result:
    /// NOT valid." of a valid certificate). Neither a pass nor a failure.
    pub unchecked: Vec<(String, String)>,
}

impl FullCheck {
    fn add(&mut self, what: &str, ok: bool, detail: String) {
        self.checks.push((what.to_string(), ok, detail));
    }

    fn skip(&mut self, what: &str, why: String) {
        self.unchecked.push((what.to_string(), why));
    }

    /// No check failed.
    pub fn ok(&self) -> bool {
        self.checks.iter().all(|c| c.1)
    }

    /// Every check ran.
    pub fn complete(&self) -> bool {
        self.unchecked.is_empty()
    }
}

/// Why `--full` cannot recompute cycle `day` here: this node holds no
/// computation of it.
fn not_computed_here(day: u32) -> String {
    format!(
        "this validator has not computed cycle {day}: it took its history from the network after that day, or \
         was not running then"
    )
}

/// The weights cycle `day` is weighed with, as the node uses them: its own
/// TDH of `day - 1`, borrowed by the genesis's test identities on a devnet
/// (`node::devnet::proxy_weights`).
fn weights_for(
    store: &dyn Store,
    day: u32,
    genesis: Option<&node_api::DevnetGenesis>,
    what: &str,
) -> Res<Option<node_api::types::IdentityWeights>> {
    let Some(w) = store.weights(day.saturating_sub(1)).map_err(|e| store_fail(e, what))? else { return Ok(None) };
    match genesis {
        Some(g) => node::devnet::proxy_weights(&w, g).map(Some).map_err(Fail::failed),
        None => Ok(Some(w)),
    }
}

/// The lease of cycle `n` from the votes this node holds for `n - 7 ..= n`:
/// each vote's key resolved to its account under that cycle's grants, a key
/// barred since an exclusion (VA8) to none.
fn lease_from_votes(
    store: &dyn Store,
    book: &GrantBook,
    exclusions: &protocol::exclusion::ExclusionBook,
    n: u32,
    genesis: Option<&node_api::DevnetGenesis>,
) -> Res<LeaseBook> {
    let mut lease = LeaseBook::new();
    for d in n.saturating_sub(keys::provisional::LEASE_CYCLES)..=n {
        let Some(weights) = weights_for(store, d, genesis, "--roster")? else {
            continue;
        };
        let Some(record) = store.cycle(d).map_err(|e| store_fail(e, "--roster"))? else { continue };
        let Some(header) = record.header else { continue };
        let resolved = resolve_cycle_with(book, d, &weights.identity_wallets, header.cutoff_number, exclusions);
        for ce in store.objects(d, ObjectKind::Vote).map_err(|e| store_fail(e, "--roster"))? {
            let Ok(v) = Vote::decode(&ce) else { continue };
            if let Some(cid) = resolved.by_key.get(&v.key_id) {
                lease.record(*cid, d);
            }
        }
    }
    Ok(lease)
}

/// The node's own lease book: what its stored votes alone do not show, the
/// signers of FINAL certificates and a joiner's rebuilt lease (conformance
/// I13, C9.9). Empty when the store has none.
///
/// # Errors
///
/// The store cannot be read.
pub fn lease_book(store: &dyn Store) -> Res<protocol::lease::LeaseBook> {
    match store.book(BookKind::Lease).map_err(|e| store_fail(e, "no --full"))? {
        Some(b) => node::books::decode_lease(&b).map_err(|e| Fail::failed(format!("the node's lease book: {e}"))),
        None => Ok(protocol::lease::LeaseBook::new()),
    }
}

/// The node's exclusion book (conformance C9.9: a certificate that lists
/// excluded accounts is rebuilt against them, not against none). Empty
/// when the store has none.
///
/// # Errors
///
/// The store cannot be read, or the book does not decode.
pub fn exclusion_book(store: &dyn Store) -> Res<protocol::exclusion::ExclusionBook> {
    match store.book(BookKind::Exclusions).map_err(|e| store_fail(e, "no --full"))? {
        Some(b) => Ok((*node::books::Exclusions::decode(&b)
            .map_err(|e| Fail::failed(format!("the node's exclusion book: {e}")))?
            .book)
            .clone()),
        None => Ok(protocol::exclusion::ExclusionBook::new()),
    }
}

/// `--full`: the certificate against this node's own computation.
pub fn full_check(
    store: &dyn Store,
    cert: &Certificate,
    net: &NetworkParams,
    groups: &protocol::cap::GroupSet,
    genesis: Option<&node_api::DevnetGenesis>,
) -> Res<FullCheck> {
    let n = cert.cycle_day;
    let mut f = FullCheck::default();
    let record = store.cycle(n).map_err(|e| store_fail(e, "no --full"))?;
    let own_header =
        record.as_ref().and_then(|r| r.header.as_ref()).map(|h| h.header()).transpose().map_err(Fail::failed)?;
    match &own_header {
        None => f.skip("root", not_computed_here(n)),
        Some(h) => {
            let own_root = h.root(&net.network_id);
            let same = *h == cert.header;
            let detail = if same {
                format!("this node computed the same header, root {}", h32(&own_root))
            } else {
                format!(
                    "this node's root of cycle {n} is {}, the certificate's {}",
                    h32(&own_root),
                    h32(&cert.root(&net.network_id))
                )
            };
            f.add("root", same, detail);
        }
    }
    let weights = weights_for(store, n, genesis, "no --full")?;
    let Some(weights) = weights else {
        f.skip("weights and roster", not_computed_here(n.saturating_sub(1)));
        return Ok(f);
    };
    f.add(
        "weight basis",
        weights.weight_basis == cert.weight_basis,
        format!(
            "this node's root of cycle {} is {}, the certificate's weightBasis {}",
            weights.cycle_day,
            h32(&weights.weight_basis),
            h32(&cert.weight_basis)
        ),
    );
    f.add(
        "networkTDH",
        weights.network_tdh == cert.network_tdh,
        format!("this node's {}, the certificate's {}", thousands(weights.network_tdh), thousands(cert.network_tdh)),
    );
    let Some(h) = own_header else {
        f.skip("roster", not_computed_here(n));
        return Ok(f);
    };
    let grants = match store.book(BookKind::Grants).map_err(|e| store_fail(e, "no --full"))? {
        Some(b) => grants_of_book(&b, &net.registry_domain)
            .map_err(|e| Fail::failed(format!("the node's grants book: {e}")))?,
        None => vec![],
    };
    let (book, _) = grant_book(&grants, &net.registry_domain);
    // The node's bars (VA8) apply to the resolution as the node applied them.
    let exclusions = exclusion_book(store)?;
    let resolved = resolve_cycle_with(&book, n, &weights.identity_wallets, h.cutoff_number, &exclusions);
    let mut lease = lease_from_votes(store, &book, &exclusions, n, genesis)?;
    lease.merge(&lease_book(store)?);
    let inputs = protocol::roster::RosterInputs {
        cycle_day: n,
        weight_basis: weights.weight_basis,
        identity_tdh: &weights.identity_tdh,
        identity_wallets: &weights.identity_wallets,
        resolved: &resolved,
        lease: &lease,
        exclusions: &exclusions,
        groups,
    };
    let build = match protocol::roster::build_roster(&inputs) {
        Ok(b) => b,
        Err(e) => {
            f.add("roster", false, format!("this node could not build Roster_{n}: {e}"));
            return Ok(f);
        }
    };
    let excluded_note = if cert.excluded_accounts.is_empty() {
        String::new()
    } else {
        format!(
            " (the certificate excludes {} accounts; rebuilt with this node's exclusion book)",
            cert.excluded_accounts.len()
        )
    };
    f.add(
        "roster",
        build.root == cert.roster_root,
        format!(
            "this node's Roster_{n} has root {} and W {}; the certificate's {} and {}{excluded_note}",
            h32(&build.root),
            thousands(build.w),
            h32(&cert.roster_root),
            thousands(cert.w)
        ),
    );
    if build.root == cert.roster_root {
        match verify_with_local_roster(cert, &build, &net.network_id) {
            Ok(v) => {
                let raw: u64 = v.signers.iter().map(|k| build.raw_slices.get(k).copied().unwrap_or(0)).sum();
                f.add(
                    "rawSignedTDH",
                    raw == cert.raw_signed_tdh,
                    format!("recomputed {}, stated {}", thousands(raw), thousands(cert.raw_signed_tdh)),
                );
                f.add(
                    "rawRegisteredTDH",
                    build.raw_registered_tdh == cert.raw_registered_tdh,
                    format!(
                        "recomputed {}, stated {}",
                        thousands(build.raw_registered_tdh),
                        thousands(cert.raw_registered_tdh)
                    ),
                );
                f.add(
                    "CAP_INACTIVE",
                    build.cap_inactive == cert.has(flags::CAP_INACTIVE),
                    format!("{} parties", build.parties),
                );
            }
            Err(e) => f.add("against this node's roster", false, e.to_string()),
        }
    }
    Ok(f)
}

/// The outcome of a check.
#[derive(Debug)]
pub struct Outcome {
    /// The certificate.
    pub cert: Certificate,
    /// The verification, or why it failed.
    pub verified: Result<Verified, String>,
    /// Grants that did not validate.
    pub bad_grants: Vec<String>,
    /// `--full`'s checks.
    pub full: Option<FullCheck>,
}

impl Outcome {
    /// Valid: verified, and no `--full` check failed.
    pub fn valid(&self) -> bool {
        self.verified.is_ok() && self.full.as_ref().is_none_or(FullCheck::ok)
    }

    /// Valid, but `--full` could not run every check here (exit 6).
    pub fn incomplete(&self) -> bool {
        self.valid() && self.full.as_ref().is_some_and(|f| !f.complete())
    }
}

/// Checks `cert_bytes` against a roster and grants.
pub fn check(cert: Certificate, roster: &Roster, grants: &[Grant], net: &NetworkParams) -> Outcome {
    let (book, bad_grants) = grant_book(grants, &net.registry_domain);
    let verified = verify_with_peer_roster(&cert, roster, &book, &net.network_id).map_err(|e| e.to_string());
    Outcome { cert, verified, bad_grants, full: None }
}

fn open_store(data: &DataDir) -> Res<node::FileStore> {
    // Never create a store just to look in it.
    if !data.store().is_dir() {
        return Err(Fail::usage(format!(
            "no node store at {}: pass --roster FILE and --grants FILE, or --data-dir of a validator",
            data.store().display()
        )));
    }
    // Read beside a running node: no temporary file of its is removed.
    node::FileStore::open_existing(&data.store()).map_err(|e| store_fail(e, "--roster and --grants"))
}

/// The bytes of a protocol object as a file holds them: raw CE or hex, as
/// `validator cert export`, the API (`?format=ce`) and peers give them, or
/// as the node's store keeps them, sealed with a SHA-256 checksum
/// (`node/rosters/*.ce`, `node/objects/<day>/certificates/*.ce`; round 2:
/// a stored roster was refused with "trailing bytes").
pub fn object_bytes(raw: Vec<u8>, decodes: impl Fn(&[u8]) -> bool) -> Vec<u8> {
    if decodes(&raw) {
        return raw;
    }
    match node::store::unseal(&raw) {
        Some(inner) if decodes(inner) => inner.to_vec(),
        _ => raw,
    }
}

/// The files `validator cert export` wrote.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Exported {
    /// `certificate-DAY.ce`.
    pub certificate: PathBuf,
    /// `roster-DAY.ce`, when the store holds the roster it names.
    pub roster: Option<PathBuf>,
    /// `grants-DAY.ce`: the node's grants book.
    pub grants: Option<PathBuf>,
    /// The command that checks them, anywhere.
    pub command: String,
}

/// Writes cycle `day`'s certificate as this validator holds it, the
/// roster it names and the node's grants into `out`, and the command that
/// checks them (round 2: no command gave a holder the certificate file,
/// which lives at `node/objects/<day>/certificates/<seq>-<hash>.ce`,
/// sealed). Of the certificates held for the day, a FINAL one whose roster
/// is held, else the last kept. Reads the store beside a running node.
///
/// # Errors
///
/// No store, no certificate of `day`, or a file that could not be written.
pub fn export(data: &DataDir, day: u32, out: &Path) -> Res<Exported> {
    let files = export_files(data, day)?;
    let write = |name: &str, b: &[u8]| -> Res<PathBuf> {
        let p = out.join(name);
        common::write_file(&p, b, false).map_err(|e| {
            let hint = if e.kind() == std::io::ErrorKind::PermissionDenied {
                " (this account may not write there: --out - | tar -xf - unpacks them through your shell)"
            } else {
                ""
            };
            Fail::failed(format!("{}: {e}{hint}", p.display()))
        })?;
        Ok(p)
    };
    let certificate = write(&files.certificate.0, &files.certificate.1)?;
    let roster = files.roster.as_ref().map(|(n, b)| write(n, b)).transpose()?;
    let grants = files.grants.as_ref().map(|(n, b)| write(n, b)).transpose()?;
    let command = files.command(out);
    Ok(Exported { certificate, roster, grants, command })
}

/// What `validator cert export` writes: (file name, bytes) of the
/// certificate, the roster it names and the grants book, and the network
/// flags its check needs.
#[derive(Clone, Debug)]
pub struct ExportFiles {
    /// `certificate-DAY.ce`.
    pub certificate: (String, Vec<u8>),
    /// `roster-DAY.ce`, when the store holds the roster.
    pub roster: Option<(String, Vec<u8>)>,
    /// `grants-DAY.ce`, when the store holds a grants book.
    pub grants: Option<(String, Vec<u8>)>,
    /// ` --network devnet --devnet-genesis FILE` on a devnet, else empty.
    pub network: String,
}

impl ExportFiles {
    /// Every file, in the order written.
    pub fn all(&self) -> Vec<&(String, Vec<u8>)> {
        std::iter::once(&self.certificate).chain(self.roster.as_ref()).chain(self.grants.as_ref()).collect()
    }

    /// The `validator verify cert` command that checks the files in `out`,
    /// each named as the folder was given (round 5: `--out-dir cli/export`
    /// echoed as `cli\export\...`).
    pub fn command(&self, out: &Path) -> String {
        let word = |name: &str| common::shell_word(&common::shown_in(out, name));
        let mut command = format!("validator verify cert {}", word(&self.certificate.0));
        if let Some((n, _)) = &self.roster {
            command.push_str(&format!(" --roster {}", word(n)));
        }
        if let Some((n, _)) = &self.grants {
            command.push_str(&format!(" --grants {}", word(n)));
        }
        command.push_str(&self.network);
        command
    }
}

/// `files` as a POSIX tar archive (ustar): mode 0644, no owner, dated
/// `mtime`, two zero blocks at the end. What `cert export --out -` writes,
/// so that the holder's own shell unpacks the files (`| tar -xf -`) where
/// the validator's account may not write (B57).
pub fn tar_of(files: &[&(String, Vec<u8>)], mtime: u64) -> Vec<u8> {
    fn octal(field: &mut [u8], v: u64) {
        let s = format!("{v:0w$o}", w = field.len() - 1);
        field[..s.len()].copy_from_slice(s.as_bytes());
        field[s.len()] = 0;
    }
    let mut out = Vec::new();
    for (name, data) in files {
        let mut h = [0u8; 512];
        let n = name.as_bytes();
        h[..n.len().min(100)].copy_from_slice(&n[..n.len().min(100)]);
        octal(&mut h[100..108], 0o644);
        octal(&mut h[108..116], 0);
        octal(&mut h[116..124], 0);
        octal(&mut h[124..136], data.len() as u64);
        octal(&mut h[136..148], mtime);
        h[148..156].copy_from_slice(b"        ");
        h[156] = b'0';
        h[257..263].copy_from_slice(b"ustar\0");
        h[263..265].copy_from_slice(b"00");
        let sum: u64 = h.iter().map(|&b| u64::from(b)).sum();
        let s = format!("{sum:06o}");
        h[148..154].copy_from_slice(s.as_bytes());
        h[154] = 0;
        h[155] = b' ';
        out.extend_from_slice(&h);
        out.extend_from_slice(data);
        out.resize(out.len().div_ceil(512) * 512, 0);
    }
    out.resize(out.len() + 1024, 0);
    out
}

/// The files of cycle `day` that [`export`] writes (see there).
///
/// # Errors
///
/// No store, or no certificate of `day`.
pub fn export_files(data: &DataDir, day: u32) -> Res<ExportFiles> {
    if !data.store().is_dir() {
        return Err(Fail::failed(format!("no node store at {}", data.store().display())));
    }
    let store = node::FileStore::open_existing(&data.store()).map_err(|e| store_fail(e, "--data-dir"))?;
    // Its own; on a day it missed, the one peers served (kept apart in
    // the store).
    let mut held = store.objects(day, ObjectKind::Certificate).map_err(|e| store_fail(e, "--data-dir"))?;
    if held.is_empty() {
        held = store.objects(day, ObjectKind::ReceivedCertificate).map_err(|e| store_fail(e, "--data-dir"))?;
    }
    let certs: Vec<(Vec<u8>, Certificate)> =
        held.into_iter().filter_map(|b| Certificate::decode(&b).ok().map(|c| (b, c))).collect();
    let has_roster = |c: &Certificate| store.roster(&c.roster_root).ok().flatten().is_some();
    let chosen = certs
        .iter()
        .rev()
        .find(|(_, c)| c.flags & flags::FINAL != 0 && has_roster(c))
        .or_else(|| certs.iter().rev().find(|(_, c)| has_roster(c)))
        .or_else(|| certs.last())
        .ok_or_else(|| {
            Fail::failed(format!(
                "this validator holds no certificate of {} ({})",
                common::weekday_date_of(u64::from(day)),
                common::date_of(u64::from(day))
            ))
        })?;
    let (bytes, cert) = chosen;
    // Named by the date (language round 5: "certificate-20771.ce" on day
    // 14); `verify cert` takes any name.
    let date = common::date_of(u64::from(day));
    let certificate = (format!("certificate-{date}.ce"), bytes.clone());
    let roster = store
        .roster(&cert.roster_root)
        .map_err(|e| store_fail(e, "--data-dir"))?
        .map(|r| (format!("roster-{date}.ce"), r));
    let grants = store
        .book(BookKind::Grants)
        .map_err(|e| store_fail(e, "--data-dir"))?
        .map(|g| (format!("grants-{date}.ce"), g));
    let mut network = String::new();
    if data.config().exists() {
        if let Ok(l) = common::load(data, None) {
            if let Some(d) = &l.config.config.devnet {
                let base = l.config_path.parent().map(Path::to_path_buf).unwrap_or_default();
                let g = if d.genesis.is_absolute() { d.genesis.clone() } else { base.join(&d.genesis) };
                // Without a `..` (round 3: `node-4\..\devnet.toml`), and by
                // its own full path: export writes no devnet.toml (round 6:
                // `word` put the genesis's file name in the out folder, and
                // the printed command failed with exit 2).
                let g = canonical(g);
                let g = common::shell_word(&g.display().to_string());
                network = format!(" --network devnet --devnet-genesis {g}");
            }
        }
    }
    Ok(ExportFiles { certificate, roster, grants, network })
}

/// `p` without `.` or `..`, as the OS resolves it, and without Windows'
/// verbatim prefix; `p` itself when it cannot be resolved.
fn canonical(p: PathBuf) -> PathBuf {
    match std::fs::canonicalize(&p) {
        Ok(c) => {
            let text = c.display().to_string();
            match text.strip_prefix(r"\\?\") {
                Some(rest) if !rest.starts_with("UNC") => PathBuf::from(rest),
                _ => c,
            }
        }
        Err(_) => p,
    }
}

/// `validator cert export`.
pub fn run_export(p: &Parsed) -> Res<()> {
    let data = common::found_data_dir(p);
    let day = common::parse_day(&p.positional[0]).map_err(|e| Fail::usage(format!("{:?}: {e}", p.positional[0])))?;
    // `--out` as in `grant draft` (round 3: exit 2 on `--out`).
    let given = p.get("--out-dir").or_else(|| p.get("--out"));
    if given == Some("-") {
        // The files as a tar archive on standard output, for the holder's
        // shell to unpack where the validator's account may not write (B57:
        // `sudo -u validator6529 validator cert export DAY ... --out - |
        // tar -xf -`); the words on standard error.
        if p.has("--json") {
            return Err(Fail::usage("--out - writes the files as a tar archive: leave out --json, or name a folder"));
        }
        let files = export_files(&data, day)?;
        use std::io::Write;
        let tar = tar_of(&files.all(), u64::from(day) * 86_400);
        let mut o = std::io::stdout().lock();
        o.write_all(&tar).and_then(|()| o.flush()).map_err(|e| Fail::failed(format!("standard output: {e}")))?;
        eprintln!(
            "Wrote the certificate of {} ({}) as a tar archive:",
            common::weekday_date_of(u64::from(day)),
            common::date_of(u64::from(day))
        );
        for (name, _) in files.all() {
            eprintln!("  {name}");
        }
        eprintln!(
            "\nOnce unpacked, check it, here or on any machine with the validator program:\n  {}",
            files.command(Path::new("."))
        );
        return Ok(());
    }
    let out = given.map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
    let e = export(&data, day, &out)?;
    if p.has("--json") {
        common::print_json(&json!({
            "certificate": e.certificate,
            "roster": e.roster,
            "grants": e.grants,
            "command": e.command,
        }));
        return Ok(());
    }
    println!(
        "Wrote the certificate of {} ({}):",
        common::weekday_date_of(u64::from(day)),
        common::date_of(u64::from(day))
    );
    for f in [Some(&e.certificate), e.roster.as_ref(), e.grants.as_ref()].into_iter().flatten() {
        let name = f.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        println!("  {}", common::shown_in(&out, &name));
    }
    println!("\nCheck it, here or on any machine with the validator program:\n  {}", e.command);
    Ok(())
}

/// Text of an outcome.
pub fn render(o: &Outcome, net: &NetworkParams) -> String {
    let c = &o.cert;
    let mut s = String::new();
    let root = h32(&c.root(&net.network_id));
    // One date style with `validator status` (round 3: "(2026-11-01)" here,
    // "Sun 1 Nov" there).
    s.push_str(&format!(
        "Certificate of {} ({}) on {}\n",
        common::weekday_date_of(u64::from(c.cycle_day)),
        common::date_of(u64::from(c.cycle_day)),
        net.chain_id
    ));
    s.push_str(&format!(
        "  root        {root}\n  roster      {} ({} keys)\n",
        h32(&c.roster_root),
        thousands(u64::from(c.roster_count))
    ));
    match &o.verified {
        Ok(v) => {
            // The verdict is said once, last ("Result: valid."); this line
            // says what was checked (round 3: "VALID:" and "Result: valid."
            // both, and an orphan "Verified: 103,975").
            let accounts = match v.signing_accounts {
                1 => "1 account".to_string(),
                n => format!("{n} accounts"),
            };
            s.push_str(&format!(
                "  signatures  every aggregate verifies against keys proven by grants: {} signed {} of W {} ({}), {accounts}\n",
                level_name(v.level),
                thousands(v.signed_weight),
                thousands(c.w),
                percent(v.signed_weight, c.w),
            ));
            let classes: Vec<String> = v
                .class_weights
                .iter()
                .map(|(class, w)| {
                    let how = match format!("{class:?}").as_str() {
                        "OwnNode" => "read with the signers' own Ethereum nodes",
                        _ => "read through light clients",
                    };
                    format!("{} {how}", thousands(*w))
                })
                .collect();
            if !classes.is_empty() {
                s.push_str(&format!("  its weight  {}\n", classes.join("; ")));
            }
            let stated = level(c.signed_weight, c.w);
            if stated != v.level {
                s.push_str(&format!(
                    "  note: the stated weights give {}, the recomputed {}\n",
                    level_name(stated),
                    level_name(v.level)
                ));
            }
        }
        Err(e) => s.push_str(&format!("  signatures  do not verify: {e}\n")),
    }
    let fl = flag_names(c.flags);
    s.push_str(&format!(
        "  flags as stated (not signed, each node recomputes them): {}\n",
        if fl.is_empty() { "none".to_string() } else { fl.join(" ") }
    ));
    if !c.excluded_accounts.is_empty() {
        s.push_str(&format!("  excluded accounts listed: {}\n", c.excluded_accounts.len()));
    }
    s.push_str(&format!(
        "  networkTDH {}, rawSignedTDH {}, rawRegisteredTDH {} (stated; --full recomputes the raw ones)\n",
        thousands(c.network_tdh),
        thousands(c.raw_signed_tdh),
        thousands(c.raw_registered_tdh)
    ));
    for b in &o.bad_grants {
        s.push_str(&format!("  grant left out: {b}\n"));
    }
    if let Some(f) = &o.full {
        s.push_str("  against this node's own data:\n");
        for (what, ok, detail) in &f.checks {
            s.push_str(&format!("    {} {what}: {detail}\n", if *ok { "ok  " } else { "FAIL" }));
        }
        for (what, why) in &f.unchecked {
            s.push_str(&format!("    --   {what}: not checked here: {why}\n"));
        }
    }
    let result = if o.incomplete() {
        "Result: valid, as far as this validator can check. The signatures verify; --full could not recompute \
         everything here (above). Run it on a validator that computed the day."
    } else if o.valid() {
        "Result: valid."
    } else {
        "Result: NOT valid."
    };
    s.push_str(&format!("  {result}\n"));
    s
}

/// A certificate file's bytes (raw or hex), or with `-` those of
/// `stdin`, which the holder's shell opens (B57: `sudo -u validator6529
/// validator verify cert - --full ... < certificate-DAY.ce`, a file in the
/// holder's folder that account may not read).
///
/// # Errors
///
/// The file or standard input could not be read.
pub fn file_or_stdin(file: &str, stdin: &mut dyn std::io::Read) -> Res<Vec<u8>> {
    if file != "-" {
        return common::read_bytes_or_hex(Path::new(file));
    }
    let mut b = Vec::new();
    stdin.read_to_end(&mut b).map_err(|e| Fail::failed(format!("standard input: {e}")))?;
    Ok(common::bytes_or_hex(b))
}

/// `validator verify cert`.
pub fn run(p: &Parsed) -> Res<()> {
    let data = common::found_data_dir(p);
    let net = network_of(p, &data)?;
    let file = &p.positional[0];
    let raw = file_or_stdin(file, &mut std::io::stdin())?;
    let bytes = object_bytes(raw, |b| Certificate::decode(b).is_ok());
    let shown = if file == "-" { "standard input" } else { file.as_str() };
    let cert = Certificate::decode(&bytes).map_err(|e| Fail::failed(format!("{shown} is not a certificate: {e}")))?;
    let roster = match p.get("--roster") {
        Some(r) => {
            let b = object_bytes(common::read_bytes_or_hex(Path::new(r))?, |b| Roster::decode(b).is_ok());
            Roster::decode(&b).map_err(|e| Fail::failed(format!("{r} is not a Roster object: {e}")))?
        }
        None => {
            let store = open_store(&data)?;
            let b = store.roster(&cert.roster_root).map_err(|e| store_fail(e, "--roster FILE"))?.ok_or_else(|| {
                Fail::usage(format!(
                    "no roster {} in {}: pass --roster FILE (from the certificate's sender, or a peer)",
                    short_hex(&h32(&cert.roster_root)),
                    data.store().display()
                ))
            })?;
            Roster::decode(&b).map_err(|e| Fail::failed(format!("the stored roster: {e}")))?
        }
    };
    let mut grants = Vec::new();
    if p.all("--grants").is_empty() {
        let store = open_store(&data)?;
        if let Some(b) = store.book(BookKind::Grants).map_err(|e| store_fail(e, "--grants FILE"))? {
            grants = grants_of_book(&b, &net.registry_domain)
                .map_err(|e| Fail::failed(format!("the node's grants book: {e}")))?;
        }
    }
    for g in p.all("--grants") {
        let raw = common::read_bytes_or_hex(Path::new(g))?;
        let b = object_bytes(raw, |b| grants_from_bytes(b).is_ok() || grants_of_book(b, &net.registry_domain).is_ok());
        let found = grants_from_bytes(&b).or_else(|e| grants_of_book(&b, &net.registry_domain).map_err(|_| e));
        grants.extend(found.map_err(|e| Fail::failed(format!("{g}: {e}")))?);
    }
    let mut o = check(cert, &roster, &grants, &net);
    if p.has("--full") {
        let store = open_store(&data)?;
        let (groups, genesis) = match net.kind {
            node_api::NetworkKind::Mainnet => (protocol::cap::GroupSet::d115(), None),
            node_api::NetworkKind::Devnet => {
                let l = common::load(&data, None)?;
                let g = l
                    .genesis
                    .ok_or_else(|| Fail::usage("--full on a devnet needs the devnet node's data directory"))?;
                (node::devnet::groups(&g).map_err(Fail::failed)?, Some(g))
            }
        };
        o.full = Some(full_check(&store, &o.cert, &net, &groups, genesis.as_ref())?);
    }
    if p.has("--json") {
        let v = o.verified.as_ref().ok();
        common::print_json(&json!({
            "valid": o.valid(),
            "cycle_day": o.cert.cycle_day,
            "cycle_root": h32(&o.cert.root(&net.network_id)),
            "roster_root": h32(&o.cert.roster_root),
            "error": o.verified.as_ref().err(),
            "level": v.map(|v| level_name(v.level)),
            "signed_weight": v.map(|v| v.signed_weight),
            "w": o.cert.w,
            "signing_accounts": v.map(|v| v.signing_accounts),
            "class_weights": v.map(|v| v.class_weights.iter().map(|(c, w)| (format!("{c:?}"), *w)).collect::<BTreeMap<_, _>>()),
            "flags": flag_names(o.cert.flags),
            "excluded_accounts": o.cert.excluded_accounts.len(),
            "grants_left_out": o.bad_grants,
            "full": o.full.as_ref().map(|f| f.checks.iter().map(|(w, ok, d)| json!({"check": w, "ok": ok, "detail": d})).collect::<Vec<_>>()),
            "complete": o.full.as_ref().is_none_or(FullCheck::complete),
            "unchecked": o.full.as_ref().map(|f| f.unchecked.iter().map(|(w, why)| json!({"check": w, "why": why})).collect::<Vec<_>>()),
        }));
    } else {
        print!("{}", render(&o, &net));
    }
    exit_of(&o)
}

/// The exit of a check: 0 valid, 6 valid as far as this node can check
/// (`--full` could not run everything here), 1 invalid.
pub fn exit_of(o: &Outcome) -> Res<()> {
    if o.incomplete() {
        Err(Fail { code: crate::cli::exit::INCOMPLETE, msg: String::new() })
    } else if o.valid() {
        Ok(())
    } else {
        Err(Fail::failed(""))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use keys::bls::SecretKey;
    use keys::digests::SourceClass;
    use protocol::grants::resolve_cycle;
    use protocol::messages::GrantKey;
    use protocol::roster::{build_roster, RosterInputs};
    use protocol::votes::VoteSet;
    use protocol::window::Window;

    struct World {
        net: NetworkParams,
        grants: Vec<Grant>,
        sks: Vec<SecretKey>,
        build: protocol::roster::RosterBuild,
        header: commit::tdh::CycleHeader,
    }

    fn header(day: u32) -> commit::tdh::CycleHeader {
        commit::tdh::CycleHeader {
            cycle_day: day,
            boundary: u64::from(day) * 86_400,
            tdh_rule_id: [1; 32],
            cutoff_number: 1_000,
            cutoff_hash: [2; 32],
            cutoff_timestamp: u64::from(day) * 86_400 - 5,
            wallet_root: [3; 32],
            wallet_count: 3,
            identity_count: 3,
            total_tdh: 600,
            token_root: [4; 32],
            token_count: 3,
        }
    }

    /// Three accounts, one key each, all granted and live.
    fn world() -> World {
        let net = NetworkParams::devnet("verify").unwrap();
        let day = 20_757u32;
        let mut grants = vec![];
        let mut sks = vec![];
        let mut tdh = BTreeMap::new();
        let mut wallets = BTreeMap::new();
        let mut lease = LeaseBook::new();
        for i in 0..3u8 {
            let wallet_secret = [0x50 + i; 32];
            let account = keys::eip712::address_of_secret(&wallet_secret).unwrap();
            let sk = SecretKey::from_ikm(&[0x10 + i; 32]).unwrap();
            let pk = sk.public_key();
            let pop = sk.sign_pop(&net.registry_domain, &account);
            let mut g = Grant {
                account,
                auth_version: 1,
                ref_block_number: 900,
                ref_block_hash: [9; 32],
                keys: vec![GrantKey { pubkey: pk, share: 1, pop }],
                wallet_signature: [0; 65],
            };
            let digest = g.grant_hash(&net.registry_domain);
            g.wallet_signature = keys::eip712::sign(&wallet_secret, &digest).unwrap();
            let cid = [i + 1; 32];
            tdh.insert(cid, 100 * (u64::from(i) + 1));
            wallets.insert(cid, vec![account]);
            lease.record(cid, day);
            grants.push(g);
            sks.push(sk);
        }
        let (book, bad) = grant_book(&grants, &net.registry_domain);
        assert!(bad.is_empty(), "{bad:?}");
        let resolved = resolve_cycle(&book, day, &wallets, 1_000);
        let exclusions = protocol::exclusion::ExclusionBook::new();
        let groups = protocol::cap::GroupSet::none();
        let build = build_roster(&RosterInputs {
            cycle_day: day,
            weight_basis: [7; 32],
            identity_tdh: &tdh,
            identity_wallets: &wallets,
            resolved: &resolved,
            lease: &lease,
            exclusions: &exclusions,
            groups: &groups,
        })
        .unwrap();
        World { net, grants, sks, build, header: header(day) }
    }

    fn certificate(w: &World, signers: &[usize]) -> Certificate {
        let day = w.header.cycle_day;
        let root = w.header.root(&w.net.network_id);
        let book = grant_book(&w.grants, &w.net.registry_domain).0;
        let wallets: BTreeMap<B32, Vec<keys::Address>> =
            w.grants.iter().enumerate().map(|(i, g)| ([i as u8 + 1; 32], vec![g.account])).collect();
        let resolved = resolve_cycle(&book, day, &wallets, 1_000);
        let exclusions = protocol::exclusion::ExclusionBook::new();
        let window = Window::normal(day);
        // Votes signed the only way the keys crate allows: through a signer
        // state, which records each before it signs.
        static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("validator-verify-signer-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let state = keys::signer::SignerState::open(&dir, w.net.network_id).unwrap();
        let mut votes = VoteSet::new(day);
        for &i in signers {
            let sk = &w.sks[i];
            let key_id = sk.public_key().key_id();
            let _ = state.create_empty(&key_id, day - 1);
            let signature = state.sign_vote(sk, day, &root, SourceClass::Verified).unwrap();
            let grant_hash = book.grants_listing(&key_id).next().unwrap().grant_hash();
            let v = Vote {
                cycle_day: day,
                cycle_root: root,
                source_class: SourceClass::Verified,
                key_id,
                grant_hash,
                signature,
            };
            let accepted = protocol::votes::validate_vote(
                &v,
                &w.net.network_id,
                &window,
                &resolved,
                &exclusions,
                u64::from(day) * 86_400 + 60,
            )
            .unwrap();
            votes.insert(accepted).unwrap();
        }
        let _ = std::fs::remove_dir_all(&dir);
        let held = std::collections::BTreeSet::new();
        let ctx = protocol::certificate::CertContext {
            network_id: w.net.network_id,
            build: &w.build,
            network_tdh: 600,
            window: Window::normal(day),
            now: u64::from(day) * 86_400 + 3_600,
            exclusions: &exclusions,
            held_roots: &held,
        };
        protocol::certificate::assemble(&ctx, &w.header, &votes).unwrap().unwrap()
    }

    #[test]
    fn a_certificate_verifies_against_a_roster_and_grants() {
        let w = world();
        let c = certificate(&w, &[1, 2]);
        let o = check(c.clone(), &w.build.roster, &w.grants, &w.net);
        assert!(o.valid(), "{:?}", o.verified);
        let v = o.verified.as_ref().unwrap();
        assert_eq!(v.signing_accounts, 2);
        let text = render(&o, &w.net);
        // One verdict, last, and one date style (round 3).
        assert!(text.trim_end().ends_with("Result: valid."), "{text}");
        assert_eq!(text.matches("Result:").count(), 1, "{text}");
        assert!(!text.contains("VALID"), "{text}");
        assert!(text.contains("signatures  every aggregate verifies"), "{text}");
        assert!(text.starts_with("Certificate of Sat 31 Oct (2026-10-31)"), "{text}");
        assert!(!text.contains("Verified:"), "{text}");
        // Without the grant of a signer, the key is unproven: invalid.
        let o = check(c.clone(), &w.build.roster, &w.grants[..1], &w.net);
        assert!(!o.valid());
        assert!(o.verified.unwrap_err().contains("no held grant proves possession"));
        // On another network the root and the aggregate do not match.
        let o = check(c, &w.build.roster, &w.grants, &NetworkParams::devnet("other").unwrap());
        assert!(!o.valid());
    }

    /// Conformance C9.9: `--full` rebuilds the roster with the node's own
    /// exclusion book and lease book, not with empty ones.
    #[test]
    fn the_full_check_reads_the_nodes_exclusion_and_lease_books() {
        let dir = std::env::temp_dir().join(format!("validator-verify-books-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = node::FileStore::open(&dir).unwrap();
        // No books yet: empty ones.
        assert!(!exclusion_book(&store).unwrap().is_excluded(&[7; 32], 20_745));
        assert_eq!(lease_book(&store).unwrap().last_vote(&[7; 32], 20_745), None);
        // An account excluded from a fault in cycle 20,741 (arriving then).
        let mut ex = node::books::Exclusions::new(0);
        assert!(ex.record([7; 32], [8; 32], 20_741, 20_741).belongs());
        store.put_book(BookKind::Exclusions, &ex.encode()).unwrap();
        let mut lease = protocol::lease::LeaseBook::new();
        lease.record([9; 32], 20_744);
        store.put_book(BookKind::Lease, &node::books::encode_lease(&lease)).unwrap();
        let book = exclusion_book(&store).unwrap();
        assert!(book.is_excluded(&[7; 32], 20_745), "the node's exclusion is in the rebuilt roster's book");
        assert!(!book.is_excluded(&[9; 32], 20_745));
        assert_eq!(lease_book(&store).unwrap().last_vote(&[9; 32], 20_745), Some(20_744));
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_tampered_certificate_is_invalid() {
        let w = world();
        let mut c = certificate(&w, &[0, 1, 2]);
        c.signed_weight += 1;
        assert!(!check(c, &w.build.roster, &w.grants, &w.net).valid());
        let mut c = certificate(&w, &[0, 1]);
        c.groups[0].aggregate = certificate(&w, &[2]).groups[0].aggregate;
        assert!(!check(c, &w.build.roster, &w.grants, &w.net).valid());
    }

    /// The command end to end: files in, exit status out.
    #[test]
    fn the_command_reads_files_and_exits_by_validity() {
        let w = world();
        let dir = std::env::temp_dir().join(format!("validator-verify-files-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let genesis = dir.join("devnet.toml");
        std::fs::write(
            &genesis,
            "format = 1\nname = \"verify\"\nepoch_real_unix_ms = 0\nfirst_day = 20750\nlast_day = 20760\n\
             cycle_seconds = 720\n[bundles]\nkind = \"synthetic\"\nseed = 1\n[[identities]]\n\
             wallets = [\"0x1111111111111111111111111111111111111111\"]\nrank = 1\n[[nodes]]\nname = \"node-0\"\n\
             listen = \"/ip4/127.0.0.1/tcp/47000\"\npeer_id = \"x\"\nui_bind = \"127.0.0.1:46000\"\nbootstrap = true\n",
        )
        .unwrap();
        let cert = certificate(&w, &[0, 1, 2]);
        std::fs::write(dir.join("c.hex"), keys::hex::encode0x(&cert.encode().unwrap())).unwrap();
        std::fs::write(dir.join("r.ce"), w.build.roster.encode().unwrap()).unwrap();
        let grants: Vec<u8> = w.grants.iter().flat_map(|g| g.encode().unwrap()).collect();
        std::fs::write(dir.join("g.ce"), grants).unwrap();
        let args = |extra: &str| {
            let s = format!(
                "{} --roster {} --grants {} --network devnet --devnet-genesis {} --data-dir {}{extra}",
                dir.join("c.hex").display(),
                dir.join("r.ce").display(),
                dir.join("g.ce").display(),
                genesis.display(),
                dir.join("nodata").display()
            );
            crate::cli::parse(&crate::cli::VERIFY_CERT, &s.split_whitespace().map(str::to_string).collect::<Vec<_>>())
                .unwrap()
        };
        assert_eq!(run(&args(" --json")), Ok(()));
        // Mainnet's NETWORK_ID: the root and every aggregate differ.
        let mut p = args("");
        p.values.retain(|(k, _)| k != "--network" && k != "--devnet-genesis");
        assert_eq!(run(&p).unwrap_err().code, crate::cli::exit::FAILED);
        // --full needs a node store, and never creates one.
        assert_eq!(run(&args(" --full")).unwrap_err().code, crate::cli::exit::USAGE);
        assert!(!dir.join("nodata").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// B57: on a .deb the export runs as validator6529, which may not write
    /// the holder's folder, so `--out -` writes the files as a tar archive
    /// that the holder's shell unpacks (`| tar -xf -`). The archive is
    /// plain ustar, the same bytes for the same files, and tar unpacks it
    /// into the files themselves.
    #[test]
    fn cert_export_to_standard_output_is_a_tar_archive_that_tar_unpacks() {
        let files = [
            ("certificate-20758.ce".to_string(), (0..=255u8).cycle().take(700).collect::<Vec<u8>>()),
            ("roster-20758.ce".to_string(), b"roster bytes".to_vec()),
            ("grants-20758.ce".to_string(), Vec::new()),
        ];
        let refs: Vec<&(String, Vec<u8>)> = files.iter().collect();
        let t = tar_of(&refs, 20758 * 86_400);
        assert_eq!(t, tar_of(&refs, 20758 * 86_400), "the same bytes every time");
        assert_eq!(t.len(), 512 + 1024 + 512 + 512 + 512 + 1024, "headers, data padded to blocks, two zero blocks");
        assert_eq!(&t[..20], b"certificate-20758.ce");
        assert_eq!(&t[257..265], b"ustar\x0000");
        let sum: u64 =
            t[..512].iter().enumerate().map(|(i, &b)| if (148..156).contains(&i) { 32 } else { u64::from(b) }).sum();
        assert_eq!(&t[148..156], format!("{sum:06o}\0 ").as_bytes(), "the header checksum");
        assert!(t[t.len() - 1024..].iter().all(|&b| b == 0));
        // `verify cert -` reads the certificate the holder's shell hands
        // over on standard input, raw or as hex, as it reads a file.
        let w = world();
        let ce = certificate(&w, &[0, 1, 2]).encode().unwrap();
        let mut raw = std::io::Cursor::new(ce.clone());
        assert_eq!(file_or_stdin("-", &mut raw).unwrap(), ce);
        let mut hex = std::io::Cursor::new(format!("0x{}\n", keys::hex::encode(&ce)).into_bytes());
        assert_eq!(file_or_stdin("-", &mut hex).unwrap(), ce);
        assert!(Certificate::decode(&file_or_stdin("-", &mut std::io::Cursor::new(ce.clone())).unwrap()).is_ok());
        // Unpacked by the system's tar, where there is one (Linux, macOS,
        // Windows 10 and later).
        let dir = std::env::temp_dir().join(format!("validator-cert-tar-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let child = std::process::Command::new("tar")
            .args(["-xf", "-"])
            .current_dir(&dir)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn();
        if let Ok(mut child) = child {
            use std::io::Write;
            child.stdin.take().unwrap().write_all(&t).unwrap();
            let out = child.wait_with_output().unwrap();
            assert!(out.status.success(), "tar: {}", String::from_utf8_lossy(&out.stderr));
            for (name, data) in &files {
                assert_eq!(&std::fs::read(dir.join(name)).unwrap(), data, "{name}");
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Round 2: no command gave a holder the certificate file, and the
    /// node store's own roster file was refused ("not a Roster object:
    /// trailing bytes", it is sealed with a checksum). `cert export` writes
    /// the files and the command, and `verify cert` reads the store's files
    /// as they are.
    #[test]
    fn cert_export_writes_files_that_verify_and_store_files_read_as_they_are() {
        let w = world();
        let dir = std::env::temp_dir().join(format!("validator-verify-export-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let data = DataDir::new(dir.join("data"));
        let day = w.header.cycle_day;
        assert_eq!(export(&data, day, &dir).unwrap_err().code, crate::cli::exit::FAILED, "no store");
        let store = node::FileStore::open(&data.store()).unwrap();
        let cert = certificate(&w, &[0, 1, 2]);
        store.put_object(day, ObjectKind::Certificate, &cert.encode().unwrap()).unwrap();
        store.put_roster(&w.build.root, &w.build.roster.encode().unwrap()).unwrap();
        let mut held = node::books::Grants::default();
        for g in &w.grants {
            held.insert(validate_grant(g, &w.net.registry_domain, true).unwrap());
        }
        store.put_book(BookKind::Grants, &held.encode()).unwrap();
        drop(store);
        assert_eq!(export(&data, day + 1, &dir).unwrap_err().code, crate::cli::exit::FAILED, "no such cycle");
        let out = dir.join("out");
        std::fs::create_dir_all(&out).unwrap();
        let e = export(&data, day, &out).unwrap();
        assert_eq!(e.certificate, out.join(format!("certificate-{}.ce", common::date_of(u64::from(day)))));
        assert!(e.roster.is_some() && e.grants.is_some(), "{e:?}");
        assert!(e.command.starts_with("validator verify cert "), "{}", e.command);
        let genesis = dir.join("devnet.toml");
        std::fs::write(
            &genesis,
            "format = 1\nname = \"verify\"\nepoch_real_unix_ms = 0\nfirst_day = 20750\nlast_day = 20760\n\
             cycle_seconds = 720\n[bundles]\nkind = \"synthetic\"\nseed = 1\n[[identities]]\n\
             wallets = [\"0x1111111111111111111111111111111111111111\"]\nrank = 1\n[[nodes]]\nname = \"node-0\"\n\
             listen = \"/ip4/127.0.0.1/tcp/47000\"\npeer_id = \"x\"\nui_bind = \"127.0.0.1:46000\"\nbootstrap = true\n",
        )
        .unwrap();
        let verify_with = |c: &Path, r: &Path, g: &Path| {
            let s = format!(
                "{} --roster {} --grants {} --network devnet --devnet-genesis {} --data-dir {}",
                c.display(),
                r.display(),
                g.display(),
                genesis.display(),
                dir.join("nodata").display()
            );
            run(&crate::cli::parse(
                &crate::cli::VERIFY_CERT,
                &s.split_whitespace().map(str::to_string).collect::<Vec<_>>(),
            )
            .unwrap())
        };
        assert_eq!(verify_with(&e.certificate, e.roster.as_ref().unwrap(), e.grants.as_ref().unwrap()), Ok(()));
        // The store's own files, sealed, read as they are.
        let cert_dir = data.store().join("objects").join(day.to_string()).join("certificates");
        let stored_cert = std::fs::read_dir(&cert_dir).unwrap().flatten().next().unwrap().path();
        let stored_roster = std::fs::read_dir(data.store().join("rosters")).unwrap().flatten().next().unwrap().path();
        let stored_grants = data.store().join("books").join(node::store::book_file(BookKind::Grants));
        assert_eq!(verify_with(&stored_cert, &stored_roster, &stored_grants), Ok(()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Round 6, every judge and three subjects: on a test network `cert
    /// export` printed `--devnet-genesis <out-dir>/devnet.toml`, a file it
    /// never writes, so the command as printed failed (exit 2, with the
    /// usage). It names the genesis by its own full path, the command runs
    /// as printed from anywhere, and a missing genesis is one line, exit 1.
    #[test]
    fn the_exported_command_runs_as_printed() {
        let w = world();
        let dir = std::env::temp_dir().join(format!("validator-verify-printed-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let net_dir = dir.join("devnet");
        std::fs::create_dir_all(&net_dir).unwrap();
        let genesis = net_dir.join("devnet.toml");
        std::fs::write(
            &genesis,
            "format = 1\nname = \"verify\"\nepoch_real_unix_ms = 0\nfirst_day = 20750\nlast_day = 20760\n\
             cycle_seconds = 720\n[bundles]\nkind = \"synthetic\"\nseed = 1\n[[identities]]\n\
             wallets = [\"0x1111111111111111111111111111111111111111\"]\nrank = 1\n[[nodes]]\nname = \"node-0\"\n\
             listen = \"/ip4/127.0.0.1/tcp/47000\"\npeer_id = \"x\"\nui_bind = \"127.0.0.1:46000\"\nbootstrap = true\n",
        )
        .unwrap();
        // A devnet node's data directory, its genesis named relatively, as
        // `devnet init` writes it.
        let data = DataDir::new(net_dir.join("node-0"));
        let mut c = node_api::Config::defaults(node_api::Mode::Rack);
        c.format = node_api::config::CONFIG_FORMAT;
        c.network = node_api::config::NetworkChoice::Devnet;
        c.compare.enabled = false;
        c.devnet = Some(node_api::config::DevnetSection {
            genesis: PathBuf::from("../devnet.toml"),
            node_index: 0,
            faults: Default::default(),
            history_from_network: false,
            switch_day: None,
            eth_horizon_ms: None,
            ethereum: None,
        });
        std::fs::create_dir_all(data.root()).unwrap();
        std::fs::write(data.config(), c.to_toml()).unwrap();
        let day = w.header.cycle_day;
        let store = node::FileStore::open(&data.store()).unwrap();
        store.put_object(day, ObjectKind::Certificate, &certificate(&w, &[0, 1, 2]).encode().unwrap()).unwrap();
        store.put_roster(&w.build.root, &w.build.roster.encode().unwrap()).unwrap();
        let mut held = node::books::Grants::default();
        for g in &w.grants {
            held.insert(validate_grant(g, &w.net.registry_domain, true).unwrap());
        }
        store.put_book(BookKind::Grants, &held.encode()).unwrap();
        drop(store);
        let out = dir.join("export");
        std::fs::create_dir_all(&out).unwrap();
        let e = export(&data, day, &out).unwrap();
        let shown = canonical(genesis.clone()).display().to_string();
        assert!(
            e.command.ends_with(&format!(" --network devnet --devnet-genesis {}", common::shell_word(&shown))),
            "{}",
            e.command
        );
        assert!(!e.command.contains(&out.join("devnet.toml").display().to_string()), "{}", e.command);
        assert!(!out.join("devnet.toml").exists());
        // The printed command, word for word as a shell reads it (the
        // temporary folder has no spaces), checks the files.
        let words: Vec<String> =
            e.command.split_whitespace().skip(3).map(|w| w.trim_matches('"').to_string()).collect();
        let p = crate::cli::parse(&crate::cli::VERIFY_CERT, &words).unwrap();
        assert_eq!(run(&p), Ok(()), "{}", e.command);
        // A genesis that is not there: one line, exit 1, no usage.
        let mut missing = words.clone();
        let last = missing.len() - 1;
        missing[last] = net_dir.join("gone.toml").display().to_string();
        let f = run(&crate::cli::parse(&crate::cli::VERIFY_CERT, &missing).unwrap()).unwrap_err();
        assert_eq!(f.code, crate::cli::exit::FAILED, "{f:?}");
        assert!(f.msg.contains("gone.toml") && !f.msg.contains('\n'), "{f:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Round 6's operator and Pi subject: `verify cert --full` on a
    /// validator that took its history from the network after day one said
    /// "FAIL weights: this node has no weights of cycle 20757" and "Result:
    /// NOT valid." (exit 1) of a valid certificate. What it cannot check is
    /// said as not checked here, the result is valid as far as it can tell,
    /// and the exit is its own (6), not a failure.
    #[test]
    fn a_full_check_without_the_days_computation_is_incomplete_not_invalid() {
        let w = world();
        let cert = certificate(&w, &[0, 1, 2]);
        let dir = std::env::temp_dir().join(format!("validator-verify-joiner-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = node::FileStore::open(&dir).unwrap();
        let groups = protocol::cap::GroupSet::none();
        let full = full_check(&store, &cert, &w.net, &groups, None).unwrap();
        assert!(full.ok(), "nothing failed: {full:?}");
        assert!(!full.complete());
        assert!(full.checks.is_empty(), "{full:?}");
        let mut o = check(cert, &w.build.roster, &w.grants, &w.net);
        o.full = Some(full);
        assert!(o.valid() && o.incomplete());
        let text = render(&o, &w.net);
        assert!(!text.contains("FAIL"), "{text}");
        assert!(!text.contains("NOT valid"), "{text}");
        assert!(
            text.contains("    --   root: not checked here: this validator has not computed cycle 20757"),
            "{text}"
        );
        assert!(text.contains("    --   weights and roster: not checked here"), "{text}");
        assert!(text.trim_end().ends_with("Run it on a validator that computed the day."), "{text}");
        assert_eq!(exit_of(&o).unwrap_err().code, crate::cli::exit::INCOMPLETE);
        // A check that ran and failed still fails.
        o.full.as_mut().unwrap().add("root", false, "differs".into());
        assert!(!o.valid() && !o.incomplete());
        assert_eq!(exit_of(&o).unwrap_err().code, crate::cli::exit::FAILED);
        assert!(render(&o, &w.net).trim_end().ends_with("Result: NOT valid."));
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn grants_read_from_every_form() {
        let w = world();
        let ce: Vec<Vec<u8>> = w.grants.iter().map(|g| g.encode().unwrap()).collect();
        assert_eq!(grants_from_bytes(&ce[0]).unwrap().len(), 1);
        let row: Vec<u8> = ce.concat();
        assert_eq!(grants_from_bytes(&row).unwrap(), w.grants);
        let mut book = (ce.len() as u32).to_be_bytes().to_vec();
        book.extend_from_slice(&row);
        assert_eq!(grants_from_bytes(&book).unwrap(), w.grants);
        // The node store's grants book, as node-core writes it.
        let mut held = node::books::Grants::default();
        for g in &w.grants {
            held.insert(validate_grant(g, &w.net.registry_domain, true).unwrap());
        }
        let mut from_book = grants_of_book(&held.encode(), &w.net.registry_domain).unwrap();
        from_book.sort_by_key(|g| g.account);
        let mut want = w.grants.clone();
        want.sort_by_key(|g| g.account);
        assert_eq!(from_book, want);
        let mut trailing = row.clone();
        trailing.push(0);
        assert!(grants_from_bytes(&trailing).is_err());
        assert!(grants_from_bytes(&[0x53, 0x01, 0, 1]).is_err());
        // Hex text reads as the bytes.
        assert_eq!(common::bytes_or_hex(keys::hex::encode0x(&row).into_bytes()), row);
    }
}
