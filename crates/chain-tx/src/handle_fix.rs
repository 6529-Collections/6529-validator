//! The handle corrections (P61 "Handle corrections: rule version 13", 3.2
//! and 4.7,): the import's third kind, which gives an
//! identity back a handle the identity move left it without, from a Handle
//! fixes v1 file a release carries, named by its keccak256 in
//! handleFixFileHash (0x0695). What the row puts in a rule version's
//! definition and registry (`open`, `KEYS`), 3.2's rule for the key
//! (`key_faults`, `new_hash_kept_version`), and the file's bytes
//! (`encode`, `decode`, `check_rules`). chain-exec's import kind 3
//! (`import::handle_fix`) runs the file.
//!
//! - **Gate**: the key. A rule set that does not register handleFixFileHash
//!   has no handle corrections: no entry can set it, so no run starts, and
//!   chain-exec's kind 3 runs off the key's value alone. The definition's
//!   flag (`Definition::handle_fixes`) names the row's feature in its
//!   digest. No row before `RULE_VERSION` sets either; the row that opens
//!   them calls `open` from its `define` and lists `KEYS` as its
//!   `keys_added`, and the tests hold the table to both.

use crate::hash::{keccak256, B32, ZERO32};
use crate::params::HANDLE_FIX_FILE_HASH;
use crate::rules::Rules;
use crate::versions::Definition;

/// The rule version whose row opens them: a guard the tests hold the table
/// to, not a rule; no rule reads it.
pub const RULE_VERSION: u32 = 13;

/// The keys the row that opens them registers: handleFixFileHash.
pub const KEYS: [u16; 1] = [HANDLE_FIX_FILE_HASH];

/// Handle fixes v1's schema tag (4.7): schemaId 0x411E HandleFix, which
/// row 15's pin assigned and scripts/check_registry.py
/// holds to it.
pub const HANDLE_FIX_SCHEMA: u16 = 0x411E;
/// Its version.
pub const VERSION: u16 = 1;
/// The most entries a file holds (4.7).
pub const MAX_FIXES: usize = 65_536;
/// The longest a file can be and still decode: its 4-byte header, the
/// list's 4-byte count and `MAX_FIXES` entries of a principal, a 4-byte
/// length and a handle of `text::HANDLE_MAX` bytes, 3,342,344. A devnet
/// node reads a file to one byte past it: a longer one then hashes to
/// another hash than its name's, 0x2C27 field 8, and one read whole with
/// the needed hash does not decode, field 9. The release tooling refuses a
/// longer file.
pub const MAX_FILE_BYTES: u64 = 8 + MAX_FIXES as u64 * (32 + 4 + crate::text::HANDLE_MAX as u64);
/// The name a release carries a file under: this prefix and the file's
/// keccak256 in 64 lowercase hex digits (4.7).
pub const FILE_PREFIX: &str = "handleFixes-";

/// Puts the handle corrections into `d`. Opening them twice changes
/// nothing. The row that calls it also lists `KEYS` as its `keys_added`.
pub fn open(d: &mut Definition) {
    d.handle_fixes = true;
}

/// One entry of a file: a principal and the handle the unit writes back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandleFix {
    pub principal: B32,
    pub handle: String,
}

/// Why a file breaks Handle fixes v1 (4.7): 0x2C27 GENESIS_FILES, field 9,
/// whichever it is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Broken {
    /// Not Handle fixes v1's tag and version.
    NotHandleFixesV1,
    /// Not exact CE: short, a count over `MAX_FIXES`, a handle over 15
    /// bytes or not UTF-8, or bytes after the list.
    NotExact(&'static str),
    /// Rule 1: no entry.
    NoEntry,
    /// Rule 2: entry `.0`'s principal is not above the one before it.
    NotAscending(usize),
    /// Rule 3: entry `.0`'s handle is not a valid handle (P40 §5.3).
    NotAHandle(usize),
    /// Rule 4: entry `.0`'s handle is an earlier entry's.
    HandleTwice(usize),
}

impl core::fmt::Display for Broken {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Broken::NotHandleFixesV1 => write!(f, "not Handle fixes v1"),
            Broken::NotExact(why) => write!(f, "not exact CE: {why}"),
            Broken::NoEntry => write!(f, "rule 1: no entry"),
            Broken::NotAscending(i) => write!(f, "rule 2: entry {i}: principals not strictly ascending"),
            Broken::NotAHandle(i) => write!(f, "rule 3: entry {i}: not a valid handle"),
            Broken::HandleTwice(i) => write!(f, "rule 4: entry {i}: a handle twice"),
        }
    }
}

/// A file's bytes: uint16 0x411E || uint16 1 || CE(list<HandleFix>), the
/// list a uint32 count and each entry its principal, its handle's uint32
/// length and the handle. For tests and tools; a node only decodes.
pub fn encode(fixes: &[HandleFix]) -> Vec<u8> {
    let mut b = Vec::with_capacity(8 + fixes.len() * 51);
    b.extend_from_slice(&HANDLE_FIX_SCHEMA.to_be_bytes());
    b.extend_from_slice(&VERSION.to_be_bytes());
    b.extend_from_slice(&(fixes.len() as u32).to_be_bytes());
    for x in fixes {
        b.extend_from_slice(&x.principal);
        b.extend_from_slice(&(x.handle.len() as u32).to_be_bytes());
        b.extend_from_slice(x.handle.as_bytes());
    }
    b
}

/// handleFixFileHash of a file: the keccak256 of its whole bytes.
pub fn file_hash(bytes: &[u8]) -> B32 {
    keccak256(bytes)
}

/// The name a release carries the file of `hash` under (4.7):
/// `handleFixes-` and 64 lowercase hex digits.
pub fn file_name(hash: &B32) -> String {
    let hex: String = hash.iter().map(|b| format!("{b:02x}")).collect();
    format!("{FILE_PREFIX}{hex}")
}

/// The hash a file name names, when it is `handleFixes-` and exactly 64
/// lowercase hex digits; `None` for any other name.
pub fn hash_of_name(name: &str) -> Option<B32> {
    let hex = name.strip_prefix(FILE_PREFIX)?;
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        let pair = hex.get(2 * i..2 * i + 2)?;
        *o = u8::from_str_radix(pair, 16).ok()?;
    }
    Some(out)
}

/// A file's entries, when it is exact CE of Handle fixes v1; else why not.
/// It reads no rule of the list's: `check_rules` does.
pub fn decode(bytes: &[u8]) -> Result<Vec<HandleFix>, Broken> {
    let mut r = Reader { b: bytes, at: 0 };
    let tag = r.u16().ok_or(Broken::NotHandleFixesV1)?;
    let version = r.u16().ok_or(Broken::NotHandleFixesV1)?;
    if (tag, version) != (HANDLE_FIX_SCHEMA, VERSION) {
        return Err(Broken::NotHandleFixesV1);
    }
    let n = r.u32().ok_or(Broken::NotExact("no list count"))?;
    let n = usize::try_from(n).map_err(|_| Broken::NotExact("a count past the list's bound"))?;
    if n > MAX_FIXES {
        return Err(Broken::NotExact("a count past the list's bound"));
    }
    let mut out = Vec::with_capacity(n.min(bytes.len() / 36 + 1));
    for _ in 0..n {
        let principal: B32 = r.take(32).and_then(|s| s.try_into().ok()).ok_or(Broken::NotExact("short"))?;
        let len = r.u32().ok_or(Broken::NotExact("short"))?;
        let len = usize::try_from(len).map_err(|_| Broken::NotExact("a handle over 15 bytes"))?;
        if len > crate::text::HANDLE_MAX {
            return Err(Broken::NotExact("a handle over 15 bytes"));
        }
        let raw = r.take(len).ok_or(Broken::NotExact("short"))?;
        let handle = core::str::from_utf8(raw).map_err(|_| Broken::NotExact("a handle that is not UTF-8"))?;
        out.push(HandleFix { principal, handle: handle.to_string() });
    }
    if r.at != bytes.len() {
        return Err(Broken::NotExact("bytes after the list"));
    }
    Ok(out)
}

/// The file's rules (4.7), the first broken one: at least one entry;
/// entries strictly ascending by principal, so no principal twice; each
/// handle a valid handle (P40 §5.3); no handle twice.
pub fn check_rules(fixes: &[HandleFix]) -> Result<(), Broken> {
    if fixes.is_empty() {
        return Err(Broken::NoEntry);
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut prev: Option<&B32> = None;
    for (i, x) in fixes.iter().enumerate() {
        if prev.is_some_and(|p| x.principal <= *p) {
            return Err(Broken::NotAscending(i));
        }
        prev = Some(&x.principal);
        if !crate::text::is_handle(&x.handle) {
            return Err(Broken::NotAHandle(i));
        }
        if !seen.insert(x.handle.as_str()) {
            return Err(Broken::HandleTwice(i));
        }
    }
    Ok(())
}

/// `decode` and then `check_rules`: the file's entries, or why it breaks
/// Handle fixes v1 (0x2C27, field 9).
pub fn read(bytes: &[u8]) -> Result<Vec<HandleFix>, Broken> {
    let fixes = decode(bytes)?;
    check_rules(&fixes)?;
    Ok(fixes)
}

struct Reader<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.at.checked_add(n)?;
        let s = self.b.get(self.at..end)?;
        self.at = end;
        Some(s)
    }
    fn u16(&mut self) -> Option<u16> {
        self.take(2).and_then(|s| s.try_into().ok()).map(u16::from_be_bytes)
    }
    fn u32(&mut self) -> Option<u32> {
        self.take(4).and_then(|s| s.try_into().ok()).map(u32::from_be_bytes)
    }
}

/// 3.2's [13] rule within a rule set, where it registers handleFixFileHash
/// (`has`): a non-zero value only beside a non-zero importFileHash, since
/// the units read the identities that import wrote. The rule between
/// entries is `new_hash_kept_version`.
pub fn key_faults(r: &Rules, has: &dyn Fn(u16) -> bool) -> Vec<&'static str> {
    let mut bad = Vec::new();
    if has(HANDLE_FIX_FILE_HASH) && hash_without_identities(&r.handle_fix_file_hash, &r.import_file_hash) {
        bad.push("handleFixFileHash non-zero only beside a non-zero importFileHash, whose identities its units read (handle corrections)");
    }
    bad
}

/// 3.2's [13] rule within a rule set, its predicate: a non-zero
/// handleFixFileHash beside a zero importFileHash breaks it. `key_faults`
/// and `first_broken` both read it.
pub fn hash_without_identities(handle_fix_file_hash: &B32, import_file_hash: &B32) -> bool {
    *handle_fix_file_hash != ZERO32 && *import_file_hash == ZERO32
}

/// 3.2's [13] rule between entries: whether an entry of rule version
/// `rule_version` with handleFixFileHash `hash` breaks it after an entry of
/// `prev_version` with `prev_hash` in force. A non-zero value other than
/// the entry's before it only at an entry that raises the rule version, so
/// each run starts when a rule version activates. A zero may follow any
/// entry, and a hash named again after 0 is a new value. Entry 0 has no
/// entry before it and counts as raising the rule version, so it never
/// breaks it.
pub fn new_hash_kept_version(prev_version: u32, prev_hash: &B32, rule_version: u32, hash: &B32) -> bool {
    *hash != ZERO32 && hash != prev_hash && rule_version <= prev_version
}

/// One schedule entry as 3.2's [13] rule reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EntryHashes {
    pub rule_version: u32,
    pub import_file_hash: B32,
    pub handle_fix_file_hash: B32,
}

/// 3.2's [13] rule over a schedule's entries in order, as the reference's
/// `handle_fix.schedule_check`: the index of the first entry that breaks
/// it, either part, or `None`. Each entry is checked as a rule set that
/// registers the key, its values the ones in force.
pub fn first_broken(entries: &[EntryHashes]) -> Option<usize> {
    let mut prev: Option<&EntryHashes> = None;
    for (i, e) in entries.iter().enumerate() {
        if hash_without_identities(&e.handle_fix_file_hash, &e.import_file_hash) {
            return Some(i);
        }
        if let Some(p) = prev {
            if new_hash_kept_version(p.rule_version, &p.handle_fix_file_hash, e.rule_version, &e.handle_fix_file_hash) {
                return Some(i);
            }
        }
        prev = Some(e);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;

    /// The table's rule sets, each with the rows and entries before it, as a
    /// chain runs them; the switch included.
    fn table() -> Vec<(u32, Rules)> {
        let mut r = Rules::v1([1; 32]);
        let mut out = Vec::new();
        for v in 1..=FIRST_CHAIN_SWITCH_RULE_VERSION {
            r.version = v;
            r.define(crate::versions::definition(v).unwrap());
            if let Some(p) = crate::versions::entry_params(v) {
                r.apply_params(&p).unwrap_or_else(|e| panic!("rule version {v}'s entry: {e:?}"));
            }
            out.push((v, r.clone()));
        }
        out
    }

    #[test]
    fn they_open_at_their_rule_version() {
        // A deliberate second copy: P61 "Handle corrections: rule version
        // 13" puts them at rule version 13. Change it
        // only with the spec, never to move the guard past a row composed
        // without them.
        assert_eq!(RULE_VERSION, 13);
        assert_eq!(KEYS, [0x0695]);
        assert_eq!(
            crate::params::key_name_type(0x0695),
            Some(("handleFixFileHash".into(), crate::params::Ce::Bytes32))
        );
        assert!((0..=u16::MAX).filter(|k| crate::params::is_handle_fix_key(*k)).eq(KEYS));
    }

    #[test]
    fn open_sets_the_flag_and_nothing_else() {
        let b = crate::versions::definition(7).expect("rule version 7's row").clone();
        assert!(!b.handle_fixes, "rule version 7 never sets it");
        let mut d = b.clone();
        open(&mut d);
        assert!(d.handle_fixes);
        assert_eq!(Definition { handle_fixes: false, ..d.clone() }, b, "operations, fields and prices stay");
        let mut again = d.clone();
        open(&mut again);
        assert_eq!(again, d, "a second open changes nothing");
        assert_ne!(d.digest(), b.digest(), "the flag moves the digest");
        assert!(!Definition::later().handle_fixes, "rule set L");
        assert!(!Rules::v1([1; 32]).handle_fixes, "rule version 1");
        assert!(!Rules::with_later_ops([1; 32]).holds_key(HANDLE_FIX_FILE_HASH), "rule set L");
        let mut r = Rules::v1([1; 32]);
        r.define(&d);
        assert!(r.handle_fixes, "a rule set takes the flag with its definition");
        assert!(!r.holds_key(HANDLE_FIX_FILE_HASH), "the key comes with the row's keys_added, not the flag");
    }

    /// Every row of the table has the flag and the key exactly from
    /// `RULE_VERSION` on, in its definition, its registry and the rule set
    /// a chain composes from the rows: a row 13 composed without `open` or
    /// without `KEYS`, an earlier row with either, and a later row that
    /// drops them each fail here. Rule set L never has them. The switch,
    /// the version after the last row, is no row and keeps the last row's.
    #[test]
    fn the_table_runs_them_from_their_rule_version() {
        let rows = crate::versions::FIRST_CHAIN.len() as u32;
        let last = crate::versions::definition(rows).unwrap().handle_fixes;
        for (v, r) in table() {
            let d = crate::versions::definition(v).unwrap().handle_fixes;
            let registered = crate::params::is_registered(v, HANDLE_FIX_FILE_HASH);
            if v > rows {
                let held = r.holds_key(HANDLE_FIX_FILE_HASH);
                assert_eq!((d, registered, held), (last, last, last), "the switch, rule version {v}");
                continue;
            }
            let on = v >= RULE_VERSION;
            assert_eq!(d, on, "rule version {v}'s definition");
            assert_eq!(registered, on, "rule version {v}'s registry");
            assert_eq!((r.handle_fixes, r.holds_key(HANDLE_FIX_FILE_HASH)), (on, on), "rule version {v}'s rule set");
        }
        for v in 1..=3 {
            assert!(!crate::params::registered_keys_l(v).contains(&HANDLE_FIX_FILE_HASH), "rule set L, {v}");
        }
    }

    fn fix(p: u8, h: &str) -> HandleFix {
        HandleFix { principal: [p; 32], handle: h.into() }
    }

    #[test]
    fn a_file_reads_back_and_each_rule_refuses() {
        let good = vec![fix(1, "fix_one"), fix(2, "fix_two")];
        let raw = encode(&good);
        assert_eq!(&raw[..8], &[0x41, 0x1E, 0, 1, 0, 0, 0, 2]);
        assert_eq!(read(&raw), Ok(good.clone()));
        assert_eq!(read(&encode(&[])), Err(Broken::NoEntry));
        assert_eq!(read(&encode(&[fix(2, "fix_one"), fix(1, "fix_two")])), Err(Broken::NotAscending(1)));
        assert_eq!(read(&encode(&[fix(1, "fix_one"), fix(1, "fix_two")])), Err(Broken::NotAscending(1)));
        assert_eq!(read(&encode(&[fix(1, "fix_one"), fix(2, "fix_one")])), Err(Broken::HandleTwice(1)));
        assert_eq!(read(&encode(&[fix(1, "Fix_one")])), Err(Broken::NotAHandle(0)));
        assert_eq!(read(&encode(&[fix(1, "fx")])), Err(Broken::NotAHandle(0)));
        assert!(matches!(read(&encode(&[fix(1, "fix_one_far_long")])), Err(Broken::NotExact(_))));
        let mut tail = raw.clone();
        tail.push(0);
        assert_eq!(read(&tail), Err(Broken::NotExact("bytes after the list")));
        assert!(matches!(read(&raw[..raw.len() - 1]), Err(Broken::NotExact(_))));
        let mut tag = raw.clone();
        tag[1] = 0x1D;
        assert_eq!(read(&tag), Err(Broken::NotHandleFixesV1));
        assert_eq!(read(&[0x41]), Err(Broken::NotHandleFixesV1));
        let mut over = raw[..4].to_vec();
        over.extend_from_slice(&(MAX_FIXES as u32 + 1).to_be_bytes());
        assert!(matches!(read(&over), Err(Broken::NotExact(_))));
        let mut bad_utf8 = encode(&[fix(1, "fix")]);
        let n = bad_utf8.len();
        bad_utf8[n - 1] = 0xFF;
        assert!(matches!(read(&bad_utf8), Err(Broken::NotExact(_))));
    }

    #[test]
    fn a_file_name_is_its_hash_in_lowercase_hex() {
        let h = [0xAB; 32];
        let name = file_name(&h);
        assert_eq!(name, format!("handleFixes-{}", "ab".repeat(32)));
        assert_eq!(hash_of_name(&name), Some(h));
        assert_eq!(hash_of_name(&format!("handleFixes-{}", "AB".repeat(32))), None, "uppercase");
        assert_eq!(hash_of_name(&format!("handleFixes-{}", "ab".repeat(31))), None, "short");
        assert_eq!(hash_of_name(&format!("handleFixes-{}0", "ab".repeat(32))), None, "long");
        assert_eq!(hash_of_name("identities"), None);
    }

    /// 3.2's [13] rule: within a rule set, a non-zero hash needs a non-zero
    /// importFileHash; a rule set that does not register the key meets no
    /// such fault.
    #[test]
    fn a_hash_without_an_identities_file_is_refused() {
        let mut r = Rules::v1([1; 32]);
        r.handle_fix_file_hash = [7; 32];
        assert_eq!(key_faults(&r, &|k| k == HANDLE_FIX_FILE_HASH).len(), 1);
        assert!(key_faults(&r, &|_| false).is_empty(), "not registered");
        r.import_file_hash = [8; 32];
        assert!(key_faults(&r, &|k| k == HANDLE_FIX_FILE_HASH).is_empty());
        r.handle_fix_file_hash = ZERO32;
        r.import_file_hash = ZERO32;
        assert!(key_faults(&r, &|k| k == HANDLE_FIX_FILE_HASH).is_empty());
    }

    /// 3.2's [13] rule as `Schedule::check` runs it, on the stand-in
    /// registry whose rule version 11 registers handleFixFileHash
    /// (`Schedule::new_handle_fixes_stand_in`): the rule set part
    /// (`Rules::faults`' `key_faults`) and the part between entries.
    #[test]
    fn the_schedule_check_runs_the_rule_for_the_key() {
        use crate::params::{Param, IMPORT_FILE_HASH};
        use crate::rules::DAY_MS;
        use crate::schedule::{rule_entry, Entry, Schedule};
        let net = crate::ids::NETWORK_ID_VALIDATOR_2;
        let n0: u32 = 20_769;
        let mut es = vec![Entry::new(1, Rules::v1(net).params(), 0, u64::from(n0) * DAY_MS)];
        for v in 2..=10 {
            es.push(rule_entry(&Schedule::new(es.clone(), net), v, Some(n0 + v - 1)).unwrap());
        }
        let stand_in = |es: &[Entry]| Schedule::new_handle_fixes_stand_in(es.to_vec(), net);
        let e11 = rule_entry(&stand_in(&es), 11, Some(n0 + 10)).unwrap();
        // An entry's params with `set`'s keys put in, ascending.
        let with = |e: &Entry, set: &[(u16, B32)]| {
            let mut p: Vec<Param> = e.params.iter().filter(|(k, _)| set.iter().all(|(s, _)| s != k)).cloned().collect();
            p.extend(set.iter().map(|(k, v)| (*k, v.to_vec())));
            p.sort_by_key(|(k, _)| *k);
            Entry::new(e.rule_version, p, e.activation_slot, e.activation_time_ms)
        };
        // A value entry at rule version 11, `days` after e11.
        let slot_ms = stand_in(&es).rules(9).unwrap().slot_ms;
        let later = |days: u64, set: &[(u16, B32)]| {
            let p: Vec<Param> = set.iter().map(|(k, v)| (*k, v.to_vec())).collect();
            let slot = e11.activation_slot + days * DAY_MS / u64::from(slot_ms);
            Entry::new(11, p, slot, e11.activation_time_ms + days * DAY_MS)
        };
        let (ids, h1, h2) = ([8; 32], [1; 32], [2; 32]);
        let key = HANDLE_FIX_FILE_HASH;
        let between = "handleFixFileHash names a new file only at an entry that raises the rule version (3.2)";
        let within = "handleFixFileHash non-zero only beside a non-zero importFileHash";
        let faults = |extra: Vec<Entry>| {
            let mut all = es.clone();
            all.extend(extra);
            stand_in(&all).check()
        };
        let named = |f: &[String], what: &str| f.iter().filter(|x| x.contains(what)).count();
        // H1 where the rule version rises to 11, beside an identities file.
        let first = with(&e11, &[(IMPORT_FILE_HASH, ids), (key, h1)]);
        assert_eq!(faults(vec![first.clone()]), Vec::<String>::new());
        // H1 kept at the same rule version, and 0 after it: no fault.
        assert_eq!(faults(vec![first.clone(), later(1, &[(key, h1)])]), Vec::<String>::new());
        assert_eq!(faults(vec![first.clone(), later(1, &[(key, ZERO32)])]), Vec::<String>::new());
        // H2 at an entry that keeps the rule version: refused.
        let f = faults(vec![first.clone(), later(1, &[(key, h2)])]);
        assert_eq!((named(&f, between), f.len()), (1, 1), "{f:?}");
        assert!(f[0].starts_with("entry 11: "), "{f:?}");
        // H1, 0, H1 at one rule version: H1 again is new, and refused.
        let f = faults(vec![first.clone(), later(1, &[(key, ZERO32)]), later(2, &[(key, h1)])]);
        assert_eq!((named(&f, between), f.len()), (1, 1), "{f:?}");
        assert!(f[0].starts_with("entry 12: "), "{f:?}");
        // H1 with no identities file: refused by the rule set's own rule.
        let f = faults(vec![with(&e11, &[(key, h1)])]);
        assert_eq!((named(&f, within), f.len()), (1, 1), "{f:?}");
        // The first chain's registry: rule version 11 does not register
        // the key, so an entry carrying it does not decode.
        let mut plain = es.clone();
        plain.push(first);
        assert!(!Schedule::new(plain, net).check().is_empty());
    }

    /// 3.2's [13] rule between entries.
    #[test]
    fn a_new_hash_needs_an_entry_that_raises_the_rule_version() {
        let (h1, h2, z) = ([1; 32], [2; 32], ZERO32);
        assert!(!new_hash_kept_version(12, &z, 13, &h1), "raised");
        assert!(!new_hash_kept_version(13, &h1, 13, &h1), "kept");
        assert!(new_hash_kept_version(13, &h1, 13, &h2), "new at the same rule version");
        assert!(!new_hash_kept_version(13, &h1, 13, &z), "0 after a hash");
        assert!(new_hash_kept_version(13, &z, 13, &h1), "the same hash after 0 is new");
        assert!(!new_hash_kept_version(13, &h1, 14, &h2), "a new file where the rule version rises");
    }
}
