//! No rule reads row 19 or the first chain's switch by its bare number.
//!
//! Row 19's rules and the switch's (3.6) name rule versions 19 and 20,
//! from when the switch followed row 19. A row added after row 19 moves
//! the switch (`rules::FIRST_CHAIN_SWITCH_RULE_VERSION`), so each such rule
//! reads a rule version through `rules::joint_version`, or
//! `Rules::joint_version` and `TxHeader::joint_version`: 19 for row 19 and
//! each row after it before the switch, 20 for the switch, and any other
//! rule version as itself.
//!
//! This test reads the sources of every crate a release or test-clock build
//! compiles (comments, string contents, and every item and module under
//! `#[test]` or a `cfg` that holds only in a test build left out; a module
//! in `name.rs` or `name/mod.rs` alike, keyed `name.rs`) and fails on:
//! - `19 | 20` in a `matches!` whose scrutinee, or an element of whose
//!   tuple scrutinee, is not read through `joint_version`;
//! - `==` or `!=` between 19 or 20 and a rule version (a name `version`,
//!   `rule` or `rules`, or one ending in `rule_version` or `_rule`) that is
//!   not read through `joint_version`, the number written out or as a
//!   constant any of the sources declares as a `u32` of 19 or 20 (found
//!   through the file's one-line `use` items, or its own module for a bare
//!   name), whatever the constant's name;
//! - an arm on 19 or 20 of a `match` on such a name, or of a `match` the
//!   scan cannot find.
//!
//! The lines `KEPT` lists are the exceptions: row 19's own entry in a
//! schedule is row 19 whatever follows, and a rehearsal entry's
//! predecessor is read through `joint_version` where it is bound.

use std::path::{Path, PathBuf};

/// The crates that hold row 19's rules and the switch's: each is scanned,
/// with every other crate that has sources.
const HELD: [&str; 6] = ["chain-tx", "chain-exec", "chain-api", "chain-node", "chain-block", "validator"];

/// The lines that keep a bare 19 or 20: (crate, file, a part of the line,
/// how many of the file's scanned lines hold it).
const KEPT: [(&str, &str, &str, usize); 5] = [
    // Row 19's own entry in a schedule, which no later row moves. A
    // rehearsal schedule (`Schedule::rule19_devnet`) opens its draft there
    // and keeps it through each row after.
    ("chain-tx", "schedule.rs", "(!rehearsal || e.rule_version == 19 || display)", 1),
    ("chain-exec", "handlers/champion_governance/timeline.rs", "|e| e.rule_version == 19", 3),
    ("chain-node", "engine/history.rs", "find(|e| e.rule_version == 19)", 1),
    ("validator", "chain.rs", "entry.rule_version == 19", 1),
    // A rehearsal entry's predecessor, read through `joint_version` on the
    // line above, where it is bound.
    ("chain-tx", "schedule.rs", "matches!((predecessor, r.joint_version())", 1),
];

/// A rule version read through `joint_version`.
const READ: &str = "joint_version(";
const RANGE: &str = "19 | 20";
const MATCHES: &str = "matches!(";

/// A test-only module of a source: its name, and its `#[path]` if any.
type TestMod = (String, Option<String>);

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().to_path_buf()
}

fn sources(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            out.extend(sources(&p));
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
    out.sort();
    out
}

fn ident(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// A source with its comments taken out and its string and character
/// literals emptied, line for line.
fn clean(text: &str) -> Vec<String> {
    let c: Vec<char> = text.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < c.len() {
        let (ch, next) = (c[i], c.get(i + 1).copied());
        if ch == '/' && next == Some('/') {
            while i < c.len() && c[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if ch == '/' && next == Some('*') {
            let mut depth = 0;
            while i < c.len() {
                if c[i] == '/' && c.get(i + 1) == Some(&'*') {
                    (depth, i) = (depth + 1, i + 2);
                } else if c[i] == '*' && c.get(i + 1) == Some(&'/') {
                    (depth, i) = (depth - 1, i + 2);
                    if depth == 0 {
                        break;
                    }
                } else {
                    if c[i] == '\n' {
                        out.push('\n');
                    }
                    i += 1;
                }
            }
            continue;
        }
        let starts_word = i == 0 || !ident(c[i - 1]) || (c[i - 1] == 'b' && (i < 2 || !ident(c[i - 2])));
        if ch == 'r' && starts_word {
            let mut j = i + 1;
            let mut hashes = 0;
            while c.get(j) == Some(&'#') {
                (hashes, j) = (hashes + 1, j + 1);
            }
            if c.get(j) == Some(&'"') {
                out.push_str("\"\"");
                j += 1;
                while j < c.len() {
                    if c[j] == '"' && (0..hashes).all(|k| c.get(j + 1 + k) == Some(&'#')) {
                        j += 1 + hashes;
                        break;
                    }
                    if c[j] == '\n' {
                        out.push('\n');
                    }
                    j += 1;
                }
                i = j;
                continue;
            }
        }
        if ch == '"' {
            i += 1;
            while i < c.len() && c[i] != '"' {
                if c[i] == '\\' {
                    i += 1;
                }
                if i < c.len() && c[i] == '\n' {
                    out.push('\n');
                }
                i += 1;
            }
            out.push_str("\"\"");
            i += 1;
            continue;
        }
        if ch == '\'' {
            if next == Some('\\') {
                let mut j = i + 3;
                while j < c.len() && c[j] != '\'' {
                    j += 1;
                }
                out.push_str("''");
                i = j + 1;
                continue;
            }
            if next.is_some() && c.get(i + 2) == Some(&'\'') {
                out.push_str("''");
                i += 3;
                continue;
            }
        }
        out.push(ch);
        i += 1;
    }
    out.lines().map(String::from).collect()
}

/// A module a line declares, `mod NAME;` or `mod NAME {`, with or without
/// `pub`: (its name, whether it is a file of its own).
fn mod_line(t: &str) -> Option<(String, bool)> {
    let mut t = t.trim_start();
    if let Some(r) = t.strip_prefix("pub ") {
        t = r;
    } else if t.starts_with("pub(") {
        t = t.split_once(") ")?.1;
    }
    let r = t.strip_prefix("mod ")?;
    let name: String = r.chars().take_while(|c| ident(*c)).collect();
    let rest = r[name.len()..].trim();
    match rest {
        ";" => Some((name, true)),
        _ if rest.starts_with('{') => Some((name, false)),
        _ => None,
    }
}

/// A source's key: its path under src, a module's `name/mod.rs` read as
/// `name.rs`, so either layout is the same module.
fn key(path: &str) -> String {
    match path.strip_suffix("/mod.rs") {
        Some(dir) => format!("{dir}.rs"),
        None => path.to_string(),
    }
}

/// Whether an attribute keeps its item out of every build but a test build:
/// `#[test]`, or a `cfg` that holds only in a test build (`test`, alone or
/// in a list of all).
fn test_only(attr: &str) -> bool {
    let t = attr.trim();
    if t == "#[test]" {
        return true;
    }
    let Some(cfg) = t.strip_prefix("#[cfg(").and_then(|r| r.strip_suffix(")]")) else { return false };
    let flat: String = cfg.chars().filter(|c| !c.is_whitespace()).collect();
    let test = |p: &str| p == "test";
    if flat.contains("not(") {
        false
    } else if let Some(all) = flat.strip_prefix("all(").and_then(|r| r.strip_suffix(')')) {
        all.split(',').any(test)
    } else {
        flat.strip_prefix("any(").and_then(|r| r.strip_suffix(')')).unwrap_or(&flat).split(',').all(test)
    }
}

/// A line of non-test code: its number, the depth of braces it starts at,
/// and its text.
struct Line {
    n: usize,
    depth: i64,
    text: String,
}

/// A cleaned source's non-test lines, read beside its raw lines (a
/// `cfg`'s feature and a `#[path]` are strings), and the modules it
/// declares test-only in files of their own.
fn non_test(raw: &[&str], lines: &[String]) -> (Vec<Line>, Vec<TestMod>) {
    let (mut out, mut test_mods) = (Vec::new(), Vec::new());
    let mut depth = 0i64;
    // After a test-only attribute: the item sought (`begun` once its first
    // line is seen), or its block, skipped while the depth is above the one
    // it began at.
    let (mut seeking, mut begun, mut skip_above, mut path) = (false, false, None::<i64>, None::<String>);
    for (i, line) in lines.iter().enumerate() {
        let t = line.trim();
        let r = raw.get(i).map_or("", |r| r.trim());
        let net = line.matches('{').count() as i64 - line.matches('}').count() as i64;
        if let Some(d) = skip_above {
            depth += net;
            if depth <= d {
                skip_above = None;
            }
            continue;
        }
        if seeking {
            if !begun && (t.is_empty() || t.starts_with("#[")) {
                if let Some(p) = r.strip_prefix("#[path = \"").and_then(|p| p.strip_suffix("\"]")) {
                    path = Some(p.to_string());
                }
                continue;
            }
            if let Some((name, true)) = mod_line(t).filter(|_| !begun) {
                seeking = false;
                test_mods.push((name, path.take()));
                continue;
            }
            let first = t.find(['{', ';', '}']);
            match first.map(|k| t.as_bytes()[k]) {
                Some(b'{') => {
                    (seeking, begun) = (false, false);
                    let d = depth;
                    depth += net;
                    if depth > d {
                        skip_above = Some(d);
                    }
                    continue;
                }
                Some(b';') => {
                    (seeking, begun) = (false, false);
                    depth += net;
                    continue;
                }
                // the enclosing block ends: the item was a field or an arm
                // on the lines before
                Some(_) => {
                    (seeking, begun) = (false, false);
                }
                // a field or an arm of its own line
                None if !begun && t.ends_with(',') => {
                    seeking = false;
                    continue;
                }
                None => {
                    begun = true;
                    continue;
                }
            }
        }
        if t.starts_with("#[") && test_only(r) {
            (seeking, path) = (true, None);
            continue;
        }
        out.push(Line { n: i + 1, depth, text: line.clone() });
        depth += net;
    }
    (out, test_mods)
}

/// Every crate under crates/ with sources.
fn crates() -> Vec<String> {
    let mut crates: Vec<String> = std::fs::read_dir(root())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.path().join("src").is_dir())
        .map(|e| e.file_name().to_string_lossy().to_string())
        .collect();
    crates.sort();
    crates
}

/// A crate's non-test sources: (its file under src, its non-test lines).
fn crate_sources(krate: &str) -> Vec<(String, Vec<Line>)> {
    let dir = root().join(krate).join("src");
    let mut test_files: Vec<PathBuf> = Vec::new();
    let mut files = Vec::new();
    for path in sources(&dir) {
        let text = std::fs::read_to_string(&path).unwrap().replace("\r\n", "\n");
        let raw: Vec<&str> = text.lines().collect();
        let (lines, mods) = non_test(&raw, &clean(&text));
        let parent = path.parent().unwrap().to_path_buf();
        let stem = path.file_stem().unwrap().to_string_lossy().to_string();
        let base = match stem.as_str() {
            "mod" | "lib" | "main" => parent.clone(),
            _ => parent.join(&stem),
        };
        for (m, at) in mods {
            match at {
                Some(p) => test_files.push(parent.join(p)),
                None => test_files.extend([base.join(format!("{m}.rs")), base.join(&m)]),
            }
        }
        files.push((path, lines));
    }
    files
        .into_iter()
        .filter(|(p, _)| !test_files.iter().any(|t| p == t || p.starts_with(t)))
        .map(|(p, l)| (key(&p.strip_prefix(&dir).unwrap().to_string_lossy().replace('\\', "/")), l))
        .collect()
}

/// A name's byte, as `ident` reads a name's character.
fn name_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

/// The operand that ends where `end` is in `t`, spaces aside: a path with
/// its fields and calls (`r.version`, `joint_version(e.rule_version)`).
fn operand_before(t: &str, end: usize) -> &str {
    let b = t.as_bytes();
    let stop = t[..end].trim_end().len();
    let mut i = stop;
    while i > 0 {
        let c = b[i - 1];
        if c == b')' || c == b']' {
            let mut depth = 0;
            while i > 0 {
                depth += match b[i - 1] {
                    b')' | b']' => 1,
                    b'(' | b'[' => -1,
                    _ => 0,
                };
                i -= 1;
                if depth == 0 {
                    break;
                }
            }
        } else if name_byte(c) || c == b'.' || c == b':' {
            i -= 1;
        } else {
            break;
        }
    }
    &t[i..stop]
}

/// The operand that starts where `start` is in `t`, spaces aside.
fn operand_after(t: &str, start: usize) -> &str {
    let b = t.as_bytes();
    let from = t.len() - t[start..].trim_start().len();
    let mut i = from;
    while i < b.len() {
        let c = b[i];
        if c == b'(' || c == b'[' {
            let mut depth = 0;
            while i < b.len() {
                depth += match b[i] {
                    b'(' | b'[' => 1,
                    b')' | b']' => -1,
                    _ => 0,
                };
                i += 1;
                if depth == 0 {
                    break;
                }
            }
        } else if name_byte(c) || c == b'.' || c == b':' {
            i += 1;
        } else {
            break;
        }
    }
    &t[from..i]
}

/// Whether the number that starts where `start` is in `t`, spaces aside,
/// is 19 or 20, whole.
fn joint_number(t: &str, start: usize) -> bool {
    let rest = t[start..].trim_start();
    let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
    let next = rest.as_bytes().get(digits).copied();
    matches!(&rest[..digits], "19" | "20") && !next.is_some_and(|c| name_byte(c) || c == b'.')
}

/// Whether an operand is a rule version by its last name: `version`,
/// `rule` or `rules`, or a name ending in `rule_version` or `_rule`.
fn names_rule_version(operand: &str) -> bool {
    let last = operand.trim_end_matches("()").rsplit(['.', ':']).next().unwrap_or_default();
    matches!(last, "version" | "rule" | "rules") || last.ends_with("rule_version") || last.ends_with("_rule")
}

/// `t` split at its commas outside brackets.
fn split_top(t: &str) -> Vec<&str> {
    let (mut out, mut depth, mut from) = (Vec::new(), 0, 0);
    for (i, c) in t.bytes().enumerate() {
        match c {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            b',' if depth == 0 => {
                out.push(&t[from..i]);
                from = i + 1;
            }
            _ => {}
        }
    }
    out.push(&t[from..]);
    out
}

/// Whether the scrutinee that starts where `start` is in `t`, up to its
/// first comma outside brackets, is read through `joint_version`: each
/// element of it, when it is a tuple.
fn scrutinee_read(t: &str, start: usize) -> bool {
    let parts = split_top(&t[start..]);
    let s = parts[0].trim();
    match s.strip_prefix('(').and_then(|r| r.strip_suffix(')')) {
        Some(tuple) => split_top(tuple).iter().all(|e| e.contains(READ)),
        None => s.contains(READ),
    }
}

/// Whether a trimmed line opens a match arm on 19 or 20.
fn opens_arm(t: &str) -> bool {
    (t.starts_with("19") || t.starts_with("20"))
        && !t[2..].starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_' || c == '.')
        && t.contains("=>")
}

/// Whether a trimmed line holds `19 | 20` in a `matches!` that does not
/// read its scrutinee through `joint_version`, or outside any `matches!`
/// and any arm.
fn bare_range(t: &str) -> bool {
    let digit = |c: char| c.is_ascii_digit();
    let mut from = 0;
    while let Some(k) = t[from..].find(RANGE) {
        let at = from + k;
        from = at + RANGE.len();
        if t[..at].ends_with(digit) || t[from..].starts_with(digit) || opens_arm(t) {
            continue;
        }
        if !t[..at].rfind(MATCHES).is_some_and(|m| scrutinee_read(t, m + MATCHES.len())) {
            return true;
        }
    }
    false
}

/// Whether a trimmed line compares a rule version with 19 or 20 (`==` or
/// `!=`, either side first) without reading it through `joint_version`.
fn bare_comparison(t: &str, held: &dyn Fn(&str) -> bool) -> bool {
    for op in ["==", "!="] {
        let mut from = 0;
        while let Some(k) = t[from..].find(op) {
            let at = from + k;
            from = at + op.len();
            let left = operand_before(t, at);
            let operand = if joint_number(t, from) || held(operand_after(t, from)) {
                left
            } else if matches!(left, "19" | "20") || held(left) {
                operand_after(t, from)
            } else {
                continue;
            };
            if !operand.contains(READ) && names_rule_version(operand) {
                return true;
            }
        }
    }
    false
}

/// Whether the arm that line `k` opens belongs to a `match` on a rule
/// version not read through `joint_version`, or to none the scan can read:
/// the nearest line above it at a lesser depth must open the `match`.
fn bare_arm(lines: &[Line], k: usize) -> bool {
    let depth = lines[k].depth - 1;
    let Some(head) = lines[..k].iter().rev().find(|l| l.depth <= depth) else { return true };
    let h = head.text.trim();
    match h.strip_suffix('{').and_then(|s| s.rfind("match ").map(move |at| s[at + 6..].trim())) {
        Some(scrutinee) if head.depth == depth => !scrutinee.contains(READ) && names_rule_version(scrutinee),
        _ => true,
    }
}

/// A module's name as a path names it: its file's stem (`key` reads
/// `name/mod.rs` as `name.rs`).
fn module_of(file: &str) -> &str {
    file.rsplit('/').next().unwrap_or(file).trim_end_matches(".rs")
}

/// The constants the sources declare as a `u32` of 19 or 20, each a rule
/// version by its value whatever its name: (module, name).
fn joint_constants<'a>(files: impl IntoIterator<Item = (&'a str, &'a [Line])>) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (file, lines) in files {
        for l in lines {
            let Some(at) = l.text.find("const ") else { continue };
            let Some((name, rest)) = l.text[at + 6..].split_once(':') else { continue };
            let Some((ty, value)) = rest.split_once('=') else { continue };
            if ty.trim() == "u32" && matches!(value.trim(), "19;" | "20;") {
                out.push((module_of(file).to_string(), name.trim().to_string()));
            }
        }
    }
    out
}

/// What a source's one-line `use` items bind: each name, or alias, to the
/// path it stands for (`wd` to `chain_tx::wallet_delegates`).
fn bindings(lines: &[Line]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for l in lines {
        let t = l.text.trim();
        let public = t.split_once(" use ").filter(|(v, _)| v.starts_with("pub")).map(|(_, b)| b);
        let Some(body) = t.strip_prefix("use ").or(public) else { continue };
        let body = body.trim_end_matches(';');
        let (prefix, items) = match body.split_once('{') {
            Some((p, rest)) => (p, rest.trim_end_matches('}').split(',').collect::<Vec<_>>()),
            None => ("", vec![body]),
        };
        for item in items.iter().map(|i| i.trim()).filter(|i| !i.is_empty()) {
            let full = format!("{prefix}{item}");
            let (path, local) = match full.split_once(" as ") {
                Some((p, a)) => (p.trim().to_string(), a.trim().to_string()),
                None => {
                    let p = full.strip_suffix("::self").unwrap_or(&full).to_string();
                    let local = p.rsplit("::").next().unwrap_or_default().to_string();
                    (p, local)
                }
            };
            out.push((local, path));
        }
    }
    out
}

/// Whether an operand is a path to one of `consts` once the file's `use`
/// bindings are applied: its module is the path's second-last name, or
/// `module`, the file's own, for a bare name.
fn held_constant(operand: &str, module: &str, binds: &[(String, String)], consts: &[(String, String)]) -> bool {
    if operand.is_empty() || operand.contains(['.', '(', '[']) {
        return false;
    }
    let mut segs: Vec<&str> = operand.split("::").collect();
    if let Some((_, path)) = binds.iter().find(|(local, _)| local == segs[0]) {
        let rest = segs.split_off(1);
        segs = path.split("::").chain(rest).collect();
    }
    let name = segs[segs.len() - 1];
    let owner = if segs.len() > 1 { segs[segs.len() - 2] } else { module };
    consts.iter().any(|(m, n)| m == owner && n == name)
}

/// A file's lines that read 19 or 20 as a rule version without
/// `joint_version`, as a number or as a constant `held` names: (number,
/// trimmed text).
fn bare_gates(lines: &[Line], held: &dyn Fn(&str) -> bool) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    for (k, l) in lines.iter().enumerate() {
        let t = l.text.trim();
        if bare_range(t) || bare_comparison(t, held) || (opens_arm(t) && bare_arm(lines, k)) {
            out.push((l.n, t.to_string()));
        }
    }
    out
}

#[test]
fn no_rule_reads_row_19_or_the_switch_by_its_bare_number() {
    let crates = crates();
    assert!(HELD.iter().all(|c| crates.iter().any(|d| d == c)), "{crates:?}");
    let (mut bad, mut kept, mut read) = (Vec::new(), [0usize; KEPT.len()], 0);
    let all: Vec<(&str, String, Vec<Line>)> = crates
        .iter()
        .flat_map(|k| crate_sources(k).into_iter().map(move |(file, lines)| (k.as_str(), file, lines)))
        .collect();
    let consts = joint_constants(all.iter().map(|(_, f, l)| (f.as_str(), l.as_slice())));
    for held in [("wallet_delegates", "RULE_VERSION"), ("pools", "RULE_VERSION"), ("preview", "NEXT")] {
        assert!(consts.iter().any(|(m, n)| (m.as_str(), n.as_str()) == held), "{held:?} in {consts:?}");
    }
    for (krate, file, lines) in &all {
        read += lines.iter().filter(|l| l.text.contains(READ)).count();
        let binds = bindings(lines);
        let held = |op: &str| held_constant(op, module_of(file), &binds, &consts);
        for (n, text) in bare_gates(lines, &held) {
            match KEPT.iter().position(|&(c, f, part, _)| c == *krate && f == file.as_str() && text.contains(part)) {
                Some(i) => kept[i] += 1,
                None => bad.push(format!("{krate}/src/{file}:{n}: {text}")),
            }
        }
    }
    for (&(c, f, part, want), &n) in KEPT.iter().zip(&kept) {
        if n != want {
            bad.push(format!("{c}/src/{f}: KEPT lists {want} lines holding `{part}`, and {n} hold it"));
        }
    }
    assert!(bad.is_empty(), "a rule version read as 19 or 20 without `joint_version`:\n{}", bad.join("\n"));
    // The scan finds the reads it checks for.
    assert!(read >= 100, "{read} non-test lines read a rule version through `joint_version`");
}

/// The scan's checks on a source of their own.
#[test]
fn the_scan_finds_each_bare_reading() {
    let src = "\
fn f(r: &Rules, h: &TxHeader) -> bool {
    matches!(r.version, 19 | 20)
        && matches!(r.joint_version(), 19 | 20)
        && matches!((joint_version(a), r.version), (19, 19 | 20) | (20, 20))
        && matches!((joint_version(a), r.joint_version()), (19, 19 | 20) | (20, 20))
        && h.rule_version == 19
        && 20 != r.min_tx_rule_version
        && joint_version(h.rule_version) != 19
        && s.proof.len() == 20
        && \"r.version == 19\" != x // r.version == 20
}
fn g(r: &Rules) -> u8 {
    match r.version {
        19 => 1,
        _ => 0,
    }
}
fn k(r: &Rules, n: u32) -> u8 {
    match r.joint_version() {
        20 => match n {
            19 => 1,
            _ => 2,
        },
        _ => 0,
    }
}
#[cfg(feature = \"test-clock\")]
fn rehearsal(r: &Rules) -> bool {
    r.version == 20
}
#[cfg(all(test, feature = \"test-clock\"))]
#[path = \"rehearsal_draft.rs\"]
mod rehearsal;
#[cfg(not(feature = \"test-clock\"))]
fn release(r: &Rules) -> bool {
    r.version == 19
}
use crate::wallet_delegates as wd;
use crate::pools::{self, RULE_VERSION as OPEN};
const OWN: u32 = 19;
fn m(r: &Rules, n: u32) -> bool {
    r.version != wd::RULE_VERSION
        && r.joint_version() != wd::RULE_VERSION
        && r.version == crate::ptdh::RULE_VERSION
        && OWN == r.version
        && h.rule_version == OPEN
        && pools::RULE_VERSION == n
}
";
    let raw: Vec<&str> = src.lines().collect();
    let (lines, mods) = non_test(&raw, &clean(src));
    let mut consts = joint_constants([("src/lib.rs", lines.as_slice())]);
    assert_eq!(consts, [("lib".to_string(), "OWN".to_string())]);
    consts.push(("wallet_delegates".into(), "RULE_VERSION".into()));
    consts.push(("pools".into(), "RULE_VERSION".into()));
    let binds = bindings(&lines);
    let held = |op: &str| held_constant(op, "lib", &binds, &consts);
    let found: Vec<usize> = bare_gates(&lines, &held).into_iter().map(|(n, _)| n).collect();
    assert_eq!(found, [2, 4, 6, 7, 14, 29, 36, 42, 45, 46]);
    assert_eq!(mods, [("rehearsal".to_string(), Some("rehearsal_draft.rs".to_string()))]);
    assert!(test_only("#[cfg(all(test, windows))]") && !test_only("#[cfg(any(windows, test))]"));
    assert!(!test_only("#[cfg(feature = \"test-clock\")]"));
    assert!(!test_only("#[cfg(any(test, feature = \"test-clock\"))]"));
}

/// `joint_version` over the table: row 19 and each row after it before the
/// switch read as 19, the switch as 20, and every other rule version as
/// itself.
#[test]
fn joint_version_reads_the_rows_from_19_to_the_switch() {
    use chain_tx::rules::{joint_version, FIRST_CHAIN_SWITCH_RULE_VERSION as SWITCH};
    assert_eq!(joint_version(SWITCH), 20);
    for v in 0..SWITCH + 8 {
        let read = joint_version(v);
        assert_eq!(matches!(read, 19 | 20), (19..=SWITCH).contains(&v), "rule version {v}");
        assert_eq!(read == 19, (19..SWITCH).contains(&v), "rule version {v}");
        assert!(read == v || (19..=SWITCH).contains(&v), "rule version {v}");
    }
}
