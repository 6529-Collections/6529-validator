//! One reader, one source. The Ethereum fork horizon's date is written
//! once for the node (the light client's `MAINNET_NEXT_FORK_EARLIEST_TIME`,
//! the fallback), and every reader in the node's crates takes the horizon
//! from `node::eth_horizon`, which reads the 6529 chain's rule set in force
//! (ethKnownUntil). A reader that writes the date again, or takes the
//! fallback or mainnet's fixed forks by name, would not move with the rule.

use std::path::{Path, PathBuf};

/// The ways the date, 2027-01-15 00:00:00 UTC, is written.
const DATE: [&str; 6] =
    ["1_799_971_200", "1799971200", "20_833 * DAY", "20_833 * 86_400", "20833 * 86400", "20_833 * 86400"];

/// Where the date stays written outside tests, and why.
const DATE_KEPT: [(&str, &str); 6] = [
    ("lightclient/src/config.rs", "the fallback, the one place a node reads it from"),
    ("ethverify-b/src/fork.rs", "program B's own copy, compared by a page test"),
    ("chain-tx/src/eth_input.rs", "the rule entry's ethKnownUntil"),
    ("chain-tx/src/rules.rs", "the key's default in the base rule set"),
    ("chain-tx/src/approvals.rs", "approvalFactsUntil, another key on the same date"),
    ("node-ui/assets/views.js", "the page's fallback until the node answers"),
];

/// The names a reader would take the fallback, mainnet's forks fixed at
/// it, a light client started on fixed forks, or a horizon cell no one
/// sets, by.
const NAMES: [&str; 13] = [
    "UPDATE_BY_UNIX",
    "MAINNET_HORIZON",
    "MAINNET_NEXT_FORK_EARLIEST_TIME",
    "MAINNET_UNKNOWN_FORK_EPOCH",
    "ForkSchedule::mainnet()",
    "ScanConfig::mainnet()",
    "BeaconNetwork::mainnet()",
    "LightClientAnchor::bootstrap(",
    "LightClientAnchor::bootstrap_unchecked(",
    "bootstrap_on(&self.network",
    "bootstrap_unchecked_on(&self.network",
    "self.network.forks",
    "EthHorizon::default()",
];

/// Where a reader names one of [`NAMES`] outside tests, on how many lines,
/// and why: the fallback's definition, the Ethereum a configuration reads,
/// and the cells the chain's horizon sets.
const KEPT: [(&str, &str, usize, &str); 6] = [
    ("node-api/src/lib.rs", "UPDATE_BY_UNIX", 2, "the fallback's name, and a cell's reading before it is set"),
    ("node-api/src/lib.rs", "MAINNET_HORIZON", 1, "the fallback's name for the scan's date"),
    ("node-compute/src/source.rs", "BeaconNetwork::mainnet()", 2, "the Ethereum a configuration reads"),
    ("node-compute/src/source.rs", "EthHorizon::default()", 1, "a source's cell until the node gives it its own"),
    ("node/src/node.rs", "EthHorizon::default()", 1, "the node's cell, which the chain's horizon sets"),
    ("validator/src/run.rs", "EthHorizon::default()", 1, "the data source's cell, which the chain's horizon sets"),
];

/// The node's crates: their readers take the horizon from [`THE_ONE`].
const READERS: [&str; 4] = ["node", "node-api", "node-compute", "validator"];

/// The one reader of the rule and the fallback.
const THE_ONE: &str = "node/src/eth_horizon.rs";

/// Where the validator wires the chain's horizon, each on one production
/// line of its run file, and why.
const WIRED: [(&str, &str); 2] = [
    ("wire_eth_horizon(chain.run.eth_horizon(), &c.eth_horizon, &node);", "the chain's horizon to the source and node"),
    ("mainnet_source(params, &common.eth_horizon)", "the mainnet source, made with the cell that call sets"),
];

/// What a function that makes a devnet's Ethereum reading alone checks
/// first: that the node's network is a devnet's own.
const DEVNET_GUARD: &str = "if !crate::chain::devnet_knobs_on(";

fn crates_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().to_path_buf()
}

/// Every file under `dir` with extension `ext`, as a path relative to the
/// crates directory with forward slashes, and its text.
fn files(dir: &Path, ext: &str, out: &mut Vec<(String, String)>) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            files(&p, ext, out);
        } else if p.extension().is_some_and(|x| x == ext) {
            let rel = p.strip_prefix(crates_dir()).unwrap().to_string_lossy().replace('\\', "/");
            out.push((rel, std::fs::read_to_string(&p).unwrap()));
        }
    }
}

/// Whether a file holds tests only, by its path.
fn test_file(rel: &str) -> bool {
    let name = rel.rsplit('/').next().unwrap_or(rel);
    rel.split('/').any(|c| c == "tests")
        || name == "tests.rs"
        || name.starts_with("tests_")
        || name.ends_with("_tests.rs")
}

/// Where a line's scan is: in code, in a string literal, in a raw string
/// of so many hashes, or in a block comment so many deep.
#[derive(Clone, Copy, PartialEq, Eq)]
enum In {
    Code,
    Str,
    Raw(usize),
    Block(usize),
}

/// The braces `line` opens less those it closes, in code only: not in a
/// string or char literal, nor in a comment. `at` is where the line
/// starts, and becomes where it ends, as a literal or a block comment may
/// run on to the next line.
fn braces(line: &str, at: &mut In) -> i64 {
    let cs: Vec<char> = line.chars().collect();
    let (mut n, mut i) = (0i64, 0);
    while i < cs.len() {
        match (*at, cs[i]) {
            (In::Block(d), '*') if cs.get(i + 1) == Some(&'/') => {
                *at = if d > 1 { In::Block(d - 1) } else { In::Code };
                i += 1;
            }
            (In::Block(d), '/') if cs.get(i + 1) == Some(&'*') => {
                *at = In::Block(d + 1);
                i += 1;
            }
            (In::Code, '/') if cs.get(i + 1) == Some(&'*') => {
                *at = In::Block(1);
                i += 1;
            }
            (In::Str, '\\') => i += 1,
            (In::Str, '"') => *at = In::Code,
            (In::Raw(h), '"') if cs[i + 1..].iter().take(h).filter(|c| **c == '#').count() == h => {
                *at = In::Code;
                i += h;
            }
            (In::Code, '/') if cs.get(i + 1) == Some(&'/') => break,
            (In::Code, '"') => {
                let h = cs[..i].iter().rev().take_while(|c| **c == '#').count();
                *at = if i > h && cs[i - h - 1] == 'r' { In::Raw(h) } else { In::Str };
            }
            (In::Code, '\'') if cs.get(i + 1) == Some(&'\\') => {
                i += cs.get(i + 3..).and_then(|r| r.iter().position(|c| *c == '\'')).map_or(0, |j| j + 3);
            }
            (In::Code, '\'') if cs.get(i + 2) == Some(&'\'') => i += 2,
            (In::Code, '{') => n += 1,
            (In::Code, '}') => n -= 1,
            _ => {}
        }
        i += 1;
    }
    n
}

/// The lines of `text` outside test code and comments, numbered from 1:
/// an item under `#[cfg(test)]` is test code to its closing brace, or to
/// its `;`.
fn production_lines(text: &str) -> Vec<(usize, &str)> {
    let mut out = Vec::new();
    let (mut under_cfg, mut depth, mut at) = (false, 0i64, In::Code);
    for (i, line) in text.lines().enumerate() {
        let t = line.trim();
        if depth > 0 {
            depth += braces(line, &mut at);
        } else if under_cfg {
            if t.is_empty() || t.starts_with("#[") || t.starts_with("//") {
                continue;
            }
            at = In::Code;
            depth = braces(line, &mut at);
            under_cfg = depth == 0 && !t.ends_with(';') && !t.ends_with('}');
        } else if t == "#[cfg(test)]" {
            under_cfg = true;
        } else if !t.starts_with("//") {
            out.push((i + 1, line));
        }
    }
    out
}

/// `rel:line: text` for each production line of `files` that holds one of
/// `words`.
fn hits(files: &[(String, String)], words: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for (rel, text) in files.iter().filter(|(rel, _)| !test_file(rel)) {
        for (n, line) in production_lines(text) {
            if words.iter().any(|w| line.contains(w)) {
                out.push(format!("{rel}:{n}: {}", line.trim()));
            }
        }
    }
    out
}

/// The date is written outside tests only where [`DATE_KEPT`] says, and
/// the fallback holds it.
#[test]
fn the_date_is_written_once_for_the_node() {
    let mut all = Vec::new();
    for e in std::fs::read_dir(crates_dir()).unwrap().flatten() {
        files(&e.path().join("src"), "rs", &mut all);
    }
    files(&crates_dir().join("node-ui").join("assets"), "js", &mut all);
    assert!(all.len() > 100, "the crates' sources are read: {}", all.len());
    let found = hits(&all, &DATE);
    let stray: Vec<&String> =
        found.iter().filter(|h| !DATE_KEPT.iter().any(|(rel, _)| h.starts_with(&format!("{rel}:")))).collect();
    assert!(stray.is_empty(), "the date written again; read the horizon from node::eth_horizon: {stray:#?}");
    assert!(found.iter().any(|h| h.starts_with("lightclient/src/config.rs:")), "the fallback holds the date");
}

/// No reader in the node's crates takes the fallback, mainnet's fixed
/// forks, a light client on fixed forks or a cell no one sets by name, but
/// the one, and the places [`KEPT`] names, each on its own count of lines.
#[test]
fn every_node_reader_takes_it_from_one_place() {
    let mut all = Vec::new();
    for c in READERS {
        files(&crates_dir().join(c).join("src"), "rs", &mut all);
    }
    let (one, rest): (Vec<_>, Vec<_>) = all.into_iter().partition(|(rel, _)| rel == THE_ONE);
    let found = hits(&rest, &NAMES);
    let kept = |h: &String| {
        let rel = h.split(':').next().unwrap_or("");
        NAMES.iter().filter(|w| h.contains(*w)).all(|w| KEPT.iter().any(|(r, k, _, _)| *r == rel && k == w))
    };
    let stray: Vec<&String> = found.iter().filter(|h| !kept(h)).collect();
    assert!(stray.is_empty(), "a reader of its own; take the horizon from node::eth_horizon: {stray:#?}");
    for (rel, name, lines, why) in KEPT {
        let at = found.iter().filter(|h| h.starts_with(&format!("{rel}:")) && h.contains(name)).count();
        assert_eq!(at, lines, "{rel} names {name} on {lines} lines ({why}): {found:#?}");
    }
    assert_eq!(hits(&one, &["UPDATE_BY_UNIX"]).len(), 1, "the one reader names the fallback once");
}

/// Whether the function whose lines end with `before` (up to a data
/// source's) first refuses a network that is not a devnet's own, and
/// returns.
fn devnet_guarded(before: &[(usize, &str)]) -> bool {
    let fn_at = before.iter().rposition(|(_, l)| l.trim_start().starts_with("fn ") || l.contains(" fn "));
    let body = &before[fn_at.unwrap_or(0)..];
    let guard = body.iter().position(|(_, l)| l.contains(DEVNET_GUARD));
    guard.is_some_and(|g| body[g..].iter().take(3).any(|(_, l)| l.trim() == "return None;"))
}

/// The validator wires the chain's horizon where [`WIRED`] says, each on
/// one production line: the call that gives the chain's horizon to the
/// data source's cell and the node, and the mainnet source made with that
/// cell. Must fail: the call deleted, which puts every node back on the
/// fallback.
#[test]
fn the_validator_wires_the_chains_horizon_once() {
    let rel = "validator/src/run.rs";
    let text = std::fs::read_to_string(crates_dir().join(rel)).unwrap();
    let lines = production_lines(&text);
    for (call, why) in WIRED {
        let at: Vec<usize> = lines.iter().filter(|(_, l)| l.contains(call)).map(|(n, _)| *n).collect();
        assert_eq!(at.len(), 1, "{rel}: {call} on one production line ({why}): {at:?}");
    }
}

/// Every data source the validator makes reads by the horizon in force:
/// each `EthSource::new(` outside tests is followed, in its statement, by
/// `.with_eth_horizon(`, or makes a devnet's Ethereum reading alone
/// (`.reading_only()`), whose network has no fork date, in a function that
/// first refuses a network that is not a devnet's own.
#[test]
fn every_data_source_takes_the_horizon_in_force() {
    let mut all = Vec::new();
    files(&crates_dir().join("validator").join("src"), "rs", &mut all);
    let mut made = 0;
    for (rel, text) in all.iter().filter(|(rel, _)| !test_file(rel)) {
        let lines = production_lines(text);
        for (i, (n, line)) in lines.iter().enumerate() {
            if !line.contains("EthSource::new(") {
                continue;
            }
            made += 1;
            let mut statement = String::new();
            for (_, l) in &lines[i..] {
                statement.push_str(l);
                if l.contains(';') {
                    break;
                }
            }
            let reads = statement.contains(".with_eth_horizon(");
            let devnet = statement.contains(".reading_only()") && devnet_guarded(&lines[..i]);
            assert!(reads || devnet, "{rel}:{n}: a data source that reads by this release's date alone: {statement}");
        }
    }
    assert!(made >= 2, "the mainnet source and a devnet's reading are found: {made}");
}

/// The test-code rule: an item under `#[cfg(test)]` is skipped to its
/// end, and the code after it is read again. A brace in a string, char or
/// raw string literal, or a comment, counts for nothing, a raw string over
/// several lines included.
#[test]
fn test_code_is_told_from_production_code() {
    let text = "const A: u64 = 1;\n#[cfg(test)]\nmod tests {\n    fn f() {\n        let x = 2;\n    }\n}\n\
                // a comment\nconst B: u64 = 3;\n#[cfg(test)]\nuse std::fmt;\nconst C: u64 = 4;\n";
    let lines: Vec<usize> = production_lines(text).into_iter().map(|(n, _)| n).collect();
    assert_eq!(lines, vec![1, 9, 12]);
    let text = "#[cfg(test)]\nmod tests {\n    const O: char = '{';\n    const E: char = '\\'';\n    \
                const S: &str = \"}} \\\" {\";\n    const R: &str = r#\"{\n\"a\": \"}\"\n}\"#;\n    // a } and a \"\n    \
                fn f<'a>(x: &'a str) -> &'a str { x }\n}\nconst D: u64 = 5;\n";
    let lines: Vec<usize> = production_lines(text).into_iter().map(|(n, _)| n).collect();
    assert_eq!(lines, vec![12]);
    let text = "#[cfg(test)]\nfn f() { /* { /* a } */ */ }\nconst F: u64 = 6;\n";
    let lines: Vec<usize> = production_lines(text).into_iter().map(|(n, _)| n).collect();
    assert_eq!(lines, vec![3], "a brace in a block comment counts for nothing");
    let guarded = [(1, "fn f() {"), (2, "    if !crate::chain::devnet_knobs_on(l) {"), (3, "        return None;")];
    assert!(devnet_guarded(&guarded) && !devnet_guarded(&guarded[..2]) && !devnet_guarded(&[(1, "fn g() {")]));
    assert!(test_file("node/tests/common/mod.rs") && test_file("chain-tx/src/approvals/tests.rs"));
    assert!(!test_file("node/src/driver.rs"));
}
