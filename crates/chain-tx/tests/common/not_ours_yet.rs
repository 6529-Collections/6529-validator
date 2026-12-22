//! tests/not-ours-yet.tsv: what the pinned spec gives the rule versions
//! after the first chain's table's last row that no row of ours runs yet,
//! and the numbers it opens at no rule version yet.
//! The file's header says what each row holds and who reads it;
//! scripts/check_registry.py holds each row to the pinned spec.
#![allow(dead_code)]

/// One row of the list.
pub struct Row {
    pub space: String,
    /// A number, `0x` hex or decimal, or a jointCommit case's name.
    pub number: String,
    pub name: String,
    pub section: String,
    /// The rule version the pinned spec opens the row's section at; None
    /// for "none".
    pub rule_version: Option<u32>,
}

impl Row {
    /// The row's number, hex or decimal.
    pub fn value(&self) -> u32 {
        match self.number.strip_prefix("0x") {
            Some(h) => u32::from_str_radix(h, 16).unwrap(),
            None => self.number.parse().unwrap(),
        }
    }
}

/// The list's rows of one space, its comments and blank lines left out.
pub fn of(space: &str) -> Vec<Row> {
    let path = format!("{}/tests/not-ours-yet.tsv", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path).unwrap();
    let mut out = Vec::new();
    for line in text.lines().filter(|l| !l.is_empty() && !l.starts_with('#')) {
        let c: Vec<&str> = line.split('\t').collect();
        assert_eq!(c.len(), 5, "not-ours-yet.tsv: {line}");
        let rule_version = match c[4] {
            "none" => None,
            v => Some(v.parse().unwrap_or_else(|_| panic!("not-ours-yet.tsv: {line}"))),
        };
        if c[0] == space {
            out.push(Row {
                space: c[0].into(),
                number: c[1].into(),
                name: c[2].into(),
                section: c[3].into(),
                rule_version,
            });
        }
    }
    out
}

/// The first chain's table's last row: a listed row's rule version is
/// above it.
pub fn last_row() -> u32 {
    u32::try_from(chain_tx::versions::FIRST_CHAIN.len()).unwrap()
}
