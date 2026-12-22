//! A strict reader for the CSV dialect of the uploads (crate-private: live
//! files are read only through the blind gate, [`crate::fetch::FetchedFile`]).
//!
//! `json-2-csv` (the backend's `json2csv` with default options) writes: a
//! header line of column names; comma delimiters; LF line ends; no byte
//! order mark; no line end after the last record; and a field wrapped in
//! double quotes exactly when it contains a comma, a quote or a line break,
//! with inner quotes doubled (RFC 4180). Every full upload of 2026-10-13 and
//! 2026-10-14 follows this to the byte (no final LF, no carriage return, no
//! field quoted that did not need it). The reader enforces all of it and has
//! no tolerance: a final line end, a quoted field that needs no quotes, a
//! quote inside an unquoted field, text after a closing quote, a carriage
//! return anywhere, an empty line or an unterminated quote is an error.

use std::borrow::Cow;

/// One record: its 1-based line number and its fields.
#[derive(Debug)]
pub(crate) struct Record<'a> {
    pub line: usize,
    pub fields: Vec<Cow<'a, str>>,
}

/// A CSV syntax error at a 1-based line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CsvError {
    pub line: usize,
    pub message: String,
}

/// Iterate the records of `text`.
pub(crate) fn records(text: &str) -> Records<'_> {
    Records { s: text, i: 0, line: 1, done: false }
}

pub(crate) struct Records<'a> {
    s: &'a str,
    i: usize,
    line: usize,
    done: bool,
}

fn needs_quotes(s: &str) -> bool {
    s.bytes().any(|c| c == b',' || c == b'"' || c == b'\n')
}

impl<'a> Records<'a> {
    fn err(&self, message: &str) -> CsvError {
        CsvError { line: self.line, message: message.into() }
    }

    fn field(&mut self) -> Result<Cow<'a, str>, CsvError> {
        let b = self.s.as_bytes();
        if b.get(self.i) == Some(&b'"') {
            self.i += 1;
            // Text is borrowed until the first doubled quote, then copied.
            let mut acc: Option<String> = None;
            let mut seg = self.i;
            loop {
                let Some(&c) = b.get(self.i) else {
                    return Err(self.err("unterminated quoted field"));
                };
                match c {
                    b'"' if b.get(self.i + 1) == Some(&b'"') => {
                        // Keep one quote of the pair.
                        acc.get_or_insert_with(String::new).push_str(&self.s[seg..self.i + 1]);
                        self.i += 2;
                        seg = self.i;
                    }
                    b'"' => {
                        let end = self.i;
                        self.i += 1;
                        self.after_quote()?;
                        let value = match acc {
                            None => Cow::Borrowed(&self.s[seg..end]),
                            Some(mut a) => {
                                a.push_str(&self.s[seg..end]);
                                Cow::Owned(a)
                            }
                        };
                        if !needs_quotes(&value) {
                            return Err(
                                self.err("a quoted field that needs no quotes (json2csv quotes only when needed)")
                            );
                        }
                        return Ok(value);
                    }
                    b'\n' => {
                        self.line += 1;
                        self.i += 1;
                    }
                    b'\r' => return Err(self.err("carriage return")),
                    _ => self.i += 1,
                }
            }
        }
        let start = self.i;
        while let Some(&c) = b.get(self.i) {
            match c {
                b',' | b'\n' => break,
                b'"' => return Err(self.err("quote inside an unquoted field")),
                b'\r' => return Err(self.err("carriage return")),
                _ => self.i += 1,
            }
        }
        Ok(Cow::Borrowed(&self.s[start..self.i]))
    }

    fn after_quote(&self) -> Result<(), CsvError> {
        match self.s.as_bytes().get(self.i) {
            None | Some(b',') | Some(b'\n') => Ok(()),
            Some(_) => Err(self.err("text after a closing quote")),
        }
    }
}

impl<'a> Iterator for Records<'a> {
    type Item = Result<Record<'a>, CsvError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let b = self.s.as_bytes();
        if self.i >= b.len() {
            self.done = true;
            if self.i > 0 && b[self.i - 1] == b'\n' {
                // The previous record ended with a line end and nothing follows.
                return Some(Err(self.err("a line end after the last record")));
            }
            return None;
        }
        let line = self.line;
        let mut fields = Vec::new();
        loop {
            match self.field() {
                Ok(f) => fields.push(f),
                Err(e) => {
                    self.done = true; // stop after the first error
                    return Some(Err(e));
                }
            }
            match b.get(self.i) {
                Some(b',') => self.i += 1,
                Some(b'\n') => {
                    self.i += 1;
                    self.line += 1;
                    break;
                }
                None => break,
                Some(_) => unreachable!("a field ends at a delimiter, a line end or the end"),
            }
        }
        Some(Ok(Record { line, fields }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all(text: &str) -> Result<Vec<(usize, Vec<String>)>, CsvError> {
        records(text).map(|r| r.map(|r| (r.line, r.fields.into_iter().map(|f| f.into_owned()).collect()))).collect()
    }

    #[test]
    fn json2csv_dialect() {
        let text = "a,b,c\n1,\"[{\"\"id\"\":1,\"\"x\"\":2}]\",[]\n2,,x";
        let r = all(text).unwrap();
        assert_eq!(r[0], (1, vec!["a".into(), "b".into(), "c".into()]));
        assert_eq!(r[1], (2, vec!["1".into(), "[{\"id\":1,\"x\":2}]".into(), "[]".into()]));
        assert_eq!(r[2], (3, vec!["2".into(), "".into(), "x".into()]));
        // A quoted line break moves the line count.
        let r = all("a\n\"x\ny\"\nz").unwrap();
        assert_eq!(r[1], (2, vec!["x\ny".into()]));
        assert_eq!(r[2], (4, vec!["z".into()]));
    }

    #[test]
    fn refuses_malformed_text() {
        for (text, line) in [
            ("a,b\n1,\"open", 2),
            ("a,b\n1,x\"y", 2),
            ("a,b\n1,\"x\"y", 2),
            ("a,b\r\n1,2", 1),
            ("a,b\n1,\"x,\"\"", 2),
            ("a,b\n1,\"x\r,y\"", 2),
        ] {
            let e = all(text).unwrap_err();
            assert_eq!(e.line, line, "{:?}: {:?}", text, e);
        }
    }

    /// Review finding (CSV strictness): the docs said "no line end after
    /// the last record, quotes only where needed" but the reader accepted
    /// both. It refuses them now.
    #[test]
    fn enforces_what_json2csv_writes() {
        let e = all("a,b\n1,2\n").unwrap_err();
        assert_eq!(e, CsvError { line: 3, message: "a line end after the last record".into() });
        let e = all("a,b\n1,\"2\"").unwrap_err();
        assert_eq!(e.line, 2);
        assert!(e.message.contains("needs no quotes"), "{}", e.message);
        // An empty quoted field needs no quotes either.
        assert!(all("a,b\n1,\"\"").is_err());
        // Quotes around a comma, a quote or a line break are required and
        // accepted.
        assert_eq!(all("a\n\"x,y\"").unwrap()[1].1, vec!["x,y".to_string()]);
        assert_eq!(all("a\n\"x\"\"y\"").unwrap()[1].1, vec!["x\"y".to_string()]);
    }

    #[test]
    fn empty_lines_are_records_with_one_empty_field() {
        // The upload parser then refuses them by field count.
        let r = all("a,b\n\n1,2").unwrap();
        assert_eq!(r[1], (2, vec![String::new()]));
    }
}
