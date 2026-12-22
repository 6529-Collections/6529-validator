//! A release's full notes (`docs/releases-feed.md`, section 9).
//!
//! The notes are a file among the release's files, [`NOTES_FILE`], so the
//! list's size and SHA-256 vouch for them as for every other file. The list
//! carries no text of its own for them: it must fit one gossip message (56
//! KiB), and one release's notes can be several KB. The release's `notes`
//! stay its summary.
//!
//! A validator fetches the file from beside the release's other files,
//! checks it with [`check`], and shows it on its page as a plain subset of
//! Markdown: headings, paragraphs, lists, bold, code and `https://` links.

use crate::feed::{Release, ReleaseFile};
use sha2::{Digest, Sha256};

/// The notes file's name among a release's files.
pub const NOTES_FILE: &str = "NOTES.md";

/// The most bytes a notes file may have. A release that lists a larger one
/// shows its summary only.
pub const MAX_NOTES_BYTES: u64 = 65_536;

/// Why a notes file is not shown.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NotesError {
    /// The list gives it more than [`MAX_NOTES_BYTES`].
    TooLarge(u64),
    /// Not the size the list gives.
    Size {
        /// Bytes received.
        got: u64,
        /// Bytes the list gives.
        listed: u64,
    },
    /// Not the SHA-256 the list gives.
    Sha256,
    /// Not UTF-8.
    Utf8,
    /// A character a page or a terminal must not be handed (see
    /// [`refused`]), as its code point.
    Character(u32),
}

impl std::fmt::Display for NotesError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NotesError::TooLarge(n) => write!(
                f,
                "the release list gives them as {} bytes, more than the {} this validator reads",
                grouped(*n),
                grouped(MAX_NOTES_BYTES)
            ),
            NotesError::Size { got, listed } => write!(
                f,
                "they were {} bytes, not the {} that 6529's release list says",
                grouped(*got),
                grouped(*listed)
            ),
            NotesError::Sha256 => f.write_str("their SHA-256 doesn't match 6529's release list"),
            NotesError::Utf8 => f.write_str("they aren't UTF-8 text"),
            NotesError::Character(c) => {
                write!(f, "they hold the character U+{c:04X}, which this validator doesn't show")
            }
        }
    }
}

impl std::error::Error for NotesError {}

/// `n` with a comma between each group of three digits: `65,536`.
fn grouped(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// The notes file `r` lists, if any.
pub fn file_of(r: &Release) -> Option<&ReleaseFile> {
    r.files.iter().find(|f| f.name == NOTES_FILE)
}

/// A character the notes may not hold: a control character other than a
/// line break or a tab (a carriage return included: line breaks are LF
/// only), the Unicode line and paragraph separators (a page's scripts read
/// them as line breaks), a byte-order mark, or a direction embedding,
/// override or isolate, which can make text read in another order than it
/// is written.
pub fn refused(c: char) -> bool {
    (c.is_control() && c != '\n' && c != '\t')
        || matches!(c, '\u{2028}' | '\u{2029}' | '\u{feff}')
        || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// Checks `bytes` against the list's entry `file`: at most
/// [`MAX_NOTES_BYTES`], its size and SHA-256 exactly, UTF-8 without a
/// [`refused`] character. Returns the text.
///
/// # Errors
///
/// The first check it fails.
pub fn check<'a>(bytes: &'a [u8], file: &ReleaseFile) -> Result<&'a str, NotesError> {
    if file.size > MAX_NOTES_BYTES {
        return Err(NotesError::TooLarge(file.size));
    }
    let got = bytes.len() as u64;
    if got != file.size {
        return Err(NotesError::Size { got, listed: file.size });
    }
    if crate::hex(&Sha256::digest(bytes)) != file.sha256 {
        return Err(NotesError::Sha256);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| NotesError::Utf8)?;
    if let Some(c) = text.chars().find(|c| refused(*c)) {
        return Err(NotesError::Character(u32::from(c)));
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::feed::tests::release;

    const TEXT: &str = "# 6529 validator 0.1.0-rc.13\n\n## Fixed\n\n- **Alerts** end when\n  they should.\n\tA tab.\n";

    fn entry(bytes: &[u8]) -> ReleaseFile {
        ReleaseFile { name: NOTES_FILE.into(), size: bytes.len() as u64, sha256: crate::hex(&Sha256::digest(bytes)) }
    }

    #[test]
    fn a_file_that_matches_its_entry_is_its_text() {
        let b = TEXT.as_bytes();
        assert_eq!(check(b, &entry(b)), Ok(TEXT));
    }

    /// Every one-byte change to a file is refused: the size and SHA-256
    /// are the list's, so nothing else is shown.
    #[test]
    fn any_one_byte_change_is_refused() {
        let b = TEXT.as_bytes();
        let e = entry(b);
        for i in 0..b.len() {
            for x in [0x01u8, 0x20, 0x80, 0xff] {
                let mut c = b.to_vec();
                c[i] ^= x;
                assert!(check(&c, &e).is_err(), "byte {i} ^ {x:#04x}");
            }
        }
        let mut longer = b.to_vec();
        longer.push(b'\n');
        assert_eq!(check(&longer, &e), Err(NotesError::Size { got: e.size + 1, listed: e.size }));
        assert_eq!(check(&b[..b.len() - 1], &e), Err(NotesError::Size { got: e.size - 1, listed: e.size }));
    }

    #[test]
    fn text_a_page_must_not_be_handed_is_refused_even_when_listed() {
        for (bad, code) in [
            ("a\r\nb", 0x0d),
            ("a\u{1b}[31m red", 0x1b),
            ("nul\u{0}", 0),
            ("\u{feff}# Notes", 0xfeff),
            ("abc \u{202e}cba", 0x202e),
            ("\u{2066}isolate\u{2069}", 0x2066),
            ("del\u{7f}", 0x7f),
            ("c1\u{85}", 0x85),
            ("line\u{2028}separator", 0x2028),
            ("paragraph\u{2029}separator", 0x2029),
        ] {
            assert_eq!(check(bad.as_bytes(), &entry(bad.as_bytes())), Err(NotesError::Character(code)), "{bad:?}");
        }
        let latin1 = b"caf\xe9";
        assert_eq!(check(latin1, &entry(latin1)), Err(NotesError::Utf8));
        // Marks that only steer a neutral character stay.
        let marks = "a\u{200e}b\u{200f}c";
        assert!(check(marks.as_bytes(), &entry(marks.as_bytes())).is_ok());
    }

    #[test]
    fn a_file_listed_too_large_is_never_read() {
        let mut e = entry(TEXT.as_bytes());
        e.size = MAX_NOTES_BYTES + 1;
        assert_eq!(check(TEXT.as_bytes(), &e), Err(NotesError::TooLarge(MAX_NOTES_BYTES + 1)));
        let full = vec![b'x'; usize::try_from(MAX_NOTES_BYTES).unwrap()];
        assert!(check(&full, &entry(&full)).is_ok());
    }

    #[test]
    fn the_notes_file_is_found_by_its_exact_name() {
        let mut r = release("0.1.0-rc.13", crate::feed::TEST, 13);
        assert_eq!(file_of(&r), None);
        r.files.push(ReleaseFile { name: "notes.md".into(), ..entry(b"x") });
        assert_eq!(file_of(&r), None);
        r.files.push(entry(b"x"));
        assert_eq!(file_of(&r).map(|f| f.name.as_str()), Some(NOTES_FILE));
    }

    #[test]
    fn the_words_say_what_is_wrong() {
        assert_eq!(NotesError::Sha256.to_string(), "their SHA-256 doesn't match 6529's release list");
        assert_eq!(
            NotesError::Size { got: 3, listed: 4 }.to_string(),
            "they were 3 bytes, not the 4 that 6529's release list says"
        );
        assert_eq!(
            NotesError::Character(0x1b).to_string(),
            "they hold the character U+001B, which this validator doesn't show"
        );
        assert_eq!(MAX_NOTES_BYTES, 65_536, "the words say 65,536");
        assert_eq!(
            NotesError::TooLarge(70_000).to_string(),
            "the release list gives them as 70,000 bytes, more than the 65,536 this validator reads"
        );
        assert_eq!(
            NotesError::Size { got: 1_234_567, listed: 999 }.to_string(),
            "they were 1,234,567 bytes, not the 999 that 6529's release list says"
        );
    }
}
