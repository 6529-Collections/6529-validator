//! The update: what the newest signed release list this node holds says to
//! the running build ([`Verdict`]), and the states "Update now"'s download
//! reports ([`FetchState`]). The status carries both as the strings it
//! always has (`UpdateView.state`, `DownloadView.state`); a value a newer
//! release adds reads as `Unknown` here.

use serde::{Deserialize, Serialize};

/// `UpdateView.state`: what the held list says to this build.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Verdict {
    /// This build is the newest release it is offered.
    Current,
    /// A newer release is out (the quiet notice).
    Available,
    /// A newer release marked urgent is out, or this release is listed
    /// unsafe (a red banner on every page).
    Urgent,
    /// No signed list held yet, or a value this release doesn't know.
    #[default]
    #[serde(other)]
    Unknown,
}

impl Verdict {
    /// The verdict of a held list: `unsafe_listed`, this release is listed
    /// unsafe; `urgent`, a newer release marked urgent is offered; `newer`,
    /// a newer release is offered.
    pub fn of(unsafe_listed: bool, urgent: bool, newer: bool) -> Verdict {
        if unsafe_listed || urgent {
            Verdict::Urgent
        } else if newer {
            Verdict::Available
        } else {
            Verdict::Current
        }
    }

    /// The status's word for it.
    pub fn word(self) -> &'static str {
        match self {
            Verdict::Unknown => "UNKNOWN",
            Verdict::Current => "CURRENT",
            Verdict::Available => "AVAILABLE",
            Verdict::Urgent => "URGENT",
        }
    }
}

/// `DownloadView.state`: where "Update now"'s download is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum FetchState {
    /// The node is downloading the file.
    Downloading,
    /// Downloaded and checked against the signed list: ready to install.
    Ready,
    /// The download or its check failed.
    Failed,
    /// A value this release doesn't know.
    #[default]
    #[serde(other)]
    Unknown,
}

impl FetchState {
    /// The status's word for it.
    pub fn word(self) -> &'static str {
        match self {
            FetchState::Unknown => "UNKNOWN",
            FetchState::Downloading => "DOWNLOADING",
            FetchState::Ready => "READY",
            FetchState::Failed => "FAILED",
        }
    }
}

impl std::fmt::Display for Verdict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.word())
    }
}

impl std::fmt::Display for FetchState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.word())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_wire_strings_are_the_status_ones() {
        for (v, w) in [
            (Verdict::Unknown, "UNKNOWN"),
            (Verdict::Current, "CURRENT"),
            (Verdict::Available, "AVAILABLE"),
            (Verdict::Urgent, "URGENT"),
        ] {
            assert_eq!(serde_json::to_string(&v).unwrap(), format!("\"{w}\""));
            assert_eq!(serde_json::from_str::<Verdict>(&format!("\"{w}\"")).unwrap(), v);
            assert_eq!(v.word(), w);
        }
        for (v, w) in
            [(FetchState::Downloading, "DOWNLOADING"), (FetchState::Ready, "READY"), (FetchState::Failed, "FAILED")]
        {
            assert_eq!(serde_json::to_string(&v).unwrap(), format!("\"{w}\""));
            assert_eq!(serde_json::from_str::<FetchState>(&format!("\"{w}\"")).unwrap(), v);
        }
    }

    #[test]
    fn a_value_from_a_newer_release_reads_as_unknown() {
        assert_eq!(serde_json::from_str::<Verdict>("\"LATER\"").unwrap(), Verdict::Unknown);
        assert_eq!(serde_json::from_str::<FetchState>("\"PAUSED\"").unwrap(), FetchState::Unknown);
    }

    #[test]
    fn urgent_when_unsafe_or_urgent_whatever_else() {
        for u in [false, true] {
            for g in [false, true] {
                for n in [false, true] {
                    let v = Verdict::of(u, g, n);
                    assert_eq!(v == Verdict::Urgent, u || g, "{u} {g} {n}");
                    assert_eq!(v == Verdict::Available, !u && !g && n);
                    assert_ne!(v, Verdict::Unknown, "a held list always has a verdict");
                }
            }
        }
    }
}
