// The Windows version of a release's programs (packaging/README.md,
// "Windows upgrades"). crates/validator/build.rs and crates/app/build.rs include this
// file (`include!`, so it holds no inner doc comment) and write the version
// into validator.exe's and validator-app.exe's version resources;
// crates/validator/tests/windows_version.rs runs its tests;
// packaging/scripts/icons.py checks a built program against the same rule.

/// The value of `pub const RELEASE: &str = "...";` in node-api's source
/// (crates/node-api/src/lib.rs): the release's name, `0.1.0-rc.10`. Build
/// scripts read it there because they can't link node-api.
pub fn release_of(source: &str) -> Option<&str> {
    let line = source.lines().find_map(|l| l.trim().strip_prefix("pub const RELEASE: &str = \""))?;
    let value = line.split('"').next()?;
    (!value.is_empty() && value.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')).then_some(value)
}

/// The numeric version a release's Windows programs carry,
/// `major.minor.patch.0`: the same for every candidate of a version and for
/// the release itself (0.1.0.0 for 0.1.0-rc.10 and for 0.1.0). From rc.27
/// each release is a plain number and carries its own (0.27.0.0 for
/// 0.27.0). The release's name goes in the version's strings, FileVersion
/// and ProductVersion (`0.1.0-rc.10`), which the file's Properties show.
///
/// Windows Installer compares the numeric file version. rc.10 first gave
/// each candidate its own (0.1.0.10). An older release's installer run
/// over it (the update's Go back, or an older Setup.exe run by hand) found
/// the installed validator.exe of a higher version while costing, before
/// it removed the newer release. It then left its own program's component
/// out, and stopped with "Error 2753: The File 'ValidatorExe' is not marked
/// for installation" (exit 1603). Older installers decide that, and they
/// can't change, so every candidate keeps 0.1.0.0, as up to rc.9. The case
/// rc.10's numbers were for (Setup.exe exiting 3010 with a held old
/// program beside the new release.json) needs another fix.
///
/// The release must be major.minor.patch or major.minor.patch-rc.N (N from
/// 1), each number within Windows' 16 bits. Anything else is refused, which
/// stops the build.
pub fn file_version(release: &str) -> Result<[u16; 4], String> {
    let number = |s: &str| -> Option<u16> {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        s.parse().ok()
    };
    let (core, candidate) = match release.split_once("-rc.") {
        Some((core, n)) => (core, Some(n)),
        None => (release, None),
    };
    let mut parts = core.split('.').map(number);
    let (Some(Some(major)), Some(Some(minor)), Some(Some(patch)), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(format!("release {release:?} is not major.minor.patch or major.minor.patch-rc.N"));
    };
    match candidate.map(number) {
        None | Some(Some(1..)) => Ok([major, minor, patch, 0]),
        Some(_) => Err(format!("release {release:?}: a candidate's number runs from 1 to 65535")),
    }
}

/// `a.b.c.d`, as the version resource's FileVersion string and Windows'
/// own tools write it.
pub fn dotted([a, b, c, d]: [u16; 4]) -> String {
    format!("{a}.{b}.{c}.{d}")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every candidate of a version, and the release, carry the same
    /// numeric version, as up to rc.9: an older release's installer must
    /// find the installed programs no newer than its own.
    #[test]
    fn every_candidate_and_its_release_carry_one_numeric_version() {
        for release in ["0.1.0-rc.1", "0.1.0-rc.9", "0.1.0-rc.10", "0.1.0-rc.1000", "0.1.0"] {
            assert_eq!(file_version(release), Ok([0, 1, 0, 0]), "{release}");
        }
        assert_eq!(file_version("1.2.3-rc.4"), Ok([1, 2, 3, 0]));
        assert_eq!(dotted([0, 1, 0, 0]), "0.1.0.0");
    }

    /// From rc.27 a release is a plain number: its programs carry it, above
    /// every 0.1.0 candidate's.
    #[test]
    fn a_plain_numbered_release_carries_its_own_number() {
        assert_eq!(file_version("0.27.0"), Ok([0, 27, 0, 0]));
        assert_eq!(file_version("0.28.0"), Ok([0, 28, 0, 0]));
        assert_eq!(dotted([0, 27, 0, 0]), "0.27.0.0");
        assert!(file_version("0.27.0").unwrap() > file_version("0.1.0-rc.26").unwrap());
        // A hotfix between trains, 0.27.1: above 0.27.0, so Windows
        // Installer replaces its programs, and below the next train's.
        let hotfix = file_version("0.27.1").unwrap();
        assert_eq!((hotfix, dotted(hotfix)), ([0, 27, 1, 0], "0.27.1.0".to_string()));
        assert!(file_version("0.27.0").unwrap() < hotfix && hotfix < file_version("0.28.0").unwrap());
    }

    #[test]
    fn anything_else_is_refused() {
        for bad in [
            "",
            "0.1",
            "0.1.0.4",
            "0.1.0-rc.0",
            "0.1.0-rc.65536",
            "0.1.0-rc.",
            "0.1.0-rc.+1",
            "0.1.0-beta.1",
            "0.1.0-rc.1-rc.2",
            "0.1.65536",
            "0.+1.0",
            "v0.1.0",
        ] {
            assert!(file_version(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn the_release_is_read_from_node_apis_source() {
        let source = "/// The release's name.\npub const RELEASE: &str = \"0.1.0-rc.10\";\n";
        assert_eq!(release_of(source), Some("0.1.0-rc.10"));
        assert_eq!(release_of("pub const RELEASE: &str = \"\";"), None);
        assert_eq!(release_of("pub const RELEASE: &str = \"0.1.0 rc\";"), None);
        assert_eq!(release_of("pub const VERSION: &str = \"0.1.0\";"), None);
    }

    /// The build scripts would stop on a release the rule refuses: checked
    /// here on every system, not only in a Windows build.
    #[test]
    fn this_source_names_a_release_with_a_file_version() {
        let release = release_of(include_str!("../node-api/src/lib.rs")).expect("node-api names its RELEASE");
        let [major, minor, patch, _] = file_version(release).unwrap_or_else(|e| panic!("{e}"));
        assert!(release.starts_with(&format!("{major}.{minor}.{patch}")), "{release}");
    }
}
