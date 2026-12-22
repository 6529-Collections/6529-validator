//! Values from the Windows registry, read through Windows' API: typed, never
//! a program's words (`reg query` and `ver` print words Windows translates,
//! in a console code page that garbles them; a Windows in Spanish says
//! "Versión"). None off Windows, or when the value isn't there.

/// A string value under `HKEY_LOCAL_MACHINE\key`.
#[cfg(windows)]
pub fn machine_string(key: &str, name: &str) -> Option<String> {
    windows_registry::LOCAL_MACHINE.open(key).and_then(|k| k.get_string(name)).ok()
}

/// A DWORD value under `HKEY_LOCAL_MACHINE\key`.
#[cfg(windows)]
pub fn machine_u32(key: &str, name: &str) -> Option<u32> {
    windows_registry::LOCAL_MACHINE.open(key).and_then(|k| k.get_u32(name)).ok()
}

/// A string value under `HKEY_LOCAL_MACHINE\key` (none off Windows).
#[cfg(not(windows))]
pub fn machine_string(_key: &str, _name: &str) -> Option<String> {
    None
}

/// A DWORD value under `HKEY_LOCAL_MACHINE\key` (none off Windows).
#[cfg(not(windows))]
pub fn machine_u32(_key: &str, _name: &str) -> Option<u32> {
    None
}

/// Where Windows keeps its version.
pub const CURRENT_VERSION: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";

/// Windows' version as `ver` printed it, "10.0.26100.2894", from the
/// registry's numbers (`CurrentMajorVersionNumber`,
/// `CurrentMinorVersionNumber`, `CurrentBuildNumber`, `UBR`), given how to
/// read them; None without the first three.
pub fn windows_version(
    u32_of: impl Fn(&str) -> Option<u32>,
    string_of: impl Fn(&str) -> Option<String>,
) -> Option<String> {
    let major = u32_of("CurrentMajorVersionNumber")?;
    let minor = u32_of("CurrentMinorVersionNumber")?;
    let build = string_of("CurrentBuildNumber")?;
    Some(match u32_of("UBR") {
        Some(ubr) => format!("{major}.{minor}.{}.{ubr}", build.trim()),
        None => format!("{major}.{minor}.{}", build.trim()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_version_is_read_from_numbers() {
        let u = |n: &str| match n {
            "CurrentMajorVersionNumber" => Some(10),
            "CurrentMinorVersionNumber" => Some(0),
            "UBR" => Some(2894),
            _ => None,
        };
        let s = |n: &str| (n == "CurrentBuildNumber").then(|| "26100".to_string());
        assert_eq!(windows_version(u, s).as_deref(), Some("10.0.26100.2894"));
        assert_eq!(windows_version(|_| None, s), None);
    }

    /// The registry of the Windows that runs the tests, read through the
    /// API: a version, whatever the language.
    #[cfg(windows)]
    #[test]
    fn this_windows_has_a_version() {
        let v = windows_version(|n| machine_u32(CURRENT_VERSION, n), |n| machine_string(CURRENT_VERSION, n)).unwrap();
        assert!(v.starts_with("10.0."), "{v}");
    }
}
