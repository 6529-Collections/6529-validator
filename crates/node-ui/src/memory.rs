//! What the page asks the node to remember for it, across browsers and
//! restarts: the day of the "You're in the record." moment the holder has
//! seen (UI-SPEC §5.7, "shown once"), and the theme Settings chose (B147:
//! the app's window forgot dark mode when it closed, and a page's own
//! storage belongs to its origin, which rc.8's port of its own changes once
//! on the upgrade), and the names Keys' Rename gives keys (rc.20: the
//! app's window runs the page in a private webview, so names kept in its
//! storage were gone when it closed), what the 6529 wallet's pages
//! remember of the holder's wallets (rule version 9: each wallet's
//! address, its passkeys' credential ids and public keys, names and saved
//! recipients), so another browser on this node finds them, and the names
//! the accounts on this computer go by (0.31.7, the family pack). Kept as
//! `ui/state.json` (0600) in the data directory; in memory only where
//! there is none (the grant page). Nothing here is secret: a day number, a
//! theme, the names the holder chose and public records; the page never
//! sends a private key or a recovery code.

use node_api::PortError;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Mutex;

/// The longest name, in characters (Keys' Rename box, `maxlength="40"`).
pub const NAME_CHARS: usize = 40;
/// The most names kept: 16 keys an authorization lists, with room for the
/// keys a computer had before.
pub const NAMES_KEPT: usize = 64;

/// The most bytes the wallets' record takes as JSON: a few wallets, each
/// with its passkeys, names and saved recipients, well inside a request's
/// 64 KiB.
pub const WALLETS_BYTES: usize = 32 * 1024;
/// The most wallets the record names, and in each the most signers and
/// saved recipients.
pub const WALLETS_KEPT: usize = 8;
pub const SIGNERS_KEPT: usize = 16;
pub const RECIPIENTS_KEPT: usize = 64;
/// The longest credential id, as text (WebAuthn's 1,023 bytes in base64url
/// or hex).
const CREDENTIAL_CHARS: usize = 2_048;
/// The recovery code's alphabet (Crockford's base 32), to refuse a name
/// that reads as one.
const CROCKFORD: &str = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Why the wallets' record wasn't kept.
#[derive(Debug)]
pub enum WalletsError {
    /// Not a JSON object, or larger than [`WALLETS_BYTES`]: the words say
    /// which.
    Invalid(&'static str),
    /// The data directory is not writable.
    Io(PortError),
}

/// Why a key's name wasn't kept.
#[derive(Debug)]
pub enum NameError {
    /// Not a key's code, a name too long or a control character: the words
    /// say which.
    Invalid(&'static str),
    /// A new name past [`NAMES_KEPT`]: the name is fine, there is no room
    /// (a browser importing its old names keeps it).
    Full,
    /// The data directory is not writable.
    Io(PortError),
}

/// A key's code as Keys shows it: the last 8 hex digits of its public
/// key, in lower case.
pub fn key_code_ok(code: &str) -> bool {
    code.len() == 8 && code.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The remembered state.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiState {
    /// The day of the first certificate whose moment the holder has seen.
    #[serde(default)]
    pub moment_seen: Option<u32>,
    /// Settings › Appearance › Theme: `light` or `dark`; none follows the
    /// device (B147).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub theme: Option<String>,
    /// The app window uses private storage. Keep its display language here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
    /// Keys' Rename: a name for a key, by its code (`9f3a2c71` to
    /// `Office PC`).
    #[serde(default)]
    pub key_names: BTreeMap<String, String>,
    /// The 6529 wallet's pages: what they remember of the holder's wallets
    /// (`{"wallets": [...]}`), kept as the page sent it; none until a page
    /// sends one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wallets: Option<serde_json::Value>,
    /// Whose `wallets` record it is: the address of the identity it was
    /// kept for, in lower case (0.31.7). With two or more identities here
    /// it is the first identity's; when another identity becomes first
    /// ([`UiMemory::own_wallets`]) the record moves to `identity_wallets`
    /// under this address, and the new first's comes up. None in a file a
    /// release before 0.31.7 wrote: the record is the first identity's then,
    /// and gets its address when it is first read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wallets_owner: Option<String>,
    /// The same record for each other identity this computer signs for (the
    /// family pack), by the identity's address in lower case, so each
    /// identity's pages show its own wallets. The first identity's is
    /// `wallets`, which a release before 0.31.7 reads too; such a release
    /// keeps none of these when it writes this file.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub identity_wallets: BTreeMap<String, serde_json::Value>,
    /// 0.31.7, the family pack: a name for each account this computer signs
    /// for, by its address in lower case (`0x…` to `Kids' wallet`), typed
    /// when it was added. Kept here only: the node never publishes it.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub account_names: BTreeMap<String, String>,
}

/// An identity this computer signs for, as the status lists it: the address
/// it is named by and every wallet of it, in lower case. The first in a
/// list is the first identity, the one the node names first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityHere {
    /// The address the identity is named by (the status's `address`).
    pub address: String,
    /// Every wallet of the identity, its address among them.
    pub wallets: Vec<String>,
}

impl IdentityHere {
    /// An identity named by `address` with `wallets`, in lower case.
    pub fn new(address: &str, wallets: &[String]) -> Self {
        let address = address.to_ascii_lowercase();
        let mut all: Vec<String> = wallets.iter().map(|w| w.to_ascii_lowercase()).collect();
        if !all.contains(&address) {
            all.push(address.clone());
        }
        IdentityHere { address, wallets: all }
    }

    /// Whether `a` is this identity's address or one of its wallets.
    pub fn holds(&self, a: &str) -> bool {
        self.wallets.iter().any(|w| w.eq_ignore_ascii_case(a))
    }
}

/// The wallets' records as owned by the identities `here`, the first the
/// first identity: the `wallets` record is the first identity's, under its
/// current address, and each other identity's record sits under its
/// current address. A record with no owner (from before 0.31.7) is the
/// first identity's. A record whose owner isn't the first identity any
/// more (the first was removed, or the node made another first) moves to
/// `identity_wallets` under its owner's address, and the first identity's
/// own record, if it has one, comes up into `wallets`. Nothing changes
/// while `here` is empty (the node doesn't know its identities yet).
pub fn owned(mut s: UiState, here: &[IdentityHere]) -> UiState {
    let Some(first) = here.first() else { return s };
    let address_of =
        |a: &str| here.iter().find(|i| i.holds(a)).map_or_else(|| a.to_ascii_lowercase(), |i| i.address.clone());
    match s.wallets_owner.clone() {
        None => {
            if s.wallets.is_some() {
                s.wallets_owner = Some(first.address.clone());
            }
        }
        Some(o) if first.holds(&o) => s.wallets_owner = Some(first.address.clone()),
        Some(o) => {
            if let Some(w) = s.wallets.take() {
                s.identity_wallets.insert(address_of(&o), w);
            }
            let k = s.identity_wallets.keys().find(|k| first.holds(k)).cloned();
            s.wallets = k.and_then(|k| s.identity_wallets.remove(&k));
            s.wallets_owner = s.wallets.as_ref().map(|_| first.address.clone());
        }
    }
    for id in &here[1..] {
        if !s.identity_wallets.contains_key(&id.address) {
            if let Some(k) = s.identity_wallets.keys().find(|k| id.holds(k)).cloned() {
                if let Some(w) = s.identity_wallets.remove(&k) {
                    s.identity_wallets.insert(id.address.clone(), w);
                }
            }
        }
    }
    s
}

/// A wallet address as an account name's key: `0x` and 40 hex digits, in
/// lower case; `None` for anything else.
pub fn account_key(address: &str) -> Option<String> {
    let a = address.trim();
    let hex = a.strip_prefix("0x").or_else(|| a.strip_prefix("0X"))?;
    (hex.len() == 40 && hex.bytes().all(|b| b.is_ascii_hexdigit())).then(|| format!("0x{}", hex.to_ascii_lowercase()))
}

/// A name as kept: trimmed, at most [`NAME_CHARS`] characters, no control
/// character; `None` for none or a blank one (forget it).
fn checked_name(name: Option<&str>) -> Result<Option<&str>, NameError> {
    let name = name.map(str::trim).filter(|n| !n.is_empty());
    if let Some(n) = name {
        if n.chars().count() > NAME_CHARS {
            return Err(NameError::Invalid("name: at most 40 characters"));
        }
        if n.chars().any(char::is_control) {
            return Err(NameError::Invalid("name: no control characters"));
        }
    }
    Ok(name)
}

/// The page's memory on this node.
#[derive(Debug)]
pub struct UiMemory {
    path: Option<PathBuf>,
    state: Mutex<UiState>,
}

impl UiMemory {
    /// Reads `path` when it holds a state; a missing or unreadable file is
    /// an empty state (the moment shows once more, nothing worse).
    pub fn open(path: Option<PathBuf>) -> Self {
        let state = path
            .as_ref()
            .and_then(|p| std::fs::read(p).ok())
            .and_then(|b| serde_json::from_slice::<UiState>(&b).ok())
            .unwrap_or_default();
        UiMemory { path, state: Mutex::new(state) }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, UiState> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The state now.
    pub fn get(&self) -> UiState {
        self.lock().clone()
    }

    /// Records the moment of `day` as seen. It only moves forward, so a
    /// stale tab can't bring an old moment back.
    ///
    /// # Errors
    ///
    /// The data directory is not writable.
    pub fn set_moment_seen(&self, day: u32) -> Result<UiState, PortError> {
        let mut s = self.lock();
        if s.moment_seen.is_some_and(|d| d >= day) {
            return Ok(s.clone());
        }
        let mut next = s.clone();
        next.moment_seen = Some(day);
        if let Some(p) = &self.path {
            let bytes = serde_json::to_vec(&next).map_err(|e| PortError::Io(e.to_string()))?;
            crate::write_private(p, &bytes)?;
        }
        *s = next;
        Ok(s.clone())
    }

    /// Records the theme: `light` or `dark`, or none to follow the device.
    ///
    /// # Errors
    ///
    /// The data directory is not writable.
    pub fn set_theme(&self, theme: Option<&str>) -> Result<UiState, PortError> {
        self.appearance(|next| next.theme = theme.map(str::to_string))
    }

    /// Keep the app's language between starts. None follows the device.
    pub(crate) fn set_language(&self, language: Option<&str>) -> Result<UiState, PortError> {
        self.appearance(|next| next.language = language.map(str::to_string))
    }

    fn appearance(&self, update: impl FnOnce(&mut UiState)) -> Result<UiState, PortError> {
        let mut s = self.lock();
        let mut next = s.clone();
        update(&mut next);
        if next == *s {
            return Ok(next);
        }
        if let Some(p) = &self.path {
            let bytes = serde_json::to_vec(&next).map_err(|e| PortError::Io(e.to_string()))?;
            crate::write_private(p, &bytes)?;
        }
        *s = next;
        Ok(s.clone())
    }

    /// Names the key whose code is `code`, or forgets its name when `name`
    /// is none or blank. The name is trimmed; a key's code, a name of at
    /// most [`NAME_CHARS`] characters with no control character, and at
    /// most [`NAMES_KEPT`] names.
    ///
    /// # Errors
    ///
    /// [`NameError::Invalid`] for a code or a name out of bounds;
    /// [`NameError::Full`] for a new name past [`NAMES_KEPT`];
    /// [`NameError::Io`] when the data directory is not writable.
    pub fn set_key_name(&self, code: &str, name: Option<&str>) -> Result<UiState, NameError> {
        if !key_code_ok(code) {
            return Err(NameError::Invalid("code: the key's 8 characters, 0-9 and a-f"));
        }
        let name = checked_name(name)?;
        let s = self.lock();
        let mut next = s.clone();
        match name {
            Some(n) => {
                if !next.key_names.contains_key(code) && next.key_names.len() >= NAMES_KEPT {
                    return Err(NameError::Full);
                }
                next.key_names.insert(code.to_string(), n.to_string());
            }
            None => {
                next.key_names.remove(code);
            }
        }
        self.keep(s, next)
    }

    /// 0.31.7, the family pack: names the account `address` goes by on this
    /// computer, or forgets its name when `name` is none or blank; checked
    /// as a key's name is, at most [`NAMES_KEPT`] of them.
    ///
    /// # Errors
    ///
    /// As [`Self::set_key_name`]'s, for an address that isn't `0x` and 40
    /// hex digits.
    pub fn set_account_name(&self, address: &str, name: Option<&str>) -> Result<UiState, NameError> {
        let Some(address) = account_key(address) else {
            return Err(NameError::Invalid("address: 0x and 40 hex digits"));
        };
        let name = checked_name(name)?;
        let s = self.lock();
        let mut next = s.clone();
        match name {
            Some(n) => {
                if !next.account_names.contains_key(&address) && next.account_names.len() >= NAMES_KEPT {
                    return Err(NameError::Full);
                }
                next.account_names.insert(address, n.to_string());
            }
            None => {
                next.account_names.remove(&address);
            }
        }
        self.keep(s, next)
    }

    /// Writes `next` and makes it the state, unless it is the state already.
    fn keep(&self, mut s: std::sync::MutexGuard<'_, UiState>, next: UiState) -> Result<UiState, NameError> {
        if next == *s {
            return Ok(next);
        }
        if let Some(p) = &self.path {
            let bytes = serde_json::to_vec(&next).map_err(|e| NameError::Io(PortError::Io(e.to_string())))?;
            crate::write_private(p, &bytes).map_err(NameError::Io)?;
        }
        *s = next;
        Ok(s.clone())
    }

    /// Keeps the wallets' record, a JSON object of at most
    /// [`WALLETS_BYTES`], in place of the last one; none forgets it.
    ///
    /// # Errors
    ///
    /// [`WalletsError::Invalid`] for a record that isn't an object or is
    /// too large; [`WalletsError::Io`] when the data directory is not
    /// writable.
    pub fn set_wallets(&self, wallets: Option<serde_json::Value>) -> Result<UiState, WalletsError> {
        Self::check_record(wallets.as_ref())?;
        let s = self.lock();
        let mut next = s.clone();
        if wallets.is_none() {
            next.wallets_owner = None;
        }
        next.wallets = wallets;
        self.keep_wallets(s, next)
    }

    /// [`UiMemory::set_wallets`] for the first identity, named by `owner`:
    /// the record and whose it is.
    ///
    /// # Errors
    ///
    /// As [`UiMemory::set_wallets`], and [`WalletsError::Invalid`] for an
    /// owner that isn't an address.
    pub fn set_wallets_of(&self, owner: &str, wallets: Option<serde_json::Value>) -> Result<UiState, WalletsError> {
        let Some(o) = account_key(owner) else {
            return Err(WalletsError::Invalid("identity: 0x and 40 hex digits"));
        };
        Self::check_record(wallets.as_ref())?;
        let s = self.lock();
        let mut next = s.clone();
        next.wallets_owner = wallets.as_ref().map(|_| o);
        next.wallets = wallets;
        self.keep_wallets(s, next)
    }

    /// The records as [`owned`] by the identities `here`, kept when that
    /// changes them: the first identity's record in `wallets`, each other
    /// one's under its address.
    ///
    /// # Errors
    ///
    /// [`WalletsError::Io`] when the data directory is not writable.
    pub fn own_wallets(&self, here: &[IdentityHere]) -> Result<UiState, WalletsError> {
        let s = self.lock();
        let next = owned(s.clone(), here);
        self.keep_wallets(s, next)
    }

    /// [`UiMemory::set_wallets`] for another identity this computer signs
    /// for than the first: its own record, by its address; none forgets it.
    ///
    /// # Errors
    ///
    /// As [`UiMemory::set_wallets`], and [`WalletsError::Invalid`] for an
    /// address that isn't one, or a new identity past [`IDENTITIES_KEPT`].
    pub fn set_identity_wallets(
        &self,
        identity: &str,
        wallets: Option<serde_json::Value>,
    ) -> Result<UiState, WalletsError> {
        let Some(id) = account_key(identity) else {
            return Err(WalletsError::Invalid("identity: 0x and 40 hex digits"));
        };
        Self::check_record(wallets.as_ref())?;
        let s = self.lock();
        let mut next = s.clone();
        match wallets {
            Some(w) => {
                if !next.identity_wallets.contains_key(&id) && next.identity_wallets.len() >= IDENTITIES_KEPT {
                    return Err(WalletsError::Invalid("identity: no room for another identity's wallets"));
                }
                next.identity_wallets.insert(id, w);
            }
            None => {
                next.identity_wallets.remove(&id);
            }
        }
        self.keep_wallets(s, next)
    }

    fn check_record(wallets: Option<&serde_json::Value>) -> Result<(), WalletsError> {
        if let Some(w) = wallets {
            if serde_json::to_vec(w).map(|b| b.len()).unwrap_or(usize::MAX) > WALLETS_BYTES {
                return Err(WalletsError::Invalid("wallets: at most 32 KiB"));
            }
            check_wallets(w).map_err(WalletsError::Invalid)?;
        }
        Ok(())
    }

    fn keep_wallets(&self, mut s: std::sync::MutexGuard<'_, UiState>, next: UiState) -> Result<UiState, WalletsError> {
        if next == *s {
            return Ok(next);
        }
        if let Some(p) = &self.path {
            let bytes = serde_json::to_vec(&next).map_err(|e| WalletsError::Io(PortError::Io(e.to_string())))?;
            crate::write_private(p, &bytes).map_err(WalletsError::Io)?;
        }
        *s = next;
        Ok(s.clone())
    }
}

/// The most other identities whose wallets' records are kept: as many as
/// names ([`NAMES_KEPT`]), far more than one computer signs for.
pub const IDENTITIES_KEPT: usize = NAMES_KEPT;

/// The wallets' record's one shape, public facts only (rule version 9):
///
/// ```text
/// {"wallets": [                                    at most 8
///   {"address": A, "handle"?: N | null, "name"?: N | null,
///    "signers"?: [                                 at most 16
///      {"keyType": 1 | 5 | 6, "keyAddress": A, "label"?: N, "contact"?: bool,
///       "createdMs"?: ms, keyType 6 only: "credentialId"?: C, "x"?: X,
///       "y"?: X, "rpId"?: R, "aaguid"?: G | null, "synced"?: bool}],
///    "recipients"?: [{"address": A, "name"?: N | null, "savedMs"?: ms}]}],  at most 64
///  "pending"?: {"address": A, "startedMs": ms} | null}
/// ```
///
/// A is `0x` and 40 hex digits; N at most 40 characters with no control
/// character, and not a recovery code or a key written out (16 or more of
/// the code's letters with a digit among them, or a run of 32 hex digits);
/// C base64url or `0x` hex; X `0x` and 1 to 64 hex digits, x and y
/// together a point of P-256, so a public key and never a secret; R an
/// rpId; G a UUID's hex digits and hyphens. "pending" is a wallet this
/// node started making and didn't finish: its address and when it started,
/// so every window of the node sees the same. Nothing else is kept: no
/// activity, no signed transaction, no code.
fn check_wallets(v: &Value) -> Result<(), &'static str> {
    let o =
        object(v, &["wallets", "pending"]).ok_or("wallets: {\"wallets\": [...], \"pending\"?: {...}}, nothing else")?;
    let list = o.get("wallets").and_then(Value::as_array).ok_or("wallets: a list")?;
    match o.get("pending") {
        None | Some(Value::Null) => {}
        Some(p) => {
            let p = object(p, &["address", "startedMs"]).ok_or("pending: address and startedMs only")?;
            need(address(p.get("address")), "pending's address: 0x and 40 hex digits")?;
            need(p.get("startedMs").is_some_and(Value::is_u64), "pending's startedMs: a time in ms")?;
        }
    }
    if list.len() > WALLETS_KEPT {
        return Err("wallets: at most 8");
    }
    for w in list {
        let w = object(w, &["address", "handle", "name", "signers", "recipients"])
            .ok_or("a wallet: address, handle, name, signers and recipients only")?;
        need(address(w.get("address")), "a wallet's address: 0x and 40 hex digits")?;
        for k in ["handle", "name"] {
            if let Some(n) = w.get(k).filter(|n| !n.is_null()) {
                name(n, "a wallet's handle and name")?;
            }
        }
        let signers = list_of(w.get("signers"), SIGNERS_KEPT, "a wallet's signers: a list of at most 16")?;
        for s in signers {
            signer(s)?;
        }
        let recipients = list_of(w.get("recipients"), RECIPIENTS_KEPT, "a wallet's recipients: a list of at most 64")?;
        for r in recipients {
            let r = object(r, &["address", "name", "savedMs"]).ok_or("a recipient: address, name and savedMs only")?;
            need(address(r.get("address")), "a recipient's address: 0x and 40 hex digits")?;
            match r.get("name") {
                None | Some(Value::Null) => {}
                Some(n) => name(n, "a recipient's name")?,
            }
            need(r.get("savedMs").is_none_or(Value::is_u64), "a recipient's savedMs: a time in ms")?;
        }
    }
    Ok(())
}

fn signer(s: &Value) -> Result<(), &'static str> {
    const PASSKEY: [&str; 6] = ["credentialId", "x", "y", "rpId", "aaguid", "synced"];
    const ANY: [&str; 5] = ["keyType", "keyAddress", "label", "contact", "createdMs"];
    let s = s
        .as_object()
        .filter(|o| o.keys().all(|k| ANY.contains(&k.as_str()) || PASSKEY.contains(&k.as_str())))
        .ok_or("a signer: keyType, keyAddress, label, contact, createdMs and a passkey's public fields only")?;
    let kt = s.get("keyType").and_then(Value::as_u64);
    need(matches!(kt, Some(1 | 5 | 6)), "a signer's keyType: 1, 5 or 6")?;
    need(address(s.get("keyAddress")), "a signer's keyAddress: 0x and 40 hex digits")?;
    if let Some(n) = s.get("label") {
        name(n, "a signer's label")?;
    }
    need(s.get("contact").is_none_or(Value::is_boolean), "a signer's contact: true or false")?;
    need(s.get("createdMs").is_none_or(Value::is_u64), "a signer's createdMs: a time in ms")?;
    if kt != Some(6) {
        return need(PASSKEY.iter().all(|k| !s.contains_key(*k)), "a passkey's fields on a signer that is no passkey");
    }
    need(
        s.get("credentialId").is_none_or(|c| c.as_str().is_some_and(credential_id)),
        "a passkey's credentialId: base64url or 0x hex",
    )?;
    match (s.get("x"), s.get("y")) {
        (None, None) => {}
        (Some(x), Some(y)) => {
            let (x, y) = (coordinate(x), coordinate(y));
            need(
                x.zip(y).is_some_and(|(x, y)| chain_tx::sig::is_p256_point(&x, &y)),
                "a passkey's x and y: a point of P-256, its public key",
            )?;
        }
        _ => return Err("a passkey's x and y: both or neither"),
    }
    need(
        s.get("rpId").is_none_or(|r| r.as_str().is_some_and(|r| chain_tx::sig::is_rp_id(r.as_bytes()))),
        "a passkey's rpId: a domain",
    )?;
    need(
        s.get("aaguid").is_none_or(|g| {
            g.is_null()
                || g.as_str().is_some_and(|g| {
                    (1..=36).contains(&g.len()) && g.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
                })
        }),
        "a passkey's aaguid: a UUID or null",
    )?;
    need(s.get("synced").is_none_or(Value::is_boolean), "a passkey's synced: true or false")
}

fn need(ok: bool, why: &'static str) -> Result<(), &'static str> {
    if ok {
        Ok(())
    } else {
        Err(why)
    }
}

/// `v` as an object whose keys are all among `keys`.
fn object<'a>(v: &'a Value, keys: &[&str]) -> Option<&'a serde_json::Map<String, Value>> {
    v.as_object().filter(|o| o.keys().all(|k| keys.contains(&k.as_str())))
}

/// An absent list as empty; a present one at most `most` long.
fn list_of<'a>(v: Option<&'a Value>, most: usize, why: &'static str) -> Result<&'a [Value], &'static str> {
    match v {
        None => Ok(Default::default()),
        Some(l) => l.as_array().filter(|l| l.len() <= most).map(Vec::as_slice).ok_or(why),
    }
}

fn address(v: Option<&Value>) -> bool {
    v.and_then(Value::as_str)
        .and_then(|s| s.strip_prefix("0x"))
        .is_some_and(|h| h.len() == 40 && h.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// A name, a label or a handle: plain words a person chose.
fn name(v: &Value, what: &'static str) -> Result<(), &'static str> {
    let n = v.as_str().ok_or(what)?;
    need(n.chars().count() <= NAME_CHARS && !n.chars().any(char::is_control), what)?;
    need(!secret_like(n), "a name that reads as a recovery code or a key: not kept")
}

/// Whether a name reads as a recovery code (with its spaces and hyphens
/// taken out, 16 or more characters of its alphabet, a digit among them)
/// or as a key written out (a run of 32 hex digits).
fn secret_like(n: &str) -> bool {
    let mut run = 0usize;
    for b in n.bytes() {
        run = if b.is_ascii_hexdigit() { run + 1 } else { 0 };
        if run >= 32 {
            return true;
        }
    }
    let t: String = n.chars().filter(|c| *c != ' ' && *c != '-').collect::<String>().to_ascii_uppercase();
    t.len() >= 16 && t.chars().all(|c| CROCKFORD.contains(c)) && t.chars().any(|c| c.is_ascii_digit())
}

fn credential_id(c: &str) -> bool {
    if let Some(h) = c.strip_prefix("0x") {
        return !h.is_empty() && h.len() <= CREDENTIAL_CHARS && h.bytes().all(|b| b.is_ascii_hexdigit());
    }
    (1..=CREDENTIAL_CHARS).contains(&c.len()) && c.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// `0x` and 1 to 64 hex digits, as 32 bytes big-endian.
fn coordinate(v: &Value) -> Option<[u8; 32]> {
    let h = v.as_str()?.strip_prefix("0x")?;
    if h.is_empty() || h.len() > 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    chain_tx::hash::unhex32(&format!("{h:0>64}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "0x5eed000000000000000000000000000000000001";
    const B: &str = "0x00000000000000000000000000000000000000b1";
    const C: &str = "0x00000000000000000000000000000000000000c1";
    const GX: &str = "0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296";
    const GY: &str = "0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";

    /// The UI's record as it keeps it: a wallet with this computer's
    /// passkey, the recovery code, a contact and a saved recipient.
    fn record() -> Value {
        serde_json::json!({ "wallets": [{
            "address": A,
            "handle": "holder",
            "signers": [
                { "keyType": 6, "keyAddress": A, "label": "This computer", "credentialId": "AQIDBA-_",
                  "x": GX, "y": GY, "rpId": "6529.io", "synced": true, "aaguid": null,
                  "createdMs": 1_764_720_000_000u64 },
                { "keyType": 5, "keyAddress": B, "label": "Recovery code" },
                { "keyType": 6, "keyAddress": C, "label": "My contact", "contact": true },
            ],
            "recipients": [{ "address": "0x00000000000000000000000000000000000000d1", "name": "Rent", "savedMs": 1u64 },
                           { "address": "0x00000000000000000000000000000000000000d2", "name": null }],
        }] })
    }

    /// The family pack: each other identity's record is its own, apart from
    /// the first's, which stays in `wallets`, where a release before 0.31.7
    /// reads it; forgetting one identity's leaves the others'.
    #[test]
    fn each_identity_keeps_its_own_wallets() {
        let dir = std::env::temp_dir().join(format!("ui-memory-identities-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("state.json");
        let m = UiMemory::open(Some(path.clone()));
        let mut second = record();
        second["wallets"][0]["address"] = serde_json::json!(B);
        second["wallets"][0]["handle"] = serde_json::json!("second");
        m.set_wallets(Some(record())).expect("the first's");
        let s = m.set_identity_wallets("0x00000000000000000000000000000000000000E2", Some(second.clone())).unwrap();
        assert_eq!(s.wallets, Some(record()), "the first's stays as it was");
        assert_eq!(s.identity_wallets.get("0x00000000000000000000000000000000000000e2"), Some(&second));
        assert_eq!(s.identity_wallets.len(), 1, "the first's isn't among the others'");
        // a release before 0.31.7 reads the first's record, and only it
        #[derive(serde::Deserialize)]
        struct Before {
            wallets: Option<Value>,
        }
        let before: Before = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(before.wallets, Some(record()));
        // a restart keeps both apart
        let again = UiMemory::open(Some(path.clone())).get();
        assert_eq!((again.wallets, again.identity_wallets.len()), (Some(record()), 1));
        let s = m.set_identity_wallets("0x00000000000000000000000000000000000000e2", None).unwrap();
        assert!(s.identity_wallets.is_empty() && s.wallets == Some(record()));
        assert!(matches!(m.set_identity_wallets("0x12", Some(record())), Err(WalletsError::Invalid(_))));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The family pack: the first identity's record goes by its owner, not by
    /// its place. Remove the first of two: the one left reads its own record
    /// and nothing of the first's, and the first's is kept under its own
    /// address, so it comes back with it. A record from before 0.31.7 has no
    /// owner and is the first identity's when first read.
    #[test]
    fn the_first_identitys_record_goes_by_its_owner() {
        const E1: &str = "0x00000000000000000000000000000000000000e1";
        const E2: &str = "0x00000000000000000000000000000000000000e2";
        const F2: &str = "0x00000000000000000000000000000000000000f2";
        let one = |a: &str| IdentityHere::new(a, &[]);
        // the second's own record: nothing in it is the first's
        let second = serde_json::json!({ "wallets": [{ "address": B, "handle": "second", "signers": [
            { "keyType": 5, "keyAddress": "0x00000000000000000000000000000000000000c2", "label": "Second's code" }] }] });
        let dir = std::env::temp_dir().join(format!("ui-memory-owner-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("state.json");
        // a file from before 0.31.7: the first's record, no owner
        std::fs::write(&path, serde_json::to_vec(&serde_json::json!({ "wallets": record() })).unwrap()).unwrap();
        let m = UiMemory::open(Some(path.clone()));
        let s = m.own_wallets(&[one(E1), one(E2)]).unwrap();
        assert_eq!(
            (s.wallets.as_ref(), s.wallets_owner.as_deref()),
            (Some(&record()), Some(E1)),
            "stamped with the first"
        );
        m.set_identity_wallets(E2, Some(second.clone())).unwrap();
        // Remove the first: the second is the one left (no list, its own account)
        let s = m.own_wallets(&[one(E2)]).unwrap();
        assert_eq!(s.wallets, Some(second.clone()), "the one left reads its own record");
        assert_eq!(s.wallets_owner.as_deref(), Some(E2));
        assert_eq!(s.identity_wallets.get(E1), Some(&record()), "the first's kept under its address");
        assert!(!s.identity_wallets.contains_key(E2), "the one left's isn't also among the others'");
        let words = serde_json::to_string(&s.wallets).unwrap();
        assert!(!words.contains(A) && !words.contains("\"holder\""), "nothing of the first's: {words}");
        // its next save keeps its own record, and the first's stays apart
        let mut changed = second.clone();
        changed["wallets"][0]["handle"] = serde_json::json!("second2");
        let s = m.set_wallets_of(E2, Some(changed.clone())).unwrap();
        assert_eq!((s.wallets, s.identity_wallets.get(E1)), (Some(changed.clone()), Some(&record())));
        // the node makes the first first again (remember): each moves back
        let s = m.own_wallets(&[one(E1), one(E2)]).unwrap();
        assert_eq!((s.wallets.as_ref(), s.wallets_owner.as_deref()), (Some(&record()), Some(E1)));
        assert_eq!(s.identity_wallets.get(E2), Some(&changed));
        // a restart reads the same, and a release before 0.31.7 reads the first's
        let again = UiMemory::open(Some(path.clone())).get();
        assert_eq!((again.wallets, again.wallets_owner.as_deref()), (Some(record()), Some(E1)));
        #[derive(serde::Deserialize)]
        struct Before {
            wallets: Option<Value>,
        }
        let before: Before = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(before.wallets, Some(record()));
        // the first named by another of its wallets: the same record, the
        // owner's address now; the second's record follows its new address
        let s = m
            .own_wallets(&[
                IdentityHere::new("0x00000000000000000000000000000000000000d1", &[E1.into()]),
                IdentityHere::new(F2, &[E2.into()]),
            ])
            .unwrap();
        assert_eq!(
            (s.wallets.as_ref(), s.wallets_owner.as_deref()),
            (Some(&record()), Some("0x00000000000000000000000000000000000000d1"))
        );
        assert_eq!((s.identity_wallets.get(F2), s.identity_wallets.len()), (Some(&changed), 1));
        // the first with no record of its own: none comes up
        let s = m.own_wallets(&[one(E2)]).unwrap();
        assert_eq!((s.wallets.as_ref(), s.wallets_owner.as_deref()), (None, None), "{s:?}");
        assert_eq!(s.identity_wallets.len(), 2, "neither record lost");
        // not known yet: nothing moves
        assert_eq!(owned(s.clone(), &[]), s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The record's one shape: public facts only. Each refusal leaves the
    /// record as it was.
    #[test]
    fn only_the_records_public_shape_is_kept() {
        let m = UiMemory::open(None);
        m.set_wallets(Some(record())).expect("the UI's record");
        let refused = |f: &dyn Fn(&mut Value)| {
            let mut r = record();
            f(&mut r);
            matches!(m.set_wallets(Some(r)), Err(WalletsError::Invalid(_)))
        };
        // anything beside the shape: the browser's activity, a signed
        // transaction held, a field at the top
        assert!(refused(&|r| r["helps"] = serde_json::json!([])));
        assert!(refused(&|r| r["wallets"][0]["activity"] = serde_json::json!([])));
        assert!(refused(&|r| r["wallets"][0]["held"] = serde_json::json!([{ "submit": { "signed": "0x01" } }])));
        assert!(refused(&|r| r["wallets"][0]["signers"][0]["privateKey"] = serde_json::json!("0x01")));
        assert!(refused(&|r| r["wallets"][0]["recipients"][0]["source"] = serde_json::json!("a payment")));
        // a name that reads as a recovery code or a key
        let code = serde_json::json!("7KQ2-M9XD-P4TA-HV3B-RW8C-F6NJ-Z1E5");
        assert!(refused(&|r| r["wallets"][0]["signers"][1]["label"] = code.clone()));
        assert!(refused(&|r| r["wallets"][0]["signers"][1]["label"] = serde_json::json!("7kq2m9xdp4tahv3b")));
        assert!(refused(&|r| r["wallets"][0]["recipients"][0]["name"] = serde_json::json!("ab".repeat(16))));
        assert!(refused(&|r| r["wallets"][0]["handle"] = serde_json::json!("x".repeat(41))));
        assert!(refused(&|r| r["wallets"][0]["handle"] = serde_json::json!("a\u{7}b")));
        // x and y a point of P-256, both or neither, so a scalar never fits
        assert!(refused(&|r| r["wallets"][0]["signers"][0]["y"] = serde_json::json!(GX)));
        assert!(refused(&|r| {
            r["wallets"][0]["signers"][0].as_object_mut().unwrap().remove("y");
        }));
        assert!(refused(&|r| r["wallets"][0]["signers"][0]["x"] = serde_json::json!("0x")));
        // a passkey's fields on the recovery code, a keyType, an address
        assert!(refused(&|r| r["wallets"][0]["signers"][1]["x"] = serde_json::json!(GX)));
        assert!(refused(&|r| r["wallets"][0]["signers"][1]["keyType"] = serde_json::json!(2)));
        assert!(refused(&|r| r["wallets"][0]["address"] = serde_json::json!("0x5eed")));
        assert!(refused(&|r| r["wallets"][0]["signers"][0]["rpId"] = serde_json::json!("Not A Domain")));
        assert!(refused(&|r| r["wallets"][0]["signers"][0]["credentialId"] = serde_json::json!("a b")));
        assert!(refused(&|r| r["wallets"] = serde_json::json!(vec![record()["wallets"][0].clone(); 9])));
        assert_eq!(m.get().wallets, Some(record()), "left as it was");
        // what passes: names people write, short coordinates, no lists
        let mut ok = record();
        ok["wallets"][0]["signers"][0]["label"] = serde_json::json!("Pixel 9 (2025)");
        ok["wallets"][0]["recipients"][0]["name"] = serde_json::json!("Mum's 2nd phone");
        ok["wallets"].as_array_mut().unwrap().push(serde_json::json!({ "address": A }));
        m.set_wallets(Some(ok)).expect("plain names and a bare wallet");
    }

    /// A wallet this node started making: its address and when, or null
    /// once done; nothing else of the sign-up.
    #[test]
    fn a_sign_up_in_progress_is_kept_as_its_address_and_start() {
        let m = UiMemory::open(None);
        let mut r = record();
        r["pending"] = serde_json::json!({ "address": A, "startedMs": 1_764_979_200_000u64 });
        assert_eq!(m.set_wallets(Some(r.clone())).unwrap().wallets.as_ref(), Some(&r), "kept and served back");
        let mut done = record();
        done["pending"] = Value::Null;
        m.set_wallets(Some(done)).expect("null once done");
        let refused = |p: Value| {
            let mut r = record();
            r["pending"] = p;
            matches!(m.set_wallets(Some(r)), Err(WalletsError::Invalid(_)))
        };
        assert!(refused(serde_json::json!({ "address": A, "startedMs": 1u64, "code": "x" })));
        assert!(refused(serde_json::json!({ "address": "0x5eed", "startedMs": 1u64 })));
        assert!(refused(serde_json::json!({ "address": A })));
        assert!(refused(serde_json::json!({ "address": A, "startedMs": "soon" })));
    }

    /// Rule version 9: the wallets' record survives a restart beside the
    /// names, is replaced whole, and null forgets it; only an object of at
    /// most 32 KiB is kept.
    #[test]
    fn the_wallets_record_is_kept_on_disk_and_checked() {
        let dir = std::env::temp_dir().join(format!("node-ui-wallets-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("ui").join("state.json");
        let m = UiMemory::open(Some(path.clone()));
        assert_eq!(m.get().wallets, None);
        m.set_key_name("9f3a2c71", Some("Office PC")).unwrap();
        let one = serde_json::json!({ "wallets": [{ "address": A, "handle": "mine" }] });
        assert_eq!(m.set_wallets(Some(one.clone())).unwrap().wallets.as_ref(), Some(&one), "the answer carries it");
        let again = UiMemory::open(Some(path.clone()));
        let kept = again.get();
        assert_eq!((kept.wallets.as_ref(), kept.key_names.len()), (Some(&one), 1), "kept on disk");
        let two = serde_json::json!({ "wallets": [] });
        again.set_wallets(Some(two.clone())).unwrap();
        assert_eq!(UiMemory::open(Some(path.clone())).get().wallets, Some(two), "replaced whole");
        // what is refused, and the record left as it was
        for bad in [serde_json::json!([1]), serde_json::json!("x"), serde_json::json!(5)] {
            assert!(matches!(again.set_wallets(Some(bad)), Err(WalletsError::Invalid(_))));
        }
        let big = serde_json::json!({ "wallets": [{ "address": A, "name": "x".repeat(WALLETS_BYTES) }] });
        assert!(matches!(again.set_wallets(Some(big)), Err(WalletsError::Invalid(_))));
        assert_eq!(again.get().wallets, Some(serde_json::json!({ "wallets": [] })));
        again.set_wallets(None).unwrap();
        let gone = UiMemory::open(Some(path)).get();
        assert_eq!((gone.wallets, gone.key_names.len()), (None, 1), "null forgets it, the names stay");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn the_moment_is_remembered_across_a_restart_and_only_moves_forward() {
        let dir = std::env::temp_dir().join(format!("node-ui-memory-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("ui").join("state.json");
        let m = UiMemory::open(Some(path.clone()));
        assert_eq!(m.get().moment_seen, None);
        m.set_moment_seen(20_759).unwrap();
        m.set_moment_seen(20_700).unwrap();
        assert_eq!(m.get().moment_seen, Some(20_759), "never back");
        let again = UiMemory::open(Some(path));
        assert_eq!(again.get().moment_seen, Some(20_759), "kept on disk");
        let mem = UiMemory::open(None);
        mem.set_moment_seen(5).unwrap();
        assert_eq!(mem.get().moment_seen, Some(5));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// B147: the theme survives the window closing and the node restarting,
    /// beside the moment, and "device" is none.
    #[test]
    fn the_theme_is_kept_on_disk_with_the_moment() {
        let dir = std::env::temp_dir().join(format!("node-ui-theme-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("ui").join("state.json");
        let m = UiMemory::open(Some(path.clone()));
        assert_eq!(m.get().theme, None, "the device's by default");
        m.set_moment_seen(20_759).unwrap();
        m.set_theme(Some("light")).unwrap();
        assert!(m.get().language.is_none());
        m.set_language(Some("fa-IR")).unwrap();
        let again = UiMemory::open(Some(path.clone()));
        assert_eq!((again.get().theme.as_deref(), again.get().moment_seen), (Some("light"), Some(20_759)));
        assert_eq!(again.get().language.as_deref(), Some("fa-IR"));
        again.set_language(None).unwrap();
        assert!(UiMemory::open(Some(path.clone())).get().language.is_none());
        again.set_theme(None).unwrap();
        assert_eq!(UiMemory::open(Some(path)).get().theme, None);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// rc.20: a key's name survives the app's window closing (its webview
    /// keeps no storage) and the node restarting, beside the theme; a blank
    /// name forgets it, and nothing but a key's code and a short plain name
    /// is kept.
    #[test]
    fn key_names_are_kept_on_disk_and_checked() {
        let dir = std::env::temp_dir().join(format!("node-ui-names-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("ui").join("state.json");
        let m = UiMemory::open(Some(path.clone()));
        assert!(m.get().key_names.is_empty());
        m.set_theme(Some("dark")).unwrap();
        m.set_key_name("9f3a2c71", Some("  Office PC ")).unwrap();
        m.set_key_name("0badc0de", Some("Old laptop")).unwrap();
        let again = UiMemory::open(Some(path.clone()));
        let s = again.get();
        assert_eq!(s.key_names.get("9f3a2c71").map(String::as_str), Some("Office PC"), "trimmed, kept on disk");
        assert_eq!(s.key_names.len(), 2);
        assert_eq!(s.theme.as_deref(), Some("dark"), "the theme stays beside them");
        again.set_key_name("0badc0de", Some("   ")).unwrap();
        again.set_key_name("9f3a2c71", None).unwrap();
        assert!(UiMemory::open(Some(path.clone())).get().key_names.is_empty(), "blank or none forgets");
        // what is refused, and the state left as it was
        let bad = |code: &str, name: &str| matches!(again.set_key_name(code, Some(name)), Err(NameError::Invalid(_)));
        assert!(bad("9F3A2C71", "x"), "upper case is not a key's code");
        assert!(bad("9f3a2c7", "x"));
        assert!(bad("9f3a2c7g", "x"));
        assert!(bad("../../x1", "x"));
        assert!(bad("9f3a2c71", &"x".repeat(41)));
        assert!(!bad("9f3a2c71", &"é".repeat(40)), "40 characters, not bytes");
        assert!(bad("9f3a2c71", "a\nb"));
        assert!(bad("9f3a2c71", "a\u{7}b"));
        assert!(UiMemory::open(Some(path.clone()))
            .get()
            .key_names
            .get("9f3a2c71")
            .is_some_and(|n| n.chars().count() == 40));
        for i in 0..(NAMES_KEPT - 1) {
            again.set_key_name(&format!("{i:08x}"), Some("n")).unwrap();
        }
        assert_eq!(again.get().key_names.len(), NAMES_KEPT);
        assert!(matches!(again.set_key_name("ffffffff", Some("one too many")), Err(NameError::Full)));
        again.set_key_name("9f3a2c71", Some("renamed")).expect("a kept name can change at the limit");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// 0.31.7, the family pack: an account's name is kept by its address in
    /// lower case, checked as a key's name is; a blank one forgets it.
    #[test]
    fn account_names_are_kept_by_address() {
        let dir = std::env::temp_dir().join(format!("node-ui-accounts-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("ui").join("state.json");
        let m = UiMemory::open(Some(path.clone()));
        let a = "0x00000000000000000000000000000000000000AA";
        m.set_account_name(a, Some(" Kids' wallet ")).unwrap();
        let s = UiMemory::open(Some(path.clone())).get();
        let low = "0x00000000000000000000000000000000000000aa";
        assert_eq!(s.account_names.get(low).map(String::as_str), Some("Kids' wallet"), "trimmed, by lower case");
        let bad = |ad: &str, name: &str| matches!(m.set_account_name(ad, Some(name)), Err(NameError::Invalid(_)));
        assert!(bad("0x00aa", "x"));
        assert!(bad("00000000000000000000000000000000000000aa", "x"), "0x first");
        assert!(bad(&format!("0x{}", "g".repeat(40)), "x"));
        assert!(bad(a, &"x".repeat(41)));
        assert!(bad(a, "a\nb"));
        // A later build's field beside them: the book reads, names kept (a
        // go-back to this build keeps them).
        let mut v = serde_json::to_value(UiMemory::open(Some(path.clone())).get()).unwrap();
        v.as_object_mut().unwrap().insert("a_field_of_a_later_build".into(), serde_json::json!([1]));
        std::fs::write(&path, v.to_string()).unwrap();
        let s = UiMemory::open(Some(path.clone())).get();
        assert_eq!(s.account_names.get(low).map(String::as_str), Some("Kids' wallet"), "read beside a later field");
        m.set_account_name(low, Some("  ")).unwrap();
        assert!(UiMemory::open(Some(path)).get().account_names.is_empty(), "blank forgets");
        let _ = std::fs::remove_dir_all(dir);
    }
}
