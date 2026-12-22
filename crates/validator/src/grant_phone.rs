//! `validator grant phone`: the authorization signed with the wallet on a
//! phone, from a terminal alone. A cloud server or a Raspberry Pi has no
//! browser, and the SSH tunnel to the validator's page was the hardest
//! setup step for holders who never ran anything remotely. Here an SSH
//! session, AWS Session Manager or a provider's browser console is enough.
//!
//! The command drafts as `validator grant draft` does ([`grant::draft`]),
//! prints the link to 6529.io's signing page with the draft in its fragment
//! exactly as the page's Use your phone makes it (grant.js `draftLink`,
//! format 1), as a QR code too, and the key codes to check on the phone.
//! Then it takes the signature back by paste and imports it as `validator
//! grant import` does ([`grant::import`]). The validator never contacts
//! 6529.io: the link is only printed.

use crate::api_client::Api;
use crate::cli::Parsed;
use crate::common::{self, Fail, Loaded, Res};
use crate::grant::{self, DraftFile, Imported};
use node_api::{DataDir, NetworkParams, B32};
use protocol::grants::SHARE_MAX;
use protocol::schema::GRANT_KEYS_MAX;
use std::io::{BufRead, IsTerminal, Write};
use std::path::Path;

/// 6529.io's signing page, as grant.js's `SIGN_AT` (a test holds them
/// equal). Printed, never fetched.
pub const SIGN_AT: &str = "https://6529.io/validator/authorize";

/// The link's format: grant.js `draftBytes`'s first byte.
const FORMAT: u8 = 1;

/// The most keys whose link is drawn as a QR code, as grant.js's
/// `QR_MAX_KEYS`: past it the code is too dense to scan off a screen.
pub const QR_MAX_KEYS: usize = 4;

/// A terminal's width when the system doesn't say. Every code of up to
/// [`QR_MAX_KEYS`] keys fits it, and 40 lines (a test holds it).
pub const COLUMNS_ASSUMED: usize = 80;

/// Pastes asked for before the command gives up.
const TRIES: usize = 3;

/// What the link carries: the draft's fields, in format 1's order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fields {
    /// The EIP-712 domain's salt (`registryDomain`).
    pub salt: B32,
    /// The signing wallet.
    pub account: keys::Address,
    /// `authVersion`.
    pub auth_version: u64,
    /// `refBlockNumber`.
    pub ref_block_number: u64,
    /// `refBlockHash`.
    pub ref_block_hash: B32,
    /// Each key in grant order: its public key, its share, and whether this
    /// computer holds it.
    pub keys: Vec<([u8; 48], u16, bool)>,
}

impl Fields {
    /// A draft's fields.
    ///
    /// # Errors
    ///
    /// A malformed draft file.
    pub fn of(d: &DraftFile) -> Res<Self> {
        let mut ks = Vec::with_capacity(d.keys.len());
        for k in &d.keys {
            let pk = keys::hex::decode_fixed::<48>(k.pubkey.trim())
                .map_err(|e| Fail::failed(format!("key {}: {e}", common::short_hex(&k.key_id))))?;
            ks.push((pk, k.share, k.local));
        }
        Ok(Fields {
            salt: common::parse_b32(&d.registry_domain, "registryDomain")?,
            account: d.account()?,
            auth_version: d.auth_version,
            ref_block_number: d.ref_block_number,
            ref_block_hash: common::parse_b32(&d.ref_block_hash, "refBlockHash")?,
            keys: ks,
        })
    }

    /// Format 1, big-endian (grant.js `draftBytes`): the format; the
    /// network, 0 for the 6529 network's salt, else 1 and the 32-byte salt;
    /// the account (20); `authVersion` and `refBlockNumber` as unsigned
    /// LEB128; `refBlockHash` (32); the number of keys; a u16 with bit i set
    /// for this computer's keys; then each key's public key (48) and share
    /// (u16).
    ///
    /// # Errors
    ///
    /// More than 16 keys, or a share outside 1 to 10,000: no link, as the
    /// page makes none.
    pub fn bytes(&self) -> Result<Vec<u8>, String> {
        if self.keys.len() > GRANT_KEYS_MAX {
            return Err(format!(
                "an authorization lists at most {GRANT_KEYS_MAX} keys, and this one lists {}",
                self.keys.len()
            ));
        }
        if let Some((_, share, _)) = self.keys.iter().find(|(_, s, _)| !(1..=SHARE_MAX).contains(s)) {
            return Err(format!("a share is 1 to {SHARE_MAX}, and one is {share}"));
        }
        let mut out = vec![FORMAT];
        if self.salt == keys::provisional::registry_domain() {
            out.push(0);
        } else {
            out.push(1);
            out.extend_from_slice(&self.salt);
        }
        out.extend_from_slice(&self.account.0);
        leb128(self.auth_version, &mut out);
        leb128(self.ref_block_number, &mut out);
        out.extend_from_slice(&self.ref_block_hash);
        // At most 16 keys (above): the count fits a byte and the mask a u16.
        out.push(self.keys.len() as u8);
        let mask = self.keys.iter().enumerate().filter(|(_, k)| k.2).fold(0u16, |m, (i, _)| m | (1 << i));
        out.extend_from_slice(&mask.to_be_bytes());
        for (pubkey, share, _) in &self.keys {
            out.extend_from_slice(pubkey);
            out.extend_from_slice(&share.to_be_bytes());
        }
        Ok(out)
    }

    /// The link to 6529.io's signing page: [`SIGN_AT`], `#`, and the bytes
    /// in base64url without padding (grant.js `draftLink`).
    ///
    /// # Errors
    ///
    /// As [`Fields::bytes`].
    pub fn link(&self) -> Result<String, String> {
        Ok(format!("{SIGN_AT}#{}", base64url(&self.bytes()?)))
    }

    /// What to check on the phone before signing, as the page says it
    /// (grant.js `phoneSign`): every key code in order, this computer's
    /// marked.
    pub fn check_line(&self) -> String {
        let code = |pk: &[u8; 48]| node_api::hex::key_code(pk);
        match self.keys.as_slice() {
            [] => CHECK_NONE.into(),
            [(pk, _, true)] => format!("{CHECK_ONE}{}.", code(pk)),
            ks => {
                let names: Vec<String> = ks
                    .iter()
                    .map(|(pk, _, mine)| if *mine { format!("{}{CHECK_MINE}", code(pk)) } else { code(pk) })
                    .collect();
                let list = match names.split_last() {
                    Some((last, rest)) if !rest.is_empty() => format!("{} and {last}", rest.join(", ")),
                    _ => names.concat(),
                };
                let end = if ks.len() > 1 { CHECK_ORDER } else { "." };
                format!("{CHECK_LIST}{list}{end}")
            }
        }
    }
}

// The page's words for what to check on the phone (grant.js `phoneSign`;
// a test finds each there).
const CHECK_NONE: &str = "Sign only if your phone shows an empty list of keys.";
const CHECK_ONE: &str = "Sign only if your phone shows this computer's key ";
const CHECK_LIST: &str = "Sign only if your phone lists ";
const CHECK_MINE: &str = " (this computer)";
const CHECK_ORDER: &str = ", in that order.";

/// `v` as unsigned LEB128: seven bits a byte, low first, the high bit set
/// on every byte but the last.
fn leb128(mut v: u64, out: &mut Vec<u8>) {
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(b);
            return;
        }
        out.push(b | 0x80);
    }
}

/// Base64 with `-` and `_` for `+` and `/`, and no `=` padding.
fn base64url(bytes: &[u8]) -> String {
    common::base64(bytes).replace('+', "-").replace('/', "_").trim_end_matches('=').to_string()
}

/// The terminal the offer is drawn on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Screen {
    /// Its width: the terminal's when the system says, else
    /// [`COLUMNS_ASSUMED`].
    pub columns: usize,
    /// Its height, when the system says.
    pub rows: Option<usize>,
    /// Whether to set the QR code's colors, white on black, so it reads on
    /// a light theme too.
    pub color: bool,
}

impl Screen {
    /// Standard output's.
    fn of_stdout() -> Self {
        let tty = std::io::stdout().is_terminal();
        let (columns, rows) = if tty { term_size() } else { (None, None) };
        let env = |k: &str| std::env::var(k).ok();
        Screen {
            columns: columns.unwrap_or(COLUMNS_ASSUMED),
            rows,
            // Windows' console prints color codes as text unless a program
            // turns them on.
            color: !cfg!(windows) && color(tty, env("TERM").as_deref(), env("NO_COLOR").as_deref()),
        }
    }
}

/// Whether a terminal gets the QR code's colors: not a pipe or a file, not
/// a dumb terminal, and not with `NO_COLOR` set (no-color.org).
fn color(tty: bool, term: Option<&str>, no_color: Option<&str>) -> bool {
    tty && term != Some("dumb") && no_color.is_none_or(str::is_empty)
}

/// The width and the height of the terminal standard output writes to,
/// each when the system says.
#[cfg(unix)]
#[allow(unsafe_code)]
fn term_size() -> (Option<usize>, Option<usize>) {
    let mut ws = libc::winsize { ws_row: 0, ws_col: 0, ws_xpixel: 0, ws_ypixel: 0 };
    // SAFETY: TIOCGWINSZ writes one `winsize` into the struct it is handed,
    // which outlives the call; it only reads the descriptor.
    let r = unsafe { libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut ws) };
    let known = |n: u16| (r == 0 && n > 0).then_some(usize::from(n));
    (known(ws.ws_col), known(ws.ws_row))
}

#[cfg(not(unix))]
fn term_size() -> (Option<usize>, Option<usize>) {
    (None, None)
}

/// The link as a terminal QR code ([`grant::qr_text`]) when the draft has
/// at most [`QR_MAX_KEYS`] keys and the code fits the screen with the
/// question below it; else the line that says why there is none.
pub fn link_qr(link: &str, keys: usize, screen: Screen) -> Result<String, String> {
    if keys > QR_MAX_KEYS {
        return Err(format!(
            "No QR code: with more than {QR_MAX_KEYS} keys it would be too dense for a phone to read."
        ));
    }
    let q = grant::qr_text(link).map_err(|_| "No QR code: the link is too long for one.".to_string())?;
    let width = q.lines().map(|l| l.chars().count()).max().unwrap_or(0);
    // Below the code, a blank line and the question.
    let height = q.lines().count() + 2;
    let again = "run the command again; the link above works too.";
    if width > screen.columns {
        return Err(format!(
            "No QR code: this window is {} columns wide, and the code needs {width}. Make it wider and {again}",
            screen.columns
        ));
    }
    if let Some(rows) = screen.rows.filter(|r| height > *r) {
        return Err(format!(
            "No QR code: this window is {rows} lines tall, and the code needs {height}. Make it taller and {again}"
        ));
    }
    if !screen.color {
        return Ok(q);
    }
    // Bright white on black, whatever the terminal's theme.
    Ok(q.lines().map(|l| format!("\x1b[97;40m{l}\x1b[0m\n")).collect())
}

/// What the command prints before it asks for the signature: the draft,
/// what to do with the link on its own line, the key codes to check, and
/// last the QR code (or why there is none), right above the question, so
/// the window shows all of it.
pub fn offer(d: &DraftFile, f: &Fields, link: &str, note: Option<&str>, screen: Screen) -> String {
    let mut s = format!("Authorization #{} for {} is drafted.\n", d.auth_version, d.account);
    if f.keys.is_empty() {
        s.push_str("It lists no key: once signed, none of this wallet's validator keys count.\n");
    }
    if let Some(n) = note {
        s.push_str(n);
        s.push('\n');
    }
    let qr = link_qr(link, f.keys.len(), screen);
    s.push_str(if qr.is_ok() {
        "\nScan the QR code below with your phone. If your phone can't read it, open this link on any device \
         whose wallet holds this account:\n"
    } else {
        "\nOpen this link on your phone, or on any device whose wallet holds this account:\n"
    });
    s.push_str(link);
    s.push_str(
        "\n\nSign there, then copy the signature and paste it here, by a shared clipboard or a message to \
         yourself. Signing sends no transaction, so it costs nothing and moves no NFTs or funds.\n\n",
    );
    s.push_str(&f.check_line());
    s.push_str("\n\n");
    s.push_str(crate::cli::NEVER_DM);
    s.push_str("\n\n");
    match qr {
        Ok(q) => s.push_str(&q),
        Err(why) => {
            s.push_str(&why);
            s.push('\n');
        }
    }
    s
}

/// The `validator grant import` line that finishes the draft later, after
/// `sudo`, how sudo ran this command ([`sudo_prefix`]).
pub fn finish_line(sudo: &str, data: &DataDir, d: &DraftFile) -> String {
    format!(
        "{sudo}validator grant import{} --account {} --auth-version {} --signature 0xSIGNATURE",
        common::data_dir_flag(data),
        d.account,
        d.auth_version
    )
}

/// How a command run as this one was starts: `sudo -u ACCOUNT ` when sudo
/// ran it as another account (`USER`) than its caller's (`SUDO_USER`),
/// `sudo ` when as root, else nothing.
fn sudo_prefix(sudo_user: Option<String>, user: Option<String>) -> String {
    match (sudo_user, user) {
        (Some(by), Some(to)) if !to.is_empty() && to != by => {
            if to == "root" {
                "sudo ".into()
            } else {
                format!("sudo -u {} ", common::shell_word(&to))
            }
        }
        _ => String::new(),
    }
}

/// Why a paste was not taken.
#[derive(Debug)]
pub enum Refused {
    /// A paste that isn't this draft's signature: say why, ask again.
    Again(String),
    /// What another paste can't change.
    Stop(Fail),
}

/// Takes the signature. Without a terminal (`input` is `None`) it prints
/// the line that finishes the draft and returns `None`, without waiting.
/// With one, it asks until `take` takes a paste, [`TRIES`] times at most;
/// an empty line or the end of input returns `None`, with the same line.
///
/// # Errors
///
/// `take` stopped, the terminal failed, or no paste was taken.
pub fn paste<T>(
    out: &mut dyn Write,
    input: Option<&mut dyn BufRead>,
    finish: &str,
    mut take: impl FnMut(&str) -> Result<T, Refused>,
) -> Res<Option<T>> {
    let term = |e: std::io::Error| Fail::failed(format!("the terminal: {e}"));
    let Some(input) = input else {
        writeln!(out, "\nWhen your phone has signed, add the signature with:\n  {finish}").map_err(term)?;
        return Ok(None);
    };
    // A line read after a short paste that didn't carry it on: the next paste.
    let mut ahead: Option<String> = None;
    for _ in 0..TRIES {
        let mut text = match ahead.take() {
            Some(line) => line,
            None => {
                write!(out, "\nPaste the signature here and press Enter: ").and_then(|()| out.flush()).map_err(term)?;
                let mut line = String::new();
                let n = input.read_line(&mut line).map_err(term)?;
                if n == 0 || line.trim().is_empty() {
                    // At the end of input the cursor is still after the question.
                    let lead = if n == 0 { "\n" } else { "" };
                    writeln!(
                        out,
                        "{lead}The draft is saved. When your phone has signed, add the signature with:\n  {finish}"
                    )
                    .map_err(term)?;
                    return Ok(None);
                }
                line.trim().to_string()
            }
        };
        // A signature broken over lines: hex shorter than a signature's 130
        // digits goes on in the lines after it that are hex alone.
        while short_hex(&text) {
            write!(out, "Paste the rest: ").and_then(|()| out.flush()).map_err(term)?;
            let mut more = String::new();
            if input.read_line(&mut more).map_err(term)? == 0 {
                writeln!(out).map_err(term)?;
                break;
            }
            let m = more.trim();
            if !m.is_empty() && m.bytes().all(|b| b.is_ascii_hexdigit()) {
                text.push_str(m);
            } else {
                ahead = (!m.is_empty()).then(|| m.to_string());
                break;
            }
        }
        match take(&text) {
            Ok(t) => return Ok(Some(t)),
            Err(Refused::Again(why)) => writeln!(out, "{why}").map_err(term)?,
            Err(Refused::Stop(f)) => return Err(f),
        }
    }
    Err(Fail::failed(format!(
        "no signature taken after {TRIES} tries. The draft is saved. When your phone has signed, add the \
         signature with:\n  {finish}"
    )))
}

/// A pasted signature, checked against the draft and imported as `grant
/// import` does. A paste that isn't the account's signature of this draft
/// is asked for again; whatever the import refuses then is final.
pub fn take(
    data: &DataDir,
    net: &NetworkParams,
    api: Option<&Api>,
    d: &DraftFile,
    text: &str,
    now: u64,
) -> Result<Imported, Refused> {
    let sig = grant::parse_signature(text).map_err(|f| Refused::Again(f.msg))?;
    let digest = common::parse_b32(&d.digest, "digest").map_err(Refused::Stop)?;
    if !keys::eip712::recover(&digest, &sig).is_ok_and(|a| a.to_string().eq_ignore_ascii_case(&d.account)) {
        return Err(Refused::Again(format!(
            "That isn't a signature of this authorization by {}. Sign the link above with that wallet, then \
             paste the signature it gives.",
            d.account
        )));
    }
    let account = d.account().map_err(Refused::Stop)?;
    grant::import(data, net, api, &account, Some(d.auth_version), sig, now).map_err(Refused::Stop)
}

/// Short of a signature: hex digits, after `0x` or not, fewer than its 130.
fn short_hex(t: &str) -> bool {
    let h = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")).unwrap_or(t);
    !h.is_empty() && h.len() < 130 && h.bytes().all(|b| b.is_ascii_hexdigit())
}

/// The data directory, loaded as `grant draft` finds it. When it is the
/// installed service's and this account may not read it (a .deb's
/// /var/lib/6529-validator, 0700, named by --data-dir), or this account has
/// no validator in its own folder while the service has one, the error is
/// the whole line that runs this command as the service's account
/// ([`service_line`]).
fn phone_data(p: &Parsed) -> Res<Loaded> {
    let data = common::data_dir(p);
    let fail = match common::load(&data, None) {
        Ok(l) => return Ok(l),
        Err(f) => f,
    };
    let platform = crate::service::Platform::current();
    if std::fs::metadata(data.config()).is_err_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied) {
        let program_data = std::env::var("ProgramData").ok();
        return Err(match platform {
            Some(pl) if Path::new(&pl.default_data_dir(program_data.as_deref())) == data.root() => {
                Fail::usage(service_line(pl, data.root(), None, p))
            }
            _ => Fail::failed(format!("this account may not read {}", data.root().display())),
        });
    }
    if data.config().exists() {
        return Err(fail);
    }
    let service = crate::open::candidates(p).into_iter().find(|d| d.root() != data.root());
    match (service, platform) {
        (Some(s), Some(pl)) => Err(Fail::usage(service_line(pl, s.root(), Some(&data), p))),
        _ => Err(fail),
    }
}

/// What to run instead when the validator in `service` is not this
/// account's to read: this command with the flags given, as the service's
/// account. `own`: this account's own folder, with no validator.
pub fn service_line(pl: crate::service::Platform, service: &Path, own: Option<&DataDir>, p: &Parsed) -> String {
    use crate::service::Platform;
    let dir = common::shell_word(&service.display().to_string());
    let mut line = format!("validator grant phone --data-dir {dir}");
    for (k, v) in p.values.iter().filter(|(k, _)| k != "--data-dir") {
        line.push_str(&format!(" {k} {}", common::shell_word(v)));
    }
    for s in &p.switches {
        line.push_str(&format!(" {s}"));
    }
    let why = match own {
        Some(own) => format!(
            "no validator is set up in {} (this account's own folder); this computer's validator is the installed \
             service's, in {dir}.",
            own.root().display()
        ),
        None => format!("this account may not read {dir}, the installed service's folder."),
    };
    match pl {
        Platform::Windows => format!("{why} Run it in PowerShell as Administrator:\n  {line}"),
        Platform::Linux | Platform::MacOs => {
            let user = pl.default_user();
            // That account reads a join code file itself, not your shell.
            let codes = if p.all("--key-code").is_empty() {
                String::new()
            } else {
                format!("\n{user} reads each --key-code file itself, so put them where it may, such as /tmp.")
            };
            format!("{why} Run it as its account:\n  sudo -u {user} {line}{codes}")
        }
    }
}

/// `validator grant phone`.
pub fn run(p: &Parsed) -> Res<()> {
    let l = phone_data(p)?;
    // As `grant draft` drafts: with no key named, the one key this computer
    // holds, for all of the account.
    let (_, d, api) = grant::draft_of_flags(p, &l)?;
    let fields = Fields::of(&d)?;
    let link = fields.link().map_err(|e| Fail::failed(format!("no link to sign with: {e}")))?;
    // A key the wallet's last authorization lists and this one drops, as
    // `grant draft` says it.
    let node = api.or_else(|| grant::running_api(&l.data));
    let note = node.as_ref().and_then(|a| a.keys().ok()).and_then(|kv| grant::dropped_note(&kv, &d));
    let sudo = sudo_prefix(std::env::var("SUDO_USER").ok(), std::env::var("USER").ok());
    let finish = finish_line(&sudo, &l.data, &d);
    let mut out = std::io::stdout().lock();
    write!(out, "{}", offer(&d, &fields, &link, note.as_deref(), Screen::of_stdout()))
        .map_err(|e| Fail::failed(format!("standard output: {e}")))?;
    let stdin = std::io::stdin();
    let mut lines = stdin.lock();
    let input: Option<&mut dyn BufRead> = if stdin.is_terminal() { Some(&mut lines) } else { None };
    let done = paste(&mut out, input, &finish, |text| {
        take(&l.data, &l.network, grant::running_api(&l.data).as_ref(), &d, text, l.now())
    })?;
    // None: the draft stays for `grant import`, whose line `paste` printed.
    if let Some(done) = done {
        writeln!(out).map_err(|e| Fail::failed(format!("standard output: {e}")))?;
        grant::print_imported(&done, grant::running_api(&l.data).as_ref());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keygen::tests::MemSigner;
    use node_api::hex::h;

    /// An 80-column terminal, or none, with no colors.
    const PLAIN: Screen = Screen { columns: COLUMNS_ASSUMED, rows: None, color: false };

    /// The draft phone10.test.mjs makes its link from (`FIX`): a mainnet
    /// draft, number 3, with two keys at 5,000, the second this computer's.
    fn fix() -> Fields {
        let hx = |s: &str| keys::hex::decode(s).unwrap();
        Fields {
            salt: keys::provisional::registry_domain(),
            account: keys::Address::parse("0xd5805c0e5646730fa65d9d840acbb243b20b2c77").unwrap(),
            auth_version: 3,
            ref_block_number: 21_500_123,
            ref_block_hash: hx("0x20b53acf0daefc8c6ad68c861fb3b543ca541abd101abc1edfcbf6606b838ef4").try_into().unwrap(),
            keys: vec![
                (
                    hx("0x95a2afbcc9d6e3f0fd0a1724313e4b5865727f8c99a6b3c0cddae7f4010e1b2835424f5c697683909daab7c44c1b77e0")
                        .try_into()
                        .unwrap(),
                    5000,
                    false,
                ),
                (
                    hx("0x81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c535a61686f767d848b9299a0a7ae9f3a2c71")
                        .try_into()
                        .unwrap(),
                    5000,
                    true,
                ),
            ],
        }
    }

    /// The link phone10.test.mjs holds, as an independent encoder wrote it
    /// and 6529.io's page reads it.
    const GOLDEN: &str = "https://6529.io/validator/authorize#AQDVgFwOVkZzD6ZdnYQKy7JDsgssdwPboaAKILU6zw2u_Ixq1oyGH7O1Q8pUGr0QGrwe38v2YGuDjvQCAAKVoq-8ydbj8P0KFyQxPktYZXJ_jJmms8DN2uf0AQ4bKDVCT1xpdoOQnaq3xEwbd-ATiIGIj5adpKuyucDHztXc4-rx-P8GDRQbIikwNz5FTFNaYWhvdn2Ei5KZoKeunzoscROI";

    #[test]
    fn the_link_is_the_pages_byte_for_byte() {
        assert_eq!(fix().link().unwrap(), GOLDEN);
        assert_eq!(GOLDEN.len(), 252, "two keys, as the JS test counts");
        // One key of 10,000, this computer's: 186 characters there too.
        let mut one = fix();
        one.keys = vec![(one.keys[1].0, 10_000, true)];
        assert_eq!(one.link().unwrap().len(), 186);
    }

    /// The page's constants are the command's: one address, one key limit
    /// for the code, one 6529 network salt; and the check on the phone is
    /// said in the page's words.
    #[test]
    fn the_constants_and_the_check_s_words_are_grant_js_s() {
        let js = std::str::from_utf8(node_ui::assets::get("grant.js").unwrap().bytes).unwrap();
        assert!(js.contains(&format!("export const SIGN_AT = \"{SIGN_AT}\";")), "SIGN_AT");
        assert!(js.contains(&format!("export const QR_MAX_KEYS = {QR_MAX_KEYS};")), "QR_MAX_KEYS");
        assert!(js.contains(&format!("export const MAX_KEYS = {GRANT_KEYS_MAX};")), "MAX_KEYS");
        assert!(js.contains(&format!("export const SHARE_TOTAL = {SHARE_MAX};")), "SHARE_TOTAL");
        let salt = node_api::hex::h32(&keys::provisional::registry_domain());
        assert!(js.contains(&format!("export const MAINNET_SALT = \"{salt}\";")), "MAINNET_SALT");
        for phrase in [CHECK_NONE, CHECK_ONE, CHECK_LIST, CHECK_MINE, CHECK_ORDER] {
            assert!(js.contains(&format!("\"{phrase}\"")), "grant.js does not say {phrase:?}");
        }
    }

    #[test]
    fn the_6529_network_is_one_byte_and_another_carries_its_salt() {
        let main = fix().bytes().unwrap();
        assert_eq!(&main[..2], &[1, 0]);
        assert_eq!(&main[2..22], &fix().account.0);
        let mut test = fix();
        test.salt = [0x5a; 32];
        let b = test.bytes().unwrap();
        assert_eq!(&b[..2], &[1, 1]);
        assert_eq!(&b[2..34], &[0x5a; 32]);
        assert_eq!(&b[34..54], &fix().account.0);
        assert_eq!(b.len(), main.len() + 32);
    }

    /// The mask's bit i is key i's, set for this computer's keys only, high
    /// byte first.
    #[test]
    fn the_mask_marks_this_computer_s_keys() {
        let mut f = fix();
        let pk = |i: u8| [i; 48];
        f.keys = (0..10).map(|i| (pk(i), 1000, i == 0 || i == 3 || i == 9)).collect();
        let b = f.bytes().unwrap();
        // format, network, account, LEB 3, LEB 21500123 (4 bytes), hash
        let at = 1 + 1 + 20 + 1 + 4 + 32;
        assert_eq!(b[at], 10, "the number of keys");
        assert_eq!(u16::from_be_bytes([b[at + 1], b[at + 2]]), 0b10_0000_1001);
        assert_eq!(&b[at + 3..at + 3 + 48], &pk(0));
        assert_eq!(&b[at + 51..at + 53], &1000u16.to_be_bytes());
        assert_eq!(b.len(), at + 3 + 10 * 50);
        // Sixteen keys, the last this computer's: the top bit.
        f.keys = (0..16).map(|i| (pk(i), 625, i == 15)).collect();
        let b = f.bytes().unwrap();
        assert_eq!(u16::from_be_bytes([b[at + 1], b[at + 2]]), 0x8000);
        f.keys.iter_mut().for_each(|k| k.2 = false);
        let b = f.bytes().unwrap();
        assert_eq!([b[at + 1], b[at + 2]], [0, 0], "none of them");
    }

    #[test]
    fn leb128_edges() {
        let leb = |v: u64| {
            let mut o = Vec::new();
            leb128(v, &mut o);
            o
        };
        assert_eq!(leb(0), [0x00]);
        assert_eq!(leb(1), [0x01]);
        assert_eq!(leb(127), [0x7f]);
        assert_eq!(leb(128), [0x80, 0x01]);
        assert_eq!(leb(300), [0xac, 0x02]);
        assert_eq!(leb(16_383), [0xff, 0x7f]);
        assert_eq!(leb(16_384), [0x80, 0x80, 0x01]);
        assert_eq!(leb(21_500_123), [0xdb, 0xa1, 0xa0, 0x0a]);
        assert_eq!(leb(u64::MAX), [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01]);
        // In the link: the largest authVersion, as the JS test sends it.
        let mut f = fix();
        f.auth_version = u64::MAX;
        assert_eq!(&f.bytes().unwrap()[22..32], leb(u64::MAX).as_slice());
    }

    #[test]
    fn no_link_past_16_keys_or_outside_the_shares() {
        let mut f = fix();
        f.keys = (0..17).map(|i| ([i; 48], 1, false)).collect();
        assert!(f.link().unwrap_err().contains("at most 16 keys, and this one lists 17"));
        f.keys.truncate(16);
        assert!(f.link().is_ok(), "16 keys");
        for bad in [0, 10_001, u16::MAX] {
            let mut f = fix();
            f.keys[1].1 = bad;
            assert!(f.link().unwrap_err().contains(&format!("one is {bad}")), "{bad}");
        }
        let mut f = fix();
        f.keys[0].1 = 1;
        f.keys[1].1 = 10_000;
        assert!(f.link().is_ok(), "1 and 10,000 are shares");
    }

    #[test]
    fn base64url_has_no_padding() {
        assert_eq!(base64url(b""), "");
        assert_eq!(base64url(b"f"), "Zg");
        assert_eq!(base64url(b"fo"), "Zm8");
        assert_eq!(base64url(b"foo"), "Zm9v");
        // 0xfb 0xff: "+/8=" in standard base64.
        assert_eq!(common::base64(&[0xfb, 0xff]), "+/8=");
        assert_eq!(base64url(&[0xfb, 0xff]), "-_8");
        let fragment = &GOLDEN[GOLDEN.find('#').unwrap() + 1..];
        assert!(!fragment.contains(['=', '+', '/']), "{fragment}");
    }

    /// Four keys draw a code that fits 80 columns and 40 lines, a test
    /// network's salt and the largest numbers included; five keys, or a
    /// narrower window, the link alone, with why.
    #[test]
    fn the_qr_code_up_to_four_keys_when_it_fits() {
        let mut f = fix();
        f.keys = (0..4).map(|i| ([i; 48], 2500, i == 0)).collect();
        let q = link_qr(&f.link().unwrap(), 4, PLAIN).expect("four keys fit");
        let width = q.lines().map(|l| l.chars().count()).max().unwrap();
        assert!(width <= COLUMNS_ASSUMED, "{width}");
        let mut worst = f.clone();
        worst.salt = [0x5a; 32];
        worst.auth_version = u64::MAX;
        worst.ref_block_number = u64::MAX;
        let wq = link_qr(&worst.link().unwrap(), 4, PLAIN).expect("the longest four-key link fits");
        assert!(wq.lines().all(|l| l.chars().count() <= COLUMNS_ASSUMED));
        assert!(wq.lines().count() <= 40, "{} lines", wq.lines().count());
        let narrow = link_qr(&f.link().unwrap(), 4, Screen { columns: width - 1, ..PLAIN }).unwrap_err();
        assert_eq!(
            narrow,
            format!(
                "No QR code: this window is {} columns wide, and the code needs {width}. Make it wider and run the \
                 command again; the link above works too.",
                width - 1
            )
        );
        f.keys.push(([9; 48], 1, false));
        let five = link_qr(&f.link().unwrap(), 5, PLAIN).unwrap_err();
        assert!(five.contains("more than 4 keys"), "{five}");
        // The offer gives the link, and says why there is no code last.
        let d = draft_of(&f);
        let text = offer(&d, &f, &f.link().unwrap(), None, PLAIN);
        assert!(
            text.contains(&format!(
                "\nOpen this link on your phone, or on any device whose wallet holds this account:\n{}\n",
                f.link().unwrap()
            )),
            "{text}"
        );
        assert!(text.ends_with(&format!("\n\n{five}\n")), "{text}");
        assert!(!text.contains('█') && !text.contains("can't read it"));
    }

    /// The code goes on the screen whole with the question below it, or
    /// not at all: a one-key code is 27 lines, so 29 with the question,
    /// which an 80 by 24 window can't show.
    #[test]
    fn the_qr_code_only_when_the_window_is_tall_enough() {
        let mut one = fix();
        one.keys = vec![(one.keys[1].0, 10_000, true)];
        let link = one.link().unwrap();
        let q = link_qr(&link, 1, PLAIN).unwrap();
        let width = q.lines().map(|l| l.chars().count()).max();
        assert_eq!((width, q.lines().count()), (Some(53), 27), "a one-key code, as grant.md says");
        let at = |rows: usize| link_qr(&link, 1, Screen { rows: Some(rows), ..PLAIN });
        assert_eq!(
            at(24).unwrap_err(),
            "No QR code: this window is 24 lines tall, and the code needs 29. Make it taller and run the command \
             again; the link above works too."
        );
        assert!(at(28).is_err());
        assert!(at(29).is_ok() && at(30).is_ok(), "29 lines hold it");
        // 120 by 30: the one-key code fits; the two-key one is taller.
        let wide = Screen { columns: 120, rows: Some(30), color: false };
        assert!(link_qr(&link, 1, wide).is_ok());
        let two = link_qr(GOLDEN, 2, PLAIN).unwrap().lines().count() + 2;
        assert!(two > 30, "{two}");
        let why = link_qr(GOLDEN, 2, wide).unwrap_err();
        assert!(why.contains(&format!("is 30 lines tall, and the code needs {two}.")), "{why}");
        // Unknown (a script, or Windows): the code is printed.
        assert!(link_qr(GOLDEN, 2, PLAIN).is_ok());
    }

    /// Colors only on a terminal, not a dumb one, and not with NO_COLOR.
    #[test]
    fn colors_on_a_terminal_unless_told_not_to() {
        assert!(color(true, Some("xterm-256color"), None));
        assert!(color(true, None, None));
        assert!(color(true, Some("xterm"), Some("")), "an empty NO_COLOR is not set");
        assert!(!color(false, Some("xterm"), None), "a pipe or a file");
        assert!(!color(true, Some("dumb"), None));
        assert!(!color(true, Some("xterm"), Some("1")));
    }

    /// On a terminal each row of the code has its colors set, white on
    /// black, so a light theme draws it the same.
    #[test]
    fn on_a_terminal_the_code_is_white_on_black() {
        let plain = link_qr(GOLDEN, 2, PLAIN).unwrap();
        let colored = link_qr(GOLDEN, 2, Screen { color: true, ..PLAIN }).unwrap();
        assert_eq!(colored.lines().count(), plain.lines().count());
        for (c, p) in colored.lines().zip(plain.lines()) {
            assert_eq!(c, format!("\x1b[97;40m{p}\x1b[0m"));
        }
    }

    /// A draft file of `f`'s fields (the parts the offer reads).
    fn draft_of(f: &Fields) -> DraftFile {
        let net = NetworkParams::mainnet();
        let keys = f
            .keys
            .iter()
            .map(|(pk, share, mine)| grant::DraftKey {
                key_id: node_api::hex::h32(&[pk[0]; 32]),
                pubkey: h(pk),
                share: *share,
                pop: String::new(),
                local: *mine,
                label: None,
            })
            .collect();
        let mut d =
            DraftFile::new(&net, &f.account, f.auth_version, (f.ref_block_number, f.ref_block_hash, None), vec![], 0)
                .unwrap();
        d.keys = keys;
        d
    }

    /// The key codes to check, as the page lists them.
    #[test]
    fn the_check_names_every_key_in_order() {
        let mut f = fix();
        assert_eq!(
            f.check_line(),
            "Sign only if your phone lists 4c1b77e0 and 9f3a2c71 (this computer), in that order."
        );
        f.keys.remove(0);
        assert_eq!(f.check_line(), "Sign only if your phone shows this computer's key 9f3a2c71.");
        f.keys[0].2 = false;
        assert_eq!(f.check_line(), "Sign only if your phone lists 9f3a2c71.");
        f.keys = (1..=3).map(|i| ([i; 48], 1, i == 2)).collect();
        assert_eq!(
            f.check_line(),
            "Sign only if your phone lists 01010101, 02020202 (this computer) and 03030303, in that order."
        );
        f.keys.clear();
        assert_eq!(f.check_line(), "Sign only if your phone shows an empty list of keys.");
    }

    /// The offer: the draft, what to do with the link on its own line, the
    /// check, the line every page ends with, and last the code, right above
    /// the question.
    #[test]
    fn the_offer_says_what_to_do_then_the_link_the_check_and_the_code() {
        let f = fix();
        let d = draft_of(&f);
        let text = offer(&d, &f, GOLDEN, Some("Note: a dropped key."), PLAIN);
        let qr = link_qr(GOLDEN, 2, PLAIN).unwrap();
        assert_eq!(
            text,
            format!(
                "Authorization #3 for 0xd5805c0e5646730fa65d9d840acbb243b20b2c77 is drafted.\nNote: a dropped key.\n\n\
                 Scan the QR code below with your phone. If your phone can't read it, open this link on any device \
                 whose wallet holds this account:\n{GOLDEN}\n\n\
                 Sign there, then copy the signature and paste it here, by a shared clipboard or a message to \
                 yourself. Signing sends no transaction, so it costs nothing and moves no NFTs or funds.\n\n\
                 Sign only if your phone lists 4c1b77e0 and 9f3a2c71 (this computer), in that order.\n\n\
                 {}\n\n{qr}",
                crate::cli::NEVER_DM
            )
        );
        let mut none = f.clone();
        none.keys.clear();
        let revoke = offer(&draft_of(&none), &none, &none.link().unwrap(), None, PLAIN);
        assert!(revoke.contains("It lists no key: once signed, none of this wallet's validator keys count."));
        assert!(revoke.contains("Sign only if your phone shows an empty list of keys."));
    }

    /// The line to finish with runs as this command ran: through `sudo -u`
    /// as that account, through plain sudo as root.
    #[test]
    fn the_line_to_finish_with() {
        let f = fix();
        let d = draft_of(&f);
        let own = DataDir::resolve(None);
        assert_eq!(
            finish_line("", &own, &d),
            "validator grant import --account 0xd5805c0e5646730fa65d9d840acbb243b20b2c77 --auth-version 3 \
             --signature 0xSIGNATURE"
        );
        let svc = DataDir::new("/var/lib/6529-validator");
        assert_eq!(
            finish_line("sudo -u validator6529 ", &svc, &d),
            "sudo -u validator6529 validator grant import --data-dir /var/lib/6529-validator --account \
             0xd5805c0e5646730fa65d9d840acbb243b20b2c77 --auth-version 3 --signature 0xSIGNATURE"
        );
        let s = |a: Option<&str>, b: Option<&str>| sudo_prefix(a.map(str::to_string), b.map(str::to_string));
        assert_eq!(s(Some("holder"), Some("validator6529")), "sudo -u validator6529 ");
        assert_eq!(s(Some("holder"), Some("root")), "sudo ", "plain sudo");
        assert_eq!(s(None, Some("validator6529")), "", "not through sudo");
        assert_eq!(s(Some("holder"), Some("holder")), "");
        assert_eq!(s(Some("root"), Some("root")), "");
        assert_eq!(s(Some("holder"), None), "");
    }

    fn phone_flags(args: &[&str]) -> Parsed {
        crate::cli::parse(&crate::cli::GRANT_PHONE, &args.iter().map(|a| a.to_string()).collect::<Vec<_>>()).unwrap()
    }

    /// Typed as the holder on a .deb install: the whole line to run as the
    /// service's account, with the flags given, and where its join code
    /// files go.
    #[test]
    fn typed_as_another_account_it_names_the_line_to_run() {
        use crate::service::Platform;
        let own = DataDir::new("/home/holder/.local/share/6529-validator");
        let svc = Path::new("/var/lib/6529-validator");
        let p = phone_flags(&[
            "--account",
            "0x00000000000000000000000000000000000000aa",
            "--key-code",
            "/tmp/a b.code",
            "--revoke",
        ]);
        let s = service_line(Platform::Linux, svc, Some(&own), &p);
        assert!(s.starts_with("no validator is set up in /home/holder/.local/share/6529-validator"), "{s}");
        assert!(
            s.ends_with(
                "Run it as its account:\n  sudo -u validator6529 validator grant phone --data-dir \
                 /var/lib/6529-validator --account 0x00000000000000000000000000000000000000aa --key-code \
                 \"/tmp/a b.code\" --revoke\nvalidator6529 reads each --key-code file itself, so put them where it \
                 may, such as /tmp."
            ),
            "{s}"
        );
        // --data-dir named, and this account may not read it.
        let p = phone_flags(&[
            "--data-dir",
            "/var/lib/6529-validator",
            "--account",
            "0x00000000000000000000000000000000000000aa",
        ]);
        assert_eq!(
            service_line(Platform::Linux, svc, None, &p),
            "this account may not read /var/lib/6529-validator, the installed service's folder. Run it as its \
             account:\n  sudo -u validator6529 validator grant phone --data-dir /var/lib/6529-validator --account \
             0x00000000000000000000000000000000000000aa"
        );
        let s = service_line(Platform::Windows, Path::new(r"C:\ProgramData\6529-validator"), Some(&own), &p);
        assert!(
            s.ends_with(
                "Run it in PowerShell as Administrator:\n  validator grant phone --data-dir \
                 C:\\ProgramData\\6529-validator --account 0x00000000000000000000000000000000000000aa"
            ),
            "{s}"
        );
    }

    /// A --data-dir this account may not read is said so, not "no validator
    /// is set up" (the service's own folder gets the line to run as its
    /// account: above, and grant_smoke.sh with the real accounts).
    #[cfg(unix)]
    #[test]
    fn a_folder_this_account_may_not_read_is_said_so() {
        use std::os::unix::fs::PermissionsExt;
        let data = temp("denied");
        std::fs::create_dir_all(data.root()).unwrap();
        std::fs::write(data.config(), "").unwrap();
        std::fs::set_permissions(data.root(), std::fs::Permissions::from_mode(0o000)).unwrap();
        let readable = std::fs::metadata(data.config()).is_ok();
        let dir = data.root().display().to_string();
        let p = phone_flags(&["--data-dir", &dir, "--account", "0x00000000000000000000000000000000000000aa"]);
        let got = phone_data(&p);
        std::fs::set_permissions(data.root(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let _ = std::fs::remove_dir_all(data.root());
        if readable {
            return; // root reads it anyway
        }
        let Err(f) = got else { panic!("refused") };
        assert_eq!((f.code, f.msg), (crate::cli::exit::FAILED, format!("this account may not read {dir}")));
    }

    /// `paste` with a `take` that parses only.
    fn parse_only(text: &str) -> Result<[u8; 65], Refused> {
        grant::parse_signature(text).map_err(|f| Refused::Again(f.msg))
    }

    fn sig_text() -> String {
        let mut b = vec![0x11; 32];
        b.extend([0x22; 32]);
        b.push(27);
        h(&b)
    }

    const PROMPT: &str = "Paste the signature here and press Enter: ";

    #[test]
    fn a_good_paste_is_taken() {
        let mut out = Vec::new();
        let input = format!("  {}  \nnever read\n", sig_text());
        let mut r = input.as_bytes();
        let got = paste(&mut out, Some(&mut r), "FINISH", parse_only).unwrap();
        assert_eq!(got.map(|s| h(&s)), Some(sig_text()));
        assert_eq!(r, b"never read\n", "one line read");
        assert_eq!(String::from_utf8(out).unwrap(), format!("\n{PROMPT}"));
    }

    /// A signature broken over lines, as a narrow terminal or a message can
    /// break it, with its 0x or without.
    #[test]
    fn a_signature_broken_over_lines_is_joined() {
        let sig = sig_text();
        let body = &sig[2..];
        for (input, rest) in [
            (format!("{}\n{}\n", &sig[..62], &sig[62..]), 1),
            (format!("{}\n {}\n{}\n", &body[..40], &body[40..90], &body[90..]), 2),
        ] {
            let mut out = Vec::new();
            let mut r = input.as_bytes();
            let got = paste(&mut out, Some(&mut r), "FINISH", parse_only).unwrap();
            assert_eq!(got.map(|s| h(&s)), Some(sig.clone()), "{input:?}");
            assert_eq!(String::from_utf8(out).unwrap(), format!("\n{PROMPT}{}", "Paste the rest: ".repeat(rest)));
        }
        // A short paste, then a whole one: the short one is refused, and the
        // whole one, read already, is the next try.
        let mut out = Vec::new();
        let input = format!("0x1234\n{sig}\n");
        let mut r = input.as_bytes();
        let got = paste(&mut out, Some(&mut r), "FINISH", parse_only).unwrap();
        assert_eq!(got.map(|s| h(&s)), Some(sig.clone()));
        let said = String::from_utf8(out).unwrap();
        assert!(said.contains("That signature is 2 bytes long"), "{said}");
        assert_eq!(said.matches(PROMPT).count(), 1);
        // A short paste and an empty line: refused, and asked again.
        let mut out = Vec::new();
        let mut r = "0x1234\n\n".as_bytes();
        assert!(paste(&mut out, Some(&mut r), "FINISH", parse_only).unwrap().is_none());
        let said = String::from_utf8(out).unwrap();
        assert!(said.contains("That signature is 2 bytes long"), "{said}");
        assert!(said.ends_with("The draft is saved. When your phone has signed, add the signature with:\n  FINISH\n"));
    }

    #[test]
    fn a_bad_paste_says_why_and_asks_again() {
        let mut out = Vec::new();
        let text = format!("not a signature\n0x1234\n{{\"signature\":\"{}\"}}\n", sig_text());
        let mut r = text.as_bytes();
        let got = paste(&mut out, Some(&mut r), "FINISH", parse_only).unwrap();
        assert_eq!(got.map(|s| h(&s)), Some(sig_text()), "the JSON form on the third try");
        let said = String::from_utf8(out).unwrap();
        assert_eq!(said.matches(PROMPT).count(), 2, "the JSON line was read after the short one");
        assert!(said.contains("That isn't a wallet signature."), "{said}");
        assert!(said.contains("That signature is 2 bytes long, and a wallet signature is 65"), "{said}");
        // Three bad pastes: it stops, the draft saved, with the line to finish.
        let mut out = Vec::new();
        let mut r = "x\ny\nz\nnever read\n".as_bytes();
        let f = paste(&mut out, Some(&mut r), "FINISH", parse_only).unwrap_err();
        assert_eq!(f.code, crate::cli::exit::FAILED);
        assert!(f.msg.starts_with("no signature taken after 3 tries."), "{}", f.msg);
        assert!(f.msg.ends_with("add the signature with:\n  FINISH"), "{}", f.msg);
        assert_eq!(r, b"never read\n", "three lines read, no more");
        // What a new paste can't change stops at once.
        let mut out = Vec::new();
        let mut r = "anything\n".as_bytes();
        let f = paste(&mut out, Some(&mut r), "FINISH", |_| Err::<(), _>(Refused::Stop(Fail::failed("refused"))))
            .unwrap_err();
        assert_eq!(f.msg, "refused");
    }

    #[test]
    fn an_empty_line_or_the_end_of_input_finishes_later() {
        for (input, lead) in [("", "\n"), ("\n", ""), ("   \n0xabc\n", "")] {
            let mut out = Vec::new();
            let mut r = input.as_bytes();
            let got = paste(&mut out, Some(&mut r), "FINISH", |_| -> Result<(), Refused> { panic!("nothing to take") });
            assert!(got.unwrap().is_none(), "{input:?}");
            let said = String::from_utf8(out).unwrap();
            assert_eq!(
                said,
                format!(
                    "\n{PROMPT}{lead}The draft is saved. When your phone has signed, add the signature with:\n  \
                     FINISH\n"
                ),
                "{input:?}"
            );
        }
    }

    /// Without a terminal (a script), the line to finish with, at once:
    /// nothing is asked or read.
    #[test]
    fn without_a_terminal_it_does_not_wait() {
        let mut out = Vec::new();
        let got = paste(&mut out, None, "FINISH", |_| -> Result<(), Refused> { panic!("nothing to take") }).unwrap();
        assert!(got.is_none());
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "\nWhen your phone has signed, add the signature with:\n  FINISH\n"
        );
    }

    const WALLET_SECRET: [u8; 32] = [0x42; 32];

    fn temp(name: &str) -> DataDir {
        let d = std::env::temp_dir().join(format!("validator-phone-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        DataDir::new(d)
    }

    /// The whole paste against a real draft: a signature by another wallet
    /// is asked for again, and the wallet's (v as 0 or 1, as some wallets
    /// give it) is imported as `grant import` imports it.
    #[test]
    fn a_pasted_signature_is_checked_and_imported() {
        let data = temp("take");
        let net = NetworkParams::mainnet();
        let signer = MemSigner::with_key(net.registry_domain, 9, Some("Pi"));
        let wallet = keys::eip712::address_of_secret(&WALLET_SECRET).unwrap();
        let req = grant::DraftRequest {
            account: wallet,
            auth_version: Some(1),
            keys: vec![],
            revoke: false,
            ref_block: Some((23_456_789, [0xcd; 32])),
        };
        let (_, d) = grant::draft(&data, &net, Some(&signer), None, &req, 1_000).unwrap();
        let f = Fields::of(&d).unwrap();
        assert_eq!(f.keys.len(), 1, "the one key held");
        assert_eq!((f.keys[0].1, f.keys[0].2), (SHARE_MAX, true), "all of the account, this computer's");
        let digest = common::parse_b32(&d.digest, "d").unwrap();
        let other = keys::eip712::sign(&[0x43; 32], &digest).unwrap();
        let mut sig = keys::eip712::sign(&WALLET_SECRET, &digest).unwrap();
        sig[64] -= 27;
        let input = format!("{}\n{}\n", h(&other), h(&sig));
        let mut r = input.as_bytes();
        let mut out = Vec::new();
        let done = paste(&mut out, Some(&mut r), "FINISH", |t| take(&data, &net, None, &d, t, 2_000)).unwrap().unwrap();
        let said = String::from_utf8(out).unwrap();
        assert!(
            said.contains(&format!("That isn't a signature of this authorization by {wallet}. Sign the link above")),
            "{said}"
        );
        assert_eq!(done.draft.state, "SUBMITTED");
        assert!(!done.published && !done.again, "no validator running; the first import");
        assert_eq!(
            done.draft.signature.as_deref(),
            Some(h(&keys::eip712::sign(&WALLET_SECRET, &digest).unwrap()).as_str())
        );
        // Signed: the same paste again is an import of a signed draft, which
        // `grant import` takes as the same one.
        let again = take(&data, &net, None, &done.draft, &h(&sig), 3_000).unwrap();
        assert!(again.again);
        let _ = std::fs::remove_dir_all(data.root());
    }
}
