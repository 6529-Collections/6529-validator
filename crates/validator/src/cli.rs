//! The command line (ARCHITECTURE.md, "The CLI"): every subcommand, its
//! flags and its manual page. Lane cli owns this file; `service` is lane
//! packaging's (`src/service.rs`), and its page here only describes it.
//!
//! [`parse`] reads flags exactly: an unknown flag, a value missing, a flag
//! that does not repeat given twice, or the wrong number of arguments is a
//! usage error (exit 2). `--flag=value` and `--flag value` are the same.
//! [`help`] renders a subcommand's manual page (NAME, SYNOPSIS,
//! DESCRIPTION, OPTIONS, EXIT STATUS, FILES, EXAMPLES, SEE ALSO), and a test
//! holds that every flag a subcommand takes is documented on its page and
//! every flag its page documents is one it takes.

/// Exit codes of every subcommand.
pub mod exit {
    /// Done.
    #[allow(dead_code)]
    pub const OK: u8 = 0;
    /// Failed (or, for `verify`, invalid).
    pub const FAILED: u8 = 1;
    /// Usage.
    pub const USAGE: u8 = 2;
    /// Waiting: try again later (the node not up). `validator status` gives
    /// it only when the node is not running (round 6's operator: it gave 3
    /// for a dead node and for a healthy one waiting out release night, so
    /// a watchdog could not tell them apart).
    pub const WAITING: u8 = 3;
    /// A part another lane builds is not in this build yet. None is left at
    /// release.
    pub const NOT_YET: u8 = 4;
    /// `validator status`: the node runs, and something needs you: an open
    /// alert that needs you, or a warning, or a setup step (a key, its
    /// authorization).
    pub const NEEDS_YOU: u8 = 5;
    /// `validator verify cert --full`: the certificate verifies, but this
    /// validator could not run every check (it has not computed the day).
    pub const INCOMPLETE: u8 = 6;
}

/// The line every page and the usage end with (P53 §15.4), as the tester
/// guide says it: testers send their logs to 6529 in a DM they start
/// themselves (B16).
pub const NEVER_DM: &str = "6529 never starts a DM with you or asks for a seed phrase.";

/// A subcommand: its flags and its manual page.
#[derive(Clone, Copy, Debug)]
pub struct Spec {
    /// `validator <name>` (two words for `grant draft` and the like).
    pub name: &'static str,
    /// Flags that take a value. Those ending in `...` may repeat.
    pub valued: &'static [&'static str],
    /// Flags without a value.
    pub switches: &'static [&'static str],
    /// Positional arguments: the fewest and the most.
    pub positional: (usize, usize),
    /// The lane that built it (ARCHITECTURE.md, "Lane ownership"): the
    /// manual's record of who owns the command.
    #[allow(dead_code)]
    pub lane: &'static str,
    /// One line of help: the NAME line and the usage list.
    pub about: &'static str,
    /// SYNOPSIS lines, each after `validator `.
    pub synopsis: &'static [&'static str],
    /// DESCRIPTION: paragraphs separated by blank lines; a paragraph whose
    /// lines start with two spaces is kept as written.
    pub description: &'static str,
    /// OPTIONS: (the flag as written with its value, what it does).
    pub options: &'static [(&'static str, &'static str)],
    /// EXIT STATUS beyond the codes every command shares.
    pub exit: &'static str,
    /// FILES.
    pub files: &'static [(&'static str, &'static str)],
    /// EXAMPLES: (the command line, what it does).
    pub examples: &'static [(&'static str, &'static str)],
    /// SEE ALSO.
    pub see_also: &'static str,
}

/// Parsed flags.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Parsed {
    /// `--flag value` pairs, in order (repeatable flags appear repeatedly).
    pub values: Vec<(String, String)>,
    /// Switches given.
    pub switches: Vec<String>,
    /// Positional arguments.
    pub positional: Vec<String>,
}

impl Parsed {
    /// The value of a flag given once.
    pub fn get(&self, k: &str) -> Option<&str> {
        self.values.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str())
    }

    /// Every value of a repeatable flag.
    pub fn all(&self, k: &str) -> Vec<&str> {
        self.values.iter().filter(|(n, _)| n == k).map(|(_, v)| v.as_str()).collect()
    }

    /// Whether a switch was given.
    pub fn has(&self, k: &str) -> bool {
        self.switches.iter().any(|s| s == k)
    }
}

/// Parses `args` against `spec`.
///
/// # Errors
///
/// An unknown flag, a missing value, a non-repeatable flag twice, a switch
/// given a value, or the wrong number of positional arguments.
pub fn parse(spec: &Spec, args: &[String]) -> Result<Parsed, String> {
    let mut p = Parsed::default();
    let mut i = 0;
    let mut only_positional = false;
    while i < args.len() {
        let raw = args[i].as_str();
        if only_positional || !raw.starts_with("--") || raw == "-" {
            p.positional.push(raw.to_string());
            i += 1;
            continue;
        }
        if raw == "--" {
            only_positional = true;
            i += 1;
            continue;
        }
        let (a, inline) = match raw.split_once('=') {
            Some((a, v)) => (a, Some(v)),
            None => (raw, None),
        };
        if spec.switches.contains(&a) {
            if inline.is_some() {
                return Err(format!("{a} takes no value"));
            }
            p.switches.push(a.to_string());
            i += 1;
        } else if let Some(v) = spec.valued.iter().find(|v| v.trim_end_matches("...") == a) {
            let value = match inline {
                Some(v) => {
                    i += 1;
                    v.to_string()
                }
                None => {
                    let v = args.get(i + 1).ok_or_else(|| format!("{a} needs a value"))?;
                    i += 2;
                    v.clone()
                }
            };
            if !v.ends_with("...") && p.values.iter().any(|(k, _)| k == a) {
                return Err(format!("{a} given twice"));
            }
            p.values.push((a.to_string(), value));
        } else {
            return Err(format!("unknown flag {a}"));
        }
    }
    let (lo, hi) = spec.positional;
    if p.positional.len() < lo || p.positional.len() > hi {
        return Err(match (lo, hi) {
            (0, 0) => format!("{} takes no arguments (got {:?})", spec.name, p.positional),
            (l, h) if l == h => format!("{} takes {l} argument{}", spec.name, if l == 1 { "" } else { "s" }),
            _ => format!("{} takes {lo} to {hi} arguments", spec.name),
        });
    }
    Ok(p)
}

/// Whether `args` ask for the page (`--help` or `-h`, before any `--`).
pub fn wants_help(args: &[String]) -> bool {
    args.iter().take_while(|a| *a != "--").any(|a| a == "--help" || a == "-h")
}

// ------------------------------------------------------------------ pages --

const DATA_DIR: (&str, &str) = (
    "--data-dir DIR",
    "The validator's folder. The installed validator's is C:\\ProgramData\\6529-validator (Windows), \
     /var/lib/6529-validator (Linux) and ~/Library/Application Support/6529-validator (macOS); status, awards, \
     open, id, peers, bootstrap, pause and resume look there first. Otherwise the default is $VALIDATOR_DATA_DIR, \
     else the folder for a validator you run yourself: ~/.local/share/6529-validator (Linux), the macOS one \
     above, %LOCALAPPDATA%\\6529-validator (Windows).",
);
const JSON: (&str, &str) = ("--json", "Print one JSON object instead of text, for scripts.");

const FILES_CONFIG: (&str, &str) = ("DIR/config.toml", "The settings file. The page's Settings writes it too.");
const FILES_MODE_AUTO: (&str, &str) = (
    "DIR/mode-auto",
    "Written when --mode auto chose a data center: the cloud this machine says it runs in. The page then says \
     the mode was chosen by itself. A mode you choose removes it.",
);
const FILES_PASSWORD: (&str, &str) = (
    "DIR/secrets/password",
    "The password of the encrypted key files, readable only by the validator's account. It sits beside the \
     keys so the validator starts by itself. The validator never prints or logs it.",
);
const FILES_KEYS: (&str, &str) = (
    "DIR/keys/",
    "Validator keys: KEYID.keystore.json, the encrypted key, and KEYID.json, its public part. keys/session/ holds \
     the validator's session key for its 6529 chain transactions, encrypted the same way. Never copy keys/ \
     without signer/ beside it.",
);
const FILES_SIGNER: (&str, &str) = (
    "DIR/signer/",
    "Each key's signing records: the last day it signed, and what it signed on the 6529 chain, so it never signs \
     anything twice. Never restore the validator's folder from a backup, and never copy it to another computer. A \
     copy can sign twice.",
);
const FILES_GRANTS: (&str, &str) = (
    "DIR/grants/ACCOUNT-VERSION.json",
    "Authorizations drafted here: the message the wallet signs, the keys with their join codes, and once signed \
     the authorization.",
);
const FILES_API: (&str, &str) = (
    "DIR/run/api.json",
    "Written by the running validator: its local API's address and the token the command line uses.",
);
const FILES_PORT: (&str, &str) = (
    "DIR/ui/port.json",
    "This install's own port for the page, drawn at random once (none when ui.bind sets an address).",
);
const FILES_STATUS: (&str, &str) =
    ("DIR/run/status.json", "The running validator's last status, read when it is not running.");

/// `validator init`. 6529.io's frozen cloud-init-v1.sh runs `init
/// --data-dir DIR --mode datacenter --ui-bind 127.0.0.1:6530 --force`, so
/// those flags and that mode word stay (tests/cloud_init_v1.rs; see
/// ops/docs/validator-download-page.md in the frontend repo).
pub const INIT: Spec = Spec {
    name: "init",
    valued: &[
        "--data-dir",
        "--mode",
        "--network",
        "--devnet-genesis",
        "--node-index",
        "--execution",
        "--beacon",
        "--archive",
        "--own-execution",
        "--own-beacon",
        "--checkpoint",
        "--tor",
        "--history",
        "--ui-bind",
        "--name",
        "--password-file",
    ],
    switches: &["--force", "--json"],
    positional: (0, 0),
    lane: "cli",
    about: "set up this computer's validator",
    synopsis: &[
        "init [--data-dir DIR] [--mode home|datacenter|auto] [--tor on|off] [--history network|full|unchecked]",
        "     [--execution LIST] [--beacon LIST] [--archive LIST] [--own-execution URL] [--own-beacon URL]",
        "     [--checkpoint 0xROOT] [--ui-bind ADDR] [--name TEXT] [--password-file FILE]",
        "     [--network mainnet|devnet --devnet-genesis FILE --node-index N] [--force] [--json]",
    ],
    description: "Sets up the folder of one validator. It writes config.toml with every choice made here and the \
         defaults of the mode for the rest, and makes the folders the validator uses. If no password file \
         exists yet, it writes a random password to secrets/password. The key file is encrypted with it, and it \
         sits beside the key so the validator starts by itself. It sends nothing anywhere and makes no key: `validator keygen` makes the key.\n\n\
         At home the validator reaches other validators and Ethereum servers through its built-in Tor client \
         and shows no internet address. In a data center (--mode datacenter) it connects directly, with Tor off \
         unless asked, keeps one peer ID, and can listen on a public address (p2p.listen in config.toml). By \
         default (--mode auto) it runs in a data center when this machine says it is a virtual machine of a \
         public cloud, such as Amazon EC2, and at home anywhere else; --force without --mode keeps the mode you \
         chose. Either way it sends each signature right after it signs.\n\n\
         Every answer from an Ethereum server is checked against the signatures Ethereum's stakers put on each \
         block, so the servers chosen here affect only speed and privacy. With your own Ethereum node (--own-execution and --own-beacon), your \
         signatures count as read from your own node once the validator checks that node is in step with \
         Ethereum.\n\n\
         By default (--history network) the history of every card transfer and consolidation since 2021 comes \
         from the network, and the validator keeps it only if it matches a record of an agreed day that 6529 \
         signed: the one in this release, or a newer one in 6529's signed list of releases. --history full checks every block from the contracts' start itself, which \
         needs your own node or era1 files. --history unchecked, for testing, reads the history from Ethereum \
         servers without checking it, so this validator computes but never signs.\n\n\
         An existing config.toml is never replaced without --force. The password file is never replaced.",
    options: &[
        DATA_DIR,
        (
            "--mode home|datacenter|auto",
            "home: it only connects out, with Tor on. datacenter: it connects directly, with Tor off unless asked, \
             and keeps one peer ID. auto (the default): datacenter on a public cloud's virtual machine, as the \
             machine itself says, and home anywhere else. With --network devnet the default is datacenter, as \
             `devnet init` makes its nodes.",
        ),
        ("--network mainnet|devnet", "Mainnet (default), or a local devnet named by --devnet-genesis."),
        ("--devnet-genesis FILE", "A devnet's shared devnet.toml (written by `validator devnet init`)."),
        ("--node-index N", "This node's place in the devnet's node list. Default 0."),
        (
            "--execution LIST",
            "Execution JSON-RPC servers, comma-separated `name=url` or `url` entries. Default: public servers.",
        ),
        ("--beacon LIST", "Beacon API servers with the light-client routes. Default: public servers."),
        ("--archive LIST", "Servers that answer for older blocks (archive data). Default: public servers."),
        ("--own-execution URL", "Your own execution client, such as http://127.0.0.1:8545. Needs --own-beacon."),
        ("--own-beacon URL", "Your own consensus client's beacon API, such as http://127.0.0.1:5052."),
        (
            "--checkpoint 0xROOT",
            "An Ethereum block to start checking from (its beacon block root), only if you set your own. Without \
             one, a block two servers agree on is used, and the validator says so.",
        ),
        ("--tor on|off", "The built-in Tor client. Default: on at home, off in a data center."),
        ("--history network|full|unchecked", "How the validator gets the history (see above). Default network."),
        (
            "--ui-bind ADDR",
            "The page's and the local API's address, IP:PORT on loopback. Default: a port of this install's own on \
             127.0.0.1, drawn at random once and kept; validator open --print shows it.",
        ),
        (
            "--name TEXT",
            "A label for this machine, shown in the UI. The validator never publishes it or sends it to a peer.",
        ),
        (
            "--password-file FILE",
            "Use FILE as the key files' password file instead of DIR/secrets/password. It is created with a random \
             password if it does not exist.",
        ),
        (
            "--force",
            "Replace an existing config.toml. Keys, their signing records, the password, the peers you added and, \
             without --mode, the mode you chose are kept.",
        ),
        JSON,
    ],
    exit: "1 the directory or a file could not be written; 2 a bad flag or a configuration that does not \
           validate, or config.toml exists without --force.",
    files: &[FILES_CONFIG, FILES_PASSWORD, FILES_MODE_AUTO],
    examples: &[
        (
            "validator init",
            "A validator on mainnet with the defaults: at home with Tor on, or in a data center on a cloud server.",
        ),
        (
            "validator init --own-execution http://127.0.0.1:8545 --own-beacon http://127.0.0.1:5052 --history full",
            "Use your own Ethereum node, and check the whole history yourself.",
        ),
        (
            "validator init --mode datacenter --data-dir /var/lib/6529-validator",
            "A data center validator, in a service's folder.",
        ),
    ],
    see_also: "validator keygen, validator grant, validator run, docs/install/",
};

/// `validator keygen`.
pub const KEYGEN: Spec = Spec {
    name: "keygen",
    valued: &["--data-dir", "--label", "--account", "--code"],
    switches: &["--json"],
    positional: (0, 0),
    lane: "cli",
    about: "make this computer's validator key",
    synopsis: &[
        "keygen [--data-dir DIR] [--label TEXT] [--account 0xWALLET] [--json]",
        "keygen --code KEYID --account 0xWALLET [--data-dir DIR] [--json]",
    ],
    description: "Makes this computer's validator key and keeps it encrypted in the data folder. Its password \
         is kept in secrets/password beside it, so the validator starts by itself. Its signing record starts \
         empty. It prints the key's ID and its key code, such as 9f3a2c71: the end of its public key, which your \
         wallet and every screen show. The key and the password are never printed or logged.\n\n\
         A validator key signs only validator messages, such as the daily TDH result. It can't move NFTs or \
         funds. A wallet of your account \
         authorizes it (`validator grant sign-page`, or `validator grant draft`). With --account, keygen also \
         prints the key's join code for that wallet: the key's public part and its proof that it signs for that \
         wallet. Take the join code to the computer where you draft the authorization, if that is another one.\n\n\
         With --code KEYID --account, nothing is made: it prints the join code of a key this computer holds.\n\n\
         Keep each key on one computer. A copy, from a backup, a disk copy or another computer, can sign a day \
         twice, and then your account doesn't count for 30 days or more. Don't copy the validator's folder, and \
         don't put an old copy of it back. If you lose it, or this computer is replaced, make a new key and \
         authorize it. An account can have up to 16 keys, \
         one per computer, each with its share of the account's TDH. The page explains keys under Keys › How \
         keys work.\n\n\
         Technical: a BLS12-381 key in an EIP-2335 keystore, made from the operating system's randomness.",
    options: &[
        DATA_DIR,
        ("--label TEXT", "A name for the key, shown on the page. It is never published."),
        ("--account 0xWALLET", "Also print the join code for this wallet (the wallet that authorizes the key)."),
        (
            "--code KEYID",
            "Print the join code of this existing key instead of making one: its full ID, a unique start of it, or \
             its key code. Needs --account.",
        ),
        JSON,
    ],
    exit: "1 no password file, a key file that does not open, or the key could not be written; 2 a bad flag.",
    files: &[FILES_PASSWORD, FILES_KEYS, FILES_SIGNER],
    examples: &[
        ("validator keygen --label \"Closet Pi\"", "Make this computer's validator key."),
        (
            "validator keygen --code 9f3a2c71 --account 0xWALLET > key-code.json",
            "Save the join code, to draft the authorization on another computer.",
        ),
    ],
    see_also: "validator grant draft, validator init",
};

/// `validator grant draft`.
pub const GRANT_DRAFT: Spec = Spec {
    name: "grant draft",
    valued: &["--data-dir", "--account", "--key...", "--key-code...", "--auth-version", "--ref-block", "--out"],
    switches: &["--revoke", "--qr", "--json"],
    positional: (0, 0),
    lane: "cli",
    about: "print the authorization for your wallet to sign",
    synopsis: &[
        "grant draft --account 0xWALLET [--key KEYID[:SHARE]]... [--key-code FILE[:SHARE]]...",
        "     [--auth-version N] [--ref-block NUMBER:0xHASH] [--out FILE] [--qr] [--data-dir DIR] [--json]",
        "grant draft --account 0xWALLET --revoke [--auth-version N] [--ref-block NUMBER:0xHASH]",
    ],
    description: "Drafts an authorization (a grant): the message a wallet of your account signs to say which \
         validator keys sign for the account. It prints the message as EIP-712 typed data (the JSON that \
         eth_signTypedData_v4 and `cast wallet sign --data` take), the digest the wallet signs, and how to sign \
         it. Signing sends no transaction, so it costs nothing and moves no NFTs or funds. The message names no \
         chain, so any wallet can sign it offline.\n\n\
         Name the keys by their ID (this computer's keys) or by a join code file (another computer's key, from \
         `validator keygen --account`). Each key has a share out of 10,000: the account's TDH is divided among \
         its keys in proportion to their shares. With no share given, the 10,000 are split evenly, so one key \
         gets 10,000, all of the account. Up to 16 keys. --revoke drafts an authorization with no keys, which \
         stops every key of the account. With no --key and no --key-code, the one key this computer holds is \
         used.\n\n\
         The authorization names a recent final Ethereum block, so it counts from the first day counted after \
         that block. A running validator supplies its newest final block; without one, give --ref-block. A new \
         authorization replaces the old one only with a higher number (authVersion), and two different \
         authorizations of one account with the same number cancel that number. So the running validator \
         first asks other validators for the account's authorizations and drafts the next number, and refuses \
         while none answers; with --ref-block, give --auth-version. How keys work: open the page (validator \
         open) and go to Keys › How keys work.\n\n\
         The draft is kept in grants/ACCOUNT-VERSION.json until `validator grant import` adds the signature.",
    options: &[
        DATA_DIR,
        (
            "--account 0xWALLET",
            "The wallet that signs: any of the wallets in the consolidated account that holds your TDH. If you never \
             consolidated wallets on 6529.io, each wallet is its own account. Use the one with the most TDH.",
        ),
        ("--key KEYID[:SHARE]", "A key this computer holds (its ID, the start of it, or its key code) and its share (1 to 10,000)."),
        ("--key-code FILE[:SHARE]", "Another computer's key, from its join code file, and its share."),
        ("--auth-version N", "The authorization's number. Default: the next one, as the running validator and the validators it reaches know the account's; it refuses to guess while none answers. Required with --ref-block. A number given is used as it is, with a warning: two different authorizations with one number cancel it."),
        ("--ref-block NUMBER:0xHASH", "The final Ethereum block it names, when no validator is running to supply one."),
        ("--revoke", "An authorization with no keys: every key of the account stops signing for it."),
        (
            "--out FILE",
            "Also write the typed data to FILE (for `cast wallet sign --data --from-file FILE`). With `-`, the \
             typed data alone goes to standard output and the rest to standard error, so your shell saves it \
             where the validator's account may not write: `sudo -u validator6529 validator grant draft ... \
             --out - > grant.json`.",
        ),
        (
            "--qr",
            "Also draw the typed data as a QR code in the terminal, for a wallet on another device that scans \
             text (light modules drawn, for a dark terminal). A grant with many keys may not fit one code.",
        ),
        JSON,
    ],
    exit: "1 a key could not be read or its join code made; 2 a bad flag, a join code for another wallet, more \
           than 16 keys, or no reference block (start the validator or give --ref-block); 3 the validator has no \
           final block yet.",
    files: &[FILES_KEYS, FILES_GRANTS, FILES_API],
    examples: &[
        (
            "validator grant draft --account 0xWALLET --key 9f3a2c71 --out grant.json",
            "Draft an authorization for this computer's key and save the message.",
        ),
        (
            "cast wallet sign --data --from-file grant.json --ledger",
            "Sign it with Foundry and a hardware wallet (or --interactive, --keystore ...).",
        ),
        ("validator grant sign-page --account 0xWALLET", "Or sign it in your browser's wallet."),
        (
            "sudo -u validator6529 validator grant draft --data-dir /var/lib/6529-validator --account 0xWALLET \
             --key 9f3a2c71 --out - > grant.json",
            "The Linux service's validator (the .deb): as its account, the message saved in your folder.",
        ),
    ],
    see_also: "validator grant import, validator grant sign-page, validator keygen",
};

/// `validator grant import`.
pub const GRANT_IMPORT: Spec = Spec {
    name: "grant import",
    valued: &["--data-dir", "--account", "--auth-version", "--signature", "--signature-file"],
    switches: &["--json"],
    positional: (0, 0),
    lane: "cli",
    about: "add your wallet's signature and send it out",
    synopsis: &[
        "grant import --account 0xWALLET (--signature 0xSIG | --signature-file FILE) [--auth-version N]",
        "     [--data-dir DIR] [--json]",
    ],
    description: "Adds the wallet's signature to a draft and checks the authorization as every validator will: \
         the signature must come from the wallet (65 bytes, low s), and every key's proof must hold for that \
         wallet. A signature with v of 0 or 1 is taken as 27 or 28.\n\n\
         If the validator is running, it checks the named block against Ethereum, keeps the authorization and \
         sends it to other validators at once, and this prints the first day it counts. If not, the \
         authorization is kept here and the validator sends it when it starts.\n\n\
         The draft is the newest drafted for the wallet unless --auth-version names another.",
    options: &[
        DATA_DIR,
        ("--account 0xWALLET", "The wallet that signed."),
        ("--auth-version N", "Which draft, by its number. Default: the highest drafted here for the wallet."),
        ("--signature 0xSIG", "The signature, 65 bytes in hex: r, s and v, as wallets return it."),
        (
            "--signature-file FILE",
            "Read the signature from FILE (hex, or JSON with a \"signature\" field); `-` reads standard input, \
             so your shell reads a file the validator's account may not: `... --signature-file - < sig.txt`.",
        ),
        JSON,
    ],
    exit: "1 the signature or a key's proof does not check, or the validator refused the authorization; 2 a bad \
           flag or no such draft.",
    files: &[FILES_GRANTS, FILES_API],
    examples: &[
        (
            "validator grant import --account 0xWALLET --signature 0x...",
            "Import the signature `cast wallet sign` printed.",
        ),
        (
            "sudo -u validator6529 validator grant import --data-dir /var/lib/6529-validator --account 0xWALLET \
             --signature-file - < sig.txt",
            "The Linux service's validator (the .deb): your sig.txt, read by your shell.",
        ),
    ],
    see_also: "validator grant draft, validator grant show",
};

/// `validator grant sign-page`.
pub const GRANT_SIGN_PAGE: Spec = Spec {
    name: "grant sign-page",
    valued: &["--data-dir", "--account", "--bind", "--ref-block"],
    switches: &["--no-open"],
    positional: (0, 0),
    lane: "cli (page: ui)",
    about: "sign the authorization with your browser's wallet",
    synopsis: &["grant sign-page --account 0xWALLET [--bind 127.0.0.1:PORT] [--ref-block NUMBER:0xHASH] [--no-open] [--data-dir DIR]"],
    description: "Serves a page on this computer only (its loopback address), opens it in your default browser, \
         and lets the browser's wallet (MetaMask, Rabby, Frame and others) sign the authorization. The page \
         drafts it here, asks the wallet to sign, and takes the signature back, as `validator grant import` \
         would. Nothing is sent to 6529 or any other server, and signing costs nothing.\n\n\
         A wallet that refuses a message that names no chain is told so: use `validator grant draft` with `cast \
         wallet sign` instead. Only this authorization lets your keys sign; signing in to a tracker or a website \
         does not.\n\n\
         The page stops once the authorization is added, or on Ctrl-C.",
    options: &[
        DATA_DIR,
        ("--account 0xWALLET", "The wallet the page expects; another account in the wallet is refused."),
        ("--bind ADDR", "Loopback address and port. Default 127.0.0.1:0 (any free port). A public address is refused."),
        ("--ref-block NUMBER:0xHASH", "The Ethereum block the authorization names, when no validator is running to supply one."),
        ("--no-open", "Print the page's address instead of opening a browser."),
    ],
    exit: "1 the page could not start or the authorization was refused; 2 a bad flag or a non-loopback --bind.",
    files: &[FILES_GRANTS],
    examples: &[("validator grant sign-page --account 0xWALLET", "Sign the authorization in the browser's wallet.")],
    see_also: "validator grant draft, validator grant import",
};

/// `validator grant phone`.
pub const GRANT_PHONE: Spec = Spec {
    name: "grant phone",
    valued: &["--data-dir", "--account", "--key...", "--key-code...", "--auth-version", "--ref-block"],
    switches: &["--revoke"],
    positional: (0, 0),
    lane: "cli",
    about: "sign the authorization with your phone's wallet, from a terminal",
    synopsis: &[
        "grant phone --account 0xWALLET [--key KEYID[:SHARE]]... [--key-code FILE[:SHARE]]...",
        "     [--auth-version N] [--ref-block NUMBER:0xHASH] [--data-dir DIR]",
        "grant phone --account 0xWALLET --revoke [--auth-version N] [--ref-block NUMBER:0xHASH]",
    ],
    description: "Drafts the authorization as `validator grant draft` does, then prints a QR code and a link to \
         6529.io's signing page, with the draft in the link. Scan the QR code with your phone, or open the link \
         on any device whose wallet holds the account, and sign there. Then copy the signature and paste it \
         here, by a shared clipboard or a message to yourself: the command checks it and sends it out as \
         `validator grant import` does. It needs only a terminal, such as an SSH session or a cloud provider's \
         browser console, with no browser on this computer and no SSH tunnel.\n\n\
         The draft travels in the link after the #, which browsers never send to a server. This computer never \
         contacts 6529.io: it only prints the link. Signing sends no transaction, so it costs nothing and moves \
         no NFTs or funds. Sign only if your phone shows the key codes this command prints.\n\n\
         The QR code is for up to 4 keys and comes last, right above the question. It is up to 80 columns wide \
         and 40 lines tall. In a window too small for it, the command prints the link alone and says the size \
         the code needs. Make the window bigger and run the command again: the new draft replaces the unsigned \
         one. It joins a signature broken over lines. An \
         empty line or the end of input leaves the draft saved and prints the `validator grant import` line \
         that finishes it later. When standard input is not a terminal (a script), it prints that line after \
         the link and does not wait.",
    options: &[
        DATA_DIR,
        (
            "--account 0xWALLET",
            "The wallet that signs: any of the wallets in the consolidated account that holds your TDH.",
        ),
        ("--key KEYID[:SHARE]", "A key this computer holds and its share, as for `validator grant draft`. Default: the one key this computer holds, with all of the account."),
        (
            "--key-code FILE[:SHARE]",
            "Another computer's key, from its join code file, and its share. When the command runs as the \
             service's account (sudo -u validator6529), that account reads FILE: put it where it may, such as /tmp.",
        ),
        ("--auth-version N", "The authorization's number, as for `validator grant draft`. Default: the next one, from the running validator."),
        ("--ref-block NUMBER:0xHASH", "The final Ethereum block it names, when no validator is running to supply one."),
        ("--revoke", "An authorization with no keys: every key of the account stops signing for it."),
    ],
    exit: "1 this computer's key or folder could not be read, three pastes were not the wallet's signature, or \
           the validator refused the authorization; 2 a bad flag, a --key-code file that can't be read, more than \
           16 keys, no reference block (start the validator or give --ref-block), or the installed service's \
           folder, which this account may not read (it prints the line that runs the command as the service's \
           account).",
    files: &[FILES_KEYS, FILES_GRANTS, FILES_API],
    examples: &[
        ("validator grant phone --account 0xWALLET", "Authorize this computer's key with the wallet on your phone."),
        (
            "sudo -u validator6529 validator grant phone --data-dir /var/lib/6529-validator --account 0xWALLET",
            "The Linux service's validator (the .deb), as its account.",
        ),
    ],
    see_also: "validator grant sign-page, validator grant draft, validator grant import",
};

/// `validator grant show`.
pub const GRANT_SHOW: Spec = Spec {
    name: "grant show",
    valued: &["--data-dir"],
    switches: &["--json"],
    positional: (0, 0),
    lane: "cli",
    about: "the authorizations drafted here",
    synopsis: &["grant show [--data-dir DIR] [--json]"],
    description: "Lists the authorizations drafted on this computer with their state: DRAFT (waiting for the \
         wallet's signature), SUBMITTED (signed, and kept or sent), EFFECTIVE (it counts today), SUPERSEDED (a \
         newer authorization of the account replaced it) or VOIDED (the wallet signed two different authorizations \
         with this number, so neither counts). When the validator is running, its view is shown; \
         otherwise the files in grants/.",
    options: &[DATA_DIR, JSON],
    exit: "",
    files: &[FILES_GRANTS, FILES_API],
    examples: &[("validator grant show", "What this computer has drafted and signed.")],
    see_also: "validator grant draft, validator status",
};

/// `validator run`.
pub const RUN: Spec = Spec {
    name: "run",
    valued: &["--data-dir", "--config", "--log-format", "--log-level"],
    switches: &["--no-ui", "--no-browser", "--api-frozen-snapshot"],
    positional: (0, 0),
    lane: "cli (node: node-core)",
    about: "run the validator here until stopped",
    synopsis: &[
        "run [--data-dir DIR] [--config FILE] [--no-ui] [--no-browser] [--log-format text|json] [--log-level LEVEL]",
        "run --api-frozen-snapshot [--data-dir DIR] [--config FILE]",
    ],
    description: "Runs the validator until stopped (Ctrl-C, or the service manager). Every day it computes the \
         day's TDH twice, with two programs written separately, from Ethereum data it checks itself. It \
         signs the day's result with each validator key only if both programs agree, and sends the signature \
         to other validators. It builds the day's certificate from the signatures it has verified.\n\n\
         At home the validator reaches other validators and Ethereum servers through its built-in Tor client \
         and shows no internet address. Its page and local API listen on 127.0.0.1 only, on a port of this \
         install's own: drawn at random once and kept in DIR/ui/port.json, and drawn again if another program \
         takes it (ui.bind sets an address instead). DIR/run/api.json names the address. The page opens in the \
         browser unless --no-browser or ui.open_browser = false.\n\n\
         Only one validator runs per folder: a second `validator run` on the same folder stops at once.",
    options: &[
        DATA_DIR,
        ("--config FILE", "Read the configuration from FILE instead of DIR/config.toml."),
        (
            "--no-ui",
            "Serve neither the page nor the local API (`validator status` then reads the last status written).",
        ),
        ("--no-browser", "Don't open the page in a browser at start; print its address."),
        ("--log-format text|json", "Log lines as text (default) or one JSON object per line."),
        ("--log-level LEVEL", "error, warn, info (default), debug or trace."),
        (
            "--api-frozen-snapshot",
            "Only for recordings. Stop the node on DIR first. Runs no validator: serves the chain's API (API \
             mode, on [chain.api] listen) from DIR's chain as its node left it, frozen at its finalized block, \
             from a private copy in the temporary folder (TMPDIR, TEMP or TMP), so DIR is never written. Every \
             answer carries X-6529-Frozen: HEIGHT and no transaction is taken; Ctrl-C or Ctrl-Break stops it and \
             removes the copy (closing the window leaves it for the next start to remove). Refused when a node runs on DIR, DIR holds a validator key, the configuration names a peer, \
             DIR has no chain store for its genesis or one never started, or with --no-ui, --no-browser, \
             --log-format or --log-level.",
        ),
    ],
    exit: "0 stopped cleanly; 1 failed to start or stopped on an error (the reason is logged); 2 a bad flag or \
           a configuration that does not check; 4 a part of the validator is not in this build.",
    files: &[
        FILES_CONFIG,
        FILES_PASSWORD,
        FILES_KEYS,
        FILES_SIGNER,
        FILES_API,
        FILES_PORT,
        FILES_STATUS,
        ("DIR/logs/validator.log", "The log, when log.file is on (default)."),
    ],
    examples: &[
        ("validator run", "Run in the foreground."),
        ("validator run --data-dir /var/lib/6529-validator --no-browser", "As a service runs it."),
    ],
    see_also: "validator status, validator service, validator init",
};

/// `validator status`.
pub const STATUS: Spec = Spec {
    name: "status",
    valued: &["--data-dir", "--day", "--cycle", "--watch", "--account"],
    switches: &["--verbose", "--json"],
    positional: (0, 0),
    lane: "cli",
    about: "what the validator is doing, and what needs you",
    synopsis: &[
        "status [--data-dir DIR] [--account 0xWALLET] [--verbose] [--watch SECS] [--json]",
        "status [--data-dir DIR] --day DATE [--verbose] [--json]",
        "status [--data-dir DIR] --cycle N [--verbose] [--json]   (for scripts)",
    ],
    description: "Shows today in one line, one fact with its number, and \"Nothing to do.\" or the one thing to \
         do, then a row each for this validator, Ethereum, other validators, Tor and the 6529 chain, and any alert \
         that needs you. The 6529 chain's row says whether it follows the chain, and today so far: its blocks and \
         votes, what it earned, what is vesting and the next payout. --verbose adds the rest: today's \
         certificate, your recent days, the keys, the servers, who served the history, the network's past week, \
         the 6529 chain's blocks, rules, awards and keys, and every alert. validator awards shows each day's \
         awards.\n\n\
         It asks the running validator's local API (run/api.json). When the validator is not running it shows \
         the last status the validator wrote (run/status.json), says how old it is, and exits 3.\n\n\
         With --json it prints the API's StatusSnapshot (format 1) unchanged, or with --day the day's \
         CycleDetail; validator awards --json prints the 6529 chain's JSON. With --watch it repeats every SECS seconds \
         until Ctrl-C (with --json, one object per line).",
    options: &[
        DATA_DIR,
        (
            "--day DATE",
            "One day in detail, such as --day 2026-11-14: its record, the signatures held for each result, and the \
             reports.",
        ),
        ("--cycle N", "For scripts, the same day by its number, the days since 1 Jan 1970 (20771 is Sat 14 Nov 2026)."),
        (
            "--verbose",
            "Everything the status knows. With --day, also the parts of the result code (walletRoot, tokenRoot, \
             tdhRuleId, historyRoot) and the TDH that signed by where it read Ethereum.",
        ),
        ("--watch SECS", "Repeat every SECS seconds (1 to 3,600) until Ctrl-C."),
        (
            "--account 0xWALLET",
            "Where this computer signs for two or more identities, the status of the one that wallet is in: its key, \
             its days and its record. Without it the status is the computer's, and a line lists each identity.",
        ),
        JSON,
    ],
    exit: "0 the validator runs and nothing needs you, waiting for the day's data or the network's first day \
         included; 5 the validator runs, but something needs you: an open alert that needs you, or a warning, \
         or a setup step (a key, its authorization), or a restart an update waits for; 3 the validator is not \
         running (its last status, if any, is shown); 1 the API answered with an error.",
    files: &[FILES_API, FILES_STATUS],
    examples: &[
        ("validator status", "Today, and what needs you."),
        ("validator status --verbose", "Everything, in plain words."),
        ("validator status --json | jq .cycles[0].state", "Today's state for a script."),
        ("validator status --day 2026-10-31", "One day in detail (Sat 31 Oct 2026)."),
    ],
    see_also: "validator awards, validator run, validator verify cert",
};

/// `validator awards` (rc.18).
pub const AWARDS: Spec = Spec {
    name: "awards",
    valued: &["--data-dir", "--day", "--watch"],
    switches: &["--json"],
    positional: (0, 0),
    lane: "cli",
    about: "what this validator earned on the 6529 chain, and what is vesting",
    synopsis: &["awards [--data-dir DIR] [--watch SECS] [--json]", "awards [--data-dir DIR] --day DATE [--json]"],
    description: "Shows how far the 6529 chain is on this computer: its newest block, the newest safe one and the \
         newest final one. A block is safe once more than two thirds of the validators' weight voted for it or a \
         block built on it, and final about 4 minutes later. Then today so far and each of the last 7 days: \
         the day's award, its part for blocks and its part for votes, what was released that day, and what was \
         still vesting after it. Then the totals since the first day: earned, released, to spend and still \
         vesting, the next payout, and, from rule version 3, the day all of what is vesting now is released if \
         nothing more is earned.\n\n\
         Every figure is the running validator's, from its local API (run/api.json); nothing is looked up \
         anywhere else. Amounts are rounded down to the cent. Each award starts vesting at 00:04 UTC the next \
         morning. Under rule version 1, 1/91 of what is vesting is released each day; from rule version 3, each \
         award is released in equal parts over 90 days. The output says which rule is in force.\n\n\
         With --json it prints the validator's own JSON unchanged, in one object: chain (GET /api/v1/chain), \
         awards (GET /api/v1/awards), days (GET /api/v1/awards/days, today and the 7 days before it, or the day \
         --day names) and me (GET /api/v1/chain/me, this computer's chain keys). Each is null when the validator \
         has none to give: no chain on this computer, no account for its keys, or not read yet. Amounts there \
         are base units, 18 decimals, as strings, and it exits 0 whenever the validator answered. With --watch \
         it repeats every SECS seconds until Ctrl-C (with --json, one object per line).",
    options: &[
        DATA_DIR,
        (
            "--day DATE",
            "One day in detail, such as --day 2026-11-14: its blocks, its award for blocks and for votes, when it \
             started vesting, and what was released. Today's is the day so far.",
        ),
        ("--watch SECS", "Repeat every SECS seconds (1 to 3,600) until Ctrl-C."),
        JSON,
    ],
    exit: "0 the validator answered, whatever the chain's state; 3 the validator is not running; 1 the API \
         answered with an error, the validator runs without its page (validator run --no-ui), or it holds no \
         award for the day --day names; 2 a --day still to come.",
    files: &[FILES_API],
    examples: &[
        ("validator awards", "Today, the last 7 days and the totals."),
        ("validator awards --day 2026-11-14", "One day in detail (Sat 14 Nov 2026)."),
        ("validator awards --watch 60", "The same, every minute."),
        ("validator awards --json | jq -r .awards.vesting", "What is vesting, in base units, for a script."),
    ],
    see_also: "validator status",
};

/// `validator diagnose tor`.
pub const DIAGNOSE_TOR: Spec = Spec {
    name: "diagnose tor",
    valued: &["--data-dir"],
    switches: &["--json"],
    positional: (0, 0),
    lane: "cli",
    about: "a report on Tor to paste where you ask for help",
    synopsis: &["diagnose tor [--data-dir DIR] [--json]"],
    description: "Prints what this computer tried to reach Tor and how far each way got: Tor's relays, Snowflake, \
         obfs4, WebTunnel, the Tor Project's bridge service and your own bridges, when, how many bridges answered, \
         the percentage Tor reached and why it stopped. Then the Ethereum servers asked through Tor and how they \
         answered, this computer's clock, the system and the release. It holds no IP address, bridge line, onion \
         or account address, web address or host name, so you can paste it where you ask for help.\n\n\
         The page offers the same report with Copy once Tor has not connected for 10 minutes, and Report a \
         problem in the app carries it. It reads the running validator's local API (run/api.json); when the \
         validator is not running it reports from the last status it wrote (run/status.json) and says how old \
         that is.",
    options: &[DATA_DIR, JSON],
    exit: "3 the validator is not running and has written no status yet.",
    files: &[FILES_API, FILES_STATUS],
    examples: &[
        ("validator diagnose tor", "The report, to copy."),
        ("validator diagnose tor --json | jq -r .text", "The same text, from the JSON."),
    ],
    see_also: "validator status",
};

/// `validator tor proxy` (rc.13).
pub const TOR_PROXY: Spec = Spec {
    name: "tor proxy",
    valued: &["--data-dir"],
    switches: &["--system", "--off", "--json"],
    positional: (0, 1),
    lane: "connect",
    about: "send Tor through a proxy program on this computer",
    synopsis: &[
        "tor proxy [--data-dir DIR] [--json]",
        "tor proxy URL [--data-dir DIR] [--json]",
        "tor proxy --system [--data-dir DIR] [--json]",
        "tor proxy --off [--data-dir DIR] [--json]",
    ],
    description: "Some networks let connections out only through a proxy program on this computer. Tor goes \
         through this computer's proxy only once you choose it, here or in Settings › Privacy.\n\n\
         Without an argument, it prints the proxy Tor goes through and the one this computer's settings name. \
         With one, the running validator saves it to config.toml and Tor goes through it at once. The proxy sees \
         that this computer connects to Tor, never what it sends.",
    options: &[
        ("URL", "socks5://, socks4:// or http:// and an IP address with its port, such as http://127.0.0.1:7890."),
        (
            "--system",
            "Use the proxy this computer's settings name: the network settings on a Mac, the Internet Options on \
             Windows, ALL_PROXY or HTTPS_PROXY elsewhere.",
        ),
        ("--off", "Connect to Tor directly again."),
        DATA_DIR,
        JSON,
    ],
    exit: "3 the validator is not running; 1 it refused the proxy, or this computer names none.",
    files: &[FILES_CONFIG, FILES_API],
    examples: &[
        ("validator tor proxy", "Show the proxy Tor goes through, and this computer's."),
        ("validator tor proxy --system", "Send Tor through this computer's proxy."),
        ("validator tor proxy socks5://127.0.0.1:7891", "Send Tor through this proxy."),
        ("validator tor proxy --off", "Connect to Tor directly again."),
    ],
    see_also: "validator diagnose tor, validator status",
};

/// `validator tor-speed` (rc.13).
pub const TOR_SPEED: Spec = Spec {
    name: "tor-speed",
    valued: &["--data-dir"],
    switches: &["--cancel", "--json"],
    positional: (0, 0),
    lane: "connect",
    about: "test how fast messages cross Tor from this computer",
    synopsis: &["tor-speed [--data-dir DIR] [--json]", "tor-speed --cancel [--data-dir DIR]"],
    description: "The running validator times a message between short-lived onion services through Tor: one hop, \
         as from one validator to another, and four in a row, as a vote crosses the network. It measures a vote's \
         size, a small block's and a large block's, three ways: as this validator runs Tor, through Snowflake, and \
         through one of the built-in obfs4 bridges, each bridge on a Tor connection of its own that it closes \
         after. It takes about 8 to 9 minutes, 15 at most, and goes on in the validator if this command stops. If \
         a test runs already, this command follows it.\n\n\
         It never starts Tor and never gets in the way of signing: it doesn't start while today's vote is due, and \
         stops itself if one becomes due, or if Tor stops or you choose to connect without it. The result is \
         timings and the kind of way into Tor only, never an address. Nothing is sent anywhere: copy the text if \
         you want to share it.",
    options: &[("--cancel", "Stop the test that runs."), DATA_DIR, JSON],
    exit: "3 the validator is not running, or the test can't start now; 1 the test stopped or was stopped before \
           it finished, or the running validator is older than 0.1.0-rc.13.",
    files: &[FILES_API],
    examples: &[
        ("validator tor-speed", "Run the test and print the result."),
        ("validator tor-speed --cancel", "Stop it."),
    ],
    see_also: "validator diagnose tor, validator tor proxy, validator status",
};

/// `validator id`.
pub const ID: Spec = Spec {
    name: "id",
    valued: &["--data-dir"],
    switches: &["--json"],
    positional: (0, 0),
    lane: "cli",
    about: "this validator's address for other validators",
    synopsis: &["id [--data-dir DIR] [--json]"],
    description: "Prints this validator's peer ID, the last part of its address (`.../p2p/<peer id>`), then, one \
         per line, the addresses another validator adds for this one (its onion address and the addresses it \
         announces). The page's Settings › Peers takes these lines pasted whole. For the ID alone, use \
         --json.\n\n\
         A running validator is asked first (its local API). Otherwise the ID comes from DIR/p2p/identity.key, \
         which a validator in a data center or on a test network keeps across restarts; it is made here when \
         missing, as `validator run` would make it. A home validator gets a new peer ID each time it starts, so \
         it has one only while it runs.",
    options: &[DATA_DIR, JSON],
    exit: "3 a home validator that gets a new peer ID each time it starts is not running, so it has none now.",
    files: &[
        FILES_CONFIG,
        ("DIR/p2p/identity.key", "The stable peer identity (protobuf Ed25519, readable by its owner only)."),
        FILES_API,
    ],
    examples: &[
        ("validator id", "The peer ID."),
        ("validator id --json | jq -r .peer_id", "The peer ID for a script."),
    ],
    see_also: "validator status, validator run",
};

/// Read the local validator's latest finalized block.
pub const FINALIZED_RECORD: Spec = Spec {
    name: "chain finalized-record",
    valued: &["--data-dir", "--proof-key..."],
    switches: &["--json"],
    positional: (0, 0),
    lane: "cli",
    about: "read a finalized checkpoint from this computer",
    synopsis: &["chain finalized-record [--data-dir DIR] [--json [--proof-key HEX]...]"],
    description: "Start the validator with VALIDATOR_FINALIZED_RECORD=1 and a loopback address. This command reads \
        the checkpoint and checks its encoding and state commitment. The local validator supplies finality. \
        With --json, record holds the checkpoint bytes in hex. With --proof-key, the command also checks each \
        state proof against its key and the same block root.",
    options: &[
        DATA_DIR,
        JSON,
        (
            "--proof-key HEX",
            "With --json, request a state key in 0x hex, 2 to 128 bytes. Repeat for up to four distinct keys.",
        ),
    ],
    exit: "3 the validator or its checkpoint is unavailable. 1 the read is disabled or the answer failed a check.",
    files: &[FILES_API],
    examples: &[("validator chain finalized-record --json", "Read the local checkpoint for a script.")],
    see_also: "validator status, validator run",
};

/// Selected signed blocks, including tentative descendants.
pub const EVIDENCE_BLOCKS: Spec = Spec {
    name: "chain evidence-blocks",
    valued: &["--data-dir", "--from-height", "--limit", "--parent-root"],
    switches: &["--json"],
    positional: (0, 0),
    lane: "cli",
    about: "read signed blocks on the local validator's selected chain",
    synopsis: &["chain evidence-blocks --from-height N --limit N [--parent-root HASH] [--data-dir DIR] [--json]"],
    description:
        "Start the validator with VALIDATOR_FINALIZED_RECORD=1 on loopback. Blocks above the checkpoint are tentative. \
        With --json, record holds the checkpoint, tip_height and tip_root identify the selected head, \
        and blocks holds the signed blocks in height order as hex. Verify each page against a trusted parent.",
    options: &[
        DATA_DIR,
        JSON,
        ("--from-height N", "Start at height N, at least 1."),
        ("--limit N", "Read up to N blocks, from 1 to 16."),
        ("--parent-root HASH", "Require a nonempty page extending this block root at height N minus one."),
    ],
    exit: "3 the validator or page is unavailable. 1 the read is disabled or the answer failed a check.",
    files: &[FILES_API],
    examples: &[("validator chain evidence-blocks --from-height 1 --limit 8 --json", "Read the first eight blocks.")],
    see_also: "validator chain finalized-record, validator run",
};

/// The genesis and schedule of the installed release.
pub const EVIDENCE_GENESIS: Spec = Spec {
    name: "chain evidence-genesis",
    valued: &[],
    switches: &["--json"],
    positional: (0, 0),
    lane: "cli",
    about: "read the release's public chain genesis and rule schedule",
    synopsis: &["chain evidence-genesis [--json]"],
    description: "Verify the genesis files built into this release and show their anchor. With --json, include the \
        original roster and schedule files, the complete first list, anchor fields and each scheduled activation \
        with its prefix root. A scheduled change need not be active yet. No validator process or wallet is needed.",
    options: &[JSON],
    exit: "1 the release has no usable genesis or schedule.",
    files: &[],
    examples: &[],
    see_also: "validator chain evidence-state, validator chain evidence-blocks",
};

/// Open a selected local block by height and root.
pub const EVIDENCE_STATE: Spec = Spec {
    name: "chain evidence-state",
    valued: &["--data-dir", "--height", "--root", "--day", "--proof-key..."],
    switches: &["--json"],
    positional: (0, 0),
    lane: "cli",
    about: "open a selected block, results and state by height and root",
    synopsis: &["chain evidence-state --height N --root HASH [--day D] [--proof-key HEX]... [--data-dir DIR] [--json]"],
    description: "Start the validator with VALIDATOR_FINALIZED_RECORD=1 on loopback. Use the same release. \
        A block above the finalized height can change. Check its ancestry and finality independently. \
        With --json, save the signed block bytes, ordered results, state words, history frontier, active \
        schedule prefix and requested proofs. Save them before pruning. Missing data cannot show that a key \
        was absent.",
    options: &[
        ("--height N", "Select a block height above zero."),
        ("--root HASH", "The expected block root, 0x and 64 lowercase hex digits."),
        ("--day D", "Include the complete roster for UTC day D since 1970. Its proof counts toward the limit."),
        ("--proof-key HEX", "A 0x hex state key of 2 to 128 bytes. Request up to four distinct keys in total."),
        DATA_DIR,
        JSON,
    ],
    exit: "3 the validator or state is unavailable. 1 the reader is disabled, history was pruned or a check failed.",
    files: &[FILES_API],
    examples: &[],
    see_also: "validator chain evidence-genesis, validator chain history-proof",
};

/// Offline ancestry and optional transaction inclusion under a trusted checkpoint.
pub const HISTORY_PROOF: Spec = Spec {
    name: "chain history-proof",
    valued: &[
        "--record",
        "--end-root",
        "--end-epoch",
        "--height",
        "--root",
        "--blocks",
        "--state",
        "--start-record",
        "--tx-index",
        "--tx-id",
        "--devnet",
        "--genesis-dir",
        "--network-id",
        "--activation-id",
    ],
    switches: &["--json"],
    positional: (0, 0),
    lane: "cli",
    about: "prove a block or transaction belongs to a trusted checkpoint's history",
    synopsis: &[
        "chain history-proof --record FILE --end-root HASH --end-epoch E --height A --root HASH",
        "    [--blocks FILE] [--state FILE [--start-record FILE]] [--tx-index I --tx-id HASH]",
        "    [--devnet NAME --genesis-dir DIR --network-id ID --activation-id ID] [--json]",
    ],
    description: "Obtain the final checkpoint's root and epoch independently from a source you trust. This offline \
        command checks block encoding, body commitments, linked parents and the history proof against that \
        checkpoint. It does not authenticate the proposer, replay execution or establish finality. \
        An included transaction may have failed.\n\n\
        Use the release's built-in genesis and schedule, or give all four devnet options for an isolated \
        test chain. Each hash or ID takes 0x and 64 lowercase hexadecimal digits and must be nonzero.\n\n\
        For an earlier height, supply consecutive pages covering blocks 1 through the checkpoint height \
        exactly. For the checkpoint itself omit --blocks, except for transaction inclusion, which needs \
        one page containing just that block. With --state at the checkpoint, omit --blocks even for a transaction. \
        With --start-record at an earlier height A, supply only blocks A + 1 through the checkpoint. \
        No running validator, API or wallet is needed.",
    options: &[
        ("--record FILE", "The output of chain finalized-record --json without state proofs. At most 4 KiB."),
        ("--end-root HASH", "The independently trusted final block root."),
        ("--end-epoch E", "The independently trusted checkpoint epoch, above zero."),
        ("--height A", "The block height to prove. Use 0 for the genesis anchor."),
        ("--root HASH", "The expected block root at that height."),
        (
            "--blocks FILE",
            "Concatenate chain evidence-blocks --json objects in order, separated by whitespace. Each page \
             holds 1 to 16 blocks and takes at most 2,101,248 bytes including leading whitespace.",
        ),
        ("--state FILE", "Check chain evidence-state --json at A. Pair a requested transaction with its result."),
        ("--start-record FILE", "With --state, resume from the finalized record at A and its saved frontier."),
        ("--tx-index I", "Also prove the transaction at zero-based index I in the block at height A."),
        ("--tx-id HASH", "Expected transaction ID. Required with --tx-index."),
        ("--devnet NAME", "The name of the test network that produced the exports."),
        ("--genesis-dir DIR", "That devnet's public chain genesis files and release schedule."),
        ("--network-id ID", "The expected devnet chain network ID."),
        ("--activation-id ID", "The expected chain activation ID derived from the network and anchor."),
        JSON,
    ],
    exit: "1 the files are unavailable or a proof, schedule or expected value failed a check.",
    files: &[("FILE", "Checkpoint, block pages or state export. All are read only.")],
    examples: &[(
        "validator chain history-proof --record end.json --end-root END --end-epoch 5 --height 16 --root ROOT --blocks pages.json --json",
        "Build and verify the opening for height 16 against a separately trusted checkpoint.",
    )],
    see_also: "validator chain finalized-record, validator chain evidence-blocks",
};

/// `validator pause` (UI-SPEC A14).
pub const PAUSE: Spec = Spec {
    name: "pause",
    valued: &["--data-dir"],
    switches: &["--json"],
    positional: (0, 0),
    lane: "cli",
    about: "pause signing until validator resume",
    synopsis: &["pause [--data-dir DIR] [--json]"],
    description: "Asks the running validator to sign nothing new. It still computes each day, checks \
         certificates and keeps its record, and each day it doesn't sign says why: signing was paused. A paused \
         day is never a fault. The setting stays after a restart; `validator resume` ends it.",
    options: &[DATA_DIR, JSON],
    exit: "3 the validator is not running; 1 it refused.",
    files: &[FILES_API],
    examples: &[("validator pause", "Pause signing on this computer.")],
    see_also: "validator resume, validator status",
};

/// `validator resume --key`: the key to sign with again.
const KEY_RESUME: (&str, &str) = (
    "--key KEY",
    "The key this computer stopped because it also signed on another computer: its code (8 characters) or its \
     keyId.",
);

/// `validator resume` (UI-SPEC A14).
pub const RESUME: Spec = Spec {
    name: "resume",
    valued: &["--data-dir", "--key"],
    switches: &["--json"],
    positional: (0, 0),
    lane: "cli",
    about: "sign again after validator pause",
    synopsis: &["resume [--data-dir DIR] [--json]", "resume --key KEY [--data-dir DIR] [--json]"],
    description: "Asks the running validator to sign again. It signs today if today's signing window is still open. \
         With --key, signs again with a key this computer stopped because the key also signed on another computer: \
         stop the validator on the other computer first. The days the key signed there stay unsigned here.",
    options: &[DATA_DIR, KEY_RESUME, JSON],
    exit: "3 the validator is not running; 1 it refused.",
    files: &[FILES_API],
    examples: &[
        ("validator resume", "Sign again."),
        ("validator resume --key b10f8947", "Sign again with key b10f8947, once the other computer is stopped."),
    ],
    see_also: "validator pause, validator status",
};

/// `validator alert dismiss`: the page's "That was me" (alert.rs).
pub const ALERT_DISMISS: Spec = Spec {
    name: "alert dismiss",
    valued: &["--data-dir", "--raised"],
    switches: &["--json"],
    positional: (1, 1),
    lane: "cli",
    about: "mark a GRANT_CHANGED alert as seen, so it no longer needs you",
    synopsis: &["alert dismiss GRANT_CHANGED[:ID] [--raised N] [--data-dir DIR] [--json]"],
    description: "Tells the running validator that you made the change to your account's authorization yourself, \
         on another of your computers. It prints the alert's day and words. The alert no longer needs you, so \
         validator status stops counting it. History still lists it.\n\n\
         Each computer dismisses its own alerts, and a later change raises GRANT_CHANGED again. Only GRANT_CHANGED \
         is dismissed this way: the other alerts end when their cause does. When several are open, it lists \
         them with the command for each.\n\n\
         An alert that holds more than one change of the day isn't dismissed on its code alone: it prints every \
         change and the command to run, with the time the alert was raised, so one raised again since is \
         refused.",
    options: &[
        ("GRANT_CHANGED[:ID]", "GRANT_CHANGED when one is open, or the full id this command lists when several are."),
        (
            "--raised N",
            "The time the alert was raised, as this command prints it for an alert of several changes: refused if \
             it was raised again since.",
        ),
        DATA_DIR,
        JSON,
    ],
    exit: "3 the validator is not running; 1 no single open GRANT_CHANGED matches, another code was named, it was \
           raised again since validator status read it, or the validator refused.",
    files: &[FILES_API],
    examples: &[(
        "validator alert dismiss GRANT_CHANGED",
        "You changed your account's authorization on another of your computers.",
    )],
    see_also: "validator status",
};

/// `validator update check` (docs/releases-feed.md).
pub const UPDATE_CHECK: Spec = Spec {
    name: "update check",
    valued: &["--data-dir", "--feed"],
    switches: &["--json", "--require-pq", "--unsigned"],
    positional: (0, 0),
    lane: "update",
    about: "whether a newer release is out",
    synopsis: &[
        "update check [--data-dir DIR] [--json]",
        "update check --feed FILE [--require-pq] [--json]",
        "update check --feed FILE --unsigned [--json]",
    ],
    description: "Fetches 6529's signed list of releases now and says whether a newer release is out for this \
         validator: its version, its notes, where to download it, and the SHA-256 of each of its files, to check \
         a download before you install it. Nothing is installed, and nothing is downloaded but the releases' notes: you \
         choose when to update.\n\n\
         The running validator is asked first; it fetches the list through Tor at home (tor.fetches), and checks \
         it as it does every hour. Without a running validator this command does the same itself, with the data \
         directory's settings, connecting to Tor first when they say so.\n\n\
         The list counts only when it carries 6529's signature and 6529's post-quantum co-signature, made with \
         the keys built into this release; the site that serves it is not trusted for that. A list without a \
         co-signature that verifies is refused, and so is a list older than the one this validator holds. A \
         failed check says why and changes nothing.\n\n\
         With --feed FILE it checks FILE and FILE.sig offline instead, both signatures included, and lists the \
         releases in it.\n\n\
         With --feed FILE --unsigned it checks only FILE's own rules, before the list is signed: that it reads \
         as a list and that no field in it would be read as absent. It checks no signature, neither 6529's nor \
         the post-quantum co-signature, and needs no FILE.sig.",
    options: &[
        DATA_DIR,
        ("--feed FILE", "Check a downloaded releases.json and its releases.json.sig offline."),
        ("--require-pq", "With --feed: accepted for scripts; every list needs a co-signature that verifies."),
        ("--unsigned", "With --feed: check the list's own rules only, before it is signed. No signature is checked."),
        JSON,
    ],
    exit: "1 no list could be checked (unreachable, or not signed by 6529), or FILE is not a valid signed list, or \
         its post-quantum co-signature is missing or doesn't verify.",
    files: &[
        FILES_CONFIG,
        ("DIR/update/releases.envelope", "The newest signed list this validator verified, with its signature."),
        FILES_API,
    ],
    examples: &[
        ("validator update check", "Is a newer release out?"),
        ("validator update check --json | jq .state", "CURRENT, AVAILABLE, URGENT or UNKNOWN, for a script."),
        ("validator update check --feed releases.json", "Check a downloaded list and its signature."),
        ("validator update check --feed releases.json --unsigned", "Check a list's rules before it is signed."),
    ],
    see_also: "validator status, validator version, validator update notes",
};

/// `validator update notes` (docs/releases-feed.md section 9).
pub const UPDATE_NOTES: Spec = Spec {
    name: "update notes",
    valued: &["--data-dir"],
    switches: &["--json"],
    positional: (0, 1),
    lane: "update",
    about: "a release's full notes",
    synopsis: &["update notes [VERSION] [--data-dir DIR] [--json]"],
    description: "Prints the full notes of a release, as this validator keeps them: the newest release it is \
         offered, or VERSION. The validator fetches each release's notes beside its other files and keeps them \
         only when their size and SHA-256 are the ones in 6529's signed release list. This command reads them \
         from the data directory and checks them again, so it works offline.\n\n\
         When the notes aren't kept yet, it prints the list's summary and says why.",
    options: &[("VERSION", "The release, such as 0.1.0-rc.13. Without it, the newest one offered."), DATA_DIR, JSON],
    exit: "1 no signed release list is kept here, or it names no such release.",
    files: &[
        ("DIR/update/releases.envelope", "The newest signed list this validator verified, with its signature."),
        ("DIR/update/notes/", "Each release's full notes, as checked against that list."),
    ],
    examples: &[
        ("validator update notes", "What's new in the newest release."),
        ("validator update notes 0.1.0-rc.12", "The notes of one release."),
    ],
    see_also: "validator update check",
};

/// `validator update auto` (docs/releases-feed.md section 10).
pub const UPDATE_AUTO: Spec = Spec {
    name: "update auto",
    valued: &["--data-dir"],
    switches: &["--json"],
    positional: (0, 1),
    lane: "update",
    about: "whether updates install by themselves",
    synopsis: &["update auto [on|off] [--data-dir DIR] [--json]"],
    description: "Without a word, says whether this validator installs updates by itself, and what happens next: \
         when it downloads a newer release, or what the install waits for. The updater's last result follows, \
         until you close it on the page.\n\n\
         With on or off, turns automatic updates on or off, as Settings › About does. The running validator takes \
         it at once. Without one, the setting is saved in config.toml (`[update] auto = false` when off): \
         installs follow it within 15 minutes, and the validator reads it at its next start.\n\n\
         When on, the validator downloads a newer release from 6529's signed list by itself, after a random wait, \
         and checks it as Update now does. The updater, a separate program the installer sets up, checks it again \
         and installs it after the day's vote. If the new release doesn't run properly, it goes back to the one \
         before. Nothing installs while the check of 6529.io is off. A development build, an archive unpacked by \
         hand, a shared AppImage and a Mac set up in Terminal update by hand. A personal Linux AppImage replaces \
         its file while you keep signing. Stop the validator when it is safe and reopen the file to run the new \
         version. An AppImage cannot switch back by itself.",
    options: &[("on|off", "Turn automatic updates on or off."), DATA_DIR, JSON],
    exit: "1 the setting couldn't be read or saved.",
    files: &[FILES_CONFIG, FILES_API],
    examples: &[
        ("validator update auto", "Do updates install by themselves here, and when is the next one?"),
        ("validator update auto off", "Install each update yourself."),
    ],
    see_also: "validator update check, validator status",
};

/// `validator update install-ready`: the updater (docs/releases-feed.md
/// section 10, src/updater).
pub const UPDATE_INSTALL_READY: Spec = Spec {
    name: "update install-ready",
    valued: &["--data-dir"],
    switches: &[],
    positional: (0, 0),
    lane: "update",
    about: "install the release the validator downloaded by itself",
    synopsis: &["update install-ready [--data-dir DIR]"],
    description: "The updater: what the system runs every 15 minutes so that updates install by themselves (the \
         scheduled task \\6529 Validator\\Update as SYSTEM on Windows, 6529-validator-update.timer as root on \
         Linux, the LaunchAgent io.6529.validator.updater on a Mac). You may run it yourself: with sudo on Linux, \
         as yourself on a Mac. On Windows only the task's run, as SYSTEM, installs: to start one now, run \
         schtasks /Run /TN \"\\6529 Validator\\Update\" from an administrator's prompt.\n\n\
         It installs only what the running validator downloaded and checked, and checks it all again first: 6529's \
         signed list of releases, with the key built into this program and no older than the one it checked \
         before; the newest release offered to this install, newer than the installed one, not listed unsafe; the \
         file's size and SHA-256 on its own copy; and, on Windows and macOS, the system's signature. It waits while \
         the validator has a duty to do (the day's vote), and installs nothing while automatic updates or the check \
         of 6529.io are off. Then it watches the new release for up to ten minutes and goes back to the release \
         before if it doesn't run properly. It never downloads anything.\n\n\
         Its folder keeps its log (updater.log), its state, and what the validator's page shows.",
    options: &[DATA_DIR],
    exit: "1 the updater's folder couldn't be made or used (not run as root, or on Windows not as SYSTEM), or \
         this install updates by hand.",
    files: &[
        FILES_CONFIG,
        ("DIR/run/update/ready.json", "The validator's record of the file it downloaded and checked."),
        (
            "/var/lib/6529-validator-updater/",
            "The updater's folder on Linux (%ProgramData%\\6529-validator-updater on Windows).",
        ),
    ],
    examples: &[("sudo validator update install-ready", "Install the downloaded release once the day's vote is out.")],
    see_also: "validator update auto, validator update check",
};

/// `validator peers list`.
pub const PEERS_LIST: Spec = Spec {
    name: "peers list",
    valued: &["--data-dir"],
    switches: &["--json"],
    positional: (0, 0),
    lane: "bootstrap",
    about: "the validators this one connects to first",
    synopsis: &["peers list [--data-dir DIR] [--json]"],
    description: "Lists the validators this one connects to when it starts (its peers). It finds every other \
         validator through them.\n\n\
         Built in: 6529's seven Bootstraps. A validator with Tor on reaches them by their onion addresses. One \
         with Tor off, such as a data-center validator, reaches them by their IP addresses. \
         Holders run more Bootstraps, and each release adds those that are up. Added: the addresses in \
         p2p.bootstrap in DIR/config.toml.\n\n\
         With the validator running it also says which are connected now, and how many validators it is \
         connected to in all. An address it can't reach as set up says why: an onion address with Tor off, a \
         QUIC address through Tor, or a local address (this computer or your network) through Tor, whose exits \
         reach public addresses only.",
    options: &[DATA_DIR, JSON],
    exit: "1 the running validator answered with an error.",
    files: &[FILES_CONFIG, FILES_API],
    examples: &[
        ("validator peers list", "The list, and who is connected."),
        ("validator peers list --json | jq -r '.peers[].address'", "Every address, for a script."),
    ],
    see_also: "validator peers add, validator peers remove, validator id",
};

/// `validator peers add`.
pub const PEERS_ADD: Spec = Spec {
    name: "peers add",
    valued: &["--data-dir", "--name"],
    switches: &["--json"],
    positional: (1, 4),
    lane: "bootstrap",
    about: "add a validator's address to connect to",
    synopsis: &["peers add ADDRESS [--name NAME] [--data-dir DIR] [--json]"],
    description: "Adds another validator's address to p2p.bootstrap in DIR/config.toml. ADDRESS ends in /p2p/ \
         and that validator's peer ID, such as /onion3/<56 letters>:6529/p2p/12D3KooW... or \
         /ip4/198.51.100.7/tcp/6530/p2p/12D3KooW...; whoever runs it copies it from Settings › Peers on their \
         validator's page, or prints it with `validator id`. NAME=ADDRESS (or --name NAME) gives it a name, in \
         your words, so you know whose it is.\n\n\
         Given several addresses of one peer (`validator id` prints each one it announces), it keeps the one \
         this validator reaches as set up: the onion address through Tor, otherwise a direct one.\n\n\
         The address is checked as the validator reads it at start, so a bad one is refused here and never \
         stops the validator. An address already in the list is refused too.\n\n\
         Any validator can send the history: this one keeps it only if it matches a record of an agreed day \
         that 6529 signed, so who runs the validator that sent it doesn't matter. An address can't change what \
         this validator signs.\n\n\
         With the validator running, this goes through its local API (DIR/run/api.json): the validator \
         writes config.toml itself and connects to it at once. Otherwise it edits config.toml, and \
         the validator reads it when it starts.",
    options: &[
        ("ADDRESS", "The validator's address, ending in /p2p/<peer id>; NAME=ADDRESS gives it a name."),
        ("--name NAME", "A name for it, in your own words. Up to 64 characters."),
        DATA_DIR,
        JSON,
    ],
    exit: "2 the address is not one the validator can use (the message says why); 1 the address is listed \
         already, the configuration could not be written, or the running validator answered with an error.",
    files: &[FILES_CONFIG, FILES_API],
    examples: &[
        (
            "validator peers add friend=/ip4/198.51.100.7/tcp/6530/p2p/12D3KooW...",
            "Add a holder's validator, with a name.",
        ),
        ("validator peers add /onion3/...:6529/p2p/12D3KooW... --name \"a friend's validator\"", "A name with spaces."),
        (
            "sudo -u validator6529 validator peers add ADDRESS --data-dir /var/lib/6529-validator",
            "The Linux service's list.",
        ),
    ],
    see_also: "validator peers list, validator peers remove, validator id",
};

/// `validator bootstrap`.
pub const BOOTSTRAP: Spec = Spec {
    name: "bootstrap",
    valued: &["--data-dir"],
    switches: &["--json"],
    positional: (0, 1),
    lane: "bootstrap",
    about: "help new validators find the network",
    synopsis: &["bootstrap [on|off] [--data-dir DIR] [--json]"],
    // The page's words (node-ui peers.rs words::BOOTSTRAP_*; merge, language
    // round 5: "a Bootstrap: one that", and "a second computer (a Watcher)"
    // where the page says a spare computer without a key).
    description: "At home with Tor on, this validator can help new validators find the network. When on, new \
         validators can reach this one through Tor to find the network. It needs no change to your router, and \
         this computer's internet address stays hidden. Others add it with `validator peers add`, and it shares \
         the network's addresses and records with them.\n\n\
         Others will be able to recognise this computer's validator across restarts, but not where it is. On a \
         computer with a key, validators that connect can tell which account it signs for and when it's on, \
         though not where it is. If you have a spare computer, run this there, without a key. Turn it on only on \
         a computer that stays on most of the time. Turned off, it gets a new address at its next start.\n\n\
         `on` and `off` set p2p.bootstrap_service in DIR/config.toml, through the running validator's local API \
         when it runs. The change applies at the next start. With no argument, it shows the setting and, while \
         the validator runs as a Bootstrap, the address others add.",
    options: &[("on|off", "Turn it on or off. Without it, show the setting."), DATA_DIR, JSON],
    exit: "1 it can't be on here (not at home, or Tor is off), or the configuration could not be written.",
    files: &[FILES_CONFIG, FILES_API],
    examples: &[
        ("validator bootstrap on", "Help new validators find the network (after a restart)."),
        ("validator bootstrap", "The setting, and the address to give others."),
    ],
    see_also: "validator peers add, validator id",
};

/// `validator peers remove`.
pub const PEERS_REMOVE: Spec = Spec {
    name: "peers remove",
    valued: &["--data-dir"],
    switches: &["--json"],
    positional: (1, 1),
    lane: "bootstrap",
    about: "remove an address you added",
    synopsis: &["peers remove ADDRESS|PEER_ID [--data-dir DIR] [--json]"],
    description: "Removes an address you added from p2p.bootstrap in DIR/config.toml: by the address as listed, by \
         its peer ID (every address of that validator), or by the name it was added with. The release's \
         built-in addresses stay.\n\n\
         With the validator running, this goes through its local API, and the validator doesn't dial it again \
         (a connection open now stays until it closes). Otherwise it edits config.toml.",
    options: &[
        (
            "ADDRESS|PEER_ID",
            "The address as `validator peers list` shows it, the peer ID (12D3KooW...), or the name it was added \
             with.",
        ),
        DATA_DIR,
        JSON,
    ],
    exit: "1 no address you added matches, it is a built-in one, or the configuration could not be written.",
    files: &[FILES_CONFIG, FILES_API],
    examples: &[("validator peers remove 12D3KooW...", "Remove a validator's address by its peer ID.")],
    see_also: "validator peers list, validator peers add",
};

/// `validator open` (lane packaging: every installer's launcher calls it).
pub const OPEN: Spec = Spec {
    name: "open",
    valued: &["--data-dir", "--wait"],
    switches: &["--print", "--this-computer"],
    positional: (0, 0),
    lane: "packaging",
    about: "open the validator's page in your browser",
    synopsis: &["open [--data-dir DIR] [--print] [--this-computer] [--wait SECS]"],
    description: "Asks the running validator for a fresh one-time link to its page and opens it in your \
         default browser. With --print it prints the link instead, for another browser here or on another \
         computer. With Access on (Settings › Access, ui.lan) it prints a second link under it, for another \
         device on your home network such as a phone, at the address Access shows; each is named on stderr. \
         For a page that listens on this computer only, it also prints the ssh line that opens a \
         tunnel to it from the other computer, `ssh -L PORT:127.0.0.1:PORT USER@ADDRESS`, with the page's port. \
         USER is you (under sudo, the one who ran sudo). ADDRESS is the public address you reached this \
         computer at over ssh, else YOUR_SERVER_ADDRESS, to replace with the address you ssh to. Where no \
         browser opens, such as on a server with no screen, it prints the same. A link works once, within 24 \
         hours; run the command again for a new one.\n\n\
         It reads the address and the admin token from DIR/run/api.json, which the running validator \
         writes. It first checks that the page at that address is this validator's (an answer only the \
         validator that wrote the file can give), then sends the token only to that address on this computer. Without --data-dir (and \
         VALIDATOR_DATA_DIR) it looks in the installed validator's folder first: the service's \
         (%ProgramData%\\6529-validator, /var/lib/6529-validator) when it exists, else your own; on macOS your \
         own (the app's, ~/Library/Application Support/6529-validator), then the system service's \
         (/Library/Application Support/6529-validator).\n\n\
         The service's files are readable by its account only. On Linux and macOS it then asks for the link \
         through sudo as that account and opens the page as you. From a terminal sudo may ask for your \
         password, once. Without a terminal it runs `sudo -n`, which works where sudo asks for no password; \
         elsewhere it says what to run. On Windows, run it from an Administrator PowerShell, or use the \
         Start menu's 6529 Validator, which the installer allows to read the link.",
    options: &[
        DATA_DIR,
        ("--print", "Print the link instead of opening a browser; with Access on, also one for another device."),
        ("--this-computer", "Only this computer's link, never one for another device."),
        (
            "--wait SECS",
            "Wait up to SECS seconds (0 to 600) for the validator to start answering, as launchers do just after \
             starting it. Default 0.",
        ),
    ],
    exit: "3 no validator is running there (or it did not answer within --wait); 1 it answered with an error, or \
           sudo refused to ask the service's account (without a terminal, where sudo wants a password).",
    files: &[FILES_API],
    examples: &[
        ("validator open", "Open this computer's validator page."),
        (
            "sudo -u validator6529 validator open --print --data-dir /var/lib/6529-validator",
            "A login link for the Linux service, to open through an SSH tunnel.",
        ),
    ],
    see_also: "validator run, validator status",
};

/// `validator verify cert`.
pub const VERIFY_CERT: Spec = Spec {
    name: "verify cert",
    valued: &["--data-dir", "--roster", "--grants...", "--network", "--devnet-genesis"],
    switches: &["--full", "--json"],
    positional: (1, 1),
    lane: "cli",
    about: "check a day's certificate offline",
    synopsis: &[
        "verify cert FILE [--roster FILE] [--grants FILE]... [--network mainnet|devnet [--devnet-genesis FILE]]",
        "     [--full] [--data-dir DIR] [--json]",
    ],
    description: "Checks a day's certificate offline and from scratch, without trusting whoever sent it. FILE \
         holds the certificate's bytes (CE), raw or as hex; `-` reads them from standard input. The check:\n\n\
         \x20 1. recomputes the day's result code from the certificate's header, and the day's list of keys \
         (the roster) and the counted TDH from the list's entries: the TDH, from the day before, of every \
         account that signed that day or in the 7 days before;\n\
         \x20 2. for every key that signed, requires an authorization that lists it with a valid proof, and \
         checks the wallet's signature on that authorization;\n\
         \x20 3. checks the combined signatures (BLS FastAggregateVerify) of each group of signers;\n\
         \x20 4. adds up again the TDH that signed, the accounts that signed and the level: Strong above 2/3 of \
         the counted TDH, Majority above 1/2.\n\n\
         The day's list and the authorizations come from --roster and --grants, else from this validator's own \
         store. The Ethereum blocks the authorizations name are not checked offline. The certificate's flags are \
         not signed and are shown as stated.\n\n\
         --full also compares the certificate with this validator's own result: the day's header and result \
         code, the result of the day before it weighs accounts by, and the network's TDH. Then it builds the \
         day's list again from this validator's own figures, authorizations and signatures held, and checks \
         the certificate against it.",
    options: &[
        DATA_DIR,
        ("--roster FILE", "The day's list of keys (the Roster) the certificate names (CE bytes, raw or hex)."),
        ("--grants FILE", "Authorizations (CE, raw or hex; one, several in a row, or a validator's grants book). Repeatable."),
        ("--network mainnet|devnet", "The network the result code is bound to. Default: the folder's, else mainnet."),
        ("--devnet-genesis FILE", "The test network's devnet.toml, with --network devnet."),
        ("--full", "Also check it against this validator's own result and list (needs the validator's folder)."),
        JSON,
    ],
    exit: "0 valid; 6 valid as far as this validator can check: the signatures verify, but --full could not \
         recompute the day here (a validator that took its history from the network after that day, or was not \
         running then); 1 invalid, or a file could not be read (the reason is printed); 2 a bad flag, or no \
         roster.",
    files: &[("DIR/node/", "The validator's store: the days' lists, authorizations, records, figures and signatures.")],
    examples: &[
        (
            "validator verify cert certificate-2026-10-31.ce --roster roster-2026-10-31.ce --grants grants-2026-10-31.ce",
            "Check a certificate someone sent. The files can have any name.",
        ),
        (
            "curl -s http://127.0.0.1:PORT/api/v1/certificates/20757?format=ce > c.ce && validator verify cert c.ce --full",
            "Check this validator's own certificate against its own figures (PORT: the one validator open --print names).",
        ),
        (
            "sudo -u validator6529 validator verify cert - --full --data-dir /var/lib/6529-validator < certificate-2026-10-31.ce",
            "The Linux service's validator (the .deb): FILE `-` is standard input, your file read by your shell.",
        ),
    ],
    see_also: "validator status --day DATE",
};

/// `validator cert export`.
pub const CERT_EXPORT: Spec = Spec {
    name: "cert export",
    valued: &["--data-dir", "--out-dir", "--out"],
    switches: &["--json"],
    positional: (1, 1),
    lane: "cli",
    about: "save a day's certificate for anyone to check",
    synopsis: &["cert export DATE [--out-dir DIR] [--data-dir DIR] [--json]"],
    description: "Writes the certificate of the day DATE (such as 2026-11-01; the day's number works too) as \
         this validator holds it to certificate-DATE.ce, the day's list of keys it names to roster-DATE.ce and \
         the authorizations this validator holds to grants-DATE.ce, then prints the `validator verify cert` \
         command that checks them. The files are what another validator would send, and anyone can check them on \
         another computer without trusting this one. Of the certificates held for the day, a final one is \
         chosen.\n\n\
         It reads the validator's store (DIR/node) and can run beside the running validator.",
    options: &[
        DATA_DIR,
        (
            "--out-dir DIR",
            "Where to write the files. Default: the current directory. With `-`, the files go to standard output \
             as a tar archive and the rest to standard error, so your shell unpacks them where the validator's \
             account may not write: `sudo -u validator6529 validator cert export DATE ... --out - | tar -xf -`.",
        ),
        ("--out DIR", "The same as --out-dir, as in grant draft."),
        JSON,
    ],
    exit: "1 no store, no certificate of that day here, or a file could not be written; 2 a bad flag.",
    files: &[("DIR/node/", "The validator's store: certificates, the days' lists and the authorizations.")],
    examples: &[
        (
            "validator cert export 2026-11-01",
            "Write the certificate of Sun 1 Nov 2026 and what checks it, and print the command.",
        ),
        (
            "sudo -u validator6529 validator cert export 2026-11-01 --data-dir /var/lib/6529-validator --out - | tar -xf -",
            "The Linux service's validator (the .deb): the files unpacked in your folder, as yours.",
        ),
    ],
    see_also: "validator verify cert, validator status --day DATE",
};

/// `validator vectors`.
pub const VECTORS: Spec = Spec {
    name: "vectors",
    valued: &["--impl", "--no-vector"],
    switches: &["--verbose", "--json"],
    positional: (0, 1),
    lane: "cli",
    about: "run the TDH test cases through both programs",
    synopsis: &["vectors [DIR] [--impl both|core|b] [--no-vector DIR] [--verbose] [--json]"],
    description: "Runs the 108 TDH v1.4 test cases (the specification's conformance vectors) through the two TDH \
         programs built into this binary: the main program and the second program, \
         written separately. Each program's results are checked against each case's expected values, and the \
         two programs' outputs are compared value by value: every account and wallet record, every NFT, every \
         rate, edition, cluster and total.\n\n\
         The 17 files that are no vector must each be refused as no vector, before any value is read.\n\n\
         Without DIR the vectors embedded in the binary are used, so a release can be checked on any machine \
         without a network.",
    options: &[
        ("DIR", "A directory of vector files (*.json) instead of the embedded ones."),
        ("--impl both|core|b", "Which program to run: core is the main one, b the second. Default both, compared."),
        ("--no-vector DIR", "A directory of files that are no vector, instead of the embedded 17."),
        ("--verbose", "Print every vector, not only failures."),
        JSON,
    ],
    exit: "0 every case passed, the two programs agreed, and every file that is no vector was refused; 1 \
           otherwise.",
    files: &[],
    examples: &[("validator vectors", "Check this program against the test cases built into it.")],
    see_also: "vectors/README.md (the vector format)",
};

/// `validator devnet init`.
pub const DEVNET_INIT: Spec = Spec {
    name: "devnet init",
    valued: &[
        "--dir",
        "--nodes",
        "--bundles",
        "--synthetic",
        "--first-day",
        "--last-day",
        "--cycle-seconds",
        "--base-port",
        "--name",
        "--identities",
        "--start-in",
        "--clone-key...",
        "--faults...",
        "--late...",
        "--home...",
        "--wallet...",
        "--switch-day",
        "--chain-slot-seconds",
        "--rule-day...",
        "--import-file",
        "--waves-file",
        "--eth-input",
    ],
    switches: &["--force", "--chain"],
    positional: (0, 0),
    lane: "cli",
    about: "make a local test network",
    synopsis: &[
        "devnet init --dir DIR [--nodes N] (--bundles DIR | --synthetic SEED) [--first-day N] [--last-day N]",
        "     [--cycle-seconds S] [--base-port P] [--name NAME] [--identities K] [--start-in SECS]",
        "     [--clone-key FROM:TO]... [--faults NODE:KIND:DAY]... [--late NODE]...",
        "     [--home NODE]... [--wallet 0xADDRESS]... [--switch-day N] [--force]",
        "     [--chain [--chain-slot-seconds S] [--rule-day V=+D]...] [--import-file FILE]",
        "     [--waves-file FILE] [--eth-input FILE]",
    ],
    description: "Creates a devnet: a local network of validators with its own network ID, a fast clock and \
         replayed cycles (docs/node/ARCHITECTURE.md, section 9). Nothing in it is valid on mainnet.",
    options: &[
        ("--dir DIR", "Where the devnet's genesis and node directories go."),
        ("--nodes N", "How many nodes. Default 4."),
        (
            "--bundles DIR",
            "Recorded cycles of the daily job (they hold real addresses: keep them outside every repository).",
        ),
        ("--synthetic SEED", "Synthetic cycles from a seed (test addresses only)."),
        ("--first-day N", "The first cycle replayed."),
        ("--last-day N", "The last cycle replayed."),
        ("--cycle-seconds S", "Real seconds per cycle. Default 720."),
        ("--base-port P", "The first node's peer port; each node's page is on this minus 1,000. Default 47100."),
        ("--name NAME", "The devnet's name. Default local."),
        ("--identities K", "Test identities. Default one per node."),
        ("--start-in SECS", "Real seconds until the clock starts. Default 60."),
        (
            "--clone-key FROM:TO",
            "Copy node FROM's key to node TO with an empty signer state (a test of one key signing twice).",
        ),
        (
            "--faults NODE:KIND:DAY",
            "Inject a fault (dual-mismatch, wrong-root, withhold-finality, crash-after-signer-write, \
             source-outage).",
        ),
        (
            "--late NODE",
            "A late joiner: the node holds no history at start and takes it from the network's agreement \
             over sync/history, as a mainnet node in the default history mode does.",
        ),
        (
            "--home NODE",
            "Run the node at home with Tor on (live Tor): outbound only, every connection through Tor. node-0 then \
             also listens on an onion service; give its address to the home nodes as p2p.bootstrap once it is up.",
        ),
        (
            "--wallet 0xADDRESS",
            "A test wallet of your own, such as an anvil account, as one more test identity (ranked after the \
             others). It gets no key or grant: authorize a key with it as any holder does, on a node's page or \
             with validator grant sign-page. Use test wallets only.",
        ),
        (
            "--switch-day N",
            "The cycle from which the devnet's chain 2 takes over, as cycle 20765 is mainnet's: its own network \
             ID, the burn addresses in the TDH export, and chain 1's days dropped. Written to each node's [devnet] \
             switch_day.",
        ),
        (
            "--chain",
            "Run the 6529 chain too. Its first roster seats each test identity by its daily grant, weighed by \
             a wallet list that gives each test wallet TDH 1. Its chain ID, 6529-chain-devnet-NAME-1, is not \
             the daily network's. It starts on the day after --first-day, with 8 slots an epoch, each about 2 \
             real seconds on the devnet's clock unless --chain-slot-seconds sets their length. It needs \
             --cycle-seconds 480 or more. The test wallets' \
             secrets go to DIR/wallets.json; validator devnet login gives a node's login link, and validator \
             devnet chain launches the chain again.",
        ),
        (
            "--chain-slot-seconds S",
            "With --chain: each chain slot lasts S real seconds, such as mainnet's 30, with the slot's other times \
             in proportion. A day must hold some 240 slots, so longer slots need longer cycles: 30 needs \
             --cycle-seconds 7200, 15 needs 3600. A cycle that can't take S is refused, and the message names \
             one that can.",
        ),
        (
            "--rule-day V=+D",
            "With --chain: the chain moves to rule version V at the start of the chain's first day plus D \
             days, as a release's schedule moves it: 2=+1 is rule version 2 from the day after the first. \
             This release has rule version 2's entry. The nodes of this release run it; a release before \
             0.1.0-rc.18 runs the first rules only, so a devnet that mixes the two shows an old release meeting \
             the change.",
        ),
        (
            "--import-file FILE",
            "With --chain: an Identities v1 file the chain imports when the first rule version that registers \
             importFileHash starts (rule version 6, so give its --rule-day). Its keccak256 goes into that rule \
             version's entry, and the file into DIR/chain/ and each node's chain/genesis/ as identities, where a \
             node's start check reads it. A file a node would refuse is refused here.",
        ),
        (
            "--waves-file FILE",
            "With --chain: a Waves v1 file the chain imports when the first rule version that registers \
             wavesImportFileHash starts (rule version 7, so give its --rule-day). Its keccak256 goes into that \
             rule version's entry, and the file into DIR/chain/ and each node's chain/genesis/ as waves. It names \
             people through the identities file it was built against, so give that one as --import-file. A file \
             a node would refuse is refused here.",
        ),
        (
            "--eth-input FILE",
            "With --chain: the devnet's own proof-of-stake Ethereum for the chain's Ethereum input, as JSON: \
             {\"ethStart\": {\"number\": N, \"hash\": \"0x..\", \"timestamp\": T}, \"ethChainId\": ID, \"set\": \
             {\"ethProofKeepMs\": MS, ...}}. The values go into the entry of the rule version that registers \
             ethStart (give its --rule-day); set takes any other value of that row by name. Values the rule set \
             refuses are refused here. Each node reads that Ethereum through [devnet.ethereum] in its config.",
        ),
        ("--force", "Replace an existing devnet in DIR."),
    ],
    exit: "",
    files: &[
        ("DIR/devnet.toml", "The genesis every node reads: clock, cycles, test identities, nodes and peer IDs."),
        ("DIR/node-N/", "One data directory per node; DIR/node-N/devnet/wallet.key holds its test wallet."),
        (
            "DIR/chain/",
            "With --chain: the chain's genesis files (network-id, roster, schedule), release-schedule with \
             --rule-day, genesis.json with its slot times, T0, anchor and rule days, and what made them \
             (inputs.json, grants.bin). Each node's copy of the files is in DIR/node-N/chain/genesis/.",
        ),
        (
            "DIR/wallets.json",
            "With --chain: each test identity's wallet and secret, by node. Test wallets only: they hold \
             nothing anywhere else.",
        ),
    ],
    examples: &[
        (
            "validator devnet init --dir /tmp/devnet --nodes 3 --synthetic 6529 --cycle-seconds 120 --start-in 30",
            "Three nodes replaying synthetic cycles, two minutes each.",
        ),
        (
            "validator devnet init --dir /tmp/devnet --nodes 3 --synthetic 6529 --chain --start-in 30",
            "Three nodes running the 6529 chain on 12-minute days, 2-second slots.",
        ),
        (
            "validator devnet init --dir /tmp/devnet --nodes 4 --synthetic 6529 --chain --cycle-seconds 7200 \
             --chain-slot-seconds 30",
            "Four nodes running the chain at mainnet's 30-second slots, on 2-hour days. The chain starts a day \
             after the devnet.",
        ),
    ],
    see_also: "validator devnet run, validator devnet chain, validator devnet login",
};

/// `validator devnet chain`.
pub const DEVNET_CHAIN: Spec = Spec {
    name: "devnet chain",
    valued: &["--dir", "--launch", "--rule-day...", "--import-file", "--waves-file", "--eth-input"],
    switches: &[],
    positional: (0, 0),
    lane: "cli",
    about: "launch a test network's chain again",
    synopsis: &[
        "devnet chain --dir DIR [--launch N] [--rule-day V=+D]... [--import-file FILE]",
        "     [--waves-file FILE] [--eth-input FILE]",
    ],
    description: "Makes the devnet's 6529 chain again, as launch N, with the devnet's nodes stopped. The first \
         roster comes from the same daily grants and test wallets as validator devnet init --chain used. The \
         chain ID is new, 6529-chain-devnet-NAME-N, and so is its NETWORK_ID, so nothing of an earlier launch \
         counts on it. It starts on the devnet's next day. Each node keeps the earlier launch's store in its \
         own folder and starts the new one beside it.",
    options: &[
        ("--dir DIR", "The devnet's directory."),
        ("--launch N", "The launch number, above the current one. Default: the next."),
        (
            "--rule-day V=+D",
            "The rule version V from the start of the new launch's first day plus D days, as for devnet init. \
             Given, it replaces the earlier launch's; not given, the earlier launch's are kept.",
        ),
        (
            "--import-file FILE",
            "An Identities v1 file the new launch imports, as for devnet init. Given, it replaces the earlier \
             launch's; not given, the earlier launch's is kept.",
        ),
        (
            "--waves-file FILE",
            "A Waves v1 file the new launch imports, as for devnet init. Given, it replaces the earlier launch's; \
             not given, the earlier launch's is kept.",
        ),
        (
            "--eth-input FILE",
            "The devnet's own Ethereum for the new launch's Ethereum input, as for devnet init. Given, it \
             replaces the earlier launch's; not given, the earlier launch's is kept.",
        ),
    ],
    exit: "2 no chain in DIR, a launch at or below the current one, or a node still running.",
    files: &[("DIR/chain/", "The new launch's genesis files, and each node's DIR/node-N/chain/genesis/.")],
    examples: &[("validator devnet chain --dir /tmp/devnet", "Launch the chain again, as the next launch.")],
    see_also: "validator devnet init, validator devnet run",
};

/// `validator devnet login`.
pub const DEVNET_LOGIN: Spec = Spec {
    name: "devnet login",
    valued: &["--dir", "--node", "--wait"],
    switches: &[],
    positional: (0, 0),
    lane: "cli",
    about: "print a test network node's login link",
    synopsis: &["devnet login --dir DIR [--node N] [--wait SECS]"],
    description: "Prints a fresh one-time login link to node N's page, as validator open --print does for a \
         validator. A link works once, so a test that signs in again asks for another.",
    options: &[
        ("--dir DIR", "The devnet's directory."),
        ("--node N", "The node. Default 0."),
        ("--wait SECS", "Wait up to SECS seconds (0 to 600) for the node to start answering. Default 0."),
    ],
    exit: "3 the node isn't running (or didn't answer within --wait); 1 it answered with an error.",
    files: &[],
    examples: &[("validator devnet login --dir /tmp/devnet --node 1", "Node 1's login link.")],
    see_also: "validator devnet run, validator open",
};

/// `validator devnet run`.
pub const DEVNET_RUN: Spec = Spec {
    name: "devnet run",
    valued: &["--dir", "--only..."],
    switches: &[],
    positional: (0, 0),
    lane: "cli",
    about: "run every validator of a test network",
    synopsis: &["devnet run --dir DIR [--only NAME]..."],
    description: "Starts the devnet's nodes as child processes (`validator run --data-dir DIR/NAME \
         --no-browser`), prints a status line per node per cycle, and stops them on Ctrl-C.",
    options: &[("--dir DIR", "The devnet's directory."), ("--only NAME", "Start only these nodes.")],
    exit: "",
    files: &[("DIR/node-N/logs/devnet-run.out", "Each node's output.")],
    examples: &[("validator devnet run --dir /tmp/devnet", "Run the devnet until Ctrl-C.")],
    see_also: "validator devnet init",
};

/// `validator devnet sign`.
pub const DEVNET_SIGN: Spec = Spec {
    name: "devnet sign",
    valued: &["--data-dir", "--account", "--digest"],
    switches: &[],
    positional: (0, 0),
    lane: "cli",
    about: "sign with a test network's test wallet",
    synopsis: &["devnet sign --data-dir DIR --account 0xWALLET --digest 0xDIGEST"],
    description: "Signs a digest that `validator grant draft` (or the API's DraftGrant) printed with the test \
         wallet `validator devnet init` made for the node, so a scenario can rotate or revoke a key without a \
         browser wallet. It prints the 65-byte signature for `validator grant import --signature`. Refused \
         unless the data directory is a devnet node's: test wallets hold nothing anywhere else.",
    options: &[
        DATA_DIR,
        ("--account 0xWALLET", "The test wallet (its address, from the genesis)."),
        ("--digest 0xDIGEST", "The 32-byte EIP-712 digest to sign."),
    ],
    exit: "1 no such test wallet here; 2 a bad flag, or not a devnet node.",
    files: &[("DIR/devnet/wallet*.key", "The node's test wallets.")],
    examples: &[(
        "validator devnet sign --data-dir /tmp/devnet/node-2 --account 0xWALLET --digest 0x...",
        "Sign a drafted rotation with node-2's test wallet.",
    )],
    see_also: "validator grant draft, validator grant import, validator devnet init",
};

/// `validator service`.
pub const SERVICE: Spec = Spec {
    name: "service",
    valued: &["--data-dir", "--user", "--binary", "--sid", "--name"],
    switches: &["--dry-run"],
    positional: (1, 1),
    lane: "packaging",
    about: "install, remove, show, stop, start or restart the validator's service",
    synopsis: &[
        "service install|uninstall|status|start|stop|restart [--data-dir DIR] [--user NAME] [--binary PATH] [--dry-run]",
        "service add-user --sid SID|--name NAME [--data-dir DIR] [--dry-run]",
        "service record-stop|clear-stop --data-dir DIR",
        "service remove-updater",
        "service firewall --data-dir DIR",
    ],
    description: "Installs the validator as a service that starts with the computer: a systemd unit on Linux, a \
         launchd daemon on macOS, a Windows service. The service runs `validator run --data-dir DIR \
         --no-browser` under its own account, apart from yours, with no administrator rights.",
    options: &[
        DATA_DIR,
        (
            "--user NAME",
            "The account the service runs as. Default validator6529 (Linux), _validator6529 (macOS); Windows \
             always uses NT SERVICE\\6529-validator. A name starts with a letter or '_': useradd and Debian's \
             adduser refuse a leading digit.",
        ),
        ("--binary PATH", "The validator binary. Default: this one."),
        (
            "--sid SID",
            "add-user (Windows): the Windows user to let open this computer's validator, by SID; `whoami /user` \
             shows yours. It gets read access to the folder, run\\ and logs\\, as the installer gives the user who \
             installed it, and nothing else. Needs an Administrator PowerShell; the app asks Windows for it.",
        ),
        ("--name NAME", "add-user (Windows): the same user by name, NAME or DOMAIN\\NAME."),
        ("--dry-run", "Print what would be written and run, and change nothing."),
    ],
    exit: "",
    files: &[],
    examples: &[],
    see_also: "validator run, docs/install/",
};

// ------------------------------------------------------------ identity (rc.26)

const ID_WALLET: (&str, &str) = (
    "--wallet 0xWALLET",
    "The wallet that signs: one of the identity's wallets. Default: the wallet that authorized this validator.",
);
const ID_OUT: (&str, &str) = (
    "--out FILE",
    "Where to keep the draft until it is signed and sent. Default: identity-OPERATION-ID.json in this folder. \
     Its typed data goes beside it, FILE with .typed.json in place of .json.",
);
const ID_WAIT: (&str, &str) = ("--wait", "Once it is sent, follow it until it is final (at most 15 minutes).");
const ID_JSON: (&str, &str) = ("--json", "Print the validator's draft as JSON; the words go to standard error.");
const ID_EXIT: &str = "0 drafted (and sent, once every signature is in); 3 the validator is not running, or hasn't \
     read the chain yet; 1 identities aren't open, the chain refused it, or the validator drafted something else \
     than what was asked; 2 usage.";

/// `validator identity show`.
pub const IDENTITY_SHOW: Spec = Spec {
    name: "identity show",
    valued: &["--data-dir", "--at"],
    switches: &["--json"],
    positional: (0, 1),
    lane: "id-pages",
    about: "an identity on the 6529 chain: its wallets, level, REP, NIC and delegations",
    synopsis: &["identity show [WALLET | HANDLE | ID] [--at head] [--data-dir DIR] [--json]"],
    description: "Shows an identity on the 6529 chain: its handle, its id, its level and what makes it up, its \
         wallets (the primary marked, and this validator's), its balance, its REP by category, its NIC, and its \
         delegations: the identity's own, and each wallet's own (as NFTDelegation's). With no argument, the \
         identity of the wallet that authorized this validator.\n\n\
         Everything comes from the running validator's own copy of the chain, at its last final block (--at head \
         for the newest block). Nothing is looked up on 6529.io or anywhere else. While the import of 6529.io's \
         identities runs, it says so.",
    options: &[
        ("WALLET | HANDLE | ID", "Whose identity: a wallet, a handle, or an identity's id (0x and 64 hex digits)."),
        ("--at head", "Read the newest block, which may not be final yet. Default: the last final block."),
        DATA_DIR,
        JSON,
    ],
    exit: "0 the validator answered, whatever it said; 3 the validator is not running, or hasn't read the chain \
           yet; 1 an answer it couldn't read; 2 usage.",
    files: &[FILES_API],
    examples: &[
        ("validator identity show", "This validator's identity."),
        ("validator identity show sample_holder", "The identity with the handle sample_holder."),
    ],
    see_also: "validator identity join, validator identity delegate",
};

/// `validator identity create`.
pub const IDENTITY_CREATE: Spec = Spec {
    name: "identity create",
    valued: &["--data-dir", "--wallet", "--handle", "--profile-cid", "--out"],
    switches: &["--json", "--wait"],
    positional: (0, 0),
    lane: "id-pages",
    about: "start an identity with a wallet that has none",
    synopsis: &[
        "identity create [--wallet 0xWALLET] [--handle NAME] [--profile-cid 0xCID] [--out FILE]",
        "     [--wait] [--data-dir DIR] [--json]",
    ],
    description: "Starts an identity on the 6529 chain with one wallet, optionally with a profile document. Under \
         rule version 7 and before it can take a handle too; from rule version 8 an identity starts without one, \
         and claims a handle afterwards with validator identity handle. Identities from 6529.io come over with the \
         import; this is for a wallet that belongs to none. A wallet removed from an identity waits out the chain's rejoin wait (a day) first. The wallet pays the fee \
         from its own balance.\n\n\
         The validator drafts it, and the wallet signs it. See validator identity submit.",
    options: &[
        ID_WALLET,
        (
            "--handle NAME",
            "A handle: 3 to 15 of a-z, 0-9 and _. It must be free. From rule version 8, refused before anything is \
             drafted.",
        ),
        ("--profile-cid 0xCID", "The profile document's CID, as 0x hex."),
        ID_OUT,
        ID_WAIT,
        DATA_DIR,
        ID_JSON,
    ],
    exit: ID_EXIT,
    files: &[FILES_API],
    examples: &[("validator identity create --wallet 0x5eed...0001", "Start an identity with that wallet.")],
    see_also: "validator identity submit, validator identity show",
};

/// `validator identity profile`.
pub const IDENTITY_PROFILE: Spec = Spec {
    name: "identity profile",
    valued: &["--data-dir", "--wallet", "--cid", "--out"],
    switches: &["--json", "--wait"],
    positional: (0, 0),
    lane: "id-pages",
    about: "set or clear an identity's profile document",
    synopsis: &[
        "identity profile --cid 0xCID|none [--wallet 0xWALLET] [--out FILE] [--wait] [--data-dir DIR]",
        "     [--json]",
    ],
    description: "Points the identity at a new profile document by its CID, or clears it with none. The \
         document itself lives off the chain; the chain keeps its CID.",
    options: &[
        ("--cid 0xCID|none", "The document's CID as 0x hex, or none to clear it."),
        ID_WALLET,
        ID_OUT,
        ID_WAIT,
        DATA_DIR,
        ID_JSON,
    ],
    exit: ID_EXIT,
    files: &[FILES_API],
    examples: &[("validator identity profile --cid none", "Clear this validator's identity's profile.")],
    see_also: "validator identity submit",
};

/// `validator identity handle`.
pub const IDENTITY_HANDLE: Spec = Spec {
    name: "identity handle",
    valued: &["--data-dir", "--wallet", "--handle", "--out"],
    switches: &["--json", "--wait"],
    positional: (0, 0),
    lane: "id-pages",
    about: "claim a handle for an identity, or change it",
    synopsis: &["identity handle --handle NAME [--wallet 0xWALLET] [--out FILE] [--wait] [--data-dir DIR] [--json]"],
    description: "Claims or changes a handle for the signing wallet's identity. Under Rule 21, regular handles \
         require Level 6 on the chain (REP plus current TDH). Every identity can claim a T- handle. Use a-z, \
         0-9 and _ for a regular handle (3 to 15 characters) or after T- (8 to 13). The wallet signs lowercase t-. \
         The seven-day wait applies across both kinds of handle. Earlier rules can require seasoned TDH and a \
         longer wait. Short names stay closed until the chain opens them. Check the fee before signing.",
    options: &[("--handle NAME", "The handle."), ID_WALLET, ID_OUT, ID_WAIT, DATA_DIR, ID_JSON],
    exit: ID_EXIT,
    files: &[FILES_API],
    examples: &[
        ("validator identity handle --handle sample_holder", "Claim sample_holder."),
        ("validator identity handle --handle T-sample_1", "Claim T-sample_1 under Rule 21."),
    ],
    see_also: "validator identity submit",
};

/// `validator identity join`.
pub const IDENTITY_JOIN: Spec = Spec {
    name: "identity join",
    valued: &["--data-dir", "--wallet", "--new-wallet", "--valid-hours", "--out"],
    switches: &["--json", "--wait"],
    positional: (0, 0),
    lane: "id-pages",
    about: "add a wallet to an identity: both wallets sign",
    synopsis: &[
        "identity join --new-wallet 0xWALLET [--wallet 0xWALLET] [--valid-hours N] [--out FILE] [--wait]",
        "     [--data-dir DIR] [--json]",
    ],
    description: "Adds a wallet to the identity of the signing wallet. Both sign the same draft, in either \
         order: a wallet of the identity, and the wallet joining. The draft file keeps the first signature until \
         the second comes, and stays signable for 23 hours (--valid-hours). An identity holds at most 16 wallets. A \
         wallet that belongs to another identity can't join; one removed from another identity waits out the \
         chain's rejoin wait (a day). Signing: see validator identity submit.",
    options: &[
        ("--new-wallet 0xWALLET", "The wallet to add. It signs too."),
        ID_WALLET,
        (
            "--valid-hours N",
            "How long the draft can be signed, 1 to 23 hours. Default 23: the chain takes no draft valid for more \
             than a day.",
        ),
        ID_OUT,
        ID_WAIT,
        DATA_DIR,
        ID_JSON,
    ],
    exit: ID_EXIT,
    files: &[FILES_API],
    examples: &[(
        "validator identity join --new-wallet 0x5eed...0002",
        "Add a wallet to this validator's identity; then sign with both wallets.",
    )],
    see_also: "validator identity submit, validator identity remove",
};

/// `validator identity remove`.
pub const IDENTITY_REMOVE: Spec = Spec {
    name: "identity remove",
    valued: &["--data-dir", "--wallet", "--remove", "--out"],
    switches: &["--json", "--wait"],
    positional: (0, 0),
    lane: "id-pages",
    about: "take the signing wallet out of its identity",
    synopsis: &[
        "identity remove --remove 0xWALLET [--wallet 0xWALLET] [--out FILE] [--wait] [--data-dir DIR]",
        "     [--json]",
    ],
    description: "Takes the signing wallet out of its identity. Give its address with --remove. If you also use \
         --wallet, give the same address. This command checks the addresses before drafting the request. \
         The last wallet can't be removed. The removed wallet can't join or start \
         another identity until the chain's rejoin wait (a day) is over; it can rejoin this one at any time. Its \
         own balance stays its own.",
    options: &[
        ("--remove 0xWALLET", "The wallet that leaves: the signing wallet itself."),
        ID_WALLET,
        ID_OUT,
        ID_WAIT,
        DATA_DIR,
        ID_JSON,
    ],
    exit: ID_EXIT,
    files: &[FILES_API],
    examples: &[(
        "validator identity remove --remove 0x5eed...0003 --wallet 0x5eed...0003",
        "Take the wallet 0x5eed...0003 out, signed by itself.",
    )],
    see_also: "validator identity join",
};

/// `validator identity delegate`.
pub const IDENTITY_DELEGATE: Spec = Spec {
    name: "identity delegate",
    valued: &["--data-dir", "--wallet", "--delegate", "--use-case", "--collection", "--token", "--until", "--out"],
    switches: &["--wallet-scope", "--json", "--wait"],
    positional: (0, 0),
    lane: "id-pages",
    about: "delegate a use case to another wallet, as NFTDelegation does",
    synopsis: &[
        "identity delegate --delegate 0xWALLET --use-case CASE [--collection C] [--token ID]",
        "     [--until DATE|never] [--wallet-scope] [--wallet 0xWALLET] [--out FILE] [--wait] [--data-dir DIR]",
        "     [--json]",
    ],
    description: "Delegates a use case for a collection to another wallet, with NFTDelegation's use cases and \
         collections. The delegation covers the whole identity; with --wallet-scope it covers the signing wallet \
         alone, as an NFTDelegation registration does. Setting the same delegation again replaces its end date.\n\n\
         Use cases: all (1), minting (2), airdrops (3), voting (4), avatar (5), social (6), physical-events (7), \
         virtual-events (8), club (9), metaverse (10), metaverse-land (11), gameplay (12), ip-licensing (13), \
         rentals (14), view (15), manage (16), mint-to (17), primary (997), sub-delegation (998). Collections: any, \
         memes, memelab, gradient, or a contract's address.",
    options: &[
        ("--delegate 0xWALLET", "The wallet delegated to."),
        ("--use-case CASE", "A use case, by its number or its name above."),
        ("--collection C", "any (the default), memes, memelab, gradient, or a contract's address."),
        ("--token ID", "One token, by its id (decimal or 0x hex). Default: every token."),
        ("--until DATE|never", "The last day, such as 2027-01-31, or never (the default)."),
        ("--wallet-scope", "For the signing wallet alone, not the whole identity."),
        ID_WALLET,
        ID_OUT,
        ID_WAIT,
        DATA_DIR,
        ID_JSON,
    ],
    exit: ID_EXIT,
    files: &[FILES_API],
    examples: &[(
        "validator identity delegate --delegate 0x5eed...0009 --use-case minting --collection memes",
        "Let a hot wallet mint The Memes for the identity.",
    )],
    see_also: "validator identity revoke, validator identity show",
};

/// `validator identity revoke`.
pub const IDENTITY_REVOKE: Spec = Spec {
    name: "identity revoke",
    valued: &["--data-dir", "--wallet", "--delegate", "--use-case", "--collection", "--token", "--of-wallet", "--out"],
    switches: &["--wallet-scope", "--json", "--wait"],
    positional: (0, 0),
    lane: "id-pages",
    about: "revoke a delegation",
    synopsis: &[
        "identity revoke --delegate 0xWALLET --use-case CASE [--collection C] [--token ID]",
        "     [--wallet-scope | --of-wallet 0xWALLET] [--wallet 0xWALLET] [--out FILE] [--wait] [--data-dir DIR]",
        "     [--json]",
    ],
    description: "Revokes a delegation, named as validator identity show lists it: the identity's own by \
         default, the signing wallet's own with --wallet-scope, or the own delegation of another wallet of the \
         identity with --of-wallet (an identity revokes its wallets' delegations, imported ones too).",
    options: &[
        ("--delegate 0xWALLET", "The wallet it delegates to."),
        ("--use-case CASE", "Its use case, by number or name (see validator identity delegate)."),
        ("--collection C", "Its collection: any (the default), memes, memelab, gradient, or a contract's address."),
        ("--token ID", "Its token, when it names one."),
        ("--wallet-scope", "The signing wallet's own delegation."),
        ("--of-wallet 0xWALLET", "Another wallet of the identity: its own delegation."),
        ID_WALLET,
        ID_OUT,
        ID_WAIT,
        DATA_DIR,
        ID_JSON,
    ],
    exit: ID_EXIT,
    files: &[FILES_API],
    examples: &[(
        "validator identity revoke --delegate 0x5eed...0009 --use-case minting --collection memes",
        "Revoke that delegation.",
    )],
    see_also: "validator identity delegate",
};

/// `validator identity rate`.
pub const IDENTITY_RATE: Spec = Spec {
    name: "identity rate",
    valued: &["--data-dir", "--wallet", "--target", "--rep", "--value", "--out"],
    switches: &["--nic", "--json", "--wait"],
    positional: (0, 0),
    lane: "id-pages",
    about: "give another identity REP in a category, or NIC",
    synopsis: &[
        "identity rate --target WHO (--rep CATEGORY | --nic) --value N [--wallet 0xWALLET] [--out FILE]",
        "     [--wait] [--data-dir DIR] [--json]",
    ],
    description: "Sets the signing wallet's identity's rating of another identity: REP in a category, or NIC. \
         The value replaces the rating before it; 0 clears it. A new REP category is made by naming it.",
    options: &[
        ("--target WHO", "Whom: a handle, a wallet or an identity's id."),
        ("--rep CATEGORY", "REP in this category."),
        ("--nic", "NIC."),
        ("--value N", "The rating, a whole number; negative is allowed."),
        ID_WALLET,
        ID_OUT,
        ID_WAIT,
        DATA_DIR,
        ID_JSON,
    ],
    exit: ID_EXIT,
    files: &[FILES_API],
    examples: &[("validator identity rate --target sample_holder --rep Builder --value 500", "Rate sample_holder.")],
    see_also: "validator identity show",
};

/// `validator identity session grant`.
pub const IDENTITY_SESSION_GRANT: Spec = Spec {
    name: "identity session grant",
    valued: &[
        "--data-dir",
        "--wallet",
        "--key",
        "--ops",
        "--fee-budget",
        "--rep-budget",
        "--nic-budget",
        "--days",
        "--out",
    ],
    switches: &["--json", "--wait"],
    positional: (0, 0),
    lane: "id-pages",
    about: "let a session key change the profile and ratings, within budgets",
    synopsis: &[
        "identity session grant --key 0xPUBKEY [--ops profile,rating] [--fee-budget AMOUNT]",
        "     [--rep-budget N] [--nic-budget N] [--days N] [--wallet 0xWALLET] [--out FILE] [--wait]",
        "     [--data-dir DIR] [--json]",
    ],
    description: "Lets a session key (an Ed25519 key, as a site keeps one) sign profile changes and ratings for \
         the identity without a wallet prompt each time, for some days, with a budget for its fees and for REP and \
         NIC. Revoke it any time with validator identity session revoke. Its grant id is the id this command \
         prints once the grant is final.",
    options: &[
        ("--key 0xPUBKEY", "The session key's Ed25519 public key, 0x and 64 hex digits."),
        ("--ops profile,rating", "What it may sign: profile, rating, or both (the default)."),
        // The first wallet is the identity's anchor: from rule version 7 it
        // moves only when it leaves, to the remaining wallet with the lowest
        // address (chain-exec handlers/membership.rs, IDENTITY_REMOVE, and
        // membership::lowest_bound; P61 1.14). FEE_BUDGET_HELP's test.
        ("--fee-budget AMOUNT", FEE_BUDGET_HELP),
        ("--rep-budget N", "The most REP its ratings may move. Default 10,000."),
        ("--nic-budget N", "The most NIC its ratings may move. Default 10,000."),
        ("--days N", "How long it lasts, 1 to 365 days. Default 30."),
        ID_WALLET,
        ID_OUT,
        ID_WAIT,
        DATA_DIR,
        ID_JSON,
    ],
    exit: ID_EXIT,
    files: &[FILES_API],
    examples: &[("validator identity session grant --key 0x7e57...ab --days 7", "A week's session key.")],
    see_also: "validator identity session revoke",
};

/// `validator identity session revoke`.
pub const IDENTITY_SESSION_REVOKE: Spec = Spec {
    name: "identity session revoke",
    valued: &["--data-dir", "--wallet", "--grant", "--granted-by", "--version", "--out"],
    switches: &["--json", "--wait"],
    positional: (0, 0),
    lane: "id-pages",
    about: "revoke a session key's grant",
    synopsis: &[
        "identity session revoke (--grant 0xID | --granted-by 0xTXID) [--version N] [--wallet 0xWALLET]",
        "     [--out FILE] [--wait] [--data-dir DIR] [--json]",
    ],
    description: "Revokes a session key's grant, named by its id, or by the ID of the operation that granted it.",
    options: &[
        ("--grant 0xID", "The grant's id."),
        ("--granted-by 0xTXID", "The ID of the operation that granted it."),
        ("--version N", "The grant's version, when it changed since it was made. Default 1."),
        ID_WALLET,
        ID_OUT,
        ID_WAIT,
        DATA_DIR,
        ID_JSON,
    ],
    exit: ID_EXIT,
    files: &[FILES_API],
    examples: &[("validator identity session revoke --granted-by 0x1a2b...", "Revoke the grant that operation made.")],
    see_also: "validator identity session grant",
};

/// `identity session grant --fee-budget`'s words: who pays a session key's
/// fees, by rule version.
pub const FEE_BUDGET_HELP: &str = "The most its fees may take. Default 1. Under rule version 6 they come from the \
     identity's balance. From rule version 7, from the identity's leftover when it covers the fee, else, with no \
     tips, from the identity's first wallet: the one it was created with or, once that one leaves, the remaining \
     wallet with the lowest address; validator identity show marks it.";

/// `validator identity fund`.
pub const IDENTITY_FUND: Spec = Spec {
    name: "identity fund",
    valued: &["--data-dir", "--wallet", "--to", "--amount", "--out"],
    switches: &["--json", "--wait"],
    positional: (0, 0),
    lane: "id-pages",
    about: "send to an identity's own balance (rule version 6)",
    synopsis: &[
        "identity fund --amount AMOUNT [--to WHO] [--wallet 0xWALLET] [--out FILE] [--wait] [--data-dir DIR]",
        "     [--json]",
    ],
    description: "Under rule version 6, sends from the signing wallet's own balance to an identity, its own or \
         another's, and an identity pays the fees of its changes from its own balance, which starts at 0. From rule \
         version 7, identities don't hold money: this is refused before anything is drafted; send to one of its \
         wallets.",
    options: &[
        ("--amount AMOUNT", "How much, such as 2 or 0.5."),
        ("--to WHO", "The identity: a handle, a wallet of it, or its id. Default: the signing wallet's."),
        ID_WALLET,
        ID_OUT,
        ID_WAIT,
        DATA_DIR,
        ID_JSON,
    ],
    exit: ID_EXIT,
    files: &[FILES_API],
    examples: &[("validator identity fund --amount 1", "Under rule version 6, send 1 to this validator's identity.")],
    see_also: "validator identity show",
};

/// `validator identity draft`.
pub const IDENTITY_DRAFT: Spec = Spec {
    name: "identity draft",
    valued: &["--data-dir", "--wallet", "--op", "--body", "--identity", "--out"],
    switches: &["--no-identity", "--json", "--wait"],
    positional: (0, 0),
    lane: "id-pages",
    about: "draft any operation the chain runs, its body as JSON",
    synopsis: &[
        "identity draft --op NAME [--body JSON] [--identity 0xID | --no-identity] [--wallet 0xWALLET]",
        "     [--out FILE] [--wait] [--data-dir DIR] [--json]",
    ],
    description: "Drafts any operation the chain's rules run now, its body as JSON by field name, for what the \
         other commands don't cover (such as NONCE_SKIP). The field names are the chain's (GATEWAY-API's GET \
         /v1/ops lists them). It acts for the signing wallet's identity, another with --identity, or with \
         --no-identity for the wallet's own address account.",
    options: &[
        ("--op NAME", "The operation's name, such as NONCE_SKIP."),
        ("--body JSON", "Its body, as JSON by field name. Default {}."),
        ("--identity 0xID", "The identity it acts for. Default: the signing wallet's."),
        ("--no-identity", "For the signing wallet's own address account."),
        ID_WALLET,
        ID_OUT,
        ID_WAIT,
        DATA_DIR,
        ID_JSON,
    ],
    exit: ID_EXIT,
    files: &[FILES_API],
    examples: &[],
    see_also: "validator identity submit",
};

/// `validator identity submit`.
pub const IDENTITY_SUBMIT: Spec = Spec {
    name: "identity submit",
    valued: &["--data-dir", "--sig..."],
    switches: &["--wait"],
    positional: (1, 1),
    lane: "id-pages",
    about: "add signatures to a draft, and send it once they are all in",
    synopsis: &["identity submit FILE [--sig 0xSIGNATURE]... [--wait] [--data-dir DIR]"],
    description: "Every identity command drafts its operation through this validator, checks the draft against \
         what was asked, and writes it to a file with its EIP-712 typed data beside it (FILE with .typed.json in \
         place of .json). Sign the typed data with the wallet: eth_signTypedData_v4, or `cast wallet sign --data \
         --from-file FILE.typed.json`. At a terminal the command asks for the signature itself; else give it \
         here.\n\n\
         This adds each signature to the draft FILE, in the role of the wallet that made it, and keeps them \
         there. Once every signature the draft needs is in (two for a join), it sends it through this validator. \
         A signature from a wallet the draft doesn't need is refused, and so is a draft past its time. Nothing \
         goes out before every signature is in, and the validator key never signs.",
    options: &[
        ("FILE", "The draft another validator identity command wrote."),
        ("--sig 0xSIGNATURE", "A wallet's signature of the draft's typed data: 0x and 130 hex digits."),
        ID_WAIT,
        DATA_DIR,
    ],
    exit: "0 kept, or sent; 3 the validator is not running; 1 the chain refused it, or the draft expired; 2 a \
           signature the draft doesn't need, or usage.",
    files: &[FILES_API],
    examples: &[(
        "validator identity submit identity-join-1a2b3c4d.json --sig 0x...",
        "Add a signature, and send the join once both are in.",
    )],
    see_also: "validator identity tx",
};

/// `validator identity tx`.
pub const IDENTITY_TX: Spec = Spec {
    name: "identity tx",
    valued: &["--data-dir"],
    switches: &["--wait", "--json"],
    positional: (1, 1),
    lane: "id-pages",
    about: "where a sent operation stands: waiting, in a block, final or failed",
    synopsis: &["identity tx 0xID [--wait] [--data-dir DIR] [--json]"],
    description: "Says where an operation this validator sent stands: waiting in its pool, in a block, final, or \
         failed with why.",
    options: &[
        ("0xID", "The operation's ID, as validator identity submit printed it."),
        ID_WAIT,
        DATA_DIR,
        ("--json", "Print the validator's answer as JSON."),
    ],
    exit: "0 the validator answered; 3 the validator is not running; 2 not an ID.",
    files: &[FILES_API],
    examples: &[],
    see_also: "validator identity submit",
};

/// Every `validator identity` command, in the usage's order.
pub const IDENTITY: [Spec; 15] = [
    IDENTITY_SHOW,
    IDENTITY_CREATE,
    IDENTITY_HANDLE,
    IDENTITY_PROFILE,
    IDENTITY_JOIN,
    IDENTITY_REMOVE,
    IDENTITY_DELEGATE,
    IDENTITY_REVOKE,
    IDENTITY_RATE,
    IDENTITY_SESSION_GRANT,
    IDENTITY_SESSION_REVOKE,
    IDENTITY_FUND,
    IDENTITY_SUBMIT,
    IDENTITY_TX,
    IDENTITY_DRAFT,
];

/// The commands a holder uses most, then the rest by what they are for:
/// the usage text's groups, developers' commands last (language round 3:
/// readers couldn't tell which commands were theirs).
pub const GROUPS: &[(&str, &[Spec])] = &[
    (
        "Every day",
        &[
            OPEN,
            STATUS,
            AWARDS,
            PAUSE,
            RESUME,
            ALERT_DISMISS,
            UPDATE_CHECK,
            UPDATE_NOTES,
            UPDATE_AUTO,
            DIAGNOSE_TOR,
            TOR_SPEED,
        ],
    ),
    ("Set up", &[INIT, RUN, SERVICE, KEYGEN, TOR_PROXY, UPDATE_INSTALL_READY]),
    ("Keys and their authorization", &[GRANT_SIGN_PAGE, GRANT_PHONE, GRANT_DRAFT, GRANT_IMPORT, GRANT_SHOW]),
    ("Other validators", &[PEERS_LIST, PEERS_ADD, PEERS_REMOVE, ID, BOOTSTRAP]),
    ("Check a certificate", &[VERIFY_CERT, CERT_EXPORT]),
    ("Your identity on the 6529 chain", &IDENTITY),
    (
        "For developers",
        &[
            FINALIZED_RECORD,
            EVIDENCE_BLOCKS,
            EVIDENCE_GENESIS,
            EVIDENCE_STATE,
            HISTORY_PROOF,
            VECTORS,
            DEVNET_INIT,
            DEVNET_RUN,
            DEVNET_SIGN,
            DEVNET_CHAIN,
            DEVNET_LOGIN,
        ],
    ),
];

/// Every subcommand, for the tests of the pages.
#[cfg(test)]
pub const ALL: &[Spec] = &[
    FINALIZED_RECORD,
    EVIDENCE_BLOCKS,
    EVIDENCE_GENESIS,
    EVIDENCE_STATE,
    HISTORY_PROOF,
    INIT,
    KEYGEN,
    GRANT_DRAFT,
    GRANT_IMPORT,
    GRANT_SIGN_PAGE,
    GRANT_PHONE,
    GRANT_SHOW,
    RUN,
    STATUS,
    AWARDS,
    DIAGNOSE_TOR,
    TOR_PROXY,
    TOR_SPEED,
    PAUSE,
    RESUME,
    ALERT_DISMISS,
    ID,
    PEERS_LIST,
    PEERS_ADD,
    PEERS_REMOVE,
    BOOTSTRAP,
    UPDATE_CHECK,
    UPDATE_NOTES,
    UPDATE_AUTO,
    UPDATE_INSTALL_READY,
    OPEN,
    VERIFY_CERT,
    CERT_EXPORT,
    VECTORS,
    DEVNET_INIT,
    DEVNET_RUN,
    DEVNET_CHAIN,
    DEVNET_LOGIN,
    DEVNET_SIGN,
    SERVICE,
    IDENTITY_SHOW,
    IDENTITY_CREATE,
    IDENTITY_HANDLE,
    IDENTITY_PROFILE,
    IDENTITY_JOIN,
    IDENTITY_REMOVE,
    IDENTITY_DELEGATE,
    IDENTITY_REVOKE,
    IDENTITY_RATE,
    IDENTITY_SESSION_GRANT,
    IDENTITY_SESSION_REVOKE,
    IDENTITY_FUND,
    IDENTITY_SUBMIT,
    IDENTITY_TX,
    IDENTITY_DRAFT,
];

/// The usage text: what the validator is, the commands to get started,
/// then every command by group (WR-CLI-1: examples first), the developers'
/// commands with [`usage_all`] only.
pub fn usage() -> String {
    usage_of(false)
}

/// [`usage`] with the developers' commands (`validator --help --all`).
pub fn usage_all() -> String {
    usage_of(true)
}

fn usage_of(all: bool) -> String {
    let mut s = String::from(
        "usage: validator <command> [flags]\n\n\
         The 6529 validator checks everyone's TDH on 6529 once a day and signs the result.\n\
         `validator <command> --help` shows a command's manual.\n\n\
         Getting started, in this order:\n\
         \x20 validator init                    set up this computer's validator\n\
         \x20 validator service install         run it in the background whenever the computer is on\n\
         \x20 validator keygen                  make this computer's validator key\n\
         \x20 validator grant sign-page --account <your wallet address>\n\
         \x20                                   sign your key's authorization with your wallet\n\
         \x20 validator status                  what it is doing today\n",
    );
    for (heading, specs) in GROUPS {
        // The developers' commands only with --all (language round 6: they
        // sat beside the holder's).
        if *heading == "For developers" && !all {
            s.push_str("\nFor developers: validator --help --all lists their commands.\n");
            continue;
        }
        s.push_str(&format!("\n{heading}:\n"));
        for spec in *specs {
            s.push_str(&format!("  {:<16} {}\n", spec.name, spec.about));
        }
        if *heading == "Set up" {
            s.push_str("  version          the release and the TDH version\n");
        }
        if *heading == "For developers" {
            s.push_str("  compute          one day's TDH, for development\n");
        }
    }
    // Exit codes are in each command's manual (EXIT STATUS), not here
    // (language round 5: they sat in the middle of the first screen).
    s.push('\n');
    s.push_str(NEVER_DM);
    s.push('\n');
    s
}

/// Wraps `text` to `width` columns with `indent` spaces before each line.
pub fn wrap(text: &str, indent: usize, width: usize) -> String {
    let pad = " ".repeat(indent);
    let mut out = String::new();
    let mut line = String::new();
    for word in text.split_whitespace() {
        if !line.is_empty() && pad.len() + line.len() + 1 + word.chars().count() > width {
            out.push_str(&pad);
            out.push_str(&line);
            out.push('\n');
            line.clear();
        }
        if !line.is_empty() {
            line.push(' ');
        }
        line.push_str(word);
    }
    if !line.is_empty() {
        out.push_str(&pad);
        out.push_str(&line);
        out.push('\n');
    }
    out
}

const WIDTH: usize = 79;

/// The synopsis: each form (an entry, with the entries that start with a
/// space joined to it) after `validator `, wrapped between bracketed groups
/// with continuation lines indented under the command.
fn synopsis(spec: &Spec, indent: usize) -> String {
    let mut forms: Vec<String> = Vec::new();
    for l in spec.synopsis {
        match forms.last_mut() {
            Some(f) if l.starts_with(' ') => {
                f.push(' ');
                f.push_str(l.trim());
            }
            _ => forms.push(l.trim().to_string()),
        }
    }
    if forms.is_empty() {
        forms.push(spec.name.to_string());
    }
    let mut out = String::new();
    for f in forms {
        // Words, keeping each [...] and (...) group whole.
        let mut groups: Vec<String> = Vec::new();
        let mut depth = 0i32;
        let mut cur = String::new();
        for c in f.chars() {
            match c {
                '[' | '(' => depth += 1,
                ']' | ')' => depth -= 1,
                _ => {}
            }
            if c == ' ' && depth <= 0 {
                if !cur.is_empty() {
                    groups.push(std::mem::take(&mut cur));
                }
            } else {
                cur.push(c);
            }
        }
        if !cur.is_empty() {
            groups.push(cur);
        }
        let first = format!("{}validator ", " ".repeat(indent));
        let cont = " ".repeat(indent + 4);
        let mut line = first.clone();
        for g in groups {
            let fresh = line == first || line == cont;
            if !fresh && line.chars().count() + 1 + g.chars().count() > WIDTH {
                out.push_str(line.trim_end());
                out.push('\n');
                line = cont.clone();
            } else if !fresh {
                line.push(' ');
            }
            line.push_str(&g);
        }
        out.push_str(line.trim_end());
        out.push('\n');
    }
    out
}

/// The manual page of one subcommand.
pub fn help(spec: &Spec) -> String {
    let mut s = String::from("NAME\n");
    s.push_str(&wrap(&format!("validator {} - {}", spec.name, spec.about), 4, WIDTH));
    s.push_str("\nSYNOPSIS\n");
    s.push_str(&synopsis(spec, 4));
    s.push_str("\nDESCRIPTION\n");
    for para in spec.description.split("\n\n") {
        if para.lines().all(|l| l.starts_with("  ")) {
            for l in para.lines() {
                s.push_str(&wrap(l, 6, WIDTH));
            }
        } else {
            s.push_str(&wrap(para, 4, WIDTH));
        }
        s.push('\n');
    }
    if !spec.options.is_empty() {
        s.push_str("OPTIONS\n");
        for (flag, what) in spec.options {
            s.push_str(&format!("    {flag}\n"));
            s.push_str(&wrap(what, 8, WIDTH));
        }
        s.push_str("    -h, --help\n        Show this page.\n\n");
    }
    s.push_str(
        "EXIT STATUS\n    0  done\n    1  failed\n    2  wrong command: a flag or argument is wrong\n    \
         3  waiting: try again later\n    4  not in this release: a part this release doesn't have\n",
    );
    if !spec.exit.is_empty() {
        s.push_str(&wrap(&format!("For this command: {}", spec.exit), 4, WIDTH));
    }
    s.push('\n');
    if !spec.files.is_empty() {
        s.push_str("FILES\n");
        for (f, what) in spec.files {
            s.push_str(&format!("    {f}\n"));
            s.push_str(&wrap(what, 8, WIDTH));
        }
        s.push('\n');
    }
    if !spec.examples.is_empty() {
        s.push_str("EXAMPLES\n");
        for (cmd, what) in spec.examples {
            s.push_str(&format!("    $ {cmd}\n"));
            s.push_str(&wrap(what, 8, WIDTH));
        }
        s.push('\n');
    }
    if !spec.see_also.is_empty() {
        s.push_str(&format!("SEE ALSO\n{}\n", wrap(spec.see_also, 4, WIDTH)));
    }
    s.push_str(NEVER_DM);
    s.push('\n');
    s
}

/// The short usage printed with a usage error.
pub fn short_usage(spec: &Spec) -> String {
    let mut s = String::from("usage:\n");
    s.push_str(&synopsis(spec, 2));
    s.push_str(&format!("`validator {} --help` shows the manual.\n", spec.name));
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(s: &str) -> Vec<String> {
        s.split_whitespace().map(str::to_string).collect()
    }

    #[test]
    fn flags_parse_exactly() {
        let p = parse(&GRANT_DRAFT, &args("--account 0xab --key k1:5000 --key k2:5000 --revoke")).unwrap();
        assert_eq!(p.get("--account"), Some("0xab"));
        assert_eq!(p.all("--key"), vec!["k1:5000", "k2:5000"]);
        assert!(p.has("--revoke"));
        assert!(parse(&GRANT_DRAFT, &args("--account a --account b")).is_err(), "not repeatable");
        assert!(parse(&GRANT_DRAFT, &args("--bogus")).is_err());
        assert!(parse(&GRANT_DRAFT, &args("--account")).is_err());
        assert!(parse(&GRANT_DRAFT, &args("stray")).is_err(), "no positional arguments");
        assert!(parse(&VERIFY_CERT, &args("--full")).is_err(), "the certificate file is required");
        let v = parse(&VERIFY_CERT, &args("cert.ce --full --grants a.ce --grants b.ce")).unwrap();
        assert_eq!(v.positional, vec!["cert.ce"]);
        assert_eq!(v.all("--grants").len(), 2);
    }

    #[test]
    fn equals_form_and_double_dash() {
        let p = parse(&STATUS, &args("--cycle=20757 --json")).unwrap();
        assert_eq!(p.get("--cycle"), Some("20757"));
        assert!(parse(&STATUS, &args("--json=yes")).is_err(), "a switch takes no value");
        let v = parse(&VERIFY_CERT, &args("-- --odd-file-name")).unwrap();
        assert_eq!(v.positional, vec!["--odd-file-name"]);
        assert!(wants_help(&args("--cycle 1 -h")));
        assert!(!wants_help(&args("-- --help")));
    }

    #[test]
    fn every_subcommand_is_in_the_usage() {
        let u = usage_all();
        let short = usage();
        assert!(!short.contains("devnet init"), "{short}");
        assert!(short.contains("validator --help --all lists their commands."), "{short}");
        for spec in ALL {
            assert!(u.contains(spec.name), "{}", spec.name);
            assert!(help(spec).starts_with(&format!("NAME\n    validator {} - ", spec.name)));
            let groups = GROUPS.iter().filter(|(_, g)| g.iter().any(|x| x.name == spec.name)).count();
            assert_eq!(groups, 1, "{} is in one group", spec.name);
        }
        assert_eq!(GROUPS.iter().map(|(_, g)| g.len()).sum::<usize>(), ALL.len());
        assert!(u.contains("never starts a DM with you"));
        // The developers' commands come last (language round 3).
        assert!(u.find("For developers:").unwrap() > u.find("Check a certificate:").unwrap());
        for line in u.lines() {
            assert!(line.chars().count() <= 100, "line too long: {line}");
        }
    }

    /// Holder text in the page's words (language round 3, WR-TERM-1): the
    /// command names keep `grant` and `--cycle`, the words around them
    /// don't say cycle, vote, roster or identity.
    #[test]
    fn the_usage_says_the_pages_words() {
        for spec in GROUPS.iter().take(5).flat_map(|(_, g)| g.iter()) {
            let about = spec.about.to_ascii_lowercase();
            for word in [" cycle", " vote", "roster", "identit", "keystore", " node"] {
                assert!(!about.contains(word), "{}: {word} in {about}", spec.name);
            }
        }
    }

    /// Every flag a command takes is on its page, and every flag its page
    /// lists is one it takes.
    #[test]
    fn every_page_documents_exactly_its_flags() {
        for spec in ALL {
            let documented: Vec<&str> =
                spec.options.iter().map(|(f, _)| f.split_whitespace().next().unwrap_or("")).collect();
            let taken: Vec<&str> =
                spec.valued.iter().map(|v| v.trim_end_matches("...")).chain(spec.switches.iter().copied()).collect();
            for t in &taken {
                assert!(documented.contains(t), "{}: {t} is not documented", spec.name);
            }
            for d in &documented {
                assert!(taken.contains(d) || !d.starts_with("--"), "{}: {d} is documented but not taken", spec.name);
            }
            let page = help(spec);
            for section in ["NAME", "SYNOPSIS", "DESCRIPTION", "EXIT STATUS"] {
                assert!(
                    page.contains(&format!("\n{section}\n")) || page.starts_with(section),
                    "{}: {section}",
                    spec.name
                );
            }
            assert!(page.trim_end().ends_with(NEVER_DM));
            for line in page.lines() {
                // Only an example's command line is kept whole.
                assert!(
                    line.chars().count() <= WIDTH || line.starts_with("    $ "),
                    "{}: line too long: {line}",
                    spec.name
                );
            }
            // The synopsis names every flag.
            let syn = synopsis(spec, 4);
            for t in spec.valued.iter().map(|v| v.trim_end_matches("...")).chain(spec.switches.iter().copied()) {
                assert!(syn.contains(t), "{}: {t} is not in the synopsis", spec.name);
            }
        }
    }

    #[test]
    fn the_synopsis_wraps_between_groups() {
        let s = synopsis(&GRANT_DRAFT, 4);
        assert!(s.starts_with("    validator grant draft --account 0xWALLET"));
        for line in s.lines() {
            assert!(line.chars().count() <= WIDTH, "{line}");
            assert_eq!(line.matches('[').count(), line.matches(']').count(), "a group split: {line}");
        }
        assert_eq!(s.lines().filter(|l| l.starts_with("    validator ")).count(), 2, "two forms");
    }

    #[test]
    fn wrapping_keeps_every_word() {
        let text = "one two three four five six seven eight nine ten eleven twelve";
        let w = wrap(text, 4, 20);
        assert!(w.lines().all(|l| l.len() <= 20 && l.starts_with("    ")));
        assert_eq!(w.split_whitespace().collect::<Vec<_>>().join(" "), text);
    }
}
