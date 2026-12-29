//! A fake node: a [`StatusApi`] that tells one consistent, made-up story,
//! for the UI's tests, its headless screenshots and demos.
//!
//! The story, from the UI's design specification:
//! release night is Sat 31 Oct 2026, day 20,757, and its figures are the
//! public daily run's (2,113,960,865 TDH over 10,282 accounts, cut-off block
//! 26,309,019, cycle root `0xdbc6…9273`). No certificate exists that night;
//! the network's first day is Sun 1 Nov (20,758). Every later day is an
//! **example day** (the page tags it), and so are the holder, their wallets
//! (visibly synthetic addresses), keys, the machine and the network's
//! participation. Each [`Scenario`] is one state of the page (UI-SPEC §5).

use node_api::install::{DebArch, Install};
use node_api::ports::ControlError;
use node_api::status::Outcome;
use node_api::status::{
    AccountView, CertificateView, ClockView, CompareView, ConnectingView, ControlCommand, ControlReply, CycleDetail,
    CycleRecord, DataView, DownloadView, FetchState, GrantView, HeaderView, KeyOutcome, KeyView, KeysView, NetView,
    NetworkInfo, NetworkView, ServerView, SetupView, SourceView, StatusSnapshot, TorAttempt, TorView, UpdateFile,
    UpdateView, Verdict, WhatsNewView, WindowView, STATUS_FORMAT,
};
use node_api::types::{Alert, AlertLevel, CycleState, DualRunReport, HistoryKind, KeyInfo, WaitReason};
use node_api::{NetworkParams, StatusApi};
use protocol::messages::DualRun;
use std::sync::Mutex;

pub mod chain;
mod shapes;
pub use shapes::{Shape, OPERATOR, THIRD_ACCOUNT};

const DAY: u64 = 86_400;
const HOUR: u64 = 3_600;
/// Release night: Sat 31 Oct 2026. Its figures are real.
pub const RELEASE_DAY: u32 = 20_757;
/// The network's first day: Sun 1 Nov.
pub const FIRST_DAY: u32 = 20_758;
/// This machine's first signature: Mon 2 Nov (example).
pub const FIRST_SIGNED: u32 = 20_759;
/// The day the network proves the excluded scenario's fault (P53 §13.1):
/// Fri 13 Nov, so the exclusion runs from Sat 14 Nov, the example day,
/// for 30 days.
pub const EXCLUSION_PROVEN: u32 = 20_770;
/// The first step of the exclusion ladder (protocol::exclusion).
const EXCLUSION_DAYS: u32 = protocol::exclusion::EXCLUSION_LADDER[0];
/// The day this machine was off (example).
pub const MISSED: u32 = 20_762;
/// The ordinary example day: Sat 14 Nov.
pub const EXAMPLE_DAY: u32 = 20_771;
/// The day of the rc.6 stories (`join-chain`, `join-blocks`, `added`):
/// Wed 4 Nov. The account's authorization #2 counts from Tue 3 Nov, #3,
/// which adds this computer's key, from Thu 5 Nov.
pub const ADDED_DAY: u32 = 20_761;
/// The account's other computers in the rc.6 stories (synthetic keys):
/// (keyId, public key, place kind, continent, country).
pub const EARLIER_KEYS: [(&str, &str, &str, &str, Option<&str>); 3] = [
    (
        "0xc0de00000000000000000000000000000000000000000000000000000000b001",
        "0x8f01aa000000000000000000000000000000000000000000000000000000000000000000000000000000000d4e7a91",
        "Rack",
        "Europe",
        Some("DE"),
    ),
    (
        "0xc0de00000000000000000000000000000000000000000000000000000000b002",
        "0x8f02aa000000000000000000000000000000000000000000000000000000000000000000000000000000007b21c5e8",
        "Rack",
        "NorthAmerica",
        Some("US"),
    ),
    (
        "0xc0de00000000000000000000000000000000000000000000000000000000b003",
        "0x8f03aa00000000000000000000000000000000000000000000000000000000000000000000000000000000e19b6d02",
        "Home",
        "Europe",
        None,
    ),
];
/// The example day the 11-day update strip showed on until rc.25, Sat 21
/// Nov: the Update and Alerts scenarios' day. Since rc.25 the horizon says
/// nothing until 48 hours before it (node_api::updates::horizon_line).
pub const DEADLINE_DAY: u32 = 20_778;
/// Kept for the old name: the ordinary example day.
pub const TODAY: u32 = EXAMPLE_DAY;

/// The holder's wallet that signs (visibly synthetic: `0x7a3f…c91e`).
pub const ACCOUNT: &str = "0x7a3f00000000000000000000000000000000c91e";
/// The holder's other wallets (consolidated; synthetic).
pub const WALLETS: [&str; 2] =
    ["0x51a0000000000000000000000000000000009e2b", "0xc4d20000000000000000000000000000000007af"];
/// A wallet outside the account: no TDH (synthetic, `0x2b90…41d7`).
pub const WRONG_WALLET: &str = "0x2b900000000000000000000000000000000041d7";
/// The holder's TDH (example).
pub const HOLDER_TDH: u64 = 1_248_377;
/// This machine's key: its code is `9f3a2c71`.
pub const PUBKEY: &str =
    "0xb81c5e07d2a4f9963e0c11a7d5f2e8b4409c7a3e6b1d2f58c0a91e37f4d6a2b1c3d4e5f60718293a4b5c6d7f9f3a2c71";
/// Its keyId (a sample).
pub const KEY: &str = "0x6a5e1c0b9d8f7e6d5c4b3a291807f6e5d4c3b2a1908f7e6d5c4b3a2918070605";
/// The account's other computer's key ("Office PC", `4c1b77e0`).
pub const OTHER_PUBKEY: &str =
    "0x93ad0e4b17c2f6a8d5e9b03c7f41a26e8d0c5b9a7e3f12d64b8a0c5e9d2f4c1b77e093ad0e4b17c2f6a8d5e94c1b77e0";
/// Its keyId.
pub const OTHER_KEY: &str = "0x41e088d2c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee0012345678";
/// A third computer of the account ("Closet Pi", `e5d35c73`), in the
/// `+keys3` story.
pub const THIRD_PUBKEY: &str =
    "0x8c2f6a1d4e9b07c35f2a8d61e0b4c7f9a3d58e2c1b6f04a97d3e8c5b2a1f60d4e7b9c2a5f8d1e3b6c09a4f7de5d35c73";
/// Its keyId.
pub const THIRD_KEY: &str = "0x3c91d7e2a5b84f60c3d2e1f0a9b8c7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f2a1b0";
/// A second key this machine holds (`5e6f7a8b`), in the `+twokeys` story
/// (rc.10, a tester: two presses of Make my key, and a first authorization
/// that listed both at 50%).
pub const SPARE_PUBKEY: &str =
    "0xb1c4e7f02a5d8b3e6c9f1a4d7b0e3c6f9a2d5b8e1c4f7a0d3b6e9c2f5a8d1b4e7c0f3a6d9b2e5c8f1a4d7b5e6f7a8b";
/// Its keyId.
pub const SPARE_KEY: &str = "0x5e6f7a8b00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee5e6f7a8b";
/// The replacement key made on this machine (`d07e51a9`).
pub const FRESH_PUBKEY: &str =
    "0xa4e2b9c03f71d85e6a0c2b94f7e1d3a58c6b0e2f49d7a1c35e8b0f2d6a94a4e2b9c03f71d85e6a0c2b94f7e1d07e51a9";
const RULE_ID: &str = "0x772d61ed465c80ed3a801927d81183895e4d1f37b069bb9ceaef959a7418ab3f";
/// The network's weight on the ordinary example day, Sat 14 Nov.
const W: u64 = 457_795_230;

/// The network's weight on `day`: the TDH that voted the day before,
/// growing with the day's list of accounts, W on Sat 14 Nov (made up;
/// language round 3: every day had the same W).
fn w_of(day: u32) -> u64 {
    W * u64::from(ex_day(day).roster_acc + 6) / 40
}
/// This fake node's peer ID: a libp2p ID's shape and case, made up.
pub const FAKE_PEER_ID: &str = "12D3KooWExampLeNodeA7b3C9d2E5f8G1h4J6k9M2n5P8q1R4s7ExGPX9";
/// This build as the signed release list names it: the release's full
/// name, so every state of the fake shows one version (language round 3:
/// Welcome and a failed Update check said 0.1.0).
pub const CURRENT_VERSION: &str = node_api::RELEASE;
/// The newer release of the update scenarios (example).
pub const NEXT_VERSION: &str = "0.1.1";
/// The release the update-auto scenario's validator updated itself from
/// (example).
pub const AUTO_FROM: &str = "0.1.0-rc.11";

/// The machines that served a joined fake node its history (D156): one a
/// Signer's, over Tor, one that named no account. Made up.
/// Who served the history: at home 6529's three built-in Bootstraps, each
/// through Tor, as a joining home validator sees it; in a data center two
/// of them at hosting providers (in the history client's words, `ip_place`),
/// a validator of another account and a machine that named none.
fn fake_sources(rack: bool) -> Vec<node_api::status::HistorySourceView> {
    use node_api::status::{HistorySourceView, SOURCE_RELAY, SOURCE_SIGNER};
    let m = |peer: &str, location: &str, account: Option<&str>, built_in: bool| HistorySourceView {
        peer_id: peer.into(),
        location: location.into(),
        role: if account.is_some() { SOURCE_SIGNER } else { SOURCE_RELAY }.into(),
        accounts: account.map(|a| vec![a.to_string()]).unwrap_or_default(),
        built_in,
    };
    use crate::peers::{FAKE_PEER_A, FAKE_PEER_B, FAKE_PEER_C};
    if !rack {
        let tor = node_api::ports::LOCATION_TOR;
        return vec![m(FAKE_PEER_A, tor, None, true), m(FAKE_PEER_B, tor, None, true), m(FAKE_PEER_C, tor, None, true)];
    }
    vec![
        m(FAKE_PEER_A, "US, data center, Amazon", None, true),
        m(FAKE_PEER_B, "DE, data center, Hetzner", None, true),
        m(
            "12D3KooWExampLeServingPeerOneA2b4C6d8E1f3G5h7J9kSrv1",
            "Frankfurt (europe-west3), data center, Google",
            Some("0x5eed0000000000000000000000000000000000ab"),
            false,
        ),
        m("12D3KooWExampLeServingPeerTwoB3c5D7e9F2g4H6j8K1mSrv2", "192.0.0.0/16", None, false),
    ]
}

/// The node's words for [`fake_sources`] (node sources.rs `note`: the
/// machines are listed beside it, never counted).
const FAKE_SOURCES_NOTE: &str = "This validator checked the history against a record of an agreed day that 6529 \
                                 signed, so no machine that served it could change it.";

/// One state of the page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scenario {
    /// Release night, a fresh install at home: no key, Tor connecting.
    Welcome,
    /// The same in a data center: rack mode, Tor off.
    WelcomeRack,
    /// The same where Tor is blocked.
    WelcomeTorBlocked,
    /// WelcomeRack, where `validator init --mode auto` chose data-center
    /// mode by itself on a Hetzner cloud server's firmware (rc.26,
    /// `SetupView.mode_auto`).
    WelcomeDcAuto,
    /// Welcome at home on an address of Hetzner's, a hosting company, with
    /// firmware that names no cloud (a VPN's exit): data-center mode offered,
    /// never chosen (rc.26, `SetupView.datacenter_offer`).
    WelcomeDcOffer,
    /// WelcomeRack on a 4 GB cloud server whose memory is nearly full at its
    /// daily peak (rc.27, `SetupView.mem_used_peak_mb`): Hardware says
    /// Tight.
    WelcomeTightMem,
    /// Release night: the key is made, no wallet has authorized it.
    Empty,
    /// Release night, authorized: waiting for the network's first day.
    Launch,
    /// Sun 1 Nov 20:31: the network's first certificate is final; no
    /// history here yet.
    NetFirst,
    /// Fetching the agreed history.
    Syncing,
    /// The practice run matched; the first signature is tomorrow.
    Ready,
    /// Mon 2 Nov, final: the first certificate with this key in it.
    FirstCert,
    /// An example day, just after 01:00: Ethereum is finishing the day.
    Waiting,
    /// Computing today's TDH.
    Computing,
    /// Signed, with no other validator connected to take the signature
    /// yet: it goes out when one connects (D161).
    Sending,
    /// In today's certificate, more than half so far.
    Window,
    /// Final, Strong, this key in it.
    Final,
    /// Final, on [`DEADLINE_DAY`]: the release check with nothing newer.
    Update,
    /// Held back on the deadline day: the two programs disagreed.
    Alerts,
    /// No vote: off for the whole window (Thu 5 Nov).
    Missed,
    /// Held back: the two programs disagreed.
    Error,
    /// This validator's result differs from the most-signed one.
    Differs,
    /// Tor is blocked on this network.
    TorBlocked,
    /// The account is excluded for signing twice.
    Excluded,
    /// A devnet.
    Devnet,
    /// An example day on a running network: the key is authorized, and its
    /// authorization counts from tomorrow (judge round 1: Today said "This
    /// key isn't in your authorization today" with "Replace this key").
    Authorized,
    /// Release night, authorized, with no other validator found yet.
    NoPeers,
    /// A second computer of the account: its key is made, and the
    /// account's authorization lists only the other computer's key.
    AddComputer,
    /// Sun 1 Nov, 20:40: a validator that joins after day one, its key
    /// authorized from Mon 2 Nov, without the history and with no other
    /// validator found yet (B40: the page must say it is connecting).
    JoinConnecting,
    /// The same, connected to six validators, which report day one final
    /// and Strong; it asks them for the history and cannot check that
    /// without it (B41: the page said "being signed").
    JoinReported,
    /// The same with the history held here: day one checked, as every
    /// scenario has it (5 accounts signed it).
    Solo,
    /// The same as JoinReported once a validator serves the agreed history:
    /// 40% of it downloaded (Ready to sign, downloading).
    JoinDownloading,
    /// The release check: 0.1.1 is available (a quiet notice).
    UpdateAvailable,
    /// The release check: 0.1.1 is an urgent update (the red strip).
    UpdateUrgent,
    /// The release check: this release (0.1.0-rc.5) is listed unsafe, and
    /// 0.1.1, urgent, replaces it.
    UpdateUnsafe,
    /// The release check: the list could not be reached, and none is held.
    UpdateFailed,
    /// The release check of 6529.io is off; the list came from a peer.
    UpdateOff,
    /// The validator updated itself overnight (automatic updates,
    /// `docs/releases-feed.md` section 10): Today says so in one line,
    /// above What's new.
    UpdateAuto,
    /// Wed 4 Nov, 15:05: a PC just authorized beside the account's three
    /// other computers (authorization #3; the others signed under #2 from
    /// Tue 3 Nov), downloading the history (14%). It checked Tue 3 Nov's
    /// certificate forward from its history checkpoint (B90-B93).
    JoinChain,
    /// The same PC once the history is downloaded: reading the Ethereum
    /// blocks since the agreed day, with the count and the time left (B82).
    JoinBlocks,
    /// The same PC a few minutes before: reading the block headers since
    /// the agreed day, counted, before any block (B101).
    JoinHeaders,
    /// The same account the next morning's way: the PC holds the history,
    /// and its key counts from tomorrow; the other three sign (B90).
    Added,
}

impl Scenario {
    /// Every scenario, in the order the screenshots take them.
    pub const ALL: [Scenario; 42] = [
        Scenario::Welcome,
        Scenario::WelcomeRack,
        Scenario::WelcomeTorBlocked,
        Scenario::WelcomeDcAuto,
        Scenario::WelcomeDcOffer,
        Scenario::WelcomeTightMem,
        Scenario::Empty,
        Scenario::Launch,
        Scenario::NetFirst,
        Scenario::Syncing,
        Scenario::Ready,
        Scenario::FirstCert,
        Scenario::Waiting,
        Scenario::Computing,
        Scenario::Sending,
        Scenario::Window,
        Scenario::Final,
        Scenario::Update,
        Scenario::Alerts,
        Scenario::Missed,
        Scenario::Error,
        Scenario::Differs,
        Scenario::TorBlocked,
        Scenario::Excluded,
        Scenario::Devnet,
        Scenario::Authorized,
        Scenario::NoPeers,
        Scenario::AddComputer,
        Scenario::JoinConnecting,
        Scenario::JoinReported,
        Scenario::Solo,
        Scenario::JoinDownloading,
        Scenario::UpdateAvailable,
        Scenario::UpdateUrgent,
        Scenario::UpdateUnsafe,
        Scenario::UpdateFailed,
        Scenario::UpdateOff,
        Scenario::UpdateAuto,
        Scenario::JoinChain,
        Scenario::JoinBlocks,
        Scenario::JoinHeaders,
        Scenario::Added,
    ];

    /// Its name on the command line.
    pub fn name(self) -> &'static str {
        match self {
            Scenario::Welcome => "welcome",
            Scenario::WelcomeRack => "welcome-rack",
            Scenario::WelcomeTorBlocked => "welcome-torblocked",
            Scenario::WelcomeDcAuto => "welcome-dcauto",
            Scenario::WelcomeDcOffer => "welcome-dcoffer",
            Scenario::WelcomeTightMem => "welcome-tightmem",
            Scenario::Empty => "empty",
            Scenario::Launch => "launch",
            Scenario::NetFirst => "netfirst",
            Scenario::Syncing => "syncing",
            Scenario::Ready => "ready",
            Scenario::FirstCert => "firstcert",
            Scenario::Waiting => "waiting",
            Scenario::Computing => "computing",
            Scenario::Sending => "sending",
            Scenario::Window => "window",
            Scenario::Final => "final",
            Scenario::Update => "update",
            Scenario::Alerts => "alerts",
            Scenario::Missed => "missed",
            Scenario::Error => "error",
            Scenario::Differs => "differs",
            Scenario::TorBlocked => "torblocked",
            Scenario::Excluded => "excluded",
            Scenario::Devnet => "devnet",
            Scenario::Authorized => "authorized",
            Scenario::NoPeers => "nopeers",
            Scenario::AddComputer => "addpc",
            Scenario::JoinConnecting => "join-connecting",
            Scenario::JoinReported => "join-reported",
            Scenario::Solo => "solo",
            Scenario::JoinDownloading => "join-downloading",
            Scenario::UpdateAvailable => "update-available",
            Scenario::UpdateUrgent => "update-urgent",
            Scenario::UpdateUnsafe => "update-unsafe",
            Scenario::UpdateFailed => "update-failed",
            Scenario::UpdateOff => "update-off",
            Scenario::UpdateAuto => "update-auto",
            Scenario::JoinChain => "join-chain",
            Scenario::JoinBlocks => "join-blocks",
            Scenario::JoinHeaders => "join-headers",
            Scenario::Added => "added",
        }
    }

    /// The scenario named `s`.
    pub fn parse(s: &str) -> Option<Scenario> {
        Scenario::ALL.into_iter().find(|x| x.name() == s)
    }

    /// Protocol today in the scenario.
    pub fn today(self) -> u32 {
        match self {
            Scenario::Welcome
            | Scenario::WelcomeRack
            | Scenario::WelcomeTorBlocked
            | Scenario::WelcomeDcAuto
            | Scenario::WelcomeDcOffer
            | Scenario::WelcomeTightMem
            | Scenario::Empty
            | Scenario::Launch
            | Scenario::NoPeers => RELEASE_DAY,
            Scenario::NetFirst
            | Scenario::Syncing
            | Scenario::Ready
            | Scenario::JoinConnecting
            | Scenario::JoinReported
            | Scenario::Solo
            | Scenario::JoinDownloading => FIRST_DAY,
            Scenario::FirstCert => FIRST_SIGNED,
            Scenario::Missed => MISSED,
            Scenario::JoinChain | Scenario::JoinBlocks | Scenario::JoinHeaders | Scenario::Added => ADDED_DAY,
            Scenario::Update | Scenario::Alerts => DEADLINE_DAY,
            _ => EXAMPLE_DAY,
        }
    }

    /// Protocol time of the moment (UTC; the page says local time first).
    pub fn now(self) -> u64 {
        let t = u64::from(self.today()) * DAY;
        let m = |h: u64, min: u64| h * HOUR + min * 60;
        t + match self {
            Scenario::Welcome
            | Scenario::WelcomeRack
            | Scenario::WelcomeTorBlocked
            | Scenario::WelcomeDcAuto
            | Scenario::WelcomeDcOffer
            | Scenario::WelcomeTightMem
            | Scenario::Empty => m(20, 5),
            Scenario::Launch | Scenario::NoPeers => m(20, 14),
            Scenario::NetFirst | Scenario::FirstCert => m(19, 31),
            Scenario::Syncing => m(19, 44),
            Scenario::Ready => m(20, 2),
            Scenario::JoinConnecting | Scenario::JoinReported | Scenario::Solo | Scenario::JoinDownloading => m(20, 40),
            Scenario::Waiting => m(0, 4),
            Scenario::Computing => m(0, 16),
            Scenario::Sending => m(0, 16),
            Scenario::Window | Scenario::Devnet | Scenario::Authorized | Scenario::AddComputer => m(15, 5),
            Scenario::JoinChain | Scenario::JoinBlocks | Scenario::JoinHeaders | Scenario::Added => m(15, 5),
            Scenario::Final
            | Scenario::Update
            | Scenario::Missed
            | Scenario::Differs
            | Scenario::UpdateAvailable
            | Scenario::UpdateUrgent
            | Scenario::UpdateUnsafe
            | Scenario::UpdateFailed
            | Scenario::UpdateAuto
            | Scenario::UpdateOff => m(19, 35),
            Scenario::Alerts => m(8, 5),
            Scenario::Error => m(0, 18),
            Scenario::TorBlocked => m(8, 12),
            Scenario::Excluded => m(8, 30),
        }
    }
}

/// The machine the fake runs on (UI-SPEC call 10: the page names it by
/// its OS).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Machine {
    /// A Mac mini at home.
    Mac,
    /// A Windows desktop at home.
    Pc,
    /// A Raspberry Pi 5 reached through SSH.
    Pi,
}

impl Machine {
    /// The machine named `s` (`mac`, `win`, `pi`).
    pub fn parse(s: &str) -> Option<Machine> {
        match s {
            "mac" => Some(Machine::Mac),
            "win" => Some(Machine::Pc),
            "pi" => Some(Machine::Pi),
            _ => None,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Machine::Mac => "Mac mini",
            Machine::Pc => "Desktop PC",
            Machine::Pi => "Raspberry Pi 5",
        }
    }
}

/// One example day of the network (UI-SPEC's story).
#[derive(Clone, Copy, Debug)]
struct ExDay {
    acc: u32,
    roster_acc: u32,
    keys: u32,
    roster_keys: u32,
    /// Signed weight, per ten thousand of W.
    weight: u64,
}

fn ex_day(d: u32) -> ExDay {
    const EX: [(u32, u32, u32, u32, u32, u64); 14] = [
        (20_758, 5, 5, 6, 6, 10_000),
        (20_759, 9, 10, 11, 12, 9_310),
        (20_760, 12, 13, 15, 16, 9_140),
        (20_761, 14, 15, 17, 19, 9_020),
        (20_762, 15, 17, 19, 22, 8_460),
        (20_763, 18, 19, 23, 25, 8_900),
        (20_764, 19, 21, 24, 27, 8_730),
        (20_765, 21, 23, 27, 30, 8_610),
        (20_766, 22, 25, 28, 32, 8_400),
        (20_767, 24, 27, 31, 35, 8_350),
        (20_768, 25, 28, 32, 37, 8_220),
        (20_769, 27, 30, 35, 39, 8_090),
        (20_770, 28, 32, 36, 42, 7_880),
        (20_771, 29, 34, 38, 44, 7_640),
    ];
    if let Some(&(_, acc, roster_acc, keys, roster_keys, weight)) = EX.iter().find(|x| x.0 == d) {
        return ExDay { acc, roster_acc, keys, roster_keys, weight };
    }
    let k = d.saturating_sub(20_771);
    ExDay {
        acc: 29 + k,
        roster_acc: 34 + k,
        keys: 38 + k,
        roster_keys: 44 + k,
        weight: 7_640u64.saturating_sub(u64::from(k) * 15),
    }
}

/// The public daily run's days (real): cut-off block, total TDH,
/// accounts, wallets, cycle root.
const REAL: [(u32, u64, u64, u32, u32, &str); 6] = [
    (
        20_752,
        26_273_136,
        2_098_679_188,
        10_286,
        11_143,
        "0x5c3f65cb353184e52262047a67aec62f5f102115f4f15f248773e49fcbc81edf",
    ),
    (
        20_753,
        26_280_313,
        2_101_595_241,
        10_285,
        11_142,
        "0x4247b3a0fea9c3bd9c7dea3ce16f2a3066b8ab2c2a92d7337de4cfc42dc46295",
    ),
    (
        20_754,
        26_287_495,
        2_104_668_339,
        10_285,
        11_142,
        "0xa24261e2a20cfa4e660105f1822c2cc36efd015c0e116ef4bd62bf127a179dd9",
    ),
    (
        20_755,
        26_294_679,
        2_107_712_014,
        10_285,
        11_143,
        "0xe6d45b1d8a427729813b34fbfe275cedc890bd119e57c8d0cc302bdcf434aba8",
    ),
    (
        20_756,
        26_301_844,
        2_110_805_009,
        10_283,
        11_142,
        "0xa4202637b6d975cd29f3df36b1f92494039c516a0743232a704e057f2bd95c3c",
    ),
    (
        20_757,
        26_309_019,
        2_113_960_865,
        10_282,
        11_143,
        "0xdbc6e72ece05862da5e821d30b996c34150856973b8c4668d1e4165ad56c9273",
    ),
];

/// A sample root for an example day (the prototype's own, so each day has
/// the same picture and name as in UI-SPEC's renders); the real root for
/// the public days.
pub fn sample_root(day: u32) -> String {
    if let Some(r) = REAL.iter().find(|r| r.0 == day) {
        return r.5.to_string();
    }
    let mut x = day.wrapping_mul(2_654_435_761);
    let mut s = String::from("0x");
    for _ in 0..64 {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        s.push(char::from_digit(x & 15, 16).unwrap_or('0'));
    }
    s
}

/// How long ago the node checked its newest final block.
const ANCHOR_AGE_SECS: u64 = 384;
/// How much older than that check the newest final block is: two epochs
/// or more, 12.8 to about 19 minutes on Ethereum.
const FINAL_LAG_SECS: u64 = 15 * 60;

/// The newest final block when the node checked it, `ANCHOR_AGE_SECS`
/// before `now`: the one stamped `FINAL_LAG_SECS` before the check,
/// counted from today's snapshot block at this fixture's 7,175 blocks a day
/// (Help fact-check, fix pass 2: a fixed 6,361 blocks after the snapshot
/// was stamped about 21:17 UTC, after the page's own 19:35 UTC).
fn newest_final(today: u32, now: u64) -> u64 {
    let snapshot = u64::from(today) * DAY;
    let cutoff = header(today).cutoff_number;
    let stamped = now.saturating_sub(ANCHOR_AGE_SECS + FINAL_LAG_SECS);
    if stamped >= snapshot {
        cutoff + (stamped - snapshot) * 7_175 / DAY
    } else {
        cutoff.saturating_sub((snapshot - stamped) * 7_175 / DAY + 1)
    }
}

fn header(day: u32) -> HeaderView {
    let t = u64::from(day) * DAY;
    let (cutoff, total, accounts, wallets) = match REAL.iter().find(|r| r.0 == day) {
        Some(r) => (r.1, r.2, r.3, r.4),
        None => {
            let k = day.saturating_sub(RELEASE_DAY);
            (
                26_309_019 + u64::from(k) * 7_175 + u64::from(day * 37 % 23),
                2_113_960_865 + u64::from(k) * 3_091_217 + u64::from(day) * 7_919 % 99_991,
                10_282 + k * 3 % 11,
                11_143 + k * 5 % 13,
            )
        }
    };
    HeaderView {
        cycle_day: day,
        boundary: t,
        tdh_rule_id: RULE_ID.into(),
        cutoff_number: cutoff,
        cutoff_hash: sample_root(day ^ 0x5555),
        cutoff_timestamp: t - 11,
        wallet_root: sample_root(day ^ 0x1111),
        wallet_count: wallets,
        identity_count: accounts,
        total_tdh: total,
        token_root: sample_root(day ^ 0x2222),
        token_count: 128_741 + day % 13,
    }
}

fn window(day: u32) -> WindowView {
    let t = u64::from(day) * DAY;
    WindowView { opens: t, closes: t + 19 * HOUR, final_at: t + 19 * HOUR + 1_800, frozen_at: t + 7 * DAY, late: false }
}

/// A certificate of `day`: `acc` accounts and `keys` keys signed, at
/// `weight` per ten thousand of W.
#[allow(clippy::too_many_arguments)]
fn cert(
    day: u32,
    root: &str,
    acc: u32,
    keys: u32,
    roster_keys: u32,
    weight: u64,
    fin: bool,
    ours: bool,
) -> CertificateView {
    let w = w_of(day);
    let signed = w * weight / 10_000;
    let level = if weight * 3 > 20_000 {
        "STRONG"
    } else if weight * 2 > 10_000 {
        "MAJORITY"
    } else {
        "WEAK"
    };
    let total = header(day).total_tdh;
    let own = signed * (18 + u64::from(day % 4)) / 100;
    // The accounts on the day's list hold this much of all TDH, and those
    // that signed their share of it (grows with the day's list; language
    // round 2: 10 and 34 accounts held the same 21.4%).
    // Never below W, as the limit only takes weight away (P53 §6.3): the
    // raw totals are at least the counted ones (language round 4: the raw
    // signed TDH came out below the counted).
    let registered = (total * (40 + 5 * u64::from(ex_day(day).roster_acc)).min(400) / 1_000).max(w * 21 / 20);
    let mut flags = vec![];
    if ex_day(day).roster_acc < 6 {
        flags.push("CAP_INACTIVE".to_string());
    }
    if fin {
        flags.push("FINAL".to_string());
    }
    CertificateView {
        cycle_day: day,
        cycle_root: root.to_string(),
        level: level.into(),
        signed_weight: signed,
        w,
        weight_own_node: own,
        weight_verified: signed - own,
        raw_signed_tdh: registered * weight / 10_000,
        raw_registered_tdh: registered,
        network_tdh: total,
        signing_accounts: acc,
        roster_count: roster_keys,
        roster_root: sample_root(day ^ 0x7777),
        weight_basis: sample_root(day - 1),
        flags,
        excluded_accounts: 0,
        verified_here: true,
        ours,
        key_count: roster_keys,
        signed_keys: keys,
        roster_accounts: ex_day(day).roster_acc,
        signer_weights: vec![],
        unsigned_weights: vec![],
        own_weight: None,
        own_signed: 0,
        reported_by: 0,
        // Strong 2 h 05 min into the day on the example days (made up)
        strong_unix: (weight * 3 > 20_000).then_some(u64::from(day) * DAY + 2 * HOUR + 5 * 60),
    }
}

/// Day one as every scenario has it (`ex_day`: 5 accounts and 6 keys, all
/// of W), final and Strong, for a validator that joins after it (language
/// round 6: the join scenarios had a day one of 1 account, release night
/// one of 5). `checked`: this node verified it; else it is what two peers
/// report (`NetworkView.reported`).
fn day_one_cert(day: u32, root: &str, checked: bool) -> CertificateView {
    let ex = ex_day(day);
    let mut c = cert(day, root, ex.acc, ex.keys, ex.roster_keys, ex.weight, true, false);
    if !checked {
        c.roster_accounts = 0;
        c.verified_here = false;
        c.reported_by = 2;
    }
    c
}

/// `total` over `n` accounts in a heavy tail, heaviest first, adding up to
/// `total` (the meter's arcs; made up, deterministic).
fn spread(total: u64, n: u32, seed: u32) -> Vec<u64> {
    if n == 0 || total == 0 {
        return vec![];
    }
    let raw: Vec<f64> =
        (0..n).map(|i| (1.0 + f64::from((i * 7 + seed * 13) % 5) / 20.0) / (f64::from(i) + 1.6).powf(1.15)).collect();
    let sum: f64 = raw.iter().sum();
    let mut out: Vec<u64> = raw.iter().map(|r| ((r / sum) * total as f64).floor().max(1.0) as u64).collect();
    let got: u64 = out.iter().sum();
    out[0] = (out[0] + total).saturating_sub(got);
    out.sort_unstable_by(|a, b| b.cmp(a));
    out
}

/// Fills the per-account weights of a record's certificates (the page's
/// meter) from their own figures: the holder's account on the roster when
/// its key has the day, signed when it is in the certificate; the other
/// results' signers and the accounts that signed nothing, apart.
fn weigh(r: &mut CycleRecord, roster_acc: u32) {
    let Some(main) = r.certificate.as_ref() else { return };
    if !main.signer_weights.is_empty() || !main.verified_here {
        return;
    }
    let w = main.w;
    let own = r.keys.first().filter(|k| {
        !matches!(
            k.reason.as_deref(),
            Some("NOT_GRANTED" | "BEFORE_GRANT" | "BEFORE_START" | "BEFORE_HISTORY" | "EXCLUDED")
        )
    });
    // The account's weight is its TDH from the day before (under the cap),
    // so the CLI's weight and Keys' TDH agree (language round 2).
    let own_w = own.map(|_| HOLDER_TDH.min(w));
    let own_in = own.is_some_and(|k| k.in_certificate);
    let own_s = if own_in { own_w.unwrap_or(0) } else { 0 };
    let main_sig = spread(main.signed_weight.saturating_sub(own_s), main.signing_accounts - u32::from(own_in), 1);
    let others: Vec<Vec<u64>> = r
        .other_roots
        .iter()
        .enumerate()
        .map(|(i, o)| spread(o.signed_weight, o.signing_accounts, 2 + i as u32))
        .collect();
    let used = main_sig.len() + others.iter().map(Vec::len).sum::<usize>() + usize::from(own.is_some());
    let other_total: u64 = r.other_roots.iter().map(|o| o.signed_weight).sum();
    let rest_total = w.saturating_sub(main.signed_weight + other_total + own_w.unwrap_or(0) - own_s);
    let rest = spread(rest_total, (roster_acc as usize).saturating_sub(used).max(1) as u32, 7);
    let sorted = |mut v: Vec<u64>| {
        v.sort_unstable_by(|a, b| b.cmp(a));
        v
    };
    if let Some(m) = r.certificate.as_mut() {
        m.unsigned_weights = sorted(others.iter().flatten().chain(&rest).copied().collect());
        m.signer_weights = main_sig.clone();
        m.own_weight = own_w;
        m.own_signed = own_s;
    }
    for (i, o) in r.other_roots.iter_mut().enumerate() {
        let not: Vec<u64> = main_sig
            .iter()
            .chain(others.iter().enumerate().filter(|(j, _)| *j != i).flat_map(|(_, v)| v))
            .chain(&rest)
            .copied()
            .collect();
        o.signer_weights = others[i].clone();
        o.unsigned_weights = sorted(not);
        o.own_weight = own_w;
        o.own_signed = 0;
    }
}

fn compared(day: u32) -> CompareView {
    let h = header(day);
    CompareView {
        status: "COMPARED".into(),
        identities_compared: h.identity_count,
        identities_differing: 0,
        wallets_compared: h.wallet_count,
        wallets_differing: 0,
        by_class: [0; 4],
        totals: Some((h.total_tdh, h.total_tdh)),
        compared_unix: Some(u64::from(day) * DAY + 2 * HOUR),
        skip_reason: None,
    }
}

fn source(day: u32) -> SourceView {
    SourceView {
        class: "VERIFIED".into(),
        source_text: "4 public servers through Tor".into(),
        servers: vec!["publicnode".into(), "drpc".into(), "blast".into(), "lodestar".into()],
        anchor_number: header(day).cutoff_number + 64,
    }
}

fn dual(agreed: bool) -> DualRunReport {
    DualRunReport {
        implementations: 0b011,
        outcome: if agreed { DualRun::Agreed } else { DualRun::Mismatch },
        differences: if agreed { vec![] } else { vec!["1 of 10,291 accounts: TDH 41,207 (A) and 41,206 (B)".into()] },
        millis: [612, 11_907, 0],
    }
}

/// The EIP-712 digest a wallet shows for a draft of `account`'s grant
/// version `version` listing `pairs` (public key, share), with reference
/// block `ref_block`: the node's own computation
/// (`keys::eip712::ValidatorGrant::digest`), so each draft has its own.
fn draft_digest(account: &str, version: u64, ref_block: u64, pairs: &[(String, u16)]) -> String {
    let grant = keys::eip712::ValidatorGrant {
        account: keys::Address::parse(account).unwrap_or(keys::Address([0; 20])),
        auth_version: version,
        ref_block_number: ref_block,
        ref_block_hash: node_api::hex::parse32(&sample_root(0x0b10)).unwrap_or([0; 32]),
        keys: pairs
            .iter()
            .filter_map(|(pk, share)| {
                Some(keys::eip712::GrantKey { pubkey: keys::hex::decode_fixed::<48>(pk).ok()?, share: *share })
            })
            .collect(),
    };
    node_api::hex::h32(&grant.digest(&NetworkParams::mainnet().registry_domain))
}

/// [`FakeNode::with_tor_story`]: the page-first fields of a node getting
/// ready (B118), in protocol time before or after the scenario's now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TorStory {
    /// Connecting to Tor, 40% after 2 minutes 30 (`+torwait`).
    Waiting,
    /// Blocked after 7 minutes, Tor still retrying its relays, as rc.7
    /// says it (`+torstuck`).
    Stuck,
    /// Tor's relays failed and a round ended; the next in 4 minutes
    /// (`+torfailed`, rc.8's rounds).
    Failed,
    /// No internet connection (`+offline`).
    Offline,
    /// Tor up, two of four Ethereum servers asked (`+ethask`).
    EthAsking,
    /// On a network where the holder chose "Connect without Tor on this
    /// network" (`+notor`, B119): Tor on in Settings, not used here.
    WithoutTorHere,
    /// Blocked as `+torstuck`, on a computer that goes online through a
    /// proxy program (`+torproxy`, rc.13): the page offers it.
    SystemProxy,
    /// The proxy Tor goes through doesn't answer (`+torproxydown`, rc.13):
    /// tor.use PROXY_DOWN, and the TOR_PROXY alert.
    ProxyDown,
}

impl TorStory {
    /// Its flag in fake_node's arguments.
    pub fn parse(flag: &str) -> Option<TorStory> {
        match flag {
            "torwait" => Some(TorStory::Waiting),
            "torstuck" => Some(TorStory::Stuck),
            "torfailed" => Some(TorStory::Failed),
            "offline" => Some(TorStory::Offline),
            "ethask" => Some(TorStory::EthAsking),
            "notor" => Some(TorStory::WithoutTorHere),
            "torproxy" => Some(TorStory::SystemProxy),
            "torproxydown" => Some(TorStory::ProxyDown),
            _ => None,
        }
    }
}

/// The fake node.
#[derive(Debug)]
pub struct FakeNode {
    scenario: Scenario,
    machine: Machine,
    /// The same story on a test network (`SCENARIO+test` in fake_node):
    /// the page draws its banner and Practice tags over the real states.
    test: bool,
    /// The account's authorization lists three computers' keys, 60%, 30%
    /// and 10% (`SCENARIO+keys3`): the Keys page's table and split.
    keys3: bool,
    /// This machine holds two keys, both in the authorization at 50%
    /// (`SCENARIO+twokeys`, rc.10).
    twokeys: bool,
    /// A grant it receives counts (`SCENARIO+follow`): Empty becomes Launch,
    /// so a page that watches the status (the app's window, while a browser
    /// signs) can be seen to follow it. Off by default, so every render of
    /// a scenario shows the same state.
    follow: bool,
    /// `follow`, and a grant has come in.
    signed: std::sync::atomic::AtomicBool,
    /// A network of this shape (`SCENARIO+small`, `+single`; B96).
    shape: Option<Shape>,
    /// Its lease holds part of the week (`SCENARIO+short`): the network's
    /// roster, as other validators' certificates show it, has three more
    /// validators from two more accounts than its own list.
    short_lease: bool,
    /// Set up in a data center (`SCENARIO+rack`): rack mode on any machine,
    /// so a Windows or Mac server's pages can be drawn (UI-03).
    rack_mode: bool,
    /// On chain 2 (`+chain2`, the network D168): it holds no day before
    /// chain 2's first, as a node does after its first chain-2 start.
    chain2: bool,
    /// What Tor and Ethereum are doing while the node gets ready
    /// (`+torwait`, `+torstuck`, `+torfailed`, `+offline`, `+ethask`;
    /// B118): the page-first fields, as a node fills them.
    tor_story: Option<TorStory>,
    state: Mutex<FakeState>,
}

#[derive(Debug, Default)]
struct FakeState {
    /// The identities a test says this computer signs for
    /// ([`FakeNode::set_identities`]), the first first; none: the fake's own
    /// one account.
    identities: Option<Vec<String>>,
    paused: bool,
    acknowledged: Vec<String>,
    commands: Vec<ControlCommand>,
    /// `[location] country` as set by `Configure` (outer `None`: not
    /// changed), in effect at once as on the node (api.rs apply_location;
    /// owner, 14 Nov).
    set_country: Option<Option<String>>,
    /// `publish_country` ("Show my country") as set by `Configure`, at once.
    set_publish_country: Option<bool>,
    /// `publish_continent` ("Show my location") as set by `Configure`, at
    /// once.
    set_publish_continent: Option<bool>,
    /// Settings' "Check for new releases", once changed (`Configure
    /// update_check`); the scenario's own value until then.
    update_check: Option<bool>,
    /// "Check now" was pressed (`CheckUpdates`): the last check is now.
    update_checked: bool,
    /// Settings' "Install updates automatically", once changed (`Configure
    /// update_auto`); on until then.
    update_auto: Option<bool>,
    /// The automatic update's line was closed (`AutoResultSeen`): its
    /// `at_unix`.
    auto_seen: Option<u64>,
    /// What's new was closed (`WhatsNewSeen`).
    whats_new_seen: bool,
    /// "Update now" was pressed (`DownloadUpdate`), and when: downloading
    /// for [`FAKE_DOWNLOAD`], then ready. `CancelDownload` clears it.
    download: Option<std::time::Instant>,
    /// "Show this computer's time" as saved by `Configure` (B134): in
    /// config.toml at once, and read from there by the page.
    saved_local_time: Option<bool>,
    /// "Hide which blocks are mine" as saved by `Configure` (W10), in
    /// effect after a restart the fake never makes.
    saved_hide_block_turns: Option<bool>,
    /// "Keep this computer awake while plugged in" as set by `Configure`
    /// (rc.27), in effect within seconds on the node; `None` is a new
    /// install's, on.
    keep_awake: Option<bool>,
    /// Settings › Privacy's proxy, in effect at once (`tor_proxy`).
    tor_proxy: Option<String>,
    /// The mode as saved by `Configure` (`home` or `rack`), in effect after
    /// a restart the fake never makes; the holder's choice, so a mode
    /// chosen by itself is no longer said (rc.26).
    saved_mode: Option<String>,
}

/// How long the example node's "Update now" downloads before its file is
/// ready.
const FAKE_DOWNLOAD: std::time::Duration = std::time::Duration::from_secs(6);

/// A release's files as its `SHA256SUMS` lists them (the names of
/// 0.1.0-rc.4's, for `version`), with made-up sizes and SHA-256s.
fn release_files(version: &str) -> Vec<UpdateFile> {
    let v = version;
    let names = [
        format!("6529-Validator-{v}-x64.msi"),
        format!("6529-Validator-{v}-x86_64.AppImage"),
        format!("6529-Validator-{v}.dmg"),
        format!("6529-validator_{v}_amd64.deb"),
        format!("6529-validator_{v}_arm64.deb"),
        "release.json".to_string(),
        format!("validator-{v}-aarch64-apple-darwin.tar.gz"),
        format!("validator-{v}-aarch64-unknown-linux-gnu.tar.gz"),
        format!("validator-{v}-x86_64-apple-darwin.tar.gz"),
        format!("validator-{v}-x86_64-pc-windows-msvc.zip"),
        format!("validator-{v}-x86_64-unknown-linux-gnu.tar.gz"),
        format!("6529-Validator-Setup-{v}-x64.exe"),
    ];
    const SIZES: [u64; 12] = [
        18_204_672, 25_411_096, 55_190_528, 16_612_834, 15_440_210, 2_604, 23_401_337, 26_702_118, 25_330_960,
        22_067_411, 26_795_502, 19_013_120,
    ];
    let seed = v.bytes().fold(0u32, |a, b| a.wrapping_mul(31).wrapping_add(u32::from(b)));
    names
        .into_iter()
        .zip(SIZES)
        .enumerate()
        .map(|(i, (name, size))| UpdateFile {
            name,
            size,
            sha256: sample_root(seed.wrapping_add(i as u32 * 7_919)).trim_start_matches("0x").to_string(),
        })
        .collect()
}

/// The continent of a country code, as node labels.rs `continent_of`
/// has it (its API names), for a country picked in Settings.
fn continent_of(code: &str) -> Option<&'static str> {
    const TABLE: [(&str, &str); 7] = [
        ("AFRICA", "DZ AO BJ BW BF BI CV CM CF TD KM CG CD CI DJ EG GQ ER SZ ET GA GM GH GN GW KE LS LR LY MG MW ML MR MU YT MA MZ NA NE NG RE RW SH ST SN SC SL SO ZA SS SD TZ TG TN UG EH ZM ZW"),
        ("ANTARCTICA", "AQ BV TF HM GS"),
        ("ASIA", "AF AM AZ BH BD BT IO BN KH CN CY GE HK IN ID IR IQ IL JP JO KZ KW KG LA LB MO MY MV MN MM NP KP OM PK PS PH QA SA SG KR LK SY TW TJ TH TL TR TM AE UZ VN YE CX CC"),
        ("EUROPE", "AX AL AD AT BY BE BA BG HR CZ DK EE FO FI FR DE GI GR GG VA HU IS IE IM IT JE XK LV LI LT LU MT MD MC ME NL MK NO PL PT RO RU SM RS SK SI ES SJ SE CH UA GB"),
        ("NORTH_AMERICA", "AI AG AW BS BB BZ BM BQ VG CA KY CR CU CW DM DO SV GL GD GP GT HT HN JM MQ MX MS NI PA PR BL KN LC MF PM VC SX TT TC US VI UM"),
        ("OCEANIA", "AS AU CK FJ PF GU KI MH FM NR NC NZ NU NF MP PW PG PN WS SB TK TO TV VU WF"),
        ("SOUTH_AMERICA", "AR BO BR CL CO EC FK GF GY PY PE SR UY VE"),
    ];
    TABLE.iter().find(|(_, list)| list.split(' ').any(|c| c == code)).map(|(name, _)| *name)
}

impl FakeNode {
    /// A fake node in `scenario`, on a Mac.
    pub fn new(scenario: Scenario) -> Self {
        Self::on(scenario, Machine::Mac)
    }

    /// A fake node in `scenario` on `machine`.
    /// The system as the report names it (diagnose.rs `os`).
    fn os_words(&self) -> &'static str {
        match self.machine {
            Machine::Mac => "macOS 15.6 (aarch64)",
            Machine::Pc => "Windows 10.0.26100 (x86_64)",
            Machine::Pi => "Linux 6.6 (aarch64)",
        }
    }

    pub fn on(scenario: Scenario, machine: Machine) -> Self {
        FakeNode {
            scenario,
            machine,
            test: false,
            keys3: false,
            twokeys: false,
            follow: false,
            shape: None,
            short_lease: false,
            rack_mode: false,
            chain2: false,
            tor_story: None,
            signed: std::sync::atomic::AtomicBool::new(false),
            state: Mutex::new(FakeState::default()),
        }
    }

    /// This node's 6529 chain in `story` (`SCENARIO+awards` and the others
    /// in fake_node): on the scenario's day and moment, named as this
    /// machine is, on the same network.
    pub fn fake_chain(&self, story: chain::ChainStory) -> chain::FakeChain {
        let c = chain::FakeChain::new(story, self.scenario.today(), self.scenario.now() * 1000, self.machine.label());
        if self.test_net() {
            c.on_test_network()
        } else {
            c
        }
    }

    /// The same node on a test network.
    pub fn on_test_network(mut self) -> Self {
        self.test = true;
        self
    }

    /// What Tor and Ethereum are doing while it gets ready (`+torwait` and
    /// the others; see [`TorStory`]).
    pub fn with_tor_story(mut self, story: TorStory) -> Self {
        self.tor_story = Some(story);
        self
    }

    /// The story's Tor, over the scenario's own (the page-first fields).
    fn story_tor(&self, base: TorView, now: u64) -> TorView {
        let attempt = |state: &str, reason: Option<&str>, since: u64, ended: Option<u64>| TorAttempt {
            way: node_api::status::WAY_RELAYS.into(),
            state: state.into(),
            reason: reason.map(str::to_string),
            since_unix: Some(since),
            ended_unix: ended,
            ..TorAttempt::default()
        };
        match self.tor_story {
            None => base,
            Some(TorStory::EthAsking) => TorView { state: "READY".into(), ..base },
            Some(TorStory::Waiting) => TorView {
                state: "BOOTSTRAPPING".into(),
                since_unix: Some(now - 150),
                percent: Some(40),
                attempts: vec![attempt("trying", None, now - 150, None)],
                ..base
            },
            // As rc.7 fills it: BLOCKED after 90 s,
            // the one row failed, no round ending, Tor still retrying.
            Some(TorStory::Stuck) => TorView {
                state: "BLOCKED".into(),
                since_unix: Some(now - 420),
                reason: Some(node_api::status::TOR_TIMEOUT.into()),
                attempts: vec![attempt("failed", Some(node_api::status::TOR_TIMEOUT), now - 420, None)],
                ..base
            },
            // Past the 10 minutes after several rounds: the status carries
            // the automatic Tor report (rc.10).
            Some(TorStory::Failed) => TorView {
                state: "BLOCKED".into(),
                since_unix: Some(now - 900),
                reason: Some(node_api::status::TOR_TIMEOUT.into()),
                attempts: vec![attempt("failed", Some(node_api::status::TOR_TIMEOUT), now - 420, Some(now - 30))],
                next_try_unix: Some(now + 240),
                ..base
            },
            Some(TorStory::WithoutTorHere) => {
                TorView { enabled: true, state: "OFF".into(), progress: None, without_tor_here: Some(true), ..base }
            }
            Some(TorStory::Offline) => TorView {
                state: "BOOTSTRAPPING".into(),
                since_unix: Some(now - 40),
                network_state: Some("OFFLINE".into()),
                ..base
            },
            // As an rc.13 home node shows it: its relays failed, a bridge
            // under way.
            Some(TorStory::SystemProxy) => TorView {
                state: "BLOCKED".into(),
                since_unix: Some(now - 420),
                reason: Some(node_api::status::TOR_TIMEOUT.into()),
                attempts: vec![
                    attempt("failed", Some(node_api::status::TOR_TIMEOUT), now - 420, Some(now - 345)),
                    TorAttempt { way: "obfs4".into(), ..attempt("trying", None, now - 330, None) },
                ],
                proxy: Some(false),
                system_proxy: Some("http://127.0.0.1:7890".into()),
                ..base
            },
            Some(TorStory::ProxyDown) => TorView {
                state: "BOOTSTRAPPING".into(),
                since_unix: Some(now - 90),
                attempts: vec![attempt("trying", None, now - 90, None)],
                proxy: Some(true),
                proxy_url: Some("http://127.0.0.1:7890".into()),
                proxy_answers: Some(false),
                system_proxy: Some("http://127.0.0.1:7890".into()),
                ..base
            },
        }
    }

    /// The Ethereum servers asked before the light client starts: none
    /// while Tor isn't up, two of four once it is (`+ethask`).
    fn story_connecting(&self, now: u64) -> Option<ConnectingView> {
        match self.tor_story {
            None | Some(TorStory::WithoutTorHere) => None,
            Some(TorStory::EthAsking) => Some(ConnectingView {
                since_unix: now - 95,
                tried: 2,
                of: 4,
                rounds: 0,
                next_try_unix: None,
                last_error: None,
                why: None,
            }),
            Some(_) => Some(ConnectingView {
                since_unix: now - 150,
                tried: 0,
                of: 4,
                rounds: 0,
                next_try_unix: None,
                last_error: None,
                why: None,
            }),
        }
    }

    /// In a data center, in rack mode (`+rack`), whatever the machine.
    pub fn in_rack(mut self) -> Self {
        self.rack_mode = true;
        self
    }

    /// On chain 2 (`+chain2`): as a node after its first chain-2 start
    /// (node books.rs Settings::begin_chain, store drop_chain), the days
    /// before chain 2's first are gone, records, certificates and first
    /// signatures with them, and the network's first day is chain 2's.
    pub fn on_chain_2(mut self) -> Self {
        self.chain2 = true;
        self
    }

    /// Chain 2's first day when on it, the first day any record is kept.
    fn chain2_from(&self) -> Option<u32> {
        self.chain2.then(|| NetworkParams::mainnet_2().first_signed_day)
    }

    /// The account's authorization lists three keys (`+keys3`).
    pub fn with_three_keys(mut self) -> Self {
        self.keys3 = true;
        self
    }

    /// This machine holds a second key, listed with the first at 50%
    /// (`+twokeys`).
    pub fn with_two_keys(mut self) -> Self {
        self.twokeys = true;
        self
    }

    /// A grant it receives counts (`+follow`): see [`FakeNode`]'s `follow`.
    pub fn following_grants(mut self) -> Self {
        self.follow = true;
        self
    }

    /// Its lease holds part of the week (`+short`): the Network page says
    /// the network's size as other validators report it.
    pub fn with_short_lease(mut self) -> Self {
        self.short_lease = true;
        self
    }

    /// The network has `shape` (`+small`, `+single`): the Network page's
    /// stories (B96). In the small network the holder's authorization lists
    /// three computers, as with `+keys3`.
    pub fn with_shape(mut self, shape: Shape) -> Self {
        self.shape = Some(shape);
        if shape == Shape::Small {
            self.keys3 = true;
        }
        self
    }

    /// A test network: the Devnet scenario, or any scenario `+test`.
    fn test_net(&self) -> bool {
        self.devnet() || self.test
    }

    /// The scenario.
    pub fn scenario(&self) -> Scenario {
        self.scenario
    }

    /// The control commands received, oldest first.
    pub fn commands(&self) -> Vec<ControlCommand> {
        self.lock().commands.clone()
    }

    /// The identities this computer signs for, the first first, as a test
    /// sets them while the fake runs (a Remove, the node naming another
    /// first): the status lists two or more with the first as its account,
    /// and one alone as its account with no list, as the node does. None:
    /// the fake's own one account.
    pub fn set_identities(&self, list: Option<Vec<String>>) {
        self.lock().identities = list;
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, FakeState> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn s(&self) -> Scenario {
        if self.scenario == Scenario::Empty && self.signed.load(std::sync::atomic::Ordering::Relaxed) {
            return Scenario::Launch;
        }
        // rc.26's two differ from Welcome's only in setup() and the
        // address, rc.27's in setup() alone (`self.scenario` there).
        match self.scenario {
            Scenario::WelcomeDcAuto => Scenario::WelcomeRack,
            Scenario::WelcomeDcOffer => Scenario::Welcome,
            Scenario::WelcomeTightMem => Scenario::WelcomeRack,
            s => s,
        }
    }

    fn devnet(&self) -> bool {
        self.s() == Scenario::Devnet
    }

    fn welcome(&self) -> bool {
        matches!(self.s(), Scenario::Welcome | Scenario::WelcomeRack | Scenario::WelcomeTorBlocked)
    }

    /// The country the running node found with the release's IP data
    /// (rc.5): Greece, a home line in Athens, through the router; Germany
    /// for the data-center scenario, whose address is Hetzner's. None in
    /// the Empty scenario: a router that answers neither UPnP nor NAT-PMP,
    /// with Tor on, and nothing set in config.toml.
    fn country(&self) -> Option<&'static str> {
        match self.s() {
            Scenario::Empty => None,
            Scenario::WelcomeRack => Some("DE"),
            // The data center the address belongs to.
            _ if self.scenario == Scenario::WelcomeDcOffer => Some("DE"),
            _ => Some("GR"),
        }
    }

    /// This machine's address is a hosting company's, so its reports name
    /// the country by default (labels.rs `Labels::data_center`, D159).
    fn data_center(&self) -> bool {
        self.s() == Scenario::WelcomeRack || self.scenario == Scenario::WelcomeDcOffer
    }

    /// What the reports say about where it runs (`Labels::view`), with
    /// Settings' country and its two switches in effect at once, as the
    /// node's `Labels::relabel` has them.
    fn location(&self) -> node_api::status::LocationView {
        let (set, show, tier1) = {
            let st = self.lock();
            (st.set_country.clone().flatten(), st.set_publish_country, st.set_publish_continent.unwrap_or(true))
        };
        let found = self.country();
        let (country, source) = match set {
            Some(c) if c == "SPACE" => (Some("XS".into()), node_api::status::COUNTRY_CONFIGURED),
            Some(c) => (Some(c), node_api::status::COUNTRY_CONFIGURED),
            None => (found.map(str::to_string), node_api::status::COUNTRY_DETECTED),
        };
        let hosting = self.data_center().then(|| "Hetzner".to_string());
        let none = country.is_none();
        node_api::status::LocationView {
            continent: country.as_deref().and_then(continent_of).map(str::to_string),
            infrastructure: Some(if self.rack() || hosting.is_some() { "rack" } else { "home" }.into()),
            continent_published: tier1,
            country_source: country.as_ref().map(|_| source.into()),
            country_published: show.unwrap_or(self.data_center() && country.as_deref() != Some("XS"))
                && country.is_some(),
            country,
            state: None,
            metro: None,
            ip_data: found.is_some(),
            hosting,
            region: None,
            // Settings › Your country with none found: at home with Tor on,
            // this computer and its router gave no address.
            not_found: none.then(|| node_api::status::NOT_FOUND_NO_ADDRESS.to_string()),
        }
    }

    /// The servers in use, as the release's defaults resolve them.
    fn server_list(&self) -> Vec<node_api::status::ServerEntry> {
        use node_api::config::{ServerRole, ServerSpec};
        [
            ("execution", ServerRole::Execution),
            ("beacon", ServerRole::Beacon),
            ("archive", ServerRole::Archive),
            ("logs", ServerRole::Logs),
        ]
        .into_iter()
        .flat_map(|(role, r)| {
            ServerSpec::public_defaults(r).into_iter().map(move |x| node_api::status::ServerEntry {
                name: x.name,
                role: role.into(),
                url: x.url,
                chosen: false,
            })
        })
        .collect()
    }

    fn has_key(&self) -> bool {
        !self.welcome()
    }

    fn granted(&self) -> bool {
        self.has_key() && self.s() != Scenario::Empty
    }

    /// Authorized, but counting from tomorrow: not on today's roster.
    fn later(&self) -> bool {
        matches!(
            self.s(),
            Scenario::Authorized
                | Scenario::JoinConnecting
                | Scenario::JoinReported
                | Scenario::Solo
                | Scenario::JoinDownloading
        ) || self.earlier()
    }

    /// The rc.6 stories: the account's other three computers signed under
    /// an earlier authorization (#2), and #3 adds this one's key.
    fn earlier(&self) -> bool {
        matches!(self.s(), Scenario::JoinChain | Scenario::JoinBlocks | Scenario::JoinHeaders | Scenario::Added)
    }

    /// A joiner of the rc.6 stories without its history yet: it checked
    /// the newest agreed day forward from its checkpoint (B93).
    fn chain(&self) -> bool {
        matches!(self.s(), Scenario::JoinChain | Scenario::JoinBlocks | Scenario::JoinHeaders)
    }

    /// A validator that joined after day one (the B40 and B41 scenarios).
    fn joiner(&self) -> bool {
        matches!(
            self.s(),
            Scenario::JoinConnecting | Scenario::JoinReported | Scenario::Solo | Scenario::JoinDownloading
        ) || self.earlier()
    }

    /// This computer's key isn't in the account's authorization yet.
    fn second(&self) -> bool {
        self.s() == Scenario::AddComputer
    }

    /// Release night or the first evening: no history held here yet.
    /// Whether the status names a history stage (`DataView::history_stage`).
    fn joining_stage(&self) -> bool {
        matches!(
            self.s(),
            Scenario::JoinConnecting
                | Scenario::JoinReported
                | Scenario::NetFirst
                | Scenario::JoinDownloading
                | Scenario::Syncing
                | Scenario::JoinChain
                | Scenario::JoinBlocks
                | Scenario::JoinHeaders
        ) || (self.no_history() && !self.welcome())
    }

    fn no_history(&self) -> bool {
        (self.today() <= FIRST_DAY && !matches!(self.s(), Scenario::Ready | Scenario::Solo)) || self.chain()
    }

    fn today(&self) -> u32 {
        self.s().today()
    }

    fn rack(&self) -> bool {
        self.rack_mode || matches!(self.s(), Scenario::WelcomeRack | Scenario::Devnet)
    }

    /// The system it runs, as `setup()` names it: `+rack` keeps a Windows or
    /// Mac server's own, and any other data-center machine is Linux.
    fn os(&self) -> &'static str {
        match self.machine {
            Machine::Pc if self.rack_mode => "windows",
            Machine::Mac if self.rack_mode => "macos",
            _ if self.rack() => "linux",
            Machine::Mac => "macos",
            Machine::Pc => "windows",
            Machine::Pi => "linux",
        }
    }

    /// The machine's name: a data-center server's own, never a Mac's on a
    /// rack (judge round 5: the chip said "Mac mini" while the lifecycle
    /// said "this server").
    fn label(&self) -> &'static str {
        if self.rack() {
            "rack-1"
        } else {
            self.machine.label()
        }
    }

    fn key_info(pubkey: &str, key_id: &str, label: &str) -> KeyInfo {
        KeyInfo {
            key_id: key_id.into(),
            pubkey: pubkey.into(),
            account: Some(ACCOUNT.into()),
            label: Some(label.into()),
            created_unix: u64::from(RELEASE_DAY) * DAY + 20 * HOUR + 6 * 60,
        }
    }

    fn outcome(&self, day: u32, signed: bool, in_cert: bool, sent: bool, reason: Option<&str>) -> KeyOutcome {
        let t = u64::from(day) * DAY + 16 * 60;
        KeyOutcome {
            key_id: KEY.into(),
            outcome: if signed {
                Outcome::Signed
            } else if reason.is_some() {
                Outcome::NotSigned
            } else {
                Outcome::Pending
            },
            reason: reason.map(str::to_string),
            signed_unix: signed.then_some(t),
            // Sent as soon as it is signed (D161).
            published_unix: (signed && sent).then_some(t + 2),
            grant_hash: Some(sample_root(0x6a17)),
            in_certificate: in_cert,
        }
    }

    /// A past day as this node recorded it.
    fn past(&self, day: u32) -> Option<CycleRecord> {
        let now = self.s().now();
        if day >= self.today() || day < FIRST_DAY || self.no_history() || self.welcome() || self.devnet() {
            return None;
        }
        if self.chain2_from().is_some_and(|f| day < f) {
            return None;
        }
        let mut r = CycleRecord::new(day, CycleState::Certified, window(day), now);
        if now >= r.window.frozen_at {
            r.state = CycleState::Frozen;
        }
        let root = sample_root(day);
        let ex = ex_day(day);
        r.finalized_unix = Some(r.window.opens + 780);
        r.history_kind = Some(HistoryKind::NetworkAgreed);
        r.header = Some(header(day));
        r.cycle_root = Some(root.clone());
        r.source = Some(source(day));
        r.dual_run = Some(dual(true));
        r.compute_millis = Some(612);
        r.compare = Some(compared(day));
        let me = day >= FIRST_SIGNED && !self.later() && !self.second();
        let missed = day == MISSED;
        r.certificate = Some(cert(
            day,
            &root,
            ex.acc,
            ex.keys,
            ex.roster_keys + u32::from(day == FIRST_DAY),
            ex.weight,
            true,
            true,
        ));
        if me {
            r.keys = vec![if missed {
                self.outcome(day, false, false, false, Some("WINDOW_CLOSED"))
            } else {
                self.outcome(day, true, true, true, None)
            }];
            if missed {
                r.not_signed = Some("WINDOW_CLOSED".into());
            }
        }
        r.updated_unix = r.window.final_at;
        Some(r)
    }

    /// Today's record in the scenario.
    fn today_record(&self) -> CycleRecord {
        let s = self.s();
        let day = self.today();
        let now = s.now();
        let mut r = CycleRecord::new(day, CycleState::Open, window(day), now);
        let ex = ex_day(day);
        let root = sample_root(day);
        let computed = |r: &mut CycleRecord, agreed: bool| {
            r.finalized_unix = Some(r.window.opens + 780);
            r.history_kind = Some(HistoryKind::NetworkAgreed);
            r.header = Some(header(day));
            r.cycle_root = Some(root.clone());
            r.source = Some(source(day));
            r.dual_run = Some(dual(agreed));
            r.compute_millis = Some(612);
        };
        match s {
            Scenario::Welcome
            | Scenario::WelcomeRack
            | Scenario::WelcomeTorBlocked
            | Scenario::WelcomeDcAuto
            | Scenario::WelcomeDcOffer
            | Scenario::WelcomeTightMem
            | Scenario::Empty
            | Scenario::Launch
            | Scenario::NoPeers
            | Scenario::JoinConnecting
            | Scenario::JoinReported
            | Scenario::JoinDownloading
            | Scenario::JoinChain
            | Scenario::JoinBlocks
            | Scenario::JoinHeaders => {
                r.state = CycleState::Closed;
                r.waiting = Some(WaitReason::WaitingHistory);
            }
            Scenario::Solo => {
                // Day one, checked here, as every scenario has it.
                computed(&mut r, true);
                r.state = CycleState::NotSigned;
                r.keys = vec![self.outcome(day, false, false, false, Some("NOT_GRANTED"))];
                r.certificate = Some(day_one_cert(day, &root, true));
            }
            Scenario::Authorized | Scenario::AddComputer | Scenario::Added => {
                // Computed here; no key of this node is on today's roster.
                computed(&mut r, true);
                r.state = CycleState::NotSigned;
                r.keys = vec![self.outcome(day, false, false, false, Some("NOT_GRANTED"))];
                r.certificate = Some(cert(day, &root, 25, 32, ex.roster_keys, 6_180, false, false));
            }
            Scenario::NetFirst | Scenario::Syncing => {
                // Day one is final; this node has no history to check it.
                r.state = CycleState::Closed;
                r.waiting = Some(WaitReason::WaitingHistory);
                r.certificate = Some(cert(day, &root, ex.acc, ex.keys, ex.roster_keys, ex.weight, true, false));
            }
            Scenario::Ready => {
                computed(&mut r, true);
                r.history_kind = Some(HistoryKind::NetworkAgreed);
                r.state = CycleState::Certified;
                r.compare = Some(compared(day));
                r.certificate = Some(cert(day, &root, ex.acc, ex.keys, ex.roster_keys, ex.weight, true, true));
            }
            Scenario::Waiting | Scenario::TorBlocked => {
                r.state = CycleState::Closed;
                r.waiting =
                    Some(if s == Scenario::Waiting { WaitReason::WaitingFinality } else { WaitReason::WaitingSource });
            }
            Scenario::Computing => {
                r.state = CycleState::Computing;
                r.finalized_unix = Some(r.window.opens + 780);
                r.header = Some(header(day));
            }
            Scenario::Sending => {
                computed(&mut r, true);
                r.state = CycleState::Signed;
                r.keys = vec![self.outcome(day, true, false, false, None)];
                r.certificate = Some(cert(day, &root, 8, 10, ex.roster_keys, 1_900, false, true));
            }
            Scenario::Window | Scenario::Devnet => {
                computed(&mut r, true);
                r.state = CycleState::Signed;
                r.keys = vec![self.outcome(day, true, true, true, None)];
                r.certificate = Some(if self.devnet() {
                    cert(day, &root, 3, 3, 4, 7_500, false, true)
                } else {
                    cert(day, &root, 25, 32, ex.roster_keys, 6_180, false, true)
                });
            }
            Scenario::Final
            | Scenario::Update
            | Scenario::FirstCert
            | Scenario::UpdateAvailable
            | Scenario::UpdateUrgent
            | Scenario::UpdateUnsafe
            | Scenario::UpdateFailed
            | Scenario::UpdateOff
            | Scenario::UpdateAuto => {
                computed(&mut r, true);
                r.state = CycleState::Certified;
                r.keys = vec![self.outcome(day, true, true, true, None)];
                r.compare = Some(compared(day));
                r.certificate = Some(cert(day, &root, ex.acc, ex.keys, ex.roster_keys, ex.weight, true, true));
            }
            Scenario::Missed => {
                computed(&mut r, true);
                r.state = CycleState::Certified;
                r.not_signed = Some("WINDOW_CLOSED".into());
                r.keys = vec![self.outcome(day, false, false, false, Some("WINDOW_CLOSED"))];
                r.certificate = Some(cert(day, &root, ex.acc, ex.keys, ex.roster_keys, ex.weight, true, true));
            }
            Scenario::Error | Scenario::Alerts => {
                computed(&mut r, false);
                r.state = CycleState::NotSigned;
                r.not_signed = Some("DUAL_RUN_MISMATCH".into());
                r.keys = vec![self.outcome(day, false, false, false, Some("DUAL_RUN_MISMATCH"))];
                r.certificate = Some(cert(day, &root, 12, 15, ex.roster_keys, 3_400, false, false));
            }
            Scenario::Differs => {
                computed(&mut r, true);
                r.state = CycleState::Certified;
                let mine = sample_root(99);
                r.cycle_root = Some(mine.clone());
                r.keys = vec![self.outcome(day, true, true, true, None)];
                let mut c = cert(day, &mine, 2, 2, ex.roster_keys, 250, true, true);
                c.flags.push("SPLIT".into());
                r.certificate = Some(c);
                let mut most = cert(day, &root, 27, 35, ex.roster_keys, 7_390, true, false);
                most.flags.push("SPLIT".into());
                r.other_roots = vec![most];
            }
            Scenario::Excluded => {
                computed(&mut r, true);
                r.state = CycleState::NotSigned;
                r.not_signed = Some("EXCLUDED".into());
                r.keys = vec![self.outcome(day, false, false, false, Some("EXCLUDED"))];
                r.certificate = Some(cert(day, &root, 19, 24, ex.roster_keys, 5_800, false, true));
            }
        }
        if !matches!(s, Scenario::Final | Scenario::Update | Scenario::FirstCert | Scenario::Missed | Scenario::Ready)
            && !self.update_scenario()
            && r.cycle_root.is_some()
        {
            r.compare = Some(CompareView {
                status: "PENDING_LIVE".into(),
                identities_compared: 0,
                identities_differing: 0,
                wallets_compared: 0,
                wallets_differing: 0,
                by_class: [0; 4],
                totals: None,
                compared_unix: None,
                skip_reason: None,
            });
        }
        r
    }

    fn record(&self, day: u32) -> Option<CycleRecord> {
        let mut r = if day == self.today() { self.today_record() } else { self.past(day)? };
        weigh(&mut r, ex_day(day).roster_acc);
        if self.shape.is_some() {
            r.certificate = r.certificate.map(|c| self.shape_cert(day, &c));
        }
        if self.twokeys {
            if let Some(k) = r.keys.first().cloned() {
                r.keys.push(KeyOutcome { key_id: SPARE_KEY.into(), ..k });
            }
        }
        Some(r)
    }

    /// The node's record over every day this fake holds: final
    /// certificates with this machine's signature, and days signed whose
    /// certificate isn't final yet.
    fn record_view(&self) -> Option<node_api::status::RecordView> {
        let final_with_me = |r: &CycleRecord| {
            r.keys.iter().any(|k| k.in_certificate)
                && r.certificate.as_ref().is_some_and(|c| c.flags.iter().any(|f| f == "FINAL"))
        };
        let mut v = node_api::status::RecordView::default();
        for day in RELEASE_DAY..=self.today() {
            let Some(r) = self.record(day) else { continue };
            if final_with_me(&r) {
                v.certificates += 1;
                v.first_day.get_or_insert(day);
                v.last_day = Some(day);
                v.network_first_day |= day == self.chain2_from().unwrap_or(FIRST_DAY);
            } else if r.keys.iter().any(|k| k.outcome == Outcome::Signed) {
                v.signed_not_final.push(day);
            }
        }
        (v.certificates > 0 || !v.signed_not_final.is_empty()).then_some(v)
    }

    /// One of the release check's own scenarios.
    fn update_scenario(&self) -> bool {
        matches!(
            self.s(),
            Scenario::UpdateAvailable
                | Scenario::UpdateUrgent
                | Scenario::UpdateUnsafe
                | Scenario::UpdateFailed
                | Scenario::UpdateOff
                | Scenario::UpdateAuto
        )
    }

    /// The release check's view (`StatusSnapshot.update`): most scenarios
    /// run the newest release and checked minutes ago; the update
    /// scenarios tell their own story.
    fn update_view(&self, st: &FakeState) -> UpdateView {
        let s = self.s();
        let now = s.now();
        // A devnet doesn't ask 6529.io by default (`[update] check`).
        let check = st.update_check.unwrap_or(!self.devnet() && s != Scenario::UpdateOff);
        let mut v = UpdateView {
            state: Verdict::Current,
            check,
            url: node_api::config::DEFAULT_UPDATE_URL.into(),
            current: CURRENT_VERSION.into(),
            listed: true,
            channel: "test".into(),
            latest: Some(CURRENT_VERSION.into()),
            // The small network's one validator on rc.4 is below it.
            min_supported: Some("0.1.0-rc.10".into()),
            newer: false,
            severity: None,
            reason: None,
            notes: Some(
                "The fifth release candidate of 0.1.0.\nChecks 6529.io once an hour for a newer release, and says so \
                 here."
                    .into(),
            ),
            notes_url: Some(format!("https://6529.io/validator/releases/{CURRENT_VERSION}")),
            date: Some("2026-10-31".into()),
            commit: Some(sample_root(0x0c05)[2..42].to_string()),
            download_url: "https://6529.io/validator".into(),
            files: release_files("0.1.0"),
            deadline_unix: None,
            deadline_reason: None,
            unsafe_reason: None,
            sequence: Some(14),
            source: Some("6529.io".into()),
            received_unix: Some(u64::from(RELEASE_DAY) * DAY + 14 * HOUR + 2 * 60),
            checked_unix: Some(now - 4 * 60 - 12),
            attempted_unix: Some(now - 4 * 60 - 12),
            next_check_unix: Some(now + 41 * 60),
            error: None,
            warning: None,
            install: None,
            install_file: None,
            download: None,
            go_back: None,
            go_back_blocked: None,
            go_back_by_updater: false,
            go_back_drop: false,
            latest_unsafe: None,
            whats_new: None,
            auto: None,
            release_too_old: false,
        };
        let newer = |v: &mut UpdateView, notes: &str| {
            v.latest = Some(NEXT_VERSION.into());
            v.newer = true;
            v.severity = Some("normal".into());
            v.notes = Some(notes.into());
            v.notes_url = Some(format!("https://6529.io/validator/releases/{NEXT_VERSION}"));
            v.date = Some("2026-11-12".into());
            v.commit = Some(sample_root(0x0c11)[2..42].to_string());
            v.files = release_files(NEXT_VERSION);
            v.sequence = Some(15);
            v.received_unix = Some(u64::from(EXAMPLE_DAY - 2) * DAY + 16 * HOUR + 40 * 60);
        };
        // Nothing held yet: no list names this build, so it is the version
        // compiled in.
        let none = |v: &mut UpdateView| {
            v.state = Verdict::Unknown;
            v.current = node_api::RELEASE.into();
            v.listed = false;
            v.latest = None;
            v.notes = None;
            v.notes_url = None;
            v.date = None;
            v.commit = None;
            v.files = vec![];
            v.sequence = None;
            v.source = None;
            v.received_unix = None;
            v.checked_unix = None;
            v.attempted_unix = None;
        };
        match s {
            Scenario::UpdateAvailable => {
                v.state = Verdict::Available;
                newer(
                    &mut v,
                    "Reads Ethereum's blocks after its next upgrade, so it keeps signing past Fri 15 Jan.\nA new install \
                     fetches the network's history about twice as fast.\nSettings shows when each peer last answered.",
                );
            }
            Scenario::UpdateUrgent => {
                v.state = Verdict::Urgent;
                newer(
                    &mut v,
                    "Fixes a crash when Tor restarts while a signature is being sent.\nReads Ethereum's blocks after its \
                     next upgrade, so it keeps signing past Fri 15 Jan.",
                );
                v.severity = Some("urgent".into());
                v.reason = Some("Fixes a crash when Tor restarts while a signature is being sent.".into());
            }
            Scenario::UpdateUnsafe => {
                v.state = Verdict::Urgent;
                newer(
                    &mut v,
                    "Never signs a day twice after a restart.\nReads Ethereum's blocks after its next upgrade, so it \
                     keeps signing past Fri 15 Jan.",
                );
                v.severity = Some("urgent".into());
                v.reason = Some("Fixes a restart that can make it sign one day twice.".into());
                // What the flaw can do to an account, in the list's own
                // words (language round 5: readers asked whether it was the
                // fault that stops an account counting).
                v.unsafe_reason = Some(
                    "After some restarts it can sign one day twice, and then the network stops counting your account \
                     for 30 days or more."
                        .into(),
                );
            }
            Scenario::UpdateFailed => {
                none(&mut v);
                v.attempted_unix = Some(now - 6 * 60 - 40);
                v.next_check_unix = Some(now + 53 * 60);
                v.error = Some("the release list could not be reached (connection timed out)".into());
            }
            Scenario::UpdateOff => {
                // Off: the list another validator passed on, never fetched here.
                v.source = Some("peers".into());
                v.received_unix = Some(now - 5 * HOUR - 17 * 60);
                v.checked_unix = None;
                v.attempted_unix = None;
            }
            // Release night at home: Tor is still connecting, nothing asked yet.
            Scenario::Welcome => {
                none(&mut v);
                v.next_check_unix = Some(now + 3 * 60);
            }
            Scenario::WelcomeTorBlocked => {
                none(&mut v);
                v.attempted_unix = Some(now - 2 * 60);
                v.next_check_unix = Some(now + 58 * 60);
                v.error = Some("the release list could not be reached (Tor can't connect on this network)".into());
            }
            // Tor blocked on a running node: the list held since earlier, the
            // last check quietly failed.
            Scenario::TorBlocked => {
                v.checked_unix = Some(now - 9 * HOUR - 21 * 60);
                v.attempted_unix = Some(now - 8 * 60);
                v.error = Some("the release list could not be reached (Tor is blocked on this network)".into());
            }
            // A devnet asks nobody by default, and no peer has passed a list on.
            Scenario::Devnet => none(&mut v),
            _ => {}
        }
        if !v.check {
            v.next_check_unix = None;
        }
        // "Update now" (node_api::install): the app's on a Mac or a PC (in
        // a data center too), the .deb's on a Pi or a Linux server.
        let install = match self.machine {
            Machine::Mac if self.rack() && !self.rack_mode => Install::Deb(DebArch::Amd64),
            Machine::Pc if self.rack() && !self.rack_mode => Install::Deb(DebArch::Amd64),
            Machine::Mac => Install::MacApp,
            Machine::Pc => Install::Windows,
            Machine::Pi if self.rack() => Install::Deb(DebArch::Amd64),
            Machine::Pi => Install::Deb(DebArch::Arm64),
        };
        v.install = node_api::install::UPDATE_NOW.then(|| install.word().into());
        if v.newer && node_api::install::UPDATE_NOW {
            v.install_file = install.pick(&v.files).cloned();
        }
        if let (Some(at), Some(f), Some(latest)) = (st.download, &v.install_file, &v.latest) {
            let ready = at.elapsed() >= FAKE_DOWNLOAD;
            let dir = match install {
                Install::Windows => r"C:\ProgramData\6529-validator\run\update\",
                Install::MacApp => "/Users/you/Library/Application Support/6529-validator/run/update/",
                Install::Deb(_) => "/var/lib/6529-validator/run/update/",
                Install::AppImage => "/home/you/.local/share/6529-validator/run/update/",
            };
            // The bytes come evenly over the fake's few seconds; the time
            // left shows after the first second.
            let part = (at.elapsed().as_secs_f64() / FAKE_DOWNLOAD.as_secs_f64()).min(1.0);
            let left = FAKE_DOWNLOAD.saturating_sub(at.elapsed()).as_secs();
            v.download = Some(DownloadView {
                state: if ready { FetchState::Ready } else { FetchState::Downloading },
                version: latest.clone(),
                name: f.name.clone(),
                size: f.size,
                sha256: f.sha256.clone(),
                path: ready.then(|| format!("{dir}{}", f.name)),
                started_unix: now,
                finished_unix: ready.then_some(now),
                error: None,
                superseded: false,
                done_bytes: (f.size as f64 * part) as u64,
                rate_bytes_per_sec: Some(f.size / FAKE_DOWNLOAD.as_secs()),
                eta_unix: (!ready && at.elapsed().as_secs() >= 1).then_some(now + left),
            });
        }
        // Automatic updates: only the update-auto scenario's install has
        // them; every other one shows a release before them.
        if s == Scenario::UpdateAuto {
            v.auto = Some(self.auto_view(&v, st));
            if !st.whats_new_seen {
                v.whats_new =
                    Some(WhatsNewView { version: CURRENT_VERSION.into(), releases: vec![CURRENT_VERSION.into()] });
            }
        }
        // "Check now": the scenario's answer, as of now.
        if st.update_checked {
            v.attempted_unix = Some(now);
            if v.error.is_none() {
                v.checked_unix = Some(now);
            }
        }
        v
    }

    /// Automatic updates (`UpdateView::auto`) as the node shows them: on
    /// until Settings turns them off, the state from the release check and
    /// "Update now"'s download, and the updater's line from 02:47 UTC
    /// until it is closed.
    fn auto_view(&self, v: &UpdateView, st: &FakeState) -> node_api::status::AutoView {
        use node_api::status::{AUTO_DOWNLOADING, AUTO_IDLE, AUTO_OFF, AUTO_READY, AUTO_UPDATED, AUTO_WAITING};
        let now = self.s().now();
        let on = st.update_auto.unwrap_or(true);
        let state = match &v.download {
            _ if !on => AUTO_OFF,
            Some(d) if d.state == FetchState::Ready => AUTO_READY,
            Some(_) => AUTO_DOWNLOADING,
            None if v.newer && v.check => AUTO_WAITING,
            None => AUTO_IDLE,
        };
        let at = u64::from(self.today()) * DAY + 2 * HOUR + 47 * 60;
        node_api::status::AutoView {
            on,
            state: state.into(),
            download_at: (state == AUTO_WAITING).then_some(now + 17 * 60),
            waiting_for: None,
            blocked: None,
            last: (st.auto_seen != Some(at)).then(|| node_api::status::AutoResultView {
                outcome: AUTO_UPDATED.into(),
                from: AUTO_FROM.into(),
                to: CURRENT_VERSION.into(),
                at_unix: at,
                line: format!("Updated to {CURRENT_VERSION}."),
                asked: false,
            }),
            updater_ran_unix: Some(now - 6 * 60),
            refused: None,
            vote_check: None,
            last_error: None,
        }
    }

    /// The release check's alerts for `v`: the node's own words and levels
    /// (node_api::updates::desired, which node/src/updates.rs raises), so
    /// the two never drift (merge, language round 5: the fake kept its own
    /// copy).
    fn update_alerts(&self, v: &UpdateView) -> Vec<(AlertLevel, &'static str, String)> {
        let horizon = (!self.test_net()).then_some(node_api::UPDATE_BY_UNIX);
        node_api::updates::desired(v, horizon, self.s().now())
    }

    fn key_view(&self) -> Vec<KeyView> {
        let mut v = self.key_view_one();
        if self.twokeys {
            if let Some(k) = v.first().cloned() {
                v.push(KeyView {
                    key: Self::key_info(SPARE_PUBKEY, SPARE_KEY, self.label()),
                    share: k.share.map(|_| 5_000),
                    ..k
                });
                v[0].share = v[0].share.map(|_| 5_000);
            }
        }
        v
    }

    fn key_view_one(&self) -> Vec<KeyView> {
        if !self.has_key() {
            return vec![];
        }
        let today = self.today();
        let last = (FIRST_SIGNED..=today)
            .rev()
            .find(|d| self.record(*d).is_some_and(|r| r.keys.iter().any(|k| k.outcome == Outcome::Signed)));
        // Listed by the account's authorization: never on the second
        // computer, whose key no grant lists yet.
        let listed = self.granted() && !self.second();
        vec![KeyView {
            // One authorization lists it, so its run starts with it.
            listed_since_day: listed.then_some(if self.later() { today + 1 } else { FIRST_DAY }),
            listed_since_settled: None,
            elsewhere: None,
            key: Self::key_info(PUBKEY, KEY, self.label()),
            // As the node's key_views: the account whose grant lists it in
            // today's resolved roster, so none before its first day counts
            // (language round 4: a key counting tomorrow read as a Signer).
            granted_for: (listed && !self.later() && today >= FIRST_DAY).then(|| ACCOUNT.into()),
            // Its share in the grant that lists it, out of 10,000, as the
            // node takes it (KeyView.share; language round 6: a share of 1
            // made the CLI print "a 0.01% share of your account").
            share: (listed && !self.later() && today >= FIRST_DAY).then_some(if self.keys3 { 6_000 } else { 10_000 }),
            weight: (listed && !self.later() && today > FIRST_DAY).then_some(HOLDER_TDH),
            // Incident::ends: the first day after the 30 excluded ones.
            excluded_until: (self.s() == Scenario::Excluded).then_some(EXCLUSION_PROVEN + 1 + EXCLUSION_DAYS),
            last_signed_day: last,
            streak_days: 0,
            // Authorized later counts from tomorrow, as its grant says (judges
            // round 2: the fake said FIRST_DAY here, so the later peak went
            // untested).
            standing: match (listed, today >= FIRST_DAY && !self.later()) {
                (true, true) => node_api::status::STANDING_AUTHORIZED,
                (true, false) => node_api::status::STANDING_LATER,
                _ => node_api::status::STANDING_NONE,
            }
            .into(),
            counts_from_day: listed.then_some(if self.later() { today + 1 } else { FIRST_DAY }),
            // Left to the page, which works it out from received_unix.
            counts_from_settled: None,
            authorized_by: listed.then(|| ACCOUNT.into()),
            auth_version: listed.then_some(if self.earlier() { 3 } else { 1 }),
            // On chain 2 its first signature is chain 2's (D168).
            first_signed_day: match self.chain2_from() {
                Some(f) => (f..=today)
                    .find(|d| self.record(*d).is_some_and(|r| r.keys.iter().any(|k| k.outcome == Outcome::Signed))),
                None => last.map(|_| FIRST_SIGNED),
            },
            // The fake holds every day since the network's first.
            first_signed_sure: true,
            certificates: 0,
            authorization_note: None,
            departed_wallets: vec![],
            departed_only: false,
            unlisted: false,
            unknown_account: None,
            counted_lately: listed,
            uncountable: None,
            account: None,
        }]
    }

    /// The grants of the accounts that list this node's keys (node api.rs
    /// grant_views): none on the second computer, whose key no grant lists.
    fn grants(&self) -> Vec<GrantView> {
        if self.second() {
            return vec![];
        }
        if self.earlier() {
            return self.earlier_grants();
        }
        self.account_grant().into_iter().collect()
    }

    /// The rc.6 stories' two authorizations: #2 lists the three other
    /// computers from Tue 3 Nov; #3, signed today here, adds this one's key
    /// from Thu 5 Nov (node api.rs grant_views: #2 SUPERSEDED once a newer
    /// one is held).
    fn earlier_grants(&self) -> Vec<GrantView> {
        let today = self.today();
        let others: Vec<(String, u16)> = EARLIER_KEYS.iter().map(|k| (k.0.to_string(), 3_333)).collect();
        let other_pubs: Vec<String> = EARLIER_KEYS.iter().map(|k| k.1.to_string()).collect();
        let two = GrantView {
            account: ACCOUNT.into(),
            auth_version: 2,
            grant_hash: Some(sample_root(0x6a12)),
            ref_block_number: 26_330_100,
            keys: others.clone(),
            state: "SUPERSEDED".into(),
            effective_from_day: Some(today - 1),
            effective_from_settled: Some(true),
            seen_by: None,
            received_unix: None,
            keys_when_held: None,
            accounts_when_held: None,
            pubkeys: other_pubs.clone(),
        };
        let mut keys = others;
        keys.iter_mut().for_each(|k| k.1 = 2_500);
        keys.push((KEY.into(), 2_500));
        let mut pubkeys = other_pubs;
        pubkeys.push(PUBKEY.into());
        let three = GrantView {
            account: ACCOUNT.into(),
            auth_version: 3,
            grant_hash: Some(sample_root(0x6a13)),
            ref_block_number: 26_337_400,
            keys,
            state: "SUBMITTED".into(),
            effective_from_day: Some(today + 1),
            effective_from_settled: Some(true),
            seen_by: Some(4),
            received_unix: Some(self.s().now().saturating_sub(12 * 60)),
            keys_when_held: None,
            accounts_when_held: None,
            pubkeys,
        };
        vec![three, two]
    }

    /// The account's other computers as the node knows them
    /// (KeysView.account_keys, B90): signing since #2's day; their days
    /// known from the day after the checkpoint while this PC catches up, or
    /// from the network's first day with the history; where each runs from
    /// its newest report, none yet from the computer at home while joining.
    fn account_keys(&self) -> Vec<node_api::status::AccountKeyView> {
        if !self.earlier() {
            return vec![];
        }
        let today = self.today();
        EARLIER_KEYS
            .iter()
            .enumerate()
            .map(|(i, k)| node_api::status::AccountKeyView {
                key_id: k.0.into(),
                pubkey: k.1.into(),
                standing: node_api::status::STANDING_AUTHORIZED.into(),
                counts_from_day: Some(today - 1),
                listed_since_day: Some(today - 1),
                listed_since_settled: Some(true),
                days_from: Some(if self.chain() { FIRST_DAY + 1 } else { FIRST_DAY }),
                days_to: Some(if self.chain() { today - 1 } else { today }),
                // Today's signature only where the node holds today's
                // record: the joiners checked up to yesterday.
                signed_days: if self.chain() { vec![today - 1] } else { vec![today - 1, today] },
                place: (!(self.s() == Scenario::JoinChain && i == 2)).then(|| node_api::status::PlaceView {
                    cycle_day: today - 1,
                    infrastructure: Some(k.2.into()),
                    continent: Some(k.3.into()),
                    country: k.4.map(str::to_string),
                }),
                // The data center this PC reaches directly, as the Network
                // page names it (rc.26): the first computer's only.
                link_place: (i == 0 && !self.chain()).then(|| "Frankfurt (europe-west3) · data center · Google".into()),
                account: None,
            })
            .collect()
    }

    /// The newest agreed day the node checked (B93): Tue 3 Nov, final and
    /// Strong, each account's weight from its roster.
    fn newest_agreed(&self) -> Option<CertificateView> {
        if !self.earlier() {
            return None;
        }
        let day = self.today() - 1;
        let ex = ex_day(day);
        let mut r = CycleRecord::new(day, CycleState::Certified, window(day), self.s().now());
        r.certificate = Some(cert(day, &sample_root(day), ex.acc, ex.keys, ex.roster_keys, ex.weight, true, false));
        weigh(&mut r, ex.roster_acc);
        r.certificate
    }

    /// The account's newest grant as the network holds it: on the second
    /// computer, the one that lists only the other computer's key.
    fn account_grant(&self) -> Option<GrantView> {
        if !self.granted() {
            return None;
        }
        if self.earlier() {
            return self.earlier_grants().into_iter().next();
        }
        Some(GrantView {
            account: ACCOUNT.into(),
            auth_version: 1,
            grant_hash: Some(sample_root(0x6a17)),
            ref_block_number: 26_315_346,
            keys: if self.twokeys {
                vec![(KEY.into(), 5_000), (SPARE_KEY.into(), 5_000)]
            } else if self.keys3 && !self.second() {
                vec![(KEY.into(), 6_000), (OTHER_KEY.into(), 3_000), (THIRD_KEY.into(), 1_000)]
            } else {
                // One key is the whole account, signed out of 10,000 as the
                // page signs it (grant.js planOf; language round 5).
                vec![(if self.second() { OTHER_KEY } else { KEY }.into(), 10_000)]
            },
            state: if self.today() > RELEASE_DAY && !self.later() { "EFFECTIVE" } else { "SUBMITTED" }.into(),
            effective_from_day: Some(if self.later() {
                self.today() + 1
            } else if self.second() {
                FIRST_SIGNED
            } else {
                FIRST_DAY
            }),
            effective_from_settled: None,
            // Sent to the validators it is connected to, none while it has
            // none (judges, language round 1: "Sent to the 6 validators"
            // beside "Looking for other validators").
            seen_by: Some(if matches!(self.s(), Scenario::NoPeers | Scenario::JoinConnecting) { 0 } else { 6 }),
            // Always before the page's "now" (language round 1: an
            // authorization received hours in the future): a few minutes
            // ago on the night it is signed, else release night's evening.
            received_unix: Some(if self.later() || self.today() <= RELEASE_DAY {
                self.s().now().saturating_sub(12 * 60)
            } else {
                u64::from(RELEASE_DAY) * 86_400 + 19 * 3600
            }),
            keys_when_held: None,
            accounts_when_held: None,
            pubkeys: if self.twokeys {
                vec![PUBKEY.into(), SPARE_PUBKEY.into()]
            } else if self.keys3 && !self.second() {
                vec![PUBKEY.into(), OTHER_PUBKEY.into(), THIRD_PUBKEY.into()]
            } else {
                vec![if self.second() { OTHER_PUBKEY } else { PUBKEY }.into()]
            },
        })
    }

    fn account_view(&self, address: &str) -> Option<AccountView> {
        let a = address.to_ascii_lowercase();
        if a == WRONG_WALLET {
            return Some(AccountView {
                address: a,
                wallets: vec![WRONG_WALLET.into()],
                tdh: Some(0),
                tdh_source: "own".into(),
                tdh_day: Some(RELEASE_DAY),
                weight_ppm: None,
                is_contract: false,
                delegate_only: false,
                latest_grant: None,
                tdh_state: node_api::status::TDH_ZERO.into(),
                account_grant: None,
                wallets_known: true,
                departed: vec![],
                keys: vec![],
                record: None,
                day: None,
            });
        }
        if a != ACCOUNT && !WALLETS.contains(&a.as_str()) {
            return None;
        }
        // As the node (node/src/api.rs account_view): before it has computed
        // a day itself it knows no TDH and no other wallet (language round
        // 2: the fake sent 6529.io's figure with 3 wallets, which no rc.5
        // holder sees).
        let own = !self.no_history() && !self.welcome() && self.today() > FIRST_DAY;
        if !own {
            return Some(AccountView {
                address: a.clone(),
                wallets: vec![a],
                tdh: None,
                tdh_source: "none".into(),
                tdh_day: None,
                weight_ppm: None,
                is_contract: false,
                delegate_only: false,
                latest_grant: if address.eq_ignore_ascii_case(ACCOUNT) { self.account_grant() } else { None },
                tdh_state: node_api::status::TDH_UNKNOWN.into(),
                account_grant: None,
                wallets_known: false,
                departed: vec![],
                keys: vec![],
                record: None,
                day: None,
            });
        }
        let mut wallets = vec![a.clone()];
        wallets.extend([ACCOUNT, WALLETS[0], WALLETS[1]].iter().filter(|w| **w != a).map(|w| w.to_string()));
        Some(AccountView {
            address: a,
            wallets,
            tdh: Some(HOLDER_TDH),
            tdh_source: "own".into(),
            tdh_day: Some(self.today() - 1),
            weight_ppm: Some((HOLDER_TDH * 1_000_000 / w_of(self.today())) as u32),
            is_contract: false,
            delegate_only: false,
            latest_grant: if address.eq_ignore_ascii_case(ACCOUNT) { self.account_grant() } else { None },
            tdh_state: node_api::status::TDH_COUNTED.into(),
            // The account's authorization is from its first wallet: another
            // wallet connecting is told so (B32).
            account_grant: self.account_grant(),
            wallets_known: own,
            departed: vec![],
            keys: vec![],
            record: None,
            day: None,
        })
    }

    fn alerts_now(&self) -> Vec<Alert> {
        let now = self.s().now();
        let day = self.today();
        let a = |level, code: &str, d: Option<u32>, message: &str| Alert {
            id: d.map_or(code.to_string(), |d| format!("{code}:{d}")),
            level,
            code: code.into(),
            cycle_day: d,
            message: message.into(),
            raised_unix: now - 1_800,
            acknowledged: false,
            needs_you: None,
            keys: vec![],
        };
        let mut out = vec![];
        match self.s() {
            Scenario::Error | Scenario::Alerts => out.push(a(
                AlertLevel::AL2,
                "DUAL_RUN_MISMATCH",
                Some(day),
                "This validator's two TDH programs got different results, so it did not sign. It tries again \
                 tomorrow by itself.",
            )),
            Scenario::Differs => out.push(a(
                AlertLevel::AL1,
                "SPLIT",
                Some(day),
                "Two results were signed today. This validator's result is not the one most of the network's \
                 weight signed.",
            )),
            Scenario::TorBlocked | Scenario::WelcomeTorBlocked => {
                out.push(a(AlertLevel::AL3, "TOR_BLOCKED", None, "Something on this network blocks Tor."))
            }
            // P53 §13.1 (exclusion.rs Incident): the fault proven yesterday,
            // the exclusion from today, raised when the node proved it
            // (language round 4: "found Sat 14 Nov" beside a day already
            // excluded).
            Scenario::Excluded => out.push(Alert {
                raised_unix: u64::from(EXCLUSION_PROVEN) * DAY + 20 * HOUR,
                ..a(
                    AlertLevel::AL1,
                    "KEY_EXCLUDED",
                    Some(EXCLUSION_PROVEN),
                    "One of your account's keys signed two different results for one day.",
                )
            }),
            Scenario::Missed => out.push(a(
                AlertLevel::AL3,
                "OFFLINE",
                Some(day),
                "This validator was off for the whole window, so it did not sign.",
            )),
            // The node's own alert for the day before the grant counts: the
            // page must not offer to authorize again.
            Scenario::Authorized => {
                out.push(a(AlertLevel::AL4, "NOT_GRANTED", Some(day), "key 6A5E.1C0B has no grant for cycle 20771"))
            }
            _ => {}
        }
        // The release check's alerts, as the node keeps them in step with
        // its view.
        let view = self.update_view(&self.lock());
        for (level, code, message) in self.update_alerts(&view) {
            out.push(a(level, code, None, &message));
        }
        let acked = self.lock().acknowledged.clone();
        for x in &mut out {
            if acked.contains(&x.id) {
                x.acknowledged = true;
            }
        }
        // rc.13: the proxy Tor goes through doesn't answer.
        if self.tor_story == Some(TorStory::ProxyDown) {
            out.push(a(AlertLevel::AL2, "TOR_PROXY", None, "The proxy for Tor isn't answering."));
        }
        // Whether each needs the holder, as a real node serves it
        // (node_api::alerts).
        for x in &mut out {
            x.needs_you = Some(node_api::alerts::needs_you(x, now));
        }
        out.sort_by_key(|x| (x.acknowledged, x.level));
        out
    }

    fn setup_pending(&self) -> Vec<String> {
        let mut v = vec![];
        if !self.has_key() {
            v.push("KEY".into());
        }
        if !self.granted() || self.second() {
            v.push("GRANT".into());
        }
        if self.welcome() && self.s() != Scenario::WelcomeRack {
            v.push("TOR".into());
        }
        if self.no_history() || self.welcome() {
            v.push("HISTORY".into());
        }
        v
    }
}

impl StatusApi for FakeNode {
    fn status(&self) -> StatusSnapshot {
        let s = self.s();
        let now = s.now();
        let today = self.today();
        let net = if self.test_net() {
            NetworkParams::devnet("local").expect("a valid devnet name")
        } else if self.chain2 {
            NetworkParams::mainnet_2()
        } else {
            NetworkParams::mainnet()
        };
        let mut cycles: Vec<CycleRecord> = self.record(today).into_iter().collect();
        cycles.extend((today.saturating_sub(7)..today).rev().filter_map(|d| self.record(d)));
        // A Tor story (B118) has reached no Ethereum server and no peer yet.
        // Not one without Tor on this network (B119): that one is connected.
        let tor_blocked = matches!(s, Scenario::TorBlocked | Scenario::WelcomeTorBlocked)
            || self.tor_story.is_some_and(|t| t != TorStory::WithoutTorHere);
        let st_proxy = self.lock().tor_proxy.clone();
        // Reading the blocks after the agreed history: the history is
        // imported, not held yet (node api.rs history_view).
        let history = if matches!(s, Scenario::JoinBlocks | Scenario::JoinHeaders) {
            "NETWORK_AGREED"
        } else if self.no_history() || self.welcome() {
            "NONE"
        } else if self.test_net() {
            "REPLAY"
        } else {
            "NETWORK_AGREED"
        };
        let paused = self.lock().paused;
        // A Mac or a PC kept awake while plugged in, the switch on (rc.27);
        // a Pi or a Linux server has no power view, as the node.
        let keep_awake = self.lock().keep_awake.unwrap_or(true);
        let power = (self.os() != "linux")
            .then(|| node_api::status::PowerView { kept_awake: keep_awake, ..node_api::status::PowerView::default() });
        let update = self.update_view(&self.lock());
        // The servers the node's data source asks (the logs server only in
        // the unchecked mode, so not here).
        let servers = if self.test_net() {
            vec![]
        } else {
            self.server_list()
                .into_iter()
                .filter(|e| e.role != "logs")
                .map(|e| ServerView {
                    name: e.name,
                    role: e.role,
                    healthy: !tor_blocked,
                    via_tor: !self.rack(),
                    last_error: tor_blocked.then(|| "waiting for Tor".into()),
                    state: if tor_blocked { node_api::status::SERVER_NOT_ASKED } else { node_api::status::SERVER_OK }
                        .into(),
                })
                .collect()
        };
        let mut snap = StatusSnapshot {
            format: STATUS_FORMAT,
            release: node_api::RELEASE.into(),
            rule_version: node_api::RULE_VERSION.into(),
            network: NetworkInfo {
                kind: if self.test_net() { "devnet" } else { "mainnet" }.into(),
                chain_id: net.chain_id.clone(),
                network_id: node_api::hex::h32(&net.network_id),
                topic_tag: net.topic_tag(),
                signed_tdh_from: NetworkInfo::signed_tdh_from(&net),
            },
            now_unix: now,
            clock: ClockView {
                health: "SYNCHRONIZED".into(),
                offset_secs: Some(0),
                scale: if self.devnet() { 120 } else { 1 },
            },
            mode: if self.rack() { "rack" } else { "home" }.into(),
            name: Some(self.label().into()),
            signing_paused: paused,
            paused_unix: paused.then_some(now.saturating_sub(2 * 3600)),
            today,
            cycles,
            keys: self.key_view(),
            data: DataView {
                connecting: self.story_connecting(now),
                // The scan of the blocks after the agreed history: 41,200 of
                // 96,000, about 12 minutes left at the rate measured (B82).
                blocks: match s {
                    Scenario::JoinBlocks => Some(node_api::status::BlocksView {
                        read: 41_200,
                        total: 96_000,
                        eta_secs: Some(720),
                        headers: None,
                    }),
                    // B101: the headers first, counted, no time left yet.
                    Scenario::JoinHeaders => Some(node_api::status::BlocksView {
                        read: 0,
                        total: 96_000,
                        eta_secs: None,
                        headers: Some(48_000),
                    }),
                    _ => None,
                },
                anchor_number: (!tor_blocked).then(|| newest_final(today, now)),
                anchor_age_secs: (!tor_blocked).then_some(ANCHOR_AGE_SECS),
                history: history.into(),
                history_progress_permille: match s {
                    Scenario::Syncing => Some(690),
                    Scenario::JoinDownloading => Some(380),
                    // 14% of the bundle (node api.rs history_view), and the
                    // scan's place between 850 and 900 (B82).
                    Scenario::JoinChain => Some(198),
                    Scenario::JoinBlocks => Some(885),
                    Scenario::JoinHeaders => Some(862),
                    _ => None,
                },
                history_note: match s {
                    Scenario::Syncing => Some("84 of 121 MB through Tor; 2 validators serve it".into()),
                    // The node's own words (driver.rs peers_waiting_note):
                    // with the release's history checkpoint it needs one
                    // peer (D156).
                    // Connected to six (driver.rs): it asks them, never
                    // "waiting for a peer" (language round 5: the CLI said it
                    // was looking for validators beside "connected to 6").
                    Scenario::NetFirst => Some("asking 6 peers for the history of the newest STRONG cycle".into()),
                    Scenario::JoinConnecting => Some(
                        "waiting for a peer to serve the history of a STRONG cycle (0 connected). If this lasts, \
                         add the address of another validator, in Settings › Peers or with validator peers add"
                            .into(),
                    ),
                    Scenario::JoinReported => Some("asking 6 peers for the history of the newest STRONG cycle".into()),
                    Scenario::JoinDownloading => {
                        Some("taking the agreed history from peers: 17500 of 43750 leaves".into())
                    }
                    Scenario::JoinChain => Some("taking the agreed history from peers: 6125 of 43750 leaves".into()),
                    Scenario::JoinBlocks => Some("checking the blocks after the agreed history: 41200 of 96000".into()),
                    Scenario::JoinHeaders => {
                        Some("reading the block headers after the agreed history: 48000 of 96000".into())
                    }
                    _ => None,
                },
                class: (!tor_blocked).then(|| "VERIFIED".into()),
                servers,
                history_stage: match s {
                    Scenario::JoinConnecting => Some(node_api::status::STAGE_PEERS.into()),
                    Scenario::JoinReported | Scenario::NetFirst => Some(node_api::status::STAGE_ASKING.into()),
                    Scenario::JoinDownloading | Scenario::Syncing | Scenario::JoinChain => {
                        Some(node_api::status::STAGE_DOWNLOADING.into())
                    }
                    Scenario::JoinBlocks | Scenario::JoinHeaders => Some(node_api::status::STAGE_BLOCKS.into()),
                    _ if self.no_history() && !self.welcome() => Some(node_api::status::STAGE_FIRST_CERTIFICATE.into()),
                    _ => None,
                },
                // B145: the stage began 7 minutes ago; its count last moved
                // 2 s ago (none moves while it asks or waits).
                stage_since_unix: self.joining_stage().then(|| now.saturating_sub(420)),
                anchor_block_unix: None,
                failing: None,
                moved_unix: self.joining_stage().then(|| match s {
                    Scenario::JoinDownloading
                    | Scenario::Syncing
                    | Scenario::JoinChain
                    | Scenario::JoinBlocks
                    | Scenario::JoinHeaders => now.saturating_sub(2),
                    _ => now.saturating_sub(420),
                }),
                history_sources: if history == "NETWORK_AGREED" { fake_sources(self.rack()) } else { vec![] },
                history_sources_note: (history == "NETWORK_AGREED").then(|| FAKE_SOURCES_NOTE.into()),
                // Set below, once the stage is known.
                history_held: None,
                // As the join lane's view gives them: one peer with the
                // release's checkpoint, two on a test network, which has
                // none (driver.rs HISTORY_PEERS_MIN); the count its note says.
                history_peers_needed: (history == "NONE" || self.joining_stage()).then_some(if self.test_net() {
                    protocol::reports::HISTORY_PEERS_MIN as u32
                } else {
                    1
                }),
                history_peers_connected: (s == Scenario::JoinConnecting).then_some(0),
                history_waits_for_day: None,
            },
            tor: self.story_tor(
                TorView {
                    enabled: !self.rack(),
                    state: if self.rack() {
                        "OFF"
                    } else if tor_blocked {
                        "BLOCKED"
                    } else if self.welcome() {
                        "BOOTSTRAPPING"
                    } else {
                        "READY"
                    }
                    .into(),
                    progress: (s == Scenario::Welcome).then(|| "Loading the directory of relays: 70%".into()),
                    bridges: 0,
                    ethereum: !self.rack(),
                    fetches: !self.rack(),
                    onion: None,
                    proxy: Some(st_proxy.is_some()).filter(|_| !self.rack()),
                    proxy_url: st_proxy.clone().filter(|_| !self.rack()),
                    ..Default::default()
                },
                now,
            ),
            net: NetView {
                mode: if self.rack() { "rack" } else { "home" }.into(),
                // Sending: a vote goes out right after it is signed (D161),
                // so one not sent yet is one no validator took.
                peers: if tor_blocked
                    || self.welcome()
                    || matches!(s, Scenario::NoPeers | Scenario::JoinConnecting | Scenario::Sending)
                {
                    0
                } else if self.shape.is_some() {
                    // A shaped network's connections, one count (B96).
                    self.shape_connections().len() as u32
                } else if s == Scenario::JoinDownloading {
                    8
                } else if self.earlier() {
                    4
                } else if today <= FIRST_DAY {
                    6
                } else if self.devnet() {
                    3
                } else {
                    19
                },
                mesh_peers: if tor_blocked
                    || self.welcome()
                    || matches!(s, Scenario::NoPeers | Scenario::JoinConnecting | Scenario::Sending)
                {
                    0
                } else if self.shape.is_some() {
                    self.shape_connections().len().min(6) as u32
                } else if self.devnet() {
                    3
                } else {
                    6
                },
                // As the node (node-net network.rs): a home validator runs
                // an onion service, and announces its address, only as a
                // Bootstrap, which the demo's Settings › Peers shows off
                // (peers.rs FakePeers); a data center announces its public
                // address (language round 5: the fake announced an onion
                // address with the switch off).
                announced: if self.devnet() {
                    vec!["/ip4/127.0.0.1/tcp/47000".into()]
                } else if self.rack() {
                    vec!["/ip4/192.0.2.10/tcp/4001".into()]
                } else {
                    vec![]
                },
                warnings: vec![],
                // A peer ID's shape (base58, case matters); made up.
                peer_id: Some(FAKE_PEER_ID.into()),
                peer_agents: vec![],
                onion_host_peers: 0,
                onion_host_peer_id: None,
                bootstrap_service: false,
                // As the running settings: off (W10).
                hide_block_turns: false,
                turns_shown: 0,
                turns_shown_last_unix: 0,
                peer_records: 0,
                gossip: Default::default(),
                closes: Default::default(),
                alone: None,
            },
            alerts: self.alerts_now().into_iter().filter(|a| !a.acknowledged).collect(),
            location: Some(self.location()),
            setup_pending: self.setup_pending(),
            account: if self.granted() && !self.second() { self.account_view(ACCOUNT) } else { None },
            // The node's one count, as the real node keeps it, so every
            // screen says the same number (language round 1: Settings ›
            // Access said 8 certificates where Settings said 12).
            record: self.record_view(),
            accounts: vec![],
            update_by_unix: (!self.test_net()).then_some(node_api::UPDATE_BY_UNIX),
            cli_data_dir: None,
            power,
            update: Some(update),
            // As the node (api.rs): a Signer while one of its keys stands
            // authorized, so a Watcher on release night, whose key counts
            // from day one (language round 3: the fake said Signer).
            role: if self.key_view().iter().any(|k| k.standing == node_api::status::STANDING_AUTHORIZED) {
                node_api::status::ROLE_SIGNER
            } else {
                node_api::status::ROLE_WATCHER
            }
            .into(),
            day: None,
            restart_gap: None,
        };
        // A test's identities here (set_identities), as the node lists them.
        let here = self.lock().identities.clone();
        if let (Some(list), Some(template)) = (here, snap.account.clone().or_else(|| self.account_view(ACCOUNT))) {
            let view = |a: &String| AccountView {
                address: a.to_ascii_lowercase(),
                wallets: vec![a.to_ascii_lowercase()],
                ..template.clone()
            };
            snap.account = list.first().map(view);
            snap.accounts = if list.len() >= 2 { list.iter().map(view).collect() } else { vec![] };
        }
        // As the node: held once no stage toward it is left (api.rs).
        snap.data.history_held = Some(snap.data.history != "NONE" && snap.data.history_stage.is_none());
        let _ = node_api::display::fill(&mut snap);
        // The day's state, as the node writes it from the three views.
        snap.day = node_api::display::day_of(&snap, Some(&self.network()), Some(&self.keys()));
        // The node lane's Tor report (rc.10): in the status once Tor hasn't
        // connected for 10 minutes, as the node adds it (diagnose.rs).
        if node_api::diagnose::automatic_due(&snap.tor, now) {
            snap.tor.report = Some(node_api::status::TorReport {
                made_unix: now,
                automatic: true,
                text: node_api::diagnose::tor_text(&snap, self.os_words(), now),
            });
        }
        snap
    }

    /// The releases the example node's list offers, with full notes for
    /// each (docs/releases-feed.md section 9).
    fn releases(&self) -> Option<node_api::status::ReleasesView> {
        let st = self.lock();
        let v = self.update_view(&st);
        if v.sequence.is_none() {
            return Some(node_api::status::ReleasesView {
                current: v.current,
                listed: false,
                channel: v.channel,
                sequence: None,
                releases: vec![],
            });
        }
        let release = |version: &str, date: &str, summary: &str, text: &str| node_api::status::ReleaseNotesView {
            version: version.into(),
            channel: "test".into(),
            date: date.into(),
            severity: None,
            reason: None,
            summary: summary.into(),
            notes_url: Some(format!("https://6529.io/validator/releases#{version}")),
            full: node_api::status::NOTES_HELD.into(),
            text: Some(text.into()),
            why: None,
            newer: version == NEXT_VERSION,
        };
        let mut releases = vec![];
        if v.newer {
            releases.push(release(
                NEXT_VERSION,
                "2026-11-12",
                v.notes.as_deref().unwrap_or(""),
                &format!(
                    "# 6529 validator {NEXT_VERSION}\n\n## Fixed\n\n- **The check for new releases** says when it last \
                     reached 6529.io.\n- Joining over Tor takes less time.\n\n## How to update\n\nPress **Update now** \
                     on the Update page, or download it from [6529.io/validator](https://6529.io/validator).\n"
                ),
            ));
        }
        releases.push(release(
            CURRENT_VERSION,
            "2026-10-31",
            "The fifth release candidate of 0.1.0.",
            &format!(
                "# 6529 validator {CURRENT_VERSION}\n\n## Added\n\n- **The check for new releases.** Once an hour \
                 the validator reads 6529's signed list of releases, and says here when a newer one is out.\n  - It \
                 installs nothing by itself.\n"
            ),
        ));
        Some(node_api::status::ReleasesView {
            current: v.current,
            listed: v.listed,
            channel: v.channel,
            sequence: v.sequence,
            releases,
        })
    }

    /// One press's Tor report (`GET /api/v1/diagnose/tor`), as the node
    /// makes it.
    fn diagnose_tor(&self) -> Option<node_api::status::TorReport> {
        let st = self.status();
        let now = self.s().now();
        Some(node_api::status::TorReport {
            made_unix: now,
            automatic: false,
            text: node_api::diagnose::tor_text(&st, self.os_words(), now),
        })
    }

    fn cycles(&self, from: u32, to: u32) -> Vec<CycleRecord> {
        (from..=to).rev().filter_map(|d| self.record(d)).collect()
    }

    fn cycle(&self, day: u32) -> Option<CycleDetail> {
        let record = self.record(day)?;
        let mut votes_by_root = vec![];
        if let Some(c) = &record.certificate {
            votes_by_root.push((c.cycle_root.clone(), c.signed_keys, c.signed_weight));
        }
        for o in &record.other_roots {
            votes_by_root.push((o.cycle_root.clone(), o.signed_keys, o.signed_weight));
        }
        // The other computers' reports (+keys3): the office PC signs every
        // day, the closet Pi missed two.
        let mut reports = vec![];
        if self.keys3 && day >= FIRST_DAY && day <= self.today() {
            let root = record.cycle_root.clone();
            let signed = |k: &str| (k.to_string(), "SIGNED".to_string(), root.clone());
            reports.push(signed(OTHER_KEY));
            if day % 4 != 1 {
                reports.push(signed(THIRD_KEY));
            } else {
                reports.push((THIRD_KEY.to_string(), "NOT_SIGNED".to_string(), None));
            }
        }
        Some(CycleDetail { record, votes_by_root, reports, accounts: vec![] })
    }

    fn certificate_ce(&self, day: u32) -> Option<Vec<u8>> {
        self.record(day)?.certificate.map(|_| vec![0x53, 0x01, (day >> 8) as u8, day as u8])
    }

    fn keys(&self) -> KeysView {
        KeysView { keys: self.key_view(), grants: self.grants(), account_keys: self.account_keys() }
    }

    fn network(&self) -> NetworkView {
        let s = self.s();
        let today = self.today();
        // One count per key that reported where it runs, as the node keeps
        // them: a number of keys, never the day's count of accounts
        // (language round 5: 29 reporting keys beside 29 accounts read as
        // one unit). Day one: 6 of its 6 keys; later: 31 of 44.
        let continents: Vec<(&str, u32)> = match today {
            d if d <= RELEASE_DAY => vec![],
            FIRST_DAY => vec![("EUROPE", 3), ("NORTH_AMERICA", 2), ("UNLABELLED", 1)],
            _ => vec![
                ("NORTH_AMERICA", 12),
                ("EUROPE", 13),
                ("ASIA", 3),
                ("OCEANIA", 1),
                ("SOUTH_AMERICA", 1),
                ("UNLABELLED", 1),
            ],
        };
        // The kinds of place the signers declare (made up), from the same
        // keys.
        let places: Vec<(&str, u32)> = match today {
            d if d <= RELEASE_DAY => vec![],
            FIRST_DAY => vec![("Home", 4), ("Rack", 2)],
            _ => vec![("Home", 18), ("Office", 7), ("Rack", 5), ("OffGrid", 1)],
        };
        let ex = ex_day(today);
        let join_blind = matches!(s, Scenario::JoinConnecting | Scenario::JoinReported);
        let (next_keys, next_accounts) = match s {
            Scenario::Welcome | Scenario::WelcomeRack | Scenario::WelcomeTorBlocked | Scenario::Empty => (6, 5),
            Scenario::Launch | Scenario::NoPeers => (7, 6),
            _ => (ex.roster_keys + 1, ex.roster_acc),
        };
        // Today's roster as the meter draws it before any certificate: the
        // certificate's accounts when there is one, else a made-up tail.
        let roster = !(today <= RELEASE_DAY || self.no_history() || self.welcome());
        let todays = self.record(today).and_then(|r| r.certificate);
        let own_on = self.granted() && !self.later() && !self.second() && s != Scenario::Excluded;
        let solo = s == Scenario::Solo;
        let (roster_weights, own_weight) = match (&todays, roster) {
            (_, false) => (vec![], None),
            (Some(c), true) if !c.signer_weights.is_empty() => {
                let mut v: Vec<u64> = c.signer_weights.iter().chain(&c.unsigned_weights).copied().collect();
                v.sort_unstable_by(|a, b| b.cmp(a));
                (v, c.own_weight)
            }
            _ => {
                let w = w_of(today);
                let own = own_on.then(|| HOLDER_TDH.min(w));
                (spread(w - own.unwrap_or(0), ex.roster_acc - u32::from(own_on), 3), own)
            }
        };
        let na = self.newest_agreed();
        let v = NetworkView {
            newest_agreed_header: na.as_ref().map(|c| header(c.cycle_day)),
            // Checked forward from the release's checkpoint of day one while
            // the history isn't held (B93).
            newest_agreed_checkpoint: (na.is_some() && self.chain()).then_some(FIRST_DAY),
            newest_agreed: na,
            cycle_day: today,
            accounts: if roster { ex.roster_acc } else { 0 },
            keys: if roster { ex.roster_keys } else { 0 },
            w: if roster { w_of(today) } else { 0 },
            parties: ex.roster_acc,
            cap_inactive: ex.roster_acc < 6,
            recent: (today.saturating_sub(30)..=today)
                .rev()
                .filter_map(|d| self.record(d))
                .filter_map(|r| r.certificate.filter(|c| c.flags.iter().any(|f| f == "FINAL") && c.verified_here))
                .collect(),
            continents: continents.into_iter().map(|(k, n)| (k.to_string(), n)).collect(),
            places: places.into_iter().map(|(k, n)| (k.to_string(), n)).collect(),
            next_keys: Some(next_keys),
            next_accounts: Some(next_accounts),
            // Made-up accounts for the next day, heaviest first, the first
            // with the keys beyond one each (owner, rc.8: the list of
            // tomorrow's accounts on Network).
            next_members: (0..next_accounts)
                .map(|i| node_api::status::NextMember {
                    wallet: format!("0x{:04x}{}{:04x}", i + 1, "5eed".repeat(8), i + 1),
                    keys: if i == 0 { next_keys - next_accounts + 1 } else { 1 },
                    tdh: 9_000_000 - u64::from(i) * 150_000,
                })
                .collect(),
            // A devnet node always knows its genesis's first day. A joiner
            // without its history holds no certificate to name it by.
            first_day: ((today >= FIRST_DAY || self.test_net()) && !join_blind)
                .then_some(self.chain2_from().unwrap_or(FIRST_DAY)),
            latest_certified_day: if self.chain() {
                Some(today - 1)
            } else {
                (today >= FIRST_DAY && !join_blind).then_some(today)
            },
            // A joiner downloading the agreed history knows the day it agreed.
            latest_final_day: if solo || s == Scenario::JoinDownloading {
                Some(FIRST_DAY)
            } else {
                (today > FIRST_DAY).then_some(today - 1)
            },
            first_day_exact: !self.joiner(),
            history_held: !join_blind && s != Scenario::JoinDownloading && !self.chain(),
            // As the node (node/src/api.rs): a day stays reported until this
            // validator holds its certificate, so downloading keeps it
            // (language round 2: the page went back to "Nothing reported").
            unheld: if matches!(s, Scenario::JoinReported | Scenario::JoinDownloading) {
                let d1 = ex_day(FIRST_DAY);
                vec![node_api::status::UnheldDay {
                    cycle_day: FIRST_DAY,
                    why: node_api::status::UNHELD_BEFORE_HISTORY.into(),
                    heard_accounts: Some(d1.acc),
                    heard_final: true,
                    heard_strong: true,
                    // Day one's certificate below: its keys of its roster,
                    // all of W.
                    heard_keys: Some(d1.keys),
                    heard_roster_keys: Some(d1.roster_keys),
                    heard_weight_ppm: Some(1_000_000),
                }]
            } else {
                vec![]
            },
            roster_weights,
            own_weight,
            // Day one as two validators report it, unchecked here.
            reported: if matches!(s, Scenario::JoinReported | Scenario::JoinDownloading) {
                vec![day_one_cert(FIRST_DAY, &sample_root(FIRST_DAY), false)]
            } else {
                vec![]
            },
            members: None,
            peer_roster: None,
            connections: vec![],
        };
        let mut v = self.shape_network(v);
        if self.short_lease {
            v.peer_roster = v.members.as_ref().map(|m| node_api::status::PeerRosterView {
                cycle_day: m.cycle_day,
                roster_root: format!("0x{}", "ab".repeat(32)),
                keys: m.accounts.iter().map(|a| a.machines.len() as u32).sum::<u32>() + 3,
                accounts: m.accounts.len() as u32 + 2,
                signed_keys: 3,
            });
        }
        v
    }

    fn alerts(&self) -> Vec<Alert> {
        self.alerts_now()
    }

    fn setup(&self) -> Option<SetupView> {
        let rack = self.rack();
        // "Keep this computer awake while plugged in" (rc.27), read before
        // the settings below: their tor_proxy holds the state's lock to the
        // end of that statement.
        let keep_awake = self.lock().keep_awake.unwrap_or(true);
        let running = node_api::status::SettingsView {
            mode: Some(if rack { "rack" } else { "home" }.into()),
            tor_enabled: Some(!rack),
            tor_ethereum: Some(!rack),
            bridges: 0,
            own_node: None,
            own_node_beacon: None,
            servers: vec![],
            history_mode: Some("agreed".into()),
            // On by default in a data center (labels.rs publishes_country).
            publish_country: Some(self.data_center()),
            publish_continent: Some(true),
            ui_lan: Some(false),
            python: Some(false),
            // Found, not configured.
            country: None,
            server_list: self.server_list(),
            outside_lookup: Some(rack),
            always_bridge: Some(false),
            // Off by default (W10).
            hide_block_turns: Some(false),
            bridge_service: Some(true),
            // In effect at once: the running settings have it.
            tor_proxy: self.lock().tor_proxy.clone(),
            // UTC by default (B134).
            local_time: Some(false),
            // On for a new Mac or Windows install (rc.27), and in effect
            // at once, as config.toml has it now.
            keep_awake: Some(keep_awake),
            bad_bridges: vec![],
        };
        // Settings' country and its two switches, in effect at once (the
        // node's setup() reads them from its applied [location]).
        let mut running = running;
        {
            let st = self.lock();
            if let Some(c) = &st.set_country {
                running.country = c.clone();
            }
            if let Some(p) = st.set_publish_country {
                running.publish_country = Some(p);
            }
            if let Some(p) = st.set_publish_continent {
                running.publish_continent = Some(p);
            }
        }
        // config.toml as Settings left it, in effect at the next start.
        let saved = {
            let st = self.lock();
            let mut s = running.clone();
            if let Some(p) = st.saved_local_time {
                s.local_time = Some(p);
            }
            if let Some(p) = st.saved_hide_block_turns {
                s.hide_block_turns = Some(p);
            }
            if let Some(m) = &st.saved_mode {
                s.mode = Some(m.clone());
            }
            s
        };
        // rc.26: chosen by itself until the holder chooses (node api.rs
        // configure_with removes the record); offered at home on a hosting
        // company's address, never chosen.
        let chose = self.lock().saved_mode.is_some();
        let mode_auto = (self.scenario == Scenario::WelcomeDcAuto && !chose).then(|| "Hetzner".to_string());
        let datacenter_offer = (self.scenario == Scenario::WelcomeDcOffer).then(|| node_api::status::DatacenterOffer {
            by: node_api::status::OFFER_BY_ADDRESS.into(),
            provider: "Hetzner".into(),
        });
        let (os, device, cores, ram, disk, tier, headless) = match self.machine {
            // rc.27: a 2 vCPU, 4 GB cloud server, as hardware.md's Cloud VM.
            _ if self.scenario == Scenario::WelcomeTightMem => ("linux", None, 2, 4, 38, "CLOUD_VM", true),
            // `+rack` keeps the machine's system: a Windows or Mac server.
            Machine::Pc if self.rack_mode => ("windows", None, 16, 64, 1_000, "RACK", false),
            Machine::Mac if self.rack_mode => ("macos", Some("Mac mini"), 8, 16, 412, "RACK", false),
            _ if rack => ("linux", None, 8, 32, 1_000, "RACK", true),
            Machine::Mac => ("macos", Some("Mac mini"), 8, 16, 412, "GOOD", false),
            Machine::Pc => ("windows", Some("Desktop PC"), 6, 16, 380, "GOOD", false),
            Machine::Pi => ("linux", Some("Raspberry Pi 5"), 4, 8, 210, "ACCEPTABLE", true),
        };
        // A cloud server's firmware, or a hosting company's address, as the
        // node's tier_of has it.
        let tier =
            if matches!(self.scenario, Scenario::WelcomeDcAuto | Scenario::WelcomeDcOffer) { "CLOUD_VM" } else { tier };
        // rc.27: the daily peaks in MB, which the node gives after three
        // hours of readings: the tight server's machine near full (3.5 of
        // its 3.8 GB, 1.87 GB of it the validator's, its peak in
        // hardware.md's catch-up); none yet on release night's Welcome;
        // elsewhere under half. The memory in all from the first reading.
        let (mem_peak_mb, mem_used_peak_mb, mem_total_mb) = if self.scenario == Scenario::WelcomeTightMem {
            (Some(1_915), Some(3_584), Some(3_891))
        } else if self.welcome() {
            (None, None, Some(ram * 1_024))
        } else {
            (Some(1_229), Some(ram * 1_024 * 45 / 100), Some(ram * 1_024))
        };
        Some(SetupView {
            detected_mode: if rack { "rack" } else { "home" }.into(),
            reason: if rack {
                "A public address on this machine's network interface."
            } else {
                "A private address behind a home router."
            }
            .into(),
            os: os.into(),
            device: device.map(str::to_string),
            headless,
            cores: Some(cores),
            ram_gb: Some(ram),
            disk_free_gb: Some(disk),
            tier: Some(tier.into()),
            own_node_found: false,
            // The node's own list (node/src/api.rs CONFIGURABLE; the
            // validator crate's fake_node_settings test keeps them equal),
            // so the page shows only the switches the node has (language
            // round 2: keep awake, sign before login, built-in bridges and
            // the continent were drawn from this list, and the node refuses
            // them), and every one it has (B154: always_bridge and
            // bridge_service were missing here, and the row that drew
            // bridge_service threw on every rc.8 home node).
            configurable: [
                "mode",
                "name",
                "tor_enabled",
                "tor_ethereum",
                "bridges",
                "own_node",
                "own_node_beacon",
                "servers",
                "history_mode",
                "publish_continent",
                "publish_country",
                "country",
                "outside_lookup",
                "ui_lan",
                "update_check",
                "update_auto",
                "always_bridge",
                "hide_block_turns",
                "bridge_service",
                "local_time",
                "tor_proxy",
                "keep_awake",
            ]
            .iter()
            .map(|x| x.to_string())
            .collect(),
            settings: Some(running.clone()),
            settings_saved: Some(saved).filter(|s| *s != running),
            // Where an installed validator lives on each system (service.rs).
            places: Some(node_api::status::PlacesView {
                program: Some(
                    match os {
                        "windows" => r"C:\Program Files\6529 Validator\validator.exe",
                        "macos" => "/Applications/6529 Validator.app/Contents/Resources/validator",
                        _ => "/usr/bin/validator",
                    }
                    .into(),
                ),
                data_dir: Some(
                    match os {
                        "windows" => r"C:\ProgramData\6529-validator",
                        // The app keeps it in the holder's own Library
                        // (packaging/macos/launcher.sh).
                        "macos" => "/Users/you/Library/Application Support/6529-validator",
                        _ => "/var/lib/6529-validator",
                    }
                    .into(),
                ),
            }),
            mode_auto,
            datacenter_offer,
            mem_peak_mb,
            mem_used_peak_mb,
            mem_total_mb,
        })
    }

    fn account(&self, address: &str) -> Option<AccountView> {
        self.account_view(address)
    }

    fn control(&self, command: ControlCommand) -> Result<ControlReply, ControlError> {
        // Only the release check's switch and the time shown are in effect
        // at once (the node's `configure`): a Configure with nothing else
        // asks no restart.
        let only_at_once = matches!(command, ControlCommand::Configure { .. })
            && serde_json::to_value(&command).ok().and_then(|v| v.as_object().cloned()).is_some_and(|o| {
                o.iter().all(|(k, v)| {
                    k == "command"
                        || k == "update_check"
                        || k == "update_auto"
                        || k == "local_time"
                        || k == "keep_awake"
                        || k == "tor_proxy"
                        || k == "country"
                        || k == "publish_country"
                        || k == "publish_continent"
                        || v.is_null()
                })
            });
        let mut st = self.lock();
        st.commands.push(command.clone());
        match command {
            ControlCommand::PauseSigning => {
                st.paused = true;
                Ok(ControlReply::Ok)
            }
            ControlCommand::ResumeSigning => {
                st.paused = false;
                Ok(ControlReply::Ok)
            }
            ControlCommand::Acknowledge { id, .. } => {
                st.acknowledged.push(id);
                Ok(ControlReply::Ok)
            }
            ControlCommand::GenerateKey { label, .. } => {
                let fresh = self.has_key();
                Ok(ControlReply::Key {
                    key: KeyInfo {
                        key_id: if fresh { sample_root(0xf7e5) } else { KEY.into() },
                        pubkey: if fresh { FRESH_PUBKEY } else { PUBKEY }.into(),
                        account: None,
                        label,
                        created_unix: self.s().now(),
                    },
                })
            }
            ControlCommand::RetireKey { .. } | ControlCommand::ResumeKey { .. } => Ok(ControlReply::Ok),
            // The example node is never on a blocked network of its own.
            ControlCommand::ConnectWithoutTor | ControlCommand::UseTorHere => {
                Err(ControlError::Refused("The example validator uses no network.".into()))
            }
            // The app's word on Windows; the example node shows no proxy of
            // the computer's.
            ControlCommand::SystemProxy { .. } => Ok(ControlReply::Ok),
            ControlCommand::CheckUpdates => {
                st.update_checked = true;
                Ok(ControlReply::Update { update: Box::new(self.update_view(&st)) })
            }
            // The fake has no automatic updater to go back with.
            ControlCommand::GoBackByUpdater { to } => {
                Err(ControlError::Refused(format!("This validator can't go back to {to} through the updater.")))
            }
            // "Update now": the node's own refusals, then a download that is
            // ready after a few seconds.
            ControlCommand::DownloadUpdate => {
                let v = self.update_view(&st);
                if !v.newer {
                    return Err(ControlError::Refused(
                        "This is the newest release, so there is nothing to download.".into(),
                    ));
                }
                if v.install_file.is_none() {
                    return Err(ControlError::Refused(
                        "6529's release list names no file this validator can install by itself.".into(),
                    ));
                }
                if st.download.is_none() {
                    st.download = Some(std::time::Instant::now());
                }
                Ok(ControlReply::Update { update: Box::new(self.update_view(&st)) })
            }
            ControlCommand::CancelDownload => {
                st.download = None;
                Ok(ControlReply::Update { update: Box::new(self.update_view(&st)) })
            }
            // What's new and the automatic update's line, closed: gone from
            // the view (only the update-auto scenario shows them).
            ControlCommand::WhatsNewSeen { .. } => {
                st.whats_new_seen = true;
                Ok(ControlReply::Update { update: Box::new(self.update_view(&st)) })
            }
            ControlCommand::AutoResultSeen { at_unix } => {
                st.auto_seen = Some(at_unix);
                Ok(ControlReply::Update { update: Box::new(self.update_view(&st)) })
            }
            // The Tor speed test (rc.13): the stand-in runs none; the page's
            // states are its own fixtures.
            ControlCommand::TorSpeedStart => {
                Ok(ControlReply::TorSpeedRefused { why: node_api::torspeed::TOR_NOT_READY.into() })
            }
            ControlCommand::TorSpeedCancel => Ok(ControlReply::TorSpeedCancelled),
            ControlCommand::Configure {
                mode,
                country,
                publish_country,
                publish_continent,
                update_check,
                update_auto,
                local_time,
                keep_awake,
                bridges,
                tor_proxy,
                hide_block_turns,
                ..
            } => {
                // The node's words (api.rs configure_with); saved for the
                // next start, below.
                let mode = match mode.as_deref() {
                    None => None,
                    Some("home") => Some("home"),
                    Some("datacenter" | "rack") => Some("rack"),
                    Some(_) => return Err(ControlError::Invalid("mode: home or datacenter".into())),
                };
                // Settings' "Check for new releases" and "Install updates
                // automatically" are in effect at once.
                if let Some(on) = update_check {
                    st.update_check = Some(on);
                }
                if let Some(on) = update_auto {
                    st.update_auto = Some(on);
                }
                // Keep awake too (rc.27): the node's validator reads it again
                // within seconds.
                if let Some(on) = keep_awake {
                    st.keep_awake = Some(on);
                }
                // Tor's proxy too, in the node's form (node_api::proxy).
                if let Some(p) = tor_proxy {
                    st.tor_proxy = if p.trim().is_empty() {
                        None
                    } else {
                        Some(node_api::proxy::check(&p).map_err(ControlError::Invalid)?)
                    };
                }
                if let Some(on) = local_time {
                    st.saved_local_time = Some(on);
                }
                // The node refuses a web address as a bridge line (B139,
                // node api.rs bridge_refusal); the example node knows that
                // shape only.
                let lines: Vec<&str> =
                    bridges.iter().flatten().map(|l| l.trim()).filter(|l| !l.is_empty()).collect();
                if let Some(i) = lines.iter().position(|l| l.split_whitespace().next().is_some_and(|w| w.contains('/'))) {
                    let who = if lines.len() == 1 { "That's".to_string() } else { format!("Line {} is", i + 1) };
                    return Err(ControlError::Invalid(format!(
                        "{who} the address of the page that gives bridge lines, not a line itself. Open it in a \
                         browser and copy the lines it shows."
                    )));
                }
                // The country and its two switches, at once (node api.rs
                // apply_location): a code with no continent is refused.
                if let Some(c) = country {
                    let c = c.trim().to_ascii_uppercase();
                    if !(c.is_empty() || c == "SPACE" || continent_of(&c).is_some()) {
                        return Err(ControlError::Invalid("country: a two-letter country code, such as GR".into()));
                    }
                    st.set_country = Some((!c.is_empty()).then_some(c));
                }
                if let Some(p) = publish_country {
                    st.set_publish_country = Some(p);
                }
                if let Some(p) = publish_continent {
                    st.set_publish_continent = Some(p);
                }
                if only_at_once {
                    return Ok(ControlReply::Configured { warnings: vec![], restart: false });
                }
                if let Some(p) = hide_block_turns {
                    st.saved_hide_block_turns = Some(p);
                }
                if let Some(m) = mode {
                    st.saved_mode = Some(m.into());
                }
                Ok(ControlReply::Configured {
                warnings: vec!["Saved to config.toml. Restart the validator for it to take effect: quit and reopen the app, or restart its service. Until then it runs as before.".into()],
                restart: true,
                })
            }
            ControlCommand::KeyCode { key_id, account } => Ok(ControlReply::KeyCode {
                code: serde_json::json!({ "pubkey": PUBKEY, "pop": format!("0x{}", "ab".repeat(96)), "account": account, "keyId": key_id })
                    .to_string(),
            }),
            ControlCommand::DraftGrant { account, auth_version, keys, keep_current } => {
                if !(account.len() == 42
                    && account.starts_with("0x")
                    && account[2..].bytes().all(|b| b.is_ascii_hexdigit()))
                {
                    return Err(ControlError::Invalid("the account must be a 0x address of 20 bytes".into()));
                }
                // The shape of keys::eip712::ValidatorGrant::typed_data_json.
                let pubkey = |id: &str| match id {
                    KEY => PUBKEY.to_string(),
                    OTHER_KEY => OTHER_PUBKEY.to_string(),
                    THIRD_KEY => THIRD_PUBKEY.to_string(),
                    x if x.trim_start().starts_with('{') => serde_json::from_str::<serde_json::Value>(x)
                        .ok()
                        .and_then(|v| v["pubkey"].as_str().map(str::to_string))
                        .unwrap_or_else(|| FRESH_PUBKEY.to_string()),
                    x if x.starts_with("0x") && x.len() == 98 => x.to_string(),
                    _ => FRESH_PUBKEY.to_string(),
                };
                let mut pairs: Vec<(String, u16)> = vec![];
                if keep_current == Some(true) && self.account_grant().is_some() {
                    // The account's grant's key, at its share (node api.rs:
                    // kept as granted); none while the account has no grant
                    // (a setup keeps the account's keys by default, B135).
                    pairs.push((OTHER_PUBKEY.to_string(), 10_000));
                }
                pairs.extend(keys.iter().map(|(id, share)| (pubkey(id), *share)));
                let listed: Vec<serde_json::Value> = pairs
                    .iter()
                    .map(|(pk, share)| serde_json::json!({ "pubkey": pk, "share": share.to_string() }))
                    .collect();
                let version = auth_version.unwrap_or(if self.granted() { 2 } else { 1 });
                // As the node drafts it: the newest final block now (language
                // round 4: a draft on Sat 14 Nov named Sat 31 Oct's block).
                let ref_block = newest_final(self.today(), self.s().now());
                let typed = serde_json::json!({
                    "types": {
                        "EIP712Domain": [
                            {"name": "name", "type": "string"},
                            {"name": "version", "type": "string"},
                            {"name": "salt", "type": "bytes32"}
                        ],
                        "ValidatorGrant": [
                            {"name": "purpose", "type": "string"},
                            {"name": "account", "type": "address"},
                            {"name": "authVersion", "type": "uint64"},
                            {"name": "refBlockNumber", "type": "uint64"},
                            {"name": "refBlockHash", "type": "bytes32"},
                            {"name": "keys", "type": "ValidatorKey[]"}
                        ],
                        "ValidatorKey": [
                            {"name": "pubkey", "type": "bytes"},
                            {"name": "share", "type": "uint16"}
                        ]
                    },
                    "primaryType": "ValidatorGrant",
                    "domain": {
                        "name": keys::provisional::GRANT_DOMAIN_NAME,
                        "version": keys::provisional::GRANT_DOMAIN_VERSION,
                        "salt": node_api::hex::h32(&NetworkParams::mainnet().registry_domain)
                    },
                    "message": {
                        "purpose": keys::provisional::GRANT_PURPOSE,
                        "account": account,
                        "authVersion": version.to_string(),
                        "refBlockNumber": ref_block.to_string(),
                        "refBlockHash": sample_root(0x0b10),
                        "keys": listed
                    }
                });
                // The digest of this draft, as the node computes it (language
                // round 3: every draft showed one fixed digest).
                Ok(ControlReply::Draft { typed_data: typed.to_string(), digest: draft_digest(&account, version, ref_block, &pairs) })
            }
            ControlCommand::SubmitGrant { signature, .. } => {
                if signature.len() != 132 {
                    return Err(ControlError::Refused("the signature must be 65 bytes".into()));
                }
                if self.follow {
                    self.signed.store(true, std::sync::atomic::Ordering::Relaxed);
                }
                // The same signature again (the node's `submitted_already`):
                // kept already, so said, as the real node says it.
                let earlier = st.commands.iter().rev().skip(1).any(
                    |c| matches!(c, ControlCommand::SubmitGrant { signature: s, .. } if *s == signature),
                );
                Ok(ControlReply::Grant {
                    grant_hash: sample_root(0x6a18),
                    effective_from_day: if self.today() <= RELEASE_DAY { FIRST_DAY } else { self.today() + 1 },
                    received_unix: None,
                    already_submitted: earlier,
                    sent_to: None,
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tor_stories_fill_the_page_first_fields() {
        let failed = FakeNode::new(Scenario::Final).with_tor_story(TorStory::Failed).status();
        assert_eq!(failed.tor.state, "BLOCKED");
        assert_eq!(failed.tor.reason.as_deref(), Some(node_api::status::TOR_TIMEOUT));
        assert!(failed.tor.attempts.iter().all(|a| a.state == "failed"));
        assert!(failed.tor.next_try_unix.unwrap() > failed.now_unix);
        assert!(failed.data.anchor_number.is_none() && failed.data.connecting.is_some());
        let wait = FakeNode::new(Scenario::JoinConnecting).with_tor_story(TorStory::Waiting).status();
        assert_eq!((wait.tor.state.as_str(), wait.tor.percent), ("BOOTSTRAPPING", Some(40)));
        let ask = FakeNode::new(Scenario::JoinConnecting).with_tor_story(TorStory::EthAsking).status();
        let c = ask.data.connecting.unwrap();
        assert_eq!((c.tried, c.of, ask.tor.state.as_str()), (2, 4, "READY"));
        assert_eq!(
            FakeNode::new(Scenario::Final).with_tor_story(TorStory::Offline).status().tor.network_state.as_deref(),
            Some("OFFLINE")
        );
        assert_eq!(FakeNode::new(Scenario::Final).status().data.connecting, None, "no story, no change");
    }

    /// rc.10: the node lane's Tor report, as the node gives it: in the
    /// status once Tor hasn't connected for 10 minutes (Failed), not before
    /// (Stuck, 7 min), and made on demand at any time.
    #[test]
    fn the_tor_report_comes_after_ten_minutes_and_on_demand() {
        let failed = FakeNode::new(Scenario::Final).with_tor_story(TorStory::Failed);
        let r = failed.status().tor.report.expect("past 10 minutes");
        assert!(r.automatic && r.text.starts_with("Tor report, 6529 Validator "), "{}", r.text);
        let stuck = FakeNode::new(Scenario::Final).with_tor_story(TorStory::Stuck);
        assert!(stuck.status().tor.report.is_none(), "7 minutes");
        let made = stuck.diagnose_tor().expect("on demand");
        assert!(!made.automatic && made.text.contains("Tor"));
        assert!(FakeNode::new(Scenario::Final).status().tor.report.is_none(), "Tor connected");
    }

    #[test]
    fn the_demo_peer_list_follows_the_fake_status() {
        use crate::peers::{FakePeers, PeersDesk};
        use std::sync::Arc;
        // Tor blocked: the status has no validator connected, so no peer
        // in the list is (language round 4: "Connected" beside "Blocked").
        let blocked = FakePeers::following(Arc::new(FakeNode::new(Scenario::TorBlocked)));
        let v = blocked.view();
        assert_eq!(v.connected, 0);
        assert!(v.peers.iter().all(|p| !p.connected), "{v:?}");
        // Otherwise as the status says, with the built-in peer connected.
        let fine = FakePeers::following(Arc::new(FakeNode::new(Scenario::Final)));
        let v = fine.view();
        assert_eq!(v.connected, FakeNode::new(Scenario::Final).status().net.peers);
        assert!(v.connected > 0 && v.peers.iter().any(|p| p.connected));
    }

    #[test]
    fn a_following_fake_counts_the_grant_it_receives() {
        let submit = || ControlCommand::SubmitGrant {
            account: ACCOUNT.into(),
            auth_version: 1,
            signature: format!("0x{}", "1b".repeat(65)),
        };
        let still = FakeNode::new(Scenario::Empty);
        let first = still.control(submit()).unwrap();
        assert!(matches!(first, ControlReply::Grant { already_submitted: false, .. }), "{first:?}");
        assert!(still.status().setup_pending.contains(&"GRANT".to_string()), "the default fake keeps its scenario");
        // Sent again, as the real node answers it: kept already.
        let again = still.control(submit()).unwrap();
        assert!(matches!(again, ControlReply::Grant { already_submitted: true, .. }), "{again:?}");
        let f = FakeNode::new(Scenario::Empty).following_grants();
        assert!(f.status().setup_pending.contains(&"GRANT".to_string()));
        f.control(submit()).unwrap();
        let st = f.status();
        assert!(!st.setup_pending.contains(&"GRANT".to_string()), "{:?}", st.setup_pending);
        assert!(st.keys[0].granted_for.is_some() || f.keys().grants.iter().any(|g| !g.keys.is_empty()));
    }

    #[test]
    fn day_records_use_the_nodes_code_for_a_day_it_was_off() {
        // The node's record says WINDOW_CLOSED (node-api types.rs); OFFLINE
        // is only its alert's code.
        let n = FakeNode::new(Scenario::Missed);
        let st = n.status();
        let r = &st.cycles[0];
        assert_eq!(r.not_signed.as_deref(), Some(node_api::types::WINDOW_CLOSED));
        assert!(n.alerts().iter().any(|a| a.code == "OFFLINE"));
    }

    #[test]
    fn every_scenario_answers_consistently() {
        for s in Scenario::ALL {
            let n = FakeNode::new(s);
            assert_eq!(Scenario::parse(s.name()), Some(s));
            let st = n.status();
            assert_eq!(st.now_unix / DAY, u64::from(st.today), "{s:?}");
            assert_eq!(st.cycles[0].day, st.today);
            assert!(st.cycles.len() <= 8);
            assert!(st.cycles.windows(2).all(|w| w[0].day > w[1].day), "newest first");
            let json = serde_json::to_string(&st).unwrap();
            assert_eq!(serde_json::from_str::<StatusSnapshot>(&json).unwrap(), st);
            assert!(n.network().recent.iter().all(|c| c.cycle_day <= st.today));
            let _ = n.cycles(st.today - 63, st.today);
            assert!(n.cycle(st.today).is_some());
            for c in n.network().recent {
                assert!(c.signed_keys <= c.key_count, "{s:?} {}", c.cycle_day);
            }
        }
    }

    #[test]
    fn release_night_is_real_and_later_days_are_examples() {
        assert_eq!(
            node_api::hex::root_name(&node_api::hex::parse32(&sample_root(RELEASE_DAY)).unwrap()),
            "Moonlit Ledger"
        );
        let launch = FakeNode::new(Scenario::Launch);
        assert!(launch.network().recent.is_empty(), "no certificate exists on release night");
        assert_eq!(launch.status().cycles[0].header, None);
        assert_eq!(node_api::hex::key_code_hex(PUBKEY).as_deref(), Some("9f3a2c71"));
        assert_eq!(node_api::hex::key_code_hex(OTHER_PUBKEY).as_deref(), Some("4c1b77e0"));
        assert_eq!(node_api::hex::key_code_hex(FRESH_PUBKEY).as_deref(), Some("d07e51a9"));
        // Sun 1 Nov: five accounts, everyone on the roster, cap inactive.
        let first = FakeNode::new(Scenario::NetFirst).network();
        assert_eq!(first.recent[0].signing_accounts, 5);
        assert!(first.recent[0].flags.contains(&"CAP_INACTIVE".to_string()));
        assert_ne!(sample_root(20_770), sample_root(20_771));
    }

    #[test]
    fn control_commands_change_the_fake() {
        let n = FakeNode::new(Scenario::Final);
        n.control(ControlCommand::PauseSigning).unwrap();
        assert!(n.status().signing_paused);
        let draft = n
            .control(ControlCommand::DraftGrant {
                account: ACCOUNT.into(),
                auth_version: None,
                keys: vec![(KEY.into(), 1)],
                keep_current: Some(true),
            })
            .unwrap();
        let ControlReply::Draft { typed_data, .. } = draft else { panic!() };
        assert!(typed_data.contains(&PUBKEY[2..]) && typed_data.contains(&OTHER_PUBKEY[2..]));
        assert!(n
            .control(ControlCommand::DraftGrant {
                account: "0x12".into(),
                auth_version: None,
                keys: vec![],
                keep_current: None
            })
            .is_err());
        assert_eq!(n.commands().len(), 3);
        assert_eq!(n.account(WRONG_WALLET).and_then(|a| a.tdh), Some(0));
        assert_eq!(n.account(ACCOUNT).map(|a| a.wallets.len()), Some(3));
        assert!(n.account("0x0000000000000000000000000000000000000001").is_none());
    }

    /// Owner, rc.3: the fake gives the labels the reports carry, none
    /// without a country; a country picked in Settings is in effect at
    /// once, with nothing in `settings_saved`, as on the node (owner, 14
    /// Nov).
    #[test]
    fn the_fake_gives_the_published_label_and_takes_a_picked_country_at_once() {
        let fresh = FakeNode::on(Scenario::Empty, Machine::Pc);
        let l = fresh.status().location.unwrap();
        assert_eq!((l.continent, l.country), (None, None));
        let n = FakeNode::new(Scenario::Empty);
        assert!(n.setup().unwrap().settings_saved.is_none());
        let pick = |c: &str| ControlCommand::Configure {
            mode: None,
            name: None,
            tor_enabled: None,
            tor_ethereum: None,
            bridges: None,
            own_node: None,
            own_node_beacon: None,
            servers: None,
            history_mode: None,
            publish_country: Some(true),
            publish_continent: None,
            country: Some(c.into()),
            outside_lookup: None,
            ui_lan: None,
            update_check: None,
            update_auto: None,
            always_bridge: None,
            hide_block_turns: None,
            bridge_service: None,
            tor_proxy: None,
            local_time: None,
            keep_awake: None,
            remove_bad_bridges: None,
        };
        assert!(n.control(pick("Greece")).is_err());
        assert!(n.control(pick("ZZ")).is_err(), "no continent");
        assert_eq!(n.control(pick("gr")).unwrap(), ControlReply::Configured { warnings: vec![], restart: false });
        let setup = n.setup().unwrap();
        assert!(setup.settings_saved.is_none(), "nothing waits");
        let set = setup.settings.unwrap();
        assert_eq!((set.country.as_deref(), set.publish_country), (Some("GR"), Some(true)));
        let l = n.status().location.unwrap();
        assert_eq!((l.continent.as_deref(), l.country.as_deref()), (Some("EUROPE"), Some("GR")), "at once");
        assert_eq!((l.country_source.as_deref(), l.country_published, l.not_found), (Some("CONFIGURED"), true, None));
        // Removed: back to none found, and why.
        let mut gone = pick("");
        if let ControlCommand::Configure { publish_country, .. } = &mut gone {
            *publish_country = None;
        }
        n.control(gone).unwrap();
        let l = n.status().location.unwrap();
        assert_eq!((l.continent, l.country, l.not_found.as_deref()), (None, None, Some("NO_ADDRESS")));
        assert_eq!(continent_of("JP"), Some("ASIA"));
        let l = FakeNode::new(Scenario::Final).status().location.unwrap();
        assert_eq!(
            (l.continent.as_deref(), l.country.as_deref(), l.country_published),
            (Some("EUROPE"), Some("GR"), false)
        );
        assert!(l.ip_data && l.hosting.is_none(), "found with the IP data, at home");
        let dc = FakeNode::new(Scenario::WelcomeRack).status().location.unwrap();
        assert_eq!((dc.infrastructure.as_deref(), dc.hosting.as_deref()), (Some("rack"), Some("Hetzner")));
        let list = FakeNode::new(Scenario::Final).setup().unwrap().settings.unwrap().server_list;
        assert!(list.iter().any(|e| e.role == "beacon") && list.iter().any(|e| e.role == "archive"));
    }

    /// Language round 3: the fake behaves as the node where readers saw
    /// what no node shows. A Signer only while a key stands authorized
    /// (api.rs), so a Watcher on release night; a second computer's key in
    /// no grant has no standing and no grants of its own, while the
    /// account's grant stays readable; each draft its own digest; the TDH
    /// that voted differs from day to day; an onion address without "fake".
    #[test]
    fn the_fake_shows_only_what_a_node_would() {
        let launch = FakeNode::new(Scenario::Launch).status();
        assert_eq!(launch.keys[0].standing, node_api::status::STANDING_LATER);
        assert_eq!(launch.role, node_api::status::ROLE_WATCHER, "release night: the key counts from day one");
        let first = FakeNode::new(Scenario::NetFirst).status();
        assert_eq!(first.role, node_api::status::ROLE_SIGNER, "day one: authorized, without the history yet");
        assert_eq!(FakeNode::new(Scenario::Authorized).status().role, node_api::status::ROLE_WATCHER);
        assert_eq!(FakeNode::new(Scenario::Final).status().role, node_api::status::ROLE_SIGNER);

        let pc = FakeNode::new(Scenario::AddComputer);
        let st = pc.status();
        let k = &st.keys[0];
        assert_eq!(k.standing, node_api::status::STANDING_NONE);
        assert_eq!((k.granted_for.as_deref(), k.counts_from_day, k.auth_version, k.weight), (None, None, None, None));
        assert_eq!(st.role, node_api::status::ROLE_WATCHER);
        assert!(st.account.is_none() && st.setup_pending.contains(&"GRANT".to_string()));
        assert!(pc.keys().grants.is_empty(), "no grant lists this computer's key");
        let g = pc.account(ACCOUNT).and_then(|a| a.latest_grant).expect("the account's grant, as the network holds it");
        assert_eq!(g.keys, vec![(OTHER_KEY.to_string(), 10_000)]);

        let draft = |keys: Vec<(String, u16)>, keep| match FakeNode::new(Scenario::Final)
            .control(ControlCommand::DraftGrant {
                account: ACCOUNT.into(),
                auth_version: None,
                keys,
                keep_current: keep,
            })
            .unwrap()
        {
            ControlReply::Draft { digest, .. } => digest,
            _ => panic!(),
        };
        let one = draft(vec![(KEY.into(), 1)], None);
        let two = draft(vec![(KEY.into(), 1)], Some(true));
        assert!(one.starts_with("0x") && one.len() == 66);
        assert_ne!(one, two, "each draft has its own digest");
        assert_eq!(one, draft(vec![(KEY.into(), 1)], None), "the same draft, the same digest");

        let w = |d| FakeNode::new(Scenario::Final).record(d).and_then(|r| r.certificate).map(|c| c.w).unwrap();
        assert_eq!(w(EXAMPLE_DAY), W);
        assert_ne!(w(FIRST_SIGNED), w(EXAMPLE_DAY), "the TDH that voted differs from day to day");
        let c = FakeNode::new(Scenario::Final).record(EXAMPLE_DAY).and_then(|r| r.certificate).unwrap();
        assert!(c.raw_signed_tdh < c.raw_registered_tdh && c.raw_registered_tdh < c.network_tdh);
        let st = FakeNode::new(Scenario::Final).status();
        assert!(st.net.announced.iter().all(|a| !a.contains("fake")));
    }

    /// Language round 5: a home validator announces an address only as a
    /// Bootstrap, which the demo has off; a node connected to six asks
    /// them for the history; the keys that report where they run are
    /// counted as keys, never the day's accounts.
    #[test]
    fn the_fake_announces_asks_and_counts_as_the_node_does() {
        let home = FakeNode::new(Scenario::Final).status();
        assert!(home.net.announced.is_empty(), "at home, with Bootstrap off, no address");
        assert!(!FakeNode::new(Scenario::WelcomeRack).status().net.announced.is_empty());
        let first = FakeNode::new(Scenario::NetFirst).status();
        assert!(first.net.peers > 0);
        assert_eq!(first.data.history_stage.as_deref(), Some(node_api::status::STAGE_ASKING));
        assert!(first.data.history_note.unwrap().starts_with("asking 6 peers"));
        for s in [Scenario::NetFirst, Scenario::Final] {
            let n = FakeNode::new(s).network();
            let reporting: u32 = n.continents.iter().map(|(_, k)| k).sum();
            let kinds: u32 = n.places.iter().map(|(_, k)| k).sum();
            assert_eq!(reporting, kinds, "{s:?}: one count of reporting keys");
            let day = n.recent.iter().find(|c| c.cycle_day == n.cycle_day);
            assert!(reporting <= day.map_or(n.keys, |c| c.key_count), "{s:?}");
            let accounts = day.map_or(n.accounts, |c| c.signing_accounts);
            assert_ne!(reporting, accounts, "{s:?}: keys, never the accounts' count");
        }
    }

    /// Language round 4: what the CLI and the page read from the fake is
    /// what a node would say.
    #[test]
    fn the_fake_follows_the_node_on_keys_drafts_exclusions_and_totals() {
        // Release night: a key that counts from day one is in no resolved
        // grant yet (node api.rs key_views), so it names no account.
        let k = &FakeNode::new(Scenario::Launch).status().keys[0];
        assert_eq!((k.granted_for.as_deref(), k.share), (None, None));
        assert_eq!(k.counts_from_day, Some(FIRST_DAY));
        // A draft names the newest final block of its own day.
        let n = FakeNode::new(Scenario::Final);
        let typed = match n
            .control(ControlCommand::DraftGrant {
                account: ACCOUNT.into(),
                auth_version: None,
                keys: vec![],
                keep_current: None,
            })
            .unwrap()
        {
            ControlReply::Draft { typed_data, .. } => typed_data,
            _ => panic!(),
        };
        let v: serde_json::Value = serde_json::from_str(&typed).unwrap();
        let block = newest_final(n.today(), Scenario::Final.now());
        assert_eq!(v["message"]["refBlockNumber"].as_str(), Some(block.to_string().as_str()));
        assert!(block > header(EXAMPLE_DAY).cutoff_number, "after the day's snapshot block");
        // An exclusion as P53 §13.1 runs it: proven one day, excluded from
        // the next for 30 days; excluded_until is the first day counted again.
        let ex = FakeNode::new(Scenario::Excluded).status();
        let until = ex.keys[0].excluded_until.unwrap();
        assert_eq!(until, EXCLUSION_PROVEN + 1 + 30);
        assert!(EXCLUSION_PROVEN < ex.today && ex.today < until, "today is excluded");
        let a = ex.alerts.iter().find(|a| a.code == "KEY_EXCLUDED").unwrap();
        assert_eq!(a.raised_unix / DAY, u64::from(EXCLUSION_PROVEN));
        // The limit only takes weight away: the raw totals are never below
        // the counted ones.
        for d in [FIRST_DAY, FIRST_SIGNED, EXAMPLE_DAY] {
            if let Some(c) = n.record(d).and_then(|r| r.certificate) {
                assert!(c.raw_signed_tdh >= c.signed_weight && c.raw_registered_tdh >= c.w, "{d}");
            }
        }
    }

    /// Round 5: a data-center scenario names its machine as a server, so
    /// the chip and the lifecycle say one thing.
    #[test]
    fn a_rack_scenario_names_a_server_never_a_mac() {
        for s in [Scenario::Devnet, Scenario::WelcomeRack] {
            let n = FakeNode::new(s);
            let st = n.status();
            assert_eq!(st.name.as_deref(), Some("rack-1"));
            assert!(st.keys.iter().all(|k| k.key.label.as_deref() == Some("rack-1")));
        }
        assert_eq!(FakeNode::new(Scenario::Final).status().name.as_deref(), Some("Mac mini"));
    }

    /// rc.26: data-center mode chosen by itself on a cloud server, and
    /// offered at home on a hosting company's address, as the node's
    /// SetupView has them; the holder's choice through Configure saves the
    /// mode for the next start and ends "chosen by itself".
    #[test]
    fn data_center_mode_chosen_by_itself_and_offered() {
        let auto = FakeNode::new(Scenario::parse("welcome-dcauto").unwrap());
        let (st, su) = (auto.status(), auto.setup().unwrap());
        assert_eq!((st.mode.as_str(), su.mode_auto.as_deref()), ("rack", Some("Hetzner")));
        assert_eq!(su.datacenter_offer, None);
        assert_eq!(st.location.unwrap().hosting.as_deref(), Some("Hetzner"));
        let offer = FakeNode::new(Scenario::parse("welcome-dcoffer").unwrap());
        let (st, su) = (offer.status(), offer.setup().unwrap());
        assert_eq!((st.mode.as_str(), su.mode_auto.as_deref()), ("home", None));
        let o = su.datacenter_offer.unwrap();
        assert_eq!((o.by.as_str(), o.provider.as_str()), (node_api::status::OFFER_BY_ADDRESS, "Hetzner"));
        let l = st.location.unwrap();
        assert_eq!((l.infrastructure.as_deref(), l.hosting.as_deref()), (Some("rack"), Some("Hetzner")));
        assert_eq!(l.country.as_deref(), Some("DE"), "the data center's country");
        for s in [Scenario::Welcome, Scenario::WelcomeRack] {
            let su = FakeNode::new(s).setup().unwrap();
            assert_eq!((su.mode_auto, su.datacenter_offer), (None, None), "{s:?}");
        }
        let set = |m: &str| -> ControlCommand {
            serde_json::from_value(serde_json::json!({ "command": "configure", "mode": m })).unwrap()
        };
        assert!(auto.control(set("castle")).is_err());
        assert!(matches!(auto.control(set("home")).unwrap(), ControlReply::Configured { restart: true, .. }));
        let su = auto.setup().unwrap();
        assert_eq!(su.mode_auto, None);
        assert_eq!(su.settings_saved.and_then(|s| s.mode).as_deref(), Some("home"));
        assert_eq!(auto.status().mode, "rack", "until the next start");
    }

    /// rc.27: a 4 GB cloud server whose memory is nearly full at its daily
    /// peak, for the Hardware row's Tight; the daily peaks under half
    /// elsewhere, and none on release night's Welcome (the node's first
    /// hours).
    #[test]
    fn a_tight_server_at_its_daily_peak() {
        let tight = FakeNode::new(Scenario::parse("welcome-tightmem").unwrap());
        let su = tight.setup().unwrap();
        assert_eq!((su.os.as_str(), su.ram_gb, su.tier.as_deref()), ("linux", Some(4), Some("CLOUD_VM")));
        assert_eq!((su.mem_peak_mb, su.mem_used_peak_mb, su.mem_total_mb), (Some(1_915), Some(3_584), Some(3_891)));
        assert!(f64::from(su.mem_used_peak_mb.unwrap()) > 0.85 * 3_891.0, "over the page's 85%");
        assert_eq!(tight.status().mode, "rack");
        for s in [Scenario::Final, Scenario::Waiting] {
            let su = FakeNode::new(s).setup().unwrap();
            let (ram, used) = (su.ram_gb.unwrap(), su.mem_used_peak_mb.unwrap());
            assert!(used * 2 < ram * 1_024, "{s:?}: {used} MB of {ram} GB");
            assert!(su.mem_peak_mb.unwrap() < used, "{s:?}");
        }
        for s in [Scenario::Welcome, Scenario::WelcomeRack] {
            let su = FakeNode::new(s).setup().unwrap();
            assert_eq!((su.mem_peak_mb, su.mem_used_peak_mb), (None, None), "{s:?}");
            assert_eq!(su.mem_total_mb, su.ram_gb.map(|g| g * 1_024), "{s:?}");
        }
    }

    /// The release check: each update scenario's state and the node's
    /// alert codes for it, "Check now" and the Settings switch.
    #[test]
    fn the_release_check_tells_each_story() {
        let view = |s| FakeNode::new(s).status().update.expect("every scenario has a release check");
        let codes = |s| {
            FakeNode::new(s)
                .status()
                .alerts
                .into_iter()
                .map(|a| a.code)
                .filter(|c| c.contains("UPDATE") || c.contains("UNSAFE"))
                .collect::<Vec<_>>()
        };
        for s in Scenario::ALL {
            let v = view(s);
            assert!(["CURRENT", "AVAILABLE", "URGENT", "UNKNOWN"].contains(&v.state.word()), "{s:?}");
            assert_eq!(v.download_url, "https://6529.io/validator");
        }
        let cur = view(Scenario::Final);
        assert_eq!(
            (cur.state.word(), cur.current.as_str(), cur.newer, cur.check),
            ("CURRENT", CURRENT_VERSION, false, true)
        );
        assert!(codes(Scenario::Final).is_empty());
        let a = view(Scenario::UpdateAvailable);
        assert_eq!(
            (a.state.word(), a.latest.as_deref(), a.severity.as_deref()),
            ("AVAILABLE", Some(NEXT_VERSION), Some("normal"))
        );
        assert_eq!(a.files.len(), 12);
        assert!(a.files.iter().all(|f| f.name.contains(NEXT_VERSION) || f.name == "release.json"));
        assert!(a.files.iter().all(|f| f.sha256.len() == 64 && f.sha256.bytes().all(|b| b.is_ascii_hexdigit())));
        assert_eq!(codes(Scenario::UpdateAvailable), ["UPDATE_AVAILABLE"]);
        let u = view(Scenario::UpdateUrgent);
        assert_eq!((u.state.word(), u.severity.as_deref()), ("URGENT", Some("urgent")));
        assert_eq!(codes(Scenario::UpdateUrgent), ["UPDATE_URGENT"]);
        let x = view(Scenario::UpdateUnsafe);
        assert!(x.unsafe_reason.is_some() && x.newer);
        assert_eq!(codes(Scenario::UpdateUnsafe), ["UNSAFE_RELEASE", "UPDATE_URGENT"]);
        let f = view(Scenario::UpdateFailed);
        assert_eq!((f.state.word(), f.listed, f.checked_unix), ("UNKNOWN", false, None));
        assert!(f.error.is_some());
        assert!(codes(Scenario::UpdateFailed).is_empty(), "a failed check is never an alert");
        let o = view(Scenario::UpdateOff);
        assert_eq!((o.check, o.source.as_deref(), o.next_check_unix), (false, Some("peers"), None));
        // The horizon (Fri 15 Jan 2027) says nothing while it is more than
        // 48 hours away, or with nothing newer listed (owner, rc.25: the
        // 11-day note is gone).
        assert!(codes(Scenario::Update).is_empty());
        // Within 48 hours, with a newer release: the node's one line, which
        // the fake says too (update_alerts calls node_api::updates::desired).
        // Every release below 1.0 is named a test version (rc.27).
        let near = node_api::UPDATE_BY_UNIX - 3_600;
        let line = node_api::updates::horizon_line(&a, Some(node_api::UPDATE_BY_UNIX), near).unwrap();
        assert_eq!(
            line,
            format!(
                "Update to {NEXT_VERSION}, a test version: this validator stops reading Ethereum on Fri 15 Jan \
                 2027. From then it makes no daily signatures and stops following the chain."
            )
        );
        let w = node_api::updates::desired(&a, Some(node_api::UPDATE_BY_UNIX), near);
        assert_eq!(
            w.iter().find(|w| w.1 == "UPDATE_DEADLINE").map(|w| (w.0, w.2.clone())),
            Some((AlertLevel::AL2, line))
        );
        assert!(FakeNode::new(Scenario::Update)
            .on_test_network()
            .status()
            .alerts
            .iter()
            .all(|a| a.code != "UPDATE_DEADLINE"));
        // Check now: the scenario's answer, as of now; a failed one stays failed.
        let n = FakeNode::new(Scenario::Final);
        let ControlReply::Update { update } = n.control(ControlCommand::CheckUpdates).unwrap() else { panic!() };
        assert_eq!(update.checked_unix, Some(Scenario::Final.now()));
        assert_eq!(n.status().update.unwrap().checked_unix, Some(Scenario::Final.now()));
        let nf = FakeNode::new(Scenario::UpdateFailed);
        let ControlReply::Update { update } = nf.control(ControlCommand::CheckUpdates).unwrap() else { panic!() };
        assert_eq!((update.checked_unix, update.attempted_unix), (None, Some(Scenario::UpdateFailed.now())));
        // The switch: in effect at once, no restart; any other field still asks one.
        let off: ControlCommand = serde_json::from_str(r#"{"command":"configure","update_check":false}"#).unwrap();
        assert_eq!(n.control(off).unwrap(), ControlReply::Configured { warnings: vec![], restart: false });
        assert!(!n.status().update.unwrap().check);
        assert_eq!(n.status().update.unwrap().next_check_unix, None);
        let other: ControlCommand = serde_json::from_str(r#"{"command":"configure","ui_lan":true}"#).unwrap();
        assert!(matches!(n.control(other).unwrap(), ControlReply::Configured { restart: true, .. }));
        assert!(n.setup().unwrap().configurable.contains(&"update_check".to_string()));
    }

    /// B134: UTC by default; "Show this computer's time" is saved and read
    /// back at once, with no restart, as the node's `configure` does.
    #[test]
    fn the_time_shown_is_utc_until_the_holder_picks_this_computers() {
        let n = FakeNode::new(Scenario::Final);
        let su = n.setup().unwrap();
        assert_eq!(su.settings.unwrap().local_time, Some(false));
        assert!(su.settings_saved.is_none());
        assert!(su.configurable.contains(&"local_time".to_string()));
        let on: ControlCommand = serde_json::from_str(r#"{"command":"configure","local_time":true}"#).unwrap();
        assert_eq!(n.control(on).unwrap(), ControlReply::Configured { warnings: vec![], restart: false });
        assert_eq!(n.setup().unwrap().settings_saved.unwrap().local_time, Some(true));
        let off: ControlCommand = serde_json::from_str(r#"{"command":"configure","local_time":false}"#).unwrap();
        n.control(off).unwrap();
        assert!(n.setup().unwrap().settings_saved.is_none(), "back as it started");
    }

    /// rc.27: Keep this computer awake while plugged in, on by default on a
    /// Mac or a PC: kept awake, and switched off at once with no restart; a
    /// Pi has no power view.
    #[test]
    fn keep_awake_is_on_by_default_and_in_effect_at_once() {
        let n = FakeNode::on(Scenario::Final, Machine::Mac);
        assert_eq!(n.setup().unwrap().settings.unwrap().keep_awake, Some(true));
        assert!(n.status().power.unwrap().kept_awake);
        let off: ControlCommand = serde_json::from_str(r#"{"command":"configure","keep_awake":false}"#).unwrap();
        assert_eq!(n.control(off).unwrap(), ControlReply::Configured { warnings: vec![], restart: false });
        let su = n.setup().unwrap();
        assert_eq!(su.settings.unwrap().keep_awake, Some(false));
        assert_eq!(su.settings_saved, None, "nothing waits for a restart");
        assert!(!n.status().power.unwrap().kept_awake);
        assert!(FakeNode::on(Scenario::Final, Machine::Pc).status().power.is_some());
        assert_eq!(FakeNode::on(Scenario::Final, Machine::Pi).status().power, None);
    }

    /// W10: Hide which blocks are mine is off, and a change waits for the
    /// restart in `settings_saved`, as the node's does.
    #[test]
    fn hide_which_blocks_are_mine_waits_for_the_restart() {
        let n = FakeNode::new(Scenario::Final);
        let su = n.setup().unwrap();
        assert_eq!(su.settings.unwrap().hide_block_turns, Some(false));
        assert!(su.configurable.contains(&"hide_block_turns".to_string()));
        assert!(!n.status().net.hide_block_turns);
        let on: ControlCommand = serde_json::from_str(r#"{"command":"configure","hide_block_turns":true}"#).unwrap();
        assert!(matches!(n.control(on).unwrap(), ControlReply::Configured { restart: true, .. }));
        assert_eq!(n.setup().unwrap().settings_saved.unwrap().hide_block_turns, Some(true));
        assert!(!n.status().net.hide_block_turns, "until the restart");
    }
}
