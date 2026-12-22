//! The page's nine tabs and the ≡ list's actions, in their order
//! (9 Nov 2026; Chain and Account in Certificate's place, 14 Nov; Identity
//! after Account, 22 Nov, for identities on the 6529 chain; Transactions
//! after Identity, 29 Nov, one place for every transaction the page can
//! make; Wallet right after Balance, 1 Dec, for the 6529 wallet of rule
//! version 9; the identity and its wallets one page and one tab,
//! Identity, 5 Dec): one list for
//! the validator's page and for the 6529 Validator app's own screens.
//! `assets/nav.js` holds the same list for the page's script, and a test
//! holds the two equal. The app compiles this file itself (crates/app
//! `nav`), so it uses nothing from the rest of node-ui.

/// One of the page's tabs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tab {
    /// The page it opens.
    pub route: &'static str,
    /// Its name in the page's script: the `on` a screen marks it with.
    pub key: &'static str,
    /// Its label.
    pub label: &'static str,
}

/// The tabs, left to right; the narrow ≡ list has them first, in this
/// order.
pub const TABS: [Tab; 9] = [
    Tab { route: "/", key: "home", label: "Today" },
    Tab { route: "/chain", key: "chain", label: "Chain" },
    Tab { route: "/account", key: "account", label: "Balance" },
    Tab { route: "/identity", key: "identity", label: "Identity" },
    Tab { route: "/transactions", key: "transactions", label: "Transactions" },
    Tab { route: "/network", key: "network", label: "Network" },
    Tab { route: "/keys", key: "keys", label: "Keys" },
    Tab { route: "/history", key: "history", label: "History" },
    Tab { route: "/settings", key: "settings", label: "Settings" },
];

/// What an item of the ≡ list does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Does {
    /// Opens this page of the validator's.
    Page(&'static str),
    /// Asks the app for this, by the word its window takes from the page
    /// (crates/app `may_say`). Only the app's window shows these.
    App(&'static str),
}

/// One item of the ≡ list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Item {
    /// Its name in the page's script.
    pub key: &'static str,
    /// Its label.
    pub label: &'static str,
    /// What it does.
    pub does: Does,
}

/// The actions, top to bottom, after the pages and a line when the list
/// holds them.
pub const ACTIONS: [Item; 5] = [
    Item { key: "help", label: "Help", does: Does::Page("/help") },
    Item { key: "tdh", label: "How TDH is computed", does: Does::Page("/help/tdh") },
    Item { key: "browser", label: "Open in your browser", does: Does::App("browser") },
    Item { key: "log", label: "Show the log", does: Does::App("show-log") },
    Item { key: "report", label: "Report a problem", does: Does::App("report-problem") },
];

/// Quit, last, after a line of its own: it closes the app and leaves the
/// validator service running (B137: a tester found no Quit in the window
/// and force-quit the app).
pub const QUIT: Item = Item { key: "quit", label: "Quit", does: Does::App("quit") };

/// Quit's hint, on hover and to a screen reader.
pub const QUIT_TITLE: &str = "The validator service keeps running.";

/// The bar's two other pages: this computer's (its chip) and Update (the
/// state pill, while a newer release is out).
pub const BAR_PAGES: [&str; 2] = ["/this", "/update"];

/// Pages that were tabs and are links now: the Certificate, which Today
/// holds since Chain and Account took its tab (14 Nov 2026), and the
/// Wallet, which opens the identity page at its wallets (5 Dec). The
/// app's screens may still open them.
pub const FORMER_TABS: [&str; 2] = ["/certificate", "/wallet"];

/// The page a route of [`TABS`], [`ACTIONS`], [`BAR_PAGES`] or
/// [`FORMER_TABS`] names, when `path` is one: the app opens only these
/// from its own screens.
pub fn is_route(path: &str) -> bool {
    TABS.iter().any(|t| t.route == path)
        || ACTIONS.iter().any(|a| matches!(a.does, Does::Page(p) if p == path))
        || BAR_PAGES.contains(&path)
        || FORMER_TABS.contains(&path)
}
