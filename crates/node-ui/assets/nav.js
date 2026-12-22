// The page's nine tabs and the ≡ list's actions, in their order
// (9 Nov 2026; Chain and Account in Certificate's place, 14 Nov;
// Transactions after Identity, 29 Nov; Wallet right after Balance, 1 Dec;
// Identity and Wallet one page and one tab, 5 Dec): the same
// list as src/nav.rs, which the 6529 Validator app's own screens use too.
// A test (tests/nav.rs) holds the two equal: change both together.

// The tabs, left to right: the page each opens, its name (the `on` a
// screen marks it with) and its label. The Certificate is Today's now,
// and /certificate still opens it.
export const TABS = [
  { route: "/", key: "home", label: "Today" },
  { route: "/chain", key: "chain", label: "Chain" },
  { route: "/account", key: "account", label: "Balance" },
  { route: "/identity", key: "identity", label: "Identity" },
  { route: "/transactions", key: "transactions", label: "Transactions" },
  { route: "/network", key: "network", label: "Network" },
  { route: "/keys", key: "keys", label: "Keys" },
  { route: "/history", key: "history", label: "History" },
  { route: "/settings", key: "settings", label: "Settings" },
];

// The holder's own balance page's name (29 Nov: "Balance"):
// every title, button and line that names the page reads it here, so a
// new name is this tab's label alone (and src/nav.rs's, which a test
// holds equal).
export const BALANCE_TAB = TABS.find((t) => t.key === "account").label;

// The ≡ list's actions, top to bottom: a page of the validator's, or a
// word to the app (only its window shows those).
export const ACTIONS = [
  { key: "help", label: "Help", page: "/help" },
  { key: "tdh", label: "How TDH is computed", page: "/help/tdh" },
  { key: "browser", label: "Open in your browser", app: "browser" },
  { key: "log", label: "Show the log", app: "show-log" },
  { key: "report", label: "Report a problem", app: "report-problem" },
];

// Quit, last, after a line of its own: it closes the app and leaves the
// validator service running.
export const QUIT = { key: "quit", label: "Quit", app: "quit" };
export const QUIT_TITLE = "The validator service keeps running.";
