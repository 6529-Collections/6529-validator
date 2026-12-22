// The word budgets of docs/ui-words.md, checked on one render's counts
// (shots.mjs --words, WORDS_OF): a list of problems that fail the run.
// Standard library only; budgets.test.mjs holds it to the page's rules.
//
// The exceptions docs/ui-words.md names:
// - Settings has each row's budget instead of the page's;
// - Network has 240 words for its whole page: a page of figures, and the
//   lead line of Validators by version is 6529's own words; its answer,
//   first screens and the rest keep every page's budgets;
// - Help (/help, /help/<topic>) is the long form, where the validator is
//   explained, so only its How?s are held to theirs;
// - a view that opens folds (act openhow, openways, openfolds, netopen,
//   ownservers, toropts, served, torreport, maketor, phoneopen: the box for
//   the phone's wallet address) or a confirmation (direct, resume) shows what a holder
//   opened, so its answer, first screen and page aren't the closed page's;
// - rows of data (data-words="data": a table's rows, a calendar's days)
//   are counted apart by WORDS_OF, as `data`, so they are in none of these;
// - the named notices in EXEMPT, marked data-words-exempt="<name>", while
//   their own day says they apply (WORDS_OF counts them apart, as
//   `exempt[name]`, only while data-today is before data-until).

export const BUDGET = { answer: 40, setupAnswer: 70, first1440: 120, first390: 90, page: 160, networkPage: 240, headline: 8, lede: 20, how: 35 };
// The one-off notices allowed over a budget, by name, and why.
export const EXEMPT = {
  // the network D168 (rc.9): Today's line before the day signed TDH starts,
  // shown for the two days before it so no holder is surprised that day.
  "switch-notice": "Today's line before the day signed TDH starts (D168)",
  // rc.10: the Network page's line under the validators while a release
  // chip may lag (this computer updated since its last report, or the list
  // shows more than one release); data-until is the day after its day.
  "release-line": "Network's line on where release chips come from, while one may lag",
};
const OPENS = /\b(openhow|openways|openfolds|netopen|ownservers|direct|resume|toropts|served|torreport|maketor|phoneopen)\b/;

export function budgetProblems(path, width, o, w) {
  if (!w) return [];
  const p = path.replace(/[?#].*$/, "");
  const out = [];
  // A named notice's words, while it applies, are not the screen's.
  const ex = Object.entries(w.exempt || {}).filter(([k]) => Object.prototype.hasOwnProperty.call(EXEMPT, k)).map(([, v]) => v);
  const less = (k) => ex.reduce((a, v) => a + (v[k] || 0), 0);
  w = { ...w, answer: w.answer - less("answer"), first: w.first - less("first"), page: w.page - less("page") };
  const over = (what, n, max) => { if (n > max) out.push(`W ${what}: ${n} words, budget ${max}`); };
  for (const x of w.hows || []) over(`How? "${String(x.summary).trim()}"`, x.words, BUDGET.how);
  if (/^\/help(\/|$)/.test(p)) return out;
  over("headline", w.headline, BUDGET.headline);
  over("lede", w.lede, BUDGET.lede);
  if (OPENS.test((o && o.act) || "")) return out;
  over("answer", w.answer, /^\/setup\//.test(p) ? BUDGET.setupAnswer : BUDGET.answer);
  if (width === 1440) over("first screen", w.first, BUDGET.first1440);
  if (width === 390) over("first screen", w.first, BUDGET.first390);
  if (/^\/network(\/|$)/.test(p)) over("page", w.page, BUDGET.networkPage);
  else if (!/^\/settings(\/|$)/.test(p)) over("page", w.page, BUDGET.page);
  return out;
}
