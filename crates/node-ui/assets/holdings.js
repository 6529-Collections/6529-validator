// What an identity holds (0.29.0, from rule version 7): addresses hold
// $fake6529, and an identity holds what its wallets hold. The node gives
// it as GET /api/v1/chain/account/{identity}'s `holdings`: { total,
// identity, wallets: [{ address, amount }] }, `identity` being what is
// left in the identity itself. Account shows the total as "Your balance"
// with each wallet's part under it (account.js, awards.js), and
// Transactions offers moving what is left to a wallet (transactions.js).
// Under rule version 6 the page is as it was. Whether this wallet has an
// identity at all is read here too, under either rule: Transactions offers
// Create an identity only to a wallet without one.

import { units, amount, centsText, rulesV7, UNDER_A_CENT } from "./chain.js";
import { getJson } from "./lib.js";
import { myWallet } from "./chainauth.js";
import { ID_API } from "./identity.js";

// Whether an identity holds what its wallets hold: rule version 7 or
// later, by chain.js rulesV7, the one place the pages ask.
export const identityHolds = (S) => rulesV7(S && S.chain);

const lc = (x) => String(x == null ? "" : x).toLowerCase();
const CENT = 10n ** 16n;
// what is left in the identity, when it is above 0 and under a cent (chain.js)
export { UNDER_A_CENT };

// The reads, as app.js refresh asks them (`get(name, path, ms, apply,
// onErr)`): this validator's wallet (GET chain/me, where the page hasn't
// read it), its identity, then, under the rule only, that identity's
// account. The first time, each step asks the next at once
// (`fetchJson`, lib.js getJson), so the figures come in one refresh.
// `changed()` when what the page shows moves, so it is drawn again.
export function holdingsReads(S, get, changed = () => {}, fetchJson = getJson) {
  const v7 = identityHolds(S);
  const byWallet = (w) => `${ID_API}/identities/by-wallet/${lc(w)}?at=head`;
  const accountOf = (p) => `/api/v1/chain/account/${p}`;
  // each answer into S.hold, for the wallet it was asked for
  const H = () => {
    const w = lc(myWallet(S));
    if (!S.hold || S.hold.for !== w) S.hold = { for: w };
    return S.hold;
  };
  const seen = () => JSON.stringify(S.hold ? [S.hold.principal, S.hold.holdings, S.hold.identity ? [S.hold.identity.rep, S.hold.identity.nic] : null] : null);
  const was = seen();
  const after = () => { if (seen() !== was) changed(); };
  const gotAccount = (v) => { H().holdings = v && v.holdings ? v.holdings : null; after(); };
  const noAccount = (e) => { if (e && e.status === 404) { H().holdings = null; after(); } };
  const gotIdentity = (first) => (v) => {
    const h = H();
    h.principal = v && v.data && v.data.principalId ? v.data.principalId : null;
    // and the read itself, for whether anyone rated it (txhistory.js)
    h.identity = h.principal ? v.data : null;
    after();
    return first && v7 && h.principal ? fetchJson(accountOf(h.principal)).then(gotAccount, noAccount) : null;
  };
  const noIdentity = (e) => { if (e && e.status === 404) { const h = H(); h.principal = null; h.identity = null; h.holdings = null; after(); } };
  const w = myWallet(S);
  if (!w) {
    if (S.chainMe === undefined) get("chainMe", "/api/v1/chain/me", 60000, (v) => { S.chainMe = v; const wl = myWallet(S); return wl ? fetchJson(byWallet(wl)).then(gotIdentity(true), noIdentity) : null; }, (e) => { if (e && e.status === 404) S.chainMe = null; });
    return;
  }
  const h = H();
  const first = h.principal === undefined;
  get("hold:id", byWallet(w), 30000, gotIdentity(first), noIdentity);
  if (v7 && h.principal) get("hold:account", accountOf(h.principal), 15000, gotAccount, noAccount);
}

// This validator's wallet's identity: its principal, null for none, or
// undefined while unknown. Read here (holdingsReads), or by Identity when
// it was open (identity.js, S.idv) for the same wallet.
export function identityOf(S) {
  const w = lc(myWallet(S));
  if (!w) return undefined;
  if (S.hold && S.hold.for === w && S.hold.principal !== undefined) return S.hold.principal;
  const I = S.idv;
  if (I && I.mine !== undefined && I.mineFor === w) return I.mine ? I.mine.principalId : null;
  return undefined;
}

// What the page shows of it: the total, each wallet's part and what is
// left in the identity, each to the cent, rounded down. The total is the
// sum of the parts as shown, so the list adds up as it reads, whenever the
// node's parts add up to its total (else the node's total, rounded down).
// A leftover under a cent, which adds no cent to the total, says so
// ("under 0.01"), never 0.00 and never a figure the total leaves out.
// null: not under the rule, or not read (yet), or no identity.
export function holdingsShown(S) {
  if (!identityHolds(S) || !S.hold || !S.hold.holdings) return null;
  const h = S.hold.holdings;
  try {
    const ws = (h.wallets || []).map((x) => ({ address: lc(x.address), units: units(x.amount) }));
    const left = units(h.identity == null ? "0" : h.identity), total = units(h.total);
    const exact = ws.reduce((s, x) => s + x.units, left) === total;
    const cents = ws.reduce((s, x) => s + x.units / CENT, left / CENT);
    return {
      total: exact ? centsText(cents) : amount(h.total),
      wallets: ws.map((x) => ({ address: x.address, text: centsText(x.units / CENT) })),
      left: left > 0n ? (left < CENT ? UNDER_A_CENT : centsText(left / CENT)) : null,
      leftUnits: left,
    };
  } catch (_) {
    return null;
  }
}

// What is left in the identity itself, in base units: null while unknown.
export const leftInIdentity = (S) => { const x = holdingsShown(S); return x ? x.leftUnits : null; };
