// The pages that act as this computer's identity on the 6529 chain: its
// money, its identity, its transactions and what waits for them, the
// cosigning and rules pages, 6529 AI's providers and models, escrows, held
// payments, sponsors, created assets, NFTs, the waves' results, the market
// and the computer's own chain authorization (/keys/chain). Where the
// identity switch picks another identity, each says which one it shows
// (family.js chainNote), as Account and Identity do. The wallet pages aren't
// among them: each identity's own wallets follow the switch, and so do the
// 6529-wallet parts of these pages, as the note says.
import { SEND_PATH } from "./transactions.js";
import { HISTORY_PATH } from "./txhistory.js";
import { WAITING_PATH } from "./waiting.js";
import { CANCEL_PATH } from "./txcancel.js";
import { isSignPath } from "./cosign.js";
import { isRulesPath } from "./rules.js";
import { isProviderPath } from "./providers.js";
import { isModelPath } from "./models.js";
import { isEscrowPath } from "./escrow.js";
import { isHeldPath } from "./held.js";
import { isSponsorPath } from "./sponsor.js";
import { isAssetPath } from "./assets.js";
import { isNftPath } from "./nft.js";
import { isWavesPath } from "./settle.js";
import { isMarketPath } from "./market.js";

// Account (and /awards, its old address, with its send pages) and Identity.
const ACCOUNT_AND_IDENTITY = /^\/(account|awards(\/send(\/0x[0-9a-fA-F]{1,64})?)?|identity(\/.*)?)$/;
const TRANSACTIONS = ["/transactions", SEND_PATH, HISTORY_PATH, WAITING_PATH, CANCEL_PATH, "/keys/chain"];
const OTHERS = [isSignPath, isRulesPath, isProviderPath, isModelPath, isEscrowPath, isHeldPath, isSponsorPath, isAssetPath, isNftPath, isWavesPath, isMarketPath];

export function onChainIdentity(path) {
  const p = String(path || "");
  return ACCOUNT_AND_IDENTITY.test(p) || TRANSACTIONS.includes(p) || OTHERS.some((is) => is(p));
}
