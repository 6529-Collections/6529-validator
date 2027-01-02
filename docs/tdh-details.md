# How the validator calculates daily TDH

For a historical report, use the daily profile routes below. For a profile’s TDH with the wallets it owns at a particular read height, use the [identity route](#read-with-the-wallets-bound-at-another-height). Both use the validator’s profile-level calculation. A profile is a principal on the chain. A cluster is a group of wallets in the daily holdings calculation. A profile can hold wallets from several clusters.

## Read a finalized day

```http
GET /v1/tdh/days/{day}/profiles?limit=500
GET /v1/tdh/days/{day}/profiles/{principalId}
GET /v1/tdh/days/{day}/profiles/{principalId}/cards?limit=100
```

Use the numeric UTC day from `GET /v1/tdh` and a principal ID in the form `0x` followed by 64 hex digits. The daily profile routes use the state immediately after the block that applied that day, once the block is final. Later wallet changes, renames and merges cannot change that report. A node without that snapshot refuses the read.

The list includes every principal recorded at that block, including those with no bound wallets or zero credit. Each row in `data.rows` gives `principalId`, `handle` (null for none), `kind`, `status` and `tdh` as a decimal string. Rows follow ascending principal ID. `data.count` gives the number of profiles across all pages. The separate `/v1/tdh/days/{day}/identities` route lists clusters by cluster ID.

1. Save `data.snapshot` and `data.source` from the first page. The source includes the network, block height, root, slot, time in Unix milliseconds, both state roots, wallet root, wallet count and token root. The `read` stamp identifies this block. The node’s latest `read.headHeight` and `read.finalizedHeight` can advance between pages.
2. Pass the top-level `next` value as `after` until `next` is null. The cursor binds the daily sources and, for cards, the profile and selection. Repeat the same selection. The default profile page size is 500 and the maximum is 5,000. Card pages default to 100 and return at most 100. A limit of zero requests one row. The node caps larger limits and can shorten a page to fit its response budget.
3. Send `?snapshot={value}` with individual and bulk reads to require the same snapshot. You can also require its block with `height` and `root`. Only `at=finalized` is available. A mismatch returns 409. Do not append a page from a different snapshot to a partial report.

The profile response includes the bound `wallets` and `parts` described [below](#what-counts-toward-a-profile). Adding `parts[].creditedTdh` gives `tdh`. The fields `base`, `bonusTdh`, `roundingCents` and `rateE4` summarize the applicable calculations. When a split has no single profile calculation or a local record is missing, those four fields are null. `figuresUnavailable` gives the reason, `split_cluster` or `missing_details`. The exact contributions remain available.

`change` is today’s credit minus the same principal’s credit **with yesterday’s bindings at yesterday’s own finalized block**. For example, a profile that gained wallets between snapshots can move from 50 to 3,000 TDH. Its `change` is `"2950"` even if those wallets earned no additional TDH. Check `previousSource` for the earlier block and `previousDay` for its day. If the node lacks that consecutive snapshot, both are null. If the principal was absent then or the earlier snapshot is missing, `previousTdh` and `change` are null. An observed prior zero appears as `"0"`.

## Select cards

The cards route groups the profile’s credits by contract address and numeric token ID, in that order. Each row gives `contract`, `tokenId`, `creditedTdh` and `rateE4`. The validator adds the already rounded credits for matching cards from different groups. A held card with zero credit can appear. An unheld card contributes nothing and has no row.

```http
GET /v1/tdh/days/{day}/profiles/{principalId}/cards?cards=0x3333333333333333333333333333333333333333:1,0x3333333333333333333333333333333333333333:2
```

The example uses a fictional contract. Supply up to 100 comma-separated pairs before removing duplicates. A contract is a nonzero `0x` address with 40 hex digits. A token ID is an unsigned 256-bit decimal without leading zeros, or a `0x` word with 64 hex digits. Identical pairs count once, including equivalent decimal and hex IDs. Omit `cards` to include all cards.

The gateway limits the encoded query after `?` to 2,048 bytes. Some selections reach this limit before the node’s 100-pair limit. Count separators, `snapshot`, `after` and any other options. For example, ten 78-digit IDs with their addresses and percent-encoded colons and commas take 1,263 bytes including `cards=`. For a long list, page through the unfiltered cards and select locally. Alternatively, remove duplicates across the whole list, send smaller disjoint selections pinned to one snapshot and start a new page sequence for each selection.

`tdh` and `rateE4` describe the full profile. `selectedTdh`, `selectedRateE4` and `count` cover the selection across all pages. Count these totals once. Selecting cards does not change the original boost or rounding. This read can describe a proposed set of cards for a vote. The [decision rules](../crates/chain-tx/src/decision_ops.rs) reserve card-set credit. The [voting calculation](../crates/chain-exec/src/decisions/credit.rs) determines how much a voter can use.

If even one group is split, the protocol assigns a profile credit to the group as a whole. It gives no rule for distributing the last units among cards. The cards route returns 422 `split_cluster` even for a narrower selection. Inspect the profile’s `parts` for the exact group credit. Missing local card calculations return 503 `missing_details`. A calculation above 16,384 input token rows across the profile returns 413 `too_many_cards` before selection or paging.

For example, two wallets each hold the same three cards, with a base of 50 per card and a multiplier of 1.01. Each wallet separately gets 3 × 51 = 153 TDH. Together they get 3 × 101 = 303. A profile holding one of the wallets receives `floor(303 × 153 / 306)` = 151. Rounding each card’s share down separately would give 3 × 50 = 150. The [card tests](../crates/chain-node/src/engine/daily/cards/tests.rs) show the one-unit difference.

## Read with the wallets bound at another height

Ask for the total and its calculation in one read. The validator reports each contribution as it adds it to the profile’s TDH. Adding the `creditedTdh` amounts gives the exact reported total. Keep the read stamp, day, total and breakdown together.

```http
GET /v1/identities/{principalId}/tdh?breakdown=true
GET /v1/identities/{principalId}/tdh?day={day}&breakdown=true
```

This route uses the wallets bound at the requested height for **both** days. Asking for an earlier day alone cannot reproduce an earlier profile read. Use `height` while the node retains that view, or keep the original response. Its `change` measures movement for the same set of wallets. Before the first applied day the route returns zero TDH and a null day. With `breakdown=true` it also returns the bound wallets, null roots and an empty `parts` list. Omitting the option preserves the original response.

## What counts toward a profile

Each part follows one branch of the [calculation used for profile levels](../crates/chain-exec/src/ratings/cap.rs). The daily profile route returns the parts directly in `data`. On the identity route, `data.breakdown` holds the wallets, both applied roots and the parts.

| Kind | What the validator credits |
| --- | --- |
| `whole` | The profile holds every wallet in a cluster. Count the cluster’s TDH once, including its bonuses. |
| `split` | The profile holds some wallets in a cluster. Count the smaller of their own TDH and their proportional share of the cluster’s TDH, rounded down. A zero denominator gives a share of zero. |
| `wallet` | For clusters above 16 wallets, the rules count each bound wallet separately at its own TDH. |
| `missing` | A bound wallet has no entry for this day and contributes zero. |

For example, a cluster has 900 TDH. Its two wallets have 600 and 400 TDH individually. A profile that holds only the first wallet receives the smaller of 600 and `floor(900 × 600 / 1,000)`, which is 540. If a second cluster contributes 1,000, the profile total is 1,540. The response shows the member amounts, which wallets belong to the profile, the two sums, the rounded share and the final credit.

The daily earning rate describes the holdings in one calculation. A sale can reduce the total while the remaining cards continue to earn TDH. A split cluster’s rate and multiplier describe the original cluster. The protocol applies the split to its TDH and does not assign the profile a new multiplier.

## Inspect the original holdings

Each part can include the original calculation in `figures`. To inspect the tokens behind a whole or split cluster, use a member wallet and `scope=cluster`. Use `scope=wallet` for the wallet’s own calculation. Match the network, height, day, wallet root, token root and cluster ID to the profile read.

```http
GET /v1/tdh/days/{day}/details/{wallet}?scope=wallet
GET /v1/tdh/days/{day}/details/{wallet}?scope=cluster&limit=50
```

Use `next` as `after` until `next` is null. Each page repeats the record’s figures. Count them once. A page lists tokens in collection and token ID order. The default and maximum limit is 100. A limit of zero requests one row. The byte budget applies to rows before the node adds the repeated figures.

## Read the figures

The response includes the usual `read` stamp. Under `data`, the node returns `day`, `scope`, `wallet`, the cluster ID `cid`, `walletRoot`, `tokenRoot`, `figures` and `rows`. Amounts and fixed-point values use decimal strings.

| Field | Meaning |
| --- | --- |
| `figures.wallets`, `tokenCount`, `balance` | Wallets in this record, distinct eligible tokens held and copies held |
| `raw`, `base`, `tdh` | Holding days across copies, TDH before the boost and final TDH after rounding each token |
| `bonusTdh` | Final TDH minus the base, including the effects of rounding |
| `roundingCents` | Signed difference between 100 times final TDH and the sum of each applicable base times its multiplier in hundredths |
| `rateE4` | Daily earning rate in ten-thousandths of a TDH per day |
| `maxEdition` | Largest effective edition among eligible Memes, the numerator for the base rate |
| `boost.fullSets`, `completeSeasons`, `seasonIds` | Complete sets and the number and IDs of seasons that earned a bonus |
| `boost.gradients`, `countedGradients` | Distinct eligible Gradients held and the count after the cap |
| `boost.seasonsU`, `additionalSetsU`, `genesisU`, `nakamotoU`, `gradientsU` | Bonus contributions in millionths of the multiplier, before rounding |
| `boost.multiplierCents` | Final multiplier in hundredths, including the base of 100 |

Each token row identifies the collection, contract and token ID. It includes the balance, copies with positive holding days (`positiveCopies`), raw days, base, final TDH and daily rate. A newly acquired copy can count toward a set before it earns TDH.

The validator [rounds the base](../crates/tdh-core/src/arith.rs) per wallet and token with `floor((rateCents × raw + 50) / 100)`. For two one-day copies of the same token at 125 cents a day, one copy in each of two wallets yields a base of 1 + 1 = 2. Both copies in one wallet yield 3. A cluster [adds the wallet bases](../crates/tdh-core/src/holdings.rs) for each token before it applies its multiplier and rounds that token’s final credit. The signed rounding field describes this last step. Do not add it to the reported total.

For a Meme, `rateDenominator` is the effective edition. For Gradients and NextGen it is the count of minted token IDs in the relevant collection. The validator applies the collection’s rate rules and reports the result in `rateCents` per qualifying copy before the boost. For example, two qualifying copies at 125 cents with a multiplier of 110 earn `125 × 2 × 110 = 27500` units of `rateE4`, or 2.75 TDH per day.

## Availability and trust

The contribution list comes from the same applied data as the total. A missing finalized profile snapshot returns 503 `snapshot_unavailable`. A principal absent from a retained snapshot returns 404 `no_identity`. Unsupported, repeated or malformed query fields on daily profile reads return 400. Treat unavailable data as unknown. A returned zero is a valid result.

The node indexes each day asynchronously and keeps the two most recent [finalized profile snapshots](../crates/chain-node/src/engine/daily/profiles.rs) for reads. It can use an earlier record to calculate a delta without serving that earlier day as a page. After a restart, wait for the node to verify the saved records against finalized history. The index allows up to 500,000 profiles and 1,000,000 wallet bindings per day. If a day exceeds these limits or the node cannot recover it completely, it withholds the whole report. For a longer history, save complete pages and their sources.

If a day finalizes before its lists arrive, a running node retries when it receives the matching lists. It uses the original application state. If the previous day becomes available later, the new report adds the comparison and gets a different snapshot identifier. Restart paging from the first page if the node reports `snapshot_mismatch`. Matching local calculation details can become available later without changing the profile totals or the snapshot identifier.

In [frozen mode](../crates/node/src/chain_engine/frozen.rs), the node restores the available finalized profiles from a temporary copy of the data before it starts serving requests. It leaves the original files untouched. A newer day at the selected head remains unavailable until it finalizes and you make a new snapshot.

Only nodes in API mode keep intermediate token and bonus figures. The local calculation cache retains the two newest days computed, which can run ahead of finalization. A finalized snapshot can retain its own matching figures beyond that cache. The node can restore those records after a restart if it can verify them against the applied roots. A day received only from peers, an evicted record or a calculation too large to save can leave a node without figures. An exact profile report still shows the contribution list with null `figures` for affected parts.

The node checks the day’s wallet and token roots and compares the record’s final TDH with the applied leaf. The roots commit to the exported values. The profile index, card grouping, rate, bonus and rounding fields are derived explanations. The snapshot identifier helps readers keep pages together. None of these adds a new signed commitment or proves the calculation independently. For independent verification, replay the [calculation](../crates/tdh-core/src/scores.rs) against the same inputs and compare the [second implementation](../crates/tdh-b/src).

On the separate wallet details route a malformed scope or offset returns 400. A missing leaf or unavailable calculation returns 404. The node can return 503 while copying the current day.

## Run the checks

```sh
cargo test --locked --offline -p tdh-core -p tdh-b --lib --test vectors
cargo test --locked --offline -p chain-node --test daily_days
cargo test --locked --offline -p chain-node --lib -- profiles daily::cards
cargo test --locked --offline -p chain-api --lib
cargo test --locked --offline -p node --test chain_api_mode --test chain_api_frozen
cargo test --locked --offline -p chain-exec --lib
cargo build --locked --offline -p validator
```
