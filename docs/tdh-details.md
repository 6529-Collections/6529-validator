# How the validator calculates daily TDH

Ask for the total and its calculation in one read. The validator reports each contribution as it adds it to the profile’s TDH. Adding the `creditedTdh` amounts gives the exact reported total. Keep the read stamp, day, total and breakdown together.

```http
GET /v1/identities/{principalId}/tdh?breakdown=true
GET /v1/identities/{principalId}/tdh?day={day}&breakdown=true
```

## What counts toward a profile

The daily calculation assigns TDH to wallets and groups of wallets called clusters. The profile read uses the wallets bound to the principal at the requested height. If those bindings change, the profile total can change even while the daily figures stay fixed. An earlier day alone cannot reproduce an earlier profile read. Use the original height while the node retains it, or keep the original response.

The response includes the principal, applied day, total and signed change. The `breakdown` field adds the bound wallets, both applied roots and a list of `parts`. Each part follows one branch of the [calculation used for profile levels](../crates/chain-exec/src/ratings/cap.rs).

| Kind | What the validator credits |
| --- | --- |
| `whole` | The profile holds every wallet in a cluster. Count the cluster’s TDH once, including its bonuses. |
| `split` | The profile holds some wallets in a cluster. Count the smaller of their own TDH and their proportional share of the cluster’s TDH, rounded down. A zero denominator gives a share of zero. |
| `wallet` | For clusters above 16 wallets, the rules count each bound wallet separately at its own TDH. |
| `missing` | A bound wallet has no entry for this day and contributes zero. |

For example, a cluster has 900 TDH. Its two wallets have 600 and 400 TDH individually. A profile that holds only the first wallet receives the smaller of 600 and `floor(900 × 600 / 1,000)`, which is 540. If a second cluster contributes 1,000, the profile total is 1,540. The response shows the member amounts, which wallets belong to the profile, the two sums, the rounded share and the final credit.

The signed `change` compares two days using the same bound wallets at the read height. The daily earning rate describes the holdings in one calculation. A sale can reduce the total while the remaining cards continue to earn TDH. A split cluster’s rate and multiplier describe the original cluster. The protocol applies the split to its TDH and does not assign the profile a new multiplier.

When the next daily result is late, display the last applied day with its own calculation. Before the first applied day, the total is zero and the day is null. The default response without `breakdown=true` keeps its existing shape.

## Inspect the original holdings

Each part can include the original calculation in `figures`. To inspect the tokens behind a whole or split cluster, use a member wallet and `scope=cluster`. Use `scope=wallet` for the wallet’s own calculation. Match the network, height, day, wallet root, token root and cluster ID to the profile read.

```http
GET /v1/tdh/days/{day}/details/{wallet}?scope=wallet
GET /v1/tdh/days/{day}/details/{wallet}?scope=cluster&limit=50
```

Use `next` as `after` until `next` is null. Each page repeats the record’s figures. Count them once. A page lists up to 100 tokens in collection and token ID order.

## Read the figures

The response includes the usual `read` stamp. Under `data`, the node returns `day`, `scope`, `wallet`, the cluster ID `cid`, `walletRoot`, `tokenRoot`, `figures` and `rows`. Amounts and fixed-point values use decimal strings.

| Field | Meaning |
| --- | --- |
| `figures.wallets`, `tokenCount`, `balance` | Wallets in this record, distinct eligible tokens held and copies held |
| `raw`, `base`, `tdh` | Holding days across copies, TDH before the boost and final TDH after rounding each token |
| `rateE4` | Daily earning rate in ten-thousandths of a TDH per day |
| `maxEdition` | Largest effective edition among eligible Memes, the numerator for the base rate |
| `boost.fullSets`, `completeSeasons`, `seasonIds` | Complete sets and the number and IDs of seasons that earned a bonus |
| `boost.gradients`, `countedGradients` | Distinct eligible Gradients held and the count after the cap |
| `boost.seasonsU`, `additionalSetsU`, `genesisU`, `nakamotoU`, `gradientsU` | Bonus contributions in millionths of the multiplier, before rounding |
| `boost.multiplierCents` | Final multiplier in hundredths, including the base of 100 |

Each token row identifies the collection, contract and token ID. It includes the balance, copies with positive holding days (`positiveCopies`), raw days, base, final TDH and daily rate. A newly acquired copy can count toward a set before it earns TDH.

For a Meme, `rateDenominator` is the effective edition. For Gradients and NextGen it is the count of minted token IDs in the relevant collection. The validator applies the collection’s rate rules and reports the result in `rateCents` per qualifying copy before the boost. For example, two qualifying copies at 125 cents with a multiplier of 110 earn `125 × 2 × 110 = 27500` units of `rateE4`, or 2.75 TDH per day.

## Availability and trust

The contribution list comes from the same applied data as the total. Only nodes in API mode keep intermediate token and bonus figures. They retain the two most recent days they computed in memory. A restart clears the figures. A day received from peers alone lacks the calculation inputs. If those records are unavailable, the profile still returns its exact contribution list with null `figures` for the affected parts.

The node checks the day’s wallet and token roots and compares the record’s final TDH with the applied leaf. The roots commit to the exported values. They do not authenticate the intermediate rates or bonus components individually. For independent verification, replay the [calculation](../crates/tdh-core/src/scores.rs) against the same inputs and compare the [second implementation](../crates/tdh-b/src).

A malformed scope or offset returns 400. The separate token route returns 404 for a missing leaf or unavailable calculation. The node can return 503 while copying the current day. Treat unavailable figures as unknown. A returned zero is a valid result.

## Run the checks

```sh
cargo test --locked --offline -p tdh-core -p tdh-b --lib --test vectors
cargo test --locked --offline -p chain-node --test daily_days
cargo test --locked --offline -p chain-api --lib
cargo test --locked --offline -p chain-exec --lib
cargo build --locked --offline -p validator
```
