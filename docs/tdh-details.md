# How the validator calculates daily TDH

Use `GET /v1/identities/{principalId}/tdh` for a profile’s total and signed change. That read uses the wallets bound to the profile at the requested height. A sale, transfer or change in wallet membership can make the change negative even when the remaining holdings earn TDH.

Use the details route to see how a wallet or a group of wallets earned TDH at a daily cutoff. A group at the cutoff is called a cluster. A wallet and its cluster can earn different bonuses.

```http
GET /v1/tdh/days/{day}/details/{wallet}?scope=wallet
GET /v1/tdh/days/{day}/details/{wallet}?scope=cluster&principal={principalId}&limit=50
```

## Read a profile

1. Read the profile’s TDH at the finalized height. Keep the network, height, day and total. Use the returned day even if the next UTC day has started.
2. Choose a wallet from that profile and request the same day with `scope=cluster` and `principal`. The node checks that the cluster contains exactly the wallets bound to the principal at the read. It also checks that the chain counts the cluster as a unit.
3. Compare the read stamps, principal, day and total. If the height moved, retry at a common height. If the wallet sets differ or the profile spans multiple clusters, keep the profile total and omit its breakdown. Adding the wallets’ earnings can miss a bonus that only the cluster earns.
4. Use the response’s `next` value as `after` until `next` is null. Keep the same day, scope, wallet, principal and roots across pages. Each page repeats the whole record’s figures. Count them once.

For a historical cluster, omit `principal`. For an individual wallet, use `scope=wallet` without a principal. The route returns up to 100 tokens per page, ordered by collection and token ID. The offset counts tokens already returned.

## Read the figures

The response includes the usual `read` stamp. Under `data`, the node returns `day`, `scope`, `wallet`, the cluster ID `cid`, the checked `principalId` or null, `walletRoot`, `tokenRoot`, `figures` and `rows`. Amounts and fixed-point values use decimal strings.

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

Only nodes in API mode keep these figures. They retain the two most recent days they computed in memory. A restart clears the figures. A day received from peers alone lacks the calculation inputs. A node can have a valid total without the details.

The node checks the day’s wallet and token roots and compares the record’s final TDH with the applied leaf. The roots commit to the exported values. They do not authenticate the intermediate rates or bonus components individually. For independent verification, replay the [calculation](../crates/tdh-core/src/scores.rs) against the same inputs and compare the [second implementation](../crates/tdh-b/src).

A malformed scope or offset returns 400. A missing leaf, unavailable calculation or incompatible profile returns 404. The node can return 503 while copying the current day. Treat unavailable figures as unknown. A returned zero is a valid result.

## Run the checks

```sh
cargo test --locked --offline -p tdh-core -p tdh-b --lib --test vectors
cargo test --locked --offline -p chain-node --test daily_days
cargo test --locked --offline -p chain-api --lib
cargo build --locked --offline -p validator
```
