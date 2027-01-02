# Rule Set 19 parameters

The [Rule Set 19 guide](rule-19.md) describes how a validator checks a block. The release schedule supplies the limits for its [transactions](rule-19-operations.md) and the work the validator performs in that block.

**The protocol is still a draft.** Rule Set 19 in v0.31.18 took effect on the testnet at slot 110,880 on 22 December 2026 at 00:00 UTC. Each block retains the [rules in force at its slot](rule-19.md#which-rules-apply-to-a-block) when a validator replays it.

The [complete table](rule-19-parameters.json) records the value of each parameter, the first rule set to include it and the last to set its value. Of the 297 parameters in force, 245 retain their earlier values. Rule Set 19 introduces the 52 parameters below.

## Reading a value

A key identifies a parameter. The `Bytes` column gives the length of its value in the schedule. Each new value is an unsigned integer in big-endian order. Names ending in `Ms` use milliseconds. Names ending in `Bps` use basis points. One basis point is one part in 10,000.

The schedule encodes the key in two bytes, then the length in four bytes, then the value. For example, `reclaimItemsMax` limits one pass through the reclaim queue to 41 items. Its field is `08 04 00 00 00 02 00 29`.

- `08 04` identifies parameter `0x0804`.
- `00 00 00 02` gives the length of the value.
- `00 29` is the hexadecimal representation of 41.

A parameter key and an operation code have separate meanings. In a transaction, [`0x0804/1`](rule-19-operations.md#proxy-tdh) is the operation that sets a rating under a grant of proxy TDH.

The JSON table represents integers in `value` as decimal strings to preserve up to 128 bits of precision. It uses lowercase hexadecimal without a prefix for addresses and byte strings, and `true` or `false` for Booleans. A record contains a field for each component. For instance, `sectionCap.6` limits the number of transactions in a block, their total size in bytes and the work they require.

## Proposals and allowances

| Key | Name | Bytes | Value | Meaning |
| --- | --- | ---: | ---: | --- |
| `0x0643` | `networkSlowNum` | 2 | 1 | Numerator of the approval threshold for delayed execution |
| `0x0644` | `networkSlowDen` | 2 | 2 | Denominator of the approval threshold for delayed execution |
| `0x0645` | `networkDelayMs` | 8 | 604,800,000 | Delay from the request that starts the wait, 7 days |
| `0x0646` | `networkProposeBps` | 2 | 1 | Minimum active weight to propose, 1 basis point of the weight after excluding first-day accounts |
| `0x0654` | `maxAllowanceMs` | 8 | 31,536,000,000 | Maximum lifetime of a currency allowance, 365 days |

A [network proposal](../crates/chain-exec/src/handlers/network/operations.rs) records the roster and its weights when it opens. Let `W` be the total weight, `F` the weight of first-day accounts and `X` the active weight. The proposer needs active weight of at least one basis point of `W − F`. If `W − F` is zero, no proposal can open.

The approval thresholds use the larger of `X` and `(W − F) / 2`. Let `B` denote that value. The validator [compares products of integers](rule-19.md#how-much-weight-does-a-decision-need) to avoid rounding either threshold.

- Approval weight above `2B / 3` permits immediate execution.
- Approval weight above `B / 2` and at most `2B / 3` lets an execution request start a seven-day wait. A later request can execute the proposal once the delay has elapsed and the approvals still qualify.
- Approval weight at or below `B / 2` is insufficient.

For `W = 1,200`, `F = 200` and `X = 600`, the thresholds use `B = 600`. An approval weight of 300 falls short. At 301 the request can start the wait. At 400 the delay still applies. At 401 the proposal can run immediately, even during the wait. The request must precede expiry, and the action must pass its own checks.

A [currency allowance](../crates/chain-exec/src/handlers/r19_assets.rs) lets a spender transfer up to a limit before expiry. Increasing an active allowance adds to that limit. It preserves the amount already spent and cannot extend the expiry.

## Payment deadlines

| Key | Name | Bytes | Value | Meaning |
| --- | --- | ---: | ---: | --- |
| `0x0803` | `deadlineWorkBps` | 2 | 3,000 | Share of system work for deposit deadlines, 30% |
| `0x0804` | `reclaimItemsMax` | 2 | 41 | Maximum items in a block’s reclaim pass |
| `0x0b6f` | `gapMinMs` | 8 | 300,000 | Minimum gap excluded from the payment clock, 5 minutes |

For [AI payments](rule-19-operations.md#ai-providers-and-payments), the [payment clock](../crates/chain-exec/src/halt_clock.rs) counts the empty slots between a parent block and its child. When both blocks use Rule Set 19 and the gap reaches five minutes, the clock excludes the entire gap from elapsed payment time.

Nine empty slots last 270 seconds. All 270 count toward settlement of a channel. Ten empty slots last 300 seconds. The payment clock excludes all 300. A gap from a Rule Set 18 parent to a Rule Set 19 child does not qualify.

The adjustment applies to channel settlement and deposit withdrawal. A [ticket](../crates/chain-exec/src/handlers/ai_payments/deposits.rs) still expires at its stated block time. A gap does not extend the time available to redeem it.

The transaction section has a budget of 20,000,000 units of work per block. `systemWorkBps` assigns 10% of that amount to system work. Of those 2,000,000 units, the deposit deadline queue can use up to 30%. Its budget is the smaller of 600,000 units and the remaining system budget.

The [queue](../crates/chain-state/src/queue.rs) processes the first due item even if its cost exceeds the budget. It then stops before any further item would put it over budget. The reclaim pass for channels, tickets and Champion records has a separate limit of 41 items.

## Standing payments and storage

| Key | Name | Bytes | Value | Meaning |
| --- | --- | ---: | ---: | --- |
| `0x0d01` | `standingMaxSeats` | 2 | 64 | Maximum seats per standing payment |
| `0x0d02` | `standingMinDays` | 2 | 7 | Minimum number of days covered by the deposit |
| `0x0d03` | `standingNoticeDays` | 2 | 1 | Base notice period in days |
| `0x0d04` | `standingNoticeMaxDays` | 2 | 7 | Maximum notice period in days |
| `0x0d05` | `standingNoticeBytesPerDay` | 8 | 68,719,476,736 | Bytes per additional day of notice, 64 GiB |
| `0x0d06` | `standingClaimWindowDays` | 2 | 30 | Full days between the last payment day and scheduled cleanup |
| `0x0d09` | `standingMaxNodes` | 1 | 16 | Maximum nodes in the tree of eligibility conditions |
| `0x0d0a` | `standingWindowDays` | 1 | 1 | Initial application window in days, through the start day |
| `0x0d0b` | `standingSwapDays` | 1 | 2 | Length of the seat exchange window in days |
| `0x0d0c` | `maxParticipants` | 2 | 4,096 | Maximum participants on the list, separate from the seat count |
| `0x0d0d` | `storeAuditDays` | 1 | 14 | Maximum audit interval in days |
| `0x0d0e` | `storeJoinOpenings` | 1 | 2 | Segments to open in a proof of storage when joining |
| `0x0d0f` | `storeAuditOpenings` | 1 | 1 | Segments to open in an audit proof |
| `0x0d11` | `storeSeedKeepDays` | 2 | 64 | Maximum days of missing seeds a block can supply |
| `0x0d12` | `storeMinBytes` | 8 | 1,048,576 | Minimum store size in bytes, 1 MiB |
| `0x0d13` | `storeMaxBytes` | 8 | 2,199,023,255,552 | Maximum store size in bytes, 2 TiB |
| `0x0d14` | `storeMoveMinDays` | 1 | 1 | Minimum interval in days between versions of a store |
| `0x0d16` | `maxAttesters` | 1 | 16 | Maximum attesters for a standing payment |
| `0x0d17` | `storeRevealShareBps` | 2 | 1,000 | Share of store segments used to limit openings, 10% |
| `0x0d18` | `standingSeedLeadMs` | 8 | 7,200,000 | Scheduled lead time for a daily seed, 2 hours |

A standing payment sets a daily rate for each of a fixed number of seats. The [transaction checks](../crates/chain-tx/src/standing.rs) require a deposit of at least `rate × seats × 7`. For five seats at 12 units per day, the minimum deposit is 420 units. A deposit of 479 units funds seven full days and leaves 59 units for a later top-up or refund.

The [payment handler](../crates/chain-exec/src/handlers/standing.rs) calculates notice from the largest retained version of the attached store. The validator keeps up to three versions. Each complete 64 GiB adds one day to the base day, up to seven days in total. Notice keeps the payment open through at least its seventh funded day and never extends it beyond the last funded day.

Cleanup is due after 30 full days following the last payment day. Claims can have shorter deadlines. For arrangements without fixed seats, mode 2 accepts only the current day. Mode 3 accepts the current day or any of the previous six. Mode 4 accepts the previous seven days, excluding the current day.

An opening in a [storage proof](../crates/chain-exec/src/handlers/standing/storage.rs) supplies a 64-byte segment and the path that connects it to the recorded root. The validator checks the requested segments against the file version in effect for the day of the proof.

The client checks the standing payment parameters against fixed values in [`Rules::joint_19`](../crates/chain-tx/src/rules.rs). Several handlers use the same constants directly. For example, the schedule records a two-hour seed lead. [Seed processing](../crates/chain-exec/src/handlers/standing/seeds.rs) derives a missing seed from the parent block’s randomness and the day it covers. The lead time alone does not determine when a seed is available.

## Pools and orders

| Key | Name | Bytes | Value | Meaning |
| --- | --- | ---: | ---: | --- |
| `0x1007` | `poolCreateFee` | 16 | 0 | Additional fee to create a pool |
| `0x1009` | `minLiquidity` | 8 | 1,000 | Shares permanently locked at pool creation |
| `0x1027` | `maxBatchFills` | 1 | 16 | Maximum orders in a batch of fills |

The [pool creation handler](../crates/chain-exec/src/handlers/pool.rs) takes the integer square root of the product of the initial deposits. That number of shares must exceed the 1,000 shares the pool locks permanently. Deposits of 4,000 and 9,000 in the smallest units of each asset produce 6,000 shares. The pool locks 1,000 and credits the provider with 5,000.

The additional fee for creating a pool is zero. The ordinary transaction fee still applies. The batch limit governs [orders for editions](rule-19-operations.md#art-assets-and-markets).

A [`POOL_SWAP`](rule-19-operations.md#liquidity-pools) holds its input during transaction execution. After the block’s last transaction, the [clearing step](../crates/chain-exec/src/handlers/pool.rs) processes pools in order of their first held swap. Let `x` and `y` be the pool balances less the held inputs, and let `g = 10,000 − feeBps`. The validator sorts each side by increasing `minOut / amountIn`, then by increasing `amountIn`, breaking ties by the lowest big-endian value of [`H`](../crates/chain-tx/src/hash.rs)`("6529.SwapDraw.v1", mix, poolId, trader)`. Here `mix` is the RANDAO mix after the block’s reveal and `trader` is the trader’s address zero-padded on the left to 32 bytes.

Starting with accepted input totals `a = 0` and `b = 0`, the validator makes four passes: `assetA`, `assetB`, `assetA`, then `assetB`. It skips accepted swaps and tests each remaining swap at the totals that include its input. The candidate must meet its `minOut` at those totals; if an accepted swap sorts after it on that side, the last such swap must also meet its `minOut` at those totals. The totals update only on acceptance.

Let `X = 10,000 × x + g × a` and `Y = 10,000 × y + g × b`. Each taken swap of `a_i` on `assetA` receives `floor(a_i × g × Y / (X × 10,000))` of `assetB`. Each taken swap of `b_j` on `assetB` receives `floor(b_j × g × X / (Y × 10,000))` of `assetA`. Untaken swaps recover their full input. Every formula uses each asset’s smallest units.

For example, suppose both assets have 18 decimal places and each reserve starts at 100 whole units. One trader swaps 1 unit of `assetA` and another swaps 1 unit of `assetB`, each with `minOut` set to one smallest unit. At 30 basis points, `X = Y`, so each trader receives 0.997 units and each reserve ends at 100.003 units.

## Works and rights

| Key | Name | Bytes | Value | Meaning |
| --- | --- | ---: | ---: | --- |
| `0x1030` | `maxMachineStates` | 1 | 16 | Maximum states in a work’s state machine |
| `0x1031` | `maxMachineTransitions` | 1 | 32 | Maximum transitions in that state machine |
| `0x1032` | `maxScriptBytes` | 4 | 24,576 | Maximum script size in bytes, 24 KiB |
| `0x1033` | `maxLibraryBytes` | 4 | 2,097,152 | Maximum library size in bytes, 2 MiB |
| `0x1034` | `maxScriptDeps` | 1 | 8 | Maximum dependencies per script |
| `0x1035` | `maxAttestBodyBytes` | 2 | 1,024 | Maximum attestation body size in bytes, 1 KiB |
| `0x1036` | `maxAttestSlots` | 1 | 16 | Maximum slots in an attestation list |
| `0x1039` | `maxMirrors` | 1 | 8 | Maximum mirrors per work, up to four from holders and four from creators and conservators combined |
| `0x103b` | `endowDrawBps` | 2 | 1,000 | Maximum share of the endowment balance per holder draw, 10% |
| `0x103c` | `endowDrawGapMs` | 8 | 2,592,000,000 | Minimum interval between holder draws on the work, 30 days |
| `0x103d` | `endowHolderAgeMs` | 8 | 7,776,000,000 | Minimum time since the wallet’s average acquisition of the work, 90 days |
| `0x1040` | `maxGrantsPerUnit` | 1 | 8 | Maximum rights grants per unit |
| `0x1041` | `maxGrantMs` | 8 | 157,680,000,000 | Maximum duration of a rights grant, 1,825 days |
| `0x1042` | `maxLockMs` | 8 | 126,230,400,000 | Maximum duration of a lock, 1,461 days |
| `0x1048` | `maxSlotsPerWork` | 1 | 8 | Maximum composition slots per work |
| `0x1049` | `maxRecipesPerWork` | 1 | 16 | Maximum recipes per work |
| `0x104a` | `maxRecipeInputs` | 1 | 8 | Maximum inputs per recipe |
| `0x104b` | `maxRecipeOutputs` | 1 | 4 | Maximum outputs per recipe |
| `0x104d` | `maxCitations` | 1 | 8 | Maximum citations per transaction |
| `0x1068` | `maxSetMembers` | 1 | 16 | Maximum members in an attestor set |
| `0x1069` | `custodyMaxMs` | 8 | 34,560,000,000 | Maximum custody term, 400 days |

The [work decoder](../crates/chain-tx/src/nft_works.rs) checks the declared sizes of scripts and libraries. A transaction still has to fit within 4,096 bytes. The [rights decoder](../crates/chain-tx/src/nft_rights.rs) checks the structure of a recipe. The validator checks current ownership and restrictions when it [applies a grant](../crates/chain-exec/src/handlers/nft_rights/book.rs).

A work’s endowment can reimburse the cost of preservation. Every draw must fit within the balance and the unpaid cost on the matching storage receipt. The [limits for holders](../crates/chain-exec/src/handlers/nft/works/care.rs) add three conditions when a wallet claims as a holder.

- The wallet must hold the work. At least 90 days must have elapsed since its average acquisition time for that work.
- At least 30 days must separate consecutive holder draws on the work.
- A draw can use at most 10% of the current balance, rounded down to whole units. A balance of 999 units limits the draw to 99 units.

Creators and authorized conservators can claim in their own roles. The holder-specific limits do not apply to those claims.

## Checking the tables

The first 19 entries of the [release schedule](../crates/chain-node/release/schedule.bin) provide the ordered keys and values for this rule set. The [parameter registry](../crates/chain-tx/src/params.rs) defines their names and types. The client has separate tests for [the schedule bytes](../crates/chain-node/tests/rule19_release_clock.rs) and [standing payments](../crates/chain-exec/src/handlers/standing/tests.rs), including refunds and changes to a store.

Run the [table check](../scripts/rule_parameters.py) with Python 3.10 or later from the repository root.

```text
python -I -B scripts/rule_parameters.py --check
```

The check also compares the first 20 entries with the [Rule Set 20 schedule](../crates/chain-node/release/schedule.prev.bin). Look for all three lines. An earlier table can pass even if a later check fails.

```text
Rule 19 matches 297 parameters and the table of changes.
Rule 20 matches 310 parameters and the table of changes.
Rule 21 matches 311 parameters and the table of changes.
```

For each rule set, the script checks the schedule digest, the complete JSON record and the keys, names, widths and values in the Markdown tables. It requires a description for every row. The examples and explanations require separate review against the implementation.

If the check fails, confirm the release and both schedules first. Run `python -I -B scripts/rule_parameters.py --write` to regenerate the JSON tables. It updates the files for [Rule Set 19](rule-19-parameters.json) and [Rule Set 20](rule-20-parameters.json). It also writes the [Rule Set 21 table](rule-21-parameters.json). The Markdown tables stay unchanged. Review the diff, compare any affected Markdown rows with the decoded entries and run the check again.
