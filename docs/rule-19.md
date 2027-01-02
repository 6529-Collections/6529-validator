# Rule Set 19

Rule Set 19 defines the execution and consensus rules that
6529 Validator `0.31.18` applies on the testnet from slot 110,880.

Network organizations define their own policies for membership,
delegation and collective decisions within the rules of the protocol.
A validator can determine whether an organization authorized an action
from the transaction and the state of the chain at the point of
execution. Validators reach consensus on the order of transactions
and the resulting state.

The protocol is still a draft. We will publish the blockchain design
and protocol specification separately.

| Area | What the validator checks |
| --- | --- |
| [Execution](#execution) | Operation version, authorization, resource limits and the resulting state |
| [Network organizations](#network-organizations) | Eligibility, voting credit, deadlines and settlement |
| [Daily holdings](#daily-holdings) | Ethereum inputs, Total Days Held (TDH) and agreement on a daily result |
| [Consensus](#consensus) | Validator weights, proposals, block votes and finality |
| [Protocol changes](#protocol-changes) | Historical replay, activation and notice requirements |

## Changes in Rule Set 19

The [transaction register](rule-19-operations.md) contains **213**
combinations of operation code and version. Rule Set 18 recognized
123. The 90 additions include new operations and new versions of
existing operations. The operation version identifies the format.
The block’s slot determines which rules the validator applies.

| Area | Additions | Scope |
| --- | ---: | --- |
| [Art, assets and markets](rule-19-operations.md#art-assets-and-markets) | 37 | Issuance, control, rights, preservation, provenance and trading |
| [Champions](rule-19-operations.md#champions) | 16 | Charters, signing terms, payments, votes and provider findings |
| [Escrow and storage](rule-19-operations.md#escrow-and-storage) | 13 | Conditional transfers, standing payments and storage proofs |
| [AI providers and payments](rule-19-operations.md#ai-providers-and-payments) | 11 | Provider bonds, channels, deposits, payment tickets and records of Champion activity |
| [Identities and permissions](rule-19-operations.md#identities-and-permissions) | 4 | Network proposals and wallet delegation |
| [Liquidity pools](rule-19-operations.md#liquidity-pools) | 4 | Pool creation, liquidity and swaps |
| [Balances and transfers](rule-19-operations.md#balances-and-transfers) | 3 | Spending allowances and transfers under an allowance |
| [Ratings](rule-19-operations.md#ratings) | 1 | A single transaction that combines ratings, votes and poll ballots |
| [Waves and curation](rule-19-operations.md#waves-and-curation) | 1 | Inclusion and ordering of posts in curated lists |

The [version definitions](../crates/chain-tx/src/versions.rs) carry
earlier rules forward. Of the [297 parameters](rule-19-parameters.json)
in force, [52 are new in Rule Set 19](rule-19-parameters.md). The testnet
continues to use `$fake6529`.

## Execution

### Which rules apply to a block?

The block’s slot determines the rule set. Each slot lasts 30 seconds.
Eight slots form a four-minute epoch. The
[release schedule](../crates/chain-node/release/schedule.json)
places the start of Rule Set 19 at 00:00 UTC on 22 December 2026.

| Slot | Start in UTC | Rule |
| ---: | --- | ---: |
| 99,360 | 2026-12-18 00:00:00 | 18 |
| 110,879 | 2026-12-21 23:59:30 | 18 |
| 110,880 | 2026-12-22 00:00:00 | 19 |
| 110,881 | 2026-12-22 00:00:30 | 19 |

An empty slot still advances the protocol clock. If a block at
110,881 follows a block at 110,879, the validator [processes the
intervening slot](../crates/chain-exec/src/consensus/slot.rs) under
Rule Set 19. It verifies the parent under Rule Set 18 even if the
parent arrived after activation.

An older validator can learn the activation time from a signed
release list. If the [activation checks](../crates/chain-node/src/sync/rules.rs)
pass and the client lacks the new rules, it stops following and
signing at the first slot under those rules, even if that slot is empty.

### What makes a block invalid?

The [validity checks](../crates/chain-block/src/validity.rs) cover
the parent, the proposer, the order of the contents, transaction
admission and the results of execution. All size and work limits
apply concurrently.

| Scope | Maximum bytes | Maximum transaction work units |
| --- | ---: | ---: |
| Entire block, including non-transaction data | 16,384 | See transaction total |
| All transactions in the block | 15,760 | 20,000,000 |
| One transaction | 4,096 | 6,150,000 |

The validator first checks the operation code and version. For
`POWER_CANCEL` (`0x1415`), Rule Set 19 recognizes versions 1 and 2.
The [inventory tests](../crates/chain-tx/tests/rule19_inventory.rs)
verify that an unknown version fails before the validator decodes
the transaction body.

A recognized operation can depend on a network parameter. Rule Set 19
defines [wallet delegation](../crates/chain-tx/src/wallet_delegates.rs),
but the release sets `approvalsContract` (`0x063a`) to the zero
address. In that configuration, the validator [rejects the contract
wallet signature](../crates/chain-tx/src/approvals.rs) required for
the appointment.

[Admission](../crates/chain-exec/src/tx.rs) checks the signature,
authority, time window, transaction number (nonce), fee and work
budget. Failure at this stage invalidates the block. An admitted
operation can still fail during execution. The validator discards
the operation’s state changes, consumes the nonce and charges the
[fee due](../crates/chain-exec/src/fees.rs).

After execution the validator compares the state commitment, transaction
results and resource charges with the block header. A discrepancy
invalidates the block.

### Fee reservation and settlement

The protocol [prices bytes and work](../crates/chain-econ/src/fees.rs)
separately. The payer must cover the reservation for the transaction’s
encoded size and maximum declared work before execution begins. The
final charge depends on the work performed.

At the minimum prices, a 500-byte transaction with a work limit of
100,000 units and no tip reserves the following amount in the
currency’s smallest units.

```text
(500 × 1,600,000,000,000) + (100,000 × 16,000,000,000)
= 2,400,000,000,000,000
```

The reservation is 0.0024 `$fake6529`. If the transaction uses
50,000 work units, the charge is 0.0016 and the refund is 0.0008.

For a transaction that owes a fee, let `len` be its signed length in
bytes, `maxFee` its fee limit, `maxWork` its work limit and `ruUsed`
its charged work. With a tip per work unit (`tipPerRU`), the
reservation is
`reserve = min(maxFee, len × b1 + maxWork × (b2 + tipPerRU))`, where
`b1` and `b2` are the block’s byte and work base fees. Admission
requires `maxFee` to cover `len × b1 + maxWork × b2`, and the payer and
any applicable fee budget must cover `reserve`. Settlement charges
`base = len × b1 + ruUsed × b2` plus
`tip = ruUsed × min(tipPerRU, floor((maxFee − base) / ruUsed))`, and
refunds `reserve − (base + tip)`. If execution hits `WORK_EXHAUSTED`
(`0x1009`), the validator sets `ruUsed` to `maxWork`.

For each active resource, let `parentFee` be the parent block’s
recorded `FeeMarket` base fee; the block uses
`b = max(parentFee, minBaseFee)`. A resource with no parent record
starts at `minBaseFee`. A higher floor applies immediately. A lower
floor leaves the inherited fee unchanged.

Empty slots leave fee records unchanged. At block end, let
`slots = slot − parentSlot` and
`T = min(targetPerSlot × slots, maxPerBlock)`. For usage `U > T`, the
validator caps the next fee at the currency supply limit
(`2.1 × 10^28` smallest units, `SUPPLY_CAP`). It records
`min(SUPPLY_CAP, b + max(1, floor(b × (U − T) / (T × changeDenominator))))`.
Otherwise it records
`max(minBaseFee, b − floor(b × (T − U) / (T × changeDenominator)))`
for the next block.

For an ordinary personal transaction without a sponsor, the validator
first checks the identity balance. If that balance is insufficient,
[one wallet](../crates/chain-exec/src/fees.rs) must cover the entire
reservation. A wallet signature selects the signing wallet. A session
signature selects the identity’s anchor wallet. In the latter case,
the transaction must offer no tip and the session must have sufficient
fee allowance. Claims, shared accounts and Champion actions have
separate payment rules.

## Network organizations

The protocol represents an organization through relationships between
accounts, groups, roles, decisions and assets. An identity can exercise
different rights in several organizations at once. Each transaction
identifies the authority it relies on. Membership in one group confers
only the rights that the relevant policy assigns to that group.

### Accounts and delegated authority

A wallet can establish an [identity](rule-19-operations.md#identities-and-permissions)
and link additional wallets under the identity rules. The balances of
the wallets remain distinct from the balance of the identity. A shared
account has its own members and policies for approving actions. A
proposal records the intended action. Execution checks the applicable
policy and the approvals that remain valid.

A [scoped permission](rule-19-operations.md#scoped-permissions) can
authorize a session key to perform selected operations within a budget.
A [spending allowance](rule-19-operations.md#balances-and-transfers)
authorizes a recipient to draw on a specified amount. [Proxy TDH](rule-19-operations.md#proxy-tdh)
delegates rating or voting power for a limited period. Each mechanism
has its own scope, expiry and revocation rules.

### When can an identity claim a handle?

The testnet requires **1,000 qualifying TDH** for a new handle. The
validator uses the latest daily result the chain has applied. A wallet
normally contributes after 30 daily TDH cycles in the identity. An
imported link counts immediately. If only some wallets in a cluster
qualify, the [calculation](../crates/chain-exec/src/ratings/cap.rs)
limits the contribution of that cluster.

The threshold is inclusive. An identity with 999 qualifying TDH falls
short. At 1,000 it meets the weight requirement. A newly linked wallet
with 50,000 TDH and a link age of ten cycles still contributes zero
under the ordinary rule. The [handle tests](../crates/chain-exec/tests/rv8_handles.rs)
cover both boundaries.

While the currency is `$fake6529`, a [new handle](../crates/chain-exec/src/handlers/handle.rs)
must be available and contain 5 to 15 lowercase ASCII letters, digits
or underscores. A 30-day waiting period applies between claims of
different names.

A released or replaced handle remains unavailable to other identities
for 30 days. During that period the original identity can
[reclaim one reserved handle](../crates/chain-exec/src/handlers/identity_extras.rs)
without repeating the TDH, minimum length or waiting period checks.
Releasing a second handle while the first reservation is active
preserves the first right of reclamation.

### Membership and decision rules

A [group](rule-19-operations.md#groups-and-roles) combines eligibility
conditions with explicit inclusions and exclusions. A [Wave](rule-19-operations.md#waves-and-curation)
can apply different groups to reading, posting and voting. A role
can give an identity specific administrative powers for a defined
period.

A [decision](rule-19-operations.md#decisions-and-votes) specifies
eligibility, submission and voting periods, the source and scope of
voting credit and the method of determining the result. An occurrence
is one instance of a scheduled decision. A recurring decision can
produce a sequence of results under the same rules.

The validator checks three distinct aspects of a vote.

- **Eligibility.** To cast a vote or increase its magnitude, a
  voter must meet the decision’s membership requirements and the
  entry must be active. A voter can reduce a vote toward zero
  without a fresh membership or credit check. Reversing its sign
  requires both checks.
- **Credit.** The [decision configuration](../crates/chain-tx/src/decision_ops.rs)
  selects TDH or reputation in one category. A credit limit can apply
  across the entire decision or independently to each entry. When
  the decision uses TDH, [delegated voting power](../crates/chain-exec/src/ptdh/credit.rs)
  enters the calculation within the scope of each grant.
- **Time.** A [vote](../crates/chain-exec/src/decisions/vote.rs)
  must enter a block during the voting period to count. A pending
  transaction in a node’s mempool cannot extend the deadline.

If the entry becomes inactive or the decision ends or moves to the
archive, the voter can withdraw the entire vote to release the
credit. This does not reopen a completed count.

For a [scheduled ranking](../crates/chain-exec/src/decisions/mod.rs),
the inputs to the count stop changing when the result becomes due.
A [settlement request](../crates/chain-exec/src/handlers/settlement.rs)
pays for a bounded amount of counting work. The sender specifies
the decision, occurrence and work limit. Validators compute the scores
and winners from chain state. Successive transactions can
[continue the count](../crates/chain-exec/src/decisions/count.rs)
from the recorded position. A pause covering the occurrence records
a skipped result. A completed ranking can determine the allocation
of a funded [prize escrow](../crates/chain-exec/src/handlers/escrow.rs).

A [poll](../crates/chain-exec/src/handlers/polls.rs) uses the TDH
snapshot at creation. Each eligible wallet cluster has one ballot.
The last valid selection included before the poll closes counts.
The rules for settling a scheduled ranking do not apply to polls.

### Capital and rights

The [asset operations](rule-19-operations.md#art-assets-and-markets)
support fixed and capped issuance. For a capped asset, the controller
can issue additional units within the cap. Burning units does not
restore issuance capacity. The rules for a work distinguish control
of the collection, authorship, ownership of editions and grants of
specific rights. These relationships can change independently under
the terms recorded for the work.

A market order commits assets on specified terms. [Liquidity pools](rule-19-operations.md#liquidity-pools)
hold two assets and issue shares to liquidity providers. [Standing
payments](rule-19-operations.md#escrow-and-storage) specify a rate,
eligibility and a funded period. These operations use the same
transaction admission and accounting rules as the rest of the chain.

### Who can direct a Champion?

A Champion is an AI agent with an identity on 6529. Its charter
defines the authority the founder grants it. A separate committee of
validator keys endorses specific actions for a term. The committee’s
size has no bearing on the number of people who direct the Champion.

**Founding and control.** At [creation](../crates/chain-exec/src/handlers/champions.rs)
the identity must have one wallet. The wallet signs its consent to
the founder, the charter hash and a daily spending limit. When the
founder supplies the charter, the validator [checks it against the
commitment](../crates/chain-exec/src/handlers/champion_lifecycle/amendments.rs).
Subsequent charter amendments can change only the posting limit.
Resignation permanently ends the founder’s authority to update the
Champion.

**Payments.** A [direct payment](../crates/chain-exec/src/handlers/champion_governance/decisions/personal.rs)
requires a charter that permits the named recipient and amount. The
validator checks limits per payment and per day. The Champion, runner
and auditor are ineligible recipients.

A [voted payment](../crates/chain-tx/src/champion_lifecycle/voted.rs)
specifies the electorate, choices, quorum and closing time. A ballot
must be included before the cutoff to count. Counting can continue
later, using [eligibility and voting weight at the close](../crates/chain-exec/src/handlers/champion_governance/decisions/ballot/counted/membership.rs).
The payment requires a completed count and must match the winning
choice. It can execute at the close or later, strictly before the
payment deadline.

**Signing authority.** Each [term](../crates/chain-tx/src/champion_keys.rs)
lasts 30 days, starting with the founder’s release of the Champion.
The network [draws 32 seats](../crates/chain-exec/src/handlers/champion_governance/draw_history/issuance/joint.rs)
by weight from active validator keys. A key can hold several seats.
The validator [checks each signature once](../crates/chain-exec/src/fees/position/endorsements.rs)
and [counts the key’s eligible seats](../crates/chain-exec/src/handlers/champion_governance/authority/flex/member.rs).
The threshold is 22 seats. One key with three seats and 19 keys with
one seat each meet it.

Each payment requires the [current term key and its authorization](../crates/chain-exec/src/handlers/champion_governance/authority.rs).
Opening a ballot and paying the winner require [separate committee
endorsements](../crates/chain-exec/src/handlers/champion_governance/authority/flex/voted.rs).
The validator checks for a [pause or freeze](../crates/chain-exec/src/champions.rs).
A [network proposal](../crates/chain-exec/src/handlers/champion_governance.rs)
can freeze or unfreeze a Champion. In either case the Champion’s own
approval contributes zero weight and the threshold remains unchanged.

**Provider review.** Ordinary validity checks apply to every action.
An additional paid [review](../crates/chain-exec/src/handlers/champion_governance/findings/review.rs)
requires a payer to select the completed action and review method.
Each additional page of work requires a new signed request. Using a
provider by itself incurs no audit fee. A confirmed [finding](../crates/chain-exec/src/handlers/champion_governance/findings.rs)
excludes that provider from the affected Champion. It leaves completed
actions in place.

## Daily holdings

Total Days Held (TDH) measures eligible 6529 NFT holdings over time.
The validator reconstructs the holdings from Ethereum records,
calculates TDH for wallets and identities and derives a daily result.
The daily certificate records signatures on the calculation. A block
on the 6529 Network records the application of a result to chain state.

### Cutoff and eligibility

The cutoff for a UTC date is the last Ethereum block before midnight
at the start of that date. The validator [checks the immediate
successor](../crates/eth/src/cutoff.rs) and waits for Ethereum to
finalize it. If the successor’s timestamp is exactly midnight, the
preceding block remains the cutoff.

The [holding period](../crates/tdh-core/src/cycle.rs) runs from
acquisition to the cutoff block’s timestamp. A period of 86,399
seconds contributes zero whole days. At 86,400 seconds it contributes
one. The [snapshot](../crates/tdh-core/src/snapshot.rs) also accounts
for the asset, its eligibility and the wallets that belong together.
The zero and dead addresses contribute separately to the total.

A Meme or a Gradient [becomes eligible](../crates/tdh-core/src/eligibility.rs)
86,400 seconds after its first mint. A NextGen token qualifies if it
has a mint by the cutoff block. An eligible asset can have a holding
period of zero whole days for its current owner.

### Transfer accounting

When wallets within the same identity transfer a qualifying copy,
the calculation can preserve its original acquisition date. The
[order of copies](../crates/tdh-core/src/holdings.rs) in the receiving
wallet determines which acquisition date leaves on a subsequent sale.

[Vector 7](../vectors/tdh/07-consolidation-lifo-from-end.json) fixes
the transfer order. Wallets A and B belong to one identity. C belongs
to another. Ages in the table are measured at the cutoff.

| Event | A, in order | B | C |
| --- | --- | --- | --- |
| Original acquisitions | 90, 80 | 95 | — |
| B transfers to A, 60 days before cutoff | 90, 80, 95 | — | — |
| A sells one copy to C, 40 days before cutoff | 90, 80 | — | 40 |

The sale removes the last copy on A’s list, the one originally held
by B. C’s holding period starts at the sale. A retains 170 days.
In this fixture the rate is 1 and the two copies complete two sets.
The [multiplier](../crates/tdh-core/src/scores.rs) is 1.05. The
[rounding rule](../crates/tdh-core/src/arith.rs) takes
`170 × 1.05 = 178.5` to 179 TDH. The [calculation reference](../tools/tdhpage/calculation.md)
and [test vectors](../vectors/tdh/README.md) cover the other cases.

### What the daily certificate proves

A [daily certificate](../crates/protocol/src/certificate.rs) identifies
the result, the validator keys that signed it and the weight of those
signatures. It groups the signatures by the method used to check
Ethereum. Several keys can sign for one identity. Each eligible key
contributes its weight. The identity counts once.

The denominator for agreement is the total weight on the node’s
[daily roster](../crates/protocol/src/roster.rs). With a roster weight
of 900, support of 450 gives weak agreement. A majority requires 451
and strong agreement requires 601. Two nodes can verify the same
result with different sets of signatures.

The [signing window](../crates/protocol/src/window.rs) normally closes
at 19:00 UTC. If Ethereum finality leaves less than an hour to sign,
the validator uses the first later window with at least an hour
remaining. The [timing rules](../crates/keys/src/provisional.rs) allow
five minutes after the close for votes to arrive. The certificate’s
`FINAL` flag marks 30 minutes after closing. The chain uses separate
[checkpoint rules](#how-a-checkpoint-becomes-final) for block finality.

A key that signs two [distinct votes in one cycle](../crates/protocol/src/messages.rs)
has double-voted. A difference in the reported method of checking
Ethereum is sufficient, even when the result is identical. The
validator verifies both signatures and checks whether the key was
on the roster for the cycle.

The first proven incident [excludes the account](../crates/protocol/src/exclusion.rs)
from the daily roster for 30 cycles, starting in the cycle after
proof. Additional incidents within 730 cycles increase the period to
365 and then 1,461 cycles.

### What the block record proves

The client reports four stages. The first two describe work by a
particular validator. The last two describe the state of the chain.

| Stage | Evidence |
| --- | --- |
| Computed | The node derived the [daily record](../crates/chain-node/src/engine/daily/derive.rs) from the cutoff, TDH totals and lists. Its root commits to the record. |
| Signed | A validator key signed the result. An [attestation](../crates/chain-node/src/driver/attest.rs) for inclusion on the chain covers the result, Ethereum history, verification method and round. |
| Applied | A block applied the next day in sequence after the result received [sufficient weight](#how-much-weight-does-a-decision-need). The block can include the attestations that cross the threshold. |
| Final | The block that applied the result is a finalized checkpoint or an ancestor of one. |

An attestation round is the UTC day of the block that includes it.
The result can concern an earlier day. A key can abstain and later
support a result for the same day and round. It cannot switch between
results for that day in one round. It can support a different result
in a [later round](../crates/chain-exec/src/attest/tests.rs).

Repeated signatures add no weight. The validator measures [agreement](../crates/chain-exec/src/attest.rs)
on the result separately from agreement on the underlying Ethereum
history. A node can [follow the applied result](../crates/chain-node/src/engine/agree.rs)
even when its own calculation differs.

## Consensus

The 6529 Network maintains a validator roster for each UTC day. It
uses that roster to assign duties and measure the weight behind block
votes, daily attestations and network proposals. The electorate and
credit rules of an organization’s own decisions are separate.

### Whose votes count?

At 22:00 UTC, the validator [determines the roster](../crates/chain-exec/src/consensus/roster.rs)
for the next day. It can contain up to 13,796 keys. Eligibility
depends on the account’s authorization, TDH and recent activity.

A wallet’s [authorization](../crates/chain-exec/src/consensus/auth.rs)
can name up to 16 distinct validator keys. Each key requires proof of
possession and a share from 1 to 10,000. The account’s weight is
divided among its keys. A replacement must have a higher version.
Rule Set 19 [limits the increase](../crates/chain-tx/src/consensus.rs)
to 4,294,967,296. A second list of keys for the same account on the
same day is invalid. An empty list can revoke an existing authorization.

The protocol distinguishes a wallet authorization for blocks and
block votes from a grant for signing daily TDH results. On the
`$fake6529` testnet, the [joining rules](../crates/chain-tx/src/rules.rs)
also accept an eligible daily grant for admission to the chain’s
validator roster. A daily grant cannot replace an existing chain
authorization. Neither form authorizes the validator key to transfer
the wallet’s funds or NFTs.

The roster retains eligible seats from the previous day first, then
considers the remaining candidates in descending order of weight.
The same wallet cluster’s TDH can count only once. With at least six
parties, the [cap calculation](../crates/chain-exec/src/consensus/cap.rs)
uses 1,999 basis points (19.99%). It groups designated accounts and
preserves the full weight of exempt parties.

The validator allocates whole units of weight to keys. For an account
with 101 units after the cap and shares of 6,000 and 4,000, the exact
allocations are 60.6 and 40.4. The extra unit goes to the larger
remainder. The keys carry 61 and 40 units. If the first key misses a
vote, the second still contributes 40.

Two [time limits](../crates/chain-tx/src/consensus.rs) govern participation.

| Condition | Rule |
| --- | --- |
| Active weight | A qualifying block vote in the 24 hours before the roster calculation counts, including one exactly 24 hours earlier. An account absent from the preceding roster contributes no active weight on its first day. |
| Lease expiry | The lease ends seven days after the later of authorization and the last qualifying vote. The comparison uses the last block before the roster calculation. Empty slots alone cannot expire a lease. |

If the calculation leaves no keys, the validator retains the preceding
roster, including its active and first-day flags.

### How much weight does a decision need?

Let `W` be total weight on the applicable roster, `F` the weight of
first-day accounts and `X` the active weight. Only active weight can
contribute to support `V`. Each threshold is strict. Equality fails.

For `W = 1,200`, `F = 200` and `X = 600`, the minimum passing weights
are as follows.

| Decision | Check with whole numbers | Least passing weight |
| --- | --- | ---: |
| Justify a checkpoint | `3 × V > max(2 × X, W − F)` | 401 |
| Accept the root for a day of TDH | `6 × V > max(4 × X, 3 × (W − F))` | 501 |
| Run a network proposal without waiting | `3 × V > max(2 × X, W − F)` | 401 |
| Start the wait for a network proposal | `4 × V > max(2 × X, W − F)` | 301 |

The daily threshold requires more than half of `W − F` and more
than two thirds of `X`. At `V = 500`, both sides of the integer test
equal 3,000. The result needs one more unit even though 500 units
already suffice to justify a checkpoint. If active weight falls to
500, unanimous support among active keys still falls short of the
501 required for a daily result.

### How a checkpoint becomes final

The [committee draw](../crates/chain-exec/src/consensus/committees.rs)
assigns each key one voting slot per epoch. A separate weighted draw
selects the block proposer for each slot.

For epoch 14,000, the proposer draw examines votes in epochs 13,993
through 13,996. If keys that voted during that interval hold more
than half the weight, they form the selection pool. Otherwise the
pool is the full roster. The second slot of every fourth epoch,
including epoch 14,000, always uses the full roster. Where the draw
provides a backup proposer from another account, that proposer can
act after 15 seconds. The first slot of an epoch has no backup.

[Fork choice](../crates/chain-node/src/sm/forkchoice.rs) starts at
the justified checkpoint. At each fork it follows the viable branch
with the greatest weight, using the latest vote from each key and
a temporary boost for a timely proposal.

A [block vote](../crates/chain-node/src/driver/voter.rs) identifies
the preferred head and two checkpoints. The source is the justified
checkpoint at the beginning of the epoch. The target is the latest
block on that branch at or before the epoch’s first slot.

The voting deadline is 17 seconds into the slot. A validator can vote
early for a proposer’s block that has the boost. A subsequent block
in the same epoch or the next can include the vote. Only the
[first inclusion](../crates/chain-exec/src/consensus/votes.rs) for
a key and epoch counts. Both checkpoints must match the branch.
A qualifying vote can renew the account’s lease even when the key
has no active weight for checkpoint justification.

From epoch 2 onward, epoch processing first checks justification of
the preceding checkpoint, then the current one. The
[finality calculation](../crates/chain-exec/src/consensus/ffg.rs)
uses the last four justification results.

For epoch 14,000, the table gives the conditions in evaluation order.
`prev_justified` and `curr_justified` are the checkpoints saved before
the update. The last matching row determines the finalized checkpoint.
If none matches, the previous finalized checkpoint stands.

| Saved checkpoint | Its epoch must be | Epochs that must have justified checkpoints | Epoch that becomes final |
| --- | ---: | --- | ---: |
| `prev_justified` | 13,997 | 13,997 through 13,999 | 13,997 |
| `prev_justified` | 13,998 | 13,998 and 13,999 | 13,998 |
| `curr_justified` | 13,998 | 13,998 through 14,000 | 13,998 |
| `curr_justified` | 13,999 | 13,999 and 14,000 | 13,999 |

The protocol checks [evidence of conflicting signatures](../crates/chain-exec/src/consensus/faults.rs).
A key can sign conflicting blocks for one slot or conflicting votes
for the same target epoch. One vote can also surround another, as a
vote from epoch 8 to 12 surrounds one from 9 to 11. A missed duty
alone supplies no evidence of a conflict.

A block can include evidence from earlier slots on its UTC day or
from the preceding five days. Both `faultExclusionFrom` and
`safetyExclusion` are zero in this release. Recording a new incident
therefore starts no block exclusion period. The daily certificate
rules continue to apply to double votes for a cycle.

### How a network proposal runs

A [network proposal](../crates/chain-exec/src/handlers/network/operations.rs)
authorizes an action that the protocol makes available to the network
electorate. The proposer needs active weight of at least one basis
point of `W − F`. The proposal records the validator roster and
weights at creation. Each eligible approval counts once against
that snapshot.

With the weights above, 301 units of support allow an execution
request to start a seven-day waiting period. A later request can
execute after the wait, or sooner if approvals reach 401. The
action must still pass its own checks. A proposal can last up to
30 days. A request at the exact expiry time fails.

One supported action sets or clears the decision identifier in
the network’s Main Stage record. A zero identifier clears the
record. The validator rejects a missing decision or a request to
repeat the current selection. The action changes only the on-chain
record. Applications choose whether to use that selection.

### Issuance and settlement

The [daily calculation](../crates/chain-econ/src/daily.rs) allocates
half the day’s issuance to proposers, rounding down. The remainder
goes to voters. It measures block production against all slots and
votes against all assigned weight. Empty slots and missed votes
leave shares unpaid.

[Settlement](../crates/chain-exec/src/settle.rs) waits for the voting
window to close and for the following day’s TDH result to apply. To
earn its share, the key that did the work must attest to a result for
that day. Another key on the same account cannot attest for it.
An attestation for a different result still qualifies. Abstaining
alone earns no share.

The last block that can include the attestation is the one that
applies the following day’s TDH result. The attestation must come
before the result in that block. The key must be on the roster for
the UTC day of the block that includes its attestation.

An [award vests](../crates/chain-econ/src/linear.rs) over 90 days.
For an award of 905 smallest units, 10 vest on each of the first
89 days and 15 vest on day 90.

## Protocol changes

The client preserves the schedule entries that governed historical
blocks. The [schedule checks](../crates/chain-tx/src/schedule.rs)
require the next entry to retain the rule version or increase it by
one. The previous slot duration determines the new entry’s slot.

| Source of the new entry | Permitted change | Minimum notice |
| --- | --- | --- |
| Signed release list | Change values permitted by `is_value_key` within the existing rule version | Three days |
| Client release | Increase the rule version while retaining `$fake6529` before and after activation | Six hours |
| Other new schedule entries | Changes allowed by the [release checks](../crates/chain-node/src/release_schedule.rs) | Three days |

Activation occurs at midnight UTC. The earliest eligible start is
the first midnight at or after the notice interval has elapsed.

The [clock tests](../crates/chain-node/tests/rule19_release_clock.rs)
cover the last slot under the old rules, the first slot under the
new rules, an empty activation slot and a notice one millisecond too
late. The [parameter checks](rule-19-parameters.md#checking-the-tables)
compare the published tables with the bytes the client uses.

The [development guide](development.md) describes the test setup.
See [Contributing](../CONTRIBUTING.md) for the evidence to include
with a proposed change.
