# Validator glossary

The 6529 Network uses voting in several contexts. Members of an
organization vote on proposals. Validator keys sign daily holdings
results and vote on blocks. Each process has its own participants,
measure of weight and conditions for reaching a result.

| Record | What it establishes |
| --- | --- |
| [Organizational decision](#decisions-and-voting-credit) | The outcome under the rules of a particular decision |
| [Daily certificate](#certificate) | The signatures a node verified for a TDH calculation |
| [Daily application](#vote-and-attestation) | The TDH result a block incorporated into chain state |
| [Finalized checkpoint](#checkpoint-and-finality) | The part of the chain the consensus protocol has finalized |

## Identity and account

A **wallet** controls an address. An **identity** links one or more
wallets and can hold a handle, a reputation and rights in several
organizations. An **account** can refer to an individual address or
to an identity. The daily holdings calculation also groups wallets
that qualify for consolidation.

An identity’s **anchor wallet** is the wallet its record designates
for specific operations, including some [fee payments](rule-19.md#fee-reservation-and-settlement).
It can differ from the wallet designated to receive a payment. Each
wallet and the identity have separate balances.

## Membership and authority

A **network organization** is a group of independent participants
who can make decisions and act collectively under a common set of
rules. Those rules determine what authority each participant has
as the membership changes.

A **group** defines membership through eligibility conditions and
explicit inclusions or exclusions. A **Wave** is a space for
communication and collective decisions. A Wave can use different
groups to determine who can read, participate or vote.

A **role** confers specific authority within a Wave. The same identity
can administer one Wave and participate in another without any
administrative authority. The [group and role operations](rule-19-operations.md#groups-and-roles)
define who can change membership rules and grant or revoke roles.

## Decisions and voting credit

A **decision** defines the terms under which participants submit
entries and vote. An **occurrence** is one instance of a scheduled
decision. The result of an occurrence belongs to that decision and
that point in its schedule.

**Voting credit** limits the amount of voting power a participant
can allocate. For decisions that use credit, Rule Set 19 supports
Total Days Held (TDH) or reputation (REP) in a specified category.
The decision can apply the limit across all entries or separately
to each entry.

**Proxy TDH** delegates specified rating or voting rights for a
limited period. Ownership of the underlying NFTs stays with the
holder. The [grant](rule-19-operations.md#proxy-tdh) defines the
recipient, scope and duration.

## Validator

A validator is a node that checks blocks, transactions and votes
against the protocol rules. A **Watcher** verifies the chain without
signing. A **Signer** also uses an authorized key to participate in
consensus. The [operator guide](operating.md) describes both modes.

## Wallet and validator key

A **validator key** is a key the client generates locally to sign
protocol messages. Its **key code** is the last eight hexadecimal
digits of the public key.

A **grant** is a wallet signature authorizing a list of validator
keys to sign daily TDH results. It assigns each key a share of the
account’s weight. A new grant replaces the entire list. An empty
list revokes the grant for all the account’s keys.

The protocol defines a separate **chain authorization** for proposing
blocks and voting on them. Under [Rule Set 19](rule-19.md#whose-votes-count),
the testnet also accepts an eligible daily grant when a key joins the
validator roster. A grant cannot replace a chain authorization already
in force. Neither form gives a validator key control of wallet assets.

## TDH

**Total Days Held (TDH)** measures the quantity of eligible 6529 NFTs
an account has held and the duration of those holdings. Rates, grouping,
adjustments and rounding enter the [calculation](../tools/tdhpage/calculation.md).
The network total includes the zero and dead addresses as separate
accounts.

A **cycle** is one day of the calculation. The **cutoff** is the last
Ethereum block with a timestamp before midnight UTC at the start of
that day. The validator waits for Ethereum to finalize the cutoff and
its immediate successor.

## Weight and share

**Weight** measures the influence of an account or key in a particular
vote. The rules can cap an account’s weight before allocating it among
eligible validator keys. A key’s **share** specifies its portion of
that allocation. If one key misses a vote, the other keys retain
their original weights.

The **daily roster** determines the denominator for a TDH certificate.
It requires a valid key and a vote in the current cycle or one of the
preceding seven cycles, subject to the exclusion rules. The client
labels the sum of the roster’s weights **Counted TDH**.

## Certificate

A daily certificate identifies a TDH result, the validator keys that
signed it and their weights. The **cycle root** is a 32-byte commitment
to the calculation, including the cutoff block, wallet and identity
records, token totals and applicable rules.

Each validator verifies signatures against its local daily roster.
Several keys can sign for one identity. The identity count includes
that identity once, while the signed weight includes each eligible
key’s contribution. Two validators can have the same cycle root and
different sets of signatures. A certificate can gain signatures after
the chain has applied the day.

## Vote and attestation

A **daily vote** signs a cycle root and records how the validator
checked Ethereum. If the same key signs two distinct daily votes for
one cycle, the pair constitutes a **double vote**. A change to the
recorded verification method can make the second vote distinct even
when both votes identify the same root.

For a first proven double vote by a listed key, the account loses
weight in daily certificates for 30 cycles, starting in the next
cycle. Repeat incidents can extend the exclusion. The account needs
new keys to resume signing. The keys in its authorization for the
affected cycle remain ineligible for that account.

An **attestation** records a key’s position on a daily result for
inclusion in a block. A **round** corresponds to the UTC day of the
block that includes it. Within one round, a key can abstain and then
support one result for a particular day. A key can change its choice
for that day in a later round. Repeating an attestation adds no weight.

The chain **applies** a daily result when a valid block incorporates
it under the [agreement rules](rule-19.md#how-much-weight-does-a-decision-need).
The [attestation tests](../crates/chain-exec/src/attest/tests.rs)
cover the thresholds and round boundaries.

A **block vote** identifies the head a validator supports and links
two checkpoints. Conflicting block votes and proposals have their own
evidence rules. Under the Rule Set 19 testnet parameters, recording
a new block fault starts no new exclusion period.

## Validator roster

The chain establishes its **validator roster** at 22:00 UTC for the
following day. This roster assigns weights for consensus. **Active
weight** counts eligible accounts with a qualifying block vote in
the preceding 24 hours. The chain excludes first-day accounts from
active weight. The [roster rules](rule-19.md#whose-votes-count)
cover retention, weight caps and the allocation of shares to keys.

## Genesis

**Genesis** is the starting point for the chain. The initial records
identify the network, its first validator roster and its rule schedule.
The released application supplies these records. The source tree
contains [hashes](../crates/chain-node/genesis/genesis.hashes) for
checking them.

## Slot and epoch

A **slot** is a 30-second interval in which a proposer can produce a
block. A branch can contain at most one block for a slot. A slot can
also pass without a block. Eight slots form an **epoch** of four
minutes. A block’s slot determines which version of the rules applies.

## Checkpoint and finality

A **checkpoint** pairs an epoch with a block identifier. A checkpoint
becomes **justified** when a qualifying link to it carries sufficient
weight. The chain uses the history of justified checkpoints to
[determine finality](rule-19.md#how-a-checkpoint-becomes-final).

A finalized checkpoint fixes the history through its block. A daily
result becomes final on the chain when the block that applied it
becomes final. On the validator’s **Today** screen, **Computed** and
**Signed** report local progress. **Applied** and **Final** report
the corresponding changes on the chain.
