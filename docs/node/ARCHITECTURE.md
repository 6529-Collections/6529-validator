# Validator architecture

6529 Validator implements the execution and consensus rules of the
6529 Network. Each node maintains a local view of the chain. It receives
blocks and votes from peers, executes transactions against the state of
the proposed parent and computes the state that each valid block produces.

Several valid blocks can extend the same parent. The node keeps enough
state to evaluate competing branches until consensus finalizes one of
them. It uses finalized Ethereum records to compute the holdings that
determine validator weight. The 6529 Network has its own block producers,
fork choice and finality.

## Client components

| Component | Responsibility |
| --- | --- |
| [Peer network](../../crates/p2p/src) | Exchange protocol messages with other nodes |
| [Chain engine](../../crates/chain-node/src/engine/mod.rs) | Track parent relationships, import blocks and maintain the branches above the finalized block |
| [Execution](../../crates/chain-exec/src) | Enforce authority, process transactions and apply the scheduled work for each slot |
| [State](../../crates/chain-state/src) | Represent accounts, rights, decisions and consensus records, and commit to their contents |
| [Consensus](../../crates/chain-exec/src/consensus) | Determine validator duties and weights, process votes and finalize checkpoints |
| [Local interface](../../crates/chain-node/src/read) | Expose a consistent snapshot of the node’s view to applications |

## Peer connections

A validator running at home maintains connections to two relays.
The [relay selection rules](../../crates/node-net/src/book/keep_two_table.md)
determine how the node chooses a replacement when a connection
fails or a relay declines a request. These choices affect which
peers deliver messages. The validator applies the same block
validity checks regardless of which peer supplied a block.

## Block import and execution

The [engine](../../crates/chain-node/src/engine/mod.rs) checks the
received bytes against the advertised block. A malformed copy does
not establish that the block itself is invalid. If the node lacks the
parent, it can hold the candidate in a bounded queue and request the
parent from peers. A block for a future slot waits for that slot to begin.

When the parent is available, the validator performs the following checks.

1. **Advance the parent state.** [Slot processing](../../crates/chain-exec/src/consensus/slot.rs)
   accounts for the interval since the parent, including empty slots.
   The [release schedule](../../crates/chain-node/release/schedule.json)
   identifies the rules in force at each slot. An empty activation slot
   leaves the activation time unchanged.
2. **Verify the proposal.** The validator checks the proposer for the
   slot, the signed header, the body commitment and the order and size
   of the [block contents](../../crates/chain-block/src/validity.rs).
3. **Execute in order.** Each [transaction](../../crates/chain-tx/src)
   invokes a specific version of an operation. The validator checks it
   against the state at its position in the block. Earlier transactions
   can change a balance, consume a nonce or revoke an authorization
   relevant to a later transaction.
4. **Verify the results.** The validator [compares](../../crates/chain-block/src/validity.rs)
   the state commitment, the root of the ordered transaction results,
   the base fees and the measured resource use with the values in the
   header. A mismatch invalidates the block.

The [transaction processor](../../crates/chain-exec/src/tx.rs)
distinguishes admission from execution. A transaction that fails
admission makes the block invalid. An admitted operation can fail
during execution. The validator discards the operation’s state
changes, records the failure, consumes the nonce and accounts for
the [fees](../../crates/chain-econ/src/fees.rs) due.

The [mempool](../../crates/chain-node/src/sm/mempool.rs) is local to
each node. A validator can verify a transaction in a received block
even if it never held that transaction in its own mempool.

## State and persistence

The [state store](../../crates/chain-state/src/lib.rs) uses two sparse
Merkle trees. One contains registration records. The other contains
the remaining state, including balances, organizational rights and
decisions. Both roots enter the state commitment. A
[state proof](../../crates/chain-state/src/proof.rs) can establish the
value or absence of a record at a particular state.

Branches share the portions of the trees that have not changed.
The [persistent store](../../crates/chain-node/src/store/mod.rs)
separates the finalized state from blocks and votes above it. It
keeps the data for each chain under its own activation identifier.
The node can recover its view after a restart without treating a
previously selected head as final.

## Fork choice and finality

The [fork choice implementation](../../crates/chain-node/src/sm/forkchoice.rs)
uses LMD-GHOST. Starting from the justified checkpoint, the validator
compares the weight supporting each viable branch. It follows the
heaviest branch at each fork, using each key’s latest vote. A timely
proposal can receive a temporary boost. As new votes arrive, the
preferred head can change.

A [block vote](../../crates/chain-node/src/driver/voter.rs) identifies
a head and links a source checkpoint to a target checkpoint. During
epoch processing, the [finality rules](../../crates/chain-exec/src/consensus/ffg.rs)
use the weight of those links to justify checkpoints and determine
which earlier checkpoint becomes final. Finality extends to its ancestors.

The [Rule Set 19 guide](../rule-19.md#how-a-checkpoint-becomes-final)
gives the vote window, the conditions for counting a vote and the four
checkpoint patterns that can advance finality.

## Ethereum inputs and validator weight

The client calculates Total Days Held (TDH) each day. Ethereum supplies
the history of eligible 6529 NFTs. The 6529 chain records the daily
result and uses it to calculate validator weight.

1. **Select the cutoff.** The validator identifies the last Ethereum
   block before midnight UTC and [checks its immediate successor](../../crates/eth/src/cutoff.rs).
   The successor’s timestamp must be at or after midnight. The validator
   waits for Ethereum to finalize that successor.
2. **Reconstruct the holdings.** [Two implementations](../../crates/node-compute/src/dual.rs)
   process the same inputs. [tdh-core](../../crates/tdh-core/src) and
   [tdh-b](../../crates/tdh-b/src) decode the transfer history independently.
   The client compares their results at the level of wallets and
   identities before signing. Equal totals alone can conceal different
   allocations. An error in the common inputs can affect both calculations.
3. **Commit to the result.** The [daily record](../../crates/chain-node/src/engine/daily/derive.rs)
   identifies the cutoff, totals and lists by their counts and roots.
   Validators can attest to the same result without including the entire
   set of holdings in each message.
4. **Apply the day.** The [attestation rules](../../crates/chain-exec/src/attest.rs)
   count eligible weight for a result in a given round. A block can
   apply the next day in sequence once the result satisfies the
   [threshold](../rule-19.md#how-much-weight-does-a-decision-need)
   and the other validity checks. That day becomes final with the block.

The client can [retrieve the lists](../../crates/chain-node/src/engine/agree.rs)
from peers and check them against the roots the chain accepted.
A block that needs a missing list waits for it. Under Rule Set 19,
a difference between the node’s own calculation and the result applied
by the chain does not by itself invalidate a block.

The [daily certificate](../../crates/protocol/src/certificate.rs)
records signatures the local validator has verified against its
[daily roster](../../crates/protocol/src/roster.rs). Additional signatures
can change that certificate after a block has applied the day. They
leave the contents of the block unchanged.

## Running the client

The [command-line program](../../crates/validator/src) starts the
[validator service](../../crates/node/src). The [desktop application](../../crates/app/src)
and [local interface](../../crates/node-ui/assets) provide access to
network status and key management. Closing the desktop application
leaves the service running. The [operator guide](../operating.md#pause-or-stop)
describes how to suspend signing or stop the service.

The release includes the starting records for the testnet. This
repository includes their [hashes](../../crates/chain-node/genesis/genesis.hashes).
A [development build](../development.md) can exercise the state
transition and consensus rules with local test data. The release
schedule alone cannot reconstruct the initial state.
