# 6529 Validator

6529 is a specialized Layer 1 blockchain for network organizations. This repository contains the Rust client that verifies transactions, produces blocks and participates in consensus on the 6529 Network.

A network organization is a group of independent participants who can make decisions and act collectively under a common set of rules. Its membership can change continuously. Its authority can be distributed among thousands of people. Its decisions can outlast the people who made them.

The 6529 protocol defines how participants establish their identities, acquire rights within an organization, delegate authority and make collective decisions. For each type of decision, an organization can specify who may submit proposals, who may vote, how to calculate voting power and how to determine the outcome.

We are publishing the validator as open source so anyone can inspect, build, test and modify the client. This repository does not include the blockchain design or the protocol specification. We will publish both in a separate repository independent of this client. We expect the design and the validator to evolve rapidly over the coming days and weeks.

**Testnet · v0.31.22 · [Rule Set 21](docs/rule-21.md) · 4 January 2027 at 00:00 UTC**

**The protocol is still a draft.** The rules can change until they are final. The testnet uses `$fake6529`.

## Execution model

6529 is an account-based blockchain. Identity, reputation, membership, ownership, delegated authority and the results of collective decisions form part of the state of the chain. Applications developed independently of one another can recognize the same rights and act on the same decisions.

Each transaction invokes a versioned operation defined by the protocol. The operation specifies who can authorize it, the conditions under which it is valid and how it changes the state of the chain.

Developers build applications by composing native operations, and organizations configure the policies that govern their use. Application code runs outside the validator. The protocol has no general-purpose virtual machine for smart contracts.

Developers can introduce new applications independently. Adding a native operation or changing the semantics of an existing one requires a protocol upgrade.

The protocol also supports capital formation and management. Network organizations can issue and exchange [fungible tokens and NFTs](docs/rule-19-operations.md#art-assets-and-markets) and commit funds to the outcomes of collective decisions.

The long-term goal is for a network organization to make decisions under a common set of rules on 6529 and carry them out on 6529 or on other blockchains.

## Consensus

Validators reach consensus on the order of transactions and the resulting state of the 6529 Network. A validator can verify the outcome of an organization’s vote without belonging to that organization or participating in the vote.

6529 uses finalized Ethereum records to calculate Total Days Held (TDH), a measure of the quantity of eligible 6529 NFTs held by an account and the length of time it has held them. The protocol uses TDH to assign weight to validators. Authorizing several validator keys divides an account’s weight among them.

- **Daily state.** Two [independent implementations](crates/node-compute/src/dual.rs) calculate TDH from the same inputs. The client compares their results before signing. Once attestations reach the [required weight](docs/rule-19.md#how-much-weight-does-a-decision-need), a block can apply the next daily result in sequence. The result becomes final when that block does.
- **Block production.** Time is divided into 30-second slots and eight-slot epochs. A weighted draw selects block proposers. Validators execute each proposed block’s transactions in order, starting from the parent block’s state, and check the result against the state commitment in the block header.
- **Fork choice and finality.** Each validator key on the roster has one voting slot per epoch. Votes identify the head of the chain and a pair of checkpoints. The client uses the latest votes to [choose a branch](crates/chain-node/src/sm/forkchoice.rs) and checks [checkpoint votes](crates/chain-exec/src/consensus/ffg.rs) to determine which blocks are final.

The [protocol guide](docs/rule-19.md) gives the weight calculations, thresholds and timing rules. The [architecture guide](docs/node/ARCHITECTURE.md) traces a block and a daily result through the client.

## Protocol versions

[Rule Set 21](docs/rule-21.md) starts at slot 148,320 on 4 January 2027 at 00:00 UTC. Every identity can claim a T- handle. Regular names require Level 6. You can change your name after seven days. See the [four settings that change](docs/rule-21-parameters.md).

[Rule Set 20](docs/rule-20.md) applies from slot 133,920 through slot 148,319. It keeps the 213 transaction forms from Rule Set 19 and adds [95 forms and two NETWORK proposal instructions](docs/rule-20-operations.md). The [release schedule](crates/chain-node/release/schedule.json) determines which rules apply at each slot. When replaying a block, the validator uses the rules in force at that block’s slot.

For Rule Set 20, see the [15 parameter changes](docs/rule-20-parameters.md) and the [source comparison for 0.31.21](docs/rule-20.md#compare-the-source-with-the-release).

## Run a node

Use the [released application](docs/operating.md#choose-the-release) to follow the testnet. A **Watcher** verifies the network without signing. A **Signer** uses a validator key authorized by a wallet to attest to daily results and vote on blocks. The authorization gives the key no power to transfer the wallet’s assets.

Read the [operating guide](docs/operating.md) before enabling signing. Keep each validator key on one machine.

6529 never starts a DM with you or asks for a seed phrase.

## Build and verify the client

The source tree includes the [hashes of the genesis records](crates/chain-node/genesis/genesis.hashes). The released application supplies the records themselves. A development build can run the protocol tests and compute TDH without a wallet, but it cannot join the live chain from this checkout alone.

With Rust 1.96.0 and the [build prerequisites](docs/development.md) installed, run these commands from the repository root. They use cached dependencies. On a new machine, omit `--offline` to let Cargo fetch the versions in [Cargo.lock](Cargo.lock).

```sh
cargo build --locked --offline -p validator
cargo test --locked --offline -p chain-node --test rule20_release_clock --test rule21_release_clock
cargo test --locked --offline -p chain-tx --test operation_guide
```

These tests check the activation boundary and the transaction versions the client accepts for decoding. The [development guide](docs/development.md) also covers offline builds, execution tests and [test vectors](vectors/README.md).

## Source map

| Area | Implementation |
| --- | --- |
| Peer communication and synchronization | [Peer network](crates/p2p/src), [chain node](crates/chain-node/src) |
| Blocks and transactions | [Block validity](crates/chain-block/src/validity.rs), [transaction formats](crates/chain-tx/src) |
| State transitions | [Execution](crates/chain-exec/src), [state](crates/chain-state/src), [economics](crates/chain-econ/src) |
| Daily holdings and voting weight | [Ethereum inputs](crates/eth/src), [TDH](crates/tdh-core/src), [second implementation](crates/tdh-b/src) |
| Applications | [Chain API](crates/chain-api/src), [daily TDH figures](docs/tdh-details.md), [validator service](crates/node/src), [desktop application](crates/app/src) |

See the [documentation index](docs/README.md) and [contribution guide](CONTRIBUTING.md). Report security issues privately through the [security policy](SECURITY.md).

## License

The validator code is available under the [Apache License 2.0](LICENSE). [NOTICE](NOTICE) lists credits and the terms for 6529 names and marks.

We use [publicly available data](crates/geo/DATA-LICENSES.md) to label locations and hosting providers. We claim no rights in that third-party data. Each source has its own terms. The [third-party notices](docs/THIRD-PARTY.md) identify the sources and licenses.
