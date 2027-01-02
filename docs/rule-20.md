# Rule Set 20

[Validator 0.31.21](https://6529.io/validator/releases#0.31.21) applies Rule Set 20 to the 6529 testnet from **30 December 2026 at 00:00 UTC**, slot **133,920**. Validators use Rule Set 19 through slot 133,919. An empty slot at the boundary leaves the change in place. An older client that lacks the new rules must stop before applying them.

## What changes for users?

A wallet can now sign requests to bid in an auction, deposit a work in a vault, open a lien or claim a settlement. The validator checks the signer, the request and the current state. For example, a bid needs an open auction.

The [transaction guide](rule-20-operations.md) lists 95 additions to the 213 forms in [Rule Set 19](rule-19-operations.md). The ten instructions for NETWORK proposals include two additions. One ends an Ethereum registration and the other authorizes an outgoing record. Those instructions require the proposal process.

Some transactions need information that the release leaves unset. The three [NFT bridge entries](rule-20-parameters.md) start empty. The two operations for choosing a random result require a source of randomness that this schedule does not enable. The [tests](../crates/chain-tx/tests/rule20_parameters.rs) check that the validator rejects those requests.

## What changes for operators?

Version 0.31.21 introduced these checks. For the next change, see [Rule Set 21](rule-21.md). The [schedule](../crates/chain-node/release/schedule.json) moves the cutoff for Ethereum headers and approval facts to 26 January 2027 at 14:40:23 UTC. Both checks require timestamps before that instant. The [TDH calculation](../tools/tdhpage/calculation.md) stays at `tdh-v1.4`.

## When does a client write the first roster handover?

A client sets the next day's validator list two hours before midnight UTC. Use the rules and schedule in force at that slot, even if a later block processes it.

- **29 December, 22:00 UTC (slot 133,680).** Rule Set 19 sets the roster for 30 December (day 20,817). When Rule Set 20 starts at slot 133,920, leave that roster alone. There is no handover record for day 20,817.
- **30 December, 22:00 UTC (slot 136,560).** Write both the roster (`0x0C17`) and the first [`RosterHandover`](../crates/chain-exec/src/consensus/handover.rs) (`0x0C29`, schema 2) for day 20,818. The new roster takes effect at slot 136,800, midnight UTC on 31 December.

Both records contribute to the registration root. The handover links the two rosters. It does not prove finality. The [boundary tests](../crates/chain-node/tests/rule20_fix.rs) check the 211-byte value and cover gaps across both dates.

## Compare the source with the release

The signed 0.31.21 downloads identify revision `08edd1ff0adf7e658b39484398afb15d03aa4542`. This public commit has a different Git history. The [compiled Rule Set 20 schedule](../crates/chain-node/release/schedule.prev.bin) has SHA-256 `858949779b6252fdbfa903991c2f154e9be2dcc4ce1f51585a5ce4c35c178a0c`. The preceding schedule in the [Rule Set 20 clock tests](../crates/chain-node/tests/rule20_release_clock.rs) has SHA-256 `fffa65545fd4f3a94d1870739c4e0df32b800f4b60ec2e8dedcc39ffed14a769`.

Follow the [build and test instructions](development.md#check-the-change-of-rules) to check the schedule, operations and settings. This checkout produces a development build. It includes the expected genesis hashes. The distributed app also contains the genesis records. Public documentation, example data and build tools differ. The public lockfile uses `field-offset` 0.3.8 in place of the withdrawn 0.3.6 dependency of GTK.

For subsequent releases, merge the client into this public repository before building. Build from that public commit and record its full identifier in the signed release list. Verify that a fresh public checkout contains the same version and schedule before publishing downloads.
