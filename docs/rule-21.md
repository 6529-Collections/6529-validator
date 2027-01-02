# Rule Set 21

**Every identity can claim a T- handle on the 6529 testnet from Monday, 4 January 2027 at 00:00 UTC.** Install [Validator 0.31.22](https://6529.io/validator) before then. The change takes effect at slot 148,320, even if no validator makes a block in that slot.

## Which name can I claim?

| Kind | Who can claim one | Example |
| --- | --- | --- |
| T- handle | Any identity, including a new identity at Level 0 | `T-bluebird` |
| Regular handle | An identity at Level 6 or above | `bluebird` |

Choose 8 to 13 characters after `T-`. Use lowercase letters (`a` to `z`), digits (`0` to `9`) or `_`. Regular names on this testnet take 5 to 15 of the same characters. Both claims cost `$fake6529`. Create an identity before claiming its name.

The prefix is part of your name. Two different people can hold `T-bluebird` and `bluebird`. The app shows `T-` and the signed request uses lowercase `t-`. Check the full name and identity before you send anything. A T- handle gives you no priority over the regular name and no entitlement on mainnet.

## How does Level 6 work?

The [chain](../crates/chain-exec/src/levels.rs) adds the identity’s current TDH and REP. Level 6 starts at 1,000 combined points. For example, 600 TDH and 400 REP qualify. So do 1,000 REP and zero TDH. Negative REP can lower the total.

Wallets count as soon as the chain includes their TDH in your identity. Neither kind of claim has a separate waiting period for a newly linked wallet. Earlier blocks still use the [earlier rules](rule-19.md#when-can-an-identity-claim-a-handle).

## What if I already have a name?

Keep your name or change it. Your identity stays the same. Reaching Level 6 leaves a T- name in place until you choose another available name.

Wait seven days from your last successful claim to change names, including a change between the two kinds. The clock carries across the switch to Rule Set 21. If you claimed a name on 31 December at 12:00 UTC, you can next change it on 7 January at 12:00 UTC.

A separate 30-day reservation protects a name you give up. The existing [take-back rules](../crates/chain-exec/src/handlers/handle.rs) can let you reclaim your last name during that reservation. A take-back leaves your last claim time unchanged.

## How can I verify the change?

The [schedule](../crates/chain-node/release/schedule.json) keeps [Rule Set 20](rule-20.md) through slot 148,319. Rule Set 21 changes [four handle settings](rule-21-parameters.md). The [tests](../crates/chain-exec/tests/rv8_handles/rule21.rs) compare both sides of the switch. The daily TDH calculation, validator weights, issuance and fee rates stay the same.

The [compiled schedule](../crates/chain-node/release/schedule.bin) has SHA-256 `a8145c9e33cda64119d964ed7df18a00bcb3d6837a447a4892eaefe4a5371790`. The [previous schedule](../crates/chain-node/release/schedule.prev.bin) has SHA-256 `858949779b6252fdbfa903991c2f154e9be2dcc4ce1f51585a5ce4c35c178a0c`. Follow the [verification steps](development.md#check-the-change-of-rules) to reproduce the checks.
