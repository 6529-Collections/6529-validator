# 6529 Validator documentation

The 6529 Network is a specialized Layer 1 blockchain for network organizations. These guides describe the [Rust client](../README.md) and the rules it implements on the testnet. We will publish the blockchain design and protocol specification in a separate repository.

Version `0.31.22` applies [Rule Set 21](rule-21.md) from slot 148,320 on 4 January 2027 at 00:00 UTC. The protocol is still a draft. For historical blocks, the validator uses the rule set active at each block’s slot.

## Protocol and implementation

| Document | Scope |
| --- | --- |
| [Client architecture](node/ARCHITECTURE.md) | How a node receives a block, executes it, selects a branch and establishes finality |
| [Rule Set 21](rule-21.md) | T- handles, Level 6 for regular names, the seven-day wait, [four changes](rule-21-parameters.md) and [all 311 settings](rule-21-parameters.json) |
| [Rule Set 20](rule-20.md) | [New transactions and proposal instructions](rule-20-operations.md), [15 parameter changes](rule-20-parameters.md) and [all 310 settings](rule-20-parameters.json) |
| [Rule Set 19](rule-19.md) | Authority, execution, collective decisions, voting weight and consensus |
| [Glossary](glossary.md) | Accounts, identities, keys, voting power and the records validators sign |
| [Rule Set 19 transactions](rule-19-operations.md) | All 213 combinations of operation code and version, grouped by function |
| [Rule Set 19 parameters](rule-19-parameters.md) | The 52 additions in Rule Set 19 and the [full set of 297 parameters](rule-19-parameters.json) |

## Total Days Held

Total Days Held (TDH) measures eligible 6529 NFT holdings over time. It determines validator weight and can also affect participation in an organization. Each use has its own eligibility rules.

- The [calculation](../tools/tdhpage/calculation.md) defines the inputs, transfer accounting, adjustments and rounding.
- A [worked transfer](../vectors/tdh/README.md#follow-one-copy) traces a holding from an Ethereum event to the expected result.
- The [daily profile guide](tdh-details.md) shows how to read the same finalized result across pages, check a profile’s calculation and look up individual cards.
- The [handle rules](rule-21.md) explain how TDH and REP affect names. [Earlier versions](rule-19.md#when-can-an-identity-claim-a-handle) also checked the age of each wallet link.

## Operating and developing the client

| Document | Scope |
| --- | --- |
| [Operator guide](operating.md) | Install a release, verify synchronization, authorize a key and monitor signing |
| [Check a release file](verify-release-downloads.md) | Verify a local copy or investigate a missing download |
| [Development guide](development.md) | Build from source, run offline checks and reproduce an activation boundary |
| [Test vectors](../vectors/README.md) | Compare an implementation with fixed inputs and expected outputs |
| [Screen text](ui-words.md) | Conventions for the validator interface |
| [Contributing](../CONTRIBUTING.md) | Propose a change and supply evidence for review |
| [Security policy](../SECURITY.md) | Report a security issue privately |
| [Third-party material](THIRD-PARTY.md) | Sources, licenses and [attributions](../NOTICE) |
