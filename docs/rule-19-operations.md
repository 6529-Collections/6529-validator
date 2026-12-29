# Transactions under Rule Set 19

The protocol defines the operations a transaction can invoke. Each
operation specifies who can authorize it, which conditions must hold
when it runs and how it changes the state of the chain.

**The protocol is still a draft.** This reference describes the
implementation in v0.31.18. Rule Set 19 took effect on the testnet at
slot 110,880 on 22 December 2026 at 00:00 UTC. It recognizes 213 combinations
of code and version across 199 operation codes. It keeps all 123
combinations from Rule Set 18 and adds 90.

An operation code alone can be ambiguous. For example, both forms of
`CHAMPION_VOTE` use `0x1113`. An eligible voter signs `0x1113/1` to cast
a vote. After voting closes, a participant can sign `0x1113/2` to pay
for the next step in the count. The validator checks the code and
version together.

The **First rule** column identifies the first rule set to recognize
each combination. Earlier blocks retain the
[rules for their slots](rule-19.md#which-rules-apply-to-a-block).
For example, Rule Sets 10 through 14 used `0x0108/1` to create a shared
account proposal. Rule Set 15 replaced that form with `0x0108/2`.

Recognition is one step in [checking a block](rule-19.md#what-makes-a-block-invalid).
The validator checks signatures, fees, permissions, time limits and the
current state. Some operations require an external contract or an active
route. The [release parameters](rule-19-parameters.md) and the state of
the chain determine which of those operations can run. Wallet software
can support a subset of these operations.

## Find an operation

| Subject | Pairs | New in Rule Set 19 |
| --- | ---: | ---: |
| [Balances and transfers](#balances-and-transfers) | 8 | 3 |
| [Identities and permissions](#identities-and-permissions) | 35 | 4 |
| [Devices and transaction order](#devices-and-transaction-order) | 3 | 0 |
| [Scoped permissions](#scoped-permissions) | 2 | 0 |
| [Ratings](#ratings) | 2 | 1 |
| [Groups and roles](#groups-and-roles) | 4 | 0 |
| [Waves and curation](#waves-and-curation) | 15 | 1 |
| [Decisions and votes](#decisions-and-votes) | 14 | 0 |
| [Proxy TDH](#proxy-tdh) | 4 | 0 |
| [AI providers and payments](#ai-providers-and-payments) | 19 | 11 |
| [Escrow and storage](#escrow-and-storage) | 18 | 13 |
| [Fee sponsors](#fee-sponsors) | 2 | 0 |
| [Art, assets and markets](#art-assets-and-markets) | 55 | 37 |
| [External evidence and delivery](#external-evidence-and-delivery) | 6 | 0 |
| [Champions](#champions) | 19 | 16 |
| [Bridges](#bridges) | 3 | 0 |
| [Liquidity pools](#liquidity-pools) | 4 | 4 |
| **Total** | **213** | **90** |

The [reference test](../crates/chain-tx/tests/operation_guide.rs)
compares these tables with the [rule definitions](../crates/chain-tx/src/versions.rs).
Run it from the repository root.

```sh
cargo test --locked -p chain-tx --test operation_guide
```

The test checks that each combination appears once, with the registered
name, its first rule and a description. The links in each section lead
to the code that implements the behavior described in the last column.

## Balances and transfers

A wallet, a personal identity and a shared account have separate
balances. A transfer of chain currency can credit a wallet or an active
shared account. Sending currency to a wallet linked to a personal
identity credits that wallet. A pending credit becomes available once
the recipient claims it.

A spending allowance gives another account a limited right to draw
funds. A [fee sponsor](#fee-sponsors) pays transaction fees under
separate rules.

- [Transfers](../crates/chain-exec/src/handlers/transfer.rs)
- [Pending credits](../crates/chain-exec/src/handlers/pending.rs)
- [Awards](../crates/chain-exec/src/handlers/award.rs)
- [Spending allowances](../crates/chain-exec/src/handlers/r19_assets.rs)
- [Batch transfers](../crates/chain-exec/src/handlers/batch.rs)

| Code/version | Operation | First rule | What it does under Rule Set 19 |
| --- | --- | ---: | --- |
| `0x0901/1` | `BALANCE_TRANSFER` | 1 | A sender transfers currency to another wallet or an active shared account. A wallet can transfer a created asset to another wallet. The available balance must cover the amount after fee reservation. |
| `0x0903/1` | `PENDING_CLAIM` | 11 | The receiving wallet claims unexpired credits addressed to it. The validator reserves the fee from the amount claimed. |
| `0x0904/1` | `AWARD_DELIVERY_SET` | 6 | An account chooses automatic delivery or holds awards for later claims. Changing the delivery method preserves unclaimed amounts. |
| `0x0905/1` | `AWARD_CLAIM` | 6 | The account claims an amount through its payout route. A request for zero claims the entire available award balance. |
| `0x0906/1` | `SPEND_ALLOWANCE_SET` | 19 | An account grants another account an allowance in chain currency for up to 365 days. While an allowance is live, the new amount is added to its limit. This preserves past spending and cannot extend the expiry. To lower the limit, revoke the allowance and set a new one. The new allowance starts with nothing spent, so set it to what may still be spent. |
| `0x0907/1` | `SPEND_ALLOWANCE_REVOKE` | 19 | The granting account revokes one spender’s remaining allowance for a particular asset. Completed transfers stand. |
| `0x0908/1` | `ALLOWANCE_TRANSFER` | 19 | The authorized spender draws currency from the granting account into its own account, up to the unspent limit and before expiry. |
| `0x0909/1` | `BATCH_TRANSFER` | 18 | One wallet pays up to 32 distinct addresses in chain currency. Either all payments succeed or none do. |

## Identities and permissions

An identity links wallets. Its anchor wallet authorizes certain actions
and can differ from its receiving wallet. A shared account names its
members and the approvals required for each kind of action. Its policy
can require a proposal before the members can spend funds or change
that policy.

For a new handle, the validator checks qualifying TDH on the latest
day the chain has applied. A wallet counts after 30 daily TDH cycles
in that identity. An imported link counts immediately. An identity
can meet the threshold of 1,000 qualifying TDH for the first time on
the day of the claim.

A [network proposal](rule-19-parameters.md#proposals-and-allowances)
uses the validator roster at creation. Each approval counts toward a
threshold measured in roster weight. Executing an approved Main Stage
proposal updates the network record. The existing competition runs
separately.

- [Identities](../crates/chain-exec/src/handlers/identity.rs)
- [Linking and removing wallets](../crates/chain-exec/src/handlers/membership.rs)
- [Independent exit](../crates/chain-exec/src/handlers/identity_extras.rs)
- [Contract wallet delegates](../crates/chain-exec/src/wallet_delegates.rs)
- [Handles](../crates/chain-exec/src/handlers/handle.rs)
- [Shared proposals](../crates/chain-exec/src/handlers/proposal_actions.rs)
- [Network proposals](../crates/chain-exec/src/handlers/network/operations.rs)

| Code/version | Operation | First rule | What it does under Rule Set 19 |
| --- | --- | ---: | --- |
| `0x0101/1` | `IDENTITY_CREATE` | 6 | An unbound wallet creates a personal identity and becomes its anchor. The wallet retains its own balance and awards. |
| `0x0102/1` | `PROFILE_REPLACE` | 6 | An identity replaces its profile by specifying the current version and a new document reference. An empty reference clears the profile. |
| `0x0103/1` | `HANDLE_CLAIM` | 6 | A new name requires [1,000 qualifying TDH](rule-19.md#when-can-an-identity-claim-a-handle) on the latest applied day. The identity can reclaim a name reserved for it during the 30-day cooldown. |
| `0x0105/1` | `POLICY_SET` | 9 | An identity or shared account adopts or revises a signing policy. Changes that weaken the policy take effect after a delay. |
| `0x0105/2` | `POLICY_SET` | 9 | A wallet adopts its own signing rules, daily spending limit and recovery delay of 2 to 30 days. |
| `0x0106/1` | `RECOVERY_START` | 9 | Signers who meet the recovery rule can schedule a replacement policy unless a weaker policy is already pending. |
| `0x0106/2` | `RECOVERY_START` | 9 | Eligible signers propose a new wallet policy. When helpers act alone, the recovery delay doubles. |
| `0x0108/2` | `PROPOSAL_CREATE` | 15 | Members can propose a shared account transfer, policy change, recovery or cancellation. An eligible network proposer can submit a network action. |
| `0x0109/1` | `PROPOSAL_APPROVE` | 10 | A transaction submits up to 43 signed approvals for an open proposal. Duplicate signatures add no voting weight. |
| `0x0109/2` | `PROPOSAL_APPROVE` | 19 | Each eligible entry in the roster recorded at proposal creation can approve a network action once. The validator excludes entries with a conflict of interest. |
| `0x0109/3` | `PROPOSAL_APPROVE` | 15 | Members approve or withdraw approval by wallet. A proposer can close a proposed rule change if no other member has approved it. |
| `0x010A/1` | `SHARED_CREATE` | 9 | The creator establishes a shared account and specifies its member wallets and how they approve payments and other actions. |
| `0x010B/1` | `POLICY_CANCEL` | 9 | Signers who meet the policy rule can cancel a pending recovery or a change that would weaken the policy. |
| `0x010C/1` | `PROPOSAL_EXECUTE` | 10 | The shared account executes an approved transfer. If only a required delay remains, the request starts the wait. |
| `0x010C/2` | `PROPOSAL_EXECUTE` | 19 | A network action can run immediately above the higher threshold. Exceeding only the lower threshold requires another execution request after the delay. |
| `0x010C/3` | `PROPOSAL_EXECUTE` | 15 | The request identifies an action and its version. The validator checks that the account policy still matches and the member approvals remain valid before executing the action. |
| `0x010F/1` | `IDENTITY_JOIN` | 6 | The joining wallet and an existing wallet both sign. The identity’s approval rules apply. The new wallet retains its balance, awards and validator role. |
| `0x0110/1` | `IDENTITY_REMOVE` | 6 | An identity removes a wallet under its control rules. A linked wallet can remove itself if the applicable policy permits it. At least one wallet must remain. |
| `0x0112/1` | `IDENTITY_EXIT` | 10 | A wallet can leave if another remains and no current or pending policy names it. Where enabled, its own Ethereum approval lets a contract wallet leave even if a policy names it. |
| `0x0113/1` | `IDENTITY_MERGE` | 10 | Both identities authorize a merge. The source wallets join the surviving identity and a reserve pays for the remaining work. |
| `0x0114/1` | `IDENTITY_MERGE_STEP` | 10 | Any wallet can pay to advance the merge. The original payer receives any refund from the reserve. |
| `0x0120/1` | `DELEGATION_SET` | 6 | A wallet or identity appoints a delegate for a specific use of an NFT or collection, such as minting or receiving an airdrop. |
| `0x0121/1` | `DELEGATION_REVOKE` | 6 | A wallet can revoke its own delegation. An identity can revoke its own delegations and those of its linked wallets. |
| `0x0122/1` | `DELEGATION_MANAGER_SET` | 10 | An appointed manager can delegate specific NFT uses within the appointment’s scope and duration. |
| `0x0123/1` | `DELEGATION_MANAGER_REVOKE` | 10 | A manager can revoke delegations within the appointment’s scope. Primary wallet designations and manager appointments remain in force. |
| `0x0124/1` | `DELEGATION_RENOUNCE` | 10 | A delegate can relinquish its own delegation, including a manager appointment, without the grantor’s signature. |
| `0x0126/1` | `WALLET_DELEGATE_SET` | 19 | When Ethereum approvals are enabled, a contract wallet can use its own approval to appoint, replace or remove its sole delegate. |
| `0x0127/1` | `WALLET_DELEGATE_RENOUNCE` | 19 | The current delegate can resign with its own wallet even when Ethereum approvals or delegated signing are unavailable. |
| `0x0128/1` | `APPROVAL_PROVE` | 18 | A proof establishes the contract wallet’s approval of the transaction and signer list on Ethereum. The Rule Set 19 schedule left the approval contract address unset. |
| `0x0130/1` | `HANDLE_RELEASE` | 10 | An identity releases a handle and starts the cooldown. It can keep one name reserved for its own use at a time. |
| `0x0131/1` | `PROFILE_STATEMENT_SET` | 10 | A versioned profile slot records the statement type, the hash of its content and whether a wallet or a session key signed it. |
| `0x0132/1` | `PROFILE_STATEMENT_REMOVE` | 10 | Removal must match the statement’s slot and version. A session key cannot remove a statement reserved for wallet signatures. |
| `0x0140/1` | `WALLET_LOCK` | 9 | One member can suspend ordinary access. Confirming the lock or lifting it requires the approvals needed for spending. |
| `0x0141/1` | `VALIDATOR_SEAT_SET` | 12 | An identity with a policy can designate a linked wallet to hold its validator seat or clear that designation. |
| `0x0142/1` | `PAYMENT_HOLD` | 17 | A wallet with a daily spending policy can queue a payment for a two-day delay or cancel one or all outstanding holds. |

## Devices and transaction order

Each signing sequence has a transaction number, or nonce. Advancing
that number invalidates older requests in the same sequence. Device
records associate a session key with the information needed to deliver
private messages.

- [Transaction numbers](../crates/chain-exec/src/handlers/nonce_skip.rs)
- [Devices](../crates/chain-exec/src/handlers/devices.rs)

| Code/version | Operation | First rule | What it does under Rule Set 19 |
| --- | --- | ---: | --- |
| `0x0201/1` | `NONCE_SKIP` | 6 | A signer advances one sequence by up to 1,048,576 numbers. Pending requests below the new number in that sequence become invalid. |
| `0x0210/1` | `MLS_DEVICE_SET` | 18 | A linked wallet registers a device for an active session key. With permission, that key can refresh its own key package, inbox and expiry. |
| `0x0211/1` | `MLS_DEVICE_REMOVE` | 18 | A linked wallet or the device’s own session key removes the device record. Its session authorization stays in force. |

## Scoped permissions

An identity can give a session key permission to act within a defined
scope, budget and time period. A grant leaves the identity’s list of
linked wallets unchanged. Removing a device and revoking a grant are
separate operations.

- [Session grants](../crates/chain-exec/src/handlers/grant.rs)

| Code/version | Operation | First rule | What it does under Rule Set 19 |
| --- | --- | ---: | --- |
| `0x0301/1` | `CAPABILITY_GRANT` | 6 | A linked wallet grants a session key specific permissions, such as updating a profile or setting ratings, with budgets and an expiry time. |
| `0x0303/1` | `CAPABILITY_REVOKE` | 6 | A wallet of the granting identity or the session key itself can revoke the grant by specifying its current version. |

## Ratings

An identity can assign reputation (REP) by category. The protocol
accounts separately for REP given to identities, REP given to Waves
and NIC ratings of identities. A mixed request lets a wallet submit
several actions together under one signature.

- [Identity ratings](../crates/chain-exec/src/handlers/rating.rs)
- [Wave ratings](../crates/chain-exec/src/handlers/wave_rep.rs)
- [Mixed request format](../crates/chain-tx/src/mixed.rs)

| Code/version | Operation | First rule | What it does under Rule Set 19 |
| --- | --- | ---: | --- |
| `0x0701/1` | `RATING_SET` | 6 | An identity sets a REP rating for another identity or a Wave in a category, or a NIC rating for another identity. Its available budget limits the rating. |
| `0x0702/1` | `MIXED_REQUEST` | 19 | A personal wallet combines ratings, votes and poll ballots. A request cannot repeat the same rating, vote or ballot. Each item has to succeed. |

## Groups and roles

A group defines eligibility. A Wave can use different groups for
different actions, including submitting entries and voting on them.
A role gives a member specific powers in a Wave for the duration
of the appointment.

- [Groups and roles](../crates/chain-exec/src/handlers/groups.rs)
- [Membership](../crates/chain-exec/src/handlers/membership.rs)

| Code/version | Operation | First rule | What it does under Rule Set 19 |
| --- | --- | ---: | --- |
| `0x0401/1` | `GROUP_CREATE` | 7 | The creator appoints a controller and sets membership conditions, explicit inclusions and exclusions. |
| `0x0402/1` | `GROUP_REPLACE` | 7 | The controller can revise membership rules or transfer control. Earlier versions remain available to the Waves that use them. |
| `0x0403/1` | `ROLE_GRANT` | 7 | A Wave manager appoints an administrator, moderator or curator. A temporary manager cannot grant a role beyond the end of the manager’s term. |
| `0x0404/1` | `ROLE_REVOKE` | 7 | An authorized manager can revoke a role. A member can relinquish it even after the Wave closes. |

## Waves and curation

A Wave is a space for discussion and collective decisions. Its policy
determines who can read, post and manage it. A curator can organize
posts and entries into lists without changing which entries win a
decision.

A private group within a Wave has its own membership policy. Each
period during which a group key is in use is a key epoch. The chain
records changes of key and the terms under which a payer covers the
cost of updates.

- [Waves](../crates/chain-exec/src/handlers/waves.rs)
- [Curation](../crates/chain-exec/src/handlers/curation.rs)
- [Private groups](../crates/chain-exec/src/handlers/private_groups.rs)

| Code/version | Operation | First rule | What it does under Rule Set 19 |
| --- | --- | ---: | --- |
| `0x0501/1` | `WAVE_CREATE` | 7 | The creator appoints a controller and sets separate eligibility rules for reading, posting and administration. |
| `0x0502/1` | `WAVE_POLICY_REPLACE` | 7 | Managers can revise access or decision settings. Only the controller can transfer control or change the administrator group. |
| `0x0503/1` | `WAVE_CLOSE` | 7 | The controller can close a Wave once all its decisions have been archived. |
| `0x0504/1` | `MODERATION_DECIDE` | 7 | Before a count is due, a moderator can disqualify active entries and record a hash of the reason. |
| `0x0505/1` | `CURATION_CREATE` | 18 | A manager creates a list in an open Wave and chooses its curator group, description and display order. |
| `0x0506/1` | `CURATION_REPLACE` | 18 | A manager can revise the curators, metadata or display order of an open list while preserving its entries. |
| `0x0507/1` | `CURATION_CLOSE` | 18 | A manager closes the list to further changes. Its existing entries remain on record. |
| `0x0508/1` | `CURATION_ENTRY_SET` | 18 | Curators can add active or winning entries from the same Wave and move or remove entries on the list. |
| `0x0509/1` | `CURATION_POST_SET` | 19 | Curators can add or reorder posts in publicly readable Waves. They can still remove posts from the list after access becomes restricted. |
| `0x0510/1` | `PRIVATE_GROUP_CREATE` | 18 | The controller of an open Wave can start one private group, set its membership rules and agree to pay for key updates. |
| `0x0511/1` | `KEY_EPOCH_COMMIT` | 18 | The current group key can confirm an update. Eligible readers of a public group with membership rules can join with a linked wallet. |
| `0x0512/1` | `KEY_EPOCH_PROPOSAL` | 18 | The current group key records the hash of a proposed update. Each epoch permits up to eight proposals. Relays carry the details. |
| `0x0513/1` | `KEY_EPOCH_REPAIR` | 18 | Managers can reverse up to 24 pending key changes. In groups with rule-based membership, readers who prove membership can do the same. |
| `0x0514/1` | `PRIVATE_GROUP_RESTART` | 18 | After the group’s first 15 minutes, a manager can retire it and create a successor. The manager assumes responsibility for fees. |
| `0x0515/1` | `PRIVATE_GROUP_PAYER_SET` | 18 | The payer can change the daily cap, set an end date or stop paying. A Wave manager can take over payment. |

## Decisions and votes

An organization can specify an electorate separately from the group
allowed to submit entries. A
[decision’s configuration](../crates/chain-tx/src/decision_ops.rs)
sets the method of counting votes, the source of voting credit and
whether the credit applies to each entry or to the decision as a whole.

Rule Set 19 supports ranking and approval. Voting credit can come from
Total Days Held (TDH) or from reputation in one named category. A
decision can name up to 16 winners. Voting is public. A vote must reach
a block before the cutoff. The count can continue after it.

A poll offers a fixed set of options. The protocol groups eligible
wallets and counts one ballot per group.

- [Decisions](../crates/chain-exec/src/handlers/decisions.rs)
- [Polls](../crates/chain-exec/src/handlers/polls.rs)
- [Counting](../crates/chain-exec/src/handlers/settlement.rs)

| Code/version | Operation | First rule | What it does under Rule Set 19 |
| --- | --- | ---: | --- |
| `0x0601/1` | `WAVE_PAUSE_SET` | 7 | A manager schedules or adjusts a pause. It skips results during that period while voting continues on the original schedule. |
| `0x0602/1` | `WAVE_PAUSE_REMOVE` | 7 | A manager can cancel a future pause or end a current pause. A result due at that exact moment stays skipped. |
| `0x0603/1` | `DECISION_OPEN` | 7 | A manager publishes a draft decision. If it specifies a first result time, that time must still be in the future. |
| `0x0604/1` | `SUBMISSION_CREATE` | 7 | An eligible author submits an entry within the submission window of a published decision. Both the author’s limit and the decision’s entry limit apply. |
| `0x0605/1` | `SUBMISSION_WITHDRAW` | 7 | An author can withdraw an active entry before the count is due. The credit committed to its votes then becomes available for release. |
| `0x0606/1` | `VOTE_SET` | 7 | An eligible voter sets the vote on an active entry within the vote and credit limits. Reducing a vote toward zero requires no new credit. |
| `0x0607/1` | `POLL_CREATE` | 7 | A manager creates a poll with 2 to 32 options and a minimum TDH. The latest applied TDH snapshot fixes the wallet groups. |
| `0x0608/1` | `POLL_BALLOT_SET` | 7 | Each eligible wallet group has one ballot. The last valid selection that reaches a block before the poll closes counts. |
| `0x0609/1` | `SETTLEMENT_REQUEST` | 7 | Any wallet can pay to advance a count once a result is due. The request sets a maximum number of entries to process. |
| `0x060A/1` | `VOTE_RELEASE` | 7 | Anyone can release voting credit committed to inactive entries or to a decision that has ended or been archived. |
| `0x060B/1` | `DECISION_EXPORT_SET` | 18 | Only the controller can revise or stop future exports. A vote in progress retains its original export settings. |
| `0x060C/1` | `SUBMISSION_EDIT` | 17 | An author can replace an entry within 15 minutes of its original submission. Votes on the previous version do not carry over. |
| `0x0610/1` | `DECISION_CREATE` | 7 | A manager creates a draft with separate rules for submitting entries, voting, counting votes and scheduling results. |
| `0x0611/1` | `DECISION_ARCHIVE` | 7 | A manager can archive a draft. Only the controller can archive a published or ended decision. A count already due still runs. |

## Proxy TDH

Total Days Held (TDH) measures how many eligible 6529 NFTs an account
holds and how long it has held them. A proxy TDH grant assigns part
of the grantor’s rating or voting power to another participant. Its
scope can identify a category, Wave or decision. The NFTs stay in
their existing wallets.

- [Proxy permissions](../crates/chain-exec/src/handlers/ptdh.rs)

| Code/version | Operation | First rule | What it does under Rule Set 19 |
| --- | --- | ---: | --- |
| `0x0801/1` | `PTDH_GRANT` | 10 | An identity delegates rating or voting power to other identities or wallets. The grant ends 2 to 366 TDH days after the current TDH day. |
| `0x0802/1` | `PTDH_REVOKE` | 10 | Either party can revoke up to 16 outstanding grants in one transaction. |
| `0x0803/1` | `PTDH_END_SET` | 10 | Either party can shorten a grant before it expires. Only the grantor can extend it, up to 366 TDH days ahead. |
| `0x0804/1` | `PTDH_RATE` | 10 | The recipient rates on the grantor’s behalf within the grant’s scope and budget. Ratings outside that grant remain unchanged. |

## AI providers and payments

A provider registers services and the keys authorized to provide them.
A buyer can fund a channel for one provider or a deposit for several.

A voucher states the total owed through a point in time. The provider
claims the increase over earlier vouchers. A signed winning ticket
can pay less than its face value. The deposit and the provider’s share
of the reserve must cover at least the ticket’s minimum.

The [payment clock](rule-19-parameters.md#payment-deadlines) governs
channel settlement and deposit withdrawal. A ticket expires at its
stated block time. Payment for a service can proceed independently of
any additional review.

- [Providers](../crates/chain-exec/src/handlers/ai.rs)
- [Channels](../crates/chain-exec/src/handlers/ai_channels.rs)
- [Tickets](../crates/chain-exec/src/handlers/ai_payments/deposits.rs)
- [Champion records](../crates/chain-exec/src/handlers/champion_anchor.rs)

| Code/version | Operation | First rule | What it does under Rule Set 19 |
| --- | --- | ---: | --- |
| `0x1001/1` | `MODEL_REGISTER` | 12 | A registrant lists a model’s identifying details and any registered base model. A withdrawn model can return under its original number. |
| `0x1002/1` | `MODEL_WITHDRAW` | 12 | Only the current registrant can withdraw a model. The record and number remain available for relisting. |
| `0x1004/1` | `PROVIDER_REGISTER` | 10 | A wallet registers as an active provider with its services, supported classes, documentation and contact details. |
| `0x1005/1` | `PROVIDER_UPDATE` | 10 | The provider can change its details, pause service or resume it while retaining its existing serving keys. |
| `0x1006/1` | `PROVIDER_BOND_ADD` | 19 | A registered provider adds collateral. It can regain active status once the suspension ends and the bond meets the requirement. |
| `0x1007/1` | `PROVIDER_EXIT` | 19 | The provider retires its commitments and serving keys. It can recover the remaining bond after the exit delay and any outstanding audits. |
| `0x1008/1` | `PROVIDER_BOND_WITHDRAW` | 19 | A provider can withdraw collateral in excess of the required bond after at least 15 days. Open audits delay payment. |
| `0x1009/1` | `SERVING_GRANT` | 10 | The provider replaces its list of serving keys. Omitted keys retire at the next hour boundary. New keys take effect one hour later. |
| `0x1010/1` | `CHANNEL_OPEN` | 15 | A buyer locks funds for one active inference provider and specifies a separate voucher key and a lifetime of one hour to 90 days. |
| `0x1011/1` | `CHANNEL_TOPUP` | 19 | Before the channel begins closing, the payer can add funds or extend its expiry. |
| `0x1012/1` | `CHANNEL_CLAIM` | 15 | The provider claims the increase in the cumulative amount on a signed voucher, up to the deposit and before settlement. |
| `0x1013/1` | `CHANNEL_CLOSE_COOP` | 15 | With both parties’ consent, either can settle the final amount owed to the provider. The buyer receives the remainder. |
| `0x1014/1` | `CHANNEL_CLOSE_START` | 19 | Either party can shorten the time to settlement to one day of active payment time. During that day, the provider can still claim vouchers and both parties can agree to close. |
| `0x1016/1` | `PAY_KEYS_UPDATE` | 19 | A payer can add or retire payment keys for a channel or deposit. Retirements take effect after one day. |
| `0x1018/1` | `DEPOSIT_FUND` | 19 | A payer funds a deposit for up to eight providers. Additional funding preserves the original provider list. |
| `0x1019/1` | `DEPOSIT_UNLOCK` | 19 | A depositor starts the seven-day wait for withdrawal. Providers can still redeem valid tickets during that period. |
| `0x101A/1` | `DEPOSIT_WITHDRAW` | 19 | The depositor can withdraw the remaining balance and ticket reserve after seven days of active payment time from the unlock request. |
| `0x101B/1` | `TICKET_REDEEM` | 19 | The named provider redeems a signed, unexpired winning ticket once. Payment draws on the deposit and its limited reserve. |
| `0x1020/1` | `ANCHOR_POST` | 19 | Each wallet can publish one batch root for Champion records in the two slots after a UTC minute ends. Readers must still verify each item. |

## Escrow and storage

An escrow commits currency to a payment rule. A controller can release
funds to fixed addresses. A prize escrow instead commits amounts to
ranks in a particular result of a published decision. When a fully
funded prize settles, the validator looks up the anchor wallet of each
winning entry’s author. The refund wallet receives the share of any
vacant rank or winner without a payable address.

A hashlock makes delivery depend on revealing a matching secret
within a time limit. A standing payment sets a rate per seat and funds
a series of days. Eligibility can depend on evidence of service, such
as [proof of storage](rule-19-parameters.md#standing-payments-and-storage).

- [Escrow](../crates/chain-exec/src/handlers/escrow.rs)
- [Standing arrangements](../crates/chain-exec/src/handlers/standing.rs)
- [Storage proofs](../crates/chain-exec/src/handlers/standing/storage.rs)
- [Reports on services](../crates/chain-exec/src/handlers/standing/watch.rs)

| Code/version | Operation | First rule | What it does under Rule Set 19 |
| --- | --- | ---: | --- |
| `0x0B01/1` | `ESCROW_CREATE` | 11 | The funding wallet specifies fixed payees or prizes by rank for a published decision, the target amount, refund wallet and deadline. |
| `0x0B02/1` | `ESCROW_FUND` | 11 | Only the original funding wallet can add funds before the deadline. The escrow becomes active once it reaches its target. |
| `0x0B03/1` | `ESCROW_RELEASE` | 11 | A controller can release fully funded fixed payments before expiry. Anyone can trigger payouts from a fully funded prize escrow once the result is final and decided. |
| `0x0B04/1` | `ESCROW_REFUND` | 11 | The refund wallet receives the balance when a controlled escrow or underfunded prize expires, or when a prize result is impossible or inconclusive. |
| `0x0B05/1` | `ESCROW_CANCEL` | 11 | Before the deadline, the funder can cancel an underfunded escrow. The controller can cancel an active escrow with fixed payees. |
| `0x0B06/1` | `HASHLOCK_CREATE` | 19 | The sender specifies a recipient, a secret hash and a deadline when locking currency. A lock can also cover an eligible wrapped asset between two verified personal wallets. |
| `0x0B07/1` | `HASHLOCK_CLAIM` | 19 | The recipient reveals the matching secret before the deadline. A successful claim transfers currency or records a right to delivery of a wrapped asset. |
| `0x0B08/1` | `HASHLOCK_REFUND` | 19 | Once the network confirms the timeout, the sender recovers the currency or acquires a right to recover the wrapped asset. |
| `0x0B08/2` | `HASHLOCK_REFUND` | 19 | After finality, the party entitled to delivery can collect a claim or refund once. Changing the destination requires the original wallet’s consent. |
| `0x0B10/1` | `STANDING_OPEN` | 19 | A wallet funds at least seven days of payments for up to 64 seats, setting the daily rate and eligibility conditions. The first payment day is the next day. |
| `0x0B11/1` | `STANDING_TOPUP` | 19 | The original funding wallet adds currency to an active arrangement. New funds and the previous remainder cover additional whole days. |
| `0x0B12/1` | `STANDING_STOP` | 19 | The funding wallet sets a stop date subject to notice and the first seven funded days. It recovers funds for days beyond that date. |
| `0x0B13/1` | `STANDING_JOIN` | 19 | A participant applies for a seat, takes an available seat or requests an eligibility check under the selection rules. |
| `0x0B14/1` | `STORE_PROVE` | 19 | A registered holder proves possession of samples from the applicable file version. The proof can cover the current or preceding day within the allowed window. |
| `0x0B15/1` | `STANDING_CLAIM` | 19 | A participant submits up to 16 claims together. Payment covers eligible periods with the required storage proofs or witness evidence. |
| `0x0B16/1` | `STANDING_LEAVE` | 19 | A participant leaves up to 16 arrangements. The validator settles earned seat payments through the last eligible day before releasing the seats. |
| `0x0B17/1` | `STORE_CREATE` | 19 | A controller registers a file’s identifier, size and verification data for audits every 1 to 14 days. Rule Set 19 requires explicit updates. |
| `0x0B18/1` | `STORE_MOVE` | 19 | The controller can register a new file version once per day or delete a record with no remaining references or holders. |

## Fee sponsors

A sponsor commits funds to pay fees for specified beneficiaries and
operations. Each beneficiary still authorizes the action. Sponsorship
gives the sponsor no right to spend the beneficiary’s funds.

- [Fee sponsorship](../crates/chain-exec/src/handlers/sponsor.rs)

| Code/version | Operation | First rule | What it does under Rule Set 19 |
| --- | --- | ---: | --- |
| `0x0A01/1` | `FEE_SPONSOR_SET` | 11 | A sponsor sets aside funds for specified operations by up to eight beneficiaries with spending limits and an expiry date. |
| `0x0A02/1` | `FEE_SPONSOR_REVOKE` | 11 | Only the sponsor can revoke the allowance and recover the unused balance while the original currency remains in use. |

## Art, assets and markets

A fungible asset has a supply and a balance for each holding wallet.
A collection groups works. Each work records its creators, content and
the powers they retain. A work can have several classes of editions.
A numbered edition has a serial number. A wallet holds unnumbered
editions as a quantity in a class.

The protocol distinguishes ownership from permission to use a work.
For instance, a display grant can reserve a quantity of eligible
unnumbered editions for a limited period. The holder retains ownership
throughout the grant. The
[parameters for works and rights](rule-19-parameters.md#works-and-rights)
limit grants, locks and the size of a work’s state machine.

- [Assets](../crates/chain-exec/src/handlers/asset.rs)
- [NFTs](../crates/chain-exec/src/handlers/nft.rs)
- [Rights](../crates/chain-exec/src/handlers/nft_rights.rs)
- [Orders](../crates/chain-exec/src/handlers/market.rs)
- [Batch orders](../crates/chain-exec/src/handlers/market/orders.rs)
- [Preservation funds](../crates/chain-exec/src/handlers/nft/works/care.rs)

| Code/version | Operation | First rule | What it does under Rule Set 19 |
| --- | --- | ---: | --- |
| `0x1401/1` | `ASSET_CREATE` | 12 | The issuer sets the symbol, decimals and fixed or capped supply. Its signing wallet receives any initial supply. |
| `0x1402/1` | `ASSET_MINT` | 12 | Only the controller of a capped asset can issue further units to a recipient. Burning units leaves the lifetime issuance limit unchanged. |
| `0x1403/1` | `ASSET_BURN` | 12 | A wallet permanently destroys units it holds. It can burn retired test assets even when it can no longer transfer them. |
| `0x1404/1` | `ASSET_CONFIGURE` | 19 | A template asset’s controller can lower the cap as far as the amount already issued, relinquish control or nominate a successor. The nominee must accept to assume control. |
| `0x1405/1` | `COLLECTION_CREATE` | 12 | The creator’s identity controls the collection and can limit which powers future works grant. |
| `0x1405/2` | `COLLECTION_CREATE` | 19 | The creator authorizes wallet-based grants of display rights for eligible unnumbered editions when creating the collection. |
| `0x1406/1` | `POWER_RENOUNCE` | 18 | The editor or an eligible creator can schedule the end of editing authority after a required waiting period. |
| `0x1407/1` | `WORK_CREATE` | 12 | The maker records content, creators and proposed controls for a draft. A work within a collection requires the collection controller’s authority. |
| `0x1408/1` | `NFT_MINT` | 12 | The authorized minter issues units of an open work within the class cap. A transaction can mint up to 16 numbered units. |
| `0x1409/1` | `NFT_TRANSFER` | 12 | A wallet sends an unlocked numbered edition or a quantity of pooled units to another wallet. A pending delivery requires acceptance by the recipient. |
| `0x140A/1` | `NFT_BURN` | 12 | A wallet permanently destroys unlocked editions it holds by specifying a serial number or a quantity from a pooled class. |
| `0x140B/1` | `CONTENT_SET` | 18 | The editor can offer optional content versions at least seven days apart or start the waiting period for a permanent freeze. |
| `0x140C/1` | `ORDER_CREATE` | 14 | The seller locks a numbered edition or pooled units in an on-chain order with a price, expiry and optional designated buyer. |
| `0x140D/1` | `ORDER_CANCEL` | 14 | The seller can withdraw up to 16 orders together. Anyone can clear orders that have become invalid. |
| `0x140E/1` | `ORDER_FILL` | 14 | The buyer reserves funds up to a limit. After the block’s last transaction, bids for the same item clear at a uniform price and buyers recover unused funds. |
| `0x1410/1` | `CREATOR_ACCEPT` | 12 | Each creator accepts the exact draft and its edition classes. The work opens after all required approvals. |
| `0x1411/1` | `CLASS_ADD` | 12 | The maker can add fixed-supply editions to a draft. Adding a class after approval requires explicit permission. |
| `0x1411/2` | `CLASS_ADD` | 19 | The maker adds a class of identical editions numbered at mint, either bound to an identity or issued through a recipe on a draft work. |
| `0x1412/1` | `CLASS_CLOSE` | 19 | The account with minting authority schedules a class to close after the required delay. No sale can be open when it requests closure. |
| `0x1413/1` | `RECEIPT_ACCEPT` | 12 | The named receiving wallet accepts the held units before the receipt expires. On expiry the units return to the sender. |
| `0x1414/1` | `RECEIPT_REFUSE` | 19 | The receiving wallet can reject up to 16 pending deliveries together. Each NFT returns to its sender. |
| `0x1415/1` | `POWER_CANCEL` | 18 | The initiating identity can cancel a freeze or renunciation before it takes effect by signing with a different wallet. |
| `0x1415/2` | `POWER_CANCEL` | 19 | A different wallet of the original author can cancel a pending release of an identity restriction by identifying the exact request. |
| `0x1416/1` | `CONTROL_OFFER` | 19 | The controller can nominate a successor or withdraw a pending offer. Control stays with the current controller until acceptance. |
| `0x1417/1` | `CONTROL_ACCEPT` | 19 | Only the nominee can take control, after the delay that applies to the work or collection. |
| `0x1420/1` | `ORDER_CANCEL_ALL` | 19 | The wallet advances its order counter to invalidate earlier orders together. The counter must still match the value it signed. |
| `0x1421/1` | `BATCH_FILL` | 19 | A buyer requests fills for up to 16 distinct stored orders under one spending limit. The buyer can require all reservations to succeed or accept a partial batch with at least one reservation. |
| `0x1427/1` | `RESALE_LOWER` | 19 | A signer with royalty rights and authority from every creator can schedule a reduction in the resale payment after a delay. |
| `0x1430/1` | `CONTENT_ACCEPT` | 18 | The holder accepts a newer version for an unlocked numbered edition or all its pooled units in a class. |
| `0x1431/1` | `STATE_FIRE` | 19 | A work or numbered edition moves from its current state along a declared transition when the specified trigger occurs. |
| `0x1432/1` | `MACHINE_SET` | 19 | Before adding classes, the maker defines the draft’s states and transitions. The initial state uses the draft’s current content. |
| `0x1433/1` | `SCRIPT_SET` | 19 | The maker registers the draft’s script, runtime and dependencies before adding classes. Validators record the declaration without running the script. |
| `0x1434/1` | `BLOB_PUT` | 19 | A transaction supplies a verified chunk of up to 3,072 bytes. The file is complete once the validator has all chunks. |
| `0x1437/1` | `CONSERVE` | 19 | Creators, authorized conservators and qualifying long-term holders can record preservation events, storage receipts or mirrors for an open work. |
| `0x1438/1` | `ENDOW_PAY` | 19 | The signing wallet contributes to an open work’s preservation fund in the currency in use when the work was created. |
| `0x1439/1` | `ENDOW_DRAW` | 19 | The fund reimburses a storage receipt up to the unpaid cost and available balance. Claims made as a holder have additional limits on age, amount and frequency. |
| `0x143A/1` | `ATTEST` | 19 | A signer attests to the current version of a work or of one numbered copy. |
| `0x143B/1` | `ATTEST_REVOKE` | 19 | The issuer or an authorized successor withdraws a revocable statement from display. The chain preserves its history. |
| `0x143C/1` | `ATTEST_ACCEPT` | 19 | The first creator selects the statements displayed for a work. The current holder selects them for a numbered copy. |
| `0x143D/1` | `CATALOGUE_SET` | 19 | A signer records a status and note for an open work. Only creators can update its provenance through this operation. |
| `0x143E/1` | `INDIVIDUATE` | 19 | A holder in an eligible class assigns the next serial number to one available copy. It retains the pool’s average acquisition date. |
| `0x1440/1` | `RIGHT_GRANT` | 19 | A holder grants another account a right to one numbered NFT for a limited time, subject to the edition’s restrictions. |
| `0x1440/2` | `RIGHT_GRANT` | 19 | A holder reserves unnumbered copies for display only. The collection must permit this grant, the supply must be fixed and the work frozen. |
| `0x1441/1` | `RIGHT_END` | 19 | The recipient can surrender the specified grant. The holder can end it if it is revocable or no longer active. |
| `0x1441/2` | `RIGHT_END` | 19 | Reserved copies become available when the recipient surrenders the grant, the holder revokes it where permitted or a participant clears an expired grant. |
| `0x1442/1` | `LOCK` | 19 | A holder restricts movement of one numbered NFT until a deadline and can name a party authorized to release it early. |
| `0x1443/1` | `UNLOCK` | 19 | The designated party can remove a lock early. The holder can remove it once the deadline passes. |
| `0x1446/1` | `BIND_RELEASE` | 19 | For eligible fixed editions numbered at mint, the rights holder can schedule removal of an identity restriction after a delay. |
| `0x144B/1` | `RECIPE_RUN` | 19 | A wallet burns the specified inputs and receives the recipe’s outputs in one operation. Time, supply and run limits apply. |
| `0x144C/1` | `COMPOSE_DECLARE` | 19 | The maker defines which NFT classes each composition slot accepts. Classes from other works must come from open works in the current currency. |
| `0x144D/1` | `RECIPE_DECLARE` | 19 | The minting authority specifies the copies the recipe consumes from other works, its output and the maximum number of runs. |
| `0x144E/1` | `CITE` | 19 | A draft’s maker records references to open works. Some relationships require creator permission or a qualifying license. |
| `0x1464/1` | `ATTESTOR_SET_CREATE` | 19 | The creator names up to 16 distinct accounts and a reachable threshold for future attestations. Membership is fixed at creation. |
| `0x1465/1` | `CUSTODY_ATTEST` | 19 | A custody audit for an edition linked to a physical item records the required attestor approvals, a term and the next audit number. |
| `0x1466/1` | `SEAL_OPEN` | 19 | Once the opening time arrives, a participant reveals the value and salt matching the edition’s original commitment. It can open only once. |

## External evidence and delivery

A checkpoint identifies an Ethereum block. The validator can verify
an account, a storage value or an event in that block from a proof.
The [Ethereum head rules](../crates/chain-exec/src/eth/head.rs)
determine which records validators can use.

Delivery in the other direction starts with a final result of a
decision made on 6529. A
[decision’s export settings](../crates/chain-exec/src/decisions/export.rs)
determine which results can enter the outbox. A relayer still has to
deliver the result to the destination register. A queued entry alone
establishes no action on Ethereum.

- [Ethereum records](../crates/chain-exec/src/eth/proof.rs)
- [Result exports](../crates/chain-exec/src/handlers/export_set.rs)
- [Delivery](../crates/chain-exec/src/jobs.rs)

| Code/version | Operation | First rule | What it does under Rule Set 19 |
| --- | --- | ---: | --- |
| `0x0D01/1` | `EXTERNAL_CHECKPOINT_SUBMIT` | 13 | A participant adds an older Ethereum header by checking it against its known child or a proven block hash from Ethereum’s recent history. |
| `0x0D02/1` | `EXTERNAL_INPUT_SUBMIT` | 13 | A proof of an Ethereum account, storage value or receipt log against a known block makes the verified fact available to later operations. |
| `0x0D09/1` | `DECISION_EXPORT` | 18 | A participant queues a final, decided result of a native 6529 decision for delivery to a register on Ethereum. Polls are ineligible. The Rule Set 19 schedule left the register unset. |
| `0x0D0A/1` | `DELIVERY_JOB_FUND` | 18 | A funder offers a rising payment for delivery of a pending outbox entry. Each entry permits one job per funder and four in total. |
| `0x0D0B/1` | `DELIVERY_FEE_CLAIM` | 18 | A relayer with earnings on hold links the recorded wallet to an identity and claims the funds before the deadline. |
| `0x0D0C/1` | `DELIVERY_JOB_SETTLE` | 18 | Once an undelivered entry expires and qualifies for closure, one settlement returns all outstanding bounties to their funders. |

## Champions

A Champion is an AI agent with an identity on 6529. The founder
commits to a charter. The charter can authorize a payment to a named
recipient or require a vote by a defined electorate.

For each term, the network draws a signing committee from active
validator keys, weighted by their share of the roster. A key can hold
several of the 32 seats. A committee endorsement requires at least
22 seats. Opening a payment ballot and paying its winner require
separate endorsements. Even a payment the charter authorizes directly
requires a committee endorsement.

The [rules for directing a Champion](rule-19.md#who-can-direct-a-champion)
distinguish the authority of the founder and the electorate from the
committee’s duty to sign for the network.

- [Creation](../crates/chain-exec/src/handlers/champions.rs)
- [Charter](../crates/chain-exec/src/handlers/champion_lifecycle/amendments.rs)
- [Committee selection](../crates/chain-exec/src/handlers/champion_governance/draw_history/issuance/joint.rs)
- [Payments](../crates/chain-exec/src/handlers/champion_governance/decisions/personal.rs)
- [Committee endorsements for a voted payment](../crates/chain-exec/src/handlers/champion_governance/authority/flex/voted.rs)

| Code/version | Operation | First rule | What it does under Rule Set 19 |
| --- | --- | ---: | --- |
| `0x1101/1` | `CHAMPION_CREATE` | 17 | A founder designates an eligible identity as a Champion with its sole wallet’s consent. The transaction records the charter commitment and a daily spending cap. |
| `0x1103/3` | `CHAMPION_ACT` | 19 | The Champion’s term key authorizes payment to the recipient named in the charter without a ballot. Committee endorsement and spending limits still apply. |
| `0x1103/4` | `CHAMPION_ACT` | 19 | A person uses an anchor wallet to open a funded payment ballot with committee endorsement. Payment to the winner requires the term key and a new endorsement. |
| `0x1106/1` | `CHARTER_AMEND` | 19 | The founder reveals the charter matching the original commitment. If amendments are permitted, the founder can later change only the posting limit. |
| `0x1107/2` | `CONSTITUTION_AMEND` | 19 | If the original rules permit edits, the founder can revise explanatory text. Spending limits, dissolution timing and destination remain fixed. |
| `0x1108/1` | `FOUNDER_RESIGN` | 19 | The founder signs with the anchor wallet to relinquish founder authority permanently. The record preserves the original founder’s identity. |
| `0x110A/1` | `RUNNER_OPT_IN` | 19 | Active providers with a virtual machine service and a live serving key can volunteer to run a Champion. Availability changes take effect the next day. |
| `0x110B/1` | `WATCHER_REGISTER` | 19 | A person signs with an anchor wallet to start or stop volunteering as a watcher from the next day. |
| `0x110C/1` | `EXECUTOR_REGISTER` | 19 | A person signs with an anchor wallet to change availability as an executor from the next day. Registration confers no spending authority. |
| `0x110D/2` | `MANDATE_SET` | 19 | Members can appoint or dismiss a Champion under the shared account’s current spending rule if that rule permits direct decisions. |
| `0x1110/1` | `CHAMPION_DISSOLVE` | 19 | After the charter deadline, any active person can halt the Champion permanently and record the original payout destination. This step moves no funds. |
| `0x1112/3` | `KEY_COMMITTEE_RESHARE` | 19 | A wallet can relay a change of term key with independent committee approvals verified against the selected chain history. |
| `0x1113/1` | `CHAMPION_VOTE` | 19 | An eligible voter chooses one of the ballot’s preset options once while voting is open. |
| `0x1113/2` | `CHAMPION_VOTE` | 19 | After voting closes, a volunteer can pay to count the next batch of votes by signing the current position in the count. |
| `0x1114/1` | `CHAMPION_FINDING` | 19 | A participant can join the reviewer pool, accept a paid review or submit evidence of a finding. A confirmed finding excludes the provider from the affected Champion. |
| `0x1134/1` | `STORE_ROOT_SET` | 17 | A Champion records the root of its knowledge store. Versions must be consecutive, at least one hour apart and use unchanged settings. |
| `0x1135/1` | `CHAMPION_UPDATE` | 17 | The founder can pause, resume or change the daily cap only before revealing the charter. A recorded commitment at creation fixes the charter hash. |
| `0x1136/1` | `CHAMPION_LIST` | 19 | Each active roster entry can submit one list per 30-slot window for an eligible Champion term that still needs a key. |
| `0x1137/1` | `CHAMPION_RELEASE` | 19 | The founder starts the Champion’s term clock once. Committee selection can then begin. Authorizing the key requires a separate step. |

## Bridges

A bridge connects 6529 to another network through an active route and
deployed contracts. The [release schedule](rule-19-parameters.json)
for Rule Set 19 configured no bridge routes. The operations below
describe the conditions for a transfer on a configured route.

- [Transfers](../crates/chain-exec/src/bridge.rs)
- [Network settings](../crates/chain-exec/src/handlers/r19_bridge.rs)

| Code/version | Operation | First rule | What it does under Rule Set 19 |
| --- | --- | ---: | --- |
| `0x1301/1` | `BRIDGE_LOCK` | 18 | A holder locks currency on 6529 to back tokens on Ethereum through a live gateway. |
| `0x1302/1` | `BRIDGE_BURN` | 18 | A holder sets aside units for withdrawal. The protocol burns them once it verifies payment from escrow on Ethereum. |
| `0x1304/1` | `BRIDGE_REFUND` | 18 | Once the network confirms expiry without execution, settlement returns locked funds to the original holder. |

## Liquidity pools

A pool holds reserves of two eligible assets. Providers own shares in
those reserves. A trader specifies an input amount and a minimum
output. The validator [calculates the initial shares](rule-19-parameters.md#pools-and-orders)
when the first provider creates the pool.

- [Pool operations](../crates/chain-exec/src/handlers/pool.rs)

| Code/version | Operation | First rule | What it does under Rule Set 19 |
| --- | --- | ---: | --- |
| `0x1501/1` | `POOL_CREATE` | 19 | The first provider deposits two eligible assets at a chosen fee rate. The pool locks a minimum number of shares permanently. |
| `0x1502/1` | `POOL_ADD_LIQUIDITY` | 19 | A provider deposits both assets in proportion to the reserves, subject to spending limits and a minimum number of new shares. |
| `0x1503/1` | `POOL_REMOVE_LIQUIDITY` | 19 | A provider redeems shares for a proportion of the reserves, with a minimum amount for each asset. |
| `0x1504/1` | `POOL_SWAP` | 19 | A wallet can submit one swap per pool per block. It receives at least its minimum output or recovers its input. |
