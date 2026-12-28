# Transactions under Rule Set 20

Rule Set 20 keeps the [213 forms under Rule Set 19](rule-19-operations.md) and adds 95. Each form pairs an operation code with a version. A wallet can submit 308 forms across 277 codes. Ten other instructions require a NETWORK proposal.

For example, `0x142C/1` and `0x142C/2` both fill a basket. The version tells the validator which fields the sender signed. The [transaction definitions](../crates/chain-tx/src/actions.rs) and [additional versions](../crates/chain-tx/src/beyond.rs) give the full list of changes.

## New transaction forms

| Code and version | Operation |
| --- | --- |
| `0x0604/2` | `SUBMISSION_CREATE` |
| `0x0B19/1` | `STORE_FOLLOW` |
| `0x1015/1` | `CHANNEL_REQUEST_POST` |
| `0x1030/1` | `AUDIT_CHALLENGE` |
| `0x1031/1` | `AUDIT_RESPONSE` |
| `0x1032/1` | `AUDIT_VERDICT` |
| `0x1034/1` | `FAULT_SUBMIT` |
| `0x1035/1` | `AUDITOR_JOIN` |
| `0x1036/1` | `AUDITOR_UPDATE` |
| `0x1037/1` | `COMMITMENT_REGISTER` |
| `0x1038/1` | `COMMITMENT_RETIRE` |
| `0x1406/2` | `POWER_RENOUNCE` |
| `0x1407/2` | `WORK_CREATE` |
| `0x1408/2` | `NFT_MINT` |
| `0x140B/2` | `CONTENT_SET` |
| `0x140E/2` | `ORDER_FILL` |
| `0x1410/2` | `CREATOR_ACCEPT` |
| `0x1411/3` | `CLASS_ADD` |
| `0x1412/2` | `CLASS_CLOSE` |
| `0x1415/3` | `POWER_CANCEL` |
| `0x1422/1` | `AUCTION_CREATE` |
| `0x1423/1` | `AUCTION_BID` |
| `0x1424/1` | `AUCTION_SETTLE` |
| `0x1425/1` | `SALE_BID` |
| `0x1426/1` | `SALE_SETTLE` |
| `0x1428/1` | `SEALED_COMMIT` |
| `0x1429/1` | `SEALED_REVEAL` |
| `0x142A/1` | `SEALED_SETTLE` |
| `0x142B/1` | `BASKET_CREATE` |
| `0x142C/1` | `BASKET_FILL` |
| `0x142C/2` | `BASKET_FILL` |
| `0x142D/1` | `MATCH_OFFER_CREATE` |
| `0x142E/1` | `MATCH_OFFER_FILL` |
| `0x142F/1` | `MARKET_CANCEL` |
| `0x1431/2` | `STATE_FIRE` |
| `0x1432/2` | `MACHINE_SET` |
| `0x1435/1` | `SEED_TERMS_SET` |
| `0x1436/1` | `SEED_FINALIZE` |
| `0x1437/2` | `CONSERVE` |
| `0x1446/2` | `BIND_RELEASE` |
| `0x1447/1` | `VAULT_DEPOSIT` |
| `0x1448/1` | `VAULT_WITHDRAW` |
| `0x1449/1` | `SLOT_EQUIP` |
| `0x144A/1` | `SLOT_REMOVE` |
| `0x1450/1` | `DISTRIBUTE` |
| `0x1451/1` | `DISTRIBUTION_CLAIM` |
| `0x1452/1` | `LIEN_SET` |
| `0x1452/2` | `LIEN_SET` |
| `0x1453/1` | `LIEN_FUND` |
| `0x1454/1` | `LIEN_SETTLE` |
| `0x1454/2` | `LIEN_SETTLE` |
| `0x1455/1` | `LIEN_RELEASE` |
| `0x1456/1` | `APPROVAL_OPEN` |
| `0x1457/1` | `APPROVAL_SIGN` |
| `0x145B/1` | `SETTLEMENT_CLAIM` |
| `0x1460/1` | `EXPORT` |
| `0x1461/1` | `RETURN` |
| `0x1467/1` | `NFT_BRIDGE_OPEN` |
| `0x1468/1` | `RECLAIM` |
| `0x1801/1` | `PARTY_REPLACE` |
| `0x1802/1` | `BALLOT_OPEN` |
| `0x1803/1` | `BALLOT_VOTE` |
| `0x1804/1` | `FIELDS_SET` |
| `0x1805/1` | `FIELD_WRITE` |
| `0x1806/1` | `RENEW` |
| `0x1807/1` | `RULE_LOWER` |
| `0x1808/1` | `EARN_CLAIM` |
| `0x1809/1` | `STATE_SETTLE` |
| `0x1840/1` | `REACH_DECLARE` |
| `0x1841/1` | `REACH_NARROW` |
| `0x1842/1` | `COURT_STOP` |
| `0x1843/1` | `COURT_RELEASE` |
| `0x1844/1` | `COURT_RECOVER` |
| `0x1845/1` | `RECOVER_TAKE` |
| `0x1846/1` | `COURT_PAUSE` |
| `0x1847/1` | `COURT_PAY` |
| `0x1848/1` | `COURT_FINDING` |
| `0x1849/1` | `REVOKE` |
| `0x184A/1` | `FREEZE` |
| `0x184B/1` | `STOP_CLEAR` |
| `0x1880/1` | `ACCOUNT_OPEN` |
| `0x1881/1` | `ACCOUNT_PAY` |
| `0x1882/1` | `ACCOUNT_DRAW` |
| `0x1883/1` | `ACCOUNT_EXIT` |
| `0x1884/1` | `ESCROW_OPEN` |
| `0x1885/1` | `ESCROW_SUBSCRIBE` |
| `0x1886/1` | `ESCROW_MEET` |
| `0x1887/1` | `ESCROW_BOND` |
| `0x1888/1` | `ESCROW_DRAW` |
| `0x1889/1` | `ESCROW_SETTLE` |
| `0x188A/1` | `ESCROW_CLAIM` |
| `0x188B/1` | `PAYORDER_SET` |
| `0x188C/1` | `PAYORDER_RUN` |
| `0x188D/1` | `LIMIT_CONSENT` |
| `0x188E/1` | `LIEN_AUCTION` |

## NETWORK proposal instructions

The [proposal handler](../crates/chain-tx/src/network.rs) checks which instructions the rules allow. Rule Set 20 adds `ETH_REGISTER_END` and `OUTBOUND_AUTHORIZE`. Approval of an outbound instruction creates a record on 6529chain. Sending that record to Ethereum takes a separate step.

| Code and version | Instruction |
| --- | --- |
| `0x0D03/1` | `ETH_CALL_APPROVE` |
| `0x0D04/1` | `ETH_LANE_VOID` |
| `0x0D05/1` | `ETH_LIMIT_LOWER` |
| `0x0D07/1` | `ETH_REGISTER_END` |
| `0x0D08/1` | `MAIN_STAGE_SET` |
| `0x0D20/1` | `OUTBOUND_AUTHORIZE` |
| `0x110E/1` | `FREEZE_APPLY` |
| `0x110F/1` | `FREEZE_LIFT` |
| `0x1305/1` | `BRIDGE_LINE_SET` |
| `0x1306/1` | `BRIDGE_LINE_MOVE` |

Run `cargo test --locked -p chain-tx --test operation_guide` to check both lists against the client. A listed operation can still require a particular signer, a prior record or a network setting. See the [activation guide](rule-20.md) and [parameter changes](rule-20-parameters.md).
