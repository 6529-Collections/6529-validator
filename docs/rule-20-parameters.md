# Rule Set 20 parameters

[Rule Set 20](rule-20.md) adds 13 settings and changes two Ethereum time limits. This leaves [310 settings](rule-20-parameters.json) in force at slot 133,920. The [Rule Set 20 schedule](../crates/chain-node/release/schedule.prev.bin) preserves all 19 earlier entries.

The table gives the values in the order in which the validator reads them. For storage, the three numbers are the item count, byte limit and resource limit. Each NFT bridge entry holds two Ethereum line numbers and a closing flag. Three zeros mean the entry is empty.

| Key | Name | Bytes | Value | Meaning |
| --- | --- | --- | --- | --- |
| `0x021d` | `sectionCap.13` | 14 | 1, 4,096, 0 | One signed storage attachment of up to 4,096 bytes. The last number is the resource limit. |
| `0x063b` | `approvalFactsUntil` | 8 | 1,800,974,423 | Approval facts require a header before this Ethereum timestamp. |
| `0x0b6d` | `auditRefMax` | 1 | 1 | Maximum number of audit references. |
| `0x1052` | `maxLienMs` | 8 | 31,536,000,000 | Maximum duration of a lien, one year of 365 days. |
| `0x1053` | `lienOfferMs` | 8 | 2,592,000,000 | A lien offer can last 30 days. |
| `0x1054` | `minRefiMs` | 8 | 86,400,000 | Minimum time to refinance, one day. |
| `0x1055` | `maxRefiMs` | 8 | 2,592,000,000 | Maximum time to refinance, 30 days. |
| `0x1056` | `approvalLifeMs` | 8 | 2,592,000,000 | Lifetime of a resale approval, 30 days. |
| `0x1060` | `nftBridge.1` | 5 | 0, 0, 0 | No NFT bridge in the first position. |
| `0x1061` | `nftBridge.2` | 5 | 0, 0, 0 | No NFT bridge in the second position. |
| `0x1062` | `nftBridge.3` | 5 | 0, 0, 0 | No NFT bridge in the third position. |
| `0x1063` | `maxNftBridges` | 1 | 1 | The chain can configure at most one NFT bridge at a time. |
| `0x1064` | `nftWindowSec` | 8 | 604,800 | The NFT bridge window lasts seven days. |
| `0x1065` | `nftReturnWaitMs` | 8 | 2,592,000,000 | The return wait lasts 30 days. |
| `0x1203` | `ethKnownUntil` | 8 | 1,800,974,423 | Validator stops reading Ethereum headers at this timestamp. |

Run `python3 -I -B scripts/rule_parameters.py --check` to compare these values with the [binary schedule](../crates/chain-node/release/schedule.bin). The check also verifies the [Rule Set 19 table](rule-19-parameters.md), the [Rule Set 21 table](rule-21-parameters.md) and the digest of each schedule.
