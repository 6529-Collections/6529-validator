# Independent Ethereum verification

The second reader recomputes header hashes, transaction roots, receipt
roots and state proofs from the records in this folder. Its mainnet and
Sepolia examples date from 14 October 2026.

| File | Case |
| --- | --- |
| `block-26165479.json` to `block-26165482.json` | The midnight cutoff on 11 October 2026 and the two blocks before the cutoff block |
| `block-26193946.json` | Type 3 and type 4 transactions |
| `proof-26193946.json` | A Manifold contract and storage slots 0 to 3 |
| `proof-absent-26193946.json` | A missing account, zero hashes and an empty storage proof |
| `block-1150000.json` | Homestead’s first block, including contract creation |
| `block-4369999.json` | Receipts from the last block before Byzantium |
| `block-16059814.json` | The FirstGM burn |
| `forks.json` | The first block of each recorded mainnet fork and its predecessor where one exists |
| `sepolia-block-11856336.json` and `sepolia-block-11856337.json` | Headers around Amsterdam |
| `sepolia-block-11916199.json` | ETH transfer logs, transactions and receipts |

The stored records omit fields the tests can derive. For example, the
[receipt reader](../receipts.rs) can rebuild a receipt’s bloom filter
from its logs. The [proof tests](../proof.rs) check the results against
the state root. Compare the [other reader’s examples](../../../ethverify/tests/fixtures/README.md)
when the two readers disagree.
