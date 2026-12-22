# Ethereum headers, transactions and receipts

The tests rebuild Ethereum blocks from recorded headers, transactions
and receipts. A local test chain supplies the state proof. The remaining
records came from Ethereum mainnet and Sepolia on 14 October 2026.
The files record the source and date. You can run the tests offline.

## Which blocks matter

| Record | What it checks |
| --- | --- |
| `block-26165479.json` through `block-26165482.json` | The two blocks around midnight UTC on 11 October 2026 and their parents |
| `block-26193563.json` | A finalized block with typed transactions |
| `transactions-<n>.json` | The full transactions for each of those five blocks |
| `proof-devnet.json` | A storage proof from a local test contract |
| `transitions-mainnet.json` | Both sides of London, Paris, Shanghai, Cancun, Prague and Osaka |
| `transitions-sepolia.json` | The Amsterdam transition on Sepolia |
| `sepolia-block-11916429.json` | Transfer logs under Amsterdam |

The [cutoff test](../cutoff.rs) uses block 26,165,481 at 23:59:59 UTC
and block 26,165,482 at 00:00:11 UTC. The final second before midnight
belongs to the earlier calculation.

The [transaction tests](../transactions.rs) reconstruct each encoding
and compare the transaction root with the header. The
[receipt tests](../receipts.rs) check the receipts against their own root.
Read log positions from receipts. On Sepolia, an ETH transfer during a
call can add a log after other logs in that transaction.

The [proof tests](../proofs.rs) use a local example to keep the contract
owner’s address out of the proof. Generating another local chain can
change the block hash while leaving the tested storage values the same.
