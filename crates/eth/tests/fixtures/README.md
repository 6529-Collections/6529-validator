# Read a day of Ethereum history

The Ethereum reader checks which blocks contain a transfer that changes
a holder’s Total Days Held (TDH). The files here preserve the records it
needs to repeat that check offline. The block and claim examples date
from 15 October 2026.

| Record | Case |
| --- | --- |
| `block-26193736.json` | A block with 53 receipts and transactions of types 2 and 3 |
| `block-26192078.json` | A block with 181 receipts and transactions of four types |
| `block-19185167.json` | A NextGen example with 87 receipts |
| `block-26066231.json` | A block with 140 receipts |
| `block-26193786.json` | A header whose bloom filter rules out the relevant addresses |
| `floors-26194440.json` | Manifold claim limits and storage proofs for a range of Memes |
| `floors-26165481.json` | Claim limits at the cutoff for 11 October 2026 |

The [archived blocks](era1-13360862-13360864.era1) cover 13,360,862
through 13,360,864. The middle block contains the deployment of
Gradients. The [proof file](era1-13360862-13360864-proofs.json) lets
the [archive test](../era1.rs) check the three headers against the
epoch root without storing the other 8,189 blocks here.

For the blocks on either side of midnight, see the
[execution examples](../../../ethverify/tests/fixtures/README.md).
The [light client examples](../../../lightclient/tests/fixtures/README.md)
show how to connect an execution block to a finalized beacon header.
