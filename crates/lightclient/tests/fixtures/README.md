# Ethereum light client examples

A validator checks a finalized Ethereum execution block against a beacon
header. The records here reproduce one such check on 14 October 2026.
The [manifest](manifest.json) gives the requests, recorded hashes and
the starting root for the test.

The [mainnet test](../mainnet.rs) starts with `bootstrap.json` at
slot 15,409,152. It uses `updates.json` for periods 1881 to 1883 and the
finality update in `finality_update.json`. The finalized header at slot
15,432,576 names execution block 26,193,566. The test compares the fields
it shares with `execution_block.json`.

The example uses a provider’s finalized header as its starting point.
A second provider confirmed the root. That comparison establishes what
those providers reported. A live validator still needs a trusted starting
point of its own.

## Crossing a fork

The [fork examples](forks/manifest.json) pair an update before a fork
with one after it. The header format changes at the boundary.

| Transition | Periods | Finalized execution block |
| --- | --- | ---: |
| Bellatrix to Capella | 757 and 758 | 17,038,937 |
| Capella to Deneb | 1052 and 1053 | 19,429,258 |
| Deneb to Electra | 1421 and 1422 | 22,433,082 |

The [fork tests](../forks.rs) check the chains of updates. Read the
[boundary cases](../fork_boundary.rs) to see how the reader handles
the change of format.
