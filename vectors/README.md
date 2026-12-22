# Validator test vectors

A test vector pairs an input with the result a rule requires. You can
use the same vector to check independent implementations or to isolate
the first calculation on which they disagree.

Some inputs must yield no result. The Total Days Held (TDH) tests
distinguish an error in the [vector format](tdh/README.md#vector-format)
from a transfer history that violates a rule. The distinction matters
because a reader that rejects the file never tests the rule.

## Check a transfer history

For each transfer from an ordinary wallet, the validator checks that
the sender holds enough copies at that point in the transaction. It
then combines transfers of the same token within the transaction to
find the net change at each address.

In [example 44](tdh/44-invalid-underflow-before-netting.json), a wallet
holds one copy of a Meme. It sends two copies and receives both back
in the same transaction. The net change is zero. The first transfer
exceeds the wallet’s balance, so the calculation must reject the input.
Both TDH readers accept the file’s format and check that the calculation
[returns no result](tdh/README.md#types).

## Check the file format

Each file in [tdh-no-vector](tdh-no-vector) contains a format error.
The reader must reject each file before the TDH calculation begins.
Keep the original bytes. A text editor can replace an invalid byte
with a valid Unicode character and remove the error the test covers.

Run these commands from the repository root. The Cargo command uses
the [build prerequisites](../docs/development.md) and a local copy
of the locked dependencies.

```sh
cargo run --locked --offline -q -p tdh-core --bin tdh-vectors -- vectors/tdh-no-vector
```

Expect exit status 1 and 17 lines containing `FAIL: vector error:`.
Look for one such line per file. The exit status alone cannot tell
you whether the reader rejected a file at the correct step.

## Find a test

| Question | Examples | Check |
| --- | --- | --- |
| Which copy keeps its age? | [Daily TDH](tdh/README.md) | [First reader](../crates/tdh-core/tests/vectors.rs) and [second reader](../crates/tdh-b/tests/vectors.rs) |
| Which rule applies to an empty slot? | [Schedule](../crates/chain-node/release) | [Release clock](../crates/chain-node/tests/rule19_release_clock.rs) |
| Which votes change the branch a validator follows? | [Validator examples](../crates/chain-node/vectors) | [Branch selection](../crates/chain-node/tests/forkchoice_vectors.rs) |
| How does the network price a transaction? | [Fee market](../crates/chain-econ/vectors/fee-market.json) | [Fee tests](../crates/chain-econ/tests/fee_market.rs) |
| Which event bytes agree across clients? | [Wave events](../crates/wave-events/tests/vectors/PROVENANCE.md) | [Event checks](../crates/wave-events/tests/interim_v1_vectors.rs) |

## Compare rule versions

Some tests retain earlier results to show how a rule changed. In a
source comment, “draft A” and “draft B” identify two sets of expected
results within that file. The labels have no meaning outside the file.
To determine which result the network accepts, check the rule version
in force at the block’s slot.

You can replay the cases without the programs that generated them.
Some generators require separate models. The test for each case
identifies the bytes or values to compare.

## Verify the files

The [manifest](manifest.json) records a SHA-256 digest for each data
file and Python script in the vector and fixture directories. It also
covers the release schedule files. The [checker](../scripts/check_vectors.py)
compares both the list of paths and the bytes at each path.

```sh
python -I -B scripts/check_vectors.py
```

For version 0.31.18, expect
`Verified 524 fixture, generator and schedule digests.`
If a file is missing or its bytes differ, the checker names the path.

The check establishes agreement with the manifest. It cannot detect a
change to a file if someone also updates its digest. Review each input
and expected result together, then run the test that reads them. If the
result changes, identify the rule that accounts for it and show the
calculation.
