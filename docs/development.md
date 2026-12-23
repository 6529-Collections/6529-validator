# Build and test 6529 Validator

A development build lets you check how the client selects a rule set,
decodes a transaction and applies the rules to it. You can also run both
implementations of the Total Days Held (TDH) calculation. These checks
use test inputs and require neither a wallet nor a running validator.

To follow the live testnet, use the [released application](operating.md#choose-the-release).
It includes the [genesis records](#where-network-participation-begins)
that a build from this checkout alone lacks.

## What you need

- Rust **1.96.0** and Cargo. The [toolchain file](../rust-toolchain.toml)
  also selects Clippy and rustfmt.
- A C compiler and linker. On Windows, use the MSVC toolchain with the
  Windows SDK and keep the build path short.
- Python 3.12 for the repository checks and Node.js 22 or later for the
  page tests.

Run the commands from the repository root. Cargo uses the versions in
[Cargo.lock](../Cargo.lock). Commands with `--offline` require those
dependencies in your local cache. On a new machine, omit `--offline`
so Cargo can fetch them from the registry. Keep `--locked`. If Cargo
asks to change the lockfile, check your Rust version and checkout
before continuing.

## Make a development build

~~~sh
cargo build --locked --offline -p validator
~~~

Cargo puts the executable in `target/debug` by default. If you set
`CARGO_TARGET_DIR`, look in its `debug` subdirectory. The executable
is `validator.exe` on Windows and `validator` on Linux and macOS.

Run the executable with `--version --json` to print the build record
and exit. Check these fields before you interpret the test results.

| Field | Expected value in a fresh source build |
| --- | --- |
| `release` | `0.31.18` |
| `tdh_rule_version` | `tdh-v1.4` |
| `build` | `development` |
| `chain_genesis` | `null` |

The `commit` field identifies the revision when Git can supply it.
It can say `unknown` in an archive. The release number identifies
the version of the source. It cannot verify a publisher’s signature.

## Check the change of rules

The slot of a block determines which rules the validator applies.
Rule Set 19 took effect at slot 110,880 on 22 December 2026 at
00:00 UTC. An empty slot at that boundary does not delay the change.

~~~sh
cargo test --locked --offline -p chain-node --test rule19_release_clock -p chain-tx --test rule19_inventory
cargo test --locked -p chain-tx --test operation_guide
python -I -B scripts/rule_parameters.py --check
~~~

Use `python3` if that is the name of your Python 3 interpreter.

1. The first command runs two test programs with three tests each.
   The [clock tests](../crates/chain-node/tests/rule19_release_clock.rs)
   compare the schedule with a digest from an independent encoder. They
   also check where an older client stops if the first slot under the
   new rules has no block. The [operation tests](../crates/chain-tx/tests/rule19_inventory.rs)
   check which transaction forms the client recognizes before it reads
   the body.
2. The second command [checks the transaction guide](../crates/chain-tx/tests/operation_guide.rs).
   Each of the 213 [code and version pairs](rule-19-operations.md) must
   appear once, with its name and the first rule set that supports it.
   A missing or repeated pair fails the test.
3. The Python check compares the public tables with the binary schedule
   and the client’s parameter registry. Expect 297 entries in the JSON
   file and 52 rows in the [table of additions](rule-19-parameters.md).

### Check how the client executes an operation

The validator can recognize a transaction and still reject it under the
[execution rules](rule-19.md). For a [handle claim](rule-19.md#when-can-an-identity-claim-a-handle),
the client checks both the identity’s TDH and the age of each wallet link.

~~~sh
cargo test --locked --offline -p chain-exec --test rv8_handles rule_19_
~~~

Two tests load the Rule Set 19 schedule from this release. One checks
which wallets count toward the 1,000 TDH requirement. The other checks
the wait between claims and the reservation on a released name. It
compares the last millisecond of each restriction with the instant it ends.

## Check the daily calculation

Each test vector gives the calculation an input and an expected result.
Start with the first implementation.

~~~sh
cargo run --locked --offline -q -p tdh-core --bin tdh-vectors -- vectors/tdh
~~~

Expect 108 of 108 examples to pass, with 1,336 checks. To check both
implementations against the same files, run the two test programs.

~~~sh
cargo test --locked --offline -p tdh-core -p tdh-b --test vectors
~~~

To reproduce a result by hand, follow
[one copy moving between three wallets](../vectors/tdh/README.md#follow-one-copy).
The [test data guide](../vectors/README.md) explains how to distinguish a
malformed input file from a valid file that describes an invalid transfer.

## Where network participation begins

A validator needs the starting records of the chain, or
[genesis](glossary.md#genesis), to verify the live network. This
checkout contains the [expected hashes](../crates/chain-node/genesis/genesis.hashes).
The records include wallet addresses and are absent from this checkout.

The [build check](../crates/chain-node/src/slot_check.rs) requires
`network-id`, `roster`, `schedule` and `left-out` together. It rejects a
partial set or a hash mismatch. A release that requires genesis also
rejects a missing set. Some transitions require additional import files
whose hashes appear in the schedule.

The [release schedule](../crates/chain-node/release/schedule.json)
determines when the rules change. Its hashes cannot reconstruct the
missing records. Enabling Cargo’s release optimizations does not supply
those records. Keep a live validator’s data folder outside the source
checkout.

## Which tests to run next

Three block test targets need the `test-chain` feature. Without it,
Cargo can report success after running zero tests in those files.

~~~sh
cargo test --locked --offline -p chain-block --features test-chain --test rule19_capacity --test rule19_standing --test rule19_switch
~~~

The [workspace checks](../.github/workflows/ci.yml) cover Linux, macOS
and Windows. Each platform runs the workspace and the peer delivery
simulations on separate machines. Run both to check a change to block
delivery. The examples below use a POSIX shell.

~~~sh
P2P_DELIVERY_SIMS=skip cargo test --workspace --locked --offline --no-fail-fast
~~~

Run the [delivery simulations](../crates/p2p/tests/chain_home_delivery.rs)
on an idle machine. The simulation runs hundreds of peers in real time.
Use the same compiler settings as the delivery job.

~~~sh
CARGO_PROFILE_TEST_OPT_LEVEL=2 \
CARGO_PROFILE_TEST_DEBUG_ASSERTIONS=true \
CARGO_PROFILE_TEST_OVERFLOW_CHECKS=true \
P2P_DELIVERY_SIMS=run \
cargo test --workspace --locked --offline --test chain_home_delivery -- --test-threads=1 --nocapture
~~~

Read the `VERDICT` line for each scenario. If the machine took too long
to wake a task, the simulation rejects the measurement. Run it again
on an idle machine. If a scenario fails on an idle machine within the
timing limits, investigate the failed assertion.

Neither command tests a live installation, an upgrade on an operator’s
machine or voting on the network.

Other checks need additional inputs.

- The [historical comparison](../crates/compare/tests/fixtures/README.md)
  downloads records over the network. The TDH examples use local files.
- The [Rust record test](../crates/validator/src/crosscheck.rs) runs its
  Python comparison only with an external model and adapter.
- The optional [bridge test](../crates/node-net/tests/bridges_live.rs)
  needs a network test setup and a transport executable.

Follow a [block through the client](node/ARCHITECTURE.md) to find the
crate that owns the behavior you want to change. See
[contributing](../CONTRIBUTING.md) for what to include in a pull request.
