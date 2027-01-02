# Build and test 6529 Validator

A development build lets you check how the client selects a rule set, decodes a transaction and applies the rules to it. You can also run both implementations of the Total Days Held (TDH) calculation. These checks use test inputs and require neither a wallet nor a running validator.

To follow the live testnet, use the [released application](operating.md#choose-the-release). It includes the [genesis records](#where-network-participation-begins) that a build from this checkout alone lacks.

## What you need

- Rust **1.96.0** and Cargo. The [toolchain file](../rust-toolchain.toml) also selects Clippy and rustfmt.
- A C compiler and linker. On Windows, use the MSVC toolchain with the Windows SDK and keep the build path short.
- Python 3.12 for the repository checks and Node.js 22 or later for the page tests.

Run the commands from the repository root. Cargo uses the versions in [Cargo.lock](../Cargo.lock). Commands with `--offline` require those dependencies in your local cache. On a new machine, omit `--offline` so Cargo can fetch them from the registry. Keep `--locked`. If Cargo asks to change the lockfile, check your Rust version and checkout before continuing.

## Make a development build

~~~sh
cargo build --locked --offline -p validator
~~~

Cargo puts the executable in `target/debug` by default. If you set `CARGO_TARGET_DIR`, look in its `debug` subdirectory. The executable is `validator.exe` on Windows and `validator` on Linux and macOS.

Run the executable with `--version --json` to print the build record and exit. Check these fields before you interpret the test results.

| Field | Expected value in a fresh source build |
| --- | --- |
| `release` | `0.31.22` |
| `tdh_rule_version` | `tdh-v1.4` |
| `build` | `development` |
| `chain_genesis` | `null` |

The `commit` field identifies the revision when Git can supply it. It can say `unknown` in an archive. The release number identifies the version of the source. It cannot verify a publisher’s signature.

## Check the change of rules

Each block keeps the rules for its slot. [Rule Set 20](rule-20.md) starts at slot 133,920 and [Rule Set 21](rule-21.md) at slot 148,320. Both changes apply even if the first block arrives later.

~~~sh
cargo test --locked --offline -p chain-node --test rule21_release_clock --test rule20_release_clock --test rule20_storage --test rule20_fix
cargo test --locked --offline -p chain-tx --test operation_guide
cargo test --locked --offline -p chain-tx --features test-clock --test rule20_parameters
python3 -I -B scripts/rule_parameters.py --check
~~~

1. The clock tests for [Rule Set 20](../crates/chain-node/tests/rule20_release_clock.rs) and [Rule Set 21](../crates/chain-node/tests/rule21_release_clock.rs) check the schedule digests and where an older client stops. The other two tests cover storage and the validator list.
2. The [transaction tests](../crates/chain-tx/tests/operation_guide.rs) compare the [213 earlier forms](rule-19-operations.md) and [95 more forms](rule-20-operations.md) with the definitions. They also check the ten NETWORK instructions separately.
3. The [parameter tests](../crates/chain-tx/tests/rule20_parameters.rs) compare the release schedule with synthetic clocks. These tests need the `test-clock` feature.
4. The Python check verifies the 297 settings in Rule Set 19, the 310 in Rule Set 20, the 311 in Rule Set 21 and all three tables of changes. Use `python` if that is the name of your Python 3 interpreter.

### Check how the client executes an operation

The validator can recognize a transaction and still reject it under the [execution rules](rule-19.md). For a [handle claim](rule-21.md), compare the same identity under the rules on either side of the January change.

~~~sh
cargo test --locked --offline -p chain-exec --test rv8_handles
~~~

The earlier tests check the age of each linked wallet and the 1,000 TDH minimum. The [Rule Set 21 tests](../crates/chain-exec/tests/rv8_handles/rule21.rs) cover T- names at Level 0, regular names at Level 6 and the seven-day wait after a previous claim. They also check reservations, fees and replay of signed claims.

## Check the daily calculation

Each test vector gives the calculation an input and an expected result. Start with the first implementation.

~~~sh
cargo run --locked --offline -q -p tdh-core --bin tdh-vectors -- vectors/tdh
~~~

Expect 108 of 108 examples to pass, with 1,336 checks. To check both implementations against the same files, run the two test programs.

~~~sh
cargo test --locked --offline -p tdh-core -p tdh-b --test vectors
~~~

To reproduce a result by hand, follow [one copy moving between three wallets](../vectors/tdh/README.md#follow-one-copy). The [test data guide](../vectors/README.md) explains how to distinguish a malformed input file from a valid file that describes an invalid transfer.

## Where network participation begins

A validator needs the starting records of the chain, or [genesis](glossary.md#genesis), to verify the live network. This checkout contains the [expected hashes](../crates/chain-node/genesis/genesis.hashes). The records include wallet addresses and are absent from this checkout.

The [build check](../crates/chain-node/src/slot_check.rs) requires `network-id`, `roster`, `schedule` and `left-out` together. It rejects a partial set or a hash mismatch. A release that requires genesis also rejects a missing set. Some transitions require additional import files whose hashes appear in the schedule.

The [release schedule](../crates/chain-node/release/schedule.json) determines when the rules change. Its hashes cannot reconstruct the missing records. Enabling Cargo’s release optimizations does not supply those records. Keep a live validator’s data folder outside the source checkout.

## Which tests to run next

Three block test targets need the `test-chain` feature. Without it, Cargo can report success after running zero tests in those files.

~~~sh
cargo test --locked --offline -p chain-block --features test-chain --test rule19_capacity --test rule19_standing --test rule19_switch
~~~

The [workspace checks](../.github/workflows/ci.yml) run on Linux, macOS and Windows. On each platform, one machine tests the workspace and another measures peer delivery. Each delivery scenario still runs all of its peers together. To reproduce both jobs, run these commands separately on an idle machine.

~~~sh
P2P_DELIVERY_SIMS=skip cargo test --workspace --locked --offline --no-fail-fast
CARGO_PROFILE_TEST_OPT_LEVEL=2 CARGO_PROFILE_TEST_DEBUG_ASSERTIONS=true CARGO_PROFILE_TEST_OVERFLOW_CHECKS=true P2P_DELIVERY_SIMS=run cargo test --workspace --locked --offline --test chain_home_delivery -- --test-threads=1 --nocapture
~~~

Check every delivery verdict. A late wake-up beyond the limits invalidates the timing measurement and fails the job. These tests leave installation, updates and live voting untested.

Other checks need additional inputs.

- The [historical comparison](../crates/compare/tests/fixtures/README.md) downloads records over the network. The TDH examples use local files.
- The [Rust record test](../crates/validator/src/crosscheck.rs) runs its Python comparison only with an external model and adapter.
- The optional [bridge test](../crates/node-net/tests/bridges_live.rs) needs a network test setup and a transport executable.

Follow a [block through the client](node/ARCHITECTURE.md) to find the crate that owns the behavior you want to change. See [contributing](../CONTRIBUTING.md) for what to include in a pull request.
