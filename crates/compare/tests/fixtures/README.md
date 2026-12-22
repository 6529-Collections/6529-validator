# Check the TDH upload examples

The [generator](generate.py) invents wallets, groups and holdings for two
days of Total Days Held (TDH). The examples use the dates, cutoff blocks
and file sizes that the [comparison tests](../upload_fixtures.rs) expect.
They contain no holder records from the historical uploads.

| File | Rows | Ethereum cutoff block | Bytes |
| --- | ---: | ---: | ---: |
| `consolidated-20261013.csv` | 35 | 26,179,841 | 315,156 |
| `consolidated-20261014.csv` | 42 | 26,187,014 | 344,061 |
| `wallet-20261014.csv` | 62 | 26,187,014 | 397,912 |

On 13 October the calculation uses 559 eligible Memes. The next day it
uses 560. The examples cover a full set, a copy held for less than a day,
Gradients, NextGen and empty accounts. An identity can have one, two or
three wallets. On 14 October the test can reconstruct each identity’s
holdings from the wallet file.

## Run the offline tests

Run these commands from the repository root. The [build guide](../../../../docs/development.md)
lists the tools you need.

~~~sh
python -I -B crates/compare/tests/fixtures/generate.py --check
node scripts/check_upload_header.mjs
cargo test --locked --offline -p compare --test upload_fixtures --test arweave
~~~

The first check regenerates the CSV files in memory and compares every
byte. The [file manifest](../../../../vectors/manifest.json) lists their
SHA-256 digests. The [header check](../../../../scripts/check_upload_header.mjs)
verifies a test transaction over the wallet file. Its two chunks cover
all 397,912 bytes. A key generated for this one example signed the
header. The generator never saved the private key.

The [Arweave tests](../arweave.rs) check the same signature in Rust. Try
following the case in which one gateway changes a digit. The validator
rejects the response even when other peers report its hash.

## Compare the historical records

The optional [network test](../network.rs) downloads three public uploads
from Arweave. It requires Python 3 and a network connection. The three
files total about 136 MB. The test also makes requests with the wrong
date to check that the reader refuses them. Allow for repeat downloads.

Cargo skips `the_real_uploads_from_arweave` by default. To check the
historical records, enable the `compare` package's `http` feature and
select that ignored test in the `network` target. The
[test source](../network.rs) gives the command. Compiling this test
and running the offline examples leave the historical result unchecked.

For each upload, the reader checks the uploader, signature, file size,
chunk tree, SHA-256 and Keccak-256. It recalculates every row.
The [selection script](trim.py) then extracts 139 rows in memory. It
replaces display names with `redacted` and 69 addresses with numbers in
the same order. It keeps the zero and dead addresses.

The test checks the original digests of all three extracts and verifies
that the address mapping agrees across files. It runs the same
[seven checks](../common/upload_cases.rs) on those rows as on the generated
examples. The digests for the historical rows and the generated rows
differ. The source tree contains only the generated rows.
