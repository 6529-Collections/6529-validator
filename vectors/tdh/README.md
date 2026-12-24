# Total Days Held test vectors

The validator calculates Total Days Held (TDH) from finalized Ethereum
records. The two implementations use the same synthetic examples.
Each test vector specifies the values to compare or an input for
which the calculation must return no result.

The [draft TDH rules](../../tools/tdhpage/calculation.md) describe the
calculation in this release. With the dependencies in your local cache,
you can [run both implementations](../../docs/development.md) offline
without a wallet.

## Follow one copy

The validator keeps a stack of copies for each wallet and token.
The last copy to arrive leaves first. Each copy carries the timestamp
that starts its holding period. The validator counts whole days from
that time to the timestamp of the last Ethereum block before the
UTC date begins.

When a copy moves between wallets in the same account, it keeps its
timestamp and takes the last position in the receiving wallet’s stack.
A transfer to a different account starts a new holding period.
[Section 7.1](../../tools/tdhpage/calculation.md#71-check-balances-combine-movements-and-track-arrival-times)
describes how the validator checks balances and combines transfers
before updating the stacks.

In [example 07](07-consolidation-lifo-from-end.json), wallets A and B
belong to one account. Wallet C belongs to another. The example tracks
three copies of the same Meme. Call the cutoff timestamp T. Each
entry in A’s stack gives the number of days before T when the holding
period began. Read the entries in arrival order, with the last
arrival on the right.

| Days before T | Transfer | A’s stack |
| ---: | --- | --- |
| 95 | B receives one copy at mint. | Empty |
| 90 | A receives one copy at mint. | 90 |
| 80 | A receives a second copy at mint. | 90, 80 |
| 60 | B sends its copy to A. The copy keeps its original timestamp. | 90, 80, 95 |
| 40 | A sends the last arrival to C. C starts a new holding period. | 90, 80 |

The oldest copy leaves first because A received it last. A keeps
the copies it received 90 and 80 days before the cutoff. Together they
give the account `raw = 170` whole days.

Only one Meme qualifies in this example. Its edition of three copies
is also the largest eligible edition. The daily rate per copy is
3 / 3 = 1 TDH, so the account has `base = 170`.

A’s two copies give the account two full sets. The only season is
still open, so there is no season bonus. The second set adds 0.05 to
the multiplier. The vector records the boost in hundredths, so
`boost_c = 105` means 1.05. Applying that boost gives 170 × 1.05 = 178.5,
which rounds up to `final = 179` TDH.

C holds one copy for 40 whole days. Its single set earns no extra
bonus, so its boost is 1.00 and its final TDH is 40. You can check
both records in `expected.identities` using the
[rate, base, boost and rounding formulas](../../tools/tdhpage/calculation.md#8-calculate-the-score).

## Choose a case

| Directory | Files | What to check |
| --- | ---: | --- |
| [tdh](.) | 117 | Transfers, cutoff blocks, grouping, arithmetic and invalid inputs |
| [tdh-v15](../tdh-v15/) | 12 | Links through a fixed block or a supplied membership list |
| [tdh-no-vector](../tdh-no-vector/) | 17 | Format errors, including duplicate fields and malformed text |
| [tdh-v15-no-vector](../tdh-v15-no-vector/) | 2 | Format errors in the additional grouping inputs |

[Example 12b](12b-final-ties.json) tests rounding. The validator divides
the boost in hundredths by 100 and multiplies the base by the result.
It rounds each operation to binary64, then rounds the product to the
nearest integer, taking the higher integer at a tie. With a boost of
1.14 and a base of 25, the product falls below 28.5 and rounds to 28.
With a base of 125, the product equals 142.5 and rounds to 143.

[Example 44](44-invalid-underflow-before-netting.json) checks balances
in transfer order. The sender holds one copy and sends two. Receiving
both back in the same transaction cannot cover the earlier shortfall.

[Example 111](../tdh-v15/111-membership-five-wallets.json) supplies
a group of five wallets. The default registry limits a group built
from reciprocal links to four wallets. That limit does not apply to
a supplied membership list.

## Vector format

A cycle vector describes one daily calculation. The `cycle` object
specifies the cutoff block and its timestamp. The optional `params`
object overrides registry values for that example alone.

- `transfers` and `consolidation_events` supply decoded transfers and
  delegation events.
- `raw_logs` and `timestamps` let the validator decode the logs itself.
  A nonempty list of raw logs requires timestamps. Supply each log
  once, even when you combine raw logs and decoded events.
- `claim_max` gives each relevant Meme’s claim limit at the cutoff.

The source of wallet groups determines the rule version. If you omit
`consolidation`, `tdh-v1.4` uses delegation events through the cutoff
block. For `tdh-v1.5`, include exactly one field in `consolidation`.
Use `through` to set a block limit for links or `membership` to
supply the wallet lists.

The `expected` object lists the values to compare. You can restrict
the comparison to the records relevant to the case. An
`expected_invalid` string explains why an input must yield no result.
Some vectors test a single step, such as log decoding or rounding,
without calculating a full day.

`description` and `derivation` explain the case. Some files retain
earlier calculations in `legacy_expected` or `effective_time_variant`.
The readers skip those two fields.

## Types

Both readers check the whole file’s format before checking individual
input values. Read the original bytes as UTF-8 without a byte order
mark. Every string must contain Unicode scalar values. A high surrogate
escape must have a low surrogate escape immediately after it.

A missing required field, a duplicate key or invalid text causes a
format error. The reader must report that error even if an input also
falls outside its type. If the format is valid, an input outside its
type gives a vector with no result.

Write integers as JSON numbers without a fraction or exponent. Reject
negative zero and quoted integers. Only a negative value in a signed
field takes a minus sign. Write integer keys in JSON objects as decimal
text without leading zeros, except for the key `0`.

| Input | Type |
| --- | --- |
| Block numbers, indexes and timestamps | Unsigned 64-bit integer |
| Token IDs, amounts and use cases | Unsigned 256-bit integer |
| Claim limits | Unsigned 32-bit integer |
| `removed` | Boolean |

Transfer amounts through the cutoff must also be below `2^64`.
In [example 76](76-amounts-after-cutoff.json), the reader checks that
larger amounts still fit their 256-bit type. It then excludes those
transfers because they occur after the cutoff.

## Check both readers

The [first reader](../../crates/tdh-core/src/vectors.rs) and its
[tests](../../crates/tdh-core/tests/vectors.rs) check that a format
error cannot satisfy `expected_invalid`. The
[second reader](../../crates/tdh-b/tests/common/mod.rs) and its
[tests](../../crates/tdh-b/tests/vectors.rs) check the same distinction
independently.

Keep the existing error labels when editing a case. The second
implementation’s tests for `tdh-v1.4` also check the kind of error
and any section numbers in the label.

Preserve every byte of the malformed files. An editor can silently
remove the error a case tests. If you change a TDH example, regenerate
the guide with [the page builder](../../tools/tdhpage/build.py).
The guide records a digest of its inputs, including the malformed files.
