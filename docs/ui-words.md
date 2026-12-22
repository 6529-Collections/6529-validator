# Validator interface text

A validator reports both local observations and the state of the chain.
Name the record behind each result. A key can sign a daily result before
a block applies it. A block can apply that result before it becomes final.
Keep [Computed, Signed, Applied and Final](rule-19.md#what-the-block-record-proves)
distinct wherever the interface reports progress.

For a missed signature, give the date, identify the affected key and
say whether the signing window is still open. Put the timing rule under
**How?** so an operator can check it without losing sight of the result.

## Word limits

The [screen counter](../crates/node-ui/tools/shots.mjs) measures the
text rendered before an operator opens any details. Each [limit](../crates/node-ui/tools/budgets.mjs)
applies independently. An answer can meet its own limit and still
push the first screen over its limit.

| Part of the screen | Limit |
| --- | ---: |
| Headline | 8 words |
| Opening line | 20 words |
| Answer | 40 words |
| Answer during setup | 70 words |
| First screen at 1,440 pixels wide | 120 words |
| First screen at 390 pixels wide | 90 words |
| Whole page | 160 words |
| Each **How?** explanation | 35 words |

**Network** has 240 words for its whole page. The other limits still
apply. **Settings** has no whole-page limit. On **Help**, only the
limit on each **How?** explanation applies.

## Counting rules

The counter tracks rows of figures marked `data-words="data"`
separately. For views that expand details or request confirmation,
it still checks the headline, opening line and each **How?** explanation.

Two temporary notices have an expiry date. The `switch-notice` tells
operators when daily signing starts. The `release-line` explains why
a version label can lag behind an update. The counter excludes these
notices from the answer, first screen and whole-page totals only
while `data-today` is earlier than `data-until`.

The [boundary tests](../crates/node-ui/tools/budgets.test.mjs) compare
two 390-pixel screens. The first has 90 words and passes. A single
additional word causes the second to fail.
