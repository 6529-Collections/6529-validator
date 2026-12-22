# Validator relay selection

A validator running at home maintains connections to two distinct
relays. The client calls the validator a *home* and a relay in this
role a *rack*. Each of the two positions in the connection plan is a
*place*. A third relay can join the plan while the validator replaces
one of the two racks.

The address book tracks which relays have accepted a request, which
requests are pending and when the validator may draw a replacement.
An unanswered request, a lost connection and a refusal each cause a
different transition. The replacement interval sets the earliest time
to seek a new rack. Two occupied places and a full plan can delay the
change.

[`Links`, `Keep` and `Place`](../book.rs) represent this state. The
[replay test](keep_traces.rs) applies each [recorded input](../../vectors/keep_two.json)
to the implementation, then compares the events, the ordered actions
and the complete state after each transition.

## What each place records

| Field | Meaning |
| --- | --- |
| `kept` | A rack and the time it answered |
| `asking` | A rack and the number of the request awaiting an answer |
| `drawn` | A rack and the time the home drew it |
| `held` | A rack the home still holds after a refusal |
| `draw_at` | The next time this place can draw |
| `after_full` | Whether the last request came back Full or Refused |
| `empty_since` | The start of the current wait |

A place is empty when `kept`, `asking` and `drawn` are all absent.
It can still hold a rack in `held`. A place holds a relay if it appears
in **any** of those four fields. This distinction matters when the plan
needs space.

## What the places share

The release gives a fixed list of `relays`. The initial relays form a
second fixed list, `start`. At monotonic time `m`, the home puts those
relays in `plan` in their original order. Each entry pairs a relay with
its addition time, initially `m`. New entries go at the end. Removing
an entry preserves the order of the others.

Set `started` and both `empty_since` values to `m`. Set `first_done` and
each `after_full` to false. The other fields in the two places, `last_draw`
and `book_link` start empty. The counter `next_ask` starts at zero.

The other lists start empty. `left_out` and `no_rack` store a relay and a
time. `full_draws` stores times. `reported` records the last set of kept
racks sent to the driver.

## Limits and timers

All comparisons use monotonic seconds. A timer fires at the boundary
or later. The driver runs `RackRule` and then `Look` every five seconds,
at each book tick and when the host’s peers change. A request ends with
`Answered` or `AskTimeout`.

| Limit | Value | Scope |
| --- | ---: | --- |
| `PLAN_RELAYS` | 3 | Relays in the plan |
| `KEPT_RACKS` | 2 | Places in the home |
| `first` | 600 | Delay from `started` to the initial selection |
| `lost` | 300 | Wait for a drawn rack or for an empty place with no draw time |
| `DRAW_AT_MOST_EVERY` | 60 | Minimum time between draws across both places |
| `FULL_DRAWS_AN_HOUR` | 6 | Limit on draws after Full or Refused |
| `LEFT_OUT_FOR` | 3,600 | Lifetime of `left_out`, `full_draws` and `no_rack` entries |
| `RACK_WITHIN` | 30 | Delay after the chain gossip stream opens |
| `KEEP_ASK_WITHIN` | 30 | Time to wait for an answer |
| `every` | 86,400 | Time from accepting a rack to seeking a daily replacement |

## Selection and ordering

The calculations of `x` and `y` below wrap modulo 2^64.
For place `i`, `Look` supplies
`x = rand + i` to choose a connected relay and `x = rand + 7i` to draw a
new one.

- To choose a connected relay, form `free` in plan order from connected
  relays that neither place holds. Pick `free[x mod length(free)]`. If
  the list is empty, leave the place alone.
- To draw, form `list` as described in [the draw](#the-draw). Compute
  `y = x * 6364136223846793005 + 1442695040888963407` and pick
  `list[(y >> 33) mod length(list)]`.

Process place 0 before place 1. Append to lists in the order of the
steps. A loss appends to `left_out` in the order kept, asking, never
connected. Initial selection appends in plan order. Answers append in
the order they arrive. `RackRule` appends to `left_out` and `no_rack` in
place order. `full_draws` follows draw order. Send each action as its
step runs. Send the report last.

## 1. Look

`Look(up, rand, mono, carries)` updates the book on outbound mesh peers
that have left. The replay traces have no such `Disconnected` events.
Discard `left_out` and `full_draws` entries at least 3,600 seconds old.

### Detect losses

For each place, take these steps in order.

1. If the kept rack has disconnected, clear `kept` and record a loss.
2. If the rack in `asking` has disconnected, clear `asking` and record a loss.
3. If the rack in `held` has disconnected, clear `held`. This causes no loss.
4. If a drawn rack is up, ask it once `first_done` is true or
   `mono >= started + 600`. Clear `drawn`, set `asking` to `(r, next_ask)`,
   send `AskKeep(r, next_ask)` and increment `next_ask`. If the drawn
   rack is down and `mono >= since + 300`, clear `drawn` and mark the
   rack as never connected. Otherwise leave it alone.
5. For any loss or failure to connect, set `draw_at` to `mono`. If the
   place now lacks a kept rack, also set `empty_since` to `mono`.
6. Append `(r, mono)` to `left_out` for each loss or failure to connect.
   [Let go](#let-go-release-and-report) of the rack that never connected.

### Make the initial selection

When `first_done` is false and `mono >= started + 600`, try to ask one
connected relay for each empty place. A place can already have a
request in flight from the loss check.

If both places stay empty, try again at the next `Look`. Otherwise set
`first_done` to true. Visit each plan relay that neither place holds.
If it is down, append `(r, mono)` to `left_out`. Release it whether up or
down. Set `draw_at` to `mono` for each empty place.

On later calls with `first_done` true, try to ask one connected relay
for each empty place. Each successful selection sets `asking` to
`(pick, next_ask)`, sends `AskKeep(pick, next_ask)`, increments
`next_ask` and clears `draw_at`.

### The draw

If Tor cannot carry traffic, set `empty_since` to `mono` in each empty
place and make no draw. Otherwise consider each place in order. A draw
requires all three conditions.

1. There has been no draw yet, or at least 60 seconds have passed since
   `last_draw`.
2. The place needs a draw. An empty place qualifies when `draw_at` is
   due. Without a scheduled time it qualifies after 300 seconds empty
   if neither place can pick a free connected relay. A place with a kept
   rack qualifies after 86,400 seconds if it has no draw or request
   outstanding.
3. If `after_full` is true, `full_draws` has fewer than six entries.

Form the pool from the release’s relays in release order, excluding all
relays in the plan **before** any release. Prefer those outside
`left_out`. If none qualify, use the whole pool. An empty pool ends
the draw without changing the plan.

Pick from this list. If the plan already has three or more relays,
release the oldest relay that neither place holds. This can release a
start relay even before `first_done`. If all are held, abandon the draw
without a change.

Set `last_draw` to `mono`. Append `(pick, mono)` to `plan`, set `drawn`
to the same pair and send `AddRelay(pick)`. If `after_full` was true,
append `mono` to `full_draws`. Clear `after_full` and `draw_at`. Set
`empty_since` to `mono` if the place has no kept rack.

Report after both places have had their turn.

## 2. Answered

`Answered(rack, ask, answer, mono)` applies only to the place whose
`asking` equals `(rack, ask)`. Ignore a stale answer without reporting.
For a match, clear `asking`.

For **Kept** or **Unsupported**, apply these steps in order.

1. Set `kept` to `(rack, mono)`. Clear `held` and `draw_at`. Set
   `after_full` to false.
2. Let go of the old kept rack and then the old held rack.
3. If neither place is empty, let go of every plan relay in order.
   While a place is empty, skip this step. It can then ask its old
   rack again if the connection returns.

For **Full** or **Refused**, append `(rack, mono)` to `left_out`.
If the place has neither a held nor a kept rack, set `held` to `rack`.
Otherwise let go of the rack. Set `draw_at` to `mono` and `after_full` to
true. Report at the end of either branch.

## 3. RackRule

`RackRule(chain, mono)` does nothing while the chain is stopped. Otherwise
discard `no_rack` entries at least 3,600 seconds old. Consider each kept
rack in place order. Leave it alone if `chain.is_rack(r)`, if its chain
gossip stream is closed or if that stream opened less than 30 seconds ago.

The guard also keeps the rack if `no_rack` contains every relay on the
release list apart from this rack and the racks currently kept by the
two places. Otherwise add `(r, mono)` to `no_rack` and then to `left_out`.
Clear `kept`. Set `draw_at` and `empty_since` to `mono`. Let go of the rack.
Report after the checks on both places.

## 4. AskTimeout

If `KeepRacks::keep_rack` gives no answer after 30 seconds, process
`Answered(rack, ask, Refused, mono)`. Ignore any later answer to this
request. A timeout for an older request changes nothing. `NoKeep` answers
Unsupported.

## Let go, release and report

Letting go releases a relay unless a place holds it, the relay belongs
to `start` and `first_done` is false, or the relay has left the plan.
Releasing a relay removes it from the plan and sends `ReleaseRelay(r)`.
The driver closes the connection.

1. Gather the set of kept racks.
2. Keep `book_link` if it remains in the set. Otherwise pick the first
   rack by peer ID, the lowest number in the traces. An empty set gives
   no link.
3. If the link changes, send `Disconnected` for the old link if present,
   then `Connected(link, Relay)` for the new link if present. Save the
   new `book_link`.
4. If the set differs from `reported`, send `KeptRacks(racks)` and store
   the set in `reported`.

The driver publishes a signal when `Links::kept_now` changes. It gives the
place as `slot` and the time the rack answered as `kept_at` in Unix seconds.
