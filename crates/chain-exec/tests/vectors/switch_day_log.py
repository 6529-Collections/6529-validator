"""switchDayLog: 3.6's switch over move 4's walk while the settle's list
grows, logged by the chain specification's Python reference, for
chain-exec's spec_awards.rs (`the_switch_day_log`).

The optional generator needs the matching external model, including
settle, vectors_settle and prices. This checkout contains its output.
Use the_switch_day_log in spec_awards.rs to replay that output locally.
If you already have the matching model, from this directory run

    python -I -B switch_day_log.py <model-directory> > comparison.json

Each block is the reference's `settle.run_block` through
`vectors_settle.Chain`, which logs every block's SettleCursor, app state
root and record count, as section 7's logs do. 7.5's day boundary runs
first in each block, before the switch step (settle.run_block). The case:

- days N0 to N0 + 2: accounts A1 and A2 earn from genesis; A3 earns on
  N0 + 2, S - 1, and is listed then; N0 + 1's walk is under way, one unit
  a block, when the switch comes;
- day S = N0 + 3: the switch entry activates at S's first slot, 12, the
  switch block being S's first block. The deletion runs at a small budget
  through S and into S + 1; A4 earns at slot 13 and A5 at slot 14, listed
  on S while the deletion runs;
- day S + 1: the deletion's block at slot 16 starts the day; A6 earns at
  slot 17, listed on S + 1 while the deletion runs; the deletion finishes;
- then day S's walk, which takes A1 to A5, listed by the end of S, and
  pays their day-S awards; and S + 1's, which takes A6 too.

Standard library only, as the reference is.
"""

import json
import os
import sys

REF = os.path.abspath(sys.argv[1])
sys.path.insert(0, REF)

import accounts as A  # noqa: E402
import schedule as SC  # noqa: E402
import settle as S  # noqa: E402
import switch as SW  # noqa: E402
import vectors_settle as VS  # noqa: E402
import vectors_switch as VSW  # noqa: E402
from common import keccak256  # noqa: E402

E18 = 10 ** 18
N0 = SC.GENESIS_DAY_V2
T0 = SC.GENESIS_MS_V2
FAKE, REAL = SC.ASSET_FAKE6529, SC.ASSET_6529


def _id(label):
    return keccak256(b"P61 switch day " + label.encode())


def jsonable(x):
    if isinstance(x, (bytes, bytearray)):
        return "0x" + bytes(x).hex()
    if isinstance(x, dict):
        return {k: jsonable(v) for k, v in x.items()}
    if isinstance(x, (list, tuple)):
        return [jsonable(v) for v in x]
    return x


def switch_day_log():
    s_day = N0 + 3
    rules0 = dict(VS.LOG_RULES)
    vals0 = {k: x for k, x in rules0.items() if k != "ruleVersion"}
    e0 = SC.entry(1, SC.params_of(vals0), 0, T0)
    sched0 = SC.Schedule([e0], SC.REGISTERED_L)
    e1 = VSW.switch_entry_for(sched0, s_day)
    sched = SC.Schedule([e0, e1], SC.REGISTERED_L)
    assert sched.check() == [], sched.check()
    switch_slot = e1["activationSlot"]
    assert switch_slot == 4 * (s_day - N0) == 12
    t, v = VS._tree(0)
    names = ["A%d" % i for i in range(1, 7)]
    acct = {n: _id("account " + n) for n in names}
    key = {n: _id("key " + n) for n in names}
    payer = _id("payer T")
    for n in names:
        VS._principal(v, acct[n])
    VS._principal(v, payer)
    v.add(A.H_PRINCIPAL, payer, 100 * E18)
    S.add_issued(v, 100 * E18)
    auth = {key[n]: acct[n] for n in names}
    ch = VS.Chain(t, v, rules=rules0, sched=sched, names=auth)
    one, small = 100, 2_500

    def p(n):
        return (acct[n], key[n])

    def votes(s, who):
        return [(s, key[n], acct[n], 10) for n in who]

    def b(step, slot, prop, vs=(), **kw):
        ch.block(step, slot, prop, vs, **kw)
        e = ch.log[-1]
        e["currencySwitch"] = v.get("CurrencySwitch", {})
        # The block's system budget where it is not the rule set's.
        if kw.get("budget") is not None:
            e["budget"] = kw["budget"]

    b("day N0, slot 1: A1 proposes; a fee of 1 and a tip of 0.1 to (A1, k1)",
      1, p("A1"), fees=(payer, E18, E18 // 10))
    b("slot 2: A2 proposes; A1 votes for slot 1", 2, p("A2"),
      votes(1, ["A1"]))
    b("slot 3: A1; both vote for slot 2", 3, p("A1"),
      votes(2, ["A1", "A2"]), fees=(payer, E18, 0))
    b("day N0 + 1, slot 4: A2", 4, p("A2"), votes(3, ["A1", "A2"]))
    b("slot 5: A1", 5, p("A1"), votes(4, ["A1", "A2"]))
    b("slot 6: day N0's settle", 6, p("A2"), votes(5, ["A1", "A2"]))
    b("slot 7: A1", 7, p("A1"), votes(6, ["A1", "A2"]))
    b("day N0 + 2 = S - 1, slot 8: A2", 8, p("A2"), votes(7, ["A1", "A2"]),
      fees=(payer, E18, E18 // 10))
    b("slot 9: A3 proposes, listed on S - 1", 9, p("A3"),
      votes(8, ["A1", "A2"]))
    b("slot 10: N0 + 1's walk starts, one unit a block", 10, p("A1"),
      votes(9, ["A1", "A2", "A3"]), budget=one)
    b("slot 11: the walk is still under way", 11, p("A2"),
      votes(10, ["A1", "A2", "A3"]), budget=one)
    b("day S = N0 + 3, slot 12: S's first block, the switch entry's "
      "activation slot. The day boundary runs first, then the switch step "
      "stops N0 + 1's walk, keeping the day ends it set; the deletion's "
      "first units run at a small budget", 12, p("A3"),
      votes(11, ["A1", "A2", "A3"]), budget=small)
    b("slot 13: A4 proposes, listed on S while the deletion runs", 13,
      p("A4"), votes(12, ["A1", "A2", "A3"]), budget=small)
    b("slot 14: A5 proposes, listed on S while the deletion runs", 14,
      p("A5"), votes(13, ["A1", "A2", "A3", "A4"]), budget=small)
    b("slot 15: the deletion goes on", 15, p("A1"),
      votes(14, ["A1", "A2", "A3", "A4", "A5"]), budget=small)
    b("day S + 1, slot 16: a deletion block that starts the day", 16,
      p("A2"), votes(15, ["A1", "A2", "A3", "A4", "A5"]), budget=small)
    b("slot 17: A6 proposes, listed on S + 1 while the deletion runs", 17,
      p("A6"), votes(16, ["A1", "A2", "A3", "A4", "A5"]), budget=small)
    for slot in range(18, 32):
        who = ["A1", "A2", "A3", "A4", "A5", "A6"]
        b("slot %d" % slot, slot, p(who[slot % 6]), votes(slot - 1, who))
    log = ch.log
    by = {e["slot"]: e for e in log[1:]}
    assert by[12].get("switch") is not None
    deleting = [s for s, e in by.items() if e.get("deletion")]
    assert min(deleting) == 12 and max(deleting) >= 16, deleting
    starts = {e["start"]["day"]: s for s, e in by.items() if e.get("start")}
    assert s_day in starts, starts
    # Day S's walk takes the accounts listed by the end of S: A1 to A5.
    walk = []
    for s in sorted(by):
        e = by[s]
        if s >= starts[s_day] and e.get("settle"):
            walk += [u["account"] for u in e["settle"]["units"]
                     if e["settleCursor"]["day"] in (s_day, 0)]
    for n in ["A4", "A5"]:
        assert acct[n] in walk, (n, walk)
        assert v.get("KeyDay", {"day": s_day, "keyId": key[n]}) is None, n
    assert not v.get("CurrencySwitch", {})
    return {"note": "generated by crates/chain-exec/tests/vectors/"
            "switch_day_log.py from the external reference model "
            "for this release (settle.run_block through "
            "vectors_settle.Chain)",
            "switchDay": s_day, "entries": [e0, e1],
            "accounts": dict(acct, T=payer), "keys": key, "log": log}


if __name__ == "__main__":
    # Rule set L's 9 November prices, as section 7's and 3.6's [L] logs
    # are written (vectors.py); the log runs rule set L.
    import prices as PRC
    PRC.use("L")
    out = switch_day_log()
    # LF line ends on every platform: the fixture manifest pins the bytes.
    sys.stdout.buffer.write((json.dumps(jsonable(out), indent=1) + "\n").encode("utf-8"))
