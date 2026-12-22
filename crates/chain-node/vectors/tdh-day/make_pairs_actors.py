"""Day N's pair and actor lists from TDH v1.4's own Python reference, for the
chain bridge's Rust test to replay (tests/daily_derive_reference.rs).

  python -I make_pairs_actors.py --reference DIR --commit HASH --out pairs-actors.json [--days 200] [--seed 6529]

DIR must contain the independent Python model tdh_v1.py.
The generator imports that file and records the supplied revision HASH
in the output. This checkout already contains the resulting examples.
Replaying them in Rust does not require the model. For each random day
the generator draws delegation events around the day's window and computes:
- the kept events, by tdh_v1.kept_events (S6.1, under tdh_v1.PARAMS);
- the pairs, every row tdh_v1.consolidation_pairs (S6.2) holds confirmed
  at the cutoff, as (lo, hi), ascending;
- the actors, written here from P61 5.3's text: each wallet that is w1 of
  a kept event in a block above the previous cutoff and at or below the
  cutoff, with the distinct w2 of its registrations and of its revokes,
  the lowest 16 of each, ascending, and the count of the first.
A day the reference refuses (two events at one position, an event stamped
after the cutoff) is written with "invalid" and no lists.
"""

import argparse
import json
import random
import sys

sys.dont_write_bytecode = True

MAX_ACTOR_LIST = 16


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--reference", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--days", type=int, default=200)
    ap.add_argument("--seed", type=int, default=6529)
    ap.add_argument("--commit", required=True, help="revision of the TDH model in DIR")
    a = ap.parse_args()
    sys.path.insert(0, a.reference)
    import tdh_v1 as V  # noqa: N814

    p = V.PARAMS
    rng = random.Random(a.seed)
    wallets = ["0x%040x" % (0x1000 + 0x9e3779b1 * i) for i in range(10)]
    many = ["0x%040x" % (0xf0000 + i) for i in range(20)]
    days = []
    for n in range(a.days):
        prev_cutoff = 23_000_000 + 7_200 * n
        cutoff = prev_cutoff + 7_200
        ts_cut = 1_794_000_000 + 86_400 * n
        events, used = [], set()
        wide = rng.random() < 0.1
        for _ in range(rng.randint(30, 60) if wide else rng.randint(0, 14)):
            block = rng.choice([prev_cutoff - rng.randint(1, 50), prev_cutoff, prev_cutoff + 1,
                                rng.randint(prev_cutoff + 1, cutoff), cutoff, cutoff + rng.randint(1, 5)])
            if wide:
                block = rng.randint(prev_cutoff + 1, cutoff)
            pos = (block, rng.randint(0, 2), rng.randint(0, 3))
            if pos in used and rng.random() > 0.02:
                continue
            used.add(pos)
            w1 = rng.choice(wallets[:4]) if rng.random() < 0.7 else rng.choice(wallets)
            if wide:
                w1 = wallets[0]
            pool = many if wide and rng.random() < 0.6 else (wallets[:5] if rng.random() < 0.6 else wallets)
            w2 = rng.choice(pool)
            if rng.random() < 0.03:
                w2 = rng.choice(p["sinks"])
            if rng.random() < 0.03:
                w2 = w1
            collection = rng.choice([V.ALL_COLLECTIONS, p["memes"]]) if rng.random() < 0.95 else p["gradients"]
            use_case = p["consolidation_use_case"] if rng.random() < 0.95 else 1
            ts = ts_cut - rng.randint(0, 80_000)
            if block <= cutoff and rng.random() < 0.01:
                ts = ts_cut + 1
            kind = "REGISTER" if rng.random() < 0.75 else "REVOKE"
            events.append((pos, kind, w1, w2, collection, use_case, ts))
            # Often the other wallet registers back, so pairs confirm.
            if kind == "REGISTER" and w2 in wallets and w1 != w2 and rng.random() < 0.4:
                back = (rng.randint(min(block, cutoff), cutoff + 2), rng.randint(0, 2), rng.randint(4, 7))
                if back not in used:
                    used.add(back)
                    events.append((back, "REGISTER", w2, w1, V.ALL_COLLECTIONS, p["consolidation_use_case"],
                                   ts_cut - rng.randint(0, 600)))
        day = {
            "prevCutoff": prev_cutoff,
            "cutoff": cutoff,
            "cutoffTimestamp": ts_cut,
            "events": [{"block": e[0][0], "tx": e[0][1], "log": e[0][2], "kind": e[1], "w1": e[2], "w2": e[3],
                        "collection": e[4], "useCase": e[5], "timestamp": e[6]} for e in events],
        }
        try:
            kept = V.kept_events(events, cutoff, p, ts_cut)
        except V.InputIntegrityError as err:
            day["invalid"] = str(err)
            days.append(day)
            continue
        rows = V.consolidation_pairs(kept, cutoff)
        day["pairs"] = sorted([sorted(k) for k, r in rows.items() if r[3]])
        acted = {}
        for (block, _tx, _log), kind, w1, w2, _ts in kept:
            if prev_cutoff < block <= cutoff:
                reg, rev = acted.setdefault(w1, (set(), set()))
                (reg if kind == "REGISTER" else rev).add(w2)
        day["actors"] = [{"address": w, "registrations": len(reg),
                          "registeredTo": sorted(reg)[:MAX_ACTOR_LIST],
                          "revokedFrom": sorted(rev)[:MAX_ACTOR_LIST]}
                         for w, (reg, rev) in sorted(acted.items())]
        days.append(day)
    out = {
        "source": "TDH v1.4's Python reference (%s, tdh_v1.py), kept_events "
                  "and consolidation_pairs; actors from P61 5.3's text; make_pairs_actors.py --commit %s --seed %d "
                  "--days %d" % (a.commit, a.commit, a.seed, a.days),
        "params": {"consolidationUseCase": p["consolidation_use_case"],
                   "consolidationCollections": list(p["consolidation_collections"]),
                   "sinks": list(p["sinks"])},
        "days": days,
    }
    # One day a line, so a change shows as the days it moves.
    head = json.dumps({k: v for k, v in out.items() if k != "days"}, indent=1)[:-2]
    with open(a.out, "w", newline="\n") as f:
        f.write(head + ',\n "days": [\n')
        f.write(",\n".join("  " + json.dumps(d, separators=(",", ":")) for d in days))
        f.write("\n ]\n}\n")
    print(f"{len(days)} days, {sum('invalid' in d for d in days)} invalid, "
          f"{sum(len(d.get('pairs', [])) for d in days)} pairs, "
          f"{sum(len(d.get('actors', [])) for d in days)} actors")
    return 0


if __name__ == "__main__":
    sys.exit(main())
