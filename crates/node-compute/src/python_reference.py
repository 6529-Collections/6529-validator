"""The optional third check uses an independent TDH implementation.
Supply the directory containing tdh_v1.py with --reference. This
checkout includes the driver only. It reads the canonical input file
that `validator compute` writes.

  python -I python_reference.py --reference DIR --input canonical-input.jsonl.gz --out values.json

Writes each identity's and wallet's final, base and raw TDH and boost (in
cents), and the totals, all as decimal strings. Exit codes:

  0  done.
  1  the reference's computation finds no result (INPUT_INVALID) or fails
     (COMPUTATION_FAILED), each said on the error output.
  3  the reference, or this Python (older than 3.10), cannot run.
  4  the input can't be read, the values can't be written, or memory ran out.

Only 1 with one of those two words is a disagreement. Any other exit, an
interpreter that can't run this file among them, is a check that didn't run.
"""

import argparse
import gzip
import json
import sys
import traceback
import zlib

sys.dont_write_bytecode = True  # never write into the reference's directory


class Unreadable(Exception):
    """The input file can't be read: not the reference's doing."""


def lines(path):
    """The input's JSON lines, read as they are needed."""
    try:
        f = gzip.open(path, "rb")
        it = iter(f)
    except OSError as e:
        raise Unreadable(e) from e
    with f:
        while True:
            try:
                line = next(it)
            except StopIteration:
                return
            except (OSError, EOFError, zlib.error) as e:
                raise Unreadable(e) from e
            try:
                yield json.loads(line)
            except (ValueError, RecursionError) as e:
                raise Unreadable(e) from e


def stamped(logs):
    """Each log with its block's time, as the input file gives it."""
    for log in logs:
        try:
            ts = int(log["blockTimestamp"], 16)
        except (KeyError, TypeError, ValueError) as e:
            raise Unreadable(f"a log without its block's time: {e!r}") from e
        yield log, ts


def main():
    if sys.version_info < (3, 10):
        print(f"Python {sys.version.split()[0]} is older than 3.10, which the reference needs", file=sys.stderr)
        return 3
    ap = argparse.ArgumentParser()
    ap.add_argument("--reference", required=True)
    ap.add_argument("--input", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    sys.path.insert(0, a.reference)
    try:
        import tdh_v1 as V  # noqa: N814
    except Exception as e:  # noqa: BLE001
        print(f"no reference under {a.reference}: {e}", file=sys.stderr)
        return 3
    known = getattr(V, "RULE_VERSION", None) in ("tdh-v1.4", "tdh-v1.5")
    if not known or "consolidation_gate_activation_s" not in V.PARAMS:
        print(f"the reference is not TDH v1.4 or v1.5: {getattr(V, 'RULE_VERSION', None)}", file=sys.stderr)
        return 3
    logs = lines(a.input)
    try:
        header = next(logs)
        B, T = header["cutoff"]["block"], header["cutoff"]["timestamp"]
        # P26 S6.0: the events up to F only, or the chain's membership
        source = header.get("consolidation") or {}
        claims = {int(f["meme_id"]): int(f["total_max"]) for f in header["floors"]
                  if f["has_claim"] and int(f["total_max"]) > 0}
    except (Unreadable, StopIteration, KeyError, TypeError, ValueError) as e:
        print(f"the input can't be read: {e!r}", file=sys.stderr)
        return 4
    try:
        transfers, events = [], []
        for log, ts in stamped(logs):
            transfers.extend(V.decode_transfer_log(log, ts))
            e = V.decode_delegation_event(log, V.PARAMS, ts)
            if e is not None:
                events.append(e)
        canonical = V.normalize_transfers(transfers)
        cons = V.kept_events(events, B, V.PARAMS, T)
        if "membership" in source:
            sinks = set(V.PARAMS["sinks"])
            cluster_of = {}
            for wallets in source["membership"]:
                c = tuple(sorted(w for w in wallets if w not in sinks))
                if len(c) > 1:
                    for w in c:
                        cluster_of[w] = c
        else:
            F = source.get("through", B)
            cons = [e for e in cons if e[0][0] <= F]
            cluster_of = V.cluster_wallets(V.consolidation_pairs(cons, F), V.PARAMS)
        floors = V.edition_floors(claims)
        result = V.compute_cycle(canonical, B, T, cluster_of, floors)

        def values(r):
            return [str(r["final"]), str(r["base"]), str(r["raw"]), str(r["boost_c"])]

        # The reference's result, read here: a result without a value it
        # must give is the reference's failure too.
        t = result["totals"]
        out = {
            "identities": {k: values(v) for k, v in result["identities"].items()},
            "wallets": {w: values(v) for w, v in result["wallets"].items()},
            "totals": [str(t["final"]), str(t["final_excluding_sinks"]), str(t["base"]), str(t["raw"])],
        }
        text = json.dumps(out, sort_keys=True)
    except Unreadable as e:
        print(f"the input can't be read: {e!r}", file=sys.stderr)
        return 4
    except MemoryError:
        # This computer's limit, not the reference's answer.
        print("the reference ran out of memory", file=sys.stderr)
        return 4
    except V.InputIntegrityError as e:
        print(f"INPUT_INVALID: {e}", file=sys.stderr)
        return 1
    except Exception as e:  # noqa: BLE001
        # The word first: the node keeps only the start of a long error
        # output.
        print(f"COMPUTATION_FAILED: {e!r}", file=sys.stderr)
        traceback.print_exc()
        return 1
    try:
        with open(a.out, "w", encoding="utf-8") as f:
            f.write(text)
    except OSError as e:
        print(f"the values can't be written: {e}", file=sys.stderr)
        return 4
    return 0


if __name__ == "__main__":
    sys.exit(main())
