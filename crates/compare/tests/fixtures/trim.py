"""Trim real uploads into small, pseudonymized test fixtures.

usage: python -I trim.py <full consolidated> <full wallet> <full consolidated of another day> <out dir>

The selection is deterministic. Rows are kept byte for byte, except:

- every consolidation_display is replaced by the text `redacted` (it can
  hold community names);
- every wallet address is replaced by a pseudonym, so that no real address
  is committed. The mapping is one for all three files: the distinct
  addresses of the kept rows, ascending, become 0x5eed followed by their
  1-based rank in 36 hex digits. It keeps the order of addresses, so a
  consolidation key (members sorted and joined) stays the sorted join of
  its pseudonymized wallets, and it keeps which rows share an address. The
  sinks ZERO and DEAD are not wallets of anyone and stay as they are.

The full uploads stay on Arweave. The opt-in network test
(`tests/network.rs`) downloads them, checks them, and checks that every
historical row under this mapping. Its --stream path keeps these in memory.
"""
import csv
import hashlib
import io
import json
import os
import re
import sys

csv.field_size_limit(1 << 30)
ZERO = "0x0000000000000000000000000000000000000000"
DEAD = "0x000000000000000000000000000000000000dead"
ADDRESS = re.compile(r"0x[0-9a-f]{40}(?![0-9a-f])")


def pseudonyms(lines):
    """The address mapping of the kept rows (see the module text)."""
    real = sorted({a for line in lines for a in ADDRESS.findall(line)} - {ZERO, DEAD})
    assert all(a > DEAD for a in real)
    return {a: "0x5eed" + format(i, "036x") for i, a in enumerate(real, start=1)}


def pseudonymize(line, mapping):
    return ADDRESS.sub(lambda m: mapping.get(m.group(0), m.group(0)), line)


def lines_of(raw):
    assert not raw.endswith(b"\n")
    return raw.decode("utf-8").split("\n")


def fields(line):
    return next(csv.reader(io.StringIO(line, newline="")))


def redact_display(line):
    # consolidation_key is unquoted and has no comma.
    k_end = line.index(",")
    start = k_end + 1
    if line[start] == '"':
        i = start + 1
        while True:
            q = line.index('"', i)
            if q + 1 < len(line) and line[q + 1] == '"':
                i = q + 2
                continue
            end = q + 1
            break
    else:
        end = line.index(",", start)
    return line[:start] + "redacted" + line[end:]


def pick_consolidated(lines, header, budget_rows):
    idx = {h: i for i, h in enumerate(header)}
    rows = []
    for n, line in enumerate(lines[1:], start=2):
        f = fields(line)
        rows.append((n, line, f))
    chosen = []

    def take(pred, k, max_len=12000):
        got = 0
        for n, line, f in rows:
            if got >= k:
                break
            if any(c[0] == n for c in chosen):
                continue
            if len(line) > max_len:
                continue
            if pred(f):
                chosen.append((n, line, f))
                got += 1

    key = lambda f: f[idx["consolidation_key"]]
    nwal = lambda f: key(f).count("-") + 1
    memes = lambda f: json.loads(f[idx["memes"]])
    take(lambda f: key(f) in (ZERO, DEAD), 2, 10**9)
    take(lambda f: nwal(f) == 3, 4)
    take(lambda f: nwal(f) == 2, 6)
    take(lambda f: f[idx["gradients"]] != "[]" and nwal(f) == 1, 4)
    take(lambda f: f[idx["nextgen"]] != "[]" and nwal(f) == 1, 4)
    take(lambda f: f[idx["memes"]] == "[]" and f[idx["gradients"]] == "[]" and f[idx["nextgen"]] == "[]", 3)
    take(lambda f: any(len(t["days_held_per_edition"]) < t["balance"] for t in memes(f)), 3)
    take(lambda f: "." in f[idx["boost"]] and len(f[idx["boost"]].split(".")[1]) == 1, 2)
    take(lambda f: "." in f[idx["boost"]] and float(f[idx["boost"]]) >= 1.8 and nwal(f) == 1, 1, 100000)
    take(lambda f: any(isinstance(t["hodl_rate"], int) or float(t["hodl_rate"]).is_integer() for t in memes(f)), 2)
    # A deterministic spread over the ranks.
    step = max(1, len(rows) // budget_rows)
    take(lambda f: int(f[idx["tdh_rank"]]) % step == 7, budget_rows)
    chosen.sort(key=lambda c: c[0])
    return chosen


def select(cons, wallet, earlier):
    cl = lines_of(cons)
    ch = fields(cl[0])
    chosen = pick_consolidated(cl, ch, 12)
    ci = {h: i for i, h in enumerate(ch)}
    members = set()
    for _, _, f in chosen:
        members.update(json.loads(f[ci["wallets"]]))
    cons_kept = [redact_display(line) for _, line, _ in chosen]

    wl = lines_of(wallet)
    wh = fields(wl[0])
    wi = {h: i for i, h in enumerate(wh)}
    wal_kept = []
    for line in wl[1:]:
        w = line[: line.index(",")]
        if w in members:
            wal_kept.append(line)
    assert all(fields(l)[wi["wallet"]] in members for l in wal_kept)

    ol = lines_of(earlier)
    oh = fields(ol[0])
    other = pick_consolidated(ol, oh, 6)
    other_kept = [redact_display(line) for _, line, _ in other]

    mapping = pseudonyms(cons_kept + wal_kept + other_kept)
    cons_kept = [pseudonymize(line, mapping) for line in cons_kept]
    wal_kept = [pseudonymize(line, mapping) for line in wal_kept]
    other_kept = [pseudonymize(line, mapping) for line in other_kept]
    for line in cons_kept + wal_kept + other_kept:
        assert set(ADDRESS.findall(line)) <= set(mapping.values()) | {ZERO, DEAD}
    return len(mapping), [
        (name, "\n".join([header] + rows).encode("utf-8"))
        for name, header, rows in (
            ("consolidated-20261014.csv", cl[0], cons_kept),
            ("wallet-20261014.csv", wl[0], wal_kept),
            ("consolidated-20261013.csv", ol[0], other_kept),
        )
    ]


def read_frame(stream):
    prefix = stream.read(8)
    if len(prefix) != 8:
        raise ValueError("missing input length")
    size = int.from_bytes(prefix, "big")
    if not 0 < size <= 50_000_000:
        raise ValueError("unexpected historical upload size")
    data = stream.read(size)
    if len(data) != size:
        raise ValueError("short input")
    return data


def main():
    if sys.argv[1:] == ["--stream"]:
        full = [read_frame(sys.stdin.buffer) for _ in range(3)]
        if sys.stdin.buffer.read(1):
            raise ValueError("extra input")
        _, examples = select(*full)
        for _, data in examples:
            sys.stdout.buffer.write(len(data).to_bytes(8, "big"))
            sys.stdout.buffer.write(data)
        return
    if len(sys.argv) != 5:
        raise SystemExit("usage: trim.py CONSOLIDATED WALLET EARLIER DIRECTORY")
    full = []
    for source in sys.argv[1:4]:
        with open(source, "rb") as f:
            full.append(f.read())
    count, examples = select(*full)
    report = {"addresses": count}
    out = sys.argv[4]
    os.makedirs(out, exist_ok=True)
    for (name, data), raw in zip(examples, full):
        with open(os.path.join(out, name), "xb") as f:
            f.write(data)
        report[name] = {
            "rows": data.count(b"\n"),
            "bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
            "source_bytes": len(raw),
            "source_rows": raw.count(b"\n"),
            "source_sha256": hashlib.sha256(raw).hexdigest(),
        }
    print(json.dumps(report, indent=1))


if __name__ == "__main__":
    main()
