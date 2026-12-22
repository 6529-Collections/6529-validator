"""Create three deterministic, invented TDH uploads in a NEW directory.

    python -I generate.py --check
    python -I generate.py NEW_DIRECTORY

Python 3.9+ standard library only. No source uploads, randomness, clock,
network, key material, digests or transaction headers are used. The dates,
blocks, byte budgets, counts and malformed-input anchors are the comparison
suite's interface. No token holdings, names or memberships come from data.
"""

import csv
import io
import json
import sys
from collections import defaultdict
from pathlib import Path


# Day -> (cutoff, eligible Memes, identity count, consolidated byte budget)
CYCLES = {14: (26_187_014, 560, 42, 344_061), 13: (26_179_841, 559, 35, 315_156)}
WALLET_BYTES = 397_912
COLLECTIONS = ("memes", "gradients", "nextgen")
COMMON = (
    "block date total_balance boosted_tdh tdh_rank tdh tdh__raw boost "
    "memes_balance unique_memes memes_cards_sets memes_cards_sets_minus1 "
    "memes_cards_sets_minus2 genesis nakamoto boosted_memes_tdh memes_tdh "
    "memes_tdh__raw tdh_rank_memes memes gradients_balance boosted_gradients_tdh "
    "gradients_tdh gradients_tdh__raw tdh_rank_gradients gradients nextgen_balance "
    "boosted_nextgen_tdh nextgen_tdh nextgen_tdh__raw nextgen boost_breakdown"
).split()
SEASONS = (1, 48, 87, 119, 152, 181, 213, 246, 279, 311, 343, 375, 407, 439, 477, 516, 556)
SINKS = ("0x" + "0" * 40, "0x" + "0" * 36 + "dead")


def groups_for(day):
    """Assign invented labels once, with an overlap between adjacent days."""
    if day == 14:
        labels = list(range(1, 61))
        sizes = [1] + [3] * 6 + [2] * 8 + [1] * 25
    else:
        labels = list(range(1, 39)) + list(range(61, 70))
        sizes = [1] + [3] * 4 + [2] * 6 + [1] * 22
    it = iter(labels)
    groups = [(address,) for address in SINKS]
    groups.extend(tuple(f"0x5eed{next(it):036x}" for _ in range(n)) for n in sizes)
    if sum(sizes) != len(labels) or len(groups) != CYCLES[day][2]:
        raise ValueError("unexpected synthetic group count")
    return groups


def holdings(day, extras, splits):
    """A wallet maps (collection, id) to the day counts of all copies.

    A transfer of a 100-day copy to a second member adds an integral
    number of TDH, so it preserves the merged base at every cent rate.
    It grows the wallet CSV independently of the consolidated CSV.
    """
    groups = groups_for(day)
    wallets = {address: {} for group in groups for address in group}
    eligible = CYCLES[day][1]
    for number in range(1, eligible + 1):
        wallets[groups[2][0]][0, number] = (1 + (eligible - number) * 2,)

    # The two 1-day copies of Meme 2 at 1.5 each round up independently.
    # Their merged base is 4, unlike a fresh calculation on the total of 2.
    first, second, third = groups[3]
    wallets[first][0, 1] = (61, 0)
    wallets[first][0, 2] = (1,)
    wallets[second][0, 2] = (1,)
    wallets[third][0, 3] = (0,)
    wallets[groups[4][0]][0, 4] = (37,)
    # Non-full-set holder with two completed seasons.
    for number in range(48, 119):
        wallets[groups[-4][0]][0, number] = (40 + number,)

    # Four individual holders in each other collection, including the
    # Gradient cap and a NextGen id above the safe JSON integer range.
    for i, count in enumerate((1, 5, 6, 2)):
        address = groups[-5 - i][0]
        for slot in range(count):
            wallets[address][1, 20 * i + slot + 1] = (200 - slot,)
        number = 10_000_000_000 + 100 + i if i < 3 else 10**36 + 17
        wallets[groups[-9 - i][0]][2, number] = (70 + i,)

    # The last three groups are empty. Spread further distinct Memes
    # round-robin, reserving 1..118 for the cases above.
    receivers = [g for i, g in enumerate(groups[:-4]) if i != 2]
    available = 0
    for index in range(extras):
        turn, slot = divmod(index, len(receivers))
        group = receivers[slot]
        key = (0, 121 + (11 * turn + 17 * slot) % 420)
        source = wallets[group[turn % len(group)]]
        copies = (1 + (day + 31 * turn + 13 * slot) % 180,)
        if index % 11 == 0:
            copies += (0,)
        if len(group) > 1:
            if available < splits:
                wallets[group[(turn + 1) % len(group)]][key] = (100,)
            else:
                copies += (100,)
            available += 1
        source[key] = copies
    return groups, wallets, available


def rate_cents(key):
    collection, number = key
    if collection == 1:
        return 125
    if collection == 2:
        return 240
    return {1: 394, 2: 150, 3: 100, 4: 200}.get(number, 60 + (number * 19) % 273)


def decimal(cents):
    return cents // 100 if cents % 100 == 0 else cents / 100


def final_tdh(base, beta):
    # Round the binary64 product half up, including ties. Python's round()
    # uses ties to even and would give different results.
    num, den = (base * (beta / 100)).as_integer_ratio()
    return (2 * num + den) // (2 * den)


def boost_cents(memes, gradient_count):
    # Both input days list seasons 1..17, of which 1..16 are boostable.
    # The only full-set holder owns one set. No additional-set term applies.
    total = 100 + 2 * min(gradient_count, 5)
    for start, after in zip(SEASONS, SEASONS[1:]):
        if memes.issuperset(range(start, after)):
            total += 5
        elif start == 1:
            total += int({1, 2, 3} <= memes) + int(4 in memes)
    return total


def compact(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=True)


def record(day, members, wallets, consolidated):
    block, eligible, _, _ = CYCLES[day]
    holdings_by_key = defaultdict(list)
    bases = defaultdict(int)
    for member in members:
        for key, copies in wallets[member].items():
            holdings_by_key[key].extend(copies)
            bases[key] += (rate_cents(key) * sum(copies) + 50) // 100
    memes = {number for c, number in holdings_by_key if c == 0}
    gradients = sum(c == 1 for c, _ in holdings_by_key)
    beta = boost_cents(memes, gradients)
    tokens = [[], [], []]
    for key, copies in sorted(holdings_by_key.items()):
        collection, number = key
        identifier = str(number) if collection == 2 else number
        days = sorted((n for n in copies if n), reverse=True)
        base = bases[key]
        rate = decimal(rate_cents(key))
        # Mirror the distinct JSON key orders described in upload.rs.
        if not consolidated:
            item = dict(id=identifier, balance=len(copies), hodl_rate=rate, tdh=base,
                        tdh__raw=sum(days), days_held_per_edition=days, rank=1)
        elif collection == 0:
            item = dict(id=identifier, tdh=base, balance=len(copies), tdh__raw=sum(days),
                        hodl_rate=rate, days_held_per_edition=days, rank=1)
        else:
            item = dict(id=identifier, tdh=base, rank=1, balance=len(copies),
                        tdh__raw=sum(days), hodl_rate=rate, days_held_per_edition=days)
        tokens[collection].append(item)

    row = {"block": block, "date": f"202610{day}", "boost": decimal(beta)}
    if consolidated:
        row.update(consolidation_key="-".join(members), consolidation_display="redacted",
                   wallets=compact(members))
    else:
        row["wallet"] = members[0]
    row.update(total_balance=0, boosted_tdh=0, tdh=0, tdh__raw=0)
    for name, items in zip(COLLECTIONS, tokens):
        row[name] = compact(items)
        row[name + "_balance"] = sum(t["balance"] for t in items)
        row["total_balance"] += row[name + "_balance"]
        row[name + "_tdh"] = sum(t["tdh"] for t in items)
        row[name + "_tdh__raw"] = sum(t["tdh__raw"] for t in items)
        row["boosted_" + name + "_tdh"] = sum(final_tdh(t["tdh"], beta) for t in items)
        row["tdh"] += row[name + "_tdh"]
        row["tdh__raw"] += row[name + "_tdh__raw"]
        row["boosted_tdh"] += row["boosted_" + name + "_tdh"]
    row.update(unique_memes=len(memes), genesis=int({1, 2, 3} <= memes), nakamoto=int(4 in memes))
    for missing, suffix in enumerate(("", "_minus1", "_minus2")):
        row["memes_cards_sets" + suffix] = int(len(memes) >= eligible - missing)
    return row


def render(day, extras, splits, consolidated, budget=None):
    groups, wallets, available = holdings(day, extras, splits)
    if not consolidated:
        groups = [(address,) for address in wallets]
    rows = [record(day, group, wallets, consolidated) for group in groups]
    for collection in ("memes", "gradients"):
        indices = sorted(rows, key=lambda r: -r["boosted_" + collection + "_tdh"])
        for rank, row in enumerate(indices, 1):
            row["tdh_rank_" + collection] = rank if row[collection + "_balance"] else -1
    rows.sort(key=lambda r: -r["boosted_tdh"])
    own = ["consolidation_key", "consolidation_display", "wallets"] if consolidated else ["wallet"]

    def encoded(extra_chars):
        buf = io.StringIO(newline="")
        writer = csv.DictWriter(buf, fieldnames=own + COMMON, lineterminator="\n")
        writer.writeheader()
        width, remainder = divmod(extra_chars, len(rows))
        for rank, row in enumerate(rows, 1):
            row["tdh_rank"] = rank
            # Width varies by at most one across rows. This is the only
            # size adjustment beyond varying the number of invented tokens.
            digits = width + int(rank <= remainder)
            row["boost_breakdown"] = compact({
                "synthetic": True,
                "sample": str(rank).zfill(digits) if digits else "",
                "inputs": {"memes": row["unique_memes"], "gradients": row["gradients_balance"]},
                "description": 'Invented holdings, example "TDH"',
            })
            writer.writerow(row)
        return buf.getvalue()[:-1].encode("ascii")

    body = encoded(0)
    if budget is not None:
        space = budget - len(body)
        if not 2 * len(rows) <= space <= 32 * len(rows):
            raise ValueError("the sample label would exceed its size bounds")
        body = encoded(space)
        if len(body) != budget:
            raise ValueError("incorrect byte count")
    return body, available


def fit(limit, budget, count, size):
    """Keep eight or more digits available per sample label."""
    lo, hi = 0, limit
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if size(mid) <= budget - 8 * count:
            lo = mid
        else:
            hi = mid - 1
    return lo


def generate():
    result = {}
    for day, (_, _, count, target) in CYCLES.items():
        # 84 rounds cannot repeat a Meme id within a group (period 420).
        extras = fit(84 * (count - 5), target, count,
                     lambda n: len(render(day, n, 0, True)[0]))
        _, _, available = holdings(day, extras, 0)
        splits = 0
        if day == 14:
            splits = fit(available, WALLET_BYTES, 62,
                         lambda n: len(render(day, extras, n, False)[0]))
            result["wallet-20261014.csv"] = render(day, extras, splits, False, WALLET_BYTES)[0]
        result[f"consolidated-202610{day}.csv"] = render(day, extras, splits, True, target)[0]
    return result


def main():
    if sys.argv[1:] == ["--check"]:
        for name, body in generate().items():
            if (Path(__file__).resolve().parent / name).read_bytes() != body:
                raise SystemExit(f"Generated upload differs from {name}")
        print("All three generated comparison examples match.")
        return
    if len(sys.argv) != 2:
        raise SystemExit("usage: python -I generate.py NEW_DIRECTORY")
    destination = Path(sys.argv[1])
    bodies = generate()
    destination.mkdir(exist_ok=False)
    for name, body in bodies.items():
        with (destination / name).open("xb") as out:
            out.write(body)
        print(name, body.count(b"\n"), "rows,", len(body), "bytes")


if __name__ == "__main__":
    main()
