"""Compare the public parameter tables with the schedule compiled into the validator."""

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCHEDULE = ROOT / "crates/chain-node/release/schedule.bin"
REGISTRY = ROOT / "crates/chain-tx/src/params.rs"
# These digests also appear in the release clock and inventory tests.
SCHEDULE_HASHES = {
    18: "6fddc88ad07ec294dffdc5b86f63609c097d2a71dd9266330eb7e7cc6eaadb9e",
    19: "fffa65545fd4f3a94d1870739c4e0df32b800f4b60ec2e8dedcc39ffed14a769",
    20: "858949779b6252fdbfa903991c2f154e9be2dcc4ce1f51585a5ce4c35c178a0c",
    21: "a8145c9e33cda64119d964ed7df18a00bcb3d6837a447a4892eaefe4a5371790",
}
# Total settings and number first registered by each rule.
COUNTS = {19: (297, 52), 20: (310, 13), 21: (311, 1)}

# Fields follow the wire order in params.rs, bridge.rs and eth_lines.rs.
RECORDS = {
    "NftBridgeParam": (("mirror721Line", "uint16"), ("mirror1155Line", "uint16"), ("closing", "uint8")),
    "SectionCap": (("maxItems", "uint16"), ("maxBytes", "uint32"), ("maxRu", "uint64")),
    "IncidentLadder": tuple((name, "uint16") for name in
                            ("first", "second", "third", "lookbackDays", "marginDays")),
    "FeeResource": (
        ("kind", "uint8"), ("sectionId", "uint16"), ("targetPerSlot", "uint64"),
        ("maxPerBlock", "uint64"), ("minBaseFee", "uint128"), ("changeDenominator", "uint16"),
    ),
    "EthStart": (("number", "uint64"), ("hash", "bytes32"), ("timestamp", "uint64")),
    "EthLineParam": (
        ("account", "address"), ("codeHash", "bytes32"), ("role", "uint8"),
        ("rank", "uint8"), ("share", "uint8"), ("lastBlock", "uint64"),
    ),
    "BridgeLineKey": (
        ("kind", "uint8"), ("status", "uint8"), ("decimals", "uint8"),
        ("remoteToken", "address"), ("symbolLength", "uint8"), ("symbol", "bytes11"),
        ("cap", "uint128"), ("minAmount", "uint96"),
    ),
    "BridgeContractsKey": tuple((f"contract{i}", "address") for i in range(1, 4)),
}


def registry(source):
    """Use the Rust integer registry and the other cases of key_name_type."""
    keys = {
        0x0409: ("incidentLadder", "IncidentLadder"),
        0x061B: ("importFileHash", "bytes32"),
        0x063A: ("approvalsContract", "address"),
        0x0660: ("wavesImportFileHash", "bytes32"),
        0x0695: ("handleFixFileHash", "bytes32"),
        0x0906: ("feesVest", "bool"),
        0x0909: ("currencyAsset", "bytes32"),
        0x1201: ("ethStart", "EthStart"),
    }
    for base, count, name, kind in (
        (0x0210, 13, "sectionCap", "SectionCap"),
        (0x0710, 2, "feeResource", "FeeResource"),
        (0x0F60, 8, "bridgeLine", "BridgeLineKey"),
        (0x0F70, 8, "bridgeLineContracts", "BridgeContractsKey"),
        (0x105F, 3, "nftBridge", "NftBridgeParam"),
        (0x1220, 32, "ethLine", "EthLineParam"),
    ):
        for index in range(1, count + 1):
            keys[base + index] = (f"{name}.{index}", kind)
    pattern = r'^\s*(0x[\da-fA-F]{4})\s+"(\w+)"\s+U(8|16|32|64|128)\s+\w+;'
    for key, name, bits in re.findall(pattern, source, re.MULTILINE):
        number = int(key, 16)
        if number in keys:
            raise ValueError(f"duplicate parameter {key}")
        keys[number] = (name, f"uint{bits}")
    return keys


class Reader:
    def __init__(self, data):
        self.data = data
        self.offset = 0

    def take(self, width):
        end = self.offset + width
        if end > len(self.data):
            raise ValueError(f"truncated field at byte {self.offset}")
        chunk = self.data[self.offset:end]
        self.offset = end
        return chunk

    def uint(self, width):
        return int.from_bytes(self.take(width), "big")

    def decode(self, kind):
        if kind in RECORDS:
            return {field: self.decode(t) for field, t in RECORDS[kind]}
        if kind == "bool":
            value = self.uint(1)
            if value > 1:
                raise ValueError("invalid Boolean")
            return bool(value)
        if kind.startswith("uint"):
            # Decimal strings preserve every integer when a browser reads the table.
            return str(self.uint(int(kind[4:]) // 8))
        if kind == "address":
            return self.take(20).hex()
        if kind.startswith("bytes"):
            return self.take(int(kind[5:])).hex()
        raise ValueError(f"unknown type {kind}")

    def finish(self):
        if self.offset != len(self.data):
            raise ValueError(f"unexpected data at byte {self.offset}")


def parameter_tables(data, previous, source):
    """Rebuild each published schedule prefix and its settings in one pass."""
    rule = max(COUNTS)
    r = Reader(data)
    if (r.uint(2), r.uint(2), r.uint(4)) != (0x4111, 1, rule):
        raise ValueError(f"expected a version 1 schedule with {rule} entries")
    names = registry(source)
    active = {}
    tables = {}
    for version in range(1, rule + 1):
        if r.uint(4) != version:
            raise ValueError(f"expected rule version {version}")
        count = r.uint(4)
        if count > 256:
            raise ValueError(f"too many parameters for rule version {version}")
        last = -1
        for _ in range(count):
            key, width = r.uint(2), r.uint(4)
            if key <= last or width > 64 or key not in names:
                raise ValueError(f"invalid parameter {key:04x} in rule version {version}")
            last = key
            name, kind = names[key]
            value = Reader(r.take(width))
            active[key] = {
                "key": f"0x{key:04x}", "name": name, "type": kind, "bytes": width,
                "firstRule": active.get(key, {}).get("firstRule", version),
                "lastSetByRule": version, "value": value.decode(kind),
            }
            value.finish()
        slot, time_ms = r.uint(8), r.uint(8)
        r.take(32)  # The program identifiers are outside the parameter list.
        if version not in SCHEDULE_HASHES:
            continue
        prefix = data[:4] + version.to_bytes(4, "big") + data[8:r.offset]
        digest = hashlib.sha256(prefix).hexdigest()
        if digest != SCHEDULE_HASHES[version]:
            raise ValueError(f"the file differs from the Rule {version} release schedule")
        if version == rule - 1 and prefix != previous:
            raise ValueError(f"the first {version} entries differ from the previous schedule")
        if version in COUNTS:
            added = sum(row["firstRule"] == version for row in active.values())
            if (len(active), added) != COUNTS[version]:
                raise ValueError(f"unexpected parameter count at Rule {version}")
            tables[version] = {
                "scheduleSha256": digest, "ruleVersion": version,
                "activationSlot": slot, "activationTimeMs": time_ms,
                "parameters": [active[key] for key in sorted(active)],
            }
    r.finish()
    return tables


def check_guide(guide, rows, rule):
    column = "firstRule" if rule == 19 else "lastSetByRule"
    expected = [row for row in rows if row[column] == rule]
    lines = [line.strip() for line in guide.splitlines() if line.lstrip().startswith("|")]
    found = [line for line in lines if not line.startswith(("| Key |", "| --- |"))]
    if len(found) != len(expected):
        raise ValueError(f"expected {len(expected)} Markdown rows, found {len(found)}")
    for line, row in zip(found, expected, strict=True):
        key, name = row["key"], row["name"]
        width, value = row["bytes"], row["value"]
        shown = ", ".join(f"{int(n):,}" for n in value.values()) if isinstance(value, dict) else f"{int(value):,}"
        prefix = f"| `{key}` | `{name}` | {width} | {shown} | "
        if not line.startswith(prefix) or not line.endswith("|") or not line[len(prefix):-1].strip():
            raise ValueError(f"expected Markdown row for {key} to begin with {prefix!r}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--check", action="store_true", help="check the JSON and the Markdown table")
    modes.add_argument("--write", action="store_true", help="replace the JSON from the schedule")
    options = parser.parse_args()
    try:
        registry_source = REGISTRY.read_text(encoding="utf-8")
        previous = SCHEDULE.with_name("schedule.prev.bin").read_bytes()
        for rule, data in parameter_tables(SCHEDULE.read_bytes(), previous, registry_source).items():
            table = ROOT / f"docs/rule-{rule}-parameters.json"
            rendered = json.dumps(data, indent=2) + "\n"
            if options.write:
                table.write_text(rendered, encoding="utf-8", newline="\n")
            else:
                if table.read_text(encoding="utf-8") != rendered:
                    raise ValueError(f"Rule {rule} JSON differs from the schedule or registry")
                check_guide(table.with_suffix(".md").read_text(encoding="utf-8"), data["parameters"], rule)
                print(f"Rule {rule} matches {len(data['parameters'])} parameters and the table of changes.")
    except (OSError, ValueError) as error:
        print(error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
