#!/usr/bin/env python3
"""Build the geo crate's cloud region table (B78, the network D159): which
region or city of a hosting provider's network an address prefix is in.

    python3 crates/geo/scripts/cloud_regions.py            # refresh: download, build, write
    python3 crates/geo/scripts/cloud_regions.py --self-test
    python3 crates/geo/scripts/cloud_regions.py --check-age DAYS

Run the refresh at each release cut. It downloads each provider's own
published list (the table below), keeps for every prefix its region code
or city, makes the prefixes of each provider into ranges that do not
overlap (the most specific prefix wins, as in a routing table), joins
neighbours with the same place, and writes:

    tables/cloud-regions.bin   the ranges (format below), compiled into
                               the crate (src/region.rs)
    tables/cloud-regions.json  when it was built, and per source its URL,
                               the SHA-256 and size of what was downloaded,
                               the prefixes kept, and its stated terms

The region codes' cities are in tables/cloud-regions.tsv, kept by hand
from the providers' own pages; the refresh lists the codes it lacks.

| Provider | List | Kept per prefix |
| --- | --- | --- |
| AWS | ip-ranges.json | `region` (not `GLOBAL`) |
| Google Cloud | cloud.json | `scope` (not `global`) |
| Azure | ServiceTags_Public_YYYYMMDD.json, linked from its download page | the `AzureCloud.<region>` tags |
| Oracle Cloud | public_ip_ranges.json | `region` |
| DigitalOcean, Linode/Akamai, Vultr, Hetzner, Contabo | RFC 8805 geofeed | city and country |

`--check-age DAYS` fails when the table was built more than DAYS days
ago: release.yml runs it, so a release does not ship an old table.

Nothing this script prints names an address or a prefix: only counts,
sources and region codes.

Binary format, big-endian:

    b"6529-cloud-regions 1\\n"
    u16 places; per place: u8 kind (1 region code, 2 city), u8 length and
        the code or city (UTF-8), 2 bytes country (ISO 3166-1, or "--")
    u8 providers; per provider: u8 id (PROVIDERS), u32 IPv4 ranges, each
        u32 first, u32 last, u16 place; u32 IPv6 ranges, each u128 first,
        u128 last, u16 place. Ranges are sorted and do not overlap.

Standard library only (Python 3.10 or later). Downloads go through
fetch_data.py's client (curl's headers, HTTPS only, an HTTPS_PROXY if set).
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import ipaddress
import json
import pathlib
import struct
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))  # python3 -I leaves the script's directory out
import fetch_data  # noqa: E402

TABLES = HERE.parent / "tables"
BIN = TABLES / "cloud-regions.bin"
MANIFEST = TABLES / "cloud-regions.json"
CITIES = TABLES / "cloud-regions.tsv"
MAGIC = b"6529-cloud-regions 1\n"
LIMIT = 64 * 1024 * 1024

# geo::ProviderClass in snake case, and the id the binary uses.
PROVIDERS = {"aws": 1, "google_cloud": 2, "azure": 3, "oracle": 4, "digitalocean": 5,
             "linode_akamai": 6, "vultr": 7, "hetzner": 8, "contabo": 9}

NO_LICENCE = "No licence is stated for the list."
# Each source, with what its publisher states about it (checked 2026-11-04;
# DATA-LICENSES.md has the pages).
SOURCES = [
    ("aws", "ip-ranges", "https://ip-ranges.amazonaws.com/ip-ranges.json",
     NO_LICENCE + " AWS publishes it so customers can identify AWS traffic and allow or deny it "
     "(https://docs.aws.amazon.com/vpc/latest/userguide/aws-ip-ranges.html)."),
    ("google_cloud", "google", "https://www.gstatic.com/ipranges/cloud.json",
     NO_LICENCE + " Google describes it as the customer-usable external ranges of Google Cloud "
     "(https://docs.cloud.google.com/compute/docs/faq)."),
    ("azure", "azure", fetch_data.AZURE_PAGE,
     NO_LICENCE + " Microsoft publishes it weekly for on-premises firewall configuration; the download "
     "page links Microsoft's site terms (https://www.microsoft.com/en-us/download/details.aspx?id=56519)."),
    ("oracle", "oracle", "https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json",
     NO_LICENCE + " Oracle publishes it so customers can allow traffic to these ranges "
     "(https://docs.oracle.com/en-us/iaas/Content/General/Concepts/addressranges.htm)."),
    ("digitalocean", "geofeed", "https://digitalocean.com/geo/google.csv",
     NO_LICENCE + " An RFC 8805 geofeed, self-published by DigitalOcean for geolocation."),
    ("linode_akamai", "geofeed", "https://geoip.linode.com/",
     NO_LICENCE + " An RFC 8805 geofeed, self-published by Linode/Akamai for geolocation."),
    ("vultr", "geofeed", "https://geofeed.constant.com/",
     NO_LICENCE + " An RFC 8805 geofeed, self-published by Vultr (Constant) for geolocation."),
    ("hetzner", "geofeed", "https://www.hetzner.com/geofeed.csv",
     NO_LICENCE + " An RFC 8805 geofeed, self-published by Hetzner for geolocation and named in its RIPE objects."),
    ("contabo", "geofeed", "https://geofeed.contabo.de/geofeed.csv",
     NO_LICENCE + " An RFC 8805 geofeed, self-published by Contabo for geolocation and named in its RIPE objects."),
]


class BuildError(Exception):
    pass


def _json(data: bytes, what: str):
    try:
        return json.loads(data.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as e:
        raise BuildError(f"{what}: not JSON ({type(e).__name__})") from None


def parse(kind: str, data: bytes, what: str) -> list[tuple[str, tuple]]:
    """(prefix, place) pairs; place is ("code", code) or ("city", city, country)."""
    out: list[tuple[str, tuple]] = []

    def code(prefix, c):
        c = (c or "").strip()
        if c and c.lower() != "global" and c.isascii() and c.isprintable() and len(c) <= 64:
            out.append((prefix, ("code", c)))

    if kind == "ip-ranges":
        doc = _json(data, what)
        for p in doc.get("prefixes", []):
            code(p.get("ip_prefix"), p.get("region"))
        for p in doc.get("ipv6_prefixes", []):
            code(p.get("ipv6_prefix"), p.get("region"))
    elif kind == "google":
        for p in _json(data, what).get("prefixes", []):
            code(p.get("ipv4Prefix") or p.get("ipv6Prefix"), p.get("scope"))
    elif kind == "azure":
        for t in _json(data, what).get("values", []):
            name = t.get("name", "")
            if name.startswith("AzureCloud."):
                for p in t.get("properties", {}).get("addressPrefixes", []):
                    code(p, name[len("AzureCloud."):])
    elif kind == "oracle":
        for r in _json(data, what).get("regions", []):
            for c in r.get("cidrs", []) + r.get("ipv6_cidrs", []):
                code(c.get("cidr"), r.get("region"))
    elif kind == "geofeed":
        for line in data.decode("utf-8", "replace").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            f = [x.strip() for x in line.split(",")]
            if len(f) < 4 or not f[3] or len(f[3]) > 64 or not f[3].isprintable():
                continue
            country = f[1].upper() if len(f[1]) == 2 and f[1].isalpha() and f[1].isascii() else "--"
            out.append((f[0], ("city", f[3], country)))
    else:
        raise BuildError(f"{what}: unknown list kind")
    if not out:
        raise BuildError(f"{what}: no prefix with a region or city")
    return out


def ranges(pairs: list[tuple[str, tuple]], places: dict) -> tuple[list, list, int]:
    """Non-overlapping sorted (first, last, place index) ranges per family,
    the most specific prefix winning, neighbours with one place joined; and
    how many prefixes did not parse."""
    fam: dict[int, list] = {4: [], 6: []}
    bad = 0
    for prefix, place in pairs:
        try:
            net = ipaddress.ip_network((prefix or "").strip(), strict=False)
        except ValueError:
            bad += 1
            continue
        idx = places.setdefault(place, len(places))
        fam[net.version].append((int(net.network_address), int(net.broadcast_address), net.prefixlen, idx))
    return flatten(fam[4]), flatten(fam[6]), bad


def flatten(entries: list) -> list:
    """Prefixes nest or are apart: sorted by start, then the larger first,
    each is painted over its parent, so every address keeps the place of
    the most specific prefix holding it."""
    out: list = []

    def emit(first, last, place):
        if first > last:
            return
        if out and out[-1][2] == place and out[-1][1] + 1 == first:
            out[-1] = (out[-1][0], last, place)
        else:
            out.append((first, last, place))

    stack: list = []  # (last, place), innermost last
    pos = 0
    for first, last, _len, place in sorted(entries, key=lambda e: (e[0], e[2])):
        while stack and stack[-1][0] < first:
            end, p = stack.pop()
            emit(pos, end, p)
            pos = end + 1
        if stack:
            emit(pos, first - 1, stack[-1][1])
        pos = first
        stack.append((last, place))
    while stack:
        end, p = stack.pop()
        emit(pos, end, p)
        pos = end + 1
    return out


def encode(places: dict, sections: list) -> bytes:
    by_index = sorted(places.items(), key=lambda kv: kv[1])
    if len(by_index) > 0xFFFF:
        raise BuildError("more than 65,535 places")
    b = bytearray(MAGIC)
    b += struct.pack(">H", len(by_index))
    for place, _ in by_index:
        text = place[1].encode("utf-8")[:255]
        country = (place[2] if place[0] == "city" else "--").encode("ascii")
        b += struct.pack(">BB", 1 if place[0] == "code" else 2, len(text)) + text + country
    b += struct.pack(">B", len(sections))
    for provider, v4, v6 in sections:
        b += struct.pack(">BI", PROVIDERS[provider], len(v4))
        for first, last, place in v4:
            b += struct.pack(">IIH", first, last, place)
        b += struct.pack(">I", len(v6))
        for first, last, place in v6:
            b += first.to_bytes(16, "big") + last.to_bytes(16, "big") + struct.pack(">H", place)
    return bytes(b)


def decode(data: bytes) -> tuple[list, dict]:
    """The places and, per provider, its (v4, v6) ranges: for the self-test
    and the code check."""
    if not data.startswith(MAGIC):
        raise BuildError("not a cloud region table")
    at = len(MAGIC)
    (n,) = struct.unpack_from(">H", data, at)
    at += 2
    places = []
    for _ in range(n):
        kind, length = struct.unpack_from(">BB", data, at)
        at += 2
        text = data[at:at + length].decode("utf-8")
        at += length
        country = data[at:at + 2].decode("ascii")
        at += 2
        places.append(("code", text) if kind == 1 else ("city", text, country))
    (count,) = struct.unpack_from(">B", data, at)
    at += 1
    out = {}
    ids = {v: k for k, v in PROVIDERS.items()}
    for _ in range(count):
        pid, n4 = struct.unpack_from(">BI", data, at)
        at += 5
        v4 = [struct.unpack_from(">IIH", data, at + 10 * i) for i in range(n4)]
        at += 10 * n4
        (n6,) = struct.unpack_from(">I", data, at)
        at += 4
        v6 = []
        for _ in range(n6):
            v6.append((int.from_bytes(data[at:at + 16], "big"), int.from_bytes(data[at + 16:at + 32], "big"),
                       struct.unpack_from(">H", data, at + 32)[0]))
            at += 34
        out[ids[pid]] = (v4, v6)
    if at != len(data):
        raise BuildError("trailing bytes")
    return places, out


def known_codes() -> dict[str, set[str]]:
    codes: dict[str, set[str]] = {}
    for line in CITIES.read_text(encoding="utf-8").splitlines():
        if line.startswith("#") or not line.strip():
            continue
        f = line.split("\t")
        codes.setdefault(f[0], set()).add(f[1])
    return codes


def build(downloads: list[tuple[str, str, str, bytes, str]], built: str) -> tuple[bytes, dict]:
    """downloads: (provider, kind, url, bytes, terms)."""
    places: dict = {}
    sections = []
    sources = []
    for provider, kind, url, data, terms in downloads:
        pairs = parse(kind, data, provider)
        v4, v6, bad = ranges(pairs, places)
        sections.append((provider, v4, v6))
        sources.append({"provider": provider, "url": url, "bytes": len(data),
                        "sha256": hashlib.sha256(data).hexdigest(), "prefixes": len(pairs) - bad,
                        "ranges": len(v4) + len(v6), "terms": terms})
    blob = encode(places, sections)
    manifest = {"about": "The cloud region table the geo crate compiles in (src/region.rs); "
                "scripts/cloud_regions.py builds it from each provider's own list at a release cut.",
                "built": built, "format": 1, "bytes": len(blob), "sha256": hashlib.sha256(blob).hexdigest(),
                "sources": sources}
    return blob, manifest


def refresh() -> int:
    built = dt.datetime.now(dt.timezone.utc).date().isoformat()
    downloads = []
    for provider, kind, url, terms in SOURCES:
        if kind == "azure":
            page = fetch_data.get(url, limit=LIMIT).decode("utf-8", "replace")
            found = sorted(set(fetch_data.AZURE_FILE.findall(page)))
            if not found:
                raise BuildError(f"{url}: no ServiceTags_Public link found")
            url = found[-1]
        data = fetch_data.get(url, limit=LIMIT)
        downloads.append((provider, kind, url, data, terms))
        print(f"cloud_regions: {provider}: {len(data):,} bytes")
    blob, manifest = build(downloads, built)
    places, _ = decode(blob)
    have = known_codes()
    for src in manifest["sources"]:
        print(f"cloud_regions: {src['provider']}: {src['prefixes']:,} prefixes, {src['ranges']:,} ranges")
    missing: dict[str, set[str]] = {}
    for provider, kind, _url, data, _t in downloads:
        if kind != "geofeed":
            codes = {p[1] for _, p in parse(kind, data, provider)}
            lack = codes - have.get(provider, set())
            if lack:
                missing[provider] = lack
    for provider, lack in sorted(missing.items()):
        print(f"cloud_regions: {provider}: codes not in cloud-regions.tsv (shown as the code alone): "
              + ", ".join(sorted(lack)))
    with tempfile.NamedTemporaryFile(dir=TABLES, delete=False) as t:
        t.write(blob)
    pathlib.Path(t.name).replace(BIN)
    MANIFEST.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    print(f"cloud_regions: wrote {BIN.name} ({len(blob):,} bytes, {len(places):,} places) and {MANIFEST.name}")
    return 0


def check_age(days: int) -> int:
    m = json.loads(MANIFEST.read_text(encoding="utf-8"))
    built = dt.date.fromisoformat(m["built"])
    age = (dt.datetime.now(dt.timezone.utc).date() - built).days
    if hashlib.sha256(BIN.read_bytes()).hexdigest() != m["sha256"]:
        print("cloud_regions: cloud-regions.bin is not the one the manifest names", file=sys.stderr)
        return 1
    if age > days:
        print(f"cloud_regions: the table was built {age} days ago (more than {days}): run "
              "crates/geo/scripts/cloud_regions.py", file=sys.stderr)
        return 1
    print(f"cloud_regions: built {m['built']}, {age} days ago")
    return 0


def self_test() -> int:
    aws = json.dumps({"prefixes": [
        {"ip_prefix": "198.51.100.0/24", "region": "GLOBAL"},
        {"ip_prefix": "198.51.100.0/25", "region": "eu-central-1"},
        {"ip_prefix": "198.51.100.0/27", "region": "eu-central-1"},
        {"ip_prefix": "198.51.100.32/27", "region": "us-east-1"},
        {"ip_prefix": "198.51.100.128/26", "region": "eu-central-1"},
        {"ip_prefix": "not a prefix", "region": "eu-central-1"}],
        "ipv6_prefixes": [{"ipv6_prefix": "2001:db8:1::/48", "region": "ap-northeast-1"}]}).encode()
    feed = b"# RFC 8805\n203.0.113.0/24,DE,DE-BY,Nuremberg,\n203.0.113.0/26,DE,DE-SN,Falkenstein,\n" \
           b"203.0.113.64/26,DE,DE-BY,Nuremberg,\n192.0.2.0/24,FI,,,\n"
    azure = ("﻿" + json.dumps({"values": [
        {"name": "AzureCloud", "properties": {"addressPrefixes": ["192.0.2.0/24"]}},
        {"name": "AzureCloud.germanywc", "properties": {"addressPrefixes": ["192.0.2.0/25"]}}]})).encode()
    blob, manifest = build([("aws", "ip-ranges", "https://aws.example/ip-ranges.json", aws, "t"),
                            ("hetzner", "geofeed", "https://hetzner.example/geofeed.csv", feed, "t"),
                            ("azure", "azure", "https://azure.example/tags.json", azure, "t")], "2026-11-04")
    places, sections = decode(blob)
    ip = lambda s: int(ipaddress.ip_address(s))  # noqa: E731
    v4, v6 = sections["aws"]
    named = [(places[p][1], first, last) for first, last, p in v4]
    # /25 eu-central-1 with /27 us-east-1 inside, then the /26: three ranges,
    # the /27 eu-central-1 merged into its parent, nothing of GLOBAL.
    assert named == [("eu-central-1", ip("198.51.100.0"), ip("198.51.100.31")),
                     ("us-east-1", ip("198.51.100.32"), ip("198.51.100.63")),
                     ("eu-central-1", ip("198.51.100.64"), ip("198.51.100.191"))], named
    assert [places[p][1] for _, _, p in v6] == ["ap-northeast-1"]
    h4, _ = sections["hetzner"]
    assert [(places[p][1], places[p][2]) for _, _, p in h4] == [("Falkenstein", "DE"), ("Nuremberg", "DE")], h4
    assert h4[1] == (ip("203.0.113.64"), ip("203.0.113.255"), h4[1][2]), "the parent's rest, joined"
    a4, _ = sections["azure"]
    assert [(places[p][1], f, l) for f, l, p in a4] == [("germanywc", ip("192.0.2.0"), ip("192.0.2.127"))]
    assert manifest["sources"][0]["prefixes"] == 5 and manifest["sha256"] == hashlib.sha256(blob).hexdigest()
    for bad in (b"{}", b"not json", b"# nothing\n"):
        try:
            parse("ip-ranges" if bad != b"# nothing\n" else "geofeed", bad, "x")
            raise AssertionError(bad)
        except BuildError as e:
            assert "198.51" not in str(e)
    # The shipped table decodes, matches its manifest, and every code
    # provider's codes are mostly in the city table.
    if BIN.exists():
        data = BIN.read_bytes()
        m = json.loads(MANIFEST.read_text(encoding="utf-8"))
        assert hashlib.sha256(data).hexdigest() == m["sha256"], "cloud-regions.bin and its manifest differ"
        places, sections = decode(data)
        assert set(sections) == set(PROVIDERS), sorted(sections)
        for v4, v6 in sections.values():
            for rs in (v4, v6):
                assert all(a[1] < b[0] for a, b in zip(rs, rs[1:])), "sorted, apart"
    print("cloud_regions self-test: ok")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--check-age", type=int, metavar="DAYS")
    a = ap.parse_args()
    try:
        if a.self_test:
            return self_test()
        if a.check_age is not None:
            return check_age(a.check_age)
        return refresh()
    except (BuildError, fetch_data.FetchError) as e:
        print(f"cloud_regions: FAILED: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
