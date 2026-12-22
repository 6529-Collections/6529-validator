#!/usr/bin/env python3
"""Download the geo crate's data files into a data directory and write
manifest.json with each file's length and SHA-256.

The files are not committed to the repository. A release bundles a data
directory made by this script; an operator may refresh it the same way.
The crate (geo::Databases::open) reads only files listed in the manifest
and checks each against it.

    python crates/geo/scripts/fetch_data.py [--dir DIR] [--month YYYY-MM]
    python crates/geo/scripts/fetch_data.py --self-test
    python crates/geo/scripts/fetch_data.py --regenerate-fixtures
    python crates/geo/scripts/fetch_data.py --measure CITY.mmdb

Files (see crates/geo/DATA-LICENSES.md for the licences and attributions):

    dbip-country-lite.mmdb        DB-IP IP-to-Country Lite (CC BY 4.0)
    dbip-asn-lite.mmdb            DB-IP IP-to-ASN Lite (CC BY 4.0)
    dbip-city-states.bin          derived from DB-IP IP-to-City Lite (CC BY
                                  4.0): address ranges to ISO 3166-2 states
                                  in the nine countries of the network D127.
                                  The City file itself (about 125 MB) is
                                  downloaded, trimmed and deleted; it is
                                  never bundled
    ipinfo-lite.mmdb              IPinfo Lite (CC BY-SA 4.0); needs a free
                                  token in the IPINFO_TOKEN environment
                                  variable, optional
    aws-ip-ranges.json            AWS ip-ranges.json
    google-cloud.json             Google Cloud cloud.json
    azure-service-tags.json       Azure service tags (the weekly file's
                                  address is read from Microsoft's
                                  download page)
    oracle-public-ip-ranges.json  Oracle Cloud public_ip_ranges.json

Every file but IPinfo Lite is required. The Google Cloud and Azure lists
matter beyond their own ranges: without them, addresses in Google's and
Microsoft's mixed networks (AS15169, AS19527, AS8068, AS8075) could be read
as cloud machines; the crate then labels such addresses at most "single".

A refresh is all or nothing. Everything is downloaded into a staging
directory inside the data directory and checked; if any required file
fails, the data directory and its manifest are left exactly as they were.
Then the files are moved in one by one, the old manifest first out and the
new one last in, so the crate never opens a mix (it reads only what a
manifest lists); a journal lets the next run finish or undo a refresh that
was interrupted. An optional file that fails keeps its previous copy, if
the previous manifest lists one that still matches.

The script touches only what it wrote. It refuses a data directory that
is not empty and has no manifest written by this script, and in one that
has, it replaces or removes only the files that manifest lists (and its
own staging and journal directories): anything else there, a validator
key for example, is left alone. It never deletes a directory tree.

The state table must cover at least MIN_STATE_SHARE of each D127
country's states and have at least MIN_V4_SEGMENTS IPv4 segments, or the
refresh is refused: a table below either floor comes from a truncated or
changed City file or a broken name mapping. `--measure FILE` times the
City file walk and reports its memory; see the crate README for the
figures on a synthetic file of realistic size.

Requests carry the same headers as curl's defaults (Host, User-Agent:
curl/8.5.0, Accept: */*) and nothing else, so a download looks like any
other. They go to the publishers directly, who see the address of the
machine that runs this script, as for any download: run it on a build
machine, not on a validator, where you can. HTTPS_PROXY (http://host:port)
is honoured for these downloads. The IPinfo token is sent as IPinfo
documents (a query parameter) and is never printed or written to the
manifest.

Standard library only; Python 3.10 or later. Exit status 1 if a required
file could not be fetched (the data directory is then unchanged).
"""

from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import gzip
import hashlib
import http.client
import io
import json
import math
import mmap
import os
import re
import shutil
import ssl
import struct
import sys
import tempfile
import time
import tracemalloc
import unicodedata
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urljoin, urlsplit

CRATE = Path(__file__).resolve().parent.parent
STATES_TSV = CRATE / "tables" / "states.tsv"
FIXTURES = CRATE / "tests" / "fixtures"
FIXTURE_CITY = FIXTURES / "dbip-city-lite-fixture.mmdb"
FIXTURE_DATA = FIXTURES / "data"

DBIP = "https://download.db-ip.com/free/{name}-{month}.mmdb.gz"
IPINFO = "https://ipinfo.io/data/ipinfo_lite.mmdb"
AWS = "https://ip-ranges.amazonaws.com/ip-ranges.json"
GOOGLE = "https://www.gstatic.com/ipranges/cloud.json"
AZURE_PAGE = "https://www.microsoft.com/en-us/download/details.aspx?id=56519"
AZURE_FILE = re.compile(r"https://download\.microsoft\.com/download/[0-9A-Za-z/_.-]+/ServiceTags_Public_\d{8}\.json")
ORACLE = "https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json"

DBIP_LICENCE = "CC-BY-4.0; attribution: IP Geolocation by DB-IP (https://db-ip.com)"
DBIP_CITY_LICENCE = (
    "CC-BY-4.0; attribution: IP Geolocation by DB-IP (https://db-ip.com); derived from DB-IP IP-to-City Lite: "
    "trimmed to the nine D127 countries, state names mapped to ISO 3166-2 codes"
)
IPINFO_LICENCE = "CC-BY-SA-4.0; attribution: IP address data is powered by IPinfo (https://ipinfo.io)"
LIST_LICENCE = "published by the provider for public use; no licence stated"

# What curl 8.5.0 (Ubuntu 24.04's) sends by default, in its order. A
# descriptive User-Agent would tell each publisher that the downloading
# machine runs a validator; Python's default is refused by DB-IP and marks
# the client as a script.
HEADERS = (("User-Agent", "curl/8.5.0"), ("Accept", "*/*"))

MMDB_MARKER = b"\xab\xcd\xefMaxMind.com"
LIMIT = 256 * 1024 * 1024
CITY_LIMIT = 1024 * 1024 * 1024
MAX_REDIRECTS = 5

# The nine countries of D127, in the order tables/states.tsv lists them.
STATE_COUNTRIES = ("US", "CA", "AU", "BR", "IN", "MX", "RU", "CN", "AR")
STATE_COUNTS = {"US": 51, "CA": 13, "AU": 8, "BR": 27, "IN": 36, "MX": 32, "RU": 83, "CN": 31, "AR": 24}

STATES_MAGIC = b"GEOSTATE"
STATES_VERSION = 1

# Coverage floors for a refreshed state table (the fixtures, built from a
# tiny synthetic file, are exempt). DB-IP City Lite has networks in nearly
# every state of the nine countries; the share leaves room for a few small
# territories without networks of their own (at most 1 of Australia's 8,
# 2 of Canada's 13, 7 of India's 36, 16 of Russia's 83). The IPv4 floor is
# deliberately far below a real table's count, which no refresh has
# measured yet; it catches a truncated or nearly empty file.
MIN_STATE_SHARE = 0.8
MIN_V4_SEGMENTS = 10_000

# The data directory's manifest, and the mark that says this script wrote
# it. A directory with any other manifest, or none and other files, is
# refused.
MANIFEST = "manifest.json"
GENERATOR = "6529validator crates/geo/scripts/fetch_data.py"
# Work directories inside the data directory, each the script's own.
STAGING_PREFIX = ".fetch_data-staging-"
PREVIOUS_PREFIX = ".fetch_data-previous-"
JOURNAL = "journal.json"
# Temporary files the City job writes into the staging directory.
CITY_TEMP = (".dbip-city-lite.mmdb.gz", ".dbip-city-lite.mmdb")
# A name the script may write, replace or remove: a plain file name.
SAFE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")


class FetchError(Exception):
    pass


# --- HTTP ------------------------------------------------------------------


def request_lines(url: str, secret_query: str = "") -> list[str]:
    """The request line and headers sent for `url`, as curl would send
    them. (The secret query is part of the request line only.)"""
    parts = urlsplit(url)
    path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "") + secret_query
    host = parts.hostname or ""
    if parts.port and parts.port != 443:
        host = f"{host}:{parts.port}"
    return [f"GET {path} HTTP/1.1", f"Host: {host}"] + [f"{k}: {v}" for k, v in HEADERS]


def connect(host: str, port: int, timeout: float) -> http.client.HTTPSConnection:
    context = ssl.create_default_context()
    proxy = os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy")
    if proxy:
        p = urlsplit(proxy if "://" in proxy else f"http://{proxy}")
        if p.scheme != "http" or not p.hostname:
            raise FetchError("HTTPS_PROXY must be http://host:port")
        conn = http.client.HTTPSConnection(p.hostname, p.port or 80, timeout=timeout, context=context)
        conn.set_tunnel(host, port)
        return conn
    return http.client.HTTPSConnection(host, port, timeout=timeout, context=context)


def get(url: str, dest: Path | None = None, *, secret_query: str = "", limit: int = LIMIT) -> bytes:
    """GET an https URL, following up to five https redirects; the body goes
    to `dest` (returning b"") or is returned. `secret_query` is sent with
    the first request only and never shown in errors; neither are redirect
    targets, which may carry signatures."""
    shown = url
    query = secret_query
    for _ in range(MAX_REDIRECTS + 1):
        parts = urlsplit(url)
        if parts.scheme != "https" or not parts.hostname:
            raise FetchError(f"{shown}: not an https URL")
        lines = request_lines(url, query)
        try:
            conn = connect(parts.hostname, parts.port or 443, timeout=120)
            conn.putrequest("GET", lines[0].split(" ")[1], skip_accept_encoding=True)
            for name, value in HEADERS:
                conn.putheader(name, value)
            conn.endheaders()
            response = conn.getresponse()
        except (OSError, http.client.HTTPException) as e:
            raise FetchError(f"{shown}: {type(e).__name__}") from None
        try:
            if response.status in (301, 302, 303, 307, 308):
                location = response.getheader("Location")
                if not location:
                    raise FetchError(f"{shown}: redirect without a location")
                url = urljoin(url, location)
                query = ""
                continue
            if response.status != 200:
                raise FetchError(f"{shown}: HTTP {response.status}")
            return read_body(response, dest, limit, shown)
        finally:
            conn.close()
    raise FetchError(f"{shown}: too many redirects")


def read_body(response, dest: Path | None, limit: int, shown: str) -> bytes:
    total = 0
    chunks = []
    out = open(dest, "wb") if dest else None
    try:
        while True:
            try:
                chunk = response.read(1024 * 1024)
            except (OSError, http.client.HTTPException) as e:
                raise FetchError(f"{shown}: {type(e).__name__}") from None
            if not chunk:
                break
            total += len(chunk)
            if total > limit:
                raise FetchError(f"{shown}: larger than {limit} bytes")
            if out:
                out.write(chunk)
            else:
                chunks.append(chunk)
    finally:
        if out:
            out.close()
    return b"".join(chunks)


# --- Checks ------------------------------------------------------------------


def check_mmdb(data: bytes, source: str) -> bytes:
    if MMDB_MARKER not in data[-128 * 1024 :]:
        raise FetchError(f"{source}: not a MaxMind DB file")
    return data


def check_json(data: bytes, source: str, keys: list[str]) -> bytes:
    try:
        parsed = json.loads(data.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise FetchError(f"{source}: not JSON") from None
    missing = [k for k in keys if k not in parsed]
    if missing:
        raise FetchError(f"{source}: missing {', '.join(missing)}")
    return data


def months(start: str | None) -> list[str]:
    """The requested month, or this month and the previous one (DB-IP
    publishes each month's file early in the month)."""
    if start:
        if not re.fullmatch(r"\d{4}-\d{2}", start):
            raise SystemExit("--month must be YYYY-MM")
        return [start]
    today = dt.datetime.now(dt.timezone.utc).date()
    first = today.replace(day=1)
    previous = (first - dt.timedelta(days=1)).replace(day=1)
    return [first.strftime("%Y-%m"), previous.strftime("%Y-%m")]


# --- MaxMind DB reading ----------------------------------------------------


class Mmdb:
    """Just enough of the MaxMind DB format 2.0 to walk every network of a
    database and decode its records."""

    def __init__(self, buf):
        self.buf = buf
        start = max(0, len(buf) - 128 * 1024)
        i = buf.rfind(MMDB_MARKER, start)
        if i < 0:
            raise FetchError("not a MaxMind DB file")
        self.data_start = i + len(MMDB_MARKER)
        meta, _ = self.decode(self.data_start)
        if not isinstance(meta, dict):
            raise FetchError("MaxMind DB metadata is not a map")
        try:
            self.node_count = int(meta["node_count"])
            self.record_size = int(meta["record_size"])
            self.ip_version = int(meta["ip_version"])
            self.database_type = str(meta["database_type"])
        except (KeyError, ValueError):
            raise FetchError("MaxMind DB metadata lacks a field") from None
        if self.record_size not in (24, 28, 32) or self.ip_version not in (4, 6):
            raise FetchError("unsupported MaxMind DB layout")
        self.node_bytes = self.record_size // 4
        self.data_start = self.node_count * self.node_bytes + 16
        if self.data_start > len(buf):
            raise FetchError("MaxMind DB search tree exceeds the file")

    def record(self, node: int, right: int) -> int:
        b = self.buf
        off = node * self.node_bytes
        if self.record_size == 24:
            o = off + 3 * right
            return (b[o] << 16) | (b[o + 1] << 8) | b[o + 2]
        if self.record_size == 28:
            if right:
                return ((b[off + 3] & 0x0F) << 24) | (b[off + 4] << 16) | (b[off + 5] << 8) | b[off + 6]
            return ((b[off + 3] & 0xF0) << 20) | (b[off] << 16) | (b[off + 1] << 8) | b[off + 2]
        o = off + 4 * right
        return int.from_bytes(b[o : o + 4], "big")

    def decode(self, off: int, depth: int = 0):
        if depth > 32:
            raise FetchError("MaxMind DB data nests too deeply")
        b = self.buf
        ctrl = b[off]
        off += 1
        kind = ctrl >> 5
        if kind == 1:
            ss, vvv = (ctrl >> 3) & 3, ctrl & 7
            if ss == 0:
                ptr = (vvv << 8) | b[off]
            elif ss == 1:
                ptr = ((vvv << 16) | (b[off] << 8) | b[off + 1]) + 2048
            elif ss == 2:
                ptr = ((vvv << 24) | (b[off] << 16) | (b[off + 1] << 8) | b[off + 2]) + 526336
            else:
                ptr = int.from_bytes(b[off : off + 4], "big")
            value, _ = self.decode(self.data_start + ptr, depth + 1)
            return value, off + ss + 1
        if kind == 0:
            kind = 7 + b[off]
            off += 1
        size = ctrl & 0x1F
        if size == 29:
            size, off = 29 + b[off], off + 1
        elif size == 30:
            size, off = 285 + int.from_bytes(b[off : off + 2], "big"), off + 2
        elif size == 31:
            size, off = 65821 + int.from_bytes(b[off : off + 3], "big"), off + 3
        end = off + size
        if kind == 2:
            return bytes(b[off:end]).decode("utf-8"), end
        if kind == 3:
            return struct.unpack(">d", b[off : off + 8])[0], off + 8
        if kind == 4:
            return bytes(b[off:end]), end
        if kind in (5, 6, 9, 10):
            return int.from_bytes(b[off:end], "big"), end
        if kind == 8:
            value = int.from_bytes(b[off:end], "big")
            return (value - (1 << 32) if size == 4 and value >= 1 << 31 else value), end
        if kind == 7:
            out = {}
            for _ in range(size):
                key, off = self.decode(off, depth + 1)
                out[key], off = self.decode(off, depth + 1)
            return out, off
        if kind == 11:
            items = []
            for _ in range(size):
                item, off = self.decode(off, depth + 1)
                items.append(item)
            return items, off
        if kind == 14:
            return bool(size), off
        if kind == 15:
            return struct.unpack(">f", b[off : off + 4])[0], off + 4
        raise FetchError(f"MaxMind DB data type {kind} is not supported")

    def data(self, record: int):
        """The decoded record a search-tree record points to."""
        value, _ = self.decode(self.data_start + (record - self.node_count) - 16)
        return value

    def _walk(self, node: int, depth: int, start: int, bits: int, alias: int | None) -> Iterator[tuple[int, int | None]]:
        """(first address, record or None) for every leaf below `node`, in
        address order. A subtree that is `alias` (the IPv4 subtree reached
        through ::ffff:0:0/96, 2002::/16 and the like) counts as no data."""
        stack = [(node, depth, start)]
        while stack:
            node, depth, start = stack.pop()
            if node >= self.node_count:
                yield start, (node if node > self.node_count else None)
                continue
            if node == alias:
                yield start, None
                continue
            if depth >= bits:
                raise FetchError("MaxMind DB search tree is deeper than the address")
            stack.append((self.record(node, 1), depth + 1, start | (1 << (bits - depth - 1))))
            stack.append((self.record(node, 0), depth + 1, start))

    def networks(self) -> tuple[Iterator[tuple[int, int | None]], Iterator[tuple[int, int | None]]]:
        """The IPv4 and IPv6 leaves. In an IPv6 tree, IPv4 is the ::/96
        subtree; in the IPv6 walk that subtree and its aliases count as no
        data."""
        if self.ip_version == 4:
            return self._walk(0, 0, 0, 32, None), iter([(0, None)])
        node = 0
        for _ in range(96):
            if node >= self.node_count:
                break
            node = self.record(node, 0)
        if node >= self.node_count:
            v4 = iter([(0, node if node > self.node_count else None)])
            return v4, self._walk(0, 0, 0, 128, None)
        return self._walk(node, 0, 0, 32, None), self._walk(0, 0, 0, 128, node)


# --- The state table -------------------------------------------------------


def normalize(name: str) -> str:
    text = unicodedata.normalize("NFKD", name)
    text = "".join(c for c in text if not unicodedata.combining(c))
    text = text.lower().replace("&", " and ")
    text = re.sub(r"[^0-9a-z]+", " ", text)
    return " ".join(text.split())


@dataclass
class StateTable:
    codes: set[str]
    # (country, normalized name) -> ISO 3166-2 code, or the bare country
    # for names without a code.
    names: dict[tuple[str, str], str]


def load_states(path: Path = STATES_TSV) -> StateTable:
    codes: set[str] = set()
    names: dict[tuple[str, str], str] = {}
    counts = {c: 0 for c in STATE_COUNTRIES}
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line or line.startswith("#") or line.startswith("code\t"):
            continue
        cols = line.split("\t")
        if len(cols) not in (3, 4):
            raise FetchError(f"{path.name} line {n}: expected 3 or 4 columns")
        code, iso_name, name = cols[:3]
        aliases = cols[3].split("|") if len(cols) == 4 and cols[3] else []
        country = code.split("-")[0]
        if country not in STATE_COUNTRIES:
            raise FetchError(f"{path.name} line {n}: {code} is not in a D127 country")
        if "-" in code:
            if code in codes:
                raise FetchError(f"{path.name} line {n}: {code} appears twice")
            codes.add(code)
            counts[country] += 1
            all_names = [iso_name, name, *aliases]
        else:
            all_names = aliases
        for alias in all_names:
            key = (country, normalize(alias))
            if not key[1]:
                raise FetchError(f"{path.name} line {n}: an empty name")
            if names.get(key, code) != code:
                raise FetchError(f"{path.name} line {n}: {alias!r} also names {names[key]}")
            names[key] = code
    if counts != STATE_COUNTS:
        raise FetchError(f"{path.name}: state counts {counts} are not ISO 3166-2's {STATE_COUNTS}")
    return StateTable(codes, names)


class Unmapped(dict):
    """(country, DB-IP name) -> number of networks."""

    def report(self, limit: int = 20) -> str:
        items = sorted(self.items(), key=lambda kv: (-kv[1], kv[0]))
        shown = "; ".join(f"{c} {name!r} ({count} networks)" for (c, name), count in items[:limit])
        more = f"; and {len(items) - limit} more" if len(items) > limit else ""
        return shown + more


def state_code(record, table: StateTable, unmapped: Unmapped) -> str | None:
    """The table code for a City Lite record: an ISO 3166-2 code, a bare
    D127 country, or None outside the nine countries."""
    if not isinstance(record, dict):
        return None
    country = (record.get("country") or {}).get("iso_code")
    if country not in STATE_COUNTRIES:
        return None
    subdivisions = record.get("subdivisions") or []
    if not subdivisions:
        return country
    first = subdivisions[0] if isinstance(subdivisions[0], dict) else {}
    name = (first.get("names") or {}).get("en")
    by_name = table.names.get((country, normalize(name))) if name else None
    iso = first.get("iso_code")
    if iso:
        code = f"{country}-{iso}"
        if code not in table.codes or (by_name not in (None, country, code)):
            unmapped[(country, f"{iso} / {name}")] = unmapped.get((country, f"{iso} / {name}"), 0) + 1
            return country
        return code
    if by_name is None:
        unmapped[(country, name or "")] = unmapped.get((country, name or ""), 0) + 1
        return country
    return by_name


def build_states(db: Mmdb, table: StateTable, allow_unmapped: bool = False) -> tuple[bytes, Unmapped, dict]:
    """The state table (see src/statedb.rs for the format) for every
    network of a City Lite database."""
    if not db.database_type.startswith("DBIP-City"):
        raise FetchError(f"database type {db.database_type!r} is not DB-IP City")
    unmapped = Unmapped()
    cache: dict[int, str | None] = {}

    def segments(leaves) -> list[tuple[int, str | None]]:
        out: list[tuple[int, str | None]] = []
        for start, record in leaves:
            if record is None:
                code = None
            elif record in cache:
                code = cache[record]
            else:
                code = cache[record] = state_code(db.data(record), table, unmapped)
            if not out or out[-1][1] != code:
                out.append((start, code))
        if not out or out[0][0] != 0:
            raise FetchError("the networks do not start at address 0")
        return out

    v4_leaves, v6_leaves = db.networks()
    v4 = segments(v4_leaves)
    v6 = segments(v6_leaves)
    if unmapped and not allow_unmapped:
        raise FetchError(
            "DB-IP names a state that tables/states.tsv does not map: "
            + unmapped.report()
            + ". Add the names as aliases, or pass --allow-unmapped to give those networks the country only"
        )
    codes = sorted({c for _, c in v4 + v6 if c is not None})
    if len(codes) > 0xFFFF:
        raise FetchError("too many codes")
    index = {c: i + 1 for i, c in enumerate(codes)}
    out = bytearray(STATES_MAGIC)
    out.append(STATES_VERSION)
    out += struct.pack("<H", len(codes))
    for c in codes:
        out.append(len(c))
        out += c.encode("ascii")
    for width, segs in ((4, v4), (16, v6)):
        out += struct.pack("<I", len(segs))
        for start, code in segs:
            out += start.to_bytes(width, "big")
            out += struct.pack("<H", index[code] if code else 0)
    covered = {c: sorted({code for code in codes if code.startswith(c + "-")}) for c in STATE_COUNTRIES}
    stats = {"codes": len(codes), "v4_segments": len(v4), "v6_segments": len(v6), "states": covered}
    return bytes(out), unmapped, stats


def check_coverage(stats: dict, min_share: float = MIN_STATE_SHARE, min_v4: int = MIN_V4_SEGMENTS) -> None:
    """Refuses a state table below the coverage floors: fewer than
    `min_share` of any D127 country's states, or fewer than `min_v4` IPv4
    segments."""
    short = []
    for country in STATE_COUNTRIES:
        have = len(stats["states"][country])
        need = math.ceil(round(min_share * STATE_COUNTS[country], 9))
        if have < need:
            short.append(f"{country} {have} of {STATE_COUNTS[country]} states (at least {need})")
    if stats["v4_segments"] < min_v4:
        short.append(f"{stats['v4_segments']} IPv4 segments (at least {min_v4})")
    if short:
        raise FetchError("the state table covers too little: " + "; ".join(short))


# --- Jobs ------------------------------------------------------------------


@dataclass
class Job:
    name: str
    required: bool
    licence: str
    # Writes the file into the staging directory; returns its source URL.
    fetch: Callable[[Path], str]
    note: str = ""


def write(path: Path, data: bytes) -> None:
    path.write_bytes(data)


def dbip_job(name: str, month: str | None) -> Job:
    def fetch(staging: Path) -> str:
        errors = []
        for m in months(month):
            url = DBIP.format(name=name, month=m)
            try:
                data = check_mmdb(gzip.decompress(get(url)), url)
                write(staging / f"{name}.mmdb", data)
                return url
            except (FetchError, OSError, EOFError) as e:
                errors.append(str(e))
        raise FetchError("; ".join(errors))

    return Job(f"{name}.mmdb", True, DBIP_LICENCE, fetch)


def dbip_city_job(month: str | None, allow_unmapped: bool) -> Job:
    def fetch(staging: Path) -> str:
        table = load_states()
        errors = []
        for m in months(month):
            url = DBIP.format(name="dbip-city-lite", month=m)
            gz, raw = (staging / name for name in CITY_TEMP)
            try:
                get(url, gz)
                with gzip.open(gz, "rb") as src, open(raw, "wb") as dst:
                    copied = 0
                    while chunk := src.read(1024 * 1024):
                        copied += len(chunk)
                        if copied > CITY_LIMIT:
                            raise FetchError(f"{url}: larger than {CITY_LIMIT} bytes uncompressed")
                        dst.write(chunk)
                with open(raw, "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as buf:
                    data, unmapped, stats = build_states(Mmdb(buf), table, allow_unmapped)
                if unmapped:
                    print(f"warning: networks with an unmapped state get the country only: {unmapped.report()}", file=sys.stderr)
                print(f"    states: {stats['codes']} codes, {stats['v4_segments']} IPv4 and {stats['v6_segments']} IPv6 segments")
                check_coverage(stats)
                write(staging / "dbip-city-states.bin", data)
                return url
            except (FetchError, OSError, EOFError) as e:
                errors.append(str(e))
            finally:
                gz.unlink(missing_ok=True)
                raw.unlink(missing_ok=True)
        raise FetchError("; ".join(errors))

    return Job("dbip-city-states.bin", True, DBIP_CITY_LICENCE, fetch, "derived; the City file is not kept")


def ipinfo_job() -> Job:
    def fetch(staging: Path) -> str:
        token = os.environ.get("IPINFO_TOKEN", "").strip()
        if not token:
            raise FetchError("IPINFO_TOKEN is not set")
        if not re.fullmatch(r"[0-9A-Za-z]+", token):
            raise FetchError("IPINFO_TOKEN has unexpected characters")
        write(staging / "ipinfo-lite.mmdb", check_mmdb(get(IPINFO, secret_query="?token=" + token), IPINFO))
        return IPINFO

    return Job("ipinfo-lite.mmdb", False, IPINFO_LICENCE, fetch)


def json_job(name: str, url: str, keys: list[str]) -> Job:
    def fetch(staging: Path) -> str:
        write(staging / name, check_json(get(url), url, keys))
        return url

    return Job(name, True, LIST_LICENCE, fetch)


def azure_job() -> Job:
    def fetch(staging: Path) -> str:
        page = get(AZURE_PAGE).decode("utf-8", "replace")
        found = sorted(set(AZURE_FILE.findall(page)))
        if not found:
            raise FetchError(f"{AZURE_PAGE}: no ServiceTags_Public link found")
        url = found[-1]
        write(staging / "azure-service-tags.json", check_json(get(url), url, ["changeNumber", "cloud", "values"]))
        return url

    return Job("azure-service-tags.json", True, LIST_LICENCE, fetch)


def jobs(month: str | None, allow_unmapped: bool) -> list[Job]:
    return [
        dbip_job("dbip-country-lite", month),
        dbip_job("dbip-asn-lite", month),
        dbip_city_job(month, allow_unmapped),
        ipinfo_job(),
        json_job("aws-ip-ranges.json", AWS, ["prefixes", "ipv6_prefixes"]),
        json_job("google-cloud.json", GOOGLE, ["prefixes"]),
        azure_job(),
        json_job("oracle-public-ip-ranges.json", ORACLE, ["regions"]),
    ]


# --- The data directory ----------------------------------------------------


def sha256_file(path: Path) -> tuple[str, int]:
    h = hashlib.sha256()
    size = 0
    with open(path, "rb") as f:
        while chunk := f.read(1024 * 1024):
            h.update(chunk)
            size += len(chunk)
    return h.hexdigest(), size


class NotOurs(FetchError):
    """The data directory holds something this script did not write."""


def safe_name(name: object) -> bool:
    return isinstance(name, str) and name != MANIFEST and SAFE_NAME.fullmatch(name) is not None


def read_manifest(directory: Path) -> dict | None:
    """The files a manifest written by this script lists, or None if the
    directory has no manifest. Any other manifest raises NotOurs: the
    script then touches nothing."""
    path = directory / MANIFEST
    if not path.exists() and not path.is_symlink():
        return None
    if path.is_symlink() or not path.is_file():
        raise NotOurs(f"{path} is not a regular file")
    try:
        manifest = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise NotOurs(f"{path} is not JSON") from None
    if not isinstance(manifest, dict) or manifest.get("generator") != GENERATOR:
        raise NotOurs(f"{path} was not written by this script")
    files = manifest.get("files")
    if manifest.get("format") != 1 or not isinstance(files, dict):
        raise NotOurs(f"{path} is not format 1")
    for name, entry in files.items():
        if not safe_name(name) or not isinstance(entry, dict):
            raise NotOurs(f"{path} lists {name!r}, which is not a plain file name")
    return files


def write_manifest(directory: Path, files: dict) -> None:
    manifest = {"format": 1, "generator": GENERATOR, "files": dict(sorted(files.items()))}
    (directory / MANIFEST).write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8", newline="\n")


def work_dirs(target: Path, prefix: str) -> list[Path]:
    return sorted(p for p in target.iterdir() if p.name.startswith(prefix) and p.is_dir() and not p.is_symlink())


def remove_files(directory: Path, names) -> None:
    """Removes the named files from one of the script's own work
    directories, then the directory if that left it empty. Never a tree."""
    for name in names:
        path = directory / name
        if path.is_file() and not path.is_symlink():
            path.unlink()
    try:
        directory.rmdir()
    except OSError:
        print(f"warning: left {directory}: it holds files this script did not write there", file=sys.stderr)


def write_journal(backup: Path, old: list[str], new: list[str]) -> None:
    with open(backup / JOURNAL, "w", encoding="utf-8", newline="\n") as f:
        json.dump({"generator": GENERATOR, "old": old, "new": new}, f)
        f.flush()
        os.fsync(f.fileno())


def recover(target: Path, job_names) -> None:
    """Finishes or undoes a commit that was interrupted, exactly as it
    stood, and removes leftover staging directories. Run before every
    refresh, and on any failure during a commit."""
    for backup in work_dirs(target, PREVIOUS_PREFIX):
        try:
            journal = json.loads((backup / JOURNAL).read_text(encoding="utf-8"))
            old, new = journal["old"], journal["new"]
            if journal.get("generator") != GENERATOR or not all(safe_name(n) for n in [*old, *new]):
                raise ValueError
        except FileNotFoundError:
            # Interrupted before the journal was written: nothing moved.
            remove_files(backup, [])
            continue
        except (OSError, ValueError, KeyError, TypeError):
            raise NotOurs(f"{backup} has no readable journal; check it and remove it by hand") from None
        if (target / MANIFEST).exists():
            # Either the new manifest is in place (the commit finished) or
            # the old one never moved (nothing did): the backup holds only
            # superseded files.
            remove_files(backup, [*old, MANIFEST, JOURNAL])
            continue
        # Interrupted between moving the old manifest out and the new one
        # in: put back what the journal says was there. The new-only files
        # were absent before the commit began (it checks), so they are
        # this script's own.
        for name in new:
            if name not in old and (target / name).is_file():
                (target / name).unlink()
        for name in [*old, MANIFEST]:
            if (backup / name).is_file():
                os.replace(backup / name, target / name)
        remove_files(backup, [JOURNAL])
        print(f"restored {target} from an interrupted refresh", file=sys.stderr)
    for staging in work_dirs(target, STAGING_PREFIX):
        remove_files(staging, [*job_names, MANIFEST, *CITY_TEMP])


def commit(target: Path, staging: Path, previous: dict, files: dict) -> None:
    """Moves the staged files into `target`: the old manifest out first,
    the files the old manifest lists, the new files, and the new manifest
    last. A journal written first lets `recover` finish or undo it."""
    backup = Path(tempfile.mkdtemp(prefix=PREVIOUS_PREFIX, dir=target))
    old = sorted(previous)
    write_journal(backup, old, sorted(files))
    if (target / MANIFEST).is_file():
        os.replace(target / MANIFEST, backup / MANIFEST)
    for name in old:
        if (target / name).is_file():
            os.replace(target / name, backup / name)
    for name in sorted(files):
        os.replace(staging / name, target / name)
    os.replace(staging / MANIFEST, target / MANIFEST)
    remove_files(backup, [*old, MANIFEST, JOURNAL])


def refresh(target: Path, job_list: list[Job], retrieved: str) -> int:
    target = target.resolve()
    job_names = [job.name for job in job_list]
    if target.exists() and (target.is_symlink() or not target.is_dir()):
        print(f"error: {target} is not a directory", file=sys.stderr)
        return 1
    target.mkdir(parents=True, exist_ok=True)
    try:
        recover(target, job_names)
        previous = read_manifest(target)
        work = {p.name for p in work_dirs(target, STAGING_PREFIX) + work_dirs(target, PREVIOUS_PREFIX)}
        others = [p.name for p in target.iterdir() if p.name not in work]
        if previous is None and others:
            raise NotOurs(f"{target} is not empty and has no manifest written by this script")
        previous = previous or {}
        for name in previous:
            path = target / name
            if path.is_symlink() or (path.exists() and not path.is_file()):
                raise NotOurs(f"{path}, which the manifest lists, is not a regular file")
        # A file this refresh would write must be one the old manifest
        # lists, or absent: never someone else's file of the same name.
        clash = [n for n in job_names if n not in previous and ((target / n).exists() or (target / n).is_symlink())]
        if clash:
            raise NotOurs(f"{target} holds {', '.join(clash)}, which its manifest does not list")
    except NotOurs as e:
        print(f"error: {e}; refusing to touch it (choose an empty or new --dir)", file=sys.stderr)
        return 1
    staging = Path(tempfile.mkdtemp(prefix=STAGING_PREFIX, dir=target))
    try:
        files = {}
        failed = []
        for job in job_list:
            try:
                source = job.fetch(staging)
            except FetchError as e:
                if job.required:
                    print(f"error: {job.name}: {e}", file=sys.stderr)
                    failed.append(job.name)
                    continue
                kept = carry_forward(job, target, staging, previous)
                if kept:
                    files[job.name] = kept
                    print(f"skipped: {job.name}: {e}; kept the previous copy", file=sys.stderr)
                else:
                    print(f"skipped: {job.name}: {e}", file=sys.stderr)
                continue
            sha, size = sha256_file(staging / job.name)
            entry = {"sha256": sha, "bytes": size, "source": source, "retrieved": retrieved, "licence": job.licence}
            if job.note:
                entry["note"] = job.note
            files[job.name] = entry
            print(f"ok: {job.name} ({size} bytes)")
        if failed:
            print(f"error: {', '.join(failed)} failed; {target} and its manifest are unchanged", file=sys.stderr)
            return 1
        write_manifest(staging, files)
        for name, entry in files.items():
            if sha256_file(staging / name) != (entry["sha256"], entry["bytes"]):
                print(f"error: {name} changed while staging; {target} is unchanged", file=sys.stderr)
                return 1
        try:
            commit(target, staging, previous, files)
        except BaseException:
            recover(target, job_names)
            raise
        print(f"wrote {target / MANIFEST} listing {len(files)} files")
        return 0
    finally:
        if staging.exists():
            remove_files(staging, [*job_names, MANIFEST, *CITY_TEMP])


def carry_forward(job: Job, target: Path, staging: Path, previous: dict) -> dict | None:
    entry = previous.get(job.name)
    old = target / job.name
    if not entry or not old.is_file():
        return None
    if sha256_file(old) != (entry.get("sha256"), entry.get("bytes")):
        return None
    shutil.copyfile(old, staging / job.name)
    return entry


# --- Fixtures and self-test ------------------------------------------------


FIXTURE_SOURCE = "tests/fixtures/gen (synthetic, documentation ranges only)"
FIXTURE_LICENCE = "Apache-2.0 (this repository's test data; no third-party data)"
FIXTURE_FILES = [
    "aws-ip-ranges.json",
    "azure-service-tags.json",
    "dbip-asn-lite.mmdb",
    "dbip-city-states.bin",
    "dbip-country-lite.mmdb",
    "google-cloud.json",
    "ipinfo-lite.mmdb",
    "oracle-public-ip-ranges.json",
]


def fixture_states() -> bytes:
    with open(FIXTURE_CITY, "rb") as f:
        data, unmapped, _ = build_states(Mmdb(f.read()), load_states())
    assert not unmapped, unmapped
    return data


def regenerate_fixtures() -> int:
    """Builds tests/fixtures/data/dbip-city-states.bin from the synthetic
    City file and rewrites the fixture manifest. Run after `go run .` in
    tests/fixtures/gen."""
    (FIXTURE_DATA / "dbip-city-states.bin").write_bytes(fixture_states())
    files = {}
    for name in FIXTURE_FILES:
        sha, size = sha256_file(FIXTURE_DATA / name)
        source = FIXTURE_SOURCE if name != "dbip-city-states.bin" else (
            "scripts/fetch_data.py from tests/fixtures/dbip-city-lite-fixture.mmdb (synthetic)"
        )
        files[name] = {"sha256": sha, "bytes": size, "source": source, "retrieved": "2026-10-01T00:00:00Z", "licence": FIXTURE_LICENCE}
    write_manifest(FIXTURE_DATA, files)
    print(f"wrote {FIXTURE_DATA / 'dbip-city-states.bin'} and the fixture manifest")
    return 0


def self_test() -> int:
    """Offline checks: the state table, the MaxMind DB reader and the state
    table writer against the committed fixtures, unmapped names, the
    request headers, and the all-or-nothing refresh."""
    table = load_states()
    assert table.names[("RU", normalize("St.-Petersburg"))] == "RU-SPE"
    assert table.names[("MX", normalize("México"))] == "MX-MEX"
    assert table.names[("MX", normalize("Mexico City"))] == "MX-CMX"
    assert table.names[("AR", normalize("Buenos Aires F.D."))] == "AR-C"
    assert table.names[("RU", normalize("Crimea"))] == "RU"
    assert normalize("North Ossetia–Alania") == "north ossetia alania"
    assert normalize("Île-du-Prince-Édouard") == "ile du prince edouard"

    # The committed fixture is what this script writes.
    built = fixture_states()
    committed = (FIXTURE_DATA / "dbip-city-states.bin").read_bytes()
    assert built == committed, "tests/fixtures/data/dbip-city-states.bin is stale: run --regenerate-fixtures"
    entry = read_manifest(FIXTURE_DATA)["dbip-city-states.bin"]
    assert (entry["sha256"], entry["bytes"]) == (hashlib.sha256(committed).hexdigest(), len(committed))

    # Unmapped names stop the build unless allowed.
    unmapped = Unmapped()
    rec = {"country": {"iso_code": "US"}, "subdivisions": [{"names": {"en": "Atlantis"}}]}
    assert state_code(rec, table, unmapped) == "US" and unmapped == {("US", "Atlantis"): 1}
    rec = {"country": {"iso_code": "US"}, "subdivisions": [{"iso_code": "CA", "names": {"en": "Texas"}}]}
    unmapped = Unmapped()
    assert state_code(rec, table, unmapped) == "US" and unmapped
    rec = {"country": {"iso_code": "US"}, "subdivisions": [{"iso_code": "WA", "names": {"en": "Washington"}}]}
    assert state_code(rec, table, Unmapped()) == "US-WA"
    assert state_code({"country": {"iso_code": "DE"}}, table, Unmapped()) is None
    assert state_code({"country": {"iso_code": "IN"}, "subdivisions": [{"names": {"en": "Orissa"}}]}, table, Unmapped()) == "IN-OD"

    # Every file is required but IPinfo Lite; the Google Cloud and Azure
    # lists above all, without which mixed ASNs could pass for cloud.
    required = {j.name: j.required for j in jobs(None, False)}
    assert required == {
        "dbip-country-lite.mmdb": True,
        "dbip-asn-lite.mmdb": True,
        "dbip-city-states.bin": True,
        "ipinfo-lite.mmdb": False,
        "aws-ip-ranges.json": True,
        "google-cloud.json": True,
        "azure-service-tags.json": True,
        "oracle-public-ip-ranges.json": True,
    }, required

    # Headers: exactly curl's.
    assert request_lines("https://download.db-ip.com/free/x.mmdb.gz") == [
        "GET /free/x.mmdb.gz HTTP/1.1",
        "Host: download.db-ip.com",
        "User-Agent: curl/8.5.0",
        "Accept: */*",
    ]

    # The coverage floors: the fixture table (a few states) is refused, a
    # table with every state and enough IPv4 segments passes, and one
    # country short of its share is refused by name.
    _, _, stats = build_states(Mmdb(FIXTURE_CITY.read_bytes()), load_states())
    try:
        check_coverage(stats)
        raise AssertionError("the fixture table passed the coverage floors")
    except FetchError as e:
        assert "IPv4 segments" in str(e) and "AU 0 of 8" in str(e), e
    full = {c: sorted(code for code in table.codes if code.startswith(c + "-")) for c in STATE_COUNTRIES}
    check_coverage({"states": full, "v4_segments": MIN_V4_SEGMENTS})
    short = dict(full, AU=full["AU"][:6])
    for floor_case in ({"states": short, "v4_segments": MIN_V4_SEGMENTS}, {"states": full, "v4_segments": MIN_V4_SEGMENTS - 1}):
        try:
            check_coverage(floor_case)
            raise AssertionError(f"passed the coverage floors: {floor_case}")
        except FetchError as e:
            assert "AU 6 of 8" in str(e) or "IPv4 segments" in str(e), e
    check_coverage({"states": dict(full, AU=full["AU"][:7]), "v4_segments": MIN_V4_SEGMENTS})

    # The refresh. Its progress lines are captured, not printed, and it
    # must never delete a directory tree: shutil.rmtree fails while it runs.
    quiet = io.StringIO()
    rmtree = shutil.rmtree

    def no_rmtree(*_args, **_kwargs):
        raise AssertionError("fetch_data.py deleted a directory tree")

    with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(quiet), contextlib.redirect_stderr(quiet):
        shutil.rmtree = no_rmtree
        try:
            self_test_refresh(Path(tmp))
        finally:
            shutil.rmtree = rmtree
    print("self-test passed")
    return 0


class Interrupted(BaseException):
    """Stands for the process dying mid-commit: nothing cleans up."""


def self_test_refresh(tmp: Path) -> None:
    def ok(name: str, body: bytes) -> Job:
        return Job(name, True, "test", lambda s: (write(s / name, body), "https://example.org/" + name)[1])

    def fail(name: str, required: bool) -> Job:
        def fetch(_: Path) -> str:
            raise FetchError("offline")

        return Job(name, required, "test", fetch)

    def listing(directory: Path) -> dict:
        return {p.name: p.read_bytes() for p in directory.iterdir() if p.is_file()}

    # All or nothing.
    target = tmp / "data"
    assert refresh(target, [ok("a.json", b"1"), ok("b.json", b"2")], "t0") == 0
    before = listing(target)
    assert set(before) == {"a.json", "b.json", MANIFEST}
    assert json.loads(before[MANIFEST])["generator"] == GENERATOR
    # A file the script did not write, such as a validator key, survives
    # every refresh below, failed or not.
    (target / "validator.key").write_bytes(b"secret")
    before["validator.key"] = b"secret"
    # A required file fails: nothing changes, not even the files that
    # downloaded.
    assert refresh(target, [ok("a.json", b"new"), fail("b.json", True)], "t1") == 1
    assert listing(target) == before
    # An optional file fails: its previous copy is kept.
    assert refresh(target, [ok("a.json", b"3"), fail("b.json", False)], "t2") == 0
    assert (target / "a.json").read_bytes() == b"3" and (target / "b.json").read_bytes() == b"2"
    assert read_manifest(target)["b.json"]["retrieved"] == "t0"
    # A file the old manifest lists and the new one does not is removed.
    assert refresh(target, [ok("a.json", b"4")], "t3") == 0
    assert listing(target) == {"a.json": b"4", MANIFEST: listing(target)[MANIFEST], "validator.key": b"secret"}
    # A file of a name the manifest does not list is someone else's: the
    # refresh that would write that name is refused.
    (target / "c.json").write_bytes(b"theirs")
    assert refresh(target, [ok("a.json", b"5"), ok("c.json", b"ours")], "t4") == 1
    assert (target / "c.json").read_bytes() == b"theirs" and (target / "a.json").read_bytes() == b"4"
    (target / "c.json").unlink()
    # No staging or journal directory is left, inside or next to it.
    assert sorted(listing(target)) == ["a.json", MANIFEST, "validator.key"]
    assert sorted(p.name for p in tmp.iterdir()) == ["data"]

    # A directory that is not empty and has no manifest of this script's
    # is refused and left as it was: with no manifest, with another
    # program's, and with one of this script's naming a path outside it.
    other = tmp / "other"
    other.mkdir()
    (other / "validator.key").write_bytes(b"secret")
    assert refresh(other, [ok("a.json", b"1")], "t5") == 1
    for manifest in (
        {"format": 1, "files": {"validator.key": {}}},
        {"format": 1, "generator": GENERATOR, "files": {"../validator.key": {}}},
        {"format": 1, "generator": GENERATOR, "files": {"sub/x": {}}},
    ):
        (other / MANIFEST).write_text(json.dumps(manifest), encoding="utf-8")
        assert refresh(other, [ok("a.json", b"1")], "t6") == 1
        assert listing(other) == {"validator.key": b"secret", MANIFEST: json.dumps(manifest).encode()}
    # A file, not a directory.
    assert refresh(other / "validator.key", [ok("a.json", b"1")], "t7") == 1
    assert (other / "validator.key").read_bytes() == b"secret"
    # An empty directory is fine.
    empty = tmp / "empty"
    empty.mkdir()
    assert refresh(empty, [ok("a.json", b"1")], "t8") == 0

    # A commit interrupted at any point (the process dies: nothing cleans
    # up) is undone by the next run, back to the old files exactly; one
    # interrupted after the new manifest is in place is finished. The key
    # survives either way.
    real_replace, real_remove = os.replace, remove_files
    for stop in range(1, 8):
        d = tmp / f"crash-{stop}"
        assert refresh(d, [ok("a.json", b"old"), ok("b.json", b"old")], "t0") == 0
        (d / "validator.key").write_bytes(b"secret")
        old = listing(d)
        staging = Path(tempfile.mkdtemp(prefix=STAGING_PREFIX, dir=d))
        new = {}
        for name in ("a.json", "c.json"):
            write(staging / name, b"new")
            new[name] = {"sha256": hashlib.sha256(b"new").hexdigest(), "bytes": 3, "source": "s", "retrieved": "t1", "licence": "x"}
        write_manifest(staging, new)
        calls = []

        def replace(src, dst, calls=calls, stop=stop):
            calls.append(src)
            if len(calls) == stop:
                raise Interrupted
            real_replace(src, dst)

        def remove(directory, names):
            if directory.name.startswith(PREVIOUS_PREFIX):
                raise Interrupted
            real_remove(directory, names)

        # Moves: old manifest out, a.json and b.json out, a.json and c.json
        # in, new manifest in (the sixth); stop 7 dies in the cleanup.
        globals()["remove_files"] = remove
        os.replace = replace
        try:
            commit(d, staging, read_manifest(d), new)
            raise AssertionError("not interrupted")
        except Interrupted:
            pass
        finally:
            os.replace = real_replace
            globals()["remove_files"] = real_remove
        # The next run (same files, as every real run) fails, but first
        # recovers.
        assert refresh(d, [fail("a.json", True), fail("c.json", False)], "t2") == 1
        after = listing(d)
        if stop <= 6:
            assert after == old, (stop, after)
        else:
            assert after["a.json"] == after["c.json"] == b"new" and "b.json" not in after, (stop, after)
            assert after["validator.key"] == b"secret"
        assert not [p for p in d.iterdir() if p.is_dir()], (stop, list(d.iterdir()))
        assert refresh(d, [ok("a.json", b"again")], "t3") == 0
        assert (d / "validator.key").read_bytes() == b"secret"


def peak_memory() -> dict:
    """The process's peak memory so far, as the platform reports it, in
    bytes: resident size (which counts the mapped City file's pages the
    walk touched) and, on Windows, private bytes (which do not)."""
    try:
        import resource

        peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        return {"peak resident": peak if sys.platform == "darwin" else peak * 1024}
    except ImportError:
        pass
    import ctypes
    from ctypes import wintypes

    class Counters(ctypes.Structure):
        _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD)] + [
            (name, ctypes.c_size_t)
            for name in (
                "PeakWorkingSetSize",
                "WorkingSetSize",
                "QuotaPeakPagedPoolUsage",
                "QuotaPagedPoolUsage",
                "QuotaPeakNonPagedPoolUsage",
                "QuotaNonPagedPoolUsage",
                "PagefileUsage",
                "PeakPagefileUsage",
            )
        ]

    counters = Counters(cb=ctypes.sizeof(Counters))
    kernel32 = ctypes.WinDLL("kernel32")
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    kernel32.K32GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(Counters), wintypes.DWORD]
    if not kernel32.K32GetProcessMemoryInfo(kernel32.GetCurrentProcess(), ctypes.byref(counters), counters.cb):
        return {}
    return {"peak resident": counters.PeakWorkingSetSize, "peak private": counters.PeakPagefileUsage}


def measure(path: Path) -> int:
    """Walks a City Lite file as a refresh does (mapped, not read into
    memory) and reports the time and the process's peak memory, then the
    coverage floors' verdict, then the Python heap's peak over a second
    walk under tracemalloc, which is several times slower."""
    table = load_states()
    mib = 1024 * 1024
    before = peak_memory()
    with open(path, "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as buf:
        db = Mmdb(buf)
        print(f"{path}: {len(buf)} bytes, {db.database_type}, {db.node_count} nodes, record size {db.record_size}")
        start = time.perf_counter()
        data, unmapped, stats = build_states(db, table, allow_unmapped=True)
        seconds = time.perf_counter() - start
        after = peak_memory()
        print(
            f"walk: {seconds:.1f} s; table {len(data)} bytes, {stats['codes']} codes, "
            f"{stats['v4_segments']} IPv4 and {stats['v6_segments']} IPv6 segments; {len(unmapped)} unmapped names"
        )
        for key in after:
            print(f"{key}: {before.get(key, 0) / mib:.0f} MiB before the walk, {after[key] / mib:.0f} MiB after")
        try:
            check_coverage(stats)
            print("coverage floors: passed")
        except FetchError as e:
            print(f"coverage floors: {e}")
        del data, stats
        print("measuring the Python heap (a second, slower walk) ...", flush=True)
        tracemalloc.start()
        build_states(Mmdb(buf), table, allow_unmapped=True)
        heap = tracemalloc.get_traced_memory()[1]
        tracemalloc.stop()
    print(f"Python heap peak during the walk: {heap / mib:.0f} MiB")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    default_dir = CRATE / "data"
    parser.add_argument("--dir", type=Path, default=default_dir, help=f"data directory (default {default_dir})")
    parser.add_argument("--month", help="DB-IP month, YYYY-MM (default: this month, else the previous one)")
    parser.add_argument(
        "--allow-unmapped",
        action="store_true",
        help="give networks whose DB-IP state name tables/states.tsv does not map the country only, instead of failing",
    )
    parser.add_argument("--self-test", action="store_true", help="run the offline checks and exit")
    parser.add_argument("--regenerate-fixtures", action="store_true", help="rebuild the test fixture state table and manifest")
    parser.add_argument(
        "--measure",
        type=Path,
        metavar="CITY_MMDB",
        help="time the state table walk of a City Lite file and report its memory (writes nothing)",
    )
    args = parser.parse_args()
    if args.self_test:
        return self_test()
    if args.regenerate_fixtures:
        return regenerate_fixtures()
    if args.measure:
        return measure(args.measure)
    retrieved = dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    return refresh(args.dir, jobs(args.month, args.allow_unmapped), retrieved)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except FetchError as e:
        print(f"error: {e}", file=sys.stderr)
        sys.exit(1)
