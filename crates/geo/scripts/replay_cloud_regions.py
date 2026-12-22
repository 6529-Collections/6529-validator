#!/usr/bin/env python3
"""Rebuild the exact regional lookup table from the nine recorded provider lists.

Use --from-directory DIR with a private copy of each list named PROVIDER.raw.
Use --fetch to try the published URLs. A new version of a list fails the
check. Use --output PATH only when PATH does not exist.
"""

import argparse
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import cloud_regions as cloud  # noqa: E402
import fetch_data  # noqa: E402


def retrieve(record, origin, kind, directory):
    provider = record["provider"]
    url = record["url"]
    if kind == "azure":
        if not fetch_data.AZURE_FILE.fullmatch(url):
            raise ValueError("unexpected Azure download URL")
    elif url != origin:
        raise ValueError(f"{provider} URL differs from the builder")
    size = record["bytes"]
    if not isinstance(size, int) or not 0 < size <= cloud.LIMIT:
        raise ValueError(f"{provider} size outside the builder's limits")
    if directory is None:
        data = fetch_data.get(url, limit=size)
    else:
        with (directory / (provider + ".raw")).open("rb") as source:
            data = source.read(size + 1)
    if len(data) != size or hashlib.sha256(data).hexdigest() != record["sha256"]:
        raise ValueError(f"{provider} differs from the recorded input")
    return data


def rebuild(manifest, directory, sources):
    pins = manifest["sources"]
    if len(pins) != len(sources):
        raise ValueError("wrong number of providers")
    downloads = []
    for (provider, kind, origin, terms), pin in zip(sources, pins):
        if pin["provider"] != provider or pin["terms"] != terms:
            raise ValueError(f"unexpected provider or terms for {provider}")
        data = retrieve(pin, origin, kind, directory)
        downloads.append((provider, kind, pin["url"], data, terms))
    table, rebuilt = cloud.build(downloads, manifest["built"])
    if rebuilt != manifest:
        raise ValueError("rebuilt table does not match the source record")
    cloud.decode(table)
    return table


def self_test():
    import tempfile

    origin = "https://example.com/example.csv"
    source = ("hetzner", "geofeed", origin, "example")
    body = b"203.0.113.0/24,DE,DE-BY,Nuremberg,\n"
    expected, manifest = cloud.build([(*source[:3], body, source[3])], "2026-12-21")
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        sample = root / "hetzner.raw"
        sample.write_bytes(body)
        if rebuild(manifest, root, [source]) != expected:
            raise AssertionError("round trip")
        for wrong in (body[:-1], body + b"x", body.replace(b"113", b"112")):
            sample.write_bytes(wrong)
            try:
                rebuild(manifest, root, [source])
            except ValueError:
                continue
            raise AssertionError("altered input accepted")
        sample.write_bytes(body)
        for wrong in (dict(manifest, sources=[]), dict(manifest, sha256="0" * 64)):
            try:
                rebuild(wrong, root, [source])
            except ValueError:
                continue
            raise AssertionError("altered output accepted")
    record = json.loads(cloud.MANIFEST.read_bytes())
    if cloud.BIN.is_file() and hashlib.sha256(cloud.BIN.read_bytes()).hexdigest() != record["sha256"]:
        raise ValueError("bundled table differs from its record")
    print("Verified the local replay with invented ranges and rejected five altered inputs or records.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--from-directory", type=Path)
    mode.add_argument("--fetch", action="store_true")
    mode.add_argument("--self-test", action="store_true")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.self_test:
        if args.output:
            parser.error("--self-test cannot write a table")
        self_test()
        return
    manifest = json.loads(cloud.MANIFEST.read_bytes())
    table = rebuild(manifest, args.from_directory, cloud.SOURCES)
    if args.output:
        with args.output.open("xb") as out:
            out.write(table)
    elif cloud.BIN.read_bytes() != table:
        raise ValueError("bundled bytes differ from the rebuilt table")
    print(f"Verified all {len(cloud.SOURCES)} inputs and {len(table)} output bytes.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, cloud.BuildError, fetch_data.FetchError) as error:
        raise SystemExit(f"Could not reproduce the recorded table. {error}") from error
