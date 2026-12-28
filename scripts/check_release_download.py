"""Check a local release file or report a 404 against verified Validator lists."""

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path

# Keep this exception in sync with releaseDownload.ts in 6529seize-frontend.
# Older versions here are still offered by their versioned URL.
ALSO_OFFERED = {"0.1.0-rc.15"}


def verified(cli, path):
    # Use only the bytes the trusted validator checked. Do not reopen the list.
    result = subprocess.run(
        [str(cli), "update", "check", "--feed", str(path.absolute()), "--require-pq", "--json"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        check=True,
    )
    return json.loads(result.stdout)


def record(feed, version, name):
    if any(item["version"] == version for item in feed.get("unsafe_versions", [])):
        raise ValueError("The list marks this version unsafe.")
    entries = [item for item in feed["releases"] if item["version"] == version]
    if len(entries) != 1:
        raise ValueError("Expected one record for the requested version.")
    release = entries[0]
    files = [item for item in release["files"] if item["name"] == name]
    if len(files) != 1:
        raise ValueError("Expected one file with that name in this version.")
    return release["commit"], release["software_id"], files[0]


def check_copy(path, entry):
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            size += len(chunk)
            digest.update(chunk)
    if size != entry["size"] or digest.hexdigest() != entry["sha256"]:
        raise ValueError("The file size or SHA-256 differs from the signed record.")


def check(args):
    before = verified(args.validator, args.feed)
    original = record(before, args.version, args.name)
    if args.copy is not None:
        check_copy(args.copy, original[2])
        return "MATCH: local bytes agree with the signed record."

    after = verified(args.validator, args.after_404)
    if after["sequence"] < before["sequence"]:
        raise ValueError("The second release list is older.")
    if after["sequence"] == before["sequence"] and after != before:
        raise ValueError("The same sequence has conflicting records.")
    if record(after, args.version, args.name) != original:
        raise ValueError("The release identity or file record changed.")
    newest = after["releases"][0]["version"]
    if any(item["version"] == newest for item in after.get("unsafe_versions", [])):
        raise ValueError("The newest release is unsafe. Check publication status.")
    if args.version == newest or args.version in ALSO_OFFERED:
        raise ValueError("The website still offers this version. Investigate the 404.")
    return "HISTORICAL: the download policy excludes this version. No file was verified."


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--validator", type=Path, required=True, help="absolute path to a trusted validator")
    parser.add_argument("--feed", type=Path, required=True, help="release list with an adjacent .sig file")
    parser.add_argument("--version", required=True)
    parser.add_argument("--name", default="SHA256SUMS", help="exact file name in the list")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--copy", type=Path, help="local file to check")
    source.add_argument("--after-404", type=Path, help="fresh list obtained after a versioned URL returned 404")
    args = parser.parse_args(argv)
    if not args.validator.is_absolute():
        parser.error("Use the absolute path to a trusted validator.")
    try:
        print(check(args))
    except subprocess.CalledProcessError:
        print("The validator rejected the release list.", file=sys.stderr)
        return 1
    except (OSError, ValueError, KeyError, TypeError, IndexError) as error:
        print(f"Verification failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
