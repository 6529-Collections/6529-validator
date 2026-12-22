"""Check the example file list and every SHA-256 digest before running the readers."""

import argparse
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = "vectors/manifest.json"
SOURCE = {".gitattributes", ".go", ".md", ".mod", ".rs", ".sum"}
DATA = {".bin", ".csv", ".der", ".era1", ".gz", ".hex", ".json", ".mmdb", ".py", ".rlp", ".ssz", ".tsv", ".txt"}


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate manifest entry for {key}")
        result[key] = value
    return result


def is_example(name):
    return (
        name.startswith("vectors/")
        or "/vectors/" in name
        or "/tests/fixtures/" in name
        or name.startswith("crates/chain-node/release/")
    )


def inventory(root):
    entries = {}
    for folder in ("vectors", "crates"):
        subtree = root / folder
        for path in [subtree, *subtree.rglob("*")]:
            name = path.relative_to(root).as_posix()
            if path.is_symlink() or (hasattr(path, "is_junction") and path.is_junction()):
                raise ValueError(f"Expected a regular path at {name}")
            if path.is_dir() or name == MANIFEST or not is_example(name):
                continue
            if path.suffix in SOURCE or path.name == ".gitattributes" or "__pycache__" in path.parts:
                continue
            if not path.is_file() or path.suffix not in DATA:
                raise ValueError(f"Decide how to check the new file type at {name}")
            entries[name] = hashlib.sha256(path.read_bytes()).hexdigest()
    return {"validator": "0.31.18", "sha256": dict(sorted(entries.items()))}


def compare(expected, actual):
    if not isinstance(expected, dict) or expected.keys() != actual.keys():
        raise ValueError("Expected the validator and sha256 fields")
    if expected["validator"] != actual["validator"]:
        raise ValueError("Unexpected validator release")
    names = expected["sha256"]
    found = actual["sha256"]
    if not isinstance(names, dict) or not names:
        raise ValueError("Expected a nonempty sha256 table")
    for name in sorted(names.keys() | found.keys()):
        if name not in names:
            raise ValueError(f"Missing digest for {name}")
        if name not in found:
            raise ValueError(f"Missing file {name}")
        if names[name] != found[name]:
            raise ValueError(f"Different bytes in {name}")


def self_test():
    from tempfile import TemporaryDirectory

    def reject(expected, actual):
        try:
            compare(expected, actual)
        except ValueError:
            return
        raise ValueError("A changed example passed")

    with TemporaryDirectory() as folder:
        root = Path(folder)
        (root / "crates").mkdir()
        (root / "vectors").mkdir()
        sample = root / "vectors/case.json"
        sample.write_bytes(b"abc\n")
        original = inventory(root)
        compare(original, inventory(root))
        if len(original["sha256"]) != 1:
            raise ValueError("An example was not counted")
        script = root / "vectors/registry.py"
        script.write_bytes(b"VALUE = 1\n")
        with_script = inventory(root)
        if len(with_script["sha256"]) != 2:
            raise ValueError("A fixture source file was not counted")
        reject(original, with_script)
        script.write_bytes(b"VALUE = 2\n")
        reject(with_script, inventory(root))
        script.unlink()
        compare(original, inventory(root))
        sample.write_bytes(b"abc\r\n")
        reject(original, inventory(root))
        sample.write_bytes(b"abc\n")
        (root / "vectors/extra.json").write_bytes(b"{}")
        reject(original, inventory(root))
        reject(inventory(root), original)
        reject({**original, "validator": "1"}, original)
        reject({**original, "sha256": {}}, original)
        try:
            json.loads('{"entry": 0, "entry": 1}', object_pairs_hook=unique)
        except ValueError:
            return
        raise ValueError("Duplicate keys passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true", help="check deliberate mismatches first")
    args = parser.parse_args()
    if args.self_test:
        self_test()
    actual = inventory(ROOT)
    expected = json.loads((ROOT / MANIFEST).read_bytes(), object_pairs_hook=unique)
    compare(expected, actual)
    print(f"Verified {len(actual['sha256'])} fixture, generator and schedule digests.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as error:
        raise SystemExit(str(error)) from error
