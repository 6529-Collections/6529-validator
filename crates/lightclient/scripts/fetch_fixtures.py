#!/usr/bin/env python3
"""Fetch the light-client test fixtures from public mainnet endpoints.

Standard library only. Not part of the library and not run by the tests,
which read the saved files offline. Usage, from the repository root:

    python crates/lightclient/scripts/fetch_fixtures.py [current|forks|all]

`current` (the default) fetches the recent chain below. `forks` fetches,
under tests/fixtures/forks/<fork>/, a two-period chain across each fork that
changed the light-client containers: Bellatrix to Capella (periods 757-758),
Capella to Deneb (1052-1053) and Deneb to Electra (1421-1422). Each has a
bootstrap at the first update's finalized header, the two updates and the
execution server's header of the second update's finalized execution block
(6529's JSON-RPC server for the recorded files). Only the primary serves these old periods; the secondary returns none.

What `current` saves under crates/lightclient/tests/fixtures/:

- finality_update.json: the latest LightClientFinalityUpdate, raw bytes as
  served by the primary beacon endpoint;
- updates.json: the best LightClientUpdate of the two periods before the
  finality update's signature period and of that period itself, raw bytes;
- bootstrap.json: the LightClientBootstrap for the block root of the first
  update's finalized header, raw bytes;
- execution_block.json: header fields of eth_getBlockByNumber from
  the execution server for the finality update's finalized execution
  block, for the cross-check;
- manifest.json: fetch time, sources, SHA-256 of each raw file and the
  results of the cross-checks below.

Cross-checks made here (the Rust tests then verify everything themselves):

- the secondary beacon endpoint serves the same `data` for the bootstrap and
  the three updates, and reports the bootstrap root as canonical and
  finalized;
- the execution server's block at the finalized execution block number has
  the hash that the beacon chain's finalized header names.

The bootstrap root is taken from a provider here. P27 section 3.2 rule 1
forbids that in production, where the root comes from native state; for a
test fixture the two-provider check and the execution-layer cross-check
stand in for it.

Politeness: one request at a time, at most about 5 a second.
"""

import datetime
import hashlib
import json
import os
import pathlib
import sys
import time
import urllib.request

PRIMARY = "https://lodestar-mainnet.chainsafe.io"
SECONDARY = "https://ethereum-beacon-api.publicnode.com"
# The execution server (6529's JSON-RPC server for the recorded files).
EXECUTION_RPC = os.environ.get("EXECUTION_RPC", "https://ethereum-rpc.publicnode.com")
OUT = pathlib.Path(__file__).resolve().parent.parent / "tests" / "fixtures"

SLOTS_PER_PERIOD = 32 * 256
GENESIS_TIME = 1606824023
USER_AGENT = "6529validator-lightclient-fixtures/0.1"


def _sleep():
    time.sleep(0.2)


def get(base, path):
    _sleep()
    req = urllib.request.Request(base + path, headers={"Accept": "application/json", "User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return resp.read()


def rpc(method, params):
    _sleep()
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    req = urllib.request.Request(
        EXECUTION_RPC,
        data=body,
        headers={"Content-Type": "application/json", "User-Agent": USER_AGENT},
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        out = json.loads(resp.read())
    if "error" in out:
        raise RuntimeError(f"{method}: {out['error']}")
    return out["result"]


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def lower(value):
    """Lower-case every string: providers differ only in EIP-55 address case."""
    if isinstance(value, dict):
        return {k: lower(v) for k, v in value.items()}
    if isinstance(value, list):
        return [lower(v) for v in value]
    if isinstance(value, str):
        return value.lower()
    return value


def _h(a, b):
    return hashlib.sha256(a + b).digest()


def beacon_header_root(b):
    """hash_tree_root(BeaconBlockHeader), five fields padded to eight leaves."""

    def u64(x):
        return int(x).to_bytes(8, "little") + bytes(24)

    def b32(x):
        raw = bytes.fromhex(x[2:])
        assert len(raw) == 32
        return raw

    leaves = [u64(b["slot"]), u64(b["proposer_index"]), b32(b["parent_root"]), b32(b["state_root"])]
    leaves += [b32(b["body_root"]), bytes(32), bytes(32), bytes(32)]
    while len(leaves) > 1:
        leaves = [_h(leaves[i], leaves[i + 1]) for i in range(0, len(leaves), 2)]
    return "0x" + leaves[0].hex()


def execution_block_fixture(exec_header, fetched_at):
    """The execution server's header of the block a beacon execution header names."""
    number = int(exec_header["block_number"])
    block = rpc("eth_getBlockByNumber", [hex(number), False])
    assert int(block["number"], 16) == number
    assert block["hash"] == exec_header["block_hash"], (block["hash"], exec_header["block_hash"])
    keep = [
        "number", "hash", "parentHash", "parentBeaconBlockRoot", "miner", "stateRoot", "receiptsRoot",
        "logsBloom", "mixHash", "gasLimit", "gasUsed", "timestamp", "extraData", "baseFeePerGas",
        "withdrawalsRoot", "blobGasUsed", "excessBlobGas", "requestsHash",
    ]
    execution_block = {
        "source": EXECUTION_RPC,
        "request": {"method": "eth_getBlockByNumber", "params": [hex(number), False]},
        "fetched_at": fetched_at.isoformat(),
        "note": "Header fields of the result only; the transaction and withdrawal lists are dropped.",
        "result": {k: block[k] for k in keep if k in block},
    }
    return (json.dumps(execution_block, indent=2) + "\n").encode()


# (directory, first period, expected forks of the two updates)
FORK_CHAINS = [
    ("capella", 757, ["bellatrix", "capella"]),
    ("deneb", 1052, ["capella", "deneb"]),
    ("electra", 1421, ["deneb", "electra"]),
]


def fetch_forks():
    fetched_at = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    wall_slot = (int(fetched_at.timestamp()) - GENESIS_TIME) // 12
    chains = {}
    for name, start_period, versions in FORK_CHAINS:
        out = OUT / "forks" / name
        out.mkdir(parents=True, exist_ok=True)
        updates_path = f"/eth/v1/beacon/light_client/updates?start_period={start_period}&count=2"
        updates_raw = get(PRIMARY, updates_path)
        updates = json.loads(updates_raw)
        assert [u["version"] for u in updates] == versions, [u["version"] for u in updates]
        for i, u in enumerate(updates):
            attested_period = int(u["data"]["attested_header"]["beacon"]["slot"]) // SLOTS_PER_PERIOD
            assert attested_period == start_period + i, (name, i, attested_period)
        first_finalized = updates[0]["data"]["finalized_header"]["beacon"]
        assert int(first_finalized["slot"]) // SLOTS_PER_PERIOD == start_period
        trusted_root = beacon_header_root(first_finalized)
        bootstrap_raw = get(PRIMARY, f"/eth/v1/beacon/light_client/bootstrap/{trusted_root}")
        assert beacon_header_root(json.loads(bootstrap_raw)["data"]["header"]["beacon"]) == trusted_root
        header_2 = json.loads(get(SECONDARY, f"/eth/v1/beacon/headers/{trusted_root}"))
        exec_header = updates[1]["data"]["finalized_header"]["execution"]
        files = {
            "bootstrap.json": bootstrap_raw,
            "updates.json": updates_raw,
            "execution_block.json": execution_block_fixture(exec_header, fetched_at),
        }
        for fname, data in files.items():
            (out / fname).write_bytes(data)
        chains[name] = {
            "requests": {
                "bootstrap.json": f"{PRIMARY}/eth/v1/beacon/light_client/bootstrap/{trusted_root}",
                "updates.json": PRIMARY + updates_path,
                "execution_block.json": f"{EXECUTION_RPC} eth_getBlockByNumber({hex(int(exec_header['block_number']))}, false)",
            },
            "versions": versions,
            "trusted_block_root": trusted_root,
            "trusted_block_slot": int(first_finalized["slot"]),
            "trusted_root_canonical_at_secondary": header_2["data"]["canonical"],
            "periods": [start_period, start_period + 1],
            "expected_finalized_execution": {
                "block_number": int(exec_header["block_number"]),
                "block_hash": exec_header["block_hash"],
            },
            "sha256": {fname: sha256(data) for fname, data in files.items()},
        }
    manifest = {
        "fetched_at": fetched_at.isoformat(),
        "wall_clock_slot_at_fetch": wall_slot,
        "primary_beacon_api": PRIMARY,
        "secondary_beacon_api": SECONDARY + " (block headers only: it serves no old light-client updates)",
        "execution_rpc": EXECUTION_RPC,
        "chains": chains,
    }
    (OUT / "forks" / "manifest.json").write_bytes((json.dumps(manifest, indent=2) + "\n").encode())
    print(json.dumps(manifest, indent=2))


def main(argv):
    mode = argv[0] if argv else "current"
    if mode not in ("current", "forks", "all"):
        print(__doc__)
        return 2
    if mode in ("current", "all"):
        fetch_current()
    if mode in ("forks", "all"):
        fetch_forks()
    return 0


def fetch_current():
    OUT.mkdir(parents=True, exist_ok=True)
    fetched_at = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    wall_slot = (int(fetched_at.timestamp()) - GENESIS_TIME) // 12

    genesis = json.loads(get(PRIMARY, "/eth/v1/beacon/genesis"))["data"]
    genesis_2 = json.loads(get(SECONDARY, "/eth/v1/beacon/genesis"))["data"]
    assert genesis["genesis_validators_root"] == genesis_2["genesis_validators_root"]

    finality_raw = get(PRIMARY, "/eth/v1/beacon/light_client/finality_update")
    finality = json.loads(finality_raw)
    signature_period = int(finality["data"]["signature_slot"]) // SLOTS_PER_PERIOD
    start_period = signature_period - 2

    updates_path = f"/eth/v1/beacon/light_client/updates?start_period={start_period}&count=3"
    updates_raw = get(PRIMARY, updates_path)
    updates = json.loads(updates_raw)
    assert len(updates) == 3, "expected one update per period"
    for i, u in enumerate(updates):
        attested_period = int(u["data"]["attested_header"]["beacon"]["slot"]) // SLOTS_PER_PERIOD
        assert attested_period == start_period + i, (i, attested_period)

    first_finalized = updates[0]["data"]["finalized_header"]["beacon"]
    trusted_root = beacon_header_root(first_finalized)
    assert int(first_finalized["slot"]) // SLOTS_PER_PERIOD == start_period
    bootstrap_raw = get(PRIMARY, f"/eth/v1/beacon/light_client/bootstrap/{trusted_root}")
    bootstrap = json.loads(bootstrap_raw)
    assert beacon_header_root(bootstrap["data"]["header"]["beacon"]) == trusted_root

    # Second provider: same data, and the root is canonical and finalized.
    second = {}
    bootstrap_2 = json.loads(get(SECONDARY, f"/eth/v1/beacon/light_client/bootstrap/{trusted_root}"))
    second["note"] = "Compared after lower-casing hex: the primary serves EIP-55 mixed-case addresses."
    second["bootstrap_data_equal"] = lower(bootstrap_2["data"]) == lower(bootstrap["data"])
    updates_2 = json.loads(get(SECONDARY, updates_path))
    second["updates_data_equal"] = [lower(a["data"]) == lower(b["data"]) for a, b in zip(updates, updates_2)]
    header_2 = json.loads(get(SECONDARY, f"/eth/v1/beacon/headers/{trusted_root}"))
    second["trusted_root_canonical"] = header_2["data"]["canonical"]
    second["trusted_root_finalized"] = header_2.get("finalized")
    finality_2 = json.loads(get(SECONDARY, "/eth/v1/beacon/light_client/finality_update"))
    second["finality_update_finalized_header_equal"] = lower(finality_2["data"]["finalized_header"]) == lower(
        finality["data"]["finalized_header"]
    )

    # Execution layer cross-check of the finalized execution block.
    exec_header = finality["data"]["finalized_header"]["execution"]
    number = int(exec_header["block_number"])
    execution_raw = execution_block_fixture(exec_header, fetched_at)

    files = {
        "bootstrap.json": bootstrap_raw,
        "updates.json": updates_raw,
        "finality_update.json": finality_raw,
        "execution_block.json": execution_raw,
    }
    for name, data in files.items():
        (OUT / name).write_bytes(data)

    manifest = {
        "fetched_at": fetched_at.isoformat(),
        "wall_clock_slot_at_fetch": wall_slot,
        "primary_beacon_api": PRIMARY,
        "secondary_beacon_api": SECONDARY,
        "execution_rpc": EXECUTION_RPC,
        "genesis_validators_root": genesis["genesis_validators_root"],
        "requests": {
            "bootstrap.json": f"{PRIMARY}/eth/v1/beacon/light_client/bootstrap/{trusted_root}",
            "updates.json": PRIMARY + updates_path,
            "finality_update.json": f"{PRIMARY}/eth/v1/beacon/light_client/finality_update",
            "execution_block.json": f"{EXECUTION_RPC} eth_getBlockByNumber({hex(number)}, false)",
        },
        "trusted_block_root": trusted_root,
        "trusted_block_slot": int(first_finalized["slot"]),
        "periods": [start_period, start_period + 1, start_period + 2],
        "expected_finalized_execution": {"block_number": number, "block_hash": exec_header["block_hash"]},
        "secondary_cross_check": second,
        "sha256": {name: sha256(data) for name, data in files.items()},
    }
    # Bytes, so the line endings are LF on every OS.
    (OUT / "manifest.json").write_bytes((json.dumps(manifest, indent=2) + "\n").encode())
    print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
