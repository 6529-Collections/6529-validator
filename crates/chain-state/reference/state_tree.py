"""The 6529 chain's state tree, a second implementation in Python.

CHAIN-SPEC section 4.2's keccak sparse Merkle tree, written from the
definition alone: the top of a key set is computed recursively from the
set, never by updating a tree, so it shares no code or method with the Rust
crate. It also builds section 4.6's proofs and checks them by its six
rules, decodes TreeProof and StateProof bytes, and hashes the
StateCommitment under 6529.State.v2. It checks CHAIN-SPEC's own proofs and
refused proofs (chain-tx/vectors/spec/chain-spec-vectors.json, section
"4") and pins its verdicts in its vectors, which the Rust tests compare.

keccak-256, TAG() and H() come from P28's own script,
crates/chain-tx/vectors/p40/encoding-vectors.py. Python standard library
only. Usage:

  python -I state_tree.py > ../vectors/state-tree.json
  python -I state_tree.py selftest
"""

import importlib.util
import json
import os
import sys


def _load_p28():
    here = os.path.dirname(os.path.abspath(__file__))
    path = os.path.join(here, "..", "..", "chain-tx", "vectors", "p40",
                        "encoding-vectors.py")
    spec = importlib.util.spec_from_file_location("p28_vectors", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


P28 = _load_p28()
keccak256 = P28.keccak256
tag = P28.tag
H = P28.H
EMPTY = b"\x00" * 32
TAG_PATH = tag("6529.StatePath.v1")
TAG_LEAF = tag("6529.StateLeaf.v1")
TAG_NODE = tag("6529.StateNode.v1")
ROOT_CLASS = {1: "6529.AppStateRoot.v1", 2: "6529.RegistrationRoot.v1"}
MEMBER, ABSENT_EMPTY, OTHER_LEAF = 1, 2, 3


def path_of(key):
    return keccak256(TAG_PATH + key)


def leaf(path, value_hash):
    return keccak256(TAG_LEAF + path + value_hash)


def node(left, right):
    return keccak256(TAG_NODE + left + right)


def bit(path, i):
    return (path[i // 8] >> (7 - i % 8)) & 1


def top(items, depth=0):
    """items: list of (path, value_hash) under one prefix of `depth` bits."""
    if not items:
        return EMPTY
    if len(items) == 1:
        return leaf(*items[0])
    left = [x for x in items if bit(x[0], depth) == 0]
    right = [x for x in items if bit(x[0], depth) == 1]
    return node(top(left, depth + 1), top(right, depth + 1))


def items_of(entries):
    return [(path_of(k), keccak256(v)) for k, v in entries.items()]


def root(cls, entries):
    return H(ROOT_CLASS[cls], [("uint64", len(entries)),
                                ("bytes32", top(items_of(entries)))])


def prove(cls, entries, key):
    """P31 5.5's tree part: walk the key set down the key's path."""
    p = path_of(key)
    items = items_of(entries)
    sibs = []          # root first
    depth = 0
    while True:
        if not items:
            terminal, other = ABSENT_EMPTY, None
            break
        if len(items) == 1:
            if items[0][0] == p:
                terminal, other = MEMBER, None
            else:
                terminal, other = OTHER_LEAF, items[0]
            break
        mine = [x for x in items if bit(x[0], depth) == bit(p, depth)]
        theirs = [x for x in items if bit(x[0], depth) != bit(p, depth)]
        sibs.append(top(theirs, depth + 1))
        items = mine
        depth += 1
    bitmap = bytearray(32)
    siblings = []
    for i in range(depth - 1, -1, -1):
        if sibs[i] != EMPTY:
            bitmap[i // 8] |= 0x80 >> (i % 8)
            siblings.append(sibs[i])
    return {
        "class": cls, "n": len(entries),
        "top": top(items_of(entries)),
        "key": key,
        "value": entries.get(key) if terminal == MEMBER else None,
        "depth": depth, "terminal": terminal,
        "other": other, "bitmap": bytes(bitmap), "siblings": siblings,
    }


def class_of(key):
    """Group 0x0C is under registrationRoot, every other family under
    appStateRoot."""
    return 2 if len(key) >= 2 and key[0] == 0x0C else 1


def refusal(pf, tree_root):
    """The CHAIN-SPEC 4.6 rule a proof breaks (1 to 6), in order, or None
    when it holds against `tree_root`."""
    key = pf["key"]
    # 1. A tree, a key with a family, and that family's tree.
    if pf["class"] not in (1, 2) or len(key) < 2 or class_of(key) != pf["class"]:
        return 1
    # 2. n and top give the root.
    if H(ROOT_CLASS[pf["class"]], [("uint64", pf["n"]), ("bytes32", pf["top"])]) != tree_root:
        return 2
    # 3. The parts that fit the terminal.
    d = pf["depth"]
    if d > 256 or pf["terminal"] not in (MEMBER, ABSENT_EMPTY, OTHER_LEAF):
        return 3
    if (pf["value"] is not None) != (pf["terminal"] == MEMBER):
        return 3
    if (pf["other"] is not None) != (pf["terminal"] == OTHER_LEAF):
        return 3
    # 4. The bitmap and the listed siblings.
    if any(bit(pf["bitmap"], i) for i in range(d, 256)):
        return 4
    if sum(1 for i in range(d) if bit(pf["bitmap"], i)) != len(pf["siblings"]):
        return 4
    if any(x == EMPTY for x in pf["siblings"]):
        return 4
    # 5. A member's value carries the key's family; another leaf differs
    # from the key's path and shares its first d bits.
    p = path_of(key)
    if pf["terminal"] == MEMBER:
        v = pf["value"]
        if len(v) < 4 or v[:2] != key[:2]:
            return 5
        h_ = leaf(p, keccak256(v))
    elif pf["terminal"] == OTHER_LEAF:
        p2, vh2 = pf["other"]
        if p2 == p or any(bit(p2, i) != bit(p, i) for i in range(d)):
            return 5
        h_ = leaf(p2, vh2)
    else:
        h_ = EMPTY
    # 6. Hash up to the top.
    listed = iter(pf["siblings"])
    for i in range(d - 1, -1, -1):
        sib = next(listed) if bit(pf["bitmap"], i) else EMPTY
        h_ = node(sib, h_) if bit(p, i) else node(h_, sib)
    return None if h_ == pf["top"] else 6


def verify(pf, expected_root):
    return refusal(pf, expected_root) is None


def read_tree_proof(b, i):
    """A TreeProof's CE bytes from offset i: the proof and the next offset.
    Any value of root, depth and terminal reads, so the rules can name what
    is wrong."""
    def take(n):
        nonlocal i
        out = b[i:i + n]
        assert len(out) == n, "short TreeProof"
        i += n
        return out
    cls = take(1)[0]
    n = int.from_bytes(take(8), "big")
    top = take(32)
    key = take(int.from_bytes(take(4), "big"))
    value = take(int.from_bytes(take(4), "big")) if take(1)[0] == 1 else None
    depth = int.from_bytes(take(2), "big")
    terminal = take(1)[0]
    other = (take(32), take(32)) if take(1)[0] == 1 else None
    bitmap = take(32)
    siblings = [take(32) for _ in range(int.from_bytes(take(4), "big"))]
    return {"class": cls, "n": n, "top": top, "key": key, "value": value,
            "depth": depth, "terminal": terminal, "other": other,
            "bitmap": bitmap, "siblings": siblings}, i


FIELD_TYPES = [("networkId", 32), ("ruleVersion", 4), ("height", 8),
               ("nativeTime", 8), ("epoch", 8), ("appStateRoot", 32),
               ("registrationRoot", 32), ("tdhAccountingRoot", 32),
               ("tdhExportHash", 32), ("tdhExportAcc", 32),
               ("ethInputRoot", 32), ("rosterRoot", 32),
               ("nextRosterRoot", 32), ("nextRosterHeight", 8),
               ("outboxRoot", 32), ("txHistoryAcc", 32),
               ("ruleScheduleRoot", 32)]


def state_proof_refusal(b, block_root):
    """A StateProof v1's verdict against a trusted block root: None when it
    holds, 0 for its own header or block root, else the TreeProof's rule."""
    if b[:4] != bytes([0x41, 0x14, 0, 1]):
        return 0
    header_version = int.from_bytes(b[4:6], "big")
    header_fields_hash = b[6:38]
    i = 38
    fields = {}
    for name, width in FIELD_TYPES:
        raw = b[i:i + width]
        fields[name] = raw if width == 32 else int.from_bytes(raw, "big")
        i += width
    pf, i = read_tree_proof(b, i)
    assert i == len(b), "bytes after the StateProof"
    root = H("6529.BlockRoot.v1", [("uint16", header_version),
                                    ("bytes32", state_commitment(fields)),
                                    ("bytes32", header_fields_hash)])
    if root != block_root:
        return 0
    tree_root = {1: fields["appStateRoot"], 2: fields["registrationRoot"]}.get(pf["class"])
    if tree_root is None:
        return 1
    return refusal(pf, tree_root)


def spec_section_4():
    """CHAIN-SPEC's section 4 proofs and refused proofs, checked here: each
    proof holds, and each refusal is refused by the rule the spec names."""
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..",
                        "chain-tx", "vectors", "spec", "chain-spec-vectors.json")
    with open(path, encoding="utf-8") as f:
        v = json.load(f)["4"]
    un = lambda x: bytes.fromhex(x[2:])
    full = v["trees"]["full"]
    roots = {1: un(full["appStateRoot"]), 2: un(full["registrationRoot"])}
    empty = {1: un(v["trees"]["emptyAppStateRoot"]), 2: un(v["trees"]["emptyRegistrationRoot"])}
    block_root = un(v["proofContext"]["blockRoot"])
    proofs = []
    for p in v["proofs"]:
        pf, end = read_tree_proof(un(p["treeProof"]), 0)
        assert end == len(un(p["treeProof"]))
        root = empty[pf["class"]] if pf["n"] == 0 else roots[pf["class"]]
        assert refusal(pf, root) is None, p["name"]
        if "stateProof" in p:
            assert state_proof_refusal(un(p["stateProof"]), block_root) is None, p["name"]
        proofs.append(p["name"])
    refusals = []
    for r in v["proofRefusals"]:
        if "stateProof" in r:
            rule = state_proof_refusal(un(r["stateProof"]), un(r["blockRoot"]))
        else:
            pf, _ = read_tree_proof(un(r["treeProof"]), 0)
            rule = refusal(pf, un(r["treeRoot"]))
        assert rule is not None, r["name"]
        assert rule == r["rule"], (r["name"], rule, r["rule"])
        refusals.append({"name": r["name"], "rule": rule})
    return {"proofs": proofs, "refusals": refusals}


def state_commitment(f):
    return H("6529.State.v2", [
        ("bytes32", f["networkId"]), ("uint32", f["ruleVersion"]),
        ("uint64", f["height"]), ("uint64", f["nativeTime"]),
        ("uint64", f["epoch"]), ("bytes32", f["appStateRoot"]),
        ("bytes32", f["registrationRoot"]),
        ("bytes32", f["tdhAccountingRoot"]),
        ("bytes32", f["tdhExportHash"]), ("bytes32", f["tdhExportAcc"]),
        ("bytes32", f["ethInputRoot"]), ("bytes32", f["rosterRoot"]),
        ("bytes32", f["nextRosterRoot"]), ("uint64", f["nextRosterHeight"]),
        ("bytes32", f["outboxRoot"]), ("bytes32", f["txHistoryAcc"]),
        ("bytes32", f["ruleScheduleRoot"])])

# ------------------------------------------------------------- the cases


def balance_key(i):
    """Balance[PRINCIPAL, keccak(i), $fake6529-like asset]."""
    return (bytes([0x09, 0x01, 1]) + keccak256(b"holder %d" % i)
            + keccak256(b"asset"))


def mix_key(epoch):
    """RandaoMix[epoch] (CHAIN-SPEC 4.3), under registrationRoot."""
    return bytes([0x0C, 0x11]) + epoch.to_bytes(8, "big")


def mix_value(epoch):
    """RandaoMix's value: its family, schema version 1, the mix."""
    return bytes([0x0C, 0x11, 0x00, 0x01]) + keccak256(b"mix %d" % epoch)


def value(i):
    return bytes([0x09, 0x01, 0x00, 0x01]) + (i * 1000).to_bytes(16, "big")


def shared_prefix_pair(limit):
    """Two keys among the first `limit` whose paths share the most bits."""
    paths = sorted((path_of(balance_key(i)), i) for i in range(limit))
    best = (-1, None, None)
    for (a, i), (b, j) in zip(paths, paths[1:]):
        n = 0
        while n < 256 and bit(a, n) == bit(b, n):
            n += 1
        if n > best[0]:
            best = (n, i, j)
    return best


def h(b):
    return "0x" + b.hex()


def proof_json(pf):
    return {
        "key": h(pf["key"]),
        "value": None if pf["value"] is None else h(pf["value"]),
        "depth": pf["depth"], "terminal": pf["terminal"],
        "other": None if pf["other"] is None else
        [h(pf["other"][0]), h(pf["other"][1])],
        "bitmap": h(pf["bitmap"]),
        "siblings": [h(s) for s in pf["siblings"]],
    }


def case(name, cls, entries, probe_keys, ops=None):
    r = root(cls, entries)
    proofs = []
    for k in probe_keys:
        pf = prove(cls, entries, k)
        assert verify(pf, r), (name, k)
        proofs.append(proof_json(pf))
    out = {"id": name, "class": cls,
           "entries": [[h(k), h(v)] for k, v in sorted(entries.items())],
           "n": len(entries), "top": h(top(items_of(entries))),
           "root": h(r), "proofs": proofs}
    if ops is not None:
        out["ops"] = ops
    return out


def build():
    cases = []
    cases.append(case("empty", 1, {}, [balance_key(0)]))
    one = {balance_key(0): value(0)}
    cases.append(case("one key", 1, one, [balance_key(0), balance_key(1)]))
    two = {balance_key(0): value(0), balance_key(1): value(1)}
    cases.append(case("two keys", 1, two,
                      [balance_key(0), balance_key(1), balance_key(2)]))
    bits, i, j = shared_prefix_pair(3000)
    deep = {balance_key(i): value(i), balance_key(j): value(j)}
    cases.append(case("two keys sharing %d path bits" % bits, 1, deep,
                      [balance_key(i), balance_key(j), balance_key(0)]))
    many = {balance_key(k): value(k) for k in range(64)}
    probes = [balance_key(k) for k in (0, 1, 31, 63)] + \
        [balance_key(k) for k in range(64, 84)]
    cases.append(case("64 keys", 1, many, probes))
    # A sequence of writes: insert 0-63, overwrite 10-19, delete 20-39.
    # The root is the definition's over the final set.
    final = dict(many)
    ops = []
    for k in range(64):
        ops.append(["set", h(balance_key(k)), h(value(k))])
    for k in range(10, 20):
        final[balance_key(k)] = value(k + 500)
        ops.append(["set", h(balance_key(k)), h(value(k + 500))])
    for k in range(20, 40):
        del final[balance_key(k)]
        ops.append(["delete", h(balance_key(k))])
    cases.append(case("writes then deletes", 1, final,
                      [balance_key(k) for k in (5, 15, 25, 45)], ops))
    mixes = {mix_key(e): mix_value(e) for e in range(16)}
    cases.append(case("registration tree", 2, mixes,
                      [mix_key(0), mix_key(15), mix_key(16)]))
    rejections = []
    r_many = root(1, many)
    good = prove(1, many, balance_key(3))
    wrong_class = dict(good, **{"class": 2})
    rejections.append(("the class of another tree", wrong_class,
                       root(2, many)))
    # A proof with an EMPTY sibling, that sibling then listed.
    for k in range(64):
        pf = prove(1, many, balance_key(k))
        free = [i for i in range(pf["depth"]) if not bit(pf["bitmap"], i)]
        if free:
            break
    assert free, "some proof has an EMPTY sibling"
    i = free[0]
    bm = bytearray(pf["bitmap"])
    bm[i // 8] |= 0x80 >> (i % 8)
    deeper = sum(1 for j in range(i + 1, pf["depth"])
                 if bit(pf["bitmap"], j))
    sibs = list(pf["siblings"])
    sibs.insert(deeper, EMPTY)
    rejections.append(("a listed EMPTY sibling",
                       dict(pf, bitmap=bytes(bm), siblings=sibs), r_many))
    past = bytearray(good["bitmap"])
    past[good["depth"] // 8] |= 0x80 >> (good["depth"] % 8)
    rejections.append(("a bitmap bit at the depth",
                       dict(good, bitmap=bytes(past)), r_many))
    mix_absent = prove(1, many, mix_key(3))
    rejections.append(("a registration key proved absent from the app tree",
                       mix_absent, r_many))
    for name, pf, rt in rejections:
        assert not verify(pf, rt), name
    fields = {
        "networkId": keccak256(b"network"), "ruleVersion": 1,
        "height": 12, "nativeTime": 1_800_000_030_000, "epoch": 1,
        "appStateRoot": root(1, many), "registrationRoot": root(2, mixes),
        "tdhAccountingRoot": EMPTY, "tdhExportHash": keccak256(b"cycle"),
        "tdhExportAcc": keccak256(b"acc"), "ethInputRoot": EMPTY,
        "rosterRoot": keccak256(b"roster"), "nextRosterRoot": EMPTY,
        "nextRosterHeight": 0, "outboxRoot": EMPTY,
        "txHistoryAcc": keccak256(b"history"),
        "ruleScheduleRoot": keccak256(b"schedule")}
    commitment = {k: (h(v) if isinstance(v, bytes) else v)
                  for k, v in fields.items()}
    return {
        "format": "6529-state-tree-vectors/1",
        "about": "CHAIN-SPEC 4.2 state trees and 4.6 proofs from the "
                 "Python reference, chain-state/reference/state_tree.py; "
                 "spec: its verdicts on CHAIN-SPEC's own section 4 proofs "
                 "and refused proofs (the rule each breaks). class 1 "
                 "is appStateRoot, 2 registrationRoot; terminal 1 MEMBER, "
                 "2 EMPTY, 3 OTHER_LEAF; bitmap bit i (most significant "
                 "first) marks a non-empty sibling at depth i; siblings "
                 "deepest first.",
        "tags": {"path": h(TAG_PATH), "leaf": h(TAG_LEAF),
                 "node": h(TAG_NODE)},
        "cases": cases,
        "rejections": [dict(proof_json(pf), name=name, cls=pf["class"],
                            n=pf["n"], top=h(pf["top"]), root=h(rt))
                       for name, pf, rt in rejections],
        "stateCommitment": {"fields": commitment,
                            "hash": h(state_commitment(fields))},
        "spec": spec_section_4(),
    }


def selftest():
    checks = 0
    # Insertion order does not matter: the top is a function of the set.
    many = {balance_key(k): value(k) for k in range(40)}
    rev = dict(reversed(list(many.items())))
    assert root(1, many) == root(1, rev)
    checks += 1
    # Every member and absence proves, and tampering fails.
    r = root(1, many)
    for k in range(60):
        pf = prove(1, many, balance_key(k))
        assert verify(pf, r)
        assert (pf["value"] is not None) == (k < 40)
        bad = dict(pf)
        bad["n"] += 1
        assert not verify(bad, r)
        checks += 1
    # The two roots are domain separated.
    assert root(1, many) != root(2, many)
    checks += 1
    return checks


def main(argv):
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(newline="\n")
    if len(argv) > 1 and argv[1] == "selftest":
        print("selftest: %d checks passed" % selftest())
        return 0
    selftest()
    print(json.dumps(build(), indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
