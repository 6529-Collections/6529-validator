"""P28 canonical encodings and commitments: test vectors.

Evidence for the canonical encodings. Python standard library only:
keccak-256 is implemented below. If pycryptodome is installed, `selftest`
also cross-checks keccak-256 against it; that check is optional.

Usage:

  python crates/chain-tx/vectors/p40/encoding-vectors.py            print every vector
  python crates/chain-tx/vectors/p40/encoding-vectors.py selftest   run the checks only

Every value is illustrative test data, not a deployed network, address or
decision. Output is LF-terminated text on stdout; nothing is written to disk.

Units follow P28 section 2.3: protocol time (envelope validity windows) is in
Unix milliseconds; Ethereum time (header timestamps, D30 boundaries, P11
message deadlines) is in Unix seconds. ms() and secs() convert.
"""

import sys

# --------------------------------------------------------------- keccak-256

_RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A,
    0x8000000080008000, 0x000000000000808B, 0x0000000080000001,
    0x8000000080008081, 0x8000000000008009, 0x000000000000008A,
    0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
    0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
    0x000000000000800A, 0x800000008000000A, 0x8000000080008081,
    0x8000000000008080, 0x0000000080000001, 0x8000000080008008]
_ROT = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61],
        [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]
_M64 = (1 << 64) - 1


def keccak256(data):
    """Ethereum keccak-256: original Keccak padding, rate 136 bytes."""
    buf = bytearray(data) + b"\x01"
    buf.extend(b"\x00" * (-len(buf) % 136))
    buf[-1] |= 0x80
    a = [[0] * 5 for _ in range(5)]
    for off in range(0, len(buf), 136):
        for i in range(17):
            p = off + 8 * i
            a[i % 5][i // 5] ^= int.from_bytes(buf[p:p + 8], "little")
        for rc in _RC:
            c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4]
                 for x in range(5)]
            d = [c[(x - 1) % 5] ^ (((c[(x + 1) % 5] << 1)
                                    | (c[(x + 1) % 5] >> 63)) & _M64)
                 for x in range(5)]
            a = [[a[x][y] ^ d[x] for y in range(5)] for x in range(5)]
            b = [[0] * 5 for _ in range(5)]
            for x in range(5):
                for y in range(5):
                    r = _ROT[x][y]
                    v = a[x][y]
                    b[y][(2 * x + 3 * y) % 5] = (
                        ((v << r) | (v >> (64 - r))) & _M64 if r else v)
            a = [[b[x][y] ^ ((~b[(x + 1) % 5][y]) & b[(x + 2) % 5][y])
                  for y in range(5)] for x in range(5)]
            a[0][0] ^= rc
    return b"".join(a[i % 5][i // 5].to_bytes(8, "little") for i in range(4))


def tag(name):
    """TAG(name) = keccak256(ASCII name), section 3.2."""
    return keccak256(name.encode("ascii"))


ZERO32 = b"\x00" * 32


def ms(s):
    """Seconds to protocol milliseconds (P28 section 2.3): exact."""
    return 1000 * s


def secs(t):
    """Protocol milliseconds to Ethereum seconds (P28 section 2.3): floor."""
    return t // 1000

# ------------------------------------------------ ABI word encoding (2.7)


def word(typ, value):
    """One 32-byte ABI word for a static type."""
    if typ == "address":
        assert len(value) == 20
        return b"\x00" * 12 + value
    if typ == "bool":
        return (1 if value else 0).to_bytes(32, "big")
    if typ.startswith("uint"):
        bits = int(typ[4:])
        assert 0 <= value < 1 << bits, (typ, value)
        return value.to_bytes(32, "big")
    if typ.startswith("int"):
        bits = int(typ[3:])
        assert -(1 << (bits - 1)) <= value < 1 << (bits - 1), (typ, value)
        return (value % (1 << 256)).to_bytes(32, "big")
    if typ.startswith("bytes"):
        n = int(typ[5:])
        assert len(value) == n
        return value + b"\x00" * (32 - n)
    raise ValueError(typ)


def abi_encode(pairs):
    """abi.encode for static types and address[] (the only dynamic type
    used here)."""
    head, tail = [], b""
    for typ, value in pairs:
        if typ == "address[]":
            head.append(word("uint256", 32 * len(pairs) + len(tail)))
            tail += word("uint256", len(value))
            tail += b"".join(word("address", v) for v in value)
        else:
            head.append(word(typ, value))
    return b"".join(head) + tail


def H(name, pairs):
    """H(name, fields) = keccak256(abi.encode(TAG(name), fields))."""
    return keccak256(abi_encode([("bytes32", tag(name))] + pairs))

# ------------------------------------------------------- list tree LT (3.3)


NODE_TAG = tag("6529.MerkleNode.v1")
SUM_NODE_TAG = tag("6529.MerkleSumNode.v1")


def node(left, right):
    return keccak256(NODE_TAG + left + right)


def lt_top(leaves):
    """Pair left to right; an odd last node is promoted unchanged."""
    if not leaves:
        return ZERO32
    level = list(leaves)
    while len(level) > 1:
        level = [node(level[i], level[i + 1]) if i + 1 < len(level)
                 else level[i] for i in range(0, len(level), 2)]
    return level[0]


def lt_root(root_name, leaves):
    return H(root_name, [("uint64", len(leaves)),
                         ("bytes32", lt_top(leaves))])


def lt_proof(leaves, index):
    sibs, level, i = [], list(leaves), index
    while len(level) > 1:
        last = len(level) - 1
        if i % 2 == 1:
            sibs.append(level[i - 1])
        elif i < last:
            sibs.append(level[i + 1])
        level = [node(level[j], level[j + 1]) if j + 1 < len(level)
                 else level[j] for j in range(0, len(level), 2)]
        i //= 2
    return sibs


def lt_verify(leaf, index, n, sibs, top):
    if index >= n:
        return False
    h, i, last, k = leaf, index, n - 1, 0
    while last > 0:
        if i % 2 == 1:
            if k >= len(sibs):
                return False
            h, k = node(sibs[k], h), k + 1
        elif i < last:
            if k >= len(sibs):
                return False
            h, k = node(h, sibs[k]), k + 1
        i, last = i >> 1, last >> 1
    return k == len(sibs) and h == top


def rfc6962_top(leaves):
    """RFC 9162 MTH shape with the same node function (selftest only)."""
    if not leaves:
        return ZERO32
    if len(leaves) == 1:
        return leaves[0]
    k = 1
    while k * 2 < len(leaves):
        k *= 2
    return node(rfc6962_top(leaves[:k]), rfc6962_top(leaves[k:]))

# ---------------------------------------------------- Merkle-sum LT (3.4)


def sum_node(a, b):
    (ha, sa), (hb, sb) = a, b
    s = sa + sb
    assert s < 1 << 64
    return (H("6529.MerkleSumNode.v1", [("bytes32", ha), ("uint64", sa),
                                        ("bytes32", hb), ("uint64", sb)]), s)


def lts_top(leaves):
    if not leaves:
        return (ZERO32, 0)
    level = list(leaves)
    while len(level) > 1:
        level = [sum_node(level[i], level[i + 1]) if i + 1 < len(level)
                 else level[i] for i in range(0, len(level), 2)]
    return level[0]

# ------------------------------------------------------------ EIP-712 (7.6)


def eip712_encode_type(primary, types):
    deps, todo = set(), [primary]
    while todo:
        t = todo.pop()
        for _, ft in types[t]:
            base = ft.rstrip("[]")
            if base in types and base not in deps and base != primary:
                deps.add(base)
                todo.append(base)
    order = [primary] + sorted(deps)
    return "".join(t + "(" + ",".join(ft + " " + fn for fn, ft in types[t])
                   + ")" for t in order)


def eip712_type_hash(primary, types):
    return keccak256(eip712_encode_type(primary, types).encode("ascii"))


def eip712_hash_struct(primary, types, value):
    out = [eip712_type_hash(primary, types)]
    for fn, ft in types[primary]:
        v = value[fn]
        if ft in types:
            out.append(eip712_hash_struct(ft, types, v))
        elif ft == "string":
            out.append(keccak256(v.encode("utf-8")))
        elif ft == "bytes":
            out.append(keccak256(v))
        else:
            out.append(word(ft, v))
    return keccak256(b"".join(out))


def eip712_digest(domain_types, domain, primary, types, message):
    all_types = dict(types)
    all_types["EIP712Domain"] = domain_types
    sep = eip712_hash_struct("EIP712Domain", all_types, domain)
    return sep, keccak256(b"\x19\x01" + sep
                          + eip712_hash_struct(primary, all_types, message))

# ---------------------------------------- canonical serialization CE (2.6)


def ce_uint(bits, v):
    assert 0 <= v < 1 << bits
    return v.to_bytes(bits // 8, "big")


def ce_opt(v):
    """optional<bytes32>: absent iff the EIP-712 value is zero."""
    return b"\x00" if v == ZERO32 else b"\x01" + v

# ------------------------------------------------------------------ vectors

# Envelope validity window: protocol time in Unix milliseconds, one hour.
NOT_BEFORE_MS = 1_800_000_000_000
EXPIRES_AT_MS = NOT_BEFORE_MS + 3_600_000


def addr(hex_digit):
    return bytes.fromhex(hex_digit * 40)


def h(b):
    return "0x" + b.hex()


def build():
    out = []

    def emit(name, value):
        out.append((name, h(value) if isinstance(value, bytes) else value))

    # 3.1 network identity (example chain ID and genesis commitment).
    chain_id = "6529-devnet-1"
    genesis = keccak256(b"example genesis commitment")
    network_id = H("6529.Network.v1", [
        ("bytes32", keccak256(chain_id.encode("ascii"))),
        ("bytes32", genesis)])
    emit("network.chainId", chain_id)
    emit("network.genesisCommitment", genesis)
    emit("network.NETWORK_ID", network_id)

    # 3.2 selected tags.
    for name in ("6529.MerkleNode.v1", "6529.MerkleSumNode.v1",
                 "6529.TdhWalletLeaf.v1", "6529.TdhWalletRoot.v1",
                 "6529.RosterLeaf.v1", "6529.RosterRoot.v1",
                 "6529.OutboxLeaf.v1", "6529.OutboxRoot.v1",
                 "6529.DecisionMessage.v1", "6529.DecisionAction.v1"):
        emit("tag." + name, tag(name))

    # 3.3 empty and one-leaf trees.
    emit("lt.empty.root(TdhWalletRoot)", lt_root("6529.TdhWalletRoot.v1",
                                                 []))

    # 4 TDH export: identity X = {0x11.., 0x33..}; others singletons.
    w = [addr("1"), addr("2"), addr("3"), addr("4"), addr("5")]
    cid_x = H("6529.TdhIdentity.v1", [("address[]", [w[0], w[2]])])
    cid = {0: cid_x, 2: cid_x}
    for i in (1, 3, 4):
        cid[i] = H("6529.TdhIdentity.v1", [("address[]", [w[i]])])
    rows = [  # (identityTDH, walletTDH, walletCount)
        (1500, 1000, 2), (250, 250, 1), (1500, 400, 2), (0, 0, 1),
        (77, 77, 1)]
    leaves = []
    for i, (itdh, wtdh, cnt) in enumerate(rows):
        leaf = H("6529.TdhWalletLeaf.v1", [
            ("address", w[i]), ("bytes32", cid[i]), ("uint64", itdh),
            ("uint64", wtdh), ("uint8", cnt)])
        leaves.append(leaf)
        emit("tdh.cid[%d]" % i, cid[i])
        emit("tdh.leaf[%d]" % i, leaf)
    emit("tdh.top", lt_top(leaves))
    wallet_root = lt_root("6529.TdhWalletRoot.v1", leaves)
    emit("tdh.walletRoot(n=5)", wallet_root)
    emit("tdh.walletRoot(n=1, leaf[0])",
         lt_root("6529.TdhWalletRoot.v1", leaves[:1]))
    for idx in (2, 4):
        sibs = lt_proof(leaves, idx)
        assert lt_verify(leaves[idx], idx, 5, sibs, lt_top(leaves))
        emit("tdh.proof[%d].siblings" % idx,
             "[" + ", ".join(h(s) for s in sibs) + "]")
    total = 1500 + 250 + 0 + 77
    header = H("6529.TdhExport.v1", [
        ("bytes32", network_id), ("uint32", 20737),
        ("uint64", 20737 * 86400), ("bytes32", keccak256(b"example rule")),
        ("bytes32", keccak256(b"example eth cycle")),
        ("uint64", 26165481), ("bytes32", keccak256(b"example cutoff")),
        ("uint64", 1791676799), ("bytes32", keccak256(b"example accounting")),
        ("bytes32", wallet_root), ("uint32", 5), ("uint32", 4),
        ("uint64", total), ("bytes32", ZERO32)])
    emit("tdh.totalTDH", total)
    emit("tdh.exportHash(cycleDay=20737)", header)

    # 6 roster: power descending, then address ascending.
    roster = [(addr("a"), 600), (addr("b"), 300), (addr("c"), 300)]
    rleaves = []
    for i, (a, weight) in enumerate(roster):
        lh = H("6529.RosterLeaf.v1", [
            ("uint8", 1), ("bytes32", word("address", a)),
            ("uint64", weight), ("bytes32", ZERO32)])
        rleaves.append((lh, weight))
        emit("roster.leaf[%d]" % i, lh)
    top_h, top_w = lts_top(rleaves)
    emit("roster.top.hash", top_h)
    emit("roster.W", top_w)
    emit("roster.Q", 2 * top_w // 3 + 1)
    emit("roster.root", H("6529.RosterRoot.v1", [
        ("uint64", len(rleaves)), ("bytes32", top_h), ("uint64", top_w)]))

    # 8 P11 v1 message, action ID and outbox leaf.
    msg = [("uint32", 1), ("bytes32", network_id),
           ("bytes32", keccak256(b"example app")),
           ("bytes32", keccak256(b"example decision")), ("uint32", 0),
           ("bytes32", keccak256(b"example policy")), ("uint256", 1),
           ("address", addr("6")), ("address", addr("7")), ("uint32", 1),
           ("bytes32", keccak256(b"example action data")),
           ("uint64", secs(NOT_BEFORE_MS)),          # Ethereum seconds
           ("uint64", secs(NOT_BEFORE_MS) + 86400),
           ("bytes32", keccak256(b"example fee policy"))]
    message_hash = H("6529.DecisionMessage.v1", msg)
    action_id = H("6529.DecisionAction.v1", [msg[1], msg[2], msg[3],
                                             msg[4]])
    oleaf = H("6529.OutboxLeaf.v1", [("uint64", 0), ("bytes32", action_id),
                                     ("bytes32", message_hash)])
    emit("outbox.messageHash", message_hash)
    emit("outbox.actionId", action_id)
    emit("outbox.leaf[0]", oleaf)
    emit("outbox.root(n=1)", lt_root("6529.OutboxRoot.v1", [oleaf]))

    # 7 envelope: EIP-712 digest and CE header bytes.
    domain_types = [("name", "string"), ("version", "string"),
                    ("salt", "bytes32")]
    domain = {"name": "6529 Network", "version": "1", "salt": network_id}
    types = {
        "TxHeader": [
            ("ruleVersion", "uint32"), ("principal", "bytes32"),
            ("keyType", "uint8"), ("keyId", "bytes32"),
            ("authRef", "bytes32"), ("nonceLane", "uint32"),
            ("nonce", "uint64"), ("notBefore", "uint64"),
            ("expiresAt", "uint64"), ("ethRefNumber", "uint64"),
            ("ethRefHash", "bytes32"), ("feeMode", "uint8"),
            ("sponsorRef", "bytes32"), ("maxFee", "uint128"),
            ("maxWork", "uint64"), ("tipPerRU", "uint128")],
        "VoteSetBody": [
            ("decisionId", "bytes32"), ("subjectId", "bytes32"),
            ("amount", "int64"), ("priorBallotVersion", "uint64")],
        "VoteSet": [("header", "TxHeader"), ("body", "VoteSetBody")],
    }
    header_v = {
        "ruleVersion": 1, "principal": keccak256(b"example principal"),
        "keyType": 1, "keyId": word("address", addr("8")),
        "authRef": ZERO32, "nonceLane": 0, "nonce": 7,
        "notBefore": NOT_BEFORE_MS, "expiresAt": EXPIRES_AT_MS,
        "ethRefNumber": 0, "ethRefHash": ZERO32, "feeMode": 3,
        "sponsorRef": ZERO32, "maxFee": 10 ** 18, "maxWork": 100000,
        "tipPerRU": 10 ** 12}
    body_v = {"decisionId": keccak256(b"example decision"),
              "subjectId": keccak256(b"example submission"),
              "amount": -1234, "priorBallotVersion": 3}
    sep, digest = eip712_digest(domain_types, domain, "VoteSet", types,
                                {"header": header_v, "body": body_v})
    emit("eip712.encodeType(VoteSet)",
         eip712_encode_type("VoteSet", types))
    emit("eip712.domainSeparator", sep)
    emit("eip712.hashStruct(TxHeader)",
         eip712_hash_struct("TxHeader", types, header_v))
    emit("eip712.payloadHash = hashStruct(VoteSetBody)",
         eip712_hash_struct("VoteSetBody", types, body_v))
    emit("eip712.txId (digest)", digest)
    ce = b"".join([            # fields 1-15 of P28 section 7.1, in order
        ce_uint(32, header_v["ruleVersion"]), header_v["principal"],
        ce_uint(8, header_v["keyType"]), header_v["keyId"],
        ce_opt(header_v["authRef"]), ce_uint(32, header_v["nonceLane"]),
        ce_uint(64, header_v["nonce"]), ce_uint(64, header_v["notBefore"]),
        ce_uint(64, header_v["expiresAt"]),
        b"\x00",  # optional ethRef absent
        ce_uint(8, header_v["feeMode"]), ce_opt(header_v["sponsorRef"]),
        ce_uint(128, header_v["maxFee"]), ce_uint(64, header_v["maxWork"]),
        ce_uint(128, header_v["tipPerRU"])])
    emit("ce.TxHeader.length", len(ce))
    emit("ce.TxHeader", ce)
    return out


def selftest():
    checks = 0
    assert keccak256(b"").hex() == (
        "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
    assert keccak256(b"abc").hex() == (
        "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45")
    checks += 2
    try:
        from Crypto.Hash import keccak as _k  # optional cross-check
        for n in (0, 1, 135, 136, 137, 271, 272, 1000):
            data = bytes((i * 7 + 3) % 256 for i in range(n))
            assert keccak256(data) == _k.new(digest_bits=256,
                                             data=data).digest()
            checks += 1
    except ImportError:
        pass
    # EIP-712 specification example (Mail).
    types = {"Person": [("name", "string"), ("wallet", "address")],
             "Mail": [("from", "Person"), ("to", "Person"),
                      ("contents", "string")]}
    domain_types = [("name", "string"), ("version", "string"),
                    ("chainId", "uint256"), ("verifyingContract", "address")]
    domain = {"name": "Ether Mail", "version": "1", "chainId": 1,
              "verifyingContract": bytes.fromhex("cc" * 20)}
    mail = {"from": {"name": "Cow", "wallet": bytes.fromhex(
                "cd2a3d9f938e13cd947ec05abc7fe734df8dd826")},
            "to": {"name": "Bob", "wallet": bytes.fromhex("bb" * 20)},
            "contents": "Hello, Bob!"}
    sep, digest = eip712_digest(domain_types, domain, "Mail", types, mail)
    assert sep.hex() == (
        "f2cee375fa42b42143804025fc449deafd50cc031ca257e0b194a650a912090f")
    assert digest.hex() == (
        "be609aee343fb3c4b28e1df9e632fca64fcfaede20f02e86244efddf30957bd2")
    checks += 2
    # LT equals the RFC 9162 shape; every proof verifies; tampering fails.
    # The top alone does not bind n (some paths are identical for n and
    # n + 1); the root does, so verifiers take n from the authenticated root.
    roots = set()
    for n in range(0, 70):
        leaves = [keccak256(b"leaf" + bytes([i])) for i in range(n)]
        top = lt_top(leaves)
        assert top == rfc6962_top(leaves)
        roots.add(lt_root("6529.TdhWalletRoot.v1", leaves))
        for i in range(n):
            sibs = lt_proof(leaves, i)
            assert lt_verify(leaves[i], i, n, sibs, top)
            assert not lt_verify(keccak256(b"x"), i, n, sibs, top)
            if i + 1 < n:
                assert not lt_verify(leaves[i], i + 1, n, sibs, top)
        checks += 1
    assert len(roots) == 70
    # A node cannot be presented as a leaf: its preimage starts NODE_TAG.
    l0, l1 = keccak256(b"a"), keccak256(b"b")
    assert node(l0, l1) != H("6529.TdhWalletLeaf.v1",
                             [("bytes32", l0), ("bytes32", l1)])
    checks += 1
    # Time units (P28 section 2.3): protocol ms, Ethereum seconds.
    assert secs(ms(1791676800)) == 1791676800
    assert secs(1_791_676_800_999) == 1_791_676_800
    assert ms(20737 * 86400) == 20737 * 86_400_000
    assert 0 < EXPIRES_AT_MS - NOT_BEFORE_MS <= 86_400_000  # MAX_VALIDITY
    checks += 4
    # The envelope has the 15 fields of section 7.1, tipPerRU last.
    vec = dict(build())
    assert vec["eip712.encodeType(VoteSet)"].split("VoteSetBody(")[0].endswith(
        "uint64 maxWork,uint128 tipPerRU)")
    assert vec["ce.TxHeader.length"] == 141
    assert len(vec["ce.TxHeader"]) == 2 + 2 * 141
    checks += 3
    for name, value in build():
        assert value is not None, name
    return checks


def main(argv):
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(newline="\n")
    if len(argv) > 1 and argv[1] == "selftest":
        print("selftest: %d checks passed" % selftest())
        return 0
    if len(argv) > 1:
        print(__doc__)
        return 2
    selftest()
    for name, value in build():
        print("%s: %s" % (name, value))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
