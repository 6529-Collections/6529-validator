"""P40 Phase 1 operation schemas: type registry and signing-digest vectors.

Evidence for the operation schemas. Python standard library
only. keccak-256, TAG(), H(), the ABI word encoding and the P28 EIP-712
helpers are loaded from encoding-vectors.py in this directory, which runs
its own self-test; this script adds the CE encoder of P28 section 2.6, the
EIP-712 encoding of arrays, the P40 body schemas, the worst-case state
bytes S_MAX of each operation, the record, validator-message and evidence
size checks of P40 sections 5.7, 11 and 14, the worked examples of P40
section 13, and P41's proposed IdentityCreate2 type and record bounds with
P-256 keys (not adopted).

Usage:

  python crates/chain-tx/vectors/p40/operation-vectors.py            print every vector
  python crates/chain-tx/vectors/p40/operation-vectors.py selftest   run the checks only

Every value is illustrative test data, not a deployed network, key,
principal or decision. Output is LF-terminated text on stdout; nothing is
written to disk.
"""

import hashlib
import importlib.util
import os
import re
import sys


def _load_p28():
    here = os.path.dirname(os.path.abspath(__file__))
    path = os.path.join(here, "encoding-vectors.py")
    spec = importlib.util.spec_from_file_location("p28_vectors", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


P28 = _load_p28()
keccak256 = P28.keccak256
tag = P28.tag
word = P28.word
H = P28.H
ZERO32 = b"\x00" * 32

# ------------------------------------------------------------ CE types


def U(n):
    return ("uint", n)


def I(n):
    return ("int", n)


BOOL = ("bool",)
ADDR = ("address",)


def BN(n):
    return ("bytesN", n)


def BYTES(m):
    return ("bytes", m)


def STR(m):
    return ("string", m)


def LIST(t, m):
    return ("list", t, m)


def SET(t, m):
    return ("set", t, m)


def OPT(t):
    return ("optional", t)


def S(name):
    return ("struct", name)


STRUCTS = {}


def eip_name(t):
    k = t[0]
    if k == "uint":
        return "uint%d" % t[1]
    if k == "int":
        return "int%d" % t[1]
    if k in ("bool", "address"):
        return k
    if k == "bytesN":
        return "bytes%d" % t[1]
    if k in ("bytes", "string"):
        return k
    if k in ("list", "set"):
        return eip_name(t[1]) + "[]"
    if k == "optional":
        return eip_name(t[1])
    return t[1]


def ce_name(t):
    k = t[0]
    if k in ("list", "set"):
        return "%s<%s>" % (k, ce_name(t[1]))
    if k == "optional":
        return "optional<%s>" % ce_name(t[1])
    return eip_name(t)


def is_zero(t, v):
    k = t[0]
    if k in ("uint", "int"):
        return v == 0
    if k == "bool":
        return not v
    if k in ("bytesN", "address", "bytes"):
        return v == b"\x00" * len(v) if k != "bytes" else len(v) == 0
    if k == "string":
        return v == ""
    if k in ("list", "set"):
        return len(v) == 0
    if k == "optional":
        return is_zero(t[1], v)
    return all(is_zero(ft, v[fn]) for fn, ft in STRUCTS[t[1]])


def ce(t, v):
    """CE of P28 section 2.6 for a decoded value."""
    k = t[0]
    if k == "uint":
        assert 0 <= v < 1 << t[1], (t, v)
        return v.to_bytes(t[1] // 8, "big")
    if k == "int":
        assert -(1 << (t[1] - 1)) <= v < 1 << (t[1] - 1), (t, v)
        return (v % (1 << t[1])).to_bytes(t[1] // 8, "big")
    if k == "bool":
        return b"\x01" if v else b"\x00"
    if k == "bytesN":
        assert len(v) == t[1]
        return v
    if k == "address":
        assert len(v) == 20
        return v
    if k == "bytes":
        assert len(v) <= t[1], (t, len(v))
        return len(v).to_bytes(4, "big") + v
    if k == "string":
        b = v.encode("utf-8")
        assert len(b) <= t[1], (t, v)
        return len(b).to_bytes(4, "big") + b
    if k in ("list", "set"):
        assert len(v) <= t[2], (t, len(v))
        items = [ce(t[1], x) for x in v]
        if k == "set":
            assert all(a < b for a, b in zip(items, items[1:])), "unsorted"
        return len(v).to_bytes(4, "big") + b"".join(items)
    if k == "optional":
        return b"\x00" if is_zero(t[1], v) else b"\x01" + ce(t[1], v)
    return b"".join(ce(ft, v[fn]) for fn, ft in STRUCTS[t[1]])

# ------------------------------------------------- EIP-712 with arrays


def encode_type(primary):
    deps, todo = set(), [primary]
    while todo:
        name = todo.pop()
        for _, ft in STRUCTS[name]:
            base = eip_name(ft).rstrip("[]")
            if base in STRUCTS and base not in deps and base != primary:
                deps.add(base)
                todo.append(base)
    return "".join(
        n + "(" + ",".join(eip_name(ft) + " " + fn for fn, ft in STRUCTS[n])
        + ")" for n in [primary] + sorted(deps))


def type_hash(name):
    return keccak256(encode_type(name).encode("ascii"))


def enc_data(t, v):
    k = t[0]
    if k == "optional":
        return enc_data(t[1], v)
    if k == "struct":
        return hash_struct(t[1], v)
    if k == "bytes":
        return keccak256(v)
    if k == "string":
        return keccak256(v.encode("utf-8"))
    if k in ("list", "set"):
        return keccak256(b"".join(enc_data(t[1], x) for x in v))
    if k == "uint":
        return word("uint%d" % t[1], v)
    if k == "int":
        return word("int%d" % t[1], v)
    if k == "bool":
        return word("bool", v)
    if k == "address":
        return word("address", v)
    return word("bytes%d" % t[1], v)


def hash_struct(name, v):
    return keccak256(type_hash(name) + b"".join(
        enc_data(ft, v[fn]) for fn, ft in STRUCTS[name]))

# --------------------------------------------- shared structs (P40 5)


STRUCTS["EIP712Domain"] = [("name", STR(64)), ("version", STR(8)),
                           ("salt", BN(32))]
STRUCTS["TxHeader"] = [
    ("ruleVersion", U(32)), ("principal", BN(32)), ("keyType", U(8)),
    ("keyId", BN(32)), ("authRef", BN(32)), ("nonceLane", U(32)),
    ("nonce", U(64)), ("notBefore", U(64)), ("expiresAt", U(64)),
    ("ethRefNumber", U(64)), ("ethRefHash", BN(32)), ("feeMode", U(8)),
    ("sponsorRef", BN(32)), ("maxFee", U(128)), ("maxWork", U(64)),
    ("tipPerRU", U(128))]
STRUCTS["SponsorApproval"] = [("txId", BN(32)), ("maxFee", U(128))]
STRUCTS["GroupRef"] = [("groupId", BN(32)), ("version", U(32))]
STRUCTS["Scope"] = [("objectKind", U(16)), ("objectId", BN(32))]
STRUCTS["BudgetLimit"] = [("kind", U(8)), ("assetId", BN(32)),
                          ("limit", U(128))]
STRUCTS["Member"] = [("kind", U(8)), ("value", BN(32))]
STRUCTS["Clause"] = [("metric", U(8)), ("category", BN(32)),
                     ("rater", BN(32)), ("min", I(64)), ("max", I(64))]
STRUCTS["SubjectRef"] = [("subjectId", BN(32)), ("version", U(32))]
STRUCTS["DecisionConfig"] = [
    ("kind", U(8)), ("creditSource", U(8)), ("creditParam", BN(32)),
    ("creditor", OPT(BN(32))), ("creditScope", U(8)),
    ("creditMode", U(8)), ("minVote", I(64)), ("maxVote", I(64)),
    ("perEntryCap", U(64)), ("participationStart", U(64)),
    ("participationEnd", U(64)), ("votingStart", U(64)),
    ("votingEnd", U(64)), ("firstResult", U(64)),
    ("gaps", LIST(U(64), 16)), ("rolling", BOOL), ("scheduleEnd", U(64)),
    ("timeLock", U(64)), ("winnersPerResult", U(8)),
    ("maxEntriesPerAuthor", U(8)), ("outcomeTemplateHash", BN(32))]

# P30 section 7.2 and P40 5.7: one signed engine message is at most about
# 1 KiB of sign bytes plus one signature (3,309 bytes for ML-DSA-65).
MAX_EVIDENCE_ITEM = 5120

# D143: a wave is a chat hub with read, post and admin groups; each of its
# decisions has its own submit and vote groups (P40 7.5, 8.7).
GROUPS_HUB = [("readGroup", S("GroupRef")), ("postGroup", S("GroupRef")),
              ("adminGroup", S("GroupRef"))]
GROUPS_DECISION = [("submitGroup", S("GroupRef")),
                      ("voteGroup", S("GroupRef"))]
CID = BYTES(64)

# ------------------------------------------- operation registry (P40 3)

# (code, P24 name, EIP-712 primary type or None, body fields or None,
#  form). Forms: E envelope, V validator message, X no native transaction.
OPS = [
    (0x0101, "IDENTITY_CREATE", "IdentityCreate", [
        ("legacyId", OPT(BN(16))), ("handle", STR(15)),
        ("profileDocCid", CID)], "E"),
    (0x0102, "PROFILE_REPLACE", "ProfileReplace", [
        ("expectedVersion", U(32)), ("docCid", CID)], "E"),
    (0x0103, "HANDLE_CLAIM", "HandleClaim", [
        ("handle", STR(15)), ("expectedCurrent", STR(15))], "E"),
    (0x0104, "ACCOUNT_CONTROL_CHANGE", "AccountControlChange", [
        ("expectedAnchor", ADDR), ("newAnchor", ADDR),
        ("expectedFundsPolicy", U(8)), ("newFundsPolicy", U(8))], "E"),
    (0x0201, "NONCE_SKIP", "NonceSkip", [
        ("keyId", BN(32)), ("lane", U(32)), ("newNext", U(64))], "E"),
    (0x0301, "CAPABILITY_GRANT", "CapabilityGrant", [
        ("granteeKind", U(8)), ("grantee", BN(32)),
        ("granteeKeyType", U(8)), ("granteePublicKey", BYTES(128)),
        ("ops", SET(U(16), 32)), ("flags", U(16)),
        ("scopes", SET(S("Scope"), 8)),
        ("budgets", SET(S("BudgetLimit"), 4)), ("notBefore", U(64)),
        ("expiresAt", U(64)), ("acceptMode", U(8))], "E"),
    (0x0302, "CAPABILITY_ACCEPT", "CapabilityAccept", [
        ("grantId", BN(32)), ("expectedVersion", U(32)),
        ("accept", BOOL)], "E"),
    (0x0303, "CAPABILITY_REVOKE", "CapabilityRevoke", [
        ("grantId", BN(32)), ("expectedVersion", U(32)),
        ("p2pSeqCutoff", OPT(U(64)))], "E"),
    (0x0401, "GROUP_CREATE", "GroupCreate", [
        ("controller", OPT(BN(32))), ("visibility", U(8)),
        ("defHash", OPT(BN(32))), ("predicateMode", U(8)),
        ("clauses", SET(S("Clause"), 16)),
        ("includes", SET(S("Member"), 16)),
        ("excludes", SET(S("Member"), 16))], "E"),
    (0x0402, "GROUP_REPLACE", "GroupReplace", [
        ("groupId", BN(32)), ("expectedVersion", U(32)),
        ("newController", OPT(BN(32))), ("defHash", OPT(BN(32))),
        ("predicateMode", U(8)), ("clauses", SET(S("Clause"), 16)),
        ("includes", SET(S("Member"), 16)),
        ("excludes", SET(S("Member"), 16))], "E"),
    (0x0403, "ROLE_GRANT", "RoleGrant", [
        ("scopeId", BN(32)), ("role", U(8)), ("member", BN(32)),
        ("expiresAt", U(64)), ("expectedVersion", U(32))], "E"),
    (0x0404, "ROLE_REVOKE", "RoleRevoke", [
        ("scopeId", BN(32)), ("role", U(8)), ("member", BN(32)),
        ("expectedVersion", U(32))], "E"),
    (0x0501, "WAVE_CREATE", "WaveCreate", [
        ("waveType", U(8)), ("controller", OPT(BN(32)))] + GROUPS_HUB + [
        ("metadataCid", CID)], "E"),
    (0x0502, "WAVE_POLICY_REPLACE", "WavePolicyReplace", [
        ("waveId", BN(32)), ("expectedVersion", U(32)),
        ("decisionId", OPT(BN(32))), ("expectedConfigVersion", U(32)),
        ("newController", OPT(BN(32)))] + GROUPS_HUB
        + GROUPS_DECISION + [
        ("metadataCid", CID),
        ("decision", OPT(S("DecisionConfig")))], "E"),
    (0x0503, "WAVE_CLOSE", "WaveClose", [
        ("waveId", BN(32)), ("expectedVersion", U(32)),
        ("disposition", U(8))], "E"),
    (0x0504, "MODERATION_DECIDE", "ModerationDecide", [
        ("waveId", BN(32)), ("policyVersion", U(32)), ("action", U(8)),
        ("subjects", SET(S("SubjectRef"), 16)), ("reasonHash", BN(32)),
        ("until", U(64))], "E"),
    (0x0601, "WAVE_PAUSE_SET", "WavePauseSet", [
        ("decisionId", BN(32)), ("expectedConfigVersion", U(32)),
        ("pauseId", U(32)), ("expectedPauseVersion", U(32)),
        ("start", U(64)), ("end", U(64)), ("reason", U(16))], "E"),
    (0x0602, "WAVE_PAUSE_REMOVE", "WavePauseRemove", [
        ("decisionId", BN(32)), ("pauseId", U(32)),
        ("expectedPauseVersion", U(32))], "E"),
    (0x0603, "DECISION_OPEN", "DecisionOpen", [
        ("decisionId", BN(32)), ("expectedConfigVersion", U(32)),
        ("workCreditAU", U(128)), ("workFundTokens", U(128))], "E"),
    (0x0604, "SUBMISSION_CREATE", "SubmissionCreate", [
        ("decisionId", BN(32)), ("expectedConfigVersion", U(32)),
        ("manifestHash", BN(32)), ("contentCid", CID)], "E"),
    (0x0605, "SUBMISSION_WITHDRAW", "SubmissionWithdraw", [
        ("entryId", BN(32)), ("expectedVersion", U(32))], "E"),
    (0x0606, "VOTE_SET", "VoteSet", [
        ("decisionId", BN(32)), ("expectedConfigVersion", U(32)),
        ("entryId", BN(32)), ("amount", I(64)),
        ("priorVoteVersion", U(64)), ("budgetScope", U(8))], "E"),
    (0x0610, "DECISION_CREATE", "DecisionCreate", [
        ("waveId", BN(32)), ("expectedVersion", U(32))]
        + GROUPS_DECISION + [
        ("metadataCid", CID),
        ("decision", S("DecisionConfig"))], "E"),
    (0x0611, "DECISION_ARCHIVE", "DecisionArchive", [
        ("decisionId", BN(32)), ("expectedConfigVersion", U(32)),
        ("disposition", U(8))], "E"),
    (0x0701, "RATING_SET", "RatingSet", [
        ("matter", U(8)), ("targetKind", U(8)), ("target", BN(32)),
        ("category", BN(32)), ("categoryName", STR(100)),
        ("value", I(64)), ("priorVersion", U(64))], "E"),
    (0x0901, "BALANCE_TRANSFER", "BalanceTransfer", [
        ("assetId", BN(32)), ("amount", U(128)), ("recipientKind", U(8)),
        ("recipient", BN(32)), ("memo", OPT(BN(32)))], "E"),
    (0x0A01, "FEE_SPONSOR_SET", "FeeSponsorSet", [
        ("fundingSource", U(8)), ("beneficiaryMode", U(8)),
        ("beneficiaries", SET(BN(32), 8)), ("group", S("GroupRef")),
        ("ops", SET(U(16), 32)), ("scopes", SET(S("Scope"), 8)),
        ("perActionCap", U(128)), ("perPrincipalCap", U(128)),
        ("totalCap", U(128)), ("perPrincipalPerCycleCap", U(128)),
        ("perPrincipalFailCap", U(128)), ("pledgePerCycle", U(128)),
        ("flags", U(8)), ("minIdentityAgeCycles", U(32)),
        ("expiresAt", U(64))], "E"),
    (0x0A02, "FEE_SPONSOR_REVOKE", "FeeSponsorRevoke", [
        ("allowanceId", BN(32)), ("expectedVersion", U(32))], "E"),
    (0x0C01, "VALIDATOR_ENROLL", None, [
        ("keyType", U(8)), ("keyId", BN(32)), ("epoch", U(64)),
        ("blockHash", BN(32)), ("height", U(64)), ("sig", BYTES(65))],
     "V"),
    (0x0C02, "VALIDATOR_CONFIGURE", None, None, "X"),
    (0x0C03, "VALIDATOR_EXIT", None, [
        ("keyType", U(8)), ("keyId", BN(32)), ("epoch", U(64)),
        ("sig", BYTES(65))], "V"),
    (0x0C04, "MISBEHAVIOR_SUBMIT", "MisbehaviorSubmit", [
        ("evidenceType", U(8)), ("keyId", BN(32)), ("height", U(64)),
        ("round", U(32)), ("itemA", BYTES(MAX_EVIDENCE_ITEM)),
        ("itemB", BYTES(MAX_EVIDENCE_ITEM))], "E"),
    (0x0E01, "PROTOCOL_UPGRADE_SCHEDULE", "ProtocolUpgradeSchedule", [
        ("ruleVersion", U(32)), ("ruleSetHash", BN(32)),
        ("activationHeight", U(64)), ("activationCycle", U(32)),
        ("programIdsRoot", BN(32)), ("migrationPlanHash", BN(32)),
        ("approvalRef", BN(32))], "E"),
    (0x0E02, "PROTOCOL_UPGRADE_CANCEL", "ProtocolUpgradeCancel", [
        ("ruleVersion", U(32)), ("ruleSetHash", BN(32)),
        ("approvalRef", BN(32))], "E"),
]

# Validator-message kind that is not a P24 operation (P30 section 11.5).
UPGRADE_SIGNAL = (0x0C05, "UPGRADE_SIGNAL", [
    ("keyType", U(8)), ("keyId", BN(32)), ("ruleSetHash", BN(32)),
    ("epoch", U(64)), ("sig", BYTES(65))])

for _code, _name, _primary, _fields, _form in OPS:
    if _form == "E":
        STRUCTS[_primary + "Body"] = _fields
        STRUCTS[_primary] = [("header", S("TxHeader")),
                             ("body", S(_primary + "Body"))]

SCHEMA_SIGNED_TX = 0x4001
SCHEMA_VALIDATOR_MSG = 0x4002

# --------------------------------------- worst-case state bytes (P40 5)

# P31 section 4.2: (key bytes after the uint16 family prefix, max value).
FAMILY = {
    "Principal": (32, 160), "AddressBinding": (20, 80),
    "PrincipalAddress": (52, 4), "Profile": (32, 84), "Handle": (19, 56),
    "SessionKey": (64, 140), "Nonce": (68, 12), "KeyHistory": (64, 100),
    "Capability": (32, 792), "Group": (32, 100), "GroupDef": (36, 3200),
    "RoleGrant": (65, 48), "Wave": (32, 344), "WavePolicy": (36, 2048),
    "Moderation": (64, 88), "Decision": (32, 480),
    "DecisionPolicy": (36, 2048), "Pause": (36, 28),
    "Entry": (32, 332), "EntryHistory": (36, 36),
    "AuthorEntries": (64, 8), "DecisionEntry": (64, 4),
    "Vote": (96, 20), "VoteByEntry": (64, 4), "VoterBudget": (64, 20),
    "Rating": (98, 56), "RatingByTarget": (98, 4), "RaterBudget": (33, 20),
    "RatingTotal": (66, 16), "Category": (32, 116), "Balance": (64, 20),
    "SponsorAllowance": (32, 860), "SponsorUse": (64, 48),
    "QueueItem": (17, 96)}
LEAF_OVERHEAD = 64

S_RECORDS = {
    "IDENTITY_CREATE": [("Principal", 1), ("AddressBinding", 3),
                        ("PrincipalAddress", 3), ("Profile", 1),
                        ("Handle", 1), ("Balance", 1)],
    "PROFILE_REPLACE": [("Profile", 1)],
    "HANDLE_CLAIM": [("Handle", 1), ("QueueItem", 1)],
    "ACCOUNT_CONTROL_CHANGE": [],
    "NONCE_SKIP": [("Nonce", 1)],
    "CAPABILITY_GRANT": [("Capability", 1), ("SessionKey", 1),
                         ("QueueItem", 1)],
    "CAPABILITY_ACCEPT": [],
    "CAPABILITY_REVOKE": [("KeyHistory", 1), ("QueueItem", 1)],
    "GROUP_CREATE": [("Group", 1), ("GroupDef", 1)],
    "GROUP_REPLACE": [("GroupDef", 1)],
    "ROLE_GRANT": [("RoleGrant", 1)],
    "ROLE_REVOKE": [],
    "WAVE_CREATE": [("Wave", 1), ("WavePolicy", 1), ("RoleGrant", 1)],
    # A WavePolicy at hub scope, or a DecisionPolicy of the same bound.
    "WAVE_POLICY_REPLACE": [("WavePolicy", 1)],
    "WAVE_CLOSE": [],
    "MODERATION_DECIDE": [("Moderation", 16), ("QueueItem", 16)],
    "WAVE_PAUSE_SET": [("Pause", 1)],
    "WAVE_PAUSE_REMOVE": [],
    "DECISION_OPEN": [("QueueItem", 1), ("Balance", 1)],
    "SUBMISSION_CREATE": [("Entry", 1), ("DecisionEntry", 1),
                          ("AuthorEntries", 1)],
    "SUBMISSION_WITHDRAW": [("QueueItem", 1)],
    "VOTE_SET": [("Vote", 1), ("VoteByEntry", 1), ("EntryHistory", 1),
                 ("VoterBudget", 1)],
    "DECISION_CREATE": [("Decision", 1), ("DecisionPolicy", 1)],
    "DECISION_ARCHIVE": [("QueueItem", 1)],
    "RATING_SET": [("Rating", 1), ("RatingByTarget", 1),
                   ("RaterBudget", 1), ("RatingTotal", 2),
                   ("Category", 1)],
    "BALANCE_TRANSFER": [("Balance", 1)],
    "FEE_SPONSOR_SET": [("SponsorAllowance", 1), ("Balance", 1),
                        ("QueueItem", 1)],
    "FEE_SPONSOR_REVOKE": [("Balance", 1)],
    "MISBEHAVIOR_SUBMIT": [],
    "PROTOCOL_UPGRADE_SCHEDULE": [],
    "PROTOCOL_UPGRADE_CANCEL": [],
}


def record_bytes(family):
    key, value = FAMILY[family]
    return 2 + key + value + LEAF_OVERHEAD


def s_max(op):
    return sum(n * record_bytes(f) for f, n in S_RECORDS[op])


S_ENV = {"Nonce": record_bytes("Nonce"),
         "SponsorUse": record_bytes("SponsorUse")}

# ------------------------------------- P41 proposals, not adopted

# P31 0x0201 SessionKey and 0x0301 Capability, field by field (value header
# included). P41's keyType 6 (owner item WM1) stores up to 128 public-key
# bytes; FEE_CYCLE adds feeCycleDay at Capability schema version 2.
SESSION_KEY_FIELDS = [
    ("valueHeader", 4), ("keyType", 1), ("publicKey", 4 + 32),
    ("grantId", 32), ("status", 1), ("addedHeight", 8),
    ("revokedHeight", 8), ("lanesUsed", 2), ("deposit", 48)]
CAPABILITY_FIELDS = [
    ("valueHeader", 4), ("version", 4), ("grantor", 32), ("granteeKind", 1),
    ("grantee", 32), ("ops", 4 + 32 * 2), ("flags", 2),
    ("scopes", 4 + 8 * 34), ("budgets", 4 + 4 * (1 + 32 + 16 + 16)),
    ("notBefore", 8), ("expiresAt", 8), ("acceptMode", 1), ("status", 1),
    ("predecessor", 33), ("createdHeight", 8), ("deposit", 48)]

# Bounds once a rule version enables keyTypes 5 and 6 and FEE_CYCLE.
FAMILY_P41 = dict(FAMILY, SessionKey=(64, 236), KeyHistory=(64, 132),
                  Capability=(32, 796))

# IDENTITY_CREATE opVersion 2 (P40 6.1, P41 4.1): opVersion 1's fields,
# then the first KEY grant's fields, flattened because a nested grant
# struct would exceed P28 7.6's two levels. An absent grantee means no
# grant.
STRUCTS["IdentityCreate2Body"] = [
    o[3] for o in OPS if o[1] == "IDENTITY_CREATE"][0] + [
    ("grantee", OPT(BN(32))), ("granteeKeyType", U(8)),
    ("granteePublicKey", BYTES(128)), ("ops", SET(U(16), 32)),
    ("flags", U(16)), ("scopes", SET(S("Scope"), 8)),
    ("budgets", SET(S("BudgetLimit"), 4)), ("notBefore", U(64)),
    ("expiresAt", U(64))]
STRUCTS["IdentityCreate2"] = [("header", S("TxHeader")),
                              ("body", S("IdentityCreate2Body"))]
S_RECORDS_P41 = dict(S_RECORDS, IDENTITY_CREATE_V2=(
    S_RECORDS["IDENTITY_CREATE"] + S_RECORDS["CAPABILITY_GRANT"]))


def s_max_p41(op, family=FAMILY_P41):
    return sum(n * (2 + family[f][0] + family[f][1] + LEAF_OVERHEAD)
               for f, n in S_RECORDS_P41[op])

# ------------------------------- record, message and evidence sizes

# P31 0x0601 Decision, field by field (value header included), to check
# the 480-byte bound after the participation and voting periods and the
# pause counter were added (P40 section 14 item 4).
DECISION_FIELDS = [
    ("valueHeader", 4), ("waveId", 32), ("configVersion", 4), ("status", 1),
    ("frozen", 1), ("kind", 1), ("creditSource", 1), ("creditParam", 32),
    ("creditor", 33), ("creditScope", 1), ("creditMode", 1),
    ("fixedCycle", 4), ("minVote", 8), ("maxVote", 8), ("perEntryCap", 8),
    ("participationStart", 8), ("participationEnd", 8),
    ("votingStart", 8), ("votingEnd", 8), ("firstResult", 8),
    ("gaps", 4 + 16 * 8), ("rolling", 1), ("scheduleEnd", 8),
    ("timeLock", 8), ("nextOccurrence", 4), ("nextResultTime", 8),
    ("phase", 1), ("winnersPerResult", 1), ("maxEntriesPerAuthor", 1),
    ("activeEntries", 4), ("outcomeTemplateHash", 32), ("designation", 1),
    ("policyHash", 32), ("workCredit", 16), ("pauseSeq", 4),
    ("deposit", 48)]

# P31 0x0501 Wave, field by field (value header included): under D143 a hub
# keeps the read, post and admin groups; submit and vote groups moved to
# each decision's DecisionPolicy (P31 0x060D).
WAVE_FIELDS = [
    ("valueHeader", 4), ("version", 4), ("controller", 32), ("type", 1),
    ("status", 1), ("groups", 3 * 36), ("policyVersion", 4),
    ("policyHash", 32), ("metadataCid", 4 + 64), ("privateGroup", 33),
    ("decisions", 4), ("deposit", 48)]

# P31 0x0502 DiscussionPolicy (WavePolicy schema version 2, Phase 2).
DISCUSSION_FIELDS = [
    ("hosts", 4 + 8 * (32 + 32)), ("postGroup", 36), ("reactGroup", 36),
    ("labelers", 36), ("tiers", 4 + 4 * (1 + 32 + 32 + 8 + 8)),
    ("quotas", 4 + 12 * 4), ("keysPerPrincipal", 1), ("maxBodyBytes", 4),
    ("editWindow", 8), ("allowance", 4), ("retention", 8),
    ("capacityEvents", 4), ("capacityBytes", 8), ("metadataTier", 1),
    ("noticeHash", 1 + 32)]
WAVE_POLICY_MAX = 2048
WAVE_POLICY_HEADER = 4 + 8          # value header and activationHeight

# P28 section 3.5: a validator message is its fixed fields, a 4-byte
# signature length and one signature; the bound follows the consensus key
# type (P28 section 6.1 codes).
CONSENSUS_SIG = {1: 65, 2: 64, 3: 64, 4: 96, 5: 3309}
MAX_VMSG_BYTES = {1: 512, 2: 512, 3: 512, 4: 512, 5: 4096}
VMSG_BLOCK_MSGS = 64

# P30 section 7.2: Phase 2 chunked evidence and the transaction caps.
MAX_TX_BYTES = 16 * 1024
MAX_EVIDENCE_CHUNK = 12 * 1024
MAX_EVIDENCE_BYTES = 4 * 1024 * 1024
BYTE_RU = 16
B_MIN = 10 ** 13


def _sample(ft):
    if ft[0] == "uint":
        return 1
    if ft[0] == "bytesN":
        return b"\x01" * ft[1]
    raise AssertionError(ft)


def vmsg_fixed(fields):
    """Wire bytes before the signature: schemaId, schemaVersion, NETWORK_ID,
    kind, then every body field but sig."""
    return 2 + 2 + 32 + 2 + sum(len(ce(ft, _sample(ft)))
                                for fn, ft in fields if fn != "sig")


def vmsg_size(kind, key_type):
    fields = {"readiness": op_by_name("VALIDATOR_ENROLL")[3],
              "exit": op_by_name("VALIDATOR_EXIT")[3],
              "upgrade": UPGRADE_SIGNAL[2]}[kind]
    return vmsg_fixed(fields) + 4 + CONSENSUS_SIG[key_type]


def _envelope_size(body_len):
    """SignedTx bytes around a body, with a 65-byte keyType 1 signature."""
    sigs = 4 + (1 + 1 + 4 + 65 + 4)
    return 2 + 2 + 32 + len(ce_header(header())) + 2 + 2 + body_len + sigs


def evidence_envelope_size(len_a, len_b):
    """SignedTx bytes of a Phase 1 MISBEHAVIOR_SUBMIT with items of the
    given lengths."""
    body = ce(S("MisbehaviorSubmitBody"), {
        "evidenceType": 2, "keyId": b"\x01" * 32, "height": 1, "round": 0,
        "itemA": b"\x01" * len_a, "itemB": b"\x01" * len_b})
    return _envelope_size(len(body))


def chunk_envelope_size(chunk_len):
    """A Phase 2 chunk (P30 7.2): the claim's key fields, the chunk index
    and count, evidenceHash and the chunk bytes. Illustrative layout."""
    return _envelope_size(1 + 32 + 8 + 4 + 4 + 4 + 32 + 4 + chunk_len)


# ------------------------------------------------------ identifiers

KIND = {"PRINCIPAL": 0x0101, "CAPABILITY": 0x0301, "GROUP": 0x0401,
        "WAVE": 0x0501, "DECISION": 0x0601, "ENTRY": 0x0603,
        "RESULT": 0x060A, "ASSET": 0x0902, "SPONSOR_ALLOWANCE": 0x0A01,
        "AWARD": 0x0680}


def object_id(tx_id, sub_index, kind):
    return H("6529.ObjectId.v1", [("bytes32", tx_id),
                                  ("uint32", sub_index),
                                  ("uint16", kind)])


def derived_id(parent, index, kind):
    return H("6529.DerivedId.v1", [("bytes32", parent),
                                   ("uint64", index), ("uint16", kind)])


def holder_id(legacy_id):
    """P31 2.4: the UNADOPTED holder of an imported 6529.io profile. The
    16-byte legacy ID, zero-padded on the right to 32 bytes, is the parent."""
    assert len(legacy_id) == 16
    return derived_id(legacy_id + b"\x00" * 16, 0, KIND["PRINCIPAL"])


def result_id(decision_id, result_time_ms):
    """P31 0x060A: the index is the scheduled time D in ms, not the
    occurrence number (P40 section 14 item 9)."""
    return derived_id(decision_id, result_time_ms, KIND["RESULT"])


def key_id_ed25519(pub):
    return H("6529.KeyId.v1", [("uint8", 2), ("bytes32", keccak256(pub))])


def category_id(name):
    return H("6529.RepCategory.v1",
             [("bytes32", keccak256(name.lower().encode("ascii")))])


def cid_raw(data):
    """CIDv1, raw codec (0x55), sha2-256 multihash: 36 bytes."""
    return bytes([0x01, 0x55, 0x12, 0x20]) + hashlib.sha256(data).digest()


HANDLE_RE = re.compile(r"^[a-z0-9_]{3,15}$")
CATEGORY_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9&'.\-_]| (?! ))*"
                         r"[A-Za-z0-9&'.\-_]$|^[A-Za-z0-9]$")


def cid_ok(c):
    """P40 section 5.2: CIDv1, a one- or two-byte codec varint in its
    shortest form, then the sha2-256 multihash 0x12 0x20 and its 32-byte
    digest. A two-byte varint whose second byte is 0x00 is not the
    shortest form of its value and is refused (P61 5.5)."""
    if len(c) not in (36, 37) or c[0] != 0x01 or c[-34:-32] != b"\x12\x20":
        return False
    if len(c) == 36:
        return c[1] & 0x80 == 0
    return c[1] & 0x80 != 0 and 0 < c[2] < 0x80

# ----------------------------------------------------------- envelope


NOT_BEFORE_MS = 1_800_000_000_000
EXPIRES_AT_MS = NOT_BEFORE_MS + 3_600_000


def network_id():
    genesis = keccak256(b"example genesis commitment")
    return H("6529.Network.v1", [
        ("bytes32", keccak256(b"6529-devnet-1")), ("bytes32", genesis)])


NETWORK_ID = network_id()
DOMAIN = {"name": "6529 Network", "version": "1", "salt": NETWORK_ID}


def domain_separator():
    return hash_struct("EIP712Domain", DOMAIN)


def header(**kw):
    h = {"ruleVersion": 1, "principal": ZERO32, "keyType": 1,
         "keyId": ZERO32, "authRef": ZERO32, "nonceLane": 0, "nonce": 0,
         "notBefore": NOT_BEFORE_MS, "expiresAt": EXPIRES_AT_MS,
         "ethRefNumber": 0, "ethRefHash": ZERO32, "feeMode": 0,
         "sponsorRef": ZERO32, "maxFee": 0, "maxWork": 0, "tipPerRU": 0}
    h.update(kw)
    return h


def ce_header(h):
    """Fields 1-15 of P28 section 7.1 in CE."""
    eth = b"\x00" if h["ethRefNumber"] == 0 and h["ethRefHash"] == ZERO32 \
        else b"\x01" + ce(U(64), h["ethRefNumber"]) + h["ethRefHash"]
    return b"".join([
        ce(U(32), h["ruleVersion"]), h["principal"], ce(U(8), h["keyType"]),
        h["keyId"], ce(OPT(BN(32)), h["authRef"]),
        ce(U(32), h["nonceLane"]), ce(U(64), h["nonce"]),
        ce(U(64), h["notBefore"]), ce(U(64), h["expiresAt"]), eth,
        ce(U(8), h["feeMode"]), ce(OPT(BN(32)), h["sponsorRef"]),
        ce(U(128), h["maxFee"]), ce(U(64), h["maxWork"]),
        ce(U(128), h["tipPerRU"])])


def op_by_name(name):
    for entry in OPS:
        if entry[1] == name:
            return entry
    raise KeyError(name)


def sign_vector(name, hdr, body):
    code, _, primary, _, _ = op_by_name(name)
    sep = domain_separator()
    tx_hash = hash_struct(primary, {"header": hdr, "body": body})
    tx_id = keccak256(b"\x19\x01" + sep + tx_hash)
    ce_body = ce(S(primary + "Body"), body)
    ce_hdr = ce_header(hdr)
    unsigned = (ce(U(16), SCHEMA_SIGNED_TX) + ce(U(16), 1) + NETWORK_ID
                + ce_hdr + ce(U(16), code) + ce(U(16), 1) + ce_body)
    return {"primary": primary, "typeHash": type_hash(primary),
            "headerHash": hash_struct("TxHeader", hdr),
            "payloadHash": hash_struct(primary + "Body", body),
            "txId": tx_id, "ceHeader": ce_hdr, "ceBody": ce_body,
            "unsigned": unsigned}

# ------------------------------------------------------------ examples

WALLET = word("address", bytes.fromhex("11" * 20))
RECIPIENT = word("address", bytes.fromhex("22" * 20))
# RFC 8032 section 7.1, TEST 1 public key, used as an Ed25519 session key.
SESSION_PUB = bytes.fromhex(
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
SESSION_KEY_ID = key_id_ed25519(SESSION_PUB)
ASSET_6529 = derived_id(ZERO32, 0, KIND["ASSET"])
WAVE_ID = keccak256(b"example wave")
# A decision imported with its legacy wave, as Main Stage's original is
# (P40 3.5); one made by DECISION_CREATE takes ObjectId(txId, 0, kind).
DECISION_ID = derived_id(WAVE_ID, 0, KIND["DECISION"])
ENTRY_ID = keccak256(b"example entry")
TARGET = keccak256(b"example target principal")
LEGACY_ID = bytes.fromhex("0123456789abcdef0123456789abcdef")
FIRST_RESULT_MS = 1743436800000    # Main Stage's first result
CATEGORY_NAME = "Example Category"
DAY_MS = 86_400_000


def examples():
    out = []
    # E1 IDENTITY_CREATE: wallet 0x11..11 creates its principal.
    e1h = header(keyType=1, keyId=WALLET, maxWork=60_000)
    e1b = {"legacyId": b"\x00" * 16, "handle": "example1",
           "profileDocCid": cid_raw(b"example profile document")}
    e1 = sign_vector("IDENTITY_CREATE", e1h, e1b)
    principal = object_id(e1["txId"], 0, KIND["PRINCIPAL"])
    out.append(("E1", "IDENTITY_CREATE", e1h, e1b, e1,
                [("principalId", principal)]))
    # E2 CAPABILITY_GRANT: the wallet enrolls an Ed25519 session key.
    e2h = header(principal=principal, keyType=1, keyId=WALLET,
                 maxWork=60_000)
    e2b = {"granteeKind": 1, "grantee": SESSION_KEY_ID,
           "granteeKeyType": 2, "granteePublicKey": SESSION_PUB,
           "ops": [0x0604, 0x0606, 0x0701], "flags": 0, "scopes": [],
           "budgets": [{"kind": 4, "assetId": ZERO32,
                        "limit": 5_000_000}],
           "notBefore": 0, "expiresAt": NOT_BEFORE_MS + 30 * DAY_MS,
           "acceptMode": 1}
    e2 = sign_vector("CAPABILITY_GRANT", e2h, e2b)
    grant = object_id(e2["txId"], 0, KIND["CAPABILITY"])
    out.append(("E2", "CAPABILITY_GRANT", e2h, e2b, e2,
                [("grantId", grant), ("sessionKeyId", SESSION_KEY_ID)]))
    # E3 VOTE_SET by the session key.
    e3h = header(principal=principal, keyType=2, keyId=SESSION_KEY_ID,
                 authRef=grant, maxWork=3_000_000)
    e3b = {"decisionId": DECISION_ID, "expectedConfigVersion": 1,
           "entryId": ENTRY_ID, "amount": 250, "priorVoteVersion": 0,
           "budgetScope": 1}
    out.append(("E3", "VOTE_SET", e3h, e3b,
                sign_vector("VOTE_SET", e3h, e3b),
                [("waveId", WAVE_ID), ("decisionId", DECISION_ID)]))
    # E4 RATING_SET by the session key, on lane 1.
    e4h = header(principal=principal, keyType=2, keyId=SESSION_KEY_ID,
                 authRef=grant, nonceLane=1, maxWork=200_000)
    e4b = {"matter": 1, "targetKind": 1, "target": TARGET,
           "category": category_id(CATEGORY_NAME),
           "categoryName": CATEGORY_NAME, "value": 500,
           "priorVersion": 0}
    out.append(("E4", "RATING_SET", e4h, e4b,
                sign_vector("RATING_SET", e4h, e4b),
                [("categoryId", category_id(CATEGORY_NAME))]))
    # E5 BALANCE_TRANSFER by the wallet, tokens with a tip.
    e5h = header(principal=principal, keyType=1, keyId=WALLET, nonce=1,
                 feeMode=3, maxFee=10 ** 18, maxWork=40_000,
                 tipPerRU=10 ** 12)
    e5b = {"assetId": ASSET_6529, "amount": 25 * 10 ** 18,
           "recipientKind": 2, "recipient": RECIPIENT, "memo": ZERO32}
    out.append(("E5", "BALANCE_TRANSFER", e5h, e5b,
                sign_vector("BALANCE_TRANSFER", e5h, e5b),
                [("assetId($6529)", ASSET_6529)]))
    # E6 NONCE_SKIP by the wallet for the session key's lane 0.
    e6h = header(principal=principal, keyType=1, keyId=WALLET, nonce=2,
                 maxWork=40_000)
    e6b = {"keyId": SESSION_KEY_ID, "lane": 0, "newNext": 100}
    out.append(("E6", "NONCE_SKIP", e6h, e6b,
                sign_vector("NONCE_SKIP", e6h, e6b), []))
    return out


def readiness_vector():
    key_id = word("address", bytes.fromhex("aa" * 20))
    epoch, height = 42, 1_000_000
    block_hash = keccak256(b"example block")
    digest = H("6529.ValidatorReadiness.v1", [
        ("bytes32", NETWORK_ID), ("bytes32", key_id), ("uint64", epoch),
        ("bytes32", block_hash)])
    body = (ce(U(8), 1) + key_id + ce(U(64), epoch) + block_hash
            + ce(U(64), height))
    prefix = (ce(U(16), SCHEMA_VALIDATOR_MSG) + ce(U(16), 1) + NETWORK_ID
              + ce(U(16), 0x0C01) + body)
    return {"keyId": key_id, "epoch": epoch, "height": height,
            "blockHash": block_hash, "digest": digest,
            "signedHash": keccak256(digest), "unsigned": prefix}

# ------------------------------------------------------------- output


def h(b):
    return "0x" + b.hex()


def build():
    out = []

    def emit(name, value):
        out.append((name, h(value) if isinstance(value, bytes) else value))

    emit("network.NETWORK_ID", NETWORK_ID)
    emit("eip712.domainSeparator", domain_separator())
    emit("eip712.encodeType(SponsorApproval)",
         encode_type("SponsorApproval"))
    emit("tag.6529.RepCategory.v1", tag("6529.RepCategory.v1"))
    for code, name, primary, fields, form in OPS:
        p = "op.0x%04X.%s" % (code, name)
        emit(p + ".form", {"E": "envelope", "V": "validator message",
                           "X": "no native transaction"}[form])
        if form == "E":
            emit(p + ".primaryType", primary)
            emit(p + ".bodyType", encode_type(primary + "Body"))
            emit(p + ".typeHash", type_hash(primary))
        if name in S_RECORDS:
            emit(p + ".S_MAX", s_max(name))
    for struct in ("GroupRef", "Scope", "BudgetLimit", "Member", "Clause",
                   "SubjectRef", "DecisionConfig"):
        emit("struct." + struct, encode_type(struct))
    for name, b in sorted(S_ENV.items()):
        emit("S_ENV." + name, b)
    emit("holder.principalId(legacyId 0x0123..cdef)", holder_id(LEGACY_ID))
    emit("result.resultId(D 1743436800000)",
         result_id(DECISION_ID, FIRST_RESULT_MS))
    emit("size.Decision.value", sum(n for _, n in DECISION_FIELDS))
    emit("size.DiscussionPolicy.value", sum(n for _, n in DISCUSSION_FIELDS))
    for kind in ("readiness", "exit", "upgrade"):
        for kt in sorted(CONSENSUS_SIG):
            emit("size.vmsg.%s.keyType%d" % (kind, kt), vmsg_size(kind, kt))
    emit("size.MisbehaviorSubmit.twoMaxItems",
         evidence_envelope_size(MAX_EVIDENCE_ITEM, MAX_EVIDENCE_ITEM))
    for label, name, hdr, body, v, ids in examples():
        p = "example.%s.%s" % (label, name)
        emit(p + ".typeHash", v["typeHash"])
        emit(p + ".hashStruct(TxHeader)", v["headerHash"])
        emit(p + ".payloadHash", v["payloadHash"])
        emit(p + ".txId", v["txId"])
        emit(p + ".ceHeader.length", len(v["ceHeader"]))
        emit(p + ".ceBody.length", len(v["ceBody"]))
        emit(p + ".ceBody", v["ceBody"])
        emit(p + ".unsigned.length", len(v["unsigned"]))
        emit(p + ".unsigned", v["unsigned"])
        for k, val in ids:
            emit(p + "." + k, val)
    r = readiness_vector()
    p = "example.E7.VALIDATOR_ENROLL"
    for k in ("keyId", "blockHash", "digest", "signedHash", "unsigned"):
        emit(p + "." + k, r[k])
    emit(p + ".unsigned.length", len(r["unsigned"]))
    emit("p41.IdentityCreate2.bodyType", encode_type("IdentityCreate2Body"))
    emit("p41.IdentityCreate2.typeHash", type_hash("IdentityCreate2"))
    emit("p41.IDENTITY_CREATE_V2.S_MAX",
         s_max_p41("IDENTITY_CREATE_V2", FAMILY))
    for name in ("IDENTITY_CREATE_V2", "CAPABILITY_GRANT",
                 "CAPABILITY_REVOKE"):
        emit("p41.%s.S_MAX.withKeyTypes5and6AndFeeCycle" % name,
             s_max_p41(name))
    return out


def selftest():
    checks = P28.selftest()
    # Same network identity and domain separator as P28's script.
    p28 = dict(P28.build())
    assert h(NETWORK_ID) == p28["network.NETWORK_ID"]
    assert h(domain_separator()) == p28["eip712.domainSeparator"]
    checks += 2
    # Same EIP-712 result as P28's helper on a header-and-body type.
    p28_types = {
        "TxHeader": [(n, eip_name(t)) for n, t in STRUCTS["TxHeader"]],
        "B": [("a", "bytes32"), ("b", "int64")],
        "P": [("header", "TxHeader"), ("body", "B")]}
    STRUCTS["B"] = [("a", BN(32)), ("b", I(64))]
    STRUCTS["P"] = [("header", S("TxHeader")), ("body", S("B"))]
    hv = header(keyId=WALLET, nonce=7, feeMode=3, tipPerRU=10 ** 12)
    bv = {"a": keccak256(b"x"), "b": -1234}
    assert encode_type("P") == P28.eip712_encode_type("P", p28_types)
    assert hash_struct("P", {"header": hv, "body": bv}) == \
        P28.eip712_hash_struct("P", p28_types, {"header": hv, "body": bv})
    del STRUCTS["B"], STRUCTS["P"]
    checks += 2
    # Arrays: encodeData is keccak256 of the concatenated element encodings.
    STRUCTS["A"] = [("xs", LIST(U(16), 4)), ("ss", LIST(S("Scope"), 2))]
    sc = {"objectKind": 0x0501, "objectId": WAVE_ID}
    manual = keccak256(type_hash("A") + keccak256(
        word("uint16", 1) + word("uint16", 2)) + keccak256(
        hash_struct("Scope", sc)))
    assert hash_struct("A", {"xs": [1, 2], "ss": [sc]}) == manual
    assert encode_type("A") == (
        "A(uint16[] xs,Scope[] ss)Scope(uint16 objectKind,bytes32 objectId)")
    del STRUCTS["A"]
    checks += 2
    # CE: absent optional is 0x00; unsorted sets are refused.
    assert ce(OPT(BN(32)), ZERO32) == b"\x00"
    try:
        ce(SET(U(16), 4), [2, 1])
        raise AssertionError("unsorted set encoded")
    except AssertionError as e:
        assert str(e) == "unsorted"
    checks += 2
    # Header CE: 141 bytes without authRef (P28 7.10), 173 with it.
    assert len(ce_header(header())) == 141
    assert len(ce_header(header(authRef=keccak256(b"g")))) == 173
    checks += 1
    # Registry: unique codes and type names; module byte; nesting <= 2.
    codes = [c for c, *_ in OPS] + [UPGRADE_SIGNAL[0]]
    assert len(codes) == len(set(codes)) == 35
    assert len([o for o in OPS if o[1] != "UPGRADE_SIGNAL"]) == 34
    prims = [o[2] for o in OPS if o[4] == "E"]
    assert len(prims) == len(set(prims)) == 31
    hashes = {type_hash(p) for p in prims}
    assert len(hashes) == 31
    for code, name, primary, fields, form in OPS:
        assert 0x01 <= code >> 8 <= 0x0E and 0x01 <= code & 0xFF <= 0x3F
        if form != "E":
            continue
        for _, ft in fields:
            base = eip_name(ft).rstrip("[]")
            if base in STRUCTS:
                for _, gt in STRUCTS[base]:
                    assert eip_name(gt).rstrip("[]") not in STRUCTS, name
    checks += 4
    # S_MAX matches P34 3.3 where P34 counted the same records.
    assert record_bytes("RoleGrant") == 179
    assert record_bytes("Moderation") == 218
    assert record_bytes("Pause") == 130
    assert record_bytes("Balance") == 150
    assert record_bytes("QueueItem") == 179
    assert record_bytes("Vote") + record_bytes("VoteByEntry") + \
        record_bytes("EntryHistory") == 454
    assert record_bytes("Rating") + record_bytes("RatingByTarget") == 388
    checks += 7
    # Examples respect the schema bounds and closed alphabets.
    for label, name, hdr, body, v, ids in examples():
        assert len(v["unsigned"]) <= 16 * 1024
        assert hdr["expiresAt"] - hdr["notBefore"] <= DAY_MS
        assert hdr["nonceLane"] <= 15
    assert HANDLE_RE.match("example1")
    assert CATEGORY_RE.match(CATEGORY_NAME)
    assert not CATEGORY_RE.match("two  spaces")
    assert not CATEGORY_RE.match(" lead")
    assert cid_ok(cid_raw(b"example profile document"))
    checks += 5
    # Readiness message: digest over four fields; under 512 bytes signed
    # with a 65-byte signature (other key types: see the size checks below).
    r = readiness_vector()
    assert len(r["unsigned"]) + 4 + 65 <= 512
    checks += 1
    # Decision record: 480 bytes with the periods and pauseSeq (P31 4.4).
    # Hub record: 339 bytes with three groups, within its 344-byte bound
    # (D143). S_MAX of the operations that create them (P40 5.5).
    assert sum(n for _, n in DECISION_FIELDS) == 480
    assert FAMILY["Decision"][1] == 480
    assert sum(n for _, n in WAVE_FIELDS) == 339 <= FAMILY["Wave"][1] == 344
    assert s_max("WAVE_CREATE") == 2771
    assert s_max("DECISION_CREATE") == 2728
    assert s_max("WAVE_CLOSE") == 0 and s_max("DECISION_ARCHIVE") == 179
    checks += 4
    # A hub's Phase 1 policy body plus a Phase 2 DiscussionPolicy fits the
    # 2,048-byte WavePolicy bound, and a decision's groups, metadata CID
    # and configuration fit the DecisionPolicy bound (P31 4.4, P40
    # section 14 item 2).
    cfg = {"kind": 1, "creditSource": 1, "creditParam": ZERO32,
           "creditor": b"\x01" * 32, "creditScope": 1, "creditMode": 1,
           "minVote": -1, "maxVote": 1, "perEntryCap": 1,
           "participationStart": 1, "participationEnd": 1,
           "votingStart": 1, "votingEnd": 1, "firstResult": 1,
           "gaps": [3_600_000] * 16, "rolling": True, "scheduleEnd": 1,
           "timeLock": 1, "winnersPerResult": 1, "maxEntriesPerAuthor": 1,
           "outcomeTemplateHash": ZERO32}
    config_bytes = len(ce(S("DecisionConfig"), cfg))
    hub_part = WAVE_POLICY_HEADER + 3 * 36
    decision_part = WAVE_POLICY_HEADER + 2 * 36 + 4 + 64 + config_bytes
    discussion = sum(n for _, n in DISCUSSION_FIELDS)
    assert config_bytes == 316 and hub_part == 120
    assert decision_part == 468 <= FAMILY["DecisionPolicy"][1]
    assert discussion == 1075 <= 1100
    assert hub_part + discussion <= WAVE_POLICY_MAX
    checks += 4
    # Validator messages: fixed fields, and every key type within its bound
    # (P28 3.5). A 512-byte bound alone would refuse ML-DSA-65.
    assert vmsg_fixed(op_by_name("VALIDATOR_ENROLL")[3]) == 119
    assert vmsg_fixed(op_by_name("VALIDATOR_EXIT")[3]) == 79
    assert vmsg_fixed(UPGRADE_SIGNAL[2]) == 111
    for kind in ("readiness", "exit", "upgrade"):
        for kt, sig in CONSENSUS_SIG.items():
            assert vmsg_size(kind, kt) <= MAX_VMSG_BYTES[kt], (kind, kt)
    assert vmsg_size("readiness", 1) == 188
    assert vmsg_size("readiness", 5) == 3432 > 512
    classical = max(MAX_VMSG_BYTES[k] for k in (1, 2, 3, 4))
    assert classical * VMSG_BLOCK_MSGS == 32 * 1024
    assert MAX_VMSG_BYTES[5] * VMSG_BLOCK_MSGS == 256 * 1024
    assert 300 * vmsg_size("readiness", 5) <= 5 * VMSG_BLOCK_MSGS * 4096
    checks += 8
    # Evidence: an item covers 1 KiB of sign bytes plus the largest
    # signature, an envelope with two items fits MAX_TX_BYTES, and Phase 2
    # chunking covers two K4 commits and a K4 block (P30 7.2).
    assert 1024 + CONSENSUS_SIG[5] + 4 <= MAX_EVIDENCE_ITEM
    size = evidence_envelope_size(MAX_EVIDENCE_ITEM, MAX_EVIDENCE_ITEM)
    assert 10_500 <= size <= 10_600 and size <= MAX_TX_BYTES
    assert evidence_envelope_size(215, 215) < 1_000
    assert -(-MAX_EVIDENCE_BYTES // MAX_EVIDENCE_CHUNK) == 342
    assert chunk_envelope_size(MAX_EVIDENCE_CHUNK) <= MAX_TX_BYTES
    assert 2 * 300 * 3358 <= MAX_EVIDENCE_BYTES
    assert MAX_EVIDENCE_BYTES * BYTE_RU * B_MIN // 10 ** 18 == 671
    checks += 6
    # Holder and result IDs: derived, and the result index is D in ms.
    assert holder_id(LEGACY_ID) != object_id(keccak256(b"x"), 0,
                                              KIND["PRINCIPAL"])
    d0 = result_id(DECISION_ID, FIRST_RESULT_MS)
    assert d0 != result_id(DECISION_ID, FIRST_RESULT_MS + 86_400_000)
    assert d0 != derived_id(DECISION_ID, 0, KIND["RESULT"])
    checks += 3
    # P41, not adopted: SessionKey and Capability bounds field by field, with
    # a 128-byte keyType-6 key and feeCycleDay; IdentityCreate2 nests at most
    # two levels, keeps opVersion 1's fields first and has its own type hash;
    # S_MAX with keyTypes 5 and 6 and FEE_CYCLE enabled.
    sk = sum(n for _, n in SESSION_KEY_FIELDS)
    cap = sum(n for _, n in CAPABILITY_FIELDS)
    assert sk == FAMILY["SessionKey"][1] == 140
    assert sk + 96 == FAMILY_P41["SessionKey"][1] == 236
    assert cap <= FAMILY["Capability"][1] == 792
    assert cap + 4 <= FAMILY_P41["Capability"][1] == 796
    checks += 4
    body2 = STRUCTS["IdentityCreate2Body"]
    assert body2[:3] == op_by_name("IDENTITY_CREATE")[3]
    for _, ft in body2:
        base = eip_name(ft).rstrip("[]")
        if base in STRUCTS:
            for _, gt in STRUCTS[base]:
                assert eip_name(gt).rstrip("[]") not in STRUCTS
    assert type_hash("IdentityCreate2") != type_hash("IdentityCreate")
    checks += 3
    assert s_max_p41("IDENTITY_CREATE_V2", FAMILY) == \
        s_max("IDENTITY_CREATE") + s_max("CAPABILITY_GRANT") == 2934
    assert s_max_p41("CAPABILITY_GRANT") == \
        s_max("CAPABILITY_GRANT") + 96 + 4 == 1439
    assert s_max_p41("CAPABILITY_REVOKE") == \
        s_max("CAPABILITY_REVOKE") + 32 == 441
    assert s_max_p41("IDENTITY_CREATE_V2") == 3034
    checks += 4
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
