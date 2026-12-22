"""P61 5.4's state-read price, from the 10 November cold bench on the
dedicated machine (core-to-spec-costs.md, its last two sections), at the
design state size, in RU at 2.1 ns. Every read-based price of rule
version 1 is built from these two numbers. A consensus price decides
what fits a budget or what a transaction pays; a performance statement
prices work outside every budget and changes no state. Both use them."""
import math

DESIGN_RECORDS = 64_000_000   # 5.4: the design state size, records
REWRITES_IN_RU = False        # 5.4: a transaction's rewrites stay outside RU
SYSTEM_WRITES_IN_RU = False   # 5.4: and a system step's writes, as a handler's
                              # commit: their counts are bounded by
                              # systemChunkItems and the budget (8.3)

_COLD_PRESENT_4M = 1_597      # a cold present read of a 64 B record, 4M records
_COLD_ABSENT_4M = 1_251       # a cold absent read, 4M records
_PER_DOUBLING = 268.9         # each doubling of the state, present: the
                              # measured mean of 1M -> 2M -> 4M
_ABSENT_PER_DOUBLING = 227    # and absent, its own series (797 -> 1,251)
_SIZE_151 = 36                # the size table's 151-byte point over 64 B
_OVERLAY = 333                # the worst overlay, about 34,000 writes, on a log
                              # scale between the 10,000 and 100,000 points
_CAL_PRESENT = 0.84           # the dedicated machine against the 9 November
_CAL_ABSENT = 1.12            # server, at medians: a present read, an absent
_CAL_WRITE = 1.13             # read and a write with its root
_COMMIT_64M_NS = 16_149       # the 11 November calibrated run on the same
                              # machine: a write through a block overlay,
                              # roots then commit, at 64M records, its
                              # median in ns (16.15 us)


def _up(x, step=100):
    return int(-(-x // step) * step)


_D = math.log2(DESIGN_RECORDS / 4_000_000)
# The RU is 2.1 ns on the 9 November server, so the dedicated machine's
# cold figures are scaled to it by its calibration before rounding up.
READ_RU = _up((_COLD_PRESENT_4M + _PER_DOUBLING * _D + _SIZE_151 +
               _OVERLAY) / _CAL_PRESENT)
# The overlay was measured on present reads, so it takes their calibration.
ABSENT_RU = _up((_COLD_ABSENT_4M + _ABSENT_PER_DOUBLING * _D) / _CAL_ABSENT +
                _OVERLAY / _CAL_PRESENT)
# The write takes the write calibration, as reads take theirs: 14,291 ns
# on the 9 November server, 6,805 RU [NEXT: a write calibration on the
# reference class].
COMMIT_RU = _up(_COMMIT_64M_NS / _CAL_WRITE / 2.1)
# 3.2's commit rule prices a record's commit, new, rewritten or deleted,
# at the same figure rounded up to 0.1 us: 14,300 ns, 14.3 us. In ns, so
# the rule's check stays in integers.
COMMIT_NS_MAX = _up(_COMMIT_64M_NS / _CAL_WRITE)
COMMIT_US_MAX = COMMIT_NS_MAX / 1_000

# The 9 November basis the earlier prices used: 500 RU a read (7.5, 8.1).
OLD_READ_RU = 500


def read_ru_of_size(nbytes):
    """5.4's present read for a record of `nbytes` value bytes: the size
    table's step, 36 RU over the 87 bytes from 64 to 151, taken on
    linearly past 151, then the calibration and the rounding up to 100.
    At 151 bytes it is READ_RU."""
    return _up((_COLD_PRESENT_4M + _PER_DOUBLING * _D +
                _SIZE_151 * (nbytes - 64) / 87 + _OVERLAY) / _CAL_PRESENT)


assert read_ru_of_size(151) == READ_RU
# 7.4 under vestRule 2 (rule version 3): a VestEntries or ForfeitEntries
# read, priced at its largest value, 90 entries, 3,248 bytes
# [BENCH: a 3,248-byte record's cold read; the size table stops at 151]
VEST_RECORD_BYTES = 3_248
VEST_READ_RU = read_ru_of_size(VEST_RECORD_BYTES)


def reads(n, absent=0):
    """n present and `absent` absent reads at the design size."""
    return n * READ_RU + absent * ABSENT_RU


# BALANCE_TRANSFER's opWork (5.4): its compute, 13,200 less the 9 warm
# present reads at 430 and the 6 warm absent reads at 300 it held, plus
# the worst transaction's reads, 9 present and 6 absent, counted over
# step 9, the envelope, the reservation, the handler and the charge.
TRANSFER_COMPUTE = 13_200 - (9 * 430 + 6 * 300)
TRANSFER_OPWORK = _up(TRANSFER_COMPUTE + reads(9, 6))


# Rule set L, the vectors' rule set for [L] text (appendix A), keeps the 9
# November prices: each [L] rule version re-derives its own at the cold
# read price when it opens (5.4). vectors.py runs the [L] vectors under
# use("L") and rule version 1's under use("v1"), the modules' own values.
L_PRICES = [
    ("execution", "OP_WORK", 0x0901, 13_200),
    ("settle", "WORK_START_KEY", None, 3_000),
    ("settle", "WORK_ACCOUNT", None, 2_000),
    ("settle", "WORK_BUCKET", None, 3_500),
    ("settle", "WORK_FOLD", None, 4_000),
    ("settle", "WORK_FOLD_LINKED", None, 4_500),
    ("settle", "WORK_FOLD_PASSED", None, 500),
    ("settle", "WORK_LEAVE", None, 1_000),
    ("settle", "WORK_CHUNK", None, 2_500),
    ("settle", "WORK_MODE", None, 500),
    ("settle", "WORK_DAY_KEYDAY", None, 500),
    ("settle", "WORK_RANGE_DAY", None, 500),
    ("settle", "WORK_OFF_BLOCK", None, 500),
    ("settle", "WORK_TO_CLAIMABLE", None, 500),
    ("accounts", "WORK_ROUTE", None, 500),
    ("accounts", "WORK_CREDIT", None, 1_500),
    ("accounts", "WORK_CREDIT_PENDS", None, 2_500),
    ("consensus", "WORK_SCAN_ACCOUNT", None, 3_000),
    ("consensus", "WORK_SCAN_WALLET", None, 1_000),
    ("consensus", "WORK_FIX_PREVIOUS", None, 500),
    ("consensus", "WORK_FIX_CANDIDATE", None, 1_000),
    ("consensus", "WORK_FIX_ACCOUNT", None, 500),
    ("consensus", "WORK_FIX_KEY", None, 500),
    ("consensus", "WORK_FIX_PARTY", None, 500),
    ("consensus", "WORK_FIX_SEAT", None, 500),
    ("consensus", "WORK_FIX_SEAT_IDENTITY", None, 500),
    ("consensus", "WORK_SWEEP_ENTRY", None, 500),
    ("consensus", "WORK_SWEEP_REMOVAL", None, 1_500),
    ("consensus", "WORK_SWEEP_CHUNK", None, 500),
    ("consensus", "WORK_FIX_CHUNK", None, 500),
    ("consensus", "RECORDS_FIX_CANDIDATE", None, 1_000),
    ("consensus", "RECORDS_FIX_KEY", None, 1_500),
    ("consensus", "RECORDS_FIX_DROPPED", None, 1_000),
    ("consensus", "RECORDS_FIX_INCIDENT", None, 500),
    ("consensus", "WORK_READ", None, 500),
    ("consensus", "WORK_COMMIT", None, 6_400),
    ("consensus", "WORK_SETTLED_CANDIDATE", None, 500),
    ("consensus", "WORK_SETTLED_ACCOUNT", None, 500),
    ("consensus", "WORK_EPOCH_STEP", None, 2_000),
    ("consensus", "WORK_RAISE", None, 1_500),
    ("consensus", "RAISE_READ", None, 500),
    ("consensus", "RAISE_WRITE", None, 6_400),
    ("consensus", "AUTH_BOUND_ITEM", None, 37_000),
    ("consensus", "AUTH_BOUND_WALLET", None, 1_500),
    ("consensus", "AUTH_BOUND_NAMED", None, 14_000),
    ("consensus", "AUTH_BOUND_TAKEN", None, 52_000),
    ("consensus", "AUTH_BOUND_WALKED", None, 26_600),
    ("consensus", "AUTH_BOUND_LIMITED", None, 110_000),
    ("identity_split", "W_CHANGED", None, 2_000),
    ("identity_split", "W_WALLET", None, 1_000),
    ("identity_split", "W_PRINCIPAL", None, 3_000),
    ("identity_split", "W_NUMBER", None, 1_000),
    ("identity_split", "MIN_ROOM", None, 3_000),
    ("switch", "WORK_SWITCH", None, 5_000),
    ("switch", "WORK_SWITCH_SHARE", None, 500),
    ("switch", "WORK_BLOCK", None, 1_000),
    ("switch", "WORK_OPEN_DAY", None, 500),
    ("switch", "WORK_KEY_INDEX", None, 1_000),
    ("switch", "WORK_OPEN_ACCOUNT", None, 1_000),
    ("switch", "WORK_OWN_BUCKET", None, 1_500),
    ("switch", "WORK_KEY_BUCKET", None, 2_000),
    ("switch", "WORK_NUMBER", None, 1_500),
    ("switch", "WORK_OPEN_QUEUE", None, 500),
    ("switch", "WORK_QUEUE_ITEM", None, 500),
    ("switch", "WORK_PENDING_CHECK", None, 1_000),
    ("switch", "WORK_PENDING_DELETE", None, 1_000),
    ("switch", "WORK_VEST_ENTRIES", None, 500),
    ("switch", "WORK_OPEN_POOLS", None, 500),
    ("switch", "WORK_ASSET_NUMBER", None, 1_000),
    ("switch", "WORK_SHARE", None, 500),
    ("settle", "WORK_VEST_ENTRIES", None, 1_000),
    ("settle", "WORK_POOL_ENTRIES", None, 500),
    ("proposals", "WORK_TRANSFER", None, 13_200),
]
_V1 = {}


def use(mode):
    """Set every price above to rule version 1's ("v1") or rule set L's."""
    import importlib
    for mod, name, item, old in L_PRICES:
        m = importlib.import_module(mod)
        key = (mod, name, item)
        if key not in _V1:
            _V1[key] = getattr(m, name)[item] if item is not None else \
                getattr(m, name)
        val = _V1[key] if mode == "v1" else old
        if item is not None:
            getattr(m, name)[item] = val
        else:
            setattr(m, name, val)


# TDH_DAILY_APPLY's system work (5.3, 5.4): its 9 November price of 5,000
# counted one read, of Meta, at 500, so the other 4,500 stays as compute.
TDH_APPLY_WORK = None   # set below, after from_reads


def from_reads(old, compute=0):
    """A read-based price of the 500 basis rebuilt at READ_RU: its reads,
    (old - compute) / 500 of them, at the new price, plus its compute."""
    n = (old - compute) // OLD_READ_RU
    assert n * OLD_READ_RU + compute == old, (old, compute)
    return compute + n * READ_RU


TDH_APPLY_WORK = from_reads(5_000, 4_500)


# Rule version 6's prices (1.14, 5.4). Every operation and step rule
# version 5 runs keeps its price. Each operation rule version 6 opens is
# re-derived from its reads, each present read at READ_RU and each absent
# one at ABSENT_RU, the envelope's included, plus its compute, which until
# the calibrated run measures it is the [L] figure of the 9 November basis
# [NEXT: each row's compute from the calibrated run].
# The envelope's worst reads, by who signs: a wallet of p (IdentityImport,
# Principal, the signer's AddressBinding and p's Balance present;
# AccountPolicy, the Nonce and the signer's Receivable absent); a session
# key (its SessionKey and Capability present in place of the binding, and
# no Receivable); principal zero (the address's Balance and IdentityImport
# present, the Nonce and the Receivable absent).
V6_ENVELOPE = {"wallet": reads(4, 3), "session": reads(5, 2),
               "zero": reads(2, 2)}
assert V6_ENVELOPE == {"wallet": 22_000, "session": 23_300, "zero": 12_200}
# opType: (who may sign, its own present and absent reads, its compute)
V6_OPS = {
    0x0101: (("zero",), 2, 6, 27_300),           # IDENTITY_CREATE, native
    0x0102: (("wallet", "session"), 1, 0, 10_300),   # PROFILE_REPLACE
    0x0103: (("wallet",), 1, 1, 15_700),             # HANDLE_CLAIM
    0x0201: (("wallet", "session"), 1, 0, 10_300),   # NONCE_SKIP
    0x0301: (("wallet",), 0, 7, 18_200),             # CAPABILITY_GRANT
    0x0303: (("wallet", "session"), 2, 0, 15_700),   # CAPABILITY_REVOKE
    0x0701: (("wallet", "session"), 4, 5, 21_500),   # RATING_SET
    0x010F: (("wallet",), 2, 4, 13_300),             # IDENTITY_JOIN
    0x0110: (("wallet",), 4, 0, 20_000),             # IDENTITY_REMOVE
    0x0120: (("zero", "wallet"), 0, 1, 10_300),      # DELEGATION_SET
    0x0121: (("zero", "wallet"), 2, 0, 10_300),      # DELEGATION_REVOKE
}


# The award pair, principal zero alone (1.14): its own reads, without the
# envelope's IdentityImport, which it never reads. AWARD_DELIVERY_SET:
# the address's Balance, AwardDelivery and CLAIMABLE balance present, the
# Nonce and Receivable absent; AWARD_CLAIM: AwardDelivery and the
# CLAIMABLE balance, which pays its fee, present, the Nonce and Receivable
# absent; compute 10,300 each
V6_AWARD = {0x0904: (3, 2, 10_300), 0x0905: (2, 2, 10_300)}
V6_AWARD_AUTO = 1_000           # AWARD_DELIVERY_SET to AUTO, claimable > 0


def v6_op_work(op):
    """An operation's opWork under rule version 6: its worst envelope, its
    own reads and its compute. BALANCE_TRANSFER keeps rule version 1's:
    its 9 present and 6 absent reads cover a principal's transfer too."""
    if op == 0x0901:
        return TRANSFER_OPWORK
    if op in V6_AWARD:
        present, absent, compute = V6_AWARD[op]
        return reads(present, absent) + compute
    who, present, absent, compute = V6_OPS[op]
    return max(V6_ENVELOPE[w] for w in who) + reads(present, absent) + \
        compute


V6_OP_WORK = {op: v6_op_work(op)
              for op in list(V6_OPS) + list(V6_AWARD) + [0x0901]}
assert V6_OP_WORK == {
    0x0101: 61_300, 0x0102: 37_300, 0x0103: 43_800, 0x0201: 37_300,
    0x0301: 57_000, 0x0303: 46_400, 0x0701: 71_600, 0x010F: 52_300,
    0x0110: 56_800, 0x0120: 34_700, 0x0121: 39_700, 0x0901: 55_300,
    0x0904: 26_200, 0x0905: 22_500}
# RATING_SET's cap reads, and IDENTITY_REMOVE's BoundAt entries when it
# moves the anchor: READ_RU each, at execution; admission counts the most,
# maxWalletsPerIdentity wallets for the cap and 15 entries for the anchor
V6_PER_WALLET = READ_RU
# Rule version 8's handle claims (P61, "Handle claims limited by TDH"):
# HANDLE_CLAIM reads Meta, IdentitySwitch and HandleClaimAt beside rule
# version 6's reads, counted present, the worst; IDENTITY_CREATE reads
# Meta for the boundCycle it now writes. Each is added when the handler
# starts, as every opWork is. The seasoned cap reads, for each entry of
# Principal.wallets, its BoundAt entry (V6_PER_WALLET, the cap's own read)
# and its AddressBinding, once (b) has passed; admission counts
# WALLETS_MAX of them.
V8_OP_WORK = {0x0101: V6_OP_WORK[0x0101] + reads(1),
              0x0103: V6_OP_WORK[0x0103] + reads(3)}
V8_PER_WALLET = V6_PER_WALLET + READ_RU
assert V8_OP_WORK == {0x0101: 65_000, 0x0103: 54_900}
assert V8_PER_WALLET == 7_400
# From the system budget: an import unit reads nothing, so its price is
# its compute [NEXT: measured]; GRANT_END and NAMESPACE_CLEANUP read their
# Capability, SessionKey, Principal and 16 lanes' Nonce records, the most
# they can, with 5,000 of compute; HANDLE_COOLDOWN_END its Handle; the
# rating scan's rater checked and rating reduced (5.6)
V6_IMPORT_UNIT = 1_000
V6_GRANT_END = reads(19) + 5_000
V6_HANDLE_COOLDOWN_END = reads(1) + 5_000
V6_RATER_CHECKED = 14_100
V6_RATING_REDUCED = 40_500
assert (V6_GRANT_END, V6_HANDLE_COOLDOWN_END) == (75_300, 8_700)


# Rule version 10's prices (profile statements, 5.4), by rule version 6's
# method: the worst envelope, a session key's, the operation's own reads
# and its compute, PROFILE_REPLACE's 10,300 on the 9 November basis. They
# are estimates until cost_bench measures the two [NEXT: measured before
# release]. The envelope is rule version 6's with one present read more:
# from rule version 7 (6.3, D196) a wallet's Balance[ADDRESS] pays when
# p's balance falls short of the reservation, the signing wallet's or,
# for a session key, the anchor's. Neither operation reads WavesImport.
# The Statement record is the one read of each; the class check reads it,
# and nothing more.
V10_STATEMENT_ENVELOPE = {w: V6_ENVELOPE[w] + READ_RU for w in ("wallet", "session")}
assert V10_STATEMENT_ENVELOPE == {"wallet": 25_700, "session": 27_000}
V10_STATEMENT_OPS = {
    0x0131: (("wallet", "session"), 1, 0, 10_300),  # PROFILE_STATEMENT_SET
    0x0132: (("wallet", "session"), 1, 0, 10_300),  # PROFILE_STATEMENT_REMOVE
}
V10_STATEMENT_OP_WORK = {op: max(V10_STATEMENT_ENVELOPE[w] for w in who) + reads(p, a) + c
               for op, (who, p, a, c) in V10_STATEMENT_OPS.items()}
assert V10_STATEMENT_OP_WORK == {0x0131: 41_000, 0x0132: 41_000}


# Rule version 10's prices (1.17, 5.4). The AI row changes no other price
# (5.4 names the sections that do). PROVIDER_REGISTER, PROVIDER_UPDATE and
# SERVING_GRANT are priced as rule version 6 prices its operations: each
# present read at READ_RU and each absent one at ABSENT_RU, the envelope's
# included, plus a compute term, an [E] figure taken from a rule version 6
# row until cost_bench measures it [NEXT: the measured figures]. The
# envelope's reads for principal zero: the address's Balance present, the
# Nonce and the Receivable absent, as 5.4's rows for principal zero price
# them even for a wallet that has signed before.
V10_ENVELOPE_ZERO = reads(1, 2)
assert V10_ENVELOPE_ZERO == 8_500
# opType: (its own present and absent reads, its compute [E]).
# PROVIDER_REGISTER reads Provider (absent), NumberCounter for kind 11
# (present) and IdToNumber (absent), with CAPABILITY_GRANT's compute for a
# record and its numbers; PROVIDER_UPDATE and SERVING_GRANT read Provider
# (present), with PROFILE_REPLACE's compute for one record rewritten,
# which for SERVING_GRANT also covers hashing the typed data.
V10_OPS = {0x1004: (1, 2, V6_OPS[0x0301][3]),
           0x1005: (1, 0, V6_OPS[0x0102][3]),
           0x1009: (1, 0, V6_OPS[0x0102][3])}
V10_OP_WORK = {op: V10_ENVELOPE_ZERO + reads(p, a) + c
               for op, (p, a, c) in V10_OPS.items()}
assert V10_OP_WORK == {0x1004: 35_200, 0x1005: 22_500, 0x1009: 22_500}
# SERVING_GRANT's further terms, each added at the point 1.17 names: a
# listed key's decoding, re-encoding, [8]A and ServingKey struct hash [E],
# at the start; a recovery at check 4 and a proof at check 7, sigWork's
# two figures [E]; each listed key's ServingKeyOwner read at check 5,
# priced present whether or not it finds a record; each retired key's
# ServingKey read at its write.
V10_GRANT_PER_KEY = 6_000
V10_GRANT_RECOVERY = 90_000
V10_GRANT_PROOF = 20_000
V10_GRANT_OWNER_READ = READ_RU
V10_GRANT_RETIRE_READ = READ_RU
# The signed form's anchor: RandaoMix[anchorEpoch], one exact-key read of
# the registration tree, priced present, at check 1 after the anchor's
# first two tests
V10_GRANT_ANCHOR_READ = READ_RU
# Rule version 12 (ai12.py): the signed form's read of its account's
# AccountPolicy at check 4, priced present whether or not it finds a
# record, before the read; none when the poster is the account, whose
# record step 8 has read
V12_GRANT_POLICY_READ = READ_RU


# Rule version 12's prices (the model list, 5.4), 6529 AI's part A figures.
# Every operation and step rule version 11 runs keeps its price.
# MODEL_REGISTER and MODEL_WITHDRAW are priced as rule version 10's three
# are: the envelope's reads for principal zero, each of their own reads at
# READ_RU, all present, the state at its worst, and compute 10,300
# [E], part A's estimate and PROFILE_REPLACE's figure, below 1.17's
# 18,200 for a record and its numbers, which cost_bench measures.
# MODEL_REGISTER reads ModelEntry at modelId and at baseModelId,
# IdToNumber and NumberCounter for kind 13; MODEL_WITHDRAW reads
# ModelEntry. Neither adds anything after its start.
V12_OPS = {0x1001: (4, 0, V6_OPS[0x0102][3]),
           0x1002: (1, 0, V6_OPS[0x0102][3])}
V12_OP_WORK = {op: V10_ENVELOPE_ZERO + reads(p, a) + c
               for op, (p, a, c) in V12_OPS.items()}
assert V12_OP_WORK == {0x1001: 33_600, 0x1002: 22_500}
