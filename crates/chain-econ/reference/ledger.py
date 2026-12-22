#!/usr/bin/env python3
"""A second implementation of chain-econ's arithmetic: the award vesting
specification, P34 §4.2 and §4.4, P61 §3.2's FeeResource and its checks of
one resource, and P61's "Settled for sections 5 to 7", in plain Python
integers, with its own release, largest-remainder
split, FeeMarket step and field-13 bytes. The refusal names, the order of the
checks and the case layout are the vector format's, which the Rust
replayer defines too; this file shares those, not the arithmetic.

The settle refuses buckets of one account whose incident steps differ
(an incident is its account's), and credits a bucket's rewardTo as P61
1.10 credits a transfer: a bound address's releases and fees reach its
principal. In the chain, that crediting is chain-exec's, not chain-econ's.

A settle can run in chunks across blocks (P61 5.1): with `chunk`, it
becomes due, fixing Q and each bucket's shares, and its first chunk runs;
SETTLE_CHUNK runs the next. Each chunk settles its buckets as it finds
them. A case that does names SettleUnderWay. Meta passes through.

Settlement visits accounts in list order. For each account it visits the
key buckets first, then the account's own bucket. Section 7.5 defines
how a bucket folds into its destination, recorded in foldTo. This can
happen when the account no longer names a key and lastDay has passed,
or when a payout from the account's own bucket goes to another account.
If an incident reaches step
2 or 3, the bucket forfeits to FORFEIT_POOL first
(7.4 and 7.6). Its U and fees then move to a later bucket without
writing a record. The model takes votes in block order, one key
once a slot. A case that names AwardDelivery gives each account's award
mode in the chain's form (P61 1.13). Only CLAIM entries carry
{account, mode}. In either mode, the account's claimable amount
is its Balance of holder kind
27 with the account as holder. There is no CLAIM_POOL; a claimable is a
balance like any other, so the sum of every balance is the issued total
as it is. A settled bucket's payout follows the mode of the account it
reaches, joining its claimable in CLAIM, and an own bucket in AUTO pays
its account's claimable too. A state in the old form, a CLAIM_POOL
balance or an AwardDelivery with a claimable, is refused. A case's
records compare family by family in any order. When a settle
becomes due it proves each address it pays as rewardTo, bound or not, so
a case that names Receivable lists it after, as the Lean model's settle
does. The spec settles it: the settle proves
the reward addresses it pays. The proof really comes from P61 section 8,
whose validator authorization proves every address it names, so a
credit to rewardTo never pends under 1.10; proving at due, as here and
in Lean, gives the same result. A credit to a merged principal goes on
to its mergedInto (P61 5.7): a rewardTo that names one, and a bound
address whose principal is one, in each chunk when it runs. Principal,
which gives each principal's mergedInto, null for one that has not
merged, passes through. A starting state is refused when a principal is
listed twice or a mergedInto names a principal with no record, as the
Lean model's runner refuses it, or names a merged principal. Binding
proves no address (P61), so a bound address may have no
Receivable. The next settle's cycle is one past the
last settle's, a settle with no bucket included.

It replays every case in ../vectors/ledger/*.json and ../vectors/
fee-market.json (format 6, with its KEEP and LEAVE fee-due, work and
claim cases and its refused rule sets and blocks) on its own, every case of the Lean model's files in
../vectors/lean/ whose ops are only settles, chunks and block ends, and
every number of CHAIN-SPEC section 6's vectors (P61 6.1-6.5: the base fee
steps, rule changes, field 13, charges, the fee log's terms, coverage,
charges and refunds, the common transactions' fees at the floors, and
the mempool's versions) and of section 7's (the issuance curve, its totals
and the cap; the cuts, their shares and the halves; vesting; the credit
fee and credit counts, a merged recipient's and the incident's second
write; and in each of section 7's logs, v1SettleLog among them, and in
section 1's award delivery logs, under the rule
set its schedule puts in force at each block, when each settle starts
and what it fixes, the walk over the lists unit by unit, each a fold or a
bucket day, the cursor, the block end's fee credits, enrollments and live
FeeShares, the pools and issued, each unit's work less its route reads,
and the VOTES check that makes a block invalid, with each key's award
from this file's own largest-remainder split rather than from the stored
cut; in the award logs besides, each payout by the mode of the account it
reaches, an AUTO account's claimable paid with its own bucket, every
AwardDelivery record and CLAIMABLE balance, each transaction's fee at the floors,
an AWARD_CLAIM's claimed amount, step 9's credit count, its rest and
refund, and the claimables merges, bindings and IDENTITY_CREATE move); checks
each result against the file; and writes replayed.json: the SHA-256 of each
result in canonical JSON (sorted keys, no spaces), and of this file. The crate's test
`python_reference_agrees` checks those hashes, so a case Python disagrees
with, one it never replayed, or an edit to this file that wasn't run,
fails `cargo test`.

    python3 crates/chain-econ/reference/ledger.py
"""

import copy
import hashlib
import importlib.util
import itertools
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
VECTORS = os.path.join(HERE, "..", "vectors")
# CHAIN-SPEC's vectors, as chain-tx pins them (P61 at the release; 7.2's u
# rule is the draft's).
SPEC_VECTORS = os.path.join(HERE, "..", "..", "chain-tx", "vectors", "spec", "chain-spec-vectors.json")


def _load_p28():
    """keccak-256 and H() from P28's own script, for a key bucket's holder
    (section 7)."""
    path = os.path.join(HERE, "..", "..", "chain-tx", "vectors", "p40", "encoding-vectors.py")
    spec = importlib.util.spec_from_file_location("p28_vectors", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


P28 = _load_p28()

DUST = 10 ** 18
DIVISOR = 91
CAP = 21 * 10 ** 27
SLOTS_PER_EPOCH = 8
INCLUSION_EPOCHS = 2
# SystemAccount("FEE_POOL") and SystemAccount("FORFEIT_POOL"), holder kind 11.
FEE_POOL = "0x3be96b3d8f6ad45aba08da7cb4f40a23fa66a5305324d3cb58579db215f11162"
FORFEIT_POOL = "0xdfd4d37e5023f5bca966a2047ec0b502a20b5b9444165e310543a9d58e36f48b"
ASSET = "0x805b35235135136ad5839eac3681ad25542413fad4eb1b6d19e9f491d047872e"
# P61 1.6 (lines 951-968): rule version 1's kinds 2, 3, 4 and
# 11, and [L]'s 1 PRINCIPAL and 27 CLAIMABLE.
OPEN_KINDS = (1, 2, 3, 4, 11, 27)
UNVESTED, FEE_ACCRUAL, SYSTEM = 3, 4, 11
ADDRESS = 2
# 1.13: the modes, and the holder kind of an account's claimable, which
# the ledger cases and section 1's logs read since the reference.
AUTO, CLAIM = 1, 2
CLAIMABLE = 27


class Refused(Exception):
    pass


def release(u):
    """The vesting spec §4 step 2: all of U at or below one coin, else
    ceil(U / 91)."""
    return u if u <= DUST else (u + DIVISOR - 1) // DIVISOR


def largest_remainder(amount, weights, total):
    """amount among [(key, w)] ascending by key and the absent weight
    total - sum(w), by largest remainders; ties to the earlier key, the
    absent weight last. Returns ({key: share > 0}, the absent share)."""
    keys = [k for k, _ in weights]
    if any(a >= b for a, b in zip(keys, keys[1:])):
        raise Refused("NotAscending")
    listed = sum(w for _, w in weights)
    if listed > total:
        raise Refused("WeightsAboveTotal")
    if total == 0:
        return {}, amount
    ws = [w for _, w in weights] + [total - listed]
    floors = [amount * w // total for w in ws]
    order = sorted(range(len(ws)), key=lambda i: (-(amount * ws[i] % total), i))
    for i in order[: amount - sum(floors)]:
        floors[i] += 1
    shares = {k: f for k, f in zip(keys, floors) if f > 0}
    return shares, floors[-1]


class Ledger:
    def __init__(self, state):
        self.bal = {}
        for b in state["Balance"]:
            assert b["asset"] == ASSET and b["holderKind"] in OPEN_KINDS
            assert (b["holderKind"], b["holder"]) != (SYSTEM, OLD_CLAIM_POOL_ID), \
                "a CLAIM_POOL balance, the old form: the claimable amount belongs in a Balance with holder kind 27"
            self.bal[(b["holderKind"], b["holder"])] = int(b["amount"])
        (it,) = state["IssuedTotal"]
        self.issued = int(it["total"])
        self.daily = {(r["cycle"], r["account"]): r for r in state["DailyRecord"]}
        # The cycle the next settle must name, 0 for any.
        self.next_cycle = max((c + 1 for c, _ in self.daily), default=0)
        self.shares = {int(f["slot"]): [int(f["amount"]), int(f["totalWeight"]), int(f["paid"])] for f in state["FeeShare"]}
        # A case that names AddressBinding: a credit to a bound address
        # reaches its principal (P61 1.10). Receivable and Pending pass
        # through; nothing here changes them.
        self.bindings = None
        if "AddressBinding" in state:
            self.bindings = {f: copy.deepcopy(state[f]) for f in ("AddressBinding", "Receivable", "Pending")}
        self.bound = {}
        for a in (self.bindings or {}).get("AddressBinding", []):
            word = "0x" + "0" * 24 + a["address"][2:]
            assert word not in self.bound
            self.bound[word] = a["principalId"]
        # Principal, read only: each principal's mergedInto, null for one
        # that has not merged. Every mergedInto names a principal listed,
        # which has not merged, so one step resolves.
        self.principal = copy.deepcopy(state.get("Principal"))
        listed = [p["principal"] for p in self.principal or []]
        assert len(set(listed)) == len(listed), "a Principal twice"
        self.merged = {p["principal"]: p["mergedInto"] for p in self.principal or [] if p.get("mergedInto") is not None}
        assert set(self.merged.values()) <= set(listed), "a mergedInto that names a principal with no record"
        assert not set(self.merged.values()) & set(self.merged), "a mergedInto that names a merged principal"
        self.meta = state.get("Meta")
        # AwardDelivery (P61 1.13), when the case names it: account to
        # mode, CLAIM's, since no record reads as AUTO and AUTO deletes it.
        # The claimable is the account's CLAIMABLE balance, not a field.
        self.delivery = None
        if "AwardDelivery" in state:
            self.delivery = {}
            for d in state["AwardDelivery"]:
                assert "claimable" not in d, \
                    "an AwardDelivery with a claimable, the old form: since the reference " \
                    "the claimable is a Balance of holder kind 27"
                assert set(d) == {"account", "mode"}, "an AwardDelivery is account and mode"
                assert d["account"] not in self.delivery, "an AwardDelivery twice"
                assert d["mode"] == CLAIM, "an AwardDelivery no rule writes"
                self.delivery[d["account"]] = d["mode"]
        # (cycle, [bucket, ...]) while a settle runs in chunks: each bucket
        # {holder, account, own, folds, to, incident, ia, qa}, its shares
        # fixed when it became due.
        self.settling = None
        self.names_settling = "SettleUnderWay" in state
        assert state.get("SettleUnderWay", []) == [], "a settle under way in a starting state"

    def get(self, kind, holder):
        return self.bal.get((kind, holder), 0)

    def put(self, kind, holder, amount):
        if amount:
            self.bal[(kind, holder)] = amount
        else:
            self.bal.pop((kind, holder), None)

    def json(self):
        return {
            "Balance": [
                {"holderKind": k, "holder": h, "asset": ASSET, "amount": str(v)}
                for (k, h), v in sorted(self.bal.items())
            ],
            "IssuedTotal": [{"asset": ASSET, "total": str(self.issued)}],
            "DailyRecord": [self.daily[k] for k in sorted(self.daily)],
            # A live share with amount 0 and totalWeight 0 has no record.
            # All its fields are zero (P61 sections 4.1 and 7.3).
            "FeeShare": [
                {"slot": str(s), "amount": str(a), "totalWeight": str(w), "paid": str(p)}
                for s, (a, w, p) in sorted(self.shares.items()) if a or w
            ],
            **(self.bindings or {}),
            **({"Principal": self.principal} if self.principal is not None else {}),
            **({"Meta": self.meta} if self.meta is not None else {}),
            **({"AwardDelivery": [{"account": a, "mode": m} for a, m in sorted(self.delivery.items())]}
               if self.delivery is not None else {}),
            **({"SettleUnderWay": [] if self.settling is None else [
                {"cycle": self.settling[0], "buckets": [b["holder"] for b in self.settling[1]]}]}
               if self.names_settling else {}),
        }

    def conserved(self):
        """Every balance, the CLAIMABLE ones among them, adds up to the
        issued total (7.4; 1.13's claimable is a balance like any other),
        and FEE_POOL holds what its shares owe."""
        owed = sum(a - p for a, _, p in self.shares.values())
        return sum(self.bal.values()) == self.issued and self.get(SYSTEM, FEE_POOL) >= owed

    def receiver(self, account):
        """The account a payout of `account`'s buckets reaches (P61 1.13):
        a bound address's principal, and a merged principal's mergedInto."""
        a = self.bound.get(account, account)
        return self.merged.get(a, a)

    def mode(self, account):
        """An account's AwardDelivery mode: AUTO for no record."""
        return (self.delivery or {}).get(account, AUTO)

    # -------------------------------------------------- the block's end

    def block_end(self, op):
        slot = int(op["slot"])
        total = int(op["totalWeight"])
        epoch = lambda s: s // SLOTS_PER_EPOCH
        # The slot's W_s is at most the roster's W, a uint64 (P61 7.2).
        if total > MAX_SLOT_WEIGHT:
            raise Refused("SlotWeight")
        if self.shares and max(self.shares) >= slot:
            raise Refused("SlotOrder")
        # Each vote is a key's, in the block's order (P61 7.3), credited to
        # the holder it names; one key votes at most once for a slot.
        keys = [(int(v["slot"]), v["keyId"]) for v in op["votes"]]
        if len(set(keys)) != len(keys):
            raise Refused("VoteTwice")
        shares = {s: list(f) for s, f in self.shares.items()}
        credits = []
        counted = {}
        for v in op["votes"]:
            vs, w = int(v["slot"]), int(v["weight"])
            # Slot 0 is the anchor's, which no committee holds (7.3).
            if vs == 0:
                raise Refused("VoteSlotZero")
            if not (vs < slot and epoch(slot) <= epoch(vs) + INCLUSION_EPOCHS - 1):
                raise Refused("VoteOutsideWindow")
            if vs in shares:
                a, t, p = shares[vs]
                counted[vs] = counted.get(vs, 0) + w
                if counted[vs] > t:
                    raise Refused("WeightsAboveTotal")
                pay = a * w // t if w else 0
                if p + pay > a:
                    raise Refused("WeightsAboveTotal")
                # A key no authorization names, holder 0, is paid nothing,
                # and its share keeps that part (7.3; the draft).
                if v["holder"] != ZERO:
                    shares[vs][2] = p + pay
                    credits.append((v["holder"], pay))
        shares = {s: f for s, f in shares.items() if not epoch(s) + INCLUSION_EPOCHS <= epoch(slot)}
        pool = self.get(SYSTEM, FEE_POOL) - sum(c for _, c in credits)
        unassigned = pool - sum(a - p for a, _, p in shares.values())
        if unassigned < 0:
            raise Refused("PoolShort")
        shares[slot] = [unassigned, total, 0]
        for acct, pay in credits:
            self.put(FEE_ACCRUAL, acct, self.get(FEE_ACCRUAL, acct) + pay)
        self.put(SYSTEM, FEE_POOL, pool)
        self.shares = shares

    # -------------------------------------------------- the daily settle

    # Rule version 1's ledger (the Lean model's kind v1): every account an
    # address account paid at its own address, no incident, and a key
    # bucket's fold into the bucket its foldTo names.
    v1 = False

    def settle(self, body):
        """REWARD_AND_FEE_SETTLE over buckets (an account's own, and a key's
        with a route of its own): the day's awards are split over the
        validator keys, ties by keyId, and each key's share goes to its
        bucket. With `chunk` the settle becomes due and its first chunk
        runs; without, it runs whole. Under rule version 1 a bucket pays its
        account's own address, carries no incident, and folds where its
        foldTo says."""
        if self.settling is not None:
            raise Refused("SettleUnderWay")
        cycle = body["cycle"]
        buckets = []
        for b in body["buckets"]:
            if self.v1 and b["rewardTo"] != {"holderKind": 2, "holder": b["account"]}:
                raise Refused("RewardToKind")
            if b["rewardTo"]["holderKind"] not in (1, 2):
                raise Refused("RewardToKind")
            if b["incident"] not in ((0,) if self.v1 else (0, 1, 2, 3)):
                raise Refused("IncidentStep")
            buckets.append(b)
        # An incident is its account's: every bucket of one account carries
        # the same step. A bucket that names no account is its own.
        step = {}
        for b in buckets:
            if step.setdefault(b.get("account", b["holder"]), b["incident"]) != b["incident"]:
                raise Refused("IncidentMismatch")
        listed = {b["holder"] for b in buckets}
        for (k, h) in self.bal:
            if k in (UNVESTED, FEE_ACCRUAL) and h not in listed:
                raise Refused("UnsettledAccount")
        bps = body["proposerShareBps"]
        if bps > 10_000:
            raise Refused("InvalidShare")
        ids = [b["holder"] for b in buckets]
        keys = body["keys"]
        key_ids = [k["keyId"] for k in keys]
        # The walk (P61 7.5): each account's key buckets together and then
        # its own (validatorKeyId zero or absent, held by the account),
        # last; no bucket twice. The runner refuses a bucket whose key and
        # holder disagree.
        info = {}
        done, open_, seen = set(), None, set()
        walk_ok = True
        for b in buckets:
            key = b.get("validatorKeyId", ZERO)
            account = b.get("account", b["holder"])
            assert (key == ZERO) == (b["holder"] == account), "validatorKeyId disagrees with holder"
            if b["holder"] in seen or account in done or (open_ is not None and open_ != account):
                walk_ok = False
            seen.add(b["holder"])
            open_ = account
            if key == ZERO:
                done.add(account)
                open_ = None
            info[b["holder"]] = {"account": account, "key": key, "lastDay": b.get("lastDay", 0),
                                 "foldTo": b.get("foldTo") if b.get("foldTo") not in (None, ZERO) else None}
        if not walk_ok or open_ is not None:
            raise Refused("WalkOrder")

        def folds(b):
            """7.5's fold: it names a bucket other than itself, and is an
            own bucket or a key bucket whose lastDay is below the day."""
            i = info[b["holder"]]
            return i["foldTo"] not in (None, b["holder"]) and (i["key"] == ZERO or i["lastDay"] < cycle)
        # Section 7.5 always chooses a bucket later in the walk.
        # These are the destinations for a
        # fold: a key bucket (a, K) into a's own bucket, whoever names K now
        # (vector foldTheft), or [L] into the bucket of K under the account
        # a's payouts reach (a binding or merge's link); an own bucket into
        # the own bucket of the account its payout reaches, and it folds
        # exactly when that is another account.
        if not self.v1:
            for n, b in enumerate(buckets):
                i = info[b["holder"]]
                r = self.receiver(i["account"])
                link = r if r != i["account"] else None
                if i["key"] == ZERO and i["foldTo"] != link:
                    raise Refused("FoldTarget")
                if not folds(b):
                    continue
                if i["foldTo"] not in ids[n + 1:]:
                    raise Refused("FoldTarget")
                d = info[i["foldTo"]]
                own = d["key"] == ZERO and d["account"] == i["account"]
                if i["key"] != ZERO:
                    ok = own or (link is not None and d["account"] == link and d["key"] == i["key"])
                else:
                    ok = link is not None and d["key"] == ZERO and d["account"] == link
                if not ok:
                    raise Refused("FoldTarget")
        # Rule version 1: an own bucket never folds (no bindings, no
        # merges); a key bucket's fold may land in a bucket this settle does
        # not list, which holds it until the next settle lists it.
        if self.v1 and any("foldTo" in b and info[b["holder"]]["key"] == ZERO for b in buckets):
            raise Refused("FoldTarget")
        if any(x >= y for x, y in zip(key_ids, key_ids[1:])):
            raise Refused("NotAscending")
        pw = {k["keyId"]: int(k["proposerWeight"]) for k in keys}
        vw = {k["keyId"]: int(k["voterWeight"]) for k in keys}
        bucket_of = {k["keyId"]: k["bucket"] for k in keys}
        for k in key_ids:
            # Its own key bucket, dated to the day: not the own bucket, not
            # another key's, not one that folds.
            b = info.get(bucket_of[k])
            if b is None or b["key"] != k or b["lastDay"] < cycle:
                raise Refused("UnknownBucket")
            if pw[k] == 0 and vw[k] == 0:
                raise Refused("NothingToSettle")
        pt, vt = int(body["proposerTotal"]), int(body["voterTotal"])
        if sum(pw.values()) > pt or sum(vw.values()) > vt:
            raise Refused("WeightsAboveTotal")
        incident = {b["holder"]: b["incident"] for b in buckets}
        # 1. Q from the forfeit pool as it is now, before any forfeit
        #    enters it.
        q = release(self.get(SYSTEM, FORFEIT_POOL))
        # 2. Issuance to the cap, both cut into halves, each half split by
        #    largest remainders over the keys whose account has no incident.
        #    Each bucket's shares of the issuance (ia) and of Q (qa) are
        #    fixed now; what no key earns is not issued, or stays in P.
        d = min(int(body["issuance"]), CAP - self.issued) if self.issued < CAP else 0
        dp, qp = d * bps // 10_000, q * bps // 10_000
        earning = [k for k in key_ids if incident[bucket_of[k]] == 0]
        ia = {i: 0 for i in ids}
        qa = {i: 0 for i in ids}
        for dh, qh, weight, total in ((dp, qp, pw, pt), (d - dp, q - qp, vw, vt)):
            ws = [(k, weight[k]) for k in earning]
            for amount, to in ((dh, ia), (qh, qa)):
                got, _ = largest_remainder(amount, ws, total)
                for k, x in got.items():
                    to[bucket_of[k]] += x
        # Every ended day's settle is due (P61 5.1), so once a cycle is
        # settled the next settle is the cycle after it, a settle with no
        # bucket included.
        if self.next_cycle and cycle != self.next_cycle:
            raise Refused("CycleOrder")
        run = [{"holder": b["holder"], "account": info[b["holder"]]["account"],
                "own": info[b["holder"]]["key"] == ZERO,
                "folds": ("foldTo" in b) if self.v1 else folds(b),
                # Rule version 1 has no link, so 7.5 folds a key bucket into
                # its account's own bucket, whatever bucket the stale v1
                # file's foldTo names (V1_DIFFERS).
                "into": info[b["holder"]]["account"] if self.v1 else b.get("foldTo"),
                "to": (b["rewardTo"]["holderKind"], b["rewardTo"]["holder"]),
                "incident": b["incident"], "ia": ia[b["holder"]], "qa": qa[b["holder"]]} for b in buckets]
        # 3. The buckets: all at once, or the first chunk, the op refused
        #    whole if that chunk is.
        after = copy.deepcopy(self)
        after.next_cycle = cycle + 1
        if after.bindings is not None:
            for b in run:
                kind, word = b["to"]
                entry = {"address": "0x" + word[26:]}
                if kind == 2 and entry not in after.bindings["Receivable"]:
                    after.bindings["Receivable"].append(entry)
        after.settling = (cycle, run)
        if self.v1:
            assert "chunk" in body, "REWARD_AND_FEE_SETTLE always carries chunk"
        after.chunk(body.get("chunk", max(len(run), 1)))
        self.__dict__.update(after.__dict__)

    def chunk(self, k):
        """SETTLE_CHUNK: the next k buckets of the settle under way, each
        with its U and accrued fees as they are now and its fixed shares as
        its award; its forfeit enters P, then the chunk's shares of Q leave
        P, and its issuance shares are issued."""
        if self.settling is None:
            raise Refused("NoSettleUnderWay")
        if k == 0:
            raise Refused("EmptyChunk")
        cycle, run = self.settling
        part = run[:k]
        pool = self.get(SYSTEM, FORFEIT_POOL)
        ia = sum(b["ia"] for b in part)
        qa = sum(b["qa"] for b in part)
        if qa > pool or self.issued + ia > CAP or any(b["to"][0] not in (1, 2) for b in part):
            raise Refused("ChunkUnbacked")
        for b in part:
            i = b["holder"]
            u, fees = self.get(UNVESTED, i), self.get(FEE_ACCRUAL, i)
            if b["folds"]:
                # A bucket folds into the bucket its foldTo names and writes
                # no record (P61 7.5). A step 2 or 3 incident forfeits its U
                # first, to P alone (7.4, 7.6). What moves settles with that
                # bucket: the same day, the walk reaching it later; under
                # rule version 1 at the next settle when the walk has passed
                # it.
                forfeited = u if b["incident"] in (2, 3) else 0
                pool += forfeited
                for kind, x in ((UNVESTED, u - forfeited), (FEE_ACCRUAL, fees)):
                    self.put(kind, i, 0)
                    self.put(kind, b["into"], self.get(kind, b["into"]) + x)
                continue
            forfeited = u if b["incident"] in (2, 3) else 0
            left = u - forfeited
            rel = release(left)
            award = b["ia"] + b["qa"]
            pool += forfeited
            self.put(UNVESTED, i, left - rel + award)
            self.put(FEE_ACCRUAL, i, 0)
            # The payout (P61 1.13): an own bucket in AUTO adds its account's
            # claimable, whose CLAIMABLE balance goes; then in CLAIM the
            # payout joins the CLAIMABLE balance of the account it reaches,
            # and in AUTO it goes to rewardTo.
            pay = rel + fees
            if b["own"] and self.mode(b["account"]) == AUTO:
                pay += self.get(CLAIMABLE, b["account"])
                self.put(CLAIMABLE, b["account"], 0)
            reaches = self.receiver(b["account"])
            if pay and self.mode(reaches) == CLAIM:
                self.put(CLAIMABLE, reaches, self.get(CLAIMABLE, reaches) + pay)
            elif pay:
                to = b["to"]
                if to[0] == 2 and to[1] in self.bound:
                    to = (1, self.bound[to[1]])
                if to[0] == 1 and to[1] in self.merged:
                    to = (1, self.merged[to[1]])
                self.put(*to, self.get(*to) + pay)
            self.daily[(cycle, i)] = {
                "cycle": cycle, "account": i, "award": str(award), "released": str(rel),
                "fees": str(fees), "forfeited": str(forfeited), "unvested": str(left - rel + award),
            }
        self.put(SYSTEM, FORFEIT_POOL, pool - qa)
        self.issued += ia
        self.settling = (cycle, run[k:]) if len(run) > k else None

    def apply(self, op):
        if op["op"] == "blockEnd":
            self.block_end(op)
        elif op["op"] == "system" and op["body"]["type"] == "REWARD_AND_FEE_SETTLE":
            self.settle(op["body"])
        elif op["op"] == "system" and op["body"]["type"] == "SETTLE_CHUNK":
            self.chunk(op["body"]["buckets"])
        else:
            raise ValueError(op["op"])


# ------------------------------------------------------------ fee market

def next_base_fee(r, base_fee, used, slots):
    """P61 6.2's update for one resource, T from the block's own slots. No
    base fee is above the cap."""
    assert 0 < slots and used <= r["maxPerBlock"] and base_fee <= CAP
    t = min(r["targetPerSlot"] * slots, r["maxPerBlock"])
    den = r["changeDenominator"]
    if used > t:
        return min(base_fee + max(1, base_fee * (used - t) // (t * den)), CAP)
    return max(r["minBaseFee"], base_fee - base_fee * (t - used) // (t * den))


def fee_terms(b1, b2, tx_len, max_work, max_fee, tip, payer_balance=None, bound=None):
    """P61 6.3: worst, reserve and whether a fee is due. bound: a KEEP or
    LEAVE's step-9 work bound; its fee is due only when the payer holds
    tx_len x b1 + bound x b2, and otherwise it reserves nothing."""
    worst = tx_len * b1 + max_work * b2
    due = bound is None or payer_balance >= tx_len * b1 + bound * b2
    return worst, (min(max_fee, worst + max_work * tip) if due else 0), due


def coverage_faults(worst, reserve, due, max_fee, payer_balance, budget_left):
    """Step 9's fee coverage checks 2 to 4, each run on its own, as
    [(check, code, detail)]; none for a KEEP or LEAVE due no fee."""
    if not due:
        return []
    out = []
    if max_fee < worst:
        out.append((2, 0x0305, (0x100 + 13) << 16))
    if payer_balance < reserve:
        out.append((3, 0x0305, 0))
    if budget_left is not None and budget_left < reserve:
        out.append((4, 0x0305, (0x100 + 5) << 16))
    return out


def coverage(worst, reserve, due, max_fee, payer_balance, budget_left):
    """Step 9's fee coverage in 6.3's order: the first failing check's
    (code, detail), (0, 0) when it passes."""
    f = coverage_faults(worst, reserve, due, max_fee, payer_balance, budget_left)
    return f[0][1:] if f else (0, 0)


def charge(b1, b2, tx_len, ru_used, max_fee, tip, reserve):
    """6.3's charge after the handler, with 1 <= ruUsed <= maxWork."""
    base = tx_len * b1 + ru_used * b2
    room = (max_fee - base) // ru_used
    t = ru_used * min(tip, room)
    assert base + t <= reserve
    return {"base": base, "tipRoom": room, "tip": t, "charge": base + t, "refund": reserve - base - t}


def resource(j):
    """A FeeResource from its 37 CE bytes, checked against the JSON fields."""
    b = bytes.fromhex(j["encoded"][2:])
    assert len(b) == 37
    r = {
        "kind": b[0], "sectionId": int.from_bytes(b[1:3], "big"),
        "targetPerSlot": int.from_bytes(b[3:11], "big"), "maxPerBlock": int.from_bytes(b[11:19], "big"),
        "minBaseFee": int.from_bytes(b[19:35], "big"), "changeDenominator": int.from_bytes(b[35:37], "big"),
    }
    assert r == {k: int(j[k]) for k in r}, j
    return r


def valid(r):
    return (r["kind"] in (1, 2) and 0 < r["targetPerSlot"] <= r["maxPerBlock"] <= 2 * r["targetPerSlot"]
            and 0 < r["minBaseFee"] <= CAP and r["changeDenominator"] > 0)


def resource_refusal(r):
    """P61 3.2's rules for one fee resource, in chain-econ's order: the
    first one it breaks, as chain-econ's error prints, or None."""
    if r["kind"] not in (1, 2):
        return 'InvalidRules("a kind rule version 1 does not define")'
    if not 0 < r["targetPerSlot"] <= r["maxPerBlock"]:
        return 'InvalidRules("targetPerSlot not in 1..=maxPerBlock")'
    if r["maxPerBlock"] > 2 * r["targetPerSlot"]:
        return 'InvalidRules("maxPerBlock above twice targetPerSlot")'
    if not 0 < r["minBaseFee"] <= CAP:
        return 'InvalidRules("minBaseFee not in 1..=the supply cap")'
    if r["changeDenominator"] == 0:
        return 'InvalidRules("changeDenominator zero")'
    return None


def rules_refusal(rules):
    """P61 3.2's rules for a rule set's fee resources together, [(id, r)]
    as listed, in chain-econ's order (format 6): the first one broken, or
    None."""
    if len(rules) > 8:
        return 'InvalidRules("more than 8 resources")'
    if any(a[0] >= b[0] for a, b in zip(rules, rules[1:])):
        return "NotAscending"
    for i, (rid, r) in enumerate(rules):
        if not 1 <= rid <= 239:
            return 'InvalidRules("an id outside 1..=239")'
        why = resource_refusal(r)
        if why:
            return why
        if any((p["kind"], p["sectionId"]) == (r["kind"], r["sectionId"]) for _, p in rules[:i]):
            return 'InvalidRules("two resources of one kind for one section")'
    for kind in (1, 2):
        if not any((r["kind"], r["sectionId"]) == (kind, 6) for _, r in rules):
            return 'InvalidRules("section 6 needs a bytes and an RU resource")'
    return None


def fee_market_after(rules, header, slots):
    """The FeeMarket record a block writes at its end, under the rule set
    it ran under, from its field 13 ({resource: (used, baseFee)}, one entry
    per resource of that rule set) and its own slots since its parent."""
    assert sorted(header) == [rid for rid, _ in rules]
    return {rid: next_base_fee(r, header[rid][1], header[rid][0], slots) for rid, r in rules}


def base_fees(rules, record):
    """A block's base fees under its rule set from the record its parent
    wrote: a resource with no record starts at its floor, a raised floor
    applies at once, a record the rules don't price goes."""
    return [(rid, max(record[rid], r["minBaseFee"]) if rid in record else r["minBaseFee"]) for rid, r in rules]


def fee_case(c, rules, parent_rules):
    if c["kind"] == "market":
        parent = {u["resource"]: (int(u["used"]), int(u["baseFee"])) for u in c["parent"]}
        record = fee_market_after(parent_rules, parent, int(c["parentSlots"]))
        out = []
        for b in c["blocks"]:
            fees = base_fees(rules, record)
            used = {u["resource"]: int(u["used"]) for u in b["used"]}
            # Format 6: a use above a resource's maximum refuses the block,
            # which ends the case.
            over = next((rid for rid, r in rules if used.get(rid, 0) > r["maxPerBlock"]), None)
            if over is not None:
                out.append({"baseFees": [[rid, str(f)] for rid, f in fees], "refused": f"OverMaximum({over})"})
                break
            header = [(rid, used.get(rid, 0), fee) for rid, fee in fees]
            ce = len(header).to_bytes(4, "big") + b"".join(
                bytes([rid]) + u.to_bytes(8, "big") + f.to_bytes(16, "big") for rid, u, f in header)
            record = fee_market_after(rules, {rid: (u, f) for rid, u, f in header}, int(b["slots"]))
            out.append({"baseFees": [[rid, str(f)] for rid, f in fees], "resourcesCe": "0x" + ce.hex(),
                        "feeMarket": [[rid, str(f)] for rid, f in sorted(record.items())]})
        return out
    if c["kind"] == "charge":
        fees = {f["resource"]: int(f["baseFee"]) for f in c["baseFees"]}
        b1, b2 = fees[1], fees[2]
        n, mw, ru = int(c["txBytes"]), int(c["maxWork"]), int(c["ruUsed"])
        max_fee, tip = int(c["maxFee"]), int(c["tipPerRU"])
        worst, reserve, _ = fee_terms(b1, b2, n, mw, max_fee, tip)
        code, detail = coverage(worst, reserve, True, max_fee, reserve, None)
        if code:
            return {"worst": str(worst), "refused": {"code": code, "detail": detail}}
        x = charge(b1, b2, n, ru, max_fee, tip, reserve)
        return {"worst": str(worst), "reserve": str(reserve), **{k: str(v) for k, v in x.items()}}
    if c["kind"] == "resource":
        return {"valid": valid(resource(c["resource"]))}
    if c["kind"] == "due":
        # A KEEP or LEAVE: its fee is due only when the payer holds
        # txBytes x b1 + bound x b2 (6.3, 5.7).
        fees = {f["resource"]: int(f["baseFee"]) for f in c["baseFees"]}
        bound = bound_from_parts(c["bound"])
        worst, reserve, due = fee_terms(fees[1], fees[2], int(c["txBytes"]), int(c["maxWork"]), int(c["maxFee"]),
                                        int(c["tipPerRU"]), int(c["payerBalance"]), bound)
        due_at = int(c["txBytes"]) * fees[1] + bound * fees[2]
        return {"bound": str(bound), "dueAt": str(due_at), "due": due, "worst": str(worst), "reserve": str(reserve)}
    if c["kind"] == "work":
        state = int(c["envelopeStateBytes"]) + int(c["stateBytes"])
        ru = int(c["opWork"]) + int(c["sigWork"]) + state * int(c["stateRuPerByte"])
        return {"ruUsed": str(ru), "bound": str(bound_from_parts(c["bound"]))}
    if c["kind"] == "claim":
        # 1.13's claim table: the payout at its most for maxCredits.
        p = c["prices"]
        k = min(int(c["maxCredits"]), int(c["maxPayoutCredits"]))
        ceiling = int(p["recipientsCeiling"])
        routes = min(1 + ceiling, 1 + k) * (int(p["routeRead"]) + int(p["perRecipient"]) * 2 * ceiling)
        credits = (k + 1) * int(p["credit"]) + min(k, int(c["maxPendingPerSender"])) * int(p["creditPends"])
        work = int(p["start"]) + routes + credits
        least = work + int(c["sigWork"]) + int(c["envelopeWorstBytes"]) * int(c["stateRuPerByte"])
        fees = {f["resource"]: int(f["baseFee"]) for f in c["baseFees"]}
        return {"admissionOpWork": str(work), "leastMaxWork": str(least),
                "reserve": str(int(c["txBytes"]) * fees[1] + least * fees[2])}
    raise ValueError(c["kind"])


def bound_from_parts(b):
    """5.4's work bound: admission opWork + sigWork + (236 + the handler's
    bytes) x stateRuPerByte + the policy read."""
    state = (int(b["envelopeWorstBytes"]) + int(b["handlerBytes"])) * int(b["stateRuPerByte"])
    return int(b["admissionOpWork"]) + int(b["sigWork"]) + state + int(b["policyRead"])


# ------------------------------------------------- CHAIN-SPEC section 6

def spec_resource(j):
    return {k: int(j[k]) for k in ("kind", "sectionId", "targetPerSlot", "maxPerBlock", "minBaseFee",
                                   "changeDenominator")}


def market_records(records):
    """FeeMarket records: key 0x0A05 || uint8 id, value 0x0A05 0001 ||
    uint128 baseFee."""
    out = {}
    for r in records:
        k, val = bytes.fromhex(r["stateKey"][2:]), bytes.fromhex(r["valueBytes"][2:])
        assert k[:2] == b"\x0a\x05" and len(k) == 3 and val[:4] == b"\x0a\x05\x00\x01" and len(val) == 20
        out[k[2]] = int.from_bytes(val[4:], "big")
    return out


def field13_ce(entries):
    return "0x" + (len(entries).to_bytes(4, "big") + b"".join(
        bytes([rid]) + u.to_bytes(8, "big") + f.to_bytes(16, "big") for rid, u, f in entries)).hex()


def pairs(d):
    return [[rid, str(n)] for rid, n in sorted(d.items())]


def capability_fee_budget(value):
    """A Capability value's FEE budget (kind 4), (limit, spent): after the
    schema header, uint32 version, bytes32 grantor, uint8 granteeKind,
    bytes32 grantee, set<uint16> ops, uint16 flags, list<Scope> scopes,
    then list<GrantBudget> budgets of (uint8 kind, bytes32 assetId, uint128
    limit, uint128 spent)."""
    u32 = lambda i: int.from_bytes(value[i:i + 4], "big")
    i = 4 + 4 + 32 + 1 + 32
    i += 4 + 2 * u32(i)
    i += 2
    i += 4 + 34 * u32(i)
    n = u32(i)
    i += 4
    for k in range(n):
        b = i + 65 * k
        if value[b] == 4:
            return int.from_bytes(value[b + 33:b + 49], "big"), int.from_bytes(value[b + 49:b + 65], "big")
    return None


def log_step(s, v1, records):
    """One step of a fee log (feeLog, mixedBlock, keepLeaveDue): the
    terms, step 9's fee coverage and block budget, and the charge of one
    admitted; then its changes go into records. A session key's FEE
    budget is its grant's, the Capability record whose id the signed
    transaction names, as the steps before left it."""
    raw = bytes.fromhex(s["signedTx"][2:])
    op = int(s["opType"], 16)
    b1, b2 = s["baseFees"]
    bound = s["workBound"] if op in (0x010D, 0x010E) else None
    worst, reserve, due = fee_terms(b1, b2, len(raw), s["maxWork"], s["maxFee"], s["tipPerRU"],
                                    s["payerBalance"], bound)
    grant = [val for k, val in records.items() if k[:2] == b"\x03\x01" and k[2:] in raw]
    budget = capability_fee_budget(grant[0]) if grant else None
    code, detail = coverage(worst, reserve, due, s["maxFee"], s["payerBalance"],
                            budget[0] - budget[1] if budget else None)
    if not code and s["ruSoFar"] + s["maxWork"] > dict(v1)[2]["maxPerBlock"]:
        code, detail = 0x030B, (0x100 + 14) << 16
    got = {"worst": str(worst), "reserve": str(reserve), "feeDue": due, "code": "0x%04X" % code,
           "detail": detail}
    want = {"worst": str(s["worst"]), "reserve": str(s["reserve"]), "feeDue": s["feeDue"], "code": s["code"],
            "detail": s["detail"]}
    if not code:
        ru = s["maxWork"] if s["handlerCode"] == "0x1009" else s["ruUsed"]
        x = charge(b1, b2, len(raw), ru, s["maxFee"], s["tipPerRU"], reserve) if due else \
            {"base": 0, "tipRoom": 0, "tip": 0, "charge": 0, "refund": 0}
        got.update({"base": str(x["base"]), "tipRoom": str(x["tipRoom"]), "tip": str(x["tip"]),
                    "feePaid": str(x["charge"]), "refund": str(x["refund"])})
        want.update({k: str(s[k]) for k in ("base", "tipRoom", "tip", "feePaid", "refund")})
        for ch in s["changes"]:
            k = bytes.fromhex(ch["stateKey"][2:])
            if ch["after"] is None:
                records.pop(k, None)
            else:
                records[k] = bytes.fromhex(ch["after"][2:])
    return got, want


def record_map(log):
    return {bytes.fromhex(r["stateKey"][2:]): bytes.fromhex(r["valueBytes"][2:]) for r in log["initialRecords"]}


def spec6(six):
    """Every number of vectors.json section "6", from the functions above:
    {item: (result, want)}, both with amounts as decimal strings."""
    out = {}
    v1 = sorted((int(k), spec_resource(r)) for k, r in six["feeResources"].items())
    for i, s in enumerate(six["baseFeeSteps"]):
        r = spec_resource(s["feeResource"])
        gap = s["slotsSinceParent"]
        got = {"target": str(min(r["targetPerSlot"] * gap, r["maxPerBlock"])),
               "next": str(next_base_fee(r, s["baseFee"], s["used"], gap))}
        out[f"baseFeeSteps/{i}"] = (got, {"target": str(s["target"]), "next": str(s["next"])})
    registered = six["ruleChangeSchedule"]["registeredFeeKeys"]
    for i, c in enumerate(six["ruleChanges"]):
        rules = sorted((int(k), spec_resource(r)) for k, r in c["feeResources"].items())
        # 3.3: the rule set's fee resources are the keys its version
        # registers, at most 8.
        assert [rid for rid, _ in rules] == [int(k, 16) - 0x0710 for k in registered[str(c["ruleVersion"])]]
        assert len(rules) <= 8
        gap = c["slotsSinceParent"]
        base = dict(base_fees(rules, market_records(c["feeMarketBefore"])))
        used = {e["resource"]: e["used"] for e in c["field13"]}
        f13 = [(rid, used[rid], base[rid]) for rid, _ in rules]
        after = fee_market_after(rules, {rid: (u, f) for rid, u, f in f13}, gap)
        got = {"baseFees": pairs(base),
               "targets": pairs({rid: min(r["targetPerSlot"] * gap, r["maxPerBlock"]) for rid, r in rules}),
               "field13Ce": field13_ce(f13), "feeMarketAfter": pairs(after),
               "nextBaseFees": pairs(dict(base_fees(rules, after)))}
        want = {"baseFees": pairs({int(k): n for k, n in c["baseFees"].items()}),
                "targets": pairs({int(k): n for k, n in c["targets"].items()}),
                "field13Ce": c["field13Ce"], "feeMarketAfter": pairs(market_records(c["feeMarketAfter"])),
                "nextBaseFees": pairs({int(k): n for k, n in c["nextBaseFees"].items()})}
        out[f"ruleChanges/{i}"] = (got, want)

    def block_field13(x):
        used = {1: sum(x["txItemLengths"]), 2: sum(x["txRuUsed"])}
        base = {int(k): n for k, n in x["baseFees"].items()} if isinstance(x["baseFees"], dict) else \
            dict(base_fees(v1, market_records(x["feeMarketBefore"])))
        f13 = [(rid, used[rid], base[rid]) for rid, _ in v1]
        got = {"used": pairs(used), "field13Ce": field13_ce(f13),
               "feeMarketAfter": pairs(fee_market_after(v1, {rid: (u, f) for rid, u, f in f13}, 1))}
        want = {"used": pairs({int(k): n for k, n in x["used"].items()}), "field13Ce": x["field13Ce"],
                "feeMarketAfter": pairs(market_records(x["feeMarketAfter"]))}
        return got, want
    out["field13"] = block_field13(six["field13"])
    parts = ("worst", "reserve", "base", "tipRoom", "tip", "charge", "refund")
    for i, c in enumerate(six["charges"]):
        worst, reserve, _ = fee_terms(c["b1"], c["b2"], c["txBytes"], c["maxWork"], c["maxFee"], c["tipPerRU"])
        x = charge(c["b1"], c["b2"], c["txBytes"], c["ruUsed"], c["maxFee"], c["tipPerRU"], reserve)
        got = {"worst": str(worst), "reserve": str(reserve), **{k: str(v) for k, v in x.items()}}
        out[f"charges/{i}"] = (got, {k: str(c[k]) for k in parts})
    for name in ("feeLog", "mixedBlock"):
        records = record_map(six[name])
        for i, s in enumerate(six[name]["steps"]):
            out[f"{name}/{i}"] = log_step(s, v1, records)
    out["mixedBlock/field13"] = block_field13(six["mixedBlock"])
    records = {}
    for i, s in enumerate(six["keepLeaveDue"]):
        got, want = log_step(s, v1, records)
        b1, b2 = s["baseFees"]
        got["dueAt"] = str(s["txBytes"] * b1 + s["workBound"] * b2)
        want["dueAt"] = str(s["dueAt"])
        out[f"keepLeaveDue/{i}"] = (got, want)
    for i, c in enumerate(six["coverageOrder"]):
        raw = bytes.fromhex(c["signedTx"][2:])
        b1, b2 = c["baseFees"]
        # A LEAVE's bound is 153,300 at launch for one secp256k1 signer and
        # no policy record (5.4); its payer holds nothing.
        bound = 153_300 if int(c["opType"], 16) == 0x010E else None
        # tipPerRU, the header's last field: the 16 bytes after maxFee and
        # maxWork.
        at = raw.index(c["maxFee"].to_bytes(16, "big") + c["maxWork"].to_bytes(8, "big")) + 24
        tip = int.from_bytes(raw[at:at + 16], "big")
        worst, reserve, due = fee_terms(b1, b2, len(raw), c["maxWork"], c["maxFee"], tip, c["payerBalance"], bound)
        faults = coverage_faults(worst, reserve, due, c["maxFee"], c["payerBalance"],
                                 None if c["budgetLeft"] is None else int(c["budgetLeft"]))
        got = {"worst": str(worst), "reserve": str(reserve), "feeDue": due,
               "failingChecks": [[n, "0x%04X" % code, d] for n, code, d in faults],
               "code": "0x%04X" % (faults[0][1] if faults else 0), "detail": faults[0][2] if faults else 0}
        want = {"worst": str(c["worst"]), "reserve": str(c["reserve"]), "feeDue": c["feeDue"],
                "failingChecks": [[f["check"], f["code"], f["detail"]] for f in c["failingChecks"]],
                "code": c["code"], "detail": c["detail"]}
        out[f"coverageOrder/{i}"] = (got, want)
    mw = six["mempoolWindow"]
    for i, w in enumerate(mw["window"]):
        code = 0x0301 if w["nonce"] < w["next"] else 0x0381 if w["nonce"] >= w["next"] + mw["nonceWindow"] else 0
        out[f"mempoolWindow/window/{i}"] = ({"code": "0x%04X" % code}, {"code": w["code"]})
    for i, w in enumerate(mw["leaving"]):
        if w["next"] > w["nonce"]:
            why = "the namespace's next has passed its nonce"
        elif w["slotMs"] >= w["expiresAt"]:
            why = "the slot's time has reached expiresAt"
        elif not w["admissibleExceptNonce"]:
            why = "no longer admissible except for the nonce"
        else:
            why = None
        out[f"mempoolWindow/leaving/{i}"] = ({"leaves": why}, {"leaves": w["leaves"]})
    for i, c in enumerate(six["versions"]):
        b2, state, got = c["ruBaseFee"], {"held": [], "accepted": 0}, []
        for st in c["steps"]:
            if "leave" in st:
                state = leave(state, st["leave"])
                got.append({"held": [x["label"] for x in state["held"]], "accepted": state["accepted"]})
                continue
            state, res = offer(state, st["offer"], b2)
            got.append({"result": res, "held": [x["label"] for x in state["held"]], "accepted": state["accepted"],
                        "contested": len(state["held"]) > 1})
        want = [{k: st[k] for k in ("result", "held", "accepted", "contested") if k in st} for st in c["steps"]]
        out[f"versions/{i}"] = (got, want)
    cf = six["commonFees"]
    floors = (cf["floors"]["bytes"], cf["floors"]["ru"])
    before = (cf["before"]["bytesFloor"], cf["before"]["ruFloor"])
    for i, c in enumerate(cf["cases"]):
        # No tip and maxWork the work used: reserve is worst, and the
        # charge the base, len x b1 + ruUsed x b2.
        def at(fees, ru):
            _, reserve, _ = fee_terms(*fees, c["txBytes"], ru, 2 ** 128 - 1, 0)
            return str(charge(*fees, c["txBytes"], ru, 2 ** 128 - 1, 0, reserve)["charge"])
        got = {"fee": at(floors, c["ruUsed"]), "before": at(before, c["before"]["ruUsed"])}
        out[f"commonFees/{i}"] = (got, {"fee": str(c["fee"]), "before": str(c["before"]["fee"])})
    f = six["fivePlusOne"]
    b2 = 10 ** 13
    orders = set()
    for order in itertools.permutations(f["versions"]):
        state = {"held": [], "accepted": 0}
        for x in order:
            state, _ = offer(state, x, b2)
        orders.add(tuple(x["label"] for x in state["held"]))
    held = [x["label"] for x in held_set(f["versions"], b2)]
    out["fivePlusOne"] = ({"heldSet": held, "orders": len(list(itertools.permutations(f["versions"]))),
                           "sameInEveryOrder": orders == {tuple(held)}},
                          {"heldSet": f["heldSet"], "orders": f["ordersChecked"], "sameInEveryOrder": True})
    return out


# ------------------------------------------- CHAIN-SPEC section 7

R0 = 8_975_396 * 10 ** 18
RHO = 18_437_994_398_145_588_903
PERIOD_DAYS = 1_461
HALVINGS = 8
TAIL_DAY = HALVINGS * PERIOD_DAYS
ISSUANCE_START_DAY = 20_769
ABSENT = "0x" + "ff" * 32
ZERO = "0x" + "00" * 32
DAY_MS = 86_400_000


def issuance_days(r0, days):
    """Each day's issuance from day 0 to days - 1, from r0: a period's
    first day r0 halved once more for each period before it, every other
    day the day before times RHO / 2^64 rounded down; r0 >> 8 from day
    11,688."""
    x = 0
    for d in range(days):
        if d >= TAIL_DAY:
            yield r0 >> HALVINGS
            continue
        x = r0 >> (d // PERIOD_DAYS) if d % PERIOD_DAYS == 0 else x * RHO >> 64
        yield x


def day_issuance(d):
    x = 0
    for x in issuance_days(R0, d + 1):
        pass
    return x


def cut_of(amount, weights, total):
    """The stored form of a largest-remainder split: [(keyId, w)] in any
    order and the absent weight. The cut is the recipient of the last unit
    left over, ranked by remainder, then keyId, the absent recipient after
    every key; with no unit left, the total and the zero key."""
    if total == 0:
        return {"amount": amount, "total": 0, "cutRemainder": 0, "cutKey": ZERO}
    listed = sum(w for _, w in weights)
    assert listed <= total
    rows = sorted([(k, w) for k, w in weights]) + [(ABSENT, total - listed)]
    left = amount - sum(amount * w // total for _, w in rows)
    if left == 0:
        return {"amount": amount, "total": total, "cutRemainder": total, "cutKey": ZERO}
    ranked = sorted(((amount * w % total, i) for i, (_, w) in enumerate(rows) if amount * w % total),
                    key=lambda x: (-x[0], x[1]))
    r, i = ranked[left - 1]
    return {"amount": amount, "total": total, "cutRemainder": r, "cutKey": rows[i][0]}


def shares_of(amount, weights, total):
    """Each key's share by largest remainders, through the ledger's own
    split."""
    if total == 0:
        return {k: 0 for k, _ in weights}
    shares, _ = largest_remainder(amount, sorted(weights), total)
    return {k: shares.get(k, 0) for k, _ in weights}


def spec7_static(seven):
    """The issuance curve, the cuts, the halves, vesting, the credit fee
    and the credit counts: {item: (result, want)}, numbers as decimal
    strings."""
    out = {}
    x = seven["issuance"]
    for i, d in enumerate(x["days"]):
        out[f"issuance/days/{i}"] = (str(day_issuance(d["d"])), str(d["issuance"]))
    out["issuance/totals"] = (
        [str(sum(issuance_days(R0, 365))), str(sum(issuance_days(R0, 73_048))),
         str(sum(issuance_days(R0 + 10 ** 18, 73_048)))],
        [str(x["firstYear"]), str(x["first73048Days"]), str(x["first73048DaysOneCoinMore"])])
    for i, c in enumerate(x["capCases"]):
        out[f"issuance/cap/{i}"] = (str(min(day_issuance(5), CAP - c["issuedBefore"])), str(c["issuance"]))
    st = x["startAtCap"]["start"]
    d = min(day_issuance(st["day"] - ISSUANCE_START_DAY), 10 ** 24)
    dp = d * 5_000 // 10_000
    w = [(ZERO[:-2] + "07", 4)]
    got = [cut_of(dp, w, st["slots"]), cut_of(d - dp, [(w[0][0], 100)], st["voteTotal"])]
    c = x["startAtCap"]["cursor"]
    out["issuance/startAtCap"] = ([str(d), split_str(got[0]), split_str(got[1])],
                                  [str(st["issuance"]), split_str(c["proposerIssue"]), split_str(c["voterIssue"])])
    for i, c in enumerate(seven["split"]["cases"]):
        ws = [(w["keyId"], w["w"]) for w in c["weights"]]
        shares = shares_of(c["amount"], ws, c["total"])
        got = {"split": split_str(cut_of(c["amount"], ws, c["total"])),
               "shares": [str(shares[k]) for k, _ in ws], "absent": str(c["amount"] - sum(shares.values()))}
        want = {"split": split_str(c["split"]), "shares": [str(s["share"]) for s in c["shares"]],
                "absent": str(c["absent"])}
        out[f"split/{i}"] = (got, want)
    for i, h in enumerate(seven["split"]["halves"]):
        p = h["amount"] * h["proposerShareBps"] // 10_000
        out[f"halves/{i}"] = ([str(p), str(h["amount"] - p)], [str(n) for n in h["halves"]])
    v = seven["vesting"]
    u, rows, cycle, got = v["v1"]["award"], {r["cycle"]: r for r in v["v1"]["rows"]}, 0, []
    while u:
        cycle += 1
        r = release(u)
        u -= r
        if cycle in rows:
            got.append([cycle, str(r), str(u)])
    want = [[c, str(r["released"]), str(r["unvested"])] for c, r in sorted(rows.items()) if c]
    out["vesting/v1"] = ([got, cycle], [want, v["v1"]["zeroAtCycle"]])

    def daily(days, award):
        u, paid = 0, 0
        for _ in range(days):
            r = release(u)
            u, paid = u - r + award, paid + r
        return paid, u
    out["vesting/v2"] = ([str(n) for n in daily(365, 100 * 10 ** 18)],
                         [str(v["v2"]["released"]), str(v["v2"]["unvested"])])
    paid, pool = daily(30, 10 * 10 ** 18)
    returns = []
    for _ in v["v3"]["poolReturns"]:
        q = release(pool)
        pool -= q
        returns.append([str(q), str(pool)])
    out["vesting/v3"] = ([str(paid), str(daily(30, 10 * 10 ** 18)[1]), returns],
                         [str(v["v3"]["releasedBefore"]), str(v["v3"]["forfeited"]),
                          [[str(r["returned"]), str(r["pool"])] for r in v["v3"]["poolReturns"]]])
    out["vesting/dust"] = ([str(release(d["unvested"])) for d in v["dust"]],
                           [str(d["released"]) for d in v["dust"]])
    cf = seven["creditFee"]
    for i, c in enumerate(cf["cases"]):
        fee = cf["payoutCreditFee"]
        # Only a part above the fee makes a credit, pays it and counts.
        charged = sum(fee for part in c["parts"] if part > fee)
        to_self = sum(part for part in c["parts"] if part <= fee)
        counted = sum(1 for part in c["parts"] if part > fee)
        left = [1_024 - counted, 16_384 - counted]
        own = sum(x["amount"] for x in c["credits"] if "fee" not in x)
        out[f"creditFee/{i}"] = ([str(charged), str(to_self), left], [str(c["charged"]), str(own), c["creditsLeft"]])
    cb = seven["creditBound"]
    acct, day = cb["maxPayoutCredits"], cb["maxSettleCredits"]
    counted = 0
    for _ in range(32):
        if 32 <= min(acct, day):
            acct, day, counted = acct - 32, day - 32, counted + 32
    got = [[counted, [acct, day]], [0, [acct, day]]]
    acct2, n = cb["maxPayoutCredits"], 0
    for _ in range(32):
        if min(acct2, day) > 0:
            acct2, day, n = acct2 - 1, day - 1, n + 1
    got.append([n, [acct2, day]])
    out["creditBound"] = (got, [[c["counted"], c["creditsLeft"]] for c in cb["cases"]])
    # The drain: an amount at or below the fee goes to P whole, so no
    # part counts; each account paid directly counts one; then P2's
    # addresses, one each while the day has credits.
    cd = seven["creditDrain"]
    fee, n = cd["payoutCreditFee"], len(cd["accountRecipients"])
    acct, day = cd["maxPayoutCredits"], cd["maxSettleCredits"]
    assert cd["cases"][0]["amount"] <= fee
    got = [[0, [acct, day]]]
    acct, day = acct - n, day - n
    got.append([n, [acct, day]])
    acct2, k = cd["maxPayoutCredits"], 0
    for _ in range(32):
        if min(acct2, day) > 0:
            acct2, day, k = acct2 - 1, day - 1, k + 1
    got.append([k, [acct2, day]])
    sums = [[str(c["counted"] * fee), str(c["amount"])] for c in cd["cases"]]
    out["creditDrain"] = ([got, sums], [[[c["counted"], c["creditsLeft"]] for c in cd["cases"]],
                                        [[str(c["charged"]), str(c["toAccount"] + c["paidOthers"] + c["charged"])]
                                         for c in cd["cases"]]])
    # A route naming a merged ACCOUNT recipient and an address: the merged
    # part counts one credit and pays the fee, its rest joining the
    # account's own credit; work: the route read and three credits.
    mr = seven["mergedRecipient"]
    fee = LOG_RULES["payoutCreditFee"]
    parts = split_bps(mr["amount"], [x["bps"] for x in mr["route"]])
    p_id = mr["accounts"]["P"]
    got = sorted([("account" if x["kind"] == 1 else "address", p_id if x["kind"] == 1 else "0x" + x["id"][26:],
                   str(part - fee), str(fee)) for x, part in zip(mr["route"], parts) if part > fee])
    counted = sum(1 for part in parts if part > fee)
    want = sorted([(c["to"], c["id"], str(c["amount"]), str(c["fee"])) for c in mr["credits"]])
    out["mergedRecipient"] = ([got, str(counted * fee), [1_024 - counted, 16_384 - counted],
                               500 + 130 * len(mr["route"]) + 1_500 * (counted + 1),
                               claim_count(mr["amount"], [(1, x["bps"], []) if x["kind"] == 1 else (2, x["bps"], None)
                                                          for x in mr["route"]], fee, 1_024)],
                              [want, str(mr["charged"]), mr["creditsLeft"], mr["work"], 1_024 - mr["creditsLeft"][0]])
    w = seven["incidentLog"]["secondWrite"]
    label = next(n for n, a in seven["incidentLog"]["accounts"].items() if a == w["account"])
    n0 = ISSUANCE_START_DAY
    first = dict(ZERO_INCIDENT, fromDay=n0, toDay=n0, step=seven["incidentLog"]["incidents"][label])
    second = with_period(first, n0, n0, n0, n0, w["step"])
    out["incidentLog/secondWrite"] = ([second[f] for f in INCIDENT_FIELDS],
                                      [w["kept"][f] for f in INCIDENT_FIELDS])
    # 7.2's period writes: a write and a wallet's move, with o
    # and u from the case's cursor; the opening and the raise are 8.5's.
    for i, c in enumerate(seven["periodWrites"]["cases"]):
        sc = c["settleCursor"]
        o, u = (sc["day"] or sc["finishedDay"]) + 1, sc["day"] or sc["finishedDay"] + 1
        assert (o, u) == (c["o"], c["u"]), c["name"]
        if c["caller"] == "write":
            w = c["write"]
            got = with_period(c["before"], o, u, w["f"], w["t"], w["s"])
        elif c["caller"] == "move":
            got = move_incident(c["before"]["g"], c["before"]["r"], o, u) or c["before"]["r"]
        else:
            continue
        out["periodWrites/%d" % i] = ([got[f] for f in INCIDENT_FIELDS], [c["after"][f] for f in INCIDENT_FIELDS])
    # 7.5's start leaves an excluded key's weight absent (startExclusion,
    # the draft): FORFEIT_POOL's 14 over 4 proposer slots, k1 with 1 block
    # and k2 with 2. The proposer return's leftover unit is k1's when k2's
    # account is excluded, the absent recipient's when it is counted. The
    # vector names the exclusion, not its step; any step above 0 excludes.
    for i, c in enumerate(seven["startExclusion"]["cases"]):
        st, pool = c["start"], c["forfeitPool"]
        d = min(day_issuance(st["day"] - ISSUANCE_START_DAY), CAP - pool)
        q = release_by(pool, LOG_RULES)
        qp = q * LOG_RULES["proposerShareBps"] // 10_000
        blocks = {c["k1"]: 1, c["k2"]: 2}
        earning = earning_keys([c["k1"], c["k2"]], lambda k: 2 if c["excluded"] and k == c["k2"] else 0)
        cut = cut_of(qp, [(k, blocks[k]) for k in earning], st["slots"])
        out["startExclusion/%d" % i] = ([str(d), str(q), split_str(cut)],
                                        [str(st["issuance"]), str(st["returned"]), split_str(c["proposerReturn"])])
    return out


def split_bps(amount, bps):
    """amount by bps, rounding down; the units left one each to the
    largest remainders, ties to the earlier (1.11)."""
    parts = [amount * b // 10_000 for b in bps]
    order = sorted(range(len(bps)), key=lambda i: (-(amount * bps[i] % 10_000), i))
    for i in order[:amount - sum(parts)]:
        parts[i] += 1
    return parts


def claim_count(amount, route, fee, max_credits, stop=None):
    """Step 9's count of an AWARD_CLAIM's credits (1.13): route
    [(kind, bps, q's bps or a callable giving them, or None)], kind 1
    ACCOUNT, 2 ADDRESS, q's bps empty for an ACCOUNT recipient with no
    route or not ACTIVE. Each part above the fee counts one, or an
    expanded ACCOUNT part its level-two parts above the fee; the
    principal's own credit is not counted. With `stop`, the claim's
    maxCredits, the count ends once it passes stop, reading no further
    route."""
    if amount == 0:
        return 0
    left, used = max_credits, 0
    for (kind, _, q), x in zip(route, split_bps(amount, [b for _, b, _ in route])):
        if x <= fee or left == 0:
            continue
        n = 1
        if kind == 1:
            q = q() if callable(q) else q
            need = sum(1 for x2 in split_bps(x, q) if x2 > fee)
            n = need if q and 1 <= need <= left else 1
        used += n
        left -= n
        if stop is not None and used > stop:
            break
    return used


# ------------------------------------------------- 1.13 award delivery


def word_of(address):
    return "0x" + "00" * 12 + address[2:]


def route_value(v):
    """A PayoutRoute value's hex past its family and version: current,
    next as [(kind, id, bps)], and nextFromDay."""
    at = 0

    def lst():
        nonlocal at
        n = int(v[at:at + 8], 16)
        at += 8
        out = []
        for _ in range(n):
            out.append((int(v[at:at + 2], 16), "0x" + v[at + 2:at + 66], int(v[at + 66:at + 70], 16)))
            at += 70
        return out
    current, nxt = lst(), lst()
    assert at + 8 == len(v)
    return {"current": current, "next": nxt, "nextFromDay": int(v[at:at + 8], 16)}


def route_at(route, cycle):
    """The recipients in force for the cycle, a due next read unmoved."""
    if route is None:
        return []
    due = route["nextFromDay"] and route["nextFromDay"] <= cycle
    return route["next"] if due else route["current"]


def header_ids(signed):
    """A signed transaction's principal and keyId."""
    raw = bytes.fromhex(signed[2:])
    return "0x" + raw[40:72].hex(), "0x" + raw[73:105].hex()


def award_setup(x, log):
    """The log's accounts by its tables' names, its routes and each
    principal's wallets, from its first state and its transactions."""
    routes, wallets, ids, addr = {}, {}, set(), {}
    for rec in log[0]["initialRecords"]:
        k, v = rec["stateKey"][2:], rec["valueBytes"][2:]
        if k[:6] == "090102":
            # Balance[(ADDRESS, holder, asset)]: an address's own balance.
            addr["0x" + k[6:70]] = int(v[8:40], 16)
        elif k[:4] == "0907":
            assert k[68:132] == "0" * 64
            routes["0x" + k[4:68]] = route_value(v[8:])
        elif k[:4] == "0103":
            wallets["0x" + k[4:68]] = wallets.get("0x" + k[4:68], 0) + 1
        elif k[:4] == "0919":
            ids.add("0x" + k[4:68])
    names = dict(x.get("accounts", {}))

    def put(n, a):
        assert names.setdefault(n, a) == a, n
    for st in log[1:]:
        for t in st["txs"]["transactions"]:
            p, key = header_ids(t["signedTx"])
            if t["principal"] == "zero":
                put(t["signers"][0].upper(), key)
            else:
                put(t["principal"], p)
        for k, v in st["txs"].get("standIn", {}).items():
            if k.startswith("identityCreateBy"):
                put("P" + k[len("identityCreateBy"):], v["principal"])
    every = sorted({n for st in log[1:] for n in st["awardDelivery"]})
    for n in every:
        w = x["wallets"].get(n.lower())
        if n not in names and w is not None and word_of(w) in ids:
            put(n, word_of(w))
    left = [n for n in every if n not in names]
    rest = sorted(ids - set(names.values()))
    if left:
        assert len(left) == 1 and len(rest) == 1, (left, rest)
        put(left[0], rest[0])
    return {"names": names, "routes": routes, "wallets": wallets, "addr": addr}


def stand_in(aw, kind, what, si, move, receiver, held, seen, at):
    """A block's stand-ins for what chain-exec runs (5.7), before its
    transactions."""
    ids = aw["names"]
    if kind == "held":
        held.add(ids[what])
    elif kind == "active":
        held.discard(ids[what])
    elif kind == "mergeStep1":
        q, p = what.split(" into ")
        receiver[ids[q]] = ids[p]
        assert si["ru"] == 5_000 + W_BINDING * aw["wallets"][ids[q]], at
    elif kind in ("merged", "merge"):
        q, p = what.replace(", to its end", "").split(" into ")
        moved, _ = move(ids[q], ids[p])
        seen["moves"] += 1
        for note in si.get("mergeNotes", []):
            if note["stage"] == 2:
                assert note["claimableMoved"] == moved, at
    elif kind == "bound":
        a, p = what.split("'s address to ")
        move(ids[a], ids[p])
        seen["moves"] += 1
    elif kind.startswith("bound"):
        a, p = kind[len("bound"):].split("To")
        _, work = move(ids[a], ids[p])
        seen["moves"] += 1
        assert what["ru"] == work + W_INCIDENT_MOVE, at
    elif kind.startswith("identityCreateBy"):
        _, work = move(ids[kind[len("identityCreateBy"):]], what["principal"])
        seen["moves"] += 1
        assert what["opWork"] == 27_300 + work + W_INCIDENT_MOVE, at
    else:
        # 5.7's split leaves the claimable with the principal; a policy's
        # pending change (1.9) is chain-exec's.
        assert kind in ("unbound", "ru", "mergeNotes", "policySet"), (at, kind)


FLOORS = (160_000_000_000_000, 1_600_000_000_000)


def award_tx(aw, t, delivery, pools, list_account, put_delivery, cycle, r, seen, at):
    """One transaction of an award log: step 9's claim checks and fee
    coverage, its fee at the floors, and its handler's record. Returns
    (base, tip, the credits' fees) when it is admitted, else None."""
    at = at + (t["step"],)
    code, detail = int(t["code"], 16), t["detail"]
    if code not in (0, 0x1007, 0x2907, 0x0305):
        assert t["result"].startswith("inadmissible"), at
        return None
    principal, key = header_ids(t["signedTx"])
    a = key if principal == ZERO else principal
    mode, before = delivery.get(a, [AUTO, 0])
    claim = t["opType"] == "0x0905"
    claimed = n = None
    if claim:
        amount = t["body"]["amount"]
        if amount > before:
            assert (code, detail) == (0x1007, 1 << 16), at
            return None
        claimed = amount or before
        n = 0
        if principal != ZERO:
            # q's route is read only when the count reaches it.
            rs = [(kind, bps, (lambda q=q: [e[2] for e in route_at(aw["routes"].get(q), cycle)]) if kind == 1 else None)
                  for kind, q, bps in route_at(aw["routes"].get(principal), cycle)]
            n = claim_count(claimed, rs, r["payoutCreditFee"], r["maxPayoutCredits"], t["body"]["maxCredits"])
        if n > t["body"]["maxCredits"]:
            assert (code, detail) == (0x2907, 2 << 16), at
            return None
    tx_len = len(t["signedTx"]) // 2 - 1
    worst, reserve, due = fee_terms(FLOORS[0], FLOORS[1], tx_len, t["maxWork"], t["maxFee"], t["tipPerRU"])
    # What the payer holds: a claim's claimed amount, an address account's
    # own balance (6.3, 1.13), a principal any balance the log's fees fit in.
    balance = claimed if claim else aw["addr"].get(a, 0) if principal == ZERO else 1 << 200
    cov = coverage(worst, reserve, due, t["maxFee"], balance, None)
    if cov != (0, 0):
        assert cov == (code, detail), at
        return None
    assert (code, detail) == (0, 0) and (worst, reserve) == (t["worst"], t["reserve"]), at
    payer = ("claimableAddress" if principal == ZERO else "claimable") if claim else         ("address" if principal == ZERO else "principal")
    assert t["payer"] == payer, at
    handler = int(t["handlerCode"], 16)
    ru = t["maxWork"] if handler == 0x1009 else t["ruUsed"]
    c = charge(FLOORS[0], FLOORS[1], tx_len, ru, t["maxFee"], t["tipPerRU"], reserve)
    assert (c["base"], c["tip"], c["charge"], c["refund"]) == (t["base"], t["tip"], t["feePaid"], t["refund"]), at
    assert t["refundTo"][0] == ("claimable" if claim else payer), at
    credit_fees_paid = 0
    if claim:
        rest = claimed - reserve
        assert rest >= 0, at
        paid = 0
        if handler == 0:
            credits = t["result"]
            credit_fees_paid = sum(x.get("fee", 0) for x in credits)
            assert sum(x["amount"] for x in credits) + credit_fees_paid == rest, at
            assert bool(credits) == bool(rest), at
            # Each counted credit pays the fee, one whose rest goes to the
            # claimant too, which the vectors show with the claimant's own
            # credit (edgeLog's E3).
            assert credit_fees_paid == (n * r["payoutCreditFee"] if rest else 0), at
            for x in credits:
                if x["to"] == "address":
                    aw["addr"][word_of(x["id"])] = aw["addr"].get(word_of(x["id"]), 0) + x["amount"]
            paid = rest
        after = [mode, before - reserve - paid + c["refund"]]
        # The refund to an account in AUTO lists it, so its own bucket's
        # next unit pays it (1.13; edgeLog's U2 claims all).
        if mode == AUTO and c["refund"]:
            list_account(a)
        seen["claims"] += 1
    else:
        if principal == ZERO:
            aw["addr"][a] -= c["charge"]
        new = t["body"]["mode"]
        lists = new == AUTO and before > 0
        policy = 12 * t.get("policyReadBytes", 0)
        assert t["opWork"] == 10_300 + (1_000 if lists else 0) + policy, at
        if lists:
            list_account(a)
        after = [new, before]
        seen["sets"] += 1
    want = t["record"]
    assert (None if tuple(after) == (AUTO, 0) else after) == (None if want is None else [want["mode"],
                                                                                          want["claimable"]]), at
    put_delivery(a, *after)
    return c["base"], c["tip"], credit_fees_paid


def split_str(s):
    return {"amount": str(s["amount"]), "total": str(s["total"]), "cutRemainder": str(s["cutRemainder"]),
            "cutKey": s["cutKey"]}


def old_claim_pool_id():
    """SystemAccount("CLAIM_POOL"), which held every claimable before
    the reference. No state holds it now; a Balance of it is the old
    form, which Ledger refuses."""
    return "0x" + P28.H("6529.SystemAccount.v1", [("bytes32", P28.keccak256(b"CLAIM_POOL"))]).hex()


OLD_CLAIM_POOL_ID = old_claim_pool_id()


def key_bucket(account, key):
    """A bucket's Balance holder: the account for its own bucket, else
    H("6529.KeyBucket.v1", account, keyId), P28's tagged hash of two
    words."""
    if key == ZERO:
        return account
    return "0x" + P28.H("6529.KeyBucket.v1", [("bytes32", bytes.fromhex(account[2:])),
                                               ("bytes32", bytes.fromhex(key[2:]))]).hex()


# The rule keys section 7's logs read (3.2), and rule version 1's values
# under the logs' clock of four 6-hour slots a day, two an epoch (7.7).
RULE_KEYS = {0x0101: "slotMs", 0x0102: "slotsPerEpoch", 0x0216: "sectionCap.6", 0x0404: "voteInclusionEpochs",
             0x0610: "maxPayoutCredits", 0x0801: "systemWorkBps", 0x0802: "systemChunkItems",
             0x0902: "issuanceStartDay", 0x0903: "proposerShareBps", 0x0904: "vestDivisor", 0x0905: "vestDust",
             0x0907: "payoutCreditFee", 0x0908: "maxSettleCredits"}
LOG_RULES = {"slotMs": 21_600_000, "slotsPerEpoch": 2, "sectionCap.6": 20_000_000, "voteInclusionEpochs": 2,
             "maxRosterKeys": 2_900, "rosterFixMs": 43_200_000,
             "maxPayoutCredits": 1_024, "systemWorkBps": 250, "systemChunkItems": 1_024,
             "issuanceStartDay": ISSUANCE_START_DAY, "proposerShareBps": 5_000, "vestDivisor": DIVISOR,
             "vestDust": DUST, "payoutCreditFee": 24 * 10 ** 14, "maxSettleCredits": 16_384,
             # move 4's best-effort walk (7.5); the logs' rule set
             # names them. No log this model replays reads them.
             "offRosterSettleDays": 7, "offRosterWorkBps": 1_350}
VOTE_DAY_CLOSED = 0x0413
VOTE_SLOT_ZERO = 0x0414
MAX_SLOT_WEIGHT = (1 << 64) - 1  # W_s at most the roster's W, a uint64 (7.2)
HELD = 2                       # Principal.status (5.7)
# 5.4's read price: rule version 1's prices are each
# 9 November price's compute plus its reads at 3,700 (prices.from_reads);
# rule set L, under which the reference writes section 7's logs and 1.13's,
# keeps the 9 November ones, 500 a read.
READ_RU, OLD_READ_RU = 3_700, 500


def from_reads(old, compute=0):
    n, rest = divmod(old - compute, OLD_READ_RU)
    assert rest == 0, (old, compute)
    return compute + n * READ_RU


# A log's settle prices, by name: each unit of 7.5's table. Code reads a
# log's own table (`pr`), never one of its rows bare.
SETTLE_PRICES = {
    "L": {"chunk": 2_500, "account": 2_000, "settled": 3_500, "fold": 4_500,
          "startKey": 3_000, "mode": 500, "toClaimable": 500, "credit": 1_500},
    "v1": {"chunk": from_reads(2_500), "account": from_reads(2_000), "settled": from_reads(3_500, 500),
           "fold": from_reads(4_500), "startKey": from_reads(3_000, 1_500), "mode": from_reads(500),
           "toClaimable": from_reads(500), "credit": from_reads(1_500)},
}
# A wallet's incident move (5.7): the two accounts' Incident
# reads. A binding with its AwardDelivery read is 4,000, and a merge's
# start pays that for each wallet it moves.
W_INCIDENT_MOVE = 1_000
W_BINDING = 3_000 + W_INCIDENT_MOVE
ZERO_INCIDENT = {"fromDay": 0, "toDay": 0, "step": 0, "excludedUntilDay": 0, "lastIncidentDay": 0,
                 "prevIncidentDay": 0}
INCIDENT_FIELDS = tuple(ZERO_INCIDENT)


def claimable_of(k, val, currency):
    """A Balance record's (holder, amount) when it is a claimable of the
    currency, Balance[27, account, currencyAsset] (1.13), else None. k and
    val are its key and value in hex, without 0x."""
    if int(k[4:6], 16) != CLAIMABLE or "0x" + k[70:134] != currency:
        return None
    return "0x" + k[6:70], int(val[8:40], 16)


def day_closed(cur, d, issuance_start_day):
    """settle.day_closed, SettleCursor::day_closed: day d's votes
    have closed when its settle is under way or has finished, and a day
    before issuanceStartDay never closes, so after the switch its votes
    still count (3.6, 8.3's check 2)."""
    if d < issuance_start_day:
        return False
    return d <= cur["finishedDay"] or bool(cur["day"] and d <= cur["day"])


def vote_check(votes, closed, day_of):
    """The VOTES checks section 7 states (7.3), vote by vote in the block's
    order: a vote for slot 0, the anchor's (0x0414), then a vote for a day
    whose settle has started, `closed` (0x0413). The first vote that fails
    decides the code; None when none does."""
    for v in votes:
        if v["slot"] == 0:
            return VOTE_SLOT_ZERO
        if closed(day_of(v["slot"])):
            return VOTE_DAY_CLOSED
    return None


def idle(k, award, released, fees, forfeited, charged, unvested):
    """Whether bucket k's record goes after its settle (7.5): only an own
    bucket's, with nothing awarded, released, accrued, forfeited or
    charged and no unvested balance. A key bucket keeps its record while
    it is listed and leaves by its fold."""
    return k == ZERO and not (award or released or fees or forfeited or charged) and unvested == 0


def incident_step(rec, day):
    """The step of an account's incident on `day` (7.2): its period's when
    the period covers the day, else 0. A step above 3 is refused."""
    if rec["step"] > 3:
        raise ValueError("an incident step above 3")
    return rec["step"] if rec["step"] and rec["fromDay"] <= day <= rec["toDay"] else 0


def earning_keys(keys, step_of):
    """The settle's start (7.5): the keys no incident excludes, those whose
    account's step on the day, `step_of(key)`, is 0. An excluded key's
    weights count as absent in all four splits."""
    return [k for k in keys if not step_of(k)]


def fold_forfeit(unvested, step):
    """What a fold forfeits first (7.5): a step 2 or 3 incident forfeits
    the bucket's unvested balance; step 0 or 1 forfeits nothing."""
    return unvested if step in (2, 3) else 0


def refused(f):
    """Whether f() refuses, raising ValueError."""
    try:
        f()
    except ValueError:
        return True
    return False


def with_period(rec, open_, unfinished, f, t, step):
    """7.2's write of the period (f, t, step) into Incident record rec, f at
    `open_` (o, the first day whose settle has not started) or later:
    joined to rec's period when that covers `unfinished` (u, the first day
    whose settle has not finished) or later, else in its place."""
    assert f >= open_, "a period starts at o or later (7.2)"
    if rec["step"] and rec["toDay"] >= unfinished:
        return dict(rec, fromDay=min(rec["fromDay"], f), toDay=max(rec["toDay"], t), step=max(rec["step"], step))
    return dict(rec, fromDay=f, toDay=t, step=step)


def move_incident(src, dst, open_, unfinished):
    """5.7's incident move: the record dst takes from src's, or None when
    nothing is written (src has none, or dst's would not change)."""
    if src == ZERO_INCIDENT:
        return None
    rec = dict(dst)
    if src["step"] and src["toDay"] >= open_:
        rec = with_period(rec, open_, unfinished, max(src["fromDay"], open_), src["toDay"], src["step"])
    rec["excludedUntilDay"] = max(dst["excludedUntilDay"], src["excludedUntilDay"])
    days = sorted({d for d in (dst["lastIncidentDay"], dst["prevIncidentDay"], src["lastIncidentDay"],
                               src["prevIncidentDay"]) if d}, reverse=True) + [0, 0]
    rec["lastIncidentDay"], rec["prevIncidentDay"] = days[0], days[1]
    return None if rec == dst else rec


def self_tests():
    """The rules section 7's vectors do not reach, each checked on its own:
    the VOTES checks' order, a listed key bucket with nothing to do, the
    incident period's reads, writes and move, fix7d's move during a running
    settle, the start's exclusion and the fold's forfeit. Rust's daily
    tests check each too; the start's exclusion there by the cut's
    leftover unit (the_start_leaves_out_an_excluded_key), since the walk
    zeroes a stepped bucket and no vector shows the exclusion otherwise.
    Returns the names of those that fail."""
    closed = lambda d: d <= 5
    day_of = lambda s: s // 4
    n, key = ISSUANCE_START_DAY, "0x" + "11" * 32
    p = dict(ZERO_INCIDENT, fromDay=n, toDay=n + 29, step=1)
    x = dict(p, excludedUntilDay=n + 29, lastIncidentDay=n)
    g = {"fromDay": n - 3, "toDay": n + 26, "step": 1, "excludedUntilDay": n + 26, "lastIncidentDay": n - 3,
         "prevIncidentDay": n - 400}
    r = dict(ZERO_INCIDENT, lastIncidentDay=n - 3, prevIncidentDay=n - 700)
    took = move_incident(g, r, n, n)
    checks = {
        # Slot 0's day has closed too: 0x0414 all the same.
        "votes/slot-0-before-a-closed-day": vote_check([{"slot": 0}], closed, day_of) == VOTE_SLOT_ZERO,
        # Vote by vote: a closed day's vote before a vote for slot 0.
        "votes/vote-by-vote": vote_check([{"slot": 5}, {"slot": 0}], closed, day_of) == VOTE_DAY_CLOSED,
        "votes/open-days": vote_check([{"slot": 24}, {"slot": 40}], closed, day_of) is None,
        # 1.13: a claimable is Balance[27, account, currencyAsset]; one of
        # another asset is none.
        "claimable/the-currency-alone": [claimable_of(k, "0901" + "0001" + "%032x" % 7, ASSET) for k in (
            "0901%02x%s%s" % (CLAIMABLE, "c1" * 32, ASSET[2:]),
            "0901%02x%s%s" % (CLAIMABLE, "c1" * 32, "34" * 32))] == [("0x" + "c1" * 32, 7), None],
        # 3.6: after the switch moves issuanceStartDay to S, a cursor past S
        # (finishedDay S + 3) or running on S + 1 leaves S - 1 open and
        # closes S.
        "votes/a-day-before-issuance-never-closes": all(
            not day_closed(c, n + 2, n + 3) and day_closed(c, n + 3, n + 3)
            for c in ({"finishedDay": n + 6, "day": 0}, {"finishedDay": n - 2, "day": n + 4})),
        "idle/a-key-bucket-keeps-its-record": not idle(key, 0, 0, 0, 0, 0, 0),
        "idle/an-own-bucket-with-nothing": idle(ZERO, 0, 0, 0, 0, 0, 0) and not idle(ZERO, 0, 0, 0, 0, 1, 0),
        "incident/a-period-covers-its-days":
            [incident_step(p, d) for d in (n - 1, n, n + 29, n + 30)] == [0, 1, 1, 0]
            and incident_step(dict(p, step=0), n) == 0,
        "incident/a-write-joins-or-replaces":
            with_period(x, n, n, n + 5, n + 400, 2) == dict(x, toDay=n + 400, step=2)
            and with_period(x, n + 30, n + 30, n + 40, n + 40, 1) == dict(x, fromDay=n + 40, toDay=n + 40, step=1)
            # while day n - 1's settle runs, a period ending on it joins
            and with_period(dict(x, toDay=n - 1), n, n - 1, n, n + 9, 1) == dict(x, toDay=n + 9),
        "incident/a-move-carries-the-state":
            took == dict(g, fromDay=n) and move_incident(ZERO_INCIDENT, r, n, n) is None
            and move_incident(g, took, n, n) is None,
        # fix7d's boundary: while day n - 1's settle runs (o = n, u = n - 1),
        # a period ending on n - 1 does not move; the ladder's days and the
        # exclusion do.
        "incident/a-move-during-a-running-settle":
            move_incident(dict(g, toDay=n - 1), ZERO_INCIDENT, n, n - 1)
            == dict(ZERO_INCIDENT, excludedUntilDay=n + 26, lastIncidentDay=n - 3, prevIncidentDay=n - 400),
        "incident/a-step-above-3-is-refused": refused(lambda: incident_step(dict(p, step=4), n + 30)),
        # 7.5's start: an account's incident on the day excludes its keys
        # from all four splits, at every step above 0.
        "start/an-incident-excludes-its-keys":
            earning_keys(["a", "b", "c", "d"], {"a": 0, "b": 1, "c": 2, "d": 3}.get) == ["a"],
        # 7.5's fold: a step 2 or 3 incident forfeits the unvested balance
        # first; step 0 or 1 forfeits nothing.
        "fold/forfeits-at-steps-2-and-3": [fold_forfeit(7, s) for s in (0, 1, 2, 3)] == [0, 0, 7, 7],
    }
    return sorted(k for k, ok in checks.items() if not ok), sorted(checks)


def rules_of(params, base):
    """A schedule entry's rule set: its params over the one before (entry
    0's set every key). sectionCap.6's maxRu is its last 8 bytes of 14."""
    r = dict(base)
    for p in params:
        name = RULE_KEYS.get(p["key"])
        if name is not None:
            b = bytes.fromhex(p["value"][2:])
            r[name] = int.from_bytes(b[6:14] if name == "sectionCap.6" else b, "big")
    return r


def release_by(u, r):
    if u == 0:
        return 0
    if u <= r["vestDust"]:
        return u
    return -(-u // r["vestDivisor"])


class Clock:
    """A log's slot clock and rule sets: each schedule entry from its
    activation slot, its epochs counted on from the entry before."""

    def __init__(self, x):
        log = x["log"]
        self.pieces = []
        if "entry" in x:
            # v1SettleLog: rule version 1's own entry 0 (79 keys) on 7.7's
            # clock, its values the logs' rule set's but systemWorkBps,
            # rule version 1's 1,000 (3.2).
            e = x["entry"]
            assert len(e["params"]) == 79 and e["ruleVersion"] == 1
            r = rules_of(e["params"], {})
            assert r == dict({k: LOG_RULES[k] for k in RULE_KEYS.values()}, systemWorkBps=1_000), r
            self.pieces.append((0, e["activationTimeMs"], 0, dict(LOG_RULES, **r)))
            return
        if "entries" not in x:
            t0 = log[1]["timeMs"] - log[1]["slot"] * LOG_RULES["slotMs"]
            # capLog's own payout bounds (1.13).
            own = {k: v for k, v in x.get("rules", {}).items() if k in ("maxPayoutRecipients", "maxPayoutCredits")}
            self.pieces.append((0, t0, 0, dict(LOG_RULES, **own)))
            return
        for e in x["entries"]:
            a = e["activationSlot"]
            if not self.pieces:
                r = rules_of(e["params"], {})
                assert set(r) == set(RULE_KEYS.values())
                self.pieces.append((a, e["activationTimeMs"], 0, r))
            else:
                assert self.time(a) == e["activationTimeMs"] and e["activationTimeMs"] % DAY_MS == 0
                self.pieces.append((a, e["activationTimeMs"], self.epoch(a), rules_of(e["params"],
                                                                                      self.pieces[-1][3])))

    def index(self, s):
        return max(i for i, p in enumerate(self.pieces) if p[0] <= s)

    def rules(self, s):
        return self.pieces[self.index(s)][3]

    def time(self, s):
        a, t, _, r = self.pieces[self.index(s)]
        return t + (s - a) * r["slotMs"]

    def epoch(self, s):
        a, _, e, r = self.pieces[self.index(s)]
        return e + (s - a) // r["slotsPerEpoch"]

    def day(self, s):
        return self.time(s) // DAY_MS

    def first_slot(self, d):
        s = 0
        while self.time(s) < d * DAY_MS:
            s += 1
        return s


def chunk_budget(name, slot, r):
    """The system budget of a log's block: the rule set's, except where
    7.7 gives one (settleLog's day N0 settle at 100 RU, foldLog's first
    chunk at 13,500), and 1.13's switchLog, one unit a block."""
    if (name == "settleLog" and 6 <= slot <= 12) or (name == "awardDelivery.switchLog" and 6 <= slot <= 9):
        return 100
    if name == "foldLog" and slot == 6:
        return 13_500
    if name == "v1SettleLog" and slot == 6:
        return 1
    if name == "settleWriteLog" and 6 <= slot <= 14:
        return 1
    return r["systemWorkBps"] * r["sectionCap.6"] // 10_000


NO_SPLIT = {"amount": 0, "total": 0, "cutRemainder": 0, "cutKey": ZERO}
RECORD_FIELDS = ("award", "released", "fees", "forfeited", "charged", "unvested", "issued", "returned")


def replay_log7(name, x):
    """One section 7 log, step by step: each settle's start, the walk unit
    by unit over the lists, the cursor, the block's fee credits and live
    shares, the pools and issued. A unit's credits are the log's: the
    routes are chain-exec's. Returns {item: (result, want)}."""
    log = x["log"]
    clock = Clock(x)
    # The logs' settle prices: rule set L's, but v1SettleLog's, rule
    # version 1's at 5.4's cold read price.
    pr = SETTLE_PRICES["v1" if name == "v1SettleLog" else "L"]
    weights = {st["slot"]: st["slotWeight"] for st in log[1:] if "slotWeight" in st}
    w_of = lambda s: weights.get(s, x.get("slotWeight", 100))
    key_days, day_keys, vote_total = {}, {}, {}
    accounts, lists, buckets, incidents, bal = [], {}, {}, {}, {}
    shares, unassigned = {}, 0
    pools = {"FEE_POOL": 0, "FORFEIT_POOL": 0, "issued": 0}
    # 1.13: each account's [mode, claimable], its AwardDelivery mode and its
    # CLAIMABLE balance (holder kind 27), where a payout of an
    # account goes next when not to the account itself (a MERGING or MERGED
    # principal's mergedInto, a bound address's principal), the HELD ones,
    # and each principal's wallets.
    award = "claimableHolderKind" in x
    delivery, receiver, held, wallets = {}, {}, set(), {}
    # Section 8's authorization, a stand-in (7.2): the account naming each
    # key, from the first state and each block's changes.
    auth = {}
    for e in log[0]["initialAuthorization"]:
        assert e["keyId"] not in auth, (name, "a key named twice")
        auth[e["keyId"]] = e["account"]
    if award:
        assert x["claimableHolderKind"] == CLAIMABLE and "claimPool" not in x
    modes, claimables = {}, {}
    cur = {"finishedDay": 0, "day": 0, "next": 0, "bucketsLeft": 0, "creditsLeft": 0, "dayCreditsLeft": 0,
           "step": 0, "splits": [dict(NO_SPLIT) for _ in range(4)]}
    keep = {}                     # each earning key's award, from the start
    at, counts, bucket_at = {}, {}, {}
    for r in log[0]["initialRecords"]:
        k, val = r["stateKey"][2:], r["valueBytes"][2:]
        fam = k[:4]
        if fam == "0901":
            kind, h, amount = int(k[4:6], 16), "0x" + k[6:70], int(val[8:40], 16)
            if kind in (UNVESTED, FEE_ACCRUAL):
                bal[(kind, h)] = amount
            elif kind == SYSTEM and h == FORFEIT_POOL:
                pools["FORFEIT_POOL"] = amount
            elif kind == SYSTEM and h == FEE_POOL:
                pools["FEE_POOL"] = amount
            elif claimable_of(k, val, ASSET) is not None:
                claimables[h] = amount
        elif fam == "0902":
            pools["issued"] = int(val[44:76], 16)
        elif fam == "0910":
            cur["finishedDay"] = int(val[8:16], 16)
            assert int(val[16:24], 16) == 0
        elif fam == "0914":
            counts["0x" + k[4:68]] = int(val[16:24], 16)
        elif fam == "0915":
            at[int(k[4:12], 16)] = "0x" + val[8:72]
        elif fam == "0916":
            buckets[("0x" + k[4:68], "0x" + k[68:132])] = {"index": int(val[8:16], 16),
                                                           "lastDay": int(val[16:24], 16)}
        elif fam == "0917":
            bucket_at[("0x" + k[4:68], int(k[68:76], 16))] = "0x" + val[8:72]
        elif fam == "0918":
            # Incident: one record an account (7.2).
            assert len(k) == 68
            incidents["0x" + k[4:68]] = {"fromDay": int(val[8:16], 16), "toDay": int(val[16:24], 16),
                                         "step": int(val[24:26], 16), "excludedUntilDay": int(val[26:34], 16),
                                         "lastIncidentDay": int(val[34:42], 16),
                                         "prevIncidentDay": int(val[42:50], 16)}
        elif fam == "0919":
            # AwardDelivery: CLAIM's mode alone; AUTO is no record.
            assert len(val) == 10 and int(val[8:10], 16) == CLAIM
            modes["0x" + k[4:68]] = CLAIM
        elif fam == "0101":
            # Principal: kind, status, createdHeight, anchor, handle (its
            # length and bytes), nonceFloor, sessionKeys, grants, wallets,
            # reconcileDay, then mergedInto when its flag is set.
            if int(val[10:12], 16) == HELD:
                held.add("0x" + k[4:68])
            at_ = 76 + 2 * int(val[68:76], 16) + 16 + 4 + 4 + 2 + 8
            if val[at_:at_ + 2] == "01":
                receiver["0x" + k[4:68]] = "0x" + val[at_ + 2:at_ + 66]
        elif fam == "0102":
            # AddressBinding: the address's payouts reach its principal.
            receiver["0x" + "0" * 24 + k[4:44]] = "0x" + val[8:72]
        elif fam == "0103":
            wallets["0x" + k[4:68]] = wallets.get("0x" + k[4:68], 0) + 1
    # An account's [mode, claimable]: its AwardDelivery mode, AUTO with no
    # record, and its CLAIMABLE balance; neither is AUTO with nothing.
    for a in set(modes) | set(claimables):
        delivery[a] = [modes.get(a, AUTO), claimables.get(a, 0)]
    for i in range(len(at)):
        a = at[i]
        accounts.append(a)
        lists[a] = [ZERO] + [bucket_at[(a, j)] for j in range(1, counts[a])]
    assert len(counts) == len(accounts)

    def list_account(a):
        if a not in lists:
            accounts.append(a)
            lists[a] = [ZERO]

    def enroll(a, k, day):
        b = buckets.get((a, k))
        if b is not None:
            b["lastDay"] = max(b["lastDay"], day)
            return
        list_account(a)
        buckets[(a, k)] = {"index": len(lists[a]), "lastDay": day}
        lists[a].append(k)

    def credit_fees(a, k, amount, day):
        if amount:
            h = key_bucket(a, k)
            bal[(FEE_ACCRUAL, h)] = bal.get((FEE_ACCRUAL, h), 0) + amount
            if (a, k) not in buckets:
                enroll(a, k, day)

    def earn(day, a, k, blocks, votes):
        if (day, k) not in key_days:
            day_keys.setdefault(day, []).append(k)
            key_days[(day, k)] = [a, 0, 0]
        kd = key_days[(day, k)]
        kd[1] += blocks
        kd[2] += votes
        enroll(kd[0], k, day)

    def incident(a):
        return incidents.get(a, ZERO_INCIDENT)

    def write_period(a, f, t, step):
        """7.2's write of a period into Incident[a]: no list or bucket
        changes."""
        open_ = (cur["day"] or cur["finishedDay"]) + 1
        unfinished = cur["day"] or cur["finishedDay"] + 1
        incidents[a] = with_period(incident(a), open_, unfinished, f, t, step)

    def remove_bucket(a, k):
        i, lst = buckets.pop((a, k))["index"], lists[a]
        last = lst.pop()
        if i < len(lst):
            lst[i] = last
            buckets[(a, last)]["index"] = i

    def remove_account(a):
        i = accounts.index(a)
        last = accounts.pop()
        if i < len(accounts):
            accounts[i] = last
        del lists[a]

    def listing(a):
        """SettleAccount[a] as the logs give it, or None."""
        return {"index": accounts.index(a), "buckets": len(lists[a])} if a in lists else None

    def closed(d, r):
        return day_closed(cur, d, r["issuanceStartDay"])

    def receiver_of(a):
        """The account a payout of a reaches: two steps at most (5.7)."""
        for _ in range(3):
            if a not in receiver:
                return a
            a = receiver[a]
        raise AssertionError("a payout reaches past two steps")

    def put_delivery(a, mode, claimable):
        """AUTO with nothing claimable is no record."""
        if (mode, claimable) == (AUTO, 0):
            delivery.pop(a, None)
        else:
            delivery[a] = [mode, claimable]

    def move(src, dst):
        """A merge's step 2 or a binding: src's claimable joins dst's,
        src's record goes, and dst is listed whatever its mode when
        something moved. Returns (moved, work)."""
        c = delivery.pop(src, [AUTO, 0])[1]
        # An address's own balance moves to the principal with it.
        aw["addr"].pop(src, None)
        d = delivery.get(dst, [AUTO, 0])
        put_delivery(dst, d[0], d[1] + c)
        if c:
            list_account(dst)
        receiver[src] = dst
        return c, 500 + (1_500 if c else 0)

    aw = award_setup(x, log) if award else None
    seen = {"claims": 0, "sets": 0, "moves": 0}

    def finish(n):
        cur.update(finishedDay=n, day=0, next=0, bucketsLeft=0, creditsLeft=0, dayCreditsLeft=0, step=0,
                   splits=[dict(NO_SPLIT) for _ in range(4)])
        day_keys.pop(n, None)
        vote_total.pop(n, None)
        assert not any(d == n for d, _ in key_days)

    out, parent = {}, 0
    for i, step in enumerate(log[1:], 1):
        slot = step["slot"]
        assert (clock.time(slot), clock.epoch(slot), clock.day(slot)) == \
            (step["timeMs"], step["epoch"], step["cycleDay"]), (name, i)
        assert step.get("ruleEntry", clock.index(slot)) == clock.index(slot), (name, i)
        r = clock.rules(slot)
        n = max(cur["finishedDay"] + 1, r["issuanceStartDay"])
        first, after = clock.first_slot(n), clock.first_slot(n + 1)
        due = not cur["day"] and clock.epoch(slot) >= clock.epoch(after - 1) + r["voteInclusionEpochs"]
        if "invalid" in step:
            # The block is invalid, and nothing it did stays.
            assert not due
            bad = vote_check(step["votes"], lambda d: closed(d, r), clock.day)
            out[f"{name}/{i}"] = ({"invalid": None if bad is None else "0x%04X" % bad}, log7_want(step))
            continue
        for s in range(parent + 1, slot + 1):
            assert w_of(s) <= MAX_SLOT_WEIGHT, (name, i)
            vote_total[clock.day(s)] = vote_total.get(clock.day(s), 0) + w_of(s)
        got_start = None
        if due:
            d = min(day_issuance(n - r["issuanceStartDay"]), CAP - pools["issued"])
            q = release_by(pools["FORFEIT_POOL"], r)
            keys = day_keys.get(n, [])
            earning = earning_keys(keys, lambda k: incident_step(incident(key_days[(n, k)][0]), n))
            wp = [(k, key_days[(n, k)][1]) for k in earning]
            wv = [(k, key_days[(n, k)][2]) for k in earning]
            slots, vt = after - first, vote_total.get(n, 0)
            dp, qp = d * r["proposerShareBps"] // 10_000, q * r["proposerShareBps"] // 10_000
            cur.update(day=n, next=0, bucketsLeft=0, creditsLeft=0, dayCreditsLeft=r["maxSettleCredits"],
                       splits=[cut_of(dp, wp, slots), cut_of(d - dp, wv, vt), cut_of(qp, wp, slots),
                               cut_of(q - qp, wv, vt)])
            # Each key's award, by largest remainders over all of them.
            sp, sv = shares_of(dp, wp, slots), shares_of(d - dp, wv, vt)
            rp, rv = shares_of(qp, wp, slots), shares_of(q - qp, wv, vt)
            keep = {k: (sp[k] + sv[k], rp[k] + rv[k]) for k in earning}
            got_start = {"day": str(n), "issuance": str(d), "forfeitPool": str(pools["FORFEIT_POOL"]),
                         "returned": str(q), "slots": str(slots), "voteTotal": str(vt), "keys": str(len(keys)),
                         "work": str(pr["startKey"] * len(keys))}
            if not accounts:
                finish(n)
        # The walk: accounts from `next` up, each one's buckets from its
        # list's last entry down to its own bucket at 0.
        units, used, turn = [], 0, None
        budget = chunk_budget(name, slot, r)
        logged = step["settle"]["units"]
        while cur["day"] and cur["next"] < len(accounts):
            if units and (used >= budget or len(units) >= r["systemChunkItems"]):
                break
            if len(units) == len(logged):
                units.append({"more": True})
                break
            lu = logged[len(units)]
            n = cur["day"]
            a = accounts[cur["next"]]
            if cur["bucketsLeft"] == 0:
                # The account's first unit reads its Incident: the step of
                # its period on the day holds for its walk (7.5).
                cur["bucketsLeft"], cur["creditsLeft"] = len(lists[a]), r["maxPayoutCredits"]
                cur["step"] = incident_step(incident(a), n)
            j = cur["bucketsLeft"] - 1
            k = lists[a][j]
            h = key_bucket(a, k)
            b = buckets.get((a, k))
            unit = {"keyId": k, "index": str(j)}
            uv, phi = bal.get((UNVESTED, h), 0), bal.get((FEE_ACCRUAL, h), 0)
            # The block's shared reads at its first unit, the account's turn.
            unit_work = (0 if units else pr["chunk"]) + (pr["account"] if turn != a else 0)
            turn = a
            paid_out = to_claimable = False
            to = receiver_of(a)
            key_fold = k != ZERO and auth.get(k) != a and b["lastDay"] < n
            if key_fold or (k == ZERO and to != a):
                # The fold (7.5): a step 2 or 3 incident forfeits U first.
                # A key bucket's rest goes to its key's bucket under the
                # account that names it now, enrolled there, or to the own
                # bucket; an own bucket's to its receiver's, listed.
                unit_work += pr["fold"]
                f = fold_forfeit(uv, cur["step"])
                pools["FORFEIT_POOL"] += f
                uv -= f
                if key_fold and auth.get(k) is not None:
                    into, into_key = auth[k], k
                    enroll(into, k, n)
                elif key_fold:
                    into, into_key = a, ZERO
                else:
                    into, into_key = to, ZERO
                    list_account(to)
                dest = key_bucket(into, into_key)
                for kind, amount in ((UNVESTED, uv), (FEE_ACCRUAL, phi)):
                    bal[(kind, h)] = 0
                    bal[(kind, dest)] = bal.get((kind, dest), 0) + amount
                # An own bucket's record goes with its fold; the account's
                # Incident stays.
                if key_fold:
                    remove_bucket(a, k)
                elif b is not None:
                    del buckets[(a, ZERO)]
                unit["fold"] = {"to": into, "keyId": into_key, "forfeited": str(f), "unvested": str(uv),
                                "fees": str(phi)}
            else:
                unit_work += pr["settled"]
                step_ = cur["step"]
                f = uv if step_ in (2, 3) else 0
                uv -= f
                rel = release_by(uv, r)
                uv -= rel
                kd = key_days.get((n, k)) if k != ZERO else None
                if kd is not None and kd[0] != a:
                    kd = None
                issue, ret = keep[k] if kd is not None and not step_ else (0, 0)
                pools["FORFEIT_POOL"] += f - ret
                pools["issued"] += issue
                uv += issue + ret
                # 1.13: an own bucket in AUTO adds its account's
                # claimable; the payout follows the mode of the account it
                # reaches.
                owed = 0
                if k == ZERO and delivery.get(a, [AUTO, 0])[0] == AUTO:
                    owed = delivery.pop(a, [AUTO, 0])[1]
                x_pay = rel + phi + owed
                credits = lu.get("credits", [])
                if x_pay:
                    unit_work += pr["mode"]
                    paid_out = True
                if x_pay and delivery.get(to, [AUTO, 0])[0] == CLAIM:
                    unit_work += pr["toClaimable"]
                    to_claimable = True
                    assert [(c["to"], c["id"], c["amount"], "fee" in c) for c in credits] == \
                        [("claimable", to, x_pay, False)], (name, i)
                    delivery[to][1] += x_pay
                else:
                    unit_work += pr["credit"] * len(credits)
                fees = sum(c.get("fee", 0) for c in credits)
                assert sum(c["amount"] for c in credits) + fees == x_pay, (name, i)
                assert bool(credits) == bool(x_pay), (name, i)
                assert all(c["fee"] == r["payoutCreditFee"] for c in credits if "fee" in c), (name, i)
                counted = sum(1 for c in credits if "fee" in c)
                assert counted <= min(cur["creditsLeft"], cur["dayCreditsLeft"]), (name, i)
                cur["creditsLeft"] -= counted
                cur["dayCreditsLeft"] -= counted
                pools["FEE_POOL"] += fees
                unassigned += fees
                last_day = b["lastDay"] if b else 0
                # Idle, an own bucket only: nothing awarded, released,
                # accrued, forfeited or charged and no unvested balance
                # (7.5). A key bucket leaves by its fold.
                removed = idle(k, issue + ret, rel, phi, f, fees, uv)
                bal[(UNVESTED, h)], bal[(FEE_ACCRUAL, h)] = uv, 0
                if kd is not None:
                    del key_days[(n, k)]
                if removed:
                    buckets.pop((a, k), None)
                else:
                    buckets[(a, k)] = {"index": j, "lastDay": last_day}
                unit.update({key: str(v) for key, v in zip(RECORD_FIELDS, (
                    issue + ret, rel, phi, f, fees, uv, issue, ret))}, removed=removed)
                if owed:
                    unit["claimablePaid"] = str(owed)
            cur["bucketsLeft"] = j
            unit["accountDone"], unit["accountRemoved"] = j == 0, False
            if j == 0:
                cur["creditsLeft"], cur["step"] = 0, 0
                if len(lists[a]) == 1 and (a, ZERO) not in buckets:
                    remove_account(a)
                    unit["accountRemoved"] = True
                else:
                    cur["next"] += 1
                if cur["next"] >= len(accounts):
                    finish(n)
            # The work less its route reads, which are chain-exec's: none
            # for a fold, an address account, an account whose routes are
            # not read, a payout of 0 or one to claimable.
            reads = lu["work"] - unit_work
            if not paid_out or to_claimable or a[:26] == "0x" + "0" * 24 or a in held or to != a:
                assert reads == 0, (name, i, reads)
            else:
                assert reads >= 500 and reads % 10 == 0, (name, i, reads)
            if j == 0:
                turn = None
            used += lu["work"]
            units.append(unit)
        assert vote_check(step["votes"], lambda d: closed(d, r), clock.day) is None, (name, i)
        # The block's transactions: a stand-in fee's base and tip, and
        # section 8's Incidents.
        today = clock.day(slot)
        proposer = step["proposer"]
        txs = step.get("txs", {})

        def tip_to(tip):
            """A tip to a key no authorization names joins FEE_POOL and
            unassigned, as a base fee does (7.3)."""
            nonlocal unassigned
            if proposer["account"] is None:
                pools["FEE_POOL"] += tip
                unassigned += tip
            else:
                credit_fees(proposer["account"], proposer["keyId"], tip, today)
        if "fee" in txs:
            pools["FEE_POOL"] += txs["fee"]["base"]
            unassigned += txs["fee"]["base"]
            tip_to(txs["fee"]["tip"])
        # Every stand-in a block gives is one this replay knows. statusLog's
        # `merged` (O into M) changes no receiver: O's mergedInto is in its
        # first state.
        assert set(txs) <= {"fee", "incidents", "incident", "listedX", "bucketBK", "bucketBJ", "bucketXOwn",
                            "incidentX", "finishedDay", "payoutSet", "route", "bound", "ru", "mergeStep1", "merge",
                            "merged", "status", "standIn", "transactions", "fault", "write", "move"}, (name, i, set(txs))
        # Section 7's stand-ins for 5.7: a binding, a merge's start and end.
        if isinstance(txs.get("bound"), dict):
            addr, pid = "0x" + "0" * 24 + txs["bound"]["address"][2:], txs["bound"]["principalId"]
            if "ru" in txs:
                # The binding's read of the address's AwardDelivery, its
                # move when it holds a claimable, and the incident move.
                assert txs["ru"] == 500 + (1_500 if delivery.get(addr, [AUTO, 0])[1] else 0) + W_INCIDENT_MOVE, \
                    (name, i)
            receiver[addr] = pid
        if "mergeStep1" in txs:
            q, p_ = (x["accounts"][n_] for n_ in txs["mergeStep1"].split(" into "))
            receiver[q] = p_
            assert txs["ru"] == 5_000 + W_BINDING * wallets.get(q, 0), (name, i)
        if "merge" in txs:
            q, p_ = (x["accounts"][n_] for n_ in txs["merge"].replace(", to its end", "").split(" into "))
            assert txs["status"] == 4 and receiver_of(q) == p_, (name, i)
        if award:
            for kind, what in sorted(txs.get("standIn", {}).items()):
                stand_in(aw, kind, what, txs["standIn"], move, receiver, held, seen, (name, i))
            for t in txs["transactions"]:
                fee_paid = award_tx(aw, t, delivery, pools, list_account, put_delivery, today, r, seen, (name, i))
                if fee_paid:
                    base, tip, credit_fees_paid = fee_paid
                    pools["FEE_POOL"] += base + credit_fees_paid
                    unassigned += base + credit_fees_paid
                    tip_to(tip)
        # Section 8's incidents, a day each; foldReceiverLog's X's, its
        # record and listing given; and X after N0's settle.
        for inc in txs.get("incidents", []):
            write_period(inc["account"], inc["day"], inc["day"], inc["step"])
        if "write" in txs:
            # settleWriteLog's 8.5 write during a running settle (7.2 at
            # the draft): a period covering u joins.
            w = txs["write"]
            write_period(w["account"], w["fromDay"], w["toDay"], w["step"])
            assert incident(w["account"]) == txs["incident"], (name, i)
        elif "move" in txs:
            # A wallet's move (5.7): the giver's period from o, when its
            # toDay is o or later.
            g, r_ = txs["move"]["from"], txs["move"]["to"]
            o_, u_ = (cur["day"] or cur["finishedDay"]) + 1, cur["day"] or cur["finishedDay"] + 1
            rec = move_incident(incident(g), incident(r_), o_, u_)
            if rec is not None:
                incidents[r_] = rec
            assert incident(r_) == txs["incident"], (name, i)
        elif "fault" in txs:
            # v1SettleLog's class-S fault with exclusion off (8.5): the
            # ladder's day and no period, step 0, which the walk reads.
            f, rec = txs["fault"], txs["incident"]
            assert not f["excludes"] and (rec["fromDay"], rec["toDay"], rec["step"]) == (0, 0, 0), (name, i)
            assert rec["lastIncidentDay"] == f["fromDay"], (name, i)
            assert rec["prevIncidentDay"] == incident(f["account"])["lastIncidentDay"], (name, i)
            incidents[f["account"]] = dict(rec)
        elif "incident" in txs:
            xa, rec = x["accounts"]["X"], txs["incident"]
            write_period(xa, rec["fromDay"], rec["toDay"], rec["step"])
            assert incident(xa) == rec, (name, i)
            assert listing(xa) == txs["listedX"], (name, i)
        if "incidentX" in txs:
            xa, ba = x["accounts"]["X"], x["accounts"]["B"]
            for (a_, k_), want in (((ba, x["keys"]["K"]), txs["bucketBK"]), ((ba, x["keys"]["J"]), txs["bucketBJ"]),
                                   ((xa, ZERO), txs["bucketXOwn"])):
                got = buckets.get((a_, k_))
                assert (got is None) == (want is None), (name, i, a_, k_)
                assert got is None or (got["index"], got["lastDay"]) == (want["index"], want["lastDay"]), \
                    (name, i, a_, k_)
            assert listing(xa) == txs["listedX"] and incident(xa) == txs["incidentX"], (name, i)
        # The block's end (7.3): the proposer's block, then each vote's fee
        # share and weight, the shares whose window closed, its own share.
        if proposer["account"] is not None:
            earn(today, proposer["account"], proposer["keyId"], 1, 0)
        credits = []
        for v in step["votes"]:
            # A key no authorization names earns nothing and is paid no
            # share, which returns through unassigned when it closes.
            if v["w"] == 0 or v["account"] is None:
                continue
            fs = shares.get(v["slot"])
            if fs is not None and fs[1]:
                c = fs[0] * v["w"] // fs[1]
                fs[2] += c
                pools["FEE_POOL"] -= c
                credit_fees(v["account"], v["keyId"], c, today)
                credits.append({"slot": str(v["slot"]), "keyId": v["keyId"], "amount": str(c)})
            earn(clock.day(v["slot"]), v["account"], v["keyId"], 0, v["w"])
        for s in sorted(shares):
            if clock.epoch(s) + r["voteInclusionEpochs"] > clock.epoch(slot):
                break
            unassigned += shares[s][0] - shares[s][2]
            del shares[s]
        shares[slot] = [unassigned, w_of(slot), 0]
        unassigned = 0
        live = sorted(shares)
        got = {"start": got_start, "units": units,
               "cursor": dict({k: str(cur[k]) for k in ("finishedDay", "day", "next", "bucketsLeft", "creditsLeft",
                                                         "dayCreditsLeft", "step")},
                              accounts=str(len(accounts)), splits=[split_str(s) for s in cur["splits"]]),
               "feeCredits": credits,
               "liveFeeShares": [{"slot": str(s), "amount": str(shares[s][0]), "totalWeight": str(shares[s][1]),
                                  "paid": str(shares[s][2]),
                                  "nextSlot": str(live[j + 1] if j + 1 < len(live) else 0)}
                                 for j, s in enumerate(live)],
               "pools": {k: str(v) for k, v in pools.items()}}
        if award:
            got["delivery"] = {n: (None if aw["names"][n] not in delivery else
                                   [str(e) for e in delivery[aw["names"][n]]]) for n in step["awardDelivery"]}
            # Each address account's own balance, which its
            # AWARD_DELIVERY_SET at principal zero pays from.
            for n, a_ in aw["names"].items():
                if a_[:26] == "0x" + "0" * 24 and n in step["balances"]:
                    assert aw["addr"].get(a_, 0) == step["balances"][n], (name, i, n)
        out[f"{name}/{i}"] = (got, log7_want(step))
        # The block's AUTH section, a stand-in: the names from the next
        # block's settle on.
        for e in step.get("authorizationChanges", []):
            if e["account"] is None:
                auth.pop(e["keyId"], None)
            else:
                auth[e["keyId"]] = e["account"]
        parent = slot
    if name in ("awardDelivery.log", "awardDelivery.edgeLog"):
        assert all(seen.values()), (name, seen)
    elif name == "awardDelivery.switchLog":
        assert seen == {"claims": 0, "sets": 2, "moves": 0}, (name, seen)
    elif name == "awardDelivery.capLog":
        assert seen == {"claims": 1, "sets": 0, "moves": 0}, (name, seen)
    return out


def log7_want(step):
    """What a section 7 log's step gives, in the shape replay_log7
    computes."""
    if "invalid" in step:
        return {"invalid": step["invalid"]}
    st = step.get("start")
    c = step["settleCursor"]
    units = []
    for u in step["settle"]["units"]:
        w = {"keyId": u["keyId"], "index": str(u["index"]), "accountDone": bool(u.get("accountDone")),
             "accountRemoved": bool(u.get("accountRemoved"))}
        if "fold" in u:
            f = u["fold"]
            w["fold"] = {"to": f["to"], "keyId": f["keyId"],
                         **{k: str(f[k]) for k in ("forfeited", "unvested", "fees")}}
        else:
            w.update({k: str(u["record"][k]) for k in RECORD_FIELDS}, removed=u["record"]["removed"])
            if "claimablePaid" in u["record"]:
                w["claimablePaid"] = str(u["record"]["claimablePaid"])
        units.append(w)
    want = {
        "start": None if st is None else {k: str(st[k]) for k in (
            "day", "issuance", "forfeitPool", "returned", "slots", "voteTotal", "keys", "work")},
        "units": units,
        "cursor": dict({k: str(c[k]) for k in ("finishedDay", "day", "accounts", "next", "bucketsLeft",
                                                "creditsLeft", "dayCreditsLeft", "step")},
                       splits=[split_str(c[k]) for k in ("proposerIssue", "voterIssue", "proposerReturn",
                                                          "voterReturn")]),
        "feeCredits": [{"slot": str(f["slot"]), "keyId": f["keyId"], "amount": str(f["amount"])}
                       for f in step["feeCredits"]],
        "liveFeeShares": [{k: str(f[k]) for k in ("slot", "amount", "totalWeight", "paid", "nextSlot")}
                          for f in step["liveFeeShares"]],
        "pools": {"FEE_POOL": str(step["balances"]["FEE_POOL"]),
                  "FORFEIT_POOL": str(step["balances"]["FORFEIT_POOL"]), "issued": str(step["issued"])},
    }
    if "awardDelivery" in step:
        want["delivery"] = {n: None if d is None else [str(d["mode"]), str(d["claimable"])]
                            for n, d in step["awardDelivery"].items()}
    return want


LOGS7 = ("feeShareLog", "settleLog", "incidentLog", "accountChangeLog", "keyMoveLog", "foldReceiverLog",
         "zeroWeightLog", "voteDayLog", "ruleChangeLog", "unnamedKeyLog", "slotLengthLog")

# The logs move 4 moved, which this model does not
# replay. Their settle is move 4's: the walk of several days and its range,
# a bucket's start at its enrolment day, the dropped key's fold into its own
# bucket, the leaver's own bucket for the off-roster list and the closed
# form, which this model's one-day walk does not have. chain-econ's Rust
# replays them, bit-exact against the vectors, in tests/spec_settle.rs's
# move 4 models (E10). Porting move 4's walk here is NEXT-TRAIN's. The last
# three are the reference's walks with a write while they run (7.2,
# 7.5), whose units read a step the start did not: tests/spec_settle_logs.rs
# and chain-exec's tests/spec_awards.rs replay them.
MOVED7 = ("statusLog", "emptyStartLog", "foldLog", "creditDayLog", "keyFollowLog", "bindingLog", "mergeLog",
          "walkLog", "v1SettleLog", "relistLog", "settleWriteLog", "midWalkIncidentLog", "firstDayJoinLog",
          "ownHeldStepLog")
# Section 1's award delivery logs (1.13) move 4 moved, named in spec7.
MOVED1 = ("log", "edgeLog")


def spec7(seven, delivered):
    """Every pure number of vectors.json section "7", the logs' parts that
    are chain-econ's, and those of section 1's award delivery logs (1.13):
    {item: (result, want)}."""
    out = spec7_static(seven)
    # The logs' rule set (7.7): the values they change from rule version 1.
    assert seven["logRules"] == {k: LOG_RULES[k] for k in seven["logRules"]}, seven["logRules"]
    for name in LOGS7:
        out.update(replay_log7(name, seven[name]))
    # The rest are move 4's (MOVED7): named here, never passed over unseen.
    logs = {k for k in seven if k.endswith("Log")}
    assert logs - set(LOGS7) - set(MOVED7) <= {"offRosterLog", "dustCloseLog"}, sorted(logs - set(LOGS7))
    # Of section 1's award delivery logs, move 4 moved two: log's block 15
    # settles at move 4's prices, and edgeLog's block 6 puts E2 on the
    # off-roster list. tests/spec_settle.rs's move 4 models replay them
    # (E10); this model replays the other two.
    logs = {k for k in delivered if k == "log" or k.endswith("Log")}
    assert logs == set(MOVED1) | {"switchLog", "capLog"}, sorted(logs)
    edge = dict(delivered, log=delivered["edgeLog"])
    del edge["accounts"]
    out.update(replay_log7("awardDelivery.switchLog", dict(edge, log=delivered["switchLog"])))
    out.update(replay_log7("awardDelivery.capLog", dict(edge, log=delivered["capLog"]["log"],
                                                        rules=delivered["capLog"]["rules"])))
    return out


# ------------------------------------------------- 6.5 the mempool

def beats(new, old, b2):
    """6.5: maxFee and tipPerRU each higher and at least 10% higher, and
    tipPerRU at least b2 / 10 higher, in exact integers."""
    up = lambda n, o: n > o and 10 * n >= 11 * o
    return up(new["maxFee"], old["maxFee"]) and up(new["tipPerRU"], old["tipPerRU"]) and \
        10 * (new["tipPerRU"] - old["tipPerRU"]) >= b2


def rank(x):
    """The highest maxFee, then the highest tipPerRU, then the lowest
    txId."""
    return (-x["maxFee"], -x["tipPerRU"], x["txId"])


def offer(state, new, b2):
    """A node's state for one nonce once `new` arrives, and the result:
    held at most four, ranked; refused 0x0383 when a held version beats
    it, when four held versions rank above it, or when eight have been
    accepted since it last held none."""
    held = state["held"]
    if any(x["txId"] == new["txId"] for x in held):
        return state, "held"
    if any(beats(x, new, b2) for x in held):
        return state, "refused 0x0383: a held version beats it"
    kept = sorted([x for x in held if not beats(new, x, b2)] + [new], key=rank)[:4]
    if all(x["txId"] != new["txId"] for x in kept):
        return state, "refused 0x0383: four held versions rank above it"
    if state["accepted"] >= 8:
        return state, "refused 0x0383: eight versions accepted"
    return {"held": kept, "accepted": state["accepted"] + 1}, "held"


def leave(state, label):
    held = [x for x in state["held"] if x["label"] != label]
    return {"held": held, "accepted": state["accepted"] if held else 0}


def held_set(versions, b2):
    unbeaten = [x for x in versions if not any(beats(y, x, b2) for y in versions)]
    return sorted(unbeaten, key=rank)[:4]


def econ_ops_only(c):
    """Whether every op of a case is a block's end, a settle or a chunk."""
    return c["kind"] in ("settle", "blockEnd", "conservation") and all(
        o["op"] == "blockEnd" or (o["op"] == "system" and o["body"]["type"] in ("REWARD_AND_FEE_SETTLE", "SETTLE_CHUNK"))
        for o in c["ops"])


def replay(c):
    """A case's result: its post, and the reason its one refused op was
    refused. A refused op changes nothing; the ops after it run."""
    l = Ledger(c["pre"])
    assert l.conserved(), c["id"]
    refused = []
    for op in c["ops"]:
        before = l.json()
        try:
            l.apply(op)
        except Refused as e:
            assert l.json() == before, c["id"]
            refused.append(str(e))
        assert l.conserved(), c["id"]
    result = {"post": in_any_order(l.json())}
    if refused:
        result["refused"] = refused[0] if len(refused) == 1 else refused
    return result


def canonical(v):
    return json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def transfer_v1(l, op, block, index):
    """A BALANCE_TRANSFER of rule version 1 (P61 1.3, 6.3): its receipt,
    and whether its `charge` is 6.3's. The payer is the signing wallet's
    Balance[ADDRESS a]; step 6 by field; fee coverage; the reservation;
    the handler's self transfer (0x2901) and balance (0x1007); the direct
    credit; the base to FEE_POOL and the tip to the proposer key's bucket,
    or FEE_POOL when no authorization names the key."""
    h, body = op["header"], op["body"]
    payer = h["keyId"]
    fees = {f["resource"]: int(f["baseFee"]) for f in block["baseFees"]}
    b1, b2 = fees[1], fees[2]
    n, mw, ru = int(op["txBytes"]), int(h["maxWork"]), int(op["ruUsed"])
    max_fee, tip = int(h["maxFee"]), int(h["tipPerRU"])
    worst, reserve, _ = fee_terms(b1, b2, n, mw, max_fee, tip)
    base = n * b1 + ru * b2
    t = ru * min(tip, (max_fee - base) // ru) if max_fee >= base else None
    charge_ok = t is not None and op["charge"] == {"reserve": str(reserve), "base": str(base), "tip": str(t)}

    def receipt(status, code, detail, fee):
        return {"txIndex": index, "status": status, "code": code, "detail": detail, "feeCharged": str(fee)}
    amount, kind, to = int(body["amount"]), body["recipientKind"], body["recipient"]
    # Step 6 in field order (1.3).
    if body["assetId"] != ASSET:
        return receipt("inadmissible", 0x010D, 1 << 16, 0), charge_ok
    if not 1 <= amount <= CAP:
        return receipt("inadmissible", 0x0109, 2 << 16, 0), charge_ok
    if kind != 2:
        return receipt("inadmissible", 0x010A, 3 << 16, 0), charge_ok
    if to[:26] != "0x" + "0" * 24 or int(to, 16) == 0:
        return receipt("inadmissible", 0x010D, 4 << 16, 0), charge_ok
    if body["memo"] is not None:
        return receipt("inadmissible", 0x010D, 5 << 16, 0), charge_ok
    code, detail = coverage(worst, reserve, True, max_fee, l.get(ADDRESS, payer), None)
    if code:
        return receipt("inadmissible", code, detail, 0), charge_ok
    left = l.get(ADDRESS, payer) - reserve
    l.put(ADDRESS, payer, left)
    if to == payer:
        code, detail = 0x2901, 4 << 16
    elif amount > left:
        code, detail = 0x1007, 2 << 16
    else:
        l.put(ADDRESS, payer, left - amount)
        l.put(ADDRESS, to, l.get(ADDRESS, to) + amount)
        code, detail = 0, 0
    # After 0x1009 the work is maxWork (5.4); no case here meets it.
    x = charge(b1, b2, n, ru, max_fee, tip, reserve)
    l.put(SYSTEM, FEE_POOL, l.get(SYSTEM, FEE_POOL) + x["base"])
    if block["proposer"] == ZERO:
        l.put(SYSTEM, FEE_POOL, l.get(SYSTEM, FEE_POOL) + x["tip"])
    else:
        l.put(FEE_ACCRUAL, block["proposer"], l.get(FEE_ACCRUAL, block["proposer"]) + x["tip"])
    l.put(ADDRESS, payer, l.get(ADDRESS, payer) + x["refund"])
    return receipt("ok" if code == 0 else "failed", code, detail, x["charge"]), charge_ok


def replay_v1(c):
    """A case of kind v1: its post, receipts, refusals, and whether every
    transfer's `charge` is 6.3's."""
    l = Ledger(c["pre"])
    l.v1 = True
    assert l.conserved(), c["id"]
    receipts, refused, charges_ok = [], [], True
    for i, op in enumerate(c["ops"]):
        if op["op"] == "tx":
            r, ok = transfer_v1(l, op, op.get("block", c.get("block")), i)
            receipts.append(r)
            charges_ok = charges_ok and ok
            continue
        before = l.json()
        try:
            l.apply(op)
        except Refused as e:
            assert l.json() == before, c["id"]
            refused.append(str(e))
    assert l.conserved(), c["id"]
    return {"post": in_any_order(l.json()), "receipts": receipts, "refused": refused, "charges": charges_ok}


# The current Lean model, this replay and chain-econ agree on
# the v1 cases. All three reject v1/transfer/to-principal at
# step 6 (section 1.3, code 0x010A, field 3).
# The stale v1 file's cases that fold key 3's bucket into its bucket under
# the account the key moved to, which rule version 1, with no link, folds
# into the account's own (7.5; lean_v1.rs's DIFFERS): the draft's
# pre-move-4 file; the fold to the namer was removed upstream (the draft
# folds within the account).
V1_DIFFERS = (
    "v1/settle/fold-ahead",
    "v1/settle/fold-behind",
    "v1/run/two-days",
)
# The Lean model's conservation.json case that differs on the spec's side:
# the draft's fold to the namer, changed; the conservation row's
# settle walk is allow-listed (replay.rs's LEAN_DIFFERS says
# more). It must still differ, and every other case agree.
LEAN_DIFFERS = (
    "settle/fold-to-other-account",
)


def in_any_order(records):
    """A case's records as the format compares them: each family's in any
    order, sorted here by canonical JSON."""
    return {k: sorted(v, key=canonical) if isinstance(v, list) else v for k, v in records.items()}


def _p(n, into=None):
    return {"principal": "0x" + "0" * 63 + str(n), "mergedInto": None if into is None else "0x" + "0" * 63 + str(into)}


BAD_STARTS = (
    # A principal listed twice.
    {"Principal": [_p(1), _p(1)]},
    # A mergedInto that names a principal with no record.
    {"Principal": [_p(2, 1)]},
    # A mergedInto that names a merged principal.
    {"Principal": [_p(1), _p(2, 1), _p(3, 2)]},
)


def refuses_bad_starts():
    """Whether each of BAD_STARTS fails the starting state's checks, and a
    good one and a bound address with no Receivable pass."""
    empty = {"Balance": [], "IssuedTotal": [{"asset": ASSET, "total": "0"}], "DailyRecord": [], "FeeShare": []}
    for extra in BAD_STARTS:
        try:
            Ledger({**empty, **extra})
        except AssertionError:
            continue
        return False
    Ledger({**empty, "Principal": [_p(1), _p(3, 1), _p(2, 1)]})
    Ledger({**empty, "AddressBinding": [{"address": "0x" + "a1" * 20, "principalId": _p(1)["principal"]}],
            "Receivable": [], "Pending": []})
    # 1.13: the claimable is a Balance of holder kind 27, so a state
    # conserves when every balance, the claimables among them, adds up to
    # the issued total. A record is {account, mode}, CLAIM's.
    a = _p(1)["principal"]

    def claim_state(claimable, issued, delivery):
        return {"Balance": [{"holderKind": CLAIMABLE, "holder": a, "asset": ASSET, "amount": str(claimable)}],
                "IssuedTotal": [{"asset": ASSET, "total": str(issued)}], "DailyRecord": [], "FeeShare": [],
                "AwardDelivery": [delivery]}
    if not Ledger(claim_state(40, 40, {"account": a, "mode": CLAIM})).conserved() \
            or Ledger(claim_state(40, 39, {"account": a, "mode": CLAIM})).conserved():
        return False
    # The old form is refused, not read: a CLAIM_POOL balance, an
    # AwardDelivery with a claimable; and a record of AUTO, which no rule
    # writes.
    old_pool = {"Balance": [{"holderKind": SYSTEM, "holder": OLD_CLAIM_POOL_ID, "asset": ASSET, "amount": "40"}],
                "IssuedTotal": [{"asset": ASSET, "total": "40"}], "DailyRecord": [], "FeeShare": [],
                "AwardDelivery": [{"account": a, "mode": CLAIM}]}
    for state, why in ((old_pool, "a CLAIM_POOL balance, the old form"),
                       (claim_state(40, 40, {"account": a, "mode": CLAIM, "claimable": "40"}),
                        "an AwardDelivery with a claimable, the old form"),
                       (claim_state(40, 40, {"account": a, "mode": AUTO}), "an AwardDelivery no rule writes")):
        try:
            Ledger(state)
        except AssertionError as e:
            if str(e).startswith(why):
                continue
        return False
    return True


def fee_market_file(path, out, label):
    """Replays a fee-market vector file (format 5 or 6) from its JSON alone:
    each case's result into out by id, as its SHA-256. Returns how many
    differ."""
    bad = 0
    with open(path, encoding="utf-8") as f:
        fm = json.load(f)
    assert fm["format"] in ("6529-fee-market-vectors/5", "6529-fee-market-vectors/6")
    v1 = [(j["id"], resource(j)) for j in fm["resources"]]
    for c in fm["cases"]:
        rules = [(j["id"], resource(j)) for j in c["resources"]] if "resources" in c else v1
        parent_rules = [(j["id"], resource(j)) for j in c["parentResources"]] if "parentResources" in c else v1
        if c["kind"] == "market" and "refused" in c:
            # Format 6: a rule set 3.2 refuses.
            result, want = {"refused": rules_refusal(rules)}, {"refused": c["refused"]}
        elif c["kind"] == "market":
            assert rules_refusal(rules) is None and rules_refusal(parent_rules) is None
            result = fee_case(c, rules, parent_rules)
            pairs = lambda x: [[f["resource"], f["baseFee"]] for f in x]
            want = [{"baseFees": pairs(b["baseFees"]), "refused": b["refused"]} if "refused" in b else
                    {"baseFees": pairs(b["baseFees"]), "resourcesCe": b["resourcesCe"], "feeMarket": pairs(b["feeMarket"])}
                    for b in c["blocks"]]
        elif c["kind"] in ("charge", "due", "work", "claim"):
            result, want = fee_case(c, rules, parent_rules), c["expect"]
        else:
            result, want = fee_case(c, rules, parent_rules), {"valid": c["valid"]}
            # The reason too, as chain-econ prints it.
            if resource_refusal(resource(c["resource"])) != c["reason"]:
                bad += 1
                print(f"{label} {c['id']}: the reason differs", file=sys.stderr)
        if result != want:
            bad += 1
            print(f"{label} {c['id']}: differs", file=sys.stderr)
        out[c["id"]] = hashlib.sha256(canonical(result).encode()).hexdigest()
    return bad


def main():
    out = {"ledger": {}, "feeMarket": {}, "lean": {}, "leanFeeMarket": {}, "leanV1": {}, "spec6": {}, "spec7": {}}
    bad = 0
    if not refuses_bad_starts():
        bad += 1
        print("a bad starting state was accepted", file=sys.stderr)
    failed, names = self_tests()
    for name in failed:
        bad += 1
        print(f"self test {name}: fails", file=sys.stderr)
    out["selfTests"] = {name: name not in failed for name in names}
    for name in sorted(os.listdir(os.path.join(VECTORS, "ledger"))):
        with open(os.path.join(VECTORS, "ledger", name), encoding="utf-8") as f:
            v = json.load(f)
        assert v["format"] == "6529-ledger-vectors/1"
        for c in v["cases"]:
            result = replay(c)
            want = {"post": in_any_order(c["post"])}
            if "expect" in c:
                want["refused"] = c["expect"]["refused"]
            if result != want:
                bad += 1
                print(f"{name} {c['id']}: differs", file=sys.stderr)
            out["ledger"][f"{name}/{c['id']}"] = hashlib.sha256(canonical(result).encode()).hexdigest()
    for name in ("conservation.json", "vesting.json"):
        with open(os.path.join(VECTORS, "lean", name), encoding="utf-8") as f:
            v = json.load(f)
        assert v["format"] == "6529-ledger-vectors/1"
        for c in v["cases"]:
            if not econ_ops_only(c):
                continue
            result = replay(c)
            want = {"post": in_any_order(c["post"])}
            if "expect" in c:
                want["refused"] = c["expect"]["refused"]
            listed = name == "conservation.json" and c["id"] in LEAN_DIFFERS
            if (result == want) == listed:
                bad += 1
                print(f"lean/{name} {c['id']}: {'agrees, though listed as differing' if listed else 'differs'}",
                      file=sys.stderr)
            out["lean"][f"{name}/{c['id']}"] = hashlib.sha256(canonical(result).encode()).hexdigest()
    # The Lean model's rule version 1 ledger cases (kind v1).
    with open(os.path.join(VECTORS, "lean", "v1.json"), encoding="utf-8") as f:
        v1 = json.load(f)
    assert v1["format"] == "6529-ledger-vectors/1"
    for c in v1["cases"]:
        result = replay_v1(c)
        want = {"post": in_any_order(c["post"]), "receipts": c.get("receipts", []),
                "refused": [c["expect"]["refused"]] if "refused" in c.get("expect", {}) else [], "charges": True}
        if (result == want) == (c["id"] in V1_DIFFERS):
            bad += 1
            print(f"lean/v1.json {c['id']}: {'differs' if result != want else 'agrees, though listed as differing'}",
                  file=sys.stderr)
        out["leanV1"][c["id"]] = hashlib.sha256(canonical(result).encode()).hexdigest()
    bad += fee_market_file(os.path.join(VECTORS, "fee-market.json"), out["feeMarket"], "fee-market")
    # The Lean model's own fee-market vectors (its model's, in format 6).
    bad += fee_market_file(os.path.join(VECTORS, "lean", "fee-market.json"), out["leanFeeMarket"], "lean/fee-market")
    with open(SPEC_VECTORS, encoding="utf-8") as f:
        spec = json.load(f)
    for item, (result, want) in spec6(spec["6"]).items():
        if result != want:
            bad += 1
            print(f"section 6 {item}: differs", file=sys.stderr)
        out["spec6"][item] = hashlib.sha256(canonical(result).encode()).hexdigest()
    for item, (result, want) in spec7(spec["7"], spec["1"]["awardDelivery"]).items():
        if result != want:
            bad += 1
            print(f"section 7 {item}: differs", file=sys.stderr)
        out["spec7"][item] = hashlib.sha256(canonical(result).encode()).hexdigest()
    with open(os.path.abspath(__file__), "rb") as f:
        out["script"] = hashlib.sha256(f.read().replace(b"\r\n", b"\n")).hexdigest()
    with open(os.path.join(HERE, "replayed.json"), "w", encoding="utf-8", newline="\n") as f:
        json.dump(out, f, indent=2, sort_keys=True)
        f.write("\n")
    n = len(out["ledger"]) + len(out["feeMarket"])
    print(f"{n} cases replayed, {len(out['lean'])} of the Lean model's ledger cases and "
          f"{len(out['leanFeeMarket'])} of its fee-market cases, {len(out['spec6'])} of CHAIN-SPEC "
          f"section 6's, {len(out['spec7'])} of section 7's, {bad} differ")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
