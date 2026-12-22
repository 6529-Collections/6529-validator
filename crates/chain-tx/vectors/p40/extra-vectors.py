"""More signing-digest vectors from P40's own script, for fields its worked
examples leave absent or never use: a present legacyId (bytes16), the two
addresses of ACCOUNT_CONTROL_CHANGE, a bool, a present optional uint64 and
a present memo.

The script loads operation-vectors.py from this directory and calls its
sign_vector() unchanged, so every value comes from P40's reference code.
Python standard library only. Usage:

  python -I extra-vectors.py > extra-vectors.out.txt
"""

import importlib.util
import os
import sys


def _load_p40():
    here = os.path.dirname(os.path.abspath(__file__))
    path = os.path.join(here, "operation-vectors.py")
    spec = importlib.util.spec_from_file_location("p40_vectors", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


P40 = _load_p40()


def cases():
    w = P40.WALLET
    principal = P40.keccak256(b"extra principal")
    grant = P40.keccak256(b"extra grant")
    return [
        ("X1", "IDENTITY_CREATE",
         P40.header(keyType=1, keyId=w, maxWork=60_000),
         {"legacyId": P40.LEGACY_ID, "handle": "", "profileDocCid": b""}),
        ("X2", "ACCOUNT_CONTROL_CHANGE",
         P40.header(principal=principal, keyType=1, keyId=w, nonce=3,
                    feeMode=3, maxFee=10 ** 15, maxWork=40_000),
         {"expectedAnchor": bytes.fromhex("11" * 20),
          "newAnchor": bytes.fromhex("33" * 20),
          "expectedFundsPolicy": 1, "newFundsPolicy": 2}),
        ("X3", "CAPABILITY_ACCEPT",
         P40.header(principal=principal, keyType=1, keyId=w, nonce=4,
                    feeMode=3, maxWork=40_000),
         {"grantId": grant, "expectedVersion": 1, "accept": True}),
        ("X4", "CAPABILITY_REVOKE",
         P40.header(principal=principal, keyType=1, keyId=w, nonce=5,
                    feeMode=3, maxWork=40_000),
         {"grantId": grant, "expectedVersion": 2, "p2pSeqCutoff": 77}),
        ("X5", "BALANCE_TRANSFER",
         P40.header(principal=principal, keyType=1, keyId=w, nonce=6,
                    feeMode=3, maxFee=10 ** 18, maxWork=40_000,
                    tipPerRU=7),
         {"assetId": P40.ASSET_6529, "amount": 1, "recipientKind": 1,
          "recipient": P40.keccak256(b"extra recipient"),
          "memo": P40.keccak256(b"extra memo")}),
    ]


def main():
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(newline="\n")
    for label, name, hdr, body in cases():
        v = P40.sign_vector(name, hdr, body)
        p = "extra.%s.%s" % (label, name)
        print("%s.payloadHash: %s" % (p, P40.h(v["payloadHash"])))
        print("%s.txId: %s" % (p, P40.h(v["txId"])))
        print("%s.unsigned: %s" % (p, P40.h(v["unsigned"])))
    return 0


if __name__ == "__main__":
    sys.exit(main())
