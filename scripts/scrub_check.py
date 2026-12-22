#!/usr/bin/env python3
"""The content check: nothing secret or identifying goes public.

Standard library only (Python 3.10 or later). Usage:

    python scripts/scrub_check.py                # the working tree's files: tracked, and new
                                                 # ones not ignored (CI)
    python scripts/scrub_check.py --strict       # the same, and PENDING items fail too:
                                                 # the gate before publication
    python scripts/scrub_check.py --history      # every blob, commit message, identity and
                                                 # ref name reachable from any local ref
    python scripts/scrub_check.py --self-test    # the rules against built-in samples

Options:
    --also REV        with --history: also scan REV's history (for example
                      FETCH_HEAD after fetching refs/pull/N/merge)
    --denylist FILE   private terms, one per line ('#' starts a comment):
                      community handles, names, host names. Also read from
                      the file named by $SCRUB_DENYLIST. The list itself is
                      never committed anywhere.
    --remote NAME     with --history: compare the remote's refs (git
                      ls-remote, so GitHub's refs/pull/* too) with the local
                      objects and report every ref this run could not scan
    --show            print matches in full (default: masked, because CI
                      logs of a public repository are public too)
    --json FILE       write the findings as JSON (masked unless --show)

What it looks for:
  secret    private keys, key files, keystores, mnemonics, cloud and
            GitHub tokens, JWTs, API keys in URLs, credentials in URLs,
            password and secret assignments
  infra     6529 host names, cloud host names, S3 buckets, AWS ARNs,
            account and resource ids, regions, onion addresses, and IP
            addresses outside the documentation, private and special
            ranges (RFC 5737, RFC 3849, RFC 1918, ...)
  pending   owner decisions still open: a TO CONFIRM placeholder in square
            brackets
  identity  wallet addresses that are not synthetic, a known contract,
            a well-known test account or one of D115's pinned wallets;
            ENS names; e-mail addresses; @handles; profile and drop links;
            drop serials; and every deny-list term

A finding is allowed only by an entry below: ACCEPTED (reviewed and fine
to publish, with the reason) or PENDING (allowed in CI for now, but
still to settle before publication, so --strict refuses it), or by a
`scrub-check: allow(<rule>)` marker on the same line.

Exit status: 0 nothing found, 1 findings, 2 usage or git error.
"""

from __future__ import annotations

import argparse
import bisect
import collections
import dataclasses
import fnmatch
import gzip
import hashlib
import ipaddress
import json
import os
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent

# ---------------------------------------------------------------------------
# What may be published.

# D115 identifies the designated groups' wallets, pinned
# by the protocol (crates/protocol/src/cap.rs, GroupSet::d115). They are the
# only real wallets the code carries, published with it.
D115_WALLETS = frozenset(
    {
        "0x32b8bce7cf8c6203a841b0d08bde5ae89f0af103",
        "0xc2ce4ccef11a8171f443745cea3bceeaadd750c7",
        "0xbecfa2ba5a782d11e1a0e821e8f2e30b6684178c",
        "0x924817154d311bd2de599f3d659d053ab0133e06",
        "0xc6400a5584db71e41b0e5dfbdc769b54b91256cd",
        "0xb7d6ed1d7038bab3634ee005fa37b925b11e9b13",
        "0x6daa633c23615a29471deafae351727867e7dad1",
        "0xa094ca13e855c3e926f9069ee140602ace421fe3",
        "0xfd22004806a6846ea67ad883356be810f0428793",
        "0x8ba68cfe71550efc8988d81d040473709b7f9218",
        "0xe227d0100de9b44a98acdc5ba1ecb7d12188a290",
        "0x1cc42f89b5c13d5a4eec2c151d8037b6597d73fc",
        "0xa743c8c57c425b84cb2ed18c6b9ae3ad21629cb5",
        "0x1b7844cfae4c823ac6389855d47106a70c84f067",
        "0xa857556ff13c2b0d8449375c87f35b2a76a869cb",
        "0x76d078d7e5755b66ff50166863329d27f2566b43",
        "0xc8ca498e59d61eb5c76f7a513b4712aafe483964",
    }
)

# D115 names its wallets by these ENS names; they are 6529 entities.
D115_ENS = frozenset(
    {
        "research.6529.eth",
        "networkmuseum.6529.eth",
        "6529museum.eth",
        "tx3.6529museum.eth",
        "punk6529.eth",
        "fundszn1.6529.eth",
        "fundszn2.6529.eth",
        "fundszn3.6529.eth",
        "fundszn4.6529.eth",
    }
)

# Contracts (each checked to have code on mainnet or Sepolia with
# eth_getCode) and system addresses the code reads or the tests use.
KNOWN_CONTRACTS = {
    # Not a contract: 6529's release-list signing key (AWS KMS, secp256k1),
    # named by its address in releases.json.sig (docs/releases-feed.md).
    "0xf005f32cb7ecf25566b8cf6685394e0cc694b832": "6529's validator release-list key",
    "0xd3d131f027c9784bb078a681be2d567eef45e6d7": "the test-feed builds' release-list key (crates/releases, never a holder's)",
    # Not a contract: the id of 6529's post-quantum release-list key
    # (ML-DSA-87 in AWS KMS): the first 20 bytes of keccak-256 of its public
    # key, named in each list's co-signature (docs/releases-feed.md, 3.5).
    "0x620d6a5043f1b88b70fe111445d3d5858a061476": "6529's post-quantum release-list key id",
    # Not a contract: the id of the test-feed builds' post-quantum key
    # (ML-DSA-87 from the public seed of crates/releases/vectors, never a
    # holder's or 6529's), named in a test list's co-signature.
    "0x1424d792f069405597873acf4f2970d2e8812501": "the test-feed builds' post-quantum key id (crates/releases)",
    "0x33fd426905f149f8376e227d0c9d3340aad17af1": "The Memes by 6529 (ERC-1155)",
    "0x0c58ef43ff3032005e472cb5709f8908acb00205": "6529 Gradient (ERC-721)",
    "0x4db52a61dc491e15a2f78f5ac001c14ffe3568cb": "Meme Lab (ERC-1155)",
    "0x45882f9bc325e14fbb298a1df930c43a874b83ae": "6529 NextGen core (ERC-721)",
    "0x2202cb9c00487e7e8ef21e6d8e914b32e709f43d": "6529 NFT delegation and consolidation registry",
    "0x26bbea7803dcac346d5f5f135b57cf2c752a02be": "Manifold ERC-1155 lazy claim extension",
    "0x00000000219ab540356cbb839cbe05303d7705fa": "beacon deposit contract",
    "0x000f3df6d732807ef1319fb7b8bb8522d0beac02": "EIP-4788 beacon roots",
    "0x0000f90827f1c53a10cb7a02335b175320002935": "EIP-2935 history storage",
    "0x00000961ef480eb55e80d19ad83579a64c007002": "EIP-7002 withdrawal requests",
    "0x0000bbddc7ce488642fb579f8b00f3a590007251": "EIP-7251 consolidation requests",
    "0x4e59b44847b379578588920ca78fbf26c0b4956c": "deterministic CREATE2 deployer",
    "0x142fd5b9d67721efda3a5e2e9be47a96c9b724a4": "Manifold ERC-1155 creator implementation (The Memes')",
    # The provers' verifiers (contracts/README.md cites two sources for each).
    "0x397a5f7f3dbd538f23de225b51f532c34448da9b": "SP1 verifier gateway, Groth16",
    "0x3b6041173b80e77f038f3f2c0f9744f04837185e": "SP1 verifier gateway, PLONK",
    "0xb69f2584cbcff99a58c4e7002e8b89af54a6f4e2": "SP1 v6.1.0 Groth16 verifier",
    "0xc3c6dddac8829b233dc6536ec024775a57b0af2a": "SP1 v6.1.0 PLONK verifier",
    "0x99a74a05a0fabeb217c1a329b0dac59a1fa52508": "SP1 v6.0.0 Groth16 verifier",
    "0x8a0fd5e825d14368d90fe68f31fceae3e17afc5c": "SP1 v6.0.0 PLONK verifier",
    "0xcafef00d348adbd57c37d1b77e0619c6244c6878": "the SP1 gateways' owner (a Safe)",
    "0x8eab2d97dfce405a1692a21b3ff3a172d593d319": "RISC Zero verifier router",
    "0x0b144e07a0826182b6b59788c34b32bfa86fb711": "RISC Zero router's timelock",
    "0x2a098988600d87650fb061ffaff08b97149fa84d": "RISC Zero 3.0 Groth16 verifier",
    "0x9f9994eb4cb5200198fefb470f8b50301662e696": "RISC Zero 3.0 emergency stop",
    "0xda8f3de6fbbdb261ac771b813a578a7abda6b2b1": "RISC Zero 2.1 emergency stop",
    "0x2e5bcc9959db5f5016f830e47943b07242cb2609": "RISC Zero emergency stop's owner (a Safe)",
    "0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2": "WETH9",
    "0x00000000000c2e074ec69a0dfb2997ba6c7d2e1e": "ENS registry",
    # 6529 Approvals: the contract rule version 18 reads, its first version,
    # and the test Safe whose approvals on Sepolia the vectors record
    # (approvals_v2_vectors.rs; the contract's deployment record).
    "0x9636a7bd8fa653d9cb1a718b7ccceeb97215603e": (
        "6529 Approvals v2, rule version 18's approvalsContract: CREATE2 through the deterministic deployer, "
        "salt keccak256('6529chain.approvals.v2'), the same address on every network; deployed on Sepolia"
    ),
    "0x9b34487efdc7796998ab13635b832dd83b2b6b5e": (
        "6529 Approvals v1, on Sepolia: the first version's address, which rule version 18 refuses"
    ),
    "0x2ac836ee061fadf0d94f9a3c3c9f5a021229b80b": (
        "the 6529 test Safe on Sepolia whose three approvals the vectors record"
    ),
    # Not a contract: the shared 6529 Sepolia test deployer key, which sent
    # Approvals v2's deployment and made the vectors' key wallet approval.
    "0x26a3f4505145b5e6164260cc868e50ddd9863697": "the 6529 Sepolia test deployer key (Approvals v2's sender)",
}

# Accounts whose private keys are published (tooling defaults and
# specification examples), so they belong to no one.
WELL_KNOWN_TEST_ACCOUNTS = {
    "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266": "Anvil/Hardhat account 0",
    "0x70997970c51812dc3a010c7d01b50e0d17dc79c8": "Anvil/Hardhat account 1",
    "0x3c44cdddb6a900fa2b585dd299e03d12fa4293bc": "Anvil/Hardhat account 2",
    "0x90f79bf6eb2c4f870365e785982e1f101e93b906": "Anvil/Hardhat account 3",
    "0x15d34aaf54267db7d7c367839aaf71a00a2c6a65": "Anvil/Hardhat account 4",
    "0x9965507d1a55bcc2695c58ba16fb37d819b0a4dc": "Anvil/Hardhat account 5",
    "0x976ea74026e726554db657fa54763abd0c3a0aa9": "Anvil/Hardhat account 6",
    "0x14dc79964da2c08b23698b3d3cc7ca32193d9955": "Anvil/Hardhat account 7",
    "0x23618e81e3f5cdf7f54c3d65f7fbc0abf5b21e8f": "Anvil/Hardhat account 8",
    "0xa0ee7a142d267c1f36714e4a8f75612f20a79720": "Anvil/Hardhat account 9",
    "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf": "secp256k1 private key 1",
    "0x2b5ad5c4795c026514f8317c7a215e218dccd6cf": "secp256k1 private key 2",
    "0x6813eb9362372eef6200f3b1dbc3f819671cba69": "secp256k1 private key 3",
    "0xcd2a3d9f938e13cd947ec05abc7fe734df8dd826": "EIP-712 example signer (keccak('cow'))",
    "0x7109709ecfa91a80626ff3989d68f67f5b1dd12d": "Foundry cheatcodes (HEVM)",
    "0x7fa9385be102ac3eac297483dd6233d62b3e1496": "Foundry default test contract",
    "0x1804c8ab1f12e6bbf3894d4083f33e07309d1f38": "Foundry default sender",
}

# Onion services of public organizations, used by the Tor tests.
WELL_KNOWN_ONIONS = {
    "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion": "The Tor Project's website",
}

# Host names that are public services, not 6529 infrastructure.
ALLOWED_HOSTS = frozenset(
    {
        "6529.io",
        "www.6529.io",
        "api.6529.io",  # the website's public API (the comparison's opt-in path)
        "eth.validator.6529.io",  # 6529's public gateway to its Ethereum node, a default server (D154)
        "ip-ranges.amazonaws.com",  # AWS's published address list (crates/geo)
        "checkip.amazonaws.com",  # a public what-is-my-address service (crates/geo)
        "s3.amazonaws.com",
    }
)

# 6529.io pages that name no person: the first path segment.
ALLOWED_6529_PATHS = frozenset(
    {
        "",
        "the-memes",
        "meme-lab",
        "6529-gradient",
        "nextgen",
        "network",
        "about",
        "tools",
        "open-data",
        "rememes",
        "delegation",
        "delegation-center",
        "museum",
        "om",
        "capital",
        "education",
        "api",
        "tdh",
        # The validator's download page and its signed release list
        # (docs/releases-feed.md): 6529's own pages, no person's.
        "validator",
    }
)

# RFC 2606 and RFC 6761: names that can never be anyone's.
ALLOWED_EMAIL_DOMAINS = ("example.com", "example.org", "example.net", "example", "invalid", "test", "localhost", "local")
ALLOWED_EMAILS = frozenset({"noreply@github.com", "git@github.com"})
# A GitHub no-reply address hides the person's e-mail; GitHub made it for public commits.
GITHUB_NOREPLY = re.compile(r"^(?:\d+\+)?[A-Za-z0-9-]+@users\.noreply\.github\.com$")

PLACEHOLDER_ENS = frozenset({"alice.eth", "bob.eth", "carol.eth", "example.eth", "foo.eth", "test.eth", "name.eth", "yourname.eth"})
# Words before `.eth` in code (`self.eth`, `cfg.eth`, ...), which are fields, not names.
CODE_RECEIVERS = frozenset(
    {
        "self", "cfg", "config", "conf", "args", "opts", "options", "sources", "source", "ctx", "state",
        "node", "client", "params", "settings", "this", "c", "s", "n", "p", "o", "app", "env",
        "servers", "server", "data", "inputs", "input", "out", "outputs", "status", "report", "rpc",
        "deps", "crates", "crate", "net", "chain", "mainnet", "sepolia", "holesky", "hoodi",
    }
)

# Words after '@' that are code, not people.
AT_KEYWORDS = frozenset(
    {
        # Solidity NatSpec
        "title", "author", "notice", "dev", "param", "return", "returns", "inheritdoc", "custom",
        # Python, JS, Java-ish decorators and doc tags
        "dataclass", "dataclasses", "property", "staticmethod", "classmethod", "abstractmethod",
        "functools", "pytest", "override", "overload", "deprecated", "example", "see", "link",
        "since", "throws", "type", "typedef", "returns", "fixture", "media", "import", "font",
        "keyframes", "supports", "charset", "layer", "container", "page", "namespace", "apply",
        "tailwind", "jsx", "ts", "vitest", "jest",
        # npm scopes and common package names
        "types", "openzeppelin", "noble", "chainsafe", "ethereumjs", "metamask", "walletconnect",
        "rainbow", "wagmi", "vitejs", "babel", "rollup", "testing", "react", "vue", "angular",
        "sveltejs", "eslint", "typescript", "nomicfoundation", "nomiclabs", "foundry", "safe",
        # GitHub and git
        "users", "noreply", "github", "latest", "main", "master", "head", "v4", "v3", "v2", "v1",
        # misc
        "localhost", "everyone", "here", "channel", "mention", "username", "handle", "self",
        "repo", "org", "team", "owner", "generated", "unittest", "mock", "patch", "handles", "mentions",
    }
)

# The test wallets of P61's genesis roster and selection vectors (the network's
# vectors_consensus.py, wallet(label): the address of the key keccak256 of
# "P61 consensus wallet " + label, labels d1 to d3 and sel- with a selection
# label), the only addresses the first roster's Lean vectors may hold.
P61_ROSTER_WALLETS = frozenset(
    {
                "0x17d234da51abff5109" + "6a0692c68d20729418d8b6",
                "0x1814cdb4feccb5e733" + "b4af1f67298f35da29c0e4",
                "0x1b970d757830ee3909" + "23b490f510b9d41a15d5f2",
                "0x1e396dfdeea7c062fe" + "e74a2752c9e67291665e5c",
                "0x24a3346870119c16bb" + "6696e1cc70ee0bbf58b40b",
                "0x3a982707318b9c053d" + "5f6905acdf31add924084c",
                "0x3f543e765470cd13b6" + "5e859fbdaf5ffadd92f116",
                "0x45d2e4e6c53ca3f5f5" + "d0aaeb514aa10ca3e375c9",
                "0x48f9bcc31189186341" + "ffa57edbf586b96c384e39",
                "0x4a6719651633504271" + "7ddd3d90fc85b4a7ff1e70",
                "0x55f176d8be9536f4ad" + "99fc327bd71a6b95d4de73",
                "0x578771bc1dd95c3fc9" + "726f66fdec711846908e4a",
                "0x614047f3622cc9ef61" + "72885758f7e3a1ed366785",
                "0x63136ade74297bfac7" + "224691655a2edcded03eef",
                "0x6439d81858b5cb2e14" + "9003e365a0518ba66e3e3a",
                "0x6840b75cf7072697c8" + "4cf21facacb24212512a82",
                "0x6ad487fdb915cd97fe" + "40050e3ae6031f7ef11e95",
                "0x73a6b6e89404293092" + "378cf260302b0edd8516ce",
                "0x7748c6cf239c83e26e" + "2eb58eb6deee5d21e1130c",
                "0x775bf7f190378993a6" + "3e98390fae2ed0808e0c46",
                "0x9096414f8fe302e6c8" + "d459606dadd646365d8f47",
                "0x93ce92ab9f1ef93062" + "3299527f0eeeed187d163a",
                "0xaa9ed81f3ccd89dae5" + "2cef63e344728dbe961526",
                "0xb6a8226a46e8c676d5" + "1ee2a62ca7e7def089e940",
                "0xb7021f347e0e49a9c1" + "06959f4a73e7b26663e1c6",
                "0xbcb3b0082171504e35" + "b0125d2501cdf95c484543",
                "0xbcbdda9c66755dc6c4" + "84f97ba9f256cc1dda71a9",
                "0xdf561a5cd0972e1eb5" + "2b43d72a277af206f4fcd4",
                "0xe69a99cfb68c3872a3" + "8a1b071a55886375cc799d",
                "0xf0b2654fb3b079b96a" + "413d94237af60b118c3c32",
                "0xfa0717f359c5e19010" + "5f26b7ee329d22ed5deb09",
                "0xfe3d03f5f9a1c00da7" + "b9732b0f44806ffc7ca330",
    }
)

# EIP-55's own four checksum examples, as the standard publishes them.
EIP55_EXAMPLES = frozenset(
    {
        "0x5aaeb6053f3e94c9b9" + "a09f33669435e7ef1beaed",
        "0xfb6916095ca1df60bb" + "79ce92ce3ea74c37c5d359",
        "0xdbf03b407c01e7cd3c" + "bea99509d93f8dddc8c6fb",
        "0xd1220a0cf47c7b9be7" + "a2e6ba89f429762e7b9adb",
    }
)

# Paths (glob, matched against the repository path) whose findings of the
# listed rules were reviewed and are fine to publish. An entry with a fourth
# element allows only those exact values there; their addresses are written
# in two parts, as the self-test's samples are, so that this file holds none
# the check would refuse.
ACCEPTED = [
    (
        "crates/releases/vectors/pq-cosign.json",
        {"eth-address", "link-6529"},
        "The release list example uses a published ML-DSA test seed and a public download link inside an escaped "
        "JSON string.",
    ),
    (
        "crates/chain-exec/vectors/lean/v1exec.json",
        {"eth-address", "eth-address-word"},
        "The execution cases use generated test accounts and key identifiers derived from the labels v1exec and "
        "v1exec key.",
    ),
    (
        "crates/chain-exec/tests/vectors/rv6-import.json",
        {"eth-address", "eth-address-word"},
        "the identity spec reference's rule version 6 import vectors: generated test "
        'material only, each wallet keccak256("P61 import wallet " + label)[12:] (vectors_import.wallet), each '
        'collection keccak256("P61 import collection " + label)[12:] (vectors_import.collection), the exporter '
        'revision keccak256("P61 import exporter")[:20], and the gate\'s signers the address of the key '
        'keccak256("P61 rv6 wallet " + label) mod n (vectors_rv6.addr); the rest are the zero address, '
        "NFTDelegation's all-collections constant and state-key prefixes; no wallet of anyone",
    ),
    (
        "crates/chain-exec/tests/vectors/rv6_membership.json",
        {"eth-address", "eth-address-word"},
        "the identity spec reference's rule version 6 membership vectors: generated test "
        'material only, each address that of the key keccak256("P61 rv6 wallet " + label) mod n '
        "(vectors_rv6.addr); the rest are the zero address, NFTDelegation's all-collections constant and "
        "state-key prefixes; no wallet of anyone",
    ),
    (
        "crates/chain-exec/tests/vectors/rv6_award_walk.json",
        {"eth-address", "eth-address-word"},
        "the identity spec reference's rule version 6 award-walk vectors: generated test "
        'material only, each address keccak256("P61 settle address " + label)[:20] (vectors_settle._addr); '
        "the rest are the zero address and state-key prefixes; no wallet of anyone",
    ),
    (
        "crates/eth/tests/fixtures/*",
        {"eth-address", "eth-address-word"},
        "recorded Ethereum mainnet blocks, receipts and logs: public chain data, no name or label attached",
    ),
    (
        "crates/ethverify/tests/fixtures/*",
        {"eth-address", "eth-address-word"},
        "recorded Ethereum mainnet and Sepolia blocks, transactions and proofs: public chain data",
    ),
    (
        "crates/ethverify-b/tests/fixtures/*",
        {"eth-address", "eth-address-word"},
        "recorded Ethereum mainnet and Sepolia blocks, receipts and proofs: public chain data",
    ),
    (
        "crates/lightclient/tests/fixtures/*",
        {"eth-address", "eth-address-word"},
        "recorded beacon light-client updates and execution headers: public chain data",
    ),
    # A block's fee recipient in a recorded, hash-bound beacon header: public chain data; zeroing it breaks the proof.
    (
        "crates/keys/tests/vectors/*",
        {"hex-secret", "keystore", "secret-assignment", "eth-address"},
        "published test vectors (EIP-2333, EIP-2335, the bls12-381-tests suite) and keys derived from public test labels",
    ),
    (
        "crates/chain-tx/vectors/spec/chain-spec-vectors.json",
        {"hex-secret", "secret-assignment", "eth-address", "eth-address-word", "aws-account-id"},
        "Generated test material only. Its private keys are keys derived from public test labels (\"P61 ...\"), RFC "
        "6979's key 1 and the widely published example key 0x4c0883a6...; its addresses are theirs. Its "
        "twelve-digit runs sit inside those generated hex values (accounts, key ids), first at "
        "8.genesisGrantRoster.selection's accounts: no cloud account.",
    ),
    (
        "crates/chain-tx/vectors/spec/rv6-vectors.json",
        {"hex-secret", "secret-assignment", "eth-address", "eth-address-word", "aws-account-id"},
        "Rule version 6's vectors and section 1's admission cases, generated test material only, pinned by the "
        "fixture manifest's hash. Its wallets are the addresses of keys derived from public test labels (\"P61 rv6 "
        "wallet ...\", \"P61 import wallet ...\"), its collections and profiles keccak256 of public labels (\"P61 rv6 "
        "collection ...\", \"P61 import profile ...\"), and section 1's keys chain-spec-vectors.json's own; no "
        "wallet of anyone.",
    ),
    (
        "crates/chain-tx/vectors/spec/vectors-held.json",
        {"hex-secret", "secret-assignment", "eth-address", "eth-address-word", "aws-account-id"},
        "Held transfers' logs (P61 rule version 11), generated test material only, pinned by the fixture "
        "manifest's hash. Its wallets are the addresses of keys derived from public test labels (\"P61 rv6 wallet "
        "...\", vectors_rv6.addr); no wallet of anyone.",
    ),
    (
        "crates/chain-tx/vectors/spec/eth-fixtures.json",
        {"eth-address", "eth-address-word"},
        "Recorded Ethereum mainnet headers, an account proof with its storage and receipts tries, public chain "
        "data with no name or label attached.",
    ),
    (
        "crates/chain-tx/vectors/spec/vectors-eth.json",
        {"eth-address", "eth-address-word"},
        "The recorded mainnet proofs' nodes and values, public chain data, and test accounts made of repeated "
        "bytes; no wallet of anyone.",
    ),
    (
        "crates/chain-tx/vectors/spec/rv7-money-vectors.json",
        {"hex-secret", "secret-assignment", "eth-address", "eth-address-word", "aws-account-id"},
        "Rule version 7's money log, generated test material only, pinned by the fixture manifest's hash. Its "
        "wallets are the addresses of keys derived from public test labels (\"P61 rv6 wallet ...\", "
        "vectors_rv6.addr), its session key from keccak256(\"P61 rv7 money session key\"); no wallet of anyone.",
    ),
    (
        "crates/chain-tx/vectors/spec/rv7-tips-vectors.json",
        {"hex-secret", "secret-assignment", "eth-address", "eth-address-word", "aws-account-id"},
        "Rule version 7's tips log, generated test material only, pinned by the fixture manifest's hash. Its "
        "wallets are the addresses of keys derived from public test labels (\"P61 rv6 wallet ...\", "
        "vectors_rv6.addr), its session keys from public test labels; no wallet of anyone.",
    ),
    (
        "crates/chain-tx/vectors/spec/vectors-merges.json",
        {"eth-address", "eth-address-word"},
        "Rule version 10's identity merge vectors, generated test material only. Its wallets are the addresses of "
        "keys derived from public test labels (\"P61 merge wallet A\" to \"F\"), and accounts made of repeated bytes; "
        "no wallet of anyone.",
    ),
    (
        "crates/chain-tx/vectors/spec/vectors-statements.json",
        {"eth-address", "eth-address-word"},
        "Rule version 10's profile statement vectors, generated test material only. Its wallets are the addresses "
        "of keys derived from public test labels (\"P61 rv6 wallet ...\", vectors_rv6.addr); no wallet of anyone.",
    ),
    (
        "crates/chain-tx/vectors/spec/vectors-ptdh.json",
        {"eth-address"},
        "The pTDH row's vectors, generated test material only. Its rule version 12 class vectors' wallets are the "
        "addresses of keys derived from public test labels (\"P61 multisig wallet A\" to \"D\", "
        "vectors_accounts.wallet; \"P61 pTDH class grantee wallet A\" to \"C\") and the passkeys reference's test key "
        "addresses (vectors_passkeys.people); no wallet of anyone.",
    ),
    (
        "crates/chain-tx/vectors/spec/vectors-rv8.json",
        {"eth-address"},
        "Rule version 8's handle claims log, generated test material only. Its wallets are the addresses of keys "
        "derived from public test labels (\"P61 rv6 wallet ...\", vectors_rv6.addr), its clusters and principals "
        "keccak256 of public labels (\"P61 rv8 cid ...\", \"P61 rv8 example principal\"); no wallet of anyone.",
    ),
    (
        "crates/chain-tx/vectors/spec/vectors-seat.json",
        {"eth-address", "eth-address-word"},
        "Rule version 12's identity validator seat, generated test material only. Its wallets are repeated bytes "
        "(0xa0 x 20 and the like, vectors_seat.addr), its principals and cids keccak256 of public labels (\"P61 "
        "seat vectors principal ...\", \"P61 seat vectors cluster ...\"); no wallet of anyone.",
    ),
    (
        "crates/chain-tx/vectors/spec/vectors-rv9-identity.json",
        {"eth-address", "eth-address-word"},
        "Rule version 9's identity extras' logs, generated test material only. Its wallets are the addresses of "
        "keys derived from public test labels (\"P61 rv6 wallet ...\", vectors_rv6.addr), its collections and other "
        "ids keccak256 of public labels (\"P61 rv6 collection ...\", \"P61 rv9 ...\"); no wallet of anyone.",
    ),
    (
        "crates/chain-tx/vectors/spec/vectors-ai.json",
        {"eth-address", "eth-address-word"},
        "P61 1.17's vectors for 6529 AI's providers, generated test material only. Its wallets are the addresses "
        "of keys derived from public test labels, keccak256(\"P61 1.17 wallet \" || label) mod n (vectors_ai.key; "
        "its signers list gives A to G), and the keyType 5 and 6 key addresses (1.29) of the P-256 key from \"P61 "
        "rule version 12 P-256 key K5\" (vectors_ai.p256 and as_key6); no wallet of anyone.",
    ),
    (
        "crates/chain-tx/vectors/spec/vectors-models.json",
        {"eth-address", "eth-address-word"},
        "6529 AI's model list at rule version 12, generated test material only. Its wallets are the addresses of "
        "keys derived from public test labels, keccak256(\"P61 model list wallet \" || label) mod n "
        "(vectors_models.key; its signers list gives A to G); no wallet of anyone.",
    ),
    (
        "crates/chain-tx/vectors/spec/vectors-classes-models.json",
        {"eth-address"},
        "The model list's class cases, whose wallet's three members are the passkeys reference's test keys "
        "(vectors_passkeys.py, from public test labels); no wallet of anyone.",
    ),
    (
        "crates/chain-tx/vectors/ai/chain-transactions-a-vectors.json",
        {"eth-address", "eth-address-word"},
        "Generated test material only. Its wallet-policy signers are the key addresses (1.29) of P-256 keys from "
        "public test labels, (sha256(label) mod (n - 1)) + 1 for \"6529 AI test wallet signer P, a passkey\" and "
        "three labels like it (its WALLET_KEY_LABELS); its accounts are keys their tools and standards publish: "
        "Anvil's default accounts 0 to 2, 7 and 8, the secp256k1 secrets 1 to 3 and keccak256(\"cow\"), EIP-712's "
        "example signer; no wallet of anyone.",
    ),
    (
        "crates/chain-tx/vectors/ai/chain-transactions-vectors-rv12.json",
        {"eth-address", "eth-address-word"},
        "Generated test material only. Its accounts are keys their tools and standards publish, as its accounts "
        "and policyMembers lists give them: Anvil's and Hardhat's accounts 0 to 4, the secp256k1 secrets 1 to 3 "
        "and keccak256(\"cow\"), EIP-712's example signer; and the key addresses (1.29) of the chain's 1.29 "
        "vectors' test passkey and recovery code, as its passkeyWallets list gives them; no wallet of anyone.",
    ),
    (
        "crates/chain-tx/vectors/ai/chain-stage1-vectors.json",
        {"eth-address-word"},
        "vendored 6529 AI stage 1 test vectors (hash-pinned in PROVENANCE); key addresses of labelled fixture "
        "signers, none belongs to anyone",
    ),
    (
        "crates/chain-tx/vectors/spec/vectors-waves.json",
        {"eth-address"},
        "The signers' cases (1.15, 1.29), whose two wallets are the key addresses of a P-256 passkey and a P-256 "
        "key made from public test labels (\"phone passkey P\", \"backup key B\", vectors_waves.signer_vectors); no "
        "wallet of anyone.",
    ),
    (
        "crates/chain-tx/vectors/spec/vectors-champions.json",
        {"eth-address", "eth-address-word"},
        "Rule version 17's founder-run champions vectors, generated test material only. Its wallets and anchors "
        "are the addresses of keys derived from public test labels (\"6529 champions test key \" and a label, "
        "vectors_champions.addr_of), and a signed order's maker is one of those wallets as an address word; no "
        "wallet of anyone.",
    ),
    (
        "crates/chain-tx/vectors/spec/vectors-passkeys.json",
        {"eth-address", "eth-address-word"},
        "Rule version 9's key addresses and wallet-rule cases; no wallet of anyone.",
    ),
    (
        "crates/chain-tx/vectors/spec/vectors-rv15.json",
        {"eth-address", "eth-address-word"},
        "Rule version 15's messaging devices and records, generated test material only. Its addresses and address "
        "words each come from a public test label. Five are transactions' keyIds: the wallets ann and bob, the "
        "secp256k1 addresses of keys keccak256(\"P61 rv15 wallet ann\") and keccak256(\"P61 rv15 wallet bob\") mod n "
        "(vectors_rv15.addr); and the passkey wallets ann phone and bob phone (keyType 6, rpId 6529.io) and ann "
        "raw (keyType 5), each the key address last20(keccak256(H(\"6529.KeyAddress.v1\", keyType, keyDesc))) of "
        "the P-256 point of scalar keccak256(\"P61 rv15 passkey <name>\") mod (n - 1) + 1 (vectors_rv15.passkey), "
        "which the signer cases also give bare as their keyAddress. Four are identityClasses' wallets A, B, C and "
        "E, bare and, for A, B and C, as its policy's members: the secp256k1 addresses of keys keccak256(\"P61 "
        "multisig wallet <name>\") mod n (vectors_accounts.wallet), the multisig vectors' wallets. Its five "
        "20-byte values 0x00050001...07d0 are IdToNumber values (family 0x0005, schema version 1, numbers 1 to 5, "
        "height 2,000), not addresses; no wallet of anyone.",
    ),
    (
        "crates/chain-tx/tests/helper_members_vectors.rs",
        {"eth-address", "eth-address-word"},
        "The helperMembers test carries account and key examples from the passkey test set.",
    ),
    (
        "crates/chain-tx/vectors/spec/vectors-cosign.json",
        {"eth-address"},
        "The co-signing examples use keys derived from public labels for the parties and their devices.",
    ),
    (
        "crates/chain-tx/vectors/spec/vectors-approvals.json",
        {"eth-address", "eth-address-word"},
        "Rule version 18's Approvals v2 vectors. Its parties K, M, N, M1 and M2 are the addresses of keys made "
        "from public test labels ('P61 approvals v2 key wallet K' and the like); C and A7 are the approvals "
        "contract's own vectors' test Safe and test EIP-7702 account, each the last 20 bytes of keccak256 of a "
        "label ('approvals vectors: a test Safe'); D and F are fixed byte runs. Its other addresses, the "
        "contract, its first version, the Sepolia test Safe and the test deployer key, are in KNOWN_CONTRACTS; no "
        "wallet of anyone.",
    ),
    (
        "crates/chain-tx/vectors/spec/*",
        {"eth-address", "eth-address-word"},
        "These address classifications cover protocol test keys derived from public labels. This exception covers "
        "only the listed patterns in this vector directory.",
    ),
    (
        "crates/chain-node/vectors/spec/*",
        {"eth-address", "eth-address-word"},
        "These address classifications cover protocol test keys derived from public labels. This exception covers "
        "only the listed patterns in this vector directory.",
    ),
    (
        "crates/chain-tx/vectors/spec/vectors-passkeys.json",
        {"at-handle"},
        "the product term for a handle, not a handle; the spec's own text at the pinned commit",
        frozenset({"@" + "name", "@" + "names"}),
    ),
    (
        "crates/chain-tx/vectors/spec/vectors-private-groups.json",
        {"eth-address", "eth-address-word"},
        "Private groups at their opening rule version, 18, generated test material only. Its two key addresses "
        "are passkey wallets of keys derived from public test labels (d = keccak256(\"private groups passkey 0\" or "
        "\"... 2\") mod (n - 1) + 1, keyDesc6 for the rpId 6529.io, the address ids.key_address(6, keyDesc6)), and "
        "its keyIds their address words; its other wallets are the synthetic 0xa0.., 0xc0.. byte patterns "
        "(vectors_private_groups.wallet, worst_world), its principals, waves, groups and keys keccak256 of public "
        "labels (\"private groups test principal ...\", \"wave ...\", seed(tag, n)). The one other 20-byte match is a "
        "GroupMark record's value (its family 0x050D, its version and two millisecond times at the test clock), "
        "no address; no wallet of anyone.",
    ),
    (
        "crates/chain-tx/vectors/spec/vectors-submission-edit-class.json",
        {"eth-address", "eth-address-word"},
        "SUBMISSION_EDIT's class cases (rule version 17), generated test material only. The identity's wallets A, "
        "B, C and E are the addresses of keys derived from public test labels (\"P61 multisig wallet A\" to \"E\", "
        "vectors_accounts.wallet), and the wallet policy's members the passkeys reference's key addresses made "
        "from public test labels; no wallet of anyone.",
    ),
    (
        "crates/node-ui/tools/passkey-vectors.json",
        {"eth-address", "eth-address-word"},
        "the page's copy of the network's passkey vectors, generated by the network's passkeys reference "
        "(vectors_passkeys.py) from public test labels: key addresses and wallet-rule cases; no wallet of anyone",
    ),
    (
        "crates/node-ui/tools/idextras9.test.mjs",
        {"at-handle"},
        "a made-up handle in the identity extras' page tests: the page writes an identity's handle after "
        "an @; no one's handle",
        frozenset({"@" + "sample_holder"}),
    ),
    (
        "crates/node-ui/tools/idextrasflow9.test.mjs",
        {"at-handle"},
        "a made-up handle typed into the identity extras' release screen's confirm field in its page test; "
        "no one's handle",
        frozenset({"@" + "Sample_Holder"}),
    ),
    (
        "crates/node-ui/tools/passkey-vectors.json",
        {"at-handle"},
        "the product term for a handle, not a handle; the spec's own text at the pinned commit",
        frozenset({"@" + "name", "@" + "names"}),
    ),
    (
        "crates/node-ui/tools/assets12.test.mjs",
        {"at-handle"},
        "a made-up handle in the asset pages' tests: the page writes the identity that controls or created "
        "an asset by its handle after an @; no one's handle",
        frozenset({"@" + "sample_issuer"}),
    ),
    (
        "crates/node-ui/tools/nft12.test.mjs",
        {"at-handle"},
        "a made-up handle in the NFT pages' tests: the pages write a work's creator and an identity that "
        "holds or sends units by its handle after an @; no one's handle",
        frozenset({"@" + "sample_creator"}),
    ),
    (
        "crates/node-ui/tools/market14.test.mjs",
        {"at-handle"},
        "a made-up handle in the market pages' tests: the pages write the creator of a listed work by its "
        "handle after an @; no one's handle",
        frozenset({"@" + "sample_maker"}),
    ),
    (
        "crates/node-ui/tools/proposalactions318.test.mjs",
        {"at-handle"},
        "a made-up handle in the proposal pages' tests: the pages write the identity a proposal is made as "
        "by its handle after an @; no one's handle",
        frozenset({"@" + "sample_proposer"}),
    ),
    (
        "crates/node-ui/tools/ruleproposal318.test.mjs",
        {"at-handle"},
        "a made-up handle in the rule proposal page's tests: the page writes the identity a new rule is "
        "proposed as by its handle after an @; no one's handle",
        frozenset({"@" + "sample_proposer"}),
    ),
    (
        "crates/node-ui/tools/batch30.test.mjs",
        {"at-handle"},
        "made-up handles in the batch payment page's tests: a payment's row takes a handle after an @, and "
        "the tests read one the node names, none, one still being read and one it didn't say; no one's handle",
        frozenset({"@" + "sample_payee", "@" + "sample_nobody", "@" + "sample_slow", "@" + "sample_whoever"}),
    ),
    (
        "crates/node-ui/tools/idfix-more.mjs",
        {"eth-address"},
        "synthetic fixture wallets for page captures; no real addresses (confirmed 7 Dec 2026)",
        frozenset(
            {
                "0x0dd5e82b4c71a39f6e" + "05d2c8b14a7e930f6c2b18",
                "0x3c9e2d8f1a7b6c5d4e" + "3f2a1b0c9d8e7f6a5b71d4",
                "0x42f0a9c3e17b5d28f6" + "a04c9e3b71d5a2c8f06e39",
                "0x5eed4c1f8e2b7a9d3c" + "6e0f1a2b3c4d5e6f70a1b2",
                "0x61b8e4d2a95c07f3e1" + "b6d48a2c9f05e73b1a4d86",
                "0x7b21c9e4a0d35f18e6" + "b24c9a07d1e53f8c26b4a0",
                "0x9a3d51e7c20b48f6a1" + "d93e5c07b2f84a6e1c3d57",
                "0xa1c47b3e9d2f0c8a6b" + "5e4d3c2b1a0f9e8d7c9f02",
                "0xc5e2097a3b14d6f8e0" + "5c2a9b7d31f4e6a08b2c71",
            }
        ),
    ),
    (
        "crates/node-ui/tools/idfix-shell.mjs",
        {"eth-address"},
        "synthetic fixture wallets for page captures; no real addresses (confirmed 7 Dec 2026)",
        frozenset(
            {
                "0x3c9e2d8f1a7b6c5d4e" + "3f2a1b0c9d8e7f6a5b71d4",
                "0x47c0b9e8d7f6a5b4c3" + "d2e1f0a9b8c7d6e5f4a3c8",
                "0x5eed4c1f8e2b7a9d3c" + "6e0f1a2b3c4d5e6f70a1b2",
                "0x6b1e94c0d73a25f8e1" + "4b9c06a3d8f27e5c40b19d",
                "0x9d41e6a2b8c3f7d5e9" + "a1b4c6d8e2f3a5b7c9e0d3",
                "0xa1c47b3e9d2f0c8a6b" + "5e4d3c2b1a0f9e8d7c9f02",
            }
        ),
    ),
    (
        "crates/node-ui/tools/idfix-validators.mjs",
        {"eth-address"},
        "synthetic fixture wallets for page captures; no real addresses (confirmed 7 Dec 2026)",
        frozenset(
            {
                "0x3c9e2d8f1a7b6c5d4e" + "3f2a1b0c9d8e7f6a5b71d4",
                "0x47c0b9e8d7f6a5b4c3" + "d2e1f0a9b8c7d6e5f4a3c8",
                "0x5eed4c1f8e2b7a9d3c" + "6e0f1a2b3c4d5e6f70a1b2",
                "0x9d41e6a2b8c3f7d5e9" + "a1b4c6d8e2f3a5b7c9e0d3",
                "0xa1c47b3e9d2f0c8a6b" + "5e4d3c2b1a0f9e8d7c9f02",
            }
        ),
    ),
    (
        "crates/node-ui/tools/idfix-wallets.mjs",
        {"eth-address"},
        "synthetic fixture wallets for page captures; no real addresses (confirmed 7 Dec 2026)",
        frozenset(
            {
                "0x3c9e2d8f1a7b6c5d4e" + "3f2a1b0c9d8e7f6a5b71d4",
                "0x5eed4c1f8e2b7a9d3c" + "6e0f1a2b3c4d5e6f70a1b2",
                "0xa1c47b3e9d2f0c8a6b" + "5e4d3c2b1a0f9e8d7c9f02",
            }
        ),
    ),
    (
        "crates/node-ui/tools/idpageshots.mjs",
        {"ipv4"},
        "Chrome version string in user-agent parsing, not an address",
        frozenset({"158.0" + ".0.0"}),
    ),
    (
        "crates/chain-block/vectors/p61-votes.json",
        {"eth-address-word"},
        "Generated test material only. Its address words are the roster accounts of the vectors' test keys, "
        "derived from public test labels, and a zero root.",
    ),
    (
        "vectors/sm/genesis_roster/genesis_roster.json",
        {"eth-address-word"},
        "the Lean model's first-roster vectors (lean/validator/Oracle/GenesisRoster.lean, written by lake exe "
        "sm-vectors), from P61's vector 8.genesisGrantRoster at the spec commit its README names: generated test "
        "material only. Each account is a test wallet of the network's vectors_consensus.py, the address of a key "
        'derived from a public test label ("P61 consensus wallet " + d1, d2, d3, or sel- and a selection label), '
        "and each appears in that commit's vectors.json; no wallet of anyone, and only these 32",
        P61_ROSTER_WALLETS,
    ),
    (
        "crates/chain-tx/vectors/v1/envelope.json",
        {"eth-address"},
        "chain-tx's rule-version-1 envelope vectors, written by tests/v1_vectors.rs, which pins the file to what the crate makes: the addresses of test wallets from public seeds (\"rc15 wallet\", \"rc15 co-signer n\", tests/common/v1.rs), and only these",
        frozenset(
            {
                "0x063dd481f050fc00dd" + "8795587593213e07b9e20c",
                "0x0f1fb14a7976eefc8b" + "d27049955b411d5e6934d4",
                "0x1fedaa653b2b45d990" + "9f5991eb243984d32913fc",
                "0x2ba351e5af1d031b4c" + "b4398143638b9485551541",
                "0x2f2c344c9ab4ed6a8c" + "ac13ea55e38a2f19235aac",
                "0x5feb8731e9b1072cc8" + "a9a81825cc923c442f92c9",
                "0x661c4ee92fd06dfd03" + "436dd129ad065f9f770d98",
                "0x80a8b005eb76cecdcf" + "19bf0ab5bbe739e1455294",
                "0x8b4b8f901b59e503cc" + "868c21336985ebc0917860",
                "0x966a934f52a8f3baaa" + "9a53cdd0c7b9423315d8d4",
                "0x9ad4a911f9fa331a47" + "7fb63ea5c312d39772c4ef",
                "0xa3d70c20c7a463bfd3" + "743ca7bbc725475817425f",
                "0xa47ac5434561d34eda" + "cf37928c89ea53b70680df",
                "0xe7e63a62152c20fbfe" + "9556b3ce1d484ceb96e121",
                "0xf3c2148f7582c3fbc7" + "713fb31775f928a7c5f201",
                "0xfa75fc0d73d39594d4" + "264704aad3a71085e3ab12",
            }
        ),
    ),
    (
        "crates/chain-node/src/grant_roster/tests.rs",
        {"eth-address"},
        "The test derives one selection address from the public label P61 consensus wallet sel-a1.",
        frozenset({"0x775bf7f190378993a6" + "3e98390fae2ed0808e0c46"}),
    ),
    (
        "crates/chain-node/vectors/spec/p61-5.3-tdh-lists.json",
        {"eth-address"},
        "The daily TDH test identifies wallets by a fixed first byte and the digest of a public test label.",
        frozenset(
            {
                "0x108842774a8bd6995d" + "f0042ef5d612eff516e4a2",
                "0x2017064fbef1fa1010" + "8cef1cc2a1a0839c53dcd8",
                "0x306b606ced760be9bb" + "fbf9d396821b6a251c1f67",
                "0x70ca0cfcba8f746884" + "482ed7c73f19fa87ad9b0f",
            }
        ),
    ),
    (
        "crates/keys/src/keystore.rs",
        {"keystore"},
        "EIP-2335's published scrypt and PBKDF2 test vectors, in the unit tests",
    ),
    (
        "vendor/*",
        {"email"},
        "a vendored crate's own metadata (The Tor Project's published security contact)",
    ),
    (
        "vendor/tor-guardmgr/src/bridge/config.rs",
        {"ipv4"},
        "Arti's own unit tests in tor-guardmgr 0.49.0 as published (a public Tor bridge line parsed as a sample); vendored unchanged for the vanguard patch, no machine of 6529's",
    ),
    (
        "vendor/tor-guardmgr/src/lib.rs",
        {"ipv4"},
        "Arti's own unit tests in tor-guardmgr 0.49.0 as published (its test network's own address range), left as they are by the patches to this file; no machine of 6529's",
    ),
    (
        "crates/geo/tests/fixtures/tls/*.der",
        {"key-file"},
        "a test-only TLS key for the name echo.test, trusted by nothing but the tests (crates/geo/DATA-LICENSES.md)",
    ),
    (
        "crates/geo/src/provider.rs",
        {"aws-region"},
        "cloud region names as the providers' published address lists label them; no 6529 resource",
    ),
    (
        "crates/geo/tables/cloud-regions.tsv",
        {"aws-region"},
        "the cloud region table's region codes and their cities (B78), from the providers' own pages; no 6529 resource",
    ),
    (
        "crates/geo/src/region.rs",
        {"aws-region"},
        "region codes in the cloud region table's tests (B78); no 6529 resource",
    ),
    (
        "crates/geo/scripts/cloud_regions.py",
        {"aws-region"},
        "region codes in the cloud region builder's self-test (B78); no 6529 resource",
    ),
    (
        "crates/geo/tests/provider.rs",
        {"aws-region"},
        "a region code in a test of the cloud region table (B78); no 6529 resource",
    ),
    (
        "crates/node-net/src/lib.rs",
        {"ipv4"},
        "the fixed public addresses (Elastic IPs) of the seven sentries in the release's bootstrap list "
        "(RELEASE_BOOTSTRAP), which a validator without Tor dials (rc.6; four more in rc.13): 6529's machines, "
        "built into every release; these seven, in this file only",
        frozenset(
            {
                "100.60" + ".44.180",
                "3.122" + ".28.197",
                "18.140" + ".106.214",
                "32.187" + ".74.42",
                "52.67" + ".234.146",
                "15.206" + ".222.195",
                "3.115" + ".246.162",
            }
        ),
    ),
    (
        "crates/node-ui/tools/phone10.test.mjs",
        {"eth-address"},
        "the phone-signing fixture's test wallet, made for the test; no 6529 profile, no TDH; the same fixture is "
        "decoded in 6529.io's tests",
        frozenset({"0xd5805c0e5646730fa65" + "d9d840acbb243b20b2c77"}),
    ),
    (
        "crates/validator/src/grant_phone.rs",
        {"eth-address"},
        "the phone-signing fixture's test wallet, made for the test; no 6529 profile, no TDH; the same fixture is "
        "decoded in 6529.io's tests",
        frozenset({"0xd5805c0e5646730fa65" + "d9d840acbb243b20b2c77"}),
    ),
    (
        "crates/node-ui/src/lan.rs",
        {"ipv4", "ipv6"},
        "Access filter test: the first and last address on each side of the private, CGNAT and link-local range "
        "boundaries, chosen for their place, not a host",
        frozenset(
            {
                "126.255" + ".255.255",
                "128.0" + ".0.0",
                "9.255" + ".255.255",
                "11.0" + ".0.0",
                "172.15" + ".255.255",
                "172.32" + ".0.0",
                "192.167" + ".255.255",
                "192.169" + ".0.0",
                "100.63" + ".255.255",
                "100.128" + ".0.0",
                "169.253" + ".255.255",
                "169.255" + ".0.0",
                "fbff:ffff:ffff:ffff" + ":ffff:ffff:ffff:ffff",
                "fe7f:ffff:ffff:ffff" + ":ffff:ffff:ffff:ffff",
            }
        ),
    ),
    (
        "crates/node-ui/tools/phone10.test.mjs",
        {"ens-name"},
        "a made-up ENS name: the test checks that a name is refused where a wallet address is asked for",
        frozenset({"example-name" + ".eth"}),
    ),
    (
        "crates/node-net/bridges.json",
        {"ipv4", "ipv6"},
        "Tor's own built-in bridge lines (the Tor Expert Bundle's pt_config.json, published by the Tor Project "
        "for every Tor Browser), which the validator tries where Tor is blocked (B119); no machine of 6529's, "
        "and replaced by scripts/refresh_bridges.py at each release cut",
    ),
    (
        "crates/node-ui/src/peers.rs",
        {"ipv4"},
        "the first address past the shared range 100.64.0.0/10, the edge of the local-address test (is_local); "
        "chosen for its place, not for its host",
        frozenset({"100.128" + ".0.1"}),
    ),
    (
        "crates/p2p/src/providers.rs",
        {"ipv4"},
        "the start of the 6to4 relay anycast range (RFC 3068, deprecated by RFC 7526), a well-known range the "
        "public-address test refuses by name and checks at its first and last address",
        frozenset({"192.88" + ".99.0"}),
    ),
    (
        "crates/node-ui/tools/peers-check.test.mjs",
        {"ipv4"},
        "the first address past the shared range 100.64.0.0/10, the edge of the local-address test (isLocal); "
        "chosen for its place, not for its host",
        frozenset({"100.128" + ".0.1"}),
    ),
    (
        "crates/node-ui/assets/tdh.html",
        {"at-handle"},
        "the same Lean proof, shown on the How TDH is computed page",
        frozenset({"@" + "cons"}),
    ),
    (
        "crates/node-ui/tools/*.test.mjs",
        {"eth-address"},
        "EIP-55's own four checksum examples, as the standard publishes them: the page's checksum and "
        "typo tests check against them; no holder, no 6529 profile",
        EIP55_EXAMPLES,
    ),
    (
        "crates/wave-events/src/*.rs",
        {"eth-address"},
        "EIP-55's own test vectors: its four checksum examples, as the standard publishes them, in the "
        "address and sign-in message tests; no holder, no 6529 profile",
        EIP55_EXAMPLES,
    ),
    (
        "crates/wave-events/tests/vectors/interim-v1/events.json",
        {"eth-address"},
        "random addresses from 6529-client's tools/event-vectors/gen-vectors.mjs; no real wallet. The file is "
        "pinned by its SHA-256 (tests/interim_v1_vectors.rs and tests/vectors/PROVENANCE.md), so any change "
        "to it is a new generator run, scanned again",
    ),
    (
        "crates/node-ui/tools/netawards.json",
        {"eth-address"},
        "the network awards page's made-up network: each account the last 20 bytes of keccak256 of a public "
        'label ("fake 6529 chain: netawards account " + me, big or N, N in roster order), as '
        "tools/netawards-gen.mjs makes them and its --check verifies; no wallet of anyone",
    ),
    (
        "crates/node-ui/tools/netawards18.test.mjs",
        {"eth-address"},
        "two of netawards.json's labelled accounts, as its test checks the rule: keccak256 of "
        '"fake 6529 chain: netawards account me" and "... account 1", last 20 bytes; only these',
        frozenset(
            {
                "0x7cbba1bb966f4996d3" + "28e950e70ee29ffdfd44dc",
                "0x30d4c5121aabace389" + "47aeb82228382aeb699069",
            }
        ),
    ),
    (
        "crates/node-ui/tools/fakechain.json",
        {"eth-address"},
        "node-ui's fake chain, its made-up network for the network awards routes (src/fake/chain/network.rs "
        '`address`): each account the last 20 bytes of keccak256 of a public label ("fake 6529 chain: network '
        'account N"); no wallet of anyone',
    ),
    (
        "crates/node-ui/tools/fakechain.json",
        {"eth-address-word"},
        "the key IDs of the fake chain's transfer signers in its tx views (GET /chain/tx/{id}): two of its "
        'made-up accounts, each the last 20 bytes of keccak256 of a public label ("fake 6529 chain: network '
        'account N" or "fake 6529 chain: holder N", src/fake/chain/network.rs `address`, explorer.rs '
        "`holder`), as its 32-byte word (12 zero bytes, then the address); only these",
        frozenset(
            {
                "0xd494e51078" + "476a5a60ccc7b4a820c4658cf42a0a",
                "0xc5689cf929" + "79b4fcf1fe20a89f20b54ba39a207c",
            }
        ),
    ),
    (
        "crates/node-ui/*",
        {"eth-address", "eth-address-word"},
        "the spec vectors' test wallets A and B (keys.walletA and keys.walletB in "
        "crates/chain-tx/vectors/spec/chain-spec-vectors.json, keys derived from public test labels), in "
        "the page's and the fake node's checks that a wallet signs the spec's txId for vector T4; only these",
        frozenset(
            {
                "0x45fecbe4e9dbbb1ffb" + "5a27ebb4eb78f7d0fde9f0",
                "0xee5c9c469ad48537b6" + "385396cdf815551289f271",
            }
        ),
    ),
    (
        "scripts/scrub_check.py",
        {"denylist"},
        "Allow exactly this public ENS label in the protocol constants and in the scanner's own test.",
        frozenset({"punk" + "6529"}),
    ),
]

# Findings allowed in CI for now, still to settle before publication;
# --strict (the gate before publication) refuses them.
PENDING: list[tuple[str, set[str], str]] = []

# ---------------------------------------------------------------------------
# Rules.


@dataclasses.dataclass(frozen=True)
class Rule:
    id: str
    kind: str  # secret | infra | identity
    regex: re.Pattern
    what: str
    group: int = 0  # the group that holds the value to classify


def _r(p, flags=0):
    return re.compile(p, flags)


# A dotted IPv4 address.
_V4 = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}"


RULES = [
    # --- secrets
    Rule("pem-private-key", "secret", _r(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----"), "a PEM private key"),
    Rule("aws-access-key", "secret", _r(r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA)[A-Z0-9]{16}\b"), "an AWS access key id"),
    Rule(
        "aws-secret-key",
        "secret",
        _r(r"(?i)aws.{0,24}(?:secret|private).{0,24}?[\"'=:\s]([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])"),
        "an AWS secret access key",
        1,
    ),
    Rule("github-token", "secret", _r(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})\b"), "a GitHub token"),
    Rule("slack-token", "secret", _r(r"\bxox[abprs]-[A-Za-z0-9-]{10,}|hooks\.slack\.com/services/[A-Za-z0-9/]{20,}"), "a Slack token or webhook"),
    Rule("google-api-key", "secret", _r(r"\bAIza[0-9A-Za-z_-]{35}\b"), "a Google API key"),
    Rule("jwt", "secret", _r(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "a JSON web token"),
    Rule(
        "rpc-api-key",
        "secret",
        _r(
            r"(?i)(?:alchemy\.com/v2/|infura\.io/v3/|quiknode\.pro/|blastapi\.io/|chainstack\.com/|ankr\.com/[a-z_]+/"
            r"|nodereal\.io/v1/|getblock\.io/|drpc\.org/[a-z]+\?[^\s\"']*dkey=|publicnode\.com/[^\s\"']*token=)"
            r"([A-Za-z0-9_-]{16,})"
        ),
        "an Ethereum provider key in a URL",
        1,
    ),
    Rule(
        "url-credentials",
        "secret",
        _r(r"\b[a-z][a-z0-9+.-]{1,15}://([^/\s:@'\"<>]{1,64}):([^/\s@'\"<>]{3,128})@[^\s'\"<>]+"),
        "a user name and password in a URL",
        2,
    ),
    Rule(
        "key-in-query",
        "secret",
        _r(r"(?i)[?&](?:api[_-]?key|apikey|access[_-]?token|auth[_-]?token|token|secret|dkey)=([A-Za-z0-9_.~-]{16,})"),
        "a key or token in a URL query",
        1,
    ),
    Rule(
        "secret-assignment",
        "secret",
        _r(
            r"(?i)\b(?:password|passwd|secret|api[_-]?key|access[_-]?key|auth[_-]?token|client[_-]?secret|private[_-]?key)"
            r"[\"']?\s*[:=]\s*[\"']([^\"'\s]{8,})[\"']"
        ),
        "a password, key or secret assigned a literal",
        1,
    ),
    Rule(
        "hex-secret",
        "secret",
        _r(r"(?i)(?:priv(?:ate)?[_ -]?key|secret[_ -]?key|\bsk\b|\bseed\b|privkey)[\"']?\W{0,8}(?:0x)?([0-9a-f]{64})(?![0-9a-f])"),
        "a 32-byte private key or seed",
        1,
    ),
    Rule(
        "mnemonic",
        "secret",
        _r(r"(?i)(?:mnemonic|seed phrase|recovery phrase|secret phrase)\W{0,12}((?:[a-z]{3,8}[ \t]+){11,23}[a-z]{3,8})\b"),
        "a 12- to 24-word recovery phrase",
        1,
    ),
    Rule("keystore", "secret", _r(r"\"crypto\"\s*:\s*\{[^{}]{0,400}\"(?:kdf|cipher)\""), "an encrypted key store"),
    # --- infrastructure
    Rule(
        "host-6529",
        "infra",
        _r(
            r"(?i)(?<![\w.-])((?:[a-z0-9-]+\.)*(?:[a-z0-9-]*6529[a-z0-9-]*|seize)\.(?:io|com|net|org|xyz|dev|app|tools|cloud|network|art|club))"
            r"(?![\w-]|\.[A-Za-z0-9])"
        ),
        "a 6529 host name",
        1,
    ),
    Rule(
        "cloud-host",
        "infra",
        _r(
            r"(?i)(?<![\w.-])((?:[a-z0-9-]+\.)+(?:amazonaws\.com|cloudfront\.net|awsapprunner\.com|on\.aws|azurewebsites\.net"
            r"|cloudapp\.azure\.com|appspot\.com|run\.app|herokuapp\.com|vercel\.app|netlify\.app|fly\.dev|ngrok-free\.app"
            r"|ngrok\.io|trycloudflare\.com|workers\.dev|pages\.dev))(?![\w-])"
        ),
        "a cloud host name",
        1,
    ),
    Rule("s3-bucket", "infra", _r(r"(?i)\bs3://([a-z0-9][a-z0-9.<>{}$_-]{0,62})"), "an S3 bucket", 1),
    Rule("aws-arn", "infra", _r(r"\barn:aws[a-z-]*:[a-z0-9-]*:[a-z0-9-]*:(\d{12})?:[^\s\"'`]+"), "an AWS ARN"),
    Rule(
        "aws-account-id",
        "infra",
        # The 12 digits count only with no hex digit on either side, so a run inside a
        # longer hex token (a digest, a hash, a commit) is not an account id.
        _r(r"(?i)(?:account|acct|aws|ecr|owner)[\w\s\"':=/-]{0,24}?(?<![0-9a-f])(\d{4}-?\d{4}-?\d{4})(?![0-9a-f])"),
        "an AWS account id",
        1,
    ),
    Rule(
        "aws-resource-id",
        "infra",
        _r(r"\b((?:i|vol|snap|sg|subnet|vpc|eni|ami|igw|nat|rtb|acl|eipalloc|mi|lt|tgw|vpce)-(?:[0-9a-f]{17}|[0-9a-f]{8}))\b"),
        "an AWS resource id",
        1,
    ),
    Rule(
        "aws-region",
        "infra",
        _r(r"\b((?:us|eu|ap|sa|ca|me|af|il|mx)-(?:gov-)?(?:east|west|north|south|central|northeast|southeast|northwest|southwest)-\d)\b"),
        "a cloud region",
        1,
    ),
    Rule("onion-address", "infra", _r(r"\b([a-z2-7]{56}\.onion)\b"), "a Tor onion address", 1),
    Rule(
        "ipv4",
        "infra",
        # Standing alone, or in a multiaddr (/ip4/<address>/tcp/...), where
        # the slash before it hides it from the first form.
        _r(rf"(?<![\w.:/-])({_V4})(?![\w-]|\.\d)|(?<=/ip4/)({_V4})(?![\w-]|\.\d)"),
        "an IPv4 address outside the documentation and special ranges",
        1,
    ),
    Rule("ec2-host", "infra", _r(r"\b(?:ip|ec2)-(\d{1,3}-\d{1,3}-\d{1,3}-\d{1,3})\b"), "an EC2 host name", 1),
    Rule(
        "ipv6",
        "infra",
        _r(r"(?i)(?<![\w:.])((?:[0-9a-f]{1,4}:){2,7}:?[0-9a-f]{0,4}(?::[0-9a-f]{1,4}){0,6})(?![\w:.])"),
        "an IPv6 address outside 2001:db8::/32 and the special ranges",
        1,
    ),
    # --- identity
    Rule("eth-address", "identity", _r(r"(?<![0-9A-Za-z])(0x[0-9a-fA-F]{40})(?![0-9a-fA-F])"), "a wallet address", 1),
    Rule(
        "eth-address-word",
        "identity",
        _r(r"(?<![0-9A-Za-z])0x0{24}([0-9a-fA-F]{40})(?![0-9a-fA-F])"),
        "a wallet address in a 32-byte word (a log topic)",
        1,
    ),
    Rule(
        "owner-to-confirm",
        "pending",
        # Written in pieces, so this file doesn't match itself.
        _r(r"\[TO " r"CONFIRM: [^\]]+\]"),
        "an owner decision still open",
    ),
    Rule("ens-name", "identity", _r(r"(?i)(?<![\w.-])((?:[a-z0-9-]+\.)*([a-z0-9-]+)\.eth)(?![\w(.-])"), "an ENS name", 1),
    Rule("email", "identity", _r(r"(?<![\w.+-])([A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,})\b"), "an e-mail address", 1),
    Rule("at-handle", "identity", _r(r"(?<![\w.@/+:-])@([A-Za-z0-9_][A-Za-z0-9_.-]{1,30}[A-Za-z0-9_])(?![\w@/])"), "an @handle", 1),
    Rule(
        "social-link",
        "identity",
        _r(
            r"(?i)\b(?:twitter\.com|x\.com|warpcast\.com|farcaster\.xyz|t\.me|discord\.gg|instagram\.com|tiktok\.com/@"
            r"|youtube\.com/@|linkedin\.com/in|reddit\.com/u(?:ser)?|medium\.com/@|bsky\.app/profile|foundation\.app"
            r"|superrare\.com|zora\.co|opensea\.io)/([A-Za-z0-9_.-]{2,})"
        ),
        "a link to a person's profile",
        1,
    ),
    Rule(
        "link-6529",
        "identity",
        _r(r"(?i)(?<![\w.-])(?:www\.)?6529\.io(/[^\s)\"'<>\]`*,]*)"),
        "a 6529.io link to a profile, wave or drop",
        1,
    ),
    Rule(
        "drop-serial",
        "identity",
        _r(r"(?i)(?<![&\w])#(1\d{6})(?![\w])|\bdrops?\b[^\n]{0,24}?(?<![\d,.])(\d{6,7})(?![\d,.])"),
        "a wave drop serial",
    ),
]

RULE_IDS = {r.id for r in RULES} | {"key-file", "denylist", "git-identity", "ref-name"}

KEY_FILE = re.compile(
    r"(?i)(?:^|/)(?:id_(?:rsa|dsa|ecdsa|ed25519)|[^/]*\.(?:pem|key|p12|pfx|jks|keystore|ppk|kdbx)|[^/]*\.key\.der"
    r"|\.env(?:\.[^/]*)?|credentials(?:\.json)?|\.npmrc|\.pypirc|\.netrc)$"
)
INLINE_ALLOW = re.compile(r"scrub-check:\s*allow\(([a-z0-9,\s-]+)\)")

# ---------------------------------------------------------------------------
# Classification: the value a rule matched, then whether it is fine.

DOC_V4 = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
# IPv6 documentation ranges: RFC 3849, and RFC 9637's 3fff::/20, which
# Python's ipaddress knows only from 3.12 (CI runs 3.10).
DOC_V6 = [ipaddress.ip_network(n) for n in ("2001:db8::/32", "3fff::/20")]
NAT64 = ipaddress.ip_network("64:ff9b::/96")  # RFC 6052: the IPv4 address is the last 32 bits
# Public DNS resolvers' anycast prefixes (Google, Cloudflare, Quad9): tests of
# address classification need a global address, and these locate no one.
PUBLIC_RESOLVERS = [
    ipaddress.ip_network(n)
    for n in ("8.8.8.0/24", "8.8.4.0/24", "1.1.1.0/24", "1.0.0.0/24", "9.9.9.0/24", "2001:4860::/32", "2606:4700:4700::/48")
]


def ip_problem(text: str) -> bool:
    """True for an address that names a real host somewhere."""
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return False
    if any(ip.version == n.version and ip in n for n in PUBLIC_RESOLVERS):
        return False
    if ip.version == 4:
        if any(ip in n for n in DOC_V4):
            return False
        return ip.is_global and not ip.is_multicast
    if ip in NAT64:
        return ip_problem(str(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)))
    if any(ip in n for n in DOC_V6):
        return False
    return ip.is_global and not ip.is_multicast


def synthetic_address(h: str) -> bool:
    """An address no key would produce: patterns people type into tests."""
    h = h.lower()
    if len(set(h)) <= 4:
        return True
    if re.search(r"(.)\1{7,}", h):  # eight equal digits in a row
        return True
    # A unit of 2-4 digits repeated over 15 or more digits (1212..., abcabc...).
    # A random address does this with odds under 1 in 10^8.
    if re.search(r"(.{2})\1{7,}|(.{3})\2{4,}|(.{4})\3{3,}", h):
        return True
    if "0123456789" in h or "123456789a" in h or "abcdef0123" in h:
        return True
    return False


def address_ok(addr: str) -> bool:
    a = addr.lower()
    return a in D115_WALLETS or a in KNOWN_CONTRACTS or a in WELL_KNOWN_TEST_ACCOUNTS or synthetic_address(a[2:])


def classify(rule: Rule, m: re.Match, line: str) -> str | None:
    """The value to report, or None when the match is fine."""
    v = m.group(rule.group) if rule.group else m.group(0)
    if v is None:  # drop-serial's second form
        v = next((g for g in m.groups() if g), m.group(0))
    rid = rule.id
    if rid in ("eth-address", "eth-address-word"):
        a = v if v.lower().startswith("0x") else "0x" + v
        return None if address_ok(a) else a.lower()
    if rid == "ipv4":
        return v if ip_problem(v) else None
    if rid == "ec2-host":
        return v if ip_problem(v.replace("-", ".")) else None
    if rid == "ipv6":
        if v.count(":") < 2 or not re.search(r"[0-9a-fA-F]", v.replace(":", "")):
            return None
        return v if ip_problem(v) else None
    if rid in ("host-6529", "cloud-host"):
        return None if v.lower() in ALLOWED_HOSTS else v.lower()
    if rid == "s3-bucket":
        b = v.lower().rstrip(".")
        if b in ("bucket", "b", "my-bucket", "example", "example-bucket", "your-bucket") or re.search(r"[<>{}$]", b):
            return None
        return b
    if rid == "ens-name":
        name = v.lower()
        label = m.group(2).lower()
        if name in D115_ENS or label + ".eth" in PLACEHOLDER_ENS or label in CODE_RECEIVERS:
            return None
        if len(label) < 3:
            return None  # ENS registers no name under three characters
        if re.fullmatch(r"[a-z_][a-z0-9_]*", label) and re.search(r"[_]", label):
            return None  # snake_case: a field (`checked_reads.eth`)
        return name
    if rid == "email":
        e = v.lower()
        dom = e.rsplit("@", 1)[1]
        if e in ALLOWED_EMAILS or GITHUB_NOREPLY.match(v) or any(dom == d or dom.endswith("." + d) for d in ALLOWED_EMAIL_DOMAINS):
            return None
        if re.search(r"\.(?:png|jpe?g|gif|svg|webp|css|js|rs|toml|md)$", dom):
            return None  # an asset name such as icon@2x.png
        return e
    if rid == "at-handle":
        h = v.lower()
        if h in AT_KEYWORDS or re.split(r"[./-]", h)[0] in AT_KEYWORDS:
            return None
        if re.fullmatch(r"[\d.]+[a-z]?", h):  # @2x, @1.5, versions
            return None
        if re.fullmatch(r"[A-Z][A-Z0-9_]{2,}", v):  # @BLOCKS: a placeholder or constant
            return None
        if re.search(r"\w@", line[max(0, m.start() - 1) : m.start() + 1]):
            return None
        return "@" + v
    if rid == "link-6529":
        path = v.lstrip("/")
        # A sentence's full stop is not part of the path ("on 6529.io/validator.").
        first = re.split(r"[/?#]", path, maxsplit=1)[0].lower().rstrip(".")
        if first in ALLOWED_6529_PATHS and not re.search(r"(?i)[?&](?:drop|wave)=|/waves?/|/my-stream", v):
            return None
        return "6529.io" + v
    if rid == "aws-account-id":
        digits = re.sub(r"\D", "", v)
        if len(set(digits)) <= 2:
            return None  # 000000000000 and the like
        if digits in ("123456789012", "111122223333", "012345678901"):
            return None  # AWS documentation placeholders
        return digits
    if rid == "aws-resource-id":
        tail = v.split("-", 1)[1]
        if len(set(tail)) <= 2 or tail in ("0123456789abcdef0", "1234567890abcdef0", "12345678", "abcdef01"):
            return None
        return v
    if rid == "secret-assignment":
        if re.search(r"(?i)example|placeholder|changeme|redacted|xxx|dummy|fake|test|<|\{|\$|\*\*\*|your[_-]", v):
            return None
        return v
    if rid == "hex-secret":
        if len(set(v.lower())) <= 4:
            return None
        return v
    if rid == "mnemonic":
        words = v.lower().split()
        if set(words) <= {"test", "junk"} or set(words) <= {"abandon", "about", "art"} or len(set(words)) <= 2:
            return None
        return v
    if rid == "key-in-query":
        if re.search(r"(?i)^(?:x+|your|example|redacted|test)", v):
            return None
        return v
    if rid == "url-credentials":
        if re.search(r"(?i)^(?:pass(?:word)?|secret|x+|\*+|<[^>]*>|\$\{?\w+\}?)$", v):
            return None
        host = re.split(r"[/:?#]", m.group(0).rsplit("@", 1)[1], maxsplit=1)[0].lower().rstrip(".")
        if any(host == d or host.endswith("." + d) for d in ALLOWED_EMAIL_DOMAINS):
            return None  # a reserved name (RFC 2606, RFC 6761): a placeholder in a test or an example
        return v
    if rid == "onion-address":
        return None if v.lower() in WELL_KNOWN_ONIONS else v
    if rid == "drop-serial":
        return v
    return v


# ---------------------------------------------------------------------------
# Scanning.


@dataclasses.dataclass
class Finding:
    rule: str
    kind: str
    value: str
    path: str
    line: int
    status: str = "FAIL"  # FAIL | PENDING | ACCEPTED
    reason: str = ""
    where: list = dataclasses.field(default_factory=list)  # history: commits and refs


def mask(rule: str, v: str) -> str:
    if rule in ("eth-address", "eth-address-word"):
        return f"{v[:6]}...{v[-4:]}"
    if rule in ("ipv4", "ec2-host"):
        return v.split(".")[0].split("-")[0] + ".x.x.x"
    if rule == "ipv6":
        return v.split(":")[0] + ":..."
    digest = hashlib.sha256(v.encode()).hexdigest()[:10]
    if rule in ("host-6529", "cloud-host"):
        labels = v.split(".")
        return f"{labels[0][:2]}***.{'.'.join(labels[1:])} (sha256 {digest})"
    keep = 2 if len(v) > 6 else 1
    return f"{v[:keep]}*** ({len(v)} chars, sha256 {digest})"


def load_denylist(paths):
    terms = []
    for p in paths:
        if not p:
            continue
        with open(p, encoding="utf-8") as f:
            for raw in f:
                t = raw.split("#", 1)[0].strip()
                if t:
                    terms.append(t)
    if not terms:
        return None
    words = sorted({t for t in terms if re.fullmatch(r"[\w.-]+", t)}, key=len, reverse=True)
    other = sorted({t for t in terms if not re.fullmatch(r"[\w.-]+", t)}, key=len, reverse=True)
    parts = []
    if words:
        parts.append(r"(?<![\w])(?:" + "|".join(re.escape(w) for w in words) + r")(?![\w])")
    if other:
        parts.append("|".join(re.escape(o) for o in other))
    return re.compile("|".join(parts), re.IGNORECASE)


def allowance(path: str, rule: str, value: str | None = None):
    for glob, rules, why, *only in ACCEPTED:
        if rule in rules and fnmatch.fnmatchcase(path, glob) and (not only or value in only[0]):
            return "ACCEPTED", why
    for glob, rules, why in PENDING:
        if rule in rules and fnmatch.fnmatchcase(path, glob):
            return "PENDING", why
    return "FAIL", ""


def scan_text(text: str, path: str, deny) -> list[Finding]:
    out = []
    starts = [0] + [m.end() for m in re.finditer("\n", text)]

    def line_of(pos):
        return bisect.bisect_right(starts, pos)

    def line_text(n):
        s = starts[n - 1]
        e = starts[n] - 1 if n < len(starts) else len(text)
        return text[s:e]

    for rule in RULES:
        for m in rule.regex.finditer(text):
            n = line_of(m.start())
            lt = line_text(n)
            v = classify(rule, m, lt)
            if v is None:
                continue
            am = INLINE_ALLOW.search(lt)
            if am and rule.id in {x.strip() for x in am.group(1).split(",")}:
                continue
            out.append(Finding(rule.id, rule.kind, v, path, n))
    if deny is not None:
        for m in deny.finditer(text):
            out.append(Finding("denylist", "identity", m.group(0), path, line_of(m.start())))
    if KEY_FILE.search("/" + path):
        out.append(Finding("key-file", "secret", path.rsplit("/", 1)[-1], path, 0))
    return out


def decode(data: bytes, path: str):
    """Text to scan, or None for a binary file. A file that starts with a
    UTF-32 or UTF-16 byte order mark (Windows PowerShell 5.1 writes UTF-16
    by default) is read as that text, not taken for a binary file."""
    if data[:2] == b"\x1f\x8b":
        try:
            data = gzip.decompress(data)[: 64 << 20]
        except (OSError, EOFError):
            return None
    for bom, codec in ((b"\xff\xfe\x00\x00", "utf-32-le"), (b"\x00\x00\xfe\xff", "utf-32-be"),
                       (b"\xff\xfe", "utf-16-le"), (b"\xfe\xff", "utf-16-be")):
        if data.startswith(bom):
            return data[len(bom):].decode(codec, errors="replace")
    if b"\x00" in data[:8192]:
        return None
    return data.decode("utf-8", errors="replace")


def git(*args, binary=False, check=True):
    r = subprocess.run(["git", "-C", str(ROOT), *args], capture_output=True, check=False)
    if check and r.returncode != 0:
        sys.stderr.write(r.stderr.decode(errors="replace"))
        raise SystemExit(2)
    return r.stdout if binary else r.stdout.decode("utf-8", errors="replace")


def scan_tree(deny, paths=()):
    findings, binaries = [], []
    try:
        # Tracked files and new ones not ignored, so a check before `git add` sees them too.
        spec = ["--", *paths] if paths else []
        names = sorted({p for p in git("ls-files", "-z", "--cached", "--others", "--exclude-standard", *spec).split("\0") if p})
    except SystemExit:
        names = [
            str(p.relative_to(ROOT)).replace(os.sep, "/")
            for p in ROOT.rglob("*")
            if p.is_file() and not {".git", "target"} & set(p.relative_to(ROOT).parts)
        ]
        names = [n for n in names if not paths or any(n == q.rstrip("/") or n.startswith(q.rstrip("/") + "/") for q in paths)]
    for name in names:
        p = ROOT / name
        if not p.is_file():
            continue
        data = p.read_bytes()
        text = decode(data, name)
        if text is None:
            binaries.append(name)
            if KEY_FILE.search("/" + name):
                findings.append(Finding("key-file", "secret", name.rsplit("/", 1)[-1], name, 0))
            continue
        findings.extend(scan_text(text, name, deny))
    return findings, binaries, len(names)


def scan_history(deny, remote, also=()):
    refs = [r for r in git("for-each-ref", "--format=%(objectname) %(refname)").splitlines() if r]
    ref_names = [r.split(" ", 1)[1] for r in refs] + list(also)
    commits = sorted({c for c in git("rev-list", "--all", *also).split() if c})
    # Which refs reach each commit.
    reach = collections.defaultdict(set)
    for name in ref_names:
        for c in git("rev-list", name, check=False).split():
            reach[c].add(name)
    # Every blob at every path in every commit.
    blob_at = collections.defaultdict(set)  # blob -> {(commit, path)}
    gitlinks = set()
    for c in commits:
        raw = git("ls-tree", "-r", "-z", c, binary=True)
        for ent in raw.split(b"\0"):
            if not ent:
                continue
            meta, path = ent.split(b"\t", 1)
            mode, typ, sha = meta.split()
            if typ == b"blob":
                blob_at[sha.decode()].add((c, path.decode("utf-8", errors="replace")))
            elif typ == b"commit":
                gitlinks.add((path.decode(), sha.decode()))
    dates = {}
    for line in git("log", "--all", "--format=%H %cs").splitlines():
        h, d = line.split()
        dates[h] = d
    head = set(git("rev-list", "HEAD").split()[:1])
    head_blobs = {b for b, locs in blob_at.items() if any(c in head for c, _ in locs)}

    findings, binaries = [], set()
    blobs = sorted(blob_at)
    proc = subprocess.Popen(["git", "-C", str(ROOT), "cat-file", "--batch"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    for b in blobs:
        proc.stdin.write(b.encode() + b"\n")
        proc.stdin.flush()
        header = proc.stdout.readline().split()
        size = int(header[2])
        data = proc.stdout.read(size)
        proc.stdout.read(1)
        paths = sorted({p for _, p in blob_at[b]})
        text = decode(data, paths[0])
        if text is None:
            binaries.update(paths)
            raw = [Finding("key-file", "secret", p.rsplit("/", 1)[-1], p, 0) for p in paths if KEY_FILE.search("/" + p)]
        else:
            raw = []
            for p in paths:
                raw.extend(scan_text(text, p, deny))
        for f in raw:
            locs = sorted(c for c, p in blob_at[b] if p == f.path)
            first = min(locs, key=lambda c: dates.get(c, ""))
            refs_hit = sorted(set().union(*(reach[c] for c in locs)))
            f.where = [
                f"first {first[:10]} ({dates.get(first, '?')})",
                f"in {len(locs)} commit(s)",
                "in HEAD" if b in head_blobs else "not in HEAD",
                f"refs: {', '.join(refs_hit) if refs_hit else '(stash or unreachable)'}",
            ]
        findings.extend(raw)
    proc.stdin.close()
    proc.wait()

    # Commit messages and identities.
    log = git("log", "--all", "--format=%H%x1f%an%x1f%ae%x1f%cn%x1f%ce%x1f%B%x1e")
    for rec in log.split("\x1e"):
        rec = rec.strip("\n")
        if not rec:
            continue
        h, an, ae, cn, ce, body = rec.split("\x1f", 5)
        for name, email in ((an, ae), (cn, ce)):
            if not (GITHUB_NOREPLY.match(email) or email in ALLOWED_EMAILS):
                f = Finding("git-identity", "identity", f"{name} <{email}>", f"commit {h[:10]}", 0)
                f.where = [f"refs: {', '.join(sorted(reach[h]))}"]
                findings.append(f)
        for f in scan_text(body, f"commit message {h[:10]}", deny):
            f.where = [f"refs: {', '.join(sorted(reach[h]))}"]
            findings.append(f)
    for name in ref_names:
        if deny is not None and deny.search(name):
            findings.append(Finding("ref-name", "identity", name, "refs", 0))

    unscanned = []
    if remote:
        local = set(commits)
        for line in git("ls-remote", remote, check=False).splitlines():
            sha, ref = line.split("\t", 1)
            if sha not in local:
                unscanned.append((ref, sha))
    stats = {
        "refs": len(ref_names),
        "commits": len(commits),
        "blobs": len(blobs),
        "submodule pins": sorted(gitlinks),
        "unscanned remote refs": unscanned,
    }
    return findings, sorted(binaries), stats


# ---------------------------------------------------------------------------


def apply_allowances(findings):
    for f in findings:
        if f.status == "FAIL":
            f.status, f.reason = allowance(f.path, f.rule, f.value)


def report(findings, show, strict, out=sys.stdout):
    fails = [f for f in findings if f.status == "FAIL" or (strict and f.status == "PENDING")]
    by_rule = collections.defaultdict(list)
    for f in findings:
        by_rule[(f.status, f.rule, f.reason)].append(f)
    order = {"FAIL": 0, "PENDING": 1, "ACCEPTED": 2}
    for (status, rule, _), fs in sorted(by_rule.items(), key=lambda kv: (order[kv[0][0]], kv[0][1], kv[0][2])):
        if status == "ACCEPTED":
            files = sorted({f.path for f in fs})
            print(f"ACCEPTED {rule}: {len(fs)} match(es) in {len(files)} file(s): {fs[0].reason}", file=out)
            continue
        label = "FAIL" if status == "FAIL" or strict else status
        print(f"{label} {rule} ({fs[0].kind}): {len(fs)} match(es)" + (f" [{fs[0].reason}]" if fs[0].reason else ""), file=out)
        seen = set()
        for f in fs:
            v = f.value if show else mask(f.rule, f.value)
            key = (f.path, v)
            if key in seen:
                continue
            seen.add(key)
            loc = f"{f.path}:{f.line}" if f.line else f.path
            extra = f"  [{'; '.join(f.where)}]" if f.where else ""
            print(f"    {loc}: {v}{extra}", file=out)
    return fails


# ---------------------------------------------------------------------------
# Self-test: every rule against samples built at run time, so this file
# itself holds no string the check would refuse.


def self_test():
    j = "".join
    hexr = "a3f9c27e51b04d8e96c1f7a2b5d3e8094c6a1f2e"  # random-looking, no repeats of note
    pos = [
        ("pem-private-key", j(["-----BEGIN ", "RSA PRIVATE", " KEY-----"])),
        ("pem-private-key", j(["-----BEGIN ", "OPENSSH PRIVATE", " KEY-----"])),
        ("aws-access-key", j(["AK", "IA", "Q3EXAMPLEKEYZ7WD"])),
        ("aws-secret-key", j(["aws_secret", "_access_key = ", "wJalrXUtnFEMI/K7MDENG", "/bPxRfiCYzEXAMPLEKY"])),
        ("github-token", j(["gh", "p_", "a" * 10, "B" * 10, "c" * 16])),
        ("slack-token", j(["xo", "xb-", "1234567890-abcdefghij"])),
        ("google-api-key", j(["AI", "za", "S" * 35])),
        ("jwt", j(["ey", "JhbGciOiJIUzI1NiJ9.", "ey", "JzdWIiOiIxMjM0NTY3ODkwIn0.", "dozjgNryP4J3jVmNHl0w5N"])),
        ("rpc-api-key", j(["https://eth-mainnet.g.alchemy", ".com/v2/", "Zq3x9LmN0pQrStUvWxYz12"])),
        ("url-credentials", j(["https://", "opsuser:", "Hunter2Hunter2", "@db.internal/x"])),
        ("key-in-query", j(["https://api.service.io/v1?", "api", "key=", "Q8mZ2kP4nX7vB1cR9tY3"])),
        ("secret-assignment", j(["pass", "word = '", "C0rrectHorse!Battery", "'"])),
        ("hex-secret", j(["private", "_key: 0x", "4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318"])),
        ("mnemonic", j(["mne", "monic: ", "river onion eagle velvet ladder crisp ", "museum fossil tunnel orbit plastic jazz"])),
        ("keystore", j(['{"cr', 'ypto": {"kdf": {"function": "scrypt"}}}'])),
        ("host-6529", j(["https://", "rpc9.", "65", "29.io/"])),
        ("host-6529", j(["boot1.", "seize", ".io"])),
        ("cloud-host", j(["d1a2b3c4", ".cloudfront", ".net"])),
        ("s3-bucket", j(["s", "3://", "ops-results-prod/daily"])),
        ("aws-arn", j(["arn:", "aws:iam::", "210987654321", ":role/x"])),
        ("aws-account-id", j(["account: ", "2109-8765-4321"])),
        ("aws-account-id", j(["the aws account ", "210987654321", " runs it"])),
        ("aws-account-id", j(["account:", "210987654321"])),
        ("aws-account-id", j(["ecr/", "210987654321", "/repo"])),
        ("aws-account-id", j(["arn:", "aws:iam::", "210987654321", ":role/x"])),
        ("aws-resource-id", j(["i-", "0a1b2c3d4e5f60718"])),
        ("aws-region", j(["us-", "east-2"])),
        ("onion-address", j(["abcdefghijklmnopqrstuvwxyz234567", "abcdefghijklmnopqrstuvwx", ".onion"])),
        ("ipv4", j(["100.20.", "30.40"])),
        ("ipv4", j(["/ip4/100.20.", "30.40/udp/4001/quic-v1/p2p/12D3KooW"])),
        ("ec2-host", j(["ec2-", "54-1-2-3"])),
        ("ipv6", j(["2a01:4f8", ":c17::1"])),
        ("ipv6", j(["3fff:1000", ":1::1"])),
        ("eth-address", "0x" + hexr),
        ("eth-address-word", "0x" + "0" * 24 + hexr),
        ("ens-name", j(["somecollector", ".eth"])),
        ("email", j(["someone", "@", "gmail.com"])),
        ("at-handle", j(["thanks ", "@", "somecollector"])),
        ("social-link", j(["https://", "x.com/", "somecollector"])),
        ("link-6529", j(["https://", "65", "29.io/", "somecollector"])),
        ("link-6529", j(["https://", "65", "29.io/", "my-stream?wave=abc&drop=def"])),
        ("drop-serial", j(["see drop ", "#", "153", "4567"])),
        ("owner-to-confirm", j(["[TO ", "CONFIRM: the e-mail]"])),
    ]
    neg = [
        ("ipv4", "192.0.2.1 198.51.100.7 203.0.113.9 10.1.2.3 127.0.0.1 172.16.5.4 192.168.1.1 0.0.0.0 169.254.169.254"),
        ("ipv4", "version 1.2.3.4.5 and 1.0.154 and the resolvers 8.8.8.8 1.1.1.1"),
        ("ipv4", "/ip4/192.0.2.1/tcp/1 /ip4/10.1.2.3/udp/4001/quic-v1 /ip4/0.0.0.0/tcp/0 /ip4/8.8.4.4/tcp/4001"),
        ("ipv6", "64:ff9b::c000:201 2001:4860:4860::8888"),
        ("onion-address", "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion"),
        ("host-6529", 'H("6529.Network.v1", x)'),
        ("ipv6", "2001:db8::1 ::1 fe80::1 fd00::5 crate::module::item 12:34:56"),
        ("ipv6", "3fff:0:1::1 3fff:fff:ffff::1"),
        ("eth-address", "0x" + "0" * 40 + " 0x" + "5eed" + "0" * 34 + "12 0x" + "12" * 20),
        ("eth-address", "0x" + next(iter(D115_WALLETS))[2:]),
        ("eth-address", "0x33fd426905f149f8376e227d0c9d3340aad17af1"),
        ("eth-address", "0x" + "a" * 64),
        ("ens-name", "self.eth.read() cfg.eth punk6529.eth alice.eth checked_reads.eth"),
        ("email", "noreply@github.com a@example.com icon@2x.png 1+x@users.noreply.github.com"),
        ("at-handle", "@param x @notice y @types/node user@host react@18.3.1 @2x"),
        ("host-6529", "https://6529.io/ and api.6529.io"),
        ("cloud-host", "ip-ranges.amazonaws.com checkip.amazonaws.com"),
        ("s3-bucket", "s3://bucket/x s3://${BUCKET}/y"),
        ("secret-assignment", "password = 'testpassword' api_key = \"<your key>\""),
        ("mnemonic", "mnemonic: " + "test " * 11 + "junk"),
        ("link-6529", "https://6529.io/the-memes/1 6529.io/network/tdh"),
        ("drop-serial", "block 26165481 and #123 and &#128512;"),
        ("aws-account-id", "account 000000000000"),
        ("aws-account-id", j(["Validator.Ledger.Payout.payAccount_facts\t", "a31b", "2922", "3492", "4889"])),
        ("aws-account-id", j(["owner's commit ", "9a", "1234", "5678", "9012", "345678", "ab12cd34ef567890ab12"])),
        ("url-credentials", "https://User:Key@Eth.Example./rpc and ftp://me:hunter22@files.test/x"),
        ("owner-to-confirm", "to confirm: the e-mail, [TO CONFIRM] and TO CONFIRM: x"),
    ]
    bad = 0
    for rid, sample in pos:
        got = {f.rule for f in scan_text(sample, "sample.txt", None)}
        if rid not in got:
            print(f"self-test: {rid} missed {sample!r}")
            bad += 1
    for rid, sample in neg:
        got = [f for f in scan_text(sample, "sample.txt", None) if f.rule == rid]
        if got:
            print(f"self-test: {rid} wrongly matched {[f.value for f in got]} in {sample!r}")
            bad += 1
    deny = load_denylist([])
    assert deny is None
    tmp = pathlib.Path(os.environ.get("TMPDIR", os.environ.get("TEMP", "."))) / f"scrub-deny-{os.getpid()}.txt"
    tmp.write_text("# comment\nsomecollector\nrpc7.example\n", encoding="utf-8")
    try:
        deny = load_denylist([str(tmp)])
    finally:
        tmp.unlink()
    hits = [f.value for f in scan_text("Thanks SomeCollector; not somecollectors; see rpc7.example.", "s.md", deny) if f.rule == "denylist"]
    if hits != ["SomeCollector", "rpc7.example"]:
        print(f"self-test: denylist gave {hits}")
        bad += 1
    if KEY_FILE.search("/crates/x/tests/tls/server.key.der") is None or KEY_FILE.search("/src/keys.rs"):
        print("self-test: key-file")
        bad += 1
    st, _ = allowance("crates/eth/tests/fixtures/block-1.json", "eth-address")
    if st != "ACCEPTED" or allowance("crates/eth/src/lib.rs", "eth-address")[0] != "FAIL":
        print("self-test: allowances")
        bad += 1
    # An allowance of exact values: those, in that file, and nothing else.
    lib = "crates/node-net/src/lib.rs"
    sentry = sorted(next(e for e in ACCEPTED if e[0] == lib)[3])[0]
    other = j(["100.20.", "30.40"])
    if (
        allowance(lib, "ipv4", sentry)[0] != "ACCEPTED"
        or allowance(lib, "ipv4", other)[0] != "FAIL"
        or allowance(lib, "ipv6", sentry)[0] != "FAIL"
        or allowance("crates/node-net/src/hosts.rs", "ipv4", sentry)[0] != "FAIL"
        or [f.value for f in scan_text(j(['"/ip4/', sentry, '/tcp/4001/p2p/x"']), lib, None)] != [sentry]
    ):
        print("self-test: an allowance of exact values")
        bad += 1
    # The wave crates' entries: EIP-55's examples in wave-events' sources
    # only, and any address in the one generated vector file.
    eip55 = sorted(EIP55_EXAMPLES)[0]
    events = "crates/wave-events/tests/vectors/interim-v1/events.json"
    if (
        allowance("crates/wave-events/src/eth.rs", "eth-address", eip55)[0] != "ACCEPTED"
        or allowance("crates/wave-events/src/eth.rs", "eth-address", "0x" + hexr)[0] != "FAIL"
        or allowance("crates/wave-relay/src/lib.rs", "eth-address", eip55)[0] != "FAIL"
        or allowance(events, "eth-address", "0x" + hexr)[0] != "ACCEPTED"
        or allowance(events, "eth-address-word", hexr)[0] != "FAIL"
        or allowance("crates/wave-events/tests/vectors/merge-v1/scenarios.json", "eth-address", "0x" + hexr)[0]
        != "FAIL"
    ):
        print("self-test: the wave crates' allowances")
        bad += 1
    # The spec vector copies' folders: the address rules there, and only
    # there; no other rule there, and no address beside or below them.
    spec = "crates/chain-tx/vectors/spec/vectors-cosign.json"
    if (
        allowance(spec, "eth-address-word", hexr)[0] != "ACCEPTED"
        or allowance("crates/chain-node/vectors/spec/new.json", "eth-address", "0x" + hexr)[0] != "ACCEPTED"
        or allowance(spec, "hex-secret", hexr)[0] != "FAIL"
        or allowance("crates/chain-tx/vectors/spec.json", "eth-address-word", hexr)[0] != "FAIL"
        or allowance("crates/chain-tx/src/cosign.rs", "eth-address", "0x" + hexr)[0] != "FAIL"
        or allowance("crates/x/src/y/vectors/spec/z.json", "eth-address", "0x" + hexr)[0] != "FAIL"
    ):
        print("self-test: the spec vector folders' allowance")
        bad += 1
    if mask("eth-address", "0x" + hexr) != "0xa3f9...1f2e":
        print("self-test: mask")
        bad += 1
    # A UTF-16 file (Windows PowerShell 5.1's default) is text, not binary.
    utf16 = "﻿see rpc7.example\r\n".encode("utf-16-le")
    if decode(utf16, "notes.txt") != "see rpc7.example\r\n" or decode(b"\x89PNG\x00\x00", "x.png") is not None:
        print("self-test: decode")
        bad += 1
    # The pinned D115 list must equal the protocol's.
    cap = ROOT / "crates/protocol/src/cap.rs"
    if cap.exists():
        text = cap.read_text(encoding="utf-8")
        # Every D115_ list (D150 split the network-held one into Research and the Museum).
        blocks = re.findall(r"const D115_[A-Z_]+\b.*?\];", text, re.S)
        pinned = set(re.findall(r"0x[0-9a-f]{40}", "".join(blocks)))
        if pinned != D115_WALLETS:
            print("self-test: D115_WALLETS differs from crates/protocol/src/cap.rs")
            bad += 1
    print(f"self-test: {len(pos)} positive and {len(neg)} negative samples, {bad} failures")
    return 1 if bad else 0


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0])
    ap.add_argument("--history", action="store_true")
    ap.add_argument("--strict", action="store_true")
    ap.add_argument("--denylist", action="append", default=[])
    ap.add_argument("--remote")
    ap.add_argument("--also", action="append", default=[], help="with --history: another commit to scan (e.g. FETCH_HEAD)")
    ap.add_argument("--show", action="store_true")
    ap.add_argument("--json")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("paths", nargs="*", help="without --history: scan only these paths of the tree (a lane's check before a commit)")
    a = ap.parse_args(argv)
    if a.paths and a.history:
        ap.error("paths limit the tree scan; --history scans every ref")
    if a.self_test:
        return self_test()
    deny = load_denylist(a.denylist + [os.environ.get("SCRUB_DENYLIST", "")])
    if a.history:
        findings, binaries, stats = scan_history(deny, a.remote, a.also)
    else:
        findings, binaries, n = scan_tree(deny, a.paths)
        stats = {"files": n}
    apply_allowances(findings)
    fails = report(findings, a.show, a.strict)
    if a.history:
        print(f"history: {stats['refs']} refs, {stats['commits']} commits, {stats['blobs']} blobs")
        for path, sha in stats["submodule pins"]:
            print(f"    submodule {path} pinned at {sha[:10]} (not scanned: third-party)")
        for ref, sha in stats["unscanned remote refs"]:
            print(f"UNSCANNED remote ref {ref} at {sha[:10]}: `git fetch {a.remote} {ref}`, then run again with --also FETCH_HEAD")
        if stats["unscanned remote refs"]:
            fails = fails + [None]
    else:
        print(f"tree: {stats['files']} files (tracked, and new ones not ignored)")
    if binaries:
        print(f"binary files not scanned as text ({len(binaries)}; review images by eye):")
        for b in binaries:
            print(f"    {b}")
    if a.json:
        rows = [dataclasses.asdict(f) | ({} if a.show else {"value": mask(f.rule, f.value)}) for f in findings]
        pathlib.Path(a.json).write_text(json.dumps({"findings": rows, "binaries": binaries}, indent=1), encoding="utf-8")
    n_fail = len([f for f in fails if f is not None])
    n_unscanned = len(fails) - n_fail
    summary = f"{n_fail} finding(s) to fix" + (f", {n_unscanned} remote ref(s) not scanned" if n_unscanned else "")
    print(f"{'FAIL' if fails else 'OK'}: {summary}" + ("" if a.strict else " (--strict also fails PENDING items)"))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
