#!/usr/bin/env python3
"""Check the numbers chain-tx and chain-state use against CHAIN-SPEC
section 9's registry.

Standard library only. Usage:

    python3 -I scripts/check_registry.py              # check; exit 1 on a problem
    python3 -I scripts/check_registry.py --list       # print every number read
    python3 -I scripts/check_registry.py --self-test  # each planted breakage fails

The fixture manifest pins the registry at
crates/chain-tx/vectors/spec/registry.py.
Each number our code uses must lie in an assigned row of its space, and
where the row names one name per number, our name must be that name
(compared on letters and digits alone, so FeeAccrual is FEE_ACCRUAL). A
number in a reserved or proposed row (a draft feature's claim) fails,
unless our code itself marks it as not opened: numbers.rs's
RESERVED_KINDS, the holder kinds keys.rs's `open_in_v1` leaves out, and
the keys params.rs's KEYS_NOT_OPENED lists, which no row registers.
A number in a proposed row passes too when chain-tx's proposed.rs lists
it (`IN_USE`): a family's code may come before the spec commit that flips
its numbers to assigned. The list is checked here (its spaces, its rows,
that our code uses each entry, each entry's gate a listed operation or
schedule key) and in chain-tx's tests/registry.rs (no row of the table
opens a listed number).
Object kinds are compared by number only, as the registry's own claims
check does, and so are key types, which our code does not name.

The checker also compares these spaces row by row with
crates/chain-tx/vectors/spec/claims-specs.tsv. That file lists each
number under the name the specification assigns it.

    error     codes.rs REGISTRY against every error row of one number,
              P40 4.2 and 4.3's tables and CHAIN-SPEC's own (Appendix B,
              sections 1 to 6), both ways: the same numbers, each under the
              same name, so a spec code missing from codes.rs fails, and
              so does a code moved or renamed within its range
    schemaId  both ways: each SCHEMA constant's full number against the
              schemaId rows, under the row's name (P40 3.4, CHAIN-SPEC
              Appendix B), and every assigned P40 or P61 row one of ours,
              but the checkpoint certificate and the pool items, which no
              crate here defines yet (SCHEMA_NOT_OURS)
    systemKind  both ways: chain-exec daily.rs's SystemItem kinds against
              the systemKind rows, each under its name
    opType    both ways: every operation and pseudo-operation the spec
              assigns (rows with no prefix, PSEUDO:) has a schema,
              a NETWORK proposal body or a named grant right, and each
              of ours is an assigned or validator-message (VMSG:) row; our
              queue item kinds are QUEUE: rows, under their names.
              ENTRY_RELEASE and DECISION_DISPOSITION keep their names
              without executable items. Voters release their own votes.
    scheduleKey  both ways: each key and each member of a numbered range
              in keys_all against its scheduleKey row
    ethLineRole  both ways: each line role that has an event handler
    feeResource  both ways, by number: chain-econ fees.rs's RESOURCE_
              constants against the feeResource rows
    principalKind  one way: chain-exec's Principal kinds (the one place
              that defines them) under one of their row's names

The claims file also passes the spec's own checks over the pinned copies
(9.5, registry.py's `check_claims` and `check_coverage`): every claim lies
in its registry row, and every number the registry assigns is claimed by
an assigned claim, in every space but its UNCLAIMED_SPACES.

The pin holds rule versions after the first chain's table's last row
(versions.rs's FIRST_CHAIN) that no row of ours runs yet. Their operations,
codes and SystemItem kinds are crates/chain-tx/tests/not-ours-yet.tsv's,
each with the claims file's name and section and the rule version the
pinned spec opens that section at (none for a reserved claim, and for one
the spec holds without a rule version), and the both-ways checks above
pass them while our code leaves them out. A listed row fails when our code
uses its number, when the claims file names it or its section otherwise,
when its rule version is not the one the pinned openings.py (copied beside
registry.py, read without running it) or the section's own name ("rvN",
"rule version N") gives, or none for a reserved claim, when that rule
version is a row of the table, and, with none, when the spec assigns it.
Its jointCommit rows are vector cases, which chain-tx's
tests/commit_joint.rs skips by their rule version.

The numbers are read from the Rust source, each from the one table or
block the code itself runs on:

    error          chain-tx codes.rs REGISTRY (every code and its name)
    opType         schema.rs's operation rows, actions.rs and beyond.rs's
                   registered bodies, ops.rs's pseudo-operations, network.rs's
                   nested proposals and the item kinds beside their queues
                   or handlers
    signatureRole  chain-tx header.rs ROLE_ constants, LATER_ROLES's
                   passed in a proposed row and no other
    objectKind     chain-tx ids.rs `mod kind`
    numberKind     chain-tx numbers.rs NumberKind::from_u8 and the KIND_
                   constants
    family         chain-state keys.rs `mod family`, named by records.rs's
                   family table
    holderKind     chain-state keys.rs HolderKind::from_u8
    queueId        chain-state queue.rs's u8 constants and the Champion queue
    ethLineRole    chain-tx eth_lines.rs's roles with a data limit
    keyType        chain-tx rules.rs Rules::with_later_ops's key_types
                   and grantee_key_types, which Rules::v1 keeps
    familyGroup    the schema IDs' high byte: chain-tx envelope.rs's,
                   params.rs's and schedule.rs's SCHEMA_ constants,
                   chain-state anchor.rs's and proof.rs's _SCHEMA constants
    scheduleKey    params.rs's integer_keys! rows and the other keys
                   registered by keys_all, including NFT bridge slots
    bodySection    SECTION_TXS in chain-tx and chain-econ, and the signed
                   storage attachment in actions.rs and chain-block
    feeResource    chain-econ fees.rs's RESOURCE_ constants
    principalKind  chain-exec's PERSON, SHARED and DAEMON
    systemKind     chain-exec daily.rs's constants documented as a
                   SystemItem kind, read only

So a change of form cannot let a number slip past, each reader checks its
source against a second view of it, and stops with exit 1 if they differ:

    REGISTRY        its declared length, and every u16 constant in codes.rs
    operation rows  their `Form::` count, and ops.rs's `mod code`
    action lists    the signed bodies and versions, including nested proposals
    queue handlers  their producers, operation gates and costs
    schedule keys   the registered ranges and each action's entry
    `mod` blocks    their count of `pub const` lines
    from_u8         its enum's variants
    `mod family`    records.rs's family table

    schema IDs      every u16 constant named for a schema in the crates'
                    sources, which must be the files the reader reads
    SystemItem kinds  their `/// SystemItem kind n.` docs, each on its
                    constant, of the same number

Two have no second table, only a guard on their form: queue.rs's item
kinds and queue ids (every u16 and u8 constant of the file is read, so
one defined other than by a number stops the check) and the two key
type lists of Rules::with_later_ops (each a `vec!` of numbers, found
once), which Rules::v1 keeps (it names neither).
"""

import argparse
import ast
import importlib.util
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
REGISTRY = ROOT / "crates" / "chain-tx" / "vectors" / "spec" / "registry.py"
CLAIMS = ROOT / "crates" / "chain-tx" / "vectors" / "spec" / "claims-specs.tsv"
TX = ROOT / "crates" / "chain-tx" / "src"
STATE = ROOT / "crates" / "chain-state" / "src"
ECON = ROOT / "crates" / "chain-econ" / "src"
EXEC = ROOT / "crates" / "chain-exec" / "src"

# (space, number) our code names but marks as not opened in rule version
# 1: they may lie in a reserved or proposed row. The readers fill it.
NAMED_ONLY = set()

# (space, number) our code names that no row of the first chain's table
# opens and the pinned registry may hold in a proposed row, never a
# reserved one: header.rs's LATER_ROLES. The readers fill it.
PROPOSED_ONLY = set()

# The AI row's reserved block of schedule keys (the reference's registry: 0x0B01-0x0BFF, "6529 AI"), where
# a key params.rs names and no row registers (KEYS_NOT_OPENED) may lie without a claim of ours.
AI_KEYS = (0x0B01, 0x0BFF)

# chain-tx's proposed.rs: {(space, number): (gate space, gate number)},
# the numbers in use while proposed, and the spaces they may lie in.
PROPOSED_RS = TX / "proposed.rs"
LISTED = {}
LISTABLE = ["opType", "scheduleKey", "error", "family", "familyGroup", "keyType", "holderKind", "schemaId",
            "systemItem", "objectKind"]
# The validator P2P schema IDs (P53): networking, which no row gates.
P2P_SCHEMAS = range(0x5300, 0x5400)
# (space, number) of ours in a proposed row, passed because listed.
PROPOSED = set()


def rust_code(text, path):
    """Rust source as rustc reads it, for the list: line comments and
    (nested) block comments blanked, string literals kept whole, so an
    entry commented out is not listed here when it isn't in Rust. A char
    literal, a lifetime other than 'static or a raw string, which
    proposed.rs never needs, stops the read instead of being misread."""
    out, i, n = [], 0, len(text)
    while i < n:
        if text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
        elif text.startswith("/*", i):
            depth, i = 1, i + 2
            while depth:
                if i >= n:
                    raise Drift(f"{where(path)}: a block comment is not closed")
                if text.startswith("/*", i):
                    depth, i = depth + 1, i + 2
                elif text.startswith("*/", i):
                    depth, i = depth - 1, i + 2
                else:
                    i += 1
            out.append(" ")
        elif text[i] == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            if j >= n:
                raise Drift(f"{where(path)}: a string is not closed")
            out.append(text[i:j + 1])
            i = j + 1
        elif text[i] == "'" and not text.startswith("'static", i):
            raise Drift(f"{where(path)}: a char literal or lifetime the reader doesn't read")
        elif re.match(r'b?r#*"', text[i:i + 8]) and not (i and (text[i - 1].isalnum() or text[i - 1] == "_")):
            raise Drift(f"{where(path)}: a raw string the reader doesn't read")
        else:
            out.append(text[i])
            i += 1
    return "".join(out)


def read_listed():
    """proposed.rs's IN_USE into LISTED, and its SPACES checked against
    LISTABLE, read without comments as Rust reads them."""
    text = rust_code(read(PROPOSED_RS), PROPOSED_RS)
    # One of each: two under different cfgs would let Rust and this read
    # different lists.
    for item in ("pub const SPACES", "pub const IN_USE"):
        if text.count(item) != 1:
            raise Drift(f"{where(PROPOSED_RS)}: `{item}` is defined {text.count(item)} times, not once")
    spaces = re.search(r"pub const SPACES: \[&str; (\d+)\] =\s*\[([^\]]*)\];", text)
    names = re.findall(r'"([A-Za-z]+)"', spaces[2]) if spaces else []
    if not spaces or names != LISTABLE or int(spaces[1]) != len(names):
        raise Drift(f"{where(PROPOSED_RS)}: SPACES is not check_registry.py's LISTABLE")
    body = re.search(r"pub const IN_USE: &\[Entry\] = &\[(.*?)\];", text, re.S)
    if not body:
        raise Drift(f"{where(PROPOSED_RS)}: no `pub const IN_USE: &[Entry] = &[...];`")
    num = r"(0x[0-9A-Fa-f]+|\d+)"
    # rustfmt may write a long entry over lines with trailing commas.
    pat = r'\(\s*"([A-Za-z]+)",\s*' + num + r',\s*\(\s*"([A-Za-z]+)",\s*' + num + r'\s*,?\s*\)\s*,?\s*\)'
    entries = re.findall(pat, body[1])
    if 2 * len(entries) != len(re.findall(r'\(\s*"', body[1])):
        raise Drift(f"{where(PROPOSED_RS)}: an IN_USE entry is not (\"space\", number, (\"space\", number))")
    LISTED.clear()
    for space, x, gspace, gx in entries:
        LISTED[(space, int(x, 0))] = (gspace, int(gx, 0))


def listed_problems(reg, found):
    """proposed.rs's list against its rules (the module doc)."""
    out = []
    ours = {(space, x) for space, x, *_ in found}
    for (space, x), (gspace, gx) in sorted(LISTED.items()):
        at = f"{where(PROPOSED_RS)}: {space} 0x{x:04X}"
        if space not in LISTABLE or (space == "schemaId" and x in P2P_SCHEMAS):
            out.append(f"{at}: may not be listed (no row gates it)")
            continue
        row = reg.lookup(space, x)
        if row is None or row[2] != reg.PR:
            out.append(f"{at}: listed, but its registry row is {'none' if row is None else row[2]}, not proposed")
        if (space, x) not in ours:
            out.append(f"{at}: listed, but our code doesn't use it")
        if gspace not in ("opType", "scheduleKey") or (gspace, gx) not in LISTED:
            out.append(f"{at}: its gate {gspace} 0x{gx:04X} is not a listed operation or schedule key")
    return out


class Drift(Exception):
    """A source no longer has the form a reader expects."""


def load_registry():
    spec = importlib.util.spec_from_file_location("chain_spec_registry", REGISTRY)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.self_check()
    return module


# Source text a self-test plants in place of a file's.
OVERRIDES = {}

# The document each claims row of one number cites, by (space, number).
CLAIM_SPECS = {}


def read(path):
    if path in OVERRIDES:
        return OVERRIDES[path]
    return path.read_text(encoding="utf-8").replace("\r\n", "\n")


def load_claims():
    """({space: {number: [names]}} from the claims file's rows of one
    number, and every row as (space, low, high, name, status)), range
    rules left out. A number is hex or decimal."""
    out, rows = {}, []
    for line in read(CLAIMS).splitlines():
        c = line.split("\t")
        if len(c) < 6 or c[0] == "space" or c[5] == "range-rule":
            continue
        m = re.fullmatch(r"(0x[0-9A-Fa-f]+|\d+)(?:-(0x[0-9A-Fa-f]+|\d+))?", c[1])
        if not m:
            continue
        lo = int(m[1], 0)
        hi = int(m[2], 0) if m[2] else lo
        rows.append((c[0], lo, hi, c[2], c[5]))
        CLAIM_SPECS[(c[0], lo)] = c[3]
        if lo == hi:
            out.setdefault(c[0], {}).setdefault(lo, []).append(c[2])
    return out, rows


def where(path):
    return path.relative_to(ROOT).as_posix()


def block(text, start, path):
    """From `start` to the end of its item: the first line that is `}` or
    `];` at the indentation `start` opened at."""
    i = text.find(start)
    if i < 0:
        raise Drift(f"{where(path)}: {start!r} not found")
    line = text.rfind("\n", 0, i) + 1
    indent = text[line:i]
    m = re.compile(r"\n" + re.escape(indent) + r"(\}|\];)\n").search(text, i)
    if not m:
        raise Drift(f"{where(path)}: no end to {start!r}")
    return text[i:m.end()]


def consts(text, ty):
    """{NAME: value} for `pub const NAME: ty = number;`."""
    pattern = r"pub const ([A-Z][A-Z0-9_]*): " + re.escape(ty) + r" = (0x[0-9A-Fa-f]+|\d+);"
    return {m[1]: int(m[2], 0) for m in re.finditer(pattern, text)}


def scalar_consts_only(text, found, path, what):
    """Every `pub const` of the block is one `consts` read, or an array."""
    total = len(re.findall(r"\bpub const ", text))
    arrays = len(re.findall(r"\bpub const [A-Z][A-Z0-9_]*: \[", text))
    if total != len(found) + arrays:
        raise Drift(f"{where(path)}: {what} has {total - arrays} constants, {len(found)} read")


def from_u8_arms(text, enum, path):
    """{number: Variant} from `fn from_u8`'s `n => Variant` arms, checked
    against the enum's variants."""
    body = block(text, "pub fn from_u8", path)
    arms = {int(m[1]): m[2] for m in re.finditer(r"(\d+) => (?:" + enum + r"::)?([A-Z][A-Za-z0-9]*),", body)}
    decl = block(text, f"pub enum {enum} {{", path)
    variants = re.findall(r"^\s*([A-Z][A-Za-z0-9]*)(?: = \d+)?,$", decl, re.M)
    if sorted(variants) != sorted(arms.values()):
        raise Drift(f"{where(path)}: {enum}'s variants and from_u8's arms differ")
    return arms


def snake(name):
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name).upper()


# Result codes whose constant cannot carry the registry's name: codes.rs's
# HEADER_FIELD is P40 2.6's detail field base (0x100), which Reject::header
# reads (codes.rs) and so does chain-node's tests/mempool_vectors.rs
# (`codes::HEADER_FIELD + 7`, the reference and frame5), so 0x0416
# HEADER_FIELD (P61 2.8) is HEADER_FIELD_RULE, a name chain-node
# relies on.
CONST_ALIASES = {"HEADER_FIELD_RULE": "HEADER_FIELD"}


def result_codes():
    path = TX / "codes.rs"
    text = read(path)
    headers = re.findall(r"^pub (?:const|static) REGISTRY:", text, re.M)
    if len(headers) != 1:
        raise Drift(f"{where(path)}: expected one public REGISTRY array")
    table = rust_item(path, headers[0])
    declared = re.match(re.escape(headers[0]) + r" \[\(u16, &str\); (\d+)\]", table)
    entries = re.findall(r"\(([A-Z][A-Z0-9_]*), \"([A-Z0-9_]+)\"\)", table)
    named = consts(text, "u16")
    if not declared or len(entries) != int(declared[1]):
        raise Drift(f"{where(path)}: REGISTRY's entries and its declared length differ")
    if sorted(c for c, _ in entries) != sorted(named):
        raise Drift(f"{where(path)}: REGISTRY and the file's u16 constants differ")
    if any(c != n and CONST_ALIASES.get(c) != n for c, n in entries):
        raise Drift(f"{where(path)}: a REGISTRY name differs from its constant")
    return [("error", named[c], n, where(path)) for c, n in entries]


def profile_operations(path):
    """Read the standalone OpDefs outside the main Vec. A second signed
    form is another body of the same operation, never a second number."""
    schema = read(path)

    def number(module, symbol):
        file = TX / (module + ".rs")
        text = read(file)
        marker = f"pub const {symbol}: u16 = "
        if text.count(marker) != 1:
            raise Drift(f"{where(file)}: expected one {symbol} constant")
        # The declarations precede the lifetime-bearing structs in these modules.
        prefix = rust_code(text[:text.index(";", text.index(marker)) + 1], file)
        value = consts(prefix, "u16").get(symbol)
        if value is None:
            raise Drift(f"{where(file)}: unreadable {symbol} constant")
        return value

    governance = "champion_governance"
    life = "champion_lifecycle"
    act = number(life, "ACT")
    mandate = number(life, "MANDATE")
    rows = {
        "binding": [("crate::binding_release::OPEN", number("binding_release", "OPEN"), "BIND_RELEASE", '"BindRelease"')],
        "mixed": [("code", number("mixed", "MIXED_REQUEST"), "MIXED_REQUEST", "primary")],
        "joint": [
            ("vote", number(governance, "VOTE"), "CHAMPION_VOTE", '"ChampionVote"'),
            ("crate::champion_anchor::CODE", number("champion_anchor", "CODE"), "ANCHOR_POST", '"AnchorPost"'),
            ("code", number(life, "CONSTITUTION"), "CONSTITUTION_AMEND", '"ConstitutionAmend2"'),
        ],
        "rotation": [("RESHARE", number(governance, "RESHARE"), "KEY_COMMITTEE_RESHARE", "rotation::PRIMARY")],
        "personal_act": [("ch::ACT", act, "CHAMPION_ACT", '"ChampionAct3"')],
        "voted_act": [("ch::ACT", act, "CHAMPION_ACT", '"ChampionAct4"')],
        "shared_issuer": [("0x110d", mandate, "MANDATE_SET", '"MandateSet2"')],
    }
    links = {
        "mixed": ['let primary = "MixedRequest";', "let code = crate::mixed::MIXED_REQUEST;"],
        "joint": ["let vote = crate::champion_governance::VOTE;", "let code = crate::champion_lifecycle::CONSTITUTION;",
                  '("ChampionVote2", "ChampionVote2Body", crate::champion_governance::advance_fields())'],
    }
    result = {}
    for profile, expected in rows.items():
        prefix = "pub" if profile in ("binding", "joint", "mixed") else "pub(crate)"
        item = rust_code(block(schema, f"{prefix} fn {profile}_registry()", path), path)
        found = re.findall(r'OpDef\s*\{\s*code(?::\s*([\w:]+))?,\s*name:\s*"([A-Z_]+)",\s*'
                           r'primary:\s*Some\(([\w:"]+)\),\s*form:\s*Form::Envelope,\s*cases:\s*&\[\],?\s*\}', item)
        if (len(found) != len(expected) or len(found) != item.count("OpDef")
                or any(item.count(link) != 1 for link in links.get(profile, []))):
            raise Drift(f"{where(path)}: {profile} operation definitions changed")
        for (expr, name, body), (symbol, value, label, primary) in zip(found, expected):
            if (expr or "code", name, body) != (symbol, label, primary):
                raise Drift(f"{where(path)}: {profile} {label} alias, name or primary differs")
            if result.setdefault(name, value) != value:
                raise Drift(f"{where(path)}: {name} forms disagree")
    rotation = TX / "champion_governance" / "rotation.rs"
    if (mandate != 0x110D or number("mixed", "VERSION") != 1
            or number(life, "TEXT_AMEND_VERSION") != 2 or number(life, "PERSONAL_ACT_VERSION") != 3
            or number("champion_lifecycle/voted", "VERSION") != 4
            or number("champion_governance/rotation", "VERSION") != 3
            or 'pub const PRIMARY: &str = "KeyCommitteeReshare3";' not in rust_code(read(rotation), rotation)
            or "pub const VOTED_ACT_VERSION: u16 = voted::VERSION;" not in rust_code(read(TX / "champion_lifecycle.rs"), path)):
        raise Drift(f"{where(path)}: the profile body versions differ")
    return result


def rust_item(path, start):
    """Read an item with comments removed, including comments inside tables."""
    return rust_code(block(read(path), start, path), path)


def scalar(path, symbol, ty="u16"):
    """Read one literal definition, including a module-private constant."""
    pattern = (r"^[ \t]*(?:pub(?:\(\w+\))? )?const " + symbol
               + r": " + ty + r" = (0x[0-9a-fA-F]+|\d+);")
    values = re.findall(pattern, read(path), re.M)
    if len(values) != 1:
        raise Drift(f"{where(path)}: expected one {symbol} number")
    return int(values[0], 0)


def array_items(text, pattern, path):
    """Read all entries between the brackets of a Rust array literal."""
    body = text.partition("=")[2].partition("[")[2].rpartition("]")[0].strip().removesuffix(",")
    if not re.fullmatch(rf"{pattern}(?:,\s*{pattern})*", body):
        raise Drift(f"{where(path)}: unreadable array entry")
    return [value.groups() for value in re.finditer(pattern, body)]


def action_operations(ordinary):
    """Resolve only the rows that the first chain opens. Its schema table
    also holds names for earlier and experimental rule sets."""
    actions, beyond = TX / "actions.rs", TX / "beyond.rs"
    schema, devnet = TX / "schema.rs", TX / "devnet.rs"
    versions = TX / "versions.rs"
    table = rust_item(versions, "pub const FIRST_CHAIN:")
    opening = rust_item(actions, "pub(crate) fn open(")
    if (not re.search(r"keys_added:\s*&ACTION_KEYS,\s*entry:\s*crate::actions::entry,\s*"
                      r"define:\s*crate::actions::open,\s*outbound:\s*true,\s*dormant:\s*false", table)
            or "for &code in DIRECT.iter().chain(crate::beyond::DIRECT)" not in opening
            or "d.ops.push((code, 1));" not in opening
            or "d.ops.extend_from_slice(crate::beyond::VERSIONS);" not in opening
            or "d.ops.extend_from_slice(HIGH_FILLS);" not in opening
            or opening.count("d.ops") != 3
            or "DIRECT.contains(&code) || crate::beyond::DIRECT.contains(&code)" not in rust_item(actions, "pub fn direct(")):
        raise Drift(f"{where(actions)}: check the action lists and their registration")
    if "pub const FOLLOW: u16 = crate::standing::FOLLOW;" not in rust_code(read(actions).split("pub fn direct(")[0], actions):
        raise Drift(f"{where(actions)}: FOLLOW must use the standing order's number")
    aliases = {n: scalar(actions, n) for n in ("POST", "FAULT", "CLAIM")}
    aliases["FOLLOW"] = scalar(TX / "standing.rs", "FOLLOW")

    def value(expr):
        if expr.startswith("0x"):
            return int(expr, 16)
        key = expr.removeprefix("crate::actions::")
        if key not in aliases:
            raise Drift(f"{where(actions)}: unknown operation {expr}")
        return aliases[key]

    direct = []
    for path in (actions, beyond):
        rows = rust_item(path, "pub const DIRECT:")
        direct += [value(x) for x, in array_items(rows, r"(0x[0-9a-fA-F]{4}|[A-Z_]+)", path)]
    if len(set(direct)) != len(direct) or set(direct).intersection(ordinary):
        raise Drift(f"{where(actions)}: repeated operation or conflict with an existing operation")
    registration = rust_item(schema, "pub fn devnet_registry(")
    if ("crate::devnet::ROWS.iter().chain(crate::devnet::ADDITIONS)" not in registration
            or "let (code, name, primary) = (row.code, row.name, row.primary);" not in registration
            or "ops.push(OpDef { code, name, primary: Some(primary)," not in registration):
        raise Drift(f"{where(schema)}: missing action schema")

    def body_rows(start):
        source = rust_item(devnet, start)
        entries = re.findall(r'Row\s*\{\s*code:\s*([\w:]+),\s*name:\s*"([A-Z0-9_]+)",\s*'
                             r'primary:\s*"([A-Za-z0-9]+)",', source)
        if not entries or len(entries) != source.count("code:"):
            raise Drift(f"{where(devnet)}: unreadable operation row in {start}")
        return [(value(expr), name, primary) for expr, name, primary in entries]

    rows = body_rows("pub static ROWS:") + body_rows("pub(crate) const ADDITIONS:")
    names = {code: name for code, name, _ in rows}
    if len(names) != len(rows) or not set(direct) <= names.keys():
        raise Drift(f"{where(devnet)}: repeated or missing action body")
    known = {**ordinary, **{n: names[n] for n in direct}}
    pattern = r"\((0x[0-9a-fA-F]{4}),\s*(\d+)\)"
    revisions = array_items(rust_item(beyond, "pub const VERSIONS:"), pattern, beyond)
    declared = [(int(code, 16), int(version)) for code, version in revisions]
    bodies = body_rows("const WORK_REVISIONS:")
    if (len(set(declared)) != len(declared) or len(declared) != len(bodies)
            or any((n, known.get(n)) != (code, name) or version < 2 or not primary.endswith(str(version))
                   for (n, version), (code, name, primary) in zip(declared, bodies))
            or "for &(code, version) in crate::beyond::VERSIONS" not in rust_item(schema, "pub fn extended_work_registry(")):
        raise Drift(f"{where(beyond)}: work versions and their signed bodies differ")
    fills = re.search(r"^pub const HIGH_FILLS: .+? = &\[(.*)\];$", read(actions), re.M)
    signed = rust_item(schema, "pub fn high_fill_registry(")
    pairs = re.findall(r'\("(\w+)Body", \d+, "(\w+)2", "(\w+)2Body"\)', signed)
    if (not fills or not pairs or len(pairs) != signed.count("2Body")
            or any(a != b or a != c for a, b, c in pairs)
            or [(known.get(int(n, 16)), int(v)) for n, v in array_items(fills[0], pattern, actions)]
            != [(snake(a), 2) for a, _, _ in pairs]):
        raise Drift(f"{where(actions)}: fill versions and their signed bodies differ")
    return [("opType", n, names[n], where(devnet)) for n in direct]


def operations():
    path = TX / "schema.rs"
    rows = block(read(path), "let rows: Vec<OpRow> = vec![", path)
    found = [(int(m[1], 16), m[2]) for m in re.finditer(r"\(\s*0x([0-9A-Fa-f]{4}),\s*\"([A-Z][A-Z0-9_]*)\"", rows)]
    if len(found) != len(re.findall(r"\bForm::[A-Za-z]+\s*,?\s*\)", rows)):
        raise Drift(f"{where(path)}: the operation rows and their Form:: count differ")
    # Delegate rows enter the same table through its extension.
    delegate = TX / "wallet_delegates.rs"
    source = rust_code(read(delegate), delegate)
    op_rows = block(source, "pub fn op_rows()", delegate)
    names = re.findall(r'\(\s*(WALLET_DELEGATE_[A-Z_]+),\s*"([A-Z_]+)"', op_rows)
    values = consts(source, "u16")
    if ([a for a, _ in names] != ["WALLET_DELEGATE_SET", "WALLET_DELEGATE_RENOUNCE"]
            or any(a != b or a not in values for a, b in names)
            or len(names) != op_rows.count("Form::")
            or not re.search(r"^\s*rows\.extend\(crate::wallet_delegates::op_rows\(\)\);$", read(path), re.M)):
        raise Drift(f"{where(delegate)}: the delegate rows and the operation table differ")
    found.extend((values[a], b) for a, b in names)
    # ops.rs's `mod code` names the operations again, and the
    # pseudo-operations (index 0xF0-0xFF, grant rights), which have no row.
    ops = TX / "ops.rs"
    code_block = block(read(ops), "pub mod code {", ops)
    code = consts(code_block, "u16")
    profiles = profile_operations(path)
    mixed = "MIXED_REQUEST"
    alias = "pub const MIXED_REQUEST: u16 = crate::mixed::MIXED_REQUEST;"
    if (mixed in code or rust_code(code_block, ops).count(alias) != 1
            or len(set(profiles.values())) != len(profiles)
            or any(name in profiles or value in profiles.values() for value, name in found)):
        raise Drift(f"{where(path)}: profile operations conflict or MIXED_REQUEST is not the shared constant")
    code[mixed] = profiles[mixed]
    found.extend((value, name) for name, value in profiles.items())
    scalar_consts_only(code_block, code, ops, "`mod code`")
    pseudo = {n: v for n, v in code.items() if v & 0xFF >= 0xF0}
    if any((v, n) not in found for n, v in code.items() if n not in pseudo):
        raise Drift(f"{where(ops)}: `mod code` names an operation schema.rs's rows do not")
    out = [("opType", n, name, where(path)) for n, name in found]
    more = action_operations(dict(found))
    out.extend(more)
    # MAIN_STAGE_SET has a schema for its nested body. It is the only
    # proposal that also has a row in the base operation table.
    out.extend(proposal_operations(code, {n: name for _, n, name, _ in out}))
    return out + [("opType", v, n, where(ops)) for n, v in pseudo.items()]


def proposal_operations(code, ordinary):
    """Match the pairs from NETWORK's proposal table to the dispatch lists."""
    network = TX / "network.rs"
    prefix = read(network).partition("pub fn names(")[0]
    source = rust_code(prefix, network)
    pairs = re.findall(r"^pub const OUTBOUND: Pair = \(0x([0-9a-fA-F]{4}), 1\);$", source, re.M)
    actions = block(source, "const ACTIONS: &[Names] = &[", network)
    binding = 'action!(OUTBOUND, "OutboundAuthorize", "Outbound", "outboundAuthorize"),'
    if len(pairs) != 1 or actions.count(binding) != 1 or actions.count("OUTBOUND") != 1:
        raise Drift(f"{where(network)}: expected one nested OUTBOUND_AUTHORIZE at version 1")
    outbound = int(pairs[0], 16)
    if outbound in code.values() or outbound in ordinary or "OUTBOUND_AUTHORIZE" in ordinary.values():
        raise Drift(f"{where(network)}: OUTBOUND_AUTHORIZE conflicts with an operation")
    stage = code.get("MAIN_STAGE_SET")
    if (stage is None or ordinary.get(stage) != "MAIN_STAGE_SET"
            or "pub const PAIR: (u16, u16) = (code::MAIN_STAGE_SET, 1);" not in source):
        raise Drift(f"{where(network)}: expected MAIN_STAGE_SET at version 1")
    aliases = {"PAIR": stage}
    for label, n in re.findall(r"^pub const (\w+): Pair = \((0x[0-9A-Fa-f]{4}), 1\);$", source, re.M):
        aliases[label] = int(n, 16)
    entries = array_items(actions, r'action!\((\w+|\(0x[0-9A-Fa-f]{4}, 1\)), "(\w+)", "\w+", "(\w+)"\)', network)
    bridge = rust_item(network, "const BRIDGE_ACTIONS:")
    linked = {scalar(TX / "r19_bridge.rs", symbol)
              for symbol, in array_items(bridge, r"\(crate::r19_bridge::(\w+), 1\)", network)}
    linked.add(scalar(TX / "actions.rs", "REGISTER_END"))
    listed = rust_item(network, "pub fn listed(")
    if (set(aliases) != {"PAIR", "FREEZE_APPLY", "FREEZE_LIFT", "OUTBOUND"}
            or len({*linked, *aliases.values()}) != len(entries)
            or not all(x in listed for x in ("BRIDGE_ACTIONS.contains(&pair)", "FREEZE_APPLY | FREEZE_LIFT",
                                             "pair == (crate::actions::REGISTER_END, 1)", "pair == OUTBOUND", "pair == PAIR"))):
        raise Drift(f"{where(network)}: NETWORK actions and their dispatch lists differ")
    used = set()
    out = []
    for expr, body, kind in entries:
        n = int(expr[1:7], 16) if expr.startswith("(") else aliases.get(expr)
        name = snake(body)
        if (n is None or n in used or (expr.startswith("(") and n not in linked)
                or (expr in aliases and name != ("MAIN_STAGE_SET" if expr == "PAIR" else
                                                  "OUTBOUND_AUTHORIZE" if expr == "OUTBOUND" else expr))
                or norm(kind) != norm(name)):
            raise Drift(f"{where(network)}: inconsistent NETWORK action {body}")
        used.add(n)
        if n != stage:
            if n in ordinary or n in code.values() or name in ordinary.values():
                raise Drift(f"{where(network)}: {name} conflicts with an operation")
            out.append(("opType", n, name, where(network)))
    return out


def signature_roles():
    path = TX / "header.rs"
    text = read(path)
    roles = {n: v for n, v in consts(text, "u8").items() if n.startswith("ROLE_")}
    if len(roles) != len(re.findall(r"\bpub const ROLE_", text)):
        raise Drift(f"{where(path)}: a ROLE_ constant is not a u8 number")
    later = re.search(r"\bpub const LATER_ROLES: \[u8; (\d+)\] =\s*\[([^\]]*)\]", text)
    names = re.findall(r"[A-Z][A-Z0-9_]*", later[2]) if later else []
    if not later or len(names) != int(later[1]) or not set(names) <= set(roles):
        raise Drift(f"{where(path)}: LATER_ROLES names a role the ROLE_ constants do not")
    PROPOSED_ONLY.update(("signatureRole", roles[n]) for n in names)
    return [("signatureRole", v, n[len("ROLE_"):], where(path)) for n, v in roles.items()]


def object_kinds():
    path = TX / "ids.rs"
    kinds_block = block(read(path), "pub mod kind {", path)
    kinds = consts(kinds_block, "u16")
    scalar_consts_only(kinds_block, kinds, path, "`mod kind`")
    scoped = re.search(r"SCOPE_KINDS: \[u16; (\d+)\] =\s*\[([^\]]*)\]", kinds_block)
    names = re.findall(r"[A-Z][A-Z0-9_]*", scoped[2]) if scoped else []
    if not scoped or len(names) != int(scoped[1]) or not set(names) <= set(kinds):
        raise Drift(f"{where(path)}: SCOPE_KINDS names a kind `mod kind` does not")
    return [("objectKind", v, n, where(path)) for n, v in kinds.items()]


def number_kinds():
    path = TX / "numbers.rs"
    text = read(path)
    arms = from_u8_arms(text, "NumberKind", path)
    later = {n[len("KIND_"):]: v for n, v in consts(text, "u8").items() if n.startswith("KIND_")}
    listed = re.search(r"RESERVED_KINDS: \[u8; (\d+)\]", text)
    if not listed or int(listed[1]) != len(later):
        raise Drift(f"{where(path)}: RESERVED_KINDS and the KIND_ constants differ")
    NAMED_ONLY.update(("numberKind", v) for v in later.values())
    out = [("numberKind", n, snake(v), where(path)) for n, v in arms.items()]
    return out + [("numberKind", v, n, where(path)) for n, v in later.items()]


def families():
    keys = STATE / "keys.rs"
    fam_block = block(read(keys), "pub mod family {", keys)
    ids = consts(fam_block, "u16")
    scalar_consts_only(fam_block, ids, keys, "`mod family`")
    records = STATE / "records.rs"
    rows = re.findall(r"\(\s*f::([A-Z][A-Z0-9_]*),\s*\"([A-Za-z0-9]+)\"", read(records))
    extra = re.findall(r'\(\s*crate::keys::(WALLET_DELEGATE_FAMILY|PENDING_TERMS_FAMILY),\s*"([A-Za-z0-9]+)"', read(records))
    if sorted(c for c, _ in extra) != ["PENDING_TERMS_FAMILY", "WALLET_DELEGATE_FAMILY"]:
        raise Drift(f"{where(records)}: expected a delegate record and pending terms")
    constants = consts(read(keys), "u16")
    for c, _ in extra:
        if c not in constants:
            raise Drift(f"{where(keys)}: missing {c}")
        ids[c] = constants[c]
    rows.extend(extra)
    if sorted(c for c, _ in rows) != sorted(ids):
        raise Drift(f"{where(records)}: the family table and keys.rs's `mod family` differ")
    return [("family", ids[c], name, where(records)) for c, name in rows]


def holder_kinds():
    path = STATE / "keys.rs"
    text = read(path)
    arms = from_u8_arms(text, "HolderKind", path)
    opened = re.search(r"pub fn open_in_v1\(self\) -> bool \{.*?matches!\(self, ([A-Za-z| ]+)\)", text, re.S)
    names = [x.strip() for x in opened[1].split("|")] if opened else []
    # Assignment on a later row does not open a holder in the first row.
    if not set(names) <= set(arms.values()) or {n for n, v in arms.items() if v in names} != {1, 2, 3, 4, 11, 15, 27}:
        raise Drift(f"{where(path)}: open_in_v1 differs from the original holder kinds")
    NAMED_ONLY.update(("holderKind", n) for n, v in arms.items() if v not in names)
    return [("holderKind", n, snake(v), where(path)) for n, v in arms.items()]


def every_const(text, ty, found, path, what):
    """Every `pub const NAME: ty` of `text` is one `consts` read."""
    total = len(re.findall(r"\bpub const [A-Z][A-Z0-9_]*: " + re.escape(ty) + r"\b", text))
    if total != len(found):
        raise Drift(f"{where(path)}: {what}: {total} {ty} constants, {len(found)} read")


# Some item kinds live beside their handlers. Each short local name is
# qualified here so two unrelated END constants never share a binding.
HANDLERS = EXEC / "handlers"
MARKET = HANDLERS / "market" / "extended"
QUEUE_BINDINGS = {
    EXEC / "items.rs": {"PENDING_EXPIRE": "PENDING_EXPIRE"},
    EXEC / "decisions" / "polls.rs": {"OCCURRENCE": "OCCURRENCE"},
    EXEC / "control.rs": {"CONTROL_DUE": "CONTROL_DUE"},
    HANDLERS / "proposal.rs": {"PROPOSAL_END": "PROPOSAL_END", "PROPOSAL_PURGE": "PROPOSAL_PURGE"},
    TX / "nft_held.rs": {"RECEIPT_END": "RECEIPT_END"},
    TX / "approvals.rs": {"APPROVAL_PROVEN_END": "APPROVAL_PROVEN_END"},
    TX / "holds.rs": {"HOLD_END": "HOLD_END"},
    TX / "r19_bridge.rs": {"HASHLOCK_END": "HASHLOCK_END"},
    HANDLERS / "standing.rs": {"CLOSE": "STANDING_CLOSE", "PURGE": "STANDING_PURGE"},
    HANDLERS / "ai_payments.rs": {"RELEASE": "AI_BOND_RELEASE"},
    HANDLERS / "ai_payments" / "deposits.rs": {"SETTLE": "AI_DEPOSIT_SETTLE", "EXPIRE": "AI_TICKET_EXPIRE"},
    HANDLERS / "champion_anchor.rs": {"EXPIRE": "ANCHOR_EXPIRE"},
    HANDLERS / "champion_governance.rs": {"LAPSE": "FREEZE_LAPSE"},
    HANDLERS / "ai_audit.rs": {"ROUND": "AI_AUDIT_ROUND"},
    HANDLERS / "ai_payments" / "request.rs": {"EXPIRY": "CHANNEL_REQUEST_EXPIRE"},
    MARKET.with_suffix(".rs"): {"END": "AUCTION_END"},
    MARKET / "sales.rs": {"END": "SALE_BID_END"},
    MARKET / "sealed.rs": {"END": "SEALED_END", "BID_END": "SEALED_BID_END"},
    MARKET / "baskets.rs": {"END": "BASKET_END"},
    MARKET / "offers.rs": {"END": "MATCH_OFFER_END"},
}
QUEUE_SOURCES = {where(path) for path in QUEUE_BINDINGS} | {where(STATE / "queue.rs")}
# Each item uses its queue and the operation that enables the handler.
ACTION_QUEUES = {
    "FREEZE_LAPSE": ("CHAMPION", "CHAMPION_VOTE"),
    "AI_AUDIT_ROUND": ("EXPIRY", "AUDITOR_JOIN"),
    "CHANNEL_REQUEST_EXPIRE": ("EXPIRY", "CHANNEL_REQUEST_POST"),
    "AUCTION_END": ("MARKET", "AUCTION_CREATE"),
    "SALE_BID_END": ("MARKET", "SALE_BID"),
    "SEALED_END": ("MARKET", "SEALED_COMMIT"),
    "SEALED_BID_END": ("MARKET", "SEALED_COMMIT"),
    "BASKET_END": ("MARKET", "BASKET_CREATE"),
    "MATCH_OFFER_END": ("MARKET", "MATCH_OFFER_CREATE"),
}


def queue_dispatch(found):
    """Check the gate, cost and handler against the producer's own constant."""
    items = {name: x for space, x, name, src in found if space == "opType" and src in QUEUE_SOURCES}
    ops = {x: name for space, x, name, src in found if space == "opType" and src not in QUEUE_SOURCES}
    path = EXEC / "items.rs"
    selector = rust_item(path, "fn combined_item(")
    arms = re.search(r"matches!\(kind, ([^)]+)\)", selector)
    selected = set()
    for expr in arms[1].split(" | ") if arms else []:
        if not re.fullmatch(r"0x[0-9a-fA-F]{4}(?:\.\.=0x[0-9a-fA-F]{4})?", expr):
            raise Drift(f"{where(path)}: unreadable queue item {expr}")
        bounds = [int(x, 16) for x in expr.split("..=")]
        selected.update(range(bounds[0], bounds[-1] + 1))
    gated = {items[name]: op for name, (_, op) in ACTION_QUEUES.items()}
    runners = {items[name]: "market::extended" for name, (queue, _) in ACTION_QUEUES.items() if queue == "MARKET"}
    runners[items["FREEZE_LAPSE"]] = "champion_governance"
    runners[items["AI_AUDIT_ROUND"]] = "ai_audit"
    dispatcher = rust_item(path, "fn draft_item(")
    # Directly named request expiry has a different handler from the other
    # AI payments. All the remaining arms name both a runner and a cost.
    request = re.search(r"handlers::ai_payments::request::EXPIRY => \{\s*"
                        r"\(chain_tx::actions::POST, handlers::ai_payments::request::expire, "
                        r"handlers::ai_payments::item_cost\)", dispatcher)
    registered = {items["CHANNEL_REQUEST_EXPIRE"]: ops.get(scalar(TX / "actions.rs", "POST"))}
    for number, op, handler in re.findall(r"(0x[0-9A-Fa-f]{4}) => \((0x[0-9A-Fa-f]{4}), "
                                          r"handlers::([\w:]+)::run_item, handlers::\3::item_cost\)", dispatcher):
        n = int(number, 16)
        if n not in items.values() or n in registered or runners.get(n, handler) != handler or int(op, 16) not in ops:
            raise Drift(f"{where(path)}: repeated or mismatched queue item {number} for {handler}")
        registered[n] = ops[int(op, 16)]
    if (not request or selected != gated.keys() or not gated.items() <= registered.items()
            or len(registered) + 1 != dispatcher.count("=>")
            or "combined_item(it.kind) && on_combined(env.params)" not in read(path)
            or "self.combined && combined_item(it.kind)" not in read(path)):
        raise Drift(f"{where(path)}: queue dispatch, pricing and the registered items differ")
    live = EXEC / "halt_clock.rs"
    if read(live).count("crate::handlers::champion_anchor::EXPIRE if chain_tx::champion_anchor::enabled(r)") != 2:
        raise Drift(f"{where(live)}: check the anchor expiry handler and cost")


def queue_numbers():
    path = STATE / "queue.rs"
    text = read(path)
    items = consts(text, "u16")
    queues = consts(text, "u8")
    every_const(text, "u16", items, path, "queue item kinds")
    every_const(text, "u8", queues, path, "queue ids")
    if not items or "EXPIRY" not in queues:
        raise Drift(f"{where(path)}: no queue item kinds or no EXPIRY")
    out = [("opType", v, n, where(path)) for n, v in items.items()]
    out.extend(("queueId", v, n, where(path)) for n, v in queues.items())
    champion = HANDLERS / "champion_governance.rs"
    queues["CHAMPION"] = scalar(champion, "QUEUE", "u8")
    if len(set(queues.values())) != len(queues):
        raise Drift(f"{where(path)}: two queues share an identifier")
    out.append(("queueId", queues["CHAMPION"], "CHAMPION", where(champion)))
    for source, bindings in QUEUE_BINDINGS.items():
        for symbol, name in bindings.items():
            value = scalar(source, symbol)
            if name in items or value in items.values():
                raise Drift(f"{where(source)}: duplicate queue item {name} at 0x{value:04X}")
            if name in ACTION_QUEUES or name == "ANCHOR_EXPIRE":
                queue = ACTION_QUEUES[name][0] if name in ACTION_QUEUES else "AI_RECLAIM"
                usage = read(source).partition("\nmod tests")[0]
                target = "QUEUE" if source == champion else "queue::" + queue
                if (queue not in queues or not re.search(r"Item\s*\{\s*kind:\s*" + symbol + ",", usage)
                        or not re.search(r"queue::add\([^,]+,\s*" + target + ",", usage)):
                    raise Drift(f"{where(source)}: {name} missing from queue {queue}")
            items[name] = value
            out.append(("opType", value, name, where(source)))
    return out


def key_types():
    path = TX / "rules.rs"
    text = read(path)
    full = block(text, "pub fn with_later_ops(", path)
    gated = block(text, "pub fn v1(", path)
    out = []
    # The rule versions' rows (chain-tx versions.rs) start from rule set L's
    # definition; a row that sets its own key types needs this check to read
    # the rows, so one that does is drift until it does.
    vpath = TX / "versions.rs"
    vtext = read(vpath)
    for field in ("key_types", "grantee_key_types"):
        if re.search(r"\bd\." + field + r"\s*=[^=]", vtext):
            raise Drift(f"{where(vpath)}: a rule version's row sets its own {field}; read the rows here")
    for field in ("key_types", "grantee_key_types"):
        if re.search(r"\b" + field + r":", gated):
            raise Drift(f"{where(path)}: Rules::v1 sets its own {field}")
        lists = re.findall(r"\b" + field + r": vec!\[([^\]]*)\]", full)
        if len(lists) != 1 or len(re.findall(r"\b" + field + r":", full)) != 1:
            raise Drift(f"{where(path)}: Rules::with_later_ops's {field} is not one vec! of numbers")
        items = [x.strip() for x in lists[0].split(",") if x.strip()]
        if not items or not all(re.fullmatch(r"\d+", x) for x in items):
            raise Drift(f"{where(path)}: Rules::with_later_ops's {field} is not one vec! of numbers")
        out += [("keyType", int(x), "", f"{where(path)} {field}") for x in items]
    delegate = TX / "wallet_delegates.rs"
    source = rust_code(read(delegate), delegate)
    key = consts(source, "u8").get("KEY_TYPE_DELEGATE")
    if key is None or "d.key_types.push(KEY_TYPE_DELEGATE);" not in block(source, "pub fn open(", delegate):
        raise Drift(f"{where(delegate)}: the delegate row does not add its key type")
    out.append(("keyType", key, "", where(delegate)))
    return out


SCHEMA_FILES = (
    TX / "envelope.rs",
    TX / "params.rs",
    TX / "schedule.rs",
    TX / "consensus.rs",
    TX / "block.rs",
    TX / "identities.rs",
    TX / "waves_file.rs",
    TX / "handle_fix.rs",
    STATE / "anchor.rs",
    STATE / "proof.rs",
)
SCHEMA_CONST = r"\bpub const ([A-Z0-9_]*SCHEMA[A-Z0-9_]*): u16 = (0x[0-9A-Fa-f]+|\d+);"


def schema_ids():
    """The schema IDs, from SCHEMA_FILES; every schema ID constant in the
    crates' sources must be in one of them."""
    out = []
    elsewhere = []
    for path in sorted((ROOT / "crates").glob("*/src/**/*.rs")):
        # codes.rs's UNKNOWN_SCHEMA is a result code, which result_codes reads.
        if path in SCHEMA_FILES or path == TX / "codes.rs":
            continue
        if any(int(m[2], 0) >= 0x100 for m in re.finditer(SCHEMA_CONST, read(path))):
            elsewhere.append(where(path))
    if elsewhere:
        raise Drift(f"schema ID constants outside the files the reader reads: {', '.join(elsewhere)}")
    for path in SCHEMA_FILES:
        text = read(path)
        named = {n: v for n, v in consts(text, "u16").items() if "SCHEMA" in n and n != "SCHEMA_VERSION"}
        total = len(re.findall(r"\bpub const [A-Z0-9_]*SCHEMA[A-Z0-9_]*: u16\b", text)) - ("SCHEMA_VERSION" in text)
        if not named or total != len(named) or any(v < 0x100 for v in named.values()):
            raise Drift(f"{where(path)}: its schema ID constants")
        out += [("familyGroup", v >> 8, n, where(path)) for n, v in named.items()]
        out += [("schemaId", v, n, where(path)) for n, v in named.items()]
    return out


def action_keys(found, named):
    """Follow the keys from the version table through the entry to the codecs."""
    versions, actions = TX / "versions.rs", TX / "actions.rs"
    params = TX / "params.rs"
    keys = rust_item(versions, "pub const ACTION_KEYS:")
    entry = rust_item(actions, "pub(crate) fn entry(")
    store = scalar(actions, "STORE_SECTION")
    audit = scalar(params, "AUDIT_REF_MAX")
    if ("crate::params::SECTION_CAP_BASE + STORE_SECTION" not in entry
            or "changes.push((crate::params::AUDIT_REF_MAX, vec![1]));" not in entry
            or not any(x == audit and n == "auditRefMax" for x, n in found)):
        raise Drift(f"{where(actions)}: check the storage and audit entry keys")
    bindings = {"crate::params::SECTION_CAP_BASE + crate::actions::STORE_SECTION": named["SECTION_CAP_BASE"] + store,
                "crate::params::AUDIT_REF_MAX": audit}
    groups = re.findall(r"let \[([a-z0-9_, ]+)\] = crate::params::(KEYS_NFT_\w+);", keys)
    if [name for _, name in groups] != ["KEYS_NFT_AGREEMENTS", "KEYS_NFT_BRIDGES"] or len(groups) != keys.count("let "):
        raise Drift(f"{where(versions)}: unreadable NFT key groups")
    for variables, group in groups:
        module = group.removeprefix("KEYS_").removesuffix("S").lower()
        path = TX / "params" / (module + ".rs")
        declaration = re.search(r"^pub const " + group + r": \[u16; (\d+)\] =\s*\[[^]]+\];", read(path), re.M)
        if not declaration or f"changes.extend(crate::params::{module}_entry());" not in entry:
            raise Drift(f"{where(path)}: missing {group} or its entry")
        values = [int(expr, 16) if expr.startswith("0x") else scalar(path, expr)
                  for expr, in array_items(declaration[0], r"(0x[0-9A-Fa-f]{4}|[A-Z_]+)", path)]
        symbols = [v.strip() for v in variables.split(",")]
        if len(values) != int(declaration[1]) or len(values) != len(symbols) or set(symbols) & bindings.keys():
            raise Drift(f"{where(path)}: {group} and ACTION_KEYS disagree")
        bindings.update(zip(symbols, values))
        if group == "KEYS_NFT_AGREEMENTS":
            by_name = {name: key for key, name in found}
            agreement = ["maxLienMs", "lienOfferMs", "minRefiMs", "maxRefiMs", "approvalLifeMs"]
            if (values != [by_name.get(n) for n in agreement]
                    or "KEYS_NFT_AGREEMENTS.into_iter()" not in rust_item(path, "pub fn nft_agreement_entry(")):
                raise Drift(f"{where(path)}: NFT agreement keys and their entry disagree")
        else:
            base = scalar(path, "NFT_BRIDGE_BASE")
            expected = [base + i for i in range(1, 4)]
            expected += [scalar(path, n) for n in ("MAX_NFT_BRIDGES", "NFT_WINDOW_SEC", "NFT_RETURN_WAIT_MS")]
            if (values != expected or values[3] != base + 4
                    or "KEYS_NFT_BRIDGES[..3].iter()" not in rust_item(path, "pub fn nft_bridge_entry(")
                    or "keys.extend_from_slice(&KEYS_NFT_BRIDGES[..3]);" not in rust_item(params, "fn keys_all(")
                    or 'format!("nftBridge.{}", i + 1)' not in rust_item(params, "pub fn key_name_type(")):
                raise Drift(f"{where(path)}: NFT bridge keys and their codecs disagree")
            found.extend((x, f"nftBridge.{i}") for i, x in enumerate(values[:3], 1))
    order = re.search(r";\s*\[([^]]+)\]\s*}", keys)
    registered = [bindings.get(v.strip()) for v in order[1].strip().rstrip(",").split(",")] if order else []
    if (not registered or None in registered or registered != sorted(set(bindings.values()))
            or len(registered) != len(bindings) or f"ACTION_KEYS: [u16; {len(registered)}]" not in keys
            or not set(registered) <= {x for x, _ in found}):
        raise Drift(f"{where(versions)}: ACTION_KEYS and the schedule table disagree")
    return set(registered)


def schedule_keys():
    """Read each key that keys_all declares, including numbered lines."""
    path = TX / "params.rs"
    text = read(path)
    rows = rust_item(path, "integer_keys! {")
    found = [(int(m[1], 16), m[2]) for m in re.finditer(r"^\s*0x([0-9A-Fa-f]{4}) \"([A-Za-z0-9]+)\" [A-Z0-9]+ [a-z0-9_]+;$", rows, re.M)]
    if len(found) != len(re.findall(r"^\s*0x", rows, re.M)) or not found:
        raise Drift(f"{where(path)}: an integer_keys! row is not `0x.... \"name\" TYPE field;`")
    named = consts(text, "u16")
    wanted = {
        "FEES_VEST",
        "INCIDENT_LADDER",
        "CURRENCY_ASSET",
        "IMPORT_FILE_HASH",
        "WAVES_IMPORT_FILE_HASH",
        "HANDLE_FIX_FILE_HASH",
        "ETH_START",
        "APPROVALS_CONTRACT",
        "SECTION_CAP_BASE",
        "FEE_RESOURCE_BASE",
    }
    if not wanted <= set(named):
        raise Drift(
            f"{where(path)}: FEES_VEST, INCIDENT_LADDER, CURRENCY_ASSET, IMPORT_FILE_HASH, WAVES_IMPORT_FILE_HASH, "
            "HANDLE_FIX_FILE_HASH, ETH_START, APPROVALS_CONTRACT, SECTION_CAP_BASE or FEE_RESOURCE_BASE"
        )
    registered = rust_item(path, "fn keys_all(")
    singles = wanted - {"SECTION_CAP_BASE", "FEE_RESOURCE_BASE"}
    if (set(re.findall(r"keys\.push\((\w+)\);", registered)) != singles
            or registered.count("keys.push") != len(singles)
            or registered.count("keys.extend") != 6  # NFT slots, section caps, fees and three line ranges
            or "INTEGER_KEYS.iter().map(|k| k.0)" not in registered
            or "keys.extend((1..=SECTIONS as u16).map(|n| SECTION_CAP_BASE + n));" not in registered):
        raise Drift(f"{where(path)}: missing or unknown key in keys_all")
    fee = re.findall(r"keys\.extend\(\[([^\]]*)\]\);", registered)
    ids = re.findall(r"FEE_RESOURCE_BASE \+ (\d+)", fee[0]) if len(fee) == 1 else []
    if not ids or len(ids) != fee[0].count(",") + 1:
        raise Drift(f"{where(path)}: keys_all's fee resource keys are not `FEE_RESOURCE_BASE + n`")
    sections = re.search(r"pub const SECTIONS: usize = (\d+);", read(TX / "rules.rs"))
    if not sections:
        raise Drift("crates/chain-tx/src/rules.rs: SECTIONS")
    found.append((named["FEES_VEST"], "feesVest"))
    found.append((named["INCIDENT_LADDER"], "incidentLadder"))
    found.append((named["CURRENCY_ASSET"], "currencyAsset"))
    # Rule version 6's and 7's bytes32 keys (1.14, 1.15), constants beside the table.
    found.append((named["IMPORT_FILE_HASH"], "importFileHash"))
    found.append((named["WAVES_IMPORT_FILE_HASH"], "wavesImportFileHash"))
    # Rule version 13's two that aren't integers: the handle corrections'
    # bytes32 key and the Ethereum input's start (P61 "Handle corrections",
    # "Ethereum input"), constants beside the table.
    found.append((named["HANDLE_FIX_FILE_HASH"], "handleFixFileHash"))
    found.append((named["ETH_START"], "ethStart"))
    found.append((named["APPROVALS_CONTRACT"], "approvalsContract"))
    found += [(named["SECTION_CAP_BASE"] + n, f"sectionCap.{n}") for n in range(1, int(sections[1]) + 1)]
    found += [(named["FEE_RESOURCE_BASE"] + int(i), f"feeResource.{i}") for i in ids]
    for count, base, name in (("ETH_LINES", "ETH_LINE_BASE", "ethLine"),
                              ("BRIDGE_LINES", "BRIDGE_LINE_BASE", "bridgeLine"),
                              ("BRIDGE_LINES", "BRIDGE_CONTRACTS_BASE", "bridgeLineContracts")):
        if f"keys.extend((1..={count}).map(|i| {base} + i));" not in registered or not {count, base} <= named.keys():
            raise Drift(f"{where(path)}: check the {name} range in keys_all")
        found.extend((named[base] + i, f"{name}.{i}") for i in range(1, named[count] + 1))
    added = action_keys(found, named)
    if len({x for x, _ in found}) != len(found):
        raise Drift(f"{where(path)}: repeated schedule key")
    # Only keys outside the active schedule can use a reserved AI number.
    shut = re.search(r"pub const KEYS_NOT_OPENED: \[u16; (\d+)\] =\s*\[([^\]]*)\];", text)
    shut_names = re.findall(r"[A-Z][A-Z0-9_]*", shut[2]) if shut else []
    if (not shut or len(shut_names) != int(shut[1]) or not set(shut_names) <= set(named)
            or any(named[n] in added for n in shut_names)):
        raise Drift(f"{where(path)}: KEYS_NOT_OPENED names an unknown or registered key")
    NAMED_ONLY.update(("scheduleKey", named[n]) for n in shut_names)
    return [("scheduleKey", x, name, where(path)) for x, name in found]


def body_sections():
    out = []
    for path in (TX / "rules.rs", ECON / "fees.rs"):
        named = consts(read(path), "u16")
        if "SECTION_TXS" not in named:
            raise Drift(f"{where(path)}: SECTION_TXS")
        out.append(("bodySection", named["SECTION_TXS"], "TXS", where(path)))
    actions = TX / "actions.rs"
    store = scalar(actions, "STORE_SECTION")
    first = scalar(TX / "rules.rs", "FIRST_SECTIONS", "usize")
    if (store != first + 1 or store != scalar(TX / "rules.rs", "SECTIONS", "usize")
            or not rust_item(actions, "pub fn store_section(").rstrip().endswith("STORE_SECTION\n}")
            or any("chain_tx::actions::store_section(rules)" not in read(ROOT / "crates" / "chain-block" / "src" / f)
                   for f in ("validity.rs", "frame.rs"))):
        raise Drift(f"{where(actions)}: storage section and block reader differ")
    out.append(("bodySection", store, "STORE_ATTACHMENT", where(actions)))
    return out


def eth_line_roles():
    """Read event handlers only. Roles that have no event remain reserved."""
    path = TX / "eth_lines.rs"
    roles = rust_item(path, "impl EthLineRole {")
    numbers = consts(roles, "u8")
    live = set(re.findall(r"Self::(\w+)", block(roles, "pub const fn max_data(", path)))
    if not live or not live <= numbers.keys() or "NFT_MIRROR" not in live:
        raise Drift(f"{where(path)}: incomplete Ethereum line roles")
    return [("ethLineRole", numbers[n], n, where(path)) for n in sorted(live)]


def fee_resources():
    path = ECON / "fees.rs"
    named = {n[len("RESOURCE_"):]: v for n, v in consts(read(path), "u8").items() if n.startswith("RESOURCE_")}
    if not named:
        raise Drift(f"{where(path)}: no RESOURCE_ constants")
    return [("feeResource", v, n, where(path)) for n, v in named.items()]


def principal_kinds():
    path = EXEC / "typed" / "accounts.rs"
    body = block(read(path), "impl Principal {", path)
    kinds = {n: int(v) for n, v in re.findall(r"pub const (PERSON|SHARED): u8 = (\d+);", body)}
    if set(kinds) != {"PERSON", "SHARED"}:
        raise Drift(f"{where(path)}: Principal::PERSON and SHARED")
    storage = HANDLERS / "champion_governance" / "storage_key.rs"
    if "principal.kind = DAEMON;" not in read(storage):
        raise Drift(f"{where(storage)}: missing daemon principal assignment")
    out = [("principalKind", v, n, where(path)) for n, v in kinds.items()]
    out.append(("principalKind", scalar(storage, "DAEMON", "u8"), "DAEMON", where(storage)))
    return out


def system_kinds():
    """The SystemItem kinds chain-exec runs: each constant of daily.rs
    documented `/// SystemItem kind n.`, of that number."""
    path = EXEC / "daily.rs"
    text = read(path)
    found = re.findall(r"/// SystemItem kind (\d+)\.\npub const ([A-Z][A-Z0-9_]*): u16 = (\d+);", text)
    docs = len(re.findall(r"/// SystemItem kind", text))
    if not found or len(found) != docs or any(int(n) != int(v) for n, _, v in found):
        raise Drift(f"{where(path)}: a SystemItem kind is not `/// SystemItem kind n.` on `pub const NAME: u16 = n;`")
    # The registry's space is systemItem; the claims file's, systemKind.
    return [("systemItem", int(v), name, where(path)) for _, name, v in found]


READERS = [result_codes, operations, signature_roles, eth_line_roles, object_kinds, number_kinds,
           families, holder_kinds, queue_numbers, key_types, schema_ids, schedule_keys,
           body_sections, fee_resources, principal_kinds, system_kinds]

# Assigned P40 and P61 schema IDs that no crate here defines: section 8's
# checkpoint certificate (8.4), which the node's finality will, and 8.5's
# EvidenceAnnounce (0x411A), which is network-only, the node's.
# The pool items' IDs (6.5, 0x4117 AuthPoolItem and 0x4118 FaultPoolItem),
# network-only, are chain-tx's consensus.rs now, beside the AUTH and FAULTS
# items they carry; the pool envelope is the node's, which re-exports
# them. 8.5's EvidenceBundle (0x4119), network-only too, is consensus.rs's
# as well, beside the evidence it carries, and so is the roster file
# (8.1); the SignedBlockHeader (2.2), the BlockBody and the Block (2.4) are
# its block.rs. The node's chain-block (the reference and frame5)
# imports chain_tx::block and re-exports those three IDs from it
# (codec.rs), so this file reads them here alone.
SCHEMA_NOT_OURS = {0x4115, 0x411A}

# What the pinned spec gives the rule versions after the table's last row
# that no row of ours runs yet, and the numbers it opens at no rule version
# yet (crates/chain-tx/tests/not-ours-yet.tsv):
# rows of `space number name section ruleVersion`. Its opType, error and
# systemKind numbers are excused from "the spec assigns it" while ours
# leave them out, and not_ours_yet_problems checks each row against the
# pinned claims file and openings.py (vendored beside registry.py, read
# without running it) and against versions.rs's table.
NOT_OURS_YET = ROOT / "crates" / "chain-tx" / "tests" / "not-ours-yet.tsv"
OPENINGS = ROOT / "crates" / "chain-tx" / "vectors" / "spec" / "openings.py"
NOT_YET_SPACES = ("opType", "error", "systemKind", "jointCommit")
# (space, number) of the list's opType, error and systemKind rows, and
# of those listed with no rule version.
NOT_YET = set()
NOT_YET_HELD = set()


def read_not_ours_yet():
    """The list's rows as (line, space, number, name, section, rule
    version or None), numbers read as integers but jointCommit's, which
    are vector case names. NOT_YET and NOT_YET_HELD filled."""
    rows = []
    NOT_YET.clear()
    NOT_YET_HELD.clear()
    for ln, line in enumerate(read(NOT_OURS_YET).split("\n"), 1):
        if not line or line.startswith("#"):
            continue
        c = line.split("\t")
        at = f"{where(NOT_OURS_YET)}:{ln}"
        if len(c) != 5 or c[0] not in NOT_YET_SPACES or not re.fullmatch(r"\d+|none", c[4]):
            raise Drift(f"{at}: not `space number name section ruleVersion` of {NOT_YET_SPACES}")
        number = c[1]
        if c[0] != "jointCommit":
            if not re.fullmatch(r"0x[0-9A-F]{4}|\d+", c[1]):
                raise Drift(f"{at}: {c[1]!r} is not a number")
            number = int(c[1], 0)
            if (c[0], number) in NOT_YET:
                raise Drift(f"{at}: {c[0]} {c[1]} listed twice")
            NOT_YET.add((c[0], number))
            if c[4] == "none":
                NOT_YET_HELD.add((c[0], number))
        rows.append((at, c[0], number, c[2], c[3], None if c[4] == "none" else int(c[4])))
    return rows


def openings():
    """openings.py's SECTIONS, {section: rule version}, read as Python
    source without running it: each `NAME_FROM = n` and the dict's
    `"section": NAME_FROM` entries."""
    tree = ast.parse(read(OPENINGS))
    consts, sections = {}, None
    for node in tree.body:
        if not (isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name)):
            continue
        name, value = node.targets[0].id, node.value
        if name.endswith("_FROM") and isinstance(value, ast.Constant) and isinstance(value.value, int):
            consts[name] = value.value
        elif name == "SECTIONS" and isinstance(value, ast.Dict):
            sections = {}
            for k, v in zip(value.keys, value.values):
                if not (isinstance(k, ast.Constant) and isinstance(v, ast.Name) and v.id in consts):
                    raise Drift(f"{where(OPENINGS)}: a SECTIONS entry is not `\"section\": NAME_FROM`")
                sections[k.value] = consts[v.id]
    if not sections:
        raise Drift(f"{where(OPENINGS)}: no SECTIONS of `\"section\": NAME_FROM` entries")
    return sections


def table_last_row():
    """The first chain's table's last row: versions.rs's FIRST_CHAIN length."""
    path = TX / "versions.rs"
    m = re.findall(r"pub const FIRST_CHAIN: \[Version; (\d+)\] =", read(path))
    if len(m) != 1:
        raise Drift(f"{where(path)}: `pub const FIRST_CHAIN: [Version; n] =` not found once")
    return int(m[0])


def spec_opening(section, sections):
    """The rule version the pinned spec opens a claims row's section at:
    openings.py's (its name alone, or after a "1.3, " style prefix, as its
    section_opening reads it, and before a closing ", B", appendix B's
    listing of the number: "Curation, B" is curation's), else a section
    named for its rule version ("Submission edits rv17, B", "Proxy TDH:
    rule version 10", "Identity extras (rule version 10)"), else None."""
    parts = section.split(", ")
    if len(parts) > 1 and parts[-1].strip() == "B":
        parts.pop()
    name = parts[-1].strip()
    if name in sections:
        return sections[name]
    m = re.search(r"\brv(\d+)\b", section) or re.search(r"\brule version (\d+)\b", section)
    return int(m[1]) if m else None


def not_ours_yet_problems(rows, found):
    """Each listed row: not ours, its claims row the list's (name and
    section), its rule version the pinned spec's for that section (none
    for a reserved claim, which no rule version opens until the spec
    assigns it), and after the table's last row; a row with none must
    not be assigned."""
    out = []
    last, sections = table_last_row(), openings()
    claims = {}
    for line in read(CLAIMS).splitlines():
        c = line.split("\t")
        if len(c) >= 6 and c[0] != "space" and re.fullmatch(r"0x[0-9A-Fa-f]+|\d+", c[1]):
            claims.setdefault((c[0], int(c[1], 0)), []).append(c)
    ours = {("systemKind" if space == "systemItem" else space, x) for space, x, *_ in found}
    for at, space, x, name, section, rv in rows:
        what = f"{at}: {space} {x if space in ('jointCommit', 'systemKind') else f'0x{x:04X}'} {name}"
        if rv is not None and rv <= last:
            out.append(f"{what}: rule version {rv}, a row of the table (1 to {last}), so not one to list")
        if space == "jointCommit":
            if rv is None:
                out.append(f"{what}: a jointCommit case names its rule version")
            continue
        if (space, x) in ours:
            out.append(f"{what}: listed as not ours yet, but ours now")
        rowsx = claims.get((space, x), [])
        if len(rowsx) != 1:
            out.append(f"{what}: {len(rowsx)} claims rows of this number, not one")
            continue
        c = rowsx[0]
        if norm(first_name(c[2])) != norm(name):
            out.append(f"{what}: the claims file names it {c[2]}")
        if c[4] != section:
            out.append(f"{what}: the claims file's section is {c[4]!r}, the list's {section!r}")
        reserved = c[5] == "reserved"
        want = None if reserved else spec_opening(c[4], sections)
        if want != rv:
            at_ = f"{want}" if want is not None else "none (its claims row is reserved)" if reserved else "none"
            out.append(f"{what}: the pinned spec opens it at {at_}, "
                       f"the list says {rv if rv is not None else 'none'}")
        if want is not None and want <= last:
            out.append(f"{what}: the pinned spec opens it at rule version {want}, a row of the table")
        if want is None and c[5] == "assigned":
            out.append(f"{what}: assigned, and no rule version after the table's opens it")
    return out


def norm(name):
    return re.sub(r"[^a-z0-9]", "", name.lower())


# Words our constants shorten.
SHORT = {"msg": "message"}


def schema_name(name):
    """A SCHEMA constant's name as the claims file writes it: SCHEMA_ and
    _SCHEMA dropped, shortened words written out."""
    words = [w for w in name.lower().split("_") if w != "schema"]
    return "".join(SHORT.get(w, w) for w in words)


def first_name(n):
    """A claims row's name without its prefix (VMSG:, QUEUE: ...) and its
    parenthesised note."""
    return n.split()[0].split(":")[-1] if n else ""


def prefix_of(n):
    word = n.split()[0] if n else ""
    return word.split(":")[0] if ":" in word else ""


def op_problems(rows, found):
    """Operation codes both ways against the opType rows."""
    out = []
    ours = {x: (name, src) for space, x, name, src in found if space == "opType" and src not in QUEUE_SOURCES}
    queue = {x: (name, src) for space, x, name, src in found if space == "opType" and src in QUEUE_SOURCES}
    single = [(lo, name, status) for space, lo, hi, name, status in rows
              if space == "opType" and lo == hi and "(old name" not in name]
    spec_tx = {lo: name for lo, name, status in single if status == "assigned" and prefix_of(name) in ("", "PSEUDO")}
    for x, name in sorted(spec_tx.items()):
        if ("opType", x) in NOT_YET and x not in ours:
            continue
        if x not in ours:
            out.append(f"opType 0x{x:04X} {name}: the spec assigns it, no schema row or pseudo-operation of ours")
        elif norm(first_name(name)) != norm(ours[x][0]):
            out.append(f"opType 0x{x:04X}: {ours[x][1]} names it {ours[x][0]}, the spec {name}")
    for x, (name, src) in sorted(ours.items()):
        claim = [n for lo, n, status in single if lo == x and status == "assigned"
                 and prefix_of(n) in ("", "PSEUDO", "VMSG")]
        if not claim and ("opType", x) in LISTED:
            # A listed draft feature's operation: its proposed claim.
            claim = [n for lo, n, status in single if lo == x and status == "proposed"
                     and prefix_of(n) in ("", "PSEUDO", "VMSG")]
        if not claim:
            out.append(f"opType 0x{x:04X} {name} ({src}): no assigned operation row of the spec")
        elif not any(norm(first_name(n)) == norm(name) for n in claim):
            out.append(f"opType 0x{x:04X}: {src} names it {name}, the spec {' or '.join(claim)}")
    # The voter releases these votes directly. P40's two walk identifiers
    # remain assigned, but the queue must never dispatch them.
    unused = {0x0F35: "ENTRY_RELEASE", 0x0F36: "DECISION_DISPOSITION"}
    assigned = {x: first_name(n) for x, n, status in single if status == "assigned" and prefix_of(n) == "QUEUE"}
    queues = {name: x for space, x, name, _ in found if space == "queueId"}
    for x, claim, status in single:
        binding = re.search(r"\(queue item, queue (\d+) ([A-Z_]+)\)", claim)
        if binding and status == "assigned":
            name = first_name(claim)
            target = ACTION_QUEUES[name][0] if name in ACTION_QUEUES else "AI_RECLAIM"
            if queues.get(target) != int(binding[1]) or target != binding[2]:
                out.append(f"opType 0x{x:04X}: {claim} differs from the queue binding")
    for x, name in unused.items():
        if assigned.get(x) != name or x in queue:
            out.append(f"opType 0x{x:04X} {name}: keep the old queue name without an executable item")
    for x in sorted(assigned.keys() - queue.keys() - unused.keys()):
        out.append(f"opType 0x{x:04X} {assigned[x]}: the spec assigns it, no queue item of ours")
    for x, (name, src) in sorted(queue.items()):
        claim = [n for lo, n, status in single if lo == x and prefix_of(n) == "QUEUE"
                 and (status == "assigned" or (status == "proposed" and ("opType", x) in LISTED))]
        if not any(norm(first_name(n)) == norm(name) for n in claim):
            out.append(f"opType 0x{x:04X} {name} ({src}): no QUEUE row of the spec under that name")
    return out


def schedule_problems(rows, found):
    """Schedule keys both ways against the scheduleKey rows."""
    out = []
    ours = {x: (name, src) for space, x, name, src in found if space == "scheduleKey"}
    keys = [(lo, hi, name) for space, lo, hi, name, status in rows if space == "scheduleKey" and status == "assigned"]
    for lo, hi, name in keys:
        if lo != hi:
            first, _, start = first_name(name).partition(".")
            if not start.isdigit() or f"{first}.{int(start) + hi - lo}" not in name:
                out.append(f"scheduleKey 0x{lo:04X}: check the numbered range {name}")
                continue
            for x in range(lo, hi + 1):
                expected = f"{first}.{int(start) + x - lo}"
                if x not in ours or ours[x][0] != expected:
                    out.append(f"scheduleKey 0x{x:04X}: missing or changed member of {name}")
            continue
        if lo not in ours:
            out.append(f"scheduleKey 0x{lo:04X} {name}: the spec assigns it, params.rs registers no such key")
        elif norm(first_name(name)) != norm(ours[lo][0]):
            out.append(f"scheduleKey 0x{lo:04X}: {ours[lo][1]} names it {ours[lo][0]}, the spec {name}")
    proposed = [(lo, hi) for space, lo, hi, _, status in rows if space == "scheduleKey" and status == "proposed"]
    for x, (name, src) in sorted(ours.items()):
        if any(lo <= x <= hi for lo, hi, _ in keys):
            continue
        if ("scheduleKey", x) in LISTED and any(lo <= x <= hi for lo, hi in proposed):
            continue  # a listed draft feature's key, in its proposed claim
        if ("scheduleKey", x) in NAMED_ONLY and AI_KEYS[0] <= x <= AI_KEYS[1]:
            continue  # a key no row registers (KEYS_NOT_OPENED), in the AI row's reserved block
        out.append(f"scheduleKey 0x{x:04X} {name} ({src}): no assigned scheduleKey row")
    return out


def table_problems(claims, found):
    """Error codes both ways, schema IDs in full, operations, schedule
    keys, fee resources and principal kinds against the claims file."""
    claims, rows = claims
    out = op_problems(rows, found) + schedule_problems(rows, found)
    spec_res = {lo for space, lo, hi, _, status in rows if space == "feeResource" and status == "assigned"}
    ours_res = {x for space, x, *_ in found if space == "feeResource"}
    if spec_res != ours_res:
        out.append(f"feeResource: the spec assigns {sorted(spec_res)}, fees.rs defines {sorted(ours_res)}")
    roles = {lo: first_name(name) for space, lo, hi, name, status in rows
             if space == "ethLineRole" and status == "assigned" and lo == hi}
    used = {x: name for space, x, name, _ in found if space == "ethLineRole"}
    if roles != used:
        out.append(f"ethLineRole: the spec assigns {roles}, eth_lines.rs handles {used}")
    for space, x, name, src in found:
        if space == "principalKind":
            names = claims.get("principalKind", {}).get(x, [])
            if not any(norm(first_name(n)) == norm(name) for n in names):
                out.append(f"principalKind {x} {name} ({src}): the spec names {' or '.join(names) or 'nothing'}")
    spec = claims.get("error", {})
    ours = {x: (name, src) for space, x, name, src in found if space == "error"}
    for x, (name, src) in sorted(ours.items()):
        names = spec.get(x)
        if names is None:
            out.append(f"error 0x{x:04X} {name} ({src}): no spec assigns it")
        elif not any(norm(n.split()[0]) == norm(name) for n in names):
            out.append(f"error 0x{x:04X}: {src} names it {name}, the spec {' or '.join(names)}")
    for x, names in sorted(spec.items()):
        if x not in ours and ("error", x) not in NOT_YET:
            out.append(f"error 0x{x:04X} {names[0]}: the spec assigns it, codes.rs has no such code")
    schemas = claims.get("schemaId", {})
    ours_schemas = {x for space, x, _, _ in found if space == "schemaId"}
    for space, x, name, src in found:
        if space != "schemaId":
            continue
        names = schemas.get(x)
        if names is None:
            out.append(f"schemaId 0x{x:04X} {name} ({src}): no spec assigns it")
        elif not any(norm(n.split()[0]) == schema_name(name) for n in names):
            out.append(f"schemaId 0x{x:04X}: {src} names it {name}, the spec {' or '.join(names)}")
    for space, lo, hi, name, status in rows:
        if space == "schemaId" and lo == hi and status == "assigned" and CLAIM_SPECS.get((space, lo)) in ("P40", "P61"):
            if lo not in ours_schemas and lo not in SCHEMA_NOT_OURS:
                out.append(f"schemaId 0x{lo:04X} {name}: the spec assigns it, no SCHEMA constant of ours")
    for x in sorted(SCHEMA_NOT_OURS & ours_schemas):
        out.append(f"schemaId 0x{x:04X}: in SCHEMA_NOT_OURS, but ours now")
    kinds = claims.get("systemKind", {})
    ours_kinds = {x: (name, src) for space, x, name, src in found if space == "systemItem"}
    for x, (name, src) in sorted(ours_kinds.items()):
        names = kinds.get(x)
        if names is None:
            out.append(f"systemKind {x} {name} ({src}): no spec assigns it")
        elif not any(norm(first_name(n)) == norm(name) for n in names):
            out.append(f"systemKind {x}: {src} names it {name}, the spec {' or '.join(names)}")
    for x, names in sorted(kinds.items()):
        if x not in ours_kinds and ("systemKind", x) not in NOT_YET:
            out.append(f"systemKind {x} {names[0]}: the spec assigns it, chain-exec runs no such kind")
    return out


def problems(reg, claims):
    """The disagreements, and how many numbers had a name to compare."""
    out, named = [], 0
    for space, x, name, src in claims:
        if space == "schemaId":
            continue
        row = reg.lookup(space, x)
        if row is None or row[2] in (reg.F, reg.N):
            status = "in no row" if row is None else f"in a {row[2]} row"
            out.append(f"{space} 0x{x:04X} {name} ({src}): {status}")
            continue
        if row[2] == "assigned" and (space, x) in PROPOSED_ONLY:
            out.append(f"{space} 0x{x:04X} {name} ({src}): in an assigned row, which header.rs's LATER_ROLES "
                       f"must no longer name")
            continue
        if row[2] == reg.PR and (space, x) in LISTED and (space, x) not in NAMED_ONLY:
            PROPOSED.add((space, x))
        elif row[2] == reg.PR and (space, x) in PROPOSED_ONLY:
            pass
        elif row[2] != "assigned" and (space, x) not in NAMED_ONLY:
            out.append(f"{space} 0x{x:04X} {name} ({src}): in a {row[2]} row ({row[3]}), not an assigned one")
            continue
        # Object kinds, and numbers our code gives no name (key types),
        # are compared by number only.
        listed = reg.names_of(row).get(x, "") if space != "objectKind" and name else ""
        named += bool(listed)
        # A numbered key, feeResource.1, under its row's name for them all.
        if listed and norm(listed) not in (norm(name), norm(name.split(".")[0])):
            out.append(f"{space} 0x{x:04X}: {src} names it {name}, the registry {listed}")
    return out, named


def spec_claims_problems(reg):
    """The spec's own 9.5 checks over the pinned copies, the claims file as
    it stands (OVERRIDES included): each claim lies in its registry row
    (`check_claims`), and every number the registry assigns is claimed, in
    every space but its UNCLAIMED_SPACES, by an assigned claim
    (`check_coverage`)."""
    rows = []
    for ln, line in enumerate(read(CLAIMS).split("\n"), 1):
        c = line.split("\t")
        if len(c) < 6 or c[0] == "space":
            continue
        rows.append(dict(zip(("space", "number", "name", "doc", "section", "status"), c[:6]),
                         where=f"{where(CLAIMS)}:{ln}"))
    return [f"claims (9.5): {x}" for x in reg.check_claims(rows) + reg.check_coverage(rows)]


def check(reg, claims_table=None):
    """(exit code, report lines, the numbers read) for the sources as they
    stand, OVERRIDES included, the claims file among them."""
    claims_table = load_claims()
    NAMED_ONLY.clear()
    PROPOSED_ONLY.clear()
    PROPOSED.clear()
    found = []
    try:
        read_listed()
        not_yet = read_not_ours_yet()
        for reader in READERS:
            got = reader()
            if not got:
                raise Drift(f"{reader.__name__} read nothing")
            found += got
        queue_dispatch(found)
        bad = not_ours_yet_problems(not_yet, found)
    except Drift as e:
        return 1, [f"check_registry: a source changed form, so its numbers cannot be read: {e}"], []
    more, named = problems(reg, found)
    bad += more
    bad += listed_problems(reg, found)
    bad += table_problems(claims_table, found)
    bad += spec_claims_problems(reg)
    if bad:
        return 1, bad + [f"check_registry: {len(bad)} problems in {len(found)} numbers"], found
    spaces = {}
    for space, *_ in found:
        spaces[space] = spaces.get(space, 0) + 1
    counts = ", ".join(f"{k} {v}" for k, v in spaces.items())
    errors = sum(1 for space, *_ in found if space == "error")
    return 0, [f"check_registry: {len(found)} numbers ({counts}) lie in the registry, each in an assigned "
               f"row but {len(NAMED_ONLY)} our code marks as not opened and {len(PROPOSED)} proposed ones "
               f"proposed.rs lists; {named} have a registry name, and "
               f"every one matches; all {errors} result codes, every operation, schedule key and fee "
               f"resource, schema ID and SystemItem kind match the spec's tables both ways (but "
               f"{len(NOT_YET) - len(NOT_YET_HELD)} numbers of rule versions after the table's and "
               f"{len(NOT_YET_HELD)} the pinned spec opens at no rule version yet, none ours, that "
               f"not-ours-yet.tsv lists), every principal kind its row, and the claims file passes the "
               f"spec's own checks both ways (9.5)"], found


# Breakages the check must catch: (what, file, [(text, replacement)]).
PLANTED = [
    ("two result tables", TX / "codes.rs",
     [('    (OK, "OK"),', '    (OK, "OK"),\npub const REGISTRY: [(u16, &str); 0] = [];')]),
    ("one result row commented out", TX / "codes.rs",
     [('    (OK, "OK"),', '    // (OK, "OK"),')]),
    ("a direct operation omitted from the action list", TX / "actions.rs",
     [("FOLLOW, POST, 0x1030,", "FOLLOW, 0x1030,")]),
    ("a storage operation left on the former number", TX / "standing.rs",
     [("pub const FOLLOW: u16 = 0x0b19;", "pub const FOLLOW: u16 = 0x0b1a;")]),
    ("a direct operation read from the wrong list", TX / "actions.rs",
     [("DIRECT.iter().chain(crate::beyond::DIRECT)", "DIRECT.iter().chain(DIRECT)")]),
    ("a body outside the operation lists", TX / "actions.rs",
     [("d.ops.push((code, 1));", "d.ops.push((code, 1)); d.ops.push((0x0bad, 1));")]),
    ("a missing funds operation", TX / "beyond.rs",
     [("0x188c, 0x188d, 0x188e,", "0x188c, 0x188d,")]),
    ("a signed action renamed in the schema table", TX / "devnet.rs",
     [('name: "LIEN_AUCTION",', 'name: "LIEN_OTHER",')]),
    ("another signed version for a lien", TX / "beyond.rs",
     [("    (0x1454, 2),", "    (0x1454, 3),")]),
    ("a fill version dropped", TX / "actions.rs",
     [("&[(0x140e, 2), (0x142c, 2)]", "&[(0x140e, 2)]")]),
    ("a duplicated ETH proposal action", TX / "network.rs",
     [('action!((0x0D05, 1), "EthLimitLower"', 'action!((0x0D04, 1), "EthLimitLower"')]),
    ("a missing bridge action", TX / "network.rs",
     [('    action!((0x1306, 1), "BridgeLineMove", "BridgeMove", "bridgeLineMove"),', "")]),
    ("a freeze action included as an envelope", TX / "actions.rs",
     [("FOLLOW, POST, 0x1030,", "FOLLOW, POST, 0x110e, 0x1030,")]),
    ("a missing register-end dispatch", TX / "network.rs",
     [("pair == (crate::actions::REGISTER_END, 1)", "pair == (crate::actions::REGISTER_END, 2)")]),
    ("a missing auction queue dispatch", EXEC / "items.rs",
     [("        0x0f88 =>", "        // 0x0f88 =>")]),
    ("an auction item enabled by sales", EXEC / "items.rs",
     [("0x0f88 => (0x1422,", "0x0f88 => (0x1425,")]),
    ("a request omitted from the registered queue", EXEC / "items.rs",
     [("0x0f39 | 0x0f54 | 0x0f88", "0x0f39 | 0x0f88")]),
    ("a different anchor expiry number", HANDLERS / "champion_anchor.rs",
     [("const EXPIRE: u16 = 0x0f50;", "const EXPIRE: u16 = 0x0f51;")]),
    ("a different Champion queue", HANDLERS / "champion_governance.rs",
     [("const QUEUE: u8 = 3;", "const QUEUE: u8 = 4;")]),
    ("the wrong queue for an audit round", HANDLERS / "ai_audit.rs",
     [("        queue::EXPIRY,\n        now,", "        queue::MARKET,\n        now,")]),
    ("a different storage principal", HANDLERS / "champion_governance" / "storage_key.rs",
     [("const DAEMON: u8 = 5;", "const DAEMON: u8 = 2;")]),
    ("a queue item named as a direct operation", CLAIMS,
     [("opType\t0x0F39\tQUEUE:AI_AUDIT_ROUND", "opType\t0x0F39\tAI_AUDIT_ROUND")]),
    ("an assigned queue item with no producer", CLAIMS,
     [("opType\t0x0F31\tQUEUE:GRANT_END", "opType\t0x0F51\tQUEUE:EXTRA_END\tP61\t4.4\tassigned\n"
       "opType\t0x0F31\tQUEUE:GRANT_END")]),
    ("a storage attachment at the reserved section", TX / "actions.rs",
     [("pub const STORE_SECTION: u16 = 13;", "pub const STORE_SECTION: u16 = 12;")]),
    ("the storage cap omitted from the action entry", TX / "actions.rs",
     [("crate::params::SECTION_CAP_BASE + STORE_SECTION", "crate::params::SECTION_CAP_BASE")]),
    ("an omitted audit reference key", TX / "actions.rs",
     [("    changes.push((crate::params::AUDIT_REF_MAX, vec![1]));", "")]),
    ("the registered audit reference key listed as closed", TX / "params.rs",
     [("pub const KEYS_NOT_OPENED: [u16; 0] = [];", "pub const KEYS_NOT_OPENED: [u16; 1] = [AUDIT_REF_MAX];")]),
    ("an omitted NFT agreement entry", TX / "actions.rs",
     [("    changes.extend(crate::params::nft_agreement_entry());", "")]),
    ("an omitted NFT bridge key", TX / "params" / "nft_bridge.rs",
     [("0x1060, 0x1061, 0x1062,", "0x1060, 0x1062,")]),
    ("a bridge line range missing its last key", TX / "params.rs",
     [("pub const BRIDGE_LINES: u16 = 8;", "pub const BRIDGE_LINES: u16 = 7;")]),
    ("an extra schedule key outside the declarations", TX / "params.rs",
     [("keys.push(APPROVALS_CONTRACT);", "keys.push(APPROVALS_CONTRACT); keys.push(0x1234);")]),
    ("a reserved Ethereum line role in use", TX / "eth_lines.rs",
     [("pub const NFT_MIRROR: u8 = 8;", "pub const NFT_MIRROR: u8 = 7;")]),
    ("a nested NETWORK action collides with a regular operation", TX / "network.rs",
     [("pub const OUTBOUND: Pair = (0x0D20, 1);", "pub const OUTBOUND: Pair = (0x0701, 1);")]),
    ("a nested NETWORK action changes version", TX / "network.rs",
     [("pub const OUTBOUND: Pair = (0x0D20, 1);", "pub const OUTBOUND: Pair = (0x0D20, 2);")]),
    ("a nested NETWORK action removed", TX / "network.rs",
     [('    action!(OUTBOUND, "OutboundAuthorize", "Outbound", "outboundAuthorize"),',
       '    // action!(OUTBOUND, "OutboundAuthorize", "Outbound", "outboundAuthorize"),')]),
    ("MIXED_REQUEST conflicts with RATING_SET", TX / "mixed.rs",
     [("pub const MIXED_REQUEST: u16 = 0x0702;", "pub const MIXED_REQUEST: u16 = 0x0701;")]),
    ("MIXED_REQUEST alias points elsewhere", TX / "ops.rs",
     [("pub const MIXED_REQUEST: u16 = crate::mixed::MIXED_REQUEST;",
       "pub const MIXED_REQUEST: u16 = crate::mixed::VERSION;")]),
    ("MIXED_REQUEST row uses a different number", TX / "schema.rs",
     [("let code = crate::mixed::MIXED_REQUEST;", "let code = 0x0703;")]),
    ("MIXED_REQUEST row renamed", TX / "schema.rs",
     [('name: "MIXED_REQUEST",', 'name: "OTHER_REQUEST",')]),
    ("a binding release row using another symbol", TX / "schema.rs",
     [("code: crate::binding_release::OPEN,", "code: crate::binding_release::CANCEL,")]),
    ("a different Champion anchor number", TX / "champion_anchor.rs",
     [("pub const CODE: u16 = 0x1020;", "pub const CODE: u16 = 0x1021;")]),
    ("a second vote body omitted", TX / "schema.rs",
     [('("ChampionVote2", "ChampionVote2Body",', '("ChampionVote2", "OtherBody",')]),
    ("a different Constitution type", TX / "schema.rs",
     [('primary: Some("ConstitutionAmend2"),', 'primary: Some("ConstitutionAmend"),')]),
    ("a different key committee version", TX / "champion_governance" / "rotation.rs",
     [("pub const VERSION: u16 = 3;", "pub const VERSION: u16 = 2;")]),
    ("a different personal ACT type", TX / "schema.rs",
     [('primary: Some("ChampionAct3"),', 'primary: Some("ChampionAct4"),')]),
    ("a different voted ACT version", TX / "champion_lifecycle" / "voted.rs",
     [("pub const VERSION: u16 = 4;", "pub const VERSION: u16 = 3;")]),
    ("a different shared mandate number", TX / "schema.rs",
     [('code: 0x110d,', 'code: 0x1109,')]),
    ("LATER_ROLES naming role 2, an assigned role", TX / "header.rs",
     [("pub const LATER_ROLES: [u8; 0] = [];",
       "pub const LATER_ROLES: [u8; 1] = [ROLE_COSIGNER];")]),
    ("FEE_ALLOWANCE_SPENT moved to 0x0215", TX / "codes.rs",
     [("pub const FEE_ALLOWANCE_SPENT: u16 = 0x0214;", "pub const FEE_ALLOWANCE_SPENT: u16 = 0x0215;")]),
    ("0x0305 and 0x030B swapped", TX / "codes.rs",
     [("pub const FEE_UNCOVERED: u16 = 0x0305;", "pub const FEE_UNCOVERED: u16 = 0x030B;"),
      ("pub const BLOCK_WORK_FULL: u16 = 0x030B;", "pub const BLOCK_WORK_FULL: u16 = 0x0305;")]),
    ("SCHEMA_SIGNED_TX at 0x4077", TX / "envelope.rs",
     [("pub const SCHEMA_SIGNED_TX: u16 = 0x4001;", "pub const SCHEMA_SIGNED_TX: u16 = 0x4077;")]),
    ("approvalsContract moved from its assigned key", TX / "params.rs",
     [("pub const APPROVALS_CONTRACT: u16 = 0x063A;", "pub const APPROVALS_CONTRACT: u16 = 0x063C;")]),
    ("maxTxWork renamed", TX / "params.rs",
     [('0x0603 "maxTxWork" U64 max_tx_work;', '0x0603 "maxTxWorks" U64 max_tx_work;')]),
    ("payoutCreditFee moved to 0x0909, a reserved key", TX / "params.rs",
     [('0x0907 "payoutCreditFee" U128 payout_credit_fee;', '0x0909 "payoutCreditFee" U128 payout_credit_fee;')]),
    ("a key in a reserved row that KEYS_NOT_OPENED no longer lists", TX / "params.rs",
     [('    0x0B6D "auditRefMax" U8 audit_ref_max;',
       '    0x0B70 "otherLimit" U8 other_limit;\n    0x0B6D "auditRefMax" U8 audit_ref_max;')]),
    ("a schedule key the spec assigns and params.rs leaves out", CLAIMS,
     [("scheduleKey\t0x0908\tmaxSettleCredits", "scheduleKey\t0x0908\tmaxSettleCredits\tP61\t3.2\tassigned\n"
       "scheduleKey\t0x0909\tsettleSomething")]),
    ("SECTION_TXS at 8, a reserved section", TX / "rules.rs",
     [("pub const SECTION_TXS: u16 = 6;", "pub const SECTION_TXS: u16 = 8;")]),
    ("RESOURCE_RU at 3, a reserved resource", ECON / "fees.rs",
     [("pub const RESOURCE_RU: u8 = 2;", "pub const RESOURCE_RU: u8 = 3;")]),
    ("TDH_DAILY_APPLY at kind 2, a reserved SystemItem kind", EXEC / "daily.rs",
     [("/// SystemItem kind 1.\npub const TDH_DAILY_APPLY: u16 = 1;", "/// SystemItem kind 2.\npub const TDH_DAILY_APPLY: u16 = 2;")]),
    ("a SystemItem kind the spec assigns and chain-exec does not run", CLAIMS,
     [("systemKind\t1\tTDH_DAILY_APPLY", "systemKind\t3\tSTAKE_SNAPSHOT\tP61\t5.3\tassigned\nsystemKind\t1\tTDH_DAILY_APPLY")]),
    ("SCHEMA_BLOCK_BODY dropped, an assigned schema ID no constant of ours names", TX / "block.rs",
     [("pub const SCHEMA_BLOCK_BODY: u16 = 0x4102;", "pub const BLOCK_BODY_ID: u32 = 0x4102;")]),
    ("a schema ID the spec assigns and no constant of ours names", CLAIMS,
     [("schemaId\t0x4114\tStateProof", "schemaId\t0x411B\tStateSnapshot\tP61\t4.6, B\tassigned\nschemaId\t0x4114\tStateProof")]),
    ("a schema ID constant in a file the reader does not read", ECON / "fees.rs",
     [("pub const RESOURCE_RU: u8 = 2;", "pub const RESOURCE_RU: u8 = 2;\npub const FEE_SCHEMA: u16 = 0x4120;")]),
    ("Principal::SHARED at 4, a reserved kind", EXEC / "typed" / "accounts.rs",
     [("pub const SHARED: u8 = 2;", "pub const SHARED: u8 = 4;")]),
    ("an operation the spec assigns and we have no row for", CLAIMS,
     [("opType\t0x0903\tPENDING_CLAIM", "opType\t0x0906\tPENDING_SPLIT\tP61\t1.10\tassigned\nopType\t0x0903\tPENDING_CLAIM")]),
    ("an assigned operation beside BATCH_TRANSFER, with no row", CLAIMS,
     [("opType\t0x0903\tPENDING_CLAIM", "opType\t0x090A\tBATCH_OTHER\tP61\t1.10\tassigned\nopType\t0x0903\tPENDING_CLAIM")]),
    ("BATCH_TRANSFER is defined but the spec reserves it", CLAIMS,
     [("opType\t0x0909\tBATCH_TRANSFER\tP61\tBatch payments\tassigned", "opType\t0x0909\tBATCH_TRANSFER\tP61\tBatch payments\treserved")]),
    ("BATCH_TRANSFER named otherwise by the spec, a name our row doesn't give it", CLAIMS,
     [("opType\t0x0909\tBATCH_TRANSFER\t", "opType\t0x0909\tBATCH_PAYMENT\t")]),
    ("an operation of ours the spec does not assign", CLAIMS,
     [("opType\t0x0902\tPAYOUT_SET\tP61\t1.3, 1.11\tassigned", "opType\t0x0902\tPAYOUT_SET\tP61\t1.3, 1.11\treserved")]),
    ("an assigned family's claim dropped, a number the registry assigns and nothing claims", CLAIMS,
     [("family\t0x091B\tSettleRange\tP61\t4.3, 7.5\tassigned\n", "")]),
    ("an assigned family claimed as reserved, a stale claim", CLAIMS,
     [("family\t0x091C\tDaySplits\tP61\t4.3, 7.5\tassigned", "family\t0x091C\tDaySplits\tP61\t4.3, 7.5\treserved")]),
    ("BOND opened in rule version 1 before its assignment", STATE / "keys.rs",
     [("matches!(self, Principal | Address | Unvested | FeeAccrual | System | Pending | Claimable)",
       "matches!(self, Principal | Address | Unvested | FeeAccrual | Bond | System | Pending | Claimable)")]),
    ("an operation of ours claimed as proposed and not listed in proposed.rs", CLAIMS,
     [("opType\t0x0902\tPAYOUT_SET\tP61\t1.3, 1.11\tassigned", "opType\t0x0902\tPAYOUT_SET\tP61\t1.3, 1.11\tproposed")]),
    ("a validator P2P schema ID listed in proposed.rs", PROPOSED_RS,
     [("pub const IN_USE: &[Entry] = &[];", 'pub const IN_USE: &[Entry] = &[("schemaId", 0x5301, ("opType", 0x0901))];')]),
    ("a listed number whose row is assigned, a stale entry", PROPOSED_RS,
     [("pub const IN_USE: &[Entry] = &[];", 'pub const IN_USE: &[Entry] = &[("opType", 0x0901, ("opType", 0x0901))];')]),
    ("a listed body section, a space no row gates", PROPOSED_RS,
     [("pub const IN_USE: &[Entry] = &[];", 'pub const IN_USE: &[Entry] = &[("bodySection", 13, ("scheduleKey", 0x021D))];')]),
    ("a listed proposed key our code doesn't use", PROPOSED_RS,
     [("pub const IN_USE: &[Entry] = &[];", 'pub const IN_USE: &[Entry] = &[("scheduleKey", 0x0D15, ("scheduleKey", 0x0D15))];')]),
    ("IN_USE defined twice under two cfgs, the first one empty", PROPOSED_RS,
     [("pub const IN_USE: &[Entry] = &[];",
       '#[cfg(test)]\npub const IN_USE: &[Entry] = &[];\n#[cfg(not(test))]\n'
       'pub const IN_USE: &[Entry] = &[("scheduleKey", 0x0D15, ("scheduleKey", 0x0D15))];')]),
]

# Plants over several files: a draft feature's key our code uses, in a
# proposed row of the registry and the claims, listed in proposed.rs. With
# itself as its gate the check must PASS and count it (the number); with a
# gate that is no listed operation or key it must fail on that (None).
PASSING = [
    ("a reserved AI number held outside the schedule", 0, [
        (TX / "params.rs", [('    0x0B6D "auditRefMax" U8 audit_ref_max;',
                             '    0x0B70 "otherLimit" U8 other_limit;\n    0x0B6D "auditRefMax" U8 audit_ref_max;'),
                            ("pub const KEYS_NOT_OPENED: [u16; 0] = [];",
                             "pub const OTHER_LIMIT: u16 = 0x0B70;\n"
                             "pub const KEYS_NOT_OPENED: [u16; 1] = [OTHER_LIMIT];")]),
    ]),
    ("STORE_FOLLOW listed after assignment", "opType 0x0B19: listed, but its registry row", [
        (PROPOSED_RS, [("pub const IN_USE: &[Entry] = &[];",
                        'pub const IN_USE: &[Entry] = &[("opType", 0x0B19, ("opType", 0x0B19))];')]),
    ]),
    ("a listed proposed schedule key our code uses", 1, [
        (TX / "params.rs", [('    0x0603 "maxTxWork" U64 max_tx_work;\n',
                             '    0x0603 "maxTxWork" U64 max_tx_work;\n    0x0D15 "maxFollowLeaves" U64 max_follow_leaves;\n')]),
        (CLAIMS, [("scheduleKey\t0x0908\tmaxSettleCredits\tP61\t3.2, 7.5\tassigned\n",
                   "scheduleKey\t0x0908\tmaxSettleCredits\tP61\t3.2, 7.5\tassigned\n"
                   "scheduleKey\t0x0D15\tmaxFollowLeaves\tSTREAMS\t1\tproposed\n")]),
        (PROPOSED_RS, [("pub const IN_USE: &[Entry] = &[];",
                        'pub const IN_USE: &[Entry] = &[("scheduleKey", 0x0D15, ("scheduleKey", 0x0D15))];')]),
    ]),
    ("the same key listed in rustfmt's multi-line form", 1, [
        (TX / "params.rs", [('    0x0603 "maxTxWork" U64 max_tx_work;\n',
                             '    0x0603 "maxTxWork" U64 max_tx_work;\n    0x0D15 "maxFollowLeaves" U64 max_follow_leaves;\n')]),
        (CLAIMS, [("scheduleKey\t0x0908\tmaxSettleCredits\tP61\t3.2, 7.5\tassigned\n",
                   "scheduleKey\t0x0908\tmaxSettleCredits\tP61\t3.2, 7.5\tassigned\n"
                   "scheduleKey\t0x0D15\tmaxFollowLeaves\tSTREAMS\t1\tproposed\n")]),
        (PROPOSED_RS, [("pub const IN_USE: &[Entry] = &[];",
                        'pub const IN_USE: &[Entry] = &[\n    (\n        "scheduleKey",\n        0x0D15,\n        ("scheduleKey", 0x0D15),\n    ),\n];')]),
    ]),
    ("a used proposed key listed with a family as its gate", None, [
        (TX / "params.rs", [('    0x0603 "maxTxWork" U64 max_tx_work;\n',
                             '    0x0603 "maxTxWork" U64 max_tx_work;\n    0x0D15 "maxFollowLeaves" U64 max_follow_leaves;\n')]),
        (CLAIMS, [("scheduleKey\t0x0908\tmaxSettleCredits\tP61\t3.2, 7.5\tassigned\n",
                   "scheduleKey\t0x0908\tmaxSettleCredits\tP61\t3.2, 7.5\tassigned\n"
                   "scheduleKey\t0x0D15\tmaxFollowLeaves\tSTREAMS\t1\tproposed\n")]),
        (PROPOSED_RS, [("pub const IN_USE: &[Entry] = &[];",
                        'pub const IN_USE: &[Entry] = &[("scheduleKey", 0x0D15, ("family", 0x1301))];')]),
    ]),
    ("a listed proposed operation our code uses", 1, [
        (TX / "schema.rs", [("            // CHAIN-SPEC 1.11 and 1.10: payout routes and pending credits.\n",
                            "            // CHAIN-SPEC 1.11 and 1.10: payout routes and pending credits.\n            (0x1104, \"CHAMPION_CHALLENGE\", None, None, Form::Envelope),\n")]),
        (CLAIMS, [("opType\t0x0902\tPAYOUT_SET\tP61\t1.3, 1.11\tassigned\n",
                   "opType\t0x0902\tPAYOUT_SET\tP61\t1.3, 1.11\tassigned\nopType\t0x1104\tCHAMPION_CHALLENGE\tCHAMPIONS\t1\tproposed\n")]),
        (PROPOSED_RS, [("pub const IN_USE: &[Entry] = &[];",
                        'pub const IN_USE: &[Entry] = &[("opType", 0x1104, ("opType", 0x1104))];')]),
    ]),
    ("a listed proposed operation our code names otherwise", "names it", [
        (TX / "schema.rs", [("            // CHAIN-SPEC 1.11 and 1.10: payout routes and pending credits.\n",
                            "            // CHAIN-SPEC 1.11 and 1.10: payout routes and pending credits.\n            (0x1104, \"CHAMPION_CHALLENGES\", None, None, Form::Envelope),\n")]),
        (CLAIMS, [("opType\t0x0902\tPAYOUT_SET\tP61\t1.3, 1.11\tassigned\n",
                   "opType\t0x0902\tPAYOUT_SET\tP61\t1.3, 1.11\tassigned\nopType\t0x1104\tCHAMPION_CHALLENGE\tCHAMPIONS\t1\tproposed\n")]),
        (PROPOSED_RS, [("pub const IN_USE: &[Entry] = &[];",
                        'pub const IN_USE: &[Entry] = &[("opType", 0x1104, ("opType", 0x1104))];')]),
    ]),
    # Commented out, an entry is not in Rust's IN_USE, so it is not listed
    # here either: the operation our code uses fails as unlisted.
    ("a proposed operation our code uses, its entry commented out", "not an assigned one", [
        (TX / "schema.rs", [("            // CHAIN-SPEC 1.11 and 1.10: payout routes and pending credits.\n",
                            "            // CHAIN-SPEC 1.11 and 1.10: payout routes and pending credits.\n            (0x1104, \"CHAMPION_CHALLENGE\", None, None, Form::Envelope),\n")]),
        (CLAIMS, [("opType\t0x0902\tPAYOUT_SET\tP61\t1.3, 1.11\tassigned\n",
                   "opType\t0x0902\tPAYOUT_SET\tP61\t1.3, 1.11\tassigned\nopType\t0x1104\tCHAMPION_CHALLENGE\tCHAMPIONS\t1\tproposed\n")]),
        (PROPOSED_RS, [("pub const IN_USE: &[Entry] = &[];",
                        'pub const IN_USE: &[Entry] = &[\n    // ("opType", 0x1104, ("opType", 0x1104)),\n];')]),
    ]),
    ("a proposed operation our code uses, its entry in a nested block comment", "not an assigned one", [
        (TX / "schema.rs", [("            // CHAIN-SPEC 1.11 and 1.10: payout routes and pending credits.\n",
                            "            // CHAIN-SPEC 1.11 and 1.10: payout routes and pending credits.\n            (0x1104, \"CHAMPION_CHALLENGE\", None, None, Form::Envelope),\n")]),
        (CLAIMS, [("opType\t0x0902\tPAYOUT_SET\tP61\t1.3, 1.11\tassigned\n",
                   "opType\t0x0902\tPAYOUT_SET\tP61\t1.3, 1.11\tassigned\nopType\t0x1104\tCHAMPION_CHALLENGE\tCHAMPIONS\t1\tproposed\n")]),
        (PROPOSED_RS, [("pub const IN_USE: &[Entry] = &[];",
                        'pub const IN_USE: &[Entry] = &[\n    /* held /* for now */ ("opType", 0x1104, ("opType", 0x1104)), */\n];')]),
    ]),
    # The pools moved to assigned. Keep the decimal parser's positive
    # case on a proposed number and require the old pool entry to fail.
    ("CHAMPION_CHALLENGE listed over lines by its decimal kind", 1, [
        (TX / "schema.rs", [("            // CHAIN-SPEC 1.11 and 1.10: payout routes and pending credits.\n",
                            "            // CHAIN-SPEC 1.11 and 1.10: payout routes and pending credits.\n            (0x1104, \"CHAMPION_CHALLENGE\", None, None, Form::Envelope),\n")]),
        (CLAIMS, [("opType\t0x0902\tPAYOUT_SET\tP61\t1.3, 1.11\tassigned\n",
                   "opType\t0x0902\tPAYOUT_SET\tP61\t1.3, 1.11\tassigned\nopType\t0x1104\tCHAMPION_CHALLENGE\tCHAMPIONS\t1\tproposed\n")]),
        (PROPOSED_RS, [("pub const IN_USE: &[Entry] = &[];",
                        'pub const IN_USE: &[Entry] = &[\n'
                        '    (\n        "opType",\n        4356,\n        ("opType", 0x1104),\n    ),\n];')]),
    ]),
    ("POOL_CREATE listed after assignment", "opType 0x1501: listed, but its registry row", [
        (PROPOSED_RS, [("pub const IN_USE: &[Entry] = &[];",
                        'pub const IN_USE: &[Entry] = &[\n'
                        '    (\n        "opType",\n        5377,\n        ("opType", 0x1501),\n    ),\n];')]),
    ]),
    # ETH_EVENTS is now assigned. The reader still recognizes its decimal
    # number over several lines and rejects a family as a gate.
    ("ETH_EVENTS listed after assignment", "systemItem 0x0005: listed, but its registry row", [
        (PROPOSED_RS, [("pub const IN_USE: &[Entry] = &[];",
                        'pub const IN_USE: &[Entry] = &[\n'
                        '    (\n        "systemItem",\n        5,\n        ("opType", 0x1501),\n    ),\n];')]),
    ]),
    ("ETH_EVENTS listed behind a family", "its gate family 0x0E06", [
        (PROPOSED_RS, [("pub const IN_USE: &[Entry] = &[];",
                        'pub const IN_USE: &[Entry] = &[("systemItem", 0x0005, ("family", 0x0E06))];')]),
    ]),
    # not-ours-yet.tsv: a listed number that is ours, a row the pinned spec
    # opens at the table's rule versions (by openings.py or by its section's
    # name), a reserved row listed at a rule version, and a row that isn't
    # the claims file's each fail on their own line; an unlisted number of
    # rule version 18's fails as before.
    # The rows these plants edit are ones every line keeps until the spec
    # assigns them, RECORD_ABSENT's, reserved and listed with none; a row
    # our code takes on would leave a plant with nothing to edit. Where a
    # plant needs a row of a section openings.py opens, it lists one of its
    # own: an operation, a SystemItem kind and the content changes'
    # ACT_NOT_PENDING, which are ours. The code the list leaves out is a
    # claims row of the plant's own.
    ("a listed operation that is a row of ours", "but ours now", [
        (NOT_OURS_YET, [("error\t0x3A01\tRECORD_ABSENT\tMessaging devices and records\tnone\n",
                         "opType\t0x0902\tPAYOUT_SET\t1.3, 1.11\t18\n"
                         "error\t0x3A01\tRECORD_ABSENT\tMessaging devices and records\tnone\n")]),
    ]),
    ("a listed SystemItem kind chain-exec runs", "but ours now", [
        (NOT_OURS_YET, [("error\t0x3A01\tRECORD_ABSENT\tMessaging devices and records\tnone\n",
                         "systemKind\t5\tETH_EVENTS\tListed contracts on the Ethereum input\t18\n"
                         "error\t0x3A01\tRECORD_ABSENT\tMessaging devices and records\tnone\n")]),
    ]),
    ("a listed row at rule version 15", "a row of the table", [
        (NOT_OURS_YET, [("error\t0x3A01\tRECORD_ABSENT\tMessaging devices and records\tnone",
                         "error\t0x3A01\tRECORD_ABSENT\tMessaging devices and records\t15")]),
    ]),
    ("the pinned spec opening 6529 NFT content changes at rule version 15",
     "the pinned spec opens it at rule version 15", [
        (OPENINGS, [("CONTENT_FROM = 18\n", "CONTENT_FROM = 15\n")]),
        (NOT_OURS_YET, [("error\t0x3A01\tRECORD_ABSENT\tMessaging devices and records\tnone\n",
                         "error\t0x341F\tACT_NOT_PENDING\t6529 NFT content changes: rule version 18, B\t18\n"
                         "error\t0x3A01\tRECORD_ABSENT\tMessaging devices and records\tnone\n")]),
    ]),
    ("a listed row whose section isn't its claim's", "the claims file's section", [
        (NOT_OURS_YET, [("error\t0x3A01\tRECORD_ABSENT\tMessaging devices and records\tnone",
                         "error\t0x3A01\tRECORD_ABSENT\tCuration, B\tnone")]),
    ]),
    ("a listed error under another name", "the claims file names it", [
        (NOT_OURS_YET, [("error\t0x3A01\tRECORD_ABSENT\t", "error\t0x3A01\tRECORD_MISSING\t")]),
    ]),
    ("a listed number with no rule version that the spec assigns", "no rule version after the table's", [
        (CLAIMS, [("error\t0x0435\tETH_INPUT_MISMATCH\tP61\ttx-catalog D.4.3, a node's own reading\tproposed",
                   "error\t0x0435\tETH_INPUT_MISMATCH\tP61\ttx-catalog D.4.3, a node's own reading\tassigned")]),
    ]),
    ("a jointCommit case listed at rule version 15", "a row of the table", [
        (NOT_OURS_YET, [("error\t0x3A01\tRECORD_ABSENT\tMessaging devices and records\tnone\n",
                         "error\t0x3A01\tRECORD_ABSENT\tMessaging devices and records\tnone\njointCommit\truleVersion16\t-\t3.2\t15\n")]),
    ]),
    ("a rule version 18 code the list leaves out", "codes.rs has no such code", [
        (CLAIMS, [("error\t0x3452\tVERSION_RANGE\tP61\t6529 NFT content changes: rule version 18, B\tassigned\n",
                   "error\t0x3452\tVERSION_RANGE\tP61\t6529 NFT content changes: rule version 18, B\tassigned\n"
                   "error\t0x345E\tCONTENT_PROBE\tP61\t6529 NFT content changes: rule version 18, B\tproposed\n")]),
    ]),
    ("a reserved code listed at rule version 16", "none (its claims row is reserved), the list says 16", [
        (NOT_OURS_YET, [("error\t0x3A01\tRECORD_ABSENT\tMessaging devices and records\tnone",
                         "error\t0x3A01\tRECORD_ABSENT\tMessaging devices and records\t16")]),
    ]),
    # A section openings.py names, with appendix B's ", B" after it, opens
    # at openings.py's rule version: listed with none, it fails. Curation's
    # code, ours now, is the claims file's one row of such a section, so
    # the plant lists it.
    ("curation's code listed with none, its section \"Curation, B\"", "opens it at 18, the list says none", [
        (NOT_OURS_YET, [("error\t0x3A01\tRECORD_ABSENT\tMessaging devices and records\tnone\n",
                         "error\t0x2508\tCURATION_CLOSED\tCuration, B\tnone\n"
                         "error\t0x3A01\tRECORD_ABSENT\tMessaging devices and records\tnone\n")]),
    ]),
    ("a proposed code with none, its section named for rule version 15", "opens it at 15, the list says none", [
        (CLAIMS, [("error\t0x0435\tETH_INPUT_MISMATCH\tP61\ttx-catalog D.4.3, a node's own reading\tproposed\n",
                   "error\t0x0435\tETH_INPUT_MISMATCH\tP61\ttx-catalog D.4.3, a node's own reading\tproposed\n"
                   "error\t0x2219\tFORM_PROBE\tP61\tShared account rule changes by proposal (rule version 15)"
                   "\tproposed\n")]),
        (NOT_OURS_YET, [("error\t0x0435\tETH_INPUT_MISMATCH\ttx-catalog D.4.3, a node's own reading\tnone\n",
                         "error\t0x0435\tETH_INPUT_MISMATCH\ttx-catalog D.4.3, a node's own reading\tnone\n"
                         "error\t0x2219\tFORM_PROBE\tShared account rule changes by proposal (rule version 15)"
                         "\tnone\n")]),
    ]),
    # The comment the docs ask for beside a keyType, parentheses and quotes
    # in it, on a listed key: it passes.
    ("a listed key with a comment holding parentheses and quotes", 1, [
        (TX / "params.rs", [('    0x0603 "maxTxWork" U64 max_tx_work;\n',
                             '    0x0603 "maxTxWork" U64 max_tx_work;\n    0x0D15 "maxFollowLeaves" U64 max_follow_leaves;\n')]),
        (CLAIMS, [("scheduleKey\t0x0908\tmaxSettleCredits\tP61\t3.2, 7.5\tassigned\n",
                   "scheduleKey\t0x0908\tmaxSettleCredits\tP61\t3.2, 7.5\tassigned\n"
                   "scheduleKey\t0x0D15\tmaxFollowLeaves\tSTREAMS\t1\tproposed\n")]),
        (PROPOSED_RS, [("pub const IN_USE: &[Entry] = &[];",
                        'pub const IN_USE: &[Entry] = &[\n'
                        '    // keyType 5: P28 7.8\'s envelope key type ("p256"), not 6.1\'s\n'
                        '    ("scheduleKey", 0x0D15, ("scheduleKey", 0x0D15)), /* ("opType", 0x0B10) */\n];')]),
    ]),
]


# The plants write proposed.rs's list as if it were empty (EMPTY_IN_USE).
# `onto_list` puts each onto the list as it stands, so they hold on a
# family's branch that lists its own numbers: a planted entry goes in
# before the list's own, and a planted second definition before the list's.
EMPTY_IN_USE = "pub const IN_USE: &[Entry] = &[];"
OPEN_IN_USE = "pub const IN_USE: &[Entry] = &["


def onto_list(path, a, b):
    """A plant's edit (a, b) as it applies to the list as it stands."""
    if path != PROPOSED_RS or a != EMPTY_IN_USE:
        return a, b
    if b.count(OPEN_IN_USE) == 2:
        return OPEN_IN_USE, b[:b.rindex(OPEN_IN_USE)] + OPEN_IN_USE
    if not (b.startswith(OPEN_IN_USE) and b.endswith("];")):
        raise Drift(f"a plant of {where(PROPOSED_RS)} is not a list: {b[:60]!r}")
    body = b[len(OPEN_IN_USE):-len("];")]
    return OPEN_IN_USE, OPEN_IN_USE + body + ("\n" if body.endswith("\n") else ",\n")


def self_test(reg, claims_table):
    """The sources as they stand pass, and each planted breakage makes the
    check fail. Returns the exit code."""
    code, lines, _ = check(reg, claims_table)
    if code:
        print("\n".join(lines))
        return 1
    # The proposed numbers the list as it stands passes; a passing plant
    # counts the ones it adds.
    base = len(PROPOSED)
    missed = 0
    for what, path, edits in PLANTED:
        mutated = read(path)
        for a, b in edits:
            a, b = onto_list(path, a, b)
            if mutated.count(a) != 1:
                print(f"check_registry self-test: {what}: {a!r} not found once in {where(path)}")
                return 1
            mutated = mutated.replace(a, b)
        OVERRIDES[path] = mutated
        try:
            code, lines, _ = check(reg, claims_table)
        finally:
            OVERRIDES.pop(path)
        if code == 0:
            print(f"check_registry self-test: {what}: not caught")
            missed += 1
        else:
            print(f"check_registry self-test: {what}: caught ({lines[0]})")
    for what, want, files in PASSING:
        for path, edits in files:
            mutated = read(path)
            for a, b in edits:
                a, b = onto_list(path, a, b)
                if mutated.count(a) != 1:
                    print(f"check_registry self-test: {what}: {a!r} not found once in {where(path)}")
                    return 1
                mutated = mutated.replace(a, b)
            OVERRIDES[path] = mutated
        try:
            code, lines, _ = check(reg, claims_table)
            got = len(PROPOSED) - base
        finally:
            for path, _ in files:
                OVERRIDES.pop(path)
        if want is None or isinstance(want, str):
            reason = "its gate" if want is None else want
            if code != 0 and any(reason in line for line in lines):
                print(f"check_registry self-test: {what}: caught ({lines[0]})")
            else:
                print(f"check_registry self-test: {what}: not caught for {reason!r}: {lines[:3]}")
                missed += 1
        elif code != 0 or got != want:
            print(f"check_registry self-test: {what}: refused or miscounted ({got} proposed): {lines[:3]}")
            missed += 1
        else:
            print(f"check_registry self-test: {what}: passes, {got} proposed")
    if missed:
        return 1
    fails = sum(1 for _, want, _ in PASSING if want is None or isinstance(want, str))
    print(f"check_registry self-test: all {len(PLANTED) + fails} planted breakages caught and "
          f"{len(PASSING) - fails} planted pass")
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--list", action="store_true", help="print every number read, tab-separated")
    ap.add_argument("--self-test", action="store_true", help="check that planted breakages fail")
    args = ap.parse_args()
    reg = load_registry()
    if args.self_test:
        return self_test(reg, None)
    code, lines, found = check(reg)
    if args.list:
        print("space\tnumber\tname\tsource")
        for space, x, name, src in found:
            print(f"{space}\t0x{x:04X}\t{name}\t{src}")
    print("\n".join(lines))
    return code


if __name__ == "__main__":
    sys.exit(main())
