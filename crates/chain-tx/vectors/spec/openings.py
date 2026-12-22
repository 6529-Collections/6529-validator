"""P61: the rule version that opens each family whose opening can move.

1.3's table is the spec's source. Every gate in the reference reads these
constants, so moving a family to another rule version is a change here
and a regen:

- BRIDGE_FROM: "Listed contracts on the Ethereum input" (1.24, with the
  entry that writes EthDeliver), "Outbox" (1.25), "Bridge" (1.26 and
  1.27), "Decision export" (1.28) and "Decision export and delivery jobs"
  (1.31). They open together: the outbox reads the lines, and the bridge
  and the delivery jobs read the outbox.
- DEVICES_FROM: "Messaging devices and records", and the re-pricings it
  brings to CAPABILITY_REVOKE, GRANT_END and MERGE_WORK's step 3.
- BATCH_FROM: "Batch payments".
- APPROVALS_FROM: "6529 Approvals v2 on Ethereum", whose title names
  the number: approvals.RULE_VERSION and the floor's
  schedule.APPROVE_MARKS_FROM read it, and its claims rows name it.
- CURATION_FROM: "Curation". Its four operations are in
  schedule.RULE_OPS, WALLET_CLASSES and 3.2 [11]'s fit table from this
  constant, as the families above are; their class step is
  passkeys.SECTION_CLASSES', and holds.NOT_PAYMENTS lists them.
- CONTENT_FROM: "6529 NFT content changes: rule version 18". Its four
  operations register themselves outside schedule.RULE_OPS, as the
  submission edit does: their class is passkeys.SECTION_CLASSES' and,
  under an identity's policy, accounts.SECTION_POLICY_CLASS', from this
  constant, and holds.NOT_PAYMENTS lists them. The section's title names
  its rule version, so a move of this constant renames the section, and
  agree() stops until it does.
- PGROUPS_FROM: "Private groups": key type 4, the key-epoch envelope and
  the six operations 0x0510 to 0x0515.
- DELEGATE_FROM: "A contract wallet's delegate", whose title names the
  number: delegates.RULE_VERSION reads it, and its claims rows name it.
  It comes after APPROVALS_FROM, since the delegate builds on the
  approvals. agree() reads its claims and does not load delegates.py,
  which registers EIP-712 types as it loads.
- POOLS_FROM: "Pools", its four operations and the clearing step, the
  two keys and 3.6's phase 6. Pools open once a second asset of value
  exists, after the bridge, so the constant is above BRIDGE_FROM; 19 is
  the first rule version after rule version 18's day (3.3), and the
  section's own row may take a later one.
- NETWORK_FROM: "The network account and the Main Stage": the NETWORK
  account, its three proposal forms (PROPOSAL_CREATE opVersion 2 naming
  NETWORK, PROPOSAL_APPROVE and PROPOSAL_EXECUTE opVersion 2), the
  action MAIN_STAGE_SET and the four keys. It needs nothing the bridge
  brings; 19 is the first rule version after rule version 18's day
  (3.3), and the section's own row may take a later one. It moves apart
  from POOLS_FROM.

SECTIONS maps each section's title, as claims/specs.tsv names it, to the
constant that opens it (schedule.opened_ops). agree() lists each gate
beside the constant it must equal; vectors_wallet_fits asserts it.
Standard library only.

A vector of another section must not lean on these families. "Submission
edits" opens at rule version 17 by its own section, not by a constant
here (passkeys.SECTION_CLASSES, vectors_passkeys.EDIT_FROM). Its class
vectors take POLICY_SET as their POLICY contrast: POLICY under a
wallet's rules (1.29's POLICY row) and under an identity's policy (1.30)
at every rule version from 9, so open and POLICY at 17, and no constant
here moves it. DECISION_EXPORT_SET, the contrast before it, has no
class at 17 now that BRIDGE_FROM is 18, and would stop the regen.
"""

BRIDGE_FROM = 18
DEVICES_FROM = 18
BATCH_FROM = 18
APPROVALS_FROM = 18
CURATION_FROM = 18
CONTENT_FROM = 18
PGROUPS_FROM = 18
DELEGATE_FROM = 19
POOLS_FROM = 19
NETWORK_FROM = 19

SECTIONS = {
    "Listed contracts on the Ethereum input": BRIDGE_FROM,
    "Outbox": BRIDGE_FROM,
    "Bridge": BRIDGE_FROM,
    "What the Ethereum contracts must do": BRIDGE_FROM,
    "Decision export": BRIDGE_FROM,
    "Decision export and delivery jobs": BRIDGE_FROM,
    "Messaging devices and records": DEVICES_FROM,
    "Batch payments": BATCH_FROM,
    "Curation": CURATION_FROM,
    "6529 NFT content changes: rule version 18": CONTENT_FROM,
    "Private groups": PGROUPS_FROM,
    "Pools": POOLS_FROM,
    "The network account and the Main Stage": NETWORK_FROM,
}

# each family's operations, by opType
BRIDGE_OPS = (0x060B, 0x0D09, 0x0D0A, 0x0D0B, 0x0D0C, 0x1301, 0x1302,
              0x1304)
DEVICES_OPS = (0x0210, 0x0211)
BATCH_OPS = (0x0909,)
CURATION_OPS = (0x0505, 0x0506, 0x0507, 0x0508)
# CONTENT_SET, CONTENT_ACCEPT, POWER_RENOUNCE, POWER_CANCEL
CONTENT_OPS = (0x140B, 0x1430, 0x1406, 0x1415)
PGROUPS_OPS = (0x0510, 0x0511, 0x0512, 0x0513, 0x0514, 0x0515)
# WALLET_DELEGATE_SET, WALLET_DELEGATE_RENOUNCE
DELEGATE_OPS = (0x0126, 0x0127)
POOLS_OPS = (0x1501, 0x1502, 0x1503, 0x1504)

FAMILIES = ((BRIDGE_OPS, BRIDGE_FROM), (DEVICES_OPS, DEVICES_FROM),
            (BATCH_OPS, BATCH_FROM), (CURATION_OPS, CURATION_FROM),
            (CONTENT_OPS, CONTENT_FROM), (PGROUPS_OPS, PGROUPS_FROM),
            (POOLS_OPS, POOLS_FROM))


def opens(op_type):
    """The rule version that opens one of the families' operations."""
    for ops, at in FAMILIES:
        if op_type in ops:
            return at
    raise KeyError(op_type)


def section_opening(document):
    """The opening rule version of a claims row's section, when it is one
    of SECTIONS (its name alone, or after a "1.3, " style prefix)."""
    name = document.split(", ")[-1].strip()
    return SECTIONS.get(name)


def agree():
    """Each gate's value beside the constant it must equal, as (what,
    value, constant). Reads the modules, so it imports them."""
    import curation as CU
    import devices_records as DR
    import eth_lines as EL
    import joint_commit as JC
    import passkeys as PK
    import schedule as SC
    out = [("eth_lines.OPENING_RULE_VERSION", EL.OPENING_RULE_VERSION,
            BRIDGE_FROM),
           ("devices_records.DEVICES_FROM", DR.DEVICES_FROM, DEVICES_FROM),
           ("passkeys.BATCH_FROM", PK.BATCH_FROM, BATCH_FROM),
           # private_groups.py reads PGROUPS_FROM itself and is not
           # imported here: its families would move other vectors
           ("passkeys.LATER_ROW_CLASSES: private groups' rows",
            sorted({PK.LATER_ROW_CLASSES[op][0] for op in PGROUPS_OPS
                    if op in PK.LATER_ROW_CLASSES}), [PGROUPS_FROM]),
           ("joint_commit.entry_block_records: EthDeliver's opening",
            min(r for r in range(1, BRIDGE_FROM + 2)
                if "ethDeliverOpening" in JC.entry_block_records(r)),
            BRIDGE_FROM)]
    import pools as PL
    out.append(("pools.POOLS_FROM", PL.POOLS_FROM, POOLS_FROM))
    out.append(("passkeys.POOLS_FROM", PK.POOLS_FROM, POOLS_FROM))
    import network as NW
    out.append(("network.NETWORK_FROM", NW.NETWORK_FROM, NETWORK_FROM))
    out.append(("passkeys.NETWORK_FROM", PK.NETWORK_FROM, NETWORK_FROM))
    out.append(("network: the NETWORK pairs listed first",
                min(r for r in range(1, NETWORK_FROM + 2)
                    if NW.listed({"rv": r})), NETWORK_FROM))
    # pools open after the bridge (the owner's sheet, 11.4): the first
    # rule version above BRIDGE_FROM, or a later one
    out.append(("POOLS_FROM above BRIDGE_FROM",
                max(POOLS_FROM, BRIDGE_FROM + 1), POOLS_FROM))
    for op in (BRIDGE_OPS + DEVICES_OPS + BATCH_OPS + CURATION_OPS
               + PGROUPS_OPS + POOLS_OPS):
        out.append(("schedule.RULE_OPS[0x%04X]" % op, SC.RULE_OPS[op][1],
                    opens(op)))
    import approvals as A
    out += [("approvals.RULE_VERSION", A.RULE_VERSION, APPROVALS_FROM),
            ("schedule.APPROVE_MARKS_FROM", SC.APPROVE_MARKS_FROM,
             APPROVALS_FROM),
            ("schedule.opened_ops: 0x%04X first" % A.OP_PROVE,
             min(r for r in range(SC.WALLET_FIT_FROM, APPROVALS_FROM + 2)
                 if A.OP_PROVE in SC.opened_ops(r)), APPROVALS_FROM)]
    for name, at in (("outbox", BRIDGE_FROM), ("devices", DEVICES_FROM)):
        before, after = SC.queue_kinds(at - 1), SC.queue_kinds(at)
        mine = [k for k in after if k not in before]
        out.append(("schedule.queue_kinds: the %s kinds first" % name,
                    min(r for r in range(1, at + 1)
                        if all(k in SC.queue_kinds(r) for k in mine)), at))
    # curation and the content changes are checked operation by
    # operation below
    for ops, at in FAMILIES:
        if ops in (CURATION_OPS, CONTENT_OPS):
            continue
        out.append(("schedule.opened_ops: 0x%04X first" % ops[0],
                    min(r for r in range(SC.WALLET_FIT_FROM, at + 1)
                        if ops[0] in SC.opened_ops(r)), at))
    # curation: its module's gate, each operation's class step and its
    # claims' opening
    out.append(("curation.CURATION_FROM", CU.CURATION_FROM, CURATION_FROM))
    for op in CURATION_OPS:
        out.append(("passkeys.SECTION_CLASSES[0x%04X]" % op,
                    PK.SECTION_CLASSES[op][0], CURATION_FROM))
        out.append(("schedule.opened_ops: 0x%04X first" % op,
                    min(r for r in range(SC.WALLET_FIT_FROM,
                                         CURATION_FROM + 1)
                        if op in SC.opened_ops(r)), CURATION_FROM))
    # the content changes, outside RULE_OPS: the module's gate, each
    # operation's classes and its claims' opening, which the section's
    # title and SECTIONS both give
    import accounts as AC
    import nft_content as NC
    out.append(("nft_content.CONTENT_FROM", NC.CONTENT_FROM, CONTENT_FROM))
    for op in CONTENT_OPS:
        out.append(("passkeys.SECTION_CLASSES[0x%04X]" % op,
                    PK.SECTION_CLASSES[op][0], CONTENT_FROM))
        if op in AC.SECTION_POLICY_CLASS:
            out.append(("accounts.SECTION_POLICY_CLASS[0x%04X]" % op,
                        AC.SECTION_POLICY_CLASS[op][0], CONTENT_FROM))
        out.append(("schedule.opened_ops: 0x%04X first" % op,
                    min(r for r in range(SC.WALLET_FIT_FROM,
                                         CONTENT_FROM + 1)
                        if op in SC.opened_ops(r)), CONTENT_FROM))
    # the delegate, outside RULE_OPS: its claims' opening, which its
    # section's title gives, and its place after the approvals
    for op in DELEGATE_OPS:
        out.append(("schedule.opened_ops: 0x%04X first" % op,
                    min(r for r in range(SC.WALLET_FIT_FROM,
                                         DELEGATE_FROM + 2)
                        if op in SC.opened_ops(r)), DELEGATE_FROM))
    out.append(("openings.DELEGATE_FROM: after APPROVALS_FROM",
                DELEGATE_FROM > APPROVALS_FROM, True))
    return out
