//! CHAIN-SPEC section 4's own vectors (`vectors.json` section "4", made by
//! the spec lane's Python reference and pinned in chain-tx's
//! `vectors/spec/chain-spec-vectors.json`): the family registry, one record
//! of each family, the two trees, proofs and refused proofs, the queue,
//! RANDAO records and the anchor state.

use chain_state::proof::{ProofError, StateProof, TreeProof};
use chain_state::records::{self, decode_key, decode_value, encode_key, encode_value, families, type_name};
use chain_state::tree::{path_of, RootClass, Tree};
use chain_tx::hash::{keccak256, unhex, unhex32, B32};
use chain_tx::schema::{Ty, Value};
use serde_json::Value as Json;

/// Integers past 2^64 appear as bare JSON numbers; quote every run of 20
/// or more digits outside a string so they parse exactly.
fn quote_big_numbers(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let (mut in_str, mut escaped) = (false, false);
    let b = text.as_bytes();
    let mut i = 0;
    while i < b.len() {
        let c = b[i] as char;
        if in_str {
            out.push(c);
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_str = false;
            }
            i += 1;
        } else if c == '"' {
            in_str = true;
            out.push(c);
            i += 1;
        } else if c == '-' || c.is_ascii_digit() {
            let start = i;
            i += 1;
            while i < b.len() && b[i].is_ascii_digit() {
                i += 1;
            }
            let num = &text[start..i];
            if num.trim_start_matches('-').len() >= 20 {
                out.push('"');
                out.push_str(num);
                out.push('"');
            } else {
                out.push_str(num);
            }
        } else {
            out.push(c);
            i += 1;
        }
    }
    out
}

fn spec() -> Json {
    let path = format!("{}/../chain-tx/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&quote_big_numbers(&std::fs::read_to_string(&path).unwrap())).unwrap()
}

/// Rule version 5's families that the pinned spec doesn't hold yet: the
/// award marks (OWNER-4), 0x0922-0x0924, and the TDH attestations' (one
/// chain, design 2.3), 0x0D05-0x0D0C. They leave this list when the pin
/// moves to the spec lane's rule version 5 text.
const RV5_PENDING: [u16; 11] = [0x0922, 0x0923, 0x0924, 0x0D05, 0x0D06, 0x0D07, 0x0D08, 0x0D09, 0x0D0A, 0x0D0B, 0x0D0C];

fn section_4() -> Json {
    spec()["4"].clone()
}

fn s(v: &Json) -> &str {
    v.as_str().unwrap_or_else(|| panic!("not a string: {v}"))
}

fn bytes(v: &Json) -> Vec<u8> {
    unhex(s(v)).unwrap()
}

fn b32(v: &Json) -> B32 {
    unhex32(s(v)).unwrap()
}

fn uint(v: &Json) -> u128 {
    v.as_u64().map(u128::from).unwrap_or_else(|| s(v).parse().unwrap())
}

/// A JSON field as a CE value of type `t`.
fn to_value(t: &Ty, j: &Json) -> Value {
    match t {
        Ty::Uint(_) => Value::Uint(uint(j)),
        Ty::Int(_) => Value::Int(j.as_i64().map(i128::from).unwrap_or_else(|| s(j).parse().unwrap())),
        Ty::Bool => Value::Bool(j.as_bool().unwrap()),
        Ty::Address | Ty::BytesN(_) | Ty::Bytes(_) => Value::Bytes(bytes(j)),
        Ty::Str(_) => Value::Str(s(j).to_string()),
        Ty::List(t, _) | Ty::Set(t, _) => Value::List(j.as_array().unwrap().iter().map(|x| to_value(t, x)).collect()),
        Ty::Opt(t) => {
            if j.is_null() {
                records::registry().zero(t)
            } else {
                to_value(t, j)
            }
        }
        Ty::Struct(name) => Value::Struct(fields(records::registry().fields(name).unwrap(), j)),
    }
}

fn fields(f: &[(&'static str, Ty)], j: &Json) -> Vec<Value> {
    f.iter().map(|(name, t)| to_value(t, &j[*name])).collect()
}

#[test]
fn covers_every_part_of_section_4() {
    // Each key of section "4" has a test here.
    let read = [
        "families",
        "reservedFamilies",
        "records",
        "trees",
        "proofs",
        "proofRefusals",
        "proofContext",
        "queue",
        "anchor",
        "randao",
    ];
    for k in section_4().as_object().unwrap().keys() {
        assert!(read.contains(&k.as_str()), "section 4 has {k}, which no test reads");
    }
}

/// Every family the spec defines, this crate's to the field:
/// section 8's ValidatorAuth too, its incident fields now Incident's (7.2);
/// at draft B the switch's CurrencySwitch (3.6) and AwardDelivery's mode
/// alone, its claimable a Balance of holder kind 27 (1.13);
/// (move 2) 8.5's staged evidence, ForeignKey, EvidencePart, StagedAt and
/// StagedScan, 0x0C1D-0x0C20, out of the reserved ranges;
/// (move 4) 7.5's SettleRange, DaySplits, OffRosterAt, OffRosterAccount
/// and OffRosterWalk, 0x091B-0x091F, SettleCursor's three ends and
/// CurrencySwitch's offAccounts; rule version 2's AuthSource,
/// 0x0C24; 7.4's linear vesting's VestEntries and
/// ForfeitEntries (D181), 0x0920 and 0x0921, each a `list<VestEntry><=90`.
/// Rule version 6's families (P61 1.14), in 4.3's vectors since the pin
/// at the reference.
const ROW_6: [u16; 9] = [0x0114, 0x0115, 0x0116, 0x0117, 0x0118, 0x0119, 0x0120, 0x0121, 0x0122];

/// Rule version 7's families (P61 1.15, 1.16), which 4.8's vectors at this
/// crate's pin don't list yet: groups, waves, roles, moderation, the waves
/// import, the decisions half's 18, and RaterCount.
/// The pTDH row's fifteen (P65 section 3), 0x0810-0x081E, which the pin
/// predates too.
const PTDH: [u16; 15] = [
    0x0810, 0x0811, 0x0812, 0x0813, 0x0814, 0x0815, 0x0816, 0x0817, 0x0818, 0x0819, 0x081A, 0x081B, 0x081C, 0x081D,
    0x081E,
];

/// The identity control rule's two (rule version 11), 0x011D and 0x011E,
/// proposed numbers the pin predates.
const CONTROL: [u16; 2] = [0x011D, 0x011E];

/// Shared account rule changes by proposal (rule version 15, proposed):
/// ProposalAction and ApprovalKeys, 0x013A and 0x013B, which the pin
/// predates.
const PROPOSAL_ACTIONS: [u16; 2] = [0x013A, 0x013B];

/// The AI row's three (P61 1.17, 4.3), Provider, ServingKey and
/// ServingKeyOwner: the pin's text has them, and its reference's vectors,
/// which predate the row, keep 6529 AI's range whole.
const AI: [u16; 3] = [0x1202, 0x1203, 0x1211];
/// The model list's ModelEntry (6529 AI's part A), not at the pin.
const MODELS: [u16; 1] = [0x1201];
/// 6529 AI's paid channels' family (rule version 15, proposed), Channel,
/// not at the pin.
const CHANNELS: [u16; 4] = [0x1204, 0x1212, 0x1213, 0x1214];
/// Founder-run champions' Champion, ChampionStore, ChampionAt and
/// ChampionScan (rule version 17, proposed), not at the pin.
const CHAMPIONS: [u16; 4] = [0x1401, 0x1423, 0x1425, 0x1426];
/// Champion key creation's ChampionRelease, ChampionTermKey and
/// ChampionListLast (rule version 18, proposed), which the pin's section 4
/// vectors predate.
const CHAMPION_KEYS: [u16; 3] = [0x1427, 0x1428, 0x1429];
/// The pinned section 4 vectors predate Curation, CurationEntry and
/// the proposed CurationPost for public posts (P61).
const CURATIONS: [u16; 3] = [0x0504, 0x0505, 0x050E];
/// Messaging devices' MlsDevice, P31's 0x0205 (rule version 18, proposed),
/// which the pin's section 4 vectors predate.
const DEVICES: [u16; 1] = [0x0205];
/// The decision export's DecisionExport and DecisionExportHead (P61
/// "Decision export", rule version 18, proposed), which the pin's section 4
/// vectors predate.
const DECISION_EXPORT: [u16; 2] = [0x0615, 0x0616];

/// Rule version 12's ValidatorSeat (the identity's validator seat), 0x0134,
/// a proposed number the pin predates.
const SEAT: [u16; 2] = [0x0134, 0x0C27];

/// Rule version 8's HandleClaimAt (P61's handle limits), which the spec
/// keeps out of vectors.json as it does the waves families: vectors-rv8.json
/// carries it.
const ROW_8: [u16; 1] = [0x0132];
/// Escrow's one (P61 "Escrow: rule version 11"), P31's 0x0B01, which the
/// pin predates too.
const ESCROW: [u16; 1] = [0x0B01];
/// The fee sponsors' two (P61 "Fee sponsors: rule version 11"), P31's
/// 0x0A01 and 0x0A02: the pin lists them in 4.3's families, with
/// no record or size vector yet.
const SPONSOR: [u16; 2] = [0x0A01, 0x0A02];
/// Rule version 13's families (P61 "Ethereum input", "Reading Ethereum by
/// proof"), which the pinned section-4 vectors predate: vectors-eth.json
/// writes their records (chain-exec's tests/eth_proof_vectors.rs).
const ETH: [u16; 11] = [0x0E01, 0x0E05, 0x0E07, 0x0E08, 0x0E09, 0x0E0A, 0x0E0C, 0x0E0D, 0x0E0E, 0x0E0F, 0x0E10];

/// The families that open at rule version 18 (P61 1.24 "Listed contracts on
/// the Ethereum input", 1.25 "Outbox", 1.26 "Bridge"), which the pinned
/// section-4 vectors predate: vectors-bridge.json writes their records
/// (chain-exec's tests/bridge_vectors.rs).
const BRIDGE_FAMILIES: [u16; 11] =
    [0x0E06, 0x0E0B, 0x0E11, 0x0F01, 0x0F03, 0x0F05, 0x1601, 0x1602, 0x1603, 0x1605, 0x1606];

/// The decision export's and the delivery jobs' ResultExport and EntryJobs
/// (P61 1.31, rule version 18, proposed), P31's DeliveryJob, 0x0B02, with
/// P61's layout, and the switch's SwitchJobs, 0x0925 (proposed), which the
/// pinned section-4 vectors predate.
const DELIVERY_FAMILIES: [u16; 4] = [0x0F08, 0x0F09, 0x0B02, 0x0925];

/// Rule version 9's EverydaySpend (proposed, DESIGN B4, spec lane A's
/// 0x0131), which the pin predates.
const RV9: [u16; 1] = [chain_state::keys::EVERYDAY_SPEND_FAMILY];

/// Delayed large payments' HeldPayments, MoneySpend and PendingStarters
/// (P61, rule version 17, proposed), which the pin predates.
const HOLDS: [u16; 3] = [
    chain_state::keys::HELD_PAYMENTS_FAMILY,
    chain_state::keys::MONEY_SPEND_FAMILY,
    chain_state::keys::PENDING_STARTERS_FAMILY,
];

/// Rule version 17's CoSpend (proposed, P61 "Co-signing through a wallet's
/// own rules", 0x0139), which the pin predates.
const RV17: [u16; 1] = [chain_state::keys::CO_SPEND_FAMILY];

/// Rule version 18's EthApprovalProven (proposed, P61 "6529 Approvals v2 on
/// Ethereum", 0x0129), which the pin predates.
const RV18: [u16; 1] = [chain_state::keys::ETH_APPROVAL_PROVEN_FAMILY];

/// Rule version 19's WalletDelegate and PendingTerms (proposed, P61 "A
/// contract wallet's delegate: rule version 19", 0x012A and 0x0138), which the pin predates.
const RV19: [u16; 2] = [chain_state::keys::WALLET_DELEGATE_FAMILY, chain_state::keys::PENDING_TERMS_FAMILY];

/// The identity extras' HandleTakeBack (P61, E15), which
/// vectors-rv9-identity.json's logs write and vectors.json leaves out.
const EXTRAS: [u16; 1] = [0x0133];

/// P31's Statement, 0x0106, for the profile statements (D192), which the
/// pin's section 4 does not list yet.
const STATEMENTS: [u16; 1] = [0x0106];

/// The identity merges' queue, MergeDueAt and MergeDueQueue (P61, rule
/// version 10), which the pin's section 4 does not list yet.
const MERGES: [u16; 2] = [0x011B, 0x011C];

/// Rule version 12's created assets' AssetMeta (catalogue F.1), and rule
/// version 19's pools' five (P61 "Pools", proposed), which the pin
/// predates.
const ASSET_FAMILIES: [u16; 6] = [0x1701, 0x1801, 0x1802, 0x1803, 0x1804, 0x1805];

/// Rule version 12's 6529 NFT (catalogue NF1.2), which the pin predates.
const NFT_FAMILIES: [u16; 11] =
    [0x1702, 0x1703, 0x1704, 0x1710, 0x1711, 0x1712, 0x1713, 0x1714, 0x1715, 0x1716, 0x1717];

/// Rule version 14's market (catalogue NF2.2 and the held fill), which the
/// pin predates.
const MARKET_FAMILIES: [u16; 5] = [0x1705, 0x1706, 0x1729, 0x172A, 0x172B];

/// Rule version 18's content changes (P61 "6529 NFT content changes: rule
/// version 18", proposed numbers): Standing, ContentVersion,
/// HoldingVersion and Care, which the pin predates.
const CONTENT_FAMILIES: [u16; 4] = [0x171A, 0x1736, 0x1737, 0x1739];

/// Rule version 13's MarkClean (P61 7.5, proposed),
/// which the pin's section 4 does not list yet.
const RV13_MARKS: [u16; 1] = [0x0928];

/// Rule version 13's HandleFixImport (P61 "Handle corrections: rule
/// version 13", proposed), which the pin's section 4
/// does not list.
const RV13_HANDLE_FIX: [u16; 1] = [chain_state::keys::HANDLE_FIX_IMPORT_FAMILY];

/// Private groups' KeyEpoch, PrivateGroup and ProposalEntry (P31's
/// families with P61's layouts) and its new WaveGroup and GroupMark, which
/// the pin predates.
const PRIVATE_GROUPS: [u16; 5] = [0x0503, 0x0509, 0x050A, 0x050C, 0x050D];

/// Rule version 17's submission edits: EntryEditedTo, which the pinned
/// section-4 vectors predate.
const EDITS: [u16; 1] = [0x0617];

/// Rule version 19's network account and Main Stage: NetworkVotes and
/// MainStage, 0x013D and 0x0F06, which the pinned section-4 vectors predate.
// Families added after the Section 4 example vectors, with their maximum CE value lengths.
const JOINT_FAMILIES: [(u16, usize); 56] = [
    (0x0903, 112),
    (0x0B03, 157),
    (0x0B04, 205),
    (0x0B10, 2391),
    (0x0B11, 75),
    (0x0B12, 6),
    (0x0B13, 466),
    (0x0B14, 63),
    (0x0B15, 1036),
    (0x0B16, 72),
    (0x0B17, 12),
    (0x0B18, 36),
    (0x0B19, 21),
    (0x0B1A, 20),
    (0x0B1B, 350),
    (0x1722, 1160),
    (0x1730, 123),
    (0x1731, 3080),
    (0x1738, 12),
    (0x1770, 36),
    (0x1724, 8),
    (0x1740, 167),
    (0x1741, 692),
    (0x1742, 1033),
    (0x1749, 5),
    (0x174A, 1042),
    (0x1767, 1142),
    (0x1768, 190),
    (0x1769, 92),
    (0x1205, 141),
    (0x1215, 2158),
    (0x1216, 547),
    (0x1217, 38),
    (0x1218, 38),
    (0x1219, 2027),
    (0x121A, 28),
    (0x1243, 528),
    (0x1404, 18),
    (0x140B, 18),
    (0x140C, 18),
    (0x140F, 2248),
    (0x142A, 36),
    (0x1745, 2203),
    (0x1746, 936),
    (0x1747, 536),
    (0x1732, 673),
    (0x1735, 3098),
    (0x173A, 230),
    (0x173B, 2259),
    (0x173C, 2120),
    (0x173D, 40),
    (0x173E, 49),
    (0x173F, 36),
    (0x1B4D, 84),
    (0x1B4E, 12),
    (0x1B4F, 36),
];

const NETWORK: [u16; 2] = [0x013D, 0x0F06];

/// The one-way instruction came after the section 4 vectors. Its fixed
/// key and twelve fields have an independent example below.
const OUTBOUND: [u16; 1] = [0x1608];
const HANDOVER: [u16; 1] = [0x0C29];

const ROW_7: [u16; 27] = [
    0x0401, 0x0402, 0x0403, 0x0404, 0x0501, 0x0502, 0x0506, 0x050B, 0x0601, 0x0602, 0x0603, 0x0604, 0x0605, 0x0607,
    0x0609, 0x060A, 0x060B, 0x060C, 0x060D, 0x060E, 0x060F, 0x0610, 0x0611, 0x0612, 0x0613, 0x0614, 0x070A,
];

#[test]
fn the_family_registry() {
    let v = section_4();
    let theirs: Vec<&Json> = v["families"].as_array().unwrap().iter().collect();
    assert_eq!(
        theirs.len(),
        88 + ROW_6.len() + SPONSOR.len(),
        "4.3's families: the draft's, row 6's nine and the fee sponsors' two"
    );
    // Rule version 5's pending families come with the spec-reference
    // lane's vectors; until then they are this crate's alone, as are rule
    // version 7's (P61 1.15, 1.16, not at the pin). Row 6's are the pin's,
    // each checked field by field below.
    assert_eq!(
        theirs.len()
            + RV5_PENDING.len()
            + ROW_7.len()
            + PTDH.len()
            + ROW_8.len()
            + RV9.len()
            + HOLDS.len()
            + RV17.len()
            + RV18.len()
            + RV19.len()
            + EXTRAS.len()
            + STATEMENTS.len()
            + MERGES.len()
            + AI.len()
            + MODELS.len()
            + CHANNELS.len()
            + CHAMPIONS.len()
            + CHAMPION_KEYS.len()
            + CURATIONS.len()
            + DEVICES.len()
            + DECISION_EXPORT.len()
            + ESCROW.len()
            + CONTROL.len()
            + ASSET_FAMILIES.len()
            + NFT_FAMILIES.len()
            + MARKET_FAMILIES.len()
            + CONTENT_FAMILIES.len()
            + SEAT.len()
            + RV13_MARKS.len()
            + RV13_HANDLE_FIX.len()
            + ETH.len()
            + BRIDGE_FAMILIES.len()
            + DELIVERY_FAMILIES.len()
            + PROPOSAL_ACTIONS.len()
            + PRIVATE_GROUPS.len()
            + EDITS.len()
            + JOINT_FAMILIES.len()
            + NETWORK.len()
            + OUTBOUND.len()
            + HANDOVER.len(),
        families().len()
    );
    for (id, _) in JOINT_FAMILIES {
        assert!(records::family(id).is_ok());
        assert!(!theirs.iter().any(|f| f["id"].as_u64() == Some(u64::from(id))));
    }
    for id in ROW_6 {
        assert!(theirs.iter().any(|f| f["id"].as_u64() == Some(u64::from(id))), "0x{id:04X} in the pin");
    }
    for id in RV5_PENDING {
        assert!(!theirs.iter().any(|f| f["id"].as_u64() == Some(u64::from(id))), "0x{id:04X} is in the pin now");
        assert!(records::family(id).is_ok(), "0x{id:04X}");
    }
    assert!(ROW_6
        .iter()
        .chain(&ROW_7)
        .chain(&PTDH)
        .chain(&EXTRAS)
        .chain(&STATEMENTS)
        .chain(&AI)
        .chain(&MODELS)
        .chain(&ESCROW)
        .chain(&SPONSOR)
        .chain(&ASSET_FAMILIES)
        .chain(&NFT_FAMILIES)
        .chain(&MARKET_FAMILIES)
        .chain(&BRIDGE_FAMILIES)
        .chain(&PRIVATE_GROUPS)
        .chain(&EDITS)
        .chain(&NETWORK)
        .chain(&OUTBOUND)
        .chain(&HANDOVER)
        .all(|id| records::family(*id).is_ok()));
    for id in STATEMENTS.iter().chain(&MERGES).chain(&RV13_MARKS).chain(&RV13_HANDLE_FIX) {
        assert!(!theirs.iter().any(|f| f["id"].as_u64() == Some(u64::from(*id))), "0x{id:04X} is in the pin now");
        assert!(records::family(*id).is_ok(), "0x{id:04X}");
    }
    for id in AI.iter().chain(&MODELS).copied() {
        assert!(!theirs.iter().any(|f| f["id"].as_u64() == Some(u64::from(id))), "0x{id:04X} is in the pin now");
    }
    let post = records::family(0x050E).unwrap();
    assert_eq!((post.name, post.class), ("CurationPost", RootClass::App));
    let proposed =
        CHAMPION_KEYS.into_iter().chain(CURATIONS).chain(DEVICES).chain(DECISION_EXPORT).chain(DELIVERY_FAMILIES);
    for id in CHAMPIONS.into_iter().chain(proposed).chain(CONTENT_FAMILIES) {
        assert!(!theirs.iter().any(|f| f["id"].as_u64() == Some(u64::from(id))), "0x{id:04X} is in the pin now");
        assert!(records::family(id).is_ok(), "0x{id:04X}");
    }
    let linear: Vec<(u64, &str)> = theirs
        .iter()
        .filter(|f| (0x0920..=0x0921).contains(&f["id"].as_u64().unwrap()))
        .map(|f| (f["id"].as_u64().unwrap(), s(&f["name"])))
        .collect();
    assert_eq!(linear, [(0x0920, "VestEntries"), (0x0921, "ForfeitEntries")]);
    let staged: Vec<(u64, &str)> = theirs
        .iter()
        .filter(|f| (0x0C1D..=0x0C20).contains(&f["id"].as_u64().unwrap()))
        .map(|f| (f["id"].as_u64().unwrap(), s(&f["name"])))
        .collect();
    assert_eq!(
        staged,
        [(0x0C1D, "ForeignKey"), (0x0C1E, "EvidencePart"), (0x0C1F, "StagedAt"), (0x0C20, "StagedScan")]
    );
    let walk: Vec<(u64, &str)> = theirs
        .iter()
        .filter(|f| (0x091B..=0x091F).contains(&f["id"].as_u64().unwrap()))
        .map(|f| (f["id"].as_u64().unwrap(), s(&f["name"])))
        .collect();
    assert_eq!(
        walk,
        [
            (0x091B, "SettleRange"),
            (0x091C, "DaySplits"),
            (0x091D, "OffRosterAt"),
            (0x091E, "OffRosterAccount"),
            (0x091F, "OffRosterWalk")
        ]
    );
    for f in theirs {
        let id = f["id"].as_u64().unwrap() as u16;
        let d = records::family(id).unwrap();
        assert_eq!(f["name"].as_str(), Some(d.name));
        let tree = match d.class {
            RootClass::App => "app",
            RootClass::Registration => "registration",
        };
        assert_eq!(f["tree"].as_str(), Some(tree), "{}", d.name);
        for (theirs, mine) in [(&f["key"], d.key_fields()), (&f["value"], d.value_fields())] {
            let theirs: Vec<(String, String)> = theirs
                .as_array()
                .unwrap()
                .iter()
                .map(|x| (s(&x["name"]).to_string(), s(&x["type"]).to_string()))
                .collect();
            let mine: Vec<(String, String)> = mine.iter().map(|(n, t)| (n.to_string(), type_name(t))).collect();
            assert_eq!(theirs, mine, "{}", d.name);
        }
    }
    // The spec's three, this crate's too: section 7's range taken by
    // CurrencySwitch and move 4, the staged evidence's by move 2.
    // The vectors' 6529 AI range is this crate's two around the AI row's
    // families, the model list's and the paid channels' (4.3 at the pin:
    // 0x1201, 0x1204-0x1210 and 0x1212-0x127F, less the model list's 0x1201
    // and channels 0x1204, 0x1212-0x1214, Anchor 0x1205 and payment records 0x1215-0x121A).
    let reserved = v["reservedFamilies"].as_object().unwrap();
    assert_eq!(reserved.len(), 3, "section 7's range taken");
    let ai_name = "6529 AI (section 9)";
    let ai: Vec<(u16, u16)> =
        records::RESERVED.iter().filter(|(n, ..)| *n == ai_name).map(|(_, lo, hi)| (*lo, *hi)).collect();
    assert_eq!(ai, [(0x1206, 0x1210), (0x121B, 0x1242), (0x1244, 0x127F)]);
    assert_eq!(reserved[ai_name], serde_json::json!([0x1201, 0x127F]));
    let mut group: Vec<u16> = ai
        .iter()
        .flat_map(|(lo, hi)| *lo..=*hi)
        .chain(AI)
        .chain(MODELS)
        .chain(CHANNELS)
        .chain([0x1205])
        .chain(0x1215..=0x121A)
        .chain([0x1243])
        .collect();
    group.sort_unstable();
    assert_eq!(group, (0x1201..=0x127F).collect::<Vec<u16>>(), "the range less the AI row's and the list's, and those");
    assert_eq!(reserved.len() + ai.len() - 1, records::RESERVED.len());
    for (name, lo, hi) in records::RESERVED.iter().filter(|(n, ..)| *n != ai_name) {
        assert_eq!(reserved[*name], serde_json::json!([lo, hi]), "{name}");
    }
}

/// Each family's example: key and value fields to bytes and back, path and
/// leaf.
#[test]
fn one_record_of_each_family() {
    let v = section_4();
    let recs: Vec<&Json> = v["records"].as_array().unwrap().iter().collect();
    // One per family since draft H, AwardDelivery (1.13) among them,
    // section 8's since draft I, and CurrencySwitch (3.6) since draft B.
    // At draft J AccountKeys has one and LapseSweep none,
    // LapseBits none either, none of staged evidence's four, and
    // at draft D move 4's five have one each (4.8's 79 of the 85); at
    // draft E AuthSource none (79 of 86); VestEntries and
    // ForfeitEntries none (79 of 88).
    let none = [
        "LapseSweep",
        "LapseBits",
        "ForeignKey",
        "EvidencePart",
        "StagedAt",
        "StagedScan",
        "AuthSource",
        "VestEntries",
        "ForfeitEntries",
    ];
    let not_pinned = RV5_PENDING.len()
        + ROW_6.len()
        + ROW_7.len()
        + PTDH.len()
        + ROW_8.len()
        + RV9.len()
        + HOLDS.len()
        + RV17.len()
        + RV18.len()
        + RV19.len()
        + EXTRAS.len()
        + STATEMENTS.len()
        + MERGES.len()
        + AI.len()
        + MODELS.len()
        + CHANNELS.len()
        + CHAMPIONS.len()
        + CHAMPION_KEYS.len()
        + CURATIONS.len()
        + DEVICES.len()
        + DECISION_EXPORT.len()
        + ESCROW.len()
        + SPONSOR.len()
        + CONTROL.len()
        + ASSET_FAMILIES.len()
        + NFT_FAMILIES.len()
        + MARKET_FAMILIES.len()
        + CONTENT_FAMILIES.len()
        + SEAT.len()
        + RV13_MARKS.len()
        + RV13_HANDLE_FIX.len()
        + ETH.len()
        + BRIDGE_FAMILIES.len()
        + DELIVERY_FAMILIES.len()
        + PROPOSAL_ACTIONS.len()
        + PRIVATE_GROUPS.len()
        + EDITS.len()
        + JOINT_FAMILIES.len()
        + NETWORK.len()
        + OUTBOUND.len()
        + HANDOVER.len();
    assert_eq!(recs.len(), families().len() - none.len() - not_pinned);
    assert!(!recs.iter().any(|r| none.contains(&s(&r["family"]))));
    for r in recs {
        let d = families().iter().find(|d| d.name == s(&r["family"])).unwrap();
        let key = fields(d.key_fields(), &r["key"]);
        let value = fields(d.value_fields(), &r["value"]);
        let k = encode_key(d.id, key.clone()).unwrap();
        let val = encode_value(d.id, value.clone()).unwrap();
        assert_eq!(k, bytes(&r["stateKey"]), "{}", d.name);
        assert_eq!(val, bytes(&r["valueBytes"]), "{}", d.name);
        assert_eq!(decode_key(&k), Ok((d.id, key)), "{}", d.name);
        assert_eq!(decode_value(d.id, &val), Ok(value), "{}", d.name);
        assert_eq!(path_of(&k), b32(&r["path"]), "{}", d.name);
        assert_eq!(chain_state::tree::leaf_hash(&path_of(&k), &keccak256(&val)), b32(&r["leaf"]), "{}", d.name);
    }
}

#[test]
fn store_and_loan_records_keep_their_exact_keys_and_values() {
    use chain_state::keys;
    use Value::{Bytes, Uint};

    let hold = [0x11; 32];
    let owner = [0x22; 32];
    let store_id = [0x33; 32];
    let work = [0x44; 32];
    let mut pending_key = vec![0x1b, 0x4e];
    pending_key.extend(work);
    pending_key.push(7);
    pending_key.extend(owner);
    let mut prior_key = vec![0x1b, 0x4f];
    prior_key.extend(hold);
    prior_key.extend(2_u32.to_be_bytes());
    assert_eq!(keys::pending_transfer_quantity(&work, 7, &owner), pending_key);
    assert_eq!(keys::loan_prior_owner(&hold, 2), prior_key);

    let mut store = vec![0x0b, 0x1b, 0, 1];
    store.extend([1; 32]);
    store.extend([2; 32]);
    store.extend([3; 32]);
    store.extend([4; 154]);
    store.extend([5; 96]);
    let mut clock = vec![0x1b, 0x4d, 0, 1];
    clock.extend(300_u64.to_be_bytes());
    clock.extend(400_u64.to_be_bytes());
    clock.extend([6; 32]);
    clock.extend(owner);
    let mut quantity = vec![0x1b, 0x4e, 0, 1];
    quantity.extend(500_u64.to_be_bytes());
    let mut prior = vec![0x1b, 0x4f, 0, 1];
    prior.extend(owner);

    for (key, key_len, name, mut raw, fields) in [
        (
            keys::st_store_create_receipt(&store_id),
            34,
            "StoreCreateReceipt",
            store,
            vec![Bytes(vec![1; 32]), Bytes(vec![2; 32]), Bytes(vec![3; 32]), Bytes(vec![4; 154]), Bytes(vec![5; 96])],
        ),
        (
            keys::loan_clock(&hold),
            34,
            "LoanClock",
            clock,
            vec![Uint(300), Uint(400), Bytes(vec![6; 32]), Bytes(owner.to_vec())],
        ),
        (pending_key, 67, "PendingTransferQuantity", quantity, vec![Uint(500)]),
        (prior_key, 38, "LoanPriorOwner", prior, vec![Bytes(owner.to_vec())]),
    ] {
        let (id, key_fields) = decode_key(&key).unwrap();
        let def = records::family(id).unwrap();
        assert_eq!((def.name, def.class, key.len()), (name, RootClass::App, key_len));
        assert_eq!(encode_key(id, key_fields).unwrap(), key);
        assert!(decode_key(&key[..key_len - 1]).is_err());
        assert_eq!(records::decode_value_at(&key, &raw).unwrap(), fields);
        assert_eq!(encode_value(id, fields).unwrap(), raw);
        assert!(decode_value(id, &raw[..raw.len() - 1]).is_err());
        raw.push(0);
        assert!(decode_value(id, &raw).is_err());
        raw.pop();
        raw[3] = 2;
        assert!(decode_value(id, &raw).is_err());
    }
}

#[test]
fn the_roster_handover_binds_both_lists_in_order() {
    let id = HANDOVER[0];
    let d = records::family(id).unwrap();
    assert_eq!((d.name, d.class), ("RosterHandover", RootClass::Registration));
    let pin = section_4();
    assert!(!pin["families"].as_array().unwrap().iter().any(|f| f["id"].as_u64() == Some(u64::from(id))));
    let day = 20_747_u32;
    let key = vec![Value::Uint(day.into())];
    let mut raw_key = vec![0x0c, 0x29];
    raw_key.extend(day.to_be_bytes());
    assert_eq!(encode_key(id, key.clone()).unwrap(), raw_key);
    assert_eq!(decode_key(&raw_key), Ok((id, key)));

    let mut wire = vec![0x0c, 0x29, 0, 2];
    wire.extend([1; 32]);
    wire.extend(2880_u64.to_be_bytes());
    wire.extend(day.to_be_bytes());
    wire.extend([2; 32]);
    wire.extend([3; 32]);
    wire.extend(20_u32.to_be_bytes());
    wire.extend(1_u16.to_be_bytes());
    wire.extend(6_u32.to_be_bytes());
    for weight in [126_u64, 78, 10] {
        wire.extend(weight.to_be_bytes());
    }
    wire.push(1);
    wire.extend([4; 32]);
    wire.extend([5; 32]);
    assert_eq!((raw_key.len(), wire.len()), (6, 211));
    let fields = records::decode_value_at(&raw_key, &wire).unwrap();
    assert_eq!(records::field(id, &fields, "membersHash").unwrap(), &Value::Bytes(vec![4; 32]));
    assert_eq!(records::field(id, &fields, "weightsHash").unwrap(), &Value::Bytes(vec![5; 32]));
    assert_eq!(encode_value(id, fields).unwrap(), wire);
    assert!(decode_value(id, &wire[..210]).is_err());
    wire.push(0);
    assert!(decode_value(id, &wire).is_err());
    wire.pop();
    wire[3] = 1;
    assert!(decode_value(id, &wire).is_err());
}

#[test]
fn an_outbound_record_has_one_event_key_and_twelve_fields() {
    let id = OUTBOUND[0];
    let d = records::family(id).unwrap();
    assert_eq!((d.name, d.class), ("OutboundAuthorization", RootClass::App));
    let pin = section_4();
    assert!(!pin["families"].as_array().unwrap().iter().any(|f| f["id"].as_u64() == Some(u64::from(id))));
    let key = vec![Value::Bytes(vec![0x51; 32])];
    let mut raw_key = vec![0x16, 0x08];
    raw_key.extend([0x51; 32]);
    assert_eq!(encode_key(id, key.clone()).unwrap(), raw_key);
    assert_eq!(decode_key(&raw_key), Ok((id, key)));

    let mut fields = Vec::new();
    let mut wire = vec![0x16, 0x08, 0, 1];
    for tag in 1..=5 {
        fields.push(Value::Bytes(vec![tag; 32]));
        wire.extend([tag; 32]);
    }
    fields.push(Value::Uint(31337));
    wire.extend(31337_u64.to_be_bytes());
    fields.push(Value::Bytes(vec![6; 20]));
    wire.extend([6; 20]);
    for tag in [7, 8] {
        fields.push(Value::Bytes(vec![tag; 32]));
        wire.extend([tag; 32]);
    }
    for ms in [1_769_475_600_123_u64, 1_769_475_600_999, 1_769_734_800_001] {
        fields.push(Value::Uint(u128::from(ms)));
        wire.extend(ms.to_be_bytes());
    }
    assert_eq!((raw_key.len(), wire.len()), (34, 280));
    assert_eq!(encode_value(id, fields.clone()).unwrap(), wire);
    assert_eq!(decode_value(id, &wire), Ok(fields));
    assert!(decode_value(id, &wire[..279]).is_err());
    wire.push(0);
    assert!(decode_value(id, &wire).is_err());
}

/// The decision export's two families (P61 "Decision export", rule version
/// 18; the draft rules :13113-13130): their names and
/// tree, and their sizes by 4.1 (the key with its family, the value with
/// its four header bytes, and 64), DecisionExport 38 + 36 + 64 = 138 and
/// DecisionExportHead 34 + 8 + 64 = 106.
#[test]
fn the_decision_exports_families() {
    use chain_state::keys::{self, family};
    let d = [7u8; 32];
    let settings = vec![Value::Bytes(vec![0x5a; 20]), Value::Uint(3_600), Value::Uint(604_800), Value::Uint(1)];
    let (k, v) = (keys::decision_export(&d, 1), encode_value(family::DECISION_EXPORT, settings).unwrap());
    assert_eq!((k.len(), v.len(), k.len() + v.len() + 64), (38, 36, 138));
    let (k, v) =
        (keys::decision_export_head(&d), encode_value(family::DECISION_EXPORT_HEAD, vec![Value::Uint(1)]).unwrap());
    assert_eq!((k.len(), v.len(), k.len() + v.len() + 64), (34, 8, 106));
    for (id, name) in
        [(family::DECISION_EXPORT, "DecisionExport"), (family::DECISION_EXPORT_HEAD, "DecisionExportHead")]
    {
        let f = records::family(id).unwrap();
        assert_eq!((f.name, f.class), (name, RootClass::App), "0x{id:04X}");
    }
}

#[test]
fn an_approvers_state_bytes() {
    // CHAIN-SPEC 1.12 (section 1's proposal vectors): one counted approver
    // writes two Approval records, by principal and by cluster, and one
    // ApprovalAt, each 5.4's size (stateKey + value + 64).
    use chain_state::keys::{self, family};
    let want = spec()["1"]["shared"]["proposal"]["approverStateBytes"].as_u64().unwrap();
    let id = [7u8; 32];
    let size = |k: Vec<u8>, f: u16, v: Vec<Value>| k.len() + encode_value(f, v).unwrap().len() + 64;
    let n = size(keys::approval(&id, keys::APPROVER_PRINCIPAL, &id), family::APPROVAL, vec![])
        + size(keys::approval(&id, keys::APPROVER_CLUSTER, &id), family::APPROVAL, vec![])
        + size(
            keys::approval_at(&id, 0),
            family::APPROVAL_AT,
            vec![Value::Bytes(id.to_vec()), Value::Bytes(id.to_vec())],
        );
    assert_eq!(n as u64, want);
}

#[test]
fn an_identitys_policy_record() {
    // CHAIN-SPEC 1.9 (section 1's identity-policy vectors): an identity's
    // policy sits in AccountPolicy under its principal id, as a shared
    // account's does: the flat policy, no pending change, seq 0.
    use chain_state::keys::{self, family};
    let x = &spec()["1"]["shared"]["identityPolicy"];
    let rec = &x["records"][0];
    let key = keys::account_policy(&b32(&x["identity"]));
    assert_eq!(key, bytes(&rec["stateKey"]));
    let d = records::family(family::ACCOUNT_POLICY).unwrap();
    assert_eq!(d.name, "AccountPolicy");
    let policy = to_value(&Ty::Struct("Policy"), &x["policy"]);
    let none = records::registry().zero(&Ty::Struct("PendingPolicy"));
    let value = vec![policy, none, Value::Uint(0)];
    assert_eq!(encode_value(family::ACCOUNT_POLICY, value).unwrap(), bytes(&rec["valueBytes"]));
}

#[test]
fn the_largest_values() {
    // CHAIN-SPEC 4.1 (section 1's `valueBounds`): AccountPolicy with a
    // 2,000-byte policy in force and the same one pending, 4,022 bytes, and
    // PayoutRoute with both lists at 58 recipients, 4,076 bytes. A route
    // of 59 would be 4,146 bytes, past any value's 4,096.
    use chain_state::keys::family;
    let x = &spec()["1"]["shared"]["valueBounds"];
    assert_eq!(x["valueMaxBytes"].as_u64(), Some(records::MAX_VALUE as u64));
    let ap = &x["accountPolicy"];
    let d = records::family(family::ACCOUNT_POLICY).unwrap();
    let value = encode_value(d.id, fields(d.value_fields(), &ap["record"])).unwrap();
    assert_eq!(value, bytes(&ap["valueBytes"]));
    assert_eq!(value.len() as u64, ap["length"].as_u64().unwrap());
    // The reference's routes: k ADDRESS recipients of 1 bp, the first
    // holding the rest of the 10,000.
    let route = |k: usize| {
        let r = |i: usize| {
            let id = chain_tx::hash::address_word(&[i as u8 + 1; 20]);
            let bps = if i == 0 { 10_001 - k as u128 } else { 1 };
            Value::Struct(vec![Value::Uint(2), Value::Bytes(id.to_vec()), Value::Uint(bps)])
        };
        Value::List((0..k).map(r).collect())
    };
    let n = x["maxPayoutRecipients"].as_u64().unwrap() as usize;
    let full = encode_value(family::PAYOUT_ROUTE, vec![route(n), route(n), Value::Uint(u32::MAX.into())]).unwrap();
    assert_eq!(full, bytes(&x["payoutRoute"]["valueBytes"]));
    assert_eq!(full.len() as u64, x["payoutRoute"]["length"].as_u64().unwrap());
    let over = encode_value(family::PAYOUT_ROUTE, vec![route(n + 1), route(n + 1), Value::Uint(0)]);
    assert_eq!(over, Err(records::RecordError::TooLong), "{} bytes", x["payoutRouteOver"]["length"]);
}

/// A largest value of type `t` by its CE maxima: every list and set full,
/// every bytes and string at its bound, every optional present. `k` keeps a
/// list's or set's items apart and ascending, as a set's must be; integers
/// are fixed width, so their values change no size.
fn largest(t: &Ty, k: u32) -> Value {
    let filled = |n: usize| {
        let mut b = vec![0xFF; n];
        let take = n.min(4);
        b[n - take..].copy_from_slice(&(k + 1).to_be_bytes()[4 - take..]);
        b
    };
    match t {
        Ty::Uint(_) => Value::Uint(u128::from(k) + 1),
        Ty::Int(_) => Value::Int(i128::from(k) + 1),
        Ty::Bool => Value::Bool(true),
        Ty::Address => Value::Bytes(filled(20)),
        Ty::BytesN(n) => Value::Bytes(filled(usize::from(*n))),
        Ty::Bytes(m) => Value::Bytes(filled(*m as usize)),
        Ty::Str(m) => {
            let m = *m as usize;
            let digits = format!("{k:010}");
            Value::Str("z".repeat(m.saturating_sub(10)) + &digits[10 - m.min(10)..])
        }
        Ty::List(t, m) | Ty::Set(t, m) => Value::List((0..*m).map(|i| largest(t, i)).collect()),
        Ty::Opt(t) => largest(t, k),
        Ty::Struct(name) => {
            Value::Struct(records::registry().fields(name).unwrap().iter().map(|(_, t)| largest(t, k)).collect())
        }
    }
}

/// 4.1's largest values by family (section 8's `valueSizes`, the network
/// draft C): by their CE maxima Participation's, FaultDay's and
/// LapseBits' 4,008, 4,017 and 4,008, EvidencePart's 4,096 (its 4,080
/// bytes of data, 8.5), AccountKeys' 3,532, and every other family's at
/// most 742, Capability's. AccountPolicy and PayoutRoute alone pass 4,096
/// by their CE maxima; other rules bound them (`the_largest_values`).
#[test]
fn every_familys_largest_value() {
    let sizes = &spec()["8"]["valueSizes"];
    let mut other = (0, "");
    let mut over = Vec::new();
    for d in families() {
        let v: Vec<Value> = d.value_fields().iter().map(|(_, t)| largest(t, 0)).collect();
        match encode_value(d.id, v) {
            Ok(bytes) => match sizes.get(d.name) {
                Some(want) => assert_eq!(bytes.len() as u64, want.as_u64().unwrap(), "{}", d.name),
                // Rule version 7's families are not in the pinned vectors;
                // each fits 4.1's 4,096 by its CE maxima (GroupDef's, at
                // 16 clauses and two lists of 16, the largest). Nor are
                // champion key creation's (rule version 18, proposed):
                // ChampionListLast's 4,020, its `sent` a full roster's 4,000
                // bytes, passes the 742 the pin gives every other family.
                None if ROW_7.contains(&d.id)
                    || PTDH.contains(&d.id)
                    || ESCROW.contains(&d.id)
                    || SPONSOR.contains(&d.id)
                    || CONTROL.contains(&d.id)
                    || ASSET_FAMILIES.contains(&d.id)
                    || NFT_FAMILIES.contains(&d.id)
                    || MARKET_FAMILIES.contains(&d.id)
                    || SEAT.contains(&d.id)
                    || ETH.contains(&d.id)
                    || PROPOSAL_ACTIONS.contains(&d.id)
                    || CHAMPION_KEYS.contains(&d.id) =>
                {
                    assert!(bytes.len() <= 4_096, "{}", d.name)
                }
                // Nor are rule version 19's: NetworkVotes' 4,008, one bit a
                // key of a 32,000-key roster, and MainStage's 36.
                None if matches!(d.id, 0x1212..=0x1214) => {
                    assert_eq!(bytes.len(), if d.id == 0x1214 { 37 } else { 20 }, "{}", d.name)
                }
                None if JOINT_FAMILIES.iter().any(|(id, _)| *id == d.id) => {
                    let (_, size) = JOINT_FAMILIES.iter().find(|(id, _)| *id == d.id).unwrap();
                    assert_eq!(bytes.len(), *size, "{}", d.name)
                }
                None if OUTBOUND.contains(&d.id) => assert_eq!(bytes.len(), 280, "{}", d.name),
                None if HANDOVER.contains(&d.id) => assert_eq!(bytes.len(), 211, "{}", d.name),
                None if NETWORK.contains(&d.id) => {
                    assert_eq!(bytes.len(), if d.id == 0x013D { 4_008 } else { 36 }, "{}", d.name)
                }
                // Nor is messaging devices' MlsDevice (rule version 18,
                // proposed): 3,269 bytes by its CE maxima, its section's
                // "Value sizes".
                None if DEVICES.contains(&d.id) => assert_eq!(bytes.len(), 3_269, "{}", d.name),
                // Private groups': every field fixed-width, so its largest
                // value is its only size; PrivateGroup's 362, the largest,
                // inside 4.1's 742.
                None if PRIVATE_GROUPS.contains(&d.id) => {
                    let want = match d.id {
                        0x0509 => 362,
                        0x0503 => 119,
                        0x050A => 44,
                        0x050C => 36,
                        _ => 20,
                    };
                    assert_eq!(bytes.len(), want, "{}", d.name)
                }
                None => other = other.max((bytes.len(), d.name)),
            },
            Err(records::RecordError::TooLong) => over.push(d.name),
            Err(e) => panic!("{}: {e}", d.name),
        }
    }
    // 7.4's linear entries: 90 VestEntry, 3,248 bytes each, which
    // 4.1's 4,096 holds; the loop above checks this crate's own encoding.
    for name in ["VestEntries", "ForfeitEntries"] {
        assert_eq!(sizes[name].as_u64(), Some(3_248), "{name}");
    }
    for name in sizes.as_object().unwrap().keys().filter(|k| *k != "largestOther") {
        assert!(families().iter().any(|d| d.name == name), "{name}");
    }
    let o = &sizes["largestOther"];
    assert_eq!(other, (o["bytes"].as_u64().unwrap() as usize, s(&o["family"])));
    // ControlChange holds a first policy, which step 6 holds to 2,000
    // bytes (`shared::MAX_POLICY_BYTES`), as AccountPolicy's two.
    assert_eq!(over, ["AccountPolicy", "ControlChange", "PayoutRoute"]);
    assert_eq!(sizes["EvidencePart"].as_u64(), Some(4_096));
    assert_eq!(records::MAX_VALUE, 4_096);
}

/// A StagedAt record's bytes, its key and its value, from our own
/// encoding: the spec's `len(value_bytes("StagedAt")) + 2 + 4`, a value
/// and its key's family and seq, 51.
fn staged_at_record_bytes() -> u64 {
    use chain_state::keys::{self, family};
    let value = vec![Value::Uint(2), Value::Bytes(vec![0xAB; 32]), Value::Uint(u64::MAX.into())];
    (keys::staged_at(u32::MAX).len() + encode_value(family::STAGED_AT, value).unwrap().len()) as u64
}

/// 8.5's bound on staged state (section 8's `faultWork.stored`, the network
/// draft C), each record its key and value: a ForeignKey 94 bytes, a
/// StagedAt 51, and an EvidencePart 50 and its data, at most 4,130 with
/// `faultWork.sizes.partData`'s 4,080. A part of 4,081 bytes doesn't fit
/// its schema. The StagedAt size is both the vector's `stagedAtRecord`
/// (51 since the reference) and our encoding's, the spec's formula.
#[test]
fn staged_evidence_records() {
    use chain_state::keys::{self, family};
    let x = &spec()["8"]["faultWork"];
    let (stored, part_data) = (&x["stored"], x["sizes"]["partData"].as_u64().unwrap());
    let n = |v: u128| Value::Uint(v);
    let b = |len: usize| Value::Bytes(vec![0xAB; len]);
    let id = [7u8; 32];
    let record = |key: Vec<u8>, f: u16, v: Vec<Value>| key.len() + encode_value(f, v).unwrap().len();
    let fk = record(keys::foreign_key(&id), family::FOREIGN_KEY, vec![b(48), n(u64::MAX.into())]);
    assert_eq!(fk as u64, stored["foreignKeyRecord"].as_u64().unwrap());
    let at = record(keys::staged_at(u32::MAX), family::STAGED_AT, vec![n(2), b(32), n(u64::MAX.into())]);
    assert_eq!((at as u64, staged_at_record_bytes()), (51, 51), "6 key bytes and a 45-byte value");
    assert_eq!(at as u64, stored["stagedAtRecord"].as_u64().unwrap());
    let part = |len: usize| record(keys::evidence_part(&id), family::EVIDENCE_PART, vec![n(1_028), b(len)]);
    assert_eq!((part(1), part(100)), (51, 150), "50 and its data");
    assert_eq!(part_data, u64::from(records::MAX_EVIDENCE_PART));
    assert_eq!(part(part_data as usize) as u64, stored["partRecord"].as_u64().unwrap());
    let over = encode_value(family::EVIDENCE_PART, vec![n(1), b(part_data as usize + 1)]);
    assert!(over.is_err(), "{over:?}");
    // The scan, two uint32s; and a record of each staged family is stored
    // only while it holds something (4.1).
    let scan = record(keys::staged_scan(), family::STAGED_SCAN, vec![n(9), n(3)]);
    assert_eq!(scan, 2 + 2 + 2 + 8);
    for f in [family::FOREIGN_KEY, family::EVIDENCE_PART, family::STAGED_AT, family::STAGED_SCAN] {
        let zero = records::zero_value(f).unwrap();
        assert_eq!(records::is_stored(f, &zero), Ok(false), "0x{f:04X}");
    }
}

fn record_bytes(v: &Json) -> Vec<(String, Vec<u8>, Vec<u8>)> {
    v["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| (s(&r["family"]).to_string(), bytes(&r["stateKey"]), bytes(&r["valueBytes"])))
        .collect()
}

/// The 50 records in the two trees, in either order.
fn full_trees(v: &Json, reverse: bool) -> (Tree, Tree) {
    let (mut app, mut reg) = (Tree::new(), Tree::new());
    let mut recs = record_bytes(v);
    if reverse {
        recs.reverse();
    }
    for (_, k, val) in recs {
        match chain_state::keys::class_of(&k) {
            RootClass::App => app.insert(&k, val).unwrap(),
            RootClass::Registration => reg.insert(&k, val).unwrap(),
        };
    }
    (app, reg)
}

#[test]
fn the_trees() {
    let v = section_4();
    let t = &v["trees"];
    for reverse in [false, true] {
        let (app, reg) = full_trees(&v, reverse);
        let f = &t["full"];
        assert_eq!((app.len(), app.top_hash()), (f["appN"].as_u64().unwrap(), b32(&f["appTop"])));
        assert_eq!(app.root(RootClass::App), b32(&f["appStateRoot"]), "reverse {reverse}");
        assert_eq!((reg.len(), reg.top_hash()), (f["registrationN"].as_u64().unwrap(), b32(&f["registrationTop"])));
        assert_eq!(reg.root(RootClass::Registration), b32(&f["registrationRoot"]));
    }
    // Four writes and two deletes: a delete lifts the surviving leaf.
    let recs = record_bytes(&v);
    let find = |name: &str| recs.iter().find(|r| r.0 == name).unwrap().clone();
    let mut small = Tree::new();
    for step in t["steps"].as_array().unwrap() {
        if let Some(name) = step["put"].as_str() {
            let (_, k, val) = find(name);
            small.insert(&k, val).unwrap();
        } else {
            let (_, k, _) = find(s(&step["delete"]));
            assert!(small.remove(&k).unwrap());
        }
        assert_eq!(small.len(), step["n"].as_u64().unwrap());
        assert_eq!(small.top_hash(), b32(&step["top"]));
        assert_eq!(small.root(RootClass::App), b32(&step["root"]));
    }
    assert_eq!(Tree::new().root(RootClass::App), b32(&t["emptyAppStateRoot"]));
    assert_eq!(Tree::new().root(RootClass::Registration), b32(&t["emptyRegistrationRoot"]));
}

/// The context the StateProofs bind to: the fields, their commitment, the
/// header fields hash and the block root.
fn context(v: &Json) -> (chain_state::StateCommitment, B32, B32) {
    let c = &v["proofContext"];
    let f = &c["fields"];
    let fields = chain_state::StateCommitment {
        network_id: b32(&f["networkId"]),
        rule_version: f["ruleVersion"].as_u64().unwrap() as u32,
        height: f["height"].as_u64().unwrap(),
        native_time: f["nativeTime"].as_u64().unwrap(),
        epoch: f["epoch"].as_u64().unwrap(),
        app_state_root: b32(&f["appStateRoot"]),
        registration_root: b32(&f["registrationRoot"]),
        tdh_accounting_root: b32(&f["tdhAccountingRoot"]),
        tdh_export_hash: b32(&f["tdhExportHash"]),
        tdh_export_acc: b32(&f["tdhExportAcc"]),
        eth_input_root: b32(&f["ethInputRoot"]),
        roster_root: b32(&f["rosterRoot"]),
        next_roster_root: b32(&f["nextRosterRoot"]),
        next_roster_height: f["nextRosterHeight"].as_u64().unwrap(),
        outbox_root: b32(&f["outboxRoot"]),
        tx_history_acc: b32(&f["txHistoryAcc"]),
        rule_schedule_root: b32(&f["ruleScheduleRoot"]),
    };
    assert_eq!(fields.hash(), b32(&c["stateCommitment"]));
    (fields, b32(&c["headerFieldsHash"]), b32(&c["blockRoot"]))
}

#[test]
fn six_proofs() {
    let v = section_4();
    let (app, reg) = full_trees(&v, false);
    let (fields, header_fields_hash, block_root) = context(&v);
    let proofs = v["proofs"].as_array().unwrap();
    assert_eq!(proofs.len(), 6);
    for p in proofs {
        let name = s(&p["name"]);
        let b = bytes(&p["treeProof"]);
        let tp = TreeProof::decode(&b).unwrap_or_else(|| panic!("{name}"));
        assert_eq!(tp.encode(), b, "{name}");
        let class = tp.class().unwrap();
        // This crate proves the same key in the same tree to the same bytes.
        let tree = match (tp.n, class) {
            (0, _) => Tree::new(),
            (_, RootClass::App) => app.clone(),
            (_, RootClass::Registration) => reg.clone(),
        };
        let mine = tree.prove(class, &tp.state_key).unwrap();
        assert_eq!(mine, tp, "{name}");
        assert_eq!(tp.verify(&tree.root(class)), Ok(()), "{name}");
        assert_eq!(tp.terminal as u64, p["terminal"].as_u64().unwrap(), "{name}");
        assert_eq!(tp.depth as u64, p["depth"].as_u64().unwrap(), "{name}");
        assert_eq!(tp.value.is_some(), p["member"].as_bool().unwrap(), "{name}");
        if let Some(sp) = p["stateProof"].as_str() {
            let b = unhex(sp).unwrap();
            let sp = StateProof::decode(&b).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(sp.encode(), b, "{name}");
            assert_eq!((&sp.fields, sp.header_fields_hash, &sp.proof), (&fields, header_fields_hash, &tp));
            assert_eq!(sp.block_root(), block_root, "{name}");
            assert_eq!(sp.verify(&block_root), Ok(()), "{name}");
        }
    }
}

#[test]
fn the_refused_proofs() {
    let v = section_4();
    let (app, reg) = full_trees(&v, false);
    let why = |w: &str| -> ProofError {
        use ProofError::*;
        match w {
            "the key's family belongs to the other tree" => WrongTree,
            "root class 1 or 2" => RootClass,
            "a stateKey holds its family" => ShortKey,
            "n and top do not give the tree's root" => Root,
            "depth at most 256" => Depth,
            "terminal 1, 2 or 3" => Terminal,
            "a value exactly for a member" => ValueShape,
            "another leaf exactly for OTHER_LEAF" => OtherShape,
            "no bitmap bit at or below the terminal's depth" => BitmapBelow,
            "one listed sibling per bitmap bit" => SiblingCount,
            "a listed sibling is not EMPTY" => ZeroSibling,
            "the value carries the key's family" => ValueFamily,
            "the other leaf differs from the key but shares its prefix" => OtherPrefix,
            "the path does not hash to top" => Top,
            "the fields do not give the block root" => BlockRoot,
            "the StateProof v1 header" => Header,
            other => panic!("a rule this crate doesn't name: {other}"),
        }
    };
    let refusals = v["proofRefusals"].as_array().unwrap();
    assert_eq!(refusals.len(), 23);
    for r in refusals {
        let name = s(&r["name"]);
        let want = why(s(&r["why"]));
        // The error's own words are the vector's.
        assert_eq!(want.to_string(), s(&r["why"]));
        let got = if let Some(sp) = r["stateProof"].as_str() {
            StateProof::decode(&unhex(sp).unwrap()).and_then(|sp| sp.verify(&b32(&r["blockRoot"])))
        } else {
            let tp = TreeProof::decode(&bytes(&r["treeProof"])).unwrap_or_else(|| panic!("{name}"));
            // The tree root the verifier trusts: the real tree's, or for a
            // forged proof the root of the tree holding the odd record.
            let root = b32(&r["treeRoot"]);
            let real = [app.root(RootClass::App), reg.root(RootClass::Registration)];
            assert!(real.contains(&root) || tp.class().unwrap_or(RootClass::App).root(tp.n, &tp.top) == root, "{name}");
            tp.verify(&root)
        };
        assert_eq!(got.err().map(|e| e.rule()), r["rule"].as_u64().map(|x| x as u8), "{name}: rule");
        assert_eq!(got, Err(want), "{name}");
    }
}

/// The queue's steps through `queue::run`: a step's `budget` is the run's
/// item limit (`systemChunkItems`), with work unbounded. Each item comes
/// back with the fields it was added with, and after each step the head
/// is the vector's.
#[test]
fn the_queue() {
    use chain_state::queue::{add, head, run, Item, EXPIRY};
    use chain_state::{State, StateScan};
    let v = section_4();
    let mut st = State::new();
    let steps = v["queue"].as_array().unwrap();
    assert_eq!(steps.len(), 16);
    let mut added = std::collections::BTreeMap::new();
    for (i, step) in steps.iter().enumerate() {
        if step.get("add").is_some() {
            let due_time = step["dueTime"].as_u64().unwrap();
            let item = Item {
                kind: step["kind"].as_u64().unwrap() as u16,
                due_time,
                object_ref: keccak256(&due_time.to_be_bytes()),
                data: format!("step {i}").into_bytes(),
            };
            let got = add(&mut st, EXPIRY, step["at"].as_u64().unwrap(), item.clone()).unwrap();
            assert_eq!(got, (step["bucket"].as_u64().unwrap(), step["seq"].as_u64().unwrap()), "step {i}");
            added.insert(got, item);
        } else {
            let (at, budget) = (step["runAt"].as_u64().unwrap(), step["budget"].as_u64().unwrap());
            let mut items = Vec::new();
            let ran = run(
                &mut st,
                EXPIRY,
                at,
                budget,
                u64::MAX,
                |_| 1,
                |_, it| {
                    items.push(it);
                    Ok::<(), chain_state::records::AccessError>(())
                },
            )
            .unwrap();
            let want: Vec<(u64, u64)> = step["ran"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| (r["bucket"].as_u64().unwrap(), r["seq"].as_u64().unwrap()))
                .collect();
            assert_eq!(ran, want, "step {i}");
            for (k, it) in ran.iter().zip(items) {
                assert_eq!(added.remove(k), Some(it), "step {i}: item {k:?}");
            }
        }
        let h = head(&st, EXPIRY).unwrap();
        let q = &step["queue"];
        let want = (q["headBucket"].as_u64().unwrap(), q["headSeq"].as_u64().unwrap(), q["pending"].as_u64().unwrap());
        assert_eq!((h.bucket, h.seq, h.pending), want, "step {i}");
    }
    assert!(added.is_empty(), "every item ran");
    // Nothing is left: no queue record, bucket or item.
    for family in [0x1101u16, 0x1102, 0x1104] {
        assert!(st.range(&family.to_be_bytes(), None, 10).unwrap().is_empty(), "0x{family:04X}");
    }
}

#[test]
fn randao_records() {
    use chain_state::randao::{anchor, block_end, emin, state};
    use chain_state::{State, StateScan};
    let v = section_4();
    let mut st = State::new();
    anchor(&mut st, &b32(&v["anchor"]["mix"])).unwrap();
    // Rule version 1: 30-second slots, 8 an epoch, mixes kept 7 days, one
    // schedule entry from slot 0 at T0 (the window's start doesn't depend
    // on which T0).
    let (slot_ms, per_epoch, keep_ms, t0) = (30_000u64, 8u64, 604_800_000u64, 1_794_441_600_000u64);
    let epoch_at = |t: u64| (t - t0) / slot_ms / per_epoch;
    for step in v["randao"].as_array().unwrap() {
        let slot = step["slot"].as_u64().unwrap();
        let epoch = step["epoch"].as_u64().unwrap();
        assert_eq!(epoch, slot / per_epoch);
        let t = t0 + slot * slot_ms;
        block_end(&mut st, epoch, &b32(&step["mix"]), emin(t, keep_ms, t0, epoch_at)).unwrap();
        let got = state(&st).unwrap();
        let want = &step["state"];
        assert_eq!(got.mix, b32(&want["mix"]), "slot {slot}");
        let epochs = (want["lastEpoch"].as_u64().unwrap(), want["oldestEpoch"].as_u64().unwrap());
        assert_eq!((got.last_epoch, got.oldest_epoch), epochs, "slot {slot}");
        let mixes = st.range(&0x0C11u16.to_be_bytes(), None, 100_000).unwrap();
        assert_eq!(
            serde_json::json!([got.oldest_epoch, got.last_epoch, mixes.len()]),
            step["mixEpochs"],
            "slot {slot}"
        );
        assert_eq!(st.roots().1, b32(&step["registrationRoot"]), "slot {slot}");
    }
}

/// Entry 0 of a ScheduleFile v1: T0 and the parameters the anchor reads.
fn anchor_params(schedule: &[u8]) -> chain_state::anchor::AnchorParams {
    let mut r = chain_tx::schema::Reader::new(schedule);
    assert_eq!((r.u16().unwrap(), r.u16().unwrap(), r.u32().unwrap()), (0x4111, 1, 1));
    assert_eq!(r.u32().unwrap(), 1, "rule version 1");
    let n = r.u32().unwrap();
    let mut adoption = 0;
    let mut fee_floors = Vec::new();
    for _ in 0..n {
        let key = r.u16().unwrap();
        let len = r.u32().unwrap() as usize;
        let value = r.take(len).unwrap();
        match key {
            0x060B => adoption = u64::from_be_bytes(value.try_into().unwrap()),
            0x0711..=0x07FF => {
                fee_floors.push(((key - 0x0710) as u8, u128::from_be_bytes(value[19..35].try_into().unwrap())))
            }
            _ => {}
        }
    }
    let _activation_slot = r.u64().unwrap();
    let t0 = r.u64().unwrap();
    let _program_ids_root = r.b32().unwrap();
    r.finish().unwrap();
    chain_state::anchor::AnchorParams { t0, handle_adoption_window_ms: adoption, fee_floors, roster_wallets: vec![] }
}

#[test]
fn the_anchor_state() {
    use chain_state::anchor::{decode_reservations, genesis_files_root, write_anchor};
    use chain_state::{State, StateView};
    let v = section_4();
    let a = &v["anchor"];
    let files = a["files"].as_object().unwrap();
    let mut named = Vec::new();
    for (name, f) in files {
        let b = bytes(&f["bytes"]);
        assert_eq!(keccak256(&b), b32(&f["hash"]), "{name}");
        named.push((name.as_str(), b));
    }
    let refs: Vec<(&str, &[u8])> = named.iter().rev().map(|(n, b)| (*n, b.as_slice())).collect();
    assert_eq!(genesis_files_root(&refs), Ok(b32(&a["genesisFilesRoot"])), "any order in, ascending by name");
    let twice = [refs[0], refs[0]];
    assert_eq!(genesis_files_root(&twice), Err(chain_state::anchor::AnchorError::FileName));
    let reservations = decode_reservations(&bytes(&a["reservationsFile"])).unwrap();
    assert_eq!(bytes(&a["reservationsFile"]), bytes(&files["reservations"]["bytes"]));
    assert_eq!(reservations.len(), 3);
    assert_eq!(reservations.iter().filter(|r| r.handle.is_empty()).count(), 1);
    let mut params = anchor_params(&bytes(&files["schedule"]["bytes"]));
    // The stand-in roster's wallets, which the roster file names after its
    // text: each gets a Receivable record.
    params.roster_wallets =
        a["rosterWallets"].as_array().unwrap().iter().map(|w| bytes(w).try_into().unwrap()).collect();
    assert_eq!(params.roster_wallets.len(), 2);
    let roster = bytes(&files["roster"]["bytes"]);
    assert!(roster.ends_with(&params.roster_wallets.concat()), "the roster file names its wallets");
    let mut st = State::new();
    write_anchor(&mut st, &params, &reservations, &b32(&a["mix"])).unwrap();
    let recs = a["appRecords"].as_array().unwrap();
    assert_eq!(st.len().0, a["appN"].as_u64().unwrap());
    assert_eq!(recs.len() as u64, st.len().0);
    for r in recs {
        assert_eq!(st.get(&bytes(&r["stateKey"])).unwrap(), Some(bytes(&r["valueBytes"])), "{}", s(&r["stateKey"]));
    }
    assert_eq!(st.roots().0, b32(&a["appStateRoot"]));
}

#[test]
fn bad_reservations_files() {
    use chain_state::anchor::{decode_reservations, AnchorError};
    let entry = |id: u8, handle: &str, wallets: &[[u8; 20]]| {
        let mut b = vec![id; 16];
        b.extend_from_slice(&(handle.len() as u32).to_be_bytes());
        b.extend_from_slice(handle.as_bytes());
        b.extend_from_slice(&(wallets.len() as u32).to_be_bytes());
        for w in wallets {
            b.extend_from_slice(w);
        }
        b.extend_from_slice(&[9; 32]);
        b
    };
    let file = |entries: &[Vec<u8>]| {
        let mut b = vec![0x41, 0x13, 0, 1];
        b.extend_from_slice(&(entries.len() as u32).to_be_bytes());
        for e in entries {
            b.extend_from_slice(e);
        }
        b
    };
    let ok = file(&[entry(1, "alpha", &[[1; 20], [2; 20]]), entry(2, "", &[])]);
    assert_eq!(decode_reservations(&ok).map(|r| r.len()), Ok(2));
    let cases = [
        (file(&[entry(2, "alpha", &[]), entry(1, "bravo", &[])]), AnchorError::Order),
        (file(&[entry(1, "alpha", &[]), entry(1, "bravo", &[])]), AnchorError::Order),
        (file(&[entry(1, "same1", &[]), entry(2, "same1", &[])]), AnchorError::Handle),
        (file(&[entry(1, "Upper", &[])]), AnchorError::Handle),
        (file(&[entry(1, "alpha", &[[2; 20], [1; 20]])]), AnchorError::Wallets),
        (file(&[entry(1, "alpha", &[[1; 20], [1; 20]])]), AnchorError::Wallets),
        (file(&[entry(1, "alpha", &[[0; 20]])]), AnchorError::Wallets),
    ];
    for (i, (b, want)) in cases.into_iter().enumerate() {
        assert_eq!(decode_reservations(&b), Err(want), "case {i}");
    }
    let mut trailing = ok.clone();
    trailing.push(0);
    assert_eq!(decode_reservations(&trailing), Err(AnchorError::Encoding));
    let mut other = ok;
    other[1] = 0x12;
    assert_eq!(decode_reservations(&other), Err(AnchorError::Encoding));
}

/// The queue's and RANDAO's steps from a witness: each step runs against
/// full state through a recorder, then again against a witness of only the
/// keys it read and wrote, and both give the same writes and roots. So
/// every step names its keys, as §4.4 asks.
#[test]
fn queue_and_randao_steps_run_from_a_witness() {
    use chain_state::queue::{add, run, Item, EXPIRY};
    use chain_state::randao::{anchor, block_end, emin};
    use chain_state::{Diff, Overlay, Recorder, State, StateView};
    let v = section_4();
    let check = |st: &mut State, step: &dyn Fn(&dyn StateView) -> Diff| {
        let rec = Recorder::new(&*st);
        let diff = step(&rec);
        let mut keys = rec.keys();
        keys.extend(diff.keys().cloned());
        let w = st.witness(&keys);
        assert_eq!(step(&w), diff);
        let mut w = w;
        w.apply(&diff).unwrap();
        st.apply(&diff).unwrap();
        assert_eq!(w.roots(), st.roots());
    };
    let mut st = State::new();
    for step in v["queue"].as_array().unwrap() {
        let step = step.clone();
        check(&mut st, &|view: &dyn StateView| {
            let mut o = Overlay::new(view);
            if step.get("add").is_some() {
                let item = Item {
                    kind: step["kind"].as_u64().unwrap() as u16,
                    due_time: step["dueTime"].as_u64().unwrap(),
                    object_ref: [5; 32],
                    data: vec![1],
                };
                add(&mut o, EXPIRY, step["at"].as_u64().unwrap(), item).unwrap();
            } else {
                let at = step["runAt"].as_u64().unwrap();
                run(
                    &mut o,
                    EXPIRY,
                    at,
                    step["budget"].as_u64().unwrap(),
                    u64::MAX,
                    |_| 1,
                    |_, _| Ok::<(), chain_state::records::AccessError>(()),
                )
                .unwrap();
            }
            o.into_diff()
        });
    }
    let mut st = State::new();
    anchor(&mut st, &b32(&v["anchor"]["mix"])).unwrap();
    let t0 = 1_794_441_600_000u64;
    for step in v["randao"].as_array().unwrap() {
        let step = step.clone();
        check(&mut st, &|view: &dyn StateView| {
            let mut o = Overlay::new(view);
            let slot = step["slot"].as_u64().unwrap();
            let e = emin(t0 + slot * 30_000, 604_800_000, t0, |t| (t - t0) / 30_000 / 8);
            block_end(&mut o, step["epoch"].as_u64().unwrap(), &b32(&step["mix"]), e).unwrap();
            o.into_diff()
        });
        assert_eq!(st.roots().1, b32(&step["registrationRoot"]));
    }
}

/// Section 8's records, as its vectors write them: the genesis
/// registration tree, every record decoding and encoding back to its
/// bytes, ValidatorAuth's among them; and the Participation record of
/// `lowBits`, its key and its bits.
#[test]
fn section_8s_records() {
    use chain_state::keys;
    let v = spec();
    let g = &v["8"]["genesis"];
    let mut reg = Tree::new();
    let mut auths = 0;
    for r in g["registrationRecords"].as_array().unwrap() {
        let (k, val) = (bytes(&r["stateKey"]), bytes(&r["valueBytes"]));
        assert_eq!(keys::class_of(&k), RootClass::Registration);
        reg.insert(&k, val.clone()).unwrap();
        let (id, key) = decode_key(&k).unwrap();
        let value = decode_value(id, &val).unwrap();
        assert_eq!((encode_key(id, key).unwrap(), encode_value(id, value).unwrap()), (k, val));
        auths += usize::from(id == keys::family::VALIDATOR_AUTH);
    }
    assert_eq!(reg.root(RootClass::Registration), b32(&g["registrationRoot"]));
    // One ValidatorAuth for each of the genesis file's seven accounts.
    assert_eq!(auths, g["accounts"].as_array().unwrap().len());
    let x = &v["8"]["votes"]["lowBits"];
    assert_eq!(keys::participation(0), bytes(&x["stateKey"]));
    let value = vec![Value::Bytes(bytes(&x["bits"]))];
    assert_eq!(encode_value(keys::family::PARTICIPATION, value).unwrap(), bytes(&x["valueBytes"]));
}

/// 8.5's staged state a block writes and a life holds (section 8's
/// `faultWork.stored`), from the records' sizes
/// (`staged_evidence_records`) and the rule values' kind-3 keys and kind-4
/// data (chain-tx's `Rules`): over every mix of FAULTS' 4 items in 4,096
/// bytes, the most a block stores, 4,476 bytes, and the most StagedAt
/// entries, 27, below the 48 a block deletes; so 1,024 slots of life hold
/// 4,583,424 bytes, twice that with a life's backlog.
#[test]
fn staged_state_a_block_and_a_life() {
    use chain_tx::consensus::{PART_FIXED, REGISTRATION_BYTES, STAGED_DELETE, STAGED_LIFE_SLOTS};
    let x = &spec()["8"]["faultWork"]["stored"];
    let n = |k: &str| x[k].as_u64().unwrap();
    let rules = chain_tx::Rules::v1(chain_tx::ids::NETWORK_ID_VALIDATOR_2);
    let (most_keys, pb) = (rules.max_registrations(), rules.part_bytes());
    assert_eq!((most_keys, pb), (24, u64::from(records::MAX_EVIDENCE_PART)));
    // A part past 4,080 bytes fails EvidencePart's schema, before its
    // value passes 4,096 bytes.
    let over = encode_value(
        chain_state::keys::family::EVIDENCE_PART,
        vec![Value::Uint(0), Value::Bytes(vec![0; pb as usize + 1])],
    );
    assert!(matches!(over, Err(records::RecordError::Schema(_))), "{over:?}");
    // The StagedAt record's size, the vector's and our own encoding's.
    let (fk, at, part) = (n("foreignKeyRecord"), n("stagedAtRecord"), n("partRecord"));
    assert_eq!(at, staged_at_record_bytes());
    // j kind-3 items of k keys in all, p parts of d bytes in all, each
    // item's 6 fixed bytes beside them: a key stores its ForeignKey and
    // StagedAt records, a part its EvidencePart and StagedAt. The most
    // bytes are four parts'; the most entries one kind-3 item of 24 keys
    // and three parts of a byte.
    let part0 = part - pb;
    let (mut per_block, mut entries) = (0, 0);
    for j in 0..=4u64 {
        for p in 0..=4 - j {
            let room = 4_096 - PART_FIXED * (j + p);
            let top = ((room - p) / REGISTRATION_BYTES).min(j * most_keys);
            for k in if j > 0 { j..=top } else { 0..=0 } {
                let d = (room - REGISTRATION_BYTES * k).min(p * pb);
                if p > 0 && d < p {
                    continue;
                }
                per_block = per_block.max(k * (fk + at) + p * (part0 + at) + d);
                entries = entries.max(k + p);
            }
        }
    }
    assert_eq!((per_block, entries), (n("perBlock"), n("entriesPerBlock")));
    assert_eq!((per_block, entries), (4 * (part0 + at) + (4_096 - 4 * PART_FIXED), 24 + 3));
    assert!(entries < u64::from(STAGED_DELETE));
    assert_eq!(u64::from(STAGED_DELETE), n("deletedPerBlock"));
    assert_eq!(STAGED_LIFE_SLOTS * per_block, n("liveBytes"));
    assert_eq!(2 * STAGED_LIFE_SLOTS * per_block, n("withBacklogBytes"));
}

/// Rule version 8's family (P61's handle limits) from vectors-rv8.json's
/// `family` part: HandleClaimAt's id, tree and fields, and its record's
/// key, value, path and leaf.
#[test]
fn rule_version_8s_family() {
    let path = format!("{}/../chain-tx/vectors/spec/vectors-rv8.json", env!("CARGO_MANIFEST_DIR"));
    let v: Json = serde_json::from_str(&quote_big_numbers(&std::fs::read_to_string(&path).unwrap())).unwrap();
    let part = &v["family"];
    let theirs = part["families"].as_array().unwrap();
    let ids: Vec<u16> = theirs.iter().map(|f| f["id"].as_u64().unwrap() as u16).collect();
    assert_eq!(ids, ROW_8);
    for f in theirs {
        let d = records::family(f["id"].as_u64().unwrap() as u16).unwrap();
        assert_eq!(f["name"].as_str(), Some(d.name));
        let tree = match d.class {
            RootClass::App => "app",
            RootClass::Registration => "registration",
        };
        assert_eq!(f["tree"].as_str(), Some(tree), "{}", d.name);
        for (theirs, mine) in [(&f["key"], d.key_fields()), (&f["value"], d.value_fields())] {
            let theirs: Vec<(String, String)> = theirs
                .as_array()
                .unwrap()
                .iter()
                .map(|x| (s(&x["name"]).to_string(), s(&x["type"]).to_string()))
                .collect();
            let mine: Vec<(String, String)> = mine.iter().map(|(n, t)| (n.to_string(), type_name(t))).collect();
            assert_eq!(theirs, mine, "{}", d.name);
        }
    }
    let recs = part["records"].as_array().unwrap();
    assert_eq!(recs.len(), 1);
    for r in recs {
        let d = families().iter().find(|d| d.name == s(&r["family"])).unwrap();
        let key = fields(d.key_fields(), &r["key"]);
        let value = fields(d.value_fields(), &r["value"]);
        let k = encode_key(d.id, key.clone()).unwrap();
        let val = encode_value(d.id, value.clone()).unwrap();
        assert_eq!(k, bytes(&r["stateKey"]), "{}", d.name);
        assert_eq!(k, chain_state::keys::handle_claim_at(&b32(&r["key"]["principalId"])), "{}", d.name);
        assert_eq!(val, bytes(&r["valueBytes"]), "{}", d.name);
        assert_eq!(decode_key(&k), Ok((d.id, key)), "{}", d.name);
        assert_eq!(decode_value(d.id, &val), Ok(value), "{}", d.name);
        assert_eq!(path_of(&k), b32(&r["path"]), "{}", d.name);
        assert_eq!(chain_state::tree::leaf_hash(&path_of(&k), &keccak256(&val)), b32(&r["leaf"]), "{}", d.name);
    }
}
