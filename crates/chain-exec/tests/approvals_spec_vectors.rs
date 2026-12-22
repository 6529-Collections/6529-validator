//! P61 "6529 Approvals v2 on Ethereum: rule version 18" (proposed): the
//! spec's vectors, `vectors-approvals.json`, chain-tx's pinned copy (its
//! sha256 checked here too), run against chain-exec. chain-tx's
//! approvals_spec_vectors checks the bytes, the constants and the step5
//! and approvalProveStep6 refusals; this file runs the other groups:
//! - step8, step9 and step9Order through admission
//!   (`tx::admit_signed_at`), each case on a world that holds what the
//!   steps before its refusal read, and a case that passes admitted whole:
//!   S's policy names the case's signers, and K has its own rules for the
//!   key wallet's case;
//! - approvalProve, firstApproval and useUp through admission and
//!   execution (`tx::execute_charged`) at the file's floors. K's
//!   APPROVAL_PROVE is the file's, signed again with its window moved to
//!   the block's time; the file's own bytes execute too. A case with
//!   `after` keeps its state, and the records, the APPROVAL_PROVEN_END
//!   items and the contract wallets' Receivables there are the file's, the
//!   mark a passing proof writes for its wallet among them; any other
//!   case's state is dropped, as the reference clears the record its
//!   passing case at B equal to number writes. Check 8's two cases put a
//!   key signer's value on C, and the passing case after them removes it,
//!   as the reference does;
//! - approvalProvenEnd: the two items approvalProve queued, each run at
//!   its due time (`items::run_item`), `acted` when it deleted its record;
//! - policyMembers: C's Receivable as useUp's transfer wrote it and a key
//!   wallet's, then the member checks, which are POLICY_SET's and
//!   RECOVERY_START's handlers' (1.9), through `handlers::run` with K
//!   signing;
//! - oneWay through admission, each case on its own world with the
//!   Receivables it names, each value as this code writes it, and C's
//!   APPROVAL_PROVE through execution; oneWaySides against the code's
//!   writers, its side (`approvals::side_of`) and its rule for a key
//!   signature outside the list (`approvals::key_refused`).
//!
//! Each group's count is the file's, and a case or a group the tests don't
//! know fails, so the file and the tests change together.
//!
//! Where this differs from the reference's model:
//! - its `after` holds no key wallet's Receivable, which K's envelope
//!   writes here, so only the contract wallets' are compared;
//! - step9Order's W, a champion's wallet whose address the file doesn't
//!   list, is N here, marked as one, and the third case's keyType-3
//!   co-signer is D, above N: the third pass of step 8 wants the
//!   co-signers ascending, which the model's check of this order doesn't
//!   run;
//! - the model runs oneWay's cases through step 8 alone; here each runs
//!   through step 9 too, so a case that passes holds what step 9 reads:
//!   the shared transaction's S names K, C and M, and M has its own rules
//!   over M1 and M2, as in step8.

use chain_exec::approvals::Side;
use chain_exec::fees::{BlockFees, FeeRules, FeeStep};
use chain_exec::handlers::{self, Cx};
use chain_exec::tdh::HeldLists;
use chain_exec::typed::{
    self, AccountPolicy, AddressBinding, EthAccount, EthApprovalProven, EthHeader, EthSlot, IdentityImport, Principal,
};
use chain_exec::wallet::{self, WalletRecord};
use chain_exec::{
    champions, items, membership, money, policy, tx, Block, EntryOrdinal, Env, Executed, Fail, Params, Signer,
    TxOutcome,
};
use chain_state::keys::{self, HolderKind};
use chain_state::queue;
use chain_state::state::{Overlay, StateView};
use chain_state::{records, State};
use chain_tx::approvals::{self as ap, ApprovalProve, ListEntry, APPROVALS_CONTRACT, KEY_TYPE_CONTRACT};
use chain_tx::codes::Reject;
use chain_tx::cosign;
use chain_tx::envelope::{Admitted, SignedTx, Signers};
use chain_tx::hash::{address_word, hex, unhex, unhex32, word_address, B32, ZERO32};
use chain_tx::header::{SigEntry, TxHeader};
use chain_tx::ids::{network_id_p28_devnet, NETWORK_ID_CHAIN_1};
use chain_tx::ops::{BalanceTransfer, Op};
use chain_tx::rules::Rules;
use chain_tx::shared::{class, node, Policy, PolicyMember, PolicyNode, MEMBER_WALLET};
use chain_tx::sig::{recover_secp256k1, Native};
use chain_tx::testing::Wallet;
use chain_tx::wallet_rules::WalletPolicy;
use serde_json::Value as Json;
use sha2::{Digest, Sha256};

const FILE: &[u8] = include_bytes!("../../chain-tx/vectors/spec/vectors-approvals.json");
const FILE_SHA256: &str = "85c2e1a3904c5a369b3ee4d03a5ee59dc9c2b107ba8fbacc2b4d0adfd36c3ddb";
const NID: B32 = NETWORK_ID_CHAIN_1;
const ONE: u128 = 1_000_000_000_000_000_000;

/// The groups of `refusals`, each run here or by chain-tx's
/// approvals_spec_vectors (step5 and approvalProveStep6).
const GROUPS: [&str; 12] = [
    "approvalProve",
    "approvalProveStep6",
    "approvalProvenEnd",
    "firstApproval",
    "oneWay",
    "oneWaySides",
    "policyMembers",
    "step5",
    "step8",
    "step9",
    "step9Order",
    "useUp",
];

/// step9Order's third case.
const LATER_ENTRY: &str = concat!(
    "a keyType-1 entry 0 for an identity, W co-signing, then a keyType-3 co-signer: 0x0205 names the later ",
    "entry, before W's 0x3152"
);

/// policyMembers' first case.
const ENVELOPE_WRITE: &str =
    "the envelope's write for C, a keyType-3 signer with no Receivable: schemaVersion 2, flags APPROVAL_SIGNER";

/// oneWay's case where one list proves M both ways.
const FIRST_SETS_THE_WAY: &str = concat!(
    "M co-signing by approval, then its keys acting for it by key, no Receivable anywhere: the first entry sets ",
    "M's way, 0x021A, item 3"
);

fn file() -> Json {
    serde_json::from_slice(FILE).unwrap()
}

fn s(j: &Json) -> &str {
    j.as_str().unwrap_or_else(|| panic!("not a string: {j}"))
}

fn b(j: &Json) -> Vec<u8> {
    unhex(s(j)).unwrap_or_else(|| panic!("not hex: {j}"))
}

fn b32(j: &Json) -> B32 {
    unhex32(s(j)).unwrap_or_else(|| panic!("not 32 bytes: {j}"))
}

fn a20(j: &Json) -> [u8; 20] {
    b(j).try_into().unwrap_or_else(|_| panic!("not 20 bytes: {j}"))
}

fn n(j: &Json) -> u64 {
    j.as_u64().unwrap_or_else(|| panic!("not a number: {j}"))
}

/// A number of the file in a narrower or a wider type.
fn small<T: TryFrom<u64>>(j: &Json) -> T
where
    T::Error: std::fmt::Debug,
{
    T::try_from(n(j)).unwrap()
}

fn list(j: &Json) -> &Vec<Json> {
    j.as_array().unwrap_or_else(|| panic!("not a list: {j}"))
}

/// A 16-bit word of the file in hex: an item's kind.
fn word16(j: &Json) -> u16 {
    u16::from_str_radix(s(j).trim_start_matches("0x"), 16).unwrap()
}

/// A result as the file writes it: its code and detail word in hex, both
/// zero for a case that passes.
fn outcome(r: &Result<(), Reject>) -> (String, String) {
    match r {
        Ok(()) => ("0x0000".to_string(), "0x00000000".to_string()),
        Err(e) => (format!("0x{:04x}", e.code), format!("0x{:08x}", e.detail)),
    }
}

fn want(c: &Json) -> (String, String) {
    (s(&c["code"]).to_lowercase(), s(&c["detail"]).to_lowercase())
}

fn header(j: &Json) -> TxHeader {
    TxHeader {
        rule_version: small(&j["ruleVersion"]),
        principal: b32(&j["principal"]),
        key_type: small(&j["keyType"]),
        key_id: b32(&j["keyId"]),
        auth_ref: b32(&j["authRef"]),
        nonce_lane: small(&j["nonceLane"]),
        nonce: n(&j["nonce"]),
        not_before: n(&j["notBefore"]),
        expires_at: n(&j["expiresAt"]),
        eth_ref_number: n(&j["ethRefNumber"]),
        eth_ref_hash: b32(&j["ethRefHash"]),
        fee_mode: small(&j["feeMode"]),
        sponsor_ref: b32(&j["sponsorRef"]),
        max_fee: small(&j["maxFee"]),
        max_work: n(&j["maxWork"]),
        tip_per_ru: small(&j["tipPerRU"]),
    }
}

fn sig_entry(e: &Json) -> SigEntry {
    SigEntry { role: small(&e["role"]), key_type: small(&e["keyType"]), sig: b(&e["sig"]), proof: b(&e["proof"]) }
}

fn sigs(j: &Json) -> Vec<SigEntry> {
    list(j).iter().map(sig_entry).collect()
}

fn transfer(j: &Json) -> Op {
    Op::BalanceTransfer(BalanceTransfer {
        asset_id: b32(&j["assetId"]),
        amount: small(&j["amount"]),
        recipient_kind: small(&j["recipientKind"]),
        recipient: b32(&j["recipient"]),
        memo: b32(&j["memo"]),
    })
}

fn prove_body(j: &Json) -> ApprovalProve {
    ApprovalProve {
        wallet: a20(&j["wallet"]),
        kind: small(&j["kind"]),
        id: b32(&j["id"]),
        number: n(&j["number"]),
        code_at: n(&j["codeAt"]),
    }
}

/// The file's parties and figures, and the transactions the cases are
/// built from.
struct X {
    k: [u8; 20],
    c: [u8; 20],
    d: [u8; 20],
    fw: [u8; 20],
    a7: [u8; 20],
    m: [u8; 20],
    m1: [u8; 20],
    m2: [u8; 20],
    nw: [u8; 20],
    p: B32,
    s: B32,
    /// G0, B, H and H's timestamp in seconds; τ, the block's time.
    g0: u64,
    b: u64,
    h: u64,
    h_time: u64,
    tau: u64,
    /// The Safe proxy's code hash and code facts.
    safe: B32,
    facts: u64,
    lifetime: u64,
    per_byte: u128,
    per_ru: u128,
    /// keyType3Transfer: C's own transfer, its changeId and its slot.
    hdr1: TxHeader,
    transfer1: Vec<u8>,
    body1: Op,
    cid1: B32,
    slot: B32,
    /// sharedTransaction: S's transfer, K's entry 0, C co-signing and M's
    /// keys through role 8; and its list with M's first key for N.
    sh_hdr: TxHeader,
    sigs4: Vec<SigEntry>,
    shared4: Vec<u8>,
    sigs_sw: Vec<SigEntry>,
    /// approvalProve: its body, its principal-zero header and both
    /// transactions' bytes.
    pb: ApprovalProve,
    ph: TxHeader,
    prove_zero: Vec<u8>,
    prove_p: Vec<u8>,
}

impl X {
    fn new(f: &Json) -> X {
        let (pt, v1, v4) = (&f["parties"], &f["keyType3Transfer"], &f["sharedTransaction"]);
        let (pz, pp) = (&f["approvalProve"]["principalZero"], &f["approvalProve"]["principalP"]);
        let (floors, data) = (&f["prices"]["floors"], b32(&v1["data"]));
        X {
            k: a20(&pt["K"]),
            c: a20(&pt["C"]),
            d: a20(&pt["D"]),
            fw: a20(&pt["F"]),
            a7: a20(&pt["A7"]),
            m: a20(&pt["M"]),
            m1: a20(&pt["M1"]),
            m2: a20(&pt["M2"]),
            nw: a20(&pt["N"]),
            p: b32(&pt["p"]),
            s: b32(&pt["S"]),
            g0: n(&pt["gettingReadyHead"]),
            b: n(&pt["approvalBlock"]),
            h: n(&pt["header"]),
            h_time: n(&pt["headerTime"]),
            tau: n(&pt["blockTime"]),
            safe: b32(&pt["safeCodeHash"]),
            facts: u64::from_be_bytes(data[24..].try_into().unwrap()),
            lifetime: n(&f["contract"]["ethApprovalLifetimeMs"]),
            per_byte: small(&floors["perByte"]),
            per_ru: small(&floors["perRu"]),
            hdr1: header(&v1["header"]),
            transfer1: b(&v1["signedTx"]),
            body1: transfer(&v1["body"]),
            cid1: b32(&v1["changeId"]),
            slot: b32(&v1["slot"]),
            sh_hdr: header(&v4["header"]),
            sigs4: sigs(&v4["signatures"]),
            shared4: b(&v4["signedTx"]),
            sigs_sw: sigs(&v4["withFirstKeyForN"]["signatures"]),
            pb: prove_body(&pz["body"]),
            ph: header(&pz["header"]),
            prove_zero: b(&pz["signedTx"]),
            prove_p: b(&pp["signedTx"]),
        }
    }

    /// A record of an approval proven at H, made in B, C's code at G0,
    /// ending at `expires_ms`: the reference's.
    fn record(&self, expires_ms: u64) -> EthApprovalProven {
        EthApprovalProven { expires_ms, number: self.h, eth_block: self.b, code_at: self.g0, facts: self.facts }
    }

    /// S's transfer under the file's shared header with `list`, its bytes:
    /// the file's K's entry 0 signs the same txId.
    fn shared_tx(&self, list: Vec<SigEntry>) -> Vec<u8> {
        signed(&self.sh_hdr, &self.body1, NID, |_| list).encode().unwrap()
    }
}

/// `op` under `h` on network `nid`, its list `list(txId)`.
fn signed(h: &TxHeader, op: &Op, nid: B32, list: impl FnOnce(&B32) -> Vec<SigEntry>) -> SignedTx {
    let mut t = SignedTx {
        network_id: nid,
        header: h.clone(),
        op_type: op.code(),
        op_version: op.version(),
        body: op.to_value(),
        signatures: vec![],
    };
    t.signatures = list(&t.tx_id().unwrap());
    t
}

/// Entry 0 of keyType 3: its sig and proof empty.
fn e0() -> SigEntry {
    SigEntry { role: 0, key_type: KEY_TYPE_CONTRACT, sig: vec![], proof: vec![] }
}

/// A keyType-3 co-signer carrying `w`.
fn cosigner(w: &[u8; 20]) -> SigEntry {
    SigEntry { role: 2, key_type: KEY_TYPE_CONTRACT, sig: vec![], proof: w.to_vec() }
}

fn key_wallet() -> Wallet {
    Wallet::from_seed(b"P61 approvals v2 key wallet K")
}

fn other_wallet() -> Wallet {
    Wallet::from_seed(b"P61 approvals v2 other wallet N")
}

/// The address a 65-byte keyType-1 signature recovers to over `digest`.
fn recovered(digest: &B32, sig: &[u8]) -> [u8; 20] {
    let sig: [u8; 65] = sig.try_into().unwrap();
    recover_secp256k1(digest, &sig).unwrap()
}

/// The signer list of `t` as step 8 finds it, found here as the
/// reference's model finds it: keyId's address for entry 0 of keyType 3,
/// the address a keyType-3 co-signer carries, a role-8 key's over its
/// wallet's message, any other keyType-1 key's over the txId.
fn list_of(t: &SignedTx) -> Vec<ListEntry> {
    let (id, key_id) = (t.tx_id().unwrap(), word_address(&t.header.key_id));
    let entry = |(i, e): (usize, &SigEntry)| match (e.role, e.key_type) {
        (_, KEY_TYPE_CONTRACT) if i == 0 => ListEntry::new(0, KEY_TYPE_CONTRACT, key_id.unwrap()),
        (role, KEY_TYPE_CONTRACT) => ListEntry::new(role, KEY_TYPE_CONTRACT, e.proof.as_slice().try_into().unwrap()),
        (cosign::ROLE, key_type) => {
            let w: [u8; 20] = e.proof.as_slice().try_into().unwrap();
            let address = recovered(&cosign::message(&id, &w, &t.network_id), &e.sig);
            ListEntry { role: cosign::ROLE, key_type, address, wallet: Some(w), key: None }
        }
        (role, key_type) => ListEntry::new(role, key_type, recovered(&id, &e.sig)),
    };
    t.signatures.iter().enumerate().map(entry).collect()
}

/// The changeId of the approval of transaction `tx_id` with `list`.
fn change_of(tx_id: &B32, list: &[ListEntry]) -> B32 {
    ap::change_id(ap::kind::TRANSACTION, &ap::approval_id(tx_id, &ap::signers_hash(list)))
}

fn put_record(s: &mut State, w: &[u8; 20], change: &B32, rec: EthApprovalProven) {
    typed::put(s, &keys::eth_approval_proven(w, change), &rec).unwrap();
}

/// Each keyType-3 signer's approval of `t` with its list on record on
/// `s`, live at τ: the reference's records, ending at τ + 1.
fn approve(s: &mut State, x: &X, t: &SignedTx) {
    let list = list_of(t);
    let change = change_of(&t.tx_id().unwrap(), &list);
    for e in list.iter().filter(|e| e.key_type == KEY_TYPE_CONTRACT) {
        put_record(s, &e.address, &change, x.record(x.tau + 1));
    }
}

/// The rule set the cases run under on network `nid`: the champions'
/// preview with co-signing opened at rule version 17 and the section at
/// rule version 18 (`approvals::opened`, as row 18's entry leaves the
/// gate shut), the gate the contract's address.
fn rules_on(nid: B32) -> Rules {
    let r = Rules::champions_preview(nid);
    let r = cosign::opened(Rules { version: cosign::FROM_RULE_VERSION, ..r }, cosign::FROM_RULE_VERSION);
    let r = ap::opened(Rules { version: ap::RULE_VERSION, ..r }, APPROVALS_CONTRACT);
    assert!(r.champions() && r.wallet_cosign_open() && r.wallet_policies() && ap::contract_wallets(&r));
    r
}

/// On the first chain's network, the file's.
fn rules() -> Rules {
    rules_on(NID)
}

fn frozen() -> Rules {
    Rules { eth_input_frozen: 1, ..rules() }
}

fn block(t: u64) -> Block {
    Block { height: 9, time_ms: t }
}

/// Steps 1 to 9 of `bytes` on `s` at block time `t`, with step 8's first
/// pass over a list that holds a keyType-3 entry, as a block hands it to
/// execution (`tx::admit_listed`).
fn admitted(s: &State, r: &Rules, bytes: &[u8], t: u64) -> Result<(Admitted, Signers, Vec<ListEntry>), Reject> {
    match tx::admit_listed(s, bytes, r, &block(t), &Native) {
        Ok(x) => Ok(x),
        Err(Fail::Rule(e)) => Err(e),
        Err(Fail::Stop(e)) => panic!("{e}"),
    }
}

fn admits(s: &State, r: &Rules, bytes: &[u8], t: u64) -> Result<(), Reject> {
    admitted(s, r, bytes, t).map(|_| ())
}

/// Steps 1 to 10 of `bytes` on `s` at block time `t`, with section 6's
/// fee step at the file's floors, as a block runs them
/// (`tx::execute_charged_in`, step 8's list handed on).
fn charged(s: &State, r: &Rules, x: &X, bytes: &[u8], t: u64) -> Result<Executed, Reject> {
    let (adm, signers, listed) = admitted(s, r, bytes, t)?;
    let fee_rules = FeeRules::v1();
    let base = vec![(1, x.per_byte), (2, x.per_ru)];
    let fees = BlockFees { fee_rules: &fee_rules, base_fees: base, ru_so_far: 0, proposer: ([0xb0; 32], [0xb1; 32]) };
    let step = FeeStep::new(&fees, signers.fee_allowance, r);
    let params = Params::new(r.clone());
    let held = HeldLists::new();
    let env = Env { block: block(t), params: &params, tdh: &held, entry_ordinal: &EntryOrdinal::new() };
    let rosters = &chain_exec::consensus::NoRosters;
    match tx::execute_charged_in(s, &env, rosters, &adm, &signers.cosigners, &listed, &step).unwrap() {
        TxOutcome::Executed(e) => Ok(e),
        TxOutcome::Inadmissible(e) => Err(e),
    }
}

/// The import done: no identity yet.
fn world() -> State {
    let mut s = State::new();
    let done = IdentityImport { file_hash: [1; 32], count: 3, next: 3, start_ms: 0, done_height: 2 };
    typed::put(&mut s, &keys::identity_import(), &done).unwrap();
    s
}

fn wallet_member(a: &[u8; 20]) -> PolicyMember {
    PolicyMember { kind: MEMBER_WALLET, id: address_word(a) }
}

fn m(i: u8) -> PolicyNode {
    PolicyNode::new(node::MEMBER, vec![], vec![i])
}

/// ALL over members 0 to `n` - 1.
fn all_of(n: u8) -> Vec<PolicyNode> {
    let mut nodes: Vec<PolicyNode> = (0..n).map(m).collect();
    nodes.push(PolicyNode::new(node::ALL, (0..n).collect(), vec![]));
    nodes
}

/// MONEY and POLICY by `nodes`.
fn classes(nodes: Vec<PolicyNode>) -> Vec<(u8, Vec<PolicyNode>)> {
    vec![(class::MONEY, nodes.clone()), (class::POLICY, nodes)]
}

fn policy_of(members: &[[u8; 20]], nodes: Vec<PolicyNode>) -> Policy {
    Policy::from_rules(members.iter().map(wallet_member).collect(), classes(nodes))
}

/// S, a shared account of `members`, MONEY and POLICY by `nodes`.
fn shared(s: &mut State, x: &X, members: &[[u8; 20]], nodes: Vec<PolicyNode>) {
    let sp = Principal { kind: Principal::SHARED, status: Principal::ACTIVE, ..Principal::default() };
    typed::put(s, &keys::principal(&x.s), &sp).unwrap();
    let rec = AccountPolicy { policy: policy_of(members, nodes), pending: None, seq: 0 };
    policy::put(s, &x.s, &rec).unwrap();
}

/// Wallet `w`'s own rules (rule version 9): `members`, MONEY and POLICY
/// ALL of them.
fn own_rules(s: &mut State, w: &[u8; 20], members: &[[u8; 20]]) {
    let n = u8::try_from(members.len()).unwrap();
    let pol = WalletPolicy::from_rules(members.iter().map(wallet_member).collect(), classes(all_of(n)), 0, 7);
    wallet::put(s, w, &WalletRecord::first(pol), false).unwrap();
}

/// p, an identity with K its anchor, C and A7 joined, and no policy.
fn identity(s: &mut State, x: &X) {
    let pr = Principal {
        kind: Principal::PERSON,
        status: Principal::ACTIVE,
        created_height: 1,
        anchor: x.k,
        ..Principal::default()
    };
    typed::put(s, &keys::principal(&x.p), &pr).unwrap();
    for (a, via) in [(x.k, AddressBinding::ANCHOR), (x.c, membership::VIA_JOINED), (x.a7, membership::VIA_JOINED)] {
        membership::bind(s, &x.p, &a, via, 0, 1, false).unwrap();
    }
}

/// H held, its timestamp `time` in seconds.
fn put_header(s: &mut State, x: &X, time: u64) {
    typed::put(s, &keys::eth_header(x.h), &EthHeader { timestamp: time, ..EthHeader::default() }).unwrap();
}

/// `word` at the approvals contract's slot `slot`, proven at H.
fn put_slot(s: &mut State, x: &X, slot: &B32, word: B32) {
    let k = keys::eth_slot(x.h, &APPROVALS_CONTRACT, slot);
    typed::put(s, &k, &EthSlot { proven: 1, word, expires_ms: u64::MAX }).unwrap();
}

/// `w`'s account proven at block `at`: `exists`, its code hash `code`.
fn put_account(s: &mut State, at: u64, w: &[u8; 20], exists: u8, code: B32) {
    let account = EthAccount { exists, code_hash: code, expires_ms: u64::MAX, ..EthAccount::default() };
    typed::put(s, &keys::eth_account(at, w), &account).unwrap();
}

/// `w` with bit `bit` of the uint256 it holds set.
fn with_bit(mut w: B32, bit: usize) -> B32 {
    w[31 - bit / 8] |= 1 << (bit % 8);
    w
}

/// `w`'s Receivable as stored.
fn receivable_of(s: &State, w: &[u8; 20]) -> Option<Vec<u8>> {
    StateView::get(s, &keys::receivable(w)).unwrap()
}

/// The Receivable values the one way to sign reads, each as this code
/// writes it: a key signer's at version 1 (a key's signature), a
/// champion's wallet's at version 2 with bit 0, and an approval signer's
/// at version 2 with APPROVAL_SIGNER, bit 1 (a proof's mark).
#[derive(Clone, Copy)]
enum Mark {
    Key,
    Champion,
    Approval,
}

/// `w` given mark `m` where it has no Receivable.
fn mark(s: &mut State, w: &[u8; 20], m: Mark) {
    assert_eq!(receivable_of(s, w), None, "a mark over none");
    match m {
        Mark::Key => records::write(s, &keys::receivable(w), vec![]).unwrap(),
        Mark::Champion => champions::mark_wallet(s, w).unwrap(),
        Mark::Approval => chain_exec::approvals::prove_signer(s, w).unwrap(),
    }
}

/// K's APPROVAL_PROVE of `o` at `nonce` on network `nid`, the file's
/// header with its window moved to block time `t`, so signed again: for
/// the file's own body at nonce 0, at τ and on the file's network, the
/// file's header.
fn prove_tx(x: &X, o: &ApprovalProve, nonce: u64, t: u64, nid: B32) -> Vec<u8> {
    let shift = t - x.tau;
    let (not_before, expires_at) = (x.ph.not_before + shift, x.ph.expires_at + shift);
    let h = TxHeader { nonce, not_before, expires_at, ..x.ph.clone() };
    assert_eq!(h.max_work, ap::least_max_work(rules().state_ru_per_byte), "the file's least maxWork");
    let op = Op::ApprovalProve(o.clone());
    signed(&h, &op, nid, |id| vec![key_wallet().entry(id)]).encode().unwrap()
}

/// A world K sends APPROVAL_PROVE in, and K's next nonce there.
struct Prover {
    s: State,
    nonce: u64,
}

impl Prover {
    /// The import done and K's address holding 1,000 of `r`'s currency.
    fn new(x: &X, r: &Rules) -> Prover {
        let mut s = world();
        money::credit(&mut s, HolderKind::Address, &address_word(&x.k), &r.currency_asset, 1_000 * ONE).unwrap();
        Prover { s, nonce: 0 }
    }

    /// `new`'s world with H held, C's approval proven at H in the withCode
    /// root and C's code at G0: the reference's `proven_world`.
    fn proven(x: &X, r: &Rules) -> Prover {
        let mut w = Prover::new(x, r);
        put_header(&mut w.s, x, x.h_time);
        put_slot(&mut w.s, x, &x.slot, ap::word(x.b, x.facts));
        put_account(&mut w.s, x.g0, &x.c, 1, x.safe);
        w
    }

    /// K's APPROVAL_PROVE of `o` under `r` at block time `t`, admitted and
    /// executed: its handler's code and detail. Its state is kept, and K's
    /// nonce moves on, when `keep`.
    fn run(&mut self, x: &X, r: &Rules, o: &ApprovalProve, t: u64, keep: bool) -> Result<(), Reject> {
        let bytes = prove_tx(x, o, self.nonce, t, r.network_id);
        let e = charged(&self.s, r, x, &bytes, t).unwrap_or_else(|e| panic!("inadmissible: {e:?}"));
        if keep {
            self.s.apply(&e.diff).unwrap();
            self.nonce += 1;
        }
        match e.code {
            0 => Ok(()),
            code => Err(Reject { code, detail: e.detail }),
        }
    }

    /// `run` of the file's body at τ with `word` at C's slot.
    fn with_word(&mut self, x: &X, r: &Rules, word: B32, keep: bool) -> Result<(), Reject> {
        put_slot(&mut self.s, x, &x.slot, word);
        self.run(x, r, &x.pb, x.tau, keep)
    }
}

/// The expiry queue's APPROVAL_PROVEN_END items in bucket order, from τ's
/// bucket to the one three lifetimes on. No item leaves the queue here.
fn ends(s: &State, x: &X) -> Vec<queue::Item> {
    let (from, to) = (x.tau / queue::BUCKET_MS, (x.tau + 3 * x.lifetime) / queue::BUCKET_MS);
    let mut out = Vec::new();
    for bucket in from..=to {
        for seq in 0..queue::bucket_count(s, queue::EXPIRY, bucket).unwrap() {
            let it = queue::item(s, queue::EXPIRY, bucket, seq).unwrap();
            if it.kind == ap::APPROVAL_PROVEN_END {
                out.push(it);
            }
        }
    }
    out
}

/// A case's `after` against state `s`: the records of `pairs` that exist,
/// the queue's APPROVAL_PROVEN_END items and the Receivables of `wallets`
/// that exist, each as the file lists them.
fn check_after(s: &State, x: &X, after: &Json, pairs: &[([u8; 20], B32)], wallets: &[[u8; 20]], name: &str) {
    let mut held = Vec::new();
    for (w, change) in pairs {
        let k = keys::eth_approval_proven(w, change);
        if records::exists(s, &k).unwrap() {
            held.push((*w, *change, typed::get::<EthApprovalProven, _>(s, &k).unwrap()));
        }
    }
    let record = |e: &Json| {
        let rec = EthApprovalProven {
            expires_ms: n(&e["expiresMs"]),
            number: n(&e["number"]),
            eth_block: n(&e["ethBlock"]),
            code_at: n(&e["codeAt"]),
            facts: n(&e["facts"]),
        };
        (a20(&e["wallet"]), b32(&e["changeId"]), rec)
    };
    let listed: Vec<_> = list(&after["ethApprovalProven"]).iter().map(record).collect();
    assert_eq!(held, listed, "{name}: the records");
    let item = |q: &Json| queue::Item {
        kind: word16(&q["kind"]),
        due_time: n(&q["dueTime"]),
        object_ref: b32(&q["objectRef"]),
        data: b(&q["data"]),
    };
    let queued: Vec<queue::Item> = list(&after["queue"]).iter().map(item).collect();
    assert_eq!(ends(s, x), queued, "{name}: the queue");
    let read = |w: &[u8; 20]| receivable_of(s, w).map(|v| (*w, v));
    let value = |e: &Json| (a20(&e["address"]), b(&e["value"]));
    let mut got: Vec<_> = wallets.iter().filter_map(read).collect();
    let mut values: Vec<_> = list(&after["receivable"]).iter().map(value).collect();
    got.sort();
    values.sort();
    assert_eq!(got, values, "{name}: the Receivables");
}

/// `op` of account `account` by its handler (`handlers::run`) on a copy
/// of `s`, K signing entry 0 alone: for S as a member, for p as a wallet.
fn member_check(s: &State, x: &X, account: B32, op: &Op) -> Result<(), Reject> {
    let params = Params::new(rules());
    let header = TxHeader { principal: account, ..x.sh_hdr.clone() };
    let signer = if account == x.s { Signer::Member { address: x.k } } else { Signer::Wallet { address: x.k } };
    let (tx_id, at, held, ordinal) = ([0x6d; 32], block(x.tau), HeldLists::new(), EntryOrdinal::new());
    let cx = Cx {
        header: &header,
        tx_id: &tx_id,
        signer: &signer,
        block: &at,
        params: &params,
        tdh: &held,
        rosters: &chain_exec::consensus::NoRosters,
        meter: &chain_exec::meter::UNMETERED,
        fee: None,
        entry_ordinal: &ordinal,
        cosigners: &[],
        signer_key: Some(x.k),
        signed: &[],
    };
    let mut copy = Overlay::new(s);
    match handlers::run(&mut copy, &cx, op) {
        Ok(()) => Ok(()),
        Err(Fail::Rule(r)) => Err(r),
        Err(Fail::Stop(e)) => panic!("{e}"),
    }
}

#[test]
fn every_refusal_group_runs() {
    let sum = Sha256::digest(FILE);
    assert_eq!(hex(&sum).trim_start_matches("0x"), FILE_SHA256, "chain-tx's pinned copy");
    let f = file();
    let groups: Vec<&str> = f["refusals"].as_object().unwrap().keys().map(String::as_str).collect();
    assert_eq!(groups, GROUPS);
}

/// step8 in the file's order on one world, through admission: C's own
/// transfer by its record's end and the input's freeze, then S's
/// transfers, their keyType-3 co-signers' approvals and the list's three
/// passes.
#[test]
fn step_8() {
    let f = file();
    let x = X::new(&f);
    let (r, t) = (rules(), x.tau);
    let mut w = world();
    let cases = list(&f["refusals"]["step8"]);
    assert_eq!(cases.len(), 13);
    let (k0, cs, ds) = (x.sigs4[0].clone(), cosigner(&x.c), cosigner(&x.d));
    let decode = |bytes: &[u8]| SignedTx::decode(bytes).unwrap();
    for c in cases {
        let name = s(&c["case"]);
        let got = match name {
            "no proven record" => admits(&w, &r, &x.transfer1, t),
            "a record whose expiresMs is the block's time" => {
                put_record(&mut w, &x.c, &x.cid1, x.record(t));
                admits(&w, &r, &x.transfer1, t)
            }
            "a live record: admitted" => {
                put_record(&mut w, &x.c, &x.cid1, x.record(t + 1));
                admits(&w, &r, &x.transfer1, t)
            }
            "the same while ethInputFrozen is 1" => admits(&w, &frozen(), &x.transfer1, t),
            "a shared account's transaction, C and D co-signing: both approvals" => {
                shared(&mut w, &x, &[x.k, x.c, x.d], all_of(3));
                let bytes = x.shared_tx(vec![k0.clone(), cs.clone(), ds.clone()]);
                approve(&mut w, &x, &decode(&bytes));
                admits(&w, &r, &bytes, t)
            }
            "the same with a keyType-5 co-signer whose proof is empty: 0x0215 KEY_DESC, its item, in pass 1" => {
                let pk5 = SigEntry { role: 2, key_type: 5, sig: vec![0; 64], proof: vec![] };
                admits(&w, &r, &x.shared_tx(vec![k0.clone(), cs.clone(), ds.clone(), pk5]), t)
            }
            "the same txId with D swapped for F: the list's signersHash changes, the first keyType-3 entry fails" => {
                admits(&w, &r, &x.shared_tx(vec![k0.clone(), cs.clone(), cosigner(&x.fw)]), t)
            }
            "the co-signers in the other order, with no approval of that list: pass 2 fails first" => {
                admits(&w, &r, &x.shared_tx(vec![k0.clone(), ds.clone(), cs.clone()]), t)
            }
            "the same with both approving that order: pass 3 refuses it, the co-signers must ascend" => {
                let bytes = x.shared_tx(vec![k0.clone(), ds.clone(), cs.clone()]);
                approve(&mut w, &x, &decode(&bytes));
                admits(&w, &r, &bytes, t)
            }
            "a keyType-3 co-signer carrying entry 0's address, approved: pass 3, one key, one entry" => {
                let bytes = x.shared_tx(vec![k0.clone(), cosigner(&x.k)]);
                approve(&mut w, &x, &decode(&bytes));
                admits(&w, &r, &bytes, t)
            }
            "a shared account's transaction with a keyType-3 co-signer and two role-8 entries, C approving it" => {
                // S's members K, C and M, M a wallet with its own rules
                // over its two keys, each proven.
                shared(&mut w, &x, &[x.k, x.c, x.m], all_of(3));
                own_rules(&mut w, &x.m, &[x.m1, x.m2]);
                for a in [x.m1, x.m2] {
                    champions::prove(&mut w, &a).unwrap();
                }
                let t4 = decode(&x.shared4);
                assert_eq!(change_of(&t4.tx_id().unwrap(), &list_of(&t4)), b32(&f["sharedTransaction"]["changeId"]));
                approve(&mut w, &x, &t4);
                admits(&w, &r, &x.shared4, t)
            }
            "the same txId with M's first key signing for N: signersHash changes, C's approval is not of this list" => {
                admits(&w, &r, &x.shared_tx(x.sigs_sw.clone()), t)
            }
            "the role-8 entries out of (wallet, key address) order, C approving that list: pass 3" => {
                let mut swapped = x.sigs4.clone();
                swapped.swap(2, 3);
                let bytes = x.shared_tx(swapped);
                approve(&mut w, &x, &decode(&bytes));
                admits(&w, &r, &bytes, t)
            }
            other => panic!("a step8 case this test doesn't know: {other}"),
        };
        assert_eq!(outcome(&got), want(c), "{name}");
    }
}

/// step9, each case on its own world through admission, each keyType-3
/// signer's approval on record: a keyType-3 entry for p, an identity with
/// K, C and A7 bound and no policy, fails 0x0205 at its item; at principal
/// zero, for S, and under a key wallet's own rules it is admitted;
/// APPROVAL_PROVE for S is no operation of a shared account's.
#[test]
fn step_9() {
    let f = file();
    let x = X::new(&f);
    let (r, t, k) = (rules(), x.tau, key_wallet());
    let cases = list(&f["refusals"]["step9"]);
    assert_eq!(cases.len(), 9);
    for c in cases {
        let name = s(&c["case"]);
        let mut w = world();
        let tx = match name {
            "entry 0 of keyType 3, its own account (principal zero)" => SignedTx::decode(&x.transfer1).unwrap(),
            "entry 0 of keyType 3 for an identity" => {
                identity(&mut w, &x);
                let h = TxHeader { principal: x.p, ..x.hdr1.clone() };
                signed(&h, &x.body1, NID, |_| vec![e0()])
            }
            "a keyType-3 co-signer for an identity" => {
                identity(&mut w, &x);
                let h = TxHeader { principal: x.p, ..x.sh_hdr.clone() };
                signed(&h, &x.body1, NID, |id| vec![k.entry(id), cosigner(&x.c)])
            }
            "entry 0 of keyType 3 for a shared account" => {
                shared(&mut w, &x, &[x.c], vec![m(0)]);
                let h = TxHeader { principal: x.s, ..x.hdr1.clone() };
                signed(&h, &x.body1, NID, |_| vec![e0()])
            }
            "a keyType-3 co-signer for a shared account" => {
                shared(&mut w, &x, &[x.k, x.c], all_of(2));
                signed(&x.sh_hdr, &x.body1, NID, |id| vec![k.entry(id), cosigner(&x.c)])
            }
            "a keyType-3 co-signer of a key wallet's own rules (principal zero)" => {
                own_rules(&mut w, &x.k, &[x.k, x.c]);
                let h = TxHeader { principal: ZERO32, ..x.sh_hdr.clone() };
                signed(&h, &x.body1, NID, |id| vec![k.entry(id), cosigner(&x.c)])
            }
            "APPROVAL_PROVE with principal zero" => SignedTx::decode(&x.prove_zero).unwrap(),
            "APPROVAL_PROVE with an identity's principal" => {
                identity(&mut w, &x);
                SignedTx::decode(&x.prove_p).unwrap()
            }
            "APPROVAL_PROVE with a shared account's principal" => {
                shared(&mut w, &x, &[x.k, x.c], all_of(2));
                let h = TxHeader { principal: x.s, ..x.ph.clone() };
                signed(&h, &Op::ApprovalProve(x.pb.clone()), NID, |id| vec![k.entry(id)])
            }
            other => panic!("a step9 case this test doesn't know: {other}"),
        };
        approve(&mut w, &x, &tx);
        assert_eq!(outcome(&admits(&w, &r, &tx.encode().unwrap(), t)), want(c), "{name}");
    }
}

/// step9Order through admission: 0x0205 for a keyType-3 entry comes before
/// the champions' signer rule (0x3152), the first check of the wallet
/// signers. N stands for the file's W, marked as a champion's wallet, and D
/// is the third case's keyType-3 co-signer, above N (the module's doc).
#[test]
fn step_9_order() {
    let f = file();
    let x = X::new(&f);
    let (r, t, k, wn) = (rules(), x.tau, key_wallet(), other_wallet());
    assert!(x.nw < x.d, "the co-signers ascend");
    let cases = list(&f["refusals"]["step9Order"]);
    assert_eq!(cases.len(), 3);
    for c in cases {
        let name = s(&c["case"]);
        let mut w = world();
        champions::mark_wallet(&mut w, &x.nw).unwrap();
        let tx = match name {
            "a keyType-3 entry 0 for an identity, W co-signing: 0x0205, entry 0's item, before 0x3152" => {
                identity(&mut w, &x);
                let h = TxHeader { principal: x.p, ..x.hdr1.clone() };
                signed(&h, &x.body1, NID, |id| vec![e0(), wn.cosigner_entry(id)])
            }
            "the same for a shared account: 0x3152, W's item" => {
                shared(&mut w, &x, &[x.c, x.nw], all_of(2));
                let h = TxHeader { principal: x.s, ..x.hdr1.clone() };
                signed(&h, &x.body1, NID, |id| vec![e0(), wn.cosigner_entry(id)])
            }
            LATER_ENTRY => {
                identity(&mut w, &x);
                let h = TxHeader { principal: x.p, ..x.sh_hdr.clone() };
                signed(&h, &x.body1, NID, |id| vec![k.entry(id), wn.cosigner_entry(id), cosigner(&x.d)])
            }
            other => panic!("a step9Order case this test doesn't know: {other}"),
        };
        approve(&mut w, &x, &tx);
        assert_eq!(outcome(&admits(&w, &r, &tx.encode().unwrap(), t)), want(c), "{name}");
    }
}

/// approvalProve in the file's order, admitted and executed: the handler's
/// checks 1 to 8 and its effects, the wallet's mark among them, on the
/// reference's world (`Prover::proven`), with a second one for the case
/// before approvalFactsUntil and a devnet one; then approvalProvenEnd, the
/// items those cases queued.
#[test]
fn approval_prove_then_its_ends() {
    let f = file();
    let x = X::new(&f);
    let (r, t, pb, good) = (rules(), x.tau, x.pb.clone(), ap::word(x.b, x.facts));
    let pair = [(x.c, x.cid1)];
    let at = |code_at: u64| ApprovalProve { code_at, ..pb.clone() };
    let mut wp = Prover::proven(&x, &r);
    // The file's own bytes, K's at nonce 0 and τ, at the least maxWork:
    // admitted and executed, every check passing (dropped).
    let own = charged(&wp.s, &r, &x, &x.prove_zero, t).map(|e| (e.code, e.detail));
    assert_eq!(own, Ok((0, 0)), "the file's own bytes");
    let cases = list(&f["refusals"]["approvalProve"]);
    assert_eq!(cases.len(), 27);
    for c in cases {
        let name = s(&c["case"]);
        let keep = c.get("after").is_some();
        let mut on_wp = true;
        let got = match name {
            "1. ethInputFrozen is 1" => wp.run(&x, &frozen(), &pb, t, keep),
            "2. header H is not held" => {
                records::remove(&mut wp.s, &keys::eth_header(x.h)).unwrap();
                wp.run(&x, &r, &pb, t, keep)
            }
            "2. H's timestamp at approvalFactsUntil" => {
                put_header(&mut wp.s, &x, ap::APPROVAL_FACTS_UNTIL);
                wp.run(&x, &r, &pb, t, keep)
            }
            "2. H's timestamp a second before approvalFactsUntil: every check passes, recorded" => {
                on_wp = false;
                let mut wq = Prover::proven(&x, &r);
                put_header(&mut wq.s, &x, ap::APPROVAL_FACTS_UNTIL - 1);
                let got = wq.run(&x, &r, &pb, t, keep);
                check_after(&wq.s, &x, &c["after"], &pair, &[x.c], name);
                got
            }
            "3. the slot is not proven at H" => {
                put_header(&mut wp.s, &x, x.h_time);
                records::remove(&mut wp.s, &keys::eth_slot(x.h, &APPROVALS_CONTRACT, &x.slot)).unwrap();
                wp.run(&x, &r, &pb, t, keep)
            }
            "3. another network's id: the slot this chain computes is not the one proven" => {
                let devnet = rules_on(network_id_p28_devnet());
                let mut wv = Prover::new(&x, &devnet);
                put_header(&mut wv.s, &x, x.h_time);
                put_slot(&mut wv.s, &x, &x.slot, good);
                wv.run(&x, &devnet, &pb, t, keep)
            }
            "4. the slot proven empty" => wp.with_word(&x, &r, ZERO32, keep),
            "4. an approval made without code: in withoutCode, which is never read; the withCode slot is empty" => {
                let without = ap::slot(&x.c, &NID, &x.cid1, ap::ROOT_WITHOUT_CODE);
                put_slot(&mut wp.s, &x, &without, ap::word(x.b, 0));
                wp.run(&x, &r, &pb, t, keep)
            }
            "5. a word with bit 120 set" => wp.with_word(&x, &r, with_bit(good, 120), keep),
            "5. a word with bit 255 set" => wp.with_word(&x, &r, with_bit(good, 255), keep),
            "5. B zero" => wp.with_word(&x, &r, ap::word(0, x.facts), keep),
            "5. B above number" => wp.with_word(&x, &r, ap::word(x.h + 1, x.facts), keep),
            "5. B equal to number: on to check 6 and 7, which pass" => {
                wp.with_word(&x, &r, ap::word(x.h, x.facts), keep)
            }
            "6. a delegation designator's facts" => wp.with_word(&x, &r, ap::word(x.b, ap::DELEGATION_FACTS), keep),
            "6. facts no reviewed fork produces: a length of zero with a non-zero prefix" => {
                wp.with_word(&x, &r, ap::word(x.b, 0x0060_8060), keep)
            }
            "6. facts no reviewed fork produces: three bytes 0xef0100" => {
                wp.with_word(&x, &r, ap::word(x.b, 0x03EF_0100), keep)
            }
            "6. facts no reviewed fork produces: a length of two with a non-zero third byte" => {
                wp.with_word(&x, &r, ap::word(x.b, 0x0260_8001), keep)
            }
            "7. codeAt equal to B" => {
                put_slot(&mut wp.s, &x, &x.slot, good);
                wp.run(&x, &r, &at(x.b), t, keep)
            }
            "7. codeAt above B" => wp.run(&x, &r, &at(x.b + 1), t, keep),
            "7. no account fact at codeAt" => wp.run(&x, &r, &at(x.g0 + 1), t, keep),
            "7. an account with empty code at codeAt" => {
                put_account(&mut wp.s, x.g0, &x.c, 1, ap::EMPTY_CODE_HASH);
                wp.run(&x, &r, &pb, t, keep)
            }
            "7. an account proven absent at codeAt" => {
                put_account(&mut wp.s, x.g0, &x.c, 0, ZERO32);
                wp.run(&x, &r, &pb, t, keep)
            }
            // Check 8, the one way to sign: C's Receivable a key signer's,
            // C's code at G0 again, so checks 1 to 7 pass.
            "8. the wallet signs by key, a v1 Receivable: writes nothing" => {
                put_account(&mut wp.s, x.g0, &x.c, 1, x.safe);
                mark(&mut wp.s, &x.c, Mark::Key);
                wp.run(&x, &r, &pb, t, keep)
            }
            "8. the wallet signs by key, a champion's wallet's, bit 0: writes nothing" => {
                records::remove(&mut wp.s, &keys::receivable(&x.c)).unwrap();
                mark(&mut wp.s, &x.c, Mark::Champion);
                wp.run(&x, &r, &pb, t, keep)
            }
            "every check passes: recorded, an APPROVAL_PROVEN_END queued" => {
                records::remove(&mut wp.s, &keys::receivable(&x.c)).unwrap();
                wp.run(&x, &r, &pb, t, keep)
            }
            "the same proof again while the record lives: writes nothing" => wp.run(&x, &r, &pb, t + 1, keep),
            "the same at the record's expiresMs: a new record and item" => wp.run(&x, &r, &pb, t + x.lifetime, keep),
            other => panic!("an approvalProve case this test doesn't know: {other}"),
        };
        assert_eq!(outcome(&got), want(c), "{name}");
        if keep && on_wp {
            check_after(&wp.s, &x, &c["after"], &pair, &[x.c], name);
        }
    }
    // APPROVAL_PROVEN_END: the item of the first record, written again
    // since, and the item of the second.
    let cases = list(&f["refusals"]["approvalProvenEnd"]);
    assert_eq!(cases.len(), 4);
    let queued = ends(&wp.s, &x);
    assert_eq!(queued.len(), 2);
    let record = keys::eth_approval_proven(&x.c, &x.cid1);
    for c in cases {
        let name = s(&c["case"]);
        let it = match name {
            "the first item, whose record was written again with a later expiresMs: does nothing" => &queued[0],
            "the second item at its due time: deletes the record" => &queued[1],
            "the same item again: the record is gone, nothing" => &queued[1],
            "after the three" => {
                check_after(&wp.s, &x, &c["after"], &pair, &[x.c], name);
                continue;
            }
            other => panic!("an approvalProvenEnd case this test doesn't know: {other}"),
        };
        let held = records::exists(&wp.s, &record).unwrap();
        items::run_item(&mut wp.s, it, it.due_time, &r.currency_asset).unwrap();
        let acted = held && !records::exists(&wp.s, &record).unwrap();
        assert_eq!(acted, c["acted"].as_bool().unwrap(), "{name}");
    }
}

/// firstApproval, admitted and executed: F, with no code at G0, proves
/// nothing and is not marked; proven by its code at B - 1, the head after
/// its creation, it is marked; not where F was created in B itself, at
/// B - 1 or at B.
#[test]
fn first_approval() {
    let f = file();
    let x = X::new(&f);
    let (r, t) = (rules(), x.tau);
    let cases = list(&f["refusals"]["firstApproval"]);
    assert_eq!(cases.len(), 4);
    let slot = ap::prove_slot(&x.fw, &NID, &x.cid1);
    let fb = ApprovalProve { wallet: x.fw, ..x.pb.clone() };
    let at = |code_at: u64| ApprovalProve { code_at, ..fb.clone() };
    let (mut wf, mut wg) = (Prover::new(&x, &r), Prover::new(&x, &r));
    for w in [&mut wf, &mut wg] {
        put_header(&mut w.s, &x, x.h_time);
        put_slot(&mut w.s, &x, &slot, ap::word(x.b, x.facts));
    }
    put_account(&mut wf.s, x.g0, &x.fw, 0, ZERO32);
    put_account(&mut wg.s, x.b - 1, &x.fw, 0, ZERO32);
    for c in cases {
        let name = s(&c["case"]);
        let keep = c.get("after").is_some();
        let got = match name {
            "F's code is not at G0, the head before its creation" => {
                let got = wf.run(&x, &r, &fb, t, keep);
                check_after(&wf.s, &x, &c["after"], &[(x.fw, x.cid1)], &[x.fw], name);
                got
            }
            "F's code at B - 1, fetched at the head after its creation: recorded" => {
                put_account(&mut wf.s, x.b - 1, &x.fw, 1, x.safe);
                let got = wf.run(&x, &r, &at(x.b - 1), t, keep);
                check_after(&wf.s, &x, &c["after"], &[(x.fw, x.cid1)], &[x.fw], name);
                got
            }
            "F created in block B itself: no code at B - 1, never counts" => wg.run(&x, &r, &at(x.b - 1), t, keep),
            "nor at B" => wg.run(&x, &r, &at(x.b), t, keep),
            other => panic!("a firstApproval case this test doesn't know: {other}"),
        };
        assert_eq!(outcome(&got), want(c), "{name}");
    }
}

/// useUp, admitted and executed: C's transfer by its live record deletes
/// it and proves C with APPROVAL_SIGNER, and the same bytes again fail
/// step 8. Then policyMembers: C's Receivable so written and a key
/// wallet's, and the member checks of POLICY_SET and RECOVERY_START.
#[test]
fn use_up_then_policy_members() {
    let f = file();
    let x = X::new(&f);
    let (r, t) = (rules(), x.tau);
    let mut wu = world();
    money::credit(&mut wu, HolderKind::Address, &address_word(&x.c), &r.currency_asset, 1_000 * ONE).unwrap();
    put_record(&mut wu, &x.c, &x.cid1, x.record(t + 1));
    let cases = list(&f["refusals"]["useUp"]);
    assert_eq!(cases.len(), 2);
    for c in cases {
        let name = s(&c["case"]);
        match name {
            "the transfer executes: C's record is deleted and its Receivable written" => {
                let e = charged(&wu, &r, &x, &x.transfer1, t).unwrap();
                assert_eq!((e.code, e.detail), (0, 0), "{name}");
                wu.apply(&e.diff).unwrap();
                check_after(&wu, &x, &c["after"], &[(x.c, x.cid1)], &[x.c], name);
            }
            "the same transaction again: its record is used" => {
                assert_eq!(outcome(&admits(&wu, &r, &x.transfer1, t)), want(c), "{name}");
            }
            other => panic!("a useUp case this test doesn't know: {other}"),
        }
    }
    // p with K, C and A7 bound; K and A7 proven by their keys, C by its
    // approval; S a shared account with no policy yet.
    let cases = list(&f["refusals"]["policyMembers"]);
    assert_eq!(cases.len(), 5);
    let mut wm = world();
    identity(&mut wm, &x);
    let sp = Principal { kind: Principal::SHARED, status: Principal::ACTIVE, ..Principal::default() };
    typed::put(&mut wm, &keys::principal(&x.s), &sp).unwrap();
    chain_exec::approvals::prove_signer(&mut wm, &x.c).unwrap();
    for a in [x.k, x.a7] {
        champions::prove(&mut wm, &a).unwrap();
    }
    let receivable = |s: &State, w: &[u8; 20]| StateView::get(s, &keys::receivable(w)).unwrap();
    assert_eq!(receivable(&wm, &x.c), receivable(&wu, &x.c), "C's as the envelope wrote it");
    let two = |v: [u8; 20], w: [u8; 20]| policy_of(&[v, w], all_of(2));
    for c in cases {
        let name = s(&c["case"]);
        let got = match name {
            ENVELOPE_WRITE => {
                let v1 = records::encode_value(keys::family::RECEIVABLE, vec![]).unwrap();
                let key_wallet_value = b(&c["keyWalletValue"]);
                assert_eq!(a20(&c["address"]), x.c);
                assert_eq!(receivable(&wu, &x.c), Some(b(&c["value"])), "{name}");
                assert_eq!(receivable(&wm, &x.k), Some(key_wallet_value.clone()), "{name}");
                assert_eq!(v1, key_wallet_value, "{name}");
                continue;
            }
            "p's POLICY_SET, a first policy naming K and C: C fails 0x2206, field 2, member 2" => {
                member_check(&wm, &x, x.p, &Op::PolicySet(two(x.k, x.c)))
            }
            "p's RECOVERY_START, its policy naming K, naming K and C: C fails 0x2206, field 2, member 2" => {
                let mut held = wm.fork();
                let rec = AccountPolicy { policy: policy_of(&[x.k], vec![m(0)]), pending: None, seq: 0 };
                policy::put(&mut held, &x.p, &rec).unwrap();
                member_check(&held, &x, x.p, &Op::RecoveryStart(two(x.k, x.c)))
            }
            "S's POLICY_SET naming K and C: a shared account takes C" => {
                member_check(&wm, &x, x.s, &Op::PolicySet(two(x.k, x.c)))
            }
            "p's POLICY_SET naming K and A7, proven by its key: admitted" => {
                member_check(&wm, &x, x.p, &Op::PolicySet(two(x.k, x.a7)))
            }
            other => panic!("a policyMembers case this test doesn't know: {other}"),
        };
        assert_eq!(outcome(&got), want(c), "{name}");
    }
}

/// oneWay through admission, each case on its own world with the
/// Receivables it names: K's own transfer by K's, also with the gate
/// closed; C's own transfer, its approval on record, by C's; the shared
/// transaction, C's approval on record, by each signer's, on the world
/// step8 admits it on but with M1 and M2 unproven; M co-signing by
/// approval and then by its keys; and C's APPROVAL_PROVE, executed, whose
/// mark, on K, which stands for an address that has a key, refuses K's
/// transfer.
#[test]
fn one_way() {
    let f = file();
    let x = X::new(&f);
    let (r, t) = (rules(), x.tau);
    let closed = Rules { approvals_contract: [0; 20], ..rules() };
    let cases = list(&f["refusals"]["oneWay"]);
    assert_eq!(cases.len(), 15);
    let t4 = SignedTx::decode(&x.shared4).unwrap();
    // C's own transfer's world: its approval live at τ.
    let own = || {
        let mut w = world();
        put_record(&mut w, &x.c, &x.cid1, x.record(t + 1));
        w
    };
    // The shared transaction's world: S of K, C and M, ALL of them, M's own
    // rules over M1 and M2, and C's approval of the list.
    let sharing = || {
        let mut w = world();
        shared(&mut w, &x, &[x.k, x.c, x.m], all_of(3));
        own_rules(&mut w, &x.m, &[x.m1, x.m2]);
        approve(&mut w, &x, &t4);
        w
    };
    let mut wr = Prover::proven(&x, &r);
    for c in cases {
        let name = s(&c["case"]);
        // The case's own bytes, K's transfer: entry 0 of keyType 1 at
        // principal zero.
        let by_k = || {
            let bytes = b(&c["signedTx"]);
            let h = SignedTx::decode(&bytes).unwrap().header;
            assert_eq!((h.principal, h.key_type, h.key_id), (ZERO32, 1, address_word(&x.k)), "{name}");
            bytes
        };
        let got = match name {
            "K's own transfer, keyType-1 entry 0, K's Receivable v1: admitted" => {
                let mut w = world();
                mark(&mut w, &x.k, Mark::Key);
                admits(&w, &r, &by_k(), t)
            }
            "the same with K's Receivable carrying APPROVAL_SIGNER: 0x021A, item 1" => {
                let mut w = world();
                mark(&mut w, &x.k, Mark::Approval);
                admits(&w, &r, &by_k(), t)
            }
            "the same with approvalsContract zero, the gate closed: still 0x021A, item 1" => {
                let mut w = world();
                mark(&mut w, &x.k, Mark::Approval);
                admits(&w, &closed, &by_k(), t)
            }
            "C's transfer, keyType-3 entry 0, its approval on record, C with no Receivable: admitted" => {
                admits(&own(), &r, &x.transfer1, t)
            }
            "the same with C's Receivable carrying APPROVAL_SIGNER: admitted" => {
                let mut w = own();
                mark(&mut w, &x.c, Mark::Approval);
                admits(&w, &r, &x.transfer1, t)
            }
            "the same with C's Receivable v1: 0x021B, item 1" => {
                let mut w = own();
                mark(&mut w, &x.c, Mark::Key);
                admits(&w, &r, &x.transfer1, t)
            }
            "the same with a champion's wallet's value, bit 0: 0x021B, item 1" => {
                let mut w = own();
                mark(&mut w, &x.c, Mark::Champion);
                admits(&w, &r, &x.transfer1, t)
            }
            "the shared transaction, C approving it, every Receivable absent: admitted" => {
                admits(&sharing(), &r, &x.shared4, t)
            }
            "the same with C's Receivable v1: 0x021B, item 2" => {
                let mut w = sharing();
                mark(&mut w, &x.c, Mark::Key);
                admits(&w, &r, &x.shared4, t)
            }
            "the same with K's carrying APPROVAL_SIGNER: 0x021A, item 1" => {
                let mut w = sharing();
                mark(&mut w, &x.k, Mark::Approval);
                admits(&w, &r, &x.shared4, t)
            }
            "the same with M's, the wallet the role-8 entries act for: 0x021A, item 3" => {
                let mut w = sharing();
                mark(&mut w, &x.m, Mark::Approval);
                admits(&w, &r, &x.shared4, t)
            }
            "the same with M2's, the second role-8 entry's key address: 0x021A, item 4" => {
                let mut w = sharing();
                mark(&mut w, &x.m2, Mark::Approval);
                admits(&w, &r, &x.shared4, t)
            }
            FIRST_SETS_THE_WAY => {
                // K's entry 0, M co-signing with keyType 3, then M1 and M2
                // acting for M; M's approval of the list on record.
                let bytes = b(&c["signedTx"]);
                let tm = SignedTx::decode(&bytes).unwrap();
                let entries: Vec<_> = list_of(&tm).iter().map(|e| (e.role, e.key_type, e.address, e.wallet)).collect();
                let role8 = |k: [u8; 20]| (cosign::ROLE, 1, k, Some(x.m));
                let listed = [(0, 1, x.k, None), (2, KEY_TYPE_CONTRACT, x.m, None), role8(x.m1), role8(x.m2)];
                assert_eq!(entries, listed, "{name}");
                let mut w = world();
                shared(&mut w, &x, &[x.k, x.m], all_of(2));
                own_rules(&mut w, &x.m, &[x.m1, x.m2]);
                approve(&mut w, &x, &tm);
                admits(&w, &r, &bytes, t)
            }
            "C's APPROVAL_PROVE: recorded, C marked" => {
                let got = wr.run(&x, &r, &x.pb, t, true);
                check_after(&wr.s, &x, &c["after"], &[(x.c, x.cid1)], &[x.c], name);
                got
            }
            "a key signature for an address so marked, before the approved transaction runs: 0x021A, item 1" => {
                let mut w = world();
                mark(&mut w, &x.k, Mark::Approval);
                assert_eq!(receivable_of(&w, &x.k), receivable_of(&wr.s, &x.c), "{name}: C's mark");
                admits(&w, &r, &by_k(), t)
            }
            other => panic!("a oneWay case this test doesn't know: {other}"),
        };
        assert_eq!(outcome(&got), want(c), "{name}");
    }
}

/// oneWaySides: each Receivable value as this code writes it, the side it
/// gives (`approvals::side_of`), and whether a key signature outside the
/// list, such as a champion's consent or a member's approval, is refused
/// for it (`approvals::key_refused`).
#[test]
fn one_way_sides() {
    let f = file();
    let x = X::new(&f);
    let r = rules();
    let cases = list(&f["refusals"]["oneWaySides"]);
    assert_eq!(cases.len(), 4);
    for c in cases {
        let name = s(&c["case"]);
        let mut w = world();
        match name {
            "no Receivable" => {}
            "v1" => mark(&mut w, &x.c, Mark::Key),
            "v2, CHAMPION_WALLET" => mark(&mut w, &x.c, Mark::Champion),
            "v2, APPROVAL_SIGNER" => mark(&mut w, &x.c, Mark::Approval),
            other => panic!("a oneWaySides case this test doesn't know: {other}"),
        }
        let value = c["value"].as_str().map(|v| unhex(v).unwrap());
        assert_eq!(receivable_of(&w, &x.c), value, "{name}: the value");
        let side = chain_exec::approvals::side_of(&w, &x.c).unwrap().map(|side| match side {
            Side::Key => "key",
            Side::Approval => "approval",
        });
        assert_eq!(side, c["side"].as_str(), "{name}: the side");
        let refused = chain_exec::approvals::key_refused(&w, &r, &x.c).unwrap();
        assert_eq!(refused, c["keyOutsideTheListRefused"].as_bool().unwrap(), "{name}");
    }
}
