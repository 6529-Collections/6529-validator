//! P61 "A contract wallet's delegate: rule version 19" (proposed): the
//! spec's vectors, `vectors-delegates.json`, chain-tx's pinned copy, run
//! against chain-exec. chain-tx's delegates_spec_vectors holds the bytes
//! to their sha256, the groups, the parties and the cases step 5 decides.
//! The groups that read or write state run here:
//! - record: the WalletDelegate record of W naming D, written by its one
//!   writer (`wallet_delegates::write_record`) at the block time as a
//!   first record, its key, its value and its size; and `wallet_delegate`
//!   reading it back.
//! - laterEntries, the attacks' swappedEntries and oneKeyOneEntry, oneWay,
//!   the gate's cases while the Ethereum input is frozen, DL1's cases that
//!   read the record, and the champions' signer rule: step 8 as the
//!   reference's `step8` runs it (`step8` here), over state that holds
//!   each appointment as one leaves it (`appointed`). Where the reference
//!   runs the whole admission, this runs step 8, which decides each such
//!   case's refusal, and a case the reference admits passes it. The
//!   envelope writes a delegate's Receivable on its first signature
//!   (`tx::envelope_writes_in`), and the signer rule reads a later entry's
//!   key address (`champions::signer_rule_keyed`).
//! - appointment, delegateTransfer, the attacks' keyTaken and
//!   oldAppointment, and DL2, DL5 to DL10's cases that read state: each
//!   transaction run whole as a block runs it, steps 1 to 10 with the fee
//!   charged at the approvals' vectors' floors (`charged`), on one state
//!   per group that the cases build as the reference's world does, the
//!   appointments approved, proven and executed (`appoint`). Where the
//!   reference admits alone, the run's writes are kept out of the state
//!   (`tried`). Where a case gives the state after it, the Nonces,
//!   Receivables and WalletDelegate records, and which approvals are still
//!   on record, are the file's (`check_after`).
//! - DL4, a contract wallet for its identity: admission alone (`admits`)
//!   on an identity p as each case binds it, and the member checks of p's
//!   POLICY_SET through its handler (`identity_policy_set`). And a key
//!   wallet's POLICY_SET whose rules name no key, run whole: walletRules'
//!   refusal in the handler.
//! - controlChange: a waiting control change's flags and term numbers from
//!   how its list signed (`control::signed_by`), its value at schemaVersion
//!   1 or 2 and that value's form, step 9's 1,133 bytes, and CONTROL_DUE's
//!   reasons 13 and 12 (`control::lapse_reason`) as appointments and
//!   renounces run while it waits.
//! - marks: a contract wallet's member approval's `marks` entry, its bytes
//!   as stored, and whether its bit counts at an execution
//!   (`proposal_actions::bit_counts`) as W's record and the rule set stand;
//!   and the entries its APPROVE and WITHDRAW write through the handler.

use chain_exec::champions;
use chain_exec::delegations::{self, DelegationKey, ALL_COLLECTIONS};
use chain_exec::fees::{BlockFees, FeeRules, FeeStep};
use chain_exec::handlers::{self, Cx};
use chain_exec::money;
use chain_exec::tdh::HeldLists;
use chain_exec::tx;
use chain_exec::typed::{
    self, AccountPolicy, AddressBinding, Delegation, EthApprovalProven, IdentityImport, Nonce, Principal,
};
use chain_exec::wallet_delegates::{record, wallet_delegate, write_record};
use chain_exec::{membership, policy, Block, EntryOrdinal, Env, Executed, Fail, Params, Signer, TxOutcome};
use chain_state::keys::{self, HolderKind};
use chain_state::state::{Overlay, StateView};
use chain_state::{records, State};
use chain_tx::approvals::{self as ap, APPROVALS_CONTRACT, KEY_TYPE_CONTRACT};
use chain_tx::codes::Reject;
use chain_tx::cosign;
use chain_tx::envelope::{self, Admitted, Recovered, SignedTx, WalletPolicy};
use chain_tx::hash::{address_word, hex, unhex, unhex32, word_address, B32, ZERO32};
use chain_tx::header::{SigEntry, TxHeader, ROLE_MERGE_SOURCE, ROLE_SPONSOR};
use chain_tx::ids::{asset_fake6529, NETWORK_ID_CHAIN_1};
use chain_tx::ops::{code, BalanceTransfer, IdentityJoin, Op};
use chain_tx::rules::Rules;
use chain_tx::schema::Value;
use chain_tx::shared::{class, node, Policy, PolicyMember, PolicyNode, MEMBER_WALLET};
use chain_tx::sig::Native;
use chain_tx::testing::Wallet;
use chain_tx::wallet_delegates::{
    self as wd, WalletDelegateRenounce, WalletDelegateSet, KEY_TYPE_DELEGATE, RECORD_BYTES,
};
use serde_json::Value as Json;

const FILE: &[u8] = include_bytes!("../../chain-tx/vectors/spec/vectors-delegates.json");

fn file() -> Json {
    serde_json::from_slice(FILE).unwrap()
}

fn s(j: &Json) -> &str {
    j.as_str().unwrap_or_else(|| panic!("not a string: {j}"))
}

fn a20(j: &Json) -> [u8; 20] {
    unhex(s(j)).and_then(|b| b.try_into().ok()).unwrap_or_else(|| panic!("not 20 bytes: {j}"))
}

/// The record: W's first appointment of D at the block time, as the
/// writer writes it, is the file's key and value, 126 bytes in the
/// state's count; read back, D signs for W.
#[test]
fn the_record() {
    let f = file();
    let (pt, rec) = (&f["parties"], &f["record"]);
    let (w, d, tau) = (a20(&pt["W"]), a20(&pt["D"]), pt["blockTime"].as_u64().unwrap());
    let mut st = State::new();
    let written = write_record(&mut st, &w, d, tau).unwrap();
    assert_eq!((written.delegate, written.set_at_ms, written.seq), (d, tau, 1));
    let k = keys::wallet_delegate(&w);
    assert_eq!(hex(&k), s(&rec["key"]));
    let v = st.get(&k).unwrap().unwrap();
    assert_eq!(hex(&v), s(&rec["value"]));
    assert_eq!(format!("0x{:04X}", keys::WALLET_DELEGATE_FAMILY), s(&rec["family"]));
    assert_eq!(rec["bytes"].as_u64(), Some(RECORD_BYTES));
    assert_eq!(u64::try_from(k.len() + v.len() + 64).unwrap(), RECORD_BYTES);
    assert_eq!(record(&st, &w).unwrap(), Some(written));
    assert_eq!(wallet_delegate(&st, &Rules::v1(NETWORK_ID_CHAIN_1), &w).unwrap(), Some(d));
}

fn b32(j: &Json) -> B32 {
    unhex32(s(j)).unwrap_or_else(|| panic!("not 32 bytes: {j}"))
}

fn b(j: &Json) -> Vec<u8> {
    unhex(s(j)).unwrap_or_else(|| panic!("not hex: {j}"))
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

/// A header as the file writes it.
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

/// A case's code and detail word as a result.
fn want(c: &Json) -> Result<(), Reject> {
    let code = u16::from_str_radix(s(&c["code"]).trim_start_matches("0x"), 16).unwrap();
    let detail = u32::from_str_radix(s(&c["detail"]).trim_start_matches("0x"), 16).unwrap();
    match code {
        0 => Ok(()),
        _ => Err(Reject { code, detail }),
    }
}

/// The parties the cases sign with, from their labels, and what the file
/// gives. W and X are contract wallets, D and E delegates' keys, K a key
/// wallet, T a stranger's key, Z a champion's wallet and SP a sponsor. R
/// is the recipient, p an identity, and `tau` the block time. `hs` is the
/// shared account S's header, K's entry 0. Every header here differs from
/// it only where it says.
struct Parties {
    w: [u8; 20],
    x: [u8; 20],
    d: Wallet,
    e: Wallet,
    k: Wallet,
    t: Wallet,
    z: Wallet,
    sp: Wallet,
    r: [u8; 20],
    p: B32,
    tau: u64,
    hs: TxHeader,
}

fn parties(f: &Json) -> Parties {
    let pt = &f["parties"];
    let parties = Parties {
        w: a20(&pt["W"]),
        x: a20(&pt["X"]),
        d: Wallet::from_seed(b"P61 delegates delegate D"),
        e: Wallet::from_seed(b"P61 delegates delegate E"),
        k: Wallet::from_seed(b"P61 delegates key wallet K"),
        t: Wallet::from_seed(b"P61 delegates stranger T"),
        z: Wallet::from_seed(b"P61 delegates champion's wallet Z"),
        sp: Wallet::from_seed(b"P61 delegates sponsor SP"),
        r: a20(&pt["R"]),
        p: b32(&pt["p"]),
        tau: n(&pt["blockTime"]),
        hs: header(&f["laterEntries"]["sharedAccountCosigner"]["header"]),
    };
    let labels = [("D", &parties.d), ("E", &parties.e), ("K", &parties.k), ("T", &parties.t), ("Z", &parties.z)];
    for (name, key) in labels.into_iter().chain([("SP", &parties.sp)]) {
        assert_eq!(key.address(), a20(&pt[name]), "{name}");
    }
    let shared = SignedTx::decode(&b(&f["laterEntries"]["sharedAccountCosigner"]["signedTx"])).unwrap();
    assert_eq!(shared.header, parties.hs, "the shared account's header, as the file writes it");
    parties
}

/// Rule version 19, with the reference contract supplied by the fixture.
fn rules() -> Rules {
    let r = rules_with(APPROVALS_CONTRACT);
    assert!(r.wallet_delegates() && wd::signs(&r) && r.champions());
    r
}

/// `rules()` with approvalsContract `contract` from rule version 19: zero
/// closes the gate.
fn rules_with(contract: [u8; 20]) -> Rules {
    let mut r = Rules::v1(NETWORK_ID_CHAIN_1);
    for version in 1..=wd::RULE_VERSION {
        r.version = version;
        r.define(chain_tx::versions::definition(version).unwrap());
        if version > 1 {
            r.apply_params(&chain_tx::versions::entry_params(version).unwrap()).unwrap();
        }
    }
    r.approvals_contract = contract;
    assert!(r.joint_19());
    r
}

/// Rule version 18's rule set: `rules()` before the delegates.
fn rules18() -> Rules {
    let r = Rules::champions_preview(NETWORK_ID_CHAIN_1);
    let r = cosign::opened(Rules { version: cosign::FROM_RULE_VERSION, ..r }, cosign::FROM_RULE_VERSION);
    ap::opened(Rules { version: ap::RULE_VERSION, ..r }, APPROVALS_CONTRACT)
}

/// State after each (wallet, delegate) appointment, as one leaves it: the
/// record, written at `tau`, and the wallet's Receivable with
/// APPROVAL_SIGNER.
fn appointed(appointments: &[([u8; 20], [u8; 20])], tau: u64) -> State {
    let mut st = State::new();
    for (w, d) in appointments {
        write_record(&mut st, w, *d, tau).unwrap();
        chain_exec::approvals::prove_signer(&mut st, w).unwrap();
    }
    st
}

/// An entry of a list the cases build, as the reference's `make_sigs`
/// takes it.
enum Sig<'a> {
    /// A key's own signature over the txId, keyType 1, in a role.
    Key(u8, &'a Wallet),
    /// A delegate's for a wallet, keyType 24: over the txId as entry 0,
    /// over WalletDelegateSign in its role later, carrying the wallet.
    Delegate(u8, [u8; 20], &'a Wallet),
    /// A contract wallet's by its approval, keyType 3: no signature, and
    /// the wallet carried after entry 0.
    Contract(u8, [u8; 20]),
    /// A fee mode 2 sponsor's, over SponsorApproval.
    Sponsor(&'a Wallet),
}

/// Entry `i` of a list over txId `id`, under header `h`.
fn sig_entry(i: usize, e: &Sig<'_>, id: &B32, h: &TxHeader) -> SigEntry {
    let carried = |w: &[u8; 20]| if i == 0 { Vec::new() } else { w.to_vec() };
    match e {
        Sig::Key(role, k) => SigEntry { role: *role, key_type: 1, sig: k.sign(id).to_vec(), proof: Vec::new() },
        Sig::Delegate(role, w, d) => {
            let m = if i == 0 { *id } else { wd::later_message(id, *role, w, &NETWORK_ID_CHAIN_1) };
            SigEntry { role: *role, key_type: KEY_TYPE_DELEGATE, sig: d.sign(&m).to_vec(), proof: carried(w) }
        }
        Sig::Contract(role, w) => {
            SigEntry { role: *role, key_type: KEY_TYPE_CONTRACT, sig: Vec::new(), proof: carried(w) }
        }
        Sig::Sponsor(k) => {
            let m = chain_tx::sponsor::approval_digest(&NETWORK_ID_CHAIN_1, id, h.max_fee);
            SigEntry { role: ROLE_SPONSOR, key_type: 1, sig: k.sign(&m).to_vec(), proof: Vec::new() }
        }
    }
}

/// `op` under `h` on the first chain, its list signed as `entries` say.
fn signed(h: &TxHeader, op: &Op, entries: &[Sig<'_>]) -> SignedTx {
    let mut t = SignedTx {
        network_id: NETWORK_ID_CHAIN_1,
        header: h.clone(),
        op_type: op.code(),
        op_version: op.version(),
        body: op.to_value(),
        signatures: Vec::new(),
    };
    let id = t.tx_id().unwrap();
    t.signatures = entries.iter().enumerate().map(|(i, e)| sig_entry(i, e, &id, h)).collect();
    t
}

/// The reference's transfer: one token of $fake6529 to R.
fn transfer(r: &[u8; 20]) -> Op {
    Op::BalanceTransfer(BalanceTransfer {
        asset_id: asset_fake6529(),
        amount: 1_000_000_000_000_000_000,
        recipient_kind: 2,
        recipient: address_word(r),
        memo: ZERO32,
    })
}

/// A keyType-24 entry 0's header for wallet `w` at `principal`, nonce
/// `nonce` in lane 0, as the reference's `by_delegate` gives it.
fn h24(pt: &Parties, w: [u8; 20], principal: B32, nonce: u64) -> TxHeader {
    let key_id = address_word(&w);
    TxHeader { key_type: KEY_TYPE_DELEGATE, key_id, principal, max_work: 400_000, nonce, ..pt.hs.clone() }
}

/// `w`'s transfer at principal zero, its entry 0 signed by `key` as its
/// delegate.
fn by_delegate(pt: &Parties, w: [u8; 20], key: &Wallet, nonce: u64) -> SignedTx {
    signed(&h24(pt, w, ZERO32, nonce), &transfer(&pt.r), &[Sig::Delegate(0, w, key)])
}

/// A keyType-1 header for `key` at `principal`.
fn h1(pt: &Parties, key: &Wallet, principal: B32) -> TxHeader {
    TxHeader { key_type: 1, key_id: key.key_id(), principal, max_work: 600_000, ..pt.hs.clone() }
}

/// `t` as admission's steps 1 to 6 leave it, without running them: the
/// reference's `step8` takes a list step 5 would refuse too.
fn admitted(t: &SignedTx) -> Admitted {
    let op = Op::from_value(t.op_type, &t.body).unwrap();
    Admitted { tx: t.clone(), op, tx_id: t.tx_id().unwrap(), size: t.encode().unwrap().len() }
}

/// Step 5: the header's rows, then the list's.
fn step5(t: &SignedTx, r: &Rules) -> Result<(), Reject> {
    envelope::check_header(t, r).and_then(|()| envelope::check_signature_list(t, r))
}

/// Step 8 as the reference's `step8` runs it, at block time `tau`: the
/// first two passes (`approvals::step8`: each entry's address, then each
/// keyType-3 entry's approval and each keyType-24 entry's record), the
/// third (`verify_signature_under`: the order rules and one key, one
/// entry), and the one-way pass. What it recovered, for the later steps.
fn step8(st: &State, r: &Rules, t: &SignedTx, tau: u64) -> Result<Recovered, Reject> {
    let a = admitted(t);
    let run = || -> Result<Recovered, Fail> {
        chain_exec::approvals::step8(st, r, &a, WalletPolicy::Absent, tau, &Native)?;
        let rec = envelope::verify_signature_under(&a, None, WalletPolicy::Absent, r, &Native)?;
        chain_exec::approvals::one_way(st, r, &a, &rec)?;
        Ok(rec)
    };
    match run() {
        Ok(rec) => Ok(rec),
        Err(Fail::Rule(e)) => Err(e),
        Err(Fail::Stop(e)) => panic!("{e:?}"),
    }
}

/// Each keyType-3 entry's wallet and changeId for `t` with its list.
fn approvals_of(t: &SignedTx) -> Vec<([u8; 20], B32)> {
    let a = admitted(t);
    let entries = envelope::list_addresses(&a, WalletPolicy::Absent, &Native).unwrap();
    ap::used(&a.tx_id, &entries).into_iter().map(|(_, w, change)| (w, change)).collect()
}

/// Each keyType-3 entry's approval of `t` with its list on record, live
/// at `tau`, as APPROVAL_PROVE writes it.
fn approve(st: &mut State, t: &SignedTx, tau: u64) {
    for (w, change) in approvals_of(t) {
        let rec = EthApprovalProven { expires_ms: tau + 3_600_000, number: 1, eth_block: 1, code_at: 1, facts: 0 };
        typed::put(st, &keys::eth_approval_proven(&w, &change), &rec).unwrap();
    }
}

/// Each approval of `t` off the record again, as the reference's
/// `proven.clear()` leaves it.
fn unprove(st: &mut State, t: &SignedTx) {
    for (w, change) in approvals_of(t) {
        records::remove(st, &keys::eth_approval_proven(&w, &change)).unwrap();
    }
}

/// The envelope of `t` on `st` after step 8 at `tau`, its Nonce in the
/// namespace of `nonce_key` (`tx::envelope_writes_in`), with each
/// delegate's key address as `wallet_delegates::keys` finds it again with
/// none handed on: each Receivable the case's `after` lists is the file's
/// value.
fn envelope_receivables(st: &State, t: &SignedTx, tau: u64, nonce_key: &B32, after: &Json) {
    let a = admitted(t);
    let rec = step8(st, &rules(), t, tau).unwrap_or_else(|e| panic!("{e:?}"));
    let delegates = chain_exec::wallet_delegates::keys(&a, &[]).unwrap();
    assert_eq!(delegates.as_slice(), rec.delegate_keys(), "the key addresses, found again");
    let mut o = Overlay::new(st);
    tx::envelope_writes_in(&mut o, &t.header, &t.signatures, nonce_key, rec.cosigners(), &delegates).unwrap();
    for e in list(&after["receivable"]) {
        let at = a20(&e["address"]);
        assert_eq!(StateView::get(&o, &keys::receivable(&at)).unwrap(), Some(b(&e["value"])), "{}", hex(&at));
    }
}

/// Both join proofs establish the Safe as the signer, by its own
/// approval or through its current delegate. Replay the published wire
/// bytes against both the reconstructed definition and the carried schedule.
#[test]
fn approval_and_delegate_identify_the_same_joiner_under_the_preview() {
    check_join(rules_with([0; 20]));
    check_join(carried_rules());
}

/// Binding an approvals contract to an old rehearsal does not turn it
/// into the joint first-chain row. A generic JOIN or TRANSFER can still
/// have a wire form on the historical profiles without admitting SET.
#[test]
fn only_the_joint_profile_admits_delegate_operations() {
    let f = file();
    let prior = wd::opened(Rules { version: wd::RULE_VERSION, ..rules18() }, APPROVALS_CONTRACT);
    let bytes = |v: &Json| b(&v["signedTx"]);
    let set = bytes(&f["appointment"]["first"]);
    let end = bytes(&f["rules"]["DL7"][0]["tx"]);
    let legacy = [
        bytes(&f["laterEntries"]["joinByApproval"]),
        bytes(&f["laterEntries"]["joinByDelegate"]),
        bytes(&f["delegateTransfer"]),
    ];
    let unknown = Reject::new(chain_tx::codes::UNKNOWN_OP);
    for raw in [&set, &end] {
        assert_eq!(SignedTx::decode(raw), Err(unknown));
        for r in [&rules18(), &prior] {
            assert!(!r.joint_19());
            assert_eq!(SignedTx::decode_admitted(raw, r), Err(unknown));
        }
        for r in [&rules_with([0; 20]), &rules()] {
            let selected = SignedTx::decode_admitted(raw, r).unwrap();
            assert!(wd::OPS.contains(&selected.op_type));
            assert_eq!(selected.encode().unwrap(), *raw);
        }
    }
    for mut r in [Rules::rule19_preview(NETWORK_ID_CHAIN_1), Rules::rule19_devnet(NETWORK_ID_CHAIN_1)] {
        assert!(!wd::signs(&r));
        r.approvals_contract = APPROVALS_CONTRACT;
        assert!(!r.joint_19());
        for raw in &legacy {
            assert_eq!(SignedTx::decode_admitted(raw, &r), Err(Reject::new(chain_tx::codes::UNKNOWN_VERSION)));
        }
        for raw in [&set, &end] {
            assert_eq!(SignedTx::decode_admitted(raw, &r), Err(unknown));
        }
    }
    for r in [&rules18(), &prior] {
        for raw in &legacy {
            assert_eq!(SignedTx::decode_admitted(raw, r).unwrap().encode().unwrap(), *raw);
        }
    }
}

fn carried_rules() -> Rules {
    use chain_tx::schedule::{decode_schedule_file, Schedule};
    let contents = include_bytes!("../../chain-node/release/schedule.bin");
    let s = Schedule::new(decode_schedule_file(contents).unwrap(), NETWORK_ID_CHAIN_1);
    assert!(s.check().is_empty());
    let mut r = s.rules((wd::RULE_VERSION - 1) as usize).unwrap().clone();
    assert!(r.joint_19());
    assert_eq!(r.version, wd::RULE_VERSION);
    // The reference supplies the contract before exercising both gate states.
    r.approvals_contract = [0; 20];
    r
}

fn check_join(mut rules: Rules) {
    let f = file();
    let pt = &f["parties"];
    let tau = n(&pt["blockTime"]);
    let (w, d, k, p) = (a20(&pt["W"]), a20(&pt["D"]), a20(&pt["K"]), b32(&pt["p"]));
    assert!(!wd::signs(&rules));
    rules.approvals_contract = APPROVALS_CONTRACT;
    let mut st = appointed(&[(w, d)], tau);
    let done = IdentityImport { file_hash: [1; 32], count: 3, next: 3, start_ms: 0, done_height: 2 };
    typed::put(&mut st, &keys::identity_import(), &done).unwrap();
    typed::put(&mut st, &keys::meta(), &typed::Meta { tdh_cycle_current: 9 }).unwrap();
    let person = Principal {
        kind: Principal::PERSON,
        status: Principal::ACTIVE,
        created_height: 1,
        anchor: k,
        ..Principal::default()
    };
    typed::put(&mut st, &keys::principal(&p), &person).unwrap();
    membership::bind(&mut st, &p, &k, AddressBinding::ANCHOR, 0, 1, false).unwrap();
    money::credit(&mut st, HolderKind::Address, &address_word(&k), &rules.currency_asset, 1_000 * ONE).unwrap();

    for name in ["joinByApproval", "joinByDelegate"] {
        let v = &f["laterEntries"][name];
        let bytes = b(&v["signedTx"]);
        let tx = SignedTx::decode_admitted(&bytes, &rules).unwrap();
        assert_eq!(tx.encode().unwrap(), bytes);
        assert_eq!(tx.tx_id().unwrap(), b32(&v["txId"]));
        let mut branch = st.fork();
        if name == "joinByApproval" {
            assert_eq!(
                step8(&branch, &rules, &tx, tau).unwrap_err(),
                Reject::signatures(chain_tx::codes::CONTRACT_PROOF_INVALID, 2)
            );
            approve(&mut branch, &tx, tau);
            assert!(step8(&branch, &rules, &tx, tau).unwrap().delegate_keys().is_empty());
        } else {
            assert_eq!(step8(&branch, &rules, &tx, tau).unwrap().delegate_keys(), &[(1, d)]);
            let mut replaced = branch.fork();
            write_record(&mut replaced, &w, a20(&pt["E"]), tau).unwrap();
            let refused = Reject::signatures(chain_tx::codes::KEY_NOT_BOUND, 2);
            assert_eq!(step8(&replaced, &rules, &tx, tau).unwrap_err(), refused);
            let frozen = Rules { eth_input_frozen: 1, ..rules.clone() };
            assert_eq!(step8(&branch, &frozen, &tx, tau).unwrap_err(), refused);
            // A gap in Ethereum updates stops new proofs but leaves an
            // existing appointment available while the input is trusted.
            let stale = Rules { approval_facts_until: 1, ..rules.clone() };
            assert_eq!(step8(&branch, &stale, &tx, tau).unwrap().delegate_keys(), &[(1, d)]);
            assert!(chain_exec::bindings::binding_of(&replaced, &w).unwrap().is_none());
        }
        let a = admitted(&tx);
        let addresses = envelope::list_addresses(&a, WalletPolicy::Absent, &Native).unwrap();
        assert_eq!(addresses[1].address, w);
        // The vectors pin step 8. Their signed work ceiling is below
        // charged admission's bound. Keep that refusal and the binding
        // unchanged rather than modifying the signed bytes.
        assert_eq!(tx.header.max_work, 600_000);
        assert_eq!(
            run(&mut branch, &rules, &tx, tau),
            Err(Reject::header(chain_tx::codes::WORK_EXHAUSTED, 14)),
            "{name}"
        );
        assert!(chain_exec::bindings::binding_of(&branch, &w).unwrap().is_none());
    }

    // Separately approve a join whose two wallets are both Safes.
    // This is a new transaction, with its own allowance and approvals.
    let mut join = SignedTx::decode(&b(&f["laterEntries"]["joinByApproval"]["signedTx"])).unwrap();
    join.header.key_type = KEY_TYPE_CONTRACT;
    join.header.max_work = 3_000_000;
    join.header.max_fee = 20 * ONE;
    join.signatures[0] = SigEntry { role: 0, key_type: KEY_TYPE_CONTRACT, sig: vec![], proof: vec![] };
    chain_exec::approvals::prove_signer(&mut st, &k).unwrap();
    let approved = approvals_of(&join);
    assert_eq!(approved.len(), 2);
    approve(&mut st, &join, tau);
    run(&mut st, &rules, &join, tau).unwrap();
    assert_eq!(chain_exec::bindings::binding_of(&st, &w).unwrap().unwrap().principal_id, p);
    assert!(chain_exec::bindings::binding_of(&st, &d).unwrap().is_none());
    for (account, change) in approved {
        assert!(!records::exists(&st, &keys::eth_approval_proven(&account, &change)).unwrap());
    }
}

/// Replay the complete charged transfer and renunciation from the
/// public wire bytes. Neither wallet needs a signing key in this test.
#[test]
fn a_charged_delegate_transfer_and_renunciation_in_the_preview() {
    check_transfer_and_resignation(rules_with([0; 20]));
    check_transfer_and_resignation(carried_rules());
}

fn check_transfer_and_resignation(mut r: Rules) {
    let f = file();
    let pt = &f["parties"];
    let tau = n(&pt["blockTime"]);
    let (w, d) = (a20(&pt["W"]), a20(&pt["D"]));
    r.approvals_contract = APPROVALS_CONTRACT;
    let mut st = appointed(&[(w, d)], tau);
    let done = IdentityImport { file_hash: [1; 32], count: 3, next: 3, start_ms: 0, done_height: 2 };
    typed::put(&mut st, &keys::identity_import(), &done).unwrap();
    for a in [w, d] {
        money::credit(&mut st, HolderKind::Address, &address_word(&a), &r.currency_asset, 1000 * ONE).unwrap();
    }
    let transfer = &f["delegateTransfer"];
    let tx = SignedTx::decode_admitted(&b(&transfer["signedTx"]), &r).unwrap();
    assert_eq!(tx.tx_id().unwrap(), b32(&transfer["txId"]));
    let mut paid = st.fork();
    run(&mut paid, &r, &tx, tau).unwrap();
    assert_eq!(next_nonce(&paid, &w, 0), 1);
    let wire = &f["rules"]["DL7"][0]["tx"];
    let renounce = SignedTx::decode_admitted(&b(&wire["signedTx"]), &r).unwrap();
    assert_eq!(renounce.tx_id().unwrap(), b32(&wire["txId"]));
    for (contract, frozen) in [(APPROVALS_CONTRACT, 0), ([0; 20], 0), (APPROVALS_CONTRACT, 1)] {
        let mut branch = st.fork();
        let active = Rules { approvals_contract: contract, eth_input_frozen: frozen, ..r.clone() };
        run(&mut branch, &active, &renounce, tau).unwrap();
        let ended = record(&branch, &w).unwrap().unwrap();
        assert_eq!((ended.delegate, ended.seq), ([0; 20], 2));
        assert_eq!(tried(&branch, &r, &tx, tau), Err(Reject::signatures(chain_tx::codes::KEY_NOT_BOUND, 1)));
    }
}

/// The later entries the file gives in full, from their bytes, with W's
/// appointment of D. A shared account's transfer co-signed by W's delegate
/// passes step 8. Its envelope writes D's Receivable, the v1 value, and
/// nothing for W. Beside X's keyType-3 entry, step 8 refuses it until X's
/// approval of the list is on record. W joins p by its delegate, and by its
/// own approval once that is on record. A joiner's proof that is not the
/// body's wallet fails step 5.
#[test]
fn the_later_entries() {
    let f = file();
    let pt = parties(&f);
    let r = rules();
    let mut ran = 0;
    for name in ["sharedAccountCosigner", "besideAnApprovalCosigner", "joinByDelegate", "joinByApproval"] {
        let v = &f["laterEntries"][name];
        let t = SignedTx::decode(&b(&v["signedTx"])).unwrap();
        let mut st = appointed(&[(pt.w, pt.d.address())], pt.tau);
        for c in list(&v["cases"]) {
            let case = s(&c["case"]);
            let got = match case {
                "a shared account's transfer co-signed by W's delegate"
                | "X has not approved the list"
                | "W joins p by its delegate's signature"
                | "W has not approved the join" => step8(&st, &r, &t, pt.tau).map(|_| ()),
                "X approves the transaction and a list that says W signs by its delegate"
                | "W joins p by its own approval" => {
                    approve(&mut st, &t, pt.tau);
                    step8(&st, &r, &t, pt.tau).map(|_| ())
                }
                "the joiner's proof is not the body's wallet" => {
                    let body = Op::IdentityJoin(IdentityJoin { wallet: pt.x }).to_value();
                    step5(&SignedTx { body, ..t.clone() }, &r)
                }
                // A shared account's Nonce is in the namespace (S, 0, lane).
                x if x.starts_with("executed where D has no Receivable") => {
                    envelope_receivables(&st, &t, pt.tau, &ZERO32, &c["after"]);
                    Ok(())
                }
                other => panic!("a {name} case this file doesn't know: {other}"),
            };
            assert_eq!(got, want(c), "{name}: {case}");
            ran += 1;
        }
    }
    assert!(ran > 0);
}

/// One way to sign, with a delegate. W's delegate D with no Receivable
/// signs, and the envelope writes D's v1 value. With a v1 Receivable it
/// signs again. A delegate E whose address signs by approval fails 0x021A,
/// entry 1, as E signing for itself by key does. A keyType-3 entry for D,
/// which signs by key, fails 0x021B though its approval is on record.
#[test]
fn the_one_way_pass() {
    let f = file();
    let pt = parties(&f);
    let r = rules();
    let (w, d, e) = (pt.w, pt.d.address(), pt.e.address());
    let key_signer = |st: &mut State, a: &[u8; 20]| records::write(st, &keys::receivable(a), vec![]).unwrap();
    let mut ran = 0;
    for c in list(&f["oneWay"]) {
        let case = s(&c["case"]);
        let got = match case {
            "a delegate with no Receivable: its first signature writes the v1 value" => {
                let (st, t) = (appointed(&[(w, d)], pt.tau), by_delegate(&pt, w, &pt.d, 0));
                envelope_receivables(&st, &t, pt.tau, &t.header.key_id, &c["after"]);
                step8(&st, &r, &t, pt.tau).map(|_| ())
            }
            "a delegate with a v1 Receivable" => {
                let mut st = appointed(&[(w, d)], pt.tau);
                key_signer(&mut st, &d);
                step8(&st, &r, &by_delegate(&pt, w, &pt.d, 1), pt.tau).map(|_| ())
            }
            "a delegate whose address signs by approval" => {
                let mut st = appointed(&[(w, e)], pt.tau);
                chain_exec::approvals::prove_signer(&mut st, &e).unwrap();
                step8(&st, &r, &by_delegate(&pt, w, &pt.e, 2), pt.tau).map(|_| ())
            }
            "that address signing for itself by key" => {
                let mut st = appointed(&[(w, e)], pt.tau);
                chain_exec::approvals::prove_signer(&mut st, &e).unwrap();
                let h = TxHeader { max_work: 400_000, ..h1(&pt, &pt.e, ZERO32) };
                step8(&st, &r, &signed(&h, &transfer(&pt.r), &[Sig::Key(0, &pt.e)]), pt.tau).map(|_| ())
            }
            "a keyType-3 entry for D, which signs by key" => {
                let mut st = appointed(&[(w, d)], pt.tau);
                key_signer(&mut st, &d);
                let h = TxHeader { key_type: KEY_TYPE_CONTRACT, ..h24(&pt, d, ZERO32, 0) };
                let t = signed(&h, &transfer(&pt.r), &[Sig::Contract(0, d)]);
                approve(&mut st, &t, pt.tau);
                step8(&st, &r, &t, pt.tau).map(|_| ())
            }
            other => panic!("a oneWay case this file doesn't know: {other}"),
        };
        assert_eq!(got, want(c), "{case}");
        ran += 1;
    }
    assert!(ran > 0);
}

/// D's co-signature for W in the shared account's transfer, swapped. As
/// signed it passes step 8. Presented for X, whose delegate D also is, or
/// in role 5, it recovers another key address, so 0x0205. A keyType-3
/// entry in its place has no approval, 0x020F. A keyType-24 entry signed
/// by T is not W's delegate, 0x0205. Entry 0's signature copied into a
/// keyType-1 co-signer's entry is D's second entry, 0x010F. chain-tx runs
/// the case that recovers D's signature as a key's own.
#[test]
fn swapped_entries() {
    let f = file();
    let pt = parties(&f);
    let r = rules();
    let (w, x, d) = (pt.w, pt.x, pt.d.address());
    let t = SignedTx::decode(&b(&f["laterEntries"]["sharedAccountCosigner"]["signedTx"])).unwrap();
    let good = t.signatures[1].clone();
    let with = |second: SigEntry| SignedTx { signatures: vec![t.signatures[0].clone(), second], ..t.clone() };
    let st = appointed(&[(w, d), (x, d)], pt.tau);
    let mut ran = 0;
    for c in list(&f["attacks"]["swappedEntries"]) {
        let case = s(&c["case"]);
        let got = match case {
            _ if c.get("code").is_none() => continue,
            "D's co-signature for W, as signed" => step8(&st, &r, &t, pt.tau),
            "presented for X, whose delegate D also is" => {
                step8(&st, &r, &with(SigEntry { proof: x.to_vec(), ..good.clone() }), pt.tau)
            }
            "presented in role 5" => {
                step8(&st, &r, &with(SigEntry { role: ROLE_MERGE_SOURCE, ..good.clone() }), pt.tau)
            }
            "entry 0's signature copied into a keyType-1 co-signer's entry: one key, one entry" => {
                let t0 = by_delegate(&pt, w, &pt.d, 0);
                let copied = SigEntry { role: 2, key_type: 1, sig: t0.signatures[0].sig.clone(), proof: Vec::new() };
                let sigs = vec![t0.signatures[0].clone(), copied];
                step8(&st, &r, &SignedTx { signatures: sigs, ..t0 }, pt.tau)
            }
            "a keyType-3 entry in place of the delegate's, with no approval" => {
                let c3 = SigEntry { role: 2, key_type: KEY_TYPE_CONTRACT, sig: Vec::new(), proof: w.to_vec() };
                step8(&st, &r, &with(c3), pt.tau)
            }
            "a keyType-24 entry in place of W's approval, signed by another key" => {
                let sigs = [Sig::Key(0, &pt.k), Sig::Delegate(2, w, &pt.t)];
                step8(&st, &r, &signed(&t.header, &transfer(&pt.r), &sigs), pt.tau)
            }
            other => panic!("a swappedEntries case this file doesn't know: {other}"),
        };
        assert_eq!(got.map(|_| ()), want(c), "{case}");
        ran += 1;
    }
    assert!(ran > 0);
}

/// Two later entries `a` and `b`, each with the address the order rule
/// reads it by, in ascending order.
fn ascending<'a>(a: ([u8; 20], Sig<'a>), b: ([u8; 20], Sig<'a>)) -> [Sig<'a>; 2] {
    if a.0 < b.0 {
        [a.1, b.1]
    } else {
        [b.1, a.1]
    }
}

/// One key, one entry, as rule version 19 reads a delegate's entry: by
/// its wallet and by its key address, against every other entry's address
/// and key address but a sponsor's. D's key signs one entry of a list, for
/// itself or for one wallet it serves. Each failure is 0x010F naming the
/// later entry. One entry of D's for W beside K's own passes. So does D as
/// the fee mode 2 sponsor beside its entry, since SponsorApproval counts
/// for no rule.
#[test]
fn one_key_one_entry() {
    let f = file();
    let pt = parties(&f);
    let r = rules();
    let (w, x, d) = (pt.w, pt.x, pt.d.address());
    let st = appointed(&[(w, d), (x, d)], pt.tau);
    let (hs, hp, hd) = (pt.hs.clone(), h24(&pt, w, pt.p, 0), h1(&pt, &pt.d, pt.p));
    let tb = transfer(&pt.r);
    let sponsored = |h: TxHeader| TxHeader { fee_mode: 2, sponsor_ref: address_word(&d), ..h };
    let mut ran = 0;
    for c in list(&f["attacks"]["oneKeyOneEntry"]) {
        let case = s(&c["case"]);
        let k0 = Sig::Key(0, &pt.k);
        let t = match case {
            "D signs for W and for X, each by its own later entry: the second is refused" => {
                let [a, b] = ascending((w, Sig::Delegate(2, w, &pt.d)), (x, Sig::Delegate(2, x, &pt.d)));
                signed(&hs, &tb, &[k0, a, b])
            }
            "D signs for W and as itself, two later entries: the second is refused" => {
                let [a, b] = ascending((w, Sig::Delegate(2, w, &pt.d)), (d, Sig::Key(2, &pt.d)));
                signed(&hs, &tb, &[k0, a, b])
            }
            "D signs W's entry 0 and a later entry for X" => {
                signed(&hp, &tb, &[Sig::Delegate(0, w, &pt.d), Sig::Delegate(2, x, &pt.d)])
            }
            "D signs W's entry 0 and a later entry of its own" => {
                signed(&hp, &tb, &[Sig::Delegate(0, w, &pt.d), Sig::Key(2, &pt.d)])
            }
            "D's own entry 0 and a later entry for W" => {
                signed(&hd, &tb, &[Sig::Key(0, &pt.d), Sig::Delegate(2, w, &pt.d)])
            }
            x if x.starts_with("D, a wallet of p, signs W's join to p as entry 0 and as W's joiner") => {
                let join = Op::IdentityJoin(IdentityJoin { wallet: w });
                signed(&hd, &join, &[Sig::Key(0, &pt.d), Sig::Delegate(4, w, &pt.d)])
            }
            "one entry of D's for W, beside K's own: admitted" => signed(&hs, &tb, &[k0, Sig::Delegate(2, w, &pt.d)]),
            x if x.starts_with("D is the fee mode 2 sponsor and signs a later entry for W") => {
                signed(&sponsored(hs.clone()), &tb, &[k0, Sig::Sponsor(&pt.d), Sig::Delegate(2, w, &pt.d)])
            }
            x if x.starts_with("D signs W's entry 0 and is its fee mode 2 sponsor") => {
                let sigs = [Sig::Delegate(0, w, &pt.d), Sig::Sponsor(&pt.d)];
                let t = signed(&sponsored(h24(&pt, w, ZERO32, 0)), &tb, &sigs);
                assert_eq!(step5(&t, &r), Ok(()), "{case}: step 5");
                t
            }
            other => panic!("a oneKeyOneEntry case this file doesn't know: {other}"),
        };
        assert_eq!(step8(&st, &r, &t, pt.tau).map(|_| ()), want(c), "{case}");
        ran += 1;
    }
    assert!(ran > 0);
}

/// The gate's cases that read the record: while the Ethereum input is
/// frozen nothing signs for W, as entry 0 or as a co-signer, 0x0205 at
/// the entry; when it is no longer frozen the record counts again.
#[test]
fn the_gate_while_frozen() {
    let f = file();
    let pt = parties(&f);
    let (r, frozen) = (rules(), Rules { eth_input_frozen: 1, ..rules() });
    let st = appointed(&[(pt.w, pt.d.address())], pt.tau);
    let own = by_delegate(&pt, pt.w, &pt.d, 0);
    let shared = SignedTx::decode(&b(&f["laterEntries"]["sharedAccountCosigner"]["signedTx"])).unwrap();
    let mut ran = 0;
    for c in list(&f["gate"]) {
        let case = s(&c["case"]);
        let got = match case {
            "keyType 24, entry 0, while the Ethereum input is frozen" => step8(&st, &frozen, &own, pt.tau),
            "keyType 24, a co-signer, while it is frozen" => step8(&st, &frozen, &shared, pt.tau),
            "and when it is no longer frozen: the record counts again" => step8(&st, &r, &own, pt.tau),
            _ => continue,
        };
        assert_eq!(got.map(|_| ()), want(c), "{case}");
        ran += 1;
    }
    assert_eq!(ran, 3, "the gate's cases that read the record");
}

/// DL1's cases that read the record, with W's appointment of D. D signs
/// W's own transfer and the transfer of the identity W is bound to. D
/// signs as W's co-signer of a key wallet's transfer at principal zero. A
/// key that is not the delegate, and D for X, which has none, fail 0x0205,
/// entry 1. A signature that does not recover fails keyType 1's code.
/// chain-tx runs DL1's step-5 cases.
#[test]
fn dl1_with_the_record() {
    let f = file();
    let pt = parties(&f);
    let r = rules();
    let (w, d) = (pt.w, pt.d.address());
    let st = appointed(&[(w, d)], pt.tau);
    let mut ran = 0;
    for c in list(&f["rules"]["DL1"]) {
        let case = s(&c["case"]);
        let t = match case {
            "W's own address account: admitted" => by_delegate(&pt, w, &pt.d, 0),
            "the identity W is bound to: admitted" => {
                signed(&h24(&pt, w, pt.p, 0), &transfer(&pt.r), &[Sig::Delegate(0, w, &pt.d)])
            }
            "a co-signer under a key wallet's own rules, principal zero" => {
                let sigs = [Sig::Key(0, &pt.k), Sig::Delegate(2, w, &pt.d)];
                signed(&h1(&pt, &pt.k, ZERO32), &transfer(&pt.r), &sigs)
            }
            "a key that is not the delegate signs for W" => by_delegate(&pt, w, &pt.t, 0),
            "the delegate of W signs for X, which has none" => by_delegate(&pt, pt.x, &pt.d, 0),
            x if x.starts_with("a signature that does not recover") => {
                let mut t = by_delegate(&pt, w, &pt.d, 0);
                t.signatures[0].sig[64] = 5;
                t
            }
            _ => continue,
        };
        assert_eq!(step8(&st, &r, &t, pt.tau).map(|_| ()), want(c), "{case}");
        ran += 1;
    }
    assert_eq!(ran, 6, "DL1's cases that read the record");
}

/// The signer rule of rule version 17 reads a later keyType-24 entry by
/// its key address: Z, a champion's wallet, as W's delegate signs W's
/// entry 0, and the same key in a later entry for W fails 0x3152 naming
/// it, though W is no champion's wallet.
#[test]
fn the_champion_rule() {
    let f = file();
    let pt = parties(&f);
    let r = rules();
    let (w, z) = (pt.w, pt.z.address());
    let mut st = appointed(&[(w, z)], pt.tau);
    champions::mark_wallet(&mut st, &z).unwrap();
    assert!(champions::is_champion_wallet(&st, &z).unwrap() && !champions::is_champion_wallet(&st, &w).unwrap());
    let mut ran = 0;
    for c in list(&f["rules"]["championRule"]) {
        let case = s(&c["case"]);
        let t = match case {
            "a champion's wallet is W's delegate and signs W's entry 0" => by_delegate(&pt, w, &pt.z, 0),
            "the same key in a later entry for W" => {
                let sigs = [Sig::Key(0, &pt.k), Sig::Delegate(2, w, &pt.z)];
                signed(&h1(&pt, &pt.k, pt.p), &transfer(&pt.r), &sigs)
            }
            other => panic!("a championRule case this file doesn't know: {other}"),
        };
        let rec = step8(&st, &r, &t, pt.tau).unwrap_or_else(|e| panic!("{case}: {e:?}"));
        let (a, keyed) = (admitted(&t), rec.delegate_keys());
        let rule = champions::signer_rule_keyed(&st, &r, &a, rec.cosigners(), rec.new_signers(), &[], keyed);
        let got = match rule {
            Ok(()) => Ok(()),
            Err(Fail::Rule(e)) => Err(e),
            Err(Fail::Stop(e)) => panic!("{e:?}"),
        };
        assert_eq!(got, want(c), "{case}");
        ran += 1;
    }
    assert!(ran > 0);
}

/// The approvals' vectors' base fee floors, per byte and per RU, which the
/// cases run whole here are charged at.
const PER_BYTE: u128 = 1_600_000_000_000;
const PER_RU: u128 = 16_000_000_000;

/// One token of $fake6529.
const ONE: u128 = 1_000_000_000_000_000_000;

/// The import done, no identity yet, and each party that pays funded with
/// 1,000 tokens: W, X, D, E, K, T and the sponsor SP.
fn world(pt: &Parties, r: &Rules) -> State {
    let mut st = State::new();
    let done = IdentityImport { file_hash: [1; 32], count: 3, next: 3, start_ms: 0, done_height: 2 };
    typed::put(&mut st, &keys::identity_import(), &done).unwrap();
    let payers = [pt.w, pt.x, pt.d.address(), pt.e.address(), pt.k.address(), pt.t.address(), pt.sp.address()];
    for a in payers {
        money::credit(&mut st, HolderKind::Address, &address_word(&a), &r.currency_asset, 1_000 * ONE).unwrap();
    }
    st
}

/// Steps 1 to 10 of `t` on `st` at block time `tau`, as a block runs them:
/// admission with step 8's first pass (`tx::admit_listed`), then step 9
/// and the handler with section 6's fee step at the floors
/// (`tx::execute_charged_in`, step 8's list handed on). Step 9's refusal,
/// or what ran, its writes not applied.
fn charged(st: &State, r: &Rules, t: &SignedTx, tau: u64) -> Result<Executed, Reject> {
    let block = Block { height: 9, time_ms: tau };
    let (adm, signers, listed) = match tx::admit_listed(st, &t.encode().unwrap(), r, &block, &Native) {
        Ok(x) => x,
        Err(Fail::Rule(e)) => return Err(e),
        Err(Fail::Stop(e)) => panic!("{e}"),
    };
    let fee_rules = FeeRules::v1();
    let base_fees = vec![(1, PER_BYTE), (2, PER_RU)];
    let fees = BlockFees { fee_rules: &fee_rules, base_fees, ru_so_far: 0, proposer: ([0xb0; 32], [0xb1; 32]) };
    let step = FeeStep::new(&fees, signers.fee_allowance, r);
    let params = Params::new(r.clone());
    let held = HeldLists::new();
    let env = Env { block, params: &params, tdh: &held, entry_ordinal: &EntryOrdinal::new() };
    let rosters = &chain_exec::consensus::NoRosters;
    match tx::execute_charged_in(st, &env, rosters, &adm, &signers.cosigners, &listed, &step).unwrap() {
        TxOutcome::Executed(e) => Ok(e),
        TxOutcome::Inadmissible(e) => Err(e),
    }
}

/// What ran, as a case's result: 0, or the handler's code and detail.
fn code_of(e: &Executed) -> Result<(), Reject> {
    match e.code {
        0 => Ok(()),
        code => Err(Reject { code, detail: e.detail }),
    }
}

/// `t` run on `st` at `tau` (`charged`), its writes applied when it ran.
fn run(st: &mut State, r: &Rules, t: &SignedTx, tau: u64) -> Result<(), Reject> {
    let e = charged(st, r, t, tau)?;
    st.apply(&e.diff).unwrap();
    code_of(&e)
}

/// `t` run on `st` at `tau` (`charged`), its writes kept out of `st`: an
/// admission the reference checks alone.
fn tried(st: &State, r: &Rules, t: &SignedTx, tau: u64) -> Result<(), Reject> {
    code_of(&charged(st, r, t, tau)?)
}

/// The next nonce of `w`'s address account in `lane`.
fn next_nonce(st: &State, w: &[u8; 20], lane: u32) -> u64 {
    typed::get::<Nonce, _>(st, &keys::nonce(&ZERO32, &address_word(w), lane)).unwrap().next
}

/// WALLET_DELEGATE_SET's body naming `delegate`.
fn setting(delegate: [u8; 20]) -> Op {
    Op::WalletDelegateSet(WalletDelegateSet { delegate })
}

/// `w`'s appointment of `delegate` at `nonce` in lane 15, signed by
/// approval, under the file's first appointment's header `h0`, as the
/// reference's `appointment` gives it.
fn appointment(h0: &TxHeader, w: [u8; 20], delegate: [u8; 20], nonce: u64) -> SignedTx {
    let h = TxHeader { key_id: address_word(&w), nonce, ..h0.clone() };
    signed(&h, &setting(delegate), &[Sig::Contract(0, w)])
}

/// `w`'s appointment of `delegate` at lane 15's next nonce, approved,
/// proven and executed at `tau`, as the reference's `appoint` runs it.
fn appoint(st: &mut State, r: &Rules, h0: &TxHeader, w: [u8; 20], delegate: [u8; 20], tau: u64) {
    let t = appointment(h0, w, delegate, next_nonce(st, &w, 15));
    approve(st, &t, tau);
    assert_eq!(run(st, r, &t, tau), Ok(()), "the appointment of {} by {}", hex(&delegate), hex(&w));
}

/// The state a case's `after` gives, on `st`: each Nonce and Receivable it
/// lists; the WalletDelegate record of each of `wallets`, as it lists it
/// or none; and which approvals of `approved` are still on record. The
/// file lists no queue item for these cases.
fn check_after(st: &State, after: &Json, wallets: &[[u8; 20]], approved: &[&SignedTx], case: &str) {
    for x in list(&after["nonce"]) {
        let k = keys::nonce(&b32(&x["principal"]), &b32(&x["keyId"]), small(&x["lane"]));
        assert_eq!(typed::get::<Nonce, _>(st, &k).unwrap().next, n(&x["next"]), "{case}: the Nonce");
    }
    for x in list(&after["receivable"]) {
        let at = a20(&x["address"]);
        let got = StateView::get(st, &keys::receivable(&at)).unwrap();
        assert_eq!(got, Some(b(&x["value"])), "{case}: the Receivable of {}", hex(&at));
    }
    let listed = list(&after["walletDelegate"]);
    for w in wallets {
        let entry = listed.iter().find(|x| a20(&x["wallet"]) == *w);
        let given = entry.map(|x| (a20(&x["delegate"]), n(&x["setAtMs"]), n(&x["seq"])));
        let got = record(st, w).unwrap().map(|r| (r.delegate, r.set_at_ms, r.seq));
        assert_eq!(got, given, "{case}: the record of {}", hex(w));
    }
    let mut held = Vec::new();
    for t in approved {
        held.extend(approvals_of(t));
    }
    held.retain(|(w, change)| records::exists(st, &keys::eth_approval_proven(w, change)).unwrap());
    held.sort_unstable();
    held.dedup();
    let proven_of = |x: &Json| (a20(&x["wallet"]), b32(&x["changeId"]));
    let mut proven: Vec<([u8; 20], B32)> = list(&after["ethApprovalProven"]).iter().map(proven_of).collect();
    proven.sort_unstable();
    assert_eq!(held, proven, "{case}: the approvals on record");
    assert!(list(&after["queue"]).is_empty(), "{case}: the file's queue");
}

/// The appointment, a replacement and an end, as the file runs them on one
/// state. Before its approval is proven the appointment fails 0x020F at
/// entry 0; proven, W appoints D, and the approval is used: again it fails
/// 0x020F, and with the approval proven again 0x0301, its nonce used. E
/// replaces D in fee mode 2, the sponsor's entry in the list W approved.
/// The zero address ends E's term; once more, with no delegate, the end
/// fails 0x211B, charged, its nonce and its approval used. After each, the
/// state is the file's.
#[test]
fn the_appointment() {
    let f = file();
    let pt = parties(&f);
    let r = rules();
    let v = &f["appointment"];
    let (w, d) = (pt.w, pt.d.address());
    let h0 = header(&v["first"]["header"]);
    let first = appointment(&h0, w, d, 0);
    assert_eq!(first.encode().unwrap(), b(&v["first"]["signedTx"]), "the reference's appointment");
    let bytes = b(&v["replacementWithSponsor"]["signedTx"]);
    let unknown = Reject::new(chain_tx::codes::UNKNOWN_OP);
    assert_eq!(SignedTx::decode(&bytes), Err(unknown));
    assert_eq!(SignedTx::decode_admitted(&bytes, &rules18()), Err(unknown));
    let replacement = SignedTx::decode_admitted(&bytes, &r).unwrap();
    assert_eq!(replacement.encode().unwrap(), bytes);
    let ends = [appointment(&h0, w, [0; 20], 2), appointment(&h0, w, [0; 20], 3)];
    let approved = [&first, &replacement, &ends[0], &ends[1]];
    let mut st = world(&pt, &r);
    let mut ran = 0;
    for c in list(&v["cases"]) {
        let case = s(&c["case"]);
        let (t, tau) = match case {
            "before its approval is proven" | "the same appointment again: its approval is used" => (&first, pt.tau),
            "approved and proven: W appoints D" | "and with its approval proven again" => {
                approve(&mut st, &first, pt.tau);
                (&first, pt.tau)
            }
            x if x.starts_with("a replacement in fee mode 2") => {
                unprove(&mut st, &first);
                approve(&mut st, &replacement, pt.tau);
                (&replacement, pt.tau + 1_000)
            }
            "an end: the zero address" => {
                approve(&mut st, &ends[0], pt.tau);
                (&ends[0], pt.tau + 2_000)
            }
            x if x.starts_with("an end with no delegate") => {
                approve(&mut st, &ends[1], pt.tau);
                (&ends[1], pt.tau + 3_000)
            }
            other => panic!("an appointment case this file doesn't know: {other}"),
        };
        assert_eq!(run(&mut st, &r, t, tau), want(c), "{case}");
        if let Some(after) = c.get("after") {
            check_after(&st, after, &[w, pt.x], &approved, case);
        }
        ran += 1;
    }
    assert!(ran > 0);
}

/// W's transfer signed by its delegate D, from its bytes, after W's
/// appointment of D: it runs in W's namespace, lane 0, D's first signature
/// writes D's Receivable, the v1 value, and the state is the file's.
#[test]
fn the_delegates_transfer() {
    let f = file();
    let pt = parties(&f);
    let r = rules();
    let v = &f["delegateTransfer"];
    let h0 = header(&f["appointment"]["first"]["header"]);
    let mut st = world(&pt, &r);
    appoint(&mut st, &r, &h0, pt.w, pt.d.address(), pt.tau);
    let t = SignedTx::decode(&b(&v["signedTx"])).unwrap();
    assert_eq!(by_delegate(&pt, pt.w, &pt.d, 0).tx_id().unwrap(), b32(&v["txId"]), "the reference's transfer");
    let mut ran = 0;
    for c in list(&v["cases"]) {
        let case = s(&c["case"]);
        assert_eq!(case, "W's transfer signed by its delegate D", "a delegateTransfer case this file doesn't know");
        assert_eq!(run(&mut st, &r, &t, pt.tau), want(c), "{case}");
        check_after(&st, &c["after"], &[pt.w, pt.x], &[], case);
        ran += 1;
    }
    assert!(ran > 0);
}

/// What an appointment gives the holder of the delegate's key, with W's
/// and X's appointments of D: it moves W's money, but cannot name D's
/// successor (0x0204 at header field 3), use up the appointment's lane 15
/// (0x010E at field 6) or give W's account rules of its own (0x0204). W's
/// next appointment, of E, runs at lane 15's next nonce, and the old key
/// then fails 0x0205 at entry 0.
#[test]
fn the_key_taken() {
    let f = file();
    let pt = parties(&f);
    let r = rules();
    let (w, d, e) = (pt.w, pt.d.address(), pt.e.address());
    let h0 = header(&f["appointment"]["first"]["header"]);
    let mut st = world(&pt, &r);
    appoint(&mut st, &r, &h0, w, d, pt.tau);
    appoint(&mut st, &r, &h0, pt.x, d, pt.tau);
    let moves = by_delegate(&pt, w, &pt.d, 0);
    let lane15 = TxHeader { nonce_lane: 15, ..h24(&pt, w, ZERO32, 0) };
    let successor = signed(&lane15, &setting(e), &[Sig::Delegate(0, w, &pt.d)]);
    let lane_taken = signed(&lane15, &transfer(&pt.r), &[Sig::Delegate(0, w, &pt.d)]);
    let body = Value::Struct(Vec::new());
    let own_rules = SignedTx { op_type: code::POLICY_SET, op_version: 1, body, ..moves.clone() };
    let mut ran = 0;
    for c in list(&f["attacks"]["keyTaken"]) {
        let case = s(&c["case"]);
        let got = match case {
            "the holder of D's key moves W's money" => tried(&st, &r, &moves, pt.tau),
            "it names its successor" => tried(&st, &r, &successor, pt.tau),
            "it uses up the appointment's nonce" => tried(&st, &r, &lane_taken, pt.tau),
            "it gives W's account rules of its own" => step5(&own_rules, &r),
            x if x.starts_with("W's next appointment executes at lane 15's next nonce") => {
                let t = appointment(&h0, w, e, next_nonce(&st, &w, 15));
                approve(&mut st, &t, pt.tau);
                run(&mut st, &r, &t, pt.tau + 1_000)
            }
            "the old key after it" => tried(&st, &r, &moves, pt.tau),
            other => panic!("a keyTaken case this file doesn't know: {other}"),
        };
        assert_eq!(got, want(c), "{case}");
        ran += 1;
    }
    assert!(ran > 0);
}

/// Appointments approved and never run: of two approved at one nonce, E's
/// runs and D's is dead, 0x0301 at header field 7; one approved ahead, at
/// nonce 3, waits for its nonce, and runs when lane 15 reaches it. Its
/// approval stays on record, as the file's state after it lists.
#[test]
fn an_old_appointment() {
    let f = file();
    let pt = parties(&f);
    let r = rules();
    let (w, d, e) = (pt.w, pt.d.address(), pt.e.address());
    let h0 = header(&f["appointment"]["first"]["header"]);
    let mut st = world(&pt, &r);
    let (of_d, of_e, ahead) = (appointment(&h0, w, d, 0), appointment(&h0, w, e, 0), appointment(&h0, w, d, 3));
    let mut approved = vec![of_d.clone(), of_e.clone(), ahead.clone()];
    for t in [&of_d, &of_e] {
        approve(&mut st, t, pt.tau);
    }
    let mut ran = 0;
    for c in list(&f["attacks"]["oldAppointment"]) {
        let case = s(&c["case"]);
        let got = match case {
            "two appointments approved at one nonce: E's executes" => run(&mut st, &r, &of_e, pt.tau),
            "D's, approved and never executed, is dead: its nonce is used" => tried(&st, &r, &of_d, pt.tau),
            "one approved ahead, at nonce 3, waits for its nonce" => {
                approve(&mut st, &ahead, pt.tau);
                tried(&st, &r, &ahead, pt.tau)
            }
            x if x.starts_with("and is live when lane 15 reaches it") => {
                for i in 1..=2 {
                    let t = appointment(&h0, w, e, next_nonce(&st, &w, 15));
                    approve(&mut st, &t, pt.tau);
                    assert_eq!(run(&mut st, &r, &t, pt.tau + i), Ok(()), "E's appointment at nonce {i}");
                    approved.push(t);
                }
                run(&mut st, &r, &ahead, pt.tau + 3)
            }
            other => panic!("an oldAppointment case this file doesn't know: {other}"),
        };
        assert_eq!(got, want(c), "{case}");
        if let Some(after) = c.get("after") {
            let txs: Vec<&SignedTx> = approved.iter().collect();
            check_after(&st, after, &[w, pt.x], &txs, case);
        }
        ran += 1;
    }
    assert!(ran > 0);
}

/// DL2, the account, the nonce and the fee are the wallet's: W's transfer
/// by D runs in W's namespace, W the signing wallet and D's key address
/// beside it, and D's own transfer, keyType 1, in D's. After each the state
/// is the file's.
#[test]
fn dl2_the_wallets_account() {
    let f = file();
    let pt = parties(&f);
    let r = rules();
    let (w, d) = (pt.w, pt.d.address());
    let h0 = header(&f["appointment"]["first"]["header"]);
    let mut st = world(&pt, &r);
    appoint(&mut st, &r, &h0, w, d, pt.tau);
    let own = TxHeader { max_work: 400_000, ..h1(&pt, &pt.d, ZERO32) };
    let mut ran = 0;
    for c in list(&f["rules"]["DL2"]) {
        let case = s(&c["case"]);
        let t = match case {
            x if x.starts_with("W's transfer by its delegate") => by_delegate(&pt, w, &pt.d, 0),
            x if x.starts_with("the delegate's own transfer, keyType 1") => {
                signed(&own, &transfer(&pt.r), &[Sig::Key(0, &pt.d)])
            }
            other => panic!("a DL2 case this file doesn't know: {other}"),
        };
        assert_eq!(word_address(&t.header.key_id), Some(a20(&c["signingWallet"])), "{case}: the signing wallet");
        if let Some(key) = c.get("keyAddress") {
            let rec = step8(&st, &r, &t, pt.tau).unwrap_or_else(|x| panic!("{case}: {x:?}"));
            assert_eq!(rec.delegate_keys().to_vec(), vec![(0, a20(key))], "{case}: the key address");
        }
        assert_eq!(run(&mut st, &r, &t, pt.tau), want(c), "{case}");
        check_after(&st, &c["after"], &[w, pt.x], &[], case);
        ran += 1;
    }
    assert!(ran > 0);
}

/// DL5, one delegate, replaced or ended at once: D signs for W; once W
/// appoints E, D's transaction fails 0x0205 at entry 0 and E signs; once W
/// ends the term E's fails; and when W names D again, D's is admitted.
#[test]
fn dl5_one_delegate_at_a_time() {
    let f = file();
    let pt = parties(&f);
    let r = rules();
    let (w, d, e) = (pt.w, pt.d.address(), pt.e.address());
    let h0 = header(&f["appointment"]["first"]["header"]);
    let mut st = world(&pt, &r);
    appoint(&mut st, &r, &h0, w, d, pt.tau);
    let (by_d, by_e) = (by_delegate(&pt, w, &pt.d, 0), by_delegate(&pt, w, &pt.e, 0));
    let mut ran = 0;
    for c in list(&f["rules"]["DL5"]) {
        let case = s(&c["case"]);
        let got = match case {
            "D signs for W" => tried(&st, &r, &by_d, pt.tau),
            "W has appointed E: D's unexecuted transaction" => {
                appoint(&mut st, &r, &h0, w, e, pt.tau + 1_000);
                tried(&st, &r, &by_d, pt.tau)
            }
            "E signs for W" => tried(&st, &r, &by_e, pt.tau),
            "W has ended the delegation: E's transaction" => {
                appoint(&mut st, &r, &h0, w, [0; 20], pt.tau + 2_000);
                tried(&st, &r, &by_e, pt.tau)
            }
            x if x.starts_with("W names D again") => {
                appoint(&mut st, &r, &h0, w, d, pt.tau + 3_000);
                tried(&st, &r, &by_d, pt.tau)
            }
            other => panic!("a DL5 case this file doesn't know: {other}"),
        };
        assert_eq!(got, want(c), "{case}");
        if let Some(after) = c.get("after") {
            check_after(&st, after, &[w, pt.x], &[], case);
        }
        ran += 1;
    }
    assert!(ran > 0);
}

/// DL6, the wallet's own approval keeps working beside a delegate: W's
/// transfer by approval fails 0x020F until it is approved, then runs, and
/// the record stands; D signs the next one in the same lane.
#[test]
fn dl6_the_wallets_own_approval() {
    let f = file();
    let pt = parties(&f);
    let r = rules();
    let (w, d) = (pt.w, pt.d.address());
    let h0 = header(&f["appointment"]["first"]["header"]);
    let mut st = world(&pt, &r);
    appoint(&mut st, &r, &h0, w, d, pt.tau);
    let h3 = TxHeader { key_type: KEY_TYPE_CONTRACT, ..h24(&pt, w, ZERO32, 0) };
    let own = signed(&h3, &transfer(&pt.r), &[Sig::Contract(0, w)]);
    let next = by_delegate(&pt, w, &pt.d, 1);
    let mut ran = 0;
    for c in list(&f["rules"]["DL6"]) {
        let case = s(&c["case"]);
        let got = match case {
            x if x.starts_with("W's own transfer by approval, with a delegate") => tried(&st, &r, &own, pt.tau),
            x if x.starts_with("approved: executed") => {
                approve(&mut st, &own, pt.tau);
                run(&mut st, &r, &own, pt.tau)
            }
            "the delegate signs the next one in the same lane" => run(&mut st, &r, &next, pt.tau),
            other => panic!("a DL6 case this file doesn't know: {other}"),
        };
        assert_eq!(got, want(c), "{case}");
        if let Some(after) = c.get("after") {
            check_after(&st, after, &[w, pt.x], &[&own], case);
        }
        ran += 1;
    }
    assert!(ran > 0);
    assert_eq!((next_nonce(&st, &w, 0), next_nonce(&st, &w, 15)), (2, 1));
}

/// DL7, the delegate gives the role up, with W's appointment of D and X's
/// of E: a stranger's renounce, and D's for X, fail 0x211A, charged, and
/// change nothing; D's for W leaves W's record naming no delegate, and
/// again fails 0x211A; D's transfer for W then fails 0x0205 at entry 0.
/// With the gate closed, and with the Ethereum input frozen, D's transfer
/// fails, 0x0204 at header field 3 and 0x0205 at entry 0, and D's renounce
/// runs. chain-tx runs the cases steps 1 to 6 decide.
#[test]
fn dl7_with_the_record() {
    let f = file();
    let pt = parties(&f);
    let r = rules();
    let (w, x, d, e) = (pt.w, pt.x, pt.d.address(), pt.e.address());
    let h0 = header(&f["appointment"]["first"]["header"]);
    let wire = &f["rules"]["DL7"][0]["tx"];
    let hr = header(&wire["header"]);
    let renounce = |key: &Wallet, wallet: [u8; 20], nonce: u64| {
        let h = TxHeader { key_id: key.key_id(), nonce, ..hr.clone() };
        signed(&h, &Op::WalletDelegateRenounce(WalletDelegateRenounce { wallet }), &[Sig::Key(0, key)])
    };
    assert_eq!(renounce(&pt.d, w, 0).tx_id().unwrap(), b32(&wire["txId"]), "the reference's renounce");
    let appointed_d = || {
        let mut g = world(&pt, &r);
        appoint(&mut g, &r, &h0, w, d, pt.tau);
        g
    };
    let (closed, frozen) = (rules_with([0; 20]), Rules { eth_input_frozen: 1, ..rules() });
    let by_d = by_delegate(&pt, w, &pt.d, 0);
    let mut st = world(&pt, &r);
    appoint(&mut st, &r, &h0, w, d, pt.tau);
    appoint(&mut st, &r, &h0, x, e, pt.tau);
    let mut ran = 0;
    for c in list(&f["rules"]["DL7"]) {
        let case = s(&c["case"]);
        let mut gated = None;
        let got = match case {
            "a stranger renounces: charged, nothing changes" => run(&mut st, &r, &renounce(&pt.t, w, 0), pt.tau),
            "D renounces for X, whose delegate is E" => run(&mut st, &r, &renounce(&pt.d, x, 0), pt.tau),
            "D renounces for W: the record names no delegate" => run(&mut st, &r, &renounce(&pt.d, w, 1), pt.tau),
            "again, with no delegate" => run(&mut st, &r, &renounce(&pt.d, w, 2), pt.tau),
            "D's transaction for W after it renounced" => tried(&st, &r, &by_d, pt.tau),
            "D's transfer for W with the gate closed" => tried(&appointed_d(), &closed, &by_d, pt.tau),
            "D's transfer for W with the Ethereum input frozen" => tried(&appointed_d(), &frozen, &by_d, pt.tau),
            "D renounces with the gate closed" | "D renounces with the Ethereum input frozen" => {
                let under = if case.ends_with("gate closed") { &closed } else { &frozen };
                let mut g = appointed_d();
                let got = run(&mut g, under, &renounce(&pt.d, w, 0), pt.tau);
                gated = Some(g);
                got
            }
            _ => continue,
        };
        assert_eq!(got, want(c), "{case}");
        if let Some(after) = c.get("after") {
            check_after(gated.as_ref().unwrap_or(&st), after, &[w, x], &[], case);
        }
        ran += 1;
    }
    assert_eq!(ran, 9, "DL7's cases that read the record");
}

/// W's Delegation record naming `d` for every collection and token, in
/// use case `use_case`.
fn delegation_of(w: &[u8; 20], d: &[u8; 20], use_case: u16) -> DelegationKey {
    delegations::wallet_key(w, ALL_COLLECTIONS, *d, use_case, 1, ZERO32)
}

/// DL8, only the WalletDelegate record gives a delegate's power: with
/// Delegation records of use cases 1, 997 and 998 naming D for W, and no
/// WalletDelegate record, D's transfer for W fails 0x0205 at entry 0.
#[test]
fn dl8_only_this_record() {
    let f = file();
    let pt = parties(&f);
    let r = rules();
    let (w, d) = (pt.w, pt.d.address());
    let mut st = world(&pt, &r);
    chain_exec::approvals::prove_signer(&mut st, &w).unwrap();
    let expiry = pt.tau / 1_000 + 3_600;
    let rec = Delegation { expiry, source: Delegation::SET, set_height: 1, set_by: w, ..Delegation::default() };
    for use_case in [1, 997, 998] {
        delegations::write_new(&mut st, &delegation_of(&w, &d, use_case), &rec).unwrap();
    }
    let by_d = by_delegate(&pt, w, &pt.d, 0);
    let mut ran = 0;
    for c in list(&f["rules"]["DL8"]) {
        let case = s(&c["case"]);
        assert!(case.starts_with("a Delegation record of use case 1, 997 or 998 names D for W"), "{case}");
        assert_eq!(tried(&st, &r, &by_d, pt.tau), want(c), "{case}");
        let after = &c["after"];
        for x in list(&after["delegation"]) {
            let k = delegation_of(&a20(&x["holder"]), &a20(&x["delegate"]), small(&x["useCase"]));
            assert!(delegations::get(&st, &k).unwrap().is_some(), "{case}: the Delegation records");
        }
        check_after(&st, after, &[w], &[], case);
        ran += 1;
    }
    assert!(ran > 0);
}

/// DL9, who may appoint and be appointed, and DL10, what an appointment
/// is bound to. A key wallet's appointment fails 0x020F at entry 0 with no
/// approval, and 0x021B with one on record; W naming itself fails 0x010D
/// at field 1. D serves W and X, each by its own record; once W names X, a
/// contract, the record is written and D's transfer for W fails 0x0205.
/// An approval of D's appointment does not carry E's, 0x020F; D's own
/// runs. chain-tx runs DL10's ids.
#[test]
fn dl9_and_dl10_with_the_record() {
    let f = file();
    let pt = parties(&f);
    let r = rules();
    let (w, x, d, e, k) = (pt.w, pt.x, pt.d.address(), pt.e.address(), pt.k.address());
    let h0 = header(&f["appointment"]["first"]["header"]);
    let mut st = world(&pt, &r);
    records::write(&mut st, &keys::receivable(&k), vec![]).unwrap();
    let (by_k, itself) = (appointment(&h0, k, d, 0), appointment(&h0, w, w, 0));
    let approved = [&by_k, &itself];
    let mut ran = 0;
    for c in list(&f["rules"]["DL9"]) {
        let case = s(&c["case"]);
        let got = match case {
            "a key wallet's appointment: no approval of its own counts" => tried(&st, &r, &by_k, pt.tau),
            "and were one on record: an address that signs by key" => {
                approve(&mut st, &by_k, pt.tau);
                tried(&st, &r, &by_k, pt.tau)
            }
            "W names itself" => {
                unprove(&mut st, &by_k);
                approve(&mut st, &itself, pt.tau);
                tried(&st, &r, &itself, pt.tau)
            }
            "D serves W" => {
                unprove(&mut st, &itself);
                appoint(&mut st, &r, &h0, w, d, pt.tau);
                appoint(&mut st, &r, &h0, x, d, pt.tau);
                tried(&st, &r, &by_delegate(&pt, w, &pt.d, 0), pt.tau)
            }
            "and X, by X's own record" => tried(&st, &r, &by_delegate(&pt, x, &pt.d, 0), pt.tau),
            name if name.starts_with("W names a contract, X") => {
                appoint(&mut st, &r, &h0, w, x, pt.tau + 1_000);
                tried(&st, &r, &by_delegate(&pt, w, &pt.d, 0), pt.tau)
            }
            other => panic!("a DL9 case this file doesn't know: {other}"),
        };
        assert_eq!(got, want(c), "DL9: {case}");
        if let Some(after) = c.get("after") {
            check_after(&st, after, &[w, x], &approved, case);
        }
        ran += 1;
    }
    let mut st = world(&pt, &r);
    let of_d = appointment(&h0, w, d, 0);
    let of_e = SignedTx { body: setting(e).to_value(), ..of_d.clone() };
    approve(&mut st, &of_d, pt.tau);
    for c in list(&f["rules"]["DL10"]) {
        let case = s(&c["case"]);
        let got = match case {
            "one approval, one id" => continue,
            "W approved D's appointment; a relay submits E's with it" => tried(&st, &r, &of_e, pt.tau),
            "and D's own" => run(&mut st, &r, &of_d, pt.tau),
            other => panic!("a DL10 case this file doesn't know: {other}"),
        };
        assert_eq!(got, want(c), "DL10: {case}");
        if let Some(after) = c.get("after") {
            check_after(&st, after, &[w, x], &[&of_d], case);
        }
        ran += 1;
    }
    assert!(ran > 0);
}

/// Admission alone, steps 1 to 9 of `t` on `st` at `tau`
/// (`tx::admit_listed`), as the reference's `admit` checks it: its
/// refusal, or none.
fn admits(st: &State, r: &Rules, t: &SignedTx, tau: u64) -> Result<(), Reject> {
    let block = Block { height: 9, time_ms: tau };
    match tx::admit_listed(st, &t.encode().unwrap(), r, &block, &Native) {
        Ok(_) => Ok(()),
        Err(Fail::Rule(e)) => Err(e),
        Err(Fail::Stop(e)) => panic!("{e}"),
    }
}

/// An identity's policy of `members`, each a wallet, MONEY and POLICY each
/// all of them.
fn all_of(members: &[[u8; 20]]) -> Policy {
    let n = u8::try_from(members.len()).unwrap();
    let mut nodes: Vec<PolicyNode> = (0..n).map(|i| PolicyNode::new(node::MEMBER, vec![], vec![i])).collect();
    if n > 1 {
        nodes.push(PolicyNode::new(node::ALL, (0..n).collect(), vec![]));
    }
    let wallet = |a: &[u8; 20]| PolicyMember { kind: MEMBER_WALLET, id: address_word(a) };
    let members: Vec<PolicyMember> = members.iter().map(wallet).collect();
    Policy::from_rules(members, vec![(class::MONEY, nodes.clone()), (class::POLICY, nodes)])
}

/// An identity's policy of `members`, each a wallet, MONEY and POLICY each
/// any one of them.
fn any_of(members: &[[u8; 20]]) -> Policy {
    let n = u8::try_from(members.len()).unwrap();
    let mut nodes: Vec<PolicyNode> = (0..n).map(|i| PolicyNode::new(node::MEMBER, vec![], vec![i])).collect();
    nodes.push(PolicyNode::new(node::ANY, (0..n).collect(), vec![]));
    let wallet = |a: &[u8; 20]| PolicyMember { kind: MEMBER_WALLET, id: address_word(a) };
    let members: Vec<PolicyMember> = members.iter().map(wallet).collect();
    Policy::from_rules(members, vec![(class::MONEY, nodes.clone()), (class::POLICY, nodes)])
}

/// `st` with p an identity, each of `bound` bound to it, the first its
/// anchor, and `in_force`, if any, its policy in force.
fn identity(st: &State, pt: &Parties, bound: &[[u8; 20]], in_force: Option<Policy>) -> State {
    let mut st = st.fork();
    let pr = Principal {
        kind: Principal::PERSON,
        status: Principal::ACTIVE,
        created_height: 1,
        anchor: bound[0],
        ..Principal::default()
    };
    typed::put(&mut st, &keys::principal(&pt.p), &pr).unwrap();
    for (i, a) in bound.iter().enumerate() {
        let how = if i == 0 { AddressBinding::ANCHOR } else { membership::VIA_JOINED };
        membership::bind(&mut st, &pt.p, a, how, 0, 1, false).unwrap();
    }
    if let Some(in_force) = in_force {
        policy::put(&mut st, &pt.p, &AccountPolicy { policy: in_force, pending: None, seq: 0 }).unwrap();
    }
    st
}

/// p's POLICY_SET of `new`, signed by K, its header naming rule version
/// `version`. Its handler runs it on `st` under `r` (`handlers::run`): the
/// member checks, then the rest. Its writes stay out of `st`.
fn identity_policy_set(st: &State, pt: &Parties, r: &Rules, version: u32, new: Policy) -> Result<(), Reject> {
    let params = Params::new(r.clone());
    let header = TxHeader { rule_version: version, ..h1(pt, &pt.k, pt.p) };
    let signer = Signer::Wallet { address: pt.k.address() };
    let (tx_id, held, ordinal) = ([0x6d; 32], HeldLists::new(), EntryOrdinal::new());
    let block = Block { height: 9, time_ms: pt.tau };
    let cx = Cx {
        header: &header,
        tx_id: &tx_id,
        signer: &signer,
        block: &block,
        params: &params,
        tdh: &held,
        rosters: &chain_exec::consensus::NoRosters,
        meter: &chain_exec::meter::UNMETERED,
        fee: None,
        entry_ordinal: &ordinal,
        cosigners: &[],
        signer_key: Some(pt.k.address()),
        signed: &[],
    };
    let mut copy = Overlay::new(st);
    match handlers::run(&mut copy, &cx, &Op::PolicySet(new)) {
        Ok(()) => Ok(()),
        Err(Fail::Rule(e)) => Err(e),
        Err(Fail::Stop(e)) => panic!("{e}"),
    }
}

/// DL4, a contract wallet bound to an identity signs for it. The world is
/// the reference's: W's appointment of D, and W's approvals of its transfer
/// for p on record, signed for rule version 19 and for 18. Each transaction
/// is admitted alone (`admits`), on p as the case binds it. W's approval is
/// refused under rule version 18 and taken under 19, whatever ruleVersion
/// its header names. W's delegate signs as entry 0. Each signs only while W
/// is bound to p.
///
/// An identity's co-signer needs its policy, which names only wallets bound
/// to it. K's transfer co-signed by W's delegate is admitted under p's
/// policy of K and W, both bound. Under one of K alone, with W unbound, it
/// is refused at W's entry.
///
/// Then p's POLICY_SET naming K and a new member (`identity_policy_set`),
/// with K's Receivable the v1 value and p's policy of K in force. W, by
/// approval, is refused under rule version 18 and taken under 19, its
/// header naming either. X, which has never signed, is refused, and so is
/// W unbound.
#[test]
fn dl4_a_contract_wallet_for_its_identity() {
    let f = file();
    let pt = parties(&f);
    let (r, r18) = (rules(), rules18());
    let (k, w, x) = (pt.k.address(), pt.w, pt.x);
    let mut st = world(&pt, &r);
    write_record(&mut st, &w, pt.d.address(), pt.tau).unwrap();
    chain_exec::approvals::prove_signer(&mut st, &w).unwrap();
    let (pay, key_id) = (transfer(&pt.r), address_word(&w));
    let h3p = TxHeader { key_type: KEY_TYPE_CONTRACT, key_id, max_work: 400_000, ..h1(&pt, &pt.k, pt.p) };
    let h18 = TxHeader { rule_version: ap::RULE_VERSION, ..h3p.clone() };
    let by_approval = signed(&h3p, &pay, &[Sig::Contract(0, w)]);
    let signed18 = signed(&h18, &pay, &[Sig::Contract(0, w)]);
    approve(&mut st, &by_approval, pt.tau);
    approve(&mut st, &signed18, pt.tau);
    let delegated = signed(&h24(&pt, w, pt.p, 0), &pay, &[Sig::Delegate(0, w, &pt.d)]);
    let cosigned = signed(&h1(&pt, &pt.k, pt.p), &pay, &[Sig::Key(0, &pt.k), Sig::Delegate(2, w, &pt.d)]);
    let (of_w, of_k) = (identity(&st, &pt, &[w], None), identity(&st, &pt, &[k], None));
    let of_both = identity(&st, &pt, &[k, w], Some(all_of(&[k, w])));
    let k_alone = identity(&st, &pt, &[k], Some(all_of(&[k])));
    // The member checks' world: K proven by its key, p's policy of K.
    let mut sm = st.fork();
    champions::prove(&mut sm, &k).unwrap();
    let named = |bound: &[[u8; 20]]| identity(&sm, &pt, bound, Some(all_of(&[k])));
    let mut ran = 0;
    for c in list(&f["rules"]["DL4"]) {
        let case = s(&c["case"]);
        let got = match case {
            "under rule version 18: W's approval for its identity" => admits(&of_w, &r18, &signed18, pt.tau),
            "under rule version 19: W's approval for its identity" => admits(&of_w, &r, &by_approval, pt.tau),
            _ if case.starts_with("the same transaction signed for rule version 18, under rule version 19") => {
                admits(&of_w, &r, &signed18, pt.tau)
            }
            "W's delegate for its identity" => admits(&of_w, &r, &delegated, pt.tau),
            "W's delegate for an identity W is not bound to" => admits(&of_k, &r, &delegated, pt.tau),
            "W's approval for an identity W is not bound to" => admits(&of_k, &r, &by_approval, pt.tau),
            "W's delegate as a co-signer for its identity" => admits(&of_both, &r, &cosigned, pt.tau),
            "the same when W is not bound to it" => admits(&k_alone, &r, &cosigned, pt.tau),
            _ if case.starts_with("an identity's policy names W, under rule version 18") => {
                identity_policy_set(&named(&[k, w]), &pt, &r18, ap::RULE_VERSION, all_of(&[k, w]))
            }
            _ if case.starts_with("the same under rule version 19, whatever ruleVersion") => {
                let of = named(&[k, w]);
                let under18 = identity_policy_set(&of, &pt, &r, ap::RULE_VERSION, all_of(&[k, w]));
                assert_eq!(under18, want(c), "{case}: a header naming rule version 18");
                identity_policy_set(&of, &pt, &r, wd::RULE_VERSION, all_of(&[k, w]))
            }
            "a member that has never signed, rule version 19" => {
                identity_policy_set(&named(&[k, x]), &pt, &r, wd::RULE_VERSION, all_of(&[k, x]))
            }
            "a member not bound to the identity, rule version 19" => {
                identity_policy_set(&named(&[k]), &pt, &r, wd::RULE_VERSION, all_of(&[k, w]))
            }
            other => panic!("a DL4 case this file doesn't know: {other}"),
        };
        assert_eq!(got, want(c), "DL4: {case}");
        ran += 1;
    }
    assert!(ran > 0);
}

/// A control change that an approval or a delegate signed (1.40): the
/// `controlChange` group, and how each entry signed as the handler gets it.
mod control_change {
    use super::*;
    use chain_exec::control::{lapse, lapse_reason, signed_by};
    use chain_exec::typed::ControlChange;
    use chain_exec::wallet_delegates::{signed as signed_list, Signed};
    use chain_tx::envelope::{CHANGE_JOIN, CHANGE_REMOVE};
    use chain_tx::header::{ROLE_COSIGNER, ROLE_JOINER};
    use chain_tx::ops::IdentityRemove;

    /// The reference's world for a control change: W's delegate D in its
    /// first term, and X's in its second, D's and then E's.
    fn terms(pt: &Parties) -> State {
        appointed(&[(pt.w, pt.d.address()), (pt.x, pt.d.address()), (pt.x, pt.e.address())], pt.tau)
    }

    /// The gate a case names: approvalsContract zero, or the contract's.
    fn gate(c: &Json) -> [u8; 20] {
        if c["approvalsContractZero"].as_bool().unwrap() {
            [0; 20]
        } else {
            APPROVALS_CONTRACT
        }
    }

    /// A case's numbers.
    fn nums(j: &Json) -> Vec<u64> {
        list(j).iter().map(n).collect()
    }

    /// K's pending removal of R from p, with no co-signer and no flag.
    fn pending_change(pt: &Parties) -> ControlChange {
        ControlChange {
            principal_id: pt.p,
            kind: CHANGE_REMOVE,
            proposer: pt.k.address(),
            wallet: pt.r,
            due_ms: pt.tau,
            policy: None,
            cosigners: Vec::new(),
            status: ControlChange::PENDING,
            reason: 0,
            lapsed_ms: 0,
            signer_key: pt.k.address(),
            path: ControlChange::PATH_IDENTITY,
            flags: 0,
            delegate_seqs: Vec::new(),
        }
    }

    /// A case's entries as they signed on `st`: a delegate's term its
    /// wallet's `seq`, an approval's the number 7, which no change keeps,
    /// and a key's 0.
    fn signed_entries(st: &State, entries: &Json) -> Vec<Signed> {
        list(entries)
            .iter()
            .map(|e| {
                let (role, key_type) = (small::<u8>(&e["role"]), small::<u8>(&e["keyType"]));
                let wallet = a20(&e["wallet"]);
                let term = match key_type {
                    KEY_TYPE_DELEGATE => record(st, &wallet).unwrap().expect("an appointed wallet").seq,
                    KEY_TYPE_CONTRACT => 7,
                    _ => 0,
                };
                Signed { role, key_type, wallet, term }
            })
            .collect()
    }

    /// The change a case's list proposes, its flags and numbers as
    /// `control::signed_by` takes them: a join of its role-4 entry's
    /// wallet, or else a removal of R, entry 0 its proposer and its role-2
    /// entries its co-signers. And the wallets bound to p for it to stay
    /// valid: every signer's but a joiner's, and R's for a removal.
    fn proposed(pt: &Parties, signed: &[Signed]) -> (ControlChange, Vec<[u8; 20]>) {
        let joiner = signed.iter().find(|x| x.role == ROLE_JOINER).map(|x| x.wallet);
        let (flags, delegate_seqs) = signed_by(signed);
        let change = ControlChange {
            kind: if joiner.is_some() { CHANGE_JOIN } else { CHANGE_REMOVE },
            proposer: signed[0].wallet,
            wallet: joiner.unwrap_or(pt.r),
            cosigners: signed.iter().filter(|x| x.role == ROLE_COSIGNER).map(|x| x.wallet).collect(),
            signer_key: signed[0].wallet,
            flags,
            delegate_seqs,
            ..pending_change(pt)
        };
        let mut bound: Vec<[u8; 20]> = signed.iter().filter(|x| x.role != ROLE_JOINER).map(|x| x.wallet).collect();
        if joiner.is_none() {
            bound.push(pt.r);
        }
        (change, bound)
    }

    /// The value a change is stored as, and its schemaVersion.
    fn stored(c: &ControlChange) -> (Vec<u8>, Option<u16>) {
        let (mut st, k) = (State::new(), keys::control_change(&[0x5c; 32]));
        typed::put(&mut st, &k, c).unwrap();
        let v = st.get(&k).unwrap().unwrap();
        assert_eq!(&typed::get::<ControlChange, _>(&st, &k).unwrap(), c, "read back");
        let version = records::schema_version_of(&v);
        (v, version)
    }

    /// The flags and the term numbers: from each case's entries, a
    /// delegate's in its term on the world above, the change's flags and
    /// numbers are the file's, and so are its schemaVersion and its
    /// value's size.
    #[test]
    fn the_flags() {
        let f = file();
        let pt = parties(&f);
        let st = terms(&pt);
        let mut ran = 0;
        for c in list(&f["controlChange"]["flags"]) {
            let case = s(&c["case"]);
            let (change, _) = proposed(&pt, &signed_entries(&st, &c["entries"]));
            assert_eq!(change.flags, small::<u8>(&c["flags"]), "{case}");
            assert_eq!(change.delegate_seqs, nums(&c["delegateSeqs"]), "{case}");
            let (v, version) = stored(&change);
            assert_eq!(version, Some(small::<u16>(&c["schemaVersion"])), "{case}");
            assert_eq!(u64::try_from(v.len()).unwrap(), n(&c["valueBytes"]), "{case}");
            ran += 1;
        }
        assert!(ran > 0);
    }

    /// A version 2 value's form: each case's flags and numbers, for its
    /// count of signers, are well formed or not as the file says
    /// (`wallet_delegates::control_value_formed`). The state encodes such
    /// a value, a removal with a co-signer for each signer after entry 0,
    /// only when it is.
    #[test]
    fn the_forms() {
        let f = file();
        let pt = parties(&f);
        let mut ran = 0;
        for c in list(&f["controlChange"]["forms"]) {
            let case = s(&c["case"]);
            let (flags, signers) = (small::<u8>(&c["flags"]), small::<usize>(&c["signers"]));
            let (seqs, formed) = (nums(&c["delegateSeqs"]), c["wellFormed"].as_bool().unwrap());
            assert_eq!(wd::control_value_formed(flags, &seqs, signers), formed, "{case}");
            let change = ControlChange { cosigners: vec![pt.x; signers - 1], ..pending_change(&pt) };
            let mut v = records::decode_value(keys::family::CONTROL_CHANGE, &stored(&change).0).unwrap();
            v.push(Value::Uint(flags.into()));
            v.push(Value::List(seqs.iter().map(|x| Value::Uint((*x).into())).collect()));
            let encoded = records::encode_value_in(keys::family::CONTROL_CHANGE, ControlChange::FLAGGED_VERSION, v);
            assert_eq!(encoded.is_ok(), formed, "{case}: the state's form");
            ran += 1;
        }
        assert!(ran > 0);
    }

    /// The sizes: a change with 15 co-signers and no policy is 421 bytes,
    /// 426 flagged with no number and 554 with one for each of 16 signers.
    /// Step 9 counts 1,000 bytes of handler state for a change, 1,133 for
    /// an IDENTITY_JOIN or IDENTITY_REMOVE whose list holds a keyType-3 or
    /// keyType-24 entry, and POLICY_SET's 4,120 for a first policy's,
    /// which holds the waiting change at its most: 2,000 bytes of policy in
    /// place of the absent one's byte, and the 133.
    #[test]
    fn the_state() {
        let f = file();
        let (pt, want) = (parties(&f), &f["controlChange"]["state"]);
        let full = ControlChange { cosigners: vec![pt.x; 15], ..pending_change(&pt) };
        let size = |c: &ControlChange| u64::try_from(stored(c).0.len()).unwrap();
        assert_eq!(size(&full), n(&want["valueBytes"]["noFlag"]));
        assert_eq!(size(&ControlChange { flags: 1, ..full.clone() }), n(&want["valueBytes"]["flagged"]));
        let most = ControlChange { flags: 3, delegate_seqs: vec![1; 16], ..full };
        assert_eq!(size(&most), n(&want["valueBytes"]["flaggedAtItsMost"]));
        let (plain, extra) = (chain_tx::work::CONTROL_CHANGE_STATE_BYTES, wd::CONTROL_FLAGGED_EXTRA_BYTES);
        assert_eq!(plain, n(&want["handlerState"]["noFlag"]));
        assert_eq!(plain + extra, n(&want["handlerState"]["flagged"]));
        let policy_set = chain_tx::work::POLICY_RECORD_MOST_BYTES;
        assert_eq!(policy_set, n(&want["policySetHandlerState"]));
        let first = plain - 1 + u64::try_from(chain_tx::shared::MAX_POLICY_BYTES).unwrap() + extra;
        assert_eq!(first, n(&want["firstPolicyAtItsMost"]));
        assert!(first <= policy_set);
        // Step 9's bound: the 133 for a join or a removal that a contract
        // wallet signs, under rule version 19 alone.
        let r = rules();
        assert!(r.control_rule());
        let join = Op::IdentityJoin(IdentityJoin { wallet: pt.x });
        let remove = Op::IdentityRemove(IdentityRemove { wallet: pt.r });
        let by_delegate = [SigEntry { role: 0, key_type: KEY_TYPE_DELEGATE, sig: vec![1; 65], proof: Vec::new() }];
        let by_key = [SigEntry { key_type: 1, ..by_delegate[0].clone() }];
        let by_approval = [SigEntry { key_type: KEY_TYPE_CONTRACT, sig: Vec::new(), ..by_delegate[0].clone() }];
        for op in [&join, &remove] {
            for sigs in [&by_delegate, &by_approval] {
                assert_eq!(chain_tx::work::control_flagged_bytes(op, sigs, &r), extra, "{op:?}");
                assert_eq!(chain_tx::work::control_flagged_bytes(op, sigs, &rules18()), 0, "{op:?}");
            }
            assert_eq!(chain_tx::work::control_flagged_bytes(op, &by_key, &r), 0, "{op:?}");
            let without = Rules { wallet_delegates: false, ..r.clone() };
            let bound = |r: &Rules| {
                let most = chain_tx::work::Stored::most(r);
                chain_tx::work::admission_bound_by(op, &by_delegate, r, false, &most, None).unwrap()
            };
            assert_eq!(bound(&r) - bound(&without), extra * u64::from(r.state_ru_per_byte), "{op:?}");
        }
        let first_policy = Op::PolicySet(all_of(&[pt.k.address()]));
        assert_eq!(chain_tx::work::control_flagged_bytes(&first_policy, &by_delegate, &r), 0);
    }

    /// CONTROL_DUE's reason 12: K's removal of R comes due, flagged or
    /// not, under the case's input and gate. A flagged change lapses, 12,
    /// while the input is frozen or the gate closed; one with no flag
    /// applies whatever they are.
    #[test]
    fn when_it_comes_due() {
        let f = file();
        let pt = parties(&f);
        let st = identity(&State::new(), &pt, &[pt.k.address(), pt.r], None);
        let mut ran = 0;
        for c in list(&f["controlChange"]["due"]) {
            let change = ControlChange { flags: small(&c["flags"]), ..pending_change(&pt) };
            let r = Rules { eth_input_frozen: small(&c["ethInputFrozen"]), ..rules_with(gate(c)) };
            let got = lapse_reason(&st, &change, pt.tau, &r).unwrap();
            assert_eq!(got.unwrap_or(0), small::<u8>(&c["reason"]), "{}", s(&c["case"]));
            ran += 1;
        }
        assert!(ran > 0);
        assert_eq!(lapse::word(lapse::SIGNERS_WAIT), "signed by approval or by a delegate, while neither counts");
        assert_eq!(lapse::word(lapse::TERM_ENDED), "signed by a delegate whose term has ended");
    }

    /// A replaced delegate's change lapses: each case's change, its flags
    /// and numbers from its list on the world above, waits on p while the
    /// case's appointments and renounces run, each a new term. Each
    /// signer's `seq` is then the file's, and CONTROL_DUE's test gives the
    /// case's reason under its input and gate: 13 for a term that ended,
    /// before 12 while nothing signs for a contract wallet, else none.
    #[test]
    fn a_replaced_delegates_change() {
        let f = file();
        let pt = parties(&f);
        let mut ran = 0;
        for c in list(&f["controlChange"]["terms"]) {
            let case = s(&c["case"]);
            let base = terms(&pt);
            let (change, bound) = proposed(&pt, &signed_entries(&base, &c["entries"]));
            assert_eq!(change.flags, small::<u8>(&c["flags"]), "{case}");
            assert_eq!(change.delegate_seqs, nums(&c["delegateSeqs"]), "{case}");
            let mut st = identity(&base, &pt, &bound, None);
            for op in list(&c["whileItWaits"]) {
                let w = a20(&op["wallet"]);
                let to = match s(&op["op"]) {
                    "WALLET_DELEGATE_SET" => a20(&op["delegate"]),
                    "WALLET_DELEGATE_RENOUNCE" => {
                        let now = record(&st, &w).unwrap().map(|r| r.delegate);
                        assert_eq!(now, Some(a20(&op["signer"])), "{case}: the delegate gives it up");
                        [0; 20]
                    }
                    other => panic!("{case}: an operation this file doesn't know: {other}"),
                };
                write_record(&mut st, &w, to, pt.tau).unwrap();
            }
            for (w, at) in change.signer_wallets().iter().zip(list(&c["seqWhenDue"])) {
                if !at.is_null() {
                    assert_eq!(record(&st, w).unwrap().map(|r| r.seq), Some(n(at)), "{case}: {}", hex(w));
                }
            }
            let r = Rules { eth_input_frozen: small(&c["ethInputFrozen"]), ..rules_with(gate(c)) };
            let got = lapse_reason(&st, &change, pt.tau, &r).unwrap();
            assert_eq!(got.unwrap_or(0), small::<u8>(&c["reason"]), "{case}");
            ran += 1;
        }
        assert!(ran > 0);
    }

    /// How each entry signed, as the handler gets it
    /// (`wallet_delegates::signed`): K's removal of R co-signed by W's
    /// delegate in its first term and by X's approval on record, its
    /// number 1. K's entry has term 0, W's its delegate's term, X's its
    /// approval's number. Handed the first pass's list or not, it is the
    /// same. The change's flags are both bits and its numbers 0, 1 and 0.
    /// Under rule version 18, and for a list of keys alone, there is
    /// nothing.
    #[test]
    fn how_each_entry_signed() {
        let f = file();
        let pt = parties(&f);
        let r = rules();
        let mut st = appointed(&[(pt.w, pt.d.address())], pt.tau);
        let (h, remove) = (h1(&pt, &pt.k, pt.p), Op::IdentityRemove(IdentityRemove { wallet: pt.r }));
        let t = signed(&h, &remove, &[Sig::Key(0, &pt.k), Sig::Delegate(2, pt.w, &pt.d), Sig::Contract(2, pt.x)]);
        approve(&mut st, &t, pt.tau);
        let a = admitted(&t);
        let want = vec![
            Signed { role: 0, key_type: 1, wallet: pt.k.address(), term: 0 },
            Signed { role: ROLE_COSIGNER, key_type: KEY_TYPE_DELEGATE, wallet: pt.w, term: 1 },
            Signed { role: ROLE_COSIGNER, key_type: KEY_TYPE_CONTRACT, wallet: pt.x, term: 1 },
        ];
        assert_eq!(signed_list(&st, &r, &a, &[]).unwrap(), want);
        let listed = envelope::list_addresses(&a, WalletPolicy::Present, &Native).unwrap();
        assert_eq!(signed_list(&st, &r, &a, &listed).unwrap(), want, "handed the first pass's list");
        assert_eq!(signed_by(&want), (wd::BY_CONTRACT_WALLET | wd::BY_DELEGATE, vec![0, 1, 0]));
        assert_eq!(signed_list(&st, &rules18(), &a, &[]).unwrap(), Vec::new(), "rule version 18");
        let keys_alone = admitted(&signed(&h, &remove, &[Sig::Key(0, &pt.k)]));
        assert_eq!(signed_list(&st, &r, &keys_alone, &[]).unwrap(), Vec::new(), "keys alone");
    }
}

/// A replaced delegate's approvals (1.40): the `marks` group, and the
/// entries a contract wallet's member approval writes through its handler.
mod marks {
    use super::*;
    use chain_exec::handlers::proposal_actions::{self as pax, bit_counts};
    use chain_exec::meter::{Meter, UNMETERED};
    use chain_exec::policy::due::{self, Terms, POLICY_DUE};
    use chain_exec::policy::InForce;
    use chain_exec::typed::{
        MemberMark, PendingTerm, PendingTerms, Proposal, Proposal2, ProposalActionRecord, ProposalCount, StoredProposal,
    };
    use chain_exec::wallet_delegates::Signed;
    use chain_state::queue::{self, Item};
    use chain_tx::codes;
    use chain_tx::ops::{PolicyCancel, CANCEL_RECOVERY};
    use chain_tx::proposal_actions::{
        self as pa, Action, ProposalApprove3, ProposalExecute3, ACT_APPROVE, ACT_WITHDRAW,
    };

    /// W's index in S's policy, as the file numbers it.
    const MEMBER: u8 = 3;
    /// S, a shared account.
    const S: B32 = [0x5a; 32];
    /// S's proposal.
    const ID: B32 = [0x77; 32];
    /// How long S's proposal is open.
    const DAY_MS: u64 = 86_400_000;

    /// The cancel S's proposal carries.
    fn cancel() -> Action {
        Action::PolicyCancel(PolicyCancel { kind: CANCEL_RECOVERY, proposal_id: ZERO32 })
    }

    /// `st` with S, its policy of K, T, Z and W in force, W member 3, and
    /// its proposal of `cancel`, OPEN for a day from the block time, with
    /// `bits` set and `marks`.
    fn with_proposal(st: &State, pt: &Parties, bits: u16, marks: Vec<MemberMark>) -> State {
        let members = all_of(&[pt.k.address(), pt.t.address(), pt.z.address(), pt.w]);
        with_action(st, pt, InForce { policy: members, seq: 0 }, &cancel(), bits, marks)
    }

    /// `st` with S, `in_force` its policy, and its proposal of `action`, OPEN
    /// for a day from the block time, with `bits` set and `marks`, K its
    /// creating member. As CREATE writes them: a policy's action in its
    /// ProposalAction record, and K's count of open proposals, which an
    /// execution takes back.
    fn with_action(
        st: &State,
        pt: &Parties,
        in_force: InForce,
        action: &Action,
        bits: u16,
        marks: Vec<MemberMark>,
    ) -> State {
        let mut st = st.fork();
        let pr = Principal { kind: Principal::SHARED, status: Principal::ACTIVE, ..Principal::default() };
        typed::put(&mut st, &keys::principal(&S), &pr).unwrap();
        let rec = AccountPolicy { policy: in_force.policy.clone(), pending: None, seq: in_force.seq };
        policy::put(&mut st, &S, &rec).unwrap();
        let (pair, bytes) = (action.pair(), action.encode().unwrap());
        let in_record = matches!(action, Action::PolicySet(_) | Action::RecoveryStart(_));
        if in_record {
            typed::put(&mut st, &keys::proposal_action(&ID), &ProposalActionRecord { action: bytes.clone() }).unwrap();
        }
        let (creator, policy_hash) = (address_word(&pt.k.address()), policy::hash(&in_force).unwrap());
        typed::put(&mut st, &keys::proposal_count(&S, &policy_hash, &creator), &ProposalCount { open: 1 }).unwrap();
        let p = Proposal2 {
            account: S,
            creator,
            rule_version: wd::RULE_VERSION,
            op_type: pair.0,
            op_version: pair.1,
            action_hash: action.hash().unwrap(),
            action: if in_record { Vec::new() } else { bytes },
            class: pa::record_class(pair).unwrap(),
            policy_hash,
            created_ms: pt.tau,
            expires_ms: pt.tau + DAY_MS,
            status: Proposal::OPEN,
            member_bits: bits,
            marks,
            ..Proposal2::default()
        };
        pax::put(&mut st, &ID, &p).unwrap();
        st
    }

    /// S's proposal as stored on `st`, and its value's bytes.
    fn proposal(st: &State) -> (Proposal2, Vec<u8>) {
        let Some(StoredProposal::V2(p)) = pax::read(st, &ID).unwrap() else { panic!("S's proposal") };
        (p, st.get(&keys::proposal(&ID)).unwrap().unwrap())
    }

    /// `wallet`'s PROPOSAL_APPROVE at opVersion 3 of S's proposal with act
    /// `act`, its entry 0 as `signed` says (`Cx::signed`; empty for a
    /// key's), run by its handler on `st` (`handlers::run`) at the block
    /// time, its writes kept.
    fn approve_as(st: &mut State, pt: &Parties, wallet: [u8; 20], act: u8, signed: &[Signed]) {
        let params = Params::new(rules());
        let o = ProposalApprove3 { proposal_id: ID, account: S, action: cancel(), expires_at: pt.tau + DAY_MS, act };
        let key_type = signed.first().map_or(1, |e| e.key_type);
        let header = TxHeader { key_type, ..h24(pt, wallet, ZERO32, 0) };
        let signer = Signer::Wallet { address: wallet };
        let (tx_id, held, ordinal) = ([0x6e; 32], HeldLists::new(), EntryOrdinal::new());
        let block = Block { height: 9, time_ms: pt.tau };
        let cx = Cx {
            header: &header,
            tx_id: &tx_id,
            signer: &signer,
            block: &block,
            params: &params,
            tdh: &held,
            rosters: &chain_exec::consensus::NoRosters,
            meter: &UNMETERED,
            fee: None,
            entry_ordinal: &ordinal,
            cosigners: &[],
            signer_key: None,
            signed,
        };
        handlers::run(st, &cx, &Op::ProposalApprove3(Box::new(o))).unwrap();
    }

    /// K's PROPOSAL_EXECUTE at opVersion 3 of S's proposal, K's key its
    /// entry 0, run by its handler on `st` at the block time under `r`,
    /// metered by `meter`, its writes kept.
    fn execute_as(st: &mut State, pt: &Parties, r: &Rules, meter: &Meter) -> Result<(), Fail> {
        let params = Params::new(r.clone());
        let (op_type, op_version) = proposal(st).0.pair();
        let o = ProposalExecute3 { proposal_id: ID, op_type, op_version };
        let header = h1(pt, &pt.k, ZERO32);
        let signer = Signer::Wallet { address: pt.k.address() };
        let (tx_id, held, ordinal) = ([0x6f; 32], HeldLists::new(), EntryOrdinal::new());
        let block = Block { height: 9, time_ms: pt.tau };
        let cx = Cx {
            header: &header,
            tx_id: &tx_id,
            signer: &signer,
            block: &block,
            params: &params,
            tdh: &held,
            rosters: &chain_exec::consensus::NoRosters,
            meter,
            fee: None,
            entry_ordinal: &ordinal,
            cosigners: &[],
            signer_key: None,
            signed: &[],
        };
        handlers::run(st, &cx, &Op::ProposalExecute3(o))
    }

    /// A case's entry from its bytes: the member byte, W's index with
    /// BY_APPROVAL as the case says and never the phone-alone flag, then
    /// the mark, 9 bytes in all.
    fn entry_of(f: &Json, e: &Json) -> MemberMark {
        let v = b(&e["bytes"]);
        assert_eq!(u64::try_from(v.len()).unwrap(), n(&f["prices"]["markEntryBytes"]));
        let m = MemberMark { member: v[0], mark: u64::from_be_bytes(v[1..].try_into().unwrap()) };
        assert_eq!(pa::member_of(m.member), MEMBER);
        assert_eq!(m.member & pa::BY_APPROVAL_FLAG != 0, e["byApproval"].as_bool().unwrap());
        assert_eq!(m.member & pa::PHONE_ALONE_FLAG, 0);
        assert_eq!(m.mark, n(&e["mark"]));
        m
    }

    /// The `marks` group in order, on W's record at each case's `seq`
    /// (none for null) and no AccountPolicy record of W's. S's proposal
    /// has W's bit set and the case's entry, or none, and the stored value
    /// ends in the entry's bytes. Whether W's bit counts at an execution
    /// (`proposal_actions::bit_counts`) is the file's. The case's words
    /// give the rule set: a case that says the input is frozen, or
    /// approvalsContract zero, and each case after it that starts "and",
    /// run under that. The mark check's prices are the file's: the absent
    /// AccountPolicy read for an entry with BY_APPROVAL, and the
    /// WalletDelegate read beside it for a delegate's.
    #[test]
    fn the_marks() {
        let f = file();
        let pt = parties(&f);
        let prices = rules().prices();
        assert_eq!(prices.absent() + prices.read(), n(&f["prices"]["markCheck"]));
        assert_eq!(prices.absent(), n(&f["prices"]["markCheckByApproval"]));
        let (mut under, mut ran) = (rules(), 0);
        for c in list(&f["marks"]) {
            let case = s(&c["case"]);
            if !case.starts_with("and ") {
                let frozen = case.contains("frozen") && !case.contains("no longer frozen");
                let gate = if case.contains("approvalsContract is zero") { [0; 20] } else { APPROVALS_CONTRACT };
                under = Rules { eth_input_frozen: u8::from(frozen), ..rules_with(gate) };
            }
            let mut st = State::new();
            for _ in 0..c["seq"].as_u64().unwrap_or(0) {
                write_record(&mut st, &pt.w, pt.d.address(), pt.tau).unwrap();
            }
            let entry = (!c["marksEntry"].is_null()).then(|| entry_of(&f, &c["marksEntry"]));
            let st = with_proposal(&st, &pt, 1 << MEMBER, entry.into_iter().collect());
            let (p, v) = proposal(&st);
            if !c["marksEntry"].is_null() {
                assert!(v.ends_with(&b(&c["marksEntry"]["bytes"])), "{case}: the stored entry");
            }
            let counts = bit_counts(&st, &under, &p, &pt.w, MEMBER, pt.tau).unwrap();
            assert_eq!(counts, c["counts"].as_bool().unwrap(), "{case}");
            ran += 1;
        }
        assert!(ran > 0);
    }

    /// W's member approvals through the handler, on one state, W's
    /// delegate D in its first term. D's APPROVE writes W's entry with the
    /// record's `seq` and no flag; W's own, by its approval, the block it
    /// was proven at with BY_APPROVAL, in place of D's; D's again in place
    /// of W's own. Each is the file's bytes, and none writes an
    /// ApprovalKeys record. W's own WITHDRAW leaves its take-back entry,
    /// both flags clear. K's plain approval sets its bit and writes no
    /// entry. W's own approval once more counts while the input is not
    /// frozen, and not while it is.
    #[test]
    fn a_contract_wallets_member_approval() {
        let f = file();
        let pt = parties(&f);
        let (own, first) = own_and_first(&f);
        let by_d = [Signed { role: 0, key_type: KEY_TYPE_DELEGATE, wallet: pt.w, term: first.mark }];
        let by_w = [Signed { role: 0, key_type: KEY_TYPE_CONTRACT, wallet: pt.w, term: own.mark }];
        let mut st = with_proposal(&appointed(&[(pt.w, pt.d.address())], pt.tau), &pt, 0, Vec::new());
        let no_keys = |st: &State| !records::exists(st, &keys::approval_keys(&ID, MEMBER)).unwrap();
        for (signed, want) in [(&by_d, first), (&by_w, own), (&by_d, first)] {
            approve_as(&mut st, &pt, pt.w, ACT_APPROVE, signed);
            let (p, v) = proposal(&st);
            assert_eq!((p.member_bits, p.marks), (1 << MEMBER, vec![want]), "key type {}", signed[0].key_type);
            assert!(v.ends_with(&[&[want.member][..], &want.mark.to_be_bytes()[..]].concat()));
            assert!(no_keys(&st), "no ApprovalKeys");
        }
        let bits_and_marks = |st: &State| {
            let (p, _) = proposal(st);
            (p.member_bits, p.marks)
        };
        approve_as(&mut st, &pt, pt.w, ACT_WITHDRAW, &by_w);
        let taken_back = vec![MemberMark { member: MEMBER, mark: 0 }];
        assert_eq!(bits_and_marks(&st), (0, taken_back.clone()), "W's own WITHDRAW");
        approve_as(&mut st, &pt, pt.k.address(), ACT_APPROVE, &[]);
        assert_eq!(bits_and_marks(&st), (1, taken_back), "K's plain approval, member 0");
        approve_as(&mut st, &pt, pt.w, ACT_APPROVE, &by_w);
        let p = proposal(&st).0;
        assert_eq!(p.marks, vec![own]);
        assert!(bit_counts(&st, &rules(), &p, &pt.w, MEMBER, pt.tau).unwrap());
        let frozen = Rules { eth_input_frozen: 1, ..rules() };
        assert!(!bit_counts(&st, &frozen, &p, &pt.w, MEMBER, pt.tau).unwrap());
    }

    /// W's own approval and D's first, as the `marks` group writes them.
    fn own_and_first(f: &Json) -> (MemberMark, MemberMark) {
        let rows = list(&f["marks"]);
        let own = rows.iter().find(|c| c["marksEntry"]["byApproval"] == true).expect("W's own approval");
        let first = rows.iter().find(|c| c["marksEntry"]["mark"] == 1).expect("D's first approval");
        (entry_of(f, &own["marksEntry"]), entry_of(f, &first["marksEntry"]))
    }

    /// The mark check's price at an execution, metered: K's execution of
    /// S's proposal with W's bit alone set fails at the rule, 0x220D
    /// RULE_NOT_MET, after every set bit's check. W has no
    /// AccountPolicy record, so each check reads it absent. W's entry by
    /// its delegate D costs more than no entry by the WalletDelegate read,
    /// markCheck less markCheckByApproval; W's own entry, BY_APPROVAL, reads
    /// nothing more.
    #[test]
    fn the_mark_checks_price() {
        let f = file();
        let pt = parties(&f);
        let (own, first) = own_and_first(&f);
        let base = appointed(&[(pt.w, pt.d.address())], pt.tau);
        let work = |marks: Vec<MemberMark>| {
            let mut st = with_proposal(&base, &pt, 1 << MEMBER, marks);
            let meter = Meter::new(u64::MAX, 0, 0);
            let got = execute_as(&mut st, &pt, &rules(), &meter);
            assert!(matches!(got, Err(Fail::Rule(r)) if r.code == codes::RULE_NOT_MET), "the rule not met");
            meter.op_work()
        };
        let (none, by_d, by_w) = (work(Vec::new()), work(vec![first]), work(vec![own]));
        let prices = &f["prices"];
        assert_eq!(by_d - none, n(&prices["markCheck"]) - n(&prices["markCheckByApproval"]), "D's entry");
        assert_eq!(by_w, none, "W's own entry");
    }

    /// policyChange.execution: the flags and terms of the change an
    /// execution writes, from its counted bits' contract wallets' entries
    /// in member order (`proposal_actions::execution_terms`). A case's
    /// `counted` is in member order: an entry is the member's index, with
    /// BY_APPROVAL as the case says, and its mark; a key's approval has
    /// none. No flags is no terms at all, and the change is written as
    /// before.
    #[test]
    fn the_execution_terms() {
        let f = file();
        let cases = list(&f["policyChange"]["execution"]);
        assert!(!cases.is_empty());
        for c in cases {
            let case = s(&c["case"]);
            let mut contract = Vec::new();
            for (i, m) in list(&c["counted"]).iter().enumerate() {
                let e = &m["marksEntry"];
                if e.is_null() {
                    continue;
                }
                let flag = if e["byApproval"].as_bool().unwrap() { pa::BY_APPROVAL_FLAG } else { 0 };
                let member = u8::try_from(i).unwrap() | flag;
                contract.push((a20(&m["member"]), MemberMark { member, mark: n(&e["mark"]) }));
            }
            let term = |t: &Json| PendingTerm { wallet: a20(&t["wallet"]), seq: n(&t["seq"]) };
            let terms = list(&c["terms"]).iter().map(term).collect();
            let want = (n(&c["flags"]) != 0).then(|| Terms { flags: small(&c["flags"]), terms });
            assert_eq!(pax::execution_terms(&contract), want, "{case}");
        }
    }

    /// PendingTerms as the file writes it, less `valueBytes`.
    fn terms_json(t: &PendingTerms) -> Json {
        let term = |x: &PendingTerm| serde_json::json!({ "seq": x.seq, "wallet": hex(&x.wallet) });
        serde_json::json!({
            "appliesAtMs": t.applies_at_ms,
            "flags": t.flags,
            "lapsedMs": t.lapsed_ms,
            "reason": t.reason,
            "status": t.status,
            "terms": t.terms.iter().map(term).collect::<Vec<_>>(),
        })
    }

    /// S's state against snapshot `snap` at its `atMs`: the change stored,
    /// and the policy in force and `seq` once a due change has moved in, each
    /// policy by its name in `named`; and PendingTerms, with its value's
    /// length.
    fn check_s(st: &State, snap: &Json, named: &dyn Fn(&Json) -> Policy, what: &str) {
        let rec = policy::record(st, &S).unwrap().unwrap();
        let stored = rec.pending.as_ref().map(|c| (c.kind, c.policy.clone(), c.applies_at_ms));
        let now = policy::settled(rec, n(&snap["atMs"])).unwrap();
        let c = &snap["pending"];
        let kind = |j: &Json| u8::from_str_radix(s(j).trim_start_matches("0x"), 16).unwrap();
        let change = (!c.is_null()).then(|| (kind(&c["kind"]), named(&c["policy"]), n(&c["appliesAtMs"])));
        let want = (change, named(&snap["policyInForce"]), n(&snap["seq"]));
        assert_eq!((stored, now.policy, now.seq), want, "{what}: S's record");
        let k = keys::pending_terms(&S);
        let got = records::exists(st, &k).unwrap().then(|| typed::get::<PendingTerms, _>(st, &k).unwrap());
        let mut want = snap["pendingTerms"].clone();
        let bytes = want.as_object_mut().and_then(|o| o.remove("valueBytes"));
        assert_eq!(got.as_ref().map(terms_json), (!want.is_null()).then_some(want), "{what}: PendingTerms");
        let len = st.get(&k).unwrap().map(|v| v.len() as u64);
        assert_eq!(len, bytes.map(|b| n(&b)), "{what}: its value");
    }

    /// POLICY_DUE for `it` in a block at `at_ms` under `r`.
    fn run_due(st: &mut State, r: &Rules, it: &Item, at_ms: u64) {
        let params = Params::new(r.clone());
        let (held, ord) = (HeldLists::new(), EntryOrdinal::new());
        let block = Block { height: 9, time_ms: at_ms };
        let env = Env { block, params: &params, tdh: &held, entry_ordinal: &ord };
        due::due(st, it, &env).unwrap();
    }

    /// policyChange.proposal through the handler: S's proposal of a
    /// POLICY_SET that weakens its policy to K alone, every member's bit set.
    /// A case with a term has W's entry by D in D's term, W member 3; with
    /// BY_CONTRACT_WALLET alone, W's own approval; with no flags, S's
    /// members are K, T and Z, their approvals keys'. K's execution writes
    /// the change as written: with bit 7, PendingTerms and its POLICY_DUE
    /// item, the queue's one, when flagged, and as before when not. Then
    /// the appointments made while it waits, and the item run under the
    /// case's rule set, leave the state after; with no item the clock
    /// alone does.
    #[test]
    fn an_execution_writes_its_change() {
        let f = file();
        let pt = parties(&f);
        let (own, _) = own_and_first(&f);
        let new = all_of(&[pt.k.address()]);
        let base = appointed(&[(pt.w, pt.d.address())], pt.tau);
        let cases = list(&f["policyChange"]["proposal"]);
        assert!(!cases.is_empty());
        for c in cases {
            let case = s(&c["case"]);
            let (flags, terms) = (small::<u8>(&c["flags"]), list(&c["terms"]));
            let mut members = vec![pt.k.address(), pt.t.address(), pt.z.address()];
            let marks = match terms.first() {
                Some(t) => vec![MemberMark { member: MEMBER, mark: n(&t["seq"]) }],
                None if flags != 0 => vec![own],
                None => Vec::new(),
            };
            if flags != 0 {
                members.push(pt.w);
            }
            let written = &c["written"];
            assert_eq!(n(&written["atMs"]), pt.tau, "{case}: the block time");
            let old = all_of(&members);
            let in_force = InForce { policy: old.clone(), seq: n(&written["seq"]) };
            let bits = (1u16 << members.len()) - 1;
            let mut st = with_action(&base, &pt, in_force, &Action::PolicySet(new.clone()), bits, marks);
            execute_as(&mut st, &pt, &rules(), &UNMETERED).unwrap();
            assert_eq!(proposal(&st).0.status, Proposal::EXECUTED, "{case}");
            let named = |j: &Json| match s(j) {
                "the policy in force" => old.clone(),
                "the new policy" => new.clone(),
                other => panic!("a policy this test doesn't know: {other}"),
            };
            check_s(&st, written, &named, &format!("{case}: written"));
            let queued = queue::head(&st, queue::EXPIRY).unwrap().pending;
            let Some(item) = c.get("item") else {
                assert_eq!((flags, queued), (0, 0), "{case}: keys alone, no item");
                check_s(&st, &c["after"], &named, &format!("{case}: after"));
                continue;
            };
            let (due_at, data) = (n(&item["item"]["dueTime"]), vec![small(&item["item"]["data"])]);
            let it = Item { kind: POLICY_DUE, due_time: due_at, object_ref: S, data };
            assert_eq!(queued, 1, "{case}: one item");
            assert_eq!(queue::item(&st, queue::EXPIRY, due_at / queue::BUCKET_MS, 0).unwrap(), it, "{case}");
            for e in list(&c["whileItWaits"]) {
                assert_eq!(s(&e["op"]), "WALLET_DELEGATE_SET", "{case}");
                write_record(&mut st, &a20(&e["wallet"]), a20(&e["delegate"]), pt.tau + 1).unwrap();
            }
            let r = Rules { eth_input_frozen: small(&c["ethInputFrozen"]), ..rules() };
            run_due(&mut st, &r, &it, n(&item["atMs"]));
            check_s(&st, &c["after"], &named, &format!("{case}: after"));
            let reason = c["after"]["pendingTerms"]["reason"].as_u64();
            assert_eq!(reason, Some(n(&item["reason"])), "{case}: the reason");
        }
    }
}

/// A key wallet's rules name a key, in the handler: K's first POLICY_SET
/// naming K and W, which signs by approval and so needs no NEW_SIGNER
/// entry, runs whole (`tried`). With K the MONEY rule and W alone the
/// POLICY rule it fails 0x2218 at that rule's root, node 2, charged; with
/// K in the POLICY rule beside W it is K's.
#[test]
fn a_key_wallets_rules_name_a_key() {
    let f = file();
    let pt = parties(&f);
    let r = rules();
    let (k, w) = (pt.k.address(), pt.w);
    let mut st = world(&pt, &r);
    chain_exec::approvals::prove_signer(&mut st, &w).unwrap();
    let m = |i: u8| PolicyNode::new(node::MEMBER, vec![], vec![i]);
    let wallet = |a: &[u8; 20]| PolicyMember { kind: MEMBER_WALLET, id: address_word(a) };
    let first = |policy_rule: Vec<PolicyNode>| {
        let classes = vec![(class::MONEY, vec![m(0)]), (class::POLICY, policy_rule)];
        let new = chain_tx::wallet_rules::WalletPolicy::from_rules(vec![wallet(&k), wallet(&w)], classes, 0, 7);
        let h = TxHeader { max_work: 3_000_000, ..h1(&pt, &pt.k, ZERO32) };
        signed(&h, &Op::PolicySet2(new), &[Sig::Key(0, &pt.k)])
    };
    let needs_key = Reject::field(wd::RULE_NEEDS_KEY, 3, 2);
    assert_eq!(tried(&st, &r, &first(vec![m(1)]), pt.tau), Err(needs_key), "W alone");
    let both = vec![m(0), m(1), PolicyNode::new(node::ALL, vec![0, 1], vec![])];
    assert_eq!(tried(&st, &r, &first(both), pt.tau), Ok(()), "K and W");
}

/// policyChange: a policy's waiting change that a contract wallet's
/// approval or delegate signed (P61 "A policy's waiting change",
/// the draft rules), against
/// chain-exec:
/// - forms: the kinds each rule version reads (`PendingPolicy::kind_reads`)
///   and PendingTerms' well-formed records;
/// - flags: what a change's list gives it (`policy::due::of_signers`), its
///   flags, its terms in the list's order and its item's count;
/// - item and life: POLICY_DUE run over the record and PendingTerms that
///   each case writes, with the WalletDelegate records its terms name and
///   the appointments made while it waits, at an identity's record, a
///   shared account's and a key wallet's own rules: the state at
///   appliesAtMs and after the item;
/// - step 9's bound: a flagged POLICY_SET's least maxWork at opVersion 2
///   and 1, by a delegate co-signer against an ordinary key's.
///
/// The groups approvalPath, changeGone, cancel, fence, laterWrites,
/// replacements and twoSigners run each case's items too. Where a case
/// writes through a handler, that handler runs.
///
/// chain-tx's delegates_spec_vectors holds its state figures.
mod policy_change {
    use super::*;
    use chain_exec::policy::due::{self, Terms, POLICY_DUE};
    use chain_exec::typed::{CandidateAt, PendingPolicy, PendingTerm, PendingTerms, ValidatorAuth};
    use chain_exec::wallet::{self as wallet_state, WalletPending, WalletRecord};
    use chain_exec::wallet_delegates::Signed;
    use chain_exec::ExecError;
    use chain_state::queue::Item;
    use chain_tx::ops::PolicyCancel;
    use chain_tx::wallet_rules::{Delay, Path, RecoveryStart2, Verdict, WalletPolicy as OwnRules};
    use chain_tx::work;

    fn group(f: &Json, name: &str) -> Vec<Json> {
        let cases = list(&f["policyChange"][name]).clone();
        assert!(!cases.is_empty(), "{name}");
        cases
    }

    /// A kind as the file writes it, "0x81".
    fn kind_of(j: &Json) -> u8 {
        u8::from_str_radix(s(j).trim_start_matches("0x"), 16).unwrap()
    }

    /// PendingTerms as the file writes it, `None` for null.
    fn terms_of(j: &Json) -> Option<PendingTerms> {
        let term = |t: &Json| PendingTerm { wallet: a20(&t["wallet"]), seq: n(&t["seq"]) };
        (!j.is_null()).then(|| PendingTerms {
            applies_at_ms: n(&j["appliesAtMs"]),
            flags: small(&j["flags"]),
            terms: list(&j["terms"]).iter().map(term).collect(),
            status: small(&j["status"]),
            reason: small(&j["reason"]),
            lapsed_ms: n(&j["lapsedMs"]),
        })
    }

    /// The file's policies by name: the policy in force, the new policy and
    /// a third, 1, 2 and 3 (`shared_policy`, `own_rules`).
    fn named(j: &Json) -> u8 {
        match s(j) {
            "the policy in force" => 1,
            "the new policy" => 2,
            "a third policy" => 3,
            other => panic!("a policy this test doesn't know: {other}"),
        }
    }

    /// Policy `i` of an identity or a shared account. The file names its
    /// policies and doesn't give them, so these are the test's own. The
    /// policy in force, 1, is either of wallets [1; 20] and [3; 20]. The
    /// new policy, 2, is wallet [2; 20] alone. A third policy, 3, is both
    /// [1; 20] and [3; 20]. A POLICY_SET of 3 over 1 strengthens it, since
    /// no member is new and the one set that meets both meets either
    /// (the draft rules). So it deletes
    /// a flagged WEAKENING and keeps a flagged RECOVERY (the draft rules
    /// lines 34671-34673). One of 2 weakens either,
    /// [2; 20] being new (laterWrites).
    fn shared_policy(i: u8) -> Policy {
        match i {
            1 => any_of(&[[1; 20], [3; 20]]),
            3 => all_of(&[[1; 20], [3; 20]]),
            _ => all_of(&[[i; 20]]),
        }
    }

    /// The policy `shared_policy` gives as `i`.
    fn which(p: &Policy) -> u8 {
        (1..=3).find(|&i| *p == shared_policy(i)).unwrap()
    }

    /// Policy `i` as a key wallet's own rules: wallet [i; 20] alone.
    fn own_rules(i: u8) -> OwnRules {
        rules_of(&[i; 20])
    }

    /// Wallet `a` alone for MONEY and POLICY, as a wallet's own rules,
    /// recovered after 7 days.
    fn rules_of(a: &[u8; 20]) -> OwnRules {
        let m = PolicyNode::new(node::MEMBER, vec![], vec![0]);
        let classes = vec![(class::MONEY, vec![m.clone()]), (class::POLICY, vec![m])];
        OwnRules::from_rules(vec![PolicyMember { kind: MEMBER_WALLET, id: address_word(a) }], classes, 0, 7)
    }

    /// A snapshot's waiting change, as its kind, its policy and its
    /// appliesAtMs; `None` for null.
    fn change_of(c: &Json) -> Option<(u8, u8, u64)> {
        (!c.is_null()).then(|| (kind_of(&c["kind"]), named(&c["policy"]), n(&c["appliesAtMs"])))
    }

    /// Where a life case's record is: an identity's or a shared account's
    /// AccountPolicy, or a key wallet's own rules at its address account.
    enum Account {
        Policy(B32),
        Wallet([u8; 20]),
    }

    impl Account {
        fn of(j: &Json, pt: &Parties) -> Account {
            match s(j) {
                "an identity with a policy" => Account::Policy(pt.p),
                "a shared account" => Account::Policy([0x5a; 32]),
                "a key wallet's own rules" => Account::Wallet(pt.k.address()),
                other => panic!("an account this test doesn't know: {other}"),
            }
        }

        fn word(&self) -> B32 {
            match self {
                Account::Policy(p) => *p,
                Account::Wallet(w) => address_word(w),
            }
        }

        /// The record as a snapshot gives it: the policy in force, the
        /// change waiting, as written, and `seq`.
        fn write(&self, st: &mut State, snap: &Json) {
            let (in_force, seq, c) = (named(&snap["policyInForce"]), n(&snap["seq"]), &snap["pending"]);
            let change = (!c.is_null()).then(|| (kind_of(&c["kind"]), named(&c["policy"]), n(&c["appliesAtMs"])));
            match self {
                Account::Policy(p) => {
                    let pending = change.map(|(kind, i, applies_at_ms)| PendingPolicy {
                        kind,
                        policy: shared_policy(i),
                        applies_at_ms,
                    });
                    policy::put(st, p, &AccountPolicy { policy: shared_policy(in_force), pending, seq }).unwrap();
                }
                Account::Wallet(w) => {
                    let mut rec = WalletRecord::first(own_rules(in_force));
                    rec.seq = seq;
                    rec.pending = change.map(|(kind, i, applies_at_ms)| WalletPending {
                        kind,
                        policy: own_rules(i),
                        applies_at_ms,
                    });
                    wallet_state::put(st, w, &rec, false).unwrap();
                }
            }
        }

        /// The stored change (its kind, policy and appliesAtMs), and the
        /// policy in force and `seq` as 1.9's or 1.29's lazy rule reads
        /// them at `at_ms`.
        fn read(&self, st: &State, at_ms: u64) -> (Option<(u8, u8, u64)>, u8, u64) {
            let which_own = |p: &OwnRules| (1..=3).find(|&i| *p == own_rules(i)).unwrap();
            match self {
                Account::Policy(p) => {
                    let rec = policy::record(st, p).unwrap().unwrap();
                    let stored = rec.pending.as_ref().map(|c| (c.kind, which(&c.policy), c.applies_at_ms));
                    let now = policy::settled(rec, at_ms).unwrap();
                    (stored, which(&now.policy), now.seq)
                }
                Account::Wallet(w) => {
                    let rec = wallet_state::record(st, w).unwrap().unwrap();
                    let stored = rec.pending.as_ref().map(|c| (c.kind, which_own(&c.policy), c.applies_at_ms));
                    let now = wallet_state::settled(rec, at_ms).unwrap();
                    (stored, which_own(&now.policy), now.seq)
                }
            }
        }

        /// The state against snapshot `snap`, at its `atMs`: the stored
        /// change, the policy in force and `seq`, and PendingTerms with its
        /// value's length.
        fn check(&self, st: &State, snap: &Json, what: &str) {
            let want = (change_of(&snap["pending"]), named(&snap["policyInForce"]), n(&snap["seq"]));
            assert_eq!(self.read(st, n(&snap["atMs"])), want, "{what}: the record");
            self.check_terms(st, snap, what);
        }

        /// As `check` at an identity's or a shared account's record, the
        /// change too as 1.9's lazy rule reads it at `atMs`: a due change
        /// without bit 7 is in force and no longer waits. The cancel
        /// group's snapshots read so.
        fn check_as_read(&self, st: &State, snap: &Json, what: &str) {
            let Account::Policy(p) = self else { panic!("{what}: a wallet's own rules") };
            let rec = policy::settled(policy::record(st, p).unwrap().unwrap(), n(&snap["atMs"])).unwrap();
            let change = rec.pending.as_ref().map(|c| (c.kind, which(&c.policy), c.applies_at_ms));
            let want = (change_of(&snap["pending"]), named(&snap["policyInForce"]), n(&snap["seq"]));
            assert_eq!((change, which(&rec.policy), rec.seq), want, "{what}: the record as read");
            self.check_terms(st, snap, what);
        }

        /// The kind of the change the record stores, if any.
        fn kind(&self, st: &State) -> Option<u8> {
            match self {
                Account::Policy(p) => policy::record(st, p).unwrap().unwrap().pending.map(|c| c.kind),
                Account::Wallet(w) => wallet_state::record(st, w).unwrap().unwrap().pending.map(|c| c.kind),
            }
        }

        /// PendingTerms against snapshot `snap`, with its value's length.
        fn check_terms(&self, st: &State, snap: &Json, what: &str) {
            let k = keys::pending_terms(&self.word());
            let got = records::exists(st, &k).unwrap().then(|| typed::get::<PendingTerms, _>(st, &k).unwrap());
            assert_eq!(got, terms_of(&snap["pendingTerms"]), "{what}: PendingTerms");
            if let Some(bytes) = snap["pendingTerms"].get("valueBytes") {
                assert_eq!(st.get(&k).unwrap().map(|v| v.len() as u64), Some(n(bytes)), "{what}: its value");
            }
        }
    }

    /// The WalletDelegate records the terms of `pt_json` name, each written
    /// until its `seq` is the term's, by `d`, at `at_ms`.
    fn terms_in_force(st: &mut State, pt_json: &Json, d: [u8; 20], at_ms: u64) {
        for t in terms_of(pt_json).map(|x| x.terms).unwrap_or_default() {
            while record(&*st, &t.wallet).unwrap().map_or(0, |r| r.seq) < t.seq {
                write_record(st, &t.wallet, d, at_ms).unwrap();
            }
        }
    }

    /// A life case's world (`world`): its change and PendingTerms as
    /// written, at the account it names, with the WalletDelegate records its
    /// terms name.
    fn as_written(pt: &Parties, c: &Json) -> (Account, State) {
        let account = Account::of(&c["account"], pt);
        let st = written_world(pt, &account, &c["written"]);
        (account, st)
    }

    /// The world (`world`) with snapshot `written`'s change and PendingTerms
    /// at `account`, and the WalletDelegate records its terms name.
    fn written_world(pt: &Parties, account: &Account, written: &Json) -> State {
        let mut st = world(pt, &rules());
        terms_in_force(&mut st, &written["pendingTerms"], pt.d.address(), n(&written["atMs"]));
        account.write(&mut st, written);
        if let Some(rec) = terms_of(&written["pendingTerms"]) {
            typed::put(&mut st, &keys::pending_terms(&account.word()), &rec).unwrap();
        }
        st
    }

    /// POLICY_DUE for `it` in a block at `at_ms` under `r`.
    fn run_item(st: &mut State, r: &Rules, it: &Item, at_ms: u64) -> Result<(), ExecError> {
        let params = Params::new(r.clone());
        let held = HeldLists::new();
        let ord = EntryOrdinal::new();
        let env = Env { block: Block { height: 9, time_ms: at_ms }, params: &params, tdh: &held, entry_ordinal: &ord };
        due::due(st, it, &env)
    }

    /// The item a case gives, at `account`.
    fn item_of(j: &Json, account: &B32) -> Item {
        Item { kind: POLICY_DUE, due_time: n(&j["dueTime"]), object_ref: *account, data: vec![small(&j["data"])] }
    }

    /// A case's item `j` run on `st` at `account` under `r`, against what
    /// the case says it did: nothing; deleted a dead record and wrote
    /// nothing else; cleared bit 7 and deleted the record; or lapsed the
    /// change, which no longer waits. Its reason is the case's.
    fn item_did(st: &mut State, r: &Rules, account: &Account, j: &Json, what: &str) {
        let before = st.fork();
        run_item(st, r, &item_of(&j["item"], &account.word()), n(&j["atMs"])).unwrap();
        let k = keys::pending_terms(&account.word());
        let terms = records::exists(&*st, &k).unwrap().then(|| typed::get::<PendingTerms, _>(&*st, &k).unwrap());
        let record = |x: &State| x.get(&keys::account_policy(&account.word())).unwrap();
        match s(&j["did"]) {
            "nothing" => assert_eq!(st.roots(), before.roots(), "{what}: nothing"),
            "dead record deleted" => {
                assert_eq!(terms, None, "{what}: the dead record");
                assert_eq!(record(&*st), record(&before), "{what}: the account's record");
            }
            "valid: bit 7 cleared" => {
                assert_eq!(terms, None, "{what}: PendingTerms");
                assert_eq!(account.kind(&*st), account.kind(&before).map(|k| k & 0x7f), "{what}: bit 7");
            }
            "lapsed" => {
                assert_eq!(terms.as_ref().map(|t| t.status), Some(PendingTerms::LAPSED), "{what}: lapsed");
                assert_eq!(account.kind(&*st), None, "{what}: no change waits");
            }
            other => panic!("{what}: an outcome this test doesn't know: {other}"),
        }
        assert_eq!(u64::from(terms.map_or(0, |t| t.reason)), n(&j["reason"]), "{what}: the reason");
    }

    /// `op` of identity p, signed by K's key alone, its handler run on `st`
    /// at `at_ms` under `r` (`handlers::run`): its writes kept when it
    /// passes, and none when it fails, as a block keeps a failed op's.
    fn handled(st: &mut State, pt: &Parties, r: &Rules, op: &Op, at_ms: u64) -> Result<(), Reject> {
        let params = Params::new(r.clone());
        let header = h1(pt, &pt.k, pt.p);
        let signer = Signer::Wallet { address: pt.k.address() };
        let (tx_id, held, ordinal) = ([0x6c; 32], HeldLists::new(), EntryOrdinal::new());
        let block = Block { height: 9, time_ms: at_ms };
        let cx = Cx {
            header: &header,
            tx_id: &tx_id,
            signer: &signer,
            block: &block,
            params: &params,
            tdh: &held,
            rosters: &chain_exec::consensus::NoRosters,
            meter: &chain_exec::meter::UNMETERED,
            fee: None,
            entry_ordinal: &ordinal,
            cosigners: &[],
            signer_key: Some(pt.k.address()),
            signed: &[],
        };
        let mut copy = st.fork();
        match handlers::run(&mut copy, &cx, op) {
            Ok(()) => {
                *st = copy;
                Ok(())
            }
            Err(Fail::Rule(e)) => Err(e),
            Err(Fail::Stop(e)) => panic!("{e}"),
        }
    }

    /// Wallet `w`'s RECOVERY_START of `new` at `at_ms` under `r`, its own
    /// transaction (principal zero) with no list of contract wallets'
    /// entries, run by its handler (`wallet::run`) as step 9 leaves it:
    /// member 0 the starter, on the RECOVERY rule's normal delay.
    fn wallet_recovery(st: &mut State, pt: &Parties, r: &Rules, w: [u8; 20], new: OwnRules, at_ms: u64) {
        let params = Params::new(r.clone());
        let header = h1(pt, &pt.k, ZERO32);
        let signer = Signer::Wallet { address: w };
        let (tx_id, held, ordinal) = ([0x6e; 32], HeldLists::new(), EntryOrdinal::new());
        let block = Block { height: 9, time_ms: at_ms };
        let cx = Cx {
            header: &header,
            tx_id: &tx_id,
            signer: &signer,
            block: &block,
            params: &params,
            tdh: &held,
            rosters: &chain_exec::consensus::NoRosters,
            meter: &chain_exec::meter::UNMETERED,
            fee: None,
            entry_ordinal: &ordinal,
            cosigners: &[],
            signer_key: Some(pt.k.address()),
            signed: &[],
        };
        let path = Path::Recovery(Delay::Normal);
        let verdict = Verdict { path, set: 1, helpers: false, everyday_spend: None, counts: false };
        let step = wallet_state::WalletStep {
            wallet: w,
            signers: vec![[1; 20]],
            new_signers: Vec::new(),
            needed: Vec::new(),
            verdict: Some(verdict),
            held_reads: 0,
            holds: None,
            members: Default::default(),
        };
        let op = Op::RecoveryStart2(RecoveryStart2 { policy: new, starters: 1 });
        wallet_state::run(st, &cx, &op, &step).unwrap_or_else(|e| panic!("the wallet's RECOVERY_START: {e:?}"));
    }

    /// forms: 0x01, 0x02, 0x81 and 0x82 under rule version 19, 0x81 and
    /// 0x82 not under 18, and no other kind under either; the record holds
    /// the four whatever the rule version (`kind_decodes`), since only a
    /// rule-19 writer sets bit 7. PendingTerms' well-formed cases, and a
    /// well-formed record reads back as written.
    #[test]
    fn the_forms() {
        let f = file();
        let (r19, r18) = (rules(), rules18());
        let mut ran = 0;
        for c in group(&f, "forms") {
            let case = s(&c["case"]);
            if let Some(decodes) = c.get("decodes") {
                let kind = u8::from_str_radix(case.trim_start_matches("PendingPolicy.kind 0x"), 16).unwrap();
                let r = match n(&c["ruleVersion"]) {
                    19 => &r19,
                    18 => &r18,
                    other => panic!("{case}: rule version {other}"),
                };
                assert_eq!(PendingPolicy::kind_reads(kind, r), decodes.as_bool().unwrap(), "{case}");
                assert_eq!(PendingPolicy::kind_decodes(kind), matches!(kind, 0x01 | 0x02 | 0x81 | 0x82), "{case}");
                ran += 1;
                continue;
            }
            let count: u8 = small(&c["terms"]);
            let wallet = |i: u8| if case.ends_with("a wallet twice") { [0x40; 20] } else { [0x40 + i; 20] };
            let seq = |i: u8| if case.ends_with("a term of seq 0") { 0 } else { 1 + u64::from(i) };
            let rec = PendingTerms {
                applies_at_ms: 1_797_562_800_000,
                flags: small(&c["flags"]),
                terms: (0..count).map(|i| PendingTerm { wallet: wallet(i), seq: seq(i) }).collect(),
                status: small(&c["status"]),
                reason: small(&c["reason"]),
                lapsed_ms: n(&c["lapsedMs"]),
            };
            let well_formed = c["wellFormed"].as_bool().unwrap();
            assert_eq!(rec.well_formed(), well_formed, "{case}");
            if well_formed {
                let (mut st, k) = (State::new(), keys::pending_terms(&[0x71; 32]));
                typed::put(&mut st, &k, &rec).unwrap();
                assert_eq!(typed::get::<PendingTerms, _>(&st, &k).unwrap(), rec, "{case}");
                assert_eq!(st.get(&k).unwrap().map(|v| v.len()), Some(27 + 28 * usize::from(count)), "{case}");
            }
            ran += 1;
        }
        assert!(ran > 0);
    }

    /// An entry of a case's list as admission hands it on (`Cx::signed`):
    /// a wallet's term the `seq` its WalletDelegate record holds, which the
    /// case's PendingTerms gives, and 0 for a wallet with no term.
    fn signed_entry(e: &Json, terms: &[PendingTerm]) -> Signed {
        let wallet = a20(&e["wallet"]);
        let term = terms.iter().find(|t| t.wallet == wallet).map_or(0, |t| t.seq);
        Signed { role: small(&e["role"]), key_type: small(&e["keyType"]), wallet, term }
    }

    /// flags: entry 0 or a co-signer of keyType 3 sets BY_CONTRACT_WALLET,
    /// of keyType 24 BY_DELEGATE too and a term, in the list's order; a
    /// mode-2 sponsor's entry is no signer of the change, and under rule
    /// version 18 nothing is flagged. The change is written with bit 7 and
    /// its item queued with the count of terms exactly when there are
    /// flags.
    #[test]
    fn the_flags() {
        let f = file();
        for c in group(&f, "flags") {
            let case = s(&c["case"]);
            let r = match n(&c["ruleVersion"]) {
                19 => rules(),
                18 => rules18(),
                other => panic!("{case}: rule version {other}"),
            };
            let written = &c["written"];
            let want = terms_of(&written["pendingTerms"]);
            let terms = want.as_ref().map(|x| x.terms.clone()).unwrap_or_default();
            let signed: Vec<Signed> = list(&c["entries"]).iter().map(|e| signed_entry(e, &terms)).collect();
            let got = due::of_signers(&r, &signed);
            assert_eq!(got.as_ref().map_or(0, |t| t.flags), small::<u8>(&c["flags"]), "{case}");
            let want_terms = want.as_ref().map(|x| Terms { flags: x.flags, terms: x.terms.clone() });
            assert_eq!(got, want_terms, "{case}");
            let kind = kind_of(&written["pending"]["kind"]);
            let flagged = got.is_some();
            assert_eq!(PendingPolicy::flagged(kind), flagged, "{case}");
            let queue_entry = |q: &Json| (n(&q["data"]), n(&q["dueTime"]));
            let queued: Vec<(u64, u64)> = list(&c["queued"]).iter().map(queue_entry).collect();
            let at = n(&written["pending"]["appliesAtMs"]);
            let count = got.as_ref().map(|t| (t.terms.len() as u64, at));
            assert_eq!(queued, count.into_iter().collect::<Vec<_>>(), "{case}");
        }
    }

    /// item: an item before its dueTime, with `data` over 16, or over a live
    /// record that isn't well formed stops the block; with no record, one
    /// that lapsed, or another count of terms it does nothing.
    #[test]
    fn the_items_cases() {
        let f = file();
        let pt = parties(&f);
        let r = rules();
        let lives = group(&f, "life");
        let life = &lives[0];
        let written = &life["written"];
        let (account, st) = as_written(&pt, life);
        let k = keys::pending_terms(&account.word());
        let at = n(&life["item"]["atMs"]);
        let due_at = n(&life["item"]["item"]["dueTime"]);
        let one = item_of(&life["item"]["item"], &account.word());
        for c in group(&f, "item") {
            let case = s(&c["case"]);
            let mut s0 = st.fork();
            let (it, at) = match case {
                _ if case.starts_with("an item handed over before its dueTime") => (one.clone(), due_at - 1),
                "an item whose data is over 16" => (Item { data: vec![17], ..one.clone() }, at),
                "a live record that is not well formed: a term without BY_DELEGATE" => {
                    let mut bad = terms_of(&written["pendingTerms"]).unwrap();
                    bad.flags = wd::BY_CONTRACT_WALLET;
                    typed::put(&mut s0, &k, &bad).unwrap();
                    (one.clone(), at)
                }
                "no PendingTerms record" => {
                    records::remove(&mut s0, &k).unwrap();
                    (item_of(&c["item"]["item"], &account.word()), n(&c["item"]["atMs"]))
                }
                "a record that already lapsed" => {
                    let mut lapsed = terms_of(&written["pendingTerms"]).unwrap();
                    (lapsed.status, lapsed.reason, lapsed.lapsed_ms) = (PendingTerms::LAPSED, 12, at);
                    typed::put(&mut s0, &k, &lapsed).unwrap();
                    (item_of(&c["item"]["item"], &account.word()), n(&c["item"]["atMs"]))
                }
                "an item whose count of terms is not the record's" => {
                    (item_of(&c["item"]["item"], &account.word()), n(&c["item"]["atMs"]))
                }
                other => panic!("an item case this test doesn't know: {other}"),
            };
            let before = s0.roots();
            let got = run_item(&mut s0, &r, &it, at);
            if c["invariantFailure"].as_bool().unwrap() {
                assert!(matches!(got, Err(ExecError::Invariant(_))), "{case}");
            } else {
                assert_eq!(s(&c["item"]["did"]), "nothing", "{case}");
                got.unwrap();
                assert_eq!(s0.roots(), before, "{case}");
            }
        }
    }

    /// life: each case's change as written, with the WalletDelegate records
    /// its terms name; the appointments, ends and renounces made while it
    /// waits; the state at its appliesAtMs, where a flagged change still
    /// waits; and POLICY_DUE run under the case's rule set, the Ethereum
    /// input frozen or the gate closed as it says, and the state after.
    #[test]
    fn the_life_of_a_change() {
        let f = file();
        let pt = parties(&f);
        for c in group(&f, "life") {
            let case = format!("{} ({})", s(&c["case"]), s(&c["account"]));
            let mut r = if c["approvalsContractZero"].as_bool().unwrap() { rules_with([0; 20]) } else { rules() };
            r.eth_input_frozen = small(&c["ethInputFrozen"]);
            let written = &c["written"];
            let wrote_at = n(&written["atMs"]);
            let (account, mut st) = as_written(&pt, &c);
            account.check(&st, written, &format!("{case}: written"));
            while_it_waits(&mut st, &c, wrote_at + 1, &case);
            account.check(&st, &c["atAppliesAtMs"], &format!("{case}: at appliesAtMs"));
            let Some(item) = c.get("item") else {
                assert!(!PendingPolicy::flagged(kind_of(&written["pending"]["kind"])), "{case}: keys alone");
                continue;
            };
            run_item(&mut st, &r, &item_of(&item["item"], &account.word()), n(&item["atMs"])).unwrap();
            account.check(&st, &c["after"], &format!("{case}: after"));
            let reason = terms_of(&c["after"]["pendingTerms"]).map_or(0, |x| x.reason);
            assert_eq!(u64::from(reason), n(&item["reason"]), "{case}: the reason");
        }
    }

    /// approvalPath: an identity's weakening that an approval signed as
    /// entry 0. Under rule version 18 it has no flag and comes into force
    /// by the clock, the input frozen or not; from rule version 19 it has
    /// the flag (`due::of_signers` under the rule set that wrote it) and
    /// waits for its item, which brings it into force, or lapses it with
    /// reason 12 when the input is frozen or the gate closed as the case
    /// says.
    #[test]
    fn the_approval_path() {
        let f = file();
        let pt = parties(&f);
        for c in group(&f, "approvalPath") {
            let case = s(&c["case"]);
            let (writer, mut r) = match (n(&c["ruleVersion"]), c["approvalsContractZero"].as_bool().unwrap()) {
                (18, _) => (rules18(), rules18()),
                (19, false) => (rules(), rules()),
                (19, true) => (rules(), rules_with([0; 20])),
                (other, _) => panic!("{case}: rule version {other}"),
            };
            r.eth_input_frozen = small(&c["ethInputFrozen"]);
            let written = &c["written"];
            let terms = terms_of(&written["pendingTerms"]).map(|x| x.terms).unwrap_or_default();
            let signed: Vec<Signed> = list(&c["entries"]).iter().map(|e| signed_entry(e, &terms)).collect();
            let flagged = PendingPolicy::flagged(kind_of(&written["pending"]["kind"]));
            assert_eq!(due::of_signers(&writer, &signed).is_some(), flagged, "{case}: the flag");
            let account = Account::Policy(pt.p);
            let mut st = written_world(&pt, &account, written);
            account.check(&st, written, &format!("{case}: written"));
            if let Some(item) = c.get("item") {
                run_item(&mut st, &r, &item_of(&item["item"], &account.word()), n(&item["atMs"])).unwrap();
                let reason = terms_of(&c["after"]["pendingTerms"]).map_or(0, |x| x.reason);
                assert_eq!(u64::from(reason), n(&item["reason"]), "{case}: the reason");
            }
            account.check(&st, &c["after"], &format!("{case}: after"));
        }
    }

    /// changeGone: 5.7's unbinding, a contract wallet's own exit, or a
    /// merge takes an identity's flagged change away, the record left with
    /// no change waiting or, after a merge, gone. Each is given here as the
    /// state it leaves. The item then deletes the dead PendingTerms and
    /// changes nothing else.
    #[test]
    fn the_change_gone() {
        let f = file();
        let pt = parties(&f);
        let r = rules();
        let lives = group(&f, "life");
        for c in group(&f, "changeGone") {
            let case = s(&c["case"]);
            let (account, mut st) = as_written(&pt, &lives[0]);
            let Account::Policy(p) = account else { panic!("{case}: life's first case is an identity's") };
            let k = keys::account_policy(&p);
            if case.starts_with("a merge") {
                records::remove(&mut st, &k).unwrap();
            } else {
                let rec = policy::record(&st, &p).unwrap().unwrap();
                policy::put(&mut st, &p, &AccountPolicy { pending: None, ..rec }).unwrap();
            }
            let before = st.get(&k).unwrap();
            let item = &c["item"];
            run_item(&mut st, &r, &item_of(&item["item"], &p), n(&item["atMs"])).unwrap();
            assert_eq!(s(&item["did"]), "dead record deleted", "{case}");
            assert!(c["pendingTermsAfter"].is_null(), "{case}");
            assert!(!records::exists(&st, &keys::pending_terms(&p)).unwrap(), "{case}: PendingTerms");
            assert_eq!(st.get(&k).unwrap(), before, "{case}: the account's record");
        }
    }

    /// cancel: POLICY_CANCEL of an identity's weakening that waits, which
    /// W's delegate and K signed (life's first case as written) or K and T
    /// (the same change with no flag). A flagged one is open to a cancel of
    /// kind 1 before its appliesAtMs and after it, as it still waits, and
    /// its item then deletes the dead record. A cancel of kind 2 finds no
    /// recovery, 0x1002 naming field 1, and the item brings the weakening
    /// into force. One that keys signed is in force from its appliesAtMs,
    /// so nothing is left to cancel. A failed cancel writes nothing, and
    /// the case's state after the cancel is the record as 1.9's lazy rule
    /// reads it at the snapshot's own atMs (`check_as_read`). From
    /// appliesAtMs every handler reads the change as the policy in force,
    /// a cancel then fails 0x1002, and a failed transaction writes
    /// nothing (the draft rules).
    #[test]
    fn the_cancels() {
        let f = file();
        let pt = parties(&f);
        let r = rules();
        let lives = group(&f, "life");
        let account = Account::of(&lives[0]["account"], &pt);
        let terms = terms_of(&lives[0]["written"]["pendingTerms"]).unwrap();
        for c in group(&f, "cancel") {
            let case = s(&c["case"]);
            let signed: Vec<Signed> = list(&c["entries"]).iter().map(|e| signed_entry(e, &terms.terms)).collect();
            let mut written = lives[0]["written"].clone();
            match due::of_signers(&r, &signed) {
                Some(t) => assert_eq!(t, Terms { flags: terms.flags, terms: terms.terms.clone() }, "{case}: the terms"),
                None => {
                    written["pending"]["kind"] = Json::from("0x01");
                    written["pendingTerms"] = Json::Null;
                }
            }
            let mut st = written_world(&pt, &account, &written);
            let before = st.roots();
            let op = Op::PolicyCancel(PolicyCancel { kind: small(&c["cancelKind"]), proposal_id: ZERO32 });
            let got = handled(&mut st, &pt, &r, &op, n(&c["atMs"]));
            assert_eq!(got, want(&c), "{case}");
            if got.is_err() {
                assert_eq!(st.roots(), before, "{case}: a failed cancel writes nothing");
            }
            account.check_as_read(&st, &c["after"], &format!("{case}: after"));
            if let Some(item) = c.get("item") {
                item_did(&mut st, &r, &account, item, case);
                account.check(&st, &c["afterItem"], &format!("{case}: after its item"));
            }
        }
    }

    /// fence: the own rules of each case's entry-0 wallet leave its key out,
    /// so it is fenced, and a weakening waits that names the key as a
    /// WALLET member; the wallet is listed. Signed by keys, the fence's
    /// stamp is the change's appliesAtMs and it flips by the clock. Signed
    /// by W's delegate, the fence has no stamp while the change waits; its
    /// item, valid, writes the record with the stamp, and the entry is
    /// rewritten. W having named another delegate, the change lapses and
    /// the fence and the entry stay.
    #[test]
    fn the_fence() {
        let f = file();
        let pt = parties(&f);
        let r = rules();
        assert!(r.validator_seat());
        let lives = group(&f, "life");
        let written = &lives[0]["written"];
        let terms = terms_of(&written["pendingTerms"]).unwrap();
        let (wrote_at, t) = (n(&written["atMs"]), terms.applies_at_ms);
        for c in group(&f, "fence") {
            let case = s(&c["case"]);
            let entries = list(&c["entries"]);
            let signed: Vec<Signed> = entries.iter().map(|e| signed_entry(e, &terms.terms)).collect();
            let flagged = due::of_signers(&r, &signed).is_some();
            let x = a20(&entries[0]["wallet"]);
            let account = Account::Wallet(x);
            let mut rec = WalletRecord::first(own_rules(1));
            let kind = if flagged { 0x81 } else { PendingPolicy::WEAKENING };
            rec.pending = Some(WalletPending { kind, policy: rules_of(&x), applies_at_ms: t });
            let mut st = world(&pt, &r);
            wallet_state::put(&mut st, &x, &rec, false).unwrap();
            if flagged {
                terms_in_force(&mut st, &written["pendingTerms"], pt.d.address(), wrote_at);
                typed::put(&mut st, &keys::pending_terms(&account.word()), &terms).unwrap();
            }
            let fence = wallet_state::fence(&rec, &x);
            assert_eq!(fence, fence_of(&c["fenceWhileItWaits"]), "{case}: while it waits");
            assert_eq!(fence.at(t), c["fencedAtAppliesAtMs"].as_bool().unwrap(), "{case}: at appliesAtMs");
            let mut entry = CandidateAt { account: account.word(), ..CandidateAt::default() };
            entry.set_fence(fence);
            let auth = ValidatorAuth { candidate_at: 1, ..ValidatorAuth::default() };
            typed::put(&mut st, &keys::validator_auth(&account.word()), &auth).unwrap();
            typed::put(&mut st, &keys::candidate_at(0), &entry).unwrap();
            let Some(item) = c.get("item") else {
                assert!(!flagged, "{case}: keys alone");
                continue;
            };
            if case.contains("names another delegate") {
                write_record(&mut st, &x, pt.e.address(), wrote_at + 1).unwrap();
            }
            item_did(&mut st, &r, &account, item, case);
            let after = wallet_state::fence_of(&st, &x).unwrap();
            assert_eq!(after, fence_of(&c["fenceAfterItem"]), "{case}: after its item");
            assert_eq!(after.at(n(&item["atMs"])), c["fencedAfterItem"].as_bool().unwrap(), "{case}: fenced after");
            let got = typed::get::<CandidateAt, _>(&st, &keys::candidate_at(0)).unwrap();
            assert_eq!(got.fence(), after, "{case}: the entry's fence");
            assert_eq!(got != entry, c["entryRewritten"].as_bool().unwrap(), "{case}: the entry rewritten");
        }
    }

    /// A fence as the file writes it.
    fn fence_of(j: &Json) -> wallet_state::Fence {
        wallet_state::Fence { fenced: j["FENCED"].as_bool().unwrap(), flip_ms: n(&j["fenceFlipMs"]) }
    }

    /// `st` with p an identity whose wallets are [1; 20], [2; 20] and
    /// [3; 20], each proven, so a policy of them passes the members'
    /// checks.
    fn bound(pt: &Parties, st: &State) -> State {
        let mut st = identity(st, pt, &[[1; 20], [2; 20], [3; 20]], None);
        for i in 1..=3 {
            champions::prove(&mut st, &[i; 20]).unwrap();
        }
        st
    }

    /// laterWrites: an identity's later POLICY_SET or RECOVERY_START while a
    /// flagged change waits past its appliesAtMs, run by its handler on
    /// life's first case as written (a weakening) or on the same change as
    /// a recovery due when the case's is. A strengthening, to the third
    /// policy, deletes a flagged weakening, whose item then deletes the dead
    /// record, and keeps a flagged recovery, which its item brings into
    /// force. A weakening, to the new policy, fails 0x220F against a
    /// flagged recovery, and RECOVERY_START 0x2211 against a flagged
    /// weakening; neither writes. A key wallet's RECOVERY_START, of K's own
    /// rules, replaces its flagged weakening and leaves the record to its
    /// item.
    #[test]
    fn the_later_writes() {
        let f = file();
        let pt = parties(&f);
        let r = rules();
        let lives = group(&f, "life");
        let weakening = &lives[0]["written"];
        let t = n(&weakening["pending"]["appliesAtMs"]);
        let account = Account::Policy(pt.p);
        let as_recovery = |due: &Json| {
            let mut w = weakening.clone();
            w["pending"]["kind"] = Json::from("0x82");
            w["pending"]["appliesAtMs"] = due.clone();
            w["pendingTerms"]["appliesAtMs"] = due.clone();
            w
        };
        for c in group(&f, "laterWrites") {
            let case = s(&c["case"]);
            let after = &c["after"];
            let refused = |op: Op, written: &Json| {
                let mut st = bound(&pt, &written_world(&pt, &account, written));
                let before = st.roots();
                assert_eq!(handled(&mut st, &pt, &r, &op, n(&c["atMs"])), want(&c), "{case}");
                assert_eq!(st.roots(), before, "{case}: nothing written");
                account.check(&st, after, case);
            };
            match case {
                _ if case.starts_with("a strengthening POLICY_SET after") => {
                    let mut st = bound(&pt, &written_world(&pt, &account, weakening));
                    handled(&mut st, &pt, &r, &Op::PolicySet(shared_policy(3)), t + 1).unwrap();
                    item_did(&mut st, &r, &account, &c["item"], case);
                    account.check(&st, after, case);
                }
                _ if case.starts_with("a strengthening POLICY_SET keeps") => {
                    let due = &c["item"]["item"]["dueTime"];
                    let mut st = bound(&pt, &written_world(&pt, &account, &as_recovery(due)));
                    handled(&mut st, &pt, &r, &Op::PolicySet(shared_policy(3)), n(due) + 1).unwrap();
                    item_did(&mut st, &r, &account, &c["item"], case);
                    account.check(&st, after, case);
                }
                _ if case.starts_with("a weakening POLICY_SET against") => {
                    refused(Op::PolicySet(shared_policy(2)), &as_recovery(&after["pending"]["appliesAtMs"]));
                }
                _ if case.starts_with("a RECOVERY_START against") => {
                    refused(Op::RecoveryStart(shared_policy(2)), weakening);
                }
                _ if case.starts_with("a key wallet's RECOVERY_START") => {
                    let k = Account::Wallet(pt.k.address());
                    let mut st = written_world(&pt, &k, weakening);
                    assert_eq!(want(&c), Ok(()), "{case}");
                    wallet_recovery(&mut st, &pt, &r, pt.k.address(), own_rules(3), n(&c["atMs"]));
                    k.check(&st, after, case);
                }
                other => panic!("a later write this test doesn't know: {other}"),
            }
        }
    }

    /// replacements: an identity's flagged weakening (life's first case as
    /// written) replaced before its item, each case given as the state the
    /// replacement leaves: by one that keys signed, with no bit 7, so the
    /// record is dead; by another flagged one a day later, whose record it
    /// is; or by another in the same block, at the same appliesAtMs, whose
    /// record of two terms or of one it is. Its items then run in order,
    /// each as the case says.
    #[test]
    fn the_replacements() {
        let f = file();
        let pt = parties(&f);
        let r = rules();
        let lives = group(&f, "life");
        let written = &lives[0]["written"];
        let first = terms_of(&written["pendingTerms"]).unwrap();
        let account = Account::of(&lives[0]["account"], &pt);
        let Account::Policy(p) = account else { panic!("life's first case is an identity's") };
        for c in group(&f, "replacements") {
            let case = s(&c["case"]);
            let mut st = written_world(&pt, &account, written);
            let at = n(&c["after"]["pending"]["appliesAtMs"]);
            let (kind, terms) = match case {
                _ if case.starts_with("a flagged weakening replaced by one that keys signed") => {
                    (PendingPolicy::WEAKENING, None)
                }
                _ if case.starts_with("a flagged weakening replaced by another, a day later") => {
                    (0x81, Some(PendingTerms { applies_at_ms: at, ..first.clone() }))
                }
                _ if case.starts_with("two flagged weakenings in one block, of one and two terms") => {
                    write_record(&mut st, &pt.x, pt.e.address(), n(&written["atMs"])).unwrap();
                    let two = vec![first.terms[0], PendingTerm { wallet: pt.x, seq: 1 }];
                    (0x81, Some(PendingTerms { terms: two, ..first.clone() }))
                }
                _ if case.starts_with("two flagged weakenings in one block, of one term each") => {
                    (0x81, Some(first.clone()))
                }
                other => panic!("a replacement this test doesn't know: {other}"),
            };
            let rec = policy::record(&st, &p).unwrap().unwrap();
            let change = PendingPolicy { kind, policy: shared_policy(3), applies_at_ms: at };
            policy::put(&mut st, &p, &AccountPolicy { pending: Some(change), ..rec }).unwrap();
            if let Some(terms) = terms {
                assert!(terms.well_formed(), "{case}");
                typed::put(&mut st, &keys::pending_terms(&p), &terms).unwrap();
            }
            let items = c.get("items").map_or_else(|| vec![c["item"].clone()], |j| list(j).to_vec());
            for (i, item) in items.iter().enumerate() {
                item_did(&mut st, &r, &account, item, &format!("{case}: item {i}"));
            }
            account.check(&st, &c["after"], case);
        }
    }

    /// twoSigners: a flagged weakening that W's delegate signed with X's
    /// delegate, or with K's key, X naming another delegate while it waits.
    /// Each delegate's term is its record's `seq` when it signed, X's 2
    /// after an earlier delegate. One ended term lapses the change with
    /// reason 13; a wallet that did not sign moves nothing.
    #[test]
    fn the_two_signers() {
        let f = file();
        let pt = parties(&f);
        let r = rules();
        let lives = group(&f, "life");
        let account = Account::of(&lives[0]["account"], &pt);
        for c in group(&f, "twoSigners") {
            let case = s(&c["case"]);
            let mut written = lives[0]["written"].clone();
            if let Some(terms) = c["after"]["pendingTerms"].get("terms") {
                written["pendingTerms"]["terms"] = terms.clone();
                written["pendingTerms"]["valueBytes"] = Json::from(27 + 28 * list(terms).len() as u64);
            }
            let want_terms = terms_of(&written["pendingTerms"]).unwrap();
            let signed: Vec<Signed> = list(&c["entries"]).iter().map(|e| signed_entry(e, &want_terms.terms)).collect();
            let got = due::of_signers(&r, &signed);
            assert_eq!(got, Some(Terms { flags: want_terms.flags, terms: want_terms.terms.clone() }), "{case}");
            let mut st = written_world(&pt, &account, &written);
            account.check(&st, &written, &format!("{case}: written"));
            while_it_waits(&mut st, &c, n(&written["atMs"]) + 1, case);
            item_did(&mut st, &r, &account, &c["item"], case);
            account.check(&st, &c["after"], &format!("{case}: after"));
        }
    }

    /// The appointments and renounces a case makes while its change waits,
    /// each WalletDelegate record written at `at_ms`.
    fn while_it_waits(st: &mut State, c: &Json, at_ms: u64, what: &str) {
        for e in list(&c["whileItWaits"]) {
            let w = a20(&e["wallet"]);
            let delegate = match s(&e["op"]) {
                "WALLET_DELEGATE_SET" => a20(&e["delegate"]),
                "WALLET_DELEGATE_RENOUNCE" => [0; 20],
                other => panic!("{what}: an operation this test doesn't know: {other}"),
            };
            write_record(st, &w, delegate, at_ms).unwrap();
        }
    }

    /// The least maxWork step 9 admits for the transaction `make` signs at
    /// a maxWork, run on `st` at `tau` as a block runs it (`charged`),
    /// found by halving: below it step 9's bound check refuses it, 0x1009
    /// naming header field 14 (`work::check_bound`), an inadmissible
    /// outcome that writes nothing; at it the transaction is admitted. The
    /// helper the bound's tests share.
    fn least_max_work(st: &State, r: &Rules, tau: u64, make: impl Fn(u64) -> SignedTx) -> u64 {
        let below = work::check_bound(0, 1).unwrap_err();
        let refused = |m: u64| match charged(st, r, &make(m), tau) {
            Err(e) if e == below => true,
            Err(e) => panic!("refused otherwise at maxWork {m}: {e:?}"),
            Ok(_) => false,
        };
        let (mut lo, mut hi) = (100_000u64, 3_000_000u64);
        assert!(refused(lo) && !refused(hi), "the bound between {lo} and {hi}");
        while hi - lo > 1 {
            let mid = lo + (hi - lo) / 2;
            if refused(mid) {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        hi
    }

    /// The parts of step 9's bound that a list's entries set, which
    /// chain-tx counts: sigWork (`work::signatures_work`), the envelope's
    /// state at the rule set's stateRuPerByte (`work::envelope_state_bytes`),
    /// the co-signers' reads (`work::cosigner_reads_for`), and the flagged
    /// change's share (`work::flagged_change_bound` at opVersion 1,
    /// `work::wallet_flagged_change_bound` at 2), and the later entries'
    /// Receivables (`work::later_receivable_bytes`).
    fn list_parts(t: &SignedTx, op: &Op, r: &Rules) -> u64 {
        let sigs = &t.signatures;
        let share = match op {
            Op::PolicySet(_) | Op::RecoveryStart(_) => work::flagged_change_bound(sigs, r),
            _ => work::wallet_flagged_change_bound(op, sigs, r),
        };
        work::signatures_work(sigs).unwrap()
            + work::envelope_state_bytes(sigs) * u64::from(r.state_ru_per_byte)
            + work::cosigner_reads_for(t.op_type, sigs, r.prices())
            + share
            + work::later_receivable_bytes(op, sigs, r, true) * u64::from(r.state_ru_per_byte)
    }

    /// The least maxWork `t`'s change ran at: the change it wrote, `kind`
    /// at `account`, with PendingTerms when it has bit 7.
    fn ran_at_least(st: &State, r: &Rules, t: &SignedTx, tau: u64, account: &Account, kind: u8) {
        let e = charged(st, r, t, tau).unwrap_or_else(|e| panic!("refused at the bound: {e:?}"));
        assert_eq!(e.code, 0, "ran at the bound");
        let mut after = st.fork();
        after.apply(&e.diff).unwrap();
        assert_eq!(account.kind(&after), Some(kind));
        let k = keys::pending_terms(&account.word());
        assert_eq!(records::exists(&after, &k).unwrap(), PendingPolicy::flagged(kind));
    }

    /// Step 9's bound at opVersion 2 (5.4): K's own rules, K and a second
    /// member for POLICY, weakened to K alone by K's key as entry 0 and the
    /// second member as a co-signer. The flagged case's co-signer is W's
    /// delegate D, keyType 24; the baseline's is T's key, keyType 1. The
    /// share's condition is the transaction's list: an account that holds
    /// a record "and whose list holds a keyType-3 or keyType-24 entry, a
    /// mode-2 sponsor's aside" (the draft rules lines 34783-34785 at
    /// the reference), n its keyType-24 entries (33541-33543), so the
    /// baseline is the same change whose list has no such entry.
    ///
    /// Spec figures: the share, 32,800 + 3,700 x n RU and 441 + 28 x n
    /// bytes (33047-33048), 36,500 and 469 with one delegate (33048);
    /// sigWork 97,400 for keyType 24 (23710-23712) and 90,000 for keyType 1
    /// (13532). Derived: the least maxWork B of each, by search
    /// (`least_max_work`), and the list's parts (`list_parts`) from those
    /// formulas. B less its list's parts is the same for both, so B(D) -
    /// B(T) is the sigWork difference, 7,400, and the share, 36,500 + 469 x
    /// stateRuPerByte. Each runs at its B, the flagged one writing bit 7
    /// and PendingTerms, and step 9 refuses it at B - 1 with 0x1009.
    #[test]
    fn step_9s_bound_at_op_version_2() {
        let f = file();
        let pt = parties(&f);
        let r = rules();
        let (k, w, t) = (pt.k.address(), pt.w, pt.t.address());
        let m = |i: u8| PolicyNode::new(node::MEMBER, vec![], vec![i]);
        let member = |a: &[u8; 20]| PolicyMember { kind: MEMBER_WALLET, id: address_word(a) };
        let both = vec![m(0), m(1), PolicyNode::new(node::ALL, vec![0, 1], vec![])];
        let of = |x: &[u8; 20]| {
            let classes = vec![(class::MONEY, vec![m(0)]), (class::POLICY, both.clone())];
            OwnRules::from_rules(vec![member(&k), member(x)], classes, 0, 7)
        };
        let alone = vec![(class::MONEY, vec![m(0)]), (class::POLICY, vec![m(0)])];
        let op = Op::PolicySet2(OwnRules::from_rules(vec![member(&k)], alone, 0, 7));
        let mut base = world(&pt, &r);
        write_record(&mut base, &w, pt.d.address(), pt.tau).unwrap();
        chain_exec::approvals::prove_signer(&mut base, &w).unwrap();
        let account = Account::Wallet(k);
        let mut figures = Vec::new();
        for (x, flagged) in [(w, true), (t, false)] {
            let mut st = base.fork();
            wallet_state::put(&mut st, &k, &WalletRecord::first(of(&x)), r.validator_seat()).unwrap();
            let make = |max_work: u64| {
                let h = TxHeader { max_work, ..h1(&pt, &pt.k, ZERO32) };
                match flagged {
                    true => signed(&h, &op, &[Sig::Key(0, &pt.k), Sig::Delegate(2, w, &pt.d)]),
                    false => signed(&h, &op, &[Sig::Key(0, &pt.k), Sig::Key(2, &pt.t)]),
                }
            };
            let b = least_max_work(&st, &r, pt.tau, make);
            let kind = if flagged { 0x81 } else { PendingPolicy::WEAKENING };
            ran_at_least(&st, &r, &make(b), pt.tau, &account, kind);
            figures.push((b, list_parts(&make(b), &op, &r)));
        }
        let per_byte = u64::from(r.state_ru_per_byte);
        let ((b24, p24), (b1, p1)) = (figures[0], figures[1]);
        // D's Receivable, 90 bytes: "a later keyType-24 entry, in every
        // role" (the draft rules); T's
        // key none, "a co-signer that a policy names" (33447-33448).
        assert_eq!(p24 - p1, 97_400 - 90_000 + 36_500 + (469 + 90) * per_byte, "the list's parts");
        assert_eq!(b24 - p24, b1 - p1, "B less its list's parts");
    }

    /// `step_9s_bound_at_op_version_2` at opVersion 1: identity p's policy,
    /// all of K and a second member, weakened to K alone, the second
    /// member bound to p. The share comes from chain-tx's bound
    /// (`work::admission_bound_by`, p holding its record), with the same
    /// spec lines and figures.
    #[test]
    fn step_9s_bound_at_op_version_1() {
        let f = file();
        let pt = parties(&f);
        let r = rules();
        let (k, w, t) = (pt.k.address(), pt.w, pt.t.address());
        let op = Op::PolicySet(all_of(&[k]));
        let mut base = world(&pt, &r);
        write_record(&mut base, &w, pt.d.address(), pt.tau).unwrap();
        chain_exec::approvals::prove_signer(&mut base, &w).unwrap();
        champions::prove(&mut base, &k).unwrap();
        let account = Account::Policy(pt.p);
        let mut figures = Vec::new();
        for (x, flagged) in [(w, true), (t, false)] {
            let st = identity(&base, &pt, &[k, x], Some(all_of(&[k, x])));
            let make = |max_work: u64| {
                let h = TxHeader { max_work, ..h1(&pt, &pt.k, pt.p) };
                match flagged {
                    true => signed(&h, &op, &[Sig::Key(0, &pt.k), Sig::Delegate(2, w, &pt.d)]),
                    false => signed(&h, &op, &[Sig::Key(0, &pt.k), Sig::Key(2, &pt.t)]),
                }
            };
            let b = least_max_work(&st, &r, pt.tau, make);
            let kind = if flagged { 0x81 } else { PendingPolicy::WEAKENING };
            ran_at_least(&st, &r, &make(b), pt.tau, &account, kind);
            figures.push((b, list_parts(&make(b), &op, &r)));
        }
        let per_byte = u64::from(r.state_ru_per_byte);
        let ((b24, p24), (b1, p1)) = (figures[0], figures[1]);
        // D's 90 bytes (lines 35185-35186) and T's
        // none (lines 35191-35192), as at opVersion 2.
        assert_eq!(p24 - p1, 97_400 - 90_000 + 36_500 + (469 + 90) * per_byte, "the list's parts");
        assert_eq!(b24 - p24, b1 - p1, "B less its list's parts");
    }
}
