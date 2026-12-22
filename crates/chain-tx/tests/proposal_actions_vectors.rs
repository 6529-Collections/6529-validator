//! Shared account rule changes by proposal, and member approvals (P61,
//! "Shared account rule changes by proposal, and member approvals: rule
//! version 15", proposed): the spec's vectors-proposal-actions.json, this
//! crate's copy, against chain-tx's own registry and prices. Its `types`,
//! every new type's encodeType and typeHash; and its `prices`, each
//! admission figure and the worst execution and approval before rule
//! version 17, at `stateRuPerByte` 50, 51 and 71, under the row's preview
//! (`Rules::proposal_actions_preview`), and, of rule version 17's, W's
//! tip, entry 0's Receivable check and that the worst fits. And its
//! `wholeTx`, two whole signed transactions, each read from its bytes
//! alone: its fields, its one encoding, its txId and its signer.

use chain_tx::cosign;
use chain_tx::envelope::SignedTx;
use chain_tx::hash::{hex, keccak256, unhex, unhex32, B32};
use chain_tx::header::{SigEntry, TxHeader, ROLE_COSIGNER};
use chain_tx::holds::MONEY_SPEND_STATE_BYTES;
use chain_tx::ids;
use chain_tx::ops::{code, BalanceTransfer, Op, PolicyCancel, ProposalExecute, RepRead, RECIPIENT_ADDRESS};
use chain_tx::proposal_actions::{self as pa, Action, ProposalApprove3, ProposalCreate2, ProposalExecute3};
use chain_tx::rules::Rules;
use chain_tx::schema::registry;
use chain_tx::sig::recover_secp256k1;
use chain_tx::wallet_rules::WALLET_POLICY_READ_MAX;
use chain_tx::work::{admission_bound, admission_op_work, COLD_PRESENT_READ, ENVELOPE_STATE_BYTES};
use serde_json::Value as Json;

fn vectors() -> Json {
    let path = format!("{}/vectors/spec/vectors-proposal-actions.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn n(v: &Json) -> u64 {
    v.as_u64().unwrap()
}

fn rules_at(state_ru: u32) -> Rules {
    let mut r = Rules::proposal_actions_preview([1; 32]);
    r.state_ru_per_byte = state_ru;
    r
}

fn sig(role: u8, key_type: u8) -> SigEntry {
    SigEntry { role, key_type, sig: vec![0; 65], proof: vec![] }
}

fn cancel() -> Action {
    Action::PolicyCancel(PolicyCancel { kind: 2, proposal_id: [0; 32] })
}

fn transfer(r: &Rules) -> Action {
    Action::Transfer(BalanceTransfer {
        asset_id: r.currency_asset,
        amount: 1,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: [0; 32],
        memo: [7; 32],
    })
}

fn execute(pair: pa::Pair) -> Op {
    Op::ProposalExecute3(ProposalExecute3 { proposal_id: [1; 32], op_type: pair.0, op_version: pair.1 })
}

#[test]
fn every_new_type_hashes_as_the_spec_has_it() {
    let v = vectors();
    let types = v["types"].as_array().unwrap();
    assert_eq!(types.len(), 24);
    for t in types {
        let name = t["type"].as_str().unwrap();
        assert_eq!(registry().encode_type(name), t["encodeType"].as_str().unwrap(), "{name}");
        assert_eq!(chain_tx::hash::hex(&registry().type_hash(name)), t["typeHash"].as_str().unwrap(), "{name}");
    }
}

#[test]
fn the_worst_execution_and_3_2s_floor() {
    let v = vectors();
    let p = &v["prices"];
    let r = rules_at(50);
    let x = execute(pa::PAIR_POLICY_SET);
    assert_eq!(admission_op_work(&x, &r), Some(n(&p["executeWorst"]["admission"])));
    assert_eq!(pa::worst_execute(&r), n(&p["executeWorst"]["bound"]));
    for s in ["50", "51", "71"] {
        let r = rules_at(s.parse().unwrap());
        assert_eq!(pa::worst_execute(&r), n(&p["floor"][s]), "stateRuPerByte {s}");
        assert!(pa::worst_execute(&r) <= n(&p["maxTxWork"]), "stateRuPerByte {s}");
    }
    // 3.2's rule: a maxTxWork below the floor is a fault of the rule set.
    let fault = |m: u64| {
        let r = Rules { max_tx_work: m, ..rules_at(50) };
        r.faults_test_only().iter().any(|f| f.contains("the worst PROPOSAL_EXECUTE opVersion 3"))
    };
    assert!(!fault(4_107_576) && fault(4_107_575));
}

#[test]
fn the_other_executions() {
    let v = vectors();
    let e = &v["prices"]["executions"];
    let r = rules_at(50);
    let one = [sig(0, 1)];
    for (pair, name) in [
        (pa::PAIR_RECOVERY_START, "RECOVERY_START"),
        (pa::PAIR_POLICY_CANCEL, "POLICY_CANCEL"),
        (pa::PAIR_TRANSFER, "payment"),
    ] {
        assert_eq!(admission_bound(&execute(pair), &one, &r, true), Some(n(&e[name])), "{name}");
    }
    // opVersion 1's 256-read execution from the row: 1.36's and every
    // member's mark check.
    let reads = (0..256).map(|i| RepRead { node: 0, approver: i }).collect();
    let x1 = Op::ProposalExecute(ProposalExecute { proposal_id: [1; 32], rep_reads: reads });
    assert_eq!(admission_bound(&x1, &one, &r, true), Some(n(&v["prices"]["execute1Reads256"])));
    let before = Rules::proposals_preview([1; 32]);
    assert_eq!(admission_bound(&x1, &one, &before, true), Some(3_547_128), "1.36's, before the row");
    assert_eq!(pa::HELD_KEYS_WORST, n(&v["prices"]["heldKeysWorst"]));
}

#[test]
fn creation() {
    let v = vectors();
    let c = &v["prices"]["creation"];
    let r = rules_at(50);
    let one = [sig(0, 1)];
    let create = |a: Action| {
        Op::ProposalCreate2(Box::new(ProposalCreate2 {
            account: [2; 32],
            expires_at: 9,
            action: a,
            creator_indices: vec![],
        }))
    };
    // The section's creation figures: step 9's bound, signed by one
    // secp256k1 key for an identity with a policy, and the new state a
    // create writes beyond the envelope's: a cancel's 1,089 bytes in all, a
    // payment's 2,062, a 2,000-byte policy's 3,162.
    let with_state = |a: Action, bytes: u64| {
        admission_bound(&create(a), &one, &r, true).unwrap() + (bytes - ENVELOPE_STATE_BYTES) * 50
    };
    assert_eq!(with_state(cancel(), 1_089), n(&c["cancel"]));
    assert_eq!(with_state(transfer(&r), 2_062), n(&c["transfer"]));
    // A policy is hashed at 2 RU a byte: 4,000 for 2,000 bytes, in place of
    // the cancel's 66.
    assert_eq!(with_state(cancel(), 3_162) - 66 + 4_000, n(&c["policySet"]));
    assert_eq!(pa::hashing(&cancel()), 66);
    assert_eq!(pa::hashing(&transfer(&r)), 226);
}

#[test]
fn the_worst_approvals_before_rule_version_17() {
    let v = vectors();
    let a = &v["prices"]["approvals"];
    let role8 = &v["prices"]["role8Worst"];
    // One wallet signing with 16 passkeys, entry 0 and 15 co-signers, its
    // record and the 15 others' at their largest: step 9's bound, W's
    // record, the held keys' worst and the state (a mark and a full
    // ApprovalKeys, 436 bytes; a payment's Approval pair 440 more).
    let sigs: Vec<SigEntry> = std::iter::once(sig(0, 6)).chain((0..15).map(|_| sig(ROLE_COSIGNER, 6))).collect();
    for (k, s) in ["50", "51", "71"].iter().enumerate() {
        let r = rules_at(s.parse().unwrap());
        let worst = |action: Action, state: u64, principal_p: bool| {
            let o = ProposalApprove3 { proposal_id: [1; 32], account: [2; 32], action, expires_at: 9, act: 1 };
            admission_bound(&Op::ProposalApprove3(Box::new(o)), &sigs, &r, principal_p).unwrap()
                + WALLET_POLICY_READ_MAX
                + pa::HELD_KEYS_WORST
                + state * u64::from(r.state_ru_per_byte)
        };
        // A rule change at its worst hashes a 2,000-byte policy, 4,000 RU,
        // where the cancel used here hashes 66.
        let rule = |p| worst(cancel(), 436, p) - 66 + 4_000;
        let pay = |p| worst(transfer(&r), 876, p);
        // From rule version 17 (5.4 [16]): entry 0's Receivable check, its
        // key not W's own, one read (chain-exec's `holds`); at principal
        // zero W's tip, MoneySpend's read and its 150 bytes. p refuses a
        // tip.
        let tip = COLD_PRESENT_READ + MONEY_SPEND_STATE_BYTES * u64::from(r.state_ru_per_byte);
        // The file gives rule version 15's figures at 50 and 51. From 17 it
        // prices an approval by role-8 groups (approvals.ruleChange17 and
        // payment17, role8Worst), which no test here replays yet.
        if k == 0 {
            let want = |x: &str, i: usize| n(&a[x][i]);
            assert_eq!(rule(false), want("ruleChange15", 0));
            assert_eq!(rule(true), want("ruleChange15", 1));
            assert_eq!(pay(false), want("payment15", 0));
            assert_eq!(pay(true), want("payment15", 1));
            // Of 17's figures: W's tip, entry 0's Receivable check (the
            // payment at zero less entry0Own's) and the worst, which fits
            // the lowest maxTxWork from 17, 3.2's [17] floor (5,990,000).
            assert_eq!(tip, n(&role8["tipAdds"][*s][0]));
            assert_eq!(want("payment17", 0) - n(&role8["entry0Own"]["payment17"][0]), COLD_PRESENT_READ);
            assert!(n(&role8["worstFrom17"]) <= cosign::floor(r.state_ru_per_byte));
        } else if k == 1 {
            let at = &v["prices"]["approvalsAt"][*s];
            assert_eq!(rule(true), n(&at["ruleChange15"]), "stateRuPerByte {s}");
            assert_eq!(pay(true), n(&at["payment15"]), "stateRuPerByte {s}");
            assert_eq!(tip, n(&role8["tipAdds"][*s][0]), "stateRuPerByte {s}");
            assert!(n(&role8["worstFrom17At51"]) <= cosign::floor(r.state_ru_per_byte), "stateRuPerByte {s}");
        }
        // 15's worst fits at each, at 71 too, where the file gives no figure.
        assert!(pay(false).max(pay(true)) <= r.max_tx_work, "stateRuPerByte {s}");
    }
}

fn hexed(v: &Json) -> Vec<u8> {
    unhex(v.as_str().unwrap()).unwrap()
}

fn h32(v: &Json) -> B32 {
    unhex32(v.as_str().unwrap()).unwrap()
}

/// A uint over 64 bits, which `wholeTx` writes as a decimal string.
fn big(v: &Json) -> u128 {
    v.as_str().unwrap().parse().unwrap()
}

/// A header as `wholeTx` lists it, its 16 fields by name.
fn header_of(h: &Json) -> TxHeader {
    let small = |k: &str| n(&h[k]);
    TxHeader {
        rule_version: u32::try_from(small("ruleVersion")).unwrap(),
        principal: h32(&h["principal"]),
        key_type: u8::try_from(small("keyType")).unwrap(),
        key_id: h32(&h["keyId"]),
        auth_ref: h32(&h["authRef"]),
        nonce_lane: u32::try_from(small("nonceLane")).unwrap(),
        nonce: small("nonce"),
        not_before: small("notBefore"),
        expires_at: small("expiresAt"),
        eth_ref_number: small("ethRefNumber"),
        eth_ref_hash: h32(&h["ethRefHash"]),
        fee_mode: u8::try_from(small("feeMode")).unwrap(),
        sponsor_ref: h32(&h["sponsorRef"]),
        max_fee: big(&h["maxFee"]),
        max_work: small("maxWork"),
        tip_per_ru: big(&h["tipPerRU"]),
    }
}

/// A body's payment, as `wholeTx` lists it.
fn transfer_of(a: &Json) -> Action {
    Action::Transfer(BalanceTransfer {
        asset_id: h32(&a["assetId"]),
        amount: big(&a["amount"]),
        recipient_kind: u8::try_from(n(&a["recipientKind"])).unwrap(),
        recipient: h32(&a["recipient"]),
        memo: h32(&a["memo"]),
    })
}

/// `wholeTx`: a PROPOSAL_CREATE opVersion 2 of S's payment, at A's
/// principal, and a PROPOSAL_APPROVE opVersion 3 of it at principal zero,
/// each whole and signed on chain 1's NETWORK_ID, the one
/// vectors-passkeys.json's signUp signs for. Each decodes from its bytes
/// alone, and so does step 1 under a rule set that runs the forms. Each
/// gives the header and body the file lists, the primary type its pair
/// names and that type's hash, encodes back to the same bytes and to the
/// unsigned bytes before its signatures, and gives its txId and
/// signatures hash again. Entry 0 recovers to the file's signer, whose
/// address word is keyId. The approval names the id the create gives the
/// proposal, and the create's terms. Both headers hold authRef,
/// nonceLane, nonce, ethRefNumber, ethRefHash, sponsorRef and tipPerRU at
/// zero, so a swap between two of those fields can't show here: that is
/// the two vectors' limit, not this test's. The create's creatorIndices is
/// empty, so neither is a non-empty set's encoding.
#[test]
fn whole_transactions() {
    let v = vectors();
    let w = &v["wholeTx"];
    let running = Rules::proposal_actions_preview(ids::NETWORK_ID_CHAIN_1);
    let read = |name: &str, op: u16, version: u16, primary: &str| -> SignedTx {
        let t = &w[name];
        let raw = hexed(&t["bytes"]);
        assert_eq!(raw.len(), usize::try_from(n(&t["length"])).unwrap(), "{name}");
        let tx = SignedTx::decode(&raw).unwrap_or_else(|r| panic!("{name}: {r:?}"));
        assert_eq!(SignedTx::decode_admitted(&raw, &running), Ok(tx.clone()), "{name}: step 1");
        assert_eq!(tx.network_id, ids::NETWORK_ID_CHAIN_1, "{name}");
        assert_eq!(hex(&tx.network_id), t["networkId"].as_str().unwrap(), "{name}");
        assert_eq!((tx.op_type, tx.op_version), (op, version), "{name}");
        assert_eq!(t["opType"].as_str().unwrap(), format!("0x{op:04X}"), "{name}");
        assert_eq!(n(&t["opVersion"]), u64::from(version), "{name}");
        assert_eq!(tx.header, header_of(&t["header"]), "{name}");
        assert_eq!(tx.primary_type(), Some(primary), "{name}");
        assert_eq!(t["primaryType"].as_str().unwrap(), primary, "{name}");
        assert_eq!(hex(&registry().type_hash(primary)), t["typeHash"].as_str().unwrap(), "{name}");
        assert_eq!(tx.encode().unwrap(), raw, "{name}: one encoding");
        assert_eq!(tx.unsigned_bytes().unwrap(), hexed(&t["unsigned"]), "{name}");
        let id = tx.tx_id().unwrap();
        assert_eq!(hex(&id), t["txId"].as_str().unwrap(), "{name}");
        assert_eq!(hex(&keccak256(&tx.signatures_ce())), t["signaturesHash"].as_str().unwrap(), "{name}");
        let [entry] = tx.signatures.as_slice() else { panic!("{name}: one signature") };
        assert_eq!((entry.role, entry.key_type, entry.proof.len()), (0, 1, 0), "{name}");
        assert_eq!(hex(&entry.sig), t["signatures"][0]["sig"].as_str().unwrap(), "{name}");
        let sig65: [u8; 65] = entry.sig.as_slice().try_into().unwrap();
        let signer = recover_secp256k1(&id, &sig65).unwrap();
        assert_eq!(hex(&signer), t["signer"].as_str().unwrap(), "{name}");
        assert_eq!(tx.header.key_id[..12], [0u8; 12], "{name}");
        assert_eq!(tx.header.key_id[12..], signer, "{name}: keyId is the signer's address word");
        tx
    };
    let create = read("proposalCreate", code::PROPOSAL_CREATE, 2, "ProposalCreate2Transfer");
    let c = &w["proposalCreate"]["body"];
    assert_eq!((n(&c["opType"]), n(&c["opVersion"])), (0x0901, 1));
    let made = ProposalCreate2::from_fields(create.body.as_struct().unwrap()).unwrap();
    let indices = c["creatorIndices"].as_array().unwrap().iter().map(|i| u32::try_from(n(i)).unwrap());
    assert_eq!(
        made,
        ProposalCreate2 {
            account: h32(&c["account"]),
            expires_at: n(&c["expiresAt"]),
            action: transfer_of(&c["action"]),
            creator_indices: indices.collect(),
        }
    );
    assert_eq!(made.action.pair(), pa::PAIR_TRANSFER);
    let Action::Transfer(pay) = &made.action else { unreachable!("a transfer") };
    assert_eq!((pay.recipient_kind, pay.amount), (RECIPIENT_ADDRESS, 250));
    let id = ids::proposal_id(&create.tx_id().unwrap());
    assert_eq!(hex(&id), w["proposalCreate"]["proposalId"].as_str().unwrap());
    let approve = read("proposalApprove", code::PROPOSAL_APPROVE, 3, "ProposalApprove3Transfer");
    let a = &w["proposalApprove"]["body"];
    let want = ProposalApprove3 {
        proposal_id: h32(&a["proposalId"]),
        account: h32(&a["account"]),
        action: transfer_of(&a["action"]),
        expires_at: n(&a["expiresAt"]),
        act: u8::try_from(n(&a["act"])).unwrap(),
    };
    assert_eq!(ProposalApprove3::from_fields(approve.body.as_struct().unwrap()), Some(want.clone()));
    assert_eq!(
        want,
        ProposalApprove3 {
            proposal_id: id,
            account: made.account,
            action: made.action,
            expires_at: made.expires_at,
            act: pa::ACT_APPROVE,
        },
        "the approval names the proposal and its terms"
    );
}
