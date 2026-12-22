//! The pTDH classes' `revokeFees` vectors (`vectors-ptdh.json`,
//! `ptdhPolicyClass.wallet.revokeFees`, P61 1.29 with P65 at rule version
//! 12): a PTDH_REVOKE the class step admits, W paying from its own
//! address. W's judgement says whether its daily fee allowance counts it
//! (`wallet_rules::judge`, the rule set with `ptdh_classes`); a counted
//! one is checked against `FeeSpend[W]` (`fees::check`, 0x0214) and must
//! leave `everydayReserve` in W after `worst()` (`wallet::check_reserve`'s
//! rule, 0x0217 naming header field 13), and its charge adds to the day's
//! `spent` (`fees::spend`). One that does not count is neither checked nor
//! written.

use chain_exec::fees;
use chain_exec::typed::{self, FeeSpend};
use chain_exec::Fail;
use chain_state::{keys, Overlay, State};
use chain_tx::codes::Reject;
use chain_tx::envelope::{Admitted, SignedTx};
use chain_tx::hash::{address_word, B32};
use chain_tx::header::TxHeader;
use chain_tx::ops::Op;
use chain_tx::ptdh_ops::PtdhRevoke;
use chain_tx::rules::{Rules, DAY_MS};
use chain_tx::schema::{registry, Reader, Ty};
use chain_tx::versions::Definition;
use chain_tx::wallet_rules::{self as wr, EscrowRead, WalletPolicy, WalletState};
use serde_json::Value as J;

const NETWORK: B32 = [0x7e; 32];
const NOW: u64 = 1_800_000_000_000;
/// W's address.
const W: [u8; 20] = [0x57; 20];

fn n(v: &J) -> u128 {
    v.as_str().unwrap().parse().unwrap()
}

/// Rule version 12's wallet rules: the shared accounts row with the
/// passkeys and the wallet rules opened, and `ptdh_classes`.
fn rules() -> Rules {
    let mut r = Rules::multisig_preview(NETWORK);
    let mut d = Definition::of(&r);
    chain_tx::passkeys::open(&mut d);
    wr::open(&mut d);
    r.define(&d);
    r.with_ptdh_classes()
}

/// W's PTDH_REVOKE with principal zero, its keyId W's.
fn revoke() -> Admitted {
    let op = Op::PtdhRevoke(PtdhRevoke { grant_ids: vec![[0x56; 32]] });
    let header = TxHeader { key_type: 1, key_id: address_word(&W), ..TxHeader::default() };
    let tx = SignedTx {
        network_id: NETWORK,
        header,
        op_type: op.code(),
        op_version: 1,
        body: op.to_value(),
        signatures: vec![],
    };
    Admitted { tx, op, tx_id: [9; 32], size: 0 }
}

#[test]
fn the_revoke_fee_rows() {
    let path = format!("{}/../chain-tx/vectors/spec/vectors-ptdh.json", env!("CARGO_MANIFEST_DIR"));
    let v: J = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let w = &v["ptdhPolicyClass"]["wallet"];
    let members = w["members"].as_object().unwrap();
    let raw = chain_tx::hash::unhex(w["policy"].as_str().unwrap()).unwrap();
    let pol =
        WalletPolicy::from_value(&registry().decode(&Ty::Struct("Policy2"), &mut Reader::new(&raw)).unwrap()).unwrap();
    let account = address_word(&W);
    let day = u32::try_from(NOW / DAY_MS).unwrap();
    let rows = w["revokeFees"].as_array().expect("the revokeFees rows");
    assert!(rows.len() >= 5);
    for row in rows {
        let id = row["id"].as_str().unwrap();
        assert_eq!(row["ruleVersion"], 12, "{id}");
        let mut rules = rules();
        rules.policy_fee_per_day = n(&row["policyFeePerDay"]);
        rules.everyday_reserve = n(&row["everydayReserve"]);
        let key = |s: &J| -> [u8; 20] {
            chain_tx::hash::unhex(members[s.as_str().unwrap()].as_str().unwrap()).unwrap().try_into().unwrap()
        };
        let signers: Vec<[u8; 20]> = row["signers"].as_array().unwrap().iter().map(key).collect();
        let st = WalletState {
            policy: &pol,
            pending: None,
            locked: false,
            bucket_left: 0,
            spendable: 0,
            solo_ok: true,
            escrow: EscrowRead::NotRead,
            named_pending: None,
            control_waits: false,
            control_senior: false,
        };
        let a = revoke();
        let code = u16::from_str_radix(row["opType"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
        assert_eq!(a.tx.op_type, code, "{id}");
        let counts = wr::judge(&st, &a, &signers, NOW, &rules).unwrap_or_else(|e| panic!("{id}: {e}")).counts;
        assert_eq!(counts, row["counted"].as_bool().unwrap(), "{id}: counted");
        let mut s = State::new();
        let spent = n(&row["spentW"]);
        if spent > 0 {
            typed::put(&mut s, &keys::fee_spend(&account), &FeeSpend { day, spent }).unwrap();
        }
        let got = fees::check(&s, &account, counts, &rules, NOW).and_then(|()| {
            if counts && n(&row["balanceW"]).saturating_sub(n(&row["worst"])) < rules.everyday_reserve {
                return Err(Fail::Rule(Reject::header(wr::OVER_DAILY_LIMIT, 13)));
            }
            Ok(())
        });
        let r = row["result"].as_array().unwrap();
        let want = (r[0].as_u64().unwrap(), r[1].as_u64().unwrap());
        let have = match &got {
            Ok(()) => (0, 0),
            Err(Fail::Rule(e)) => (u64::from(e.code), u64::from(e.detail)),
            Err(e) => panic!("{id}: {e:?}"),
        };
        assert_eq!(have, want, "{id}");
        let mut o = Overlay::new(&s);
        if got.is_ok() {
            fees::spend(&mut o, &account, counts, n(&row["charge"]), NOW).unwrap();
        }
        let after = typed::get::<FeeSpend, _>(&o, &keys::fee_spend(&account)).unwrap();
        let after = if after.day == day { after.spent } else { 0 };
        assert_eq!(after, n(&row["spentWAfter"]), "{id}: spent after");
    }
}
