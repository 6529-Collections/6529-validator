//! The AI row (P61 1.17): 6529 AI's providers, in its module 0x10. What the
//! row puts in a rule version's definition (`open`) and what it adds to
//! that rule version's entry (`entry_params`, nothing). Row 10 of the
//! first chain's table (`versions::FIRST_CHAIN`, `versions::row10`)
//! carries it, composed from each family's `open` over the definition
//! before it, the AI row's last; this module names no rule version. Tests
//! run the row under `Rules::ai_preview`, row 9's rule set, the row rule
//! version 10 follows, with `open` over its definition.
//!
//! - **Operations** (1.17's table, its layout as 6529 AI's
//!   docs/chain-transactions.md revises it), each at opVersion
//!   1: PROVIDER_REGISTER, PROVIDER_UPDATE and SERVING_GRANT. SERVING_GRANT's
//!   body is a variant of two cases, the signed form, which any account
//!   posts with the wallet's ChainServingGrant signature in it, and the own
//!   form, which the provider's wallet signs as the transaction
//!   (`ai_ops::ServingGrant`).
//! - **The gate** is the definition: a rule set runs the row's operations
//!   when its definition holds them (`Rules::runs`, step 1). Nothing of the
//!   row reads a rule version number or a date. Its handlers run only what
//!   step 1 admitted, and the row adds no key and no system work.
//! - **Signers**: the wallet of an address account, keyType 1 with no
//!   `authRef`: wallet-only, principal zero always (header row 2's 0x020C
//!   otherwise), no grant lists them, no co-signer. Row 9's passkey key
//!   types and 1.32's co-signers don't reach them: they are on 1.32's list
//!   of operations that take none, and step 5 holds them to one keyType-1
//!   signature whatever the wallet's policy (`one_wallet_key`) until a later
//!   row adds them to `wallet_signer_ops`, as rule version 12 does
//!   (`open_wallet_signers`). A wallet with a
//!   policy signs them with a member's keyType-1 key that meets its POLICY
//!   rule alone (POLICY, 1.29's class for the three, a `CLASSES` row each);
//!   the provider is the wallet, the header's `keyId`, never that key's
//!   address. Step 9's 0x2101 for a bound address is not theirs: they are
//!   not among `ops::ADDRESS_ACCOUNT_OPS`, and a binding moves no provider
//!   record.
//!   SERVING_GRANT's signer may be any address account: the provider's own
//!   wallet, or in the signed form any poster; the own form needs the
//!   header's `keyId` to be the account's address word (step 6). Under row
//!   9's wallet policies the signed form also fails for an account that
//!   holds a wallet policy, 0x1004 naming field 1 at check 4
//!   (`signed_grant_reads_policy`; at rule versions 10-11 the read is made
//!   without charge): a wallet with a policy grants through the own form,
//!   by a member key.
//! - **Fees**: principal zero, so in fee mode 3 the signing address pays
//!   from its own balance, a signed grant's poster included; no balance is
//!   an identity's. Where the rule set runs rule version 11's fee sponsors
//!   (1.34, `sponsor::open`, `open_mode2`) the three take fee modes 1 and 2
//!   as any operation does: 1.34 keeps no sponsor from them. An allowance
//!   pays for them through an ADDRESS beneficiary, the wallet that signs
//!   entry 0 (a signed grant's poster); an identity beneficiary never
//!   matches, since they run at principal zero always. In fee mode 2 the
//!   sponsor's entry 1 stands before any co-signer, so under the one-key
//!   rule a second entry after it fails 0x010F at item 3.
//! - **Prices**: the row keeps the price table before it; its operations'
//!   opWork is `work::ai::op_work`, the same in every table.
//! - **Keys**: none (`params::KEYS_AI`), so its entry adds no params.
//! - `minTxRuleVersion` stays: the row admits only what the rule versions
//!   before it refused at step 1.

use crate::ops::code;
use crate::params::Param;
use crate::versions::Definition;

/// The operations the row opens, in the order `open` adds them.
pub const OPS: [u16; 3] = [code::PROVIDER_REGISTER, code::PROVIDER_UPDATE, code::SERVING_GRANT];

/// Puts the AI row's operations into `d` (1.17), over the definition
/// before it: each at opVersion 1, wallet-only, principal zero always. It
/// only adds, and adding them twice changes nothing.
pub fn open(d: &mut Definition) {
    fn add(list: &mut Vec<u16>, c: u16) {
        if !list.contains(&c) {
            list.push(c);
        }
    }
    for c in OPS {
        if !d.ops.contains(&(c, 1)) {
            d.ops.push((c, 1));
        }
        add(&mut d.wallet_only_ops, c);
        add(&mut d.principal_zero_ops, c);
        add(&mut d.principal_zero_only_ops, c);
    }
}

/// Whether step 5 holds `op_type` to 1.17's one wallet key: an operation of
/// the row that no later row has opened to 1.29's wallet signers
/// (`Rules::wallet_signer_ops`). Such a transaction takes key type 1 alone
/// for entry 0, else 0x0204 naming header field 3 for types 3 to 6 (a
/// session key's type 2 fails row 5 first), and no co-signer, else
/// 0x010F naming the first (`envelope::check_header`,
/// `check_signature_list`), whatever the rule set's key types and
/// `maxCosigners` and whatever policy the wallet holds: 1.29's co-signers,
/// and its move of 1.3's co-signer refusal to step 9, don't reach the
/// three in rule version 10. A row lifts it by adding an operation to the
/// list, so a rule set before that row keeps it. Step 1 refuses the three
/// under a rule set whose definition doesn't run them, so the rule reaches
/// only one that holds the row.
pub fn one_wallet_key(op_type: u16, rules: &crate::rules::Rules) -> bool {
    OPS.contains(&op_type) && !rules.wallet_signer_ops.contains(&op_type)
}

/// Rule version 12's change to the row (6529 AI's chain-transactions at
/// draft B, "Rule version 12: the first cut under wallet policies"): the
/// three leave 1.32's list of operations that take no co-signer, and take
/// entry 0 of key type 1, 5 or 6 (1.29's passkeys) and 1.32's co-signers
/// as any operation does, by joining `wallet_signer_ops`. With it in force
/// the signed form's read of `account`'s wallet policy, which fails it for an account
/// that holds one from rule version 10 (`signed_grant_reads_policy`), is
/// priced (`signed_grant_prices_policy_read`). It only adds, and adding
/// twice changes nothing; a rule set before it keeps rule version 10's
/// rules.
pub fn open_wallet_signers(d: &mut Definition) {
    for c in OPS {
        if !d.wallet_signer_ops.contains(&c) {
            d.wallet_signer_ops.push(c);
        }
    }
}

/// Whether SERVING_GRANT's signed form reads `account`'s wallet policy at
/// check 4's first test, and fails for an account that holds one:
/// wherever the row runs under row 9's wallet policies
/// (`Rules::wallet_policies`). A wallet with a policy gives its authority
/// to its policy's signers, and its own key's signature over a
/// ChainServingGrant isn't that: a key the policy dropped could otherwise
/// keep setting the wallet's serving keys. Rule version 12's test (6529
/// AI's chain-transactions, "Rule version 12: the first cut under wallet
/// policies"), which rule versions 10 and 11 run too. 1.17, rule versions
/// 10-11: the read is made without charge; from rule version 12 it costs
/// 3,700, and nothing when the poster is `account`
/// (`signed_grant_prices_policy_read`). It reads the definition alone.
pub fn signed_grant_reads_policy(rules: &crate::rules::Rules) -> bool {
    rules.runs(code::SERVING_GRANT, 1) && rules.wallet_policies()
}

/// Whether that read is priced, 3,700 RU in the handler unless the poster
/// is `account` and 3,700 in step 9's bound: where the row is opened to
/// 1.29's wallet signers, as rule version 12 opens it. Under rule versions
/// 10 and 11 the read is made without charge and the bound is 1.17's.
pub fn signed_grant_prices_policy_read(rules: &crate::rules::Rules) -> bool {
    signed_grant_reads_policy(rules) && !one_wallet_key(code::SERVING_GRANT, rules)
}

/// The params the row needs in the entry of the rule version that opens
/// it, keys ascending, each at its CE width: none, since the row registers
/// no key (`params::KEYS_AI`).
pub fn entry_params() -> Vec<Param> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::Rules;
    use crate::versions::{definition, FIRST_CHAIN};

    /// Row 9's definition, which rule version 10 follows and
    /// `Rules::ai_preview` opens the row over. It doesn't run the AI row's
    /// operations.
    fn before() -> &'static Definition {
        definition(9).expect("the table's row 9")
    }

    /// The row as the rule version that carries it gets it: `open` over the
    /// definition before it, here row 9's.
    fn row() -> Definition {
        let mut d = before().clone();
        open(&mut d);
        d
    }

    #[test]
    fn open_gives_the_rows_definition() {
        let (before, d) = (before(), row());
        for c in OPS {
            assert!(d.runs(c, 1) && !before.runs(c, 1), "0x{c:04X}");
            assert!(!d.runs(c, 2), "0x{c:04X} at opVersion 2");
            assert!(d.wallet_only_ops.contains(&c), "0x{c:04X}");
            assert!(d.principal_zero_ops.contains(&c) && d.principal_zero_only_ops.contains(&c), "0x{c:04X}");
            assert!(!d.grant_ops.contains(&c), "0x{c:04X}: no grant lists it");
            assert!(!crate::ops::ADDRESS_ACCOUNT_OPS.contains(&c), "0x{c:04X}: no 0x2101 at step 9");
        }
        assert!(!d.runs(code::SERVING_GRANT, 2), "SERVING_GRANT at opVersion 2");
        assert_eq!(d.ops.len(), before.ops.len() + 3);
        assert!(before.ops.iter().all(|o| d.ops.contains(o)));
        let mut again = d.clone();
        open(&mut again);
        assert_eq!(again, d, "a second open changes nothing");
    }

    /// Over every row of the table, `open` only adds: the four lists it
    /// touches keep what they held, and nothing else moves (the keys,
    /// fees, grant rules and prices).
    #[test]
    fn open_only_adds() {
        for v in 1..=FIRST_CHAIN.len() as u32 {
            let before = definition(v).unwrap();
            let mut d = before.clone();
            open(&mut d);
            for (was, now) in [
                (&before.wallet_only_ops, &d.wallet_only_ops),
                (&before.principal_zero_ops, &d.principal_zero_ops),
                (&before.principal_zero_only_ops, &d.principal_zero_only_ops),
            ] {
                assert!(was.iter().all(|c| now.contains(c)), "rule version {v}");
            }
            assert!(before.ops.iter().all(|o| d.ops.contains(o)), "rule version {v}");
            let back = Definition {
                ops: before.ops.clone(),
                wallet_only_ops: before.wallet_only_ops.clone(),
                principal_zero_ops: before.principal_zero_ops.clone(),
                principal_zero_only_ops: before.principal_zero_only_ops.clone(),
                ..d.clone()
            };
            assert_eq!(&back, before, "rule version {v}");
        }
    }

    /// The row adds no key, so nothing to the entry that opens it.
    #[test]
    fn the_row_adds_no_key() {
        assert_eq!(entry_params(), Vec::<Param>::new());
        assert!(entry_params().iter().map(|(k, _)| *k).eq(crate::params::KEYS_AI));
    }

    /// The tests' rule set (`Rules::ai_preview`): row 9's, its rule
    /// version, keys and values, with `open` over its definition. Without
    /// it the same rule set runs none of the row's operations.
    #[test]
    fn the_preview_opens_the_row_over_row_9() {
        let (before, r) = (Rules::row9_preview([8; 32]), Rules::ai_preview([8; 32]));
        let mut d = Definition::of(&before);
        open(&mut d);
        assert_eq!(Definition::of(&r), d);
        let mut back = r.clone();
        back.define(&Definition::of(&before));
        // `define` keeps the rule set's registry tag (`AI_OVER_ROW_9`), the
        // one other difference.
        assert_ne!(back.rule_set, before.rule_set);
        assert_eq!(Rules { rule_set: before.rule_set, ..back }, before);
        for c in OPS {
            assert!(r.runs(c, 1) && !before.runs(c, 1), "0x{c:04X}");
        }
        // Row 9's rules on any wallet, passkeys and co-signers are on.
        assert!(r.wallet_policies() && r.max_cosigners > 0);
        assert!(r.key_types.contains(&5) && r.key_types.contains(&6));
        // Its registry is row 9's at any rule version, as the rule version
        // that opens the row registers it: at 6529 AI's rule version 10 no
        // key is in force that its definition lacks (the table's row 10,
        // with proxy TDH and rule version 10's other rows, is not in it),
        // and the rule set has no fault.
        for v in [9, 10] {
            let at = Rules::ai_preview_at([8; 32], v);
            assert_eq!(at.registered(), crate::params::registered_keys(9), "rule version {v}");
            assert!(at.identities() && at.native_membership() && at.waves() && !at.ptdh(), "rule version {v}");
            assert!(at.faults().is_empty(), "rule version {v}: {:?}", at.faults());
        }
    }

    /// The row's header rules (1.17): keyType 1, fee mode 3 alone with
    /// principal zero, no session key's grant lists them. Row 9 lists key
    /// types 5 and 6 and co-signers; the row's operations take neither
    /// (`one_wallet_key`), and `open` lifts nothing.
    #[test]
    fn the_rows_signers() {
        let d = row();
        assert!(d.key_types.contains(&1) && !d.key_types.contains(&3));
        assert_eq!(d.pre_identity_fee_modes, [3]);
        assert_eq!(d.prices, before().prices);
        assert!(d.wallet_signer_ops.is_empty());
        let r = Rules::ai_preview([8; 32]);
        for c in OPS {
            assert!(one_wallet_key(c, &r), "0x{c:04X}");
        }
        // Every other operation keeps its rules: a payment, a policy.
        for c in [code::BALANCE_TRANSFER, code::POLICY_SET, code::IDENTITY_KEEP] {
            assert!(!one_wallet_key(c, &r), "0x{c:04X}");
        }
    }

    /// A later row lifts 1.17's one wallet key by adding to
    /// `wallet_signer_ops`, operation by operation: the rule set it puts in
    /// force no longer holds what it lists, and still holds the rest. A
    /// definition with the list empty, every row of the table's, keeps the
    /// digest it had (tests/rule_versions.rs pins the shipped ones); one
    /// that fills it has another.
    #[test]
    fn a_later_row_lifts_the_rule_by_adding() {
        let mut d = row();
        d.wallet_signer_ops.push(code::PROVIDER_REGISTER);
        let mut r = Rules::ai_preview([8; 32]);
        r.define(&d);
        assert!(!one_wallet_key(code::PROVIDER_REGISTER, &r));
        assert!(one_wallet_key(code::PROVIDER_UPDATE, &r) && one_wallet_key(code::SERVING_GRANT, &r));
        assert_eq!(Definition::of(&r), d);
        assert_ne!(d.digest(), row().digest());
        // Row 12 lifts it (`open_wallet_signers`), and no row before.
        for v in 1..=FIRST_CHAIN.len() as u32 {
            assert_eq!(definition(v).unwrap().wallet_signer_ops.is_empty(), v < 12, "rule version {v}");
        }
        assert_eq!(Definition { wallet_signer_ops: vec![], ..d }, row(), "it adds nothing else");
    }

    /// The row's EIP-712 types: each body's field list, the type hashes
    /// 6529 AI's vectors give, and each primary type the header
    /// and its body. SERVING_GRANT has one primary type for each case of
    /// its body.
    #[test]
    fn the_eip712_types() {
        let r = crate::schema::registry();
        let want = [
            (
                "ProviderRegister",
                "ProviderRegisterBody(uint8 offers,uint8 classes,bytes docCid,bytes32 docHash,bytes[] contact)",
                "0xc9530572c10785d5f50edd491d0d26d260f2787a0bd680f83d9260aaaa326ef9",
            ),
            (
                "ProviderUpdate",
                "ProviderUpdateBody(uint32 expectedVersion,uint8 offers,uint8 classes,bytes docCid,bytes32 docHash,\
                 uint8 pause,bytes[] contact)",
                "0xbf58a3732753ba77b73304754cc2041fb14246561fb98049616872f94cbbd637",
            ),
            (
                "ServingGrantPost",
                "ServingGrantPostBody(address account,uint64 authVersion,bytes32[] keys,bytes[] keyProofs,uint8 \
                 keyCount,uint64 postBefore,uint64 anchorEpoch,bytes32 anchorMix,bytes signature)",
                "0xa18e544ab03ad6ad9643bc83e41b692e1aa1e4b44f424ca6c6c26c55a659a7d2",
            ),
            (
                "ServingGrantOwn",
                "ServingGrantOwnBody(address account,uint64 authVersion,bytes32[] keys,bytes[] keyProofs,uint8 \
                 keyCount,uint64 postBefore,uint64 postBeforeSeconds)",
                "0xa7ad551b3e69e2c32736484ac9a4bb30a2138104c9312605046984582b332abb",
            ),
        ];
        for (primary, body, type_hash) in want {
            assert_eq!(r.encode_type(&format!("{primary}Body")), body, "{primary}");
            assert!(r.encode_type(primary).starts_with(&format!("{primary}(TxHeader header,{primary}Body body)")));
            assert_eq!(crate::hash::hex(&r.type_hash(primary)), type_hash, "{primary}");
        }
        let names = OPS.map(|c| r.op(c).unwrap().name);
        assert_eq!(names, ["PROVIDER_REGISTER", "PROVIDER_UPDATE", "SERVING_GRANT"]);
        assert_eq!(
            OPS.map(|c| r.primary_type(c, 1)),
            [Some("ProviderRegister"), Some("ProviderUpdate"), Some("ServingGrantPost")]
        );
        assert_eq!(r.variant_cases(code::SERVING_GRANT, 1), Some(&crate::schema::SERVING_GRANT_CASES[..]));
        // `ai_ops::case` numbers the same cases as the registry.
        use crate::ai_ops::case;
        assert_eq!(crate::schema::SERVING_GRANT_CASES.map(|(c, _)| c), [case::POST, case::OWN]);
        assert!(r.variant_cases(code::SERVING_GRANT, 2).is_none());
        assert!(r.variant_cases(code::PROVIDER_UPDATE, 1).is_none());
    }

    /// Rule version 12's change only adds the three to `wallet_signer_ops`:
    /// they take 1.29's wallet signers there, and the signed form's read of
    /// `account`'s policy, made from rule version 10, is priced. Twice
    /// changes nothing, and nothing else moves.
    #[test]
    fn rule_version_12_opens_the_three_to_wallet_signers() {
        let mut d = row();
        open_wallet_signers(&mut d);
        assert_eq!(d.wallet_signer_ops, OPS);
        let mut again = d.clone();
        open_wallet_signers(&mut again);
        assert_eq!(again, d);
        assert_eq!(Definition { wallet_signer_ops: vec![], ..d.clone() }, row());
        let mut r = Rules::ai_preview([8; 32]);
        assert!(signed_grant_reads_policy(&r) && !signed_grant_prices_policy_read(&r));
        r.define(&d);
        assert!(OPS.iter().all(|c| !one_wallet_key(*c, &r)) && signed_grant_prices_policy_read(&r));
    }

    /// The anchor's validity rule (6529 AI's page, item 12):
    /// randaoKeepMs at least maxGrantPostMs, 7 days, while the row's
    /// operations run, and not before.
    #[test]
    fn randao_keep_holds_a_signed_grants_anchor() {
        let why = "randaoKeepMs at least maxGrantPostMs while module 0x10 runs (1.17)";
        let r = Rules::ai_preview([8; 32]);
        assert!(r.faults().is_empty(), "{:?}", r.faults());
        assert_eq!(r.randao_keep_ms, crate::ai_ops::MAX_GRANT_POST_MS);
        let short = Rules { randao_keep_ms: crate::ai_ops::MAX_GRANT_POST_MS - 1, ..r.clone() };
        assert_eq!(short.faults(), [why]);
        let mut without = short.clone();
        without.define(before());
        assert!(!without.runs(code::SERVING_GRANT, 1));
        assert!(without.faults().is_empty(), "{:?}", without.faults());
    }

    /// The wallet's ChainServingGrant under 6529 AI's own domain, and a
    /// serving key's proof of possession: the vectors' registry domain,
    /// domain separator and type hash, the anchor after
    /// `keyCount`.
    #[test]
    fn the_wallets_grant_and_the_proof_digest() {
        use crate::ai_ops::{grant_domain_separator, grant_encode_type, registry_domain};
        use crate::hash::{hex, keccak256};
        assert_eq!(hex(&registry_domain()), "0x01f526c73688025024ae60ff78aaf44cb0b2a5e53dac8176aff293f02c3f3004");
        assert_eq!(
            hex(&grant_domain_separator()),
            "0x19415e644af0cf78d45472e8576773e374c10f390a7462d0566b267e50715eb9"
        );
        let et = grant_encode_type();
        assert_eq!(
            et,
            "ChainServingGrant(string purpose,address account,bytes32 networkId,uint64 authVersion,uint64 \
             postBefore,uint64 postBeforeSeconds,uint8 keyCount,uint64 anchorEpoch,bytes32 anchorMix,ServingKey[] \
             keys,bytes[] keyProofs)ServingKey(bytes pubkey)"
        );
        let type_hash = "0xf5023960ba58d1de9834bb3aa1349eff0eda699bf8e7f7ba48dbe18b31216f44";
        assert_eq!(hex(&keccak256(et.as_bytes())), type_hash);
        // No transaction type takes the wallet's names.
        let r = crate::schema::registry();
        assert!(r.fields("ChainServingGrant").is_none() && r.fields("ServingKey").is_none());
    }
}
