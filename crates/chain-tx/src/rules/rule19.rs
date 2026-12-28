//! Rule 19 devnet draft. Build on the full preceding rule, leaving the
//! first chain's definition, registry and switch index untouched.
use super::{joint_version, Rules, B32};
use crate::{network, params, pools, versions, wallet_delegates};

// Keep the former tag reserved in the uniqueness check. No profile sets this byte.
#[cfg(test)]
pub(crate) const RETIRED_TAG: u8 = 0x09;

pub(crate) fn keys() -> &'static [u16] {
    static KEYS: std::sync::OnceLock<Vec<u16>> = std::sync::OnceLock::new();
    KEYS.get_or_init(|| {
        let mut keys = params::registered_keys(18).to_vec();
        keys.extend(params::KEYS_POOLS);
        keys.extend(params::KEYS_NETWORK);
        keys.sort_unstable();
        assert!(keys.windows(2).all(|w| w[0] < w[1]), "duplicate draft schedule key");
        keys
    })
}

#[cfg(feature = "test-clock")]
pub(crate) fn display_keys() -> &'static [u16] {
    static KEYS: std::sync::OnceLock<Vec<u16>> = std::sync::OnceLock::new();
    KEYS.get_or_init(|| {
        let mut k = params::registered_keys(18).to_vec();
        k.extend([0x1040, 0x1041]);
        k.sort_unstable();
        assert!(k.windows(2).all(|w| w[0] < w[1]));
        k
    })
}

impl Rules {
    #[cfg(feature = "test-clock")]
    pub fn allowance_entry() -> Vec<params::Param> {
        vec![(0x0654, crate::r19_assets::MAX_ALLOWANCE_MS.to_be_bytes().to_vec())]
    }
    #[cfg(feature = "test-clock")]
    pub fn orders_entry() -> Vec<params::Param> {
        vec![(0x1027, vec![16])]
    }
    #[cfg(feature = "test-clock")]
    pub fn attestor_entry() -> Vec<params::Param> {
        vec![(0x1068, vec![16])]
    }
    pub(crate) fn direct_definition(net: &B32) -> versions::Definition {
        let mut d = versions::definition(18).unwrap().clone();
        let allowance = Self::allowance_net(net);
        if Self::set_net(net) {
            let code = crate::nft_rights::SET;
            assert!(!d.runs(code, 1));
            d.ops.push((code, 1));
            d.wallet_only_ops.push(code);
            return d;
        }
        assert!(allowance || Self::orders_net(net));
        let codes: &[u16] = if allowance { &[0x0906, 0x0907, 0x0908] } else { &[0x1420, 0x1421] };
        for &c in codes {
            assert!(!d.runs(c, 1));
            d.ops.push((c, 1));
            d.wallet_only_ops.push(c);
            if !allowance && !Self::orders3_net(net) {
                d.principal_zero_ops.push(c);
                d.principal_zero_only_ops.push(c);
            }
        }
        d
    }
    #[cfg(feature = "test-clock")]
    pub(crate) fn direct_shape(&self) -> bool {
        (Self::allowance_net(&self.network_id) || Self::orders_net(&self.network_id) || Self::set_net(&self.network_id))
            && (self.joint_version() == 19 || (self.joint_version() == 20 && Self::allowance2_net(&self.network_id)))
            && !self.rule_set.is_l()
            && self.rule_set.log_keys() == 0
            && versions::Definition::of(self) == Self::direct_definition(&self.network_id)
    }
    #[cfg(feature = "test-clock")]
    pub fn display_entry() -> Vec<params::Param> {
        vec![(0x1040, vec![8]), (0x1041, 157_680_000_000u64.to_be_bytes().to_vec())]
    }

    pub(crate) fn display_definition(version: u32, net: &B32) -> versions::Definition {
        use crate::nft_rights::{END, GRANT};
        assert!(matches!(joint_version(version), 19 | 20));
        let mut d = versions::definition(18).unwrap().clone();
        if Self::pool_book_net(net) {
            for c in [crate::ops::code::COLLECTION_CREATE, GRANT, END] {
                if joint_version(version) == 20 && c != END {
                    continue;
                }
                assert!(!d.runs(c, 2));
                d.ops.push((c, 2));
                if !d.wallet_only_ops.contains(&c) {
                    d.wallet_only_ops.push(c);
                }
                if c == END {
                    d.principal_zero_ops.push(c);
                }
            }
            return d;
        }
        if Self::identity_class_net(net) && joint_version(version) == 19 {
            let c = crate::ops::code::CLASS_ADD;
            assert!(!d.runs(c, 2));
            d.ops.push((c, 2));
        }
        let book = Self::book_net(net);
        for code in [GRANT, END] {
            if joint_version(version) == 20 && code == GRANT {
                continue;
            }
            assert!(!d.runs(code, 1));
            d.ops.push((code, 1));
            d.wallet_only_ops.push(code);
            if !book {
                d.principal_zero_ops.push(code);
                d.principal_zero_only_ops.push(code);
            }
        }
        d
    }

    #[cfg(feature = "test-clock")]
    pub(crate) fn display_shape(&self) -> bool {
        (Self::book_net(&self.network_id)
            || Self::pool_book_net(&self.network_id)
            || crate::nft_rights::narrow_domain(&self.network_id))
            && matches!(self.joint_version(), 19 | 20)
            && !self.rule_set.is_l()
            && self.rule_set.log_keys() == 0
            && versions::Definition::of(self) == Self::display_definition(self.version, &self.network_id)
    }

    /// The parameter delta used only by the rehearsal clock.
    pub fn draft_entry() -> Vec<params::Param> {
        let mut entry = network::entry_params();
        entry.extend(pools::entry_params());
        entry.sort_by_key(|(key, _)| *key);
        entry
    }

    /// Synthetic selectors compare the whole definition, including order,
    /// prices, key types, grants and wallet restrictions. Never infer a
    /// profile from a subset of operations.
    pub(super) fn draft_matches(&self, extended: bool) -> bool {
        #[cfg(feature = "test-clock")]
        if extended && crate::actions::agent_grants::profile(self).is_some() {
            return true;
        }
        if !matches!(self.joint_version(), 19 | 20) {
            return false;
        }
        let net = self.network_id;
        const HOLD02: B32 = [
            39, 173, 201, 225, 68, 234, 114, 176, 11, 24, 111, 215, 30, 67, 218, 109, 207, 67, 62, 224, 25, 123, 73,
            135, 191, 60, 188, 250, 17, 147, 4, 92,
        ];
        let fixture =
            matches!(net[0], 1 | 3 | 5 | 6 | 7 | 8 | 9 | 21 | 25 | 35 | 66 | 67 | 68 | 89 | 124) && net == [net[0]; 32];
        #[cfg(feature = "test-clock")]
        let index_trial = extended && net == crate::ai_payments::INDEX_NETWORK;
        #[cfg(not(feature = "test-clock"))]
        let index_trial = false;
        let writer = crate::nft_rights::writer_domain(&net);
        if writer && (!extended || self.joint_version() != 19 || self.max_work_classes != 16) {
            return false;
        }
        if crate::nft_rights::narrow_domain(&net)
            || Self::set_net(&net)
            || Self::pool_book_net(&net)
            || Self::book_net(&net)
        {
            return false;
        }
        let display = crate::nft_rights::display_domain(&net);
        if display && (!extended || self.joint_version() != 19) {
            return false;
        }
        let payment = crate::r19_bridge::delivery_domain(&net);
        if payment && (!extended || self.joint_version() != 19) {
            return false;
        }
        if !payment && !fixture && net != HOLD02 && !index_trial && !writer && !display {
            return false;
        }
        let currency = match self.joint_version() {
            19 => crate::ids::asset_fake6529(),
            20 => crate::ids::asset_6529(),
            _ => return false,
        };
        if self.currency_asset != currency {
            return false;
        }
        self.draft_definition_matches(extended)
    }

    /// The six extra keys are needed before applying the switch currency.
    /// Recognize only an exact definition over an unmodified V1 rule set.
    /// Admission additionally checks network and currency in draft_matches.
    pub(crate) fn draft_definition_matches(&self, extended: bool) -> bool {
        if self.rule_set.is_l() || self.rule_set.log_keys() != 0 || !matches!(self.joint_version(), 19 | 20) {
            return false;
        }
        use std::sync::OnceLock;
        static BASE: OnceLock<versions::Definition> = OnceLock::new();
        static FULL: OnceLock<versions::Definition> = OnceLock::new();
        let expected = (if extended { &FULL } else { &BASE }).get_or_init(|| {
            let prior = versions::definition(18).expect("carried row 18").clone();
            Self::draft_over(prior, extended)
        });
        if extended && crate::nft_rights::writer_domain(&self.network_id) {
            let mut definition = expected.clone();
            Self::allow_declaration(&mut definition);
            return versions::Definition::of(self) == definition;
        }
        if extended && crate::r19_bridge::delivery_domain(&self.network_id) {
            let mut d = expected.clone();
            Self::allow_delivery(&mut d);
            return versions::Definition::of(self) == d;
        }
        &versions::Definition::of(self) == expected
    }

    /// The new definition for the local clock. Preserve all parameters and
    /// anchors carried forward by the schedule.
    pub(crate) fn draft_definition(&self, extended: bool) -> versions::Definition {
        assert!(!self.rule_set.is_l());
        let mut d = Self::draft_over(versions::Definition::of(self), extended);
        if extended && crate::nft_rights::writer_domain(&self.network_id) {
            Self::allow_declaration(&mut d);
        }
        if extended && crate::r19_bridge::delivery_domain(&self.network_id) {
            Self::allow_delivery(&mut d);
        }
        d
    }
    fn allow_delivery(d: &mut versions::Definition) {
        let code = crate::r19_bridge::REFUND;
        assert!(d.runs(code, 1) && !d.runs(code, 2));
        d.ops.push((code, 2));
        d.ops.sort_unstable();
    }
    fn allow_declaration(d: &mut versions::Definition) {
        let code = crate::ops::code::CLASS_ADD;
        assert!(d.runs(code, 1) && !d.runs(code, 2));
        d.ops.push((code, 2));
        d.ops.sort_unstable();
    }

    fn draft_over(mut d: versions::Definition, extended: bool) -> versions::Definition {
        pools::open(&mut d);
        wallet_delegates::open(&mut d);
        network::open(&mut d);
        crate::curation::open_posts(&mut d);
        if extended {
            crate::devnet::extend_definition(&mut d);
        }
        d
    }

    /// Rehearse the combined draft with the approvals contract still unset.
    pub fn rule19_preview(network_id: B32) -> Rules {
        crate::schedule::draft_preview(network_id, false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule19_preview_fits_the_system_day_and_commit_budgets() {
        let r = Rules::rule19_preview([7; 32]);
        // Use the full rules. The short-clock harness skips both budgets.
        assert_eq!(r.faults(), Vec::<String>::new());
        assert_eq!(r.entry_floor_faults(), Vec::<String>::new());
        let worst = r.worst_system_day().0;
        let budget = r.system_day_budget();
        assert!(worst * 10 <= budget * 7, "{worst} of {budget}");
        assert!(r.commit_rule_holds(), "{} ns", r.system_commit_ns());
    }

    #[test]
    fn rule19_key_faults_follow_the_reference_order() {
        let mut r = Rules::rule19_preview([7; 32]);
        r.min_liquidity = 0;
        r.network_slow_den = 0;
        r.network_delay_ms = r.max_proposal_ms;
        r.network_propose_bps = 0;
        assert_eq!(
            r.faults(),
            [
                "minLiquidity from 1 to 1,000,000",
                "networkSlowDen non-zero",
                "slow share from 1/2 to 2/3",
                "networkDelayMs from 7 days, below maxProposalMs",
                "networkProposeBps from 1 to 1,000",
            ]
        );
    }

    #[test]
    fn rule19_preview_keeps_rule_18_and_isolates_the_draft() {
        let before = versions::definition(18).unwrap();
        let switch = versions::definition(super::super::FIRST_CHAIN_SWITCH_RULE_VERSION).unwrap();
        let r = Rules::rule19_preview([7; 32]);
        assert_eq!(r.version, 19);
        assert_eq!(switch, versions::definition(20).unwrap());
        assert!(switch.ops.starts_with(&versions::definition(19).unwrap().ops));
        assert_ne!(switch, before);
        let mut next = r.clone();
        next.version = crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
        next.currency_asset = crate::ids::asset_6529();
        assert!(r.private_base_19() && next.private_base_19());
        assert!(r.bridge() && r.curation() && r.private_groups() && r.eth_approvals());
        assert!(r.pools() && r.wallet_delegates());
        assert!(!wallet_delegates::signs(&r));
        assert_eq!(r.faults(), Vec::<String>::new());
        for &op in &before.ops {
            assert!(r.runs(op.0, op.1));
        }
        for key in params::registered_keys(18) {
            assert!(r.registered().contains(key));
        }
        for op in pools::OPS.into_iter().chain(wallet_delegates::OPS) {
            assert!(r.runs(op, 1));
            assert!(!before.runs(op, 1) && switch.runs(op, 1) && next.runs(op, 1));
        }
        let post = crate::ops::code::CURATION_POST_SET;
        assert!(r.runs(post, 1));
        assert!(!before.runs(post, 1) && switch.runs(post, 1) && next.runs(post, 1));
        assert!(r.network());
        for (op, version) in network::OPS {
            assert!(r.runs(op, version));
            // CREATE version 2 already carries other proposal actions on Rule 18.
            let shared = op == crate::ops::code::PROPOSAL_CREATE;
            assert_eq!(before.runs(op, version), shared);
            assert!(switch.runs(op, version));
            assert!(next.runs(op, version));
        }
        assert!(!r.runs(network::PAIR.0, network::PAIR.1), "Main Stage is a nested action");
        assert!(!switch.runs(network::PAIR.0, network::PAIR.1));
        for op in crate::champion_keys::OPS {
            assert!(!r.runs(op, 1));
            assert!(!before.runs(op, 1) && switch.runs(op, 1));
        }
    }

    #[test]
    fn rule19_main_stage_action_is_distinct_from_the_existing_create_form() {
        use crate::codes::{self, Reject};
        use crate::envelope::SignedTx;
        use crate::header::TxHeader;
        use crate::ops::Op;
        let rules = Rules::rule19_preview([7; 32]);
        let op = Op::NetworkCreate(network::NetworkCreate {
            account: network::account(),
            expires_at: 12_345,
            action: network::NetworkAction::main_stage([3; 32]),
            creator_indices: vec![1],
        });
        let tx = SignedTx {
            network_id: rules.network_id,
            header: TxHeader::default(),
            op_type: op.code(),
            op_version: op.version(),
            body: op.to_value(),
            signatures: vec![],
        };
        let raw = tx.encode().unwrap();
        assert_eq!(SignedTx::decode_admitted(&raw, &rules).unwrap(), tx);
        for version in [18, 19, super::super::FIRST_CHAIN_SWITCH_RULE_VERSION] {
            let mut old = Rules::v1(rules.network_id);
            old.version = version;
            old.define(versions::definition(version).unwrap());
            // Row 18 reads the variant. A later row without its joint
            // parameters fails earlier, before any action is interpreted.
            let want = if version == 18 {
                Reject::field(codes::BAD_ENUM, 3, 0)
            } else {
                assert!(!old.joint_19() && !old.accepts_op(tx.op_type, tx.op_version));
                Reject::new(codes::UNKNOWN_VERSION)
            };
            assert_eq!(SignedTx::decode_admitted(&raw, &old), Err(want));
        }
        let mut next = rules;
        next.version = crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
        next.currency_asset = crate::ids::asset_6529();
        assert!(next.private_base_19());
        assert_eq!(SignedTx::decode_admitted(&raw, &next), Ok(tx));
    }
}

#[cfg(test)]
mod preview_parity {
    use super::*;

    #[test]
    fn qa24_prior_fixture_and_switch_are_distinct() {
        let net = [7; 32];
        let mut r = Rules::v1(net);
        for v in 1..=18 {
            r.version = v;
            r.define(versions::definition(v).expect("preceding rule"));
            if let Some(p) = versions::entry_params(v) {
                r.apply_params(&p).expect("preceding entry");
            }
        }
        r.eth_start = crate::schedule::TEST_ETH_START;
        r.version = 19;
        let mut ordinary = r.clone();
        ordinary.currency_asset = crate::ids::asset_6529();
        ordinary.version = crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
        ordinary.define(versions::definition(crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION).expect("switch"));
        assert_ne!(versions::definition(18), versions::definition(19));
        assert_ne!(versions::definition(20), versions::definition(19));
        assert!(!ordinary.joint_19());
        assert!(!ordinary.private_full_19() && !ordinary.private_base_19());
        assert!(!ordinary.accepts_op(0x1404, 1));

        assert_eq!(r.rule_set, ordinary.rule_set);
        let mut d = versions::Definition::of(&r);
        pools::open(&mut d);
        wallet_delegates::open(&mut d);
        network::open(&mut d);
        crate::curation::open_posts(&mut d);
        r.define(&d);
        let mut fields = network::entry_params();
        fields.extend(pools::entry_params());
        fields.sort_by_key(|(key, _)| *key);
        assert_eq!(fields.len(), 6);
        r.apply_params(&fields).expect("draft entry");
        assert_eq!(Rules::rule19_preview(net), r);
        assert!(r.private_base_19() && !r.private_full_19());

        let mut d = versions::Definition::of(&r);
        crate::devnet::extend_definition(&mut d);
        r.define(&d);
        assert_eq!(Rules::rule19_devnet(net), r);
        assert_eq!(r.rule_set, ordinary.rule_set);
        assert_eq!(r.rule_set.log_keys(), 0);
        assert_eq!(r.price_table, ordinary.price_table);
        assert!(crate::ai_payments::preview(&r));
        let mut wrong = r.clone();
        wrong.network_id = crate::ids::NETWORK_ID_CHAIN_1;
        assert!(!crate::ai_payments::preview(&wrong));
        assert!(!wrong.accepts_op(0x1501, 1));
        assert!(!r.private_base_19() && r.private_full_19());
        r.version = crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
        assert!(!r.private_full_19());
        r.currency_asset = crate::ids::asset_6529();
        assert!(r.private_full_19());
        assert!(!r.private_base_19());
    }
}
