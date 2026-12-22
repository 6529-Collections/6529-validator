//! A transfer's fee figures at the next slot's base fees: what `GET /chain`
//! shows in `fees` and what a transfer draft carries, from one function, so
//! the figure the page shows and the one the wallet signs never differ.

use chain_econ::fees::{FeeRules, Payer, TxTerms, KIND_BYTES, KIND_RU};
use chain_tx::header::{SigEntry, ROLE_SIGNER};
use chain_tx::ops::{BalanceTransfer, Op, RECIPIENT_ADDRESS};
use chain_tx::rules::Rules;
use chain_tx::work::{admission_op_work, handler_bound_bytes_under, sig_work, ENVELOPE_STATE_BYTES};
use node_api::chain::{transfer_most, Amount, BaseFee, Fees, ResourceKind, SponsoredTransferFees};

/// A BALANCE_TRANSFER's size as signed: principal zero, one secp256k1
/// signature, no memo (CHAIN-SPEC 1.3).
pub const TRANSFER_BYTES: u64 = 342;

/// The wallet's key type, secp256k1 (5.4's `sigWork`).
const SECP256K1: u8 = 1;

/// A transfer's figures under one rule set and base fees.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransferFees {
    /// The `maxWork` a draft carries: step 9's bound for a transfer, its
    /// admission opWork, one signature, and the state the envelope and a
    /// fresh recipient may add (5.4).
    pub max_work: u64,
    /// What a transfer between two addresses both used before is expected
    /// to pay: its bytes and its work less the new state. A sender's first
    /// transfer, or one to an address never credited, pays more, never
    /// more than `worst`.
    pub estimate: u128,
    /// 6.3's worst case: all of `max_work` and all of the bytes, as
    /// chain-econ's `Fee::worst` gives it.
    pub worst: u128,
    /// A draft's `maxFee`: node-api's [`transfer_most`] of `worst`, or the
    /// worst case [`FULL_BLOCKS`] full blocks give under these rules when
    /// that is more.
    pub most: u128,
}

/// The base fees of `fee_rules`' resources when no block has set them:
/// each resource's floor (6.2).
pub fn floors(fee_rules: &FeeRules) -> Vec<(u8, u128)> {
    fee_rules.resources().iter().map(|(id, r)| (*id, r.min_base_fee)).collect()
}

/// A transfer's figures under `rules` at `base_fees`; `None` when the rule
/// set has no fee resources for TXS or doesn't run BALANCE_TRANSFER.
pub fn transfer_fees(rules: &Rules, fee_rules: &FeeRules, base_fees: &[(u8, u128)]) -> Option<TransferFees> {
    transfer_fees_as(rules, fee_rules, base_fees, SECP256K1)
}

/// [`transfer_fees`] in fee mode `fee_mode` (P61 "Fee sponsors: rule
/// version 11"): mode 1 adds the sponsor's work to the work used and its
/// work and state to `max_work`, as step 9's bound does; mode 3 adds
/// nothing. A sponsor pays as an address account does (6.3).
pub fn transfer_fees_in(
    rules: &Rules,
    fee_rules: &FeeRules,
    base_fees: &[(u8, u128)],
    fee_mode: u8,
) -> Option<TransferFees> {
    transfer_fees_with(rules, fee_rules, base_fees, SECP256K1, fee_mode)
}

/// A transfer's bytes when its wallet signs with `key_type`: TRANSFER_BYTES
/// with keyType 1's 65-byte signature; a 64-byte signature and a proof for
/// keyType 5 (the key, 33 bytes) and 6 (a passkey's stand-in, the API
/// draft's `WEBAUTHN_DRAFT_PROOF`). `None` for a key type no wallet has.
pub fn transfer_bytes(key_type: u8) -> Option<u64> {
    let proof = match key_type {
        SECP256K1 => return Some(TRANSFER_BYTES),
        5 => 33,
        6 => crate::api_mode::draft::WEBAUTHN_DRAFT_PROOF as u64,
        _ => return None,
    };
    Some(TRANSFER_BYTES - 65 + 64 + proof)
}

/// `transfer_fees` for a wallet that signs with `key_type` (1, 5 or 6):
/// its signature's sigWork and its bytes ([`transfer_bytes`]).
pub fn transfer_fees_as(
    rules: &Rules,
    fee_rules: &FeeRules,
    base_fees: &[(u8, u128)],
    key_type: u8,
) -> Option<TransferFees> {
    transfer_fees_with(rules, fee_rules, base_fees, key_type, 3)
}

/// A transfer's figures for a wallet that signs with `key_type`
/// ([`transfer_fees_as`]) in fee mode `fee_mode` ([`transfer_fees_in`]).
pub fn transfer_fees_with(
    rules: &Rules,
    fee_rules: &FeeRules,
    base_fees: &[(u8, u128)],
    key_type: u8,
    fee_mode: u8,
) -> Option<TransferFees> {
    let bytes = transfer_bytes(key_type)?;
    let op = Op::BalanceTransfer(BalanceTransfer {
        asset_id: rules.currency_asset,
        amount: 0,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: [0; 32],
        memo: [0; 32],
    });
    let sponsor_work = chain_exec::fees::sponsor::work(fee_mode, rules);
    // What step 9's bound adds past the charge: sponsorState and, from rule
    // version 12 (P61 1.34), mode 2's read of the
    // sponsor's AccountPolicy at the present price less the absent one
    // charged, 1,300.
    let bound_past_charge = chain_exec::fees::sponsor::bound(fee_mode, rules).checked_sub(sponsor_work)?;
    let used = admission_op_work(&op, rules)?.checked_add(sig_work(key_type)?)?.checked_add(sponsor_work)?;
    let state = ENVELOPE_STATE_BYTES
        .checked_add(handler_bound_bytes_under(&op, rules))?
        .checked_mul(u64::from(rules.state_ru_per_byte))?
        .checked_add(bound_past_charge)?;
    let max_work = used.checked_add(state)?;
    let worst_under = |fees: &[(u8, u128)], work: u64| {
        fee_rules
            .fee(fees, TxTerms::new(bytes, work, u128::MAX, 0), Payer::AddressAccount, u128::MAX, None)
            .ok()
            .map(|f| f.worst())
    };
    let worst = worst_under(base_fees, max_work)?;
    let estimate = worst_under(base_fees, used)?;
    // node-api's 2.25 covers FULL_BLOCKS at the largest rise the rule sets
    // so far allow, an eighth a block. A rule set that lets a full block
    // raise a base fee by more gets the worst case those blocks give under
    // it, so the limit lasts as long whatever the rules.
    let after = after_full_blocks(fee_rules, base_fees, FULL_BLOCKS).and_then(|b| worst_under(&b, max_work));
    let most = transfer_most(Amount(worst)).0.max(after.unwrap_or(0));
    Some(TransferFees { max_work, estimate, worst, most })
}

/// A transfer's figures in fee mode 1, an allowance paying the fee, when
/// `rules` takes that mode from a wallet alone (`pre_identity_fee_modes`,
/// as Send's drafts are signed); `None` before.
pub fn sponsored_transfer_fees(rules: &Rules, fee_rules: &FeeRules, base_fees: &[(u8, u128)]) -> Option<TransferFees> {
    if !rules.pre_identity_fee_modes.contains(&1) {
        return None;
    }
    transfer_fees_in(rules, fee_rules, base_fees, 1)
}

/// A CHAMPION_LIST's figures (rule version 18; the draft's "Fee and
/// tip", lines 28504-28533), as its node signs them
/// under a session key of the identity p, with no sponsor: one `maxFee`
/// for both TXS resources, priced on the transaction's length and its
/// `maxWork`, and a tip.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ListFees {
    /// The fee's cap: the transaction's bytes at the bytes' base fee
    /// [`LIST_FULL_BLOCKS`] full blocks give, and `max_work` at the RU's
    /// with the tip.
    pub max_fee: u128,
    /// Step 9's bound for the list at p, the least `maxWork` it admits.
    pub max_work: u64,
    /// The tip on each RU used: a tenth of the next slot's RU base fee, or
    /// for a new version what beats the last.
    pub tip_per_ru: u128,
}

/// A session key's key type, Ed25519 (5.4's `sigWork`, 20,000).
const SESSION_KEY: u8 = 2;

/// A list's first version's figures, for a session key of p to sign with
/// no sponsor (a fee mode other than 1 or 2; these figures leave out a
/// sponsor's terms), at the next slot's base fees `base_fees`, for
/// `bytes`, the signed transaction's TXS length, signatures included, and
/// its operation `op`, as the spec's first form gives them: with `b2` the
/// RU base fee, `tipPerRU = floor(b2 / 10)` and `maxFee = bytes x b1(30) +
/// maxWork x (b2(30) + tipPerRU)`.
///
/// `None` when p holds an AccountPolicy record (`has_policy`): while a
/// policy is in force, step 9 refuses a session key's tip above 0 (1.9's
/// tip rule, 0x0213 TIP_NEEDS_MONEY), and a list always tips, so p's node
/// sends none and the next listers send its turns' records. `None` too for
/// an operation that isn't a list or that the rule set doesn't price, for
/// a rule set without TXS's bytes and RU resources, and past u128.
pub fn champion_list_fees(
    rules: &Rules,
    fee_rules: &FeeRules,
    base_fees: &[(u8, u128)],
    bytes: u64,
    op: &Op,
    has_policy: bool,
) -> Option<ListFees> {
    if has_policy {
        return None;
    }
    let (_, b2) = fee_rules.txs_base_fees(base_fees).ok()?;
    let tip_per_ru = b2 / 10;
    let max_work = list_max_work(rules, op)?;
    let max_fee = list_max_fee(fee_rules, base_fees, bytes, max_work, tip_per_ru)?;
    Some(ListFees { max_fee, max_work, tip_per_ru })
}

/// A new version's figures, on a nonce whose last version had `last`, at
/// the base fees then, as the spec's second form gives them: `tipPerRU =
/// max(floor(b2 / 10), last.tipPerRU + ceil(b2 / 10), ceil(11 x
/// last.tipPerRU / 10))` and `maxFee = max(bytes x b1(30) + maxWork x
/// (b2(30) + tipPerRU), ceil(11 x last.maxFee / 10))`. With `b2` above 0,
/// as every rule set's floor is, it beats the last at `b2` in every pool
/// that still holds it (6.5's `beats`, chain-tx's `mempool::Version`):
/// `tipPerRU` rises by at least `ceil(b2 / 10)` and 10%, and `maxFee` by
/// at least 10%. The signer, `bytes` and `None` are as
/// [`champion_list_fees`] has them: `None` when p holds an AccountPolicy
/// record too.
pub fn champion_list_new_version(
    rules: &Rules,
    fee_rules: &FeeRules,
    base_fees: &[(u8, u128)],
    bytes: u64,
    op: &Op,
    has_policy: bool,
    last: &ListFees,
) -> Option<ListFees> {
    if has_policy {
        return None;
    }
    let (_, b2) = fee_rules.txs_base_fees(base_fees).ok()?;
    let tip_per_ru = (b2 / 10).max(last.tip_per_ru.checked_add(b2.div_ceil(10))?).max(a_tenth_up(last.tip_per_ru)?);
    let max_work = list_max_work(rules, op)?;
    let max_fee = list_max_fee(fee_rules, base_fees, bytes, max_work, tip_per_ru)?.max(a_tenth_up(last.max_fee)?);
    Some(ListFees { max_fee, max_work, tip_per_ru })
}

/// A session key's list's `maxWork` at p: step 9's bound for it
/// (chain-exec's `tx::least_of`), chain-tx's for one Ed25519 signature at
/// a principal with no AccountPolicy record (one with a record sends no
/// list), and the list's new state at the maxRosterKeys in force. Every
/// other term step 9 adds is 0 for it: a session key is no wallet signer
/// and takes no part in co-signing, a list with no sponsor has no
/// sponsor's terms, and p is no champion, whose node signs with its
/// wallet. `None` for an operation that isn't a list or that the rule set
/// doesn't price.
fn list_max_work(rules: &Rules, op: &Op) -> Option<u64> {
    if !matches!(op, Op::ChampionList(_)) {
        return None;
    }
    let sigs = [SigEntry { role: ROLE_SIGNER, key_type: SESSION_KEY, sig: Vec::new(), proof: Vec::new() }];
    let stored = chain_tx::work::Stored::most(rules);
    let bound = chain_tx::work::admission_bound_for(op, false, &sigs, rules, false, &stored)?;
    bound.checked_add(chain_tx::work::champions::admission_state(op, rules))
}

/// `bytes x b1(30) + max_work x (b2(30) + tip_per_ru)` in checked u128:
/// `b1(30)` and `b2(30)` are the base fees [`LIST_FULL_BLOCKS`] full
/// blocks in a row give from `base_fees`, each resource at its
/// `maxPerBlock` one slot after its parent, 6.2's update 30 times, as the
/// spec's `up`.
fn list_max_fee(
    fee_rules: &FeeRules,
    base_fees: &[(u8, u128)],
    bytes: u64,
    max_work: u64,
    tip_per_ru: u128,
) -> Option<u128> {
    let after = after_full_blocks(fee_rules, base_fees, LIST_FULL_BLOCKS)?;
    let (b1, b2) = fee_rules.txs_base_fees(&after).ok()?;
    let ru = u128::from(max_work).checked_mul(b2.checked_add(tip_per_ru)?)?;
    u128::from(bytes).checked_mul(b1)?.checked_add(ru)
}

/// `ceil(11 x x / 10)`, a tenth more, rounded up; `None` past u128.
fn a_tenth_up(x: u128) -> Option<u128> {
    x.checked_mul(11).map(|y| y.div_ceil(10))
}

/// How many full blocks in a row a draft's `maxFee` lasts before a pool
/// drops the transfer for a worst case past it (6.5).
pub const FULL_BLOCKS: u32 = 6;

/// How many full blocks in a row a list's `maxFee` lasts: a turn's 30
/// slots (the draft's "Fee and tip").
pub const LIST_FULL_BLOCKS: u32 = 30;

/// The base fees after `n` full blocks in a row from `base_fees`: each
/// resource at its `maxPerBlock`, one slot after its parent (6.2), as
/// chain-econ's `next_base_fee` moves it. A fee of a resource the rules
/// lack stays as it is. `None` when a resource refuses, which no base fee
/// at or below the supply cap does.
fn after_full_blocks(fee_rules: &FeeRules, base_fees: &[(u8, u128)], n: u32) -> Option<Vec<(u8, u128)>> {
    let mut fees = base_fees.to_vec();
    for _ in 0..n {
        for (id, b) in fees.iter_mut() {
            if let Some((_, r)) = fee_rules.resources().iter().find(|(i, _)| i == id) {
                *b = r.next_base_fee(*id, *b, r.max_per_block, 1).ok()?;
            }
        }
    }
    Some(fees)
}

/// `GET /chain`'s `fees`: each resource's base fee and the transfer's
/// figures, and a fee-mode-1 transfer's (`sponsored`) when the rule set
/// takes that mode. With no figures (a rule set without fees) they are 0.
pub fn fees_view(
    fee_rules: &FeeRules,
    base_fees: &[(u8, u128)],
    transfer: Option<TransferFees>,
    sponsored: Option<TransferFees>,
) -> Fees {
    let kind_of = |id: u8| fee_rules.resources().iter().find(|(i, _)| *i == id).map(|(_, r)| r.kind);
    let base = base_fees
        .iter()
        .filter_map(|(id, per_unit)| {
            let kind = match kind_of(*id)? {
                KIND_BYTES => ResourceKind::Bytes,
                KIND_RU => ResourceKind::Ru,
                _ => return None,
            };
            Some(BaseFee { resource: *id, kind, per_unit: Amount(*per_unit) })
        })
        .collect();
    let t = transfer.unwrap_or(TransferFees { max_work: 0, estimate: 0, worst: 0, most: 0 });
    Fees {
        base,
        transfer_estimate: Amount(t.estimate),
        transfer_max_work: t.max_work,
        transfer_most: Amount(t.most),
        transfer_sponsored: sponsored.map(|s| SponsoredTransferFees { max_work: s.max_work, most: Amount(s.most) }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chain_econ::fees::FeeResource;
    use chain_node::read::fee_rules_of;

    /// Rule version 1 at the floors gives API-SAMPLES' figures (P61 1.3 and
    /// 5.4): 185,300 RU of `maxWork`, an estimate of
    /// 0.2872, a worst case of 0.3512 and a `maxFee` of 0.7902.
    #[test]
    fn rule_version_1_at_the_floors_gives_the_samples_figures() {
        let rules = Rules::v1(chain_tx::ids::NETWORK_ID_VALIDATOR_2);
        let fr = fee_rules_of(&rules).expect("rule version 1's fee rules");
        let t = transfer_fees(&rules, &fr, &floors(&fr)).expect("a transfer's figures");
        assert_eq!(t.max_work, 185_300);
        assert_eq!(t.estimate, 287_200_000_000_000_000);
        assert_eq!(t.worst, 351_200_000_000_000_000);
        assert_eq!(t.most, 790_200_000_000_000_000);
        let v = fees_view(&fr, &floors(&fr), Some(t), None);
        assert_eq!(
            v.base,
            vec![
                BaseFee { resource: 1, kind: ResourceKind::Bytes, per_unit: Amount(160_000_000_000_000) },
                BaseFee { resource: 2, kind: ResourceKind::Ru, per_unit: Amount(1_600_000_000_000) },
            ]
        );
        assert_eq!((v.transfer_max_work, v.transfer_most.0), (185_300, 790_200_000_000_000_000));
    }

    /// A draft's `maxFee` lasts six full blocks in a row and not seven:
    /// each full block, every resource at its `maxPerBlock` one slot after
    /// its parent, moves each base fee by 6.2's rule (chain-econ's
    /// `next_base_fee`), and after six the transfer's worst case is still
    /// within the `maxFee` signed before them. At the floors and well
    /// above them. A pool drops a transfer once its worst case passes its
    /// `maxFee` (6.5).
    #[test]
    fn a_drafts_max_fee_lasts_six_full_blocks() {
        let rules = Rules::v1(chain_tx::ids::NETWORK_ID_VALIDATOR_2);
        let fr = fee_rules_of(&rules).expect("rule version 1's fee rules");
        let full = |fees: &[(u8, u128)]| -> Vec<(u8, u128)> {
            fees.iter()
                .map(|(id, b)| {
                    let r = &fr.resources().iter().find(|(i, _)| i == id).expect("a resource").1;
                    (*id, r.next_base_fee(*id, *b, r.max_per_block, 1).expect("a base fee"))
                })
                .collect()
        };
        let worst = |fees: &[(u8, u128)]| transfer_fees(&rules, &fr, fees).expect("a transfer's figures").worst;
        let high: Vec<(u8, u128)> = floors(&fr).into_iter().map(|(i, b)| (i, b * 1_000)).collect();
        for start in [floors(&fr), high] {
            let signed = transfer_fees(&rules, &fr, &start).expect("a transfer's figures").most;
            let mut fees = start;
            for n in 1..=6 {
                fees = full(&fees);
                assert!(worst(&fees) <= signed, "after {n} full blocks");
            }
            assert!(worst(&full(&fees)) > signed, "not after seven");
        }
    }

    /// Under a rule set whose full block raises a base fee by more than an
    /// eighth (here a quarter, `changeDenominator` 4), 2.25 times the worst
    /// case wouldn't last six full blocks: the limit is then the worst case
    /// six full blocks give under those rules, and the seventh passes it.
    #[test]
    fn a_faster_fee_rise_gets_a_limit_that_still_lasts_six_full_blocks() {
        let rules = Rules::v1(chain_tx::ids::NETWORK_ID_VALIDATOR_2);
        let v1 = fee_rules_of(&rules).expect("rule version 1's fee rules");
        let quarter = FeeRules::new(
            v1.resources().iter().map(|(id, r)| (*id, FeeResource { change_denominator: 4, ..*r })).collect(),
        )
        .expect("fee rules");
        let start = floors(&quarter);
        let t = transfer_fees(&rules, &quarter, &start).expect("a transfer's figures");
        assert!(t.most > transfer_most(Amount(t.worst)).0, "above 2.25 x the worst");
        let worst = |n: u32| {
            let b = after_full_blocks(&quarter, &start, n).expect("base fees");
            transfer_fees(&rules, &quarter, &b).expect("a transfer's figures").worst
        };
        assert_eq!(worst(FULL_BLOCKS), t.most, "exactly six full blocks' worst case");
        assert!(worst(FULL_BLOCKS + 1) > t.most);
        // At rule version 1's eighth, 2.25 x the worst stands.
        let t1 = transfer_fees(&rules, &v1, &floors(&v1)).expect("a transfer's figures");
        assert_eq!(t1.most, transfer_most(Amount(t1.worst)).0);
    }

    /// The figures follow the base fees: twice the base fees, twice each.
    #[test]
    fn the_figures_follow_the_base_fees() {
        let rules = Rules::v1(chain_tx::ids::NETWORK_ID_VALIDATOR_2);
        let fr = fee_rules_of(&rules).expect("rule version 1's fee rules");
        let twice: Vec<(u8, u128)> = floors(&fr).into_iter().map(|(i, b)| (i, b * 2)).collect();
        let t = transfer_fees(&rules, &fr, &twice).expect("a transfer's figures");
        assert_eq!((t.estimate, t.worst), (2 * 287_200_000_000_000_000, 2 * 351_200_000_000_000_000));
        assert!(t.most >= t.worst && t.worst >= t.estimate);
    }

    /// Under held transfers (P61, rule version 11) a draft is an address
    /// account's transfer signed for the version in force, whose credit may
    /// be held: its `maxWork` is step 9's 224,600, not rule version 7's
    /// 185,300, 39,300 more (24,600 of opWork and 294 more state bytes at
    /// 50), so Send's check and its fee figures follow the rules at the
    /// head, and the rise is in `worst` and `most`.
    #[test]
    fn under_held_transfers_a_drafts_max_work_counts_the_held_credit() {
        let r7 = Rules::row7_preview([0; 32]);
        let r11 = Rules { version: 11, ..chain_tx::held_transfers::opened(r7.clone(), 11) };
        let fr = fee_rules_of(&r11).expect("fee rules");
        let (t7, t11) = (
            transfer_fees(&r7, &fr, &floors(&fr)).expect("rule version 7's figures"),
            transfer_fees(&r11, &fr, &floors(&fr)).expect("rule version 11's figures"),
        );
        assert_eq!((t7.max_work, t11.max_work), (185_300, 224_600));
        assert!(t11.estimate > t7.estimate && t11.worst > t7.worst && t11.most > t7.most);
    }

    /// Rule version 18's test rule set: the champions' preview with
    /// champion key creation opened over it, at today's 13,796 roster keys
    /// and 50 RU a byte.
    fn list_rules() -> Rules {
        chain_tx::champion_keys::opened(Rules::champions_preview(chain_tx::ids::NETWORK_ID_VALIDATOR_2))
    }

    /// A CHAMPION_LIST; its figures don't read its body.
    fn list_op() -> Op {
        Op::ChampionList(Box::<chain_tx::champion_keys::ChampionList>::default())
    }

    /// Rule version 5's fee resources (P61 3.2; the owner, 21 November):
    /// rule version 1's, each floor 100 times lower, 1.6e12 a byte and
    /// 1.6e10 an RU, the floors the spec's list figures are at.
    fn rule_v5_fees() -> FeeRules {
        let v1 = fee_rules_of(&Rules::v1(chain_tx::ids::NETWORK_ID_VALIDATOR_2)).expect("rule version 1's fee rules");
        let lower = |r: &FeeResource| FeeResource { min_base_fee: r.min_base_fee / 100, ..*r };
        FeeRules::new(v1.resources().iter().map(|(id, r)| (*id, lower(r))).collect()).expect("fee rules")
    }

    /// A list's figures are the spec's formula: `b1(30)` and `b2(30)` are
    /// 6.2's `up` applied 30 times, written out here from each resource's
    /// maxPerBlock, targetPerSlot and changeDenominator; `tipPerRU` is
    /// `floor(b2 / 10)`; `maxFee` is `len x b1(30) + maxWork x (b2(30) +
    /// tipPerRU)`. At the floors and far above them. At the spec's example,
    /// the floors, 540 bytes and a wallet's least maxWork with no policy
    /// record, 255,850, that is about 0.023 $fake6529 for the bytes, 0.140
    /// for the RU and 0.0004 for the tip, about 0.16 in all.
    #[test]
    fn a_lists_figures_are_the_specs_formula() {
        let (rules, fr) = (list_rules(), rule_v5_fees());
        assert_eq!(floors(&fr), vec![(1, 1_600_000_000_000), (2, 16_000_000_000)]);
        let up = |id: u8, b: u128| {
            let r = &fr.resources().iter().find(|(i, _)| *i == id).expect("a resource").1;
            let (u, t) = (u128::from(r.max_per_block), u128::from(r.target_per_slot));
            (b + (b * (u - t) / (t * u128::from(r.change_denominator))).max(1)).min(21 * 10u128.pow(27))
        };
        let thirty = |id: u8, b: u128| (0..30).fold(b, |b, _| up(id, b));
        let high: Vec<(u8, u128)> = floors(&fr).into_iter().map(|(i, b)| (i, b * 1_000)).collect();
        for start in [floors(&fr), high] {
            let (b1, b2) = (start[0].1, start[1].1);
            let f = champion_list_fees(&rules, &fr, &start, 540, &list_op(), false).expect("figures");
            assert_eq!(f.tip_per_ru, b2 / 10);
            assert_eq!(f.max_fee, 540 * thirty(1, b1) + u128::from(f.max_work) * (thirty(2, b2) + b2 / 10));
        }
        let at = floors(&fr);
        let (bytes, ru) = (540 * thirty(1, at[0].1), 255_850 * thirty(2, at[1].1));
        let tip = 255_850 * (at[1].1 / 10);
        assert_eq!(list_max_fee(&fr, &at, 540, 255_850, at[1].1 / 10), Some(bytes + ru + tip));
        let thousandths = |x: u128| (x + 500_000_000_000_000) / 1_000_000_000_000_000;
        assert_eq!((thousandths(bytes), thousandths(ru)), (23, 140), "0.023 and 0.140");
        assert_eq!((tip + 50_000_000_000_000) / 100_000_000_000_000, 4, "0.0004");
        assert_eq!((bytes + ru + tip + 5_000_000_000_000_000) / 10_000_000_000_000_000, 16, "0.16");
    }

    /// A list tips a tenth of the next slot's RU base fee, rounded down,
    /// whatever the bytes' base fee or the transaction's length.
    #[test]
    fn the_lists_tip_is_a_tenth_of_the_ru_base_fee() {
        let (rules, fr) = (list_rules(), rule_v5_fees());
        for (b1, b2, tip) in [
            (1_600_000_000_000, 16_000_000_000, 1_600_000_000),
            (1_600_000_000_000, 160_000_000_000, 16_000_000_000),
            (999_999_999_999_999, 16_000_000_000, 1_600_000_000),
            (1_600_000_000_000, 16_000_000_019, 1_600_000_001),
        ] {
            let fees = [(1, b1), (2, b2)];
            for bytes in [540, 4_096] {
                let f = champion_list_fees(&rules, &fr, &fees, bytes, &list_op(), false).expect("figures");
                assert_eq!(f.tip_per_ru, tip, "b1 {b1}, b2 {b2}, {bytes} bytes");
            }
        }
    }

    /// A new version beats the last in every pool that still holds it,
    /// under chain-tx's `mempool::Version::beats` at the RU base fee it is
    /// priced at, and a node's `NonceVersions::offer` takes it in the last
    /// one's place: from a first version, from a new version of that one,
    /// from a last version that tipped 0, and priced a full block's rise
    /// above the last. Its tip rises by at least a tenth of `b2`, and its
    /// `maxFee` with it.
    #[test]
    fn a_new_version_beats_the_last_under_the_pools_rule() {
        use chain_tx::mempool::{NonceVersions, Version};
        let (rules, fr) = (list_rules(), rule_v5_fees());
        let at = floors(&fr);
        let higher = after_full_blocks(&fr, &at, 1).expect("base fees");
        assert!(higher[1].1 > at[1].1);
        let first = champion_list_fees(&rules, &fr, &at, 540, &list_op(), false).expect("figures");
        let second = champion_list_new_version(&rules, &fr, &at, 540, &list_op(), false, &first).expect("figures");
        let untipped = ListFees { tip_per_ru: 0, ..first };
        let v = |f: &ListFees, id: u8| Version { tx_id: [id; 32], max_fee: f.max_fee, tip_per_ru: f.tip_per_ru };
        for (what, last, fees) in [
            ("from a first version", first, at.clone()),
            ("from a new version of it", second, at.clone()),
            ("from a last tip of 0", untipped, at.clone()),
            ("a full block higher", first, higher),
        ] {
            let b2 = fees[1].1;
            let new = champion_list_new_version(&rules, &fr, &fees, 540, &list_op(), false, &last).expect("figures");
            let (old, newer) = (v(&last, 1), v(&new, 2));
            assert!(newer.beats(&old, b2), "{what}");
            assert!(!old.beats(&newer, b2), "{what}");
            assert!(new.tip_per_ru - last.tip_per_ru >= b2.div_ceil(10) && new.max_fee > last.max_fee, "{what}");
            let held = NonceVersions::default().offer(old, b2).expect("the last version");
            let held = held.offer(newer, b2).expect(what);
            assert_eq!(held.held, vec![newer], "{what}: the new version alone is held");
        }
    }

    /// An identity that holds an AccountPolicy record gets no figures, for
    /// a first version or a new one: while a policy is in force, step 9
    /// refuses a session key's tip (0x0213), and a list always tips. One
    /// with no record gets step 9's bound for a session key of p
    /// (chain-exec's `tx::least_of`), chain-tx's least for one Ed25519
    /// signature, 61,900 + 20,000 + 236 x 50 + 1,843 x 50, 185,850 at
    /// today's 13,796 keys. The spec's example signs with a wallet: keyType
    /// 1's 90,000 in place of 20,000, 255,850.
    #[test]
    fn an_identity_with_a_policy_gets_no_list_figures() {
        let (rules, fr) = (list_rules(), rule_v5_fees());
        let at = floors(&fr);
        let none = champion_list_fees(&rules, &fr, &at, 540, &list_op(), false).expect("figures");
        assert_eq!(champion_list_fees(&rules, &fr, &at, 540, &list_op(), true), None, "a first version");
        assert_eq!(champion_list_new_version(&rules, &fr, &at, 540, &list_op(), true, &none), None, "a new version");
        assert_eq!(none.max_work, 185_850);
        let signer = |key_type, len| [SigEntry { role: ROLE_SIGNER, key_type, sig: vec![0; len], proof: vec![] }];
        let least = |sigs: &[SigEntry]| chain_tx::work::champions::least_max_work(&list_op(), sigs, &rules);
        assert_eq!(least(&signer(2, 64)), Some(none.max_work), "a session key's least, with no policy record");
        assert_eq!(least(&signer(1, 65)), Some(255_850), "the spec's example, a wallet's");
    }
}
