//! The first chain's rule versions (CHAIN-SPEC 1.3, 3.2, 3.3, 5.4): what
//! each defines that no schedule key carries, the keys it registers and the
//! params its entry carries, one row each, in order.
//!
//! - A rule version's **definition** is its operations, each at its
//!   opVersions (step 1), and their fields: who signs them (the wallet-only
//!   list, header row 2's principal-zero lists, the key types, fee modes and
//!   co-signers), the stateless rules on their bodies (transfer recipient
//!   kinds and memo, pending credits, the grant rules), and its price table
//!   (5.4). `Rules` holds the same fields, which admission and execution
//!   read; `Rules::define` copies a definition into a rule set.
//! - A schedule entry that raises the rule version puts the new version's
//!   definition in force from its activation; an entry that keeps the version
//!   keeps it (`schedule::Tail::push`). A definition is no key, so no
//!   `paramsHash`, entry leaf or `ruleScheduleRoot` carries it: the release
//!   that knows a rule version knows its definition, as it knows the keys it
//!   registers (`params::registered_keys`, built from the same rows).
//! - Each row is the one before it and its own changes (`Version::define`),
//!   rule version 1's narrowing rule set L's (`Rules::with_later_ops`) to
//!   one operation. The first chain's switch to $6529 is the rule version
//!   after the last row (`rules::FIRST_CHAIN_SWITCH_RULE_VERSION`): its
//!   definition, keys and prices are the last row's (3.6).
//! - Once a release carrying an entry that raises to a rule version ships,
//!   that version's row never changes: tests/rule_versions.rs pins each
//!   shipped definition's digest.
//! - A row no release's schedule raises to yet (a dormant row,
//!   none in the carried first-chain table)
//!   stays the last row, and each new day's row goes in before it, moving
//!   it down. The switch takes the last row's
//!   definition, keys and prices (3.6), so no switch entry may ship while a
//!   dormant row sits before the switch: it would open the dormant row's
//!   feature. This module's own test holds any
//!   dormant row last.
//! - No switch entry ships at all while `SWITCH_SCHEDULABLE` is false,
//!   whatever the dormant rows are: the release that activates the switch turns it on.
//!
//! Features with a key are on where the rule set registers the key, as rule
//! versions 3 and 4's are (`Rules::proposer_window`, `Rules::backup_delay`)
//! and identities are (`Rules::identities`): a row opens a feature by
//! adding its keys. Rule version 2's join rules (`Rules::grant_join_open`,
//! `Rules::auth_source_on`, chain-exec's roster join check) and rule
//! version 4's driver gate (chain-node driver/clock.rs) keep reading "from
//! rule version N on", which stays true as the table only appends; a new
//! feature reads its key, not a number.
//!
//! The switch has no row while no release carries its entry: it is the
//! next after the last row. Once a release ships the switch's entry, the
//! switch gets a row of its own (rule version 4's definition, keys and
//! prices, no `entry`), so a row appended after it never redefines a
//! shipped version; the digest pins catch one that would.

use std::sync::OnceLock;

use crate::hash::{keccak256, B32};
use crate::ops::code;
use crate::params::{Param, KEYS_V3, KEYS_V4, KEYS_V5};
use crate::rules::{PriceTable, Rules};
use crate::schedule::{RULE_V12_ENTRY, RULE_V3_ENTRY, RULE_V4_ENTRY};

/// What a rule version defines that no schedule key carries (1.3, 5.4):
/// the fields of `Rules` under "The rule version's definitions", each
/// documented there, and the price table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Definition {
    pub ops: Vec<(u16, u16)>,
    pub key_types: Vec<u8>,
    pub wallet_only_ops: Vec<u16>,
    pub max_cosigners: usize,
    pub fee_modes: Vec<u8>,
    pub pre_identity_fee_modes: Vec<u8>,
    pub grantee_kinds: Vec<u8>,
    pub grantee_key_types: Vec<u8>,
    pub accept_modes: Vec<u8>,
    pub grant_flags: u16,
    pub grant_scopes: bool,
    pub grant_ops: Vec<u16>,
    pub budget_kinds: Vec<u8>,
    pub grant_fee_budget_required: bool,
    pub grant_rating_budget_required: bool,
    pub allowance_units: bool,
    pub legacy_adoption: bool,
    pub max_amount: u128,
    pub principal_zero_ops: Vec<u16>,
    pub principal_zero_only_ops: Vec<u16>,
    pub transfer_recipient_kinds: Vec<u8>,
    pub transfer_memo: bool,
    pub pending_credits: bool,
    pub identity_extras: bool,
    pub held_money: bool,
    pub escrow_prize: bool,
    pub held_transfers: bool,
    pub wallet_record_strict: bool,
    pub prices: PriceTable,
    /// The AI row's operations a row has opened to 1.29's wallet signers
    /// (`Rules::wallet_signer_ops`): empty until a later row adds them.
    pub wallet_signer_ops: Vec<u16>,
    /// Whether a transaction that finds a wallet's own rules where it reads
    /// an account's policy is refused, never a stop (`Rules::fail_closed`):
    /// the row that opens it calls `fail_closed::open`, and no row before
    /// rule version 11 does.
    pub fail_closed: bool,
    /// Whether a merge's step 8 refuses a later entry signed by entry 0's
    /// own key (`Rules::merge_key_once`): the row that opens it calls
    /// `merge_key_once::open`, and no row before rule version 11 does.
    pub merge_key_once: bool,
    /// Whether the identity control rule runs (`Rules::control_rule`): the
    /// control row's `control::open` sets it, and no row before does.
    pub control_rule: bool,
    /// Whether the proxy TDH operations take their own classes
    /// (`Rules::ptdh_classes`): the row that opens it calls
    /// `ptdh_classes::open`, and no row before rule version 12 does.
    pub ptdh_classes: bool,
    /// Whether fee mode 2 refuses a sponsor whose wallet has rules
    /// (`Rules::mode2_no_rules`): the row that opens it calls
    /// `sponsor::open_mode2_no_rules`, and no row before rule version 12
    /// does.
    pub mode2_no_rules: bool,
    /// Whether an amount-0 VOTE_SET is admitted without the walk
    /// (`Rules::vote_take_back`): the take-back row's
    /// `vote_take_back::open` sets it, and no row before does.
    pub vote_take_back: bool,
    /// Whether a policy's DELAY waits at most `maxProposalDelayHours`
    /// (`Rules::delay_cap`): the payment wait cap's `delay_cap::open` sets
    /// it, and no row before does.
    pub delay_cap: bool,
    /// Whether a helper key never counts for a member wallet on a shared
    /// account's operation (`Rules::helpers_never_count_for_members`): the
    /// row that opens it calls `member_helpers::open`, and no row before
    /// rule version 13 does.
    pub helpers_never_count: bool,
    /// Whether a shared account's POLICY_CANCEL that counts a member through
    /// its STOP rule needs a change of its kind waiting
    /// (`Rules::shared_cancels_need_waiting`): the row that opens it calls
    /// `shared_cancels::open`, and no row before rule version 13 does.
    pub shared_cancels_wait: bool,
    /// Whether the settle's start writes only its walk's own records and
    /// the award marks go by the marks' clean-up
    /// (`Rules::settle_start_bounded`, P61 7.5): the row that opens it
    /// calls `settle_start::open`, and no row before rule version 13 does.
    pub settle_start_bounded: bool,
    /// Whether the rule version runs the handle corrections
    /// (`Rules::handle_fixes`, P61 "Handle corrections: rule version 13"):
    /// the row that opens them calls `handle_fix::open` and lists
    /// `handle_fix::KEYS`, and no row before rule version 13 does.
    pub handle_fixes: bool,
    /// Whether IDENTITY_EXIT's and the keyed IDENTITY_MERGE's admission
    /// count the validator seat's reads where the seat runs
    /// (`Rules::seat_unbind_admission`): `seat_admission::open` sets it,
    /// row 14's define first.
    pub seat_unbind_admission: bool,
    /// Whether a merged identity's heir acts for it (`Rules::heirs`): rule
    /// version 14's `market::open` sets it, and no row before does.
    pub heirs: bool,
    /// Whether shared account rule changes by proposal and member approvals
    /// run (`Rules::proposal_actions`): the row that opens them calls
    /// `proposal_actions::open`, row 15's define first.
    pub proposal_actions: bool,
    /// Whether the rule version delays large payments (P61 "Delayed large
    /// payments: rule version 17", `Rules::payments_held`): the row that
    /// opens them calls `holds::open`, row 17's define first.
    pub payment_holds: bool,
    /// Whether the rule version runs founder-run champions
    /// (`Rules::champions`, P61 "Founder-run champions: rule version 17"):
    /// the row that opens them calls `champions::open`, row 17's define
    /// first.
    pub champions: bool,
    /// Whether the rule version runs co-signing through a wallet's own
    /// rules (`Rules::wallet_cosign_open`, P61 "Co-signing through a
    /// wallet's own rules: rule version 17"), and with it the take-back
    /// that sticks: the row that opens it calls `cosign::open`, row 17's
    /// define first. It follows `champions` in field and digest order.
    pub wallet_cosign: bool,
    /// The first chain registers CHAMPION_LIST and CHAMPION_RELEASE at
    /// row 19. Row 18 leaves this flag off. See `Rules::champion_keys`.
    pub champion_keys: bool,
    /// Whether no read of an Escrow that doesn't decode stops the chain:
    /// step 9's for a wallet's class, the escrow handlers' and ESCROW_END's
    /// (`Rules::escrow_read_strict`, P61 1.29 "An Escrow that can't be
    /// read"): `escrow_record::open` sets it, rule version 18's define
    /// first. It follows `champion_keys` in field and digest order.
    pub escrow_read_strict: bool,
    /// Whether the rule version runs contract wallets' approvals read from
    /// Ethereum (`Rules::eth_approvals`, P61 "6529 Approvals v2 on
    /// Ethereum: rule version 18", proposed): row 18's define calls
    /// `approvals::open`. It follows `escrow_read_strict` in field and
    /// digest order.
    pub eth_approvals: bool,
    /// Whether the rule version runs contract wallets' delegates
    /// (`Rules::wallet_delegates`, P61 "A contract wallet's delegate: rule
    /// version 19", proposed): the row that opens them calls
    /// `wallet_delegates::open`, after `approvals::open`. It follows
    /// `eth_approvals` in field and digest order.
    pub wallet_delegates: bool,
    /// Whether 0x0D01 takes Amsterdam's 23-item headers beside Prague's 21
    /// (`Rules::eth_header_items`). No row sets it yet. It follows
    /// `wallet_delegates` in field and digest order.
    pub amsterdam_headers: bool,
}

impl Definition {
    pub(crate) fn held_by(&self, r: &Rules) -> bool {
        self.ops == r.ops
            && self.key_types == r.key_types
            && self.wallet_only_ops == r.wallet_only_ops
            && self.max_cosigners == r.max_cosigners
            && self.fee_modes == r.fee_modes
            && self.pre_identity_fee_modes == r.pre_identity_fee_modes
            && self.grantee_kinds == r.grantee_kinds
            && self.grantee_key_types == r.grantee_key_types
            && self.accept_modes == r.accept_modes
            && self.grant_flags == r.grant_flags
            && self.grant_scopes == r.grant_scopes
            && self.grant_ops == r.grant_ops
            && self.budget_kinds == r.budget_kinds
            && self.grant_fee_budget_required == r.grant_fee_budget_required
            && self.grant_rating_budget_required == r.grant_rating_budget_required
            && self.allowance_units == r.allowance_units
            && self.legacy_adoption == r.legacy_adoption
            && self.max_amount == r.max_amount
            && self.principal_zero_ops == r.principal_zero_ops
            && self.principal_zero_only_ops == r.principal_zero_only_ops
            && self.transfer_recipient_kinds == r.transfer_recipient_kinds
            && self.transfer_memo == r.transfer_memo
            && self.pending_credits == r.pending_credits
            && self.identity_extras == r.identity_extras
            && self.held_money == r.held_money
            && self.escrow_prize == r.escrow_prize
            && self.held_transfers == r.held_transfers
            && self.wallet_record_strict == r.wallet_record_strict
            && self.prices == r.price_table
            && self.wallet_signer_ops == r.wallet_signer_ops
            && self.fail_closed == r.fail_closed
            && self.merge_key_once == r.merge_key_once
            && self.control_rule == r.control_rule
            && self.ptdh_classes == r.ptdh_classes
            && self.mode2_no_rules == r.mode2_no_rules
            && self.vote_take_back == r.vote_take_back
            && self.delay_cap == r.delay_cap
            && self.helpers_never_count == r.helpers_never_count
            && self.shared_cancels_wait == r.shared_cancels_wait
            && self.settle_start_bounded == r.settle_start_bounded
            && self.handle_fixes == r.handle_fixes
            && self.seat_unbind_admission == r.seat_unbind_admission
            && self.heirs == r.heirs
            && self.proposal_actions == r.proposal_actions
            && self.payment_holds == r.payment_holds
            && self.champions == r.champions
            && self.wallet_cosign == r.wallet_cosign
            && self.champion_keys == r.champion_keys
            && self.escrow_read_strict == r.escrow_read_strict
            && self.eth_approvals == r.eth_approvals
            && self.wallet_delegates == r.wallet_delegates
            && self.amsterdam_headers == r.amsterdam_headers
    }

    /// The definition a rule set holds.
    pub fn of(r: &Rules) -> Definition {
        Definition {
            ops: r.ops.clone(),
            key_types: r.key_types.clone(),
            wallet_only_ops: r.wallet_only_ops.clone(),
            max_cosigners: r.max_cosigners,
            fee_modes: r.fee_modes.clone(),
            pre_identity_fee_modes: r.pre_identity_fee_modes.clone(),
            grantee_kinds: r.grantee_kinds.clone(),
            grantee_key_types: r.grantee_key_types.clone(),
            accept_modes: r.accept_modes.clone(),
            grant_flags: r.grant_flags,
            grant_scopes: r.grant_scopes,
            grant_ops: r.grant_ops.clone(),
            budget_kinds: r.budget_kinds.clone(),
            grant_fee_budget_required: r.grant_fee_budget_required,
            grant_rating_budget_required: r.grant_rating_budget_required,
            allowance_units: r.allowance_units,
            legacy_adoption: r.legacy_adoption,
            max_amount: r.max_amount,
            principal_zero_ops: r.principal_zero_ops.clone(),
            principal_zero_only_ops: r.principal_zero_only_ops.clone(),
            transfer_recipient_kinds: r.transfer_recipient_kinds.clone(),
            transfer_memo: r.transfer_memo,
            pending_credits: r.pending_credits,
            identity_extras: r.identity_extras,
            held_money: r.held_money,
            escrow_prize: r.escrow_prize,
            held_transfers: r.held_transfers,
            wallet_record_strict: r.wallet_record_strict,
            prices: r.price_table,
            wallet_signer_ops: r.wallet_signer_ops.clone(),
            fail_closed: r.fail_closed,
            merge_key_once: r.merge_key_once,
            control_rule: r.control_rule,
            ptdh_classes: r.ptdh_classes,
            mode2_no_rules: r.mode2_no_rules,
            vote_take_back: r.vote_take_back,
            delay_cap: r.delay_cap,
            helpers_never_count: r.helpers_never_count,
            shared_cancels_wait: r.shared_cancels_wait,
            settle_start_bounded: r.settle_start_bounded,
            handle_fixes: r.handle_fixes,
            seat_unbind_admission: r.seat_unbind_admission,
            heirs: r.heirs,
            proposal_actions: r.proposal_actions,
            payment_holds: r.payment_holds,
            champions: r.champions,
            wallet_cosign: r.wallet_cosign,
            champion_keys: r.champion_keys,
            escrow_read_strict: r.escrow_read_strict,
            eth_approvals: r.eth_approvals,
            wallet_delegates: r.wallet_delegates,
            amsterdam_headers: r.amsterdam_headers,
        }
    }

    /// Rule set L's (CHAIN-SPEC appendix A): `Rules::with_later_ops`'s,
    /// every operation of 1.3's [L] table at opVersion 1. The rows start
    /// from it.
    pub fn later() -> &'static Definition {
        static L: OnceLock<Definition> = OnceLock::new();
        L.get_or_init(|| Definition::of(&Rules::with_later_ops([0; 32])))
    }

    /// Whether step 1 accepts `(op_type, op_version)` (1.3).
    pub fn runs(&self, op_type: u16, op_version: u16) -> bool {
        self.ops.contains(&(op_type, op_version))
    }

    /// A digest of the definition, to pin a shipped rule version's
    /// (tests/rule_versions.rs): keccak256 over its fields in order, each
    /// list as a 4-byte count and its items big-endian, each bool as a
    /// byte, `max_cosigners` as a uint32 and the price table as a byte;
    /// then `identity_extras`, added after rows 1 to 7 were pinned, as a
    /// byte 1 only where it is set, so every definition without it keeps
    /// its digest; `held_money` as its name, only where it is set;
    /// `wallet_signer_ops` only when a row has filled it; and then each
    /// flag a later row added (`fail_closed`, `control_rule`,
    /// `merge_key_once`, `escrow_prize`, `held_transfers`, `ptdh_classes`,
    /// `wallet_record_strict`, `mode2_no_rules`, `vote_take_back`, `delay_cap`,
    /// `helpers_never_count`, `shared_cancels_wait`, `settle_start_bounded`,
    /// `handle_fixes`, `seat_unbind_admission`, `heirs`, `proposal_actions`,
    /// `payment_holds`, `champions`, `wallet_cosign`, `champion_keys`,
    /// `escrow_read_strict`, `eth_approvals`, `wallet_delegates`,
    /// `amsterdam_headers`), as its name's length and its
    /// name, only where it is set, so a definition without it keeps its
    /// digest. Not a consensus value: no record, root or header carries it.
    pub fn digest(&self) -> B32 {
        // Every field by name: a field added to `Definition` fails to
        // compile here until the digest covers it.
        let Definition {
            ops,
            key_types,
            wallet_only_ops,
            max_cosigners,
            fee_modes,
            pre_identity_fee_modes,
            grantee_kinds,
            grantee_key_types,
            accept_modes,
            grant_flags,
            grant_scopes,
            grant_ops,
            budget_kinds,
            grant_fee_budget_required,
            grant_rating_budget_required,
            allowance_units,
            legacy_adoption,
            max_amount,
            principal_zero_ops,
            principal_zero_only_ops,
            transfer_recipient_kinds,
            transfer_memo,
            pending_credits,
            identity_extras,
            held_money,
            escrow_prize,
            held_transfers,
            wallet_record_strict,
            prices,
            wallet_signer_ops,
            fail_closed,
            merge_key_once,
            control_rule,
            ptdh_classes,
            mode2_no_rules,
            vote_take_back,
            delay_cap,
            helpers_never_count,
            shared_cancels_wait,
            settle_start_bounded,
            handle_fixes,
            seat_unbind_admission,
            heirs,
            proposal_actions,
            payment_holds,
            champions,
            wallet_cosign,
            champion_keys,
            escrow_read_strict,
            eth_approvals,
            wallet_delegates,
            amsterdam_headers,
        } = self;
        let mut b: Vec<u8> = Vec::new();
        let n = |b: &mut Vec<u8>, len: usize| b.extend_from_slice(&(len as u32).to_be_bytes());
        n(&mut b, ops.len());
        for (t, v) in ops {
            b.extend_from_slice(&t.to_be_bytes());
            b.extend_from_slice(&v.to_be_bytes());
        }
        let bytes = |b: &mut Vec<u8>, x: &[u8]| {
            n(b, x.len());
            b.extend_from_slice(x);
        };
        let codes = |b: &mut Vec<u8>, x: &[u16]| {
            n(b, x.len());
            x.iter().for_each(|c| b.extend_from_slice(&c.to_be_bytes()));
        };
        bytes(&mut b, key_types);
        codes(&mut b, wallet_only_ops);
        b.extend_from_slice(&(*max_cosigners as u32).to_be_bytes());
        bytes(&mut b, fee_modes);
        bytes(&mut b, pre_identity_fee_modes);
        bytes(&mut b, grantee_kinds);
        bytes(&mut b, grantee_key_types);
        bytes(&mut b, accept_modes);
        b.extend_from_slice(&grant_flags.to_be_bytes());
        b.push(u8::from(*grant_scopes));
        codes(&mut b, grant_ops);
        bytes(&mut b, budget_kinds);
        b.push(u8::from(*grant_fee_budget_required));
        b.push(u8::from(*grant_rating_budget_required));
        b.push(u8::from(*allowance_units));
        b.push(u8::from(*legacy_adoption));
        b.extend_from_slice(&max_amount.to_be_bytes());
        codes(&mut b, principal_zero_ops);
        codes(&mut b, principal_zero_only_ops);
        bytes(&mut b, transfer_recipient_kinds);
        b.push(u8::from(*transfer_memo));
        b.push(u8::from(*pending_credits));
        b.push(match prices {
            PriceTable::V1 => 1,
            PriceTable::L => 2,
            PriceTable::W1 => 3,
        });
        if *identity_extras {
            b.push(1);
        }
        // Fields added after the first shipped rows, each written only when
        // it is not at rest, so the shipped definitions' digests stay; each
        // as its name's length and its name, so no two sets of names write
        // the same bytes.
        let flag = |b: &mut Vec<u8>, name: &[u8]| {
            b.push(name.len() as u8);
            b.extend_from_slice(name);
        };
        if *held_money {
            flag(&mut b, b"held_money");
        }
        // Added after rows shipped: counted only once a row fills it, so a
        // definition with it empty keeps the digest it had.
        if !wallet_signer_ops.is_empty() {
            codes(&mut b, wallet_signer_ops);
        }
        // Each flag a later row adds comes after, by its name.
        if *fail_closed {
            flag(&mut b, b"fail_closed");
        }
        if *control_rule {
            flag(&mut b, b"control_rule");
        }
        if *merge_key_once {
            flag(&mut b, b"merge_key_once");
        }
        if *escrow_prize {
            flag(&mut b, b"escrow_prize");
        }
        if *held_transfers {
            flag(&mut b, b"held_transfers");
        }
        if *ptdh_classes {
            flag(&mut b, b"ptdh_classes");
        }
        if *wallet_record_strict {
            flag(&mut b, b"wallet_record_strict");
        }
        if *mode2_no_rules {
            flag(&mut b, b"mode2_no_rules");
        }
        // The take-back's (rule version 12), by its name as `held_money`,
        // only where it is set.
        if *vote_take_back {
            flag(&mut b, b"vote_take_back");
        }
        if *delay_cap {
            flag(&mut b, b"delay_cap");
        }
        if *helpers_never_count {
            flag(&mut b, b"helpers_never_count");
        }
        if *shared_cancels_wait {
            flag(&mut b, b"shared_cancels_wait");
        }
        if *settle_start_bounded {
            flag(&mut b, b"settle_start_bounded");
        }
        if *handle_fixes {
            flag(&mut b, b"handle_fixes");
        }
        if *seat_unbind_admission {
            flag(&mut b, b"seat_unbind_admission");
        }
        if *heirs {
            flag(&mut b, b"heirs");
        }
        if *proposal_actions {
            flag(&mut b, b"proposal_actions");
        }
        if *payment_holds {
            flag(&mut b, b"payment_holds");
        }
        if *champions {
            flag(&mut b, b"champions");
        }
        if *wallet_cosign {
            flag(&mut b, b"wallet_cosign");
        }
        if *champion_keys {
            flag(&mut b, b"champion_keys");
        }
        if *escrow_read_strict {
            flag(&mut b, b"escrow_read_strict");
        }
        if *eth_approvals {
            flag(&mut b, b"eth_approvals");
        }
        if *wallet_delegates {
            flag(&mut b, b"wallet_delegates");
        }
        if *amsterdam_headers {
            flag(&mut b, b"amsterdam_headers");
        }
        keccak256(&b)
    }
}

impl Rules {
    /// Puts definition `d` in force: its operations, their fields and its
    /// price table, every value left as it was. A schedule entry that
    /// raises the rule version does this with the new version's
    /// definition (`schedule::Tail::push`), and `Rules::v1` with rule
    /// version 1's; tests/no_bare_prices.rs pins those two callers outside
    /// the tests, since it sets the prices.
    pub fn define(&mut self, d: &Definition) {
        // Every field by name: a field added to `Definition` fails to
        // compile here until it is put in force.
        let Definition {
            ops,
            key_types,
            wallet_only_ops,
            max_cosigners,
            fee_modes,
            pre_identity_fee_modes,
            grantee_kinds,
            grantee_key_types,
            accept_modes,
            grant_flags,
            grant_scopes,
            grant_ops,
            budget_kinds,
            grant_fee_budget_required,
            grant_rating_budget_required,
            allowance_units,
            legacy_adoption,
            max_amount,
            principal_zero_ops,
            principal_zero_only_ops,
            transfer_recipient_kinds,
            transfer_memo,
            pending_credits,
            identity_extras,
            held_money,
            escrow_prize,
            held_transfers,
            wallet_record_strict,
            prices,
            wallet_signer_ops,
            fail_closed,
            merge_key_once,
            control_rule,
            ptdh_classes,
            mode2_no_rules,
            vote_take_back,
            delay_cap,
            helpers_never_count,
            shared_cancels_wait,
            settle_start_bounded,
            handle_fixes,
            seat_unbind_admission,
            heirs,
            proposal_actions,
            payment_holds,
            champions,
            wallet_cosign,
            champion_keys,
            escrow_read_strict,
            eth_approvals,
            wallet_delegates,
            amsterdam_headers,
        } = d;
        self.ops = ops.clone();
        self.key_types = key_types.clone();
        self.wallet_only_ops = wallet_only_ops.clone();
        self.max_cosigners = *max_cosigners;
        self.fee_modes = fee_modes.clone();
        self.pre_identity_fee_modes = pre_identity_fee_modes.clone();
        self.grantee_kinds = grantee_kinds.clone();
        self.grantee_key_types = grantee_key_types.clone();
        self.accept_modes = accept_modes.clone();
        self.grant_flags = *grant_flags;
        self.grant_scopes = *grant_scopes;
        self.grant_ops = grant_ops.clone();
        self.budget_kinds = budget_kinds.clone();
        self.grant_fee_budget_required = *grant_fee_budget_required;
        self.grant_rating_budget_required = *grant_rating_budget_required;
        self.allowance_units = *allowance_units;
        self.legacy_adoption = *legacy_adoption;
        self.max_amount = *max_amount;
        self.principal_zero_ops = principal_zero_ops.clone();
        self.principal_zero_only_ops = principal_zero_only_ops.clone();
        self.transfer_recipient_kinds = transfer_recipient_kinds.clone();
        self.transfer_memo = *transfer_memo;
        self.pending_credits = *pending_credits;
        self.identity_extras = *identity_extras;
        self.held_money = *held_money;
        self.merge_key_once = *merge_key_once;
        self.escrow_prize = *escrow_prize;
        self.held_transfers = *held_transfers;
        self.wallet_record_strict = *wallet_record_strict;
        self.price_table = *prices;
        self.wallet_signer_ops = wallet_signer_ops.clone();
        self.fail_closed = *fail_closed;
        self.control_rule = *control_rule;
        self.ptdh_classes = *ptdh_classes;
        self.mode2_no_rules = *mode2_no_rules;
        self.vote_take_back = *vote_take_back;
        self.delay_cap = *delay_cap;
        self.helpers_never_count = *helpers_never_count;
        self.shared_cancels_wait = *shared_cancels_wait;
        self.settle_start_bounded = *settle_start_bounded;
        self.handle_fixes = *handle_fixes;
        self.seat_unbind_admission = *seat_unbind_admission;
        self.heirs = *heirs;
        self.proposal_actions = *proposal_actions;
        self.payment_holds = *payment_holds;
        self.champions = *champions;
        self.wallet_cosign = *wallet_cosign;
        self.champion_keys = *champion_keys;
        self.escrow_read_strict = *escrow_read_strict;
        self.eth_approvals = *eth_approvals;
        self.wallet_delegates = *wallet_delegates;
        self.amsterdam_headers = *amsterdam_headers;
    }
}

/// One rule version of the first chain: a row of `FIRST_CHAIN`.
#[derive(Clone, Copy, Debug)]
pub struct Version {
    /// What it brings, in a few words (the release's schedule.json names
    /// each entry in its own words).
    pub what: &'static str,
    /// The keys it registers beyond the row before's (3.2). Rule version
    /// 1's row lists none: its keys are every key 3.2 names but the 22 [L]
    /// keys and those a later row adds (`params::registered_keys`).
    pub keys_added: &'static [u16],
    /// The params its entry carries (3.3: a rule version that registers a
    /// new key comes with an entry that sets it), keys ascending; rule
    /// version 1's is entry 0, every key at its value, so none here.
    pub entry: fn() -> Vec<Param>,
    /// Its definition: the row before's, changed by this (rule version 1's
    /// from rule set L's).
    pub define: fn(&mut Definition),
    /// A dormant row (the module's doc): its feature's code is in this
    /// release, and no release may carry an entry raising to it until the
    /// release that activates it. chain-node's release schedule
    /// refuses one (`release_schedule::entries`), and the switch's entry
    /// while one sits before it, as it does whenever `SWITCH_SCHEDULABLE`
    /// is false.
    pub dormant: bool,
    /// Whether this row accepts the nested NETWORK instruction. Later rows
    /// choose this separately from the currency and operation tables.
    pub outbound: bool,
}

/// The first chain's rule versions, rule version 1 first. The switch to
/// $6529 is the next after the last (`rules::FIRST_CHAIN_SWITCH_RULE_VERSION`).
/// A row once shipped never changes (the module's doc).
pub const FIRST_CHAIN: [Version; 21] = [
    Version {
        what: "entry 0, the genesis's",
        keys_added: &[],
        entry: no_params,
        define: rule_version_1,
        outbound: false, dormant: false,
    },
    Version { what: "the join rules", keys_added: &[], entry: no_params, define: unchanged, outbound: false, dormant: false },
    Version {
        what: "the proposer change and linear vesting",
        keys_added: &KEYS_V3,
        entry: rule_v3_params,
        define: unchanged,
        outbound: false, dormant: false,
    },
    Version {
        what: "the backup maker",
        keys_added: &KEYS_V4,
        entry: rule_v4_params,
        define: unchanged,
        outbound: false, dormant: false,
    },
    Version {
        what: "daily TDH on the chain",
        keys_added: &KEYS_V5,
        entry: crate::schedule::rule_v5_params,
        define: unchanged,
        outbound: false, dormant: false,
    },
    Version {
        what: "identities and award claims",
        keys_added: &crate::params::KEYS_ROW6,
        entry: rule_v6_params,
        define: rule_version_6,
        outbound: false, dormant: false,
    },
    Version {
        what: "waves, groups and decisions",
        keys_added: &crate::params::KEYS_ROW7,
        entry: rule_v7_params,
        define: rule_version_7,
        outbound: false, dormant: false,
    },
    Version {
        what: "handle claims limited by TDH",
        keys_added: &crate::params::KEYS_HANDLES,
        entry: crate::handles::entry_params,
        define: handles_row,
        outbound: false, dormant: false,
    },
    Version {
        what: "shared accounts, passkeys and rules on any wallet",
        keys_added: &crate::params::KEYS_ROW9,
        entry: row9_params,
        define: accounts_row,
        outbound: false, dormant: false,
    },
    Version {
        what: "proxy TDH, proposals, identity merges, statements and extras, and AI providers",
        keys_added: &crate::params::KEYS_ROW10,
        entry: row10_params,
        define: row10,
        outbound: false, dormant: false,
    },
    Version {
        what: "escrow, fee sponsors, held transfers, the identity control rule, one key a merge and failing closed",
        keys_added: &crate::params::KEYS_ROW11_ADDED,
        entry: row11_params,
        define: row11,
        outbound: false, dormant: false,
    },
    Version {
        what: "created assets, the 6529 NFT, the identity's validator seat, the model list, pTDH classes, the wait cap, the vote take-back and strict wallet records",
        keys_added: &crate::params::KEYS_ROW12_ADDED,
        entry: row12_params,
        define: row12,
        outbound: false, dormant: false,
    },
    Version {
        what: "the Ethereum input, the handle corrections, the bounded settle start and the marks' clean-up, the shared cancel rule and the helper rule",
        keys_added: &crate::params::KEYS_ROW13_ADDED,
        entry: row13_params,
        define: row13,
        outbound: false, dormant: false,
    },
    Version {
        what: "the 6529 NFT market and heirs for merged identities, and the validator seat's reads in the exit's and the keyed merge's admission",
        keys_added: &crate::params::KEYS_ROW14_ADDED,
        entry: row14_params,
        define: row14,
        outbound: false, dormant: false,
    },
    Version {
        what: "shared account rule changes by proposal and member approvals, and 6529 AI's paid channels",
        keys_added: &crate::params::KEYS_ROW15_ADDED,
        entry: row15_params,
        define: row15,
        outbound: false, dormant: false,
    },
    // Row 16, 3.3's no-change day: no key, no param, row 15's definition.
    Version { what: "no change of rules", keys_added: &[], entry: no_params, define: unchanged, outbound: false, dormant: false },
    Version {
        what: "submission edits, delayed large payments, founder-run champions, and co-signing through a wallet's own rules with the take-back that sticks",
        keys_added: &crate::params::KEYS_ROW17_ADDED,
        entry: row17_params,
        define: row17,
        outbound: false, dormant: false,
    },
    Version {
        what: "the 6529 NFT content changes, the listed contracts, the outbox and the bridge, decision export and delivery jobs, the strict Escrow read, batch payments, messaging devices, 6529 Approvals v2, curation and private groups",
        keys_added: &crate::params::KEYS_ROW18_ADDED,
        entry: row18_params,
        define: row18,
        outbound: false, dormant: false,
    },
    Version {
        what: "wallet delegates, public posts, champion listings, network proposals, allowances, hashlocks, asset settings, stored orders, indexed blobs, edition rights, locks and attestor sets",
        keys_added: &JOINT_KEYS,
        entry: Rules::joint_entry,
        define: row19,
        outbound: false, dormant: false,
    },
    // Row 20 carries the Ethereum dates, model panel limit, signed
    // storage cap and NFT bridge settings. NETWORK instructions nest in proposals.
    Version {
        what: "Ethereum dates, storage, AI, NFT instruments and NETWORK instructions",
        keys_added: &ACTION_KEYS,
        entry: crate::actions::entry,
        define: crate::actions::open,
        outbound: true, dormant: false,
    },
    Version {
        what: "Level for ordinary handles, test handles and a seven-day rename wait",
        keys_added: &[crate::params::HANDLE_MIN_LEVEL],
        entry: row21_params,
        define: unchanged,
        outbound: true, dormant: false,
    },
];

/// Retire both TDH limits. The released-name reservation (0x060A) stays in force.
fn row21_params() -> Vec<Param> {
    let [tdh, wait, season] = crate::params::KEYS_HANDLES;
    vec![
        (tdh, 0u64.to_be_bytes().to_vec()),
        (wait, (7 * crate::rules::DAY_MS).to_be_bytes().to_vec()),
        (season, 0u16.to_be_bytes().to_vec()),
        (crate::params::HANDLE_MIN_LEVEL, 6u16.to_be_bytes().to_vec()),
    ]
}

/// New keys at the first-chain action boundary, in schedule order.
/// The two dates change existing parameters.
pub const ACTION_KEYS: [u16; 13] = {
    let [term, offer, min_refi, max_refi, approval] = crate::params::KEYS_NFT_AGREEMENTS;
    let [bridge0, bridge1, bridge2, bridges, window, wait] = crate::params::KEYS_NFT_BRIDGES;
    [
        crate::params::SECTION_CAP_BASE + crate::actions::STORE_SECTION,
        crate::params::AUDIT_REF_MAX,
        term,
        offer,
        min_refi,
        max_refi,
        approval,
        bridge0,
        bridge1,
        bridge2,
        bridges,
        window,
        wait,
    ]
};

/// A stored proposal names its exact source row. An unknown row and the
/// separate currency switch cannot authorize this action.
pub fn allows_outbound(version: u32) -> bool {
    version.checked_sub(1).and_then(|i| FIRST_CHAIN.get(i as usize)).is_some_and(|row| row.outbound)
}

pub const JOINT_KEYS: [u16; 52] = [
    0x0643, 0x0644, 0x0645, 0x0646, 0x0654, 0x0803, 0x0804, 0x0b6f, 0x0d01, 0x0d02, 0x0d03, 0x0d04, 0x0d05, 0x0d06,
    0x0d09, 0x0d0a, 0x0d0b, 0x0d0c, 0x0d0d, 0x0d0e, 0x0d0f, 0x0d11, 0x0d12, 0x0d13, 0x0d14, 0x0d16, 0x0d17, 0x0d18,
    0x1007, 0x1009, 0x1027, 0x1030, 0x1031, 0x1032, 0x1033, 0x1034, 0x1035, 0x1036, 0x1039, 0x103b, 0x103c, 0x103d,
    0x1040, 0x1041, 0x1042, 0x1048, 0x1049, 0x104a, 0x104b, 0x104d, 0x1068, 0x1069,
];

/// Exact additions over row 18. 0F46 runs in the queue, never as a signed operation.
pub const JOINT_OPS: [(u16, u16); 71] = [
    (0x0906, 1),
    (0x0907, 1),
    (0x0908, 1),
    (0x1404, 1),
    (0x1405, 2),
    (0x1411, 2),
    (0x1420, 1),
    (0x1421, 1),
    (0x1440, 1),
    (0x1440, 2),
    (0x1441, 1),
    (0x1441, 2),
    (0x1464, 1),
    (0x0B06, 1),
    (0x0B07, 1),
    (0x0B08, 1),
    (0x1412, 1),
    (0x1414, 1),
    (0x1416, 1),
    (0x1417, 1),
    (0x1434, 1),
    (0x1442, 1),
    (0x1443, 1),
    (0x1465, 1),
    (0x1466, 1),
    (0x0b10, 1),
    (0x0b11, 1),
    (0x0b12, 1),
    (0x0b13, 1),
    (0x0b14, 1),
    (0x0b15, 1),
    (0x0b16, 1),
    (0x0b17, 1),
    (0x0b18, 1),
    (0x1006, 1),
    (0x1007, 1),
    (0x1008, 1),
    (0x1011, 1),
    (0x1016, 1),
    (0x1018, 1),
    (0x1019, 1),
    (0x101a, 1),
    (0x1014, 1),
    (0x101b, 1),
    (0x1020, 1),
    (0x1431, 1),
    (0x1432, 1),
    (0x1433, 1),
    (0x1437, 1),
    (0x1438, 1),
    (0x1439, 1),
    (0x143a, 1),
    (0x143b, 1),
    (0x143c, 1),
    (0x143d, 1),
    (0x143e, 1),
    (0x144b, 1),
    (0x144c, 1),
    (0x144d, 1),
    (0x144e, 1),
    (0x1106, 1),
    (0x1107, 2),
    (0x1108, 1),
    (0x110a, 1),
    (0x110b, 1),
    (0x110c, 1),
    (0x1110, 1),
    (0x1113, 1),
    (0x1113, 2),
    (0x1114, 1),
    (0x1427, 1),
];

fn row19(d: &mut Definition) {
    crate::pools::open(d);
    for pair in JOINT_OPS {
        assert!(!d.ops.contains(&pair));
        d.ops.push(pair);
    }
    for c in [0x0906, 0x0907, 0x0908, 0x1404, 0x1420, 0x1421, 0x1440, 0x1441, 0x1464] {
        assert!(!d.wallet_only_ops.contains(&c));
        d.wallet_only_ops.push(c);
    }
    // Only RIGHT_END v2 accepts a zero principal. Step 5 checks the version.
    d.principal_zero_ops.push(0x1441);
    d.wallet_only_ops.extend([0x0B06, 0x0B07, 0x0B08, 0x1412, 0x1414, 0x1416, 0x1417, 0x1434, 0x1442, 0x1443]);
    d.principal_zero_ops.extend([0x0B06, 0x0B07, 0x0B08, 0x1414]);
    d.principal_zero_only_ops.push(0x1414);
    d.wallet_only_ops.extend([0x1465, 0x1466]);
    d.wallet_only_ops.extend([0x0b10, 0x0b11, 0x0b12, 0x0b13, 0x0b14, 0x0b15, 0x0b16, 0x0b17, 0x0b18]);
    d.wallet_only_ops.extend([0x1006, 0x1007, 0x1008, 0x1011, 0x1016, 0x1018, 0x1019, 0x101a, 0x1014, 0x101b, 0x1020]);
    d.principal_zero_ops
        .extend([0x1006, 0x1007, 0x1008, 0x1011, 0x1016, 0x1018, 0x1019, 0x101a, 0x1014, 0x101b, 0x1020]);
    d.principal_zero_only_ops
        .extend([0x1006, 0x1007, 0x1008, 0x1011, 0x1016, 0x1018, 0x1019, 0x101a, 0x1014, 0x101b, 0x1020]);
    d.wallet_only_ops.extend([0x1431, 0x1432, 0x1433, 0x1437, 0x1438, 0x1439, 0x143a, 0x143b, 0x143c, 0x143d, 0x143e]);
    d.wallet_only_ops
        .extend([0x144b, 0x144c, 0x144d, 0x144e, 0x1106, 0x1107, 0x1108, 0x110a, 0x110b, 0x110c, 0x1110, 0x1427]);
    assert!(!d.runs(0x0b08, 2));
    d.ops.push((0x0b08, 2));
    for pair in crate::binding_release::FORMS {
        assert!(!d.ops.contains(&pair));
        d.ops.push(pair);
    }
    assert!(!d.wallet_only_ops.contains(&crate::binding_release::OPEN));
    d.wallet_only_ops.push(crate::binding_release::OPEN);
    // D272 requires one direct PERSON wallet under the current joint rule.
    assert!(!d.wallet_only_ops.contains(&crate::mixed::MIXED_REQUEST));
    assert!(!d.runs(crate::mixed::MIXED_REQUEST, crate::mixed::VERSION));
    d.ops.push((crate::mixed::MIXED_REQUEST, crate::mixed::VERSION));
    d.wallet_only_ops.push(crate::mixed::MIXED_REQUEST);
    crate::wallet_delegates::open(d);
    crate::curation::open_posts(d);
    // Relay envelopes are wallet-only. Voted opens
    // require a person payer. Every payment requires a term session key.
    use crate::{
        champion_governance::{rotation, RESHARE},
        champion_lifecycle as ch,
    };
    assert!(!d.ops.iter().any(|&(op, _)| matches!(op, RESHARE | ch::ACT)));
    d.ops.extend([rotation::FORM, (ch::ACT, ch::PERSONAL_ACT_VERSION), (ch::ACT, ch::VOTED_ACT_VERSION)]);
    d.wallet_only_ops.push(RESHARE);
    d.grant_ops.push(ch::ACT);
    crate::champion_keys::open(d);
    crate::network::open(d);
    // A shared account appoints or dismisses a Champion under its spending rule.
    let mandate = crate::champion_lifecycle::MANDATE;
    assert!(!d.runs(mandate, 2));
    assert!(!d.wallet_only_ops.contains(&mandate));
    d.ops.push((mandate, 2));
    d.wallet_only_ops.push(mandate);
    d.wallet_only_ops.extend([0x1113, 0x1114]);
}

/// Unregistered draft parameters in ascending key order. Never an ordinary entry.
pub fn row19_params() -> Vec<Param> {
    let mut p = crate::network::entry_params();
    p.extend(crate::pools::entry_params());
    p.sort_unstable_by_key(|(key, _)| *key);
    p
}

/// Rule version 1 (1.3): rule set L's definition
/// narrowed to one operation, BALANCE_TRANSFER at opVersion 1, signed by an
/// address account with principal zero, to an ADDRESS, with no memo,
/// credited at once, at rule version 1's prices. Its other fields are rule
/// set L's. Some of them are read for rule version 1's one transaction:
/// step 5 reads `key_types`, `pre_identity_fee_modes` and `wallet_only_ops`
/// (chain-tx envelope.rs), step 6 `max_amount` (ops.rs). This row is
/// shipped; any change to what it gives is a new rule version's row.
fn rule_version_1(d: &mut Definition) {
    d.ops = vec![(code::BALANCE_TRANSFER, 1)];
    d.principal_zero_ops = vec![code::BALANCE_TRANSFER];
    d.principal_zero_only_ops = vec![code::BALANCE_TRANSFER];
    d.transfer_recipient_kinds = vec![crate::ops::RECIPIENT_ADDRESS];
    d.transfer_memo = false;
    d.pending_credits = false;
    d.prices = PriceTable::V1;
}

/// A rule version that keeps the definition before it: rule versions 2 to
/// 5 accept rule version 1's operations (1.3).
fn unchanged(_: &mut Definition) {}

/// Rule version 6 (P61 1.14): identities with native membership, the
/// delegations and the award pair, over rule version 5's definition. The
/// identity family (`membership::open`): IDENTITY_CREATE, PROFILE_REPLACE,
/// HANDLE_CLAIM, NONCE_SKIP, CAPABILITY_GRANT and CAPABILITY_REVOKE,
/// RATING_SET, IDENTITY_JOIN and IDENTITY_REMOVE, transfers to and from
/// principals beside the address account's, no co-signers, no legacy
/// adoption, no memo and no pending credits. The delegations
/// (`delegations::open`): DELEGATION_SET and DELEGATION_REVOKE. The
/// award pair (1.13, `award_pair`). And its prices, `PriceTable::W1`
/// (5.4): rule version 1's, with each operation it opens re-derived and
/// its system steps' prices (`work::Prices::W1`).
fn rule_version_6(d: &mut Definition) {
    crate::membership::open(d);
    crate::delegations::open(d);
    award_pair(d);
    // The award pair is an address account's alone under rule version 6:
    // no principal holds an award bucket, since none authorizes a validator
    // (P61 1.14 at the reference; the reference's
    // RULE6_PRINCIPAL_ZERO_ONLY). A later row that widens it changes its
    // definition.
    for c in [code::AWARD_DELIVERY_SET, code::AWARD_CLAIM] {
        if !d.principal_zero_only_ops.contains(&c) {
            d.principal_zero_only_ops.push(c);
        }
    }
    d.prices = PriceTable::W1;
}

/// AWARD_DELIVERY_SET and AWARD_CLAIM at opVersion 1 (1.13): an address
/// account signs them with principal zero, an identity with its own; both
/// are wallet-only already (rule set L's list, which rule version 1 kept).
fn award_pair(d: &mut Definition) {
    for c in [code::AWARD_DELIVERY_SET, code::AWARD_CLAIM] {
        if !d.ops.contains(&(c, 1)) {
            d.ops.push((c, 1));
        }
        if !d.principal_zero_ops.contains(&c) {
            d.principal_zero_ops.push(c);
        }
    }
}

/// Rule version 6's entry (`membership::ENTRY`): importFileHash zero, as
/// the code cut ships it; the data cut's entry carries the file's hash
/// (`schedule::rule_entry_with_import`).
fn rule_v6_params() -> Vec<Param> {
    crate::membership::entry_params([0; 32])
}

/// Rule version 7 (P61 1.15, 1.16): waves, groups and decisions over rule
/// version 6's definition (`waves::open`): 1.15's and 1.16's twenty
/// operations at opVersion 1, VOTE_SET and POLL_BALLOT_SET in a grant's
/// list, SETTLEMENT_REQUEST and VOTE_RELEASE from an address account. Its
/// price table stays rule version 6's (`PriceTable::W1`); its operations'
/// opWork is 5.4's rule-version-7 rows (`work::row7_op_work`, the same in
/// every table).
///
/// It also refuses transfers into an identity (P61 1.15, 6.3): a
/// BALANCE_TRANSFER's recipient is an ADDRESS alone, so step 6 refuses a
/// PRINCIPAL one, 0x010A naming field 3, at draft and submit, with no fee
/// and the nonce kept. Transfers out stay open: a principal sends its
/// leftover to an address, and a bound wallet sends its own balance at
/// principal zero. An identity's fees come from its wallets once its
/// leftover is short (chain-exec's `fees::wallet_payer`).
fn rule_version_7(d: &mut Definition) {
    crate::waves::open(d);
    d.transfer_recipient_kinds = vec![crate::ops::RECIPIENT_ADDRESS];
}

/// Rule version 7's entry (`waves::ENTRY`): wavesImportFileHash zero, as
/// the code cut ships it; the data cut's entry carries the Waves v1 file's
/// hash (`schedule-cut --waves`).
fn rule_v7_params() -> Vec<Param> {
    crate::waves::entry_params([0; 32])
}

/// Row 8 (CHAIN-SPEC's "Handle claims limited by TDH: rule version 8" and
/// 3.2's [8] rows; section 1.21 on the reference):
/// handle claims limited by TDH (`handles::open`). The limits are keyed
/// (`Rules::handle_limits` reads handleMinTdh's registration), so the
/// definition stays row 7's; the row registers `params::KEYS_HANDLES` and
/// its entry sets them (`handles::entry_params`).
fn handles_row(d: &mut Definition) {
    crate::handles::open(d);
}

/// Row 9 (P61 1.9's shared accounts and identity policies, 1.29's passkeys
/// and rules on any wallet):
/// `multisig::open`, `passkeys::open` and `wallet_rules::open` over
/// row 8's definition. It registers `params::KEYS_ROW9`, the shared
/// accounts row's four [L] keys and everydayReserve, and its entry sets
/// them (`row9_params`).
fn accounts_row(d: &mut Definition) {
    crate::multisig::open(d);
    crate::passkeys::open(d);
    crate::wallet_rules::open(d);
}

/// Row 9's entry: the shared accounts row's (`multisig::entry_params`) and
/// the wallet rules' (`wallet_rules::entry_params`), keys ascending.
fn row9_params() -> Vec<Param> {
    let mut p = crate::multisig::entry_params();
    p.extend(crate::wallet_rules::entry_params());
    p
}

/// Row 10: over row 9's definition, in this order,
/// - proxy TDH (`ptdh::open`, P65 section 1, 1.38): its four operations at
///   opVersion 1, PTDH_REVOKE and PTDH_RATE in a grant's list, principal
///   zero for a wallet grantee's three;
/// - proposals for shared accounts (`proposals::open`, 1.12, 1.36);
/// - the identity merges (`merges::open`, 1.32);
/// - the profile statements (`statements::open`);
/// - the identity extras (`identity_extras::open`, 1.39);
/// - 6529 AI's providers (`ai::open`, 1.17).
///
/// Each family's `open` adds its own operations and fields to the
/// definition before it; adding one twice changes nothing. Its price
/// table stays row 9's; each family's operations carry their own opWork
/// (`work`). It registers `params::KEYS_ROW10`, and its entry sets them
/// (`row10_params`). Its wallet classes are `wallet_rules::CLASSES`' and
/// `wallet_op`'s (1.29).
fn row10(d: &mut Definition) {
    crate::ptdh::open(d);
    crate::proposals::open(d);
    crate::merges::open(d);
    crate::statements::open(d);
    crate::identity_extras::open(d);
    crate::ai::open(d);
}

/// Row 10's entry (3.2, 3.3): the pTDH row's (`ptdh::entry_params`: its
/// seven keys, importRecordsPerBlock 6,400 and maxVotesPerVoter 248), the
/// proposals' (`proposals::entry_params`) and the identity merges'
/// (`merges::entry_params`), keys ascending. The profile statements, the
/// identity extras and the AI row put none in it.
pub fn row10_params() -> Vec<Param> {
    let mut p = crate::ptdh::entry_params();
    p.extend(crate::proposals::entry_params());
    p.extend(crate::merges::entry_params());
    p.extend(crate::statements::entry_params());
    p.extend(crate::identity_extras::entry_params());
    p.extend(crate::ai::entry_params());
    p.sort_by_key(|(k, _)| *k);
    p
}

/// Row 11, rule version 11: row 10's definition with
/// - escrow, both templates (`escrow::open`, `escrow::open_prize`, P61
///   1.33: "two templates, one row");
/// - fee sponsors, both modes (`sponsor::open`, `sponsor::open_mode2`,
///   1.34: "two modes, one row");
/// - held transfers from addresses (`held_transfers::open`, 1.35);
/// - the identity control rule (`control::open`, 1.40);
/// - one key a merge (`merge_key_once::open`, 1.32);
/// - and, last, failing closed (`fail_closed::open`, 1.36): no transaction
///   takes a wallet's record for an account's policy.
///
/// Its price table stays row 9's; each family's operations carry their own
/// opWork (`work`). It registers `params::KEYS_ROW11_ADDED`, and its entry
/// sets them (`row11_params`).
fn row11(d: &mut Definition) {
    crate::escrow::open(d);
    crate::escrow::open_prize(d);
    crate::sponsor::open(d);
    crate::sponsor::open_mode2(d);
    crate::held_transfers::open(d);
    crate::control::open(d);
    crate::merge_key_once::open(d);
    crate::fail_closed::open(d);
}

/// Row 11's entry (3.2, 3.3): escrow's (`escrow::entry_params`), the fee
/// sponsors' (`sponsor::entry_params`), held transfers' at rule version 11
/// (`held_transfers::entry_params_at`, heldFromRuleVersion 11) and the
/// identity control rule's (`control::entry_params`), keys ascending.
pub fn row11_params() -> Vec<Param> {
    let mut p = crate::escrow::entry_params();
    p.extend(crate::sponsor::entry_params());
    p.extend(crate::held_transfers::entry_params_at(11));
    p.extend(crate::control::entry_params());
    p.sort_by_key(|(k, _)| *k);
    p
}

/// Row 12, rule version 12: row 11's definition with
/// - created assets (`assets::open`, P61 1.18) and the 6529 NFT with its
///   held sends (`nft::open`, `nft_held::open`, 1.22);
/// - the identity's validator seat (`validator_seat::open`);
/// - 6529 AI's model list (`ai_models::open`), and the AI row's three
///   operations open to 1.29's wallet signers and 1.32's co-signers
///   (`ai::open_wallet_signers`);
/// - pTDH policy classes (`ptdh_classes::open`);
/// - the wait cap on a policy's DELAY (`delay_cap::open`, 1.12);
/// - the vote take-back, an amount-0 VOTE_SET (`vote_take_back::open`);
/// - strict wallet record reads (`wallet_record::open`);
/// - and no fee mode 2 sponsor for a wallet with its own rules
///   (`sponsor::open_mode2_no_rules`).
///
/// Its price table stays row 9's; each family's operations carry their own
/// opWork (`work`). It registers `params::KEYS_ROW12_ADDED`, and its entry
/// sets them with two keys of earlier rows (`row12_params`).
fn row12(d: &mut Definition) {
    crate::assets::open(d);
    crate::nft::open(d);
    crate::nft_held::open(d);
    crate::validator_seat::open(d);
    crate::ai_models::open(d);
    crate::ai::open_wallet_signers(d);
    crate::ptdh_classes::open(d);
    crate::delay_cap::open(d);
    crate::vote_take_back::open(d);
    crate::wallet_record::open(d);
    crate::sponsor::open_mode2_no_rules(d);
}

/// Row 12's entry (3.2, 3.3): created assets' (`assets::entry_params`), the
/// 6529 NFT's (`nft::entry_params`) and its held sends'
/// (`nft_held::entry_params`), the model list's, none
/// (`ai_models::entry_params`), and two keys of earlier rows
/// (`schedule::RULE_V12_ENTRY`): importRecordsPerBlock 6,293, which keeps
/// the worst block's commit records 100 under the limit, and
/// awardWalkDaysMax 1. Keys ascending, each at its key's CE width.
pub fn row12_params() -> Vec<Param> {
    let mut p = crate::assets::entry_params();
    p.extend(crate::nft::entry_params());
    p.extend(crate::nft_held::entry_params());
    p.extend(crate::ai_models::entry_params());
    p.extend(RULE_V12_ENTRY.iter().map(|&(k, v)| {
        let w = crate::params::key_type(k).expect("a key of 3.2").width();
        (k, v.to_be_bytes()[8 - w..].to_vec())
    }));
    p.sort_by_key(|(k, _)| *k);
    p
}

/// Row 13, rule version 13 (P61): row 12's
/// definition with
/// - the Ethereum input and reading Ethereum by proof (`eth_input::open`,
///   "Ethereum input: rule version 13", "Reading Ethereum by proof: rule
///   version 13"), EXTERNAL_CHECKPOINT_SUBMIT and EXTERNAL_INPUT_SUBMIT;
/// - the handle corrections (`handle_fix::open`, "Handle corrections:
///   rule version 13"), the import's kind 3 from the file handleFixFileHash
///   names;
/// - the settle's bounded start and the marks' clean-up
///   (`settle_start::open`, 7.5);
/// - a shared account's cancel rule (`shared_cancels::open`, 1.29, 1.36);
/// - and no helper key counting for a member wallet
///   (`member_helpers::open`).
///
/// Batch payments (BATCH_TRANSFER, 0x0909) are not in it: rule version
/// 18's row opens them (`batch::open`). Its price table stays row 9's. It registers
/// `params::KEYS_ROW13_ADDED`, and its entry sets them (`row13_params`).
/// From it 3.2's commit rule counts jointly (`commit_joint`).
fn row13(d: &mut Definition) {
    crate::eth_input::open(d);
    crate::handle_fix::open(d);
    crate::settle_start::open(d);
    crate::shared_cancels::open(d);
    crate::member_helpers::open(d);
}

/// Row 13's entry (3.3), keys ascending: handleFixFileHash at zero, no
/// file named, and the Ethereum input's keys at `eth_input::ENTRY`'s
/// values with ethStart zero (`eth_input::entry_params`). The release's
/// data cut sets the real file's keccak256 and the start at its entry
/// (`schedule-cut --set rv13=... --handle-fixes rv13=FILE --eth-start
/// rv13=NODE_FILE --eth-start rv13=LIGHT_CLIENT_FILE`), as row 7's
/// wavesImportFileHash. handleFixFileHash zero names no file; a schedule
/// refuses the entry while its ethStart is zero (3.2's rule 2).
pub fn row13_params() -> Vec<Param> {
    let mut out = vec![(crate::params::HANDLE_FIX_FILE_HASH, crate::hash::ZERO32.to_vec())];
    out.extend(crate::eth_input::entry_params());
    out
}

/// Row 14, rule version 14 (P61): row 13's
/// definition with
/// - the 6529 NFT market and heirs for merged identities
///   (`market::open`, which sets `heirs`);
/// - and the validator seat's reads in IDENTITY_EXIT's and the keyed
///   IDENTITY_MERGE's admission (`seat_admission::open`).
///
/// Its price table stays row 9's. It registers `params::KEYS_ROW14_ADDED`,
/// the market's two keys, and its entry sets them (`row14_params`).
fn row14(d: &mut Definition) {
    crate::market::open(d);
    crate::seat_admission::open(d);
}

/// Row 14's entry (3.3): the market's keys at `market::ENTRY`'s values,
/// keys ascending.
pub fn row14_params() -> Vec<Param> {
    crate::market::entry_params()
}

/// Row 15, rule version 15 (P61, the row's pin): row
/// 14's definition with
/// - shared account rule changes by proposal and member approvals
///   (`proposal_actions::open`), over rule version 13's helper rule, which
///   row 13's `member_helpers::open` set and this row keeps;
/// - and 6529 AI's paid channels (`ai_channels::open`), second.
///
/// Its price table stays row 9's. It registers `params::KEYS_ROW15_ADDED`,
/// proposal actions' gate key and the channels' five, and its entry sets
/// them (`row15_params`).
fn row15(d: &mut Definition) {
    crate::proposal_actions::open(d);
    crate::ai_channels::open(d);
}

/// Row 15's entry (3.3): proposalFormsFromRuleVersion at 15
/// (`proposal_actions::entry_params`), then the channels' keys at
/// `ai_channels::ENTRY`'s values (`ai_channels::entry_params`), keys
/// ascending.
pub fn row15_params() -> Vec<Param> {
    let mut out = crate::proposal_actions::entry_params();
    out.extend(crate::ai_channels::entry_params());
    out
}

/// Row 17, rule version 17 (P61, the draft rules
/// :26704-29488): row 16's definition with
/// - submission edits (`submission_edit::open`, "Submission edits: rule
///   version 17", :26704): SUBMISSION_EDIT at opVersion 1, wallet-only at
///   principal p and in no grant's list, the handler's 15-minute window a
///   rule constant;
/// - delayed large payments (`holds::open`, "Delayed large payments: rule
///   version 17", :27970): PAYMENT_HOLD at opVersion 1, and every rule of
///   the section, which `Rules::payments_held` reads;
/// - founder-run champions (`champions::open`, "Founder-run champions:
///   rule version 17", :27038): CHAMPION_CREATE, STORE_ROOT_SET and
///   CHAMPION_UPDATE at opVersion 1, and the section's rules, its changes
///   to identity operations (:27646) among them;
/// - and, last, co-signing through a wallet's own rules (`cosign::open`,
///   "Co-signing through a wallet's own rules: rule version 17", :28543),
///   which opens no operation. Its flag also turns on 1.36's take-back
///   that sticks (point 15, :24412): a member's WITHDRAW leaves a take-back
///   entry, and a bearer approval for that member is refused while it
///   stands.
///
/// Submission edits set no flag and register no key. The three flags it
/// sets go in that order in the definition's fields and digest:
/// `payment_holds`, `champions`, `wallet_cosign`. Its price
/// table stays row 9's; each family's operations carry their own opWork
/// (`work`). It registers
/// `params::KEYS_ROW17_ADDED`, the delayed payments' three keys (3.2's
/// [16]) and walletCosignFromRuleVersion (3.2's [17]), and its entry sets
/// them (`row17_params`).
///
/// The define opens submission edits first, as the spec orders the
/// sections.
fn row17(d: &mut Definition) {
    crate::submission_edit::open(d);
    crate::holds::open(d);
    crate::champions::open(d);
    crate::cosign::open(d);
}

/// Row 17's entry (3.3), keys ascending: the delayed payments' keys at
/// `holds::ENTRY`'s values (`holds::entry_params`), then
/// walletCosignFromRuleVersion at 17 (`cosign::entry_params_at`). The
/// champions and submission edits register none.
pub fn row17_params() -> Vec<Param> {
    let mut out = crate::holds::entry_params();
    out.extend(crate::cosign::entry_params_at(17));
    out.extend(crate::champions::entry_params());
    out
}

/// Row 18, rule version 18 (P61, the draft rules): row
/// 17's definition with, in the spec's order of sections,
/// - the four NFT content changes (`content::open`, :10642),
///   including the holder's CONTENT_ACCEPT;
/// - the listed contracts on the Ethereum input (`eth_lines::open`, 1.24,
///   :11142) and the outbox (`outbox::open`, 1.25, :11793), which open no
///   operation: their keys, which the row registers, are their gates;
/// - the bridge (`bridge::open`, 1.26, :12184): BRIDGE_LOCK, BRIDGE_BURN
///   and BRIDGE_REFUND;
/// - the decision export (`decisions_export::open`, 1.28, :13066):
///   DECISION_EXPORT_SET;
/// - an Escrow that can't be read (`escrow_record::open`, 1.29, :14472),
///   which opens no operation and sets `escrow_read_strict`;
/// - the decision export and delivery jobs (`delivery::open`, 1.31,
///   :15292): DECISION_EXPORT, DELIVERY_JOB_FUND, DELIVERY_FEE_CLAIM and
///   DELIVERY_JOB_SETTLE;
/// - batch payments (`batch::open`, :23922): BATCH_TRANSFER;
/// - messaging devices (`mls_devices::open`, "Messaging devices and
///   records", :26004): MLS_DEVICE_SET and MLS_DEVICE_REMOVE;
/// - 6529 Approvals v2 on Ethereum (`approvals::open`, :30580):
///   APPROVAL_PROVE, keyType 3 and `eth_approvals`;
/// - the four curation operations (`curation::open`, :31940);
/// - and, last, private groups (`private_groups::open`, "Private groups",
///   :32444): its six operations and keyType 4.
///
/// The draft kept 18 as a placeholder for champion key creation (:29490).
/// Row 19 calls `champion_keys::open`. Row 18 sets two flags, in field and
/// digest order: `escrow_read_strict`, `eth_approvals`. Its price table
/// stays row 9's; each family's operations carry their own opWork (`work`).
///
/// It registers `params::KEYS_ROW18_ADDED`, 3.2's [18] keys: the
/// approvals' three, the bridge's twenty, the decision export's and the
/// delivery jobs' seven, the outbox's two and the listed contracts' 34.
/// Its entry sets them, with maxTxWork and ethAttestWindow
/// (`row18_params`), and opens nothing the spec keeps shut on the first
/// chain: approvalsContract is zero, so no keyType 3 and no
/// APPROVAL_PROVE; no line is listed (each ethLine and bridge line empty),
/// so the bridge locks nothing; and outboxValueRegister and
/// outboxOpenRegister are 0. deliveryOpen is 1, the section's opening
/// value.
fn row18(d: &mut Definition) {
    crate::content::open(d);
    crate::eth_lines::open(d);
    crate::outbox::open(d);
    crate::bridge::open(d);
    crate::decisions_export::open(d);
    crate::escrow_record::open(d);
    crate::delivery::open(d);
    crate::batch::open(d);
    crate::mls_devices::open(d);
    crate::approvals::open(d);
    crate::curation::open(d);
    crate::private_groups::open(d);
}

/// Row 18's entry (3.3), keys ascending: the approvals' four with
/// approvalsContract zero (`approvals::entry_params`, maxTxWork 6,150,000
/// among them), the bridge's twenty (`bridge::entry_params`), the decision
/// export's and delivery jobs' seven (`delivery::entry_params`), the
/// outbox's two (`outbox::entry_params`) and the listed contracts' 34 with
/// ethAttestWindow 1 (`eth_lines::entry_params`): 68. The other families
/// register none.
pub fn row18_params() -> Vec<Param> {
    let mut out = crate::approvals::entry_params(&[0; 20]);
    out.extend(crate::bridge::entry_params());
    out.extend(crate::delivery::entry_params());
    out.extend(crate::outbox::entry_params());
    out.extend(crate::eth_lines::entry_params());
    out.sort_by_key(|(k, _)| *k);
    out
}

fn no_params() -> Vec<Param> {
    Vec::new()
}

/// Rule version 3's entry (`schedule::RULE_V3_ENTRY`), each a uint16.
fn rule_v3_params() -> Vec<Param> {
    RULE_V3_ENTRY.iter().map(|(k, v)| (*k, v.to_be_bytes().to_vec())).collect()
}

/// Rule version 4's entry (`schedule::RULE_V4_ENTRY`), a uint32.
fn rule_v4_params() -> Vec<Param> {
    RULE_V4_ENTRY.iter().map(|(k, v)| (*k, v.to_be_bytes().to_vec())).collect()
}

/// The definition of rule version `v` of the first chain: its row's
/// folded over the rows before it, from rule set L's; the switch's, the
/// last row's. `None` for a version this crate does not know
/// (`params::is_known_version`). Each built once.
pub fn definition(v: u32) -> Option<&'static Definition> {
    static DEFINITIONS: OnceLock<Vec<Definition>> = OnceLock::new();
    if !crate::params::is_known_version(v) {
        return None;
    }
    let defs = DEFINITIONS.get_or_init(|| {
        let mut d = Definition::later().clone();
        let mut out = Vec::with_capacity(FIRST_CHAIN.len() + 1);
        for row in &FIRST_CHAIN {
            (row.define)(&mut d);
            out.push(d.clone());
        }
        // The switch: the last row's (3.6).
        out.push(d);
        out
    });
    defs.get(v as usize - 1)
}

/// Whether a release may carry the switch's entry (3.6), or any entry past
/// it: not yet. While this is false, chain-node's release schedule refuses
/// an entry at or past `rules::FIRST_CHAIN_SWITCH_RULE_VERSION`, whatever
/// the dormant rows are (`release_schedule::unschedulable`): at the cut's
/// `--set` (schedule-cut) and at the entries a release's schedule makes.
/// The switch is not a dormant row, and isn't marked as one: a dormant row
/// is composed and not live, and the switch has no row while no release
/// carries its entry (the module's doc).
///
/// It flips to true only in the release that activates the switch,
/// never because a test view or a devnet schedules the switch. The tests
/// that show the flip works set it for their own thread alone.
pub const SWITCH_SCHEDULABLE: bool = false;

/// Whether rule version `v` is a dormant row of the table (`Version::dormant`):
/// no release carries an entry raising to it.
pub fn dormant(v: u32) -> bool {
    usize::try_from(v).ok().and_then(|v| v.checked_sub(1)).and_then(|i| FIRST_CHAIN.get(i)).is_some_and(|r| r.dormant)
}

/// The params rule version `v`'s entry carries: its row's, and `None` for
/// rule version 1 (entry 0 sets every key), the switch (3.6 builds its own)
/// and a version this crate does not know.
pub fn entry_params(v: u32) -> Option<Vec<Param>> {
    let i = usize::try_from(v).ok()?.checked_sub(1)?;
    (i >= 1).then(|| FIRST_CHAIN.get(i).map(|row| (row.entry)())).flatten()
}

#[cfg(test)]
mod eligibility07;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;

    /// A dormant row stays last (the module's doc): every row a release may
    /// schedule comes before every dormant row, so a new day's row added
    /// after a dormant one fails here.
    #[test]
    fn the_dormant_rows_are_last() {
        let first = FIRST_CHAIN.iter().position(|r| r.dormant).unwrap_or(FIRST_CHAIN.len());
        assert!(FIRST_CHAIN[first..].iter().all(|r| r.dormant), "a row a release may schedule after a dormant one");
        // The release carries every rule through 21. Any dormant rows
        // added for future rehearsals have to come after them.
        assert!((1..=21).all(|v| !dormant(v)), "rules 1 through 21 must be schedulable");
        assert!(!dormant(0) && !dormant(crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION), "no row, the switch");
    }

    #[test]
    fn first_chain_opens_both_champion_key_operations_together() {
        for version in 1..=21 {
            let row = definition(version).unwrap();
            assert_eq!(row.champion_keys, version >= 19);
            for &code in &crate::champion_keys::OPS {
                assert_eq!(row.runs(code, 1), version >= 19);
                assert!(!row.runs(code, 2));
            }
        }
    }

    #[test]
    fn the_switch_follows_the_last_row() {
        assert_eq!(FIRST_CHAIN_SWITCH_RULE_VERSION, FIRST_CHAIN.len() as u32 + 1);
        assert_eq!(FIRST_CHAIN_SWITCH_RULE_VERSION, 22);
        assert!(!dormant(19) && !dormant(20) && !dormant(21));
        assert_ne!(definition(19), definition(18));
        assert_eq!(definition(19).unwrap().ops.len(), 213);
        assert_eq!(definition(20).unwrap().ops.len(), 308);
        assert!(definition(20).unwrap().ops.starts_with(&definition(19).unwrap().ops));
        assert_eq!(definition(21), definition(20));
        assert_eq!(definition(22), definition(21));
        assert_eq!(entry_params(19), Some(crate::rules::Rules::joint_entry()));
        let entry = entry_params(20).unwrap();
        assert_eq!(entry.len(), 15);
        assert_eq!(entry[0].0, crate::params::SECTION_CAP_BASE + crate::actions::STORE_SECTION);
        assert_eq!(entry[2], (crate::params::AUDIT_REF_MAX, vec![1]));
        assert_eq!(&entry[3..8], crate::params::nft_agreement_entry());
        assert_eq!(&entry[8..14], crate::params::nft_bridge_entry());
        assert_eq!([entry[1].clone(), entry[14].clone()].as_slice(), crate::glamsterdam::horizon_params());
        assert_eq!(entry_params(21), Some(row21_params()));
        assert!(entry_params(22).is_none());
        let draft = Definition::of(&crate::rules::Rules::rule19_devnet([7; 32]));
        assert_ne!(&draft, definition(18).unwrap());
        assert_ne!(definition(18), definition(17), "row 18 opens the bridge, devices, approvals, more");
        assert_ne!(definition(17), definition(16), "row 17 opens edits, holds, the champions and co-signing");
        assert_eq!(definition(16), definition(15), "row 16 changes nothing: its definition is row 15's");
        assert_eq!(definition(8), definition(7), "row 8's handle limits are keyed: its definition is row 7's");
        assert_ne!(definition(9), definition(8), "row 9 opens the shared accounts, passkeys and wallet rules");
        assert_ne!(definition(10), definition(9), "row 10 opens proxy TDH, proposals, merges, statements, extras, AI");
        assert_ne!(definition(11), definition(10), "row 11 opens escrow, sponsors, held transfers, control, more");
        assert_ne!(definition(12), definition(11), "row 12 opens assets, the NFT, the seat, the model list, more");
        assert_ne!(definition(13), definition(12), "row 13 opens the handle corrections, the settle start, more");
        assert_ne!(definition(14), definition(13), "row 14 opens the seat count, the market and heirs");
        assert_ne!(definition(15), definition(14), "row 15 opens proposal actions and the paid channels");
        assert!(definition(0).is_none() && definition(crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION + 1).is_none());
    }

    /// Row 17 opens submission edits, delayed large payments, founder-run
    /// champions and co-signing, in that order, and nothing else: its
    /// definition is row 16's with each family's `open`, and no row before
    /// it holds any of the three flags or runs SUBMISSION_EDIT.
    #[test]
    fn row_17_opens_edits_holds_the_champions_and_co_signing() {
        let (d16, d17) = (definition(16).unwrap(), definition(17).unwrap());
        let mut want = d16.clone();
        crate::submission_edit::open(&mut want);
        crate::holds::open(&mut want);
        crate::champions::open(&mut want);
        crate::cosign::open(&mut want);
        assert_eq!(d17, &want, "row 16's definition with the four families' open");
        assert!(d17.payment_holds && d17.champions && d17.wallet_cosign);
        assert!(!d17.champion_keys, "champion key creation starts in row 19");
        for v in 1..=16 {
            let d = definition(v).unwrap();
            assert!(!d.payment_holds && !d.champions && !d.wallet_cosign, "rule version {v}");
            assert!(!d.runs(code::SUBMISSION_EDIT, 1), "rule version {v} runs no edit");
        }
        let added: Vec<(u16, u16)> = d17.ops.iter().copied().filter(|o| !d16.ops.contains(o)).collect();
        let opened = [
            code::SUBMISSION_EDIT,
            code::PAYMENT_HOLD,
            code::CHAMPION_CREATE,
            code::STORE_ROOT_SET,
            code::CHAMPION_UPDATE,
        ];
        assert_eq!(added, opened.map(|c| (c, 1)), "its operations, in the order the define opens them");
        assert!(d17.runs(0x060C, 1), "SUBMISSION_EDIT, first");
        assert!(d17.wallet_only_ops.contains(&code::SUBMISSION_EDIT) && !d16.wallet_only_ops.contains(&0x060C));
        assert!(!d17.grant_ops.contains(&code::SUBMISSION_EDIT) && !d17.principal_zero_ops.contains(&0x060C));
        assert_eq!(FIRST_CHAIN[16].keys_added, crate::params::KEYS_ROW17_ADDED);
    }

    /// Row 18 opens rule version 18's families over row 17's definition, in
    /// the order its define calls them, and nothing else: its definition
    /// is row 17's with each family's `open`. Champion key creation stays
    /// shut, and no row before 18 holds either flag it sets or runs any
    /// operation it adds.
    #[test]
    fn row_18_opens_its_families_and_not_champion_keys() {
        let (d17, d18) = (definition(17).unwrap(), definition(18).unwrap());
        let mut want = d17.clone();
        crate::content::open(&mut want);
        crate::eth_lines::open(&mut want);
        crate::outbox::open(&mut want);
        crate::bridge::open(&mut want);
        crate::decisions_export::open(&mut want);
        crate::escrow_record::open(&mut want);
        crate::delivery::open(&mut want);
        crate::batch::open(&mut want);
        crate::mls_devices::open(&mut want);
        crate::approvals::open(&mut want);
        crate::curation::open(&mut want);
        crate::private_groups::open(&mut want);
        assert_eq!(d18, &want, "row 17's definition with the families' open");
        assert!(d18.escrow_read_strict && d18.eth_approvals);
        assert!(!d18.champion_keys, "champion key creation's 18 is a placeholder");
        assert!(crate::champion_keys::OPS.iter().all(|c| !d18.runs(*c, 1)));
        let added: Vec<(u16, u16)> = d18.ops.iter().copied().filter(|o| !d17.ops.contains(o)).collect();
        let opened: Vec<(u16, u16)> = crate::content::OPS
            .iter()
            .chain(&crate::bridge::OPS)
            .chain(&crate::decisions_export::OPS)
            .chain(&crate::delivery::OPS)
            .chain(&[code::BATCH_TRANSFER])
            .chain(&crate::mls_devices::OPS)
            .chain(&[crate::approvals::APPROVAL_PROVE])
            .chain(&crate::curation::OPS)
            .chain(&crate::private_groups::OPS)
            .map(|&c| (c, 1))
            .collect();
        assert_eq!(added, opened, "its operations, in the order the define opens them");
        assert_eq!(added.len(), 26);
        let types: Vec<u8> = d18.key_types.iter().copied().filter(|t| !d17.key_types.contains(t)).collect();
        assert_eq!(types, [crate::approvals::KEY_TYPE_CONTRACT, crate::private_groups::KEY_TYPE_EPOCH]);
        for v in 1..=17 {
            let d = definition(v).unwrap();
            assert!(!d.escrow_read_strict && !d.eth_approvals && !d.champion_keys, "rule version {v}");
            assert!(added.iter().all(|o| !d.ops.contains(o)), "rule version {v}");
        }
        assert_eq!(FIRST_CHAIN[17].keys_added, crate::params::KEYS_ROW18_ADDED);
    }

    // Rule versions 1 to 5's definitions are held to the pre-table oracle
    // in tests/rule_versions.rs, not to `Rules::v1`, which the table builds.

    #[test]
    fn define_with_its_own_definition_changes_nothing() {
        for r in [Rules::v1([4; 32]), Rules::with_later_ops([4; 32])] {
            let mut x = r.clone();
            x.define(&Definition::of(&r));
            assert_eq!(x, r);
        }
    }

    /// Every rule set a schedule can start from, at every rule version 0 to
    /// 14: rule version 1's, rule set L's and each of rule set L's logs
    /// registries (bits 0 to 7). For each, the gates that read registered
    /// keys give what `RuleSet::is_l` gave before them (rc.24): identities,
    /// 3.2's [L]-key faults on a rule set that breaks every [L] rule, and
    /// the price table its kind priced at.
    #[test]
    fn the_key_gates_equal_rule_set_ls_gate_everywhere() {
        let l_faults = |r: &Rules| {
            let all = [
                "maxPendingPerSender positive",
                "maxPendingPerRecipient positive",
                "minPendingAmount positive",
                "policyFeePerDay positive",
                "pendingExpiryMs from a day to 365 days",
                "recoveryDelayMs from a day to 365 days",
                "policyDelayMs from a day to 365 days",
                "maxSharedMembers from 1 to 16, the signature list's room",
                "maxProposalMs at least a day, maxOpenProposals positive",
                "maxWalletsPerIdentity from 4 (Ethereum's limit) to 16",
                "seniorDays positive, keepWaitMs at least a day, maxMergedAliases from 1 to 8",
                "maxRepReads from 1 to 256",
            ];
            let got = r.faults_test_only();
            all.iter().filter(|m| got.iter().any(|f| f == *m)).count()
        };
        let breaks_every_l_rule = |r: Rules| Rules {
            max_pending_per_sender: 0,
            max_pending_per_recipient: 0,
            min_pending_amount: 0,
            policy_fee_per_day: 0,
            pending_expiry_ms: 0,
            recovery_delay_ms: 0,
            policy_delay_ms: 0,
            max_shared_members: 0,
            max_proposal_ms: 0,
            max_wallets_per_identity: 0,
            senior_days: 0,
            max_rep_reads: 0,
            max_merged_aliases: 0,
            ..r
        };
        let mut starts = vec![Rules::v1([1; 32]), Rules::with_later_ops([1; 32])];
        starts.extend((1..=0b111).map(|bits| Rules::with_later_ops_logs([1; 32], bits)));
        for base in starts {
            for v in 0..=14 {
                let r = Rules { version: v, min_tx_rule_version: v.max(1), ..base.clone() };
                let l = r.rule_set.is_l();
                // Rule versions 1 to 5 hold no [L] key; rows 6 on and the
                // switch after them hold 0x0605-0x060A and 0x0613, of which
                // maxWalletsPerIdentity alone has a bound (1.14).
                let row6 = !l && (6..=FIRST_CHAIN_SWITCH_RULE_VERSION).contains(&v);
                // Row 9 on registers the shared accounts row's four [L]
                // keys (`params::KEYS_MULTISIG`), each with its bound.
                let row9 = !l && (9..=FIRST_CHAIN_SWITCH_RULE_VERSION).contains(&v);
                // Row 10 on registers proposal mode's [L] keys, which give
                // two faults (maxProposalMs and maxOpenProposals' one, and
                // maxRepReads'), and the merges' maxMergedAliases, a third.
                let row10 = !l && (10..=FIRST_CHAIN_SWITCH_RULE_VERSION).contains(&v);
                // Row 11 on registers held transfers' four pending [L] keys,
                // each with its bound (seniorDays shares the merges' fault).
                let row11 = !l && (11..=FIRST_CHAIN_SWITCH_RULE_VERSION).contains(&v);
                assert_eq!(r.identities(), l || row6, "{:?} bits {} at {v}", r.rule_set.kind(), r.rule_set.log_keys());
                let n = l_faults(&breaks_every_l_rule(r.clone()));
                let want = if l {
                    12
                } else {
                    usize::from(row6) + 4 * usize::from(row9) + 3 * usize::from(row10) + 4 * usize::from(row11)
                };
                assert_eq!(n, want, "{:?} bits {} at {v}", r.rule_set.kind(), r.rule_set.log_keys());
                assert_eq!(r.price_table, r.rule_set.kind().price_table());
            }
        }
    }

    #[test]
    fn the_entries_of_rule_versions_2_to_4() {
        assert_eq!(entry_params(1), None);
        assert_eq!(entry_params(2), Some(vec![]));
        assert_eq!(entry_params(3).unwrap().len(), 4);
        assert_eq!(entry_params(4), Some(vec![(0x0105, 15_000u32.to_be_bytes().to_vec())]));
        assert_eq!(entry_params(5), Some(crate::schedule::rule_v5_params()));
        assert_eq!(entry_params(6), Some(crate::membership::entry_params([0; 32])));
        assert_eq!(entry_params(7), Some(crate::waves::entry_params([0; 32])));
        assert_eq!(entry_params(8), Some(crate::handles::entry_params()));
        let mut nine = crate::multisig::entry_params();
        nine.extend(crate::wallet_rules::entry_params());
        assert_eq!(entry_params(9), Some(nine.clone()));
        assert!(nine.iter().map(|(k, _)| *k).eq(crate::params::KEYS_ROW9), "row 9's entry sets its keys, ascending");
        let ten = entry_params(10).unwrap();
        assert_eq!(ten, row10_params());
        assert!(ten.windows(2).all(|w| w[0].0 < w[1].0), "row 10's entry, keys ascending, each once");
        let set: Vec<u16> = ten.iter().map(|(k, _)| *k).collect();
        assert!(crate::params::KEYS_ROW10.iter().all(|k| set.contains(k)), "row 10's entry sets its keys");
        assert_eq!(set.len(), crate::params::KEYS_ROW10.len() + 2, "and importRecordsPerBlock and maxVotesPerVoter");
        let eleven = entry_params(11).unwrap();
        assert_eq!(eleven, row11_params());
        assert!(eleven.windows(2).all(|w| w[0].0 < w[1].0), "row 11's entry, keys ascending, each once");
        assert!(eleven.iter().map(|(k, _)| *k).eq(crate::params::KEYS_ROW11_ADDED), "row 11's entry sets its keys");
        let twelve = entry_params(12).unwrap();
        assert_eq!(twelve, row12_params());
        assert!(twelve.windows(2).all(|w| w[0].0 < w[1].0), "row 12's entry, keys ascending, each once");
        let set: Vec<u16> = twelve.iter().map(|(k, _)| *k).collect();
        let (earlier, own): (Vec<u16>, Vec<u16>) = set.iter().copied().partition(|k| [0x061D, 0x090D].contains(k));
        assert!(own.iter().copied().eq(crate::params::KEYS_ROW12_ADDED), "row 12's entry sets its keys");
        assert_eq!(earlier, [0x061Du16, 0x090D], "and importRecordsPerBlock and awardWalkDaysMax");
        assert!(twelve.contains(&(0x061D, 6_293u32.to_be_bytes().to_vec())), "importRecordsPerBlock 6,293");
        assert!(twelve.contains(&(0x090D, 1u16.to_be_bytes().to_vec())), "awardWalkDaysMax 1");
        assert_eq!(entry_params(16), Some(vec![]), "row 16 sets no key");
        let seventeen = entry_params(17).unwrap();
        assert_eq!(seventeen, row17_params());
        assert!(seventeen.windows(2).all(|w| w[0].0 < w[1].0), "row 17's entry, keys ascending, each once");
        let keys: Vec<u16> = seventeen.iter().map(|(k, _)| *k).collect();
        assert_eq!(keys, crate::params::KEYS_ROW17_ADDED, "row 17's entry sets its keys");
        assert_eq!(
            seventeen,
            [
                (0x0691, 10u16.to_be_bytes().to_vec()),
                (0x0692, 172_800_000u64.to_be_bytes().to_vec()),
                (0x0693, 604_800_000u64.to_be_bytes().to_vec()),
                (0x0694, 17u32.to_be_bytes().to_vec()),
            ],
            "holdWindowFactor 10, holdDelayMs 2 days, holdLifeMs 7 days, walletCosignFromRuleVersion 17"
        );
        let eighteen = entry_params(18).unwrap();
        assert_eq!(eighteen, row18_params());
        assert!(eighteen.windows(2).all(|w| w[0].0 < w[1].0), "row 18's entry, keys ascending, each once");
        let set: Vec<u16> = eighteen.iter().map(|(k, _)| *k).collect();
        let (earlier, own): (Vec<u16>, Vec<u16>) =
            set.iter().copied().partition(|k| [0x0603, crate::params::ETH_ATTEST_WINDOW].contains(k));
        assert!(own.iter().copied().eq(crate::params::KEYS_ROW18_ADDED), "row 18's entry sets its keys");
        assert_eq!(earlier, [0x0603u16, 0x1210], "and maxTxWork and ethAttestWindow");
        let value = |k: u16| eighteen.iter().find(|p| p.0 == k).map(|p| p.1.clone()).unwrap();
        assert_eq!(value(0x0603), 6_150_000u64.to_be_bytes(), "maxTxWork 6,150,000");
        assert_eq!(value(crate::params::ETH_ATTEST_WINDOW), 1u16.to_be_bytes(), "ethAttestWindow 1");
        // What keeps the spec's shut families shut: approvalsContract zero
        // (no keyType 3, no APPROVAL_PROVE); no listed contract and no bridge
        // line (each 0 bytes of its CE, unset); no register. deliveryOpen is
        // the section's opening value, 1.
        assert_eq!(value(crate::params::APPROVALS_CONTRACT), [0; 20], "approvalsContract zero, the gate shut");
        let unset = |k: u16| value(k).iter().all(|b| *b == 0);
        let lines = (1..=crate::params::ETH_LINES).map(|i| crate::params::ETH_LINE_BASE + i);
        assert!(lines.clone().all(unset), "no ethLine listed");
        let bridge = crate::params::KEYS_BRIDGE[4..].iter().copied();
        assert!(bridge.clone().all(unset), "no bridge line or contract");
        assert_eq!((lines.count(), bridge.count()), (32, 16));
        assert_eq!(value(crate::params::OUTBOX_VALUE_REGISTER), [0, 0], "no value register");
        assert_eq!(value(crate::params::OUTBOX_OPEN_REGISTER), [0, 0], "no open register");
        assert_eq!(value(crate::params::DELIVERY_OPEN), [1], "deliveryOpen 1, the section's opening value");
        assert_eq!(value(crate::params::MAX_ETH_LINES), 32u16.to_be_bytes(), "maxEthLines 32");
        assert_eq!(eighteen.len(), 68);
        assert_eq!(entry_params(FIRST_CHAIN_SWITCH_RULE_VERSION), None);
    }
}
