//! The plain words of the chain routes' refusals: one table, so the page,
//! `validator status` and the log say the same thing for a code. A row
//! reads as a holder reads it, with no code in it; the code travels beside
//! it in the 409's body.
//!
//! Rows: 8.1's chain authorization (CHAIN-SPEC 8.1's checks 1 to 12,
//! check 7's 0x2C28 AUTH_REF_BLOCK among them from rule version 2), the
//! three codes of 6529 AI's providers (1.17, the AI row), and a
//! transfer's (1.3): its draft's and its submit's refusals before
//! anything is sent ([`Transfer`]), and one its block ran with a non-zero
//! result ([`failed_transfer`]). A transfer this node's pool lets go reads
//! as waiting until the chain's time passes its expiry, since it may still
//! land; when every pool would let it go too (fees past its limit, a
//! wallet short of it, its hour over), [`left_words`] say why.

use chain_tx::codes::{self, Reject};
use node_api::chain::Refusal;

/// The words for a code the table has no row for.
pub const UNLISTED: &str = "The chain refused this. This validator's log has the reason.";

/// A wallet whose rules record the chain can't read (chain-tx's
/// `wallet_record`): 0x0219's words, and the answer of a wallet read or a
/// draft that can't read the record.
pub const UNREADABLE_RULES: &str =
    "The chain can't read this wallet's rules, so it can't take anything this wallet signs. Nothing changed.";

/// The words of code `code` with detail `detail` (P40 §2.6: the field in
/// the upper 16 bits, the item in the lower), or `None` for a code the
/// table has no row for.
pub fn refusal_words(code: u16, detail: u32) -> Option<&'static str> {
    let field = detail >> 16;
    // Drafts this validator made that the chain can't take: the holder
    // can't fix them, only update. The log keeps the code and detail.
    let prepared = "This validator prepared an authorization the chain can't take. Nothing changed. Update the \
                    validator, then sign again.";
    Some(match code {
        codes::FIELD_RULE if field == 6 || field == 8 => prepared,
        codes::AUTH_KIND | codes::AUTH_KEYS | codes::AUTH_GRANT_SEEN => prepared,
        codes::BAD_SIGNATURE => {
            "The signature isn't this wallet's. Nothing changed. Sign again with the wallet this page shows."
        }
        codes::NONCANONICAL_SIGNATURE => {
            "Your wallet sent a signature in a form the chain doesn't take. Nothing changed. Sign again."
        }
        codes::AUTH_POP => {
            "The chain couldn't confirm that this computer holds its key. Nothing changed. Restart the validator, \
             then sign again."
        }
        codes::AUTH_ACCOUNT => {
            "This wallet can't authorize keys for this account. If it belongs to an identity on the 6529 chain, \
             the identity authorizes keys for its wallets. Nothing changed."
        }
        // As the superseded screen says it.
        codes::AUTH_VERSION => {
            "Another authorization of this wallet applied first. Nothing changed. Keys shows the keys it named."
        }
        codes::AUTH_DAY => {
            "The chain already took an authorization for this account today, and it takes one a day. Nothing \
             changed. Sign again after 00:00 UTC."
        }
        codes::AUTH_NO_TDH => {
            "This wallet's account holds no TDH on the day the chain reads, so it can't authorize. Nothing \
             changed. Switch to a wallet of an account with TDH."
        }
        // This validator's draft names the account's keys and this
        // computer's: only this computer's can be another account's.
        codes::KEY_NAMED => {
            "This computer's key already votes for another account. A key votes for one account. Nothing \
             changed. Replace it on Keys."
        }
        codes::KEY_CHANGED => {
            "This computer's key left another account less than two days ago. It can join this one two days \
             after it left. Nothing changed."
        }
        // 8.5: a fault is two conflicting votes (a double or surround
        // vote) or two blocks for one slot, and option (c) bars its key.
        codes::KEY_BARRED => {
            "This computer's key signed two conflicting votes or two blocks for one slot, so the chain bars it. \
             Nothing changed. Replace it on Keys."
        }
        // 8.1 check 12. Room opens only as an entry leaves the list: the
        // lapse sweep after the 22:00 UTC fix, an authorization naming no
        // keys, a merge or a bar (the spec lane, 11 Nov). Under rule
        // version 1's values it doesn't occur.
        codes::AUTH_LIST_FULL => {
            "The chain's waiting list is full. Nothing changed. Room opens only after 22:00 UTC each day, as \
             inactive validators leave the list. Sign again after that."
        }
        // 8.1 check 7's bound from rule version 2 (0x2C28): the Ethereum
        // block a draft names, the light client's latest final one, is
        // more than 14,400 blocks past the cutoff of the newest TDH day the
        // chain applied. The next day's apply moves the cutoff on.
        codes::AUTH_REF_BLOCK => {
            "The chain's TDH is too far behind the Ethereum block this authorization names. Nothing changed. Sign \
             again after the chain's next TDH update."
        }
        codes::PENDING_CAP => {
            "This validator's queue for the chain is full. Try again in a few minutes. Nothing was sent."
        }
        codes::WALLET_POLICY_UNREADABLE => UNREADABLE_RULES,
        // 6529 AI's providers (1.17): codes of their handlers, in a block.
        // PROVIDER_UPDATE's pause or resume against the record's status.
        codes::STATUS => "This provider is already paused, or already active. The update changed nothing.",
        // SERVING_GRANT's checks 5 to 7 and 4.
        codes::SERVING_KEY => {
            "A serving key in this grant belongs to another provider, or the grant's proofs don't match its new \
             keys. The grant changed nothing."
        }
        codes::BAD_PATH_OR_SIG => "The grant's signature isn't the provider wallet's. The grant changed nothing.",
        _ => return None,
    })
}

// ---------------------------------------------------------- transfers

/// The node's own codes, beside P40's: a draft no longer valid, and a draft
/// sent already.
pub const DRAFT_EXPIRED: &str = "draft_expired";
pub const DRAFT_USED: &str = "draft_used";

/// Why a transfer's draft or submit is refused, before anything is sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transfer {
    /// To the address it is sent from (0x2901).
    ToItself,
    /// The amount and its most fee exceed what the wallet holds after its
    /// transfers still out, at the draft (0x1007).
    OverBalance,
    /// The same, at the submit (0x1007).
    NoLongerCovered,
    /// The amount alone exceeds it, at the draft, where an allowance pays
    /// the fee whatever the outcome (fee mode 1, 0x1007).
    OverBalanceFeeSponsored,
    /// The same, at the submit (0x1007).
    NoLongerCoveredFeeSponsored,
    /// The signature doesn't recover to the draft's wallet (0x0201).
    WrongSigner,
    /// The draft is unknown to this node, or from before a restart.
    DraftUnknown,
    /// The draft's hour passed.
    DraftLapsed,
    /// Another transfer, signed and sent since and still able to land, has
    /// the draft's nonce, or a block used it.
    DraftOvertaken,
    /// Sent already, with another signature.
    DraftUsed,
}

/// The 409 body of a transfer refused before anything was sent.
pub fn transfer_refusal(t: Transfer) -> Refusal {
    let chain = |code: u16| format!("0x{code:04X}");
    let (code, words) = match t {
        Transfer::ToItself => {
            (chain(codes::SELF_TRANSFER), "That's the address you're sending from. Nothing was sent.")
        }
        Transfer::OverBalance => (
            chain(codes::INSUFFICIENT_BALANCE),
            "This transfer, with the fee at its highest, comes to more than the wallet holds after its other \
             transfers. Nothing was sent.",
        ),
        Transfer::OverBalanceFeeSponsored => (
            chain(codes::INSUFFICIENT_BALANCE),
            "This transfer comes to more than the wallet holds after its other transfers. The sponsorship pays its \
             fee. Nothing was sent.",
        ),
        Transfer::NoLongerCoveredFeeSponsored => (
            chain(codes::INSUFFICIENT_BALANCE),
            "The wallet no longer holds enough for this transfer. The sponsorship pays its fee. Nothing was sent.",
        ),
        Transfer::NoLongerCovered => (
            chain(codes::INSUFFICIENT_BALANCE),
            "The wallet no longer holds enough for this transfer with the fee at its highest. Nothing was sent.",
        ),
        Transfer::WrongSigner => (
            chain(codes::BAD_SIGNATURE),
            "The signature isn't this wallet's. Nothing was sent. Sign again with the wallet this page shows.",
        ),
        Transfer::DraftUnknown => (
            DRAFT_EXPIRED.into(),
            "This validator no longer has this transfer ready to sign. Nothing was sent. Sign again.",
        ),
        Transfer::DraftLapsed => (
            DRAFT_EXPIRED.into(),
            "This was ready to sign for an hour and wasn't signed, so it lapsed. Nothing was sent.",
        ),
        Transfer::DraftOvertaken => (
            DRAFT_EXPIRED.into(),
            "Another transfer from this wallet went out in this one's place. Nothing was sent. Sign again.",
        ),
        Transfer::DraftUsed => (DRAFT_USED.into(), "This transfer was sent already. Nothing more was sent."),
    };
    Refusal { code, detail: 0, words: words.into() }
}

/// A transfer its block ran with a non-zero result, as a listed transfer's
/// `error`: its fee was charged and the amount didn't move.
pub fn failed_transfer(code: u16, detail: u32) -> Refusal {
    let words = match code {
        codes::INSUFFICIENT_BALANCE => {
            "When its block ran this transfer, the balance no longer covered it. Its fee was charged and the \
             amount didn't move."
        }
        codes::SELF_TRANSFER => "This transfer was to the address it came from. Its fee was charged and nothing moved.",
        _ => "The chain refused this transfer in its block. Its fee was charged and the amount didn't move.",
    };
    Refusal { code: format!("0x{code:04X}"), detail, words: words.into() }
}

/// The words of a code the pool's admission gives a transfer this node
/// drafted, or `None`. The draft is well formed and checked before it is
/// sent, so these are what changed between the draft and the pool: the
/// nonce, the time, the fees, the balance, the pool's room. They show
/// after the holder signed. `window` is the head's rules' nonceWindow,
/// the most transfers of a wallet the pool holds, when the read has it.
pub fn pool_words(code: u16, window: Option<u16>) -> Option<String> {
    let words = match code {
        codes::NONCE => "Another transfer from this wallet went out in this one's place. Nothing was sent. Sign again.",
        codes::NOT_YET_VALID => {
            "The chain is behind this computer's clock, so it can't take this transfer yet. Nothing was sent. \
             Sign again once it has caught up. If it happens again, check this computer's clock and time zone."
        }
        codes::EXPIRED => "This transfer's hour to go out passed before it was sent. Nothing was sent. Sign again.",
        codes::FEE_UNCOVERED => {
            "The fee rose past the highest this transfer was signed for. Nothing was sent. Sign again."
        }
        codes::INSUFFICIENT_BALANCE => {
            "The wallet no longer holds enough for this transfer with the fee at its highest. Nothing was sent."
        }
        codes::SELF_TRANSFER => "That's the address you're sending from. Nothing was sent.",
        // A session key's fee the anchor wallet pays counts against the
        // identity's daily fee allowance once it has signing rules (1.9).
        codes::FEE_ALLOWANCE_SPENT => {
            "Your identity has signing rules, so its session keys and the changes one wallet makes alone can \
             spend only a set amount in fees each day, and today's is spent. Nothing was sent. Try again \
             tomorrow, or send it with enough of your wallets for your spending rule."
        }
        codes::NONCE_WINDOW => {
            return Some(match window {
                Some(n) => format!(
                    "This wallet already has {n} transfers waiting. Nothing was sent. Sign again once one goes \
                     through."
                ),
                None => "This wallet has too many transfers waiting already. Nothing was sent. Sign again once one \
                         goes through."
                    .into(),
            });
        }
        codes::REPLACEMENT_UNDERPRICED => {
            "Another transfer from this wallet is waiting in this one's place. Nothing was sent. Sign again once \
             it goes through."
        }
        codes::UNDERPRICED => {
            "The chain's queue is full of transfers paying more. Nothing was sent. Sign again in a few minutes."
        }
        // 0x0385 MEMPOOL_TTL has no row: neither the pool nor P61 gives it.
        _ => return None,
    };
    Some(words.into())
}

/// The words for a transfer this node's pool let go after it was sent,
/// for a reason every pool shares (`send::say_left`): fees past its
/// `maxFee` (0x0305 naming header field 13), a wallet short of its reserve
/// (0x0305's other details, 0x1007), or its hour over (0x0303). They say
/// why; the page's heading says it was dropped or expired, and that
/// nothing was sent. `None` for any other code: a pool's own reason, or a
/// refusal at a restart's resend (a nonce another version used), after
/// which a block may still take it.
pub fn left_words(r: &Reject) -> Option<&'static str> {
    Some(match r.code {
        codes::FEE_UNCOVERED if *r == Reject::header(codes::FEE_UNCOVERED, 13) => {
            "Fees rose past the most it was signed for before a block took it."
        }
        codes::FEE_UNCOVERED | codes::INSUFFICIENT_BALANCE => {
            "The wallet no longer held enough for it and its fee before a block took it."
        }
        codes::EXPIRED => "No block took it within its hour.",
        _ => return None,
    })
}

/// [`left_words`] with the code and detail, for a waiting transfer's
/// `error`.
pub fn left_refusal(r: &Reject) -> Option<Refusal> {
    left_words(r).map(|words| Refusal { code: format!("0x{:04X}", r.code), detail: r.detail, words: words.into() })
}

/// The 409 body of the pool's refusal of a transfer: the shell's own words
/// when it gives them (its 0x0382 cases), else [`pool_words`]', else the
/// table's, else [`UNLISTED`]'s.
pub fn pool_refusal(r: &Reject, shell_words: &str, window: Option<u16>) -> Refusal {
    let words = if shell_words.is_empty() {
        pool_words(r.code, window).unwrap_or_else(|| refusal_words(r.code, r.detail).unwrap_or(UNLISTED).into())
    } else {
        shell_words.into()
    };
    Refusal { code: format!("0x{:04X}", r.code), detail: r.detail, words }
}

/// The 409 body of a chain refusal: P40's code as `0x` and 4 hex digits,
/// its detail, and the table's words, or [`UNLISTED`]'s.
pub fn refusal(r: &Reject) -> Refusal {
    Refusal {
        code: format!("0x{:04X}", r.code),
        detail: r.detail,
        words: refusal_words(r.code, r.detail).unwrap_or(UNLISTED).into(),
    }
}

/// The 409 body of a fee-mode-1 transfer draft's refusal (P61 "Fee
/// sponsors"): its code and detail, with the sponsor's words where step
/// 9's sponsor checks gave it, else the table's. `op`, `mode` and `modes`
/// are the transaction's operation and fee mode and the fee modes its rule
/// set opens for its signer, for 0x0309's words.
pub fn sponsor_refusal(r: &Reject, op: u16, mode: u8, modes: &[u8]) -> Refusal {
    match crate::api_mode::draft::sponsor_words(*r, op, mode, modes) {
        "" => refusal(r),
        words => Refusal { code: format!("0x{:04X}", r.code), detail: r.detail, words: words.into() },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every code 8.1's checks give has its row; the field tells 0x010D's
    /// two apart; a code with no row gets the fallback, its code beside it.
    #[test]
    fn every_authorization_refusal_has_words() {
        let checks = [
            codes::AUTH_KIND,
            codes::AUTH_KEYS,
            codes::AUTH_POP,
            codes::AUTH_ACCOUNT,
            codes::AUTH_VERSION,
            codes::AUTH_DAY,
            codes::AUTH_NO_TDH,
            codes::KEY_NAMED,
            codes::KEY_CHANGED,
            codes::AUTH_GRANT_SEEN,
            codes::KEY_BARRED,
            codes::AUTH_LIST_FULL,
            codes::BAD_SIGNATURE,
            codes::NONCANONICAL_SIGNATURE,
            codes::AUTH_REF_BLOCK,
            codes::PENDING_CAP,
        ];
        for c in checks {
            assert!(refusal_words(c, 0).is_some(), "0x{c:04X}");
        }
        // What this validator drafted wrong reads the same: update, sign
        // again (L10). 0x010D's fields 6 and 8 among them.
        let prepared = refusal_words(codes::AUTH_KIND, 0).unwrap();
        assert!(prepared.contains("Update the validator"));
        for r in [
            Reject::field(codes::FIELD_RULE, 6, 0),
            Reject::field(codes::FIELD_RULE, 8, 0),
            Reject::new(codes::AUTH_KEYS),
            Reject::new(codes::AUTH_GRANT_SEEN),
        ] {
            assert_eq!(refusal(&r).words, prepared, "0x{:04X}", r.code);
        }
        assert!(refusal_words(codes::PENDING_CAP, 0).unwrap().contains("Nothing was sent"));
        // The pool's refusals of a transfer: the shell's own words when it
        // gives them, else the pool's rows, else the table's.
        let fee = pool_refusal(&Reject::header(codes::FEE_UNCOVERED, 13), "", None);
        assert_eq!((fee.code.as_str(), fee.detail), ("0x0305", Reject::header(codes::FEE_UNCOVERED, 13).detail));
        assert!(fee.words.starts_with("The fee rose"));
        assert_eq!(pool_refusal(&Reject::new(codes::PENDING_CAP), "The shell's own.", None).words, "The shell's own.");
        assert_eq!(
            pool_refusal(&Reject::new(codes::PENDING_CAP), "", None).words,
            refusal_words(codes::PENDING_CAP, 0).unwrap()
        );
        assert_eq!(pool_refusal(&Reject::new(0x7777), "", None).words, UNLISTED);
        for c in [
            codes::NONCE,
            codes::NOT_YET_VALID,
            codes::EXPIRED,
            codes::FEE_UNCOVERED,
            codes::INSUFFICIENT_BALANCE,
            codes::SELF_TRANSFER,
            codes::NONCE_WINDOW,
            codes::REPLACEMENT_UNDERPRICED,
            codes::UNDERPRICED,
            codes::FEE_ALLOWANCE_SPENT,
        ] {
            let w = pool_words(c, Some(16)).unwrap();
            assert!(w.contains("Nothing was sent") && !w.contains("0x") && !w.contains("draft"), "0x{c:04X}");
        }
        // The wallet's limit, from the rules when the read has them.
        assert!(pool_words(codes::NONCE_WINDOW, Some(16)).unwrap().starts_with("This wallet already has 16 transfers"));
        assert!(pool_words(codes::NONCE_WINDOW, None).unwrap().contains("too many transfers"));
        assert_eq!(pool_words(codes::MEMPOOL_TTL, Some(16)), None, "nothing gives it");
        // A transfer the pool let go after it was sent, for a reason every
        // pool shares: why. Any other code: no words, since it may still land.
        let priced_out = left_refusal(&Reject::header(codes::FEE_UNCOVERED, 13)).unwrap();
        assert_eq!(priced_out.code, "0x0305");
        assert_eq!(priced_out.words, "Fees rose past the most it was signed for before a block took it.");
        for r in [Reject::new(codes::FEE_UNCOVERED), Reject::new(codes::INSUFFICIENT_BALANCE)] {
            assert!(left_words(&r).unwrap().starts_with("The wallet no longer held enough"), "0x{:04X}", r.code);
        }
        assert_eq!(left_words(&Reject::new(codes::EXPIRED)), Some("No block took it within its hour."));
        for c in [codes::NONCE, codes::NONCE_WINDOW, codes::REPLACEMENT_UNDERPRICED, codes::PENDING_CAP, 0x7777] {
            assert_eq!(left_refusal(&Reject::new(c)), None, "0x{c:04X}");
        }
        assert_eq!(refusal_words(codes::FIELD_RULE, 0), None, "another field of 0x010D has no row yet");
        let r = refusal(&Reject::field(codes::AUTH_POP, 7, 2));
        assert_eq!((r.code.as_str(), r.detail), ("0x2C12", 0x0007_0002));
        assert_eq!(refusal(&Reject::new(0x7777)).words, UNLISTED);
        // No row carries a code: the code travels beside the words.
        for c in checks {
            assert!(!refusal_words(c, 0).unwrap().contains("0x"), "0x{c:04X}");
        }
    }

    /// A wallet whose rules record the chain can't read: 0x0219's row is
    /// the words the wallet read and the drafts give, with no code in them.
    #[test]
    fn an_unreadable_wallet_record_has_words() {
        let r = refusal(&Reject::new(codes::WALLET_POLICY_UNREADABLE));
        assert_eq!((r.code.as_str(), r.detail, r.words.as_str()), ("0x0219", 0, UNREADABLE_RULES));
        assert!(!UNREADABLE_RULES.contains("0x") && UNREADABLE_RULES.ends_with("Nothing changed."));
    }

    /// The AI row's three codes (P61 1.17) have rows, none with a code in
    /// it; the module's other codes read as unlisted.
    #[test]
    fn the_ai_rows_codes_have_words() {
        for c in [codes::STATUS, codes::SERVING_KEY, codes::BAD_PATH_OR_SIG] {
            let w = refusal_words(c, 0).unwrap();
            assert!(!w.contains("0x") && w.ends_with("changed nothing."), "0x{c:04X}");
        }
        assert_eq!(refusal(&Reject::field(codes::STATUS, 6, 0)).code, "0x305C");
        assert_eq!(refusal(&Reject::new(0x3001)).words, UNLISTED);
    }
}
