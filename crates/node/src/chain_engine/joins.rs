//! This computer's own joins to the 6529 chain in the log: what the chain
//! driver's joiner (`chain_node::driver::joiner`) did or found, a line
//! each, said once. Under rule version 2's join rules the node sends its
//! account's daily authorization (AUTH kind 2) and, after a lapse, its own
//! key's rejoin (AUTH kind 3) by itself, with nothing for the holder to
//! sign; a refusal names the chain's code and what it means.

use chain_node::driver::joiner::{Note, What};
use chain_tx::codes::{self, Reject};
use node_api::hex::{h, h32};

/// What a refusal's code means for a join or a rejoin, where it has words
/// of its own here; the code's name says the rest.
fn meaning(code: u16) -> Option<&'static str> {
    Some(match code {
        codes::AUTH_NO_TDH => "the account holds no TDH on the chain's TDH day",
        codes::AUTH_LIST_FULL => "the chain's list of accounts for its roster is full",
        codes::AUTH_REF_BLOCK => "it names an Ethereum block more than two days past the chain's newest TDH day",
        codes::AUTH_DAY => "the chain took an authorization or a rejoin of this account today already",
        codes::AUTH_GRANT_CLOSED => {
            "the account joined the chain by a chain authorization of its own, or left it by one, so a daily \
             authorization doesn't join it"
        }
        codes::AUTH_ACCOUNT => "the wallet can't name keys for this account",
        codes::AUTH_KEYS => "its list of keys isn't one the chain takes",
        codes::KEY_NAMED => "a key it names is named by another account on the chain",
        codes::KEY_CHANGED => "a key it names left another account less than two days ago",
        codes::KEY_BARRED => "a key it names is barred for signing two conflicting votes or blocks",
        codes::REJOIN_NOT_DUE => {
            "the account is still on the chain's list, or no vote of it reached the chain since it last joined"
        }
        codes::REJOIN_KEY => "the key isn't one the account names, or its signature doesn't check",
        codes::REJOIN_DAY => "it was signed for another day",
        codes::AUTH_KIND => "the chain's join rules aren't running",
        codes::AUTH_VERSION => "the chain, or this computer's queue for it, holds this or a newer authorization",
        codes::PENDING_CAP => "this computer's queue for the chain can't take it now",
        codes::BAD_SIGNATURE | codes::NONCANONICAL_SIGNATURE => "the wallet's signature doesn't check",
        codes::AUTH_POP => "a key's proof doesn't check",
        _ => return None,
    })
}

/// A refusal as the log says it: the code, its name and what it means.
pub fn refusal(r: &Reject) -> String {
    let named = format!("{:#06x} {}", r.code, codes::name(r.code));
    match meaning(r.code) {
        Some(m) => format!("{named}: {m}"),
        None => named,
    }
}

/// The item, as the log names it.
fn item(what: &What) -> String {
    match what {
        What::Grant { wallet, auth_version } => {
            format!("daily authorization of wallet {} (version {auth_version})", h(wallet))
        }
        What::Rejoin { account, key_id, day } => format!(
            "rejoin of account {} with key {} for {}",
            h32(account),
            h32(key_id),
            chain_api::date::date_of(*day)
        ),
    }
}

/// Where an account in line stands: the roster is fixed each day (at
/// 22:00 UTC on the main network), and an exclusion still holds.
const NEXT_ROSTER: &str = "it is in line for the chain's roster at the next daily roster fix";

/// The note's line: its level is the caller's ([`log`]).
pub fn line(note: &Note) -> String {
    match note {
        Note::Sent(w @ What::Grant { .. }) => {
            format!("the 6529 chain: sent this computer's {} to join the chain, with nothing to sign", item(w))
        }
        Note::Sent(w @ What::Rejoin { .. }) => {
            format!("the 6529 chain: sent this computer's {}, with nothing to sign", item(w))
        }
        Note::Applied(w) => format!("the 6529 chain took this computer's {}: {NEXT_ROSTER}", item(w)),
        Note::Overtaken(w) => {
            format!("the 6529 chain holds a newer authorization of the account in place of this computer's {}", item(w))
        }
        Note::Refused { what, reject } => format!(
            "the 6529 chain refused this computer's {} ({}); it tries again when the chain's day or its TDH day \
             changes",
            item(what),
            refusal(reject)
        ),
        Note::Waits { what, reject } => {
            format!(
                "the 6529 chain: this computer's {} waits ({}); it tries again shortly",
                item(what),
                refusal(reject)
            )
        }
        Note::Closed { wallet } => format!(
            "the 6529 chain: wallet {}'s account joined the chain by a chain authorization of its own, or left it by \
             one, so its daily authorization doesn't join it",
            h(wallet)
        ),
        Note::Unsigned { what, why } => format!("the 6529 chain: this computer's {} wasn't signed: {why}", item(what)),
        Note::NoVote { account } => format!(
            "the 6529 chain: account {} is off the roster, and none of its votes reached the chain since it last \
             joined, so it can't rejoin by itself; a new daily authorization from its wallet brings it back; an \
             account that joined by a chain authorization needs a new one",
            h32(account)
        ),
    }
}

/// Logs the joiner's note: a refusal, a key that didn't sign and an
/// account that can't rejoin as warnings, the rest as information.
pub fn log(note: &Note) {
    match note {
        Note::Refused { .. } | Note::Unsigned { .. } | Note::NoVote { .. } => tracing::warn!("{}", line(note)),
        _ => tracing::info!("{}", line(note)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each line names the item, and a refusal its code, the code's name
    /// and what it means.
    #[test]
    fn a_refusal_says_its_code_and_what_it_means() {
        let what = What::Grant { wallet: [0xa1; 20], auth_version: 3 };
        let l = line(&Note::Refused { what, reject: Reject::field(codes::AUTH_NO_TDH, 1, 0) });
        assert!(
            l.contains("daily authorization of wallet 0xa1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1 (version 3)"),
            "{l}"
        );
        assert!(l.contains("0x2c16 AUTH_NO_TDH: the account holds no TDH on the chain's TDH day"), "{l}");
        let r = What::Rejoin { account: [0xaa; 32], key_id: [0x11; 32], day: 20_770 };
        let l = line(&Note::Sent(r));
        assert!(l.starts_with("the 6529 chain: sent this computer's rejoin of account 0xaaaa"), "{l}");
        assert!(l.contains(&chain_api::date::date_of(20_770)), "{l}");
        assert!(
            line(&Note::Applied(what)).ends_with("it is in line for the chain's roster at the next daily roster fix")
        );
        assert!(line(&Note::Overtaken(what)).contains("a newer authorization of the account in place of"));
        assert_eq!(refusal(&Reject::new(0x7777)), format!("0x7777 {}", codes::name(0x7777)));
    }
}
