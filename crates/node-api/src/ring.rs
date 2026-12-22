//! The accounts of a day's roster, for the certificate ring's popups
//! (`CycleDetail::accounts`, `GET /api/v1/cycles/{day}`): whose weight each
//! piece of the ring is, what the one-account limit did to it, and which
//! results it signed. Per day and on request only, never in the status.
//!
//! The page checks the list against the record's certificates on the
//! roster `record.certificate` is on (its `roster_root`; one of
//! `record.other_roots` on another roster gives no signers here and isn't
//! checked): for each, the `signed` weights of the accounts not `own`,
//! sorted, are its `signer_weights`; those of the `own` accounts add up to
//! its `own_signed`; and every `weight` adds up to its `w`. The node builds
//! the list on that roster from what the record was built from (its last
//! certificate pass, else the certificate itself, held or stored), so the
//! checks hold between passes and after a restart. Where they don't, the
//! page draws the plain ring: nothing else depends on this list being
//! exact. It never names the wrong account: after a restart, if two
//! certificates that give the record's weights name different signers,
//! the list is empty, and the page shows no card.

use serde::{Deserialize, Serialize};

/// One account on the day's roster: an account whose authorization lists
/// keys. `wallet`, `tdh` and `weight` mean what
/// [`crate::status::MemberAccount`]'s do; `own` is the certificate's rule.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RingAccount {
    /// The wallet whose authorization lists its keys (`0x`, 40 hex digits).
    pub wallet: String,
    /// Its TDH of the day before, as computed for the roster, before the
    /// limit on one account's share.
    pub tdh: u64,
    /// Its counted weight on the roster, after that limit: the sum of its
    /// keys' slices. Every account's add up to the roster's W.
    pub weight: u64,
    /// What the one-account limit did to it (P53 §6.3). `UNKNOWN` on a
    /// roster built on weights this node doesn't hold (a peer's, on
    /// another weight basis).
    pub limit: RingLimit,
    /// One of this node's keys is on the roster in this account, as
    /// `CertificateView::own_weight` counts it. With this node's keys in two
    /// accounts, both are `own`, and the certificate's own weights are
    /// their sum.
    pub own: bool,
    /// Its keys on the roster.
    pub keys: u32,
    /// Each result it signed, heaviest first: usually none or one.
    pub signed: Vec<RingSigned>,
    /// Its name, from the chain's own state (rc.14). Always absent before:
    /// names never come from 6529.io.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// What the one-account limit did to an account's weight.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RingLimit {
    /// Counted at its whole TDH.
    #[default]
    #[serde(rename = "NONE")]
    NotLimited,
    /// The limit cut it.
    Cut,
    /// Its share was cut inside a designated group the limit cut (6529
    /// Holdings).
    Group,
    /// In a designated group that is never limited (the 6529 Network's
    /// two accounts, D148).
    Exempt,
    /// A value a newer node sends: says nothing about the limit.
    #[serde(other)]
    Unknown,
}

/// A result an account signed on the day.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RingSigned {
    /// The result's `cycle_root` (`0x` hex), as
    /// [`crate::status::CertificateView::cycle_root`].
    pub root: String,
    /// Its keys that signed it: the signers of the record's certificate for
    /// the result, as its last certificate pass read them; for a result
    /// with no certificate in the record, the keys whose votes for it this
    /// node holds (any valid vote, a key's second vote included).
    pub keys: u32,
    /// The weight it signed the result with: those keys' slices.
    pub weight: u64,
    /// When the first of those votes reached this node (protocol seconds);
    /// for this node's own key, when it signed. A key's time is that of its
    /// first vote of the day, whatever its result. Absent where no vote of
    /// those keys reached this node itself (a certificate's signer whose
    /// vote it never held, or votes read back after a restart).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_unix: Option<u64>,
}

/// The list's order: heaviest first, ties by wallet ascending.
pub fn order(accounts: &mut [RingAccount]) {
    accounts.sort_by(|x, y| y.weight.cmp(&x.weight).then(x.wallet.cmp(&y.wallet)));
    for a in accounts.iter_mut() {
        a.signed.sort_by(|x, y| y.weight.cmp(&x.weight).then(x.root.cmp(&y.root)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_limit_reads_as_the_page_reads_it_and_a_newer_value_says_nothing() {
        for (l, s) in [
            (RingLimit::NotLimited, "\"NONE\""),
            (RingLimit::Cut, "\"CUT\""),
            (RingLimit::Group, "\"GROUP\""),
            (RingLimit::Exempt, "\"EXEMPT\""),
        ] {
            assert_eq!(serde_json::to_string(&l).unwrap(), s);
            assert_eq!(serde_json::from_str::<RingLimit>(s).unwrap(), l);
        }
        assert_eq!(serde_json::from_str::<RingLimit>("\"SOMETHING_NEW\"").unwrap(), RingLimit::Unknown);
        // No name before rc.14: the field is left out.
        let a = RingAccount { wallet: "0x01".into(), ..Default::default() };
        assert!(!serde_json::to_string(&a).unwrap().contains("name"));
    }

    #[test]
    fn heaviest_first_ties_by_wallet() {
        let a = |w: &str, weight| RingAccount { wallet: w.into(), weight, ..Default::default() };
        let mut v = vec![a("0x03", 5), a("0x02", 9), a("0x01", 5)];
        order(&mut v);
        assert_eq!(v.iter().map(|x| x.wallet.as_str()).collect::<Vec<_>>(), ["0x02", "0x01", "0x03"]);
    }
}
