//! When a member refuses to sign.
//!
//! Before it commits, and again before it signs, a member checks from its
//! own node:
//! 1. its node is in step with the chain: its head is within a few slots of
//!    the clock, and the finality the champion's facts are read at is
//!    within a few epochs of the clock's. Both count slots and epochs, so
//!    the check reads the same at any slot length and chain scale;
//! 2. the champion is neither frozen nor paused. Either one is enough to
//!    refuse;
//! 3. the proposal is signed by a serving key of the champion's current
//!    runner;
//! 4. the request names the champion's current key, the key the chain
//!    installed for it; a transaction names the champion as its principal,
//!    that key (key type 2) as its key and the key's grant as its authRef,
//!    and its operation is one the committee signs and the grant lists;
//! 5. it keeps to the charter's limits and the daily cap, and a
//!    transaction's fee cap to what the grant has left to pay fees with;
//! 6. the member has never used this round's nonces before.
//!
//! A frozen or paused champion's TERM_SWITCH, which moves no money and only
//! hands the key on, skips check 2; the members build it themselves, so it
//! skips 3 and 5 too. Check 6 is the type system's: [`crate::sign::Nonces`]
//! is consumed by signing and never written.
//!
//! What checks 2, 4 and 5 read of the champion comes from one finalized
//! block, the same block for all of them ([`ChampionKey`]). The chain
//! installs a key K for champion c as a session key of c's identity:
//! `SessionKey[(c, keyId(2, K))]`, ACTIVE, of key type 2 with public key K,
//! and its grant, an ACTIVE grant by c to that key, live at the block's
//! time, with no flags and no scopes. Without all of it the key is not
//! installed and every request is refused. A session key signs only the
//! operations its grant lists, a closed set that moves no money and holds
//! none of a champion's own operations, and the champion's wallet can
//! revoke the grant at any block.

use chain_tx::hash::B32;

/// What a member is asked to sign.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Act {
    /// One of the champion's transactions, by its operation code, with what
    /// its header names as its signer.
    Transaction { op: u16, signer: TxSigner },
    /// The champion's TERM_SWITCH to the next term's key.
    TermSwitch,
    /// A sign-in challenge from a site the chain view accepts.
    SignIn,
}

/// What a transaction's header names as its signer (fields 2 to 5) and its
/// fee cap (field 13).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TxSigner {
    pub principal: B32,
    pub key_type: u8,
    pub key_id: B32,
    pub auth_ref: B32,
    pub max_fee: u128,
}

/// The champion as the member's node sees it, every field but the runner's
/// keys read at one finalized block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChampionView {
    /// The key the chain installed.
    pub key: [u8; 32],
    /// The key's grant, which a transaction names as its authRef.
    pub grant_id: B32,
    /// The operations the grant lists.
    pub ops: Vec<u16>,
    /// What the grant has left to pay fees with ([`Installed::fee_left`]).
    pub fee_left: u128,
    pub frozen: bool,
    pub paused: bool,
    /// The serving keys of the champion's current runner.
    pub runner_keys: Vec<[u8; 32]>,
}

/// The key the chain installed for the champion, with its grant and the
/// champion's state, all read at one finalized block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Installed {
    pub key: [u8; 32],
    pub grant_id: B32,
    /// The operations the grant lists.
    pub ops: Vec<u16>,
    /// What the grant has left to pay fees with, as the chain covers a
    /// session key's fee: its FEE budget in the chain's currency, limit
    /// less spent, and no more than any FEE_CYCLE budget has left. 0 where
    /// it has no FEE budget in the currency: no fee can be paid.
    pub fee_left: u128,
    pub frozen: bool,
    pub paused: bool,
}

/// The champion's key as the member's node reads it at one finalized block.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum ChampionKey {
    /// The key the chain installed, and what was read with it.
    Installed(Installed),
    /// No key installed, or none the node could read: a record missing or
    /// failing a condition, state the node can't read, or a read that
    /// failed. Every request is refused.
    #[default]
    NotInstalled,
}

impl ChampionKey {
    /// The installed key and what was read with it; `None` while none is
    /// installed. Both of a member's checks read the key through it, and so
    /// does what the member says of the key.
    pub fn installed(&self) -> Option<&Installed> {
        match self {
            ChampionKey::Installed(i) => Some(i),
            ChampionKey::NotInstalled => None,
        }
    }
}

/// What a member's node tells it.
pub trait ChainView {
    /// Slots between the node's head and the slot the clock is in.
    fn head_lag_slots(&self) -> u64;
    /// Epochs between the finality the champion's facts stand on and the
    /// slot the clock is in: counted from the epoch of the checkpoint whose
    /// block the facts are read at, or an earlier one, and never fewer than
    /// fork choice's finalized checkpoint's lag. u64::MAX, which refuses,
    /// where an epoch can't be read. How a node counts it:
    /// [`crate::service::Reading::finalized_lag_epochs`].
    fn finalized_lag_epochs(&self) -> u64;
    /// The champion with the key the chain installed for it; `None` where
    /// it has installed none.
    fn champion(&self, champion_id: &B32) -> Option<ChampionView>;
    /// Whether the committee signs this operation.
    fn champion_op(&self, op: u16) -> bool;
    /// Whether the act keeps to the charter's limits and the daily cap.
    fn within_limits(&self, champion_id: &B32, act: &Act) -> bool;
}

/// A signing request, as a member sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub champion_id: B32,
    pub act: Act,
    /// The champion key the request names.
    pub key: [u8; 32],
    /// The digest of the runner's proposal, its serving key and its
    /// signature. Unread for a TERM_SWITCH.
    pub proposal: B32,
    pub proposer: [u8; 32],
    pub proposal_sig: [u8; 64],
}

/// How far behind a member's node may be and still sign. The defaults are
/// proposed ones, in slots and epochs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The most slots the head may be behind the slot the clock is in.
    pub max_head_lag_slots: u64,
    /// The most epochs the finality the champion's facts are read at may be
    /// behind the clock's epoch. The chain finalizes two epochs back in
    /// normal running, so the default 3 leaves one late justification.
    pub max_finalized_lag_epochs: u64,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits { max_head_lag_slots: 4, max_finalized_lag_epochs: 3 }
    }
}

/// Why a member refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Check 1: the member's node is behind the chain.
    NodeBehind,
    /// The chain has no released champion of that id, or has installed no
    /// key for it ([`ChampionKey::NotInstalled`]).
    NoChampion,
    /// Check 2: frozen.
    Frozen,
    /// Check 2: paused.
    Paused,
    /// Check 3: the proposal is not signed by the runner's serving key.
    NotTheRunner,
    /// Check 4: the request names another key, or a transaction names
    /// another principal, key or grant.
    NotTheKey,
    /// Check 4: an operation the committee does not sign or the grant does
    /// not list.
    NotAChampionOp,
    /// Check 5: over the charter's limits, the daily cap or the grant's fee
    /// budgets.
    OverLimits,
}

/// Checks 1 to 5. `Ok` means the member may commit (or sign).
pub fn may_sign(view: &impl ChainView, req: &Request, limits: &Limits) -> Result<(), Refusal> {
    if view.head_lag_slots() > limits.max_head_lag_slots
        || view.finalized_lag_epochs() > limits.max_finalized_lag_epochs
    {
        return Err(Refusal::NodeBehind);
    }
    let champion = view.champion(&req.champion_id).ok_or(Refusal::NoChampion)?;
    let switch = req.act == Act::TermSwitch;
    if !switch && champion.frozen {
        return Err(Refusal::Frozen);
    }
    if !switch && champion.paused {
        return Err(Refusal::Paused);
    }
    if !switch {
        let signed = champion.runner_keys.contains(&req.proposer)
            && crate::msgkey::verify(&req.proposer, &req.proposal, &req.proposal_sig);
        if !signed {
            return Err(Refusal::NotTheRunner);
        }
    }
    if req.key != champion.key {
        return Err(Refusal::NotTheKey);
    }
    if let Act::Transaction { op, signer } = req.act {
        // Key type 2: an Ed25519 session key, the committee's key.
        let named = signer.principal == req.champion_id
            && signer.key_type == 2
            && signer.key_id == chain_tx::ids::key_id(2, &champion.key)
            && signer.auth_ref == champion.grant_id;
        if !named {
            return Err(Refusal::NotTheKey);
        }
        if !view.champion_op(op) || !champion.ops.contains(&op) {
            return Err(Refusal::NotAChampionOp);
        }
        if signer.max_fee > champion.fee_left {
            return Err(Refusal::OverLimits);
        }
    }
    if !switch && !view.within_limits(&req.champion_id, &req.act) {
        return Err(Refusal::OverLimits);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::msgkey::MessageKey;

    struct View {
        lag: u64,
        lag_epochs: u64,
        champion: Option<ChampionView>,
        within: bool,
    }

    impl ChainView for View {
        fn head_lag_slots(&self) -> u64 {
            self.lag
        }
        fn finalized_lag_epochs(&self) -> u64 {
            self.lag_epochs
        }
        fn champion(&self, _: &B32) -> Option<ChampionView> {
            self.champion.clone()
        }
        fn champion_op(&self, op: u16) -> bool {
            op != 0x0999
        }
        fn within_limits(&self, _: &B32, _: &Act) -> bool {
            self.within
        }
    }

    /// A transaction of operation `op` from champion [1; 32]'s key [7; 32]
    /// under grant [3; 32], its fee at most 1,000.
    fn tx(op: u16) -> Act {
        let signer = TxSigner {
            principal: [1; 32],
            key_type: 2,
            key_id: chain_tx::ids::key_id(2, &[7; 32]),
            auth_ref: [3; 32],
            max_fee: 1_000,
        };
        Act::Transaction { op, signer }
    }

    fn setup(act: Act) -> (View, Request) {
        let runner = MessageKey::from_seed(&[5; 32]);
        let proposal = [6; 32];
        let view = View {
            lag: 1,
            lag_epochs: 2,
            champion: Some(ChampionView {
                key: [7; 32],
                grant_id: [3; 32],
                ops: vec![0x0501, 0x0999],
                fee_left: 1_000,
                frozen: false,
                paused: false,
                runner_keys: vec![runner.public()],
            }),
            within: true,
        };
        let req = Request {
            champion_id: [1; 32],
            act,
            key: [7; 32],
            proposal,
            proposer: runner.public(),
            proposal_sig: runner.sign(&proposal),
        };
        (view, req)
    }

    #[test]
    fn a_frozen_champion_gets_nothing_but_its_term_switch() {
        let limits = Limits::default();
        for act in [tx(0x0501), Act::SignIn] {
            let (mut view, req) = setup(act);
            assert_eq!(may_sign(&view, &req, &limits), Ok(()));
            view.champion.as_mut().unwrap().frozen = true;
            assert_eq!(may_sign(&view, &req, &limits), Err(Refusal::Frozen), "{act:?}");
        }
        let (mut view, mut req) = setup(Act::TermSwitch);
        view.champion.as_mut().unwrap().frozen = true;
        view.within = false;
        req.proposal_sig = [0; 64];
        assert_eq!(may_sign(&view, &req, &limits), Ok(()), "the term switch goes through a freeze");
    }

    /// A pause stops every act a freeze stops.
    #[test]
    fn a_paused_champion_gets_nothing_but_its_term_switch() {
        let limits = Limits::default();
        for act in [tx(0x0501), Act::SignIn] {
            let (mut view, req) = setup(act);
            assert_eq!(may_sign(&view, &req, &limits), Ok(()));
            view.champion.as_mut().unwrap().paused = true;
            assert_eq!(may_sign(&view, &req, &limits), Err(Refusal::Paused), "{act:?}");
        }
        let (mut view, mut req) = setup(Act::TermSwitch);
        view.champion.as_mut().unwrap().paused = true;
        view.within = false;
        req.proposal_sig = [0; 64];
        assert_eq!(may_sign(&view, &req, &limits), Ok(()), "the term switch goes through a pause");
    }

    #[test]
    fn every_other_check_refuses() {
        let limits = Limits::default();
        let act = tx(0x0501);

        let (mut view, req) = setup(act);
        view.lag = 5;
        assert_eq!(may_sign(&view, &req, &limits), Err(Refusal::NodeBehind));
        let (mut view, req) = setup(act);
        view.lag_epochs = 4;
        assert_eq!(may_sign(&view, &req, &limits), Err(Refusal::NodeBehind));
        let (mut view, req) = setup(act);
        view.champion = None;
        assert_eq!(may_sign(&view, &req, &limits), Err(Refusal::NoChampion));
        let (view, mut req) = setup(act);
        req.proposal = [9; 32];
        assert_eq!(may_sign(&view, &req, &limits), Err(Refusal::NotTheRunner));
        let (mut view, req) = setup(act);
        view.champion.as_mut().unwrap().runner_keys.clear();
        assert_eq!(may_sign(&view, &req, &limits), Err(Refusal::NotTheRunner));
        let (view, mut req) = setup(act);
        req.key = [8; 32];
        assert_eq!(may_sign(&view, &req, &limits), Err(Refusal::NotTheKey));
        let (view, req) = setup(tx(0x0999));
        assert_eq!(may_sign(&view, &req, &limits), Err(Refusal::NotAChampionOp));
        let (mut view, req) = setup(act);
        view.within = false;
        assert_eq!(may_sign(&view, &req, &limits), Err(Refusal::OverLimits));
    }

    /// A transaction names the champion as its principal, the installed key
    /// with key type 2, and the key's grant; any other is refused as one
    /// under another key.
    #[test]
    fn a_transaction_names_the_champion_its_installed_key_and_the_grant() {
        let limits = Limits::default();
        let (view, req) = setup(tx(0x0501));
        assert_eq!(may_sign(&view, &req, &limits), Ok(()));
        let changes: [fn(&mut TxSigner); 4] = [
            |s| s.principal = [2; 32],
            |s| s.key_type = 1,
            |s| s.key_id = chain_tx::ids::key_id(2, &[8; 32]),
            |s| s.auth_ref = [4; 32],
        ];
        for (i, change) in changes.iter().enumerate() {
            let mut act = tx(0x0501);
            if let Act::Transaction { signer, .. } = &mut act {
                change(signer);
            }
            let (view, req) = setup(act);
            assert_eq!(may_sign(&view, &req, &limits), Err(Refusal::NotTheKey), "change {i}");
        }
    }

    /// A transaction's operation is one the grant lists, and its fee cap
    /// within what the grant has left to pay fees with: a grant with
    /// nothing left, or no fee budget in the currency, pays no fee.
    #[test]
    fn a_transaction_keeps_to_its_grant() {
        let limits = Limits::default();
        let (mut view, req) = setup(tx(0x0501));
        view.champion.as_mut().unwrap().ops = vec![0x0999];
        assert_eq!(may_sign(&view, &req, &limits), Err(Refusal::NotAChampionOp));
        let (mut view, req) = setup(tx(0x0501));
        view.champion.as_mut().unwrap().fee_left = 999;
        assert_eq!(may_sign(&view, &req, &limits), Err(Refusal::OverLimits));
        view.champion.as_mut().unwrap().fee_left = 0;
        assert_eq!(may_sign(&view, &req, &limits), Err(Refusal::OverLimits), "no fee budget");
    }
}
