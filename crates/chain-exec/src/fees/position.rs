//! A Champion decision uses its transaction's place in the block.
//! The position identifies a read. It never certifies a decision.
use crate::{consensus::Bls, handlers::Cx, Block};
use chain_state::state::State;
use chain_tx::{
    champion_governance::RESHARE,
    champion_lifecycle::ACT,
    envelope::Admitted,
    hash::{B32, ZERO32},
    header::TxHeader,
    rules::Rules,
};

mod endorsements;

use chain_tx::envelope::{MemberDraft, SignedTx, WalletDraft};

/// Private, read-only source. The authority module still distinguishes
/// a proposed committee from a fully endorsed outer-wallet preview.
#[derive(Clone, Copy)]
pub(crate) enum Projection<'a> {
    Member(&'a MemberDraft),
    Wallet(&'a WalletDraft),
}

impl<'a> From<&'a MemberDraft> for Projection<'a> {
    fn from(value: &'a MemberDraft) -> Self {
        Self::Member(value)
    }
}

impl<'a> From<&'a WalletDraft> for Projection<'a> {
    fn from(value: &'a WalletDraft) -> Self {
        Self::Wallet(value)
    }
}

impl<'a> Projection<'a> {
    pub(crate) fn signed_tx(self) -> &'a SignedTx {
        match self {
            Self::Member(d) => d.signed_tx(),
            Self::Wallet(d) => d.signed_tx(),
        }
    }

    pub(crate) fn op(self) -> &'a chain_tx::ops::Op {
        match self {
            Self::Member(d) => d.op(),
            Self::Wallet(d) => d.op(),
        }
    }

    pub(crate) fn tx_id(self) -> B32 {
        match self {
            Self::Member(d) => d.tx_id(),
            Self::Wallet(d) => d.tx_id(),
        }
    }

    pub(crate) fn projected_size(self) -> usize {
        match self {
            Self::Member(d) => d.projected_size(),
            Self::Wallet(d) => d.projected_size(),
        }
    }
}

// Only Source::Signed carries an admitted transaction.
#[derive(Clone, Copy)]
enum Source<'a> {
    Signed(&'a Admitted),
    Draft(Projection<'a>),
}

pub(crate) struct AcceptedPosition<'a> {
    list_result: std::sync::OnceLock<Option<Vec<B32>>>,
    pub(crate) parent_state: &'a State,
    pub(crate) parent_root: B32,
    pub(crate) network: B32,
    pub(crate) tx_id: B32,
    pub(crate) op: u16,
    pub(crate) height: u64,
    pub(crate) time_ms: u64,
    pub(crate) transaction: u32,
    pub(crate) ordinal: u32,
    pub(crate) bls: &'a dyn Bls,
    header: &'a TxHeader,
    source: Source<'a>,
    pub(super) timeline: Option<&'a super::Timeline<'a>>,
}

impl std::fmt::Debug for AcceptedPosition<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AcceptedPosition")
            .field("height", &self.height)
            .field("transaction", &self.transaction)
            .finish_non_exhaustive()
    }
}

impl<'a> AcceptedPosition<'a> {
    pub(super) fn admitted(
        parent: (&'a State, B32, u64),
        block: &Block,
        item: u16,
        a: &'a Admitted,
        rules: &Rules,
        bls: &'a dyn Bls,
    ) -> Option<Self> {
        let (parent_state, parent_root, height) = parent;
        let needs_parent = matches!(a.tx.op_type, ACT | RESHARE) || (a.tx.op_type, a.tx.op_version) == (0x1136, 1);
        let needs_parent = needs_parent
            || ((a.tx.op_type, a.tx.op_version) == (chain_tx::actions::FOLLOW, 1) && chain_tx::actions::active(rules));
        if !needs_parent
            || a.op.code() != a.tx.op_type
            || a.op.version() != a.tx.op_version
            || a.tx.header.rule_version != rules.version
            || !matches!(rules.joint_version(), 19 | 20)
            || a.tx.network_id != rules.network_id
            || rules.network_id == ZERO32
            || parent_root == ZERO32
            || a.tx_id == ZERO32
            || height.checked_add(1) != Some(block.height)
        {
            return None;
        }
        Some(Self {
            parent_state,
            parent_root,
            network: rules.network_id,
            tx_id: a.tx_id,
            op: a.tx.op_type,
            height: block.height,
            time_ms: block.time_ms,
            transaction: u32::from(item),
            // Only a standalone operation has a position here.
            ordinal: 0,
            bls,
            header: &a.tx.header,
            source: Source::Signed(a),
            list_result: std::sync::OnceLock::new(),
            timeline: None,
        })
    }

    pub(super) fn draft(
        parent: (&'a State, B32, u64),
        block: &Block,
        draft: Projection<'a>,
        rules: &Rules,
        bls: &'a dyn Bls,
    ) -> Option<Self> {
        let (parent_state, parent_root, height) = parent;
        let tx = draft.signed_tx();
        if matches!(draft, Projection::Wallet(_)) && !matches!((tx.op_type, tx.op_version), (ACT, 4) | (RESHARE, 3)) {
            return None;
        }
        if !matches!((tx.op_type, tx.op_version), (ACT, 3 | 4) | (RESHARE, 3))
            || !tx.signatures.is_empty()
            || draft.op().code() != tx.op_type
            || draft.op().version() != tx.op_version
            || tx.header.rule_version != rules.version
            || !matches!(rules.joint_version(), 19 | 20)
            || !rules.joint_19()
            || tx.network_id != rules.network_id
            || rules.network_id != chain_tx::ids::NETWORK_ID_CHAIN_1
            || parent_root == ZERO32
            || draft.tx_id() == ZERO32
            || height.checked_add(1) != Some(block.height)
        {
            return None;
        }
        Some(Self {
            parent_state,
            parent_root,
            network: rules.network_id,
            tx_id: draft.tx_id(),
            op: tx.op_type,
            height: block.height,
            time_ms: block.time_ms,
            transaction: 0,
            ordinal: 0,
            bls,
            header: &tx.header,
            source: Source::Draft(draft),
            list_result: std::sync::OnceLock::new(),
            timeline: None,
        })
    }

    pub(crate) fn is_member_draft(&self) -> bool {
        matches!(self.source, Source::Draft(Projection::Member(_)))
    }

    pub(crate) fn is_wallet_preview(&self) -> bool {
        matches!(self.source, Source::Draft(Projection::Wallet(_)))
    }

    pub(super) fn projects(&self, expected: Projection<'_>) -> bool {
        matches!(self.source, Source::Draft(d)
            if std::ptr::eq(d.signed_tx(), expected.signed_tx()))
    }

    pub(crate) fn admitted_body(&self) -> &chain_tx::schema::Value {
        match self.source {
            Source::Signed(a) => &a.tx.body,
            Source::Draft(d) => &d.signed_tx().body,
        }
    }

    pub(crate) fn op_version(&self) -> u16 {
        match self.source {
            Source::Signed(a) => a.tx.op_version,
            Source::Draft(d) => d.signed_tx().op_version,
        }
    }

    pub(crate) fn wire_size(&self) -> usize {
        match self.source {
            Source::Signed(a) => a.size,
            Source::Draft(d) => d.projected_size(),
        }
    }

    pub(crate) fn timeline(&self) -> Option<&'a super::Timeline<'a>> {
        self.timeline
    }

    pub(crate) fn matches(&self, cx: &Cx<'_>) -> bool {
        self.header == cx.header
            && self.tx_id == *cx.tx_id
            && self.network == cx.params.rules.network_id
            && self.header.rule_version == cx.params.rules.version
            && self.height == cx.block.height
            && self.time_ms == cx.block.time_ms
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::NoBls;
    use chain_tx::{envelope::SignedTx, ops::Op, schema::Value};

    #[test]
    fn only_the_admitted_item_has_a_position() {
        let parent = State::new();
        let mut rules = Rules::v1([7; 32]);
        rules.version = 19;
        let block = Block { height: 12, time_ms: 300_000 };
        let body = Value::Struct(vec![
            Value::b32(&[8; 32]),
            Value::Uint(0),
            Value::Uint(1),
            Value::Uint(0),
            Value::b32(&[9; 32]),
            Value::b32(&[10; 32]),
        ]);
        let mut a = Admitted {
            op: Op::from_value(RESHARE, &body).unwrap(),
            tx: SignedTx {
                network_id: rules.network_id,
                header: TxHeader { rule_version: rules.version, ..TxHeader::default() },
                op_type: RESHARE,
                op_version: 1,
                body,
                signatures: vec![],
            },
            tx_id: [12; 32],
            size: 0,
        };
        let at = (&parent, [6; 32], 11);
        for item in [0, 1, 51, u16::MAX] {
            let p = AcceptedPosition::admitted(at, &block, item, &a, &rules, &NoBls).unwrap();
            assert_eq!((p.height, p.transaction, p.ordinal), (12, u32::from(item), 0));
            assert_eq!((p.parent_root, p.tx_id, p.network), (at.1, a.tx_id, rules.network_id));
            assert_eq!(p.time_ms, block.time_ms);
            assert_eq!(p.op, RESHARE);
            // A key appointment at a valid position is never an ACT witness.
            assert!(crate::handlers::champion_governance::decisions::act_verdicts(&p, &p.tx_id).is_err());
            assert_eq!(p.op_version(), 1);
            assert!(!p.is_member_draft());
            assert!(!p.is_wallet_preview());
            assert_eq!(p.admitted_body(), &a.tx.body);
            assert_eq!(p.wire_size(), a.size);
            assert!(p.timeline().is_none());
            assert!(std::ptr::eq(p.parent_state, &parent));
        }
        for wrong in [(&parent, ZERO32, 11), (&parent, at.1, 12), (&parent, at.1, u64::MAX)] {
            assert!(AcceptedPosition::admitted(wrong, &block, 0, &a, &rules, &NoBls).is_none());
        }
        let refused = |input: &Admitted| {
            assert!(AcceptedPosition::admitted(at, &block, 1, input, &rules, &NoBls).is_none());
        };
        a.tx.op_version = 2;
        refused(&a);
        a.tx.op_version = 1;
        a.tx.op_type = ACT;
        refused(&a);
        a.tx.op_type = chain_tx::mixed::MIXED_REQUEST;
        refused(&a);
        a.tx.op_type = RESHARE;
        a.tx.network_id = [3; 32];
        refused(&a);
        a.tx.network_id = rules.network_id;
        a.tx.header.rule_version = 18;
        refused(&a);
        a.tx.header.rule_version = rules.version;
        a.tx_id = ZERO32;
        refused(&a);
    }
}
