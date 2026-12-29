//! Storage creation attached to a paid ACT/3. Its signed
//! memory CID identifies a single CREATE body. The installed storage
//! committee must separately sign that body at this exact ACT position.
//! The legacy session key cannot authorize this second operation.
use super::super::{fail, field, Cx, ResultOf, Store, CORRUPT, NUMBER_STORE};
use super::{store, Bls, Counted, Revision, B32, DAY, ZERO32};
use crate::{
    handlers::champion_governance::{self as gov, decisions::CheckedFee},
    typed,
};
use chain_state::{keys, records::AccessError, state::StateWrite, Diff, State, StateView};
use chain_tx::{
    actions,
    champion_lifecycle::ACT,
    envelope::Admitted,
    hash::{keccak256, keccak256_parts, Abi},
    ids::object_id,
    schema::{Reader, Registry, Ty, Value},
    standing,
};
use std::cell::OnceCell;

pub(super) const CHILD: u32 = 1;
const BODY: usize = 154;
// A separate family keeps the receipt distinct from the AI payment index.
const CREATE_RECEIPT: [u8; 4] = [0x0b, 0x1b, 0, 1];
pub const SIDECAR_MISMATCH: &str = "missing or unexpected storage sidecar";
pub const SIDECAR_SIGNATURE: &str = "storage sidecar signature";
const NUMBER: u8 = NUMBER_STORE;
// The two-byte codec identifies an opted-in DAEMON.
// The normal raw CID continues to select the ordinary payment path.
const CREATE_CID: [u8; 5] = [1, 0xcf, 0x42, 0x12, 0x20];

pub(crate) fn required<V: StateView + ?Sized>(s: &V, cx: &Cx<'_>, a: &Admitted) -> ResultOf<bool> {
    if (a.tx.op_type, a.tx.op_version) != (ACT, 3) || !actions::active(cx.params) {
        return Ok(false);
    }
    let id = &cx.header.principal;
    if typed::get::<typed::Principal, _>(s, &keys::principal(id))?.kind != 5 {
        return Ok(false);
    }
    let memory = typed::get::<typed::ChampionStore, _>(s, &keys::champion_store(id, 0))?;
    Ok(memory.cid.starts_with(&CREATE_CID))
}

/// The committee source is the earlier approved 1112. The root here
/// names the parent of the carrier, never a head chosen by a follower.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Authorizer {
    pub source: B32,
    pub revision: Revision,
    pub height: u64,
    pub transaction: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedCreate {
    pub body: [u8; BODY],
    pub signature: [u8; 96],
}

impl SignedCreate {
    /// A marked SHA-256 CID already committed by the ACT runner and endorsers.
    pub fn cid(&self) -> Vec<u8> {
        let digest = keccak256(&self.body);
        [&CREATE_CID[..], &standing::sha(&digest)].concat()
    }

    /// The carrier has a single transaction. Its first effect
    /// is the payment. Ordinal one belongs to the attached creation.
    pub fn digest(&self, a: &Admitted, parent: &B32, height: u64, key: Authorizer) -> B32 {
        Abi::tagged("6529.Trial.SignedStoreCreate.v1")
            .bytes32(&a.tx.network_id)
            .uint(a.tx.header.rule_version.into())
            .bytes32(&a.tx.header.principal)
            .bytes32(parent)
            .uint(height.into())
            .uint(0)
            .uint(CHILD.into())
            .bytes32(&a.tx_id)
            .bytes32(&a.tx.tx_leaf(&a.tx_id))
            .bytes32(&key.source)
            .uint(key.height.into())
            .uint(key.transaction.into())
            .uint(key.revision.term.into())
            .uint(key.revision.revision.into())
            .bytes32(&key.revision.transcript)
            .uint(16)
            .uint(standing::CREATE.into())
            .uint(1)
            .bytes32(&keccak256(&self.body))
            .hash()
    }

    pub(super) fn verified(
        &self,
        a: &Admitted,
        parent: &B32,
        height: u64,
        key: Authorizer,
        committee: &[u8; 48],
        bls: &dyn Bls,
    ) -> Option<B32> {
        let digest = self.digest(a, parent, height, key);
        if parent == &ZERO32
            || key.height >= height
            || key.source == ZERO32
            || key.revision.transcript == ZERO32
            || (a.tx.op_type, a.tx.op_version, a.tx.header.key_type) != (ACT, 3, 2)
            || !bls.decodes_pubkey(committee)
            || bls.verify_counted(&digest, &[(committee, 1)], &self.signature) != Counted::Verifies
        {
            return None;
        }
        Some(Abi::tagged("6529.Trial.StoreTransaction.v1").bytes32(&digest).hash())
    }

    pub(super) fn record(&self, id: &B32, before: (B32, B32)) -> Vec<u8> {
        [&CREATE_RECEIPT[..], id, &before.0, &before.1, &self.body, &self.signature].concat()
    }

    /// Decode the committed result independently of the carrier projection.
    pub(super) fn receipt(&self, bytes: &[u8], before: (B32, B32)) -> Option<(B32, Value)> {
        let mut reader = Reader::new(bytes.strip_prefix(&CREATE_RECEIPT)?);
        let id = reader.b32().ok()?;
        if (reader.b32().ok()?, reader.b32().ok()?) != before {
            return None;
        }
        let body = Self::decode(reader.take(BODY).ok()?)?;
        if reader.take(self.signature.len()).ok()? != self.signature {
            return None;
        }
        reader.finish().ok()?;
        Some((id, body))
    }

    pub(super) fn decode(body: &[u8]) -> Option<Value> {
        let fields = standing::fields(standing::CREATE)?;
        let registry = Registry::with_structs(vec![("StoreCreate", fields)]);
        let ty = Ty::Struct("StoreCreate");
        let mut reader = Reader::new(body);
        let value = registry.decode(&ty, &mut reader).ok()?;
        reader.finish().ok()?;
        (registry.encode_vec(&ty, &value).ok()? == body).then_some(value)
    }

    pub(super) fn committed_memory(&self, view: &dyn StateView, champion: &B32) -> ResultOf<B32> {
        let memory = typed::get::<typed::ChampionStore, _>(view, &keys::champion_store(champion, 0))?;
        if memory.version == 0 || memory.cid != self.cid() || memory.size_bytes != 32 {
            return Err(crate::ExecError::Input(SIDECAR_MISMATCH).into());
        }
        Ok(keccak256_parts(&[b"6529/champion/memory/v1", champion, &memory.version.to_be_bytes(), &memory.cid]))
    }
}

pub(super) fn receipt_key(store: &B32) -> Vec<u8> {
    keys::st_store_create_receipt(store)
}

/// One execution only. Keep the actual envelope and payment prefix for
/// replay. A prefix has no authority without the committed post-state.
#[derive(Debug)]
pub struct Attachment {
    signed: SignedCreate,
    earlier: Diff,
    prefix: OnceCell<Diff>,
}

impl Attachment {
    pub fn new(signed: SignedCreate) -> Self {
        Self { signed, earlier: Diff::new(), prefix: OnceCell::new() }
    }

    /// Preserve all accepted writes before TXS item zero, including the
    /// slot step, identity numbers, votes and system updates.
    pub fn after_sections(signed: SignedCreate, earlier: &Diff) -> Self {
        Self { signed, earlier: earlier.clone(), prefix: OnceCell::new() }
    }

    /// Only the original execution can produce this parent-relative cut.
    pub fn writes_before_create(&self) -> Option<&Diff> {
        self.prefix.get()
    }

    pub fn before(&self, parent: &State) -> Option<State> {
        let mut state = parent.fork();
        state.apply(self.prefix.get()?).ok()?;
        Some(state)
    }

    pub(crate) fn execute(
        &self,
        s: &mut dyn StateWrite,
        cx: &Cx<'_>,
        a: &Admitted,
        checked: &CheckedFee,
        prefix: Diff,
    ) -> ResultOf<()> {
        let approval = checked.approval();
        let at = cx.fee.and_then(|f| f.champion_position()).ok_or(CORRUPT)?;
        let request = &approval.action().ok_or(CORRUPT)?.request;
        let original = approval.committee();
        let champion = cx.header.principal;
        if !actions::active(cx.params)
            || !approval.matches(cx)
            || !at.matches(cx)
            || at.admitted_body() != &a.tx.body
            || at.tx_id != a.tx_id
            || at.transaction != 0
            || at.ordinal != 0
            || request.champion != champion
            || request.committee_source != original.source
            || request.authority_at != original.at
            || original.at.ordinal != 0
            || request.wake != cx.block.time_ms / DAY
        {
            return Err(CORRUPT.into());
        }
        let prices = cx.params.prices().faults();
        cx.meter.add(
            standing::op_work(standing::CREATE).ok_or(CORRUPT)?
                + chain_tx::work::faults_vote_work_at(prices, 1, 1, 0, 0),
        )?;
        let (term, revision, transcript, committee) = gov::storage_key(s, cx.params, &champion, at.time_ms)?;
        if (term, revision, transcript) != (request.term, request.revision, original.transcript)
            || self.signed.committed_memory(s, &champion)? != request.leaf
        {
            return Err(fail(0x2b26));
        }
        let key = Authorizer {
            source: original.source,
            revision: Revision { term, revision, transcript },
            height: original.at.height,
            transaction: original.at.transaction,
        };
        let tx = self
            .signed
            .verified(a, &at.parent_root, at.height, key, &committee, at.bls)
            .ok_or(crate::ExecError::Input(SIDECAR_SIGNATURE))?;
        let principal = keys::principal(&champion);
        let raw = s.get(&principal).map_err(AccessError::from)?.ok_or(CORRUPT)?;
        store::daemon_record(&principal, &raw).map_err(|_| fail(0x2b26))?;
        let value = SignedCreate::decode(&self.signed.body).ok_or_else(|| field(0x010d, 2))?;
        let [_, _, _, audit, public, follows, leaf, wake] = value.as_struct().ok_or(CORRUPT)? else {
            return Err(CORRUPT.into());
        };
        let leaf = leaf.as_b32().ok_or(CORRUPT)?;
        if audit.as_uint() != Some(1)
            || !matches!(public.as_uint(), Some(0 | 1))
            || follows.as_b32() != Some(champion)
            || wake.as_uint() != Some(request.wake.into())
            || leaf == ZERO32
        {
            return Err(fail(0x2b24));
        }
        let first = standing::frozen(&self.signed.body[..80])?;
        let mut store =
            Store::new(champion, 1, public.as_uint() == Some(1), first, cx.block.cycle_day().ok_or(CORRUPT)?);
        store.following = Some((leaf, request.wake));
        let id = object_id(&tx, 0, keys::family::STORE);
        let record = receipt_key(&id);
        if Store::load(s, &id)?.is_some() || s.get(&record).map_err(AccessError::from)?.is_some() {
            return Err(fail(0x2b24));
        }
        // The accepted block supplies this exact first-item parent.
        let mut all = self.earlier.clone();
        all.extend(prefix);
        self.prefix.set(all).map_err(|_| CORRUPT)?;
        let before = self.before(at.parent_state).ok_or(CORRUPT)?;
        store.save(s, &id)?;
        crate::numbers::assign(s, NUMBER, &ZERO32, &id, at.height)?;
        s.set(&record, self.signed.record(&tx, before.roots())).map_err(AccessError::from)?;
        Ok(())
    }
}
