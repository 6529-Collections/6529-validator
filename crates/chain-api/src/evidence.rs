//! One selected block with the state and results it commits to. The
//! node and the offline reader check the same bytes. The supplied block
//! root identifies the block. Its finality needs independent evidence.

use std::sync::Arc;

use chain_block::codec::SignedBlockHeader;
use chain_block::copy::{match_bytes, Matched};
use chain_block::roots::{chain_activation_id, results_root, TxResult};
use chain_block::validity;
use chain_exec::consensus::{roster::verify_list, RosterEntry};
use chain_exec::end::HISTORY_CLASS;
use chain_exec::typed::{self, Roster};
use chain_node::bls::KeysBls;
use chain_node::genesis::Genesis;
use chain_node::read::evidence::{Snapshot, SnapshotError, SnapshotRequest, PAGE_BYTES};
use chain_node::store::AnchorRecord;
use chain_state::{keys, StateCommitment, StateProof};
use chain_tx::block::HEADER_VERSION;
use chain_tx::consensus::MAX_ROSTER_KEYS;
use chain_tx::hash::{hex, unhex, unhex32, ListAcc, B32, ZERO32};
use chain_tx::schedule::{encode_schedule_file, schedule_root, Schedule};
use chain_tx::schema::Reader;
use node_api::chain::{
    Amount, ChainApiError, ChainState, EvidenceAt, EvidenceError, EvidenceMember, EvidenceResult, EvidenceRoster,
    EvidenceState, FinalizedProof,
};
use EvidenceError::{Disabled, Pruned, Unavailable};

use crate::EngineChainApi;

const RESULT_BYTES: usize = 32 + 2 + 4 + 16 + 8;

struct View<'a> {
    schedule: &'a Schedule,
    network: B32,
    domain: B32,
    tip: (u64, B32),
    finalized: (u64, B32),
}

pub(super) fn read(api: &EngineChainApi, at: &EvidenceAt) -> Result<EvidenceState, EvidenceError> {
    let ask = api.snapshot.as_ref().ok_or(Disabled)?;
    let (read, pending) = api.begin_record().map_err(|err| match err {
        ChainApiError::NotFound => Disabled,
        _ => Unavailable,
    })?;
    let info = (api.info)();
    if info.state != ChainState::Live
        || at.height() > read.head.height
        || (at.height() > read.finalized.height && !read.above_final.contains(&at.root()))
    {
        return Err(Unavailable);
    }
    let request = SnapshotRequest {
        height: at.height(),
        root: at.root(),
        day: at.day(),
        keys: at.keys().iter().map(|k| unhex(k)).collect::<Option<_>>().ok_or(Unavailable)?,
    };
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    // A timeout can't open the gate while the worker still owns a read.
    let queued = Arc::clone(&pending);
    if !ask(
        Arc::clone(&read),
        request,
        Box::new(move |answer| {
            let _ = tx.try_send(answer);
            drop(queued);
        }),
    ) {
        return Err(Unavailable);
    }
    let snapshot = rx.recv_timeout(api.wait).map_err(|_| Unavailable)?;
    let view = View {
        schedule: &read.schedule,
        network: info.network_id.ok_or(Unavailable)?,
        domain: info.registry_domain,
        tip: (read.head.height, read.head.root),
        finalized: (read.finalized.height, read.finalized.root),
    };
    let answer = match snapshot {
        Ok(s) => compose(at, &s, &view).map(|(state, _)| state).ok_or(Unavailable),
        Err(SnapshotError::Pruned) => Err(Pruned),
        Err(SnapshotError::Unavailable) => Err(Unavailable),
    };
    let latest = (api.read)().ok_or(Unavailable)?;
    let after = (api.info)();
    if after.state != ChainState::Live
        || after.network_id != info.network_id
        || after.registry_domain != info.registry_domain
        || latest.head != read.head
        || latest.finalized != read.finalized
        || latest.finalized_epoch != read.finalized_epoch
        || latest.schedule.entries() != read.schedule.entries()
    {
        return Err(Unavailable);
    }
    drop(pending);
    answer
}

/// Check all keys, accounts, weights, flags, sums and ordering under the
/// given record before describing the public list. Used at genesis too.
pub fn checked_roster(day: u32, record: &Roster, entries: &[RosterEntry]) -> Option<EvidenceRoster> {
    if record.keys == 0 || record.keys > MAX_ROSTER_KEYS || record.keys as usize != entries.len() {
        return None;
    }
    verify_list(day, record, entries).ok()?;
    Some(EvidenceRoster {
        day,
        roster_root: hex(&record.roster_root),
        top: hex(&record.top),
        accounts: record.accounts,
        w: Amount(record.w.into()),
        x: Amount(record.x.into()),
        f: Amount(record.f.into()),
        flags: record.flags,
        entries: entries
            .iter()
            .map(|row| EvidenceMember {
                key_id: hex(&row.key_id),
                pubkey: hex(&row.pubkey),
                account: hex(&row.account),
                weight: Amount(row.weight.into()),
                first: row.first,
                active: row.active,
            })
            .collect(),
    })
}

fn openings(
    at: &EvidenceAt,
    s: &Snapshot,
    h: &SignedBlockHeader,
    fields: &StateCommitment,
    day: u32,
) -> Option<(Vec<FinalizedProof>, Option<EvidenceRoster>)> {
    if s.proofs.len() != at.keys().len() || (at.day().is_none() && !s.roster.is_empty()) {
        return None;
    }
    let mut roster = None;
    let mut proofs = Vec::new();
    for (key, bytes) in at.keys().iter().zip(&s.proofs) {
        let proof = StateProof::decode(bytes).ok()?;
        if proof.header_version != HEADER_VERSION
            || proof.header_fields_hash != h.fields_hash()
            || &proof.fields != fields
            || hex(&proof.proof.state_key) != *key
        {
            return None;
        }
        proof.verify(&at.root()).ok()?;
        let value = proof.proof.value.as_deref();
        if let Some(d) = at.day().filter(|d| proof.proof.state_key == keys::roster(*d)) {
            let record = typed::from_value::<Roster>(value?).ok()?;
            if (d == day && record.roster_root != fields.roster_root)
                || (Some(d) == day.checked_add(1) && record.roster_root != fields.next_roster_root)
            {
                return None;
            }
            roster = Some(checked_roster(d, &record, &s.roster)?);
        }
        proofs.push(FinalizedProof { key: key.clone(), member: value.is_some(), state_proof: hex(bytes) });
    }
    (at.day() == roster.as_ref().map(|r| r.day)).then_some((proofs, roster))
}

// Only the local read knows the whole selected ancestry. Outside the
// node these two points are observations, never a source of authority.
fn consistent(at: &EvidenceAt, h: &SignedBlockHeader, anchor: B32, view: &View<'_>) -> bool {
    let (tip, head) = view.tip;
    let (height, finalized) = view.finalized;
    height <= tip
        && at.height() <= tip
        && head != ZERO32
        && finalized != ZERO32
        && (height != 0 || finalized == anchor)
        && (height != tip || finalized == head)
        && (at.height() != 1 || h.parent_root == anchor)
        && (at.height() != height || at.root() == finalized)
        && (at.height() - 1 != height || h.parent_root == finalized)
        && (at.height() != tip || at.root() == head)
}

fn compose(at: &EvidenceAt, s: &Snapshot, view: &View<'_>) -> Option<(EvidenceState, Matched)> {
    if s.block.len() > PAGE_BYTES
        || s.results.len() > PAGE_BYTES / RESULT_BYTES
        || s.anchor.root == ZERO32
        || s.anchor.genesis_files_root == ZERO32
        || s.anchor.chain_activation_id != chain_activation_id(&view.network, &s.anchor.root)
    {
        return None;
    }
    let schedule = view.schedule;
    let slot = SignedBlockHeader::read(&mut Reader::new(s.block.get(4..)?)).ok()?.slot;
    let rules = schedule.rules_at(slot)?;
    let matched = match_bytes(&s.block, &view.network, rules, &KeysBls::new()).ok()?;
    let block = matched.block();
    let h = &block.header;
    validity::check_size(block, rules).ok()?;
    validity::check_resource_shape(h, rules).ok()?;
    let c = validity::check_body(&block.body, rules).ok()?.context;
    if h.height != at.height()
        || matched.root() != at.root()
        || !consistent(at, h, s.anchor.root, view)
        || h.network_id != view.network
        || h.network_id != rules.network_id
        || h.rule_version != rules.version
        || h.body_bytes as usize != block.body.encoded_len()
        || c.slot != slot
        || c.parent_root != h.parent_root
        || c.rule_version != h.rule_version
        || c.proposer_key_id != h.proposer_key_id
        || c.time_ms != schedule.slot_start_ms(slot)?
        || c.epoch != schedule.epoch(slot)?
        || u64::from(c.cycle_day) != schedule.cycle_day(slot)?
        || !matched.tx_ids().iter().copied().eq(s.results.iter().map(|r| r.tx_id))
        || results_root(&s.results) != h.results_root
    {
        return None;
    }
    let prefix = schedule.activated(slot);
    let fields = StateCommitment::from_words(&s.words)?;
    let history = ListAcc::decode(HISTORY_CLASS, &s.history)?;
    if fields.hash() != h.state_commitment
        || fields.network_id != h.network_id
        || fields.rule_version != h.rule_version
        || fields.height != h.height
        || fields.native_time != c.time_ms
        || fields.epoch != c.epoch
        || fields.rule_schedule_root != schedule_root(prefix)
        || history.len() != h.height
        || history.root() != fields.tx_history_acc
    {
        return None;
    }
    let (proofs, roster) = openings(at, s, h, &fields, c.cycle_day)?;
    let state = EvidenceState {
        format: "evidence-state-v1".into(),
        network_id: hex(&view.network),
        registry_domain: hex(&view.domain),
        activation_id: hex(&s.anchor.chain_activation_id),
        anchor_root: hex(&s.anchor.root),
        genesis_files_root: hex(&s.anchor.genesis_files_root),
        height: h.height,
        root: hex(&at.root()),
        slot,
        epoch: fields.epoch,
        time_ms: fields.native_time,
        cycle_day: c.cycle_day,
        rule_version: fields.rule_version,
        schedule_root: hex(&fields.rule_schedule_root),
        schedule_prefix: hex(&encode_schedule_file(prefix).ok()?),
        block: hex(&s.block),
        words: s.words.map(|w| hex(&w)),
        history: hex(&s.history),
        proofs,
        roster,
        results: s
            .results
            .iter()
            .map(|r| EvidenceResult {
                tx_id: hex(&r.tx_id),
                code: r.code,
                detail: r.detail,
                fee_paid: Amount(r.fee_paid),
                ru_used: r.ru_used,
            })
            .collect(),
        finalized_height: view.finalized.0,
        finalized_root: hex(&view.finalized.1),
        tip_height: view.tip.0,
        tip_root: hex(&view.tip.1),
    };
    Some((state, matched))
}

/// Reopen the export against a verified genesis and a caller-selected block.
/// Reconstruct every field from the original bytes. This checks the signed
/// block's encoding and commitments. It does not verify proposer authority,
/// replay execution or establish that a checkpoint has finalized.
pub fn check_state(at: &EvidenceAt, wire: &EvidenceState, genesis: &Genesis) -> Option<(Matched, Vec<TxResult>)> {
    if wire.proofs.len() != at.keys().len()
        || wire.block.len() > 2 * PAGE_BYTES + 2
        || wire.results.len() > PAGE_BYTES / RESULT_BYTES
        || wire.roster.as_ref().is_some_and(|r| r.entries.len() > MAX_ROSTER_KEYS as usize)
    {
        return None;
    }
    let view = View {
        schedule: &genesis.schedule,
        network: *genesis.network_id(),
        domain: *genesis.anchor.start.domain.domain(),
        tip: (wire.tip_height, unhex32(&wire.tip_root)?),
        finalized: (wire.finalized_height, unhex32(&wire.finalized_root)?),
    };
    let mut words = [[0; 32]; 18];
    for (word, value) in words.iter_mut().zip(&wire.words) {
        *word = unhex32(value)?;
    }
    let s = Snapshot {
        anchor: AnchorRecord {
            root: genesis.anchor.root,
            genesis_files_root: genesis.anchor.genesis_files_root,
            chain_activation_id: *genesis.activation_id(),
        },
        block: unhex(&wire.block)?,
        words,
        history: unhex(&wire.history)?,
        proofs: wire.proofs.iter().map(|p| unhex(&p.state_proof)).collect::<Option<_>>()?,
        roster: wire
            .roster
            .iter()
            .flat_map(|r| &r.entries)
            .map(|row| {
                Some(RosterEntry {
                    key_id: unhex32(&row.key_id)?,
                    pubkey: unhex(&row.pubkey)?.try_into().ok()?,
                    account: unhex32(&row.account)?,
                    weight: u64::try_from(row.weight.0).ok()?,
                    first: row.first,
                    active: row.active,
                })
            })
            .collect::<Option<_>>()?,
        results: wire
            .results
            .iter()
            .map(|r| {
                Some(TxResult {
                    tx_id: unhex32(&r.tx_id)?,
                    code: r.code,
                    detail: r.detail,
                    fee_paid: r.fee_paid.0,
                    ru_used: r.ru_used,
                })
            })
            .collect::<Option<_>>()?,
    };
    let (expected, matched) = compose(at, &s, &view)?;
    (wire == &expected).then_some((matched, s.results))
}
