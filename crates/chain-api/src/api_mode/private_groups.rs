//! `GET /v1/private-groups/{g}` and `GET /v1/private-groups/by-wave/{wave}`
//! (P61, "Private groups", rule version 18): a private wave's group from
//! this node's chain state, for the screens that draft its operations. The
//! answer holds `PrivateGroup[g]` with its window and day rolled to the
//! read's block time, its KeyEpoch records, its wave's state, whether its
//! payer can still pay, and what one key change reserves at the head's
//! base fees. `?for={principalId}` adds what that identity may do in the
//! group: manage the wave, read it, and its hourly marks.
//!
//! A handle with no group is 404. A wave with no group reads `group: null`
//! and no epochs. Every key the answer holds is a public half: the chain
//! holds no other, and no message, roster or secret of the group.
//!
//! `GET /v1/private-groups/by-payer/{principalId}` and
//! `GET /v1/private-groups/by-payer-wallet/{address}` list the groups an
//! identity or a wallet pays for, from the node's payer index ([`Payers`]),
//! which lies outside consensus: the lock screen, the screen that binds a
//! wallet and the merge screen read them.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;

use chain_econ::fees::{Payer, TxTerms};
use chain_exec::typed::{self, GroupMark, KeyEpoch, PrivateGroup, Record, Wave, WaveGroup};
use chain_state::keys;
use chain_state::records;
use chain_state::state::StateScan;
use chain_state::State;
use chain_tx::envelope::SignedTx;
use chain_tx::hash::{B32, ZERO32};
use chain_tx::header::{SigEntry, TxHeader, ROLE_SIGNER};
use chain_tx::ops::Op;
use chain_tx::private_groups as pg;
use chain_tx::rules::Rules;
use chain_tx::wave_ops::wave;
use node_api::hex::{h, h32};
use serde_json::{json, Value as J};

use super::reads::{ApiError, Ctx, Rows};

/// The record at `key`, `None` when absent.
fn opt<R: Record>(s: &State, key: &[u8]) -> Result<Option<R>, ApiError> {
    if !records::exists(s, key)? {
        return Ok(None);
    }
    Ok(Some(typed::get::<R, _>(s, key)?))
}

fn opt_word(w: &B32) -> J {
    if *w == ZERO32 {
        J::Null
    } else {
        json!(h32(w))
    }
}

/// A wave's state as a group's operations need it: OPEN, its controller,
/// its policy version, and whether its read group names anyone (a zero
/// read group lets no reader repair or join).
pub fn wave_json(id: &B32, w: &Wave) -> J {
    json!({
        "waveId": h32(id),
        "open": w.status == wave::OPEN,
        "controller": h32(&w.controller),
        "policyVersion": w.policy_version,
        "readGroupSet": !w.read_group.is_none(),
    })
}

/// The group's record at the read's block time `now_ms`: its window and
/// day as the next check would roll them (`commitsThisHour`, `spentToday`),
/// and its key's id as step 8 derives it. `payer_ok` is chain-exec's
/// `payer_can_pay`, step 9's own payer checks with "No champion".
pub fn group_json(g: &B32, x: &PrivateGroup, now_ms: u64, currency: Option<&B32>, payer_ok: bool) -> J {
    let (window_start, commits) = pg::window_rolled(x.window_start_ms, x.commits_in_window, now_ms);
    let today = u32::try_from(now_ms / pg::DAY_MS).unwrap_or(u32::MAX);
    let (_, spent) = pg::day_rolled(x.day, x.day_spent, today);
    json!({
        "g": h32(g),
        "waveId": h32(&x.wave_id),
        "class": if x.class == pg::RULE { "rule" } else { "invite" },
        "disclosure": if x.disclosure == pg::PUBLIC { "public" } else { "sealed" },
        "epoch": x.epoch,
        "topEpoch": x.top_epoch,
        "commitKey": h32(&x.commit_key),
        "commitKeyId": h32(&pg::epoch_key_id(&x.commit_key)),
        "keySource": if x.key_source == pg::REPAIR { "repair" } else { "exporter" },
        "repairer": opt_word(&x.repairer),
        "exclusiveUntilMs": x.exclusive_until_ms,
        "inboxKey": h32(&x.inbox_key),
        "relay": h32(&x.relay),
        "payer": h32(&x.payer),
        "payerWallet": h(&x.payer_wallet),
        "payerActive": payer_ok,
        "payUntilMs": x.pay_until_ms,
        "capAsset": h32(&x.cap_asset),
        "capInForce": currency.is_none_or(|c| *c == x.cap_asset),
        "dayCap": x.day_cap.to_string(),
        "spentToday": spent.to_string(),
        "windowStartMs": window_start,
        "commitsThisHour": commits,
        "windowFull": pg::window_full(x.window_start_ms, x.commits_in_window, now_ms),
        "createdMs": x.created_ms,
        "status": if x.status == pg::RESTARTED { "restarted" } else { "active" },
        "successor": opt_word(&x.successor),
    })
}

/// Epoch n's record as JSON, and whether it is FINAL at `now_ms`.
pub fn epoch_json(n: u32, k: &KeyEpoch, now_ms: u64) -> J {
    json!({
        "n": n,
        "entryHash": h32(&k.entry_hash),
        "epochCommitment": h32(&k.epoch_commitment),
        "relay": h32(&k.relay),
        "refSlot": k.ref_slot,
        "includedMs": k.included_ms,
        "status": if k.status == pg::REPAIRED { "repaired" } else { "pending" },
        "proposals": k.proposals,
        "final": pg::is_final(k.included_ms, now_ms),
    })
}

/// A key-epoch entry's encoded length: `op` under the epoch key's header
/// (one 64-byte signature of key type 4, fee mode 3, its fields at their
/// widest), as a member's device sends it.
pub fn entry_bytes(network_id: &B32, op: &Op, max_work: u64) -> Option<u64> {
    let header = TxHeader {
        rule_version: u32::MAX,
        principal: [0xFF; 32],
        key_type: pg::KEY_TYPE_EPOCH,
        key_id: [0xFF; 32],
        nonce: pg::NONCE_MAX,
        not_before: u64::MAX / 2,
        expires_at: u64::MAX / 2,
        fee_mode: 3,
        max_fee: u128::MAX,
        max_work,
        ..TxHeader::default()
    };
    let sig = SigEntry { role: ROLE_SIGNER, key_type: pg::KEY_TYPE_EPOCH, sig: vec![0; 64], proof: Vec::new() };
    let tx = SignedTx {
        network_id: *network_id,
        header,
        op_type: op.code(),
        op_version: 1,
        body: op.to_value(),
        signatures: vec![sig],
    };
    tx.encode().ok().map(|b| b.len() as u64)
}

/// What one commit and one proposal reserve at `base_fees` (the head's,
/// else the floors): the fee at worst of an entry at its ceiling maxWork,
/// which the day cap counts. A sample entry stands for every one: their
/// fields are fixed-width.
pub fn reserves(rules: &Rules, base_fees: Option<&[(u8, u128)]>) -> Option<(u128, u128)> {
    let fee_rules = chain_node::read::fee_rules_of(rules)?;
    let base = base_fees.map_or_else(|| crate::fees::floors(&fee_rules), <[(u8, u128)]>::to_vec);
    let worst = |op: Op| {
        let (_, ceiling) = pg::max_work_range(op.code(), rules)?;
        let len = entry_bytes(&rules.network_id, &op, ceiling)?;
        let terms = TxTerms::new(len, ceiling, u128::MAX, 0);
        fee_rules.fee(&base, terms, Payer::Principal, u128::MAX, None).ok().map(|f| f.worst())
    };
    Some((worst(widest_commit())?, worst(widest_proposal())?))
}

/// A KEY_EPOCH_COMMIT with every field at its widest, the sample
/// [`reserves`] prices.
pub fn widest_commit() -> Op {
    Op::KeyEpochCommit(Box::new(pg::KeyEpochCommit {
        g: [0xFF; 32],
        n: u32::MAX,
        ref_slot: u64::MAX,
        entry_hash: [0xFF; 32],
        epoch_commitment: [0xFF; 32],
        next_key: [0xFF; 32],
        next_inbox: [0xFF; 32],
        next_relay: [0xFF; 32],
    }))
}

/// A KEY_EPOCH_PROPOSAL with every field at its widest.
pub fn widest_proposal() -> Op {
    Op::KeyEpochProposal(pg::KeyEpochProposal { g: [0xFF; 32], n: u32::MAX, index: u16::MAX, entry_hash: [0xFF; 32] })
}

/// What the identity `p` may do in group `x` of wave `w`: the wave's
/// rights (`waves/{w}/rights/{p}`: management and reading) and its hourly
/// marks on the group.
fn for_json(c: &Ctx<'_>, g: Option<&B32>, wave_id: &B32, w: &Wave, p: &B32) -> Result<J, ApiError> {
    let mut r = super::waves::rights(c, wave_id, w, p)?;
    let mark = match g {
        Some(g) => opt::<GroupMark>(c.state, &keys::group_mark(g, p))?.unwrap_or_default(),
        None => GroupMark::default(),
    };
    r["lastRepairMs"] = json!(mark.last_repair_ms);
    r["lastJoinMs"] = json!(mark.last_join_ms);
    Ok(r)
}

/// The answer for group `g` (`Some`) of wave `wave_id`, or for a wave with
/// no group (`None`), at the read `c`, with the reserves at `base_fees`.
fn answer(
    c: &Ctx<'_>,
    group: Option<(B32, PrivateGroup)>,
    wave_id: &B32,
    base_fees: Option<&[(u8, u128)]>,
    for_p: Option<&B32>,
) -> Result<J, ApiError> {
    let s = c.state;
    let now = c.at.time_ms;
    let w = opt::<Wave>(s, &keys::wave(wave_id))?.ok_or_else(|| ApiError::not_found("no wave has that id"))?;
    let currency = c.rules.map(|r| &r.currency_asset);
    let (group_j, epochs) = match &group {
        None => (J::Null, Vec::new()),
        Some((g, x)) => {
            let mut epochs = Vec::new();
            for n in x.top_epoch.saturating_sub(pg::KEEP - 1)..=x.top_epoch {
                if let Some(k) = opt::<KeyEpoch>(s, &keys::key_epoch(g, n))? {
                    epochs.push(epoch_json(n, &k, now));
                }
            }
            let payer_ok = chain_exec::private_groups::payer_can_pay(s, x)?;
            (group_json(g, x, now, currency, payer_ok), epochs)
        }
    };
    let reserve = c
        .rules
        .and_then(|r| reserves(r, base_fees))
        .map(|(commit, proposal)| json!({ "commit": commit.to_string(), "proposal": proposal.to_string() }));
    let mut out = json!({
        "timeMs": now,
        "slot": c.at.slot,
        "wave": wave_json(wave_id, &w),
        "group": group_j,
        "epochs": epochs,
        "currency": currency.map(h32),
        "reserve": reserve,
    });
    if let Some(p) = for_p {
        out["for"] = for_json(c, group.as_ref().map(|(g, _)| g), wave_id, &w, p)?;
    }
    Ok(out)
}

/// `private-groups/{g}`: 404 for a handle with no group.
pub fn group_of(c: &Ctx<'_>, g: &B32, base_fees: Option<&[(u8, u128)]>, for_p: Option<&B32>) -> Result<J, ApiError> {
    let x = opt::<PrivateGroup>(c.state, &keys::private_group(g))?
        .ok_or_else(|| ApiError::not_found("no private group has that handle"))?;
    let wave_id = x.wave_id;
    answer(c, Some((*g, x)), &wave_id, base_fees, for_p)
}

/// `private-groups/by-wave/{waveId}`: the wave's current group, or
/// `group: null`; 404 for no such wave.
pub fn group_of_wave(
    c: &Ctx<'_>,
    wave_id: &B32,
    base_fees: Option<&[(u8, u128)]>,
    for_p: Option<&B32>,
) -> Result<J, ApiError> {
    let group = match opt::<WaveGroup>(c.state, &keys::wave_group(wave_id))? {
        Some(wg) => opt::<PrivateGroup>(c.state, &keys::private_group(&wg.g))?.map(|x| (wg.g, x)),
        None => None,
    };
    answer(c, group, wave_id, base_fees, for_p)
}

/// Who pays for a group, as the payer index finds it: an identity, the
/// group's `payer`, or a wallet, its `payerWallet`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PaidBy {
    Payer(B32),
    Wallet([u8; 20]),
}

/// The node's payer index (P61 "Private groups"): a state's PrivateGroup
/// records, by `payer` and by `payerWallet`, the two fields only CREATE,
/// RESTART and PAYER_SET write. It lies outside consensus: no block or
/// state reads it. It is built from the state's own records, one walk of
/// the family, so it is exact at the read's block, restarted groups
/// included, and needs no file of its own; the hub keeps it for the states
/// it read last (`Hub::payers`).
#[derive(Debug, Default)]
pub struct Payers {
    groups: BTreeMap<B32, PrivateGroup>,
    by_payer: BTreeSet<(B32, B32)>,
    by_wallet: BTreeSet<([u8; 20], B32)>,
}

impl Payers {
    /// The index of `s`.
    pub fn of(s: &State) -> Result<Payers, ApiError> {
        let prefix = keys::family::PRIVATE_GROUP.to_be_bytes();
        let mut out = Payers::default();
        let mut after: Option<Vec<u8>> = None;
        loop {
            let page = s.range(&prefix, after.as_deref(), 4_096)?;
            let done = page.len() < 4_096;
            for (k, v) in &page {
                let g: B32 =
                    k.get(2..34).and_then(|b| b.try_into().ok()).ok_or_else(|| ApiError::bad("a PrivateGroup key"))?;
                let x = typed::from_value::<PrivateGroup>(v).map_err(|_| ApiError::bad("a PrivateGroup value"))?;
                out.add(g, x);
            }
            match page.last() {
                Some((k, _)) if !done => after = Some(k.clone()),
                _ => return Ok(out),
            }
        }
    }

    fn add(&mut self, g: B32, x: PrivateGroup) {
        self.by_payer.insert((x.payer, g));
        self.by_wallet.insert((x.payer_wallet, g));
        self.groups.insert(g, x);
    }

    /// The handles of the groups `by` pays for, ascending, after the
    /// handle `after`, at most `most`.
    pub fn handles(&self, by: PaidBy, after: Option<&B32>, most: usize) -> Vec<B32> {
        fn page<K: Ord + Copy>(set: &BTreeSet<(K, B32)>, k: K, after: Option<&B32>, most: usize) -> Vec<B32> {
            let lower = after.map_or(Bound::Included((k, ZERO32)), |a| Bound::Excluded((k, *a)));
            set.range((lower, Bound::Included((k, [0xFF; 32])))).take(most).map(|(_, g)| *g).collect()
        }
        match by {
            PaidBy::Payer(p) => page(&self.by_payer, p, after, most),
            PaidBy::Wallet(w) => page(&self.by_wallet, w, after, most),
        }
    }

    /// Group g's record as the index holds it.
    pub fn group(&self, g: &B32) -> Option<&PrivateGroup> {
        self.groups.get(g)
    }
}

/// The most groups one page of `by-payer` or `by-payer-wallet` lists.
pub const MAX_GROUPS: usize = 500;

/// `private-groups/by-payer/{principalId}` and
/// `private-groups/by-payer-wallet/{address}`: the groups `by` pays for in
/// `index`, the payer index of `c`'s state, by handle, at most `limit`
/// after the handle `after`, each as `private-groups/{g}` shows its record
/// (`status` names a restarted one). An identity or a wallet that pays for
/// none reads an empty list. The cursor is the last handle listed, while
/// more follow.
pub fn paid_by(
    c: &Ctx<'_>,
    index: &Payers,
    by: PaidBy,
    after: Option<&B32>,
    limit: usize,
) -> Result<(Rows, Option<String>), ApiError> {
    let limit = limit.clamp(1, MAX_GROUPS);
    let mut handles = index.handles(by, after, limit + 1);
    let more = handles.len() > limit;
    handles.truncate(limit);
    let currency = c.rules.map(|r| &r.currency_asset);
    let mut rows = Vec::with_capacity(handles.len());
    for g in &handles {
        let x = index.group(g).ok_or_else(|| ApiError::bad("a payer index entry with no record"))?;
        let payer_ok = chain_exec::private_groups::payer_can_pay(c.state, x)?;
        rows.push((group_json(g, x, c.at.time_ms, currency, payer_ok), h32(g)));
    }
    let next = if more { handles.last().map(h32) } else { None };
    Ok((rows, next))
}
