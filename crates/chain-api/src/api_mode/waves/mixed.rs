//! Public post references alongside decision entries at blocks that admit them.
//! The node proves individual references. A reader verifies the signed
//! bytes and their authorization separately before displaying any content.

use super::super::{Side, Views};
use super::*;
use chain_exec::typed::CurationPost;
use chain_state::StateProof;
use cu::ItemKind;

type Placed = ([u8; 16], B32, ItemKind);
pub(super) type Items = HashMap<B32, Vec<Placed>>;

fn index(s: &State) -> Result<Items, ApiError> {
    let mut items = Items::new();
    scan_all(s, &family::CURATION_ENTRY.to_be_bytes(), |k, v| {
        let e: CurationEntry = decode(family::CURATION_ENTRY, v)?;
        items.entry(b32_at(k, 2)?).or_default().push((e.order_key, b32_at(k, 34)?, ItemKind::Entry));
        Ok(())
    })?;
    scan_all(s, &family::CURATION_POST.to_be_bytes(), |k, v| {
        let p: CurationPost = decode(family::CURATION_POST, v)?;
        items.entry(b32_at(k, 2)?).or_default().push((p.order_key, b32_at(k, 34)?, ItemKind::Post));
        Ok(())
    })?;
    for placed in items.values_mut() {
        cu::sort_mixed(placed);
    }
    Ok(items)
}

fn inclusion(side: &Side, network: &B32, key: &[u8]) -> Result<J, ApiError> {
    let unavailable = || ApiError::unavailable("no matching finalized state proof for this record");
    let b = side.binding.as_ref().ok_or_else(unavailable)?;
    let sp = StateProof {
        header_version: b.header_version,
        header_fields_hash: b.header_fields_hash,
        fields: b.fields.clone(),
        proof: side.state.prove(key)?,
    };
    if sp.fields.network_id != *network
        || sp.fields.height != side.at.height
        || sp.fields.native_time != side.at.time_ms
        || sp.proof.value.is_none()
    {
        return Err(unavailable());
    }
    sp.verify(&side.at.root).map_err(|_| unavailable())?;
    Ok(json!({"key": h(key), "stateProof": h(&sp.encode())}))
}

/// Roots distinguish two heads at the same height. Never continue a
/// page across blocks, lists, proof modes or finality boundaries.
fn start(req: &Request, prefix: &str, len: usize) -> Result<usize, ApiError> {
    let Some(cursor) = req.query("after") else { return Ok(0) };
    let rest = cursor.strip_prefix(prefix).ok_or_else(|| {
        ApiError::new(409, "snapshot_changed", "the curation view changed. Read the first page again")
    })?;
    rest.parse::<usize>().ok().filter(|n| *n > 0 && *n < len).ok_or_else(|| ApiError::bad("invalid curation cursor"))
}

pub(in crate::api_mode) fn page(
    hub: &Hub,
    c: &Ctx<'_>,
    req: &Request,
    q: &str,
    views: &Views,
    finalized: bool,
) -> Result<Answer, ApiError> {
    if req.query("height").is_some() && req.query("at") == Some("head") {
        return Err(ApiError::bad("a head read cannot pin a historical height"));
    }
    if !finalized && req.query("height").is_some() {
        return Err(ApiError::new(409, "not_finalized", "a historical read needs a finalized height"));
    }
    let proof = match req.query("proof") {
        None | Some("0") => false,
        Some("1") if finalized => true,
        Some("1") => return Err(ApiError::bad("proof needs a finalized read")),
        _ => return Err(ApiError::bad("proof must be 0 or 1")),
    };
    let side = if finalized { &views.finalized } else { &views.head };
    // Select the block being read. A newer head or a known future row
    // must never open this route for a historical block.
    let rules =
        views.schedule.rules_at(c.at.slot).ok_or_else(|| ApiError::unavailable("no rules at the requested block"))?;
    if !rules.runs(chain_tx::ops::code::CURATION_POST_SET, 1) {
        return Err(ApiError::not_found("mixed curation items unavailable at this block"));
    }
    let version = rules.version;
    if rules.network_id != views.network_id
        || side
            .binding
            .as_ref()
            .is_some_and(|b| b.fields.rule_version != version || b.fields.network_id != views.network_id)
    {
        return Err(ApiError::unavailable("curation block and schedule disagree"));
    }
    let id = need_word(q, "a curation id")?;
    let list = need_curation(c.state, &id)?;
    let wave = need_wave(c.state, &list.wave_id)?;
    let ix = hub.waves.index(c)?;
    let mixed = ix.mixed.get_or_init(|| index(c.state)).as_ref().map_err(Clone::clone)?;
    let items = mixed.get(&id).map_or(&[][..], Vec::as_slice);
    let count = ix.entries_by_curation.get(&id).map_or(0, Vec::len);
    if count != list.entry_count as usize {
        return Err(ApiError::new(500, "state", "the curation entry count differs from its records"));
    }
    let prefix = format!("{}.{}.{}.{}.", h32(&c.at.root), h32(&id), u8::from(finalized), u8::from(proof));
    let from = start(req, &prefix, items.len())?;
    let cap = if proof { 16 } else { 100 };
    let limit = limit_of(req, cap)?.min(cap);
    if limit == 0 {
        return Err(ApiError::bad("limit must be positive"));
    }
    let end = items.len().min(from + limit);
    let mut entries = Vec::new();
    let mut posts = Vec::new();
    let mut proofs = Vec::new();
    if proof {
        for k in [keys::wave(&list.wave_id), keys::curation(&id)] {
            proofs.push(inclusion(side, &views.network_id, &k)?);
        }
    }
    for &(order, item, kind) in &items[from..end] {
        let k = match kind {
            ItemKind::Entry => {
                let e = need_item(c.state, &id, &item)?;
                entries.push(json!({"entryId":h32(&item),"orderKey":h(&order),"version":e.version}));
                keys::curation_entry(&id, &item)
            }
            ItemKind::Post => {
                let k = keys::curation_post(&id, &item);
                let p: CurationPost = typed::get(c.state, &k)?;
                posts.push(json!({"postId":h32(&item),"orderKey":h(&order),"version":p.version}));
                k
            }
        };
        if proof {
            proofs.push(inclusion(side, &views.network_id, &k)?);
        }
    }
    let data = json!({
        "ruleVersion":version,
        "wave":{"waveId":h32(&list.wave_id),"controller":h32(&wave.controller),
                "open":wave.status==wo::wave::OPEN,"membersOnly":!wave.read_group.is_none()},
        "curation":{"waveId":h32(&list.wave_id),"curationId":h32(&id),"version":list.version,
                    "metadataCid":h(&list.metadata_cid),"open":list.status==cu::status::OPEN,"entryCount":list.entry_count},
        "entries":entries,"posts":posts,"postCount":items.len()-count,
        "proofs":proof.then_some(proofs)
    });
    Ok(Answer { data, next: Some((end < items.len()).then(|| format!("{prefix}{end}"))) })
}
