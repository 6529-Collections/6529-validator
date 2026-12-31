//! Private replay experiment for public wave paths. Inputs come from an
//! independent full replay. Do not use the relay's assertions as anchors.
//! These provisional records have no production transaction assignments.

use super::*;
use crate::api_mode::Views;
use chain_state::state::{Diff, StateView};
use chain_tx::hash::{keccak256_parts, unhex32};
use chain_tx::rules::joint_version;
use node_api::docs::{cid, ProfileDoc};
use wave_events::{
    cjson::{canonical_serde, Mode},
    eth,
    grant::parse_signin_grant,
    revocation::SignedRevocation,
    time::parse_iso_utc_ms,
    verify::{check_event, GrantCheck, GrantProof, Limits, SignedEvent},
};

const POST: u16 = 0xe1a0;
const SEQUENCE: u16 = 0xe1a1;
const REVOKED: u16 = 0xe1a2;
const DECLARED: u16 = 0xe1a3;

fn invalid() -> ApiError {
    ApiError::bad("invalid post evidence")
}
fn denied() -> ApiError {
    ApiError::new(403, "unavailable", "no public authorization")
}
fn conflict() -> ApiError {
    ApiError::new(409, "stale", "conflicting post history")
}
fn word(s: &str) -> Result<B32, ApiError> {
    unhex32(s).filter(|w| *w != ZERO32 && h32(w) == s).ok_or_else(invalid)
}
fn id(j: &J) -> Result<B32, ApiError> {
    word(j.as_str().ok_or_else(invalid)?)
}
fn canonical(v: &J) -> Result<Vec<u8>, ApiError> {
    let mut b = canonical_serde(v, Mode::Strict).map_err(|_| invalid())?.into_bytes();
    b.push(b'\n');
    Ok(b)
}
fn digest(b: &[u8]) -> B32 {
    let mut d = ZERO32;
    d.copy_from_slice(&cid(b)[4..]);
    d
}
fn key(f: u16, i: &B32) -> Vec<u8> {
    KeyBuilder::new(f).b32(i).build()
}

#[derive(Clone, Copy)]
#[repr(u8)]
pub enum Action {
    Declare = 1,
    Publish = 2,
    Hide = 3,
    Restore = 4,
    Delete = 5,
}
pub struct Consent {
    pub principal: B32,
    pub signature: [u8; 65],
}

/// An atomic batch, including fork flags. Never commit on a changed state.
pub struct Update {
    block: B32,
    wave: B32,
    base: (B32, B32),
    diff: Diff,
}

impl Update {
    fn put(&mut self, k: Vec<u8>, v: J) -> Result<(), ApiError> {
        let mut raw = k[..2].to_vec();
        raw.extend_from_slice(&1u16.to_be_bytes());
        raw.extend(canonical(&v)?);
        if raw.len() > 4096 {
            return Err(invalid());
        }
        self.diff.insert(k, Some(raw));
        Ok(())
    }
    /// The replay driver supplies its current, independently bound checkpoint.
    /// An empty block leaves both trees unchanged while time advances.
    pub fn apply(self, at: &Ledger<'_>, s: &mut State) -> Result<(), ApiError> {
        if at.views.finalized.at.root != self.block
            || at.wave_id != self.wave
            || s.is_witness()
            || self.base != s.roots()
        {
            return Err(conflict());
        }
        s.apply(&self.diff)?;
        Ok(())
    }
}

pub struct Ledger<'a> {
    views: &'a Views,
    snapshot: independent::Snapshot<'a>,
    lists: &'a HeldLists,
    documents: &'a [&'a [u8]],
    wave_id: B32,
}

impl<'a> Ledger<'a> {
    pub fn bind(
        views: &'a Views,
        network: B32,
        trusted_root: B32,
        wave_id: B32,
        lists: &'a HeldLists,
    ) -> Result<Self, ApiError> {
        let snapshot = independent::Snapshot::bind(&views.finalized, network, trusted_root)?;
        if views.network_id != network
            || views.finalized.binding.as_ref().is_none_or(|b| joint_version(b.fields.rule_version) != 19)
            || wave_id == ZERO32
        {
            return Err(invalid());
        }
        Ok(Self { views, snapshot, lists, wave_id, documents: &[] })
    }
    /// Exact class 3 bytes in leaf-to-root order. Untrusted storage may
    /// supply these. Missing bytes never imply a root, and do not block
    /// revocation, deletion or moderation.
    pub fn with_documents(mut self, documents: &'a [&'a [u8]]) -> Self {
        self.documents = documents;
        self
    }

    fn state(&self) -> &State {
        &self.views.finalized.state
    }
    fn update(&self) -> Update {
        Update {
            block: self.views.finalized.at.root,
            wave: self.wave_id,
            base: self.state().roots(),
            diff: Diff::new(),
        }
    }
    fn read(&self, k: &[u8]) -> Result<Option<J>, ApiError> {
        let Some(raw) = self.state().get(k)? else { return Ok(None) };
        if raw.len() < 5 || raw.len() > 4096 || raw[..2] != k[..2] || raw[2..4] != [0, 1] {
            return Err(invalid());
        }
        let v = serde_json::from_slice(&raw[4..]).map_err(|_| invalid())?;
        if canonical(&v)? != raw[4..] {
            return Err(invalid());
        }
        Ok(Some(v))
    }
    fn at(&self) -> J {
        let at = self.views.finalized.at;
        json!({"network":h32(&self.views.network_id),"block":h32(&at.root),"height":at.height,"timeMs":at.time_ms})
    }
    pub fn challenge(&self, action: Action, subject: &B32, principal: &B32) -> B32 {
        keccak256_parts(&[
            b"6529.Curation.dev.v1",
            &self.views.network_id,
            &self.views.finalized.at.root,
            &[action as u8],
            &self.wave_id,
            subject,
            principal,
        ])
    }
    fn actor(&self, action: Action, subject: &B32, c: &Consent) -> Result<[u8; 20], ApiError> {
        let address = chain_tx::sig::recover_secp256k1(&self.challenge(action, subject, &c.principal), &c.signature)
            .map_err(|_| denied())?;
        let bound = chain_exec::bindings::binding_of(self.state(), &address)?.ok_or_else(denied)?;
        if bound.principal_id != c.principal || active(self.state(), &c.principal)? != Some(true) {
            return Err(denied());
        }
        Ok(address)
    }

    /// Resolve a UUID through the finalized import and the independently
    /// derived Wave object ID. The mapping alone cannot change its target.
    fn legacy(&self, text: &str) -> Result<B32, ApiError> {
        use chain_tx::ids::{kind, legacy, legacy_object_id};
        let uuid = uuid_of(text)?;
        let expected = legacy_object_id(&uuid, kind::WAVE);
        let row = opt::<LegacyId>(self.state(), &keys::legacy_id(legacy::WAVE, &uuid))?.ok_or_else(denied)?;
        if uuid == [0; 16]
            || uuid_text(&uuid) != text
            || row.object_id != expected
            || row.reservation.is_some()
            || need_wave(self.state(), &expected)?.origin != wo::origin::LEGACY
        {
            return Err(denied());
        }
        Ok(expected)
    }

    fn parent(&self, id: &B32, w: &Wave, raw: &[u8]) -> Result<Option<B32>, ApiError> {
        if raw.len() > 1_048_576 || w.metadata_cid != cid(raw) {
            return Err(denied());
        }
        let d: J = serde_json::from_slice(raw).map_err(|_| invalid())?;
        if d["kind"] != "wave"
            || d["v"] != 1
            || canonical(&d)? != raw
            || !d["name"].as_str().is_some_and(|s| !s.trim().is_empty() && s.encode_utf16().count() <= 250)
            || !d["description"].is_array()
            || !d["chat"]["enabled"].is_boolean()
            || d.as_object().ok_or_else(invalid)?.keys().any(|k| {
                !matches!(
                    k.as_str(),
                    "v" | "kind"
                        | "name"
                        | "description"
                        | "chat"
                        | "picture"
                        | "created_at"
                        | "metadata"
                        | "admin_drop_deletion_enabled"
                        | "parent_wave"
                        | "legacy_id"
                        | "serial_no"
                        | "description_drop_id"
                )
            })
        {
            return Err(invalid());
        }
        // The create form omits a root parent. The devnet writer and
        // legacy exporter both use null. Legacy exports always include it.
        let legacy = match w.origin {
            wo::origin::NATIVE if d.get("legacy_id").is_none() => false,
            wo::origin::LEGACY if self.legacy(d["legacy_id"].as_str().ok_or_else(invalid)?)? == *id => true,
            _ => return Err(denied()),
        };
        match d.get("parent_wave") {
            None if !legacy => Ok(None),
            Some(J::Null) => Ok(None),
            Some(J::String(s)) if s.len() == 36 => self.legacy(s).map(Some),
            Some(J::String(s)) if !legacy => word(s).map(Some),
            _ => Err(invalid()),
        }
    }

    /// Resolve each link against the same complete finalized state. The
    /// test limit is 16 documents, including the selected Wave. Bind the
    /// declaration to all policies, versions and exact documents so that
    /// reparenting or an ancestor's policy change requires fresh consent.
    fn path(&self) -> Result<(Wave, J), ApiError> {
        if self.documents.is_empty() || self.documents.len() > 16 {
            return Err(denied());
        }
        let mut seen = std::collections::BTreeSet::new();
        let mut next = Some(self.wave_id);
        let mut commitment = ZERO32;
        for raw in self.documents {
            let id = next.ok_or_else(invalid)?;
            if !seen.insert(id) {
                return Err(invalid());
            }
            let w = need_wave(self.state(), &id)?;
            if w.version == 0
                || w.policy_version == 0
                || w.status != wo::wave::OPEN
                || !w.read_group.is_none()
                || active(self.state(), &w.controller)? != Some(true)
            {
                return Err(denied());
            }
            next = self.parent(&id, &w, raw)?;
            commitment = keccak256_parts(&[
                b"6529.Curation.Path.dev.v1",
                &commitment,
                &id,
                &w.controller,
                &w.version.to_be_bytes(),
                &w.policy_version.to_be_bytes(),
                &w.metadata_cid,
            ]);
        }
        if next.is_some() {
            return Err(denied());
        }
        let w = need_wave(self.state(), &self.wave_id)?;
        let value = json!({"controller":h32(&w.controller),"policy":w.policy_version,"version":w.version,
           "path":h32(&commitment)});
        Ok((w, value))
    }
    fn public(&self) -> Result<(Wave, J), ApiError> {
        let (w, value) = self.path()?;
        if self.read(&key(DECLARED, &self.wave_id))?.as_ref() != Some(&value) {
            return Err(denied());
        }
        Ok((w, value))
    }
    pub fn declare(&self, c: &Consent) -> Result<Update, ApiError> {
        self.actor(Action::Declare, &ZERO32, c)?;
        let (w, value) = self.path()?;
        if w.controller != c.principal {
            return Err(denied());
        }
        let k = key(DECLARED, &self.wave_id);
        if self.read(&k)? == Some(value.clone()) {
            return Err(conflict());
        }
        let mut u = self.update();
        u.put(k, value)?;
        Ok(u)
    }

    /// Bind the signed CE document both at publication and in the current
    /// view. A missing field preserves legacy behavior. A clear is explicit.
    pub fn profile(&self, published: &Ledger<'_>, p: &B32, bytes: &[u8]) -> Result<J, ApiError> {
        if bytes.len() > 524288
            || published.views.network_id != self.views.network_id
            || published.views.finalized.at.height > self.views.finalized.at.height
            || published.views.finalized.at.time_ms > self.views.finalized.at.time_ms
            || (published.views.finalized.at.height == self.views.finalized.at.height
                && published.views.finalized.at.root != self.views.finalized.at.root)
        {
            return Err(invalid());
        }
        let doc = ProfileDoc::parse(bytes).map_err(|_| invalid())?;
        let document = cid(bytes);
        if doc.principal != *p || doc.sig.is_empty() {
            return Err(denied());
        }
        for ledger in [published, self] {
            let row = opt::<typed::Profile>(ledger.state(), &keys::profile(p))?.ok_or_else(denied)?;
            if row.version != doc.version
                || row.doc_cid != document
                || row.updated_height != published.views.finalized.at.height
                || active(ledger.state(), p)? != Some(true)
            {
                return Err(denied());
            }
            crate::docs::check_signature(ledger.views, &doc, bytes, &document).map_err(|_| denied())?;
        }
        let selection = match doc.fields.iter().find(|(k, _)| k == "profileCuration").map(|(_, v)| v.as_str()) {
            None => J::Null,
            Some("none") => json!("none"),
            Some(value) => {
                let (w, q) = value.split_once(':').ok_or_else(invalid)?;
                let (w, q) = (word(w)?, word(q)?);
                let row = need_curation(self.state(), &q)?;
                if w != self.wave_id
                    || self.public()?.0.controller != *p
                    || row.wave_id != w
                    || row.status != cu::status::OPEN
                    || row.version == 0
                    || row.metadata_cid.len() != 36
                    || !row.metadata_cid.starts_with(&[1, 0x55, 0x12, 0x20])
                {
                    return Err(denied());
                }
                json!({"waveId":h32(&w),"curationId":h32(&q)})
            }
        };
        Ok(
            json!({"profile":{"network":h32(&self.views.network_id),"block":h32(&self.views.finalized.at.root),"principal":h32(p),"version":doc.version,"docCid":h(&document),"active":true},"selection":selection}),
        )
    }
}

fn grant(message: &str, signature: &str) -> Result<(GrantProof, u64), ApiError> {
    let parsed = parse_signin_grant(message).ok_or_else(invalid)?;
    let mut dates = message.lines().filter_map(|s| s.strip_prefix("Issued At: "));
    let issued = dates.next().and_then(parse_iso_utc_ms).and_then(|n| u64::try_from(n).ok()).ok_or_else(invalid)?;
    if dates.next().is_some()
        || parsed.chain_id != 1
        || signature.len() != 132
        || !signature.starts_with("0x")
        || signature != signature.to_ascii_lowercase()
    {
        return Err(invalid());
    }
    let g = GrantProof {
        id: h32(&eth::eip191_hash(message.as_bytes())),
        message: message.to_owned(),
        wallet_signature: signature.to_owned(),
        chain_id: 1,
        wallet: parsed.address.to_ascii_lowercase(),
        device_key: h32(&parsed.terms.device_key),
        scopes: parsed.terms.scopes,
        domain: parsed.domain,
        expires_at: parsed.terms.expires_at_seconds.checked_mul(1000).ok_or_else(invalid)?,
        revoked_at: None,
    };
    Ok((g, issued))
}

fn parse(bytes: &[u8], network: &B32, wave: &B32, at: u64) -> Result<SignedEvent, ApiError> {
    if bytes.len() > 65536 {
        return Err(invalid());
    }
    let v: J = serde_json::from_slice(bytes).map_err(|_| invalid())?;
    let e: SignedEvent = serde_json::from_value(v["event"].clone()).map_err(|_| invalid())?;
    let (g, issued) = grant(
        v["grant"]["message"].as_str().ok_or_else(invalid)?,
        v["grant"]["wallet_signature"].as_str().ok_or_else(invalid)?,
    )?;
    let envelope = json!({"v":1,"kind":"curation-post","network":h32(network),"event":e,
 "grant":{"message":g.message,"wallet_signature":g.wallet_signature}});
    if canonical(&envelope)? != bytes
        || e.wave != h32(wave)
        || e.kind != 1
        || e.kind_version != 1
        || e.key_type != 2
        || e.anchor != 0
        || e.seq == 0
        || issued > e.claimed_time
        || e.claimed_time > at
        || at >= u64::try_from(g.expires_at).map_err(|_| invalid())?
        || e.auth_ref != g.id
        || e.device_key != g.device_key
        || e.author != g.wallet
    {
        return Err(invalid());
    }
    let checked = check_event(&e, &[g], &Limits::default()).map_err(|_| invalid())?;
    if checked.grant != GrantCheck::Verified
        || e.id != h32(&checked.id)
        || e.signature != h(&checked.signature)
        || e.body_hash != h32(&checked.fields.body_hash)
    {
        return Err(denied());
    }
    let raw = e.body.as_deref().ok_or_else(invalid)?;
    let body: J = serde_json::from_str(raw).map_err(|_| invalid())?;
    if canonical_serde(&body, Mode::Strict).map_err(|_| invalid())? != raw
        || body["network"] != h32(network)
        || body["wave_id"] != h32(wave)
        || body["drop_type"] != "CHAT"
        || !(body["title"].is_null() || body["title"].is_string())
        || !body["parts"].as_array().is_some_and(|parts| {
            !parts.is_empty()
                && parts
                    .iter()
                    .all(|part| part.is_object() && (part["content"].is_null() || part["content"].is_string()))
        })
    {
        return Err(invalid());
    }
    Ok(e)
}

fn sequence(g: &B32, n: u64) -> Vec<u8> {
    let mut k = key(SEQUENCE, g);
    k.extend(n.to_be_bytes());
    k
}

pub enum Admission {
    Accepted(Update),
    Fork(Update),
}

impl Ledger<'_> {
    /// Require a wallet's explicit public consent in addition to its device
    /// grant. A competing event at a consumed sequence quarantines both.
    pub fn admit(&self, bytes: &[u8], c: &Consent) -> Result<Admission, ApiError> {
        let (_, declaration) = self.public()?;
        let at = self.views.finalized.at;
        let event = parse(bytes, &self.views.network_id, &self.wave_id, at.time_ms)?;
        let post = digest(bytes);
        let wallet = self.actor(Action::Publish, &post, c)?;
        if event.author != h(&wallet) {
            return Err(denied());
        }
        let rights = self.snapshot.posting_rights(&self.wave_id, &c.principal, &wallet, self.lists)?;
        if !(rights.active && rights.wallet_bound && rights.in_post_group && rights.wave_public && rights.wave_open) {
            return Err(denied());
        }
        let g = word(&event.auth_ref)?;
        if self.read(&key(REVOKED, &g))?.is_some() {
            return Err(denied());
        }
        let k = key(POST, &post);
        if self.read(&k)?.is_some() {
            return Err(conflict());
        }
        let sk = sequence(&g, event.seq);
        let mut u = self.update();
        if let Some(mut first) = self.read(&sk)? {
            if first["event"] == event.id || first["fork"] != false {
                return Err(conflict());
            }
            first["fork"] = json!(event.id);
            u.put(sk, first)?;
            return Ok(Admission::Fork(u));
        }
        let admission = json!({"kind":"post-admission","at":self.at(),"subject":{
   "network":h32(&self.views.network_id),"waveId":h32(&self.wave_id),"postId":h32(&post),"eventId":event.id,
   "principal":h32(&c.principal),"grantId":event.auth_ref,"deviceKey":event.device_key,"wallet":event.author,"seq":event.seq
  },"publicIncludingParents":true,"walletBound":true,"active":true,"eligibleToPost":true,"grantActive":true,"explicitlyPublic":true});
        u.put(sk, json!({"post":h32(&post),"event":event.id,"fork":false}))?;
        u.put(
            k,
            json!({"admission":admission,"wave":declaration,"claimed":event.claimed_time,
    "moderation":"visible","revision":1,"actor":h32(&c.principal),"checkpoint":h32(&at.root)}),
        )?;
        Ok(Admission::Accepted(u))
    }
    fn post(&self, post: &B32) -> Result<J, ApiError> {
        let row = self.read(&key(POST, post))?.ok_or_else(denied)?;
        let subject = &row["admission"]["subject"];
        if subject["postId"] != h32(post)
            || subject["waveId"] != h32(&self.wave_id)
            || subject["network"] != h32(&self.views.network_id)
        {
            return Err(denied());
        }
        Ok(row)
    }
    /// Owner tombstones are permanent. A moderator may hide or restore.
    pub fn moderate(&self, post: &B32, action: Action, c: &Consent) -> Result<Update, ApiError> {
        self.actor(action, post, c)?;
        let mut row = self.post(post)?;
        let prior = row["moderation"].as_str().ok_or_else(invalid)?;
        let next = match action {
            Action::Delete
                if matches!(prior, "visible" | "hidden")
                    && row["admission"]["subject"]["principal"] == h32(&c.principal) =>
            {
                "deleted"
            }
            Action::Hide | Action::Restore => {
                let w = need_wave(self.state(), &self.wave_id)?;
                let mut reader = Reader::for_principal(
                    c.principal,
                    self.views.finalized.at.time_ms,
                    0,
                    self.lists,
                    &chain_exec::meter::UNMETERED,
                );
                if !reader.is_moderator(self.state(), &self.wave_id, &w).map_err(fail)? {
                    return Err(denied());
                }
                match (action, prior) {
                    (Action::Hide, "visible") => "hidden",
                    (Action::Restore, "hidden") => "visible",
                    _ => return Err(conflict()),
                }
            }
            _ => return Err(denied()),
        };
        let n = row["revision"].as_u64().and_then(|v| v.checked_add(1)).ok_or_else(invalid)?;
        row["moderation"] = json!(next);
        row["revision"] = json!(n);
        row["actor"] = json!(h32(&c.principal));
        row["checkpoint"] = json!(h32(&self.views.finalized.at.root));
        let mut u = self.update();
        u.put(key(POST, post), row)?;
        Ok(u)
    }

    /// Store only the first authenticated cutoff. No new admissions after it.
    pub fn revoke(&self, message: &str, signature: &str, r: &SignedRevocation) -> Result<Update, ApiError> {
        if message.len() > 8192 || r.wallet_signature.len() != 132 {
            return Err(invalid());
        }
        let (g, issued) = grant(message, signature)?;
        r.verify(&g).map_err(|_| denied())?;
        let at = self.views.finalized.at;
        if r.grant_id != g.id || r.revoked_at < issued || r.revoked_at > at.time_ms {
            return Err(invalid());
        }
        let k = key(REVOKED, &word(&g.id)?);
        if self.read(&k)?.is_some() {
            return Err(conflict());
        }
        let mut u = self.update();
        u.put(k, json!({"height":at.height,"block":h32(&at.root),"cutoff":r.seq_cutoff,"time":r.revoked_at}))?;
        Ok(u)
    }

    /// A complete independent replay generates both the transport records and
    /// the anchors. Only the former may be sourced from untrusted storage.
    pub fn history(&self, post: &B32) -> Result<(J, J), ApiError> {
        let (_, declaration) = self.public()?;
        let row = self.post(post)?;
        let admission = &row["admission"];
        let subject = &admission["subject"];
        let g = id(&subject["grantId"])?;
        let n = subject["seq"].as_u64().ok_or_else(invalid)?;
        let seq = self.read(&sequence(&g, n))?.ok_or_else(denied)?;
        let early = &admission["at"];
        let height = early["height"].as_u64().ok_or_else(invalid)?;
        let now = self.views.finalized.at;
        if seq["fork"] != false
            || seq["event"] != subject["eventId"]
            || seq["post"] != h32(post)
            || row["wave"] != declaration
            || row["moderation"] != "visible"
            || height >= now.height
            || early["timeMs"].as_u64().ok_or_else(invalid)? > now.time_ms
        {
            return Err(denied());
        }
        let grant = if let Some(r) = self.read(&key(REVOKED, &g))? {
            let cutoff = r["cutoff"].as_u64().ok_or_else(invalid)?;
            let h = r["height"].as_u64().ok_or_else(invalid)?;
            if n > cutoff
                || h <= height
                || h >= now.height
                || row["claimed"].as_u64().ok_or_else(invalid)? > r["time"].as_u64().ok_or_else(invalid)?
            {
                return Err(denied());
            }
            json!({"status":"revoked","height":h,"cutoff":cutoff})
        } else {
            json!({"status":"unrevoked"})
        };
        let hash = h32(&digest(&canonical(admission)?));
        let status = json!({"kind":"post-status","at":self.at(),"admissionDigest":hash,"publicIncludingParents":true,
  "moderation":"visible","tombstone":"absent","fork":"absent","grant":grant});
        let mut first = early.clone();
        first["digest"] = json!(hash);
        let mut current = self.at();
        current["digest"] = json!(h32(&digest(&canonical(&status)?)));
        Ok((json!({"admission":admission,"status":status}), json!({"admission":first,"current":current})))
    }
}
