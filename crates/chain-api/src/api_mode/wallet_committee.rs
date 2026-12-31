//! The selected engine checks the completed committee proof before the
//! outer wallet signs. This never creates an approval or submits a draft.
use super::reads::ApiError;
use super::{AskPlace, Hub, Views};
use chain_exec::handlers::champion_governance::RotationQuote;
use chain_node::read::ports::WalletQuery;
use chain_tx::champion_governance::rotation;
use chain_tx::hash::{unhex, unhex32, B32};
use chain_tx::{Rules, TxHeader};
use node_api::hex::{h, h32};
use serde_json::{json, Value};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, PoisonError,
};

pub type WalletAsk = Arc<dyn Fn(WalletQuery) -> bool + Send + Sync>;

// Keep earlier structural drafts and separate rehearsal networks unchanged.
fn registered(rules: &Rules) -> bool {
    rules.network_id == chain_tx::ids::NETWORK_ID_CHAIN_1 && rules.version >= 20
}

fn bad_rotation() -> ApiError {
    ApiError::bad("Check the champion and network fee limits in the committee statement.")
}

pub(super) fn rotation_quote(
    rules: &Rules,
    form: (u16, u16),
    body: &chain_tx::schema::Value,
) -> Result<Option<RotationQuote>, ApiError> {
    if form == rotation::FORM && registered(rules) {
        return RotationQuote::read(body, rules).map(Some).ok_or_else(bad_rotation);
    }
    Ok(None)
}

pub(super) fn rotation_payer(quote: &RotationQuote, header: &TxHeader, size: u64) -> Result<Value, ApiError> {
    let payer = quote.payer(header, usize::try_from(size).map_err(|_| bad_rotation())?).ok_or_else(bad_rotation)?;
    Ok(json!({ "kind": "identity", "account": h32(&payer) }))
}

// Cross-check the display only after committee_at has authenticated the
// candidate. Both signed and unsigned descriptions use the nested payer.
pub(super) fn matches_rotation(review: &Value, proof: &Value, description: bool) -> bool {
    let payer = if description { &review["fee"]["payer"] } else { &review["feePayer"] };
    let body = &review["typedData"]["message"]["body"];
    proof["candidate"].is_string()
        && proof["champion"].is_string()
        && proof["source"].is_string()
        && review["txId"] == proof["candidate"]
        && body["championId"] == proof["champion"]
        && body["source"] == proof["source"]
        && payer["kind"] == "identity"
        && payer["account"] == proof["champion"]
}

impl Hub {
    pub fn set_wallet_check(&self, ask: WalletAsk) {
        *self.wallet_check.write().unwrap_or_else(PoisonError::into_inner) = Some(ask);
    }

    fn committee_at(&self, views: &Views, unsigned: &str, candidate: B32) -> Option<Value> {
        let point = views.head.at;
        if self.views()?.head.at != point {
            return None;
        }
        let ask = self.wallet_check.read().unwrap_or_else(PoisonError::into_inner).clone()?;
        let place = AskPlace::take(&self.asks_waiting)?;
        let gone = Arc::new(AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let query = WalletQuery {
            head: point.root,
            candidate,
            raw_unsigned: unhex(unsigned)?,
            gone: Arc::clone(&gone),
            reply: Box::new(move |value| {
                let _place = place;
                let _ = tx.send(value);
            }),
        };
        if !ask(query) {
            return None;
        }
        let answer = rx.recv_timeout(std::time::Duration::from_millis(self.ask_wait_ms.load(Ordering::Relaxed)));
        gone.store(true, Ordering::SeqCst);
        let proof = answer.ok()??;
        if self.views()?.head.at != point
            || proof.parent_root() != point.root
            || proof.slot() <= point.slot
            || proof.candidate() != candidate
        {
            return None;
        }
        let roles: Vec<_> = proof.roles().iter().map(|role| json!({
            "role": role.role(), "table": h32(&role.table()), "authority": h32(&role.authority()), "digest": h32(&role.digest()),
            "seats": role.seats(), "holders": role.key_ids().len(), "mask": h(role.mask()),
            "weight": role.weight(), "signers": role.signers(),
            "term": role.term(), "attempt": role.attempt(), "day": role.day(),
        })).collect();
        Some(json!({
            "parent": h32(&point.root), "slot": proof.slot().to_string(),
            "candidate": h32(&candidate), "champion": h32(&proof.champion()),
            "source": h32(&proof.source()), "roles": roles,
        }))
    }

    pub(super) fn wallet_review(
        &self,
        views: &Views,
        unsigned: Option<&Value>,
        mut review: Value,
    ) -> Result<Value, ApiError> {
        let pair = (review["opType"].as_u64(), review["opVersion"].as_u64());
        let phase = &review["typedData"]["message"]["body"]["phase"];
        if pair == (Some(0x1112), Some(3)) || (pair == (Some(0x1103), Some(4)) && phase != 2 && phase != "2") {
            let unavailable =
                || ApiError::unavailable("Can't verify the committee at this head. Request a fresh review.");
            let bytes = unsigned.unwrap_or(&review["unsigned"]).as_str().ok_or_else(unavailable)?;
            let candidate = review["txId"].as_str().and_then(unhex32).ok_or_else(unavailable)?;
            let proof = self.committee_at(views, bytes, candidate).ok_or_else(unavailable)?;
            if pair == (Some(0x1112), Some(3)) {
                let slot = views.head.at.slot.saturating_add(1);
                let rules = views.schedule.rules_at(slot).ok_or_else(unavailable)?;
                if registered(rules) && !matches_rotation(&review, &proof, unsigned.is_some()) {
                    return Err(unavailable());
                }
            }
            review["committee"] = proof;
        }
        Ok(review)
    }
}
