//! The local operator supplies signed, bounded bytes. This port never
//! drafts a transaction, recovers a secret or forwards to an API peer.
use chain_node::driver::proposer::StoreRefusal;
use chain_tx::hash::{hex, unhex, B32};
use node_api::chain::{ChainApiError, StorageOffer, StorageQueued};
use std::sync::Arc;

pub struct Envelope {
    pub slot: u64,
    pub parent: B32,
    pub tx_id: B32,
    pub max_fee: u128,
    pub tx: Vec<u8>,
    pub attachment: Vec<u8>,
}

pub type OfferFn = Arc<dyn Fn(Envelope) -> Result<B32, StoreRefusal> + Send + Sync>;

// Transport limits only. The node checks the active profile and its
// actual transaction byte limit before reserving a validation command.
fn bytes(s: &str, limit: usize) -> Option<Vec<u8>> {
    if s.len() < 4 || s.len() > 2 + 2 * limit || !s.starts_with("0x") || s.bytes().any(|b| b.is_ascii_uppercase()) {
        return None;
    }
    unhex(s)
}

fn parse(wire: &StorageOffer) -> Option<Envelope> {
    let max_fee: u128 = wire.max_fee.parse().ok()?;
    if wire.slot == 0 || max_fee == 0 || max_fee.to_string() != wire.max_fee {
        return None;
    }
    Some(Envelope {
        slot: wire.slot,
        parent: bytes(&wire.parent_root, 32)?.try_into().ok()?,
        tx_id: bytes(&wire.tx_id, 32)?.try_into().ok()?,
        max_fee,
        tx: bytes(&wire.signed_tx, 16 * 1024)?,
        attachment: bytes(&wire.attachment, chain_tx::actions::STORE_CAP.max_bytes as usize)?,
    })
}

pub(super) fn offer(send: Option<&OfferFn>, wire: StorageOffer) -> Result<StorageQueued, ChainApiError> {
    let send = send.ok_or(ChainApiError::NotFound)?;
    let request = parse(&wire).ok_or_else(|| ChainApiError::BadRequest("invalid storage offer".into()))?;
    let id = request.tx_id;
    match send(request) {
        Ok(queued) if queued == id => Ok(StorageQueued { slot: wire.slot, queued_tx_id: hex(&queued) }),
        Err(StoreRefusal::Invalid) => Err(ChainApiError::BadRequest("storage offer did not verify".into())),
        Err(StoreRefusal::Stale) => Err(ChainApiError::BadRequest("storage offer is outside this turn".into())),
        _ => Err(ChainApiError::Unavailable),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use node_api::chain::ChainApi;

    fn request() -> StorageOffer {
        StorageOffer {
            slot: 81,
            parent_root: hex(&[1; 32]),
            tx_id: hex(&[2; 32]),
            max_fee: u128::MAX.to_string(),
            signed_tx: hex(&[3; 41]),
            attachment: hex(&[4; 254]),
        }
    }

    #[test]
    fn the_default_node_never_reads_or_submits_an_offer() {
        let api = crate::EngineChainApi::new(
            Arc::new(|| panic!("unexpected chain read")),
            Arc::new(|| panic!("unexpected chain info")),
        )
        .with_submit(Arc::new(|_, _| panic!("a storage offer must never enter the pool")));
        assert_eq!(api.offer_storage(request()), Err(ChainApiError::NotFound));
        let busy = api.clone().with_store_offer(Arc::new(|_| Err(StoreRefusal::Busy)));
        assert_eq!(busy.offer_storage(request()), Err(ChainApiError::Unavailable));
        let enabled = api.with_store_offer(Arc::new(|e| Ok(e.tx_id)));
        assert_eq!(enabled.offer_storage(request()).unwrap().slot, 81);
    }

    #[test]
    fn the_local_port_requires_exact_bytes_fee_and_queue_identity() {
        assert_eq!(offer(None, request()), Err(ChainApiError::NotFound));
        let denied: OfferFn = Arc::new(|_| panic!("bad input reached the driver"));
        for change in [
            |r: &mut StorageOffer| r.slot = 0,
            |r: &mut StorageOffer| r.max_fee = "0001".into(),
            |r: &mut StorageOffer| r.max_fee.push('0'),
            |r: &mut StorageOffer| r.tx_id.push('0'),
            |r: &mut StorageOffer| r.parent_root = hex(&[1; 31]),
            |r: &mut StorageOffer| r.signed_tx = "0xDE".into(),
            |r: &mut StorageOffer| r.signed_tx = hex(&vec![4; 16 * 1024 + 1]),
            |r: &mut StorageOffer| r.attachment = hex(&vec![4; 4097]),
            |r: &mut StorageOffer| r.attachment = "0x".into(),
        ] {
            let mut r = request();
            change(&mut r);
            assert!(matches!(offer(Some(&denied), r), Err(ChainApiError::BadRequest(_))));
        }
        let wrong: OfferFn = Arc::new(|_| Ok([7; 32]));
        assert_eq!(offer(Some(&wrong), request()), Err(ChainApiError::Unavailable));
        let accepted: OfferFn = Arc::new(|offer| {
            assert_eq!((offer.slot, offer.parent, offer.max_fee), (81, [1; 32], u128::MAX));
            assert_eq!(offer.tx, [3; 41]);
            assert_eq!(offer.attachment, [4; 254]);
            Ok(offer.tx_id)
        });
        assert_eq!(offer(Some(&accepted), request()), Ok(StorageQueued { slot: 81, queued_tx_id: hex(&[2; 32]) }));
    }
}
