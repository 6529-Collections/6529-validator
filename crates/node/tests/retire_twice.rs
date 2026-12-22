//! Retire this key, sent twice: the second press after a first whose answer
//! was lost is done already, and after a first whose write to disk failed it
//! finishes the work. A first that failed left the key in the retired set
//! in memory, so it no longer signed, but still listed among this
//! validator's keys and not written to disk; the second press answered
//! "done" without finishing it.

mod common;

use common::*;
use node_api::ports::{BookKind, ControlError, Store};
use node_api::status::{ControlCommand, ControlReply};
use node_api::StatusApi;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

fn listed(api: &dyn StatusApi, key: &str) -> bool {
    api.keys().keys.iter().any(|k| k.key.key_id.eq_ignore_ascii_case(key))
}

#[test]
fn a_retirement_whose_write_failed_is_finished_by_the_second_press() {
    let (mut specs, ids, keys) = equal(2, 1_000);
    let fail: Arc<AtomicBool> = Arc::default();
    let f = fail.clone();
    specs[0].store = Some(Arc::new(move |inner| Arc::new(FailingStore { inner, fail: f.clone() }) as Arc<dyn Store>));
    let sim = Sim::new("retire-twice", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    let api = sim.node(0).status_api();
    let key = node_api::hex::h32(&kid(&keys[0]));
    let retire = || api.control(ControlCommand::RetireKey { key_id: key.clone() });
    assert!(listed(api.as_ref(), &key));
    // The first press: the settings can't be written.
    fail.store(true, Ordering::SeqCst);
    assert!(matches!(retire(), Err(ControlError::Refused(_))), "the write failed");
    assert!(listed(api.as_ref(), &key), "not retired yet");
    // The second press finishes it, and writes it down.
    fail.store(false, Ordering::SeqCst);
    assert_eq!(retire(), Ok(ControlReply::Ok));
    assert!(!listed(api.as_ref(), &key), "retired now");
    let saved = node::FileStore::open(&sim.dirs[0].store()).unwrap().book(BookKind::Settings).unwrap().unwrap();
    assert!(String::from_utf8_lossy(&saved).to_lowercase().contains(&key.to_lowercase()), "kept on disk");
    // A third press: done already.
    assert_eq!(retire(), Ok(ControlReply::Ok));
}
