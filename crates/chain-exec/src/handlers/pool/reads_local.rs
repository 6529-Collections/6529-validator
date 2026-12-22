//! A read-only memo for one pool handler or one pool in block clearing.
//! All writes go through immediately. A fresh call always has a fresh memo.
//! First reads (including absence) reach the journal, preserving witness coverage.
use std::cell::RefCell;
use std::collections::BTreeMap;

use chain_state::{Entries, StateError, StateView, StateWrite};

const MAX_ITEMS: usize = 24;
const MAX_ITEM_BYTES: usize = 256;

pub(super) struct Reads<'a> {
    inner: &'a mut dyn StateWrite,
    seen: RefCell<BTreeMap<Vec<u8>, Option<Vec<u8>>>>,
}

impl<'a> Reads<'a> {
    pub(super) fn new(inner: &'a mut dyn StateWrite) -> Self {
        Self { inner, seen: RefCell::default() }
    }
}

impl StateView for Reads<'_> {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
        if let Some(value) = self.seen.borrow().get(key) {
            return Ok(value.clone());
        }
        let value = self.inner.get(key)?;
        let mut seen = self.seen.borrow_mut();
        if seen.len() < MAX_ITEMS && key.len() <= 128 && value.as_ref().is_none_or(|v| v.len() <= MAX_ITEM_BYTES) {
            seen.insert(key.to_vec(), value.clone());
        }
        Ok(value)
    }

    fn range_counted(&self, prefix: &[u8], count: u64) -> Result<Entries, StateError> {
        self.inner.range_counted(prefix, count)
    }
}

impl StateWrite for Reads<'_> {
    fn set(&mut self, key: &[u8], value: Vec<u8>) -> Result<(), StateError> {
        self.seen.get_mut().remove(key);
        self.inner.set(key, value)
    }

    fn delete(&mut self, key: &[u8]) -> Result<(), StateError> {
        self.seen.get_mut().remove(key);
        self.inner.delete(key)
    }
}
