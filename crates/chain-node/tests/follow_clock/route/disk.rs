//! Keep every signed block in this trial's own store. A restart discards
//! the engine, the tree, the open files and the validator cache together.
use super::*;
use chain_tx::hash::{hex, keccak256};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicUsize, Ordering},
};

pub(super) struct Home(pub PathBuf);

impl Home {
    pub(super) fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let root = Path::new(env!("CARGO_TARGET_TMPDIR"));
        fs::create_dir_all(root).unwrap();
        let serial = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = root.join(format!("follow-{}-{serial}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let actual = self.0.canonicalize().unwrap();
        let root = Path::new(env!("CARGO_TARGET_TMPDIR")).canonicalize().unwrap();
        assert_eq!(actual.parent(), Some(root.as_path()));
        assert_eq!(actual.file_name(), self.0.file_name());
        fs::remove_dir_all(actual).unwrap();
    }
}

impl Chain {
    pub(in super::super) fn cold(&mut self) {
        let root = self.root();
        let height = self.height();
        let slot = self.slot();
        let roots = self.state().roots();
        let base = self.node().tree().base();
        let (base_root, base_height) = (base.root, base.height);
        let s = self.sched().clone();
        let day = s.cycle_day(slot).unwrap() as u32;
        let next = day + u32::from(slot % SLOTS >= 300);
        drop(self.engine.take().unwrap());
        let store = DiskStore::open(&self.home.0).unwrap();
        assert_eq!(self.blocks.len() as u64, height);
        for (r, hash) in &self.blocks {
            let bytes = store.block_bytes(r).unwrap().unwrap();
            assert_eq!(&keccak256(&bytes), hash);
        }
        let (mut node, opened) =
            Engine::open(store, &self.anchor, s, Arc::new(KeysBls::new()), Arc::new(self.days.given_from(next)), 0)
                .unwrap();
        assert!(opened.refused.is_empty() && opened.left.is_empty());
        assert_eq!(node.tree().head(), base_root);
        assert_eq!(opened.blocks[0].root, base_root);
        let tail = &self.blocks[base_height as usize..];
        assert_eq!(tail.len(), node.tree().len());
        assert_eq!(opened.blocks.len(), 1 + tail.len());
        for (block, &(r, _)) in opened.blocks[1..].iter().zip(tail) {
            assert_eq!(block.root, r);
        }
        node.set_head(&root).unwrap();
        self.engine = Some(node);
        assert_eq!((self.slot(), self.height(), self.root(), self.state().roots()), (slot, height, root, roots));
        println!("FOLLOW_COLD|{slot}|{height}|{base_height}|{}|{}", tail.len(), hex(&root));
    }
}
