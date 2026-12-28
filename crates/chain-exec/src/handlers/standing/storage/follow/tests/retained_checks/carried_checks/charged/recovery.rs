//! Reassemble a synthetic historical view from canonical header and proof
//! bytes. Storage holds no committee approval, private key or wallet claim.
//! The separate test fixture still supplies the historical authorizations.
use super::*;
use chain_state::StateProof;
use std::{fs, path::PathBuf};

pub(super) struct Evidence {
    dir: PathBuf,
    counts: Vec<usize>,
}

impl Evidence {
    pub(super) fn new() -> Self {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let dir = std::env::temp_dir().join(format!("history-{}-{now}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        Self { dir, counts: vec![] }
    }
    pub(super) fn keep(&mut self, frame: &Block, state: &State, keys: &[Vec<u8>]) {
        assert!(!keys.is_empty());
        let i = self.frames();
        fs::write(self.dir.join(format!("{i}.header")), frame.header.try_encode().unwrap()).unwrap();
        for (j, key) in keys.iter().enumerate() {
            let proof = Archive::witness(&frame.header, &frame.fields, state, key).unwrap();
            fs::write(self.dir.join(format!("{i}-{j}.proof")), proof.encode()).unwrap();
        }
        self.counts.push(keys.len());
    }
    pub(super) fn frames(&self) -> usize {
        self.counts.len()
    }
    pub(super) fn paths(&self) -> usize {
        self.counts.iter().sum()
    }
    pub(super) fn reopen<'s>(&self, schedule: &'s Schedule) -> Archive<'s> {
        assert_eq!(self.counts, [1, 1, 4, 2, 4, 5]);
        let mut archive = Archive::new(schedule).unwrap();
        for (i, &n) in self.counts.iter().enumerate() {
            let data = fs::read(self.dir.join(format!("{i}.header"))).unwrap();
            let header = SignedBlockHeader::decode(&data).unwrap();
            assert_eq!(header.try_encode().unwrap(), data);
            for j in 0..n {
                let data = fs::read(self.dir.join(format!("{i}-{j}.proof"))).unwrap();
                let proof = StateProof::decode(&data).unwrap();
                assert_eq!(data, proof.encode());
                if j == 0 {
                    archive.append(&header, &proof.fields).unwrap();
                }
                archive.retain(proof).unwrap();
            }
        }
        archive
    }
    pub(super) fn clean(&self) {
        for (i, &n) in self.counts.iter().enumerate() {
            fs::remove_file(self.dir.join(format!("{i}.header"))).unwrap();
            for j in 0..n {
                fs::remove_file(self.dir.join(format!("{i}-{j}.proof"))).unwrap();
            }
        }
        fs::remove_dir(&self.dir).unwrap();
    }
}
