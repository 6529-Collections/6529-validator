//! Persist and reopen selected states. Reconstruct the list dispositions
//! from admitted bytes and the reopened, signed chain.
use super::*;
use crate::{
    consensus::{ffg::Finality, randao, Counted},
    typed,
};
use chain_state::store::FileStore;
use std::{
    fs,
    path::PathBuf,
    sync::atomic::{AtomicUsize, Ordering},
};

struct Disk(PathBuf);

impl Disk {
    fn new() -> Self {
        static SERIAL: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "store-branch-{}-{}",
            std::process::id(),
            SERIAL.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }

    fn through(&self, name: &str, bytes: &[u8]) -> Vec<u8> {
        let path = self.0.join(name);
        fs::write(&path, bytes).unwrap();
        let saved = fs::read(&path).unwrap();
        assert_eq!(saved, bytes);
        saved
    }
}

impl Drop for Disk {
    fn drop(&mut self) {
        assert_eq!(
            self.0.canonicalize().unwrap().parent(),
            Some(std::env::temp_dir().canonicalize().unwrap().as_path())
        );
        for entry in fs::read_dir(&self.0).unwrap() {
            let file = entry.unwrap();
            assert!(file.file_type().unwrap().is_file());
            fs::remove_file(file.path()).unwrap();
        }
        fs::remove_dir(&self.0).unwrap();
    }
}

fn entries(state: &State) -> Diff {
    state.entries().unwrap().into_iter().map(|(k, v)| (k, Some(v))).collect()
}

pub(super) fn commit(parent: &State, height: u64, writes: &Diff) -> (State, State) {
    let dir = Disk::new();
    FileStore::open(&dir.0).unwrap().commit(height - 1, &entries(parent)).unwrap();
    let mut db = FileStore::open(&dir.0).unwrap();
    let before = db.state().fork();
    assert_eq!(before.roots(), parent.roots());
    let prepared = db.state().prepare(writes.clone()).unwrap();
    let roots = prepared.roots();
    db.commit_prepared(height, prepared).unwrap();
    db.compact().unwrap();
    drop(db);
    let reopened = FileStore::open(&dir.0).unwrap();
    assert_eq!(reopened.height(), Some(height));
    assert_eq!(reopened.cut_bytes(), 0);
    assert_eq!(reopened.state().roots(), roots);
    (before, reopened.state().fork())
}

pub(super) fn request(bytes: &[u8], result: &tx::Executed) -> Vec<u8> {
    crate::handlers::champion_governance::authority::rehearsal::read_back(&Disk::new().0, bytes, result)
}

/// Reopen the complete sequence from the private fixture. Derive each
/// block's delta from the executed states, including the end-of-block
/// randomness. Neither receipt values nor proof roots are edited here.
pub(super) fn reopen(
    lab: &mut Lab,
    signed: SignedCreate,
    before: State,
    body: Vec<u8>,
    signature: [u8; 96],
) -> (SignedCreate, State, Vec<u8>, [u8; 96]) {
    let data = Disk::new();
    let dir = Disk::new();
    let mut previous = Diff::new();
    lab.archive = Archive::new(schedule()).unwrap();
    lab.s = State::new();
    let (now, finalized, next) = (lab.now, lab.finalized, lab.height);
    let first = lab.blocks.first().unwrap();
    let base = typed::get::<Finality, _>(&first.state, &keys::finality()).unwrap().finalized;
    assert!(base.epoch < first.fields.epoch);
    let carrier = paid(find(lab, ACT)).block.header.height;
    let (_, state) = commit(&before, carrier, &Diff::new());
    let signed = SignedCreate {
        body: data.through("creation.ce", &signed.body).try_into().unwrap(),
        signature: data.through("creation.signature", &signed.signature).try_into().unwrap(),
    };
    lab.finalized = 0;
    let mut lists = 0;
    for mut row in std::mem::take(&mut lab.blocks) {
        let height = row.point.height;
        let current = entries(&row.state);
        let mut writes = Diff::new();
        for (key, value) in &current {
            if previous.get(key) != Some(value) {
                writes.insert(key.clone(), value.clone());
            }
        }
        for key in previous.keys() {
            if !current.contains_key(key) {
                writes.insert(key.clone(), None);
            }
        }
        previous = current;
        FileStore::open(&dir.0).unwrap().commit(height, &writes).unwrap();
        let block = FileStore::open(&dir.0).unwrap();
        assert_eq!(block.cut_bytes(), 0);
        assert_eq!(block.height(), Some(height));
        assert_eq!(block.state().roots(), row.state.roots());
        row.state = block.state().fork();
        let header = data.through(&format!("{height}.header"), &row.header.try_encode().unwrap());
        row.header = SignedBlockHeader::decode(&header).unwrap();
        let member = lab.day.0.iter().find(|m| m.key_id == row.header.proposer_key_id).unwrap();
        let proposal = row.header.proposal_digest(&lab.p.network_id);
        assert!(matches!(Verifier.verify_sum(&proposal, &member.pubkey, &row.header.signature), Counted::Verifies));
        let encoded = data.through(&format!("{height}.fields"), &row.fields.encode());
        let mut reader = Reader::new(&encoded);
        row.fields = StateCommitment::read(&mut reader).unwrap();
        reader.finish().unwrap();
        assert!(randao::verify_reveal(
            &Verifier,
            &lab.p.network_id,
            row.fields.epoch,
            &member.pubkey,
            &row.header.randao_reveal
        ));
        row.list = None;
        row.sections.clear();
        if let Some((raw, result)) = &mut row.tx {
            *raw = data.through(&format!("{height}.signed"), raw);
            let fee = result.fee.as_mut().unwrap();
            let receipt = [
                &result.code.to_be_bytes()[..],
                &result.detail.to_be_bytes(),
                &fee.charge.to_be_bytes(),
                &result.ru_used.to_be_bytes(),
            ]
            .concat();
            let receipt = data.through(&format!("{height}.result"), &receipt);
            let mut reader = Reader::new(&receipt);
            result.code = reader.u16().unwrap();
            result.detail = reader.u32().unwrap();
            fee.charge = reader.u128().unwrap();
            result.ru_used = reader.u64().unwrap();
            reader.finish().unwrap();
            lab.now = row.fields.native_time;
            lab.height = height;
            let a = admit(raw, schedule().rules_at(row.header.slot).unwrap()).unwrap();
            let link = if height == carrier { Link::Create(&signed) } else { Link::Unattached };
            let (verified, prefix) = run(lab, &lab.s, raw, link).unwrap();
            assert_eq!(verified, TxOutcome::Executed(result.clone()));
            if height == carrier {
                assert_eq!(prefix.unwrap().roots(), state.roots());
            } else {
                assert!(prefix.is_none());
            }
            let mut post = lab.s.fork();
            post.apply(&result.diff).unwrap();
            let epoch = row.fields.epoch;
            let prior = chain_state::randao::state(&post).unwrap();
            let mix = randao::next_mix(&prior.mix, &row.header.randao_reveal);
            chain_state::randao::block_end(&mut post, epoch, &mix, epoch.saturating_sub(512)).unwrap();
            assert_eq!(post.roots(), row.state.roots());
            row.sections.push((6, list_root("6529.BodySection.v1", &[a.tx.tx_leaf(&a.tx_id)])));
            if matches!(&a.op, chain_tx::ops::Op::ChampionList(_)) {
                row.list = Some(
                    lab.timeline(|t| t.replay_list(&lab.store, &row.header, 0, &a, result.code, &Verifier).unwrap()),
                );
                lists += 1;
            }
        }
        assert_eq!(lab.archive.append(&row.header, &row.fields).unwrap(), row.point);
        lab.s = row.state.fork();
        let cp = typed::get::<Finality, _>(&lab.s, &keys::finality()).unwrap().finalized;
        if cp == base {
            assert_eq!(lab.finalized, 0, "initial horizon predates the retained branch");
        } else {
            lab.finalized = lab.blocks.iter().find(|b| b.point.root == cp.root).unwrap().point.height;
        }
        lab.blocks.push(row);
    }
    lab.now = now;
    lab.height = next;
    assert_eq!(lab.finalized, finalized);
    assert_eq!(lists, 2);
    lab.s = FileStore::open(&dir.0).unwrap().state().fork();
    assert_eq!(lab.s.roots(), lab.blocks.last().unwrap().state.roots());
    let raw = data.through("wake.ce", &body);
    let signature = data.through("start.signature", &signature).try_into().unwrap();
    (signed, state, raw, signature)
}
