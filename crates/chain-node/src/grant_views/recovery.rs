//! A membership sidecar is a cache, never an authority. Walk backwards
//! from the store's final block to the height the final MembershipDay
//! names. Verify both tree paths there, including a missing Receivable.
//! A missing, incomplete or stale cache contributes no delegate votes.
use super::*;
use crate::membership::{Keeper, KEEP_DAYS};
use crate::store::{Known, Store};
use chain_block::codec::SignedBlockHeader;
use chain_state::keys;
use chain_state::proof::{StateProof, TreeProof};
use chain_state::state::StateWrite;
use chain_state::StateCommitment;
use chain_tx::hash::{keccak256, B32};
use chain_tx::schedule::Schedule;
use chain_tx::schema::Reader;
use std::fs;
use std::io::Read;

// A local resource limit on the optional cache, never an execution limit.
const MAX_BYTES: usize = 64 * 1024 * 1024;

#[derive(Clone, Debug)]
pub(super) struct Binding {
    header_fields_hash: B32,
    fields: StateCommitment,
}

impl GrantViews {
    pub(crate) fn remember(&self, header: &SignedBlockHeader, fields: &StateCommitment) {
        if let Ok(mut data) = self.0.write() {
            data.binding = Some(Binding {
                header_fields_hash: chain_tx::block::header_fields_hash(header),
                fields: fields.clone(),
            });
        }
    }
}

impl Binding {
    // A restart may follow the last block before midnight. In that case
    // no new finalization can supply the parent binding before it is needed.
    fn from_final<S: Store>(store: &S, sched: &Schedule, slot: u64) -> Option<Self> {
        let rules = sched.rules_at(slot)?;
        if !rules.wallet_delegates() {
            return None;
        }
        let at = store.finalized()?;
        let bytes = store.block_bytes(&at.root).ok()??;
        let header = chain_block::codec::Block::decode(&bytes).ok()?.header;
        if header.slot != slot
            || header.height != at.height
            || header.network_id != rules.network_id
            || header.rule_version != rules.version
            || header.block_root() != at.root
        {
            return None;
        }
        let fields =
            store.beside(&at.root).ok()??.finalized_commitment(store.finalized_state(), sched, slot, at.height).ok()?;
        if header.state_commitment != fields.hash() {
            return None;
        }
        Some(Self { header_fields_hash: chain_tx::block::header_fields_hash(&header), fields })
    }

    fn proof(&self, proof: TreeProof) -> StateProof {
        StateProof {
            header_version: chain_tx::block::HEADER_VERSION,
            header_fields_hash: self.header_fields_hash,
            fields: self.fields.clone(),
            proof,
        }
    }

    fn encode(&self, state: &State, boundary: &Boundary, root: &B32) -> Option<Vec<u8>> {
        let mut buf = self.header_fields_hash.to_vec();
        buf.extend_from_slice(&self.fields.encode());
        for (wallet, facts) in &boundary.facts {
            let record = facts.record?;
            if record.delegate.0 == [0; 20] {
                continue;
            }
            for key in [keys::wallet_delegate(&wallet.0), keys::receivable(&record.delegate.0)] {
                let proof = state.prove(&key).ok()?;
                if self.proof(proof.clone()).block_root() != *root {
                    return None;
                }
                let bytes = proof.encode();
                if buf.len() + bytes.len() + 36 > MAX_BYTES {
                    return None;
                }
                buf.extend_from_slice(&u32::try_from(bytes.len()).ok()?.to_be_bytes());
                buf.extend_from_slice(&bytes);
            }
        }
        buf.extend_from_slice(&keccak256(&buf));
        Some(buf)
    }
}

fn read_path(r: &mut Reader<'_>) -> Option<TreeProof> {
    let size = r.u32().ok()? as usize;
    TreeProof::decode(r.take(size).ok()?)
}

fn verified(bytes: &[u8], settings: Settings, height: u64, root: &B32) -> Option<BTreeMap<Address, DelegateFacts>> {
    let (body, checksum) = bytes.split_at(bytes.len().checked_sub(32)?);
    if keccak256(body) != checksum {
        return None;
    }
    let mut r = Reader::new(body);
    let binding = Binding { header_fields_hash: r.b32().ok()?, fields: StateCommitment::read(&mut r)? };
    if binding.fields.height != height || binding.fields.rule_version != settings.version {
        return None;
    }
    let mut facts = BTreeMap::new();
    while r.remaining() != 0 {
        let delegate = read_path(&mut r)?;
        binding.proof(delegate.clone()).verify(root).ok()?;
        let wallet = Address(delegate.state_key.get(2..)?.try_into().ok()?);
        if delegate.state_key != keys::wallet_delegate(&wallet.0) {
            return None;
        }
        let mut pair = State::new();
        pair.set(&delegate.state_key, delegate.value?).ok()?;
        let account = chain_exec::wallet_delegates::record(&pair, &wallet.0).ok()??.delegate;
        let signer = read_path(&mut r)?;
        if signer.state_key != keys::receivable(&account) {
            return None;
        }
        signer.verify_in(&binding.fields).ok()?;
        if let Some(value) = signer.value {
            pair.set(&signer.state_key, value).ok()?;
        }
        if facts.insert(wallet, settings.read(&pair, &wallet)?).is_some() {
            return None;
        }
    }
    (!facts.is_empty()).then_some(facts)
}

impl Keeper {
    pub(crate) fn keep_grants(&self, state: &State, b: &Boundary, root: &B32) {
        if b.facts.is_empty() {
            return;
        }
        let binding = self.grants.0.read().ok().and_then(|h| h.binding.clone());
        let Some(bytes) = binding.and_then(|binding| binding.encode(state, b, root)) else {
            tracing::warn!("chain: the grant parent could not be kept for a restart");
            return;
        };
        for day in &b.days {
            let tmp = self.dir.join(format!("{day}.grantproof.tmp"));
            let path = self.dir.join(format!("{day}.grantproof"));
            if let Err(why) = fs::write(&tmp, &bytes).and_then(|_| fs::rename(&tmp, path)) {
                tracing::warn!(cycle = day, "chain: grant proofs unavailable after restart: {why}");
            }
        }
    }

    pub(crate) fn restore_grants<S: Store>(&self, store: &S, sched: &Schedule, slot: u64) {
        let Some(today) = sched.cycle_day(slot).and_then(|d| u32::try_from(d).ok()) else { return };
        let binding = Binding::from_final(store, sched, slot);
        if let Ok(mut history) = self.grants.0.write() {
            history.binding = binding;
        }

        let Some(finalized) = store.finalized() else { return };
        let Some(Known::Valid(mut at)) = store.known(&finalized.root) else { return };
        if at.height != finalized.height || at.root != finalized.root {
            return;
        }
        for day in (today.saturating_sub(KEEP_DAYS)..=today).rev() {
            let Ok(file) = fs::File::open(self.dir.join(format!("{day}.grantproof"))) else { continue };
            let Ok(Some(rec)) = chain_exec::membership_day::record(store.finalized_state(), day) else { continue };
            while at.height > rec.height {
                let Some(Known::Valid(parent)) = store.known(&at.parent) else { return };
                if parent.root != at.parent || parent.height != at.height - 1 {
                    return;
                }
                at = parent;
            }
            if at.height != rec.height {
                continue;
            }
            let Some(settings) = sched.rules_at(at.slot).and_then(Settings::of) else { continue };
            let mut bytes = Vec::new();
            if file.take(MAX_BYTES as u64 + 1).read_to_end(&mut bytes).is_err() || bytes.len() > MAX_BYTES {
                continue;
            }
            let Some(facts) = verified(&bytes, settings, rec.height, &at.root) else { continue };
            if let Ok(mut data) = self.grants.0.write() {
                data.cycles.insert(day, Arc::new(facts));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use protocol::delegates::{delegate_test, NotDelegate};

    const SETTINGS: Settings = Settings { version: 19, frozen: false, open: true };
    const W: Address = Address([1; 20]);
    const D: Address = Address([2; 20]);

    fn fixture(mark: bool) -> (Vec<u8>, B32) {
        let mut state = State::new();
        chain_exec::wallet_delegates::write_record(&mut state, &W.0, D.0, 50).unwrap();
        if mark {
            chain_exec::approvals::prove_signer(&mut state, &D.0).unwrap();
        }
        let boundary = GrantViews::capture(vec![8], &state, SETTINGS).unwrap();
        let (app_state_root, registration_root) = state.roots();
        let binding = Binding {
            header_fields_hash: [3; 32],
            fields: StateCommitment {
                app_state_root,
                registration_root,
                height: 100,
                rule_version: 19,
                ..Default::default()
            },
        };
        let root = binding.proof(state.prove(&keys::wallet_delegate(&W.0)).unwrap()).block_root();
        (binding.encode(&state, &boundary, &root).unwrap(), root)
    }

    #[test]
    fn restart_reads_the_final_ancestor_and_ignores_the_replacement_in_its_child() {
        exercise_restarts(crate::store::mem::MemStore::new(), |s| s.fork());
    }

    #[test]
    fn a_disk_restart_recovers_the_same_final_parent_and_never_substitutes_the_head() {
        use crate::store::disk::DiskStore;
        let folder = std::env::temp_dir().join(format!(
            "grant-store-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        fs::create_dir(&folder).unwrap();
        let open = || DiskStore::open(&folder).unwrap();
        exercise_restarts(open(), |store| {
            drop(store);
            open()
        });
        fs::remove_dir_all(&folder).unwrap();
    }

    /// The public, pre-signed delegate grant for the first term. It
    /// names no validator keys and requires no local signing.
    fn published_grant() -> (protocol::messages::DelegateGrant, Address) {
        use protocol::messages::{DelegateGrant, Grant};
        fn fixed<const N: usize>(v: &serde_json::Value) -> [u8; N] {
            chain_tx::hash::unhex(v.as_str().unwrap()).unwrap().try_into().unwrap()
        }
        let vectors: serde_json::Value =
            serde_json::from_slice(include_bytes!("../../../chain-tx/vectors/spec/vectors-delegates.json")).unwrap();
        let g = &vectors["grant"][0];
        assert!(g["keys"].as_array().unwrap().is_empty());
        let grant = DelegateGrant {
            grant: Grant {
                account: Address(fixed(&g["account"])),
                auth_version: g["authVersion"].as_u64().unwrap(),
                ref_block_number: g["refBlockNumber"].as_u64().unwrap(),
                ref_block_hash: fixed(&g["refBlockHash"]),
                keys: vec![],
                wallet_signature: fixed(&g["walletSignature"]),
            },
            delegate_seq: g["delegateSeq"].as_u64().unwrap(),
        };
        (grant, Address(fixed(&g["recovered"])))
    }

    fn exercise_restarts<S: Store>(mut store: S, reopen: impl Fn(S) -> S) {
        use crate::store::BlockRecord;
        use chain_exec::typed::{self, MembershipDay};
        use chain_state::state::Overlay;
        use chain_tx::approvals::APPROVALS_CONTRACT;
        use protocol::grants::{validate_delegate_grant, GrantError};
        let (grant, delegate) = published_grant();
        let wallet = grant.grant.account;
        let check = |grants: &GrantViews, at| {
            validate_delegate_grant(&grant, &::keys::provisional::registry_domain(), grants, &[at], true).map(|_| ())
        };
        let dir = std::env::temp_dir().join(format!(
            "grant-restart-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        fs::create_dir(&dir).unwrap();
        let restart = || Keeper::new(&dir);
        let rules = Rules::v1([7; 32]);
        let sched = Schedule::new(
            vec![chain_tx::schedule::Entry::new(1, rules.params(), 0, 7 * chain_tx::rules::DAY_MS)],
            rules.network_id,
        )
        .map_rule_sets(|r| chain_tx::wallet_delegates::opened(Rules { version: 19, ..r.clone() }, APPROVALS_CONTRACT));
        let rules = sched.rules_at(0).unwrap();
        assert!(chain_tx::wallet_delegates::signs(rules));
        let midnight = chain_tx::rules::DAY_MS / u64::from(rules.slot_ms);
        let slot = midnight - 1;
        assert_eq!(sched.cycle_day(slot), Some(7));
        assert_eq!(sched.cycle_day(midnight), Some(8));

        let mut parent = Overlay::new(store.finalized_state());
        chain_exec::wallet_delegates::write_record(&mut parent, &wallet.0, delegate.0, 5).unwrap();
        typed::put(
            &mut parent,
            &keys::roster(7),
            &typed::Roster { roster_root: [4; 32], keys: 1, accounts: 1, w: 1, x: 1, ..Default::default() },
        )
        .unwrap();
        let diff = parent.into_diff();
        let mut state = State::new();
        state.apply(&diff).unwrap();
        let beside = chain_block::frame::Beside::new();
        let fields = beside.finalized_commitment(&state, &sched, slot, 0).unwrap();
        let mut header = chain_block::anchor::anchor_header(rules, &fields.hash());
        header.slot = slot;
        let root = header.block_root();
        let bytes = chain_block::codec::Block { header, body: Default::default() }.encode();
        let block = BlockRecord { root, parent: [0; 32], slot, height: 0, day: 7, beside };
        store.put_block(&block, &bytes).unwrap();
        store.commit_finalized(&root, 0, &diff).unwrap();
        let boundary = GrantViews::boundary(vec![8], store.finalized_state(), Some(rules)).unwrap();
        assert!(Binding::from_final(&store, &sched, slot - 1).is_none());
        // Restart twice before the boundary. Only persisted evidence is available.
        for _ in 0..2 {
            let early = restart();
            store = reopen(store);
            early.restore_grants(&store, &sched, slot);
            assert!(early.grants.0.read().unwrap().binding.is_some());
            assert!(!early.grants.has_cycle(8));
            assert_eq!(check(&early.grants, ChainState::Cycle(8)), Err(GrantError::NotDelegate(NotDelegate::NoState)));
            early.keep_grants(store.finalized_state(), &boundary, &root);
        }
        let mut child = Overlay::new(store.finalized_state());
        chain_exec::wallet_delegates::write_record(&mut child, &wallet.0, [9; 20], 6).unwrap();
        typed::put(
            &mut child,
            &keys::membership_day(8),
            &MembershipDay { height: 0, head: [3; 32], changes: 1, wallets: 1 },
        )
        .unwrap();
        let child_diff = child.into_diff();
        let next =
            BlockRecord { root: [5; 32], parent: root, slot: midnight, height: 1, day: 8, beside: Default::default() };
        store.put_block(&next, &[]).unwrap();
        store.commit_finalized(&next.root, 1, &child_diff).unwrap();
        for _ in 0..2 {
            let recovered = restart();
            store = reopen(store);
            recovered.restore_grants(&store, &sched, midnight);
            recovered.grants.finalized(store.finalized_state(), Some(rules));
            assert_eq!(check(&recovered.grants, ChainState::Cycle(8)), Ok(()));
            assert_eq!(
                check(&recovered.grants, ChainState::LatestFinal),
                Err(GrantError::NotDelegate(NotDelegate::OtherSigner))
            );
            assert_eq!(delegate_test(recovered.grants.facts(ChainState::Cycle(8), &wallet), &delegate, 1), Ok(()));
        }
        fs::remove_file(dir.join("8.grantproof")).unwrap();
        let missing = restart();
        store = reopen(store);
        missing.restore_grants(&store, &sched, midnight);
        missing.grants.finalized(store.finalized_state(), Some(rules));
        assert!(!missing.grants.has_cycle(8));
        assert_eq!(check(&missing.grants, ChainState::Cycle(8)), Err(GrantError::NotDelegate(NotDelegate::NoState)));
        assert_eq!(
            delegate_test(missing.grants.facts(ChainState::Cycle(8), &wallet), &Address([9; 20]), 2),
            Err(NotDelegate::NoState)
        );
        assert_eq!(delegate_test(missing.grants.facts(ChainState::LatestFinal, &wallet), &Address([9; 20]), 2), Ok(()));
        fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn restart_verifies_the_delegate_and_the_signer_mark_at_one_parent() {
        for mark in [false, true] {
            let (file, root) = fixture(mark);
            let restored = verified(&file, SETTINGS, 100, &root).unwrap();
            assert_eq!(
                delegate_test(restored.get(&W).copied(), &D, 1),
                if mark { Err(NotDelegate::SignsByApproval) } else { Ok(()) }
            );
            assert_eq!(
                delegate_test(restored.get(&W).copied(), &D, 2),
                if mark { Err(NotDelegate::SignsByApproval) } else { Err(NotDelegate::OtherTerm(1)) }
            );
            assert!(verified(&file, SETTINGS, 101, &root).is_none());
            assert!(verified(&file, SETTINGS, 100, &[1; 32]).is_none());
            assert!(verified(&file, Settings { version: 18, ..SETTINGS }, 100, &root).is_none());
        }
    }

    #[test]
    fn restart_refuses_incomplete_or_mixed_paths_even_with_a_new_checksum() {
        fn offset(bytes: &[u8]) -> usize {
            let mut r = Reader::new(bytes);
            r.b32().unwrap();
            StateCommitment::read(&mut r).unwrap();
            read_path(&mut r).unwrap();
            bytes.len() - r.remaining()
        }
        let (file, root) = fixture(true);
        let (other, _) = fixture(false);
        let first = &file[..offset(&file)];
        let other_mark = &other[offset(&other)..other.len() - 32];
        for mut bytes in [first.to_vec(), [first, other_mark].concat()] {
            bytes.extend_from_slice(&keccak256(&bytes));
            assert!(verified(&bytes, SETTINGS, 100, &root).is_none());
        }
        assert!(verified(&file[..file.len() - 1], SETTINGS, 100, &root).is_none());
    }
}
