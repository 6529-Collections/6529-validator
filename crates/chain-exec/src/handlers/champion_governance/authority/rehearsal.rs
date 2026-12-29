//! Signed synthetic transactions on the exact private calendar. The clock
//! and finality points are fixture inputs. Past lists, approvals, grants and
//! transaction results are obtained only from executed, retained blocks.
use super::super::timeline::{Frame, Item, ListDisposition, Timeline};
pub(crate) use super::interoperability::Verifier;
use crate::{
    consensus::{
        ffg::{ChainCheckpoint, Finality},
        fixture::{Day, Store},
        randao, roster, Bls, RosterEntry, RosterLists,
    },
    fees::{self, BlockFees, FeeStep},
    handlers::standing::follow::{
        retained::{Archive, HistoricalProof},
        Checkpoint,
    },
    money, nonce, numbers,
    params::EpochClock,
    tdh::HeldLists,
    tx,
    typed::{self, Principal},
    Block, EntryOrdinal, Env, Params, TxOutcome,
};
use chain_state::{
    keys::{self, HolderKind},
    state::{Recorder, StateView},
    State, StateCommitment,
};
use chain_tx::{
    actions::{self, NET},
    block::SignedBlockHeader,
    champion_keys as ck, champion_lifecycle as ch,
    champions::{consent_digest, ChampionCreate, StoreRootSet},
    consensus::{pop_digest, validator_key_id},
    envelope::{self, Admitted, SignedTx},
    hash::{list_root, Abi, B32, ZERO32},
    ops::Op,
    schedule::{schedule_root, Schedule},
    schema::Value::{self, Bool, Struct, Uint},
    sig::Native,
    testing::{SessionKey, Wallet},
    TxHeader,
};
use std::sync::OnceLock;

mod appointment;
mod capture;
mod ceremony;
mod freeze;
mod history;
mod paid;
mod setup;
use crate::handlers::champion_governance::{decisions, draw_history::First, p61_flex as profile};
pub(crate) use appointment::{installed, sign_all};
pub(crate) use capture::read_back;

pub(crate) const ID: B32 = [41; 32];
pub(crate) const FOUNDER: B32 = [40; 32];
pub(crate) const RECIPIENT: B32 = [42; 32];
pub(crate) const RUNNER: B32 = [43; 32];
pub(crate) const POSTER: B32 = [45; 32];
pub(crate) const DAY: u64 = 86_400_000;
pub(crate) const ONE: u128 = 1_000_000_000_000_000_000;
const MAX_FEE: u128 = 20 * ONE;
const VALIDATORS: std::ops::Range<u8> = 50..56;

pub(crate) fn schedule() -> &'static Schedule {
    static S: OnceLock<Schedule> = OnceLock::new();
    S.get_or_init(|| actions::calendar(&actions::clock_genesis()))
}

pub(crate) fn wallet(i: u8) -> Wallet {
    Wallet::from_seed(&[b"private champion wallet ", &[i][..]].concat())
}

fn secret(i: u8) -> blst::min_pk::SecretKey {
    let seed = Abi::tagged("6529.PrivateChampionRehearsal.v1").uint(i.into()).hash();
    blst::min_pk::SecretKey::key_gen(&seed, &[]).unwrap()
}

fn sign(i: u8, digest: &B32) -> [u8; 96] {
    secret(i).sign(digest, ::keys::bls::SIG_DST, &[]).compress()
}

pub(crate) fn service() -> SessionKey {
    SessionKey::from_seed(b"private champion runner")
}

fn owner(key: &[u8; 48]) -> u8 {
    VALIDATORS.into_iter().find(|&i| secret(i).sk_to_pk().compress() == *key).unwrap()
}

pub(crate) struct Lab {
    pub(crate) s: State,
    pub(crate) p: Params,
    pub(crate) now: u64,
    pub(crate) height: u64,
    pub(crate) archive: Archive<'static>,
    pub(crate) blocks: Vec<Row>,
    pub(crate) day: Day,
    pub(crate) store: Weighted,
    pub(crate) finalized: u64,
    pub(crate) ballot: Option<crate::handlers::champion_lifecycle::vote_terms::Terms>,
    pub(crate) clock: &'static Schedule,
    lists: std::sync::Arc<HeldLists>,
    setup: Option<(First, &'static ceremony::Transport)>,
}

pub(crate) struct Row {
    pub(crate) header: SignedBlockHeader,
    pub(crate) point: Checkpoint,
    pub(crate) fields: StateCommitment,
    pub(crate) state: State,
    pub(crate) sections: Vec<(u16, B32)>,
    pub(crate) tx: Option<(Vec<u8>, tx::Executed)>,
    pub(crate) list: Option<ListDisposition>,
}

pub(crate) struct Weighted(Store);

impl crate::consensus::RosterStore for Weighted {
    fn select_weighted(&self, day: u32, root: &B32, mut point: u64) -> Result<RosterEntry, crate::ExecError> {
        let rows = self.0 .0.get(&(day, *root)).ok_or(crate::ExecError::Input("missing fixture roster"))?;
        for row in rows.iter().filter(|r| r.active && !r.first) {
            if point < row.weight {
                return Ok(*row);
            }
            point -= row.weight;
        }
        Err(crate::ExecError::Input("outside fixture roster"))
    }
    fn len(&self, day: u32, root: &B32) -> Result<Option<u32>, crate::ExecError> {
        self.0.len(day, root)
    }
    fn entry(&self, day: u32, root: &B32, i: u32) -> Result<RosterEntry, crate::ExecError> {
        self.0.entry(day, root, i)
    }
}

impl Lab {
    pub(crate) fn poster(&self) -> (B32, Wallet) {
        (POSTER, wallet(POSTER[0]))
    }

    pub(crate) fn header(&self, principal: B32, key_id: B32) -> TxHeader {
        TxHeader {
            rule_version: self.p.rules.version,
            principal,
            key_id,
            key_type: 1,
            nonce: nonce::expected(&self.s, &principal, &key_id, 0).unwrap(),
            not_before: self.now,
            expires_at: self.now + 120_000,
            fee_mode: 3,
            max_fee: MAX_FEE,
            max_work: self.p.rules.max_tx_work,
            ..Default::default()
        }
    }

    pub(crate) fn signed(&self, who: B32, op: Op) -> Vec<u8> {
        self.signed_as(who, who[0], op)
    }

    pub(crate) fn signed_as(&self, who: B32, signer: u8, op: Op) -> Vec<u8> {
        let w = wallet(signer);
        let mut tx = SignedTx {
            network_id: NET,
            header: self.header(who, w.key_id()),
            op_type: op.code(),
            op_version: op.version(),
            body: op.to_value(),
            signatures: vec![],
        };
        tx.signatures.push(w.entry(&tx.tx_id().unwrap()));
        tx.encode().unwrap()
    }

    fn send(&mut self, who: B32, op: Op) -> B32 {
        let b = self.signed(who, op);
        let a = envelope::admit(&b, &self.p.rules).unwrap();
        let result = self.submit(&b);
        assert_eq!(result.code, 0, "{:04x} returned {:04x} detail {:08x}", a.tx.op_type, result.code, result.detail);
        a.tx_id
    }
}

#[test]
fn signed_setup() {
    let mut lab = Lab::new();
    lab.enrol([&[1, 85, 18, 32][..], &[9; 32]].concat(), false);
    lab.timeline(|t| {
        let d = t.committee_draw(&lab.store, &ID, 0, 0).unwrap();
        assert_eq!(d.seat_keys.len(), 32);
    });
}

#[test]
fn storage_appointment() {
    let mut lab = installed(true, [&[1, 85, 18, 32][..], &[9; 32]].concat());
    let key = super::super::storage_key(&lab.s, &lab.p, &ID, lab.now).unwrap();
    let (poster, _) = lab.poster();
    let sig = sign_all(&lab, &poster);
    assert!(matches!(Verifier.verify_sum(&poster, &key.3, &sig), crate::consensus::Counted::Verifies));
    let tx = lab.direct();
    lab.with_ready(&tx, |_, a, _, _, _| assert_eq!(a.tx.op_type, 0x1103));
    assert_eq!(lab.submit(&tx).code, 0);
    assert_eq!(super::super::storage_key(&lab.s, &lab.p, &ID, lab.now + DAY).unwrap(), key);
    let (d, _) = decisions::previous(&lab.s, &ID, key.1).unwrap().unwrap();
    let g = typed::get::<typed::Capability, _>(&lab.s, &keys::capability(&d.grant_id)).unwrap();
    let prior = lab.blocks.iter().find(|r| r.point.height + 1 == d.at.height).unwrap();
    let installed = lab.blocks.iter().find(|r| r.point.height == d.at.height).unwrap();
    assert!(g.live_at(installed.point.time_ms));
    assert!(super::super::storage_key(&prior.state, &lab.p, &ID, installed.point.time_ms).is_err());
    assert_eq!(super::super::storage_key(&installed.state, &lab.p, &ID, installed.point.time_ms).unwrap(), key);
    let release = typed::get::<typed::ChampionRelease, _>(&lab.s, &keys::champion_release(&ID)).unwrap();
    assert!(g.expires_at < ck::term_start(release.time_ms, d.revision).unwrap());
    assert_eq!(super::super::storage_key(&lab.s, &lab.p, &ID, g.expires_at - 1).unwrap(), key);
    assert!(super::super::storage_key(&lab.s, &lab.p, &ID, g.expires_at).is_err());
    let mut altered = lab.p.clone();
    altered.rules.ops.pop();
    assert!(super::super::storage_key(&lab.s, &altered, &ID, lab.now).is_err());
}
