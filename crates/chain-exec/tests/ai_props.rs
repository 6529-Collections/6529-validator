//! Random runs of the AI row's three operations (P61 1.17, as 6529 AI's
//! docs/chain-transactions.md revises it) under
//! `Rules::ai_preview`: PROVIDER_REGISTER and PROVIDER_UPDATE by three
//! wallets, with bodies that pass step 6 and some that don't, versions
//! right, stale and ahead, pauses and resumes in either state; SERVING_GRANT
//! in both forms, for any of the three accounts and posted by any of them,
//! over a pool of serving keys the three share, keeping, retiring and
//! seating again, with proofs right, short, extra or wrong, versions right,
//! stale and ahead, windows open, lapsed or too far, the signed form's
//! anchor held, not yet ended, more than 7 days old, of another mix or no
//! longer kept, and its signature by the account or another wallet; and
//! time passing. Each
//! transaction runs with section 6's fee step, on full state through a
//! recorder and again on the witness of what it touched. Properties, after
//! every step:
//!
//! - both runs give the same result and writes, and the same roots once
//!   applied, whatever mix of successes, handler failures and step-6
//!   refusals the run holds;
//! - a provider's `version`, `grantVersion` and `nextKeyIndex` only rise,
//!   and a record, once written, stays;
//! - NumberCounter's `next - 1` for kind 11 is the count of Provider
//!   records, and NumberToId and IdToNumber agree for each number;
//! - a serving key belongs to one provider for good;
//! - an index is in `keys` exactly when its `retiredAt` is 0,
//!   ServingKeyOwner names a key's newest index, and one key's lives never
//!   overlap (`common/ai_keys.rs`);
//! - a failed handler writes nothing in the three families or kind 11's
//!   numbers;
//! - `ruUsed` is at most the least `maxWork`, step 9's bound;
//! - balances change by fees alone: the payer's falls by its charge, no
//!   other wallet's moves, and the sum of every balance stays.
//!
//! The envelope's signatures are left out (step 8 is chain-tx's): each
//! transaction is built as admitted. A signed grant's body signature is
//! made, since the handler checks it.

use std::collections::{BTreeMap, BTreeSet};

#[path = "common/ai_keys.rs"]
mod ai_keys;

use chain_exec::fees::{BlockFees, FeeRules, FeeStep};
use chain_exec::tdh::HeldLists;
use chain_exec::typed::{self, Balance, Provider, RandaoMix, ServingKeyOwner};
use chain_exec::{nonce, numbers, tx, Block, EntryOrdinal, Env, EpochClock, ExecError, Params, TxOutcome};
use chain_state::keys::{self, family, family_of, HolderKind};
use chain_state::state::{Diff, StateScan, StateView};
use chain_state::{Recorder, State};
use chain_tx::ai_ops::{
    self as ao, offer, ProviderRegister, ProviderUpdate, ServingGrant, ServingGrantOwn, ServingGrantPost, HOUR_MS,
    MAX_GRANT_POST_MS,
};
use chain_tx::envelope::{Admitted, SignedTx};
use chain_tx::hash::{address_word, B32, ZERO32};
use chain_tx::header::{SigEntry, TxHeader};
use chain_tx::ops::Op;
use chain_tx::rules::Rules;
use chain_tx::testing::{SessionKey, Wallet};
use chain_tx::work;
use proptest::prelude::*;

const T0: u64 = 1_800_000_000_000;
const NETWORK: B32 = [0x6a; 32];
const FUNDS: u128 = 1_000_000 * 10u128.pow(18);
const WALLETS: u8 = 3;

fn signer(i: u8) -> Wallet {
    Wallet::from_seed(&[0xa0, i])
}

fn wallet(i: u8) -> [u8; 20] {
    signer(i).address()
}

/// The serving keys the three accounts draw from, so a grant can list
/// another provider's key.
const POOL: u8 = 10;

fn serving_key(k: u8) -> SessionKey {
    SessionKey::from_seed(&[0x5e, k])
}

fn rules() -> Rules {
    Rules::ai_preview(NETWORK)
}

/// One of the five contact forms (1.17), from a byte: its form, address and
/// port.
fn contact(k: u8) -> Vec<u8> {
    let port = [0x11, k | 1];
    let ip6 = [&[0x20, 0x01, 0x0d, 0xb8][..], &[0; 11], &[k]].concat();
    match k % 5 {
        0 => [&[0xbd, 0x03][..], &[k; 32], &[0, 0], &[3], &port].concat(),
        1 => [&[0x04][..], &[192, 0, 2, k], &[0x06], &port].concat(),
        2 => [&[0x29][..], &ip6, &[0x06], &port].concat(),
        3 => [&[0x04][..], &[192, 0, 2, k], &[0x91, 0x02], &port, &[0xcd, 0x03]].concat(),
        _ => [&[0x29][..], &ip6, &[0x91, 0x02], &port, &[0xcd, 0x03]].concat(),
    }
}

/// The fields a body carries: `classes` as step 6 takes it unless set;
/// `doc` 0 for none, else a document's Cid and hash.
#[derive(Clone, Debug)]
struct Fields {
    offers: u8,
    classes: Option<u8>,
    doc: u8,
    contacts: Vec<u8>,
}

impl Fields {
    fn parts(&self) -> (u8, u8, Vec<u8>, B32, Vec<Vec<u8>>) {
        let classes = self.classes.unwrap_or(if self.offers & offer::INFERENCE != 0 { 1 + self.doc % 15 } else { 0 });
        let (cid, hash) = match self.doc {
            0 => (vec![], [0; 32]),
            d => ([&[0x01, 0x55, 0x12, 0x20][..], &[d; 32]].concat(), [d; 32]),
        };
        (self.offers, classes, cid, hash, self.contacts.iter().map(|k| contact(*k)).collect())
    }
}

#[derive(Clone, Debug)]
enum Step {
    Register {
        who: u8,
        f: Fields,
    },
    /// The record's version plus `ahead` (-1 to 1) as `expectedVersion`;
    /// with `keep`, the record's own fields in place of `f`.
    Update {
        who: u8,
        f: Fields,
        keep: bool,
        ahead: i8,
        pause: u8,
    },
    /// A grant for `account`'s record, posted by `poster`, of the pool's
    /// keys `keys` (duplicates dropped), with the proofs `proofs` asks
    /// for, `authVersion` the record's `grantVersion` plus 1 plus `ahead`,
    /// `postBefore` as `window` gives it, and in the signed form the
    /// anchor `anchor` asks for.
    Grant {
        account: u8,
        poster: u8,
        own: bool,
        keys: Vec<u8>,
        proofs: Proofs,
        ahead: i8,
        window: u8,
        other_signer: bool,
        anchor: Anchor,
    },
    Later {
        minutes: u64,
    },
}

/// A signed grant's anchor, on the world's clock at its block.
#[derive(Clone, Copy, Debug)]
enum Anchor {
    /// The newest ended epoch and its mix, which the state holds.
    Right,
    /// The block's own epoch, not yet ended.
    Current,
    /// An epoch that ended more than 7 days before the block.
    Old,
    /// The newest ended epoch, with another epoch's mix.
    WrongMix,
    /// An ended epoch whose record the state no longer holds.
    Gone,
}

/// The mix the worlds' RandaoMix records hold for epoch `e`.
fn mix_of(e: u64) -> B32 {
    chain_tx::hash::keccak256(&e.to_be_bytes())
}

/// The proofs a grant carries.
#[derive(Clone, Copy, Debug)]
enum Proofs {
    /// One for each key the handler finds new, in order.
    Right,
    /// The right ones less the last.
    Short,
    /// The right ones and one for a kept key.
    Extra,
    /// The right ones, the first made for another account.
    Wrong,
}

fn fields() -> impl Strategy<Value = Fields> {
    (
        prop_oneof![9 => 1u8..=0x1F, 1 => any::<u8>()],
        prop_oneof![9 => Just(None), 1 => any::<u8>().prop_map(Some)],
        0u8..4,
        prop_oneof![9 => prop::collection::vec(0u8..12, 1..=3), 1 => prop::collection::vec(0u8..12, 0..=4)],
    )
        .prop_map(|(offers, classes, doc, contacts)| Fields { offers, classes, doc, contacts })
}

fn grant() -> impl Strategy<Value = Step> {
    let proofs = prop_oneof![
        12 => Just(Proofs::Right),
        1 => Just(Proofs::Short),
        1 => Just(Proofs::Extra),
        1 => Just(Proofs::Wrong),
    ];
    (
        (0..WALLETS, prop_oneof![3 => Just(None), 1 => (0..WALLETS).prop_map(Some)], prop::bool::weighted(0.4)),
        prop::collection::vec(0..POOL, 0..=6),
        proofs,
        prop_oneof![12 => Just(0i8), 1 => Just(-1i8), 1 => Just(1i8)],
        prop_oneof![12 => Just(2u8), 1 => Just(0u8), 1 => Just(1u8), 1 => Just(3u8)],
        prop::bool::weighted(0.07),
        prop_oneof![
            12 => Just(Anchor::Right),
            1 => Just(Anchor::Current),
            1 => Just(Anchor::Old),
            1 => Just(Anchor::WrongMix),
            1 => Just(Anchor::Gone),
        ],
    )
        .prop_map(|((account, poster, own), keys, proofs, ahead, window, other_signer, anchor)| Step::Grant {
            account,
            poster: poster.unwrap_or(account),
            own,
            keys,
            proofs,
            ahead,
            window,
            other_signer,
            anchor,
        })
}

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        3 => (0..WALLETS, fields()).prop_map(|(who, f)| Step::Register { who, f }),
        3 => (0..WALLETS, fields(), prop::bool::weighted(0.3), -1i8..=1, prop_oneof![4 => 0u8..=2, 1 => Just(3u8)])
            .prop_map(|(who, f, keep, ahead, pause)| Step::Update { who, f, keep, ahead, pause }),
        6 => grant(),
        1 => (1u64..120).prop_map(|minutes| Step::Later { minutes }),
    ]
}

struct World {
    state: State,
    time: u64,
    height: u64,
    seq: u8,
}

/// Whether a state key is one of the row's records: the three families and
/// kind 11's numbers.
fn listed(k: &[u8]) -> bool {
    match family_of(k) {
        Some(family::PROVIDER | family::SERVING_KEY | family::SERVING_KEY_OWNER) => true,
        Some(family::NUMBER_COUNTER | family::NUMBER_TO_ID | family::ID_TO_NUMBER) => {
            k.get(2) == Some(&chain_tx::numbers::KIND_PROVIDER)
        }
        _ => false,
    }
}

impl World {
    fn new() -> World {
        let mut s = State::new();
        for i in 0..WALLETS {
            let k = keys::balance(HolderKind::Address, &address_word(&wallet(i)), &chain_tx::ids::asset_fake6529());
            typed::put(&mut s, &k, &Balance { amount: FUNDS }).unwrap();
        }
        World { state: s, time: T0, height: 1, seq: 0 }
    }

    /// A signed grant's anchor as `a` asks for it, on `clock` at this
    /// world's time, with the RandaoMix record it reads written, or gone
    /// for `Gone`.
    fn anchor(&mut self, a: Anchor, clock: &EpochClock) -> (u64, B32) {
        let now = clock.epoch_at(self.time);
        let ended = |e: u64| (e, mix_of(e));
        let (e, mix) = match a {
            Anchor::Right => ended(now - 1),
            Anchor::Current => ended(now),
            Anchor::Old => ended(clock.epoch_at(self.time - MAX_GRANT_POST_MS) - 1),
            Anchor::WrongMix => (now - 1, mix_of(now)),
            Anchor::Gone => ended(now - 2),
        };
        let k = keys::randao_mix(e);
        match a {
            Anchor::Gone => self.state.apply(&[(k, None)].into_iter().collect()).unwrap(),
            Anchor::Current => {}
            _ => typed::put(&mut self.state, &k, &RandaoMix { mix: mix_of(e) }).unwrap(),
        }
        (e, mix)
    }

    /// The owner record of a pool key, if any.
    fn owner(&self, key: &B32) -> Option<ServingKeyOwner> {
        let k = keys::serving_key_owner(key);
        chain_state::records::exists(&self.state, &k)
            .unwrap()
            .then(|| typed::get::<ServingKeyOwner, _>(&self.state, &k).unwrap())
    }

    /// Step `Grant`'s body on this state: which of its keys the handler
    /// finds new decides the right proofs.
    #[allow(clippy::too_many_arguments)]
    fn grant_body(
        &self,
        account: u8,
        own: bool,
        pool: &[u8],
        proofs: Proofs,
        ahead: i8,
        window: u8,
        other_signer: bool,
        (anchor_epoch, anchor_mix): (u64, B32),
    ) -> ServingGrant {
        let acc = wallet(account);
        let pid = address_word(&acc);
        let record = self.provider(account);
        let mut keys: Vec<B32> = Vec::new();
        for k in pool {
            let pk = serving_key(*k).public_key();
            if !keys.contains(&pk) {
                keys.push(pk);
            }
        }
        let kept = |pk: &B32| {
            self.owner(pk)
                .is_some_and(|o| o.provider == pid && record.as_ref().is_some_and(|p| p.keys.contains(&o.key_index)))
        };
        let new: Vec<B32> = keys.iter().filter(|pk| !kept(pk)).copied().collect();
        let pop = |pk: &B32, acc: &[u8; 20]| {
            let k = (0..POOL).map(serving_key).find(|k| k.public_key() == *pk).unwrap();
            k.sign(&ao::pop_digest(&NETWORK, pk, acc)).to_vec()
        };
        let mut key_proofs: Vec<Vec<u8>> = new.iter().map(|pk| pop(pk, &acc)).collect();
        match proofs {
            Proofs::Right => {}
            Proofs::Short => {
                key_proofs.pop();
            }
            Proofs::Extra => {
                if let Some(k) = keys.iter().find(|pk| kept(pk)) {
                    key_proofs.push(pop(k, &acc));
                }
            }
            Proofs::Wrong => {
                if let Some(first) = new.first() {
                    key_proofs[0] = pop(first, &wallet((account + 1) % WALLETS));
                }
            }
        }
        let next = record.as_ref().map_or(1, |p| p.grant_version + 1);
        let auth_version = next.saturating_add_signed(i64::from(ahead));
        let post_before = match window {
            0 => self.time,
            1 => self.time + MAX_GRANT_POST_MS + 1,
            3 => self.time + MAX_GRANT_POST_MS,
            _ => self.time + 24 * HOUR_MS + 999,
        };
        let key_count = keys.len() as u8;
        if own {
            let post_before_seconds = ao::secs(post_before);
            let b = ServingGrantOwn {
                account: acc,
                auth_version,
                keys,
                key_proofs,
                key_count,
                post_before,
                post_before_seconds,
            };
            return ServingGrant::Own(b);
        }
        let mut b = ServingGrantPost {
            account: acc,
            auth_version,
            keys,
            key_proofs,
            key_count,
            post_before,
            anchor_epoch,
            anchor_mix,
            signature: vec![],
        };
        let by = if other_signer { (account + 1) % WALLETS } else { account };
        let d = ao::grant_digest(&NETWORK, &b).unwrap();
        b.signature = signer(by).sign(&d).to_vec();
        ServingGrant::Post(b)
    }

    fn provider(&self, who: u8) -> Option<Provider> {
        let k = keys::provider(&address_word(&wallet(who)));
        chain_state::records::exists(&self.state, &k)
            .unwrap()
            .then(|| typed::get::<Provider, _>(&self.state, &k).unwrap())
    }

    fn admitted(&mut self, op: Op, who: u8) -> Admitted {
        let key_id = address_word(&wallet(who));
        let h = TxHeader {
            rule_version: 7,
            principal: ZERO32,
            key_type: 1,
            key_id,
            nonce: nonce::expected(&self.state, &ZERO32, &key_id, 0).unwrap(),
            not_before: self.time,
            expires_at: self.time + 1,
            fee_mode: 3,
            max_fee: 10u128.pow(21),
            max_work: 1_500_000,
            ..TxHeader::default()
        };
        self.seq = self.seq.wrapping_add(1);
        let sig = SigEntry { role: 0, key_type: 1, sig: vec![], proof: vec![] };
        let body = op.to_value();
        let (op_type, signatures) = (op.code(), vec![sig]);
        let tx = SignedTx { network_id: NETWORK, header: h, op_type, op_version: 1, body, signatures };
        Admitted { tx, op, tx_id: [self.seq; 32], size: 0 }
    }

    fn balances(&self) -> BTreeMap<Vec<u8>, u128> {
        let prefix = family::BALANCE.to_be_bytes();
        self.state
            .range(&prefix, None, usize::MAX)
            .unwrap()
            .into_iter()
            .map(|(k, _)| {
                let b = typed::get::<Balance, _>(&self.state, &k).unwrap();
                (k, b.amount)
            })
            .collect()
    }
}

/// Runs `f` on full state through a recorder and on the witness of what it
/// touched; both must agree. Returns the result and the writes.
fn on_both<T: PartialEq + core::fmt::Debug>(
    full: &State,
    f: impl Fn(&dyn StateView) -> Result<(T, Diff), ExecError>,
) -> Result<(T, Diff), TestCaseError> {
    let rec = Recorder::new(full);
    let (out, diff) = f(&rec).map_err(|e| TestCaseError::fail(e.to_string()))?;
    let mut touched: BTreeSet<Vec<u8>> = rec.keys();
    touched.extend(diff.keys().cloned());
    let (app, reg) = full.roots();
    let mut w = State::decode_witness(&full.witness(&touched).encode_witness(), &app, &reg).unwrap();
    let (out2, diff2) = f(&w).map_err(|e| TestCaseError::fail(format!("on the witness: {e}")))?;
    prop_assert_eq!(&out2, &out);
    prop_assert_eq!(&diff2, &diff);
    let mut after = full.copy_full();
    after.apply(&diff).unwrap();
    w.apply(&diff).unwrap();
    prop_assert_eq!(w.roots(), after.roots());
    Ok((out, diff))
}

/// The numbers kind 11 holds agree with the Provider records.
fn numbers_agree(st: &State) -> Result<(), TestCaseError> {
    let kind = numbers::kind::PROVIDER;
    let next = numbers::next(st, kind, &ZERO32).unwrap();
    let providers: Vec<B32> = st
        .range(&family::PROVIDER.to_be_bytes(), None, usize::MAX)
        .unwrap()
        .into_iter()
        .map(|(k, _)| k[2..].try_into().unwrap())
        .collect();
    prop_assert_eq!(next - 1, providers.len() as u64, "NumberCounter's next - 1 is the Provider count");
    for n in 1..next {
        let id = numbers::id_of(st, kind, &ZERO32, n).unwrap();
        prop_assert!(providers.contains(&id), "number {} names a provider", n);
        prop_assert_eq!(numbers::number_of(st, kind, &ZERO32, &id).unwrap(), Some(n));
    }
    Ok(())
}

/// What became of each step: `ok`, `failed 0x....`, `inadmissible
/// 0x....`, `-` for a body step 6 refuses, `later`.
fn run(steps: &[Step]) -> Result<Vec<String>, TestCaseError> {
    Ok(run_metered(steps)?.into_iter().map(|(o, _)| o).collect())
}

/// `run`, with each executed step's `ruUsed`.
fn run_metered(steps: &[Step]) -> Result<Vec<(String, Option<u64>)>, TestCaseError> {
    let mut w = World::new();
    let r = rules();
    let params = Params::lone(r.clone());
    let fee_rules = FeeRules::v1();
    let mut outcomes: Vec<(String, Option<u64>)> = Vec::new();
    let mut owners: BTreeMap<B32, B32> = BTreeMap::new();
    for s in steps {
        let (op, who) = match s {
            Step::Later { minutes } => {
                w.time += minutes * 60_000;
                outcomes.push(("later".to_string(), None));
                continue;
            }
            Step::Register { who, f } => {
                let (offers, classes, doc_cid, doc_hash, contact) = f.parts();
                (Op::ProviderRegister(ProviderRegister { offers, classes, doc_cid, doc_hash, contact }), *who)
            }
            Step::Update { who, f, keep, ahead, pause } => {
                let (mut offers, mut classes, mut doc_cid, mut doc_hash, mut contact) = f.parts();
                if let Some(p) = w.provider(*who).filter(|_| *keep) {
                    (offers, classes, doc_cid, doc_hash) = (p.offers, p.classes, p.doc_cid, p.doc_hash);
                    contact = p.contact;
                }
                let now = w.provider(*who).map_or(1, |p| p.version);
                let expected_version = now.saturating_add_signed(i32::from(*ahead));
                let pause = *pause;
                let body = ProviderUpdate { expected_version, offers, classes, doc_cid, doc_hash, pause, contact };
                (Op::ProviderUpdate(body), *who)
            }
            Step::Grant { account, poster, own, keys, proofs, ahead, window, other_signer, anchor } => {
                let anchor = w.anchor(*anchor, &params.epochs);
                let g = w.grant_body(*account, *own, keys, *proofs, *ahead, *window, *other_signer, anchor);
                (Op::ServingGrant(g), *poster)
            }
        };
        let a = w.admitted(op, who);
        // Step 6, chain-tx's: a refused body never reaches a block.
        if a.op.check(&a.tx.header, &r).is_err() {
            outcomes.push(("-".into(), None));
            continue;
        }
        let block = Block { height: w.height, time_ms: w.time };
        w.height += 1;
        let before_versions: Vec<Option<(u32, u64, u16)>> =
            (0..WALLETS).map(|i| w.provider(i).map(|p| (p.version, p.grant_version, p.next_key_index))).collect();
        let before_balances = w.balances();
        let (outcome, diff) = on_both(&w.state, |v| {
            let fees = BlockFees {
                fee_rules: &fee_rules,
                base_fees: vec![(1, 1_000_000_000), (2, 1_000_000_000)],
                ru_so_far: 0,
                proposer: ([0xb0; 32], [0xb1; 32]),
            };
            let step = FeeStep::new(&fees, false, &r);
            let tdh = HeldLists::new();
            let env = Env { block, params: &params, tdh: &tdh, entry_ordinal: &EntryOrdinal::new() };
            let out = tx::execute_charged(v, &env, &a, &[], &step)?;
            let diff = match &out {
                TxOutcome::Executed(e) => e.diff.clone(),
                TxOutcome::Inadmissible(_) => Diff::new(),
            };
            Ok((out, diff))
        })?;
        let bound = work::admission_bound(&a.op, &a.tx.signatures, &r, false).unwrap();
        let payer = keys::balance(HolderKind::Address, &a.tx.header.key_id, &chain_tx::ids::asset_fake6529());
        let charge = match &outcome {
            TxOutcome::Executed(e) => {
                prop_assert!(e.ru_used <= bound, "ruUsed {} over the least maxWork {}", e.ru_used, bound);
                if e.code != 0 {
                    let wrote: Vec<&Vec<u8>> = diff.keys().filter(|k| listed(k)).collect();
                    prop_assert!(wrote.is_empty(), "a failed handler wrote {:?}", wrote);
                }
                let o = if e.code == 0 { "ok".into() } else { format!("failed 0x{:04X}", e.code) };
                outcomes.push((o, Some(e.ru_used)));
                e.fee.expect("the fee step ran").charge
            }
            TxOutcome::Inadmissible(rej) => {
                outcomes.push((format!("inadmissible 0x{:04X}", rej.code), None));
                0
            }
        };
        w.state.apply(&diff).unwrap();
        // Versions, grant versions and key indexes only rise, and a record
        // stays.
        for (i, was) in before_versions.iter().enumerate() {
            let now = w.provider(i as u8).map(|p| (p.version, p.grant_version, p.next_key_index));
            let rose = match (was, now) {
                (None, _) => true,
                (Some(a), Some(b)) => b.0 >= a.0 && b.1 >= a.1 && b.2 >= a.2,
                (Some(_), None) => false,
            };
            prop_assert!(rose, "wallet {}: {:?} after {:?}", i, now, was);
        }
        numbers_agree(&w.state)?;
        // A serving key is one provider's for good, and the three key
        // properties hold.
        for k in 0..POOL {
            let pk = serving_key(k).public_key();
            if let Some(o) = w.owner(&pk) {
                let first = *owners.entry(pk).or_insert(o.provider);
                prop_assert_eq!(first, o.provider, "key {} changed provider", k);
            }
        }
        if let Err(e) = ai_keys::check(&w.state) {
            return Err(TestCaseError::fail(e));
        }
        // Balances: the payer's falls by its charge, the sum stays, no
        // other wallet's moves.
        let after = w.balances();
        prop_assert_eq!(before_balances.values().sum::<u128>(), after.values().sum::<u128>(), "the sum of balances");
        prop_assert_eq!(before_balances[&payer] - charge, after[&payer], "the payer pays its charge");
        for i in 0..WALLETS {
            let k = keys::balance(HolderKind::Address, &address_word(&wallet(i)), &chain_tx::ids::asset_fake6529());
            if k != payer {
                prop_assert_eq!(before_balances.get(&k), after.get(&k), "wallet {} moved", i);
            }
        }
    }
    Ok(outcomes)
}

/// 96 random runs, and a tally of what became of their steps across them:
/// each handler code, a success, a step-6 refusal and time passing occur,
/// so no property holds for want of a case. A grant's own codes are among
/// them: a lapsed window, one over 7 days, a signature not the account's,
/// and a key or proof check 5 to 7 refuses. The runs draw from proptest's
/// fixed-seed generator, so the tally is the same on every machine and
/// every run: a class that a fresh seed happens to miss, such as
/// PROVIDER_UPDATE's 0x100C (no change), can't fail one run in many.
#[test]
fn a_run_keeps_the_rows_rules_and_runs_the_same_on_a_witness() {
    use proptest::test_runner::{TestRng, TestRunner};
    let tally = std::cell::RefCell::new(BTreeMap::<String, usize>::new());
    // `source_file` keeps the proptest! macro's regressions file.
    let config = ProptestConfig { source_file: Some(file!()), ..ProptestConfig::with_cases(96) };
    let rng = TestRng::deterministic_rng(config.rng_algorithm);
    let mut runner = TestRunner::new_with_rng(config, rng);
    runner
        .run(&prop::collection::vec(step(), 1..24), |steps| {
            for o in run(&steps)? {
                *tally.borrow_mut().entry(o).or_default() += 1;
            }
            Ok(())
        })
        .unwrap();
    let tally = tally.into_inner();
    let classes = [
        "ok",
        "failed 0x1002",
        "failed 0x1003",
        "failed 0x1001",
        "failed 0x305C",
        "failed 0x100C",
        "failed 0x100E",
        "failed 0x1006",
        "failed 0x3043",
        "failed 0x3008",
        "-",
    ];
    for class in classes.into_iter().chain(["later"]) {
        assert!(tally.get(class).is_some_and(|n| *n > 0), "{class} never occurred: {tally:?}");
    }
}

/// One run through every check of both handlers, so the random runs' paths
/// are known to work.
#[test]
fn a_scripted_run_through_every_check() {
    let f = |offers, doc, contacts: &[u8]| Fields { offers, classes: None, doc, contacts: contacts.to_vec() };
    let update = |who, f, ahead, pause| Step::Update { who, f, keep: false, ahead, pause };
    let steps = [
        update(0, f(2, 0, &[0]), 0, 0),
        Step::Register { who: 0, f: f(3, 1, &[0]) },
        Step::Register { who: 0, f: f(2, 0, &[1]) },
        Step::Register { who: 1, f: f(0x18, 0, &[0, 1, 2]) },
        update(0, f(3, 1, &[0]), 1, 1),
        update(0, f(3, 1, &[0]), 0, 2),
        update(0, f(3, 1, &[0]), 0, 0),
        update(0, f(3, 1, &[0]), 0, 1),
        update(0, f(3, 1, &[0]), -1, 1),
        update(0, f(3, 1, &[0]), 0, 1),
        Step::Later { minutes: 30 },
        update(0, f(3, 1, &[0, 3]), 0, 2),
        update(1, f(0x18, 0, &[0, 1, 2]), 0, 3),
        update(1, f(0x18, 0, &[0, 0]), 0, 0),
        Step::Register { who: 2, f: f(1, 2, &[4]) },
    ];
    let got = run(&steps).unwrap();
    let want = [
        // No record; then the record, and a second registration.
        "failed 0x1002",
        "ok",
        "failed 0x1003",
        "ok",
        // A version ahead; a resume while ACTIVE; nothing changes.
        "failed 0x1001",
        "failed 0x305C",
        "failed 0x100C",
        // A pause; a version behind; a pause while PAUSED.
        "ok",
        "failed 0x1001",
        "failed 0x305C",
        "later",
        // A resume with a contact added.
        "ok",
        // `pause` 3 and a contact twice: step 6's.
        "-",
        "-",
        "ok",
    ];
    assert_eq!(got, want);
}

/// One run through every check of SERVING_GRANT's handler, in both forms:
/// keys seated, kept, retired and seated again, so the random runs' grant
/// paths are known to work.
#[test]
fn a_scripted_grant_run_through_every_check() {
    let f = Fields { offers: 2, classes: None, doc: 0, contacts: vec![0] };
    let grant = |account, poster, own, keys: &[u8], proofs, ahead, window| Step::Grant {
        account,
        poster,
        own,
        keys: keys.to_vec(),
        proofs,
        ahead,
        window,
        other_signer: false,
        anchor: Anchor::Right,
    };
    let anchored = |anchor| Step::Grant {
        account: 0,
        poster: 0,
        own: false,
        keys: vec![1, 2],
        proofs: Proofs::Right,
        ahead: 0,
        window: 2,
        other_signer: false,
        anchor,
    };
    let steps = [
        grant(0, 0, false, &[1, 2], Proofs::Right, 0, 2),
        Step::Register { who: 0, f: f.clone() },
        Step::Register { who: 1, f: f.clone() },
        grant(0, 0, false, &[1, 2], Proofs::Right, 0, 0),
        grant(0, 0, false, &[1, 2], Proofs::Right, 0, 1),
        grant(0, 0, false, &[1, 2], Proofs::Right, 1, 2),
        Step::Grant {
            account: 0,
            poster: 1,
            own: false,
            keys: vec![1, 2],
            proofs: Proofs::Right,
            ahead: 0,
            window: 2,
            other_signer: true,
            anchor: Anchor::Right,
        },
        anchored(Anchor::Current),
        anchored(Anchor::Old),
        anchored(Anchor::Gone),
        anchored(Anchor::WrongMix),
        grant(0, 0, false, &[1, 2], Proofs::Short, 0, 2),
        grant(0, 0, false, &[1, 2], Proofs::Wrong, 0, 2),
        // Two new keys, posted by another account; then one kept, one new
        // and one left out, in the own form; then the one left out seated
        // again with its first proof.
        grant(0, 1, false, &[1, 2], Proofs::Right, 0, 2),
        Step::Later { minutes: 90 },
        grant(0, 0, true, &[2, 3], Proofs::Right, 0, 3),
        grant(0, 0, true, &[1, 2, 3], Proofs::Right, 0, 2),
        // Another provider's key; a proof for a kept key.
        grant(1, 1, false, &[3], Proofs::Right, 0, 2),
        grant(0, 0, true, &[1, 2, 3], Proofs::Extra, 0, 2),
        // An empty list retires every key.
        grant(0, 0, true, &[], Proofs::Right, 0, 2),
    ];
    let got = run(&steps).unwrap();
    let want = [
        // No record.
        "failed 0x1002",
        "ok",
        "ok",
        // Lapsed; over 7 days; a version ahead; a signature not the
        // account's.
        "failed 0x100E",
        "failed 0x1006",
        "failed 0x1001",
        "failed 0x3043",
        // The anchor: its epoch not ended; ended more than 7 days ago; its
        // record gone; another mix.
        "failed 0x1002",
        "failed 0x1006",
        "failed 0x1002",
        "failed 0x1001",
        // A proof short; a proof made for another account.
        "failed 0x3008",
        "failed 0x3008",
        "ok",
        "later",
        "ok",
        "ok",
        "failed 0x3008",
        // The extra proof: more proofs than new keys, at check 6.
        "failed 0x3008",
        "ok",
    ];
    assert_eq!(got, want);
}

/// The page's work figures (6529 AI's docs/chain-transactions.md at
/// draft A) under `Rules::ai_preview`, row 9's rule set with the row over
/// it as rule version 10 will be: its identities, native membership,
/// waves and rules on any wallet are on, so no feature the row's day
/// carries changes a figure (proxy TDH's row is dormant on the line and not
/// in it; 6529 AI's vectors run with its keys in force, and none of these
/// figures reads it). A wallet with no policy pays no policy read: a signed
/// grant of two new keys posted by an account that has signed before,
/// 294,600 RU, its anchor's read among them (vector "two new keys"); a provider's own first grant of one
/// key, 156,700; one key kept and one new, 166,400; and one key kept, one
/// new and one left out, 170,000, the vector "one key kept, one new, one
/// left out" less its signed form's 90,000.
#[test]
fn the_pages_work_figures_with_the_rows_features_on() {
    let r = rules();
    assert!(r.identities() && r.native_membership() && r.waves() && r.wallet_policies());
    let f = Fields { offers: 2, classes: None, doc: 0, contacts: vec![0] };
    let grant = |account, poster, own, keys: &[u8]| Step::Grant {
        account,
        poster,
        own,
        keys: keys.to_vec(),
        proofs: Proofs::Right,
        ahead: 0,
        window: 2,
        other_signer: false,
        anchor: Anchor::Right,
    };
    let steps = [
        Step::Register { who: 0, f: f.clone() },
        Step::Register { who: 1, f: f.clone() },
        grant(1, 0, false, &[1, 2]),
        grant(0, 0, true, &[3]),
        grant(0, 0, true, &[3, 4]),
        grant(0, 0, true, &[4, 5]),
    ];
    let got: Vec<Option<u64>> = run_metered(&steps).unwrap().into_iter().map(|(_, ru)| ru).collect();
    assert_eq!(got[2..], [Some(294_600), Some(156_700), Some(166_400), Some(170_000)]);
}
