//! One private calendar with funded, synthetic identities. All validator
//! seats, approvals and sessions must be earned by executing blocks.
use chain_exec::{
    money, numbers,
    typed::{self, Principal},
    Params,
};
use chain_state::{
    keys::{self, HolderKind},
    State,
};
use chain_tx::{
    actions::{self, NET},
    hash::{Abi, B32, ZERO32},
    schedule::Schedule,
    testing::{SessionKey, Wallet},
};

use chain_exec::{
    consensus::{self, Bls},
    fees::First,
    handlers::{champion_governance::clock_drafts as draft, standing::follow::producer::Authorizer},
    nonce,
};
use chain_tx::{champion_lifecycle as ch, envelope::SignedTx, TxHeader};
use route::Chain;

#[path = "follow_clock/ballot.rs"]
mod ballot;
#[path = "../../chain-exec/src/handlers/champion_governance/authority/rehearsal/ceremony.rs"]
mod ceremony;
#[path = "follow_clock/review.rs"]
mod review;
#[path = "follow_clock/route.rs"]
mod route;
#[path = "follow_clock/setup.rs"]
mod setup;
#[path = "follow_clock/stored.rs"]
mod stored;
#[path = "follow_clock/turn.rs"]
mod turn;

const ID: B32 = [41; 32];
const FOUNDER: B32 = [40; 32];
const RECIPIENT: B32 = [42; 32];
const RUNNER: B32 = [43; 32];
const POSTER: B32 = [45; 32];
const DAY: u64 = 86_400_000;
const ONE: u128 = 1_000_000_000_000_000_000;
const MAX_FEE: u128 = 20 * ONE;
const VALIDATORS: std::ops::Range<u8> = 50..56;

fn schedule() -> Schedule {
    actions::store_calendar()
}

fn wallet(i: u8) -> Wallet {
    Wallet::from_seed(&[b"private champion wallet ", &[i][..]].concat())
}

fn secret(i: u8) -> blst::min_pk::SecretKey {
    let seed = Abi::tagged("6529.PrivateChampionRehearsal.v1").uint(i.into()).hash();
    blst::min_pk::SecretKey::key_gen(&seed, &[]).unwrap()
}

fn sign(i: u8, digest: &B32) -> [u8; 96] {
    secret(i).sign(digest, ::keys::bls::SIG_DST, &[]).compress()
}

fn service() -> SessionKey {
    SessionKey::from_seed(b"private champion runner")
}

fn owner(key: &[u8; 48]) -> u8 {
    VALIDATORS.into_iter().find(|&i| secret(i).sk_to_pk().compress() == *key).unwrap()
}

fn one(s: &mut State, p: &Params, i: u8) {
    let w = wallet(i);
    let id = [i; 32];
    let address = w.address();
    let who = Principal {
        kind: Principal::PERSON,
        status: Principal::ACTIVE,
        wallets: 1,
        anchor: address,
        created_height: 1,
        ..Default::default()
    };
    typed::put(s, &keys::principal(&id), &who).unwrap();
    typed::put(s, &keys::bound_at(&id, 0), &typed::BoundAt { address }).unwrap();
    typed::put(
        s,
        &keys::address_binding(&address),
        &typed::AddressBinding { principal_id: id, via: 1, ..Default::default() },
    )
    .unwrap();
    numbers::assign(s, numbers::kind::PRINCIPAL, &ZERO32, &id, 1).unwrap();
    chain_exec::champions::prove(s, &address).unwrap();
    money::credit(s, HolderKind::Principal, &id, &p.currency_asset, 1000 * ONE).unwrap();
    money::credit(s, HolderKind::Address, &w.key_id(), &p.currency_asset, 1000 * ONE).unwrap();
}

fn fund(s: &mut State, clock: &Schedule) {
    let p = Params::lone(clock.rules_at(0).unwrap().clone());
    let mut count = 0;
    for i in 40..=46 {
        one(s, &p, i);
        count += 1;
    }
    // The validator authorizations name unbound addresses. Their own
    // wallets pay for the two signed lists under principal zero.
    for i in VALIDATORS {
        money::credit(s, HolderKind::Address, &wallet(i).key_id(), &p.currency_asset, 1000 * ONE).unwrap();
    }
    let rules = clock.rules_at(u64::MAX).unwrap();
    if draft::imports::profile(rules) {
        assert!(chain_exec::import::identities::cursor(s).unwrap().is_none());
        assert!(chain_exec::import::waves::cursor(s).unwrap().is_none());
        return;
    }
    typed::put(
        s,
        &keys::identity_import(),
        &typed::IdentityImport { file_hash: rules.import_file_hash, count, next: count, start_ms: 0, done_height: 2 },
    )
    .unwrap();
}

#[test]
fn genesis_has_no_appointed_committee() {
    use chain_state::StateView;
    let mut state = State::new();
    let s = schedule();
    fund(&mut state, &s);
    assert!(state.get(&keys::champion(&ID)).unwrap().is_none());
    assert!(state.get(&keys::champion_release(&ID)).unwrap().is_none());
    assert!(state.get(&keys::champion_term_key(&ID, 0)).unwrap().is_none());
    for i in VALIDATORS {
        assert!(state.get(&keys::address_binding(&wallet(i).address())).unwrap().is_none());
        let k = secret(i).sk_to_pk().compress();
        assert_eq!(owner(&k), i);
        let digest = Abi::tagged("6529.PrivateChampionValidator.v1").bytes32(&NET).hash();
        let sig = blst::min_pk::Signature::sig_validate(&sign(i, &digest), true).unwrap();
        let key = blst::min_pk::PublicKey::key_validate(&k).unwrap();
        assert_eq!(sig.verify(true, &digest, ::keys::bls::SIG_DST, &[], &key, true), blst::BLST_ERROR::BLST_SUCCESS);
    }
}

struct Verifier;

impl Verifier {
    fn verify_sum(&self, digest: &B32, key: &[u8; 48], signature: &[u8; 96]) -> consensus::Counted {
        chain_node::bls::KeysBls::new().verify_sum(digest, key, signature)
    }
}

// Each distinct holder signs the same approval once, including holders
// who won several seats. Their positions come from the verified draw.
fn aggregate(d: &First, digest: &B32) -> [u8; 96] {
    use blst::min_pk::AggregateSignature;
    let signatures: Vec<_> =
        d.holders.iter().map(|h| secret(owner(&h.pubkey)).sign(digest, ::keys::bls::SIG_DST, &[])).collect();
    let refs: Vec<_> = signatures.iter().collect();
    AggregateSignature::aggregate(&refs, true).unwrap().to_signature().compress()
}

struct Route {
    chain: Chain,
    draw: First,
    transport: ceremony::Transport,
}

impl Route {
    fn installed(daemon: bool, cid: Vec<u8>) -> Self {
        let mut chain = Chain::new(fund);
        let release = chain.release(cid, daemon);
        Self::appoint(chain, release, daemon)
    }

    fn appoint(mut chain: Chain, release: u64, daemon: bool) -> Self {
        // The draw is two epochs after release. Its first attempt opens
        // three epochs later. Use the following epoch for the first list.
        let epoch = chain.sched().epoch(release).unwrap();
        chain.advance(chain.sched().epoch_first_slot(epoch + 6).unwrap() - 1);
        let (draw, floor) = chain.timeline(|t, store| {
            let d = t.committee_draw(store, &ID, 0, 0).unwrap();
            (d, draft::attempt(t, &ID).0)
        });
        assert_eq!(draw.seat_keys.len(), 32);
        assert_eq!(draw.release_slot, release);
        assert_eq!(draw.first_attempt_slot, chain.sched().epoch_first_slot(epoch + 5).unwrap());
        let transport = ceremony::Transport::new(&draw, floor);
        let (first_id, first_digest) = chain.list(&draw, 1, transport.first);
        // An accepted list is not yet visible as a finalized round.
        assert_eq!(chain.timeline(|t, _| draft::attempt(t, &ID).1), None);
        chain.advance(chain.sched().epoch_first_slot(epoch + 9).unwrap() - 1);
        assert_eq!(chain.timeline(|t, _| draft::attempt(t, &ID).1), Some(chain.slot() + 1));
        let (second_id, second_digest) = chain.list(&draw, 2, transport.second);
        assert_eq!(chain.timeline(|t, _| draft::attempt(t, &ID).2), None);
        chain.advance(chain.sched().epoch_first_slot(epoch + 12).unwrap() - 1);
        assert_eq!(chain.timeline(|t, _| draft::attempt(t, &ID).2), Some(chain.slot() + 1));
        let o = transport.outcome;
        let (grant_id, installed_ms) = chain.grant(o);
        let evidence = draft::Evidence {
            first_id,
            first_digest,
            second_id,
            second_digest,
            group_key: o.group_key,
            transcript: o.transcript,
            floor: o.floor,
            round1s: o.round1s,
            grant_id,
            installed_ms,
        };
        // Let ordinary votes settle the grant before using it. A new
        // position is signed after the appointment is also in history.
        let grant_epoch = chain.sched().epoch(chain.slot()).unwrap();
        chain.identify();
        chain.advance(chain.sched().epoch_first_slot(grant_epoch + 3).unwrap() - 1);
        let w = wallet(POSTER[0]);
        let header = chain.header(POSTER, w.key_id());
        let body = draft::appointment(&draw, chain.next_rules(), &header, evidence, |digest| aggregate(&draw, digest));
        let mut tx = SignedTx { network_id: NET, header, op_type: 0x1112, op_version: 3, body, signatures: vec![] };
        tx.signatures.push(w.entry(&tx.tx_id().unwrap()));
        let before = balances(&chain);
        let bytes = tx.encode().unwrap();
        let preview = chain.preview(&bytes);
        chain.paid(bytes);
        assert_eq!(balances(&chain), (before.0 - preview.fee_paid, before.1, before.2));
        let placed = draft::installed(chain.state(), &ID);
        assert_eq!(placed.grant_id, grant_id);
        assert_eq!(placed.approval.revision.transcript, o.transcript);
        assert_eq!((placed.approval.height, placed.approval.transaction), (chain.height(), 0));
        let who = typed::get::<Principal, _>(chain.state(), &keys::principal(&ID)).unwrap();
        assert_eq!(who.kind, if daemon { 5 } else { Principal::PERSON });
        chain.advance(chain.sched().epoch_first_slot(grant_epoch + 6).unwrap() - 1);
        Self { chain, draw, transport }
    }

    fn sign_all(&self, digest: &B32) -> [u8; 96] {
        aggregate(&self.draw, digest)
    }

    fn authority(&self) -> Authorizer {
        draft::installed(self.chain.state(), &ID).approval
    }

    fn direct(&self) -> Vec<u8> {
        let c = &self.chain;
        let key = draft::installed(c.state(), &ID);
        let header = TxHeader { key_type: 2, auth_ref: key.grant_id, ..c.header(ID, key.key_id) };
        let act = ch::Act {
            wake: c.next_ms() / DAY,
            index: 0,
            kind: 1,
            recipient: RECIPIENT,
            amount: ONE,
            leaf: chain_exec::handlers::champion_lifecycle::memory(c.state(), &ID).unwrap(),
            runner: RUNNER,
            auditor: ZERO32,
            expires: header.expires_at,
            mandate: 0,
        };
        let p = draft::Position { parent: c.state(), height: c.height() + 1, rules: c.next_rules(), header: &header };
        let body = draft::payment(p, &self.draw, &act, |d| service().sign(d), |d| self.sign_all(d));
        let mut tx = SignedTx { network_id: NET, header, op_type: ch::ACT, op_version: 3, body, signatures: vec![] };
        tx.signatures.push(self.transport.entry(&tx.tx_id().unwrap()));
        tx.encode().unwrap()
    }
}

fn balances(c: &Chain) -> (u128, u128, u128) {
    let asset = c.next_rules().currency_asset;
    let by_address = |i| money::balance(c.state(), HolderKind::Address, &wallet(i).key_id(), &asset).unwrap();
    let available = money::balance(c.state(), HolderKind::Principal, &ID, &asset).unwrap();
    (available, by_address(ID[0]), by_address(RECIPIENT[0]))
}

// Check the signed payment on the reopened live branch, then on the
// finalized archive after a second store has imported the same blocks.
fn retain_payment(c: &mut Chain, bytes: &[u8], receipt: chain_block::roots::TxResult, version: u16, tag: &str) {
    use chain_block::roots::{block_root, results_root};
    let (height, slot, root) = (c.height(), c.slot(), c.root());
    let roots = c.state().roots();
    let delivered = balances(c);
    let verify = |chain: &Chain| {
        chain.history(chain.next_slot(), |_, _, archive| {
            let (state, header, fields) = archive.snapshot(height).unwrap();
            assert_eq!((header.height, header.slot, block_root(header)), (height, slot, root));
            assert_eq!(header.state_commitment, fields.hash());
            assert_eq!(state.roots(), roots);
            assert_eq!(roots, (fields.app_state_root, fields.registration_root));
            let [request] = archive.txs(height).unwrap() else { panic!("expected one payment") };
            assert_eq!(request, bytes);
            let tx = chain_tx::admit(request, chain.sched().rules_at(slot).unwrap()).unwrap();
            assert_eq!((tx.tx.op_type, tx.tx.op_version, tx.tx_id), (ch::ACT, version, receipt.tx_id));
            assert_eq!(header.results_root, results_root(&[receipt]));
        });
        assert_eq!(balances(chain), delivered);
    };
    c.cold();
    verify(c);
    let key = keys::balance(HolderKind::Address, &wallet(RECIPIENT[0]).key_id(), &c.next_rules().currency_asset);
    c.finalize_item(&key, receipt, (ch::ACT, version), tag);
    assert_eq!((c.height(), c.slot()), (height + 32, slot + 32));
    verify(c);
    let f: consensus::ffg::Finality = typed::get(c.state(), &keys::finality()).unwrap();
    assert_eq!(f.finalized.epoch, 7_220);
    c.history(c.next_slot(), |_, _, archive| {
        let (state, header, fields) = archive.snapshot(1_389).unwrap();
        assert_eq!((header.height, header.slot, block_root(header)), (1_389, 57_760, f.finalized.root));
        assert_eq!(header.state_commitment, fields.hash());
        assert_eq!(state.roots(), (fields.app_state_root, fields.registration_root));
    });
}

#[test]
fn payment_uses_the_committee_from_the_accepted_chain() {
    let mut route = Route::installed(false, [&[1, 85, 18, 32][..], &[9; 32][..]].concat());
    assert!(route.authority().height < route.chain.height());
    let bytes = route.direct();
    let (funds, from, to) = balances(&route.chain);
    let preview = route.chain.preview(&bytes);
    let receipt = route.chain.submit(bytes.clone());
    assert_eq!(receipt, preview);
    assert_eq!(receipt.code, 0, "charged ACT detail {:08x}", receipt.detail);
    assert!(receipt.fee_paid > 0 && receipt.ru_used > 0);
    assert_eq!(balances(&route.chain), (funds - receipt.fee_paid, from - ONE, to + ONE));
    route.chain.reject_plain(&bytes);
    route.chain.reject_plain(&route.direct());
    println!(
        "SIGNED_ACT|{}|{}|{}|{}|{}|{}",
        route.authority().height,
        route.chain.height(),
        route.chain.slot(),
        receipt.fee_paid,
        receipt.ru_used,
        chain_tx::hash::hex(&route.chain.root())
    );
    assert_eq!((route.chain.height(), route.chain.slot()), (1_373, 57_744));
    retain_payment(&mut route.chain, &bytes, receipt, 3, "ACT_DIRECT_FINAL");
}
