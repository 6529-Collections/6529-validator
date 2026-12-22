use super::*;
use crate::{
    handlers::testkit::{cx, principal, wallet_header, BLOCK},
    params::Params,
};
use chain_state::State;
use chain_tx::{ids::NETWORK_ID_CHAIN_1, rules::Rules};

const ID: B32 = [1; 32];
const RUN: B32 = [2; 32];
const WATCHER: B32 = [3; 32];
const MIX: B32 = [4; 32];
const KIND: u16 = 7;

fn params() -> Params {
    let mut r = Rules::v1(NETWORK_ID_CHAIN_1);
    for v in 1..=19 {
        r.version = v;
        r.define(chain_tx::versions::definition(v).unwrap());
        if let Some(values) = chain_tx::versions::entry_params(v) {
            r.apply_params(&values).unwrap();
        }
    }
    assert!(r.joint_19());
    assert!(r.runs(0x1114, 1));
    Params::lone(r)
}
fn pin(s: &mut State, p: &Params, r: &Report) {
    let w = &r.wake;
    let fact = read(s, &subject(WAKE, &ID, &w.act)).unwrap().unwrap();
    let e = p.epochs.epoch_at(w.posted);
    write(s, &subject(SEALED_WAKE, &ID, &w.act), &sealed(&p.network_id, w, &fact)).unwrap();
    write(s, &roster_key(&ID, e), &roster(&p.network_id, w, e, &r.pool)).unwrap();
}
fn fixture() -> (State, Params, Report, u8) {
    let p = params();
    let mut s = State::new();
    let posted = BLOCK.time_ms - 2 * DAY;
    let leaf = [5; 32];
    let sibling = [6; 32];
    let top = Abi::tagged("6529.MerkleNode.v1").bytes32(&sibling).bytes32(&leaf).hash();
    let root = Abi::tagged("6529.AI.ChampionRoot.v1").uint(3).bytes32(&top).hash();
    let wake = Wake {
        champion: ID,
        act: [7; 32],
        number: 42,
        leaf,
        root,
        runner_holder: [21; 32],
        watcher_holder: [22; 32],
        minute: u32::try_from(posted / 60000 - 1).unwrap(),
        poster: address_word(&[7; 20]),
        posted,
        index: 2,
        count: 3,
        path: vec![sibling],
        sample_bps: 0,
        mandatory: true,
    };
    track(&mut s, &ID, &wake.act, RUN, WATCHER, KIND, posted - 1).unwrap();
    let pool: Vec<_> = (10u8..15)
        .map(|x| Seat { account: [x; 32], holder: [x + 32; 32], wallet: address_word(&[x; 20]), weight: u32::from(x) })
        .collect();
    let r = Report { wake, pool, reasons: [9; 32], breach: true };
    let e = p.epochs.epoch_at(posted);
    assert!(p.epochs.epoch_at(BLOCK.time_ms) > e);
    typed::put(&mut s, &keys::randao_mix(e), &typed::RandaoMix { mix: MIX }).unwrap();
    pin(&mut s, &p, &r);
    for x in 10u8..15 {
        let addr = [x; 20];
        let user = Principal { anchor: addr, ..principal() };
        typed::put(&mut s, &keys::principal(&[x; 32]), &user).unwrap();
        typed::put(
            &mut s,
            &keys::address_binding(&addr),
            &AddressBinding { principal_id: [x; 32], via: AddressBinding::ANCHOR, ..Default::default() },
        )
        .unwrap();
        typed::put(
            &mut s,
            &keys::provider(&address_word(&addr)),
            &Provider {
                status: ai_ops::status::ACTIVE,
                offers: ai_ops::offer::VM,
                keys: vec![0],
                version: 1,
                ..Default::default()
            },
        )
        .unwrap();
    }
    let selected = chosen(&p.network_id, &r.wake, &r.pool, &MIX, &RUN, &WATCHER).unwrap().account[0];
    (s, p, r, selected)
}
fn run(s: &State, p: &Params, r: &Report, who: u8, when: u64) -> Result<Diff, Fail> {
    let mut h = wallet_header();
    h.rule_version = 19;
    h.principal = [who; 32];
    h.key_id = address_word(&[who; 20]);
    let signer = Signer::Wallet { address: [who; 20] };
    let b = crate::params::Block { time_ms: when, ..BLOCK };
    let context = Cx { block: &b, ..cx(&h, &signer, p) };
    // This historical proposal is disjoint from the live operation.
    assert!(inspect(s, &context, r).is_err());
    let mut view = Overlay::new(s);
    adjudicate(&mut view, &context, r)?;
    Ok(view.into_diff())
}
fn verify_rejection(s: &State, p: &Params, r: &Report, who: u8, when: u64) {
    let roots = s.roots();
    assert!(run(s, p, r, who, when).is_err());
    assert_eq!(s.roots(), roots);
}
#[test]
fn private_activation_is_separate_from_transaction_selection() {
    let (s, p, r, who) = fixture();
    assert!(p.rules.runs(0x1114, 1));
    assert_eq!(run(&s, &p, &r, who, BLOCK.time_ms).is_ok(), PROJECTION);
}
#[test]
fn one_sampled_wake_affects_only_the_named_runner_and_kind() {
    let (mut s, p, mut r, who) = fixture();
    let now = BLOCK.time_ms;
    let roots = s.roots();
    let d = run(&s, &p, &r, who, now).unwrap();
    assert_eq!(s.roots(), roots);
    let mut allowed = vec![BAR, PAUSE, WATCH, FINDING, COUNTED];
    for k in d.keys() {
        let f = u16::from_be_bytes(k[..2].try_into().unwrap());
        allowed.remove(allowed.iter().position(|v| *v == f).unwrap());
    }
    assert!(allowed.is_empty());
    s.apply(&d).unwrap();
    assert!(barred(&s, &RUN).unwrap());
    assert!(!barred(&s, &WATCHER).unwrap());
    assert!(!barred(&s, &[who; 32]).unwrap());
    assert!(paused(&s, &ID, KIND, now + 7 * DAY - 1).unwrap());
    assert!(!paused(&s, &ID, KIND, now + 7 * DAY).unwrap());
    assert!(!paused(&s, &ID, KIND + 1, now).unwrap());
    assert!(audit_first(&s, &ID, KIND, now + 7 * DAY).unwrap());
    assert!(!audit_first(&s, &ID, KIND, now + 37 * DAY).unwrap());
    assert_eq!(audit_limits(&s, &ID, now + 30 * DAY - 1, 6000, 51).unwrap(), (10000, 25));
    assert_eq!(audit_limits(&s, &ID, now + 30 * DAY, 6000, 51).unwrap(), (6000, 51));
    verify_rejection(&s, &p, &r, who, now);
    r.reasons = [33; 32];
    r.wake.act = [34; 32];
    track(&mut s, &ID, &r.wake.act, RUN, WATCHER, KIND + 1, r.wake.posted - 1).unwrap();
    pin(&mut s, &p, &r);
    verify_rejection(&s, &p, &r, who, now);
}
#[test]
fn exact_leaf_epoch_seat_sample_and_expiration() {
    let (mut s, p, mut r, who) = fixture();
    let now = BLOCK.time_ms;
    verify_rejection(&s, &p, &r, WATCHER[0], now);
    verify_rejection(&s, &p, &r, RUN[0], now);
    verify_rejection(&s, &p, &r, if who == 10 { 11 } else { 10 }, now);
    verify_rejection(&s, &p, &r, who, r.wake.posted);
    verify_rejection(&s, &p, &r, who, r.wake.posted + 7 * DAY - 1);
    for i in 0..11 {
        let mut x = r.clone();
        match i {
            0 => x.wake.path.clear(),
            1 => x.wake.path.push([99; 32]),
            2 => x.wake.path[0] = [98; 32],
            3 => x.wake.leaf = [22; 32],
            4 => x.wake.index = 1,
            5 => x.wake.posted -= 1,
            6 => x.wake.number += 1,
            7 => x.pool[0].weight += 1,
            8 => x.pool.pop().map(|_| ()).unwrap(),
            9 => x.reasons = ZERO32,
            _ => x.wake.sample_bps = 10000,
        }
        verify_rejection(&s, &p, &x, who, now);
    }
    r.wake.mandatory = false;
    pin(&mut s, &p, &r);
    verify_rejection(&s, &p, &r, who, now);
    r.wake.sample_bps = 10000;
    r.breach = false;
    pin(&mut s, &p, &r);
    let d = run(&s, &p, &r, who, r.wake.posted + 7 * DAY - 2).unwrap();
    assert_eq!(d.len(), 4);
    assert!(!d.contains_key(&kind_key(&ID, KIND)));
    let epoch = p.epochs.epoch_at(r.wake.posted);
    s.delete(&keys::randao_mix(epoch)).unwrap();
    verify_rejection(&s, &p, &r, who, now);
}
#[test]
fn committed_holders_wallet_and_source_cannot_be_substituted() {
    let (s, p, r, who) = fixture();
    for i in 0..9 {
        let mut x = r.clone();
        let mut base = s.copy_full();
        let n = usize::from(who - 10);
        match i {
            0 => x.pool[n].holder = x.wake.runner_holder,
            1 => x.pool[n].holder = x.wake.watcher_holder,
            2 => x.pool[n].weight = 0,
            3 => x.pool[1].account = x.pool[0].account,
            4 => {
                for m in &mut x.pool {
                    m.holder = [16; 32];
                }
            }
            5 => x.pool[n].wallet = address_word(&[99; 20]),
            6 => x.pool.swap(0, 1),
            7 => base.delete(&keys::address_binding(&[who; 20])).unwrap(),
            _ => base.delete(&keys::provider(&address_word(&[who; 20]))).unwrap(),
        }
        pin(&mut base, &p, &x);
        verify_rejection(&base, &p, &x, who, BLOCK.time_ms);
    }
    for k in [
        subject(SEALED_WAKE, &ID, &r.wake.act),
        subject(WAKE, &ID, &r.wake.act),
        roster_key(&ID, p.epochs.epoch_at(r.wake.posted)),
    ] {
        let mut base = s.copy_full();
        base.delete(&k).unwrap();
        verify_rejection(&base, &p, &r, who, BLOCK.time_ms);
    }
}
#[test]
fn fresh_reviews_extend_the_watch_without_stacking_or_releasing_early() {
    let (mut s, p, mut r, who) = fixture();
    let now = BLOCK.time_ms;
    let first = run(&s, &p, &r, who, now).unwrap();
    s.apply(&first).unwrap();
    r.wake.act = [31; 32];
    r.wake.number += 1;
    r.wake.leaf = [83; 32];
    let top = Abi::tagged("6529.MerkleNode.v1").bytes32(&r.wake.path[0]).bytes32(&r.wake.leaf).hash();
    r.wake.root = Abi::tagged("6529.AI.ChampionRoot.v1").uint(3).bytes32(&top).hash();
    track(&mut s, &ID, &r.wake.act, RUN, WATCHER, KIND, r.wake.posted - 1).unwrap();
    pin(&mut s, &p, &r);
    let next = chosen(&p.network_id, &r.wake, &r.pool, &MIX, &RUN, &WATCHER).unwrap().account[0];
    let extra = run(&s, &p, &r, next, now + DAY).unwrap();
    assert!(!extra.contains_key(&KeyBuilder::new(BAR).b32(&RUN).build()));
    s.apply(&extra).unwrap();
    assert_eq!(audit_limits(&s, &ID, now + 30 * DAY, 500, 51).unwrap(), (1000, 25));
    assert_eq!(audit_limits(&s, &ID, now + 31 * DAY, 500, 51).unwrap(), (500, 51));
    assert!(paused(&s, &ID, KIND, now + 7 * DAY).unwrap());
    assert!(audit_first(&s, &ID, KIND, now + 8 * DAY).unwrap());
}
