//! Synthetic signatures validate test observations only. No external input or dispatch.
use super::*;
use crate::typed::TdhDay;
use ::keys::bls::{PublicKey, Signature, SIG_DST};
use blst::min_pk::SecretKey;
use chain_tx::waves_file::MAIN_OUT;
use sha2::{Digest, Sha256};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Purpose {
    Lab,
    Schedule,
    OriginalImport,
    Controller,
    RequestedAppend,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Cut {
    roots: Roots,
    cursors: B32,
    numbers: [u64; 3],
    voter: u32,
    wallets: B32,
    changes: B32,
}
fn cut(s: &State, day: u32) -> Check<Cut> {
    let mut bytes = Vec::new();
    for old in [cursor(s)?.ok_or_else(hold)?, ids::cursor(s)?.ok_or_else(hold)?] {
        bytes.extend_from_slice(&old.file_hash);
        for x in [old.start_ms, old.done_height, old.next, old.count] {
            bytes.extend_from_slice(&x.to_be_bytes());
        }
    }
    let t: TdhDay = typed::get_present(s, &keys::tdh_day(day), "day absent")?;
    let leaves: Vec<_> = (4..=5u8)
        .map(|ix| crate::tdh::TdhLeaf {
            wallet: wallet(ix),
            cid: [0xc0 + ix; 32],
            identity_tdh: 1000,
            wallet_tdh: 1000,
            wallet_count: 1,
        })
        .collect();
    require(
        t.wallet_count == 2
            && t.wallet_root == crate::tdh::wallet_root(&leaves)
            && t.changes_count == 0
            && t.changes_root == crate::tdh::changes_root(&[]),
    )?;
    let mut numbers = [0; 3];
    for (n, kind) in numbers.iter_mut().zip(COUNTERS) {
        *n = read_counter(s, kind)?.max(1);
    }
    Ok(Cut {
        roots: s.roots(),
        cursors: keccak256(&bytes),
        numbers,
        voter: prefix(s, day)?.voters,
        wallets: t.wallet_root,
        changes: t.changes_root,
    })
}
#[derive(Clone)]
struct Intent {
    pre: Cut,
    post: Cut,
    network: B32,
    stamp: B32,
    a: Review,
}
impl Intent {
    fn digest(&self) -> B32 {
        let mut bytes = b"6529.TEST-ONLY.Wave.Append.Observation.v2\0".to_vec();
        let r = &self.a;
        for word in [self.network, self.stamp, r.source, r.prior_file, r.fence, r.archive, r.before.0, r.before.1] {
            bytes.extend_from_slice(&word);
        }
        bytes.extend_from_slice(&[r.mode, u8::from(r.approved)]);
        for uuid in [r.wave, r.decision, r.controller] {
            bytes.extend_from_slice(&uuid);
        }
        for role in r.source_roles.iter().chain(&r.target_roles) {
            bytes.extend_from_slice(role);
        }
        for n in [r.freeze_ms, r.height, u64::from(r.day)] {
            bytes.extend_from_slice(&n.to_be_bytes());
        }
        for c in [self.pre, self.post] {
            for word in [c.roots.0, c.roots.1, c.cursors, c.wallets, c.changes] {
                bytes.extend_from_slice(&word);
            }
            for n in c.numbers {
                bytes.extend_from_slice(&n.to_be_bytes());
            }
            bytes.extend_from_slice(&c.voter.to_be_bytes());
        }
        keccak256(&bytes)
    }
}
struct Vector {
    body: Vec<u8>,
    manifest: Vec<u8>,
    pin: B32,
}
fn fixture(mode: u8) -> Vector {
    let data = match mode {
        MAIN_LIVE => include_str!("live.hex"),
        MAIN_OUT => include_str!("out.hex"),
        _ => panic!("unknown fixture"),
    };
    let mut lines = data.lines();
    let body = unhex(lines.next().unwrap()).unwrap();
    let manifest = unhex(lines.next().unwrap()).unwrap();
    let pin = unhex32(lines.next().unwrap()).unwrap();
    assert!(lines.next().is_none());
    Vector { body, manifest, pin }
}
fn observed(v: &Vector, ids: &IdentitiesPlan, mode: u8) -> Check<WavesFile> {
    let f = WavesFile::decode(&v.body).map_err(|_| hold())?;
    require(f.encode() == v.body && f.header.main_stage == mode && f.header.identities_file_hash == ids.file_hash())?;
    let mut head = b"WAVE-TEST-ONLY/producer/v2\0".to_vec();
    head.push(mode);
    head.extend_from_slice(&ids.file_hash());
    head.extend_from_slice(&f.header.exporter_revision);
    head.extend_from_slice(&keccak256(&v.body));
    let digest: B32 = Sha256::digest(&v.manifest).into();
    require(v.pin == digest && v.pin == fixture(mode).pin && v.manifest.starts_with(&head))?;
    let tail = &v.manifest[head.len()..];
    require(tail.len() == 19 * 32)?;
    let chunks: Vec<B32> = tail.chunks_exact(32).map(|x| x.try_into().unwrap()).collect();
    require(
        !chunks.contains(&ZERO32)
            && chunks[5] == f.header.drop_archive_root
            && chunks[6] == f.header.docs_root
            && chunks[7..13] == chunks[13..19]
            && chunks[7..13].iter().collect::<BTreeSet<_>>().len() == 6,
    )?;
    Ok(f)
}
fn preview(s: &State, ids: &IdentitiesPlan, v: &Vector, mode: u8) -> Check<Intent> {
    let f = observed(v, ids, mode)?;
    let mut a = review(s, &f, 600);
    a.mode = mode;
    let tail = &v.manifest[v.manifest.len() - 384..];
    for (role, bytes) in a.source_roles.iter_mut().chain(&mut a.target_roles).zip(tail.chunks_exact(32)) {
        role.copy_from_slice(bytes);
    }
    a.fence = keccak256(b"simulated-site-freeze/v2");
    let pre = cut(s, a.day)?;
    let mut fork = s.fork();
    let p = trial(&fork, &f, ids, &a)?;
    let roots = p.roots();
    accept(&mut fork, p, roots)?;
    let post = cut(&fork, a.day)?;
    require(
        post.cursors == pre.cursors
            && post.wallets == pre.wallets
            && post.changes == pre.changes
            && post.voter == increment(pre.voter, 2)?
            && post.numbers == [pre.numbers[0] + 1, pre.numbers[1] + 1, pre.numbers[2] + 3],
    )?;
    Ok(Intent { pre, post, network: keccak256(b"offline-fixture-only"), stamp: v.pin, a })
}
fn laboratory_key(tag: u8) -> SecretKey {
    let mut seed = b"PUBLIC UNIT TEST INPUT / NEVER A VALIDATOR".to_vec();
    seed.push(tag);
    SecretKey::key_gen(&seed, &[]).unwrap()
}
fn proof(i: &Intent, tag: u8) -> [u8; 96] {
    laboratory_key(tag).sign(&i.digest(), SIG_DST, &[]).to_bytes()
}
fn evidence(purpose: Purpose, i: &Intent, sig: &[u8; 96]) -> Check<()> {
    // Reuse the project's signature decoder and verifier. There is no
    // registered append role, including for holders of a valid test signature.
    require(purpose == Purpose::Lab)?;
    let pk = PublicKey::from_bytes(&laboratory_key(0).sk_to_pk().to_bytes()).map_err(|_| hold())?;
    let parsed = Signature::from_bytes(sig).map_err(|_| hold())?;
    require(pk.verify(&i.digest(), &parsed))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Log {
    Empty,
    Pending(B32),
    Consumed(B32),
}
#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Applied,
    Recovered,
    Repeat,
}
fn finish(
    s: &mut State,
    ids: &IdentitiesPlan,
    v: &Vector,
    i: &Intent,
    sig: &[u8; 96],
    log: &mut Log,
    interrupt: bool,
) -> Check<Outcome> {
    evidence(Purpose::Lab, i, sig)?;
    let hash = i.digest();
    require(
        i.stamp == v.pin
            && i.network == keccak256(b"offline-fixture-only")
            && i.a.height == 600
            && i.a.day == META_DAY
            && matches!(i.a.mode, MAIN_LIVE | MAIN_OUT),
    )?;
    observed(v, ids, i.a.mode)?;
    let here = cut(s, i.a.day)?;
    match *log {
        Log::Consumed(h) => {
            require(h == hash && here == i.post)?;
            return Ok(Outcome::Repeat);
        }
        Log::Pending(h) => {
            require(h == hash)?;
            if here == i.post {
                *log = Log::Consumed(h);
                return Ok(Outcome::Recovered);
            }
        }
        Log::Empty => {}
    }
    require(here == i.pre && preview(s, ids, v, i.a.mode)?.digest() == hash)?;
    let p = stage(s, &v.body, ids, &i.a, 600, |_| true)?;
    require(p.roots() == i.post.roots)?;
    *log = Log::Pending(hash);
    accept(s, p, i.post.roots)?;
    // Test model of process loss immediately after publishing the post-state.
    if interrupt {
        return Err(hold());
    }
    *log = Log::Consumed(hash);
    Ok(Outcome::Applied)
}

fn rehearsal(mode: u8) {
    let ids = identities_plan();
    let (mut s, _) = seeded_as(&ids, MAIN_OUT);
    let v = fixture(mode);
    let i = preview(&s, &ids, &v, mode).unwrap();
    let sig = proof(&i, 0);
    oldvote(&s);
    let mut fork = s.fork();
    let mut log = Log::Empty;
    assert_eq!(finish(&mut s, &ids, &v, &i, &sig, &mut log, false).unwrap(), Outcome::Applied);
    oldvote(&s);
    assert_eq!(cut(&s, META_DAY).unwrap(), i.post);
    assert_eq!(finish(&mut s, &ids, &v, &i, &sig, &mut log, false).unwrap(), Outcome::Repeat);
    assert!(finish(&mut fork, &ids, &v, &i, &sig, &mut log, false).is_err());
    let mut log = Log::Pending(i.digest());
    assert!(finish(&mut fork, &ids, &v, &i, &sig, &mut log, true).is_err());
    assert!(log == Log::Pending(i.digest()));
    assert_eq!(finish(&mut fork, &ids, &v, &i, &sig, &mut log, false).unwrap(), Outcome::Recovered);
    assert_eq!(fork.roots(), s.roots());
    assert!(finish(&mut s, &ids, &v, &i, &sig, &mut Log::Empty, false).is_err());
    oldvote(&fork);
}
#[test]
fn python_main_continuity() {
    rehearsal(MAIN_LIVE);
}
#[test]
fn python_ordinary_tdh() {
    rehearsal(MAIN_OUT);
}
#[test]
fn reject_scope_and_replay() {
    let ids = identities_plan();
    let (mut s, _) = seeded_as(&ids, MAIN_OUT);
    let mut v = fixture(MAIN_LIVE);
    let mut drift = s.fork();
    let mut day: TdhDay = typed::get_present(&drift, &keys::tdh_day(META_DAY), "missing").unwrap();
    day.wallet_root[0] ^= 1;
    typed::put(&mut drift, &keys::tdh_day(META_DAY), &day).unwrap();
    assert!(preview(&drift, &ids, &v, MAIN_LIVE).is_err());
    let i = preview(&s, &ids, &v, MAIN_LIVE).unwrap();
    let sig = proof(&i, 0);
    for purpose in [Purpose::Schedule, Purpose::Controller, Purpose::OriginalImport, Purpose::RequestedAppend] {
        assert!(evidence(purpose, &i, &sig).is_err());
    }
    for bad in [proof(&i, 1), [0; 96]] {
        assert!(evidence(Purpose::Lab, &i, &bad).is_err());
    }
    for n in 0..15 {
        let mut b = i.clone();
        match n {
            0 => b.network[0] ^= 1,
            1 => b.stamp[0] ^= 1,
            2 => b.a.mode = MAIN_OUT,
            3 => b.a.height += 1,
            4 => b.a.day += 1,
            5 => b.a.controller[0] ^= 1,
            6 => b.a.fence[0] ^= 1,
            7 => b.pre.wallets[0] ^= 1,
            8 => b.post.cursors[0] ^= 1,
            9 => b.post.voter += 1,
            10 => b.post.numbers[1] += 1,
            11 => b.post.roots.1[0] ^= 1,
            12 => b.a.wave[0] ^= 1,
            13 => b.a.source_roles.swap(0, 1),
            _ => b.a.archive[0] ^= 1,
        }
        assert!(evidence(Purpose::Lab, &b, &sig).is_err());
        // Even fresh laboratory signatures do not replace an independent preview.
        assert!(finish(&mut s, &ids, &v, &b, &proof(&b, 0), &mut Log::Empty, false).is_err());
    }
    for mut log in [Log::Pending(ZERO32), Log::Consumed(ZERO32)] {
        assert!(finish(&mut s, &ids, &v, &i, &sig, &mut log, false).is_err());
    }
    v.manifest[0] ^= 1;
    assert!(finish(&mut s, &ids, &v, &i, &sig, &mut Log::Empty, false).is_err());
    v.manifest[0] ^= 1;
    v.body[0] ^= 1;
    assert!(finish(&mut s, &ids, &v, &i, &sig, &mut Log::Empty, false).is_err());
    assert_eq!(s.roots(), i.pre.roots);
}

mod transition;
