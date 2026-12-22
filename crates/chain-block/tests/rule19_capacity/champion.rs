use super::*;
use chain_exec::handlers::champion_lifecycle::current;
use chain_tx::{
    champion_lifecycle as ch,
    champions::{consent_digest, ChampionCreate},
    codes,
    schema::Value::{self, Bool, Struct, Uint},
};

fn charter(id: B32, kind: u8) -> (Op, Op, B32) {
    let cap = 50 * ONE;
    let rules = ch::Charter {
        document: [3; 32],
        constitution: [4; 32],
        kind,
        mutable: true,
        post_limit: 10,
        per_act: ONE,
        per_day: 5 * ONE,
        recipient: [42; 32],
        dissolve_at: T0 + 7 * SLOT_MS,
        destination: [43; 32],
        elector: [44; 32],
    };
    let charter_hash = rules.commitment();
    let digest = consent_digest(&NID, &id, &[40; 32], &charter_hash, cap).unwrap();
    let create = Op::ChampionCreate(ChampionCreate {
        champion: id,
        charter_hash,
        daily_out_cap: cap,
        consent: w(41).sign(&digest).to_vec(),
    });
    let reveal = Op::from_value(
        ch::CHARTER,
        &Struct(vec![
            Value::b32(&id),
            Uint(0),
            Value::b32(&rules.document),
            Value::b32(&rules.constitution),
            Uint(rules.kind.into()),
            Bool(rules.mutable),
            Uint(rules.post_limit.into()),
            Uint(rules.per_act),
            Uint(rules.per_day),
            Value::b32(&rules.recipient),
            Uint(rules.dissolve_at.into()),
            Value::b32(&rules.destination),
            Value::b32(&rules.elector),
        ]),
    )
    .unwrap();
    (create, reveal, charter_hash)
}
#[test]
fn signed_charter_resignation_and_timelock_replay() {
    let mut c = devnet::setup();
    let mut peer = devnet::setup();
    let (first, _) = open(&mut c);
    peer.apply(&first);
    let id = [41; 32];
    let (create, reveal, charter_hash) = charter(id, 1);
    let change = |code, version| Op::from_value(code, &Struct(vec![Value::b32(&id), Uint(version)])).unwrap();
    let txs = vec![
        signed_at(40, [40; 32], create, 6, 0, 500_000).0,
        signed_at(40, [40; 32], reveal, 6, 1, 500_000).0,
        signed_at(40, [40; 32], change(ch::RESIGN, 1), 6, 2, 500_000).0,
        signed_at(40, [40; 32], change(ch::RESIGN, 2), 6, 3, 500_000).0,
        signed_at(43, [43; 32], change(ch::DISSOLVE, 2), 6, 0, 500_000).0,
        signed_at(
            40,
            [40; 32],
            Op::ChampionRelease(chain_tx::champion_keys::ChampionRelease { champion: id }),
            6,
            4,
            500_000,
        )
        .0,
    ];
    let b = c.build(6, Body { txs, ..Body::default() });
    let a = c.apply(&b);
    assert_eq!(
        a.results.iter().map(|r| r.code).collect::<Vec<_>>(),
        [0, 0, 0, codes::NOT_FOUNDER, 0x3105, codes::NOT_FOUNDER]
    );
    assert_eq!(peer.apply(&b).results, a.results);
    assert_eq!(peer.state.roots(), c.state.roots());
    let life = current(&c.state, &id).unwrap();
    assert!(life.resigned && !life.dissolved);
    assert_eq!(life.version, 2);
    assert_eq!(life.charter, charter_hash);
    let tx = signed_at(43, [43; 32], change(ch::DISSOLVE, 2), 7, 1, 500_000).0;
    let b = c.build(7, Body { txs: vec![tx], ..Body::default() });
    let a = c.apply(&b);
    assert_eq!(a.results[0].code, 0);
    assert_eq!(peer.apply(&b).results, a.results);
    assert_eq!(peer.state.roots(), c.state.roots());
    let life = current(&c.state, &id).unwrap();
    assert!(life.resigned && life.dissolved);
    assert_eq!(life.version, 3);
    assert_eq!(typed::get::<typed::Champion, _>(&c.state, &keys::champion(&id)).unwrap().paused, 1);
}

#[test]
fn signed_executive_mandate_requires_a_closed_vote() {
    use chain_exec::handlers::champion_lifecycle::active_mandate;
    use chain_tx::{champion_governance::VOTE, champions::DAY_MS};
    let mut c = devnet::setup();
    let mut peer = devnet::setup();
    let (first, _) = open(&mut c);
    peer.apply(&first);
    let id = [41; 32];
    let (create, reveal, _) = charter(id, 4);
    let now = T0 + 6 * SLOT_MS;
    let round = now / DAY_MS;
    let m = ch::Mandate { sequence: 1, recipient: [42; 32], per_act: ONE, per_day: 2 * ONE, expires: now + 5 * DAY_MS };
    let grant = |settle| {
        Op::from_value(
            ch::MANDATE,
            &Struct(vec![
                Value::b32(&id),
                Uint(1),
                Bool(settle),
                Uint(round.into()),
                Uint(1),
                Value::b32(&m.recipient),
                Uint(m.per_act),
                Uint(m.per_day),
                Uint(m.expires.into()),
            ]),
        )
        .unwrap()
    };
    let digest = ch::Proposal::Mandate(m.clone()).digest(&NID, &id, 1, round);
    let vote = Op::from_value(VOTE, &Struct(vec![Value::b32(&digest), Uint(1)])).unwrap();
    let txs = vec![
        signed_at(40, [40; 32], create, 6, 0, 500_000).0,
        signed_at(40, [40; 32], reveal, 6, 1, 500_000).0,
        signed_at(40, [40; 32], grant(false), 6, 2, 500_000).0,
        signed_at(44, [44; 32], vote, 6, 0, 500_000).0,
        signed_at(40, [40; 32], grant(true), 6, 3, 500_000).0,
    ];
    let b = c.build(6, Body { txs, ..Body::default() });
    let a = c.apply(&b);
    assert_eq!(a.results.iter().map(|r| r.code).collect::<Vec<_>>(), [0, 0, 0, 0, 0x311d]);
    assert_eq!(peer.apply(&b).results, a.results);
    assert_eq!(peer.state.roots(), c.state.roots());
    assert_eq!(active_mandate(&c.state, &id, now).unwrap(), None);
    let next = 6 + DAY_MS / SLOT_MS;
    let txs = (4..6).map(|nonce| signed_at(40, [40; 32], grant(true), next, nonce, 500_000).0).collect();
    let b = c.build(next, Body { txs, ..Body::default() });
    let a = c.apply(&b);
    assert_eq!(a.results.iter().map(|r| r.code).collect::<Vec<_>>(), [0, 0x311d]);
    assert_eq!(peer.apply(&b).results, a.results);
    assert_eq!(peer.state.roots(), c.state.roots());
    assert_eq!(active_mandate(&c.state, &id, now + DAY_MS).unwrap(), Some(m.clone()));
    assert_eq!(active_mandate(&c.state, &id, m.expires).unwrap(), None);
}

fn release_and_grant(id: B32) -> (chain_tx::testing::SessionKey, Vec<Vec<u8>>) {
    use chain_tx::{
        champion_keys::ChampionRelease,
        ops::{CapabilityGrant, GRANTEE_KEY},
        testing::SessionKey,
    };
    let (create, reveal, _) = charter(id, 1);
    let release = Op::ChampionRelease(ChampionRelease { champion: id });
    let session = SessionKey::from_seed(b"test champion grant");
    let key = session.key_id();
    let grant = Op::CapabilityGrant(CapabilityGrant {
        grantee_kind: GRANTEE_KEY,
        grantee: key,
        grantee_key_type: 2,
        grantee_public_key: session.public_key().to_vec(),
        ops: vec![ch::ACT],
        flags: 0,
        scopes: vec![],
        budgets: vec![chain_tx::ops::BudgetLimit {
            kind: chain_tx::ops::budget::FEE,
            asset_id: asset_fake6529(),
            limit: 40 * ONE,
        }],
        not_before: 0,
        expires_at: T0 + 20 * SLOT_MS,
        accept_mode: 1,
    });
    let txs = vec![
        signed_at(40, [40; 32], create, 6, 0, 500_000).0,
        signed_at(40, [40; 32], reveal, 6, 1, 500_000).0,
        signed_at(40, [40; 32], grant.clone(), 6, 2, 500_000).0,
        signed_at(41, id, grant.clone(), 6, 0, 500_000).0,
        signed_at(40, [40; 32], release, 6, 3, 500_000).0,
        signed_at(41, id, grant, 6, 1, 500_000).0,
    ];
    (session, txs)
}
#[test]
fn signed_act_grant_belongs_only_to_the_released_champion() {
    let mut c = devnet::setup();
    let mut peer = devnet::setup();
    let (first, _) = open(&mut c);
    peer.apply(&first);
    let id = [41; 32];
    let (session, txs) = release_and_grant(id);
    let key = session.key_id();
    let b = c.build(6, Body { txs, ..Body::default() });
    let a = c.apply(&b);
    assert_eq!(
        a.results.iter().map(|r| r.code).collect::<Vec<_>>(),
        [0, 0, codes::OP_NOT_GRANTED, codes::OP_NOT_GRANTED, 0, 0]
    );
    assert_eq!(peer.apply(&b).results, a.results);
    assert_eq!(peer.state.roots(), c.state.roots());
    let term = typed::get::<typed::ChampionTermKey, _>(&c.state, &keys::champion_term_key(&id, 0)).unwrap();
    assert_eq!(term.key_id, key);
    let cap = typed::get::<typed::Capability, _>(&c.state, &keys::capability(&term.grant_id)).unwrap();
    assert_eq!(cap.ops, [ch::ACT]);
    assert_eq!(cap.grantor, id);
    assert_eq!(cap.grantee, key);
    // A signed grant in the old currency cannot pay for a session after the switch.
    let left = |asset| chain_exec::fees::fee_budget_left(&c.state, &term.grant_id, &asset).unwrap();
    assert_eq!(left(asset_fake6529()), 40 * ONE);
    assert_eq!(left(chain_tx::ids::asset_6529()), 0);
}

// One key per validator account. Each committee seat votes independently.
fn committee_chain() -> Chain {
    use chain_block::anchor::{self, GenesisFiles};
    use chain_tx::{
        consensus::{registry_domain, GenesisAccount, RosterFile, ROSTER_AUTHORIZATIONS},
        schedule::encode_schedule_file,
    };
    let schedule = devnet::setup().sched;
    let bytes = encode_schedule_file(&schedule.entries()[..1]).unwrap();
    let mut accounts: Vec<_> = (0..6u8)
        .map(|i| GenesisAccount {
            auth: authorization(&validator(i), 1, &[[16 + i; 48]]),
            weight: 100 + 10 * u64::from(i),
        })
        .collect();
    accounts.sort_by_key(|a| a.auth.wallet);
    let roster = RosterFile { version: ROSTER_AUTHORIZATIONS, tdh_day: N0 - 1, accounts }.encode().unwrap();
    let files = GenesisFiles { reservations: None, roster: &roster, schedule: &bytes };
    let anchor = anchor::build(&NID, &registry_domain(), &files, &Keyed).unwrap();
    let mut c = Chain::anchored(schedule, anchor);
    let s = &mut c.state;
    typed::put(
        s,
        &keys::identity_import(),
        &typed::IdentityImport { file_hash: [1; 32], count: 7, next: 7, start_ms: 0, done_height: 1 },
    )
    .unwrap();
    for n in (40u8..=46).chain(50..=55) {
        let id = [n; 32];
        let wallet = if n >= 50 { validator(n - 50) } else { w(n) };
        let addr = wallet.address();
        let word = address_word(&addr);
        money::credit(s, HolderKind::Address, &word, &asset_fake6529(), 1_000 * ONE).unwrap();
        if n >= 50 {
            continue;
        }
        typed::put(
            s,
            &keys::principal(&id),
            &typed::Principal {
                kind: typed::Principal::PERSON,
                status: typed::Principal::ACTIVE,
                anchor: addr,
                wallets: 1,
                ..Default::default()
            },
        )
        .unwrap();
        typed::put(
            s,
            &keys::address_binding(&addr),
            &typed::AddressBinding { principal_id: id, via: 7, index: 0, ..Default::default() },
        )
        .unwrap();
        typed::put(s, &keys::bound_at(&id, 0), &typed::BoundAt { address: addr }).unwrap();
    }
    c
}

// Providers are established by signed wallet transactions. A service key
// carries its own proof of possession, and is usable two hours later.
fn enroll_providers(c: &mut Chain, peer: &mut Chain) {
    use chain_tx::{
        ai_ops::{self as ai, ProviderRegister, ServingGrant, ServingGrantOwn},
        testing::SessionKey,
    };
    let mut txs = Vec::new();
    let at = T0 + 5 * SLOT_MS;
    for n in 43..=46 {
        let account = w(n).address();
        let register = Op::ProviderRegister(ProviderRegister {
            offers: ai::offer::VM,
            classes: 0,
            doc_cid: vec![],
            doc_hash: ZERO32,
            contact: vec![[&[0xbd, 0x03][..], &[n; 32], &[0, 0, 3, 0x11, 0xb1]].concat()],
        });
        let service = SessionKey::from_seed(&[n; 32]);
        let pk = service.public_key();
        let post_before = at + 3_600_000;
        let grant = Op::ServingGrant(ServingGrant::Own(ServingGrantOwn {
            account,
            auth_version: 1,
            keys: vec![pk],
            key_count: 1,
            key_proofs: vec![service.sign(&ai::pop_digest(&NID, &pk, &account)).to_vec()],
            post_before,
            post_before_seconds: ai::secs(post_before),
        }));
        let bond = Op::from_value(0x1006, &Struct(vec![Uint(ONE)])).unwrap();
        for (nonce, op) in [register, grant, bond].into_iter().enumerate() {
            txs.push(signed_at(n, ZERO32, op, 5, nonce as u64, 900_000).0);
        }
    }
    let b = c.build(5, Body { txs, ..Body::default() });
    let a = c.apply(&b);
    assert_eq!(a.results.iter().map(|r| r.code).collect::<Vec<_>>(), [0; 12]);
    assert_eq!(peer.apply(&b).results, a.results);
    assert_eq!(peer.state.roots(), c.state.roots());
    for n in 43..=46 {
        let provider = word(n);
        let service = typed::get::<typed::ServingKey, _>(&c.state, &keys::serving_key(&provider, 0)).unwrap();
        assert_eq!(service.public_key, SessionKey::from_seed(&[n; 32]).public_key());
        assert_eq!(service.active_from, at + 2 * 3_600_000);
        assert_eq!(service.retired_at, 0);
        assert_eq!(money::balance(&c.state, HolderKind::Bond, &provider, &asset_fake6529()).unwrap(), ONE);
    }
}
fn release_to_committee() -> (Chain, Chain, B32, chain_tx::testing::SessionKey, u64) {
    // The genesis wallets establish their validator identities in the first preview block.
    let mut c = committee_chain();
    let mut peer = committee_chain();
    let wallets: Vec<_> = (0..6).map(|n| validator(n).address()).collect();
    let day = tdh_day_with(&mut c, N0, tdh_lists_of(&wallets, 90_000));
    tdh_day_with(&mut peer, N0, tdh_lists_of(&wallets, 90_000));
    let initial = c.build(1, Body { system: vec![day.system_item()], ..Body::default() });
    c.apply(&initial);
    peer.apply(&initial);
    let txs = (0..6)
        .map(|n| {
            validator_tx(
                n,
                ZERO32,
                Op::IdentityCreate(chain_tx::ops::IdentityCreate {
                    legacy_id: [0; 16],
                    handle: String::new(),
                    profile_doc_cid: vec![],
                }),
                4,
            )
        })
        .collect();
    let first = c.build(4, Body { txs, ..Body::default() });
    assert_eq!(c.apply(&first).results.iter().map(|r| r.code).collect::<Vec<_>>(), [0; 6]);
    peer.apply(&first);
    enroll_providers(&mut c, &mut peer);
    let id = [41; 32];
    let (session, mut txs) = release_and_grant(id);
    let key = session.key_id();
    let store = Op::StoreRootSet(chain_tx::champions::StoreRootSet {
        store: 0,
        flags: 0,
        version: 1,
        cid: [&[1, 85, 18, 32][..], &[9; 32]].concat(),
        size_bytes: 30,
    });
    txs.push(signed_at(41, id, store, 6, 2, 500_000).0);
    for who in 43..=46 {
        for (seq, role) in [ch::RUNNER, ch::WATCHER].into_iter().enumerate() {
            let op = Op::from_value(role, &Struct(vec![Value::b32(&id), Uint(0), Bool(true)])).unwrap();
            txs.push(signed_at(who, [who; 32], op, 6, seq as u64, 500_000).0);
        }
    }
    let b = c.build(6, Body { txs, ..Body::default() });
    let a = c.apply(&b);
    assert_eq!(peer.apply(&b).results, a.results);
    assert_eq!(peer.state.roots(), c.state.roots());
    assert_eq!(
        a.results.iter().map(|r| r.code).collect::<Vec<_>>(),
        [0, 0, codes::OP_NOT_GRANTED, codes::OP_NOT_GRANTED, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    );
    let now = T0 + 8 * SLOT_MS;
    let epoch = now / chain_tx::champions::DAY_MS;
    let attest = Op::from_value(
        chain_tx::champion_governance::RESHARE,
        &Struct(vec![Value::b32(&id), Uint(0), Uint(1), Uint(epoch.into()), Value::b32(&key), Value::b32(&[99; 32])]),
    )
    .unwrap();
    // Four of the six active validator owners approve the same term commitment.
    let txs = (0..4)
        .map(|n| {
            let voter = money::bound_to(&c.state, &validator(n).address()).unwrap().unwrap();
            validator_tx(n, voter, attest.clone(), 8)
        })
        .collect();
    let b = c.build(8, Body { txs, ..Body::default() });
    let a = c.apply(&b);
    assert_eq!(a.results.iter().map(|r| r.code).collect::<Vec<_>>(), [0; 4]);
    assert_eq!(peer.apply(&b).results, a.results);
    assert_eq!(peer.state.roots(), c.state.roots());
    (c, peer, id, session, epoch)
}

#[test]
fn signed_committee_payment() {
    use chain_exec::handlers::champion_lifecycle::{draw, latest_wake, memory};
    use chain_tx::testing::SessionKey;
    let (mut c, mut peer, id, session, epoch) = release_to_committee();
    let key = session.key_id();
    let now = T0 + 9 * SLOT_MS;
    let runner = draw(&c.state, &id, ch::RUNNER, epoch, &ZERO32).unwrap();
    let auditor = draw(&c.state, &id, ch::WATCHER, epoch, &runner).unwrap();
    let act = ch::Act {
        wake: epoch,
        index: 0,
        kind: 1,
        recipient: [42; 32],
        amount: ONE,
        leaf: memory(&c.state, &id).unwrap(),
        runner,
        auditor,
        expires: now + 60_000,
        mandate: 0,
    };
    let digest = act.digest(&NID, &asset_fake6529(), &id, 1);
    let signature = |who: B32| Value::Bytes(SessionKey::from_seed(&who).sign(&digest).to_vec());
    let body = Struct(vec![
        Value::b32(&id),
        Uint(1),
        Uint(epoch.into()),
        Uint(0),
        Uint(1),
        Value::b32(&act.recipient),
        Uint(act.amount),
        Value::b32(&act.leaf),
        Value::b32(&runner),
        Value::b32(&auditor),
        Uint(act.expires.into()),
        Uint(0),
        Uint(0),
        Uint(0),
        signature(runner),
        signature(auditor),
    ]);
    let term = typed::get::<typed::ChampionTermKey, _>(&c.state, &keys::champion_term_key(&id, 0)).unwrap();
    let txs = (0..3)
        .map(|nonce| {
            let mut proof = body.clone();
            if nonce == 0 {
                let Struct(fields) = &mut proof else { unreachable!() };
                // The runner cannot stand in for a second, independent verdict.
                fields[15] = signature(runner);
            }
            let header = TxHeader {
                rule_version: 19,
                principal: id,
                key_type: 2,
                key_id: key,
                auth_ref: term.grant_id,
                nonce,
                not_before: now,
                expires_at: act.expires,
                fee_mode: 3,
                max_fee: 10 * ONE,
                max_work: 4_000_000,
                tip_per_ru: 0,
                ..TxHeader::default()
            };
            let mut tx =
                SignedTx { network_id: NID, header, op_type: ch::ACT, op_version: 1, body: proof, signatures: vec![] };
            let hash = tx.tx_id().unwrap();
            tx.signatures.push(session.entry(&hash));
            tx.encode().unwrap()
        })
        .collect();
    let amount =
        |chain: &Chain| money::balance(&chain.state, HolderKind::Address, &word(42), &asset_fake6529()).unwrap();
    let old = amount(&c);
    let before = money::balance(&c.state, HolderKind::Address, &word(41), &asset_fake6529()).unwrap();
    let export = devnet::export::Export::champion(&c, &session.public_key());
    let b = c.build(9, Body { txs, ..Body::default() });
    let a = c.apply(&b);
    assert_eq!(a.results.iter().map(|r| r.code).collect::<Vec<_>>(), [0x3112, 0, 0x3118]);
    assert_eq!(amount(&c), old + ONE);
    let fees: u128 = a.results.iter().map(|r| r.fee_paid).sum();
    if let Some(export) = export {
        export.save(&c, &b, &a);
    }
    let after = money::balance(&c.state, HolderKind::Address, &word(41), &asset_fake6529()).unwrap();
    assert_eq!(before - after, ONE + fees);
    assert_eq!(latest_wake(&c.state, &id).unwrap().unwrap().digest, digest);
    assert_eq!(peer.apply(&b).results, a.results);
    assert_eq!(peer.state.roots(), c.state.roots());
}
fn validator_tx(n: u8, principal: B32, op: Op, slot: u64) -> Vec<u8> {
    let wallet = validator(n);
    let at = T0 + slot * SLOT_MS;
    let header = TxHeader {
        rule_version: 19,
        principal,
        key_type: 1,
        key_id: wallet.key_id(),
        not_before: at,
        expires_at: at + 60_000,
        fee_mode: 3,
        max_fee: 10 * ONE,
        max_work: 3_000_000,
        tip_per_ru: 1_000_000_000,
        ..TxHeader::default()
    };
    let mut t = SignedTx {
        network_id: NID,
        header,
        op_type: op.code(),
        op_version: op.version(),
        body: op.to_value(),
        signatures: vec![],
    };
    let hash = t.tx_id().unwrap();
    t.signatures.push(wallet.entry(&hash));
    t.encode().unwrap()
}

#[test]
fn signed_constitution_vote_binds_the_document_and_executor_starts_next_day() {
    use chain_exec::handlers::champion_lifecycle::active_role;
    use chain_tx::{champion_governance::VOTE, champions::DAY_MS};
    let mut c = devnet::setup();
    let mut peer = devnet::setup();
    let (first, _) = open(&mut c);
    peer.apply(&first);
    let id = [41; 32];
    let (create, reveal, initial) = charter(id, 4);
    let now = T0 + 6 * SLOT_MS;
    let round = now / DAY_MS;

    let doc = [9; 32];
    let propose = |settle, next| {
        Op::from_value(
            ch::CONSTITUTION,
            &Struct(vec![Value::b32(&id), Uint(1), Bool(settle), Uint(round.into()), Value::b32(&next)]),
        )
        .unwrap()
    };
    let digest = ch::Proposal::Constitution(doc).digest(&NID, &id, 1, round);
    let vote = Op::from_value(VOTE, &Struct(vec![Value::b32(&digest), Uint(1)])).unwrap();
    let role =
        |version, on| Op::from_value(ch::EXECUTOR, &Struct(vec![Value::b32(&id), Uint(version), Bool(on)])).unwrap();
    let txs = vec![
        signed_at(40, [40; 32], create, 6, 0, 500_000).0,
        signed_at(40, [40; 32], reveal, 6, 1, 500_000).0,
        signed_at(40, [40; 32], propose(false, doc), 6, 2, 500_000).0,
        signed_at(44, [44; 32], vote, 6, 0, 500_000).0,
        signed_at(45, [45; 32], role(0, true), 6, 0, 500_000).0,
    ];
    let b = c.build(6, Body { txs, ..Body::default() });
    let a = c.apply(&b);
    assert_eq!(a.results.iter().map(|r| r.code).collect::<Vec<_>>(), [0; 5]);
    assert_eq!(peer.apply(&b).results, a.results);
    assert_eq!(peer.state.roots(), c.state.roots());
    assert!(!active_role(&c.state, &id, &[45; 32], ch::EXECUTOR, round).unwrap());
    assert_eq!(current(&c.state, &id).unwrap().charter, initial);
    let next = 6 + DAY_MS / SLOT_MS;
    let txs = vec![
        signed_at(40, [40; 32], propose(true, [8; 32]), next, 3, 500_000).0,
        signed_at(40, [40; 32], propose(true, doc), next, 4, 500_000).0,
        signed_at(45, [45; 32], role(1, false), next, 1, 500_000).0,
    ];
    let b = c.build(next, Body { txs, ..Body::default() });
    let a = c.apply(&b);
    assert_eq!(a.results.iter().map(|r| r.code).collect::<Vec<_>>(), [0x3107, 0, 0]);
    assert_eq!(peer.apply(&b).results, a.results);
    assert_eq!(peer.state.roots(), c.state.roots());
    let life = current(&c.state, &id).unwrap();
    assert_eq!(life.version, 2);
    assert_eq!(life.constitution, doc);
    assert_ne!(life.charter, initial);
    assert!(active_role(&c.state, &id, &[45; 32], ch::EXECUTOR, round + 1).unwrap());
    assert!(!active_role(&c.state, &id, &[45; 32], ch::EXECUTOR, round + 2).unwrap());
}

#[path = "champion/cross_replay.rs"]
mod cross_replay;
