//! NETWORK proposals across a test-chain currency change. The fee fixture
//! is separately funded after the switch, never by converting test currency.
#![cfg(feature = "test-chain")]
use chain_block::{
    codec::{Block, SEC_TXS},
    copy::match_bytes,
    frame::Invalid,
    testing::*,
};
use chain_exec::{
    handlers::{network::approvals, proposal_actions},
    money, numbers,
    typed::{self, Asset, Decision, EthLine, EthLineOf, Proposal, Proposal2, StoredProposal},
};
use chain_state::keys::{self, HolderKind};
use chain_tx::{
    bridge::{self, kind, status},
    codes::{self, Reject},
    envelope::SignedTx,
    eth_lines::{state, EthLineRole},
    hash::{address_word, hex, keccak256, B32, ZERO32},
    header::TxHeader,
    ids,
    network::{self, ApprovalEntry, NetworkAction, NetworkCreate, ProposalApprove2},
    ops::Op,
    rules::Rules,
    schedule::Entry,
    schema::Value,
    testing::Wallet,
};

const TARGET: B32 = [0x31; 32];
const ONE: u128 = 1_000_000_000_000_000_000;
const SWITCH: u32 = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;

fn fixture(code: u16) -> Chain {
    // Day four's fix includes active keys from both prior epochs.
    let mut c = Chain::new(v5_sched());
    let wallets = (0..6).map(|i| validator(i).address()).collect::<Vec<_>>();
    for day in 0..4 {
        let system = vec![tdh_day_with(&mut c, N0 + day, tdh_lists_of(&wallets, 90000)).system_item()];
        let slot = u64::from(day) * 4 + 1;
        let votes = if day == 3 { vec![c.vote_all(12, c.root)] } else { vec![] };
        c.apply(&c.build(slot, Body { system, votes, ..Body::default() }));
        if day == 2 {
            let votes = vec![c.vote_all(10, c.root)];
            c.apply(&c.build(11, Body { votes, ..Body::default() }));
        }
    }
    for slot in [15, 16] {
        c.apply(&c.build(slot, Body::default()));
    }
    let votes = vec![c.vote(16, 0, c.root)];
    let day = tdh_day_with(&mut c, V5_DAY, tdh_lists_of(&wallets, 100000));
    let system = vec![attest_all(&c, &day, V5_DAY).system_item(), day.system_item()];
    c.apply(&c.build(17, Body { votes, system, ..Body::default() }));
    c.apply(&c.build(18, Body::default()));
    let marker =
        |slot, bps| Entry::new(1, Rules { system_work_bps: bps, ..rules() }.params(), slot, T0 + slot * SLOT_MS);
    let mut initial = logs_clock(Rules::rule19_devnet(NID));
    chain_tx::delivery::set_entry_values(&mut initial);
    bridge::set_entry_values(&mut initial);
    initial.max_line_contracts = 2;
    initial.outbox_value_register = 1;
    initial.outbox_open_register = 2;
    initial.outbox_end_tries = 1;
    initial.version = SWITCH - 1;
    let switched = Rules {
        version: SWITCH,
        min_tx_rule_version: SWITCH,
        issuance_start_day: V5_DAY + 1,
        currency_asset: ids::asset_6529(),
        ..initial.clone()
    };
    c.sched = sched(vec![marker(16, 1700), marker(20, 1800)]).map_rule_sets(|r| match r.system_work_bps {
        1700 => initial.clone(),
        1800 => switched.clone(),
        _ => r.clone(),
    });
    let s = &mut c.state;
    // The old currency's LOCKED line retires at the switch. A successful
    // handover must be for a distinct, surviving ESCROWED asset.
    let escrow = code == 0x1306;
    for index in 1..=5 {
        let account = [index as u8; 20];
        let role = if index <= 3 {
            EthLineRole::CONSUMPTION_REGISTER
        } else if escrow {
            EthLineRole::ASSET_ESCROW
        } else {
            EthLineRole::W6529_GATEWAY
        };
        typed::put(s, &keys::eth_line(index), &EthLine { account, role, state: state::LIVE, ..Default::default() })
            .unwrap();
        typed::put(s, &keys::eth_line_of(&account), &EthLineOf { line: index }).unwrap();
    }
    if matches!(code, 0x1306 | 0x0D05) {
        let mut spec = initial.clone();
        spec.bridge_line_keys[0] = bridge::BridgeLineKey {
            kind: if escrow { kind::ESCROWED } else { kind::LOCKED },
            status: status::ACTIVE,
            decimals: 18,
            remote_token: [7; 20],
            symbol_length: if escrow { 4 } else { 0 },
            symbol: if escrow { *b"wETH\0\0\0\0\0\0\0" } else { [0; 11] },
            cap: 100000,
            min_amount: 5,
        };
        spec.bridge_contracts_keys[0].c = [[4; 20], [0; 20], [0; 20]];
        assert_eq!(chain_exec::bridge::make_line(s, &spec, 1, c.height).unwrap(), Some(0));
        let key = keys::bridge_contract(&address_word(&[4; 20]));
        let mut record = typed::get::<typed::BridgeContract, _>(s, &key).unwrap();
        record.open_register = 2;
        typed::put(s, &key, &record).unwrap();
    }
    if code == 0x0D04 {
        use chain_tx::outbox as ob;
        let now = T0 + 18 * SLOT_MS;
        let fields = ob::EntryFields {
            issuer: network::account(),
            issuer_kind: ob::ISSUER_SYSTEM,
            kind: ob::kind::CALL,
            policy_hash: chain_exec::handlers::network::policy_hash(&initial),
            line: [2; 20],
            data_hash: [7; 32],
            origin: [6; 32],
            notice_sec: 604800,
            expires_at: now / 1000 + 777600,
            ..Default::default()
        };
        chain_exec::outbox::append(
            s,
            &initial,
            &chain_exec::outbox::Append { fields, register_line: 2, hook_ref: ZERO32 },
            now,
        )
        .unwrap();
    }
    typed::put(s, &keys::decision(&TARGET), &Decision { status: 2, ..Default::default() }).unwrap();
    typed::put(
        s,
        &keys::principal(&CHAMPION),
        &typed::Principal {
            flags: chain_tx::champions::PRINCIPAL_CHAMPION,
            kind: 5,
            status: typed::Principal::ACTIVE,
            ..Default::default()
        },
    )
    .unwrap();
    fund(&mut c, &ids::asset_fake6529());
    c
}
const CHAMPION: B32 = [7; 32];
fn payer(c: &Chain) -> (Wallet, u32) {
    let roster = c.list(V5_DAY);
    let i = roster.iter().position(|r| r.active).unwrap();
    (holder_of(&roster[i]), i as u32)
}
fn fund(c: &mut Chain, asset: &B32) {
    let id = payer(c).0.key_id();
    let k = keys::asset(asset);
    let mut a = typed::get::<Asset, _>(&c.state, &k).unwrap();
    if *asset == ids::asset_6529() {
        assert_eq!(money::balance(&c.state, HolderKind::Address, &id, asset).unwrap(), 0);
    }
    a.issued += 100 * ONE;
    typed::put(&mut c.state, &k, &a).unwrap();
    numbers::assign(&mut c.state, numbers::kind::ADDRESS, &ZERO32, &id, c.height).unwrap();
    money::credit(&mut c.state, HolderKind::Address, &id, asset, 100 * ONE).unwrap();
}

fn action(code: u16, c: &Chain) -> NetworkAction {
    let freeze = |pair, id| network::NetworkAction { pair, body: Value::Struct(vec![Value::b32(&id)]) };
    let end = |clear, at| network::NetworkAction {
        pair: (0x0D07, 1),
        body: Value::Struct(vec![Value::Uint(3), Value::Bytes(vec![3; 20]), Value::Uint(clear), Value::Uint(at)]),
    };
    let call = |notice, data| network::NetworkAction {
        pair: (0x0D03, 1),
        body: Value::Struct(vec![
            Value::Bytes(vec![2; 20]),
            Value::Bytes(vec![3; 20]),
            Value::Bytes(vec![4; 20]),
            Value::b32(&ZERO32),
            Value::Uint(0),
            Value::Uint(0),
            Value::Uint(30_000),
            Value::b32(&keccak256(&[8; 2500])),
            Value::Bytes(data),
            Value::Uint(0),
            Value::Uint(notice),
            Value::Uint(172_800),
            Value::Uint(0),
        ]),
    };
    let line = network::NetworkAction {
        pair: (0x1305, 1),
        body: Value::Struct(vec![
            Value::Struct(vec![
                Value::Uint(1),
                Value::Uint(kind::LOCKED.into()),
                Value::b32(&address_word(&[7; 20])),
                Value::List(vec![Value::b32(&address_word(&[4; 20]))]),
                Value::Uint(18),
                Value::Str(String::new()),
                Value::Uint(100_000),
                Value::Uint(5),
                Value::Uint(status::ACTIVE.into()),
            ]),
            Value::Uint(2),
        ]),
    };
    let lower = network::NetworkAction {
        pair: (0x0d05, 1),
        body: Value::Struct(vec![Value::Bytes(vec![4; 20]), Value::Uint(2), Value::Uint(102)]),
    };
    let successor = network::NetworkAction {
        pair: (0x1306, 1),
        body: Value::Struct(vec![
            Value::b32(&bridge::line_id(1)),
            Value::b32(&address_word(&[5; 20])),
            Value::Uint(3),
            Value::Uint(0),
            Value::Uint(2),
        ]),
    };
    match code {
        0x0d03 => call(604800, vec![8; 2500]),
        0x0d04 => {
            let e = typed::get::<typed::OutboxEntry, _>(&c.state, &keys::outbox_entry(0)).unwrap();
            NetworkAction { pair: (code, 1), body: Value::Struct(vec![Value::Uint(0), Value::b32(&e.entry_id)]) }
        }
        0x0d05 => lower,
        0x0d07 => end(0, 0),
        0x0d08 => NetworkAction::main_stage(TARGET),
        0x110e | 0x110f => freeze((code, 1), CHAMPION),
        0x1305 => line,
        0x1306 => successor,
        _ => unreachable!(),
    }
}
fn signed(w: &Wallet, op: Op, slot: u64, nonce: u64, version: u32) -> (Vec<u8>, B32) {
    let at = T0 + slot * SLOT_MS;
    let header = TxHeader {
        rule_version: version,
        principal: ZERO32,
        key_type: 1,
        key_id: w.key_id(),
        nonce,
        not_before: at,
        expires_at: at + 60000,
        fee_mode: 3,
        max_fee: 10 * ONE,
        max_work: 3000000,
        tip_per_ru: 1_000_000_000,
        ..TxHeader::default()
    };
    let mut tx = SignedTx {
        network_id: NID,
        header,
        op_type: op.code(),
        op_version: op.version(),
        body: op.to_value(),
        signatures: vec![],
    };
    let id = tx.tx_id().unwrap();
    tx.signatures.push(w.entry(&id));
    (tx.encode().unwrap(), id)
}

fn snapshot(c: &Chain) -> serde_json::Value {
    use chain_tx::hash::hex;
    let (app, registration) = c.state.roots();
    let pairs = c.state.entries().unwrap().into_iter().map(|(k, v)| [hex(&k), hex(&v)]).collect::<Vec<_>>();
    serde_json::json!({"app":hex(&app),"registration":hex(&registration),"pairs":pairs})
}
fn frame(c: &Chain, b: &Owned, x: &chain_block::frame::Applied) -> serde_json::Value {
    use chain_tx::hash::hex;
    let mut f = snapshot(c);
    f["wire"] = hex(&b.block.encode()).into();
    f["blockRoot"] = hex(&b.root()).into();
    f["stateFields"] = hex(&x.commitment.encode()).into();
    f["slot"] = b.block.header.slot.into();
    f["results"] = x
        .results
        .iter()
        .map(|r| {
            serde_json::json!({
                "txId": hex(&r.tx_id), "code": r.code, "detail": r.detail,
                "feePaid": r.fee_paid.to_string(), "ruUsed": r.ru_used,
            })
        })
        .collect();
    f
}

/// Look up the original signed create in a retained canonical block.
/// An index provides (root, item) only. Bind the copy, operation, proposal
/// identifier, full hash and compact body before returning the signed bytes.
fn archived(c: &Chain, root: B32, wire: &[u8], item: usize, id: B32, p: &Proposal2) -> Option<Vec<u8>> {
    let matched = match_bytes(wire, &NID, &c.sched, &Keyed).ok()?;
    if matched.root() != root || ids::proposal_id(matched.tx_ids().get(item)?) != id {
        return None;
    }
    let raw = matched.block().body.section(SEC_TXS)?.items.get(item)?;
    let rules = c.sched.rules_at(matched.block().header.slot)?;
    let tx = SignedTx::decode_admitted(raw, rules).ok()?;
    if tx.op_type != 0x0108 || tx.op_version != 2 || tx.header.rule_version != p.rule_version {
        return None;
    }
    let Op::NetworkCreate(create) = Op::from_value(tx.op_type, &tx.body)? else { return None };
    if create.account != p.account
        || create.expires_at != p.expires_ms
        || create.action.pair != p.pair()
        || create.action.hash()? != p.action_hash
        || create.action.stored_bytes()? != p.action
    {
        return None;
    }
    Some(raw.clone())
}

fn proposal(c: &Chain, id: &B32) -> Proposal2 {
    let StoredProposal::V2(p) = proposal_actions::read(&c.state, id).unwrap().unwrap() else { panic!() };
    p
}

fn replay(code: u16, save: bool) -> serde_json::Value {
    let mut c = fixture(code);
    let mut peer = fixture(code);
    let before = save.then(|| snapshot(&c));
    let mut frames = Vec::new();
    let mut funded = None;
    let mut retained = Vec::new();
    let (w, index) = payer(&c);
    let roster = c.list(V5_DAY).to_vec();
    let create = NetworkCreate {
        account: network::account(),
        action: action(code, &c),
        expires_at: T0 + 55 * SLOT_MS,
        creator_indices: vec![index],
    };
    let (raw, tx_id) = signed(&w, Op::NetworkCreate(create), 19, 0, SWITCH - 1);
    let id = ids::proposal_id(&tx_id);
    let mut initial = None;
    for slot in [19, 20, 24, 25, 26, 27, 28] {
        let mut expected = vec![0];
        let txs = match slot {
            19 => vec![raw.clone()],
            20 => {
                expected.clear();
                vec![]
            }
            24..=26 => {
                let p = proposal(&c, &id);
                let wrong = [9; 32];
                let digest = approvals::direct_digest(&NID, if slot == 24 { &wrong } else { &id }, &p);
                let entries = |digest: B32| {
                    (0..6)
                        .map(|i| {
                            let signer = validator(i);
                            let account = signer.key_id();
                            let indices = roster
                                .iter()
                                .enumerate()
                                .filter(|(_, e)| e.account == account)
                                .map(|(i, _)| i as u32)
                                .collect();
                            ApprovalEntry {
                                form: 1,
                                account,
                                indices,
                                proof: signer.sign(&digest).to_vec(),
                                co_proofs: vec![],
                            }
                        })
                        .filter(|e| !e.indices.is_empty())
                        .collect()
                };
                let vote =
                    |digest| Op::ProposalApprove2(ProposalApprove2 { proposal_id: id, entries: entries(digest) });
                if slot == 24 {
                    let wrong_version = signed(&w, vote(digest), slot, 1, 19).0;
                    let bad = c.draft(slot, Body { txs: vec![wrong_version], ..Default::default() });
                    let roots = c.state.roots();
                    assert_eq!(
                        invalid_of(c.run_draft(&bad)),
                        Invalid::Tx { item: 0, reject: Reject::header(codes::RULE_VERSION_NOT_ACCEPTED, 1) }
                    );
                    assert_eq!(roots, c.state.roots());
                    // A policy change closes the carried proposal. Build this
                    // branch against the same parent without committing it.
                    let saved = c.sched.clone();
                    c.sched = saved.clone().map_rule_sets(|r| {
                        let mut r = r.clone();
                        if r.version == SWITCH {
                            r.network_delay_ms += 1;
                        }
                        r
                    });
                    let late = signed(&w, vote(digest), slot, 1, SWITCH).0;
                    let stale = c.draft(slot, Body { txs: vec![late], ..Default::default() });
                    assert_eq!(verdict(c.run_draft(&stale)).results[0].code, codes::PROPOSAL_CLOSED);
                    c.sched = saved;
                    assert_eq!(roots, c.state.roots());
                }
                vec![signed(&w, vote(digest), slot, slot - 23, SWITCH).0]
            }
            _ => {
                if slot == 28 {
                    expected[0] = codes::PROPOSAL_CLOSED;
                }
                vec![signed(&w, Op::ProposalExecute2(id), slot, slot - 23, SWITCH).0]
            }
        };
        // LOWER may still address the registered gateway after retirement.
        // It must not reopen the line or change the retired asset's totals.
        let retired = (slot == 27 && code == 0x0D05).then(|| {
            let line = chain_exec::bridge::line(&c.state, &bridge::line_id(1)).unwrap().unwrap();
            assert_eq!(line.status, status::RETIRED);
            let asset = typed::get::<Asset, _>(&c.state, &keys::asset(&line.asset_id)).unwrap();
            (line, asset)
        });
        let b = c.build(slot, Body { txs, ..Default::default() });
        let a = c.apply(&b);
        assert_eq!(a.results, peer.apply(&b).results);
        if let Some((line, asset)) = retired {
            assert_eq!(typed::get::<Asset, _>(&c.state, &keys::asset(&line.asset_id)).unwrap(), asset);
            assert_eq!(chain_exec::bridge::line(&c.state, &bridge::line_id(1)).unwrap(), Some(line));
        }
        assert_eq!(a.results.iter().map(|r| r.code).collect::<Vec<_>>(), expected, "{code:04x} slot {slot}");
        assert_eq!(c.state.roots(), peer.state.roots());
        assert_eq!(b.block.header.rule_version, if slot == 19 { SWITCH - 1 } else { SWITCH });
        let p = proposal(&c, &id);
        assert_eq!(p.pair(), (code, 1));
        if save {
            frames.push(frame(&c, &b, &a));
        }
        retained.push((b.root(), b.block.encode(), b.signer));
        if slot == 19 {
            assert_eq!(p.snapshot_day, V5_DAY);
            initial = Some(p);
            continue;
        }
        let original = initial.as_ref().unwrap();
        assert_eq!(p.snapshot_root, original.snapshot_root);
        if slot == 20 {
            assert_eq!(&p, original);
            // The switch issued no spendable funds. Seed a separate matched
            // post-switch fixture for the relayer on both replicas.
            for copy in [&mut c, &mut peer] {
                fund(copy, &ids::asset_6529());
            }
            assert_eq!(c.state.roots(), peer.state.roots());
            funded = save.then(|| snapshot(&c));
        } else if slot == 24 {
            assert_eq!(&p, original);
        } else {
            assert_eq!(p.sums[0].sum, u128::from(original.snapshot_active));
            assert_eq!(p.approvals, roster.iter().filter(|e| e.active).count() as u32);
            assert_eq!(p.status, if slot < 27 { Proposal::OPEN } else { Proposal::EXECUTED });
        }
    }
    let p = proposal(&c, &id);
    let (root, wire, _) = &retained[0];
    // A proposal ID is a one-way ObjectId. Rebuild the locator from the
    // retained canonical TXS sections when no reverse index is available.
    let mut found = vec![];
    for (known, bytes, _) in retained.iter().rev() {
        let m = match_bytes(bytes, &NID, &c.sched, &Keyed).unwrap();
        assert_eq!(m.root(), *known);
        for (i, tx) in m.tx_ids().iter().enumerate() {
            if ids::proposal_id(tx) == id {
                found.push(archived(&c, *known, bytes, i, id, &p).unwrap());
            }
        }
    }
    assert_eq!(found, vec![raw]);
    assert!(archived(&c, *root, wire, 1, id, &p).is_none());
    assert!(archived(&c, *root, wire, 0, ZERO32, &p).is_none());
    assert!(archived(&c, ZERO32, wire, 0, id, &p).is_none());
    let mut corrupt = wire.clone();
    let end = corrupt.len() - 1;
    corrupt[end] ^= 1;
    assert!(archived(&c, *root, &corrupt, 0, id, &p).is_none());
    let mut mismatch = p.clone();
    mismatch.action_hash[0] ^= 1;
    assert!(archived(&c, *root, wire, 0, id, &mismatch).is_none());
    let mut replay = fixture(code);
    for (root, wire, signer) in &retained {
        let b = Owned { block: Block::decode(wire).unwrap(), signer: *signer };
        replay.apply(&b);
        assert_eq!(replay.root, *root);
        if replay.slot == 20 {
            fund(&mut replay, &ids::asset_6529());
        }
    }
    assert_eq!(c.state.roots(), replay.state.roots());
    let keys = roster
        .iter()
        .enumerate()
        .map(|(i, e)| {
            serde_json::json!({
                "index":i,"account":hex(&e.account),"keyId":hex(&e.key_id),
                "active":e.active,"first":e.first,"weight":e.weight
            })
        })
        .collect::<Vec<_>>();
    serde_json::json!({"action":code,"proposal":hex(&id),"before":before,"frames":frames,
        "roster":{"day":p.snapshot_day,"top":hex(&p.snapshot_root),"keys":keys},
        "syntheticFundingAfter20":funded,
        "funding":{"asset":hex(&ids::asset_6529()),"holder":hex(&w.key_id()),"amount":(100*ONE).to_string(),"afterSlot":20},
    })
}

#[test]
fn network_switch() {
    let path = std::env::var_os("NETWORK_SWITCH_OUT");
    let mut cases = Vec::new();
    for code in [0x0d08, 0x0d03, 0x0d04, 0x0d05, 0x0d07, 0x110e, 0x110f, 0x1305, 0x1306] {
        eprintln!("NETWORK {code:04x}");
        cases.push(replay(code, path.is_some()));
    }
    if let Some(path) = path {
        let file = std::fs::File::create_new(path).unwrap();
        serde_json::to_writer(
            file,
            &serde_json::json!({"synthetic":true,"network":hex(&NID),"keyType":1,"approvalForm":1,"cases":cases}),
        )
        .unwrap();
    }
}
