//! Draft, sign and execute transactions in memory. The example builds its
//! own checkpoints and never opens a socket. These are execution receipts.
//! No validator votes on these checkpoints.

use chain_api::api_mode::{
    draft,
    http::{Limits, Request},
    routes, Binding, Config, Hub, Point, Side, Views,
};
use chain_exec::{
    fees::{BlockFees, FeeStep},
    membership, money,
    tdh::HeldLists,
    tx,
    typed::{self, Curation, IdentityImport, Principal, RoleGrant, Wave, WavesImport},
    Block, EntryOrdinal, Env, Params, TxOutcome,
};
use chain_state::{
    keys::{self, HolderKind},
    State, StateCommitment, StateProof,
};
use chain_tx::{
    curation::status,
    hash::{unhex, unhex32, B32},
    rules::Rules,
    schedule::{Entry, Schedule},
    sig::Native,
    testing::Wallet,
    wave_ops::{origin, role, wave},
};
use node_api::hex::{h, h32};
use serde_json::{json, Value as J};
use std::{path::PathBuf, sync::Arc};

const NETWORK: B32 = [0x19; 32];
const PRINCIPAL: B32 = [0x33; 32];
const WAVE: B32 = [0x11; 32];
const LIST: B32 = [0x22; 32];
const T0: u64 = 1_800_000_000_000;

struct Local {
    state: State,
    signer: Wallet,
    hub: Arc<Hub>,
    params: Params,
    schedule: Arc<Schedule>,
    slot: u64,
    root: B32,
    rosters: Box<dyn chain_exec::consensus::RosterLists>,
}
impl Local {
    fn new() -> Self {
        // All signed examples stay on the original local clock.
        let rules = Rules::rule19_devnet(NETWORK);
        assert!(rules.private_full_19());
        Self::with_rules(rules)
    }

    fn with_rules(rules: Rules) -> Self {
        let network = rules.network_id;
        let schedule = Schedule::new(vec![Entry::new(1, Rules::v1(network).params(), 0, T0)], network)
            .map_rule_sets(|_| rules.clone());
        let signer = Wallet::from_seed(b"local example");
        let mut state = State::new();
        typed::put(
            &mut state,
            &keys::identity_import(),
            &IdentityImport { file_hash: [1; 32], count: 1, next: 1, start_ms: 0, done_height: 1 },
        )
        .unwrap();
        typed::put(
            &mut state,
            &keys::waves_import(),
            &WavesImport { file_hash: [2; 32], count: 1, next: 1, start_ms: 0, done_height: 2 },
        )
        .unwrap();
        typed::put(
            &mut state,
            &keys::principal(&PRINCIPAL),
            &Principal {
                kind: Principal::PERSON,
                status: Principal::ACTIVE,
                created_height: 1,
                anchor: signer.address(),
                wallets: 1,
                ..Principal::default()
            },
        )
        .unwrap();
        membership::write_binding_blind(&mut state, &PRINCIPAL, &signer.address(), 7, 0, 1).unwrap();
        money::credit(&mut state, HolderKind::Address, &signer.key_id(), &rules.currency_asset, 10u128.pow(23))
            .unwrap();
        let mut node = Self {
            state,
            signer,
            params: Params::new(rules),
            hub: Hub::local(),
            schedule: Arc::new(schedule),
            slot: 10,
            root: [0; 32],
            rosters: Box::new(chain_exec::consensus::NoRosters),
        };
        node.publish();
        node
    }

    fn publish(&mut self) {
        let s = &self.state;
        let (app_state_root, registration_root) = s.roots();
        let time_ms = self.schedule.slot_start_ms(self.slot).unwrap();
        let fields = StateCommitment {
            network_id: self.params.rules.network_id,
            rule_version: self.params.rules.version,
            height: self.slot,
            native_time: time_ms,
            app_state_root,
            registration_root,
            ..StateCommitment::default()
        };
        let header_fields_hash = [9; 32];
        let binding = Binding { header_version: 1, header_fields_hash, fields: fields.clone() };
        self.root =
            StateProof { header_version: 1, header_fields_hash, fields, proof: s.prove(&keys::meta()).unwrap() }
                .block_root();
        let at = Point { height: self.slot, slot: self.slot, time_ms, root: self.root };
        let view = || Side { state: s.fork(), at, binding: Some(binding.clone()) };
        self.hub.set_views(Views {
            head: view(),
            finalized: view(),
            above: vec![],
            schedule: self.schedule.clone(),
            network_id: self.params.rules.network_id,
            made_ms: time_ms,
        });
    }

    fn query(&self, req: Request) -> J {
        let limits = Limits::of(&Config::new("127.0.0.1:0".parse().unwrap(), PathBuf::new()));
        let res = routes::handle(&self.hub, &req, &limits);
        assert_eq!(res.status, 200, "{}", String::from_utf8_lossy(&res.body));
        res.json()["data"].clone()
    }

    fn proof(&self, key: &[u8], member: bool) -> J {
        let path = format!("/v1/proof/{}?at=finalized", h(key));
        let data = self.query(Request::get(&path));
        let sp = StateProof::decode(&unhex(data["stateProof"].as_str().unwrap()).unwrap()).unwrap();
        sp.verify(&self.root).unwrap();
        assert_eq!(sp.proof.state_key, key);
        assert_eq!(sp.proof.value.is_some(), member);
        assert_eq!(sp.fields.network_id, NETWORK);
        assert_eq!(sp.fields.height, self.slot);
        assert!(sp.verify(&[0; 32]).is_err());
        json!({"path":path,"stateProof":data["stateProof"],"key":h(key),"value":sp.proof.value.as_deref().map(h)})
    }

    fn run(&mut self, request: J, key: impl FnOnce(&B32) -> Vec<u8>, member: bool) -> J {
        self.execute(request, key, member, 0)
    }

    fn execute(&mut self, request: J, key: impl FnOnce(&B32) -> Vec<u8>, member: bool, expected: u16) -> J {
        assert_eq!(self.params.rules.network_id, NETWORK);
        assert!(self.params.rules.private_full_19());
        let d = self.query(Request::post("/v1/draft", &serde_json::to_vec(&request).unwrap()));
        let id = unhex32(d["txId"].as_str().unwrap()).unwrap();
        let mut bytes = unhex(d["unsigned"].as_str().unwrap()).unwrap();
        let sig = chain_tx::header::SigEntry {
            role: chain_tx::header::ROLE_SIGNER,
            key_type: 1,
            sig: self.signer.sign(&id).to_vec(),
            proof: Vec::new(),
        };
        chain_tx::header::encode_signatures(&[sig], &mut bytes);
        let views = self.hub.views().unwrap();
        let checked = draft::precheck(&views, &bytes).unwrap();
        assert_eq!(checked.tx_id, id);
        let block = Block { height: self.slot + 1, time_ms: self.schedule.slot_start_ms(self.slot + 1).unwrap() };
        let rules = &self.params.rules;
        let (admitted, signers, listed) = tx::admit_listed(&self.state, &bytes, rules, &block, &Native).unwrap();
        let fee_rules = chain_node::read::fee_rules_of(rules).unwrap();
        let fees = BlockFees {
            fee_rules: &fee_rules,
            base_fees: chain_api::fees::floors(&fee_rules),
            ru_so_far: 0,
            proposer: ([0xb0; 32], [0xb1; 32]),
        };
        let step = FeeStep::new(&fees, signers.fee_allowance, rules);
        let env = Env { block, params: &self.params, tdh: &HeldLists::new(), entry_ordinal: &EntryOrdinal::new() };
        let outcome = tx::execute_charged_in(
            &self.state,
            &env,
            self.rosters.as_ref(),
            &admitted,
            &signers.cosigners,
            &listed,
            &step,
        )
        .unwrap();
        let TxOutcome::Executed(e) = outcome else { panic!("rejected {outcome:?}") };
        let fee = e.fee.unwrap();
        assert_eq!(e.code, expected, "{request} detail {}", e.detail);
        self.state.apply(&e.diff).unwrap();
        // A swap is held until the block's clearing step. Read only after
        // the step and check the actual outcome in the swap record.
        chain_exec::handlers::pool::clear(&mut self.state, &self.params, &block, &[7; 32]).unwrap();
        self.slot += 1;
        self.publish();
        // One execution per checkpoint. This result root stands alone.
        // The local state proof uses a synthetic header and carries no votes.
        let result = chain_block::roots::TxResult {
            tx_id: id,
            code: e.code,
            detail: e.detail,
            fee_paid: fee.charge,
            ru_used: e.ru_used,
        };
        let results_root = chain_block::roots::results_root(&[result]);
        json!({
            "draftRequest":request,"typedData":d["typedData"],"signed":h(&bytes),
            "receipt":{
                "txId":h32(&id),"height":self.slot,"nonce":admitted.tx.header.nonce,
                "code":e.code,"detail":e.detail,"feePaid":fee.charge.to_string(),
                "ruUsed":e.ru_used,"blockRoot":h32(&self.root),"resultsRoot":h32(&results_root),
            },
            "state":self.proof(&key(&id),member)
        })
    }
}

fn posts(stale: bool) -> Vec<J> {
    let mut node = Local::new();
    let s = &mut node.state;
    let w = Wave {
        version: 1,
        controller: PRINCIPAL,
        wave_type: wave::CHAT,
        status: wave::OPEN,
        policy_version: 1,
        origin: origin::NATIVE,
        ..Wave::default()
    };
    typed::put(s, &keys::wave(&WAVE), &w).unwrap();
    typed::put(
        s,
        &keys::role_grant(&WAVE, role::CURATOR, &PRINCIPAL),
        &RoleGrant { version: 1, granted_by: PRINCIPAL, expires_at: 0 },
    )
    .unwrap();
    let list = Curation {
        wave_id: WAVE,
        version: 1,
        curators: Default::default(),
        metadata_cid: [&[1u8, 0x55, 0x12, 0x20][..], &[0xc1; 32]].concat(),
        order_key: [1; 16],
        status: status::OPEN,
        entry_count: 0,
        origin: origin::NATIVE,
    };
    typed::put(s, &keys::curation(&LIST), &list).unwrap();
    node.publish();
    let post = [0x55; 32];
    let key = keys::curation_post(&LIST, &post);
    let mut flow: Vec<J> = Vec::new();
    for (expected, act, order) in [(0, 1, 1), (1, 1, 2), (2, 2, 0)] {
        let request = json!({"opType":"CURATION_POST_SET","principal":h32(&PRINCIPAL),"signer":h(&node.signer.address()),"body":{
 "curationId":h32(&LIST),"expectedCurationVersion":1,"postId":h32(&post),"act":act,"expectedVersion":expected,"orderKey":h(&[order;16])}});
        if stale && expected == 1 {
            let mut old = request.clone();
            old["body"]["expectedVersion"] = json!(0);
            let failed = node.execute(old, |_| key.clone(), true, chain_tx::codes::STALE_VERSION);
            assert_eq!(failed["state"]["value"], flow[0]["state"]["value"]);
            flow.push(failed);
        }
        flow.push(node.run(request, |_| key.clone(), act == 1));
    }
    flow
}

fn pools() -> Vec<J> {
    use chain_exec::{
        numbers,
        typed::{Asset, Swap},
    };
    use chain_tx::{
        asset_ops::kind,
        hash::ZERO32,
        pool_ops::{pool_id, state},
    };
    let mut node = Local::new();
    const ONE: u128 = 1_000_000_000_000_000_000;
    let currency = node.params.rules.currency_asset;
    let token = [0x45; 32];
    let s = &mut node.state;
    for (id, kind, symbol) in [(currency, kind::NATIVE, "$fake6529"), (token, kind::TEMPLATE, "TEST")] {
        let asset = Asset {
            kind,
            decimals: 18,
            cap: 21_000_000_000 * ONE,
            issued: 100_000 * ONE,
            burned: 0,
            controller: ZERO32,
            symbol: symbol.into(),
        };
        typed::put(s, &keys::asset(&id), &asset).unwrap();
        numbers::assign(s, numbers::kind::ASSET, &ZERO32, &id, 0).unwrap();
    }
    money::credit(s, HolderKind::Address, &node.signer.key_id(), &token, 100_000 * ONE).unwrap();
    node.publish();
    let (a, b) = (currency.min(token), currency.max(token));
    let signer = h(&node.signer.address());
    let ask = |name: &str, body: J| json!({"opType":name,"signer":signer,"body":body});
    let amount = (100 * ONE).to_string();
    let create =
        ask("POOL_CREATE", json!({"assetA":h32(&a),"assetB":h32(&b),"amountA":amount,"amountB":amount,"feeBps":30}));
    let created = node.run(create, |id| keys::pool(&pool_id(id)), true);
    let pool = pool_id(&unhex32(created["receipt"]["txId"].as_str().unwrap()).unwrap());
    let id = h32(&pool);
    let add = ask("POOL_ADD_LIQUIDITY", json!({"poolId":id,"maxA":amount,"maxB":amount,"minShares":"1"}));
    let stored: typed::Pool = typed::get(&node.state, &keys::pool(&pool)).unwrap();
    let shares = keys::balance(HolderKind::Address, &node.signer.key_id(), &stored.lp_asset);
    let mut added = node.run(add, |_| keys::pool(&pool), true);
    added["shareState"] = node.proof(&shares, true);
    let remove = ask("POOL_REMOVE_LIQUIDITY", json!({"poolId":id,"shares":ONE.to_string(),"minA":"1","minB":"1"}));
    let mut removed = node.run(remove, |_| keys::pool(&pool), true);
    removed["shareState"] = node.proof(&shares, true);
    assert_ne!(added["shareState"]["value"], removed["shareState"]["value"]);
    let swap = ask("POOL_SWAP", json!({"poolId":id,"assetIn":h32(&a),"amountIn":ONE.to_string(),"minOut":"1"}));
    let key = keys::swap(&pool, &node.signer.key_id());
    let mut swapped = node.run(swap, |_| key.clone(), true);
    let record: Swap = typed::get(&node.state, &key).unwrap();
    assert_eq!(record.state, state::CLEARED);
    assert!(record.out > 0);
    swapped["amountOut"] = json!(record.out.to_string());
    vec![created, added, removed, swapped]
}

fn delegate() -> Vec<J> {
    let mut node = Local::new();
    let wallet = [0x70; 20];
    let key = keys::wallet_delegate(&wallet);
    chain_exec::wallet_delegates::write_record(&mut node.state, &wallet, node.signer.address(), T0).unwrap();
    node.publish();
    let ask =
        json!({"opType":"WALLET_DELEGATE_RENOUNCE","signer":h(&node.signer.address()),"body":{"wallet":h(&wallet)}});
    let renounced = node.run(ask, |_| key, true);
    let status = chain_exec::wallet_delegates::record(&node.state, &wallet).unwrap().unwrap();
    assert_eq!((status.seq, status.delegate), (2, [0; 20]));
    vec![renounced]
}

use chain_exec::{
    consensus::{roster, RosterEntry, RosterLists},
    ExecError,
};
struct RosterDay {
    day: u32,
    entry: RosterEntry,
    top: B32,
}
impl RosterLists for RosterDay {
    fn len(&self, day: u32) -> Result<u32, ExecError> {
        assert_eq!(day, self.day);
        Ok(1)
    }
    fn entry(&self, day: u32, i: u32) -> Result<RosterEntry, ExecError> {
        assert_eq!((day, i), (self.day, 0));
        Ok(self.entry)
    }
    fn entry_at(&self, day: u32, top: &B32, i: u32) -> Result<RosterEntry, ExecError> {
        assert_eq!(*top, self.top);
        self.entry(day, i)
    }
}

fn governance() -> Vec<J> {
    use chain_exec::{
        handlers::{network::approvals::direct_digest, proposal_actions},
        typed::{Decision, MainStage, Roster, StoredProposal},
    };
    use chain_tx::{ids, network};
    let mut node = Local::new();
    let pubkey = [0x41; 48];
    let account = node.signer.key_id();
    let day = (T0 / 86_400_000) as u32;
    let entry = RosterEntry {
        pubkey,
        key_id: chain_tx::consensus::validator_key_id(&pubkey),
        account,
        weight: 100,
        active: true,
        first: false,
    };
    let list = std::slice::from_ref(&entry);
    let top = roster::top_of(list).unwrap();
    let record = Roster {
        roster_root: roster::root(day, 1, &top, 100, 100, 0),
        top,
        keys: 1,
        accounts: 1,
        w: 100,
        x: 100,
        f: 0,
        flags: 0,
    };
    roster::verify_list(day, &record, list).unwrap();
    node.rosters = Box::new(RosterDay { day, entry, top });
    typed::put(&mut node.state, &keys::roster(day), &record).unwrap();
    let decision_id = [0x61; 32];
    typed::put(
        &mut node.state,
        &keys::decision(&decision_id),
        &Decision { wave_id: WAVE, status: chain_tx::wave_ops::decision::PUBLISHED, ..Decision::default() },
    )
    .unwrap();
    node.publish();
    let signer = h(&node.signer.address());
    let ask = |name: &str, body: J| json!({"opType":name,"opVersion":2,"signer":signer,"body":body});
    let create = ask(
        "PROPOSAL_CREATE",
        json!({"account":h32(&network::account()),"opType":network::PAIR.0,"opVersion":1,"expiresAt":T0+864000000,"action":{"decisionId":h32(&decision_id)},"creatorIndices":[0]}),
    );
    let proposal = |id: &B32| ids::object_id(id, 0, ids::kind::PROPOSAL);
    let created = node.run(create, |id| keys::proposal(&proposal(id)), true);
    let id = proposal(&unhex32(created["receipt"]["txId"].as_str().unwrap()).unwrap());
    let Some(StoredProposal::V2(p)) = proposal_actions::read(&node.state, &id).unwrap() else {
        panic!("missing proposal")
    };
    let proof = node.signer.sign(&direct_digest(&NETWORK, &id, &p));
    let approve = ask(
        "PROPOSAL_APPROVE",
        json!({"proposalId":h32(&id),"entries":[{"account":h32(&account),"form":1,"indices":[0],"proof":h(&proof),"coProofs":[]}]}),
    );
    let approved = node.run(approve, |_| keys::network_votes(&id), true);
    let execute = ask("PROPOSAL_EXECUTE", json!({"proposalId":h32(&id)}));
    let executed = node.run(execute, |_| keys::main_stage(), true);
    let result: MainStage = typed::get(&node.state, &keys::main_stage()).unwrap();
    assert_eq!(result.decision_id, decision_id);
    vec![created, approved, executed]
}

fn allowances() -> Vec<J> {
    use chain_tx::r19_assets::TRANSFER;
    let mut node = Local::new();
    let spender = [0x44; 32];
    let asset = node.params.rules.currency_asset;
    typed::put(
        &mut node.state,
        &keys::principal(&spender),
        &Principal { kind: Principal::SHARED, status: Principal::ACTIVE, created_height: 1, ..Principal::default() },
    )
    .unwrap();
    node.publish();
    let key = [&[9, 3][..], &PRINCIPAL, &spender, &asset].concat();
    let signer = h(&node.signer.address());
    let ask = |name: &str, body: J| json!({"opType":name,"signer":signer,"principal":h32(&PRINCIPAL),"body":body});
    let set = ask(
        "SPEND_ALLOWANCE_SET",
        json!({"assetId":h32(&asset),"spender":h32(&spender),"amount":"1000000000000000000","ops":[TRANSFER],"expiresAt":(T0+86_400_000).to_string()}),
    );
    let granted = node.run(set, |_| key.clone(), true);
    let revoke = ask("SPEND_ALLOWANCE_REVOKE", json!({"assetId":h32(&asset),"spender":h32(&spender)}));
    let revoked = node.run(revoke, |_| key.clone(), false);
    vec![granted, revoked]
}

fn blob() -> Vec<J> {
    use chain_tx::hash::{keccak256, Abi};
    let mut node = Local::new();
    let chunks = [vec![1u8; 3072], vec![2u8; 1]];
    let leaf = |i: usize| Abi::tagged("6529.NftBlobLeaf.v1").uint(i as u128).bytes32(&keccak256(&chunks[i])).hash();
    let tree = Abi::tagged("6529.NftBlobNode.v1").bytes32(&leaf(0)).bytes32(&leaf(1)).hash();
    let id = Abi::tagged("6529.NftBlob.v1")
        .bytes32(&node.params.rules.currency_asset)
        .uint(1)
        .uint(3073)
        .bytes32(&tree)
        .hash();
    let head = [&[0xe1, 0][..], &id].concat();
    let signer = h(&node.signer.address());
    let ask = |i: usize, sibling: B32| {
        json!({"opType":"BLOB_PUT","signer":signer,"principal":h32(&PRINCIPAL),"body":{
            "kind":1,"size":3073,"merkleRoot":h32(&tree),"index":i,"chunk":h(&chunks[i]),"proof":[h32(&sibling)]
        }})
    };
    let bad = node.execute(ask(1, [0; 32]), |_| head.clone(), false, 0x3457);
    let mut flow = vec![bad];
    for i in [1usize, 0] {
        let mut step = node.run(ask(i, leaf(1 - i)), |_| head.clone(), true);
        let key = [&[0xe1, 1][..], &id, &(i as u16).to_be_bytes()].concat();
        step["chunkState"] = node.proof(&key, true);
        let data = unhex(step["chunkState"]["value"].as_str().unwrap()).unwrap();
        assert_eq!(data, [&key[..2], &[0, 1], &(chunks[i].len() as u32).to_be_bytes(), &chunks[i]].concat());
        let header = unhex(step["state"]["value"].as_str().unwrap()).unwrap();
        let header = header.strip_prefix(&[0xe1, 0, 0, 1]).unwrap();
        assert_eq!(header.len(), 119);
        assert_eq!(&header[5..37], &tree);
        assert_eq!(&header[69..71], &(2 - i as u16).to_be_bytes());
        assert_eq!(header[111..] == [0; 8], i == 1);
        flow.push(step);
    }
    flow
}

#[path = "verified_flow/demo.rs"]
mod demo;

fn example(name: &str) -> Option<J> {
    let flow = match name {
        "all" => [posts(false), pools(), delegate(), governance()].concat(),
        "posts" => posts(false),
        "pools" => pools(),
        "delegate" => delegate(),
        "network" => governance(),
        "stale" => posts(true),
        "allowances" => allowances(),
        "blob" => blob(),
        "ai" => demo::ai(),
        "champion" => demo::champion(),
        "market" => demo::market(),
        "demo" => [
            posts(false),
            pools(),
            delegate(),
            governance(),
            allowances(),
            demo::market(),
            demo::ai(),
            demo::champion(),
        ]
        .concat(),
        _ => return None,
    };
    Some(json!({"local":true,"example":name,"flow":flow}))
}

fn matches_replay(input: &[u8]) -> bool {
    input.len() <= 1_048_576
        && serde_json::from_slice::<J>(input)
            .ok()
            .is_some_and(|j| j["example"].as_str().and_then(example).is_some_and(|expected| expected == j))
}

// Read an individual proof without trusting the service's record projection.
// The caller chooses the expected key and supplies a separate checkpoint.
fn verified_record(network: B32, root: B32, key: &[u8], expected: bool, input: &[u8]) -> Option<J> {
    if input.len() > 1_048_576 {
        return None;
    }
    let value: J = serde_json::from_slice(input).ok()?;
    let data = value.get("data").unwrap_or(&value);
    let bytes = unhex(data.get("stateProof")?.as_str()?)?;
    let sp = StateProof::decode(&bytes).ok()?;
    sp.verify(&root).ok()?;
    if sp.fields.network_id != network || sp.proof.state_key != key || sp.proof.value.is_some() != expected {
        return None;
    }
    let record = sp.proof.value.as_deref().map(h);
    if data.get("key")? != &h(key)
        || data.get("value").is_some_and(|v| *v != json!(record))
        || data.get("member").is_some_and(|v| *v != expected)
        || data.get("blockRoot").is_some_and(|v| *v != h32(&root))
    {
        return None;
    }
    Some(json!({"key":h(key),"value":record,"member":expected,"network":h32(&network),"blockRoot":h32(&root),
   "ruleVersion":sp.fields.rule_version,"height":sp.fields.height,"time":sp.fields.native_time}))
}

fn read_input() -> Vec<u8> {
    use std::io::Read;
    let mut input = Vec::new();
    std::io::stdin().lock().take(1_048_577).read_to_end(&mut input).unwrap();
    input
}

fn local_draft(body: &[u8]) -> (u16, J) {
    let limits = Limits::of(&Config::new("127.0.0.1:0".parse().unwrap(), PathBuf::new()));
    if body.len() > limits.max_body {
        return (413, json!({"error":"The request exceeds the local API body limit."}));
    }
    let node = Local::new();
    let res = routes::handle(&node.hub, &Request::post("/v1/draft", body), &limits);
    (res.status, res.json())
}

fn main() {
    let mut args = std::env::args().skip(1);
    let name = args.next().unwrap_or_else(|| "all".into());
    if name == "proof" {
        let network = args.next().as_deref().and_then(unhex32).unwrap_or_else(|| usage());
        let root = args.next().as_deref().and_then(unhex32).unwrap_or_else(|| usage());
        let key = args.next().as_deref().and_then(unhex).unwrap_or_else(|| usage());
        let member = match args.next().as_deref() {
            Some("member") => true,
            Some("absent") => false,
            _ => usage(),
        };
        if args.next().is_some() {
            usage()
        }
        if let Some(record) = verified_record(network, root, &key, member, &read_input()) {
            println!("{record}");
            return;
        }
        eprintln!("The proof does not match the requested key and checkpoint.");
        std::process::exit(1);
    }
    if args.next().is_some() {
        usage()
    }
    if name == "draft" {
        let (status, answer) = local_draft(&read_input());
        println!("{answer}");
        if status != 200 {
            std::process::exit(1)
        }
        return;
    }
    if name == "show" {
        demo::show();
        return;
    }
    if name == "ops" {
        let node = Local::new();
        let result = node.query(Request::get("/v1/ops"));
        println!("{result}");
        return;
    }
    if name == "verify" {
        if !matches_replay(&read_input()) {
            eprintln!("The input does not match a local replay.");
            std::process::exit(1);
        }
        println!("The input matches a local replay.");
    } else if let Some(result) = example(&name) {
        println!("{result}");
    } else {
        usage()
    }
}
fn usage() -> ! {
    eprintln!("Choose all, posts, pools, delegate, network, stale or verify.");
    eprintln!("The local rules also offer show, demo, market, ai, champion, allowances, blob, draft and ops.");
    eprintln!("For one record, use proof NETWORK ROOT KEY member|absent.");
    std::process::exit(2);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_matches_only_the_executed_flow() {
        let original = example("all").unwrap();
        let rows = original["flow"].as_array().unwrap();
        assert_eq!(rows.len(), 11);
        assert!(rows.iter().all(|r| r["receipt"]["code"] == 0 && r["receipt"]["feePaid"] != "0"));
        assert!(matches_replay(&serde_json::to_vec(&original).unwrap()));
        for field in [
            "/flow/0/signed",
            "/flow/1/draftRequest/body/act",
            "/flow/2/receipt/feePaid",
            "/flow/2/receipt/resultsRoot",
            "/flow/3/receipt/detail",
            "/flow/3/state/stateProof",
            "/flow/4/shareState/value",
            "/flow/6/amountOut",
            "/flow/7/receipt/blockRoot",
            "/flow/9/typedData",
            "/flow/10/receipt/txId",
        ] {
            let mut altered = original.clone();
            *altered.pointer_mut(field).unwrap() = J::Null;
            assert!(!matches_replay(&serde_json::to_vec(&altered).unwrap()), "{field}");
        }
        assert!(!matches_replay(b"{}"));
        assert!(!matches_replay(&vec![0; 1_048_577]));
    }

    #[test]
    fn stale_move_keeps_the_record_and_consumes_one_nonce() {
        let rows = posts(true);
        assert_eq!(rows[1]["receipt"]["code"], chain_tx::codes::STALE_VERSION);
        assert_eq!(rows[1]["receipt"]["nonce"], 1);
        assert_eq!(rows[2]["receipt"]["nonce"], 2);
        assert_eq!(rows[1]["state"]["value"], rows[0]["state"]["value"]);
        assert_ne!(rows[2]["state"]["value"], rows[1]["state"]["value"]);
        assert!(rows[3]["state"]["value"].is_null());
    }

    #[test]
    fn blob_checks_the_path_and_proves_both_parts() {
        let steps = blob();
        assert!(steps[0]["state"]["value"].is_null());
        assert_eq!(steps[2]["receipt"]["nonce"], 2);
    }

    #[test]
    fn proofs_check_the_requested_network_key_and_membership() {
        let rows = posts(false);
        for (row, member) in [(&rows[0], true), (&rows[2], false)] {
            let root = unhex32(row["receipt"]["blockRoot"].as_str().unwrap()).unwrap();
            let state = &row["state"];
            let key = unhex(state["key"].as_str().unwrap()).unwrap();
            let bytes = serde_json::to_vec(state).unwrap();
            let result = verified_record(NETWORK, root, &key, member, &bytes).unwrap();
            assert_eq!(result["value"], state["value"]);
            assert_eq!(result["height"], row["receipt"]["height"]);
            assert!(verified_record([0; 32], root, &key, member, &bytes).is_none());
            assert!(verified_record(NETWORK, [0; 32], &key, member, &bytes).is_none());
            assert!(verified_record(NETWORK, root, &keys::meta(), member, &bytes).is_none());
            assert!(verified_record(NETWORK, root, &key, !member, &bytes).is_none());
            let mut response = json!({"data":{"blockRoot":h32(&root),"member":member,"key":state["key"],"stateProof":state["stateProof"],"record":"relay text"}});
            let check = |v: &J| verified_record(NETWORK, root, &key, member, &serde_json::to_vec(v).unwrap());
            assert_eq!(check(&response), Some(result));
            response["data"]["value"] = json!("0x00");
            assert!(check(&response).is_none());
        }
    }

    #[test]
    fn a_changed_signature_does_not_reach_a_driver() {
        let node = Local::new();
        let row = &delegate()[0];
        let mut bytes = unhex(row["signed"].as_str().unwrap()).unwrap();
        let mut tx = chain_tx::envelope::SignedTx::decode_admitted(&bytes, &node.params.rules).unwrap();
        tx.signatures[0].sig.fill(0);
        bytes = tx.encode().unwrap();
        let request = Request::post("/v1/submit", &serde_json::to_vec(&json!({"signed":h(&bytes)})).unwrap());
        let limits = Limits::of(&Config::new("127.0.0.1:0".parse().unwrap(), PathBuf::new()));
        let answer = routes::handle(&node.hub, &request, &limits);
        assert_eq!(answer.status, 422, "{:?}", answer.json());
    }

    #[test]
    fn rehearsal_auction_signatures_stay_local_when_the_first_chain_registers_auctions() {
        let local = Local::new();
        let limits = Limits::of(&Config::new("127.0.0.1:0".parse().unwrap(), PathBuf::new()));
        let steps = demo::market();
        assert_eq!(steps.len(), 3);
        let preview = Local::with_rules(Rules::rule19_preview(NETWORK));
        let mut changed = local.params.rules.clone();
        changed.ops.swap(0, 1);
        assert!(!changed.private_full_19());
        let incomplete = Local::with_rules(changed);
        for (code, step) in (0x1422..=0x1424).zip(&steps) {
            let bytes = unhex(step["signed"].as_str().unwrap()).unwrap();
            let tx = chain_tx::envelope::SignedTx::decode_admitted(&bytes, &local.params.rules).unwrap();
            assert_eq!((tx.op_type, tx.op_version), (code, 1));
            assert_eq!(tx.network_id, NETWORK);
            assert_eq!(step["typedData"]["domain"]["salt"], h32(&NETWORK));
            assert!(tx.action_registry(&local.params.rules).is_none());
            assert!(chain_api::send::typed_data(&tx).is_none());
            let request = Request::post("/v1/draft", &serde_json::to_vec(&step["draftRequest"]).unwrap());
            assert!(incomplete.params.rules.runs(code, 1));
            for node in [&preview, &incomplete] {
                assert_eq!(routes::handle(&node.hub, &request, &limits).status, 422);
                assert!(draft::precheck(&node.hub.views().unwrap(), &bytes).is_err());
            }
            for version in 18..=chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
                let rules = published(version);
                assert!(!rules.private_full_19());
                assert_eq!(rules.runs(code, 1), version >= 20);
                let open = matches!(version, 20 | 21);
                assert_eq!(rules.accepts_op(code, 1), open);
                assert!(chain_tx::envelope::admit(&bytes, &rules).is_err());
                let mut node = Local::with_rules(rules);
                // The example bidder pays for its own requests.
                if node.signer.key_id() != tx.header.key_id {
                    let asset = node.params.rules.currency_asset;
                    money::credit(&mut node.state, HolderKind::Address, &tx.header.key_id, &asset, 10u128.pow(20))
                        .unwrap();
                    node.publish();
                }
                assert!(draft::precheck(&node.hub.views().unwrap(), &bytes).is_err());
                let answer = routes::handle(&node.hub, &request, &limits);
                if open {
                    assert_eq!(answer.status, 200, "operation {code:04x}");
                    review_auction(&node, &answer.json()["data"], step, &tx);
                } else {
                    assert_eq!(answer.status, 422, "rule {version}, operation {code:04x}");
                }
            }
        }
    }

    // The first chain's clock must re-draft the very same body on its own
    // domain. Check the wallet view without signing or submitting anything.
    fn review_auction(node: &Local, made: &J, step: &J, source: &chain_tx::envelope::SignedTx) {
        let rules = &node.params.rules;
        assert_eq!(made["typedData"]["domain"]["salt"], h32(&rules.network_id));
        assert_ne!(made["txId"], step["receipt"]["txId"]);
        assert_eq!(made["typedData"]["primaryType"], step["typedData"]["primaryType"]);
        assert_eq!(made["typedData"]["message"]["body"], step["typedData"]["message"]["body"]);
        let payload = json!({"unsigned":made["unsigned"],"signatures":[]});
        let read = node.query(Request::post("/v1/describe", &serde_json::to_vec(&payload).unwrap()));
        for key in ["txId", "typedData", "opType", "opVersion"] {
            assert_eq!(read[key], made[key]);
        }
        assert_eq!(read["complete"], false);
        assert_eq!(read["ready"], false);
        assert_eq!(read["submit"], json!([]));
        let mut wire = unhex(made["unsigned"].as_str().unwrap()).unwrap();
        chain_tx::header::encode_signatures(&[], &mut wire);
        let tx = chain_tx::envelope::SignedTx::decode_admitted(&wire, rules).unwrap();
        assert!(tx.signatures.is_empty());
        assert_eq!(tx.header.rule_version, rules.version);
        assert!(tx.action_registry(rules).is_some());
        assert_eq!(made["txId"], h32(&tx.tx_id().unwrap()));
        assert_eq!((tx.op_type, tx.op_version), (source.op_type, source.op_version));
        assert_eq!(tx.header.key_id, source.header.key_id);
        assert_eq!(tx.body, source.body);
        assert!(draft::precheck(&node.hub.views().unwrap(), &wire).is_err());
    }

    // Discovery uses the published rule tables. The wallet in the
    // example signs only on its separate network.
    fn published(version: u32) -> Rules {
        use chain_tx::{ids, rules::FIRST_CHAIN_SWITCH_RULE_VERSION as SWITCH, versions};
        let mut rules = Rules::v1(ids::NETWORK_ID_CHAIN_1);
        for v in 1..=version.min(SWITCH - 1) {
            rules.version = v;
            rules.define(versions::definition(v).unwrap());
            if let Some(params) = versions::entry_params(v) {
                rules.apply_params(&params).unwrap();
            }
        }
        if version == SWITCH {
            rules.version = SWITCH;
            rules.define(versions::definition(SWITCH).unwrap());
            rules.currency_asset = ids::asset_6529();
            rules.min_tx_rule_version = SWITCH;
        }
        rules
    }

    #[test]
    fn discovery_matches_the_definition_in_an_ordinary_build() {
        use chain_tx::{network, rules::FIRST_CHAIN_SWITCH_RULE_VERSION as SWITCH};
        for version in 18..=SWITCH {
            let rules = published(version);
            assert_eq!(rules.joint_19(), version >= 19);
            let node = Local::with_rules(rules.clone());
            let result = node.query(Request::get("/v1/ops"));
            let rows = result["ops"].as_array().unwrap();
            let mut pairs: Vec<_> = rows
                .iter()
                .map(|r| (r["opType"].as_u64().unwrap() as u16, r["opVersion"].as_u64().unwrap() as u16))
                .collect();
            pairs.sort_unstable();
            // The hypothetical switch inherits the definition, but has no
            // retained listing and does not open the row 20 action table.
            let mut expected = if version == SWITCH {
                assert_eq!(rules.ops, published(20).ops);
                let before = published(19).ops;
                for &(t, v) in rules.ops.iter().filter(|pair| !before.contains(pair)) {
                    assert!(!rules.accepts_op(t, v));
                }
                before
            } else {
                rules.ops.to_vec()
            };
            expected.sort_unstable();
            assert_eq!(pairs, expected, "rule {version}");
            let cases = rows
                .iter()
                .filter_map(|r| r["variant"]["cases"].as_array())
                .flatten()
                .filter(|c| c["opType"] == network::PAIR.0 && c["opVersion"] == network::PAIR.1)
                .count();
            assert_eq!(cases, usize::from(version >= 19));
            let limits = Limits::of(&Config::new("127.0.0.1:0".parse().unwrap(), PathBuf::new()));
            let ask = |code: u16, ver: u16| {
                let req =
                    json!({"opType":code,"opVersion":ver,"signer":h(&node.signer.address()),"body":{"amount":"1"}});
                routes::handle(&node.hub, &Request::post("/v1/draft", &serde_json::to_vec(&req).unwrap()), &limits)
            };
            assert_eq!(ask(0xffff, 1).status, 422);
            assert_eq!(ask(0x1006, 2).status, 422);
            let draft = ask(0x1006, 1);
            if version == 18 {
                assert_eq!(draft.status, 422);
                continue;
            }
            assert_eq!(draft.status, 200, "{:?}", draft.json());
            let data = &draft.json()["data"];
            assert_eq!(data["typedData"]["primaryType"], "ProviderBondAdd");
            let payload = json!({"unsigned":data["unsigned"],"signatures":[]});
            let reviewed = node.query(Request::post("/v1/describe", &serde_json::to_vec(&payload).unwrap()));
            assert_eq!(reviewed["typedData"], data["typedData"]);
            assert_eq!(reviewed["txId"], data["txId"]);
            assert_eq!(reviewed["ready"], false);
            let mut bytes = unhex(data["unsigned"].as_str().unwrap()).unwrap();
            chain_tx::header::encode_signatures(&[], &mut bytes);
            let mut tx = chain_tx::envelope::SignedTx::decode_admitted(&bytes, &rules).unwrap();
            let read = |tx: &chain_tx::envelope::SignedTx| chain_api::tx_ops::op_of(tx, &[1; 32]);
            assert_eq!(read(&tx).unwrap().kind, "provider_bond_add");
            for old in (1..=18).chain([u32::MAX]) {
                tx.header.rule_version = old;
                assert!(read(&tx).is_none());
            }
        }
    }

    #[test]
    fn a_key_wallet_cannot_appoint_a_delegate_by_itself() {
        let node = Local::new();
        let request = json!({"opType":"WALLET_DELEGATE_SET","signer":h(&node.signer.address()),"nonceLane":15,"body":{"delegate":h(&[0x42;20])}});
        let ask = Request::post("/v1/draft", &serde_json::to_vec(&request).unwrap());
        let limits = Limits::of(&Config::new("127.0.0.1:0".parse().unwrap(), PathBuf::new()));
        let answer = routes::handle(&node.hub, &ask, &limits);
        assert!(matches!(answer.status, 400 | 422), "{:?}", answer.json());
    }

    #[test]
    fn complete_demo_checks_all_receipts() {
        let demo = example("demo").unwrap();
        let steps = demo["flow"].as_array().unwrap();
        assert_eq!(steps.len(), 20);
        assert!(steps.iter().all(|r| r["receipt"]["code"] == 0 && r["receipt"]["feePaid"] != "0"));
        assert!(matches_replay(&serde_json::to_vec(&demo).unwrap()));
    }

    #[test]
    fn a_custom_draft_returns_an_unsigned_envelope_and_checks_input_size() {
        let flow = allowances();
        let mut request = flow[0]["draftRequest"].clone();
        let (status, answer) = local_draft(&serde_json::to_vec(&request).unwrap());
        assert_eq!(status, 200, "{answer}");
        let data = &answer["data"];
        assert_eq!(data["txId"], flow[0]["receipt"]["txId"]);
        assert_eq!(data["typedData"], flow[0]["typedData"]);
        assert!(data["unsigned"].is_string());
        assert!(data.get("signed").is_none());
        request["opType"] = json!("INVALID");
        assert!(matches!(local_draft(&serde_json::to_vec(&request).unwrap()).0, 400 | 422));
        assert_eq!(local_draft(&vec![0; 1_048_577]).0, 413);
    }

    #[test]
    fn local_definitions_are_visible_only_on_their_own_schedule() {
        let old = Local::with_rules(Rules::rule19_preview(NETWORK));
        let old_ops = old.query(Request::get("/v1/ops"));
        let current = Local::new();
        let current_ops = current.query(Request::get("/v1/ops"));
        let rows = current_ops["ops"].as_array().unwrap();
        let mut discovered: Vec<_> = rows
            .iter()
            .map(|r| (r["opType"].as_u64().unwrap() as u16, r["opVersion"].as_u64().unwrap() as u16))
            .collect();
        discovered.sort_unstable();
        let mut expected = current.params.rules.ops.clone();
        expected.sort_unstable();
        assert_eq!(discovered, expected);
        for (code, version) in [(0xffff, 1), (0x1006, 2)] {
            let body =
                json!({"signer":h(&current.signer.address()),"opType":code,"opVersion":version,"body":{"amount":"1"}});
            assert_eq!(local_draft(&serde_json::to_vec(&body).unwrap()).0, 422);
        }
        for row in chain_tx::devnet::ROWS {
            let matches = |r: &&J| r["opType"] == row.code && r["opVersion"] == 1;
            assert!(!old_ops["ops"].as_array().unwrap().iter().any(|r| matches(&r)));
            assert_eq!(rows.iter().filter(matches).count(), 1);
            let desc = rows.iter().find(matches).unwrap();
            assert_eq!(desc["name"], row.name);
            assert_eq!(desc["primaryType"], row.primary);
            assert_eq!(desc["principalZero"], row.wallet);
            assert_eq!(desc["body"].as_array().unwrap().len(), row.fields().unwrap().len());
        }
        for step in allowances() {
            let body = &step["draftRequest"];
            let request = Request::post("/v1/draft", &serde_json::to_vec(body).unwrap());
            let limits = Limits::of(&Config::new("127.0.0.1:0".parse().unwrap(), PathBuf::new()));
            assert_eq!(routes::handle(&old.hub, &request, &limits).status, 422);
            let bytes = unhex(step["signed"].as_str().unwrap()).unwrap();
            assert!(draft::precheck(&old.hub.views().unwrap(), &bytes).is_err());
            let tx = chain_tx::envelope::SignedTx::decode_admitted(&bytes, &current.params.rules).unwrap();
            let op =
                chain_api::tx_ops::op_of(&tx, &unhex32(step["receipt"]["txId"].as_str().unwrap()).unwrap()).unwrap();
            assert_eq!(op.kind, body["opType"].as_str().unwrap().to_ascii_lowercase());
            assert_eq!(J::Object(op.fields), body["body"]);
        }
    }
}
