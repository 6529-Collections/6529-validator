//! P61 NETWORK proposals and the Main Stage action.
use super::{account, approvals, count, count_key, counted, owner};
use crate::error::{ExecError, Fail};
use crate::handlers::{proposal, proposal_actions, Cx};
use crate::signer::Signer;
use crate::typed::{
    self, Decision, MainStage, NetworkVotes, Proposal, Proposal2, ProposalCount, Roster, StoredProposal, WeightSum,
};
use chain_state::{
    keys,
    queue::{self, Item},
    records,
    state::StateWrite,
};
use chain_tx::{
    codes::{self, Reject},
    hash::{address_word, keccak256, Abi, B32, ZERO32},
    ids,
    network::{self, NetworkCreate, ProposalApprove2, PAIR},
    rules::Rules,
    sig::Native,
    work,
};

/// The seven values that bind a NETWORK vote to its rule.
pub fn policy_hash(r: &Rules) -> B32 {
    let mut values = Vec::with_capacity(20);
    for n in [r.finality_num, r.finality_den, r.floor_num, r.floor_den, r.network_slow_num, r.network_slow_den] {
        values.extend(n.to_be_bytes());
    }
    values.extend(r.network_delay_ms.to_be_bytes());
    Abi::tagged("6529.ProtocolRule.v1").bytes32(&keccak256(b"NETWORK")).bytes32(&keccak256(&values)).hash()
}

pub fn create(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &NetworkCreate) -> Result<(), Fail> {
    let now = cx.block.time_ms;
    let r = &cx.params.rules;
    if o.expires_at <= now {
        return Err(Fail::field(codes::EXPIRED_AT_EXECUTION, 2));
    }
    if o.expires_at - now > r.max_proposal_ms {
        return Err(Fail::field(codes::LIMIT, 2));
    }
    let day = cx.block.cycle_day().ok_or(Fail::field(codes::NOT_FOUND, 6))?;
    let key = keys::roster(day);
    if !records::exists(s, &key)? {
        return Err(Fail::field(codes::NOT_FOUND, 6));
    }
    let roster = typed::get::<Roster, _>(s, &key)?;
    let w = match cx.signer {
        Signer::Wallet { address } | Signer::PreIdentity { address } => address,
        _ => return Err(ExecError::Invariant("a network proposal requires a wallet").into()),
    };
    let me = owner(s, &address_word(w))?;
    let mut weight = 0u128;
    let mut creators = Vec::new();
    for &i in &o.creator_indices {
        if i >= roster.keys {
            return Err(Fail::field(codes::NOT_FOUND, 6));
        }
        let e = cx.rosters.entry_at(day, &roster.top, i)?;
        if owner(s, &e.account)? != me {
            return Err(Fail::field(codes::APPROVAL_NOT_OWN, 6));
        }
        creators.push(e.account);
        if e.active {
            weight += u128::from(e.weight);
        }
    }
    let total = roster.w.checked_sub(roster.f).ok_or(ExecError::Invariant("roster first weight exceeds total"))?;
    if total == 0 || weight * 10000 < u128::from(total) * u128::from(r.network_propose_bps) {
        return Err(Fail::field(codes::CREATOR_NOT_ELIGIBLE, 0));
    }
    let creator = creators[0];
    if creators.iter().any(|&a| a != creator) {
        return Err(Fail::field(codes::APPROVAL_NOT_OWN, 6));
    }
    if proposal_actions::count_of(s, &account(), &ZERO32, &creator)? != 0 {
        return Err(Fail::field(codes::TOO_MANY_PROPOSALS, 0));
    }
    if !network::listed(r, o.action.pair) {
        return Err(Fail::field(codes::UNKNOWN_VERSION, 3));
    }
    match o.action.pair {
        PAIR => (),
        network::FREEZE_APPLY | network::FREEZE_LIFT => (),
        network::OUTBOUND => {
            let action = network::Outbound::parse(&o.action.body).ok_or(Fail::field(codes::FIELD_RULE, 5))?;
            if action.valid_until_ms <= now {
                return Err(Fail::field(codes::EXPIRED_AT_EXECUTION, 5));
            }
        }
        (0x0D03 | 0x0D04 | 0x0D05 | 0x0D07 | 0x1305 | 0x1306, 1) => {
            cx.meter.add(o.action.guard_work_in(r))?;
            crate::handlers::r19_bridge::check_network_create(s, r, o.action.pair.0, &o.action.body).map_err(|e| {
                match e {
                    Fail::Rule(r) => Fail::field(if o.action.pair.0 == 0x1306 { 0x3309 } else { r.code }, 5),
                    other => other,
                }
            })?;
        }
        _ => return Err(Fail::field(codes::UNKNOWN_VERSION, 3)),
    }
    let id = ids::object_id(cx.tx_id, 0, ids::kind::PROPOSAL);
    let p = Proposal2 {
        account: account(),
        creator,
        rule_version: r.version,
        op_type: o.action.pair.0,
        op_version: o.action.pair.1,
        action_hash: o.action.hash().ok_or(ExecError::Invariant("invalid NETWORK action hash"))?,
        action: o.action.stored_bytes().ok_or(ExecError::Invariant("invalid NETWORK action body"))?,
        policy_hash: policy_hash(r),
        snapshot_day: day,
        snapshot_root: roster.top,
        snapshot_total: total,
        snapshot_keys: roster.keys,
        snapshot_active: roster.x,
        created_ms: now,
        expires_ms: o.expires_at,
        status: Proposal::OPEN,
        sums: vec![WeightSum::default()],
        ..Proposal2::default()
    };
    proposal_actions::put(s, &id, &p)?;
    typed::put(s, &keys::network_votes(&id), &NetworkVotes { bits: vec![0; (roster.keys as usize).div_ceil(8)] })?;
    typed::put(s, &count_key(&creator), &ProposalCount { open: 1 })?;
    queue::add(
        s,
        queue::EXPIRY,
        now,
        Item { kind: proposal::PROPOSAL_END, due_time: o.expires_at, object_ref: id, data: vec![] },
    )?;
    Ok(())
}

fn take(s: &dyn StateWrite, cx: &Cx<'_>, id: &B32) -> Result<Proposal2, Fail> {
    let p = match proposal_actions::read(s, id)? {
        None => return Err(Fail::field(codes::NOT_FOUND, 1)),
        Some(StoredProposal::V2(p)) if p.account == account() => p,
        _ => return Err(Fail::field(codes::APPROVAL_FORM, 1)),
    };
    if p.status != Proposal::OPEN
        || p.expires_ms <= cx.block.time_ms
        || p.policy_hash != policy_hash(&cx.params.rules)
        || !network::listed(&cx.params.rules, p.pair())
    {
        return Err(Fail::field(codes::PROPOSAL_CLOSED, 1));
    }
    Ok(p)
}

pub fn approve(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &ProposalApprove2) -> Result<(), Fail> {
    let id = &o.proposal_id;
    let mut p = take(s, cx, id)?;
    let key = keys::network_votes(id);
    let mut votes = typed::get::<NetworkVotes, _>(s, &key)?;
    cx.meter.add(12 * (8 + votes.bits.len() as u64))?;
    for (n, e) in o.entries.iter().enumerate() {
        let k = n as u32 + 1;
        let who = owner(s, &e.account)?;
        let read = crate::tx::policy_read_bytes(s, &who)?.map_or(work::COLD_ABSENT_READ, work::policy_read);
        cx.meter.add(e.work() + read)?;
        let proofs = e.proofs().map(|b| approvals::Proof::parse(e.form, b, k)).collect::<Result<Vec<_>, _>>()?;
        let signers = approvals::recover(s, &cx.params.rules, (id, &p), k, &proofs, &Native, |state, w| {
            Ok(crate::wallet_delegates::record(state, w)?.map(|t| approvals::Term { delegate: t.delegate, seq: t.seq }))
        })?;
        let mut active = Vec::new();
        for &i in &e.indices {
            if i >= p.snapshot_keys {
                return Err(Reject::field(codes::NOT_FOUND, 2, k).into());
            }
            let entry = cx.rosters.entry_at(p.snapshot_day, &p.snapshot_root, i)?;
            if entry.account != e.account {
                return Err(Reject::field(codes::APPROVAL_NOT_OWN, 2, k).into());
            }
            if entry.active {
                active.push((i, entry.weight));
            }
        }
        if signers.cast_test(s, &e.account, cx.block.time_ms)?.is_some() {
            continue;
        }
        if crate::handlers::champion_governance::recused(&p, &who) {
            continue;
        }
        let sum = p.sums.first_mut().ok_or(ExecError::Invariant("network proposal without a sum"))?;
        for (i, weight) in active {
            if !counted(&votes.bits, i) {
                count(&mut votes.bits, i)?;
                sum.sum += u128::from(weight);
                sum.count += 1;
                p.approvals += 1;
            }
        }
    }
    typed::put(s, &key, &votes)?;
    proposal_actions::put(s, id, &p)?;
    Ok(())
}

fn set_designation(s: &mut dyn StateWrite, id: &B32, value: u8, rules: &chain_tx::Rules) -> Result<(), Fail> {
    let key = keys::decision(id);
    let mut d = typed::get::<Decision, _>(s, &key)?;
    d.designation = value;
    // A decision already on stage when the clock changed also keeps the mark.
    if chain_tx::actions::active(rules) {
        d.ever_main_stage = Some(true);
    }
    typed::put(s, &key, &d)?;
    Ok(())
}

fn set_stage(s: &mut dyn StateWrite, p: &Proposal2, rules: &chain_tx::Rules) -> Result<(), Fail> {
    if p.account != account() {
        return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 0));
    }
    let id: B32 = p.action.as_slice().try_into().map_err(|_| ExecError::Invariant("invalid Main Stage decision ID"))?;
    let key = keys::main_stage();
    let old = if records::exists(s, &key)? { typed::get::<MainStage, _>(s, &key)?.decision_id } else { ZERO32 };
    if id == old {
        return Err(Fail::field(codes::DESIGNATION_SAME, 0));
    }
    if id != ZERO32 && !records::exists(s, &keys::decision(&id))? {
        return Err(Fail::field(codes::NOT_FOUND, 0));
    }
    if old != ZERO32 && records::exists(s, &keys::decision(&old))? {
        set_designation(s, &old, 0, rules)?;
    }
    if id == ZERO32 {
        records::remove(s, &key)?;
    } else {
        set_designation(s, &id, 1, rules)?;
        typed::put(s, &key, &MainStage { decision_id: id })?;
    }
    Ok(())
}

/// The stage reached by a NETWORK proposal under the weight and delay
/// checks. An action must still pass its own checks to run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    BelowThreshold,
    StartWait,
    Waiting,
    Run,
}

pub fn verdict(p: &Proposal2, r: &Rules, now: u64) -> Result<Verdict, ExecError> {
    // The counted weight is bounded by the roster's u64 total. The two
    // denominator factors are u16, so both products fit in 96 bits.
    let votes = p.sums.first().ok_or(ExecError::Invariant("network proposal without a sum"))?.sum;
    if votes > u128::from(p.snapshot_active) {
        return Err(ExecError::Invariant("network votes exceed active roster"));
    }
    let floor = u128::from(r.floor_den);
    let base = (u128::from(p.snapshot_active) * floor).max(u128::from(p.snapshot_total) * u128::from(r.floor_num));
    let meets = |num: u16, den: u16| votes * u128::from(den) * floor > base * u128::from(num);
    Ok(if meets(r.finality_num, r.finality_den) {
        Verdict::Run
    } else if !meets(r.network_slow_num, r.network_slow_den) {
        Verdict::BelowThreshold
    } else if p.queued_ms == 0 {
        Verdict::StartWait
    } else if now.saturating_sub(p.queued_ms) < r.network_delay_ms {
        Verdict::Waiting
    } else {
        Verdict::Run
    })
}

/// Mint a single authorization only after the final NETWORK decision.
/// Proposal expiry may remove the proposal but must leave this evidence intact.
fn issue_outbound(s: &mut dyn StateWrite, cx: &Cx<'_>, id: &B32, p: &Proposal2) -> Result<(), Fail> {
    let now = cx.block.time_ms;
    let rules = &cx.params.rules;
    let body = network::decode(network::OUTBOUND, &p.action)
        .ok_or(ExecError::Invariant("invalid stored outbound authorization"))?;
    let action = network::Outbound::parse(&body).ok_or(ExecError::Invariant("invalid stored outbound fields"))?;
    let expected = network::NetworkAction { pair: network::OUTBOUND, body }.hash();
    if expected != Some(p.action_hash) {
        return Err(ExecError::Invariant("outbound action hash mismatch").into());
    }
    if action.valid_until_ms <= now {
        return Err(Fail::field(codes::EXPIRED_AT_EXECUTION, 0));
    }
    let key = keys::outbound_authorization(&network::outbound_event_id(&rules.network_id, id));
    let record = typed::OutboundAuthorization {
        network_id: rules.network_id,
        authority: account(),
        proposal_id: *id,
        policy_hash: p.policy_hash,
        action_hash: p.action_hash,
        destination_chain_id: action.destination_chain_id,
        receiver: action.receiver,
        action_type: action.action_type,
        payload_hash: action.payload_hash,
        issued_at_ms: now,
        valid_from_ms: action.valid_from_ms,
        valid_until_ms: action.valid_until_ms,
    };
    cx.meter.add(work::NetworkQuotes::W1.action)?;
    if records::exists(s, &key)? {
        return Err(Fail::field(codes::PROPOSAL_CLOSED, 1));
    }
    typed::put(s, &key, &record)?;
    Ok(())
}

pub fn execute(s: &mut dyn StateWrite, cx: &Cx<'_>, id: &B32) -> Result<(), Fail> {
    let mut p = take(s, cx, id)?;
    let now = cx.block.time_ms;
    let r = &cx.params.rules;
    match verdict(&p, r, now)? {
        Verdict::BelowThreshold | Verdict::Waiting => return Err(Fail::field(codes::RULE_NOT_MET, 0)),
        Verdict::StartWait => {
            p.queued_ms = now;
            proposal_actions::put(s, id, &p)?;
            return Ok(());
        }
        Verdict::Run => {}
    }
    match p.pair() {
        network::OUTBOUND => issue_outbound(s, cx, id, &p)?,
        PAIR => {
            cx.meter.add(chain_tx::work::NetworkQuotes::W1.action)?;
            set_stage(s, &p, r)?;
        }
        network::FREEZE_APPLY | network::FREEZE_LIFT => {
            crate::handlers::champion_governance::execute_freeze(s, cx, id, &p)?
        }
        (0x0D03 | 0x0D04 | 0x0D05 | 0x0D07 | 0x1305 | 0x1306, 1) => {
            let body =
                network::decode(p.pair(), &p.action).ok_or(ExecError::Invariant("invalid stored NETWORK action"))?;
            crate::handlers::r19_bridge::run_network(s, cx, p.op_type, &body, id).map_err(|e| match e {
                Fail::Rule(r) => Fail::field(r.code, 0),
                other => other,
            })?;
        }
        _ => return Err(Fail::field(codes::PROPOSAL_CLOSED, 1)),
    }
    p.status = Proposal::EXECUTED;
    typed::put(s, &count_key(&p.creator), &ProposalCount { open: 0 })?;
    proposal_actions::put(s, id, &p)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::{RosterEntry, RosterLists};
    use crate::handlers::testkit::{code_of, cx, wallet_header, BLOCK};
    use crate::params::Params;
    use chain_state::State;
    use chain_tx::hash::{unhex, unhex32, word_address};
    use chain_tx::network::ApprovalEntry;
    use chain_tx::ops::Op;

    // P61 vectors-network.json, networkCreate and the first networkApprove case.
    fn b(s: &str) -> B32 {
        unhex32(s).unwrap()
    }
    fn proof() -> [u8; 65] {
        unhex("0x5e2cadbcb1fd21faf1ad72923191042e45d795715c19b1f29a44afea2f61bfc874324d87ab59ae095d06c2019f7d4110cb3ecf362a7c8b96e174dc72499108cb1c").unwrap().try_into().unwrap()
    }
    fn creator() -> B32 {
        use chain_tx::sig::Verifier;
        // Recover the synthetic roster address from the published test
        // digest and signature. The CE record independently checks it.
        let digest = b("0x6d57728564ae1406e3660939cd284087886151db8ccdf9d9e70881db8e6ae2c1");
        address_word(&Native.recover_secp256k1(&digest, &proof()).unwrap())
    }
    fn top() -> B32 {
        b("0xa03e4fae16675620b5e249a2b4c9f25481980c04a5b451b4c1e84d5d6f8d374f")
    }
    struct Lists;
    impl RosterLists for Lists {
        fn len(&self, _: u32) -> Result<u32, ExecError> {
            Ok(8)
        }
        fn entry(&self, _: u32, _: u32) -> Result<RosterEntry, ExecError> {
            panic!("approval must use its snapshot")
        }
        fn entry_at(&self, day: u32, root: &B32, i: u32) -> Result<RosterEntry, ExecError> {
            assert_eq!((day, *root), (20480, top()));
            Ok(RosterEntry {
                account: if i == 0 { [4; 32] } else { creator() },
                key_id: [i as u8; 32],
                pubkey: [0; 48],
                weight: if i == 3 { 200 } else { 300 },
                active: i != 5,
                first: i == 5,
            })
        }
    }

    fn params() -> Params {
        let id = b("0xf2da16732d8b1807cf341522824d9942be9c3d21def66ac1ee79610191c7dedf");
        Params::new(Rules::rule19_preview(id))
    }

    #[test]
    fn network_actions_bind_votes_recuse_targets_and_dispatch_once() {
        check_actions(19, 19);
    }

    #[test]
    fn network_replays_historical_calldata_and_carries_open_votes_across_switch() {
        let switch = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
        check_actions(19, switch);
        check_actions(switch, switch);
    }

    fn check_actions(created: u32, executed: u32) {
        use crate::handlers::{champion_governance, testkit::principal};
        use crate::typed::{EthLine, EthLineOf};
        use chain_tx::bridge::{self, kind, status};
        use chain_tx::{
            envelope::SignedTx,
            eth_lines::{state, EthLineRole},
            header::TxHeader,
            schema::Value,
            testing::Wallet,
        };
        let voter = Wallet::from_seed(b"network draft voter");
        let address = address_word(&voter.address());
        struct Single(B32);
        impl RosterLists for Single {
            fn len(&self, _: u32) -> Result<u32, ExecError> {
                Ok(1)
            }
            fn entry(&self, _: u32, _: u32) -> Result<RosterEntry, ExecError> {
                panic!("snapshot required")
            }
            fn entry_at(&self, day: u32, root: &B32, i: u32) -> Result<RosterEntry, ExecError> {
                assert_eq!((day, *root, i), (20480, top(), 0));
                Ok(RosterEntry {
                    account: self.0,
                    key_id: [3; 32],
                    pubkey: [0; 48],
                    weight: 1000,
                    active: true,
                    first: false,
                })
            }
        }
        let mut old = Rules::rule19_devnet([9; 32]);
        chain_tx::delivery::set_entry_values(&mut old);
        bridge::set_entry_values(&mut old);
        old.outbox_value_register = 1;
        old.outbox_open_register = 2;
        old.outbox_end_tries = 1;
        old.max_line_contracts = 2;
        let params_for = |v| {
            Params::new(if v == chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
                Rules {
                    version: chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION,
                    min_tx_rule_version: chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION,
                    issuance_start_day: 20480,
                    currency_asset: ids::asset_6529(),
                    ..old.clone()
                }
            } else {
                old.clone()
            })
        };
        let params = params_for(created);
        let after = params_for(executed);
        let h = wallet_header();
        let signer = Signer::Wallet { address: voter.address() };
        let block = crate::params::Block { time_ms: 1769475600000, ..BLOCK };
        let lists = Single(address);
        let champion = [7; 32];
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
        let cancel = network::NetworkAction {
            pair: (0x0D04, 1),
            body: Value::Struct(vec![Value::Uint(9), Value::b32(&[6; 32])]),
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
        for (mut action, recused) in [
            (line.clone(), false),
            (lower, false),
            (successor, false),
            (network::NetworkAction::main_stage([9; 32]), false),
            (call(604_800, vec![8; 2500]), false),
            (
                network::NetworkAction {
                    pair: cancel.pair,
                    body: Value::Struct(vec![Value::Uint(0), Value::b32(&[6; 32])]),
                },
                false,
            ),
            (cancel.clone(), false),
            (freeze(network::FREEZE_APPLY, address), true),
            (freeze(network::FREEZE_LIFT, address), true),
            (freeze(network::FREEZE_APPLY, champion), false),
            (freeze(network::FREEZE_LIFT, champion), false),
            (end(0, 0), false),
        ] {
            let mut c = cx(&h, &signer, &params);
            c.rosters = &lists;
            c.block = &block;
            let mut s = State::new();
            typed::put(
                &mut s,
                &keys::roster(20480),
                &Roster { keys: 1, top: top(), x: 1000, w: 1000, ..Roster::default() },
            )
            .unwrap();
            let mut cp = principal();
            cp.flags = chain_tx::champions::PRINCIPAL_CHAMPION;
            typed::put(&mut s, &keys::principal(&champion), &cp).unwrap();
            typed::put(&mut s, &keys::decision(&[9; 32]), &Decision { status: 2, ..Default::default() }).unwrap();
            for index in 1..=5 {
                let account = [index as u8; 20];
                let role = if index <= 3 { EthLineRole::CONSUMPTION_REGISTER } else { EthLineRole::W6529_GATEWAY };
                typed::put(
                    &mut s,
                    &keys::eth_line(index),
                    &EthLine { account, role, state: state::LIVE, ..Default::default() },
                )
                .unwrap();
                typed::put(&mut s, &keys::eth_line_of(&account), &EthLineOf { line: index }).unwrap();
            }
            // Supply the pre-existing line or call a successful move, limit or void requires.
            if matches!(action.pair.0, 0x0D05 | 0x1306) {
                crate::handlers::r19_bridge::run_network(&mut s, &c, 0x1305, &line.body, &[5; 32]).unwrap();
            }
            if action.pair.0 == 0x0D04 && action != cancel {
                crate::handlers::r19_bridge::run_network(&mut s, &c, 0x0D03, &call(604800, vec![]).body, &[5; 32])
                    .unwrap();
                let entry = typed::get::<typed::OutboxEntry, _>(&s, &keys::outbox_entry(0)).unwrap();
                action.body = Value::Struct(vec![Value::Uint(0), Value::b32(&entry.entry_id)]);
            }
            let op = NetworkCreate {
                account: account(),
                expires_at: block.time_ms + 10000,
                action,
                creator_indices: vec![0],
            };
            op.check(&params.rules).unwrap();
            if op.action.pair.0 == 0x0D03 {
                assert_eq!(op.action.guard_work(), 5000);
                for invalid in [call(604_799, vec![8; 2500]), call(604_800, vec![])] {
                    assert_eq!(
                        NetworkCreate { action: invalid, ..op.clone() }.check(&params.rules),
                        Err(Reject::field(codes::FIELD_RULE, 5, 0))
                    );
                }
            }
            let mut tx = SignedTx {
                network_id: params.rules.network_id,
                header: TxHeader {
                    rule_version: created,
                    key_id: address,
                    key_type: 1,
                    fee_mode: 3,
                    ..TxHeader::default()
                },
                op_type: 0x0108,
                op_version: 2,
                body: Op::NetworkCreate(op.clone()).to_value(),
                signatures: vec![],
            };
            let original = tx.tx_id().unwrap();
            tx.signatures.push(voter.entry(&original));
            c.tx_id = &original;
            let bytes = tx.encode().unwrap();
            let decoded = SignedTx::decode_admitted(&bytes, &params.rules).unwrap();
            assert_eq!(Op::from_value(0x0108, &decoded.body).unwrap(), Op::NetworkCreate(op.clone()));
            if op.action.pair.0 == 0x0D07 {
                let before = s.roots();
                assert_eq!(
                    create(&mut s, &c, &NetworkCreate { action: end(1, 123), ..op.clone() }),
                    Err(Fail::field(0x2D0D, 5))
                );
                assert_eq!(s.roots(), before);
            }
            create(&mut s, &c, &op).unwrap();
            let id = ids::proposal_id(c.tx_id);
            c.params = &after;
            let p = take(&s, &c, &id).unwrap();
            assert_eq!(p.rule_version, created);
            assert_eq!(after.rules.accepts_rule_version(created), created == executed);
            // Historical bytes remain reproducible even when a fresh submission
            // with the old rule version is no longer eligible.
            // A header cannot select a private schema by itself. A replay
            // uses the creation rules even after the active version changes.
            assert_eq!(SignedTx::decode(&bytes), Err(Reject::field(codes::BAD_ENUM, 3, 0)));
            let original_tx = SignedTx::decode_admitted(&bytes, &params.rules).unwrap();
            assert_eq!(original_tx.encode().unwrap(), bytes);
            assert_eq!(ids::proposal_id(&original_tx.tx_id().unwrap()), id);
            let Op::NetworkCreate(original_create) = Op::from_value(0x0108, &original_tx.body).unwrap() else {
                panic!()
            };
            assert_eq!(original_create.action.hash(), Some(p.action_hash));
            assert_eq!(original_create.action.stored_bytes(), Some(p.action.clone()));
            assert_eq!(p.pair(), op.action.pair);
            assert_eq!(Some(p.action_hash), op.action.hash());
            let stored = network::decode(p.pair(), &p.action).unwrap();
            if p.op_type == 0x0D03 {
                assert_eq!(stored, call(604800, vec![]).body);
                assert_ne!(Some(p.action_hash), call(604800, vec![]).hash());
                assert!(p.action.len() <= 512);
            } else {
                assert_eq!(stored, op.action.body);
            }
            let digest = approvals::direct_digest(&params.rules.network_id, &id, &p);
            let mut unrelated = p.clone();
            unrelated.op_type = if p.pair() == PAIR { network::FREEZE_APPLY.0 } else { PAIR.0 };
            assert_ne!(digest, approvals::direct_digest(&params.rules.network_id, &id, &unrelated));
            let e = ApprovalEntry {
                form: 1,
                account: address,
                indices: vec![0],
                proof: voter.sign(&digest).to_vec(),
                co_proofs: vec![],
            };
            let vote = ProposalApprove2 { proposal_id: id, entries: vec![e] };
            let mut stale = after.clone();
            stale.rules.network_delay_ms += 1;
            c.params = &stale;
            let before = s.roots();
            assert_eq!(approve(&mut s, &c, &vote), Err(Fail::field(codes::PROPOSAL_CLOSED, 1)));
            assert_eq!(execute(&mut s, &c, &id), Err(Fail::field(codes::PROPOSAL_CLOSED, 1)));
            assert_eq!(s.roots(), before);
            c.params = &after;
            approve(&mut s, &c, &vote).unwrap();
            let p = take(&s, &c, &id).unwrap();
            assert_eq!((p.snapshot_active, p.snapshot_total), (1000, 1000));
            if recused {
                assert_eq!((p.approvals, p.sums[0].sum), (0, 0));
                assert_eq!(code_of(execute(&mut s, &c, &id)), codes::RULE_NOT_MET);
                continue;
            }
            assert_eq!((p.approvals, p.sums[0].sum), (1, 1000));
            if p.op_type == 0x0D04 && p.action_hash == cancel.hash().unwrap() {
                let before = s.roots();
                assert_eq!(execute(&mut s, &c, &id), Err(Fail::field(codes::NOT_FOUND, 0)));
                assert_eq!(s.roots(), before);
                continue;
            }
            execute(&mut s, &c, &id).unwrap();
            if p.op_type == 0x0D03 {
                let e = typed::get::<typed::OutboxEntry, _>(&s, &keys::outbox_entry(0)).unwrap();
                assert_eq!((e.issuer, e.origin, e.policy_hash), (network::account(), id, p.policy_hash));
            }
            assert_eq!(
                champion_governance::frozen(&s, &champion, block.time_ms).unwrap(),
                p.pair() == network::FREEZE_APPLY
            );
            assert_eq!(code_of(execute(&mut s, &c, &id)), codes::PROPOSAL_CLOSED);
        }
    }

    // Compare the unsigned outer envelopes with P61's independently
    // encoded bodies. The inner proof is the published approval fixture.
    fn replay_op(rules: &Rules, op: Op, expected: &str) -> Op {
        use chain_tx::{envelope::SignedTx, header::TxHeader};
        let t = SignedTx {
            network_id: rules.network_id,
            header: TxHeader { rule_version: 19, key_id: creator(), key_type: 1, fee_mode: 3, ..TxHeader::default() },
            op_type: op.code(),
            op_version: op.version(),
            body: op.to_value(),
            signatures: vec![],
        };
        let raw = t.encode().unwrap();
        assert_eq!(keccak256(&raw), b(expected));
        // The published P61 domain is a historical fixture, outside the
        // admitted preview domains. Keep its exact byte hash and verify
        // rejection there. Round-trip the same unsigned envelope on an
        // explicit rehearsal domain, then restore the published domain
        // before checking its bytes and running the native proof vectors.
        assert!(!rules.private_base_19());
        assert_eq!(SignedTx::decode_admitted(&raw, rules), Err(Reject::new(codes::UNKNOWN_VERSION)));
        let preview = Rules::rule19_preview([7; 32]);
        assert!(preview.private_base_19());
        assert!(t.signatures.is_empty());
        let rehearsal = SignedTx { network_id: preview.network_id, ..t.clone() };
        let encoded = rehearsal.encode().unwrap();
        assert_eq!(&encoded[..4], &raw[..4]);
        assert_eq!(&encoded[36..], &raw[36..]);
        let mut read = SignedTx::decode_admitted(&encoded, &preview).unwrap();
        assert_eq!(read, rehearsal);
        read.network_id = rules.network_id;
        assert_eq!(read, t);
        assert_eq!(read.encode().unwrap(), raw);
        Op::from_value(read.op_type, &read.body).unwrap()
    }

    fn proposal_digest(p: &Proposal2) -> B32 {
        let bytes = records::encode_value_in(keys::family::PROPOSAL, 2, p.to_fields()).unwrap();
        keccak256(&bytes[4..])
    }

    #[test]
    fn network_create_and_native_approval_use_p61_snapshot_and_digest() {
        let mut s = State::new();
        let params = params();
        let h = wallet_header();
        let signer = Signer::Wallet { address: word_address(&creator()).unwrap() };
        let block = crate::params::Block { time_ms: 1769475600000, ..BLOCK };
        let mut c = cx(&h, &signer, &params);
        c.rosters = &Lists;
        c.block = &block;
        assert_eq!(policy_hash(&params.rules), b("0x73a049cb8b806417adb09ba66c62ec4e8a9ae9bbaeec063bdcd124daeaee42c7"));
        assert_eq!(account(), network::account());
        let o = NetworkCreate {
            account: account(),
            expires_at: 1770339600000,
            action: network::NetworkAction::main_stage(b(
                "0x1fae67defce9cf830595b13a141c9a2979b54450221cc4bbbc35ae8e68e18d79",
            )),
            creator_indices: vec![3, 6],
        };
        assert_eq!(code_of(create(&mut s, &c, &o)), codes::NOT_FOUND);
        typed::put(
            &mut s,
            &keys::roster(20480),
            &Roster { keys: 8, top: top(), x: 850, w: 1400, f: 400, ..Roster::default() },
        )
        .unwrap();
        assert_eq!(
            code_of(create(&mut s, &c, &NetworkCreate { creator_indices: vec![5], ..o.clone() })),
            codes::CREATOR_NOT_ELIGIBLE
        );
        let create_op = replay_op(
            &params.rules,
            Op::NetworkCreate(o.clone()),
            "0x98c344bef8a75605f05a15c6b7d23b733a9ba37d4a0dcc440cb28fc36468a5fe",
        );
        crate::handlers::run(&mut s, &c, &create_op).unwrap();
        assert_eq!(code_of(create(&mut s, &c, &o)), codes::TOO_MANY_PROPOSALS);
        let generated = ids::object_id(c.tx_id, 0, ids::kind::PROPOSAL);
        let p = take(&s, &c, &generated).unwrap();
        let bytes = records::encode_value_in(keys::family::PROPOSAL, 2, p.to_fields()).unwrap();
        assert_eq!(&bytes[4..],unhex("0x20009f3ba04b64cc3350726317d6083707a53c4dbd093fbb7cfc82687af0d770000000000000000000000000c1d75bc6e04ccbc8d1cad78f7a51ce0340136e1b000000130d0800013d37a96b45466d3156fd8733e935ab06b114500f6ab74335c9912ea693c2bbdd000000201fae67defce9cf830595b13a141c9a2979b54450221cc4bbbc35ae8e68e18d790073a049cb8b806417adb09ba66c62ec4e8a9ae9bbaeec063bdcd124daeaee42c700005000a03e4fae16675620b5e249a2b4c9f25481980c04a5b451b4c1e84d5d6f8d374f00000000000003e8000000080000019bfcf6ee800000019c30768680000000000000000001000000000001000000000000000000000000000000000000000000000000000000000000035200000000").unwrap());
        // The published signature binds the vector's proposal ID.
        let id = b("0x4fc70fd3d4ee65d7bd9385ecf1e1d0f1c88ecd1ef4b9de8179317a27bb1988b2");
        proposal_actions::put(&mut s, &id, &p).unwrap();
        typed::put(&mut s, &keys::network_votes(&id), &NetworkVotes { bits: vec![0] }).unwrap();
        let e = ApprovalEntry {
            form: 1,
            account: creator(),
            indices: vec![3, 6],
            proof: proof().to_vec(),
            co_proofs: vec![],
        };
        let mut a =
            ProposalApprove2 { proposal_id: id, entries: vec![e.clone(), ApprovalEntry { indices: vec![0], ..e }] };
        assert_eq!(approve(&mut s, &c, &a), Err(Reject::field(codes::APPROVAL_NOT_OWN, 2, 2).into()));
        assert_eq!(take(&s, &c, &id).unwrap().approvals, 0);
        a.entries.pop();
        let approval = replay_op(
            &params.rules,
            Op::ProposalApprove2(a),
            "0x9a3ed37c0e54f04ce2163cfb80b113378249ac78bb4c30f7e77e4df3c7b45b82",
        );
        for _ in 0..2 {
            crate::handlers::run(&mut s, &c, &approval).unwrap();
            assert_eq!(
                proposal_digest(&take(&s, &c, &id).unwrap()),
                b("0xfdc9f87a5741ea03f722b3374f333a1e88070ed77c78c721788c56221f52fa42")
            );
        }
        let p = take(&s, &c, &id).unwrap();
        assert_eq!((p.approvals, p.sums[0].sum, p.sums[0].count), (2, 500, 2));
        assert_eq!(typed::get::<NetworkVotes, _>(&s, &keys::network_votes(&id)).unwrap().bits, vec![0x48]);
        let execute_op = replay_op(
            &params.rules,
            Op::ProposalExecute2(id),
            "0x48e7e34a559843d62b5c906150385260b341a95f8d87cb95b72a6acfe0413f7a",
        );
        crate::handlers::run(&mut s, &c, &execute_op).unwrap();
        let queued = take(&s, &c, &id).unwrap();
        assert_eq!(queued.queued_ms, block.time_ms);
        assert_eq!(proposal_digest(&queued), b("0xcfe5168e6273a4f475fef0b72c850d9acdc85b23e3f9e8f3ff2c7c7854fd18c2"));
    }

    #[test]
    fn network_votes_must_exceed_both_the_active_and_floor_thresholds() {
        let params = params();
        let r = &params.rules;
        // With 480 active the half-total floor of 600 governs. With
        // 900 active the active roster governs instead.
        for (active, slow, fast) in [(480, 300, 400), (900, 450, 600)] {
            let mut p = Proposal2 {
                snapshot_active: active,
                snapshot_total: 1200,
                sums: vec![WeightSum { sum: slow, count: 1 }],
                ..Proposal2::default()
            };
            assert_eq!(verdict(&p, r, 1).unwrap(), Verdict::BelowThreshold);
            p.sums[0].sum += 1;
            assert_eq!(verdict(&p, r, 1).unwrap(), Verdict::StartWait);
            p.queued_ms = 1;
            p.sums[0].sum = fast;
            assert_eq!(verdict(&p, r, r.network_delay_ms).unwrap(), Verdict::Waiting);
            assert_eq!(verdict(&p, r, r.network_delay_ms + 1).unwrap(), Verdict::Run);
            p.sums[0].sum += 1;
            assert_eq!(verdict(&p, r, 1).unwrap(), Verdict::Run);
            p.sums[0].sum = u128::from(active) + 1;
            assert!(verdict(&p, r, 1).is_err());
        }
    }

    #[test]
    fn network_execute_queues_once_then_retries_failed_action_and_clears() {
        let mut s = State::new();
        let params = params();
        let h = wallet_header();
        let signer = Signer::Wallet { address: word_address(&creator()).unwrap() };
        let mut c = cx(&h, &signer, &params);
        let id = [7; 32];
        let decision = [9; 32];
        let mut p = Proposal2 {
            account: account(),
            creator: creator(),
            policy_hash: policy_hash(&params.rules),
            status: Proposal::OPEN,
            op_type: PAIR.0,
            op_version: PAIR.1,
            action: decision.to_vec(),
            expires_ms: u64::MAX,
            snapshot_active: 900,
            snapshot_total: 1000,
            sums: vec![WeightSum { sum: 450, count: 1 }],
            ..Proposal2::default()
        };
        proposal_actions::put(&mut s, &id, &p).unwrap();
        assert_eq!(code_of(execute(&mut s, &c, &id)), codes::RULE_NOT_MET);
        p.sums[0].sum = 451;
        proposal_actions::put(&mut s, &id, &p).unwrap();
        crate::handlers::run(&mut s, &c, &Op::ProposalExecute2(id)).unwrap();
        assert_eq!(take(&s, &c, &id).unwrap().queued_ms, BLOCK.time_ms);
        assert_eq!(code_of(execute(&mut s, &c, &id)), codes::RULE_NOT_MET);
        let later = crate::params::Block { time_ms: BLOCK.time_ms + params.network_delay_ms, ..BLOCK };
        c.block = &later;
        assert_eq!(code_of(execute(&mut s, &c, &id)), codes::NOT_FOUND);
        assert!(take(&s, &c, &id).is_ok());
        typed::put(&mut s, &keys::decision(&decision), &Decision { status: 4, ..Decision::default() }).unwrap();
        execute(&mut s, &c, &id).unwrap();
        assert_eq!(code_of(execute(&mut s, &c, &id)), codes::PROPOSAL_CLOSED);
        let d = typed::get::<Decision, _>(&s, &keys::decision(&decision)).unwrap();
        assert_eq!((d.status, d.designation), (4, 1));
        assert_eq!(code_of(set_stage(&mut s, &p, &params.rules)), codes::DESIGNATION_SAME);
        p.sums[0].sum = 601;
        p.action = ZERO32.to_vec();
        proposal_actions::put(&mut s, &id, &p).unwrap();
        execute(&mut s, &c, &id).unwrap();
        assert!(!records::exists(&s, &keys::main_stage()).unwrap());
        assert_eq!(typed::get::<Decision, _>(&s, &keys::decision(&decision)).unwrap().designation, 0);
    }

    // Isolated synthetic tests of the proposal-only forms. This module
    // is a child of operations::tests and uses its existing fixture helpers.
    mod scoped_bridge {
        use super::*;
        use crate::handlers::run;
        use crate::meter::{Meter, Metered};
        use crate::typed::{EthLine, EthLineOf, OutboxEntry};
        use chain_tx::{
            bridge::{self, kind, status},
            envelope::SignedTx,
            eth_lines::{state, EthLineRole},
            header::TxHeader,
            network::NetworkAction,
            outbox::{self as eth_outbox, EntryFields},
            r19_bridge::{CALL, LIMIT, MOVE, SET, VOID},
            schema::Value,
            testing::Wallet,
        };
        const TIME: u64 = 1_769_475_600_000;
        const AT: u32 = 20_480;
        const DAY: u64 = 86_400_000;

        struct Two(B32, u64);
        impl RosterLists for Two {
            fn len(&self, _: u32) -> Result<u32, ExecError> {
                Ok(2)
            }
            fn entry(&self, _: u32, _: u32) -> Result<RosterEntry, ExecError> {
                panic!("snapshot required")
            }
            fn entry_at(&self, day: u32, root: &B32, i: u32) -> Result<RosterEntry, ExecError> {
                assert_eq!((day, *root), (AT, top()));
                assert!(i < 2);
                Ok(RosterEntry {
                    account: if i == 0 { self.0 } else { [8; 32] },
                    key_id: [(i + 1) as u8; 32],
                    pubkey: [0; 48],
                    weight: if i == 0 { self.1 } else { 1000 - self.1 },
                    active: true,
                    first: false,
                })
            }
        }

        const SWITCH: u32 = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;

        fn selected(v: u32, configured: bool, successor: bool) -> Params {
            let mut r = Rules::v1(ids::NETWORK_ID_CHAIN_1);
            for version in 1..=v {
                r.version = version;
                r.define(chain_tx::versions::definition(version).unwrap());
                if let Some(values) = chain_tx::versions::entry_params(version) {
                    r.apply_params(&values).unwrap();
                }
            }
            // These synthetic blocks start an hour after the fixture's midnight.
            // A real schedule supplies this timestamp on entry to Rule 20.
            let active = matches!(v, 20 | 21);
            if active {
                r.actions_since_ms = u64::from(AT) * DAY;
            }
            if v == SWITCH {
                r.currency_asset = ids::asset_6529();
                r.min_tx_rule_version = SWITCH;
                r.issuance_start_day = 20810;
            }
            assert!(r.joint_19());
            assert_eq!((r.outbox_value_register, r.outbox_open_register, r.max_line_contracts), (0, 0, 1));
            // A laboratory register pair and, separately, a hypothetical two-contract
            // window. Neither is a change to the version table.
            if configured {
                r.outbox_value_register = 1;
                r.outbox_open_register = 2;
            }
            if successor {
                r.max_line_contracts = 2;
            }
            assert!(r.joint_19());
            let mut expected =
                vec![PAIR, network::FREEZE_APPLY, network::FREEZE_LIFT, (CALL, 1), (VOID, 1), (LIMIT, 1)];
            if active {
                expected.push((chain_tx::actions::REGISTER_END, 1));
            }
            expected.extend([(SET, 1), (MOVE, 1)]);
            if active {
                expected.push(network::OUTBOUND);
            }
            assert_eq!(network::listed_pairs(&r).collect::<Vec<_>>(), expected);
            Params::new(r)
        }
        fn world() -> State {
            let mut s = State::new();
            typed::put(
                &mut s,
                &keys::roster(AT),
                &Roster { keys: 2, top: top(), x: 1000, w: 1000, ..Default::default() },
            )
            .unwrap();
            for i in 1..=5 {
                let account = [i as u8; 20];
                let role = if i <= 3 { EthLineRole::CONSUMPTION_REGISTER } else { EthLineRole::W6529_GATEWAY };
                typed::put(
                    &mut s,
                    &keys::eth_line(i),
                    &EthLine { account, role, state: state::LIVE, ..Default::default() },
                )
                .unwrap();
                typed::put(&mut s, &keys::eth_line_of(&account), &EthLineOf { line: i }).unwrap();
            }
            s
        }

        fn create_line() -> NetworkAction {
            NetworkAction {
                pair: (SET, 1),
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
            }
        }
        fn lower(a: u8) -> NetworkAction {
            NetworkAction {
                pair: (LIMIT, 1),
                body: Value::Struct(vec![Value::Bytes(vec![a; 20]), Value::Uint(2), Value::Uint(102)]),
            }
        }
        fn next() -> NetworkAction {
            NetworkAction {
                pair: (MOVE, 1),
                body: Value::Struct(vec![
                    Value::b32(&bridge::line_id(1)),
                    Value::b32(&address_word(&[5; 20])),
                    Value::Uint(3),
                    Value::Uint(0),
                    Value::Uint(2),
                ]),
            }
        }

        fn exercise(
            s: &mut State,
            start: &Params,
            end: &Params,
            action: NetworkAction,
            weight: u64,
            failure: Option<u16>,
        ) -> B32 {
            let voter = Wallet::from_seed(b"network draft voter");
            let address = address_word(&voter.address());
            let signer = Signer::Wallet { address: voter.address() };
            let roster = Two(address, weight);
            let header = TxHeader {
                rule_version: start.rules.version,
                key_id: address,
                key_type: 1,
                fee_mode: 3,
                ..TxHeader::default()
            };
            let delay = start.rules.network_delay_ms;
            let block = crate::params::Block { time_ms: TIME, ..BLOCK };
            let expires_at = TIME + delay + 1;
            let c = NetworkCreate { account: account(), expires_at, action, creator_indices: vec![0] };
            c.check(&start.rules).unwrap();
            let op = Op::NetworkCreate(c.clone());
            let tx = SignedTx {
                network_id: start.rules.network_id,
                header: header.clone(),
                op_type: 0x0108,
                op_version: 2,
                body: op.to_value(),
                signatures: vec![],
            };
            let bytes = tx.encode().unwrap();
            assert!(SignedTx::decode(&bytes).is_err());
            let got = SignedTx::decode_admitted(&bytes, &start.rules).unwrap();
            assert_eq!(got, tx);
            assert_eq!(Op::from_value(got.op_type, &got.body).unwrap(), op);
            let tid = got.tx_id().unwrap();
            let id = ids::proposal_id(&tid);
            let mut call = cx(&header, &signer, start);
            call.block = &block;
            call.rosters = &roster;
            call.tx_id = &tid;
            run(s, &call, &op).unwrap();
            let before = s.roots();
            assert_eq!(code_of(run(s, &call, &op)), codes::TOO_MANY_PROPOSALS);
            assert_eq!(code_of(execute(s, &call, &id)), codes::RULE_NOT_MET);
            assert_eq!(s.roots(), before);
            call.params = end;
            let p = take(s, &call, &id).unwrap();
            assert_eq!(p.rule_version, start.rules.version);
            assert_eq!(p.snapshot_root, top());
            assert_eq!(p.pair(), c.action.pair);
            assert_eq!(Some(p.action_hash), c.action.hash());
            assert_eq!(Some(p.action.clone()), c.action.stored_bytes());
            let stored = network::decode(p.pair(), &p.action).unwrap();
            if p.pair() == (CALL, 1) {
                let mut fields = c.action.body.as_struct().unwrap().to_vec();
                let supplied = fields[8].as_bytes().unwrap();
                assert_eq!(fields[7], Value::b32(&keccak256(supplied)));
                let had_data = !supplied.is_empty();
                fields[8] = Value::Bytes(vec![]);
                assert_eq!(stored, Value::Struct(fields));
                let reduced = NetworkAction { pair: p.pair(), body: stored };
                assert_eq!(reduced.hash().unwrap() != p.action_hash, had_data);
            } else {
                assert_eq!(stored, c.action.body);
            }
            let digest = approvals::direct_digest(&start.rules.network_id, &id, &p);
            let entry = ApprovalEntry {
                form: 1,
                account: address,
                indices: vec![0],
                proof: voter.sign(&digest).to_vec(),
                co_proofs: vec![],
            };
            let vote = Op::ProposalApprove2(ProposalApprove2 { proposal_id: id, entries: vec![entry] });
            let mut altered = end.clone();
            altered.rules.network_delay_ms += 1;
            call.params = &altered;
            assert_eq!(code_of(run(s, &call, &vote)), codes::PROPOSAL_CLOSED);
            assert_eq!(s.roots(), before);
            call.params = end;
            run(s, &call, &vote).unwrap();
            run(s, &call, &vote).unwrap();
            let approved = take(s, &call, &id).unwrap();
            assert_eq!((approved.approvals, approved.sums[0].sum), (1, u128::from(weight)));
            let proposals = s.roots();
            let expired = crate::params::Block { time_ms: expires_at, ..BLOCK };
            call.block = &expired;
            assert_eq!(code_of(execute(s, &call, &id)), codes::PROPOSAL_CLOSED);
            assert_eq!(s.roots(), proposals);
            call.block = &block;
            let early = crate::params::Block { time_ms: TIME + delay - 1, ..BLOCK };
            let due = crate::params::Block { time_ms: TIME + delay, ..BLOCK };
            if weight == 600 {
                execute(s, &call, &id).unwrap();
                let waiting = take(s, &call, &id).unwrap();
                assert_eq!(waiting.queued_ms, TIME);
                let root = s.roots();
                call.block = &early;
                assert_eq!(code_of(execute(s, &call, &id)), codes::RULE_NOT_MET);
                assert_eq!(s.roots(), root);
                call.block = &due;
            }

            let snapshot = s.fork();
            let meter = Meter::unlimited();
            let mut dispatch = cx(&header, &signer, end);
            dispatch.block = call.block;
            dispatch.rosters = &roster;
            dispatch.meter = &meter;
            let result = run(&mut Metered::new(s, &snapshot, &meter), &dispatch, &Op::ProposalExecute2(id));
            if let Some(code) = failure {
                assert_eq!(code_of(result), code);
                assert_eq!(snapshot.roots(), s.roots());
                assert_eq!(take(s, &dispatch, &id).unwrap().status, Proposal::OPEN);
                assert_eq!(typed::get::<ProposalCount, _>(s, &count_key(&p.creator)).unwrap().open, 1);
                return id;
            }
            result.unwrap();
            let (work, cap) = match p.pair() {
                network::FREEZE_APPLY => (67_900, network::PAUSE_ACTION_BOUND.1),
                network::FREEZE_LIFT => {
                    let who: B32 = p.action.as_slice().try_into().unwrap();
                    let live =
                        crate::handlers::champion_governance::frozen_read(&snapshot, &who, dispatch.block.time_ms)
                            .unwrap();
                    (if live { 67_100 } else { 18_100 }, network::PAUSE_ACTION_BOUND.1)
                }
                _ => chain_tx::r19_bridge::network_work_in(p.op_type, &end.rules).unwrap(),
            };
            assert_eq!(meter.op_work(), work);
            assert!(meter.handler_bytes() <= cap);
            println!(
                "BRIDGE {} {} {:04x} {} {} {}",
                start.rules.version,
                end.rules.version,
                p.op_type,
                weight,
                meter.op_work(),
                meter.handler_bytes()
            );
            let Some(StoredProposal::V2(finished)) = proposal_actions::read(s, &id).unwrap() else {
                panic!("stored execution")
            };
            assert_eq!(finished.status, Proposal::EXECUTED);
            assert_eq!(typed::get::<ProposalCount, _>(s, &count_key(&p.creator)).unwrap().open, 0);
            let root = s.roots();
            assert_eq!(code_of(execute(s, &dispatch, &id)), codes::PROPOSAL_CLOSED);
            assert_eq!(s.roots(), root);
            id
        }

        fn pause(pair: (u16, u16), champion: B32) -> NetworkAction {
            NetworkAction { pair, body: Value::Struct(vec![Value::b32(&champion)]) }
        }

        fn champion_world(id: &B32) -> State {
            let mut s = world();
            let mut p = crate::handlers::testkit::principal();
            p.flags = chain_tx::champions::PRINCIPAL_CHAMPION;
            typed::put(&mut s, &keys::principal(id), &p).unwrap();
            s
        }

        #[test]
        fn network_pause_starts_on_execution_and_ends_from_creation() {
            use crate::handlers::champion_governance::{frozen, frozen_at_anchor};
            let id = [0xe7; 32];
            for (a, b) in [(19, 19), (19, 20), (20, 20), (19, SWITCH), (20, SWITCH), (SWITCH, SWITCH)] {
                let start = selected(a, false, false);
                let finish = selected(b, false, false);
                assert_eq!(start.rules.network_delay_ms, 604_800_000);
                for weight in [600, 800] {
                    let mut s = champion_world(&id);
                    let at = TIME + if weight == 600 { start.rules.network_delay_ms } else { 0 };
                    let expires = TIME + 90 * 86_400_000;
                    exercise(&mut s, &start, &finish, pause(network::FREEZE_APPLY, id), weight, None);
                    for (t, value) in [(at - 1, false), (at, true), (expires - 1, true), (expires, false)] {
                        assert_eq!(frozen(&s, &id, t).unwrap(), value);
                    }
                    assert!(!frozen_at_anchor(&s, &id, at - 1, at).unwrap());
                    assert!(frozen_at_anchor(&s, &id, at, at).unwrap());
                }
            }
        }

        #[test]
        fn network_lift_after_the_wait_keeps_prior_anchors_only() {
            use crate::handlers::champion_governance::{frozen, frozen_at_anchor};
            let id = [0xe7; 32];
            for (a, b) in [(19, 19), (19, 20), (20, 20), (19, SWITCH), (20, SWITCH), (SWITCH, SWITCH)] {
                let start = selected(a, false, false);
                let mut finish = selected(b, false, false);
                let crossed = (a, b) == (19, 20);
                if crossed {
                    // The original freeze queued a day notice. The next
                    // midnight falls inside the seven-day wait for the lift.
                    finish.rules.actions_since_ms += DAY;
                }
                let mut s = champion_world(&id);
                exercise(&mut s, &start, &start, pause(network::FREEZE_APPLY, id), 800, None);
                exercise(&mut s, &start, &finish, pause(network::FREEZE_LIFT, id), 600, None);
                assert_eq!(records::exists(&s, &keys::work_cursor(0x0f23, &ZERO32)).unwrap(), crossed);
                let end = TIME + start.rules.network_delay_ms;
                assert!(frozen_at_anchor(&s, &id, TIME, end).unwrap());
                assert!(frozen_at_anchor(&s, &id, end - 1, end).unwrap());
                assert!(!frozen_at_anchor(&s, &id, end, end).unwrap());
                assert!(!frozen(&s, &id, end).unwrap());
            }
        }

        #[test]
        fn network_pause_cannot_target_an_unknown_champion_or_change_the_roots() {
            for v in [19, 20, 21, SWITCH] {
                let params = selected(v, false, false);
                for pair in [network::FREEZE_APPLY, network::FREEZE_LIFT] {
                    let mut s = world();
                    exercise(&mut s, &params, &params, pause(pair, [0xe7; 32]), 800, Some(0x3101));
                }
                let mut s = champion_world(&[0xe7; 32]);
                exercise(&mut s, &params, &params, pause(network::FREEZE_LIFT, [0xe7; 32]), 800, None);
                exercise(&mut s, &params, &params, pause(network::FREEZE_APPLY, [0xe7; 32]), 800, Some(0x3125));
            }
        }

        #[test]
        fn no_implicit_register_or_second_contract() {
            for v in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
                let current = selected(v, false, false);
                let mut s = world();
                exercise(&mut s, &current, &current, create_line(), 800, Some(0x3306));
                assert!(crate::bridge::line(&s, &bridge::line_id(1)).unwrap().is_none());
                let configured = selected(v, true, false);
                let mut s = world();
                exercise(&mut s, &configured, &configured, create_line(), 800, None);
                exercise(&mut s, &configured, &configured, next(), 800, Some(0x3306));
                assert!(crate::bridge::contract(&s, &[5; 20]).unwrap().is_none());
            }
        }

        #[test]
        fn execute_lower_across_versions_after_real_wait() {
            for (a, b) in [(19, 19), (19, 20), (20, 20), (19, SWITCH), (20, SWITCH), (SWITCH, SWITCH)] {
                let early = selected(a, true, false);
                let late = selected(b, true, false);
                let mut s = world();
                exercise(&mut s, &early, &early, create_line(), 800, None);
                let lid = bridge::line_id(1);
                let saved = crate::bridge::line(&s, &lid).unwrap().unwrap();
                let locked = crate::bridge::lock_of(&s, &lid, &saved).unwrap();
                assert_eq!(crate::outbox::count(&s).unwrap(), 0);
                let id = exercise(&mut s, &early, &late, lower(4), 600, None);
                assert_eq!(crate::outbox::count(&s).unwrap(), 1);
                let e = typed::get::<OutboxEntry, _>(&s, &keys::outbox_entry(0)).unwrap();
                assert_eq!((e.kind, e.origin, e.line, e.register_line), (6, id, [4; 20], 1));
                assert_eq!(e.issuer, network::account());
                assert_eq!(e.policy_hash, policy_hash(&late.rules));
                assert_eq!(e.data_hash, Abi::tagged("6529.OutboxLimit.v1").uint(2).uint(102).hash());
                assert_eq!(e.expires_at, (TIME + early.rules.network_delay_ms) / 1000 + 172_800);
                assert_eq!((e.seq, e.not_before, e.notice_sec, e.hook_ref), (0, 0, 0, ZERO32));
                let after = crate::bridge::line(&s, &lid).unwrap().unwrap();
                assert_eq!(crate::bridge::lock_of(&s, &lid, &after).unwrap(), locked);
                assert_eq!(
                    (after.contracts, after.cap, after.min_amount, after.status),
                    (saved.contracts, saved.cap, saved.min_amount, saved.status)
                );
            }
        }

        #[test]
        fn no_outbox_write_for_an_unknown_contract() {
            let rules = selected(19, true, false);
            let mut s = world();
            exercise(&mut s, &rules, &rules, lower(4), 800, Some(0x1002));
            assert_eq!(crate::outbox::count(&s).unwrap(), 0);
        }

        #[test]
        fn successor_names_the_first_line_and_current_register() {
            let params = selected(19, true, true);
            let mut s = world();
            exercise(&mut s, &params, &params, create_line(), 800, None);
            exercise(&mut s, &params, &params, next(), 800, None);
            let lid = bridge::line_id(1);
            let saved = crate::bridge::line(&s, &lid).unwrap().unwrap();
            assert_eq!(saved.contracts, vec![address_word(&[4; 20]), address_word(&[5; 20])]);
            assert_eq!((saved.register_line, saved.move_register), (1, 3));
            let id = exercise(&mut s, &params, &params, lower(5), 800, None);
            let e = typed::get::<OutboxEntry, _>(&s, &keys::outbox_entry(0)).unwrap();
            assert_eq!((e.line, e.register_line, e.origin), ([4; 20], 1, id));
            assert_eq!(crate::outbox::count(&s).unwrap(), 1);
        }

        #[test]
        fn existing_lock_and_transfer_survive_lowering() {
            use chain_state::keys::HolderKind;
            use chain_tx::bridge_ops::{check_lock, BridgeLock};
            for v in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
                let params = selected(v, true, false);
                let mut s = world();
                exercise(&mut s, &params, &params, create_line(), 800, None);
                let sender = [0x37; 20];
                let aw = address_word(&sender);
                let currency = params.rules.currency_asset;
                let lid = bridge::line_id(1);
                let h = TxHeader { key_type: 1, key_id: aw, rule_version: v, ..TxHeader::default() };
                let signer = Signer::PreIdentity { address: sender };
                let block = crate::params::Block { time_ms: TIME, ..BLOCK };
                let mut call = cx(&h, &signer, &params);
                call.block = &block;
                let lock = BridgeLock { line_id: lid, amount: 120, recipient: address_word(&[0x38; 20]) };
                check_lock(&lock).unwrap();
                crate::money::credit(&mut s, HolderKind::Address, &aw, &currency, 133).unwrap();
                crate::bridge::lock(&mut s, &call, &lock).unwrap();
                let current = || keys::bridge_transfer(1);
                let receipt = typed::get::<typed::BridgeTransfer, _>(&s, &current()).unwrap();
                let issued = typed::get::<OutboxEntry, _>(&s, &keys::outbox_entry(0)).unwrap();
                assert_eq!((receipt.line_id, receipt.holder, receipt.amount, receipt.outbox_index), (lid, aw, 120, 0));
                assert!(crate::bridge::equations(&s).unwrap().is_empty());
                let id = exercise(&mut s, &params, &params, lower(4), 800, None);
                let line = crate::bridge::line(&s, &lid).unwrap().unwrap();
                assert_eq!(crate::bridge::lock_of(&s, &lid, &line).unwrap(), 120);
                assert_eq!(crate::money::balance(&s, HolderKind::Address, &aw, &currency).unwrap(), 13);
                assert_eq!((line.out, line.refunded, line.destroyed), (120, 0, 0));
                assert_eq!(crate::outbox::count(&s).unwrap(), 2);
                let prior = typed::get::<OutboxEntry, _>(&s, &keys::outbox_entry(0)).unwrap();
                assert_eq!(
                    (prior.entry_id, prior.data_hash, prior.expires_at),
                    (issued.entry_id, issued.data_hash, issued.expires_at)
                );
                let after = typed::get::<typed::BridgeTransfer, _>(&s, &current()).unwrap();
                assert_eq!(
                    (after.line_id, after.holder, after.amount, after.outbox_index, after.expires_at_sec),
                    (lid, aw, 120, 0, receipt.expires_at_sec)
                );
                let lower = typed::get::<OutboxEntry, _>(&s, &keys::outbox_entry(1)).unwrap();
                assert_eq!((lower.kind, lower.origin, lower.line), (6, id, [4; 20]));
                assert!(crate::bridge::equations(&s).unwrap().is_empty());
            }
        }

        fn eth_call(data: &[u8], notice: u32, window: u32, seq: u64) -> NetworkAction {
            NetworkAction {
                pair: (CALL, 1),
                body: Value::Struct(vec![
                    Value::Bytes(vec![2; 20]),
                    Value::Bytes(vec![3; 20]),
                    Value::Bytes(vec![4; 20]),
                    Value::b32(&ZERO32),
                    Value::Uint(0),
                    Value::Uint(0),
                    Value::Uint(30_000),
                    Value::b32(&keccak256(data)),
                    Value::Bytes(data.to_vec()),
                    Value::Uint(0),
                    Value::Uint(notice.into()),
                    Value::Uint(window.into()),
                    Value::Uint(seq.into()),
                ]),
            }
        }

        fn eth_void(index: u64, id: B32) -> NetworkAction {
            NetworkAction { pair: (VOID, 1), body: Value::Struct(vec![Value::Uint(index.into()), Value::b32(&id)]) }
        }

        fn read_request(s: &State, r: &Rules, index: u64, origin: B32, expected_kind: u16) -> OutboxEntry {
            let e = typed::get::<OutboxEntry, _>(s, &keys::outbox_entry(index)).unwrap();
            assert_eq!((e.kind, e.origin, e.register_line), (expected_kind, origin, 2));
            assert_eq!(e.issuer_kind, eth_outbox::ISSUER_SYSTEM);
            assert_eq!(e.issuer, network::account());
            assert_eq!(e.policy_hash, policy_hash(r));
            let reg = typed::get::<EthLine, _>(s, &keys::eth_line(e.register_line)).unwrap();
            assert_eq!(reg.role, EthLineRole::CONSUMPTION_REGISTER);
            let entry = EntryFields {
                issuer_kind: e.issuer_kind,
                issuer: e.issuer,
                policy_hash: e.policy_hash,
                line: e.line,
                seq: e.seq,
                kind: e.kind,
                data_hash: e.data_hash,
                not_before: e.not_before,
                notice_sec: e.notice_sec,
                expires_at: e.expires_at,
                origin: e.origin,
            };
            assert_eq!(e.entry_id, eth_outbox::entry_id(&r.network_id, r.eth_chain_id, index, &entry, &reg.account));
            e
        }

        #[test]
        fn call_notice_starts_when_a_majority_proposal_executes() {
            for (a, b) in [(19, 19), (19, 20), (20, 20), (19, SWITCH), (20, SWITCH), (SWITCH, SWITCH)] {
                let early = selected(a, true, false);
                let late = selected(b, true, false);
                let mut s = world();
                let input = vec![42; 2_500];
                let action = eth_call(&input, 604_800, 86_400, 0);
                let proposal = exercise(&mut s, &early, &late, action, 600, None);
                let e = read_request(&s, &late.rules, 0, proposal, eth_outbox::kind::CALL);
                assert_eq!(e.expires_at, (TIME + early.rules.network_delay_ms) / 1000 + 604_800 + 86_400);
                assert_eq!((e.line, e.seq, e.notice_sec, e.prev_expires_at), ([2; 20], 0, 604_800, 0));
                assert_eq!(e.hook_ref, ZERO32);
                assert_eq!(
                    e.data_hash,
                    Abi::tagged("6529.OutboxCall.v1")
                        .address(&[3; 20])
                        .address(&[4; 20])
                        .bytes32(&ZERO32)
                        .uint(0)
                        .uint(0)
                        .uint(30_000)
                        .bytes32(&keccak256(&input))
                        .uint(0)
                        .hash()
                );
                assert_eq!(crate::outbox::count(&s).unwrap(), 1);
                assert_eq!(crate::outbox::last_deadline(&s, 2).unwrap(), e.expires_at);
            }
        }

        #[test]
        fn a_separate_proposal_cancels_the_exact_call_on_its_original_register() {
            for (a, b) in [(19, 19), (19, 20), (20, 20), (19, SWITCH), (20, SWITCH), (SWITCH, SWITCH)] {
                let start = selected(a, true, false);
                let end = selected(b, true, false);
                let mut s = world();
                // Two independently approved calls can execute at the same block time.
                let first = exercise(&mut s, &start, &start, eth_call(&[10], 604_800, 172_800, 0), 800, None);
                let second = exercise(&mut s, &start, &start, eth_call(&[11], 604_800, 86_400, 1), 800, None);
                let x = read_request(&s, &start.rules, 0, first, eth_outbox::kind::CALL);
                let y = read_request(&s, &start.rules, 1, second, eth_outbox::kind::CALL);
                assert_ne!(first, second);
                assert_eq!((x.seq, y.seq), (0, 1));
                assert_eq!((y.prev_expires_at, y.expires_at), (x.expires_at, x.expires_at));
                for status in [state::LIVE, state::ENDED] {
                    let mut view = s.fork();
                    let k = keys::eth_line(2);
                    let mut reg = typed::get::<EthLine, _>(&view, &k).unwrap();
                    reg.state = status;
                    typed::put(&mut view, &k, &reg).unwrap();
                    let cancel = exercise(&mut view, &start, &end, eth_void(1, y.entry_id), 800, None);
                    assert_ne!(second, cancel);
                    let v = read_request(&view, &end.rules, 2, cancel, eth_outbox::kind::VOID);
                    assert_eq!((v.line, v.expires_at), (y.line, y.expires_at));
                    assert_eq!(v.hook_ref, chain_tx::hash::uint_word(1));
                    assert_eq!(
                        v.data_hash,
                        Abi::tagged("6529.OutboxVoid.v1")
                            .uint(1)
                            .uint(y.seq.into())
                            .bytes32(&y.entry_id)
                            .uint(x.expires_at.into())
                            .hash()
                    );
                    assert_eq!(read_request(&view, &start.rules, 0, first, eth_outbox::kind::CALL), x);
                    assert_eq!(read_request(&view, &start.rules, 1, second, eth_outbox::kind::CALL), y);
                    assert_eq!(crate::outbox::last_deadline(&view, 2).unwrap(), x.expires_at);
                    assert_eq!(crate::outbox::count(&view).unwrap(), 3);
                }
            }
        }

        #[test]
        fn proposals_without_a_register_or_with_the_wrong_target_do_not_append() {
            for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
                let open = selected(version, true, false);
                let unset = selected(version, false, false);
                let mut blank = world();
                let call = eth_call(&[1], 604_800, 86_400, 0);
                exercise(&mut blank, &unset, &unset, call.clone(), 800, Some(0x2d08));
                assert_eq!(crate::outbox::count(&blank).unwrap(), 0);

                let mut s = world();
                let first = exercise(&mut s, &open, &open, call, 800, None);
                let x = read_request(&s, &open.rules, 0, first, eth_outbox::kind::CALL);
                for (request, expected) in [
                    (eth_call(&[2], 604_800, 86_400, 0), 0x2d03),
                    (eth_void(1, x.entry_id), 0x1002),
                    (eth_void(0, [8; 32]), 0x2d04),
                ] {
                    let mut branch = s.fork();
                    exercise(&mut branch, &open, &open, request, 800, Some(expected));
                    assert_eq!(crate::outbox::count(&branch).unwrap(), 1);
                    assert_eq!(read_request(&branch, &open.rules, 0, first, eth_outbox::kind::CALL), x);
                }
            }
        }

        // Synthetic blocks under the selected rule tables. The fixture
        // changes the currency setting and funds each test asset explicitly.
        // It does not run governance activation, clear pools, or issue money.
        mod paid_dispatch {
            mod register;
            use super::*;
            use crate::{
                fees::{self, BlockFees, FeeRules, FeeStep},
                money,
                tdh::HeldLists,
                tx, EntryOrdinal, Env, TxOutcome,
            };
            use chain_state::keys::HolderKind;
            use chain_tx::sig::Native;

            const UNIT: u128 = 1_000_000_000_000_000_000;
            const B1: u128 = 160_000_000_000_000;
            const B2: u128 = 1_600_000_000_000;

            fn actor() -> Wallet {
                Wallet::from_seed(b"network draft voter")
            }

            fn funds(s: &State, asset: &B32) -> (u128, u128) {
                let payer = money::balance(s, HolderKind::Address, &actor().key_id(), asset).unwrap();
                let pool = money::balance(s, HolderKind::System, &fees::fee_pool(), asset).unwrap();
                (payer, pool)
            }

            fn funded(start: &Params, end: &Params) -> State {
                let mut s = world();
                let import =
                    typed::IdentityImport { file_hash: [1; 32], count: 1, next: 1, start_ms: 0, done_height: 2 };
                typed::put(&mut s, &keys::identity_import(), &import).unwrap();
                let asset = start.rules.currency_asset;
                let next = end.rules.currency_asset;
                money::credit(&mut s, HolderKind::Address, &actor().key_id(), &asset, 1_000 * UNIT).unwrap();
                if asset != next {
                    money::credit(&mut s, HolderKind::Address, &actor().key_id(), &next, 2_000 * UNIT).unwrap();
                }
                s
            }

            struct Step<'a> {
                params: &'a Params,
                roster: Option<&'a dyn RosterLists>,
                first_height: u64,
                ms: u64,
                weight: u64,
            }

            impl Step<'_> {
                /// One synthetic transaction per block. Only the preexisting
                /// test wallet pays. The proposal account is never funded.
                fn pay(&self, s: &mut State, op: Op, nonce: u64, expected: u16) -> B32 {
                    self.pay_measured(s, op, nonce, expected).0
                }

                fn pay_measured(&self, s: &mut State, op: Op, nonce: u64, expected: u16) -> (B32, u64, u64) {
                    let wallet = actor();
                    let key = wallet.key_id();
                    let r = &self.params.rules;
                    let block = crate::params::Block { time_ms: self.ms, height: self.first_height + nonce };
                    let lists = HeldLists::new();
                    let ordinal = EntryOrdinal::new();
                    let env = Env { block, params: self.params, tdh: &lists, entry_ordinal: &ordinal };
                    let fallback = Two(key, self.weight);
                    let roster: &dyn RosterLists = match self.roster {
                        Some(list) => list,
                        None => &fallback,
                    };
                    let rules = FeeRules::v1();
                    let fees = BlockFees {
                        fee_rules: &rules,
                        base_fees: vec![(1, B1), (2, B2)],
                        ru_so_far: 0,
                        proposer: ([0xb0; 32], [0xb1; 32]),
                    };
                    let header = TxHeader {
                        rule_version: r.version,
                        principal: ZERO32,
                        key_type: 1,
                        key_id: key,
                        nonce,
                        not_before: self.ms,
                        expires_at: self.ms + 60_000,
                        fee_mode: 3,
                        max_fee: 100 * UNIT,
                        max_work: r.max_tx_work,
                        tip_per_ru: 0,
                        ..Default::default()
                    };
                    let mut t = SignedTx {
                        network_id: r.network_id,
                        header,
                        op_type: op.code(),
                        op_version: op.version(),
                        body: op.to_value(),
                        signatures: vec![],
                    };
                    assert!(chain_tx::network::OPS.contains(&(t.op_type, t.op_version)));
                    let id = t.tx_id().unwrap();
                    t.signatures.push(wallet.entry(&id));
                    let bytes = t.encode().unwrap();
                    let cur = r.currency_asset;
                    let before = funds(s, &cur);
                    let unassigned = typed::get::<typed::FeeShares, _>(s, &keys::fee_shares()).unwrap().unassigned;
                    assert_eq!(money::balance(s, HolderKind::System, &account(), &cur).unwrap(), 0);
                    assert_eq!(crate::nonce::expected(s, &ZERO32, &key, 0).unwrap(), nonce);
                    let (adm, signers) = tx::admit_signed_at(s, &bytes, r, &block, &Native).unwrap();
                    assert!(signers.cosigners.is_empty());
                    let step = FeeStep::new(&fees, signers.fee_allowance, r);
                    let result = tx::execute_charged_in(s, &env, roster, &adm, &signers.cosigners, &[], &step).unwrap();
                    let done = match result {
                        TxOutcome::Executed(e) => e,
                        TxOutcome::Inadmissible(e) => panic!("rejected at admission {e:?}"),
                    };
                    assert_eq!(done.code, expected, "operation {} nonce {}", op.code(), nonce);
                    if expected != 0 {
                        assert_eq!(done.handler_bytes, 0);
                    }
                    let paid = done.fee.unwrap();
                    let bytes_written = done.envelope_bytes + done.handler_bytes;
                    let units = done.op_work
                        + chain_tx::work::SECP256K1_SIG_WORK
                        + bytes_written * u64::from(r.state_ru_per_byte);
                    assert_eq!(done.ru_used, units);
                    assert_eq!(paid.ru_used, done.ru_used);
                    assert!(paid.ru_used > 0 && paid.ru_used <= r.max_tx_work);
                    let wanted = bytes.len() as u128 * B1 + u128::from(done.ru_used) * B2;
                    assert_eq!((paid.base, paid.tip, paid.charge), (wanted, 0, wanted));
                    assert_eq!(paid.charge + paid.refund, step.terms().unwrap().reserve());
                    s.apply(&done.diff).unwrap();
                    assert_eq!(funds(s, &cur), (before.0 - wanted, before.1 + wanted));
                    assert_eq!(money::balance(s, HolderKind::System, &account(), &cur).unwrap(), 0);
                    assert_eq!(
                        typed::get::<typed::FeeShares, _>(s, &keys::fee_shares()).unwrap().unassigned,
                        unassigned + wanted
                    );
                    assert_eq!(crate::nonce::expected(s, &ZERO32, &key, 0).unwrap(), nonce + 1);
                    println!(
                        "PAID_N7 {} {} {} {} {} {} {} {} {}",
                        r.version,
                        op.code(),
                        nonce,
                        done.code,
                        bytes.len(),
                        done.ru_used,
                        done.op_work,
                        done.handler_bytes,
                        paid.charge
                    );
                    (id, done.op_work, done.handler_bytes)
                }

                fn propose(&self, s: &mut State, action: NetworkAction, nonce: u64) -> B32 {
                    let creator = NetworkCreate {
                        account: account(),
                        expires_at: self.ms + self.params.rules.network_delay_ms + 60_000,
                        action: action.clone(),
                        creator_indices: vec![0],
                    };
                    creator.check(&self.params.rules).unwrap();
                    let id = ids::proposal_id(&self.pay(s, Op::NetworkCreate(creator), nonce, 0));
                    let proposal = stored(s, &id);
                    assert_eq!(proposal.pair(), action.pair);
                    assert_eq!(proposal.rule_version, self.params.rules.version);
                    assert_eq!(proposal.policy_hash, policy_hash(&self.params.rules));
                    assert_eq!(proposal.action_hash, action.hash().unwrap());
                    assert_eq!(proposal.action, action.stored_bytes().unwrap());
                    assert_eq!(
                        (proposal.status, proposal.approvals, outstanding(s, &proposal)),
                        (Proposal::OPEN, 0, 1)
                    );
                    id
                }

                fn approve(&self, s: &mut State, id: B32, nonce: u64) {
                    let existing = stored(s, &id);
                    let voter = actor();
                    let digest = approvals::direct_digest(&self.params.rules.network_id, &id, &existing);
                    let entry = ApprovalEntry {
                        form: 1,
                        account: voter.key_id(),
                        indices: vec![0],
                        proof: voter.sign(&digest).to_vec(),
                        co_proofs: vec![],
                    };
                    let op = Op::ProposalApprove2(ProposalApprove2 { proposal_id: id, entries: vec![entry] });
                    self.pay(s, op, nonce, 0);
                    let voted = stored(s, &id);
                    assert_eq!(voted.action_hash, existing.action_hash);
                    assert_eq!(voted.snapshot_root, existing.snapshot_root);
                    assert_eq!((voted.status, voted.approvals, outstanding(s, &voted)), (Proposal::OPEN, 1, 1));
                    assert_eq!(voted.sums[0].sum, u128::from(self.weight));
                }

                fn dispatch(&self, s: &mut State, id: B32, nonce: u64, code: u16) -> (u64, u64) {
                    let old = stored(s, &id);
                    let votes = |s: &State| typed::get::<NetworkVotes, _>(s, &keys::network_votes(&id)).unwrap().bits;
                    let prior_votes = votes(s);
                    assert_eq!(prior_votes, vec![1]);
                    let (_, work, bytes) = self.pay_measured(s, Op::ProposalExecute2(id), nonce, code);
                    let new = stored(s, &id);
                    assert_eq!(votes(s), prior_votes);
                    if code != 0 {
                        // Charged envelope and spent nonce do not imply a
                        // second vote, changed proposal or changed action.
                        assert_eq!(old, new);
                    }
                    let open = if new.status == Proposal::OPEN { 1 } else { 0 };
                    assert_eq!(outstanding(s, &new), open);
                    (work, bytes)
                }
            }

            fn outbound(until: u64) -> network::Outbound {
                network::Outbound {
                    destination_chain_id: 31_337,
                    receiver: unhex("700b6a60ce7eaaea56f065753d8dcb9653dbad35").unwrap().try_into().unwrap(),
                    action_type: keccak256(b"6529.SetRecord.v1"),
                    payload_hash: keccak256(&[1; 32]),
                    valid_from_ms: TIME + 60_123,
                    valid_until_ms: until,
                }
            }

            fn request(action: &network::Outbound) -> NetworkAction {
                NetworkAction { pair: network::OUTBOUND, body: action.value() }
            }

            // These roots exercise the application commitment in isolation.
            // Their header fields are synthetic. They carry no finality.
            fn opening(s: &State, p: &Params, key: &[u8], nonce: u64) -> chain_state::StateProof {
                let (app_state_root, registration_root) = s.roots();
                let fields = chain_state::StateCommitment {
                    network_id: p.rules.network_id,
                    rule_version: p.rules.version,
                    height: BLOCK.height + nonce,
                    native_time: TIME + nonce * 1_000,
                    app_state_root,
                    registration_root,
                    roster_root: top(),
                    ..Default::default()
                };
                let proof = chain_state::StateProof {
                    header_version: 1,
                    header_fields_hash: keccak256(&nonce.to_be_bytes()),
                    fields,
                    proof: s.prove(key).unwrap(),
                };
                proof.verify(&proof.block_root()).unwrap();
                assert_eq!(proof.proof.root, 1);
                proof
            }

            #[test]
            fn outbound_authority_is_stable_across_two_application_roots() {
                let params = selected(20, false, false);
                let mut s = funded(&params, &params);
                let action = outbound(TIME + 259_200_456);
                let id = at(&params, 0, 800).propose(&mut s, request(&action), 0);
                let event = network::outbound_event_id(&params.rules.network_id, &id);
                let key = keys::outbound_authorization(&event);
                at(&params, 1_000, 800).approve(&mut s, id, 1);
                let prior = opening(&s, &params, &key, 1);
                assert!(prior.proof.value.is_none());
                at(&params, 2_000, 800).dispatch(&mut s, id, 2, 0);
                let p = stored(&s, &id);
                assert_eq!(p.status, Proposal::EXECUTED);
                let saved = typed::get::<typed::OutboundAuthorization, _>(&s, &key).unwrap();
                assert_eq!(saved.network_id, params.rules.network_id);
                assert_eq!(saved.authority, account());
                assert_eq!(saved.proposal_id, id);
                assert_eq!(saved.destination_chain_id, action.destination_chain_id);
                assert_eq!(saved.receiver, action.receiver);
                assert_eq!(saved.action_type, action.action_type);
                assert_eq!(saved.payload_hash, action.payload_hash);
                assert_eq!(saved.policy_hash, policy_hash(&params.rules));
                assert_eq!(saved.action_hash, request(&action).hash().unwrap());
                assert_eq!(saved.issued_at_ms, TIME + 2_000);
                assert_eq!(saved.valid_from_ms, action.valid_from_ms);
                assert_eq!(saved.valid_until_ms, action.valid_until_ms);
                let first = opening(&s, &params, &key, 2);
                assert_eq!(first.proof.value.as_ref().unwrap().len(), 280);
                assert_eq!(&first.proof.value.as_ref().unwrap()[..4], &[0x16, 8, 0, 1]);
                at(&params, 3_000, 800).dispatch(&mut s, id, 3, codes::PROPOSAL_CLOSED);
                let second = opening(&s, &params, &key, 3);
                assert_eq!(first.proof.value, second.proof.value);
                assert_ne!(first.fields.app_state_root, second.fields.app_state_root);
                assert!(first.verify(&second.block_root()).is_err());
                assert_eq!(crate::outbox::count(&s).unwrap(), 0);
            }

            #[test]
            fn outbound_wait_and_expiry_do_not_issue_authorizations() {
                let params = selected(20, false, false);
                let delay = params.rules.network_delay_ms;
                for (weight, due, code) in [
                    (500, 259_200_456, codes::RULE_NOT_MET),
                    (600, delay + 2_000, codes::EXPIRED_AT_EXECUTION),
                    (600, delay + 2_001, 0),
                ] {
                    let mut s = funded(&params, &params);
                    let action = outbound(TIME + due);
                    let id = at(&params, 0, weight).propose(&mut s, request(&action), 0);
                    let key = keys::outbound_authorization(&network::outbound_event_id(&params.rules.network_id, &id));
                    at(&params, 1_000, weight).approve(&mut s, id, 1);
                    at(&params, 2_000, weight).dispatch(&mut s, id, 2, if weight == 500 { code } else { 0 });
                    assert!(!records::exists(&s, &key).unwrap());
                    if weight == 600 {
                        at(&params, delay + 1_999, weight).dispatch(&mut s, id, 3, codes::RULE_NOT_MET);
                        assert!(!records::exists(&s, &key).unwrap());
                        at(&params, delay + 2_000, weight).dispatch(&mut s, id, 4, code);
                        assert_eq!(records::exists(&s, &key).unwrap(), code == 0);
                    }
                }
            }

            fn stored(s: &State, id: &B32) -> Proposal2 {
                match proposal_actions::read(s, id).unwrap() {
                    Some(StoredProposal::V2(data)) => data,
                    _ => panic!("missing version 2 proposal"),
                }
            }

            fn outstanding(s: &State, p: &Proposal2) -> u32 {
                u32::from(typed::get::<ProposalCount, _>(s, &count_key(&p.creator)).unwrap().open)
            }

            fn at(params: &Params, delta: u64, weight: u64) -> Step<'_> {
                Step { params, roster: None, first_height: BLOCK.height, ms: TIME + delta, weight }
            }

            // Subtract a closed replay of the same proposal to isolate the
            // action from the envelope, policy reads and execute base. Both
            // receipts go through fee settlement and each spends its nonce.
            fn paid_pause(
                s: &mut State,
                steps: [Step<'_>; 4],
                target: B32,
                pair: (u16, u16),
                nonce: u64,
                expected_work: u64,
            ) -> u64 {
                use crate::handlers::champion_governance::frozen;

                let [create, approve, call, retry] = steps;
                let id = create.propose(s, pause(pair, target), nonce);
                approve.approve(s, id, nonce + 1);
                let (work, bytes) = call.dispatch(s, id, nonce + 2, 0);
                assert_eq!(stored(s, &id).status, Proposal::EXECUTED);
                let active = pair == network::FREEZE_APPLY;
                assert_eq!(frozen(s, &target, call.ms).unwrap(), active);
                let (base, retry_bytes) = retry.dispatch(s, id, nonce + 3, codes::PROPOSAL_CLOSED);
                assert_eq!(retry_bytes, 0);
                assert_eq!(frozen(s, &target, retry.ms).unwrap(), active);
                assert_eq!(work, base + expected_work);
                assert!(base >= chain_tx::work::NetworkQuotes::W1.execute);
                let (cap, state_cap) = network::PAUSE_ACTION_BOUND;
                assert!(expected_work <= cap && bytes <= state_cap);
                let bound = network::execute_bound(&call.params.rules);
                assert!(bound.0 >= chain_tx::work::NetworkQuotes::W1.execute + cap);
                assert!(bound.1 >= state_cap);
                bytes
            }

            #[test]
            fn charged_freeze_reprices_renewal_lift_and_displaced_periods() {
                use crate::handlers::champion_governance::frozen_at_anchor_metered;
                use chain_tx::network::{FREEZE_APPLY as APPLY, FREEZE_LIFT as LIFT};

                use crate::typed::MakerOrders;

                struct NextWeek(Two);
                impl RosterLists for NextWeek {
                    fn len(&self, day: u32) -> Result<u32, ExecError> {
                        assert_eq!(day, AT + 7);
                        self.0.len(AT)
                    }

                    fn entry(&self, _: u32, _: u32) -> Result<RosterEntry, ExecError> {
                        panic!("snapshot required")
                    }

                    fn entry_at(&self, day: u32, root: &B32, i: u32) -> Result<RosterEntry, ExecError> {
                        assert_eq!(day, AT + 7);
                        self.0.entry_at(AT, root, i)
                    }
                }

                const UNHELD_LIFT: u64 = 67_100;
                let id = [0xe7; 32];
                for version in [19, 20, 21, SWITCH] {
                    let params = selected(version, false, false);
                    let mut s = funded(&params, &params);
                    let mut principal = crate::handlers::testkit::principal();
                    principal.flags = chain_tx::champions::PRINCIPAL_CHAMPION;
                    typed::put(&mut s, &keys::principal(&id), &principal).unwrap();

                    // Execution happens two seconds after proposal creation.
                    // Renewals extend the interval without adding a period.
                    let cases = [
                        (LIFT, 18_100),
                        (APPLY, 67_900),
                        (APPLY, 65_400),
                        (LIFT, UNHELD_LIFT),
                        (APPLY, 67_900),
                        (LIFT, UNHELD_LIFT),
                        (APPLY, 67_900 + 2 * 3_700 + 2 * 6_900),
                        (LIFT, UNHELD_LIFT),
                        (APPLY, 67_900 + 3 * 3_700 + 2 * 6_900),
                    ];
                    for (i, (pair, work)) in cases.into_iter().enumerate() {
                        let n = i as u64 * 4;
                        let steps = std::array::from_fn(|j| at(&params, (n + j as u64) * 1_000, 800));
                        paid_pause(&mut s, steps, id, pair, n, work);
                    }
                    // Four periods, of which the first two now require the
                    // archive. Check the half-open edges and exact read bill.
                    let roots = s.roots();
                    let now = TIME + 35_000;
                    for (second, expected, reads) in [
                        (5, false, 4),
                        (6, true, 4),
                        (13, true, 4),
                        (14, false, 4),
                        (18, true, 3),
                        (22, false, 3),
                        (26, true, 1),
                        (30, false, 1),
                        (34, true, 1),
                    ] {
                        let meter = Meter::unlimited();
                        let anchor = TIME + second * 1_000;
                        assert_eq!(frozen_at_anchor_metered(&s, &id, anchor, now, &meter).unwrap(), expected);
                        assert_eq!(meter.op_work(), reads * 3_700);
                    }
                    assert_eq!(s.roots(), roots);

                    // Seven days after the first lift, its archived interval
                    // expires as another is displaced. Reuse the two voter
                    // weights and assert that the new day is the one queried.
                    let lift = std::array::from_fn(|i| at(&params, 36_000 + i as u64 * 1_000, 800));
                    paid_pause(&mut s, lift, id, LIFT, 36, UNHELD_LIFT);
                    let next = typed::get::<Roster, _>(&s, &keys::roster(AT)).unwrap();
                    typed::put(&mut s, &keys::roster(AT + 7), &next).unwrap();
                    let orders = keys::maker_orders(&id);
                    typed::put(&mut s, &orders, &MakerOrders { open: 1, counter: 9 }).unwrap();
                    let week = 7 * 86_400_000;
                    let roster = NextWeek(Two(actor().key_id(), 800));
                    let steps = std::array::from_fn(|i| Step {
                        roster: Some(&roster),
                        ..at(&params, week + 12_000 + i as u64 * 1_000, 800)
                    });
                    paid_pause(&mut s, steps, id, APPLY, 40, 74_300 + 4 * 3_700 + 3 * 6_900);
                    assert_eq!(typed::get::<MakerOrders, _>(&s, &orders).unwrap().counter, 10);
                    let now = TIME + week + 15_000;
                    for (second, expected) in [(15, false), (18, true), (22, false), (26, true), (30, false)] {
                        let meter = Meter::unlimited();
                        let anchor = TIME + second * 1_000;
                        assert_eq!(frozen_at_anchor_metered(&s, &id, anchor, now, &meter).unwrap(), expected);
                    }
                }
            }

            #[test]
            fn charged_lift_marks_held_work_once_even_after_a_second_pause() {
                use crate::handlers::champion_governance::decisions::paid_hold;

                for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
                    let payer = actor().key_id();
                    paid_hold(version, payer, |s, params, list, target, now, n, (pair, work)| {
                        if n == 0 {
                            let import = typed::IdentityImport {
                                file_hash: [1; 32],
                                count: 1,
                                next: 1,
                                start_ms: 0,
                                done_height: 2,
                            };
                            typed::put(s, &keys::identity_import(), &import).unwrap();
                            let asset = params.rules.currency_asset;
                            money::credit(s, HolderKind::Address, &payer, &asset, 1_000 * UNIT).unwrap();
                        }
                        // Four charged blocks, then a slot for the system scheduler.
                        let steps = std::array::from_fn(|i| Step {
                            params,
                            roster: Some(list),
                            first_height: 505 + n / 4,
                            ms: now + 20 + 2 * n + i as u64,
                            weight: 10,
                        });
                        paid_pause(s, steps, target, pair, n, work)
                    });
                }
            }

            #[test]
            fn charged_call_preserves_prior_register_and_spends_only_current_currency() {
                for (a, b) in [(19, 19), (19, 20), (20, 20), (19, SWITCH), (20, SWITCH), (SWITCH, SWITCH)] {
                    let start = selected(a, true, false);
                    let end = selected(b, true, false);
                    let changed = a < SWITCH && b == SWITCH;
                    assert_eq!(start.rules.currency_asset != end.rules.currency_asset, changed);
                    let mut s = funded(&start, &end);
                    let now = at(&start, 0, 800);
                    // Existing register entry created through the same handlers.
                    let prior = exercise(&mut s, &start, &start, eth_call(&[11], 604_800, 172_800, 0), 800, None);
                    let first = read_request(&s, &start.rules, 0, prior, eth_outbox::kind::CALL);
                    let id = now.propose(&mut s, eth_call(&[5; 2_500], 604_800, 86_400, 1), 0);
                    at(&start, 1_000, 800).approve(&mut s, id, 1);
                    let prior_funds = funds(&s, &start.rules.currency_asset);
                    let switch = at(&end, 2_000, 800);
                    assert_eq!(stored(&s, &id).rule_version, a);
                    switch.dispatch(&mut s, id, 2, 0);
                    let finished = stored(&s, &id);
                    assert_eq!((finished.status, finished.rule_version), (Proposal::EXECUTED, a));
                    let second = read_request(&s, &end.rules, 1, id, eth_outbox::kind::CALL);
                    assert_eq!(
                        (second.seq, second.prev_expires_at, second.expires_at),
                        (1, first.expires_at, first.expires_at)
                    );
                    assert_eq!(crate::outbox::last_deadline(&s, 2).unwrap(), first.expires_at);
                    at(&end, 3_000, 800).dispatch(&mut s, id, 3, codes::PROPOSAL_CLOSED);
                    assert_eq!(stored(&s, &id), finished);
                    assert_eq!(crate::outbox::count(&s).unwrap(), 2);
                    assert_eq!(read_request(&s, &end.rules, 0, prior, eth_outbox::kind::CALL), first);
                    assert_eq!(read_request(&s, &end.rules, 1, id, eth_outbox::kind::CALL), second);
                    if changed {
                        assert_eq!(funds(&s, &start.rules.currency_asset), prior_funds);
                    } else {
                        assert!(funds(&s, &start.rules.currency_asset).0 < prior_funds.0);
                    }
                }
            }

            #[test]
            fn rejected_paid_dispatch_leaves_the_approved_request_intact() {
                let start = selected(19, true, false);
                let end = selected(SWITCH, true, false);
                let mut original = funded(&start, &end);
                let first = exercise(&mut original, &start, &start, eth_call(&[9], 604_800, 86_400, 0), 800, None);
                let x = read_request(&original, &start.rules, 0, first, eth_outbox::kind::CALL);
                for (action, expected) in [
                    (eth_call(&[8], 604_800, 86_400, 0), 0x2d03),
                    (eth_void(1, x.entry_id), 0x1002),
                    (eth_void(0, [7; 32]), 0x2d04),
                ] {
                    let mut s = original.fork();
                    let id = at(&start, 0, 800).propose(&mut s, action, 0);
                    at(&start, 1_000, 800).approve(&mut s, id, 1);
                    let approved = stored(&s, &id);
                    let old_currency = funds(&s, &start.rules.currency_asset);
                    for nonce in [2, 3] {
                        at(&end, nonce * 1_000, 800).dispatch(&mut s, id, nonce, expected);
                        assert_eq!(stored(&s, &id), approved);
                        assert_eq!(outstanding(&s, &approved), 1);
                        assert_eq!(crate::outbox::count(&s).unwrap(), 1);
                        assert_eq!(read_request(&s, &end.rules, 0, first, eth_outbox::kind::CALL), x);
                        assert_eq!(crate::outbox::last_deadline(&s, 2).unwrap(), x.expires_at);
                        assert_eq!(funds(&s, &start.rules.currency_asset), old_currency);
                    }
                }
            }

            #[test]
            fn paid_majority_starts_notice_at_dispatch_and_expires_at_the_exclusive_end() {
                let start = selected(19, true, false);
                let end = selected(SWITCH, true, false);
                let mut s = funded(&start, &end);
                let id = at(&start, 0, 600).propose(&mut s, eth_call(&[13], 604_800, 86_400, 0), 0);
                at(&start, 1_000, 600).approve(&mut s, id, 1);
                at(&start, 2_000, 600).dispatch(&mut s, id, 2, 0);
                let queued = stored(&s, &id);
                assert_eq!((queued.status, queued.queued_ms), (Proposal::OPEN, TIME + 2_000));
                assert_eq!(crate::outbox::count(&s).unwrap(), 0);
                let old_currency = funds(&s, &start.rules.currency_asset);
                let due = 2_000 + start.rules.network_delay_ms;
                assert!(TIME + due < queued.expires_ms);
                at(&end, due - 1, 600).dispatch(&mut s, id, 3, codes::RULE_NOT_MET);
                assert_eq!(stored(&s, &id), queued);
                assert_eq!(crate::outbox::count(&s).unwrap(), 0);

                // Separate histories: the same next nonce reaches the earliest
                // valid block or waits until the proposal itself has closed.
                let mut expired = s.fork();
                at(&end, queued.expires_ms - TIME, 600).dispatch(&mut expired, id, 4, codes::PROPOSAL_CLOSED);
                assert_eq!(stored(&expired, &id), queued);
                assert_eq!(crate::outbox::count(&expired).unwrap(), 0);
                at(&end, due, 600).dispatch(&mut s, id, 4, 0);
                let x = read_request(&s, &end.rules, 0, id, eth_outbox::kind::CALL);
                assert_eq!((x.seq, x.prev_expires_at), (0, 0));
                assert_eq!(x.expires_at, (TIME + due) / 1_000 + 604_800 + 86_400);
                assert_eq!(stored(&s, &id).status, Proposal::EXECUTED);
                assert_eq!(funds(&s, &start.rules.currency_asset), old_currency);
                assert_eq!(funds(&expired, &start.rules.currency_asset), old_currency);
            }

            #[test]
            fn charged_void_uses_the_originating_register_across_the_currency_switch() {
                let start = selected(19, true, false);
                let end = selected(SWITCH, true, false);
                let mut s = funded(&start, &end);
                let first = exercise(&mut s, &start, &start, eth_call(&[12], 604_800, 86_400, 0), 800, None);
                let issued = read_request(&s, &start.rules, 0, first, eth_outbox::kind::CALL);
                let id = at(&start, 0, 800).propose(&mut s, eth_void(0, issued.entry_id), 0);
                at(&start, 1_000, 800).approve(&mut s, id, 1);
                let before = funds(&s, &start.rules.currency_asset);
                let switch = at(&end, 2_000, 800);
                for status in [state::LIVE, state::ENDED] {
                    let mut view = s.fork();
                    let key = keys::eth_line(issued.register_line);
                    let mut register = typed::get::<EthLine, _>(&view, &key).unwrap();
                    register.state = status;
                    typed::put(&mut view, &key, &register).unwrap();
                    switch.dispatch(&mut view, id, 2, 0);
                    let v = read_request(&view, &end.rules, 1, id, eth_outbox::kind::VOID);
                    assert_eq!(v.register_line, issued.register_line);
                    assert_eq!((v.line, v.expires_at), (issued.line, issued.expires_at));
                    assert_eq!(v.hook_ref, chain_tx::hash::uint_word(0));
                    assert_eq!(read_request(&view, &end.rules, 0, first, eth_outbox::kind::CALL), issued);
                    assert_eq!(crate::outbox::count(&view).unwrap(), 2);
                    assert_eq!(crate::outbox::last_deadline(&view, 2).unwrap(), issued.expires_at);
                    assert_eq!(stored(&view, &id).status, Proposal::EXECUTED);
                    assert_eq!(funds(&view, &start.rules.currency_asset), before);
                }
            }
        }
    }
}
