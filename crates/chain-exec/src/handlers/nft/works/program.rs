//! Scripts are commitments, never code executed by validators.
use super::*;
use chain_tx::nft_works::program::{Edge, Fire, Machine, Script};

const SCRIPT: u16 = 0xe102;
const MACHINE: u16 = 0xe105;

fn draft(s: &dyn StateView, cx: &Cx<'_>, id: &B32) -> Result<Work, Fail> {
    let work = existing_work(s, id, 1)?;
    if retired(cx, &work.birth_currency) {
        return Err(Reject::new(codes::WORK_RETIRED).into());
    }
    if work.status != Work::DRAFT {
        return Err(Reject::new(codes::WORK_NOT_OPEN).into());
    }
    if cx.block.time_ms >= work.expires_ms {
        return Err(Reject::new(codes::DRAFT_EXPIRED).into());
    }
    if !heirs::acts_for(s, cx.params, &cx.header.principal, &work.maker)? {
        return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 1));
    }
    Ok(work)
}

fn blob(s: &dyn StateView, cx: &Cx<'_>, id: &B32, pos: u32) -> Result<(), Fail> {
    let err = |code| Reject::field(code, if pos == 0 { 3 } else { 6 }, pos);
    let data = load(s, &if cx.params.joint_19() { keys::blob(id) } else { key(0xe100, &[id]) })?.ok_or(err(0x3459))?;
    if data.len() != 119 {
        return Err(ExecError::Invariant("bad NFT blob header").into());
    }
    let size = u32::from_be_bytes([data[1], data[2], data[3], data[4]]);
    if size == 0 || u32::from(u16::from_be_bytes([data[69], data[70]])) != size.div_ceil(3072) {
        return Err(err(0x3459).into());
    }
    if data[37..69] != cx.params.currency_asset {
        return Err(err(0x3458).into());
    }
    if pos == 0 && data[0] != nft_works::blob::SCRIPT {
        return Err(err(0x345a).into());
    }
    Ok(())
}
pub(super) fn script(s: &mut dyn StateWrite, cx: &Cx<'_>, x: &Script) -> Result<(), Fail> {
    let mut work = draft(&*s, cx, &x.work)?;
    if work.class_count != 0 {
        return Err(Reject::new(0x3456).into());
    }
    if work.storage_grade == 3 {
        if x.grade != 1 {
            return Err(Fail::field(0x345a, 2));
        }
        if let Some(i) = x.deps.iter().position(|(g, _)| *g != 1) {
            return Err(Reject::field(0x345a, 6, i as u32 + 1).into());
        }
    }
    if x.grade == 1 {
        blob(&*s, cx, &x.script, 0)?;
    }
    let mut abi = Abi::tagged("6529.NftScriptSet.v1")
        .uint(x.grade.into())
        .bytes32(&x.script)
        .bytes32(&x.runtime)
        .bytes32(&x.profile)
        .uint(192)
        .uint(x.deps.len() as u128);
    let mut buf = vec![x.grade];
    for word in [&x.script, &x.runtime, &x.profile] {
        buf.extend_from_slice(word);
    }
    buf.extend_from_slice(&(x.deps.len() as u32).to_be_bytes());
    for (i, (grade, id)) in x.deps.iter().enumerate() {
        if *grade == 1 {
            blob(&*s, cx, id, i as u32 + 1)?;
        }
        abi = abi.uint((*grade).into()).bytes32(id);
        buf.push(*grade);
        buf.extend_from_slice(id);
    }
    buf.extend_from_slice(&cx.header.principal);
    buf.extend_from_slice(&cx.block.time_ms.to_be_bytes());
    work.script_ref = abi.hash();
    work.provenance_root =
        event_root(&work.provenance_root, 45, cx.block.time_ms, cx.tx_id, &cx.header.principal, &work.script_ref, 1, 0);
    store(s, &if cx.params.joint_19() { keys::nft_script_set(&x.work) } else { key(SCRIPT, &[&x.work]) }, &buf)?;
    typed::put(s, &keys::work(&x.work), &work)?;
    Ok(())
}

fn state(hash: &B32, index: u8) -> B32 {
    Abi::tagged("6529.NftState.v1").bytes32(hash).uint(index.into()).hash()
}

pub(super) fn machine(s: &mut dyn StateWrite, cx: &Cx<'_>, x: &Machine) -> Result<(), Fail> {
    if chain_tx::actions::active(cx.params) && crate::handlers::beyond::authority::declared(s, &x.work)? {
        // NF7.11 requires a version-two machine for any field declaration,
        // including fields that leave the draft's state root at zero.
        let fields = crate::handlers::beyond::roles::records::work_fields(&x.work);
        if records::exists(s, &fields)? && existing_work(s, &x.work, 1)?.status == Work::DRAFT {
            return Err(Reject::new(codes::DRAFT_ORDER).into());
        }
        // A version-one edge has no declared party or signed act.
        return Err(Fail::field(0x3803, 1));
    }
    let mut work = draft(&*s, cx, &x.work)?;
    if work.mutability != 2 {
        return Err(Reject::new(0x3450).into());
    }
    if work.class_count != 0 {
        return Err(Reject::new(0x3456).into());
    }
    if x.states[0] != (work.manifest_hash, work.content_root) {
        return Err(Fail::field(0x3453, 3));
    }
    let cov = covenant_of(&*s, &x.work)?;
    if x.edges.iter().any(|e| e.trigger == 4) && !cov.powers.iter().any(|p| p.power == 6) {
        return Err(Fail::field(0x3453, 4));
    }
    let count = x.states.len() as u32;
    let mut abi = Abi::tagged("6529.NftMachine.v1")
        .uint(x.scope.into())
        .uint(128)
        .uint(160 + 96 * u128::from(count))
        .uint(count.into());
    let mut buf = vec![x.scope, 0];
    buf.extend_from_slice(&ZERO32);
    buf.extend_from_slice(&count.to_be_bytes());
    for (m, c) in &x.states {
        abi = abi.bytes32(m).bytes32(c).uint(0);
        buf.extend_from_slice(m);
        buf.extend_from_slice(c);
        buf.push(0);
    }
    abi = abi.uint(x.edges.len() as u128);
    buf.extend_from_slice(&(x.edges.len() as u32).to_be_bytes());
    for (i, e) in x.edges.iter().enumerate() {
        if e.trigger == 5 && !records::exists(&*s, &keys::decision(&e.reference))?
            || e.trigger == 6 && !records::exists(&*s, &keys::group(&e.reference))?
        {
            return Err(Reject::field(codes::NOT_FOUND, 4, i as u32 + 1).into());
        }
        abi = abi.uint(e.from.into()).uint(e.to.into()).uint(e.trigger.into()).uint(e.arg.into()).bytes32(&e.reference);
        buf.extend_from_slice(&[e.from, e.to, e.trigger]);
        buf.extend_from_slice(&e.arg.to_be_bytes());
        buf.extend_from_slice(&e.reference);
    }
    let hash = abi.hash();
    buf[2..34].copy_from_slice(&hash);
    buf.extend_from_slice(&cx.header.principal);
    work.state_root = state(&hash, 0);
    work.provenance_root =
        event_root(&work.provenance_root, 45, cx.block.time_ms, cx.tx_id, &cx.header.principal, &work.state_root, 2, 0);
    store(s, &if cx.params.joint_19() { keys::nft_machine(&x.work) } else { key(MACHINE, &[&x.work]) }, &buf)?;
    typed::put(s, &keys::work(&x.work), &work)?;
    Ok(())
}

fn edge(data: &[u8], n: u8) -> Result<(B32, Edge), Fail> {
    let bad = || ExecError::Invariant("invalid NFT machine");
    if data.len() < 38 || !matches!(data[0], 1 | 2) {
        return Err(bad().into());
    }
    let count = u32::from_be_bytes(data[34..38].try_into().map_err(|_| bad())?) as usize;
    if !(2..=20).contains(&count) {
        return Err(bad().into());
    }
    let first = 42 + 65 * count;
    let len = u32::from_be_bytes(data.get(first - 4..first).ok_or_else(bad)?.try_into().map_err(|_| bad())?) as usize;
    if !(1..=40).contains(&len) || data.len() != first + len * 43 + 32 {
        return Err(bad().into());
    }
    if usize::from(n) >= len {
        return Err(Fail::field(codes::NOT_FOUND, 4));
    }
    let p = first + 43 * usize::from(n);
    let b = &data[p..p + 43];
    Ok((
        data[2..34].try_into().map_err(|_| bad())?,
        Edge {
            from: b[0],
            to: b[1],
            trigger: b[2],
            arg: u64::from_be_bytes(b[3..11].try_into().map_err(|_| bad())?),
            reference: b[11..].try_into().map_err(|_| bad())?,
        },
    ))
}

fn group(s: &dyn StateView, cx: &Cx<'_>, holder: &B32, e: &Edge) -> Result<bool, Fail> {
    let Some(addr) = word_address(holder) else { return Ok(false) };
    let Some(p) = money::bound_to(s, &addr)? else { return Ok(false) };
    let (p, _) = heirs::heir(s, &p)?;
    let g = chain_tx::wave_ops::GroupRef { group_id: e.reference, version: e.arg as u32 };
    if !records::exists(s, &keys::group_def(&g.group_id, g.version))? {
        return Ok(false);
    }
    crate::waves::membership::Reader::for_principal(p, cx.block.time_ms, 0, cx.tdh, cx.meter).is_member(s, &g, false)
}

pub(super) fn fire(s: &mut dyn StateWrite, cx: &Cx<'_>, x: &Fire, wallet: B32) -> Result<(), Fail> {
    // A version-one edge has no declared party or signed act.
    if chain_tx::actions::active(cx.params) && crate::handlers::beyond::authority::declared(s, &x.work)? {
        return Err(Fail::field(0x3803, 1));
    }
    let mut work = existing_work(&*s, &x.work, 1)?;
    let tau = cx.block.time_ms;
    if retired(cx, &work.birth_currency) {
        return Err(Reject::new(codes::WORK_RETIRED).into());
    }
    if work.status != Work::OPEN {
        return Err(Reject::new(codes::WORK_NOT_OPEN).into());
    }
    if chain_tx::content_ops::mode_in_force(work.mutability, work.next_mutability, work.next_mutability_ms, tau) != 2 {
        return Err(Reject::new(0x3450).into());
    }
    let mk = if cx.params.joint_19() { keys::nft_machine(&x.work) } else { key(MACHINE, &[&x.work]) };
    let mut data = load(&*s, &mk)?.ok_or(Fail::field(codes::NOT_FOUND, 1))?;
    let (hash, e) = edge(&data, x.transition)?;
    if (x.serial == 0) != (data[0] == 1) {
        return Err(Fail::field(0x3453, 3));
    }
    if x.result != 0 && e.trigger != 5 {
        return Err(Fail::field(0x3453, 5));
    }
    let uk = keys::unit(&x.work, x.index, x.serial);
    let unit = if x.serial == 0 {
        None
    } else {
        if !records::exists(&*s, &uk)? {
            return Err(Fail::field(codes::NOT_FOUND, 3));
        }
        let u = typed::get::<Unit, _>(&*s, &uk)?;
        if u.status != Unit::HELD {
            return Err(Fail::field(0x341a, 3));
        }
        Some(u)
    };
    if unit.as_ref().map_or(data[1], |u| u.state_index) != e.from {
        return Err(Fail::field(0x3454, 4));
    }
    let p = cx.header.principal;
    let met = match (e.trigger, unit.as_ref()) {
        (1, _) => tau >= e.arg,
        (2, Some(u)) => tau.saturating_sub(u.acquired_ms) >= e.arg,
        (3, Some(u)) => {
            if u.holder != wallet {
                return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 3));
            }
            if u.flags & !1 != 0 {
                return Err(Fail::field(0x341a, 3));
            }
            true
        }
        (4, _) => {
            let cov = covenant_of(&*s, &x.work)?;
            let coll = collection_of(&*s, &work)?;
            let power = in_force(&cov, coll.as_ref(), 6, tau).ok_or(Fail::field(codes::POWER_NOT_HELD, 1))?;
            if !heirs::acts_for(&*s, cx.params, &p, &holder_principal(power, &work))? {
                return Err(Fail::field(codes::POWER_NOT_HELD, 1));
            }
            true
        }
        (5, _) => {
            let r = typed::get::<typed::ResultRecord, _>(&*s, &keys::result(&e.reference, x.result))?;
            x.result >= e.arg && r.status == crate::decisions::RESULT_DECIDED && r.settled_height != 0
        }
        (6, Some(u)) => group(&*s, cx, &u.holder, &e)?,
        _ => false,
    };
    if !met {
        return Err(Reject::new(0x3455).into());
    }
    let advance = |root: &B32| {
        event_root(root, 35, tau, cx.tx_id, &p, &ZERO32, u64::from(e.from) * 256 + u64::from(e.to), x.transition.into())
    };
    if let Some(mut u) = unit {
        u.state_index = e.to;
        u.history_root = advance(&u.history_root);
        typed::put(s, &uk, &u)?;
    } else {
        data[1] = e.to;
        work.state_root = state(&hash, e.to);
        work.provenance_root = advance(&work.provenance_root);
        store(s, &mk, &data)?;
        typed::put(s, &keys::work(&x.work), &work)?;
    }
    Ok(())
}
