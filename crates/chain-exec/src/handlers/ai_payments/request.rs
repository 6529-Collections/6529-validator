//! A request for bids names a digest and CID. The anchor wallet authorizes
//! a refundable deposit from its principal. It does not buy a channel.
use crate::{
    error::{ExecError, Fail},
    handlers::Cx,
    held_money, money,
    params::Env,
    signer::Signer,
    typed::{self, Principal},
};
use chain_state::{
    keys::{self, HolderKind},
    queue::{self, Item},
    records::AccessError,
    state::{StateView, StateWrite},
};
use chain_tx::{
    actions, codes,
    hash::{address_word, B32, ZERO32},
    ids,
    schema::{Reader, Value},
};

pub(crate) const EXPIRY: u16 = 0x0f54;
pub(crate) const REQUEST: u16 = 0x1206;
const ACTIVE_NAME: u16 = 0x1c2f;
const EARLIER_NAME: u16 = 0xe14f;
const BAD: ExecError = ExecError::Invariant("invalid posted request");
const DAY: u64 = 86_400_000;
const DEPOSIT: u128 = 100_000_000_000_000_000;

fn key(id: &B32) -> Vec<u8> {
    [REQUEST.to_be_bytes().as_slice(), id].concat()
}
// The object id binds its transaction. A separate payer-scoped name
// prevents retries adding a duplicate while the advertisement is active.
fn names(r: &chain_tx::Rules) -> u16 {
    if crate::handlers::ai_audit::registered(r) {
        ACTIVE_NAME
    } else {
        EARLIER_NAME
    }
}

fn index(f: u16, payer: &B32, request: &B32) -> Vec<u8> {
    [&f.to_be_bytes()[..], payer, request].concat()
}

fn reference(f: u16, id: &B32) -> Vec<u8> {
    [&f.to_be_bytes()[..], &[0, 1], id].concat()
}
struct Post {
    payer: B32,
    request: B32,
    digest: B32,
    cid: Vec<u8>,
    end: u64,
    asset: B32,
    deposit: u128,
}

impl Post {
    fn bytes(&self) -> Vec<u8> {
        let mut b = vec![0x12, 6, 0, 1];
        for h in [self.payer, self.request, self.digest] {
            b.extend(h)
        }
        b.extend((self.cid.len() as u32).to_be_bytes());
        b.extend(&self.cid);
        b.extend(self.end.to_be_bytes());
        b.extend(self.asset);
        b.extend(self.deposit.to_be_bytes());
        b
    }
    fn decode(b: &[u8]) -> Result<Self, u16> {
        let mut r = Reader::new(b);
        if r.u16()? != REQUEST || r.u16()? != 1 {
            return Err(1);
        }
        let payer = r.b32()?;
        let request = r.b32()?;
        let digest = r.b32()?;
        let len = r.u32()?;
        if len > 64 {
            return Err(1);
        }
        let cid = r.take(len as usize)?.to_vec();
        let out = Self { payer, request, digest, cid, end: r.u64()?, asset: r.b32()?, deposit: r.u128()? };
        r.finish()?;
        if out.deposit != DEPOSIT
            || out.payer == ZERO32
            || out.request == ZERO32
            || out.digest == ZERO32
            || !ids::is_cid(&out.cid)
        {
            return Err(1);
        }
        Ok(out)
    }
}

pub(crate) fn post(s: &mut dyn StateWrite, cx: &Cx<'_>, body: &Value) -> Result<(), Fail> {
    let bad = Fail::field(0x1001, 1);
    let [a, b, Value::Bytes(cid), Value::Uint(t)] = body.as_struct().ok_or(bad)? else {
        return Err(Fail::field(0x1001, 1));
    };
    let payer = cx.header.principal;
    let Signer::Wallet { address } = cx.signer else { return Err(Fail::field(0x1004, 0)) };
    let actor: Principal = typed::get(s, &keys::principal(&payer))?;
    if !actor.counts_as_active() || actor.anchor != *address || cx.header.key_id != address_word(address) {
        return Err(Fail::field(0x1004, 0));
    }
    let request = a.as_b32().filter(|id| *id != ZERO32).ok_or(Fail::field(0x1001, 1))?;
    let digest = b.as_b32().filter(|id| *id != ZERO32).ok_or(Fail::field(0x1001, 2))?;
    let now = cx.block.time_ms;
    let end = u64::try_from(*t).map_err(|_| Fail::field(0x3016, 4))?;
    if end <= now || end - now > DAY {
        return Err(Fail::field(0x3016, 4));
    }
    if cid.len() > 64 || !ids::is_cid(cid) {
        return Err(Fail::field(0x3003, 3));
    }
    if !cx.params.held_money {
        return Err(ExecError::Invariant("a request deposit requires held money").into());
    }
    // The request names no asset. This rule sets the deposit only for
    // $fake6529. WRONG_ASSET therefore names no body field.
    let asset = cx.params.currency_asset;
    if asset != ids::asset_fake6529() {
        return Err(Fail::field(0x3014, 0));
    }
    if !actions::active(cx.params) || cx.header.rule_version != cx.params.rules.version {
        return Err(codes::Reject::new(codes::UNKNOWN_OP).into());
    }
    let oid = ids::object_id(cx.tx_id, 0, REQUEST);
    let family = names(cx.params);
    let ik = index(family, &payer, &request);
    if s.get(&ik).map_err(AccessError::State)?.is_some()
        || s.get(&key(&oid)).map_err(AccessError::State)?.is_some()
        || held_money::held(s, &oid, &asset)? != 0
    {
        return Err(Fail::field(0x3036, 1));
    }
    if money::balance(s, HolderKind::Principal, &payer, &asset)? < DEPOSIT {
        return Err(Fail::field(0x3019, 1));
    }
    let data = Post { payer, request, digest, cid: cid.clone(), end, asset, deposit: DEPOSIT };
    money::debit(s, HolderKind::Principal, &payer, &asset, DEPOSIT)?;
    money::credit(s, held_money::KIND, &oid, &asset, DEPOSIT)?;
    s.set(&key(&oid), data.bytes()).map_err(AccessError::State)?;
    s.set(&ik, reference(family, &oid)).map_err(AccessError::State)?;
    if family == ACTIVE_NAME {
        crate::switch::preview::track_request(s, &asset, &oid)?;
    }
    queue::add(s, queue::EXPIRY, now, Item { kind: EXPIRY, due_time: end, object_ref: oid, data: vec![] })?;
    Ok(())
}

fn checked_post(s: &dyn StateView, id: &B32, asset: &B32, family: u16) -> Result<Option<(Post, Vec<u8>)>, ExecError> {
    let Some(b) = s.get(&key(id)).map_err(AccessError::State)? else { return Ok(None) };
    let post = Post::decode(&b).map_err(|_| BAD)?;
    let ik = index(family, &post.payer, &post.request);
    if post.asset != *asset
        || s.get(&ik).map_err(AccessError::State)? != Some(reference(family, id))
        || held_money::held(s, id, asset)? != post.deposit
    {
        return Err(BAD);
    }
    Ok(Some((post, ik)))
}

/// Only the new names have index links. A closed posting may have given
/// its name to a later object. Do not follow that name when this ID is gone.
pub(crate) fn retire(s: &mut dyn StateWrite, id: &B32, asset: &B32) -> Result<u128, ExecError> {
    if *asset != ids::asset_fake6529() {
        return Err(BAD);
    }
    let Some((post, ik)) = checked_post(s, id, asset, ACTIVE_NAME)? else {
        if held_money::held(s, id, asset)? != 0 {
            return Err(BAD);
        }
        return Ok(0);
    };
    chain_state::records::remove(s, &keys::balance(held_money::KIND, id, asset))?;
    s.delete(&key(id)).map_err(AccessError::State)?;
    s.delete(&ik).map_err(AccessError::State)?;
    Ok(post.deposit)
}

/// Only the successor that inherits POST but closes admission can have
/// a request from the previous currency waiting in its expiry queue.
pub(crate) fn retiring(r: &chain_tx::Rules) -> bool {
    r.version == chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION
        && r.network_id == ids::NETWORK_ID_CHAIN_1
        && r.held_money
        && r.currency_asset == ids::asset_6529()
        && r.runs(actions::POST, 1)
        && !r.accepts_op(actions::POST, 1)
        && chain_tx::ai_payments::extended(r)
}

/// The indexed walk alone burns old deposits. Before its turn, check the
/// original post, owner, balance and pending link. Once gone, never follow
/// the original name or credit a balance in either currency.
fn retired_expiry(s: &dyn StateView, it: &Item) -> Result<(), ExecError> {
    let old = ids::asset_fake6529();
    let id = &it.object_ref;
    let Some((post, _)) = checked_post(s, id, &old, ACTIVE_NAME)? else {
        if held_money::held(s, id, &old)? != 0 {
            return Err(BAD);
        }
        return Ok(());
    };
    if post.end != it.due_time {
        return Err(BAD);
    }
    crate::switch::preview::pending(s, REQUEST, id)
}

pub(crate) fn expire(s: &mut dyn StateWrite, it: &Item, env: &Env<'_>) -> Result<(), ExecError> {
    if !env.params.held_money || it.kind != EXPIRY || !it.data.is_empty() || it.due_time > env.block.time_ms {
        return Err(BAD);
    }
    if retiring(env.params) {
        return retired_expiry(s, it);
    }
    if !actions::active(env.params) || env.params.currency_asset != ids::asset_fake6529() {
        return Err(BAD);
    }
    let id = &it.object_ref;
    let Some((post, ik)) = checked_post(s, id, &env.params.currency_asset, names(env.params))? else {
        return Ok(());
    };
    if post.end != it.due_time {
        return Err(BAD);
    }
    money::debit(s, held_money::KIND, id, &post.asset, post.deposit)?;
    money::credit(s, HolderKind::Principal, &post.payer, &post.asset, post.deposit)?;
    s.delete(&key(id)).map_err(AccessError::State)?;
    s.delete(&ik).map_err(AccessError::State)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{handlers::testkit::*, params::Params};

    #[test]
    fn request_deposit_checks_custody_and_currency_before_writing() {
        // Signed admission excludes both profiles. Exercise the handler's
        // own checks with a funded payer and an otherwise valid request.
        let rules = actions::rules(&actions::clock_genesis());
        let mut state = state();
        typed::put(&mut state, &keys::principal(&P), &Principal { anchor: ADDR, ..principal() }).unwrap();
        let mut cid = vec![1, 0x55, 0x12, 32];
        cid.extend([9; 32]);
        let body = Value::Struct(vec![
            Value::b32(&[2; 32]),
            Value::b32(&[3; 32]),
            Value::Bytes(cid),
            Value::Uint((BLOCK.time_ms + DAY).into()),
        ]);
        let h = chain_tx::header::TxHeader { rule_version: rules.version, ..wallet_header() };
        for asset in [ids::asset_fake6529(), ids::asset_6529()] {
            money::credit(&mut state, HolderKind::Principal, &P, &asset, DEPOSIT).unwrap();
        }
        let before = state.roots();
        for (asset, custody) in [(ids::asset_6529(), true), (ids::asset_fake6529(), false), (ids::asset_6529(), false)]
        {
            let mut params = Params::lone(rules.clone());
            params.rules.currency_asset = asset;
            params.rules.held_money = custody;
            assert!(!actions::active(&params));
            let result = post(&mut state, &cx(&h, &wallet(), &params), &body);
            if custody {
                assert_eq!(result, Err(Fail::field(0x3014, 0)));
            } else {
                assert!(matches!(result, Err(Fail::Stop(ExecError::Invariant(_)))));
            }
            assert_eq!(state.roots(), before);
        }
        post(&mut state, &cx(&h, &wallet(), &Params::lone(rules)), &body).unwrap();
        let id = ids::object_id(&TX_ID, 0, REQUEST);
        assert_eq!(held_money::held(&state, &id, &ids::asset_fake6529()).unwrap(), DEPOSIT);
        assert_eq!(held_money::held(&state, &id, &ids::asset_6529()).unwrap(), 0);
    }

    #[test]
    fn only_the_current_anchor_can_post_and_the_recorded_payer_recovers_the_deposit() {
        use chain_state::state::StateView;
        let params = Params::lone(actions::rules(&actions::clock_genesis()));
        let h = chain_tx::header::TxHeader { rule_version: params.rules.version, ..wallet_header() };
        let asset = &params.currency_asset;
        let mut s = state();
        money::credit(&mut s, HolderKind::Principal, &P, asset, DEPOSIT).unwrap();
        let end = BLOCK.time_ms + 1;
        let request = [8; 32];
        let body = Value::Struct(vec![
            Value::b32(&request),
            Value::b32(&[9; 32]),
            Value::Bytes([&[1, 0x55, 0x12, 32][..], &[1; 32]].concat()),
            Value::Uint(end.into()),
        ]);
        let before = s.roots();
        assert_eq!(post(&mut s, &cx(&h, &wallet(), &params), &body), Err(Fail::field(0x1004, 0)));
        assert_eq!(s.roots(), before);
        typed::put(&mut s, &keys::principal(&P), &Principal { anchor: ADDR, ..principal() }).unwrap();
        let before = s.roots();
        let old = chain_tx::header::TxHeader { rule_version: h.rule_version - 1, ..h.clone() };
        assert_eq!(
            post(&mut s, &cx(&old, &wallet(), &params), &body),
            Err(codes::Reject::new(codes::UNKNOWN_OP).into())
        );
        assert_eq!(s.roots(), before);
        post(&mut s, &cx(&h, &wallet(), &params), &body).unwrap();
        let id = ids::object_id(&TX_ID, 0, REQUEST);
        let it = Item { kind: EXPIRY, due_time: end, object_ref: id, data: vec![] };
        assert_eq!(money::balance(&s, HolderKind::Principal, &P, asset).unwrap(), 0);
        assert_eq!(held_money::held(&s, &id, asset).unwrap(), DEPOSIT);
        let due = Env { params: &params, block: crate::params::Block { time_ms: end, ..BLOCK }, ..env() };
        let before = s.roots();
        assert_eq!(expire(&mut s, &it, &Env { params: &params, ..env() }), Err(BAD));
        assert_eq!(s.roots(), before);
        let mut broken = s.copy_full();
        broken.delete(&index(EARLIER_NAME, &P, &request)).unwrap();
        let before = broken.roots();
        assert_eq!(expire(&mut broken, &it, &due), Err(BAD));
        assert_eq!(broken.roots(), before);
        typed::put(&mut s, &keys::principal(&P), &Principal { anchor: [7; 20], ..principal() }).unwrap();
        expire(&mut s, &it, &due).unwrap();
        assert_eq!(money::balance(&s, HolderKind::Principal, &P, asset).unwrap(), DEPOSIT);
        assert_eq!(held_money::held(&s, &id, asset).unwrap(), 0);
        assert_eq!(s.get(&key(&id)).unwrap(), None);
        assert_eq!(s.get(&index(EARLIER_NAME, &P, &request)).unwrap(), None);
        let before = s.roots();
        expire(&mut s, &it, &due).unwrap();
        assert_eq!(s.roots(), before);
    }
}
