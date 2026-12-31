//! You can increase a spender's ceiling without restoring what it already
//! spent. A stale expiry cannot remove a newer allowance.
use chain_state::keys::{self, HolderKind};
use chain_state::queue::{self, Item};
use chain_state::records::AccessError;
use chain_state::state::{StateView, StateWrite};
use chain_tx::asset_ops::kind;
use chain_tx::codes::{self, Reject};
use chain_tx::hash::{B32, ZERO32};
use chain_tx::r19_assets::{self as wire, Action, AllowanceTransfer, AssetConfigure, SpendAllowanceSet};
use chain_tx::schema::Value;

use super::{asset, Cx};
use crate::error::{ExecError, Fail};
use crate::params::Env;
use crate::signer::Signer;
use crate::typed::{self, Asset, AssetMeta, Principal};
use crate::{heirs, money};

const FAMILY: u16 = 0x0903;
const EXPIRED: u16 = 0x2908;
const EXCEEDED: u16 = 0x2909;
const EXTENDED: u16 = 0x290b;
const LIMIT: u16 = 0x290c;

fn key(owner: &B32, spender: &B32, id: &B32) -> Vec<u8> {
    [&FAMILY.to_be_bytes()[..], owner, spender, id].concat()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Allowance {
    amount: u128,
    spent: u128,
    expires_at: u64,
}
impl Allowance {
    fn encode(self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(50);
        bytes.extend(FAMILY.to_be_bytes());
        bytes.extend(1u16.to_be_bytes());
        bytes.extend(self.amount.to_be_bytes());
        bytes.extend(self.spent.to_be_bytes());
        bytes.extend(1u32.to_be_bytes());
        bytes.extend(wire::TRANSFER.to_be_bytes());
        bytes.extend(self.expires_at.to_be_bytes());
        bytes
    }
    fn decode(bytes: &[u8]) -> Result<Self, ExecError> {
        let bad = ExecError::Invariant("invalid spend allowance");
        if bytes.len() != 50 || bytes[..4] != [9, 3, 0, 1] || bytes[36..42] != [0, 0, 0, 1, 9, 8] {
            return Err(bad);
        }
        let amount = u128::from_be_bytes(bytes[4..20].try_into().map_err(|_| bad.clone())?);
        let spent = u128::from_be_bytes(bytes[20..36].try_into().map_err(|_| bad.clone())?);
        let expires_at = u64::from_be_bytes(bytes[42..].try_into().map_err(|_| bad.clone())?);
        if amount == 0 || spent > amount || expires_at == 0 {
            return Err(bad);
        }
        Ok(Self { amount, spent, expires_at })
    }
}
fn read<V: StateView + ?Sized>(s: &V, k: &[u8]) -> Result<Option<Allowance>, ExecError> {
    s.get(k).map_err(AccessError::State)?.as_deref().map(Allowance::decode).transpose()
}

fn configure(s: &mut dyn StateWrite, cx: &Cx<'_>, o: AssetConfigure) -> Result<(), Fail> {
    let p = cx.header.principal;
    let k = keys::asset(&o.asset_id);
    if !chain_state::records::exists(&*s, &k)? {
        return Err(Fail::field(codes::NOT_FOUND, 1));
    }
    let mut a = typed::get::<Asset, _>(&*s, &k)?;
    if a.kind != kind::TEMPLATE {
        return Err(Fail::field(codes::ASSET_KIND, 1));
    }
    if asset::is_test_asset(&*s, &o.asset_id, &a)? {
        return Err(Fail::field(codes::TEST_ASSET, 1));
    }
    let mk = keys::asset_meta(&o.asset_id);
    let mut meta = typed::get_present::<AssetMeta, _>(&*s, &mk, "missing asset metadata")?;
    if heirs::acts_for(&*s, cx.params, &p, &a.controller)? {
        if !(a.issued..=a.cap).contains(&o.new_cap) {
            return Err(Fail::field(codes::SUPPLY_CAP, 3));
        }
        let (controller, pending) = if o.new_controller == ZERO32 {
            (ZERO32, ZERO32)
        } else if o.new_controller == p {
            (p, ZERO32)
        } else {
            let offered = typed::get::<Principal, _>(&*s, &keys::principal(&o.new_controller))?;
            if !matches!(offered.kind, Principal::PERSON | Principal::SHARED)
                || !matches!(offered.status, Principal::ACTIVE | Principal::HELD)
            {
                return Err(Fail::field(codes::TARGET_INACTIVE, 2));
            }
            (p, o.new_controller)
        };
        if (controller, pending, o.new_cap) == (a.controller, meta.pending_controller, a.cap) {
            return Err(Reject::new(codes::NO_CHANGE).into());
        }
        a.controller = controller;
        meta.pending_controller = pending;
        a.cap = o.new_cap;
    } else if heirs::acts_for(&*s, cx.params, &p, &meta.pending_controller)? {
        if o.new_controller != p {
            return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 2));
        }
        if o.new_cap != a.cap {
            return Err(Fail::field(codes::FROZEN, 3));
        }
        a.controller = p;
        meta.pending_controller = ZERO32;
    } else {
        return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 1));
    }
    typed::put(s, &k, &a)?;
    typed::put(s, &mk, &meta)?;
    Ok(())
}

fn set(s: &mut dyn StateWrite, cx: &Cx<'_>, o: SpendAllowanceSet) -> Result<(), Fail> {
    let now = cx.block.time_ms;
    if o.expires_at <= now {
        return Err(Fail::field(codes::EXPIRED_AT_EXECUTION, 5));
    }
    let recipient = typed::get::<Principal, _>(&*s, &keys::principal(&o.spender))?;
    // B.6 permits a HELD target to receive permission, never a draw while held.
    // The spender of a draw always comes from the admitted principal.
    let eligible = if cx.params.direct_allowances() {
        matches!(recipient.kind, Principal::PERSON | Principal::SHARED)
            && matches!(recipient.status, Principal::ACTIVE | Principal::HELD)
    } else {
        recipient.kind == Principal::SHARED && recipient.status == Principal::ACTIVE
    };
    if !eligible {
        return Err(Fail::field(codes::TARGET_INACTIVE, 2));
    }
    let p = cx.header.principal;
    let k = key(&p, &o.spender, &o.asset_id);
    let mut next = Allowance { amount: o.amount, spent: 0, expires_at: o.expires_at };
    if let Some(old) = read(&*s, &k)?.filter(|a| a.expires_at > now) {
        if o.expires_at > old.expires_at {
            return Err(Fail::field(EXTENDED, 5));
        }
        next.amount = old
            .amount
            .checked_add(o.amount)
            .filter(|n| *n <= cx.params.max_amount)
            .ok_or_else(|| Fail::field(LIMIT, 3))?;
        next.spent = old.spent;
    }
    let it = Item { kind: wire::END, due_time: o.expires_at, object_ref: p, data: [o.spender, o.asset_id].concat() };
    queue::add(s, queue::EXPIRY, now, it)?;
    s.set(&k, next.encode()).map_err(AccessError::State)?;
    Ok(())
}

/// Until a period cap and its rollover are defined, only an account
/// controlled by a single plain wallet can make a new allowance. Recheck
/// before every draw so adding wallet rules also stops an existing grant.
/// Revocation remains available under the verified account policy.
fn plain_owner(s: &dyn StateView, cx: &Cx<'_>, id: &B32, owner: &Principal) -> Result<(), Fail> {
    let denied = || Fail::Rule(Reject::new(codes::OUT_OF_SCOPE));
    let policy = crate::policy::record_for_handler(s, cx.params, id)?;
    let wallet = match (owner.kind, policy) {
        (Principal::PERSON, None) if owner.wallets == 1 => {
            let bound = typed::get::<typed::BoundAt, _>(s, &keys::bound_at(id, 0))?;
            if money::bound_to(s, &bound.address)? != Some(*id) {
                return Err(denied());
            }
            bound.address
        }
        (Principal::SHARED, Some(record)) if record.pending.is_none() => {
            let [member] = record.policy.members.as_slice() else { return Err(denied()) };
            if member.kind != chain_tx::shared::MEMBER_WALLET {
                return Err(denied());
            }
            let address = chain_tx::hash::word_address(&member.id).ok_or_else(denied)?;
            // No policy epoch is recorded in 0903. Don't infer surviving authority
            // across a new shared policy, even if its member list now looks simple.
            if cx.params.direct_allowances()
                && (record.seq != 0
                    || record.policy.check_direct_signers(chain_tx::shared::class::MONEY, &[address]).is_err())
            {
                return Err(denied());
            }
            address
        }
        _ => return Err(denied()),
    };
    if wallet == [0; 20] || crate::wallet::record_bytes(s, &wallet)?.is_some() {
        return Err(denied());
    }
    if id == &cx.header.principal
        && !matches!(cx.signer,Signer::Wallet{address}|Signer::Member{address} if *address==wallet)
    {
        return Err(denied());
    }
    Ok(())
}

fn transfer(s: &mut dyn StateWrite, cx: &Cx<'_>, o: AllowanceTransfer) -> Result<(), Fail> {
    let p = cx.header.principal;
    let k = key(&o.owner, &p, &o.asset_id);
    let mut a = read(&*s, &k)?.ok_or_else(|| Fail::field(codes::NOT_FOUND, 1))?;
    if cx.block.time_ms >= a.expires_at {
        return Err(Reject::new(EXPIRED).into());
    }
    if o.amount > a.amount - a.spent {
        return Err(Fail::field(EXCEEDED, 3));
    }
    let owner = typed::get::<Principal, _>(&*s, &keys::principal(&o.owner))?;
    if owner.status != Principal::ACTIVE || !matches!(owner.kind, Principal::PERSON | Principal::SHARED) {
        return Err(Fail::field(codes::TARGET_INACTIVE, 1));
    }
    // B.6 binds the grant to principals. The owner's MONEY rule was
    // checked at SET. Changing it cannot withdraw accrued permission.
    if !cx.params.direct_allowances2() {
        plain_owner(&*s, cx, &o.owner, &owner)?;
    }
    let holder = HolderKind::Principal;
    if money::balance(&*s, holder, &o.owner, &o.asset_id)? < o.amount {
        return Err(Fail::field(codes::INSUFFICIENT_BALANCE, 3));
    }
    a.spent += o.amount;
    money::debit(s, holder, &o.owner, &o.asset_id, o.amount)?;
    money::credit(s, holder, &p, &o.asset_id, o.amount)?;
    s.set(&k, a.encode()).map_err(AccessError::State)?;
    Ok(())
}

/// The caller has verified the wallet and its money policy. Never take the
/// acting principal from the operation body or use an address balance.
pub fn run(s: &mut dyn StateWrite, cx: &Cx<'_>, code: u16, body: &Value) -> Result<(), Fail> {
    let action = wire::checked(code, body, cx.header, cx.params)?;
    let p = cx.header.principal;
    let actor = typed::get::<Principal, _>(&*s, &keys::principal(&p))?;
    let authorized = match cx.signer {
        Signer::Wallet { .. } => {
            actor.kind == Principal::PERSON && (code != wire::TRANSFER || cx.params.direct_allowances())
        }
        Signer::Member { .. } => actor.kind == Principal::SHARED,
        _ => false,
    };
    if !authorized || actor.status != Principal::ACTIVE {
        return Err(Reject::new(codes::NOT_AUTHORIZED_FOR_OBJECT).into());
    }
    match action {
        Action::Configure(o) => configure(s, cx, o),
        Action::Set(o) => {
            // Admission and execution resolve the current MONEY rule,
            // including co-signers. Retain the prior trial's narrower gate.
            if !cx.params.direct_allowances2() {
                plain_owner(&*s, cx, &p, &actor)?;
            }
            set(s, cx, o)
        }
        Action::Transfer(o) => transfer(s, cx, o),
        Action::Revoke(o) => {
            let k = key(&p, &o.spender, &o.asset_id);
            if read(&*s, &k)?.is_none() {
                return Err(Fail::field(codes::NOT_FOUND, 2));
            }
            s.delete(&k).map_err(AccessError::State)?;
            Ok(())
        }
    }
}

pub fn item_cost(_it: &Item) -> u64 {
    wire::allowance_end()
}

pub fn run_item(s: &mut dyn StateWrite, it: &Item, env: &Env<'_>) -> Result<(), ExecError> {
    let bad = ExecError::Invariant("invalid spend allowance expiry");
    if it.kind != wire::END || it.data.len() != 64 || it.due_time > env.block.time_ms || it.object_ref == ZERO32 {
        return Err(bad);
    }
    let spender: B32 = it.data[..32].try_into().map_err(|_| bad.clone())?;
    let asset: B32 = it.data[32..].try_into().map_err(|_| bad.clone())?;
    if spender == ZERO32 || asset == ZERO32 || spender == it.object_ref {
        return Err(bad);
    }
    // A queued permission in the retired currency expires without
    // conversion and without touching either balance.
    let retired =
        env.params.direct_allowances2() && env.params.joint_version() == 20 && asset == chain_tx::ids::asset_fake6529();
    if env.params.direct_allowances() && asset != env.params.currency_asset && !retired {
        return Err(bad);
    }
    let k = key(&it.object_ref, &spender, &asset);
    if read(&*s, &k)?.is_some_and(|a| a.expires_at == it.due_time) {
        s.delete(&k).map_err(AccessError::State)?;
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::handlers::pool;
    use crate::handlers::testkit::*;
    use crate::numbers;
    use crate::params::{Block, Params};
    use chain_state::State;
    use chain_tx::{hash::address_word, header::TxHeader, pool_ops as po, rules::Rules};
    const Q: B32 = [0xb2; 32];
    const A: B32 = [0x33; 32];
    const ONE: u128 = 1_000_000_000_000_000_000;
    fn params() -> Params {
        Params::new(Rules::rule19_preview([0; 32]))
    }
    fn world() -> State {
        let mut s = state();
        typed::put(&mut s, &keys::principal(&Q), &Principal { kind: Principal::SHARED, ..principal() }).unwrap();
        s
    }
    fn apply(s: &mut State, p: &Params, actor: B32, c: u16, fields: Vec<Value>) -> Result<(), Fail> {
        let signer = if actor == Q { Signer::Member { address: [0xbb; 20] } } else { wallet() };
        let header =
            TxHeader { principal: actor, rule_version: p.rules.version, not_before: BLOCK.time_ms, ..wallet_header() };
        run(s, &cx(&header, &signer, p), c, &Value::Struct(fields))
    }
    fn allow(s: &mut State, p: &Params, amount: u128, when: u64) -> Result<(), Fail> {
        apply(
            s,
            p,
            P,
            wire::SET,
            SpendAllowanceSet {
                asset_id: p.currency_asset,
                spender: Q,
                amount,
                expires_at: when,
                ops: vec![wire::TRANSFER],
            }
            .to_fields(),
        )
    }
    fn spend(s: &mut State, p: &Params, amount: u128) -> Result<(), Fail> {
        apply(s, p, Q, wire::TRANSFER, AllowanceTransfer { owner: P, asset_id: p.currency_asset, amount }.to_fields())
    }
    fn config(s: &mut State, p: &Params, actor: B32, to: B32, cap: u128) -> Result<(), Fail> {
        apply(
            s,
            p,
            actor,
            wire::CONFIGURE,
            AssetConfigure { asset_id: A, new_controller: to, new_cap: cap }.to_fields(),
        )
    }
    fn add_asset(s: &mut State) {
        let a = Asset {
            kind: kind::TEMPLATE,
            controller: P,
            decimals: 18,
            issued: 1000 * ONE,
            cap: 2000 * ONE,
            burned: 0,
            symbol: "MEME".into(),
        };
        typed::put(s, &keys::asset(&A), &a).unwrap();
        typed::put(
            s,
            &keys::asset_meta(&A),
            &AssetMeta { creator: P, created_ms: BLOCK.time_ms, ..Default::default() },
        )
        .unwrap();
    }

    #[cfg(feature = "test-clock")]
    mod direct_allowance {
        use super::*;
        use chain_tx::{
            hash::address_word,
            rules::DAY_MS,
            schedule::{Entry, Schedule},
        };

        const NETWORK: B32 = [
            0x63, 0x48, 0x47, 0xa6, 0x23, 0x92, 0x8d, 0xb6, 0x12, 0x85, 0x62, 0x92, 0x24, 0xda, 0x94, 0x84, 0xcb, 0xcd,
            0x2f, 0x58, 0xc4, 0x14, 0x47, 0xd9, 0xca, 0xf1, 0xc7, 0x6b, 0x71, 0x16, 0x04, 0x09,
        ];
        const W: [u8; 20] = [0xbb; 20];
        fn profile() -> Params {
            let mut rows = chain_tx::schedule::released_through_eighteen();
            let prior = Schedule::new(rows.clone(), NETWORK);
            let last = rows.last().unwrap();
            let rules = prior.rules_at(last.activation_slot).unwrap();
            assert_eq!(rules.version, 18);
            let slot = last.activation_slot + DAY_MS / u64::from(rules.slot_ms);
            let time = last.activation_time_ms + DAY_MS;
            rows.push(Entry::new(19, Rules::allowance_entry(), slot, time));
            assert!(!Schedule::new(rows.clone(), NETWORK).check().is_empty());
            let schedule = Schedule::rule19_devnet(rows, NETWORK);
            assert!(schedule.check().is_empty());
            let r = schedule.rules_at(slot).unwrap();
            assert!(r.direct_allowances());
            assert!(r.accepts_op(wire::SET, 1) && r.accepts_op(wire::REVOKE, 1) && r.accepts_op(wire::TRANSFER, 1));
            assert!(!r.accepts_op(wire::CONFIGURE, 1));
            assert_eq!(r.max_allowance_ms, wire::MAX_ALLOWANCE_MS);
            Params::new(r.clone())
        }

        fn request(s: &mut State, p: &Params, actor: B32, op: u16, fields: Vec<Value>, now: u64) -> Result<(), Fail> {
            let address = if actor == Q { W } else { ADDR };
            let h = TxHeader {
                principal: actor,
                rule_version: 19,
                key_id: address_word(&address),
                not_before: BLOCK.time_ms,
                expires_at: BLOCK.time_ms + 60_000,
                fee_mode: 3,
                max_work: p.max_tx_work,
                ..wallet_header()
            };
            let signer = Signer::Wallet { address };
            let block = Block { time_ms: now, ..BLOCK };
            let mut call = cx(&h, &signer, p);
            call.block = &block;
            run(s, &call, op, &Value::Struct(fields))
        }

        fn grant(s: &mut State, p: &Params, amount: u128, at: u64) -> Result<(), Fail> {
            request(
                s,
                p,
                P,
                wire::SET,
                SpendAllowanceSet {
                    asset_id: p.currency_asset,
                    spender: Q,
                    amount,
                    expires_at: at,
                    ops: vec![wire::TRANSFER],
                }
                .to_fields(),
                BLOCK.time_ms,
            )
        }
        fn draw(s: &mut State, p: &Params, amount: u128, now: u64) -> Result<(), Fail> {
            request(
                s,
                p,
                Q,
                wire::TRANSFER,
                AllowanceTransfer { owner: P, asset_id: p.currency_asset, amount }.to_fields(),
                now,
            )
        }
        fn revoke(s: &mut State, p: &Params) -> Result<(), Fail> {
            request(
                s,
                p,
                P,
                wire::REVOKE,
                wire::SpendAllowanceRevoke { asset_id: p.currency_asset, spender: Q }.to_fields(),
                BLOCK.time_ms,
            )
        }
        fn people(p: &Params) -> State {
            let mut s = state();
            typed::put(&mut s, &keys::principal(&Q), &principal()).unwrap();
            typed::put(
                &mut s,
                &keys::address_binding(&W),
                &typed::AddressBinding { principal_id: Q, via: 1, ..Default::default() },
            )
            .unwrap();
            typed::put(&mut s, &keys::bound_at(&Q, 0), &typed::BoundAt { address: W }).unwrap();
            money::credit(&mut s, HolderKind::Principal, &P, &p.currency_asset, 80).unwrap();
            s
        }
        #[test]
        fn target_does_not_gain_control_while_held() {
            let p = profile();
            let t = BLOCK.time_ms;
            for kind in [Principal::PERSON, Principal::SHARED] {
                let mut s = people(&p);
                typed::put(&mut s, &keys::principal(&Q), &Principal { kind, status: Principal::HELD, ..principal() })
                    .unwrap();
                grant(&mut s, &p, 10, t + 1000).unwrap();
                let before = s.roots();
                let h = TxHeader {
                    principal: Q,
                    rule_version: 19,
                    key_id: address_word(&W),
                    fee_mode: 3,
                    not_before: t,
                    ..wallet_header()
                };
                let signer = if kind == Principal::PERSON {
                    Signer::Wallet { address: W }
                } else {
                    Signer::Member { address: W }
                };
                let body =
                    Value::Struct(AllowanceTransfer { owner: P, asset_id: p.currency_asset, amount: 1 }.to_fields());
                // Outer eligibility is checked before this handler; also refuse a stray direct call.
                assert_eq!(
                    code_of(run(&mut s, &cx(&h, &signer, &p), wire::TRANSFER, &body)),
                    codes::NOT_AUTHORIZED_FOR_OBJECT
                );
                assert_eq!(s.roots(), before);
                revoke(&mut s, &p).unwrap();
            }
            let mut s = state();
            assert_eq!(code_of(grant(&mut s, &p, 1, t + 1)), codes::TARGET_INACTIVE);
        }

        #[test]
        fn exact_limit_and_expiry_owner_and_beneficiary() {
            let p = profile();
            let t = BLOCK.time_ms;
            let mut s = people(&p);
            let cur = p.currency_asset;
            let k = key(&P, &Q, &cur);
            let start = s.roots();
            assert_eq!(code_of(grant(&mut s, &p, 1, t + p.max_allowance_ms + 1)), codes::FIELD_RULE);
            assert_eq!(s.roots(), start);
            grant(&mut s, &p, 30, t + p.max_allowance_ms).unwrap();
            draw(&mut s, &p, 20, t).unwrap();
            grant(&mut s, &p, 5, t + 100).unwrap();
            assert_eq!(read(&s, &k).unwrap(), Some(Allowance { amount: 35, spent: 20, expires_at: t + 100 }));
            let before = s.roots();
            assert_eq!(code_of(grant(&mut s, &p, 1, t + 101)), EXTENDED);
            assert_eq!(code_of(grant(&mut s, &p, p.max_amount, t + 100)), LIMIT);
            assert_eq!(code_of(draw(&mut s, &p, 16, t)), EXCEEDED);
            assert_eq!(s.roots(), before);
            draw(&mut s, &p, 15, t + 99).unwrap();
            let before = s.roots();
            assert_eq!(code_of(draw(&mut s, &p, 1, t + 100)), EXPIRED);
            assert_eq!(s.roots(), before);
            for (holder, amount) in [(P, 45), (Q, 35)] {
                assert_eq!(money::balance(&s, HolderKind::Principal, &holder, &cur).unwrap(), amount);
            }
            assert_eq!(money::balance(&s, HolderKind::Address, &address_word(&W), &cur).unwrap(), 0);
        }

        #[test]
        fn revocation_and_drain_keep_newer_permission() {
            let p = profile();
            let t = BLOCK.time_ms;
            let mut s = people(&p);
            let start = s.roots();
            let k = key(&P, &Q, &p.currency_asset);
            grant(&mut s, &p, 10, t + 100).unwrap();
            revoke(&mut s, &p).unwrap();
            assert_eq!(code_of(draw(&mut s, &p, 1, t)), codes::NOT_FOUND);
            grant(&mut s, &p, 2, t + 200).unwrap();
            grant(&mut s, &p, 3, t + 200).unwrap();
            let now = (t / queue::BUCKET_MS + 1) * queue::BUCKET_MS;
            let end = Env { block: Block { time_ms: now, ..BLOCK }, params: &p, ..env() };
            let drain = |s: &mut State, budget| {
                let result = crate::items::run_queue(s, &end, 64, budget).unwrap();
                assert_eq!(result.work, result.ran.len() as u64 * 5_000);
                result.ran.len()
            };
            assert_eq!(queue::head(&s, queue::EXPIRY).unwrap().pending, 3);
            assert_eq!(drain(&mut s, 9_999), 1);
            assert_eq!(read(&s, &k).unwrap(), Some(Allowance { amount: 5, spent: 0, expires_at: t + 200 }));
            assert_eq!(drain(&mut s, 10_000), 2);
            assert_eq!(drain(&mut s, 10_000), 0);
            assert_eq!(s.roots(), start);
        }

        #[test]
        fn policy_change_blocks_debit_but_keeps_revoke() {
            let p = profile();
            let t = BLOCK.time_ms;
            let mut s = people(&p);
            grant(&mut s, &p, 10, t + 100).unwrap();
            let rec = crate::wallet::fence_record(&ADDR, None, None);
            crate::wallet::put(&mut s, &ADDR, &rec, false).unwrap();
            let before = s.roots();
            assert_eq!(code_of(draw(&mut s, &p, 1, t)), codes::OUT_OF_SCOPE);
            assert_eq!(code_of(grant(&mut s, &p, 1, t + 100)), codes::OUT_OF_SCOPE);
            assert_eq!(s.roots(), before);
            revoke(&mut s, &p).unwrap();
        }
    }

    #[test]
    fn an_increase_keeps_spent_and_an_expiry_does_not_delete_a_replacement() {
        let p = params();
        let mut s = world();
        let cur = p.currency_asset;
        let due = BLOCK.time_ms + 6000;
        let k = key(&P, &Q, &cur);
        money::credit(&mut s, HolderKind::Principal, &P, &cur, 90).unwrap();
        allow(&mut s, &p, 60, due).unwrap();
        assert_eq!(queue::head(&s, queue::EXPIRY).unwrap().pending, 1);
        assert_eq!(k.len(), 98);
        let raw = s.get(&k).unwrap().unwrap();
        assert_eq!(raw.len(), 50);
        assert_eq!(&raw[..4], &[9, 3, 0, 1]);
        assert_eq!(&raw[36..42], &[0, 0, 0, 1, 9, 8]);
        spend(&mut s, &p, 45).unwrap();
        let roots = s.roots();
        assert_eq!(code_of(allow(&mut s, &p, 5, due + 1)), EXTENDED);
        assert_eq!(code_of(spend(&mut s, &p, 16)), EXCEEDED);
        assert_eq!(s.roots(), roots);
        allow(&mut s, &p, 10, due - 1).unwrap();
        assert_eq!(read(&s, &k).unwrap().unwrap(), Allowance { amount: 70, spent: 45, expires_at: due - 1 });
        spend(&mut s, &p, 25).unwrap();
        assert_eq!(money::balance(&s, HolderKind::Principal, &P, &cur).unwrap(), 20);
        assert_eq!(money::balance(&s, HolderKind::Principal, &Q, &cur).unwrap(), 70);
        let revoke = wire::SpendAllowanceRevoke { asset_id: cur, spender: Q }.to_fields();
        apply(&mut s, &p, P, wire::REVOKE, revoke.clone()).unwrap();
        assert_eq!(code_of(spend(&mut s, &p, 1)), codes::NOT_FOUND);
        assert_eq!(code_of(apply(&mut s, &p, P, wire::REVOKE, revoke)), codes::NOT_FOUND);
        allow(&mut s, &p, 30, due + 1).unwrap();
        assert_eq!(code_of(spend(&mut s, &p, 21)), codes::INSUFFICIENT_BALANCE);
        let env = Env { block: Block { time_ms: due + 1, ..BLOCK }, params: &p, ..env() };
        let mut item = Item { kind: wire::END, due_time: due, object_ref: P, data: [Q, cur].concat() };
        run_item(&mut s, &item, &env).unwrap();
        assert_eq!(read(&s, &k).unwrap().unwrap().spent, 0);
        item.due_time += 1;
        run_item(&mut s, &item, &env).unwrap();
        assert!(read(&s, &k).unwrap().is_none());
        run_item(&mut s, &item, &env).unwrap();
    }
    #[test]
    fn grant_bounds_and_expired_or_corrupt_records_fail_closed() {
        let p = params();
        let mut s = world();
        let due = BLOCK.time_ms + 1;
        assert_eq!(code_of(allow(&mut s, &p, p.max_amount, due + wire::MAX_ALLOWANCE_MS)), codes::FIELD_RULE);
        allow(&mut s, &p, p.max_amount, due).unwrap();
        assert_eq!(code_of(allow(&mut s, &p, 1, due)), LIMIT);
        let k = key(&P, &Q, &p.currency_asset);
        s.set(&k, Allowance { amount: 1, spent: 0, expires_at: BLOCK.time_ms }.encode()).unwrap();
        assert_eq!(code_of(spend(&mut s, &p, 1)), EXPIRED);
        allow(&mut s, &p, 2, due).unwrap();
        assert_eq!(read(&s, &k).unwrap().unwrap().amount, 2);
        let mut bytes = s.get(&k).unwrap().unwrap();
        bytes[41] = 9;
        s.set(&k, bytes).unwrap();
        assert!(matches!(spend(&mut s, &p, 1), Err(Fail::Stop(_))));
    }
    #[test]
    fn no_credit_enters_a_personal_identity_or_follows_a_held_owner() {
        let p = params();
        let mut s = world();
        let due = BLOCK.time_ms + 5;
        typed::put(&mut s, &keys::principal(&Q), &principal()).unwrap();
        assert_eq!(code_of(allow(&mut s, &p, 10, due)), codes::TARGET_INACTIVE);
        let mut s = world();
        allow(&mut s, &p, 10, due).unwrap();
        typed::put(&mut s, &keys::principal(&P), &Principal { status: Principal::HELD, ..principal() }).unwrap();
        assert_eq!(code_of(spend(&mut s, &p, 1)), codes::TARGET_INACTIVE);
    }
    #[test]
    fn only_the_offer_recipient_can_accept_the_current_cap() {
        let mut s = world();
        let p = params();
        add_asset(&mut s);
        assert_eq!(code_of(config(&mut s, &p, P, P, 2000 * ONE)), codes::NO_CHANGE);
        assert_eq!(code_of(config(&mut s, &p, Q, Q, 1500 * ONE)), codes::NOT_AUTHORIZED_FOR_OBJECT);
        assert_eq!(code_of(config(&mut s, &p, P, Q, 999 * ONE)), codes::SUPPLY_CAP);
        assert_eq!(code_of(config(&mut s, &p, P, Q, 2001 * ONE)), codes::SUPPLY_CAP);
        config(&mut s, &p, P, Q, 1500 * ONE).unwrap();
        assert_eq!(typed::get::<AssetMeta, _>(&s, &keys::asset_meta(&A)).unwrap().pending_controller, Q);
        assert_eq!(code_of(config(&mut s, &p, Q, Q, 1400 * ONE)), codes::FROZEN);
        config(&mut s, &p, Q, Q, 1500 * ONE).unwrap();
        assert_eq!(typed::get::<Asset, _>(&s, &keys::asset(&A)).unwrap().controller, Q);
        assert_eq!(typed::get::<AssetMeta, _>(&s, &keys::asset_meta(&A)).unwrap().pending_controller, ZERO32);
        config(&mut s, &p, Q, ZERO32, 1000 * ONE).unwrap();
        assert_eq!(code_of(config(&mut s, &p, Q, Q, 1000 * ONE)), codes::NOT_AUTHORIZED_FOR_OBJECT);
    }
    #[test]
    fn reduced_cap_keeps_the_pool_and_the_allowance_separate() {
        let p = params();
        let cur = p.currency_asset;
        let mut s = world();
        add_asset(&mut s);
        let currency = Asset {
            kind: kind::NATIVE,
            controller: ZERO32,
            decimals: 18,
            issued: 1000 * ONE,
            cap: p.max_amount,
            burned: 0,
            symbol: "$fake6529".into(),
        };
        typed::put(&mut s, &keys::asset(&cur), &currency).unwrap();
        let w = [0x44; 20];
        for id in [cur, A] {
            numbers::assign(&mut s, numbers::kind::ASSET, &ZERO32, &id, 0).unwrap();
            money::credit_unbound(&mut s, &w, &id, 1000 * ONE, 0).unwrap();
        }
        config(&mut s, &p, P, P, 1200 * ONE).unwrap();
        allow(&mut s, &p, 10, BLOCK.time_ms + 100).unwrap();
        let h = TxHeader { principal: ZERO32, key_id: address_word(&w), ..wallet_header() };
        let signer = Signer::PreIdentity { address: w };
        let c = cx(&h, &signer, &p);
        let (a, b) = (cur.min(A), cur.max(A));
        pool::create(
            &mut s,
            &c,
            &po::PoolCreate { asset_a: a, asset_b: b, amount_a: 100 * ONE, amount_b: 100 * ONE, fee_bps: 30 },
        )
        .unwrap();
        let pool_id = po::pool_id(&TX_ID);
        pool::add(&mut s, &c, &po::PoolAddLiquidity { pool_id, max_a: 20 * ONE, max_b: 20 * ONE, min_shares: 1 })
            .unwrap();
        pool::remove(&mut s, &c, &po::PoolRemoveLiquidity { pool_id, shares: 10 * ONE, min_a: 1, min_b: 1 }).unwrap();
        let swap = po::PoolSwap { pool_id, asset_in: a, amount_in: ONE, min_out: 1 };
        pool::swap(&mut s, &c, &swap).unwrap();
        let roots = s.roots();
        assert_eq!(code_of(pool::swap(&mut s, &c, &swap)), codes::SWAP_HELD);
        assert_eq!(s.roots(), roots);
        pool::clear(&mut s, &p, &BLOCK, &[7; 32]).unwrap();
        let record = typed::get::<typed::Pool, _>(&s, &keys::pool(&pool_id)).unwrap();
        assert_eq!(record.held_a, 0);
        assert_eq!(typed::get::<Asset, _>(&s, &keys::asset(&A)).unwrap().cap, 1200 * ONE);
        assert_eq!(read(&s, &key(&P, &Q, &cur)).unwrap().unwrap().spent, 0);
        assert_eq!(code_of(spend(&mut s, &p, 1)), codes::INSUFFICIENT_BALANCE);
    }
    #[test]
    fn a_wallet_policy_added_after_a_grant_blocks_draws_but_not_revocation() {
        let p = params();
        let mut s = world();
        let due = BLOCK.time_ms + 100;
        money::credit(&mut s, HolderKind::Principal, &P, &p.currency_asset, 5).unwrap();
        allow(&mut s, &p, 3, due).unwrap();
        let rec = crate::wallet::fence_record(&ADDR, None, None);
        crate::wallet::put(&mut s, &ADDR, &rec, false).unwrap();
        let before = s.roots();
        assert_eq!(code_of(spend(&mut s, &p, 1)), codes::OUT_OF_SCOPE);
        assert_eq!(code_of(allow(&mut s, &p, 2, due)), codes::OUT_OF_SCOPE);
        assert_eq!(s.roots(), before);
        let revoke = wire::SpendAllowanceRevoke { asset_id: p.currency_asset, spender: Q };
        apply(&mut s, &p, P, wire::REVOKE, revoke.to_fields()).unwrap();
        assert!(read(&s, &key(&P, &Q, &p.currency_asset)).unwrap().is_none());
    }
    #[test]
    fn a_grant_and_draw_match_the_wire_records_and_expiry_restores_the_queue() {
        // Encode the expected state separately, down to the record headers.
        // Compare full roots as well as amounts so any extra write fails.
        let p = params();
        let cur = p.currency_asset;
        let mut actual = world();
        let mut expected = world();
        let due = BLOCK.time_ms + 6000;
        let day = BLOCK.time_ms / queue::BUCKET_MS;
        let principal_balance = |owner: B32| [&[9, 1, 1][..], &owner, &cur].concat();
        let balance = |n: u128| [&[9, 1, 0, 1][..], &n.to_be_bytes()].concat();
        let owner = principal_balance(P);
        let spender = principal_balance(Q);
        let allowance = [&[9, 3][..], &P, &Q, &cur].concat();
        let limit = |spent: u128| {
            [&[9, 3, 0, 1][..], &30u128.to_be_bytes(), &spent.to_be_bytes(), &[0, 0, 0, 1, 9, 8], &due.to_be_bytes()]
                .concat()
        };
        let head = [17, 1, 1];
        let bucket = [&[17, 4, 1][..], &day.to_be_bytes()].concat();
        let expiry = [&[17, 2, 1][..], &day.to_be_bytes(), &0u64.to_be_bytes()].concat();
        let add = |s: &mut State, k: &[u8], v: Vec<u8>| s.set(k, v).unwrap();
        money::credit(&mut actual, HolderKind::Principal, &P, &cur, 100).unwrap();
        add(&mut expected, &owner, balance(100));
        assert_eq!(expected.roots(), actual.roots());
        allow(&mut actual, &p, 30, due).unwrap();
        let writes = [
            (&allowance[..], limit(0)),
            (&head[..], [&[17, 1, 0, 1][..], &day.to_be_bytes(), &0u64.to_be_bytes(), &1u64.to_be_bytes()].concat()),
            (&bucket[..], [&[17, 4, 0, 1][..], &1u64.to_be_bytes()].concat()),
            (
                &expiry[..],
                [&[17, 2, 0, 1, 15, 70][..], &due.to_be_bytes(), &P, &64u32.to_be_bytes(), &Q, &cur].concat(),
            ),
        ];
        let growth = writes.iter().map(|(k, v)| k.len() + v.len() + 64).sum::<usize>();
        assert_eq!(Some(growth as u64), wire::state_bytes(wire::SET));
        for (k, v) in writes {
            add(&mut expected, k, v);
        }
        assert_eq!(expected.roots(), actual.roots());
        spend(&mut actual, &p, 13).unwrap();
        add(&mut expected, &allowance, limit(13));
        add(&mut expected, &owner, balance(87));
        add(&mut expected, &spender, balance(13));
        assert_eq!(expected.roots(), actual.roots());
        let now = (day + 1) * queue::BUCKET_MS;
        let end = Env { block: Block { time_ms: now, ..BLOCK }, params: &p, ..env() };
        let ready = queue::run(&mut actual, queue::EXPIRY, now, 1, wire::allowance_end(), item_cost, |s, it| {
            run_item(s, &it, &end)
        })
        .unwrap();
        assert_eq!(ready, [(day, 0)]);
        for k in [&allowance[..], &head, &bucket, &expiry] {
            expected.delete(k).unwrap();
        }
        assert_eq!(expected.roots(), actual.roots());
        assert_eq!(queue::head(&actual, queue::EXPIRY).unwrap().pending, 0);
    }
    #[test]
    fn outstanding_grants_cannot_cross_the_currency_switch() {
        let p = params();
        let mut s = world();
        allow(&mut s, &p, 50, BLOCK.time_ms + 100).unwrap();
        let next = Params::new(Rules {
            version: chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION,
            currency_asset: chain_tx::ids::asset_6529(),
            ..Rules::rule19_preview([0; 32])
        });
        let roots = s.roots();
        assert_ne!(next.currency_asset, p.currency_asset);
        assert_eq!(code_of(spend(&mut s, &next, 1)), codes::NOT_FOUND);
        let old = AllowanceTransfer { asset_id: p.currency_asset, owner: P, amount: 1 };
        assert_eq!(code_of(apply(&mut s, &next, Q, wire::TRANSFER, old.to_fields())), codes::FIELD_RULE);
        assert_eq!(roots, s.roots());
        let revoke = wire::SpendAllowanceRevoke { asset_id: p.currency_asset, spender: Q };
        apply(&mut s, &next, P, wire::REVOKE, revoke.to_fields()).unwrap();
        allow(&mut s, &next, 1, BLOCK.time_ms + 100).unwrap();
        assert!(read(&s, &key(&P, &Q, &next.currency_asset)).unwrap().is_some());
    }
    #[test]
    fn test_assets_are_burn_only_after_the_switch() {
        let p = params();
        let mut s = world();
        add_asset(&mut s);
        for id in [p.currency_asset, A, chain_tx::ids::asset_6529()] {
            numbers::assign(&mut s, numbers::kind::ASSET, &ZERO32, &id, 0).unwrap();
        }
        let roots = s.roots();
        assert_eq!(code_of(config(&mut s, &p, P, P, 1200 * ONE)), codes::TEST_ASSET);
        assert_eq!(roots, s.roots());
    }
}
