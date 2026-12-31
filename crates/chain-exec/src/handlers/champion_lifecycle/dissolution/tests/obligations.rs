//! A funded channel with a partially exercised original claim. A closure
//! changes neither its remaining escrow nor its original system settlement.
use super::*;
use crate::handlers::{ai_channels as channels, champion_governance};
use crate::money;
use chain_state::keys::HolderKind as H;

const CHANNEL: B32 = [45; 32];
const UNIT: u128 = 10_000_000_000_000_000;
const PAID: u128 = 31 * UNIT;
const REMAINDER: u128 = 69 * UNIT;
const SETTLE: u64 = DUE + 1 + DAY_MS;

fn fixture(s: &mut State, asset: B32) {
    let payer = address_word(&[12; 20]);
    let provider = address_word(&[13; 20]);
    let c = typed::Channel {
        payer,
        provider,
        asset_id: asset,
        deposited: PAID + REMAINDER,
        paid: PAID,
        key_type: 1,
        key: payer,
        opened_at: DUE - DAY_MS,
        expires_at: DUE + 1,
        settle_at: SETTLE,
    };
    typed::put(s, &keys::channel(&CHANNEL), &c).unwrap();
    let asset_info = typed::Asset {
        kind: 1,
        decimals: 18,
        cap: 1000 * UNIT,
        issued: PAID + REMAINDER + 50,
        burned: 0,
        controller: ZERO,
        symbol: "$fake6529".into(),
    };
    typed::put(s, &keys::asset(&asset), &asset_info).unwrap();
    for (kind, holder, n) in [
        (H::Channel, CHANNEL, REMAINDER),
        (H::Address, provider, PAID),
        (H::Address, payer, 3),
        (H::Principal, ID, 30),
        (H::PayerDeposit, [71; 32], 17),
    ] {
        money::credit(s, kind, &holder, &asset, n).unwrap();
    }
}
fn claim(s: &mut State, p: &Params, at: u64) -> Result<u8, ExecError> {
    let e = crate::params::Env { params: p, block: Block { time_ms: at, ..BLOCK }, ..testkit::env() };
    channels::settle_checked(s, &channels::settle_item(&CHANNEL, SETTLE), &e, at)
}
#[test]
fn a_funded_claim_survives_then_follows_its_own_clock_and_currency() {
    for p in [params(19), params(chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION)] {
        let asset = ids::asset_fake6529();
        let mut s = state();
        fixture(&mut s, asset);
        let original = s.copy_full();
        let mut baseline = s.copy_full();
        execute(&mut s, &p, 1, DUE).unwrap();
        let head = key(HEAD, &ID, &[]);
        let before = read(&original, &head).unwrap().unwrap();
        let after = read(&s, &head).unwrap().unwrap();
        assert_eq!(&before[..4], &after[..4]);
        assert_eq!(&before[4..8], &1u32.to_be_bytes());
        assert_eq!(&after[4..8], &2u32.to_be_bytes());
        assert_eq!(&before[8..], &after[8..]);
        let prior = typed::get::<Champion, _>(&original, &keys::champion(&ID)).unwrap();
        let now = typed::get::<Champion, _>(&s, &keys::champion(&ID)).unwrap();
        assert_eq!(
            (now.daily_out_cap, now.founder, now.charter_hash),
            (prior.daily_out_cap, prior.founder, prior.charter_hash)
        );
        let payer = address_word(&[12; 20]);
        let provider = address_word(&[13; 20]);
        let protected = [
            keys::channel(&CHANNEL),
            keys::balance(H::Channel, &CHANNEL, &asset),
            keys::balance(H::Address, &payer, &asset),
            keys::balance(H::Address, &provider, &asset),
            keys::balance(H::Principal, &ID, &asset),
            keys::balance(H::PayerDeposit, &[71; 32], &asset),
            keys::asset(&asset),
            keys::wallet_commitment(&asset, &payer),
            keys::channel_commitment(&asset, &CHANNEL),
        ];
        for k in &protected {
            assert_eq!(s.get(k).unwrap(), original.get(k).unwrap());
        }
        let old = s.roots();
        assert!(claim(&mut s, &p, SETTLE - 1).is_err());
        assert_eq!(old, s.roots());
        for live in [&mut baseline, &mut s] {
            assert_eq!(claim(live, &p, SETTLE).unwrap(), 2);
            let roots = live.roots();
            assert_eq!(claim(live, &p, SETTLE + 1).unwrap(), 1);
            assert_eq!(live.roots(), roots);
        }
        for k in &protected {
            assert_eq!(s.get(k).unwrap(), baseline.get(k).unwrap());
        }
        let balance = |k, who: &B32| money::balance(&s, k, who, &asset).unwrap();
        assert_eq!(balance(H::Channel, &CHANNEL), 0);
        assert_eq!(balance(H::Address, &provider), PAID);
        assert_eq!(balance(H::Principal, &ID), 30);
        assert_eq!(balance(H::PayerDeposit, &[71; 32]), 17);
        let burned = typed::get::<typed::Asset, _>(&s, &keys::asset(&asset)).unwrap().burned;
        assert_eq!(balance(H::Address, &payer) + burned, 3 + REMAINDER);
        let switched = p.rules.version == chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
        assert_eq!(burned, if switched { REMAINDER } else { 0 });
        assert_eq!(money::balance(&s, H::Address, &payer, &ids::asset_6529()).unwrap(), 0);
        for who in [HUMAN, TARGET, FOUNDER] {
            assert_eq!(balance(H::Principal, &who), 0);
        }
    }
}

#[test]
fn frozen_or_resigned_is_not_a_new_payee_and_no_appointment_is_consumed() {
    let p = params(19);
    for released in [false, true] {
        let mut s = state();
        let now = DUE / DAY_MS;
        let mut freeze = [0u8; 288];
        freeze[..8].copy_from_slice(&(DUE - 1).to_be_bytes());
        freeze[8..16].copy_from_slice(&(DUE + DAY_MS).to_be_bytes());
        freeze[48..80].fill(41);
        let fk = key(0xe160, &ID, &[]);
        save(&mut s, &fk, &freeze).unwrap();
        assert!(champion_governance::frozen(&s, &ID, DUE).unwrap());
        let mut role = 1u32.to_be_bytes().to_vec();
        role.extend(now.to_be_bytes());
        role.extend([0, 1]);
        let rk = role_key(&ID, &HUMAN, ch::WATCHER);
        save(&mut s, &rk, &role).unwrap();
        let m = ch::Mandate { sequence: 1, recipient: [5; 32], per_act: 1, per_day: 2, expires: SETTLE };
        let mut mandate = 1u32.to_be_bytes().to_vec();
        mandate.extend(m.bytes());
        let mk = key(MANDATES, &ID, &[]);
        save(&mut s, &mk, &mandate).unwrap();
        records::write(&mut s, &keys::founder_resignation(&ID), vec![Value::b32(&FOUNDER)]).unwrap();
        if released {
            typed::put(&mut s, &keys::champion_release(&ID), &typed::ChampionRelease { slot: 1, time_ms: DUE - 2 })
                .unwrap();
            typed::put(
                &mut s,
                &keys::champion_term_key(&ID, 0),
                &typed::ChampionTermKey { key_id: [10; 32], grant_id: [11; 32], time_ms: DUE - 1 },
            )
            .unwrap();
        }
        assert!(active_role(&s, &ID, &HUMAN, ch::WATCHER, now).unwrap());
        assert_eq!(active_mandate(&s, &ID, DUE).unwrap(), Some(m));
        let prior = s.copy_full();
        // A time-only trigger must not enumerate or consume a governance queue.
        // Make even the governance head unavailable to this execution.
        let view = Unavailable { base: &s, key: &fk };
        let mut attempt = Overlay::new(&view);
        execute(&mut attempt, &p, 1, DUE).unwrap();
        let diff = attempt.into_diff();
        assert_eq!(diff.len(), 5);
        s.apply(&diff).unwrap();
        assert!(champion_governance::frozen(&s, &ID, DUE).unwrap());
        assert!(!active_role(&s, &ID, &HUMAN, ch::WATCHER, now).unwrap());
        assert!(active_mandate(&s, &ID, DUE).unwrap().is_none());
        for k in [
            fk,
            rk,
            mk,
            keys::founder_resignation(&ID),
            keys::champion_release(&ID),
            keys::champion_term_key(&ID, 0),
            key(ORIGIN, &ID, &[]),
        ] {
            assert_eq!(s.get(&k).unwrap(), prior.get(&k).unwrap());
        }
    }
}

// Negative inner-handler test. The draft notice wallet is neither the buyer nor
// the provider. This intentionally unsigned input cannot be a valid envelope.
#[test]
fn notice_actor_gains_no_channel_close_right_before_or_after_dissolution() {
    for p in [params(19), params(chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION)] {
        let asset = ids::asset_fake6529();
        let mut s = state();
        fixture(&mut s, asset);
        let h = TxHeader { principal: ZERO, ..header(&p) };
        let signer = Signer::Wallet { address: ADDRESS };
        let block = Block { time_ms: DUE + 1, ..BLOCK };
        let close = Op::ChannelCloseCoop(chain_tx::ai_channels::ChannelCloseCoop {
            channel_id: CHANNEL,
            final_paid: PAID,
            payer_sig: vec![],
            provider_sig: vec![],
            valid_until: SETTLE,
        });
        for closed in [false, true] {
            if closed {
                execute(&mut s, &p, 1, DUE).unwrap();
            }
            assert_eq!(current(&s, &ID).unwrap().dissolved, closed);
            let roots = s.roots();
            let mut o = Overlay::new(&s);
            let attempt = handlers::run(&mut o, &Cx { block: &block, ..cx(&h, &signer, &p) }, &close);
            let expected = if p.rules.version == 19 { codes::NOT_AUTHORIZED_FOR_OBJECT } else { codes::CHANNEL_STATE };
            assert_eq!(code_of(attempt), expected);
            assert!(o.diff().is_empty());
            assert_eq!(s.roots(), roots);
            assert_eq!(money::balance(&s, H::Channel, &CHANNEL, &asset).unwrap(), REMAINDER);
            assert_eq!(money::balance(&s, H::Address, &h.key_id, &asset).unwrap(), 0);
        }
    }
}

// Pre-resolved handlers only. An address funded its channel before the private
// disclosure profile. No signatures, vouchers or external payments are generated.
#[test]
fn real_legacy_open_and_scheduled_exit_follow_the_original_payer_even_after_closure() {
    legacy_exit([12; 20])
}

#[test]
fn legacy_escrow_returns_to_its_original_address_even_after_its_owner_becomes_a_closed_champion() {
    legacy_exit([1; 20])
}

fn legacy_exit(wallet: [u8; 20]) {
    let old = params(18);
    let next = params(19);
    let payer = address_word(&wallet);
    let provider = address_word(&[13; 20]);
    let asset = old.rules.currency_asset;
    let amount = old.rules.ch_min_deposit;
    assert_eq!(asset, ids::asset_fake6529());
    assert_eq!(next.rules.currency_asset, asset);
    assert!(amount > 0);
    let mut s = State::new();
    typed::put(
        &mut s,
        &keys::provider(&provider),
        &typed::Provider {
            version: 1,
            status: ai_ops::status::ACTIVE,
            offers: ai_ops::offer::INFERENCE,
            keys: vec![1],
            next_key_index: 2,
            ..Default::default()
        },
    )
    .unwrap();
    typed::put(
        &mut s,
        &keys::serving_key(&provider, 1),
        &typed::ServingKey { public_key: [73; 32], active_from: DUE - 31_000, retired_at: 0 },
    )
    .unwrap();
    typed::put(&mut s, &keys::serving_key_owner(&[73; 32]), &typed::ServingKeyOwner { provider, key_index: 1 })
        .unwrap();
    money::credit(&mut s, H::Address, &payer, &asset, amount + 3).unwrap();
    let anchor = Block { height: BLOCK.height - 1, time_ms: DUE - 30_000 };
    let h = TxHeader { principal: ZERO, key_id: payer, ..header(&old) };
    let body = chain_tx::ai_channels::ChannelOpen {
        provider,
        amount,
        expires_at: anchor.time_ms + old.rules.ch_min_lifetime,
        key_type: 1,
        key: payer,
    };
    chain_tx::ai_channels::check_open(&body, &h, &old.rules).unwrap();
    let signer = Signer::Wallet { address: wallet };
    let open_id = [0x27; 32];
    let context = Cx { tx_id: &open_id, block: &anchor, ..cx(&h, &signer, &old) };
    let mut o = Overlay::new(&s);
    handlers::run(&mut o, &context, &Op::ChannelOpen(body)).unwrap();
    let opened = o.into_diff();
    s.apply(&opened).unwrap();
    let id = chain_tx::ai_channels::channel_id(&open_id);
    let row = keys::channel(&id);
    let channel = typed::get::<typed::Channel, _>(&s, &row).unwrap();
    assert_eq!((channel.payer, channel.provider, channel.deposited, channel.paid), (payer, provider, amount, 0));
    assert!(channel.expires_at > DUE);
    assert_eq!(channel.settle_at, channel.expires_at + old.rules.ch_grace);
    assert_eq!(money::balance(&s, H::Channel, &id, &asset).unwrap(), amount);
    assert_eq!(money::balance(&s, H::Address, &payer, &asset).unwrap(), 3);
    let original = s.get(&row).unwrap();
    let mut s = with_charter(s);
    if wallet == [1; 20] {
        let bound = typed::get::<typed::AddressBinding, _>(&s, &keys::address_binding(&wallet)).unwrap();
        assert_eq!(bound.principal_id, ID);
        assert!(typed::get::<Principal, _>(&s, &keys::principal(&ID)).unwrap().is_champion());
    }
    let mut baseline = s.copy_full();
    execute(&mut s, &next, 1, DUE).unwrap();
    let item = channels::settle_item(&id, channel.settle_at);
    let bucket = channel.settle_at / chain_state::queue::BUCKET_MS;
    let run_at = (bucket + 1) * chain_state::queue::BUCKET_MS;
    for live in [&mut s, &mut baseline] {
        assert_eq!(live.get(&row).unwrap(), original);
        assert_eq!(money::balance(live, H::Channel, &id, &asset).unwrap(), amount);
        use chain_state::queue;
        assert_eq!(queue::head(live, queue::EXPIRY).unwrap().pending, 1);
        assert_eq!(queue::item(live, queue::EXPIRY, bucket, 0).unwrap(), item);
        let env = |time_ms| crate::params::Env {
            block: Block { height: BLOCK.height + 1, time_ms },
            params: &next,
            ..testkit::env()
        };
        let early = crate::items::run_queue(live, &env(run_at - 1), 1, u64::MAX).unwrap();
        assert!(early.ran.is_empty());
        assert_eq!(money::balance(live, H::Channel, &id, &asset).unwrap(), amount);
        let env = env(run_at);
        let settled = crate::items::run_queue(live, &env, 1, u64::MAX).unwrap();
        assert_eq!(settled.ran, vec![(bucket, 0)]);
        assert_eq!(queue::head(live, queue::EXPIRY).unwrap().pending, 0);
        assert_eq!(queue::head(live, queue::AI_RECLAIM).unwrap().pending, 0);
        assert_eq!(money::balance(live, H::Address, &payer, &asset).unwrap(), amount + 3);
        assert_eq!(money::balance(live, H::Address, &provider, &asset).unwrap(), 0);
        assert_eq!(money::balance(live, H::Channel, &id, &asset).unwrap(), 0);
        assert!(live.get(&row).unwrap().is_none());
        for who in [HUMAN, FOUNDER, TARGET, ID] {
            assert_eq!(money::balance(live, H::Principal, &who, &asset).unwrap(), 0);
        }
        let once = live.roots();
        assert!(crate::items::run_queue(live, &env, 1, u64::MAX).unwrap().ran.is_empty());
        assert_eq!(channels::settle(live, &item, &env).unwrap(), 1);
        assert_eq!(live.roots(), once);
    }
}

#[test]
fn proof_of_a_trigger_never_makes_the_notifier_a_founder() {
    let p = params(19);
    let wallet = Signer::Wallet { address: ADDRESS };
    let h = header(&p);
    let mut s = state();
    fixture(&mut s, ids::asset_fake6529());
    for closed in [false, true] {
        if closed {
            execute(&mut s, &p, 1, DUE).unwrap();
        }
        let roots = s.roots();
        let block = Block { time_ms: DUE + 1, ..BLOCK };
        let context = Cx { block: &block, ..cx(&h, &wallet, &p) };
        for (champion, reason) in [(ID, codes::NOT_FOUNDER), ([21; 32], codes::TARGET_INACTIVE)] {
            let op = Op::ChampionRelease(chain_tx::champion_keys::ChampionRelease { champion });
            let mut o = Overlay::new(&s);
            assert_eq!(handlers::run(&mut o, &context, &op), Err(Fail::field(reason, 1)));
            assert!(o.diff().is_empty());
            assert!(!records::exists(&s, &keys::champion_release(&champion)).unwrap());
        }
        assert_eq!(s.roots(), roots);
    }
}
