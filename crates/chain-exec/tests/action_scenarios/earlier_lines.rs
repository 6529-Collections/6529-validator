//! Use synthetic line settings and an imported Ethereum head. Only the
//! native requests are signed. No destination delivery is assumed.
use super::*;
use chain_exec::{bridge, eth::lines as register, numbers};
use chain_tx::{
    bridge::{self as spec, kind as family, status, BridgeContractsKey, BridgeLineKey},
    bridge_ops::{BridgeBurn, BridgeLock, BridgeRefund},
    codes,
    eth_input::EthHead,
    eth_lines::{state, EthEvent, EthLineRole, EventKind},
    hash::uint_word,
};
const REGISTER: [u8; 20] = [0x61; 20];
const GATEWAY: [u8; 20] = [0x62; 20];
const ESCROW: [u8; 20] = [0x64; 20];
const ONE: u128 = 1_000_000_000_000_000_000;

pub(super) fn setup() -> Run {
    let mut x = Run::new();
    let r = &mut x.p.rules;
    r.outbox_value_register = 1;
    r.bridge_line_keys[0] = BridgeLineKey {
        kind: family::LOCKED,
        status: status::ACTIVE,
        decimals: 18,
        remote_token: [0x77; 20],
        cap: 4 * ONE,
        min_amount: 1,
        ..Default::default()
    };
    r.bridge_contracts_keys[0] = BridgeContractsKey { c: [GATEWAY, [0; 20], [0; 20]] };
    r.bridge_line_keys[1] = BridgeLineKey {
        kind: family::ESCROWED,
        status: status::ACTIVE,
        decimals: 18,
        remote_token: [0; 20],
        symbol_length: 4,
        symbol: *b"wETH\0\0\0\0\0\0\0",
        cap: 100 * ONE,
        min_amount: 1,
    };
    r.bridge_contracts_keys[1] = BridgeContractsKey { c: [ESCROW, [0; 20], [0; 20]] };
    let input = typed::EthInput {
        seq: 1,
        head: EthHead { number: 64, timestamp: T / 1000, ..Default::default() },
        ..Default::default()
    };
    typed::put(&mut x.s, &keys::eth_input(), &input).unwrap();
    register::open(&mut x.s, r).unwrap();
    for (line, account, role) in [
        (1, REGISTER, EthLineRole::CONSUMPTION_REGISTER),
        (2, GATEWAY, EthLineRole::W6529_GATEWAY),
        (3, ESCROW, EthLineRole::ASSET_ESCROW),
    ] {
        let live = typed::EthLine {
            account,
            code_hash: [9; 32],
            role,
            rank: 1,
            share: 1,
            state: state::LIVE,
            from_block: 97,
            ..Default::default()
        };
        typed::put(&mut x.s, &keys::eth_line(line), &live).unwrap();
        typed::put(&mut x.s, &keys::eth_line_of(&account), &typed::EthLineOf { line }).unwrap();
    }
    for line in [1, 2] {
        assert_eq!(bridge::make_line(&mut x.s, r, line, x.height).unwrap(), Some(0));
    }
    x
}

#[test]
fn a_locked_and_an_escrowed_line_return_to_their_original_owners() {
    let mut x = setup();
    let one = spec::line_id(1);
    let two = spec::line_id(2);
    let token = spec::asset_of(&two);
    assert!(numbers::number_of(&x.s, numbers::kind::ASSET, &ZERO32, &token).unwrap().is_some());
    let lock = |amount| Op::BridgeLock(BridgeLock { line_id: one, amount, recipient: addr(2) });
    let burn = |id| Op::BridgeBurn(BridgeBurn { line_id: id, amount: ONE, recipient: addr(4) });
    let send = |x: &mut Run, i, u: &Op, rc| x.request(i, ZERO32, (u.code(), u.version()), u.to_value(), rc);
    send(&mut x, 1, &lock(5 * ONE), codes::BRIDGE_CAP);
    send(&mut x, 1, &lock(ONE), 0);
    let locked = || keys::bridge_transfer(1);
    let first: typed::BridgeTransfer = typed::get(&x.s, &locked()).unwrap();
    assert_eq!((first.holder, first.outbox_index, first.amount), (addr(1), 0, ONE));
    let words = [uint_word(5 * ONE), uint_word(2), addr(3), uint_word((T / 1000 + 86400).into()), addr(3)];
    let event = EthEvent {
        line: 3,
        block_number: 100,
        log_index: 0,
        topics: vec![EventKind::Deposited.topic0(), uint_word(1)],
        data_length: 160,
        data: words.concat(),
    };
    assert_eq!(bridge::on_escrow(&mut x.s, &ESCROW, &event, x.height).unwrap(), "credited");
    let held = |x: &Run| money::balance(&x.s, HolderKind::Address, &addr(3), &token).unwrap();
    assert_eq!(held(&x), 5 * ONE);
    send(&mut x, 3, &burn(one), codes::WRONG_LINE_KIND);
    send(&mut x, 3, &burn(two), 0);
    assert_eq!(held(&x), 4 * ONE);
    let second: typed::BridgeTransfer = typed::get(&x.s, &keys::bridge_transfer(2)).unwrap();
    assert_eq!((second.holder, second.outbox_index, second.amount), (addr(3), 1, ONE));
    let refund = |n| Op::BridgeRefund(BridgeRefund { n });
    x.now = second.expires_at_sec * 1000;
    send(&mut x, 4, &refund(2), codes::NOT_EXPIRED);
    let mut through: typed::EthDeliver = typed::get(&x.s, &keys::eth_deliver()).unwrap();
    through.done_timestamp = second.expires_at_sec;
    typed::put(&mut x.s, &keys::eth_deliver(), &through).unwrap();
    send(&mut x, 4, &refund(2), 0);
    assert_eq!(held(&x), 5 * ONE);
    send(&mut x, 4, &refund(2), codes::NOT_FOUND);
    send(&mut x, 4, &refund(1), 0);
    assert!(!records::exists(&x.s, &locked()).unwrap());
    assert_eq!(bridge::lock_of(&x.s, &one, &bridge::line(&x.s, &one).unwrap().unwrap()).unwrap(), 0);
}
