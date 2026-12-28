//! Check the production body decoder against the carried schedule. The
//! placeholder signatures only test the wire shape. The executor refuses
//! this envelope without a grant and a real signature.
use chain_block::{
    codec::{BlockBody, BlockContext, Section, SEC_CONTEXT, SEC_TXS},
    roots::item_leaf,
    store_sidecar,
    validity::{check_body, Invalid},
};
use chain_node::release_schedule::CARRIED;
use chain_tx::{
    actions,
    champion_lifecycle::ACT,
    envelope::SignedTx,
    ids::NETWORK_ID_CHAIN_1,
    rules::DAY_MS,
    schedule::{decode_schedule_file, node_schedule},
    schema::Value,
    Rules, SigEntry, TxHeader,
};

fn carrier(rules: &Rules, time_ms: u64) -> Vec<u8> {
    use Value::{Bytes, List, Struct, Uint};
    let word = |n| Value::b32(&[n; 32]);
    let header = TxHeader {
        rule_version: rules.version,
        principal: [1; 32],
        key_type: 2,
        key_id: [2; 32],
        auth_ref: [3; 32],
        nonce: 1,
        not_before: time_ms,
        expires_at: time_ms + 120_000,
        fee_mode: 3,
        max_fee: 20 * 10u128.pow(18),
        max_work: rules.max_tx_work,
        ..Default::default()
    };
    let expires = Uint(header.expires_at.into());
    let payment = Struct(vec![
        word(1),
        Uint(1),
        Uint((time_ms / DAY_MS).into()),
        Uint(0),
        Uint(1),
        word(4),
        Uint(1),
        word(5),
        word(6),
        word(0),
        expires.clone(),
        Uint(0),
        Uint(1),
        Uint(0),
        Bytes(vec![0; 64]),
        Bytes(vec![0; 64]),
    ]);
    let terms = Struct(vec![
        Value::b32(&rules.currency_asset),
        Uint(header.max_fee),
        Uint(header.max_work.into()),
        expires,
        Uint(0),
        Uint(rules.max_tx_bytes as u128),
    ]);
    SignedTx {
        network_id: rules.network_id,
        header,
        op_type: ACT,
        op_version: 3,
        body: Struct(vec![
            word(7),
            List(vec![payment]),
            Bytes(vec![1]),
            Bytes(vec![0; 96]),
            Bytes(vec![0; 170]),
            terms,
        ]),
        signatures: vec![SigEntry { role: 0, key_type: 2, sig: vec![0; 64], proof: Vec::new() }],
    }
    .encode()
    .unwrap()
}

#[test]
fn the_carried_clock_opens_only_one_bounded_attachment_after_txs() {
    let entries = decode_schedule_file(CARRIED).unwrap();
    let clock = node_schedule(&entries, &[], &entries[0], NETWORK_ID_CHAIN_1).unwrap();
    let slot = entries.iter().find(|e| e.rule_version == 20).unwrap().activation_slot;
    let old = clock.rules_at(slot - 1).unwrap();
    let new = clock.rules_at(slot).unwrap();
    let time_ms = clock.slot_start_ms(slot).unwrap();
    let context = BlockContext { slot, time_ms, rule_version: new.version, ..Default::default() };
    let raw = carrier(new, time_ms);
    let mut attachment = vec![0; 254];
    attachment[..4].copy_from_slice(&[0x0b, 0x17, 0, 1]);
    let one = |id, bytes| Section { id, items: vec![bytes] };
    let section = actions::store_section(new);
    assert_eq!(section, 13);
    let mut body = BlockBody {
        sections: vec![
            one(SEC_CONTEXT, context.encode().to_vec()),
            one(SEC_TXS, raw.clone()),
            one(section, attachment.clone()),
        ],
    };
    let ce = body.encode();
    assert_eq!(BlockBody::decode(&ce).unwrap(), body);
    assert_eq!(&ce[ce.len() - 264..ce.len() - 254], &[0, 13, 0, 0, 0, 1, 0, 0, 0, 254]);
    assert_ne!(item_leaf(12, &attachment), item_leaf(13, &attachment));
    assert_eq!(check_body(&body, old), Err(Invalid::SectionClosed { id: 13 }));
    assert!(store_sidecar::matches_transaction(&raw, new, &attachment));
    assert!(check_body(&body, new).is_ok());
    let block = chain_exec::Block { height: 1, time_ms };
    let refused =
        chain_exec::tx::admit_signed_at(&chain_state::State::new(), &raw, new, &block, &chain_tx::sig::Native);
    let revoked = chain_tx::codes::Reject::header(chain_tx::codes::KEY_REVOKED, 4);
    assert!(matches!(refused, Err(chain_exec::Fail::Rule(why)) if why == revoked));

    body.sections[2].id = 12;
    assert_eq!(check_body(&body, new), Err(Invalid::SectionClosed { id: 12 }));
    body.sections[2].id = 13;
    body.sections[1].items.push(raw);
    assert_eq!(check_body(&body, new), Err(Invalid::ItemType { id: 13 }));
    body.sections[1].items.pop();
    for (items, why) in [
        (vec![], Invalid::SectionEmpty { id: 13 }),
        (vec![attachment.clone(), attachment], Invalid::SectionItems { id: 13 }),
        (vec![vec![0; 4096]], Invalid::ItemType { id: 13 }),
        (vec![vec![0; 4097]], Invalid::SectionBytes { id: 13 }),
    ] {
        body.sections[2].items = items;
        assert_eq!(check_body(&body, new), Err(why));
    }
}
