//! Test identities and a single numbered unit for the expanded schedule.
use super::*;
use chain_tx::hash::ZERO32;
const ONE: u128 = 1_000_000_000_000_000_000;

pub(super) fn ai() -> Vec<J> {
    let mut node = Local::new();
    let provider = node.signer.key_id();
    let asset = node.params.rules.currency_asset;
    let signer = h(&node.signer.address());
    let ask = |name: &str, body: J| json!({"opType":name,"signer":signer,"body":body});
    // Synthetic contact bytes. No connection is attempted.
    let mut contact = [7u8; 39];
    contact[..2].copy_from_slice(&[0xbd, 3]);
    contact[36] = 3;
    let register = ask(
        "PROVIDER_REGISTER",
        json!({"offers":2,"classes":0,"docCid":"0x","docHash":h32(&ZERO32),"contact":[h(&contact)]}),
    );
    let created = node.run(register, |_| keys::provider(&provider), true);
    let bond = ask("PROVIDER_BOND_ADD", json!({"amount":ONE.to_string()}));
    let added = node.run(bond, |_| [&[0xe1, 0x30][..], &asset, &provider].concat(), true);
    assert_eq!(chain_exec::handlers::ai_payments::bond(&node.state, &provider, &asset).unwrap().bond, ONE);
    vec![created, added]
}

pub(super) fn champion() -> Vec<J> {
    use chain_tx::{champion_lifecycle::Charter, champions::consent_digest};
    let mut node = Local::new();
    let id = [41; 32];
    let other = Wallet::from_seed(b"test champion");
    let person = Principal {
        kind: Principal::PERSON,
        status: Principal::ACTIVE,
        anchor: other.address(),
        wallets: 1,
        created_height: 1,
        ..Principal::default()
    };
    typed::put(&mut node.state, &keys::principal(&id), &person).unwrap();
    membership::write_binding_blind(&mut node.state, &id, &other.address(), 7, 0, 1).unwrap();
    node.publish();
    let c = Charter {
        document: [3; 32],
        constitution: [4; 32],
        kind: 1,
        mutable: true,
        post_limit: 10,
        per_act: ONE,
        per_day: 5 * ONE,
        recipient: [42; 32],
        dissolve_at: T0 + 86_400_000,
        destination: [43; 32],
        elector: [44; 32],
    };
    let hash = c.commitment();
    let cap = 50 * ONE;
    let consent = other.sign(&consent_digest(&NETWORK, &id, &PRINCIPAL, &hash, cap).unwrap());
    let signer = h(&node.signer.address());
    let ask = |name: &str, body: J| json!({"opType":name,"signer":signer,"principal":h32(&PRINCIPAL),"body":body});
    let create = ask(
        "CHAMPION_CREATE",
        json!({"champion":h32(&id),"charterHash":h32(&hash),"dailyOutCap":cap.to_string(),"consent":h(&consent)}),
    );
    let mut created = node.run(create, |_| keys::champion(&id), true);
    created["consentingWallet"] = json!(h(&other.address()));
    let reveal = ask(
        "CHARTER_AMEND",
        json!({"champion":h32(&id),"version":0,"document":h32(&c.document),"constitution":h32(&c.constitution),"kind":c.kind,"mutable":c.mutable,"postLimit":c.post_limit,"perAct":c.per_act.to_string(),"perDay":c.per_day.to_string(),"recipient":h32(&c.recipient),"dissolveAt":c.dissolve_at.to_string(),"destination":h32(&c.destination),"elector":h32(&c.elector)}),
    );
    let revealed = node.run(reveal, |_| [&[0xe1, 0x50][..], &id].concat(), true);
    let life = chain_exec::handlers::champion_lifecycle::current(&node.state, &id).unwrap();
    assert_eq!((life.version, life.charter), (1, hash));
    vec![created, revealed]
}

pub(super) fn market() -> Vec<J> {
    use chain_exec::{
        handlers::market::{unit_bind, work_bind},
        typed::{Holding, NftClass, Owned as Count, Resale, Split, Unit, Work},
    };
    use chain_tx::{ids, nft_ops as nft};

    const ART: B32 = [0x8c; 32];

    let mut node = Local::new();
    let asset = node.params.rules.currency_asset;
    let s = &mut node.state;
    let numbering = nft::numbering::AT_MINT;
    let artist = Wallet::from_seed(b"test artist").key_id();
    let bidder = Wallet::from_seed(b"test bidder");
    money::credit(s, HolderKind::Address, &bidder.key_id(), &asset, 100 * ONE).unwrap();
    let work = Work {
        status: Work::OPEN,
        birth_currency: asset,
        class_count: 1,
        mutability: nft::mutability::FROZEN,
        ..Default::default()
    };
    let class = NftClass {
        numbering,
        supply_rule: nft::supply::FIXED,
        variation: nft::variation::IDENTICAL,
        minted: 1,
        cap: 1,
        binding: nft::binding::FREE,
        resale: Resale { base: nft::resale_base::PRICE, rate_bps: 1000, ..Default::default() },
        ..Default::default()
    };
    let seller = node.signer.key_id();
    let unit = Unit { holder: seller, holder_count: 1, status: Unit::HELD, acquired_ms: T0, ..Default::default() };
    let holding = Holding { quantity: 1, last_update_ms: T0, avg_acquired_ms: T0, ..Default::default() };
    let count = Count { quantity: 1, last_update_ms: T0, avg_acquired_ms: T0, ..Default::default() };
    let share = nft::Share { recipient_kind: nft::recipient::ADDRESS, recipient: artist, bps: 10_000 };
    typed::put(s, &keys::work(&ART), &work).unwrap();
    typed::put(s, &keys::nft_class(&ART, 1), &class).unwrap();
    typed::put(s, &keys::unit(&ART, 1, 1), &unit).unwrap();
    if numbering == nft::numbering::AT_MINT {
        typed::put(s, &keys::holding(&ART, 1, &seller), &holding).unwrap();
    }
    typed::put(s, &keys::owned(Count::WORK, &ART, &seller), &count).unwrap();
    typed::put(s, &keys::split(&ART, nft::split::RESALE), &Split { shares: vec![share] }).unwrap();

    node.publish();
    let bind = unit_bind(&work_bind(&ART, &work), 1, 1, &unit);
    let end = T0 + 3_600_000;
    let price = (10 * ONE).to_string();
    let fee = json!({"recipient":h32(&ZERO32),"bps":0,"flat":"0"});
    let create = json!({"opType":"AUCTION_CREATE","signer":h(&node.signer.address()),"body":{"kind":1,"workId":h32(&ART),"classIndex":1,"serial":"1","quantity":"1","reserve":price,"payAsset":h32(&asset),"startMs":"0","endMs":end.to_string(),"sellerFee":fee,"bind":h32(&bind),"minKeep":"0"}});
    let key = |id: &B32| [&[0xe1, 0x11][..], id].concat();
    let listed = node.run(create, |tx| key(&ids::object_id(tx, 0, 0x1721)), true);
    let id = ids::object_id(&unhex32(listed["receipt"]["txId"].as_str().unwrap()).unwrap(), 0, 0x1721);
    let buyer = h(&bidder.address());
    node.signer = bidder;
    let ask = |name: &str, body: J| json!({"opType":name,"signer":buyer,"body":body});
    let bid = ask("AUCTION_BID", json!({"auctionId":h32(&id),"unitBid":price,"fee":fee}));
    let held = node.run(bid, |_| key(&id), true);
    assert_eq!(money::balance(&node.state, HolderKind::Escrow, &id, &asset).unwrap(), 10 * ONE);
    node.slot = node.schedule.slot_at_ms(end).unwrap();
    node.publish();
    let settle = ask("AUCTION_SETTLE", json!({"auctionId":h32(&id)}));
    let unit_key = keys::unit(&ART, 1, 1);
    let mut sold = node.run(settle, |_| unit_key.clone(), true);
    sold["closedState"] = node.proof(&key(&id), false);
    let u = typed::get::<Unit, _>(&node.state, &unit_key).unwrap();
    assert_eq!((u.holder, u.sale_count), (node.signer.key_id(), 1));
    assert_eq!(money::balance(&node.state, HolderKind::Escrow, &id, &asset).unwrap(), 0);
    assert_eq!(money::balance(&node.state, HolderKind::Address, &artist, &asset).unwrap(), ONE);
    vec![listed, held, sold]
}
pub(super) fn show() {
    let node = Local::new();
    let list = node.query(Request::get("/v1/ops"));
    let rows = list["ops"].as_array().unwrap();
    let mut pairs: Vec<_> = rows
        .iter()
        .map(|row| {
            (
                u16::try_from(row["opType"].as_u64().unwrap()).unwrap(),
                u16::try_from(row["opVersion"].as_u64().unwrap()).unwrap(),
            )
        })
        .collect();
    pairs.sort_unstable();
    let mut expected = node.params.rules.ops.clone();
    expected.sort_unstable();
    assert_eq!(pairs, expected);
    println!("Local rule {}   |   {} operation and version pairs", node.params.rules.version, pairs.len());
    println!("Each example starts with test data. No network calls or votes.");
    println!("{:<27} {:>7} {:>9} {:>8}   Transaction", "Operation", "Code", "Work", "Proofs");
    let mut proofs = 0;
    let mut receipts = 0;
    let mut refused = 0;
    for name in ["demo", "blob", "stale"] {
        let output = example(name).unwrap();
        for step in output["flow"].as_array().unwrap() {
            let receipt = &step["receipt"];
            let n = step.as_object().unwrap().values().filter(|v| v["stateProof"].is_string()).count();
            let op = step["draftRequest"]["opType"].as_str().unwrap();
            let tx = &receipt["txId"].as_str().unwrap()[..14];
            let code = receipt["code"].as_u64().unwrap();
            assert!(n > 0);
            assert!(unhex32(receipt["resultsRoot"].as_str().unwrap()).is_some());
            println!("{op:<27} {code:>7} {:>9} {n:>8}   {tx}", receipt["ruUsed"].as_u64().unwrap());
            proofs += n;
            receipts += 1;
            refused += usize::from(code != 0);
        }
    }
    assert_eq!((receipts, proofs, refused), (27, 32, 2));
    println!("{receipts} receipts, {proofs} state proofs and {refused} expected refusals.");
    println!("13399 rejects a wrong chunk proof. 4097 rejects a stale edit.");
    println!("The result roots and the synthetic state checkpoints are separate.");
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn presentation_checks_every_group() {
        show();
    }
    #[test]
    fn provider_bond() {
        assert_eq!(ai().len(), 2);
    }
    #[test]
    fn founder_consent() {
        assert_eq!(champion().len(), 2);
    }
    #[test]
    fn numbered_unit() {
        assert_eq!(market().len(), 3);
    }
}
