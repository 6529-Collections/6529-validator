//! The end of a block's vectors (`vectors.json` "2" and "4", the network
//! draft A): section 2's anchor mix, blocks 1 to 3's RANDAO digests,
//! reveals through real BLS (`common::bls`) and mixes, and their
//! `txHistoryAcc`; section 4's anchor mix and RANDAO records over eight
//! blocks, the window sliding and a long gap.

mod common;

use chain_exec::consensus::{randao, Cx8, NoRosters};
use chain_exec::end::history_leaf;
use chain_tx::hash::{keccak256, list_root, unhex, unhex32, B32};
use serde_json::Value as Json;

fn vectors() -> Json {
    let path = format!("{}/../chain-tx/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&common::exact(&std::fs::read_to_string(&path).unwrap())).unwrap()
}

fn b32(v: &Json) -> B32 {
    unhex32(v.as_str().unwrap()).unwrap()
}

fn bytes(v: &Json) -> Vec<u8> {
    unhex(v.as_str().unwrap()).unwrap()
}

fn n(v: &Json) -> u64 {
    common::int(v) as u64
}

#[test]
fn section_2s_reveals_mixes_and_history() {
    // 2.3: block 1 at slot 121 (epoch 15) after the anchor, block 2 at
    // 123 in the same epoch, block 3 at 137 (epoch 17) after an empty
    // epoch. Each reveal is the proposer's signature over randaoDigest of
    // its epoch, and the mix chains across both. 2.6: txHistoryAcc lists
    // a leaf a block from height 1.
    let v = vectors();
    let b = &v["2"];
    let nid = b32(&b["block1"]["header"]["networkId"]);
    assert_eq!(randao::anchor_mix(&nid, &b32(&b["anchor"]["genesisFilesRoot"])), b32(&b["anchor"]["randaoMix"]));
    let bls = common::bls::KeysBls;
    let mut m = b32(&b["anchor"]["randaoMix"]);
    let mut leaves = Vec::new();
    for name in ["block1", "block2", "block3"] {
        let x = &b[name];
        let epoch = n(&x["context"]["epoch"]);
        assert_eq!(randao::digest(&nid, epoch), b32(&x["randaoDigest"]), "{name}");
        let reveal: [u8; 96] = bytes(&x["randaoReveal"]).try_into().unwrap();
        let pk: [u8; 48] = bytes(&x["proposer"]["publicKey"]).try_into().unwrap();
        assert!(randao::verify_reveal(&bls, &nid, epoch, &pk, &reveal), "{name}");
        assert!(!randao::verify_reveal(&bls, &nid, epoch + 1, &pk, &reveal), "{name}: another epoch");
        m = randao::next_mix(&m, &reveal);
        assert_eq!(m, b32(&x["mixAfter"]), "{name}");
        assert_eq!(m, b32(&x["context"]["randaoMix"]), "{name}");
        let f = &x["stateCommitmentFields"];
        let txs = x["sectionRoots"].get("6").map_or(b32(&b["emptySectionRoot"]), b32);
        let count = x["results"].as_array().unwrap().len() as u32;
        leaves.push(history_leaf(
            n(&f["height"]),
            n(&f["nativeTime"]),
            &keccak256(&bytes(&x["contextCe"])),
            &txs,
            count,
        ));
        assert_eq!(list_root("6529.TxHistory.v2", &leaves), b32(&f["txHistoryAcc"]), "{name}");
    }
    // The BLS verdicts: block 2's reveal holds; one over the next epoch's
    // digest does not.
    for c in b["blsChecks"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap();
        if !name.contains("reveal") {
            continue;
        }
        let pk: [u8; 48] = bytes(&c["publicKey"]).try_into().unwrap();
        let sig: [u8; 96] = bytes(&c["signature"]).try_into().unwrap();
        assert_eq!(randao::verify_reveal(&bls, &nid, 15, &pk, &sig), c["valid"].as_bool().unwrap(), "{name}");
        assert_eq!(randao::digest(&nid, 15), b32(&c["digest"]), "{name}");
    }
}

#[test]
fn section_4s_randao_records() {
    // 4.5 from the anchor's records under rule version 1 (30-second
    // slots, eight an epoch, randaoKeepMs seven days): two blocks of epoch
    // 0, blocks of epochs 1 and 4, blocks as the window starts to slide a
    // week on, and one after a long gap. After each, RandaoState, the
    // epochs RandaoMix holds and the registration root of those records.
    use chain_tx::schedule::{Entry, Schedule};
    let v = vectors();
    let nid = b32(&v["1"]["network"]["validator2"]["networkId"]);
    let a = &v["4"]["anchor"];
    let anchor = randao::anchor_mix(&nid, &b32(&a["genesisFilesRoot"]));
    assert_eq!(anchor, b32(&a["mix"]));
    let t0 = n(&v["8"]["gapLog"]["schedule"][0]["activationTimeMs"]);
    let sched = Schedule::new_l(vec![Entry::new(1, chain_tx::rules::Rules::with_later_ops(nid).params(), 0, t0)], nid);
    let mut s = chain_state::State::new();
    chain_state::randao::anchor(&mut s, &anchor).unwrap();
    let mut parent = 0;
    let blocks = v["4"]["randao"].as_array().unwrap();
    assert_eq!(blocks.len(), 8);
    for x in blocks {
        let slot = n(&x["slot"]);
        let cx = Cx8 {
            slot,
            parent_slot: parent,
            parent_root: [0; 32],
            sched: &sched,
            names: &chain_exec::settle::EveryHolder,
            bls: &common::bls::KeysBls,
            rosters: &NoRosters,
        };
        assert_eq!(sched.epoch(slot), Some(n(&x["epoch"])));
        randao::block_end(&mut s, &cx, &b32(&x["mix"])).unwrap();
        let st = chain_state::randao::state(&s).unwrap();
        let want = &x["state"];
        assert_eq!(
            (st.mix, st.last_epoch, st.oldest_epoch),
            (b32(&want["mix"]), n(&want["lastEpoch"]), n(&want["oldestEpoch"])),
            "slot {slot}"
        );
        let held: Vec<u64> = (st.oldest_epoch..=st.last_epoch)
            .filter(|e| chain_state::randao::mix_of(&s, *e).unwrap().is_some())
            .collect();
        let e = &x["mixEpochs"];
        assert_eq!((held[0], *held.last().unwrap(), held.len() as u64), (n(&e[0]), n(&e[1]), n(&e[2])), "slot {slot}");
        assert!(st.oldest_epoch == 0 || chain_state::randao::mix_of(&s, st.oldest_epoch - 1).unwrap().is_none());
        assert_eq!(s.roots().1, b32(&x["registrationRoot"]), "slot {slot}");
        parent = slot;
    }
}
