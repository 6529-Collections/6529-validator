//! Exercise the compiled library through its public API. Unit-test-only
//! registration of the items route would make the first row-19 read fail.

use chain_api::api_mode::{
    http::{Limits, Request, Response},
    routes, Binding, Config, Hub, Point, Side, Views,
};
use chain_exec::typed::{self, Curation, CurationPost, Wave};
use chain_state::{keys, State, StateCommitment, StateProof};
use chain_tx::{
    hash::{unhex, B32},
    schedule::{Entry, Schedule},
    wave_ops::{origin, wave, GroupRef},
};
use node_api::hex::h32;
use std::{path::PathBuf, sync::Arc};

const W: B32 = [0x11; 32];
const Q: B32 = [0x22; 32];
const POST: B32 = [0x33; 32];
const NET: B32 = chain_tx::ids::NETWORK_ID_CHAIN_1;

fn side(clock: &Schedule, slot: u64, with_post: bool) -> Side {
    let mut state = State::new();
    typed::put(
        &mut state,
        &keys::wave(&W),
        &Wave {
            version: 1,
            controller: [1; 32],
            wave_type: wave::CHAT,
            status: wave::OPEN,
            policy_version: 1,
            origin: origin::NATIVE,
            ..Wave::default()
        },
    )
    .unwrap();
    typed::put(
        &mut state,
        &keys::curation(&Q),
        &Curation {
            wave_id: W,
            version: 1,
            curators: GroupRef { group_id: [4; 32], version: 0 },
            metadata_cid: node_api::docs::cid(b"fixture").to_vec(),
            order_key: [2; 16],
            status: chain_tx::curation::status::OPEN,
            entry_count: 0,
            origin: origin::NATIVE,
        },
    )
    .unwrap();
    if with_post {
        typed::put(&mut state, &keys::curation_post(&Q, &POST), &CurationPost { order_key: [1; 16], version: 1 })
            .unwrap();
    }
    let time_ms = clock.slot_start_ms(slot).unwrap();
    let (app_state_root, registration_root) = state.roots();
    let fields = StateCommitment {
        network_id: NET,
        height: slot,
        native_time: time_ms,
        rule_version: clock.rules_at(slot).unwrap().version,
        app_state_root,
        registration_root,
        ..StateCommitment::default()
    };
    let binding = Binding { header_version: 1, header_fields_hash: [7; 32], fields: fields.clone() };
    let root = StateProof {
        header_version: 1,
        header_fields_hash: [7; 32],
        fields,
        proof: state.prove(&keys::wave(&W)).unwrap(),
    }
    .block_root();
    Side { state, at: Point { slot, height: slot, time_ms, root }, binding: Some(binding) }
}

fn get(hub: &Hub, suffix: &str) -> Response {
    let limits = Limits::of(&Config::new("127.0.0.1:0".parse().unwrap(), PathBuf::new()));
    routes::handle(hub, &Request::get(&format!("/v1/curations/{}{}", h32(&Q), suffix)), &limits)
}

#[test]
fn mixed_reads_open_at_the_read_block_and_leave_old_curations_alone() {
    let mut rows = chain_tx::schedule::released_through_eighteen();
    let prior = Schedule::new(rows.clone(), NET);
    let last = rows.last().unwrap();
    assert_eq!(last.rule_version, 18);
    let day = 86_400_000;
    let slot = last.activation_slot + day / u64::from(prior.rules_at(last.activation_slot).unwrap().slot_ms);
    let at = last.activation_time_ms + day;
    let mut draft = rows.clone();
    draft.push(Entry::new(19, chain_tx::versions::row19_params(), slot, at));
    assert!(!Schedule::new(draft, [0x44; 32]).check().is_empty());
    rows.push(Entry::new(19, chain_tx::rules::Rules::joint_entry(), slot, at));
    assert!(!Schedule::new(rows.clone(), [0x44; 32]).check().is_empty());
    let clock = Arc::new(Schedule::new(rows, NET));
    assert!(clock.check().is_empty());
    let dir = std::env::temp_dir().join(format!("api-mixed-read-{}", std::process::id()));
    let hub = Hub::open(&dir).unwrap();
    let publish = |head: Side, finalized: Side| {
        hub.set_views(Views {
            made_ms: head.at.time_ms,
            head,
            finalized,
            above: vec![],
            schedule: clock.clone(),
            network_id: NET,
        });
    };
    // Even a fabricated future record cannot open the historical route.
    publish(side(&clock, slot - 1, true), side(&clock, slot - 2, false));
    assert_eq!(get(&hub, "/items?at=head").status, 404);
    let old = get(&hub, "");
    assert_eq!(old.status, 200);
    publish(side(&clock, slot, true), side(&clock, slot - 1, false));
    assert_eq!(get(&hub, "/items?at=finalized&proof=1").status, 404);
    let head = get(&hub, "/items?at=head");
    assert_eq!(head.status, 200);
    assert_eq!(head.json()["data"]["posts"][0]["postId"], h32(&POST));
    assert_eq!(get(&hub, "/items?at=head&proof=1").status, 400);
    let final_side = side(&clock, slot, true);
    let root = final_side.at.root;
    publish(side(&clock, slot + 1, true), final_side);
    let page = get(&hub, &format!("/items?at=finalized&proof=1&height={slot}"));
    assert_eq!(page.status, 200);
    let j = page.json();
    assert_eq!(j["data"]["ruleVersion"], 19);
    assert_eq!(j["data"]["postCount"], 1);
    let proofs = j["data"]["proofs"].as_array().unwrap();
    assert_eq!(proofs.len(), 3);
    let keys = [keys::wave(&W), keys::curation(&Q), keys::curation_post(&Q, &POST)];
    for (proof, key) in proofs.iter().zip(keys) {
        assert_eq!(proof["key"], node_api::hex::h(&key));
        let sp = StateProof::decode(&unhex(proof["stateProof"].as_str().unwrap()).unwrap()).unwrap();
        sp.verify(&root).unwrap();
        assert!(sp.verify(&[0; 32]).is_err());
        assert_eq!(sp.proof.state_key, key);
        assert!(sp.proof.value.is_some());
    }
    assert_eq!(old.json()["data"], get(&hub, "").json()["data"]);
    let mut mismatched = side(&clock, slot, true);
    mismatched.binding.as_mut().unwrap().fields.rule_version = 18;
    publish(side(&clock, slot + 1, true), mismatched);
    assert_eq!(get(&hub, "/items").status, 503);
}
