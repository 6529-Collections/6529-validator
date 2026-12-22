//! The sync machine's events, effects and start as the vectors write them
//! (vectors/sync/README.md), and read back.

use chain_node::sm::sync::{Answer, Block, Cfg, Effect, Event, Illegal, Local, Outcome, Release, Start, Status, Sync};
use chain_tx::hash::B32;
use serde_json::{json, Map, Value};

fn hex(b: &[u8]) -> Value {
    let mut s = String::from("0x");
    for x in b {
        s.push_str(&format!("{x:02x}"));
    }
    Value::String(s)
}

fn unhex(v: &Value) -> Vec<u8> {
    let s = v.as_str().expect("a hex string").trim_start_matches("0x");
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex")).collect()
}

fn b32(v: &Value) -> B32 {
    unhex(v).try_into().expect("32 bytes")
}

fn num(v: &Value) -> u64 {
    v.as_u64().expect("a number")
}

fn roots(rs: &[B32]) -> Value {
    Value::Array(rs.iter().map(|r| hex(r)).collect())
}

fn roots_of(v: &Value) -> Vec<B32> {
    v.as_array().expect("an array").iter().map(b32).collect()
}

fn block(b: &Block) -> Value {
    json!({"root": hex(&b.root), "parent": hex(&b.parent), "slot": b.slot, "raw": hex(&b.raw)})
}

fn block_of(v: &Value) -> Block {
    Block { root: b32(&v["root"]), parent: b32(&v["parent"]), slot: num(&v["slot"]), raw: unhex(&v["raw"]) }
}

fn blocks(bs: &[Block]) -> Value {
    Value::Array(bs.iter().map(block).collect())
}

fn blocks_of(v: &Value) -> Vec<Block> {
    v.as_array().expect("an array").iter().map(block_of).collect()
}

fn status(s: &Status) -> Value {
    json!({
        "finalizedEpoch": s.finalized_epoch, "finalizedRoot": hex(&s.finalized_root),
        "finalizedSlot": s.finalized_slot, "headRoot": hex(&s.head_root), "headSlot": s.head_slot,
        "oldestBodySlot": s.oldest_body_slot,
    })
}

fn status_of(v: &Value) -> Status {
    Status {
        finalized_epoch: num(&v["finalizedEpoch"]),
        finalized_root: b32(&v["finalizedRoot"]),
        finalized_slot: num(&v["finalizedSlot"]),
        head_root: b32(&v["headRoot"]),
        head_slot: num(&v["headSlot"]),
        oldest_body_slot: num(&v["oldestBodySlot"]),
    }
}

pub fn local(l: &Local) -> Value {
    json!({
        "finalizedEpoch": l.finalized_epoch, "finalizedSlot": l.finalized_slot,
        "finalizedRoot": hex(&l.finalized_root), "headSlot": l.head_slot, "headRoot": hex(&l.head_root),
        "nowSlot": l.now_slot, "nextEpoch": l.next_epoch,
    })
}

pub fn local_of(v: &Value) -> Local {
    Local {
        finalized_epoch: num(&v["finalizedEpoch"]),
        finalized_slot: num(&v["finalizedSlot"]),
        finalized_root: b32(&v["finalizedRoot"]),
        head_slot: num(&v["headSlot"]),
        head_root: b32(&v["headRoot"]),
        now_slot: num(&v["nowSlot"]),
        next_epoch: num(&v["nextEpoch"]),
    }
}

fn outcome(o: Outcome) -> &'static str {
    match o {
        Outcome::Held => "held",
        Outcome::Known => "known",
        Outcome::Invalid => "invalid",
        Outcome::BadCopy => "badCopy",
        Outcome::UnknownParent => "unknownParent",
    }
}

fn outcome_of(v: &Value) -> Outcome {
    match v.as_str().expect("an outcome") {
        "held" => Outcome::Held,
        "known" => Outcome::Known,
        "invalid" => Outcome::Invalid,
        "badCopy" => Outcome::BadCopy,
        "unknownParent" => Outcome::UnknownParent,
        o => panic!("outcome {o}"),
    }
}

pub fn event(e: &Event<String>) -> Value {
    match e {
        Event::Up { peer, outbound } => json!({"op": "up", "peer": peer, "outbound": outbound}),
        Event::Down { peer } => json!({"op": "down", "peer": peer}),
        Event::Local(l) => json!({"op": "local", "local": local(l)}),
        Event::Answer { peer, id, answer } => {
            let a = match answer {
                Answer::Blocks(bs) => json!({"blocks": blocks(bs)}),
                Answer::Status { status: s, held, head_held } => {
                    json!({"status": status(s), "held": held, "headHeld": head_held})
                }
                Answer::Garbled => json!("garbled"),
                Answer::Failed => json!("failed"),
                Answer::Refused => json!("refused"),
                Answer::Lost => json!("lost"),
            };
            json!({"op": "answer", "peer": peer, "id": id, "answer": a})
        }
        Event::Orphan { peer, block: b } => json!({"op": "orphan", "peer": peer, "block": block(b)}),
        Event::Want { root, from } => json!({"op": "want", "root": hex(root), "from": from}),
        Event::Outcome { root, outcome: o } => json!({"op": "outcome", "root": hex(root), "outcome": outcome(*o)}),
        Event::Held { root } => json!({"op": "held", "root": hex(root)}),
        Event::AskStatuses => json!({"op": "askStatuses"}),
        Event::Behind { peer } => json!({"op": "behind", "peer": peer}),
        Event::Tick => json!({"op": "tick"}),
    }
}

pub fn event_of(v: &Value) -> Event<String> {
    let peer = || v["peer"].as_str().expect("a peer").to_string();
    match v["op"].as_str().expect("an op") {
        "up" => Event::Up { peer: peer(), outbound: v["outbound"].as_bool().expect("a bool") },
        "down" => Event::Down { peer: peer() },
        "local" => Event::Local(local_of(&v["local"])),
        "answer" => {
            let a = &v["answer"];
            let answer = match a.as_str() {
                Some("garbled") => Answer::Garbled,
                Some("failed") => Answer::Failed,
                Some("refused") => Answer::Refused,
                Some("lost") => Answer::Lost,
                Some(o) => panic!("answer {o}"),
                None if a.get("blocks").is_some() => Answer::Blocks(blocks_of(&a["blocks"])),
                None => Answer::Status {
                    status: status_of(&a["status"]),
                    held: a["held"].as_bool().unwrap_or(false),
                    head_held: a["headHeld"].as_bool().unwrap_or(false),
                },
            };
            Event::Answer { peer: peer(), id: num(&v["id"]), answer }
        }
        "orphan" => Event::Orphan { peer: peer(), block: block_of(&v["block"]) },
        "want" => Event::Want { root: b32(&v["root"]), from: v["from"].as_str().map(str::to_string) },
        "outcome" => Event::Outcome { root: b32(&v["root"]), outcome: outcome_of(&v["outcome"]) },
        "held" => Event::Held { root: b32(&v["root"]) },
        "askStatuses" => Event::AskStatuses,
        "behind" => Event::Behind { peer: peer() },
        "tick" => Event::Tick,
        o => panic!("op {o}"),
    }
}

fn illegal(i: &Illegal) -> Value {
    match i {
        Illegal::ClockBack { now_ms, was_ms } => json!({"clockBack": {"nowMs": now_ms, "wasMs": was_ms}}),
        Illegal::FinalizedBack { epoch, was } => json!({"finalizedBack": {"epoch": epoch, "was": was}}),
        Illegal::WrongPeer { id } => json!({"wrongPeer": {"id": id}}),
        Illegal::ReleaseOffAnchor { root } => json!({"releaseOffAnchor": {"root": hex(root)}}),
        Illegal::ReleaseTooLong => json!("releaseTooLong"),
    }
}

pub fn effect(f: &Effect<String>) -> Value {
    match f {
        Effect::Status { peer, id } => json!({"op": "status", "peer": peer, "id": id}),
        Effect::Range { peer, id, from_slot, count } => {
            json!({"op": "range", "peer": peer, "id": id, "fromSlot": from_slot, "count": count})
        }
        Effect::ByRoot { peer, id, roots: rs } => json!({"op": "byRoot", "peer": peer, "id": id, "roots": roots(rs)}),
        Effect::Import { blocks: bs } => json!({"op": "import", "blocks": blocks(bs)}),
        Effect::Penalize { peer, why } => json!({"op": "penalize", "peer": peer, "why": why}),
        // The roots alone: the machine's vectors give no slots.
        Effect::ReleaseChain { slot, chain } => {
            let up: Vec<B32> = chain.iter().map(|(root, _)| *root).collect();
            json!({"op": "releaseChain", "slot": slot, "chain": roots(&up)})
        }
        Effect::GaveUp { root } => json!({"op": "gaveUp", "root": hex(root)}),
        Effect::CatchingUp { on } => json!({"op": "catchingUp", "on": on}),
        Effect::Illegal(i) => json!({"op": "illegal", "illegal": illegal(i)}),
    }
}

/// The machine's reads: a step's state snapshot.
pub fn view(m: &Sync<String>) -> Value {
    json!({
        "catchingUp": m.catching_up(), "fetching": m.fetching(), "peers": m.peers(), "open": m.open(), "orphans": m.orphans(),
        "wants": m.wants(), "batches": m.batches(), "releaseChain": m.release_chain().map(|(slot, c)| json!({"slot": slot, "roots": c.len()})),
    })
}

pub fn cfg(c: &Cfg) -> Value {
    json!({
        "maxPeers": c.max_peers, "maxOrphans": c.max_orphans, "maxOrphansPerPeer": c.max_orphans_per_peer,
        "maxBlockBytes": c.max_block_bytes, "orphanReach": c.orphan_reach, "orphanMs": c.orphan_ms,
        "maxWants": c.max_wants, "maxVoteWants": c.max_vote_wants, "maxWantsPerSender": c.max_wants_per_sender,
        "behindMs": c.behind_ms, "wantTries": c.want_tries, "wantMs": c.want_ms,
        "batchSlots": c.batch_slots, "maxBatches": c.max_batches, "requestMs": c.request_ms,
        "statusMs": c.status_ms, "statusIdleMs": c.status_idle_ms, "restMs": c.rest_ms,
        "failsToRest": c.fails_to_rest, "followSlots": c.follow_slots, "retryMs": c.retry_ms,
        "maxChain": c.max_chain, "walkKeepBytes": c.walk_keep_bytes, "claimMs": c.claim_ms,
        "markMs": c.mark_ms, "graceSlots": c.grace_slots, "seed": c.seed,
    })
}

pub fn cfg_of(v: &Value) -> Cfg {
    let n = |k: &str| num(&v[k]);
    Cfg {
        max_peers: n("maxPeers") as usize,
        max_orphans: n("maxOrphans") as usize,
        max_orphans_per_peer: n("maxOrphansPerPeer") as usize,
        max_block_bytes: n("maxBlockBytes") as usize,
        orphan_reach: n("orphanReach"),
        orphan_ms: n("orphanMs"),
        max_wants: n("maxWants") as usize,
        max_vote_wants: n("maxVoteWants") as usize,
        max_wants_per_sender: n("maxWantsPerSender") as usize,
        behind_ms: n("behindMs"),
        want_tries: n("wantTries") as usize,
        want_ms: n("wantMs"),
        batch_slots: n("batchSlots"),
        max_batches: n("maxBatches") as usize,
        request_ms: n("requestMs"),
        status_ms: n("statusMs"),
        status_idle_ms: n("statusIdleMs"),
        rest_ms: n("restMs"),
        fails_to_rest: n("failsToRest") as u32,
        follow_slots: n("followSlots"),
        retry_ms: n("retryMs"),
        max_chain: n("maxChain") as usize,
        walk_keep_bytes: n("walkKeepBytes") as usize,
        claim_ms: n("claimMs"),
        mark_ms: n("markMs"),
        grace_slots: n("graceSlots"),
        seed: n("seed"),
    }
}

pub fn start(s: &Start) -> Value {
    let release = match &s.release {
        None => Value::Null,
        Some(Release { epoch, root, known }) => {
            let mut m = Map::new();
            m.insert("epoch".into(), json!(epoch));
            m.insert("root".into(), hex(root));
            m.insert(
                "known".into(),
                match known {
                    None => Value::Null,
                    Some((slot, chain)) => json!({"slot": slot, "chain": roots(chain)}),
                },
            );
            Value::Object(m)
        }
    };
    json!({"anchor": hex(&s.anchor), "release": release, "local": local(&s.local)})
}

pub fn start_of(v: &Value) -> Start {
    let release = match &v["release"] {
        Value::Null => None,
        r => Some(Release {
            epoch: num(&r["epoch"]),
            root: b32(&r["root"]),
            known: match &r["known"] {
                Value::Null => None,
                k => Some((num(&k["slot"]), roots_of(&k["chain"]))),
            },
        }),
    };
    Start { anchor: b32(&v["anchor"]), release, local: local_of(&v["local"]) }
}
