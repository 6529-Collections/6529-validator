//! The committed mixes choose the panel. Only the rater has TDH among
//! the funded identities, so each draw uses the fallback order.
use super::*;
use chain_exec::handlers::ai_audit::verdict_digest;
use chain_tx::schema::Ty;

pub(super) fn verdict(life: &mut Story<'_>, id: B32, start: u64, proof: B32, round: u8, vote: u8) -> u64 {
    let epoch = life.chain.sched.epoch(life.chain.sched.slot_at_ms(start).unwrap()).unwrap() + 2;
    let draw = life.chain.sched.epoch_first_slot(epoch).unwrap();
    life.block(draw, None);
    life.before(life.chain.sched.epoch_first_slot(epoch + 1).unwrap());
    let mix = chain_state::randao::mix_of(&life.chain.state, epoch).unwrap().unwrap();
    let (size, quorum) = if round == 4 { (21, 15) } else { (7, 5) };
    let mut panel = Vec::new();
    for counter in 0..(size * 64) {
        let hash =
            Abi::tagged("6529.AI.Panel.v1").bytes32(&mix).bytes32(&id).uint(round.into()).uint(counter as u128).hash();
        let index = hash.into_iter().fold(0usize, |n, b| (n * 256 + usize::from(b)) % RANGE.len());
        let who = person(*RANGE.start() + u8::try_from(index).unwrap());
        if !panel.contains(&who) {
            panel.push(who);
        }
        if panel.len() == size {
            break;
        }
    }
    assert_eq!(panel.len(), size);

    // Keep the dissenter's vote when one more approval reaches quorum.
    let ballot = |count: usize| {
        let mut votes = Vec::new();
        let mut signatures = Vec::new();
        for (i, who) in panel[..count].iter().enumerate() {
            let value = if i == quorum - 1 { vote + 1 } else { vote };
            let digest = verdict_digest(&actions::NET, &id, round, value, &proof, start);
            votes.push(N(value.into()));
            signatures.push(Value::Bytes(SessionKey::from_seed(who).sign(&digest).to_vec()));
        }
        S(vec![L(vec![S(vec![b(id), N(round.into()), L(votes), N((1 << count) - 1), L(signatures)])])])
    };
    let before = provider(life);
    apply(life, 3, wire::VERDICT, ballot(quorum), 0x3046, (0, 0));
    assert_eq!(provider(life), before);
    let at = life.time();
    apply(life, 3, wire::VERDICT, ballot(quorum + 1), 0, (0, 0));
    apply(life, 3, wire::VERDICT, ballot(quorum + 1), 0x3045, (0, 0));
    at
}

pub(super) struct Evidence {
    pub(super) id: B32,
    bytes: Value,
    signature: Value,
}
impl Evidence {
    pub(super) fn challenge(&self) -> Value {
        S(vec![N(1), self.bytes.clone(), self.signature.clone(), z()])
    }
    pub(super) fn pair(&self, other: &Self, kind: u128) -> Value {
        S(vec![N(kind), self.bytes.clone(), self.signature.clone(), other.bytes.clone(), other.signature.clone()])
    }
}

fn signed(key: &SessionKey, name: &'static str, record: Value) -> Evidence {
    let registry = wire::signed_types();
    let bytes = registry.encode_vec(&Ty::Struct(name), &record).unwrap();
    let id = wire::digest(&actions::NET, &registry.hash_struct(name, &record).unwrap());
    Evidence { id, bytes: Value::Bytes(bytes), signature: Value::Bytes(key.sign(&id).to_vec()) }
}

pub(super) fn inference(key: &SessionKey, model: B32, hour: u64, index: u8, result: u8) -> Evidence {
    let mut receipt = vec![];
    for (field, ty) in wire::signed_types().fields("AiReceipt").unwrap() {
        receipt.push(match *field {
            "v" | "finish" => N(1),
            "provider" => b(addr(1)),
            "hour" => N(hour.into()),
            "index" => N(index.into()),
            "modelId" => b(model),
            "requestId" => b([index; 32]),
            "class" => N(2),
            "outputCommit" => b([result; 32]),
            "nIn" => N(4),
            "nOut" => N(3),
            "startedAt" => N((hour * ai::HOUR_MS).into()),
            _ if matches!(ty, Ty::BytesN(_)) => z(),
            _ => N(0),
        });
    }
    signed(key, "AiReceipt", S(receipt))
}

pub(super) fn hour(key: &SessionKey, at: u64, root: u8) -> Evidence {
    signed(key, "AiHourLeaf", S(vec![b(addr(1)), N(0), N(at.into()), N(3), b([root; 32]), N(5)]))
}
