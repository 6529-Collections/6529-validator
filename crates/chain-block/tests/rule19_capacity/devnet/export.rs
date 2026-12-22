//! Set RULE19_MIXED_BLOCK_OUT to an unused path to save this test's
//! inputs and results for scripts/replay_mixed_block.py. To export the
//! final signed Champion payment instead, set RULE19_CHAMPION_OUT.
use super::*;
use chain_block::frame::Applied;
use chain_tx::hash::hex;
use serde_json::{json, Value as Json};
use std::path::PathBuf;

fn snapshot(c: &Chain) -> Json {
    let (app, registration) = c.state.roots();
    let pairs: Vec<_> = c.state.entries().unwrap().into_iter().map(|(k, v)| [hex(&k), hex(&v)]).collect();
    json!({"app":hex(&app),"registration":hex(&registration),"pairs":pairs})
}

pub(crate) struct Export {
    path: PathBuf,
    before: Json,
    signer: Option<B32>,
}

impl Export {
    pub(super) fn requested(c: &Chain) -> Option<Self> {
        let path = std::env::var_os("RULE19_MIXED_BLOCK_OUT")?;
        Some(Self { path: path.into(), before: snapshot(c), signer: None })
    }

    pub(crate) fn champion(c: &Chain, key: &B32) -> Option<Self> {
        let path = std::env::var_os("RULE19_CHAMPION_OUT")?;
        Some(Self { path: path.into(), before: snapshot(c), signer: Some(*key) })
    }

    pub(crate) fn save(self, c: &Chain, b: &Owned, a: &Applied) {
        let txs = &b.block.body.section(chain_econ::fees::SECTION_TXS).unwrap().items;
        assert_eq!(txs.len(), a.results.len());
        let items: Vec<_> = txs
            .iter()
            .zip(&a.results)
            .map(|(bytes, r)| {
                let active = c.sched.rules_at(b.block.header.slot).unwrap();
                let tx = SignedTx::decode_admitted(bytes, active).unwrap();
                assert_eq!(tx.encode().unwrap(), *bytes);
                assert_eq!(tx.tx_id().unwrap(), r.tx_id);
                json!({
                    "signed":hex(bytes),"txId":hex(&r.tx_id),"opType":tx.op_type,
                    "code":r.code,"detail":r.detail,"ruUsed":r.ru_used,"feePaid":r.fee_paid.to_string(),
                    "principal":hex(&tx.header.principal),"keyId":hex(&tx.header.key_id)
                })
            })
            .collect();
        let wire = b.block.encode();
        let header = &b.block.header;
        let mut data = json!({
            "synthetic":true, "network":hex(&header.network_id),
            "slot":header.slot,"height":header.height,"timeMs":T0+header.slot*SLOT_MS,
            "ruleVersion":header.rule_version,"currency":hex(&asset_fake6529()),
            "before":self.before,"after":snapshot(c),"items":items,
            "stateFields":hex(&a.commitment.encode()),
            "bytes":wire.len(),"wire":hex(&wire),"blockRoot":hex(&b.root())
        });
        if let Some(pk) = self.signer {
            data["sessionPublicKey"] = Json::String(hex(&pk));
        }
        let file = std::fs::File::create_new(self.path).expect("a new fixture file");
        serde_json::to_writer(file, &data).unwrap();
    }
}
