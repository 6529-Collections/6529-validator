//! Wallet readback for the private, synthetic test clock. Capture the
//! admitted wire and each request's own pre-state only when requested.
use super::*;
use chain_state::state::StateWrite;
use chain_tx::{
    champion_lifecycle::voted,
    hash::{hex, unhex},
    schema::Reader,
};
use std::collections::BTreeSet;
use std::path::Path;

impl Lab {
    pub(crate) fn check_wallet_record(
        &self,
        a: &Admitted,
        bytes: &[u8],
        touched: &BTreeSet<Vec<u8>>,
        out: &tx::Executed,
    ) {
        let r = &self.p.rules;
        let t = &a.tx;
        let h = &t.header;
        let slot = self.clock.slot_at_ms(self.now).unwrap();
        let activation = self.clock.entries().last().unwrap().activation_slot;
        assert!(slot >= activation && actions::active(r));
        assert_eq!(self.clock.rules_at(slot), Some(r));
        assert_eq!(t.network_id, NET);
        assert_eq!(h.rule_version, r.version);
        assert_eq!(t.encode().unwrap(), bytes);
        assert_eq!(a.tx_id, t.tx_id().unwrap());
        assert!(envelope::admit(bytes, self.clock.rules_at(activation - 1).unwrap()).is_err());
        let charge = out.fee.as_ref().unwrap().charge;
        assert!((1..=h.max_work).contains(&out.ru_used));
        assert!((1..=h.max_fee).contains(&charge));

        // An approved payment needs the live type 2 grant. Opening,
        // voting, counting and posting lists are wallet operations.
        let session = match (t.op_type, t.op_version) {
            (ch::ACT, 3) => true,
            (ch::ACT, 4) => voted::parse(&t.body).unwrap().phase == voted::PAY,
            _ => false,
        };
        let [sig] = t.signatures.as_slice() else { panic!("one outer signature") };
        assert_eq!((sig.role, sig.key_type), (0, h.key_type));
        if session {
            assert_eq!((h.key_type, h.principal), (2, ID));
            let key = typed::get::<typed::SessionKey, _>(&self.s, &keys::session_key(&ID, &h.key_id)).unwrap();
            assert_eq!((key.key_type, key.grant_id), (2, h.auth_ref));
            let g = typed::get::<typed::Capability, _>(&self.s, &keys::capability(&key.grant_id)).unwrap();
            assert!(g.live_at(self.now));
            assert_eq!((g.grantor, g.grantee), (ID, h.key_id));
            assert_eq!(g.ops, [ch::ACT]);
        } else {
            assert_eq!((h.key_type, h.auth_ref), (1, ZERO32));
            let signer = chain_tx::sig::wallet_signer(&Native, &a.tx_id, sig.key_type, &sig.sig, &sig.proof).unwrap();
            assert_eq!(chain_tx::hash::address_word(&signer), h.key_id);
        }
        if std::env::var("CAPTURE_SYNTHETIC_ACTIONS").as_deref() != Ok("1") {
            return;
        }
        let mut base = schedule().rules_at(slot).unwrap().clone();
        assert_eq!(base.version, r.version);
        let changes: Vec<_> = r.params().into_iter().filter(|(k, v)| base.param(*k).as_ref() != Some(v)).collect();
        base.apply_params(&changes).unwrap();
        assert_eq!(&base, r);
        let changes = changes.iter().map(|(k, v)| format!("{k}={}", hex(v))).collect::<Vec<_>>().join(",");
        // The wallet quotes funding using the block's market. These reads
        // belong to the wallet context, outside the execution witness.
        let rates = self.rates();
        let mut inputs = touched.clone();
        inputs.extend(rates.resources().iter().map(|(id, _)| keys::fee_market(*id)));
        let records = inputs
            .iter()
            .filter_map(|k| self.s.get(k).unwrap().map(|v| format!("{}={}", hex(k), hex(&v))))
            .collect::<Vec<_>>()
            .join(",");
        // Rebuild the same sparse pre-state as the wallet. No retained
        // committee inputs or detached messages are substituted here.
        let mut view = State::new();
        for entry in records.split(',').filter(|s| !s.is_empty()) {
            let (key, value) = entry.split_once('=').unwrap();
            view.set(&unhex(key).unwrap(), unhex(value).unwrap()).unwrap();
        }
        let block = Block { height: self.height, time_ms: self.now };
        assert_eq!(fees::base_fees_of(&view, &rates).unwrap(), fees::base_fees_of(&self.s, &rates).unwrap());
        let (checked, _) = tx::admit_signed_at(&view, bytes, &base, &block, &Native).unwrap();
        assert_eq!(checked.tx_id, a.tx_id);
        assert_eq!(&checked.tx, t);
        if session {
            // A wallet must not treat the payment as an ordinary address
            // signature when its retained session record is unavailable.
            view.delete(&keys::session_key(&ID, &h.key_id)).unwrap();
            assert!(matches!(tx::admit_signed_at(&view, bytes, &base, &block, &Native), Err(crate::Fail::Rule(_))));
        }
        let id = hex(&a.tx_id);
        println!(
            "CONTEXT|{id}|{}|{}|{changes}|{records}|trial\nSIGNED|{}|{id}|{}|{}|{}|{charge}|{}",
            self.height,
            r.version,
            hex(bytes),
            out.code,
            out.detail,
            out.ru_used,
            self.now
        );
    }
}

// Reopen the exact signed request and the fields used in its result leaf.
// The test store owns a fresh directory for each replay.
pub(crate) fn read_back(dir: &Path, bytes: &[u8], out: &tx::Executed) -> Vec<u8> {
    let input = dir.join("request.ce");
    let receipt = dir.join("result.ce");
    let charge = out.fee.as_ref().unwrap().charge;
    let fields =
        [&out.code.to_be_bytes()[..], &out.detail.to_be_bytes(), &charge.to_be_bytes(), &out.ru_used.to_be_bytes()]
            .concat();
    std::fs::write(&input, bytes).unwrap();
    std::fs::write(&receipt, fields).unwrap();
    let restored = std::fs::read(input).unwrap();
    assert_eq!(restored, bytes);
    let saved = std::fs::read(receipt).unwrap();
    let mut r = Reader::new(&saved);
    assert_eq!(r.u16().unwrap(), out.code);
    assert_eq!(r.u32().unwrap(), out.detail);
    assert_eq!(r.u128().unwrap(), charge);
    assert_eq!(r.u64().unwrap(), out.ru_used);
    r.finish().unwrap();
    restored
}
