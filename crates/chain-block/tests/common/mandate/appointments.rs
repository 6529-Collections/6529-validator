//! Alternating members spend only the shared nonce. Each accepted
//! decision keeps its predecessor and the two wallets keep their balances.
use super::*;

fn key(seq: Option<u32>) -> Vec<u8> {
    let mut k = vec![0xe1, 0x7c, u8::from(seq.is_some())];
    k.extend(person(2));
    if let Some(n) = seq {
        k.extend(n.to_be_bytes());
    }
    k
}

impl History<'_> {
    fn action(&self, account: B32, seq: u32, prior: B32, hire: Option<(B32, B32)>) -> Vec<u8> {
        let p = policy::in_force(&self.first.state, &account, self.now()).unwrap().unwrap();
        let mut data = vec![1, if hire.is_some() { 1 } else { 2 }];
        data.extend(self.rules().network_id);
        data.extend(account);
        data.extend(person(2));
        data.extend(p.seq.to_be_bytes());
        data.extend(policy::hash(&p).unwrap());
        data.extend(seq.to_be_bytes());
        data.extend(prior);
        if let Some((charter, to)) = hire {
            data.extend(1u32.to_be_bytes());
            data.extend(1u32.to_be_bytes());
            data.extend(charter);
            data.extend(self.rules().currency_asset);
            data.extend(to);
            data.extend((COIN / 2).to_be_bytes());
            data.extend((4 * COIN).to_be_bytes());
            data.extend((COIN / 20).to_be_bytes());
            data.extend((self.now() + DAY).to_be_bytes());
        }
        data
    }

    fn decision(&self, principal: B32, signer: u8, data: &[u8], expected: u16) -> Order {
        let r = self.rules();
        let who = wallet(signer);
        let at = self.now();
        let header = TxHeader {
            rule_version: r.version,
            principal,
            key_type: 1,
            key_id: who.key_id(),
            nonce: nonce::expected(&self.first.state, &principal, &ZERO32, 0).unwrap(),
            not_before: at,
            expires_at: at + 60_000,
            fee_mode: 3,
            max_fee: 20 * COIN,
            max_work: r.max_tx_work,
            tip_per_ru: 1_000_000_000,
            ..Default::default()
        };
        let mut tx = SignedTx {
            network_id: r.network_id,
            header,
            op_type: life::MANDATE,
            op_version: 2,
            body: S(vec![Value::Bytes(data.to_vec())]),
            signatures: vec![],
        };
        let id = tx.tx_id().unwrap();
        tx.signatures.push(who.entry(&id));
        let bytes = tx.encode().unwrap();
        assert!(bytes.len() <= r.max_tx_bytes);
        // This body always requires a matching active rule set. A header
        // that names a later rule cannot open the earlier schedule.
        let rejected = codes::Reject::new(codes::UNKNOWN_OP);
        assert_eq!(SignedTx::decode(&bytes).unwrap_err(), rejected);
        if r.network_id == FIRST {
            for at in [OPEN - 1, if r.version == 19 { CHANGE } else { CHANGE - 1 }] {
                let inactive = self.first.sched.rules_at(at).unwrap();
                assert_eq!(SignedTx::decode_admitted(&bytes, inactive).unwrap_err(), rejected);
            }
        }
        Order { bytes, id, code: life::MANDATE, signer, expected }
    }

    fn submit(&mut self, account: B32, signer: u8, seq: u32, data: &[u8], expected: u16) -> B32 {
        let original = (self.raw(&key(None)), self.raw(&key(Some(seq))));
        let at = self.now();
        let tx = self.pay(self.decision(account, signer, data, expected), 0);
        let top = self.raw(&key(None));
        let entry = self.raw(&key(Some(seq)));
        if expected != 0 {
            assert_eq!((top, entry), original);
            return ZERO32;
        }
        assert!(original.1.is_none());
        let header = &[0xe1, 0x7c, 0, 1][..];
        let row = [header, &tx, &tx, &at.to_be_bytes(), data].concat();
        let digest = keccak256_parts(&[b"6529/champion/shared-mandate/receipt/v1", &row]);
        assert_eq!(entry, Some(row));
        assert_eq!(top, Some([header, &seq.to_be_bytes(), &digest].concat()));
        digest
    }

    pub(super) fn appointments(&mut self, account: B32, charter: B32) {
        let terms = Some((charter, person(4)));
        let wrong = self.action(account, 1, ZERO32, Some((charter, person(8))));
        self.submit(account, 6, 1, &wrong, REFUSED);
        let hire = self.action(account, 1, ZERO32, terms);
        let one = self.submit(account, 6, 1, &hire, 0);
        self.submit(account, 7, 1, &hire, REFUSED);
        let renew = self.action(account, 2, one, terms);
        let two = self.submit(account, 7, 2, &renew, 0);
        self.before(CHANGE - 1);
        let stale = self.action(account, 3, one, None);
        self.submit(account, 6, 3, &stale, REFUSED);
        assert_eq!(self.next(), CHANGE);
        let again = self.action(account, 3, two, terms);
        let three = self.submit(account, 6, 3, &again, 0);
        self.submit(account, 7, 3, &again, REFUSED);
        let dismiss = self.action(account, 4, three, None);
        let four = self.submit(account, 7, 4, &dismiss, 0);
        let duplicate = self.action(account, 5, four, None);
        self.submit(account, 6, 5, &duplicate, REFUSED);
        for (seq, digest) in (1..=4).zip([one, two, three, four]) {
            let record = self.raw(&key(Some(seq))).unwrap();
            assert_eq!(keccak256_parts(&[b"6529/champion/shared-mandate/receipt/v1", &record]), digest);
        }
        assert!(self.raw(&key(Some(5))).is_none());
        assert_eq!(nonce::expected(&self.first.state, &account, &ZERO32, 0).unwrap(), 9);
        assert_eq!(self.cash(account) + self.fees, CAPITAL);
        for who in [6, 7] {
            assert_eq!(nonce::expected(&self.first.state, &account, &addr(who), 0).unwrap(), 0);
            assert_eq!(self.cash(person(who)), BAL);
        }
        assert_eq!(self.cash(person(4)), BAL);
        assert_eq!(self.counts, [4, 5]);
    }

    pub(super) fn closed(&self, account: B32, charter: B32) -> Owned {
        let hire = self.action(account, 1, ZERO32, Some((charter, person(4))));
        let order = self.decision(account, 6, &hire, 0);
        let proposal = self.reject(order, codes::Reject::header(codes::KEY_NOT_BOUND, 2));
        assert_eq!(nonce::expected(&self.first.state, &account, &ZERO32, 0).unwrap(), 0);
        assert_eq!(self.cash(account), CAPITAL);
        assert!(self.raw(&key(None)).is_none());
        assert!(self.raw(&key(Some(1))).is_none());
        proposal
    }
}
