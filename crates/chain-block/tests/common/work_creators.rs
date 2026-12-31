//! A signature made on the old draft cannot approve its replacement.
//! The manifest, class count and floor stay equal throughout.
use super::*;
use chain_exec::handlers::beyond::{court::records as court, draft_commitment, fund};

const ACCEPT: (u16, u16) = (code::CREATOR_ACCEPT, 2);
const PRIOR: (u16, u16) = (code::CREATOR_ACCEPT, 1);

impl Story<'_> {
    fn jointly_owned(&mut self) -> B32 {
        let writer = PartyIn { kind: 1, reference: person(3), ..Default::default() };
        let S(mut body) = declaration(9, writer) else { unreachable!() };
        body[2] = L(vec![b(person(1)), b(person(2))]);
        body[18] = N(0x2bff);
        let tx = self.checked(1, (code::WORK_CREATE, 2), S(body), 0);
        let w = object_id(&tx, 0, chain_tx::ids::kind::WORK);
        assert_eq!(self.work_at(w).creators, [person(1), person(2)]);
        w
    }

    pub(super) fn approved_draft(&self, w: B32) -> Value {
        let hash = draft_commitment(&self.chain.state, &w).unwrap();
        assert_ne!(hash, ZERO32);
        let mut body = self.approval(w, accept::ACCEPT);
        body.push(b(hash));
        S(body)
    }

    // Compute the signing preimage from the signed account numbers and raw
    // state rows. Do not consult the temporary account index for the digest.
    pub(super) fn check_declarations(&self, w: B32, phase: u8, accounts: &[u8]) {
        let s = &self.chain.state;
        let leaf = |k: Vec<u8>| s.get(&k).unwrap().map_or(ZERO32, |row| keccak256(&row));
        let count = self.work_at(w).class_count;
        let mut classes = vec![tag("6529.TrialClassDeclarations.v1"), w, uint_word(count.into())];
        for c in 1..=count {
            let id = market::class_id(&w, c);
            classes.push(uint_word(c.into()));
            classes.extend(
                [
                    keys::nft_class(&w, c),
                    keys::class_terms(&w, c),
                    life::class_life(&w, c),
                    keys::KeyBuilder::new(0x1b44).b32(&id).build(),
                    keys::KeyBuilder::new(0x1b47).b32(&id).build(),
                    keys::KeyBuilder::new(0x1750).b32(&id).build(),
                ]
                .map(leaf),
            );
        }
        let ix = s.get(&auth::terms_key(&w)).unwrap().unwrap();
        assert_eq!(&ix[..5], &[0x1b, 1, 0, 2, phase]);
        let terms = match &ix[37..] {
            [] => ZERO32,
            bytes => {
                assert_eq!(&bytes[..4], &[0x1b, 1, 0, 1]);
                keccak256(bytes)
            }
        };
        let mut parts = vec![
            tag("6529.TrialWorkDeclarations.v1"),
            w,
            terms,
            keccak256(&classes.concat()),
            leaf(life::work_fields(&w)),
            leaf(life::machine_terms(&w)),
            leaf(keys::nft_machine(&w)),
            leaf(court::key(court::REACH, &w).build()),
            leaf(keys::KeyBuilder::new(0x1b4b).b32(&w).build()),
            leaf(keys::compose(&w)),
            leaf(keys::citations(&w)),
            uint_word(accounts.len() as u128),
        ];
        let mut bitmap = [0u8; 32];
        for &i in accounts {
            bitmap[usize::from(i / 8)] |= 1 << (i % 8);
            parts.push(uint_word(i.into()));
            parts.extend([0x1b40, 0x1b41, 0x1b43].map(|f| leaf(keys::KeyBuilder::new(f).b32(&w).u8(i).build())));
        }
        assert_eq!(keccak256(&parts.concat()), draft_commitment(s, &w).unwrap());
        assert_eq!(&ix[5..37], &bitmap);
    }

    pub(super) fn two_signatures(&mut self) {
        let w = self.jointly_owned();
        self.limited(w, supply::FIXED);
        self.check_declarations(w, 5, &[]);
        let old = self.approval(w, accept::ACCEPT);
        let proposal = self.approved_draft(w);
        self.checked(1, PRIOR, S(old.clone()), codes::STALE_VERSION);
        self.checked(3, ACCEPT, proposal.clone(), codes::NOT_AUTHORIZED_FOR_OBJECT);
        self.checked(1, ACCEPT, proposal.clone(), 0);
        self.checked(1, ACCEPT, proposal.clone(), codes::NO_CHANGE);
        let change = actions_on_work::court_terms(w);
        self.checked(2, (0x1840, 1), change.clone(), codes::NOT_AUTHORIZED_FOR_OBJECT);
        assert_eq!(self.work_at(w).accepted, 1);
        assert_eq!(self.approved_draft(w), proposal);

        // The second creator signs before the maker changes the draft.
        // Deliver those exact bytes in the next slot after the change.
        let stale =
            transaction(&self.chain, self.next() + 1, 2, person(2), ACCEPT, proposal.clone(), codes::STALE_VERSION);
        self.checked(1, (0x1840, 1), change, 0);
        self.check_declarations(w, 7, &[]);
        assert_eq!(self.work_at(w).accepted, 0);
        assert_eq!(self.approval(w, accept::ACCEPT), old);
        let current = self.approved_draft(w);
        assert_ne!(current, proposal);
        self.submit(stale, (0, 0));
        assert_eq!(self.work_at(w).accepted, 0);
        self.checked(2, ACCEPT, current.clone(), 0);
        let pending = self.work_at(w);
        assert_eq!((pending.accepted, pending.status), (2, Work::DRAFT));
        assert_eq!(self.approved_draft(w), current);
        let row = self.chain.state.get(&auth::terms_key(&w)).unwrap().unwrap();
        self.checked(1, ACCEPT, current.clone(), 0);
        let open = self.work_at(w);
        assert_eq!((open.accepted, open.status), (3, Work::OPEN));
        assert_eq!(&row[..5], &[0x1b, 1, 0, 2, 7]);
        assert_eq!(&row[37..41], &[0x1b, 1, 0, 1]);
        assert_eq!(self.chain.state.get(&auth::terms_key(&w)).unwrap().unwrap(), row[37..]);
        self.checked(1, ACCEPT, current, codes::WORK_NOT_OPEN);
        self.checked(3, (code::NFT_MINT, 2), issue(w, 4, 1, wire::empty()), 0);
        assert_eq!(self.unit(w, 1, 1).holder, addr(4));

        let discarded = self.jointly_owned();
        self.checked(1, (0x1804, 1), actions_on_work::counter(discarded), 0);
        let S(mut sparse) = actions_on_work::account(discarded, self.cur()) else { unreachable!() };
        sparse[1] = N(255);
        self.checked(1, (0x1880, 1), S(sparse), 0);
        self.checked(1, (0x1880, 1), actions_on_work::account(discarded, self.cur()), 0);
        self.limited(discarded, supply::FIXED);
        self.checked(1, (0x1840, 1), actions_on_work::court_terms(discarded), 0);
        self.check_declarations(discarded, 7, &[1, 255]);
        self.checked(1, ACCEPT, self.approved_draft(discarded), 0);
        let vault = keys::KeyBuilder::new(0x1b40).b32(&discarded).u8(1).build();
        let retained = self.chain.state.get(&vault).unwrap().unwrap();
        let no = S(self.approval(discarded, accept::REFUSE));
        self.checked(2, PRIOR, no, 0);
        // Account terms survive refusal but a payment still requires an open work.
        assert!(fund::account_exists(&self.chain.state, &discarded, 1).unwrap());
        let pay = S(vec![b(discarded), N(1), b(self.cur()), N(1_000_000_000_000_000_000)]);
        self.checked(4, (0x1881, 1), pay, codes::NOT_FOUND);
        assert_eq!(self.chain.state.get(&vault).unwrap().unwrap(), retained);
        for key in [
            court::key(court::REACH, &discarded).build(),
            keys::work(&discarded),
            keys::covenant(&discarded),
            auth::terms_key(&discarded),
            keys::nft_class(&discarded, 1),
            keys::class_terms(&discarded, 1),
            life::class_life(&discarded, 1),
            life::work_fields(&discarded),
            keys::split(&discarded, split::PRIMARY),
            keys::split(&discarded, split::RESALE),
        ] {
            assert!(self.chain.state.get(&key).unwrap().is_none());
        }
    }
}
