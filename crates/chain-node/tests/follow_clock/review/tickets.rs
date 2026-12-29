//! A request buys one page at a time. The payer can revoke the remaining
//! budget. A second payer sees the same roster and the same draw.
use super::*;
use chain_state::randao;

#[path = "reports.rs"]
mod reports;
pub(super) use reports::{file, plant, recheck};

const OPEN: u8 = 1;
const READY: u8 = 2;
const DONE: u8 = 4;

fn form(action: u8, source: u8, digest: B32, ticket: B32, proof: Vec<u8>, deadline: u64) -> Value {
    let request = action == wire::REQUEST;
    Struct(vec![
        Value::b32(&ID),
        U(action.into()),
        U(source.into()),
        Value::b32(&digest),
        Value::b32(&ticket),
        U(if request { 10_000 } else { 0 }),
        U(u128::from(request)),
        U(if request { 100 * ONE } else { 0 }),
        U(deadline.into()),
        Bytes(proof),
    ])
}

pub(super) fn volunteer(on: bool) -> Value {
    if on {
        form(wire::JOIN, 0, ZERO32, ZERO32, vec![0; 2], 0)
    } else {
        form(wire::LEAVE, 0, ZERO32, ZERO32, vec![], 0)
    }
}

impl Wake {
    fn source(&self) -> u8 {
        match self.subject {
            Subject::Wake => wire::WAKE,
            Subject::Recheck(_) => wire::RECHECK,
            Subject::Plant => wire::PLANT,
        }
    }

    fn previous(&self) -> Option<u8> {
        match self.subject {
            Subject::Recheck(i) => Some(i),
            Subject::Wake | Subject::Plant => None,
        }
    }

    fn order(&self, action: u8, ticket: B32, evidence: Vec<u8>) -> Value {
        let deadline = if action == wire::REQUEST { self.expires } else { 0 };
        form(action, self.source(), self.digest, ticket, evidence, deadline)
    }

    fn reviewers(&self) -> [u8; 2] {
        match self.previous() {
            Some(44) => [46, SECOND],
            Some(46) => [44, SECOND],
            Some(_) => panic!("unrecognized original reviewer"),
            None => [44, 46],
        }
    }

    fn scope(&self) -> B32 {
        Abi::tagged("6529.AI.ChampionReviewScope.v1")
            .bytes32(&ID)
            .bytes32(&self.digest)
            .uint(self.source().into())
            .hash()
    }

    fn key(&self, kind: u8) -> KeyBuilder {
        KeyBuilder::new(0xe16f).u8(kind).b32(&self.scope())
    }

    fn outcome(&self) -> Vec<u8> {
        KeyBuilder::new(0x1416).b32(&ID).b32(&self.digest).u8(self.source()).build()
    }

    fn check_budget(&self, c: &Chain, who: u8, ticket: B32, pages: u128, revoked: bool) {
        let person = wallet_owner(c, who);
        let paid = self.key(4).b32(&person).build();
        assert_eq!(read(c, &paid), Some(ticket.to_vec()));
        let mut want = [person, wallet(who).key_id()].concat();
        want.extend(10_000u16.to_be_bytes());
        want.extend((100 * ONE - pages * MAX_FEE).to_be_bytes());
        want.extend(self.expires.to_be_bytes());
        want.push(u8::from(revoked));
        assert_eq!(read(c, &self.key(3).b32(&ticket).build()), Some(want));
    }

    // First the runner, then the six validators. The first draw keeps
    // the last two volunteers. Rechecking replaces the original reviewer.
    fn check_page(&self, c: &Chain, status: u8, epoch: u64) -> B32 {
        let count = if self.previous().is_some() { 10u32 } else { 9 };
        let revision = u64::from(count);
        let scanned = if status == OPEN { 8u32 } else { count };
        let mut root = Abi::tagged("6529.AI.ChampionReviewers.v1")
            .bytes32(&self.scope())
            .uint(revision.into())
            .uint(count.into())
            .hash();
        // Seat 44 is eighth. At most one reviewer survives the first page.
        let eligible = if status == OPEN { u32::from(self.previous() != Some(44)) } else { 2 };
        for pos in 0..eligible {
            let i = self.reviewers()[pos as usize];
            let mut seat = [wallet_owner(c, i), wallet(i).key_id()].concat();
            seat.extend(0u16.to_be_bytes());
            seat.extend(reviewer(i).public_key());
            root = Abi::tagged("6529.AI.ChampionSeat.v1").bytes32(&root).bytes32(&keccak256(&seat)).hash();
            assert_eq!(read(c, &self.key(2).u32(pos).build()), Some(seat));
        }
        assert_eq!(read(c, &self.key(2).u32(eligible).build()), None);
        let (previous, key) =
            self.previous().map(|v| (wallet_owner(c, v), wallet(v).key_id())).unwrap_or((ZERO32, ZERO32));
        let mut want = [self.leaf, RUNNER, RECIPIENT, previous, key, root].concat();
        want.extend(self.number.to_be_bytes());
        want.extend(1u16.to_be_bytes());
        want.extend(revision.to_be_bytes());
        want.extend(count.to_be_bytes());
        want.extend(scanned.to_be_bytes());
        want.extend(eligible.to_be_bytes());
        want.extend(epoch.to_be_bytes());
        want.push(status);
        assert_eq!(read(c, &self.key(1).build()), Some(want));
        root
    }
}

pub(super) struct Ticket {
    id: B32,
    epoch: u64,
    roster: B32,
}

pub(super) fn request(c: &mut Chain, w: &Wake) -> Ticket {
    // A one-leaf root cannot have a sibling in its opening.
    let mut wrong = w.proof.clone();
    wrong.extend([9; 32]);
    charge(c, FIRST, w.order(wire::REQUEST, ZERO32, wrong), INVALID_PATH);
    assert_eq!(read(c, &w.key(1).build()), None);
    let ask = w.order(wire::REQUEST, ZERO32, w.proof.clone());
    let first = charge(c, FIRST, ask.clone(), 0).tx_id;
    w.check_budget(c, FIRST, first, 1, false);
    w.check_page(c, OPEN, 0);
    c.cold();
    w.check_page(c, OPEN, 0);
    let next = w.order(wire::NEXT, first, vec![]);
    charge(c, SECOND, next.clone(), codes::KEY_NOT_BOUND);
    w.check_budget(c, FIRST, first, 1, false);
    charge(c, FIRST, next.clone(), 0);
    let epoch = c.sched().epoch(c.slot()).unwrap() + 1;
    let roster = w.check_page(c, READY, epoch);
    w.check_budget(c, FIRST, first, 2, false);
    if w.previous().is_some() {
        return Ticket { id: first, epoch, roster };
    }
    let stop = w.order(wire::REVOKE, first, vec![]);
    charge(c, SECOND, stop.clone(), codes::KEY_NOT_BOUND);
    charge(c, FIRST, stop, 0);
    charge(c, FIRST, next, codes::ALREADY_EXISTS);
    w.check_budget(c, FIRST, first, 2, true);

    let id = charge(c, SECOND, ask.clone(), 0).tx_id;
    assert_ne!(id, first);
    charge(c, SECOND, ask, codes::ALREADY_EXISTS);
    w.check_budget(c, SECOND, id, 1, false);
    assert_eq!(w.check_page(c, READY, epoch), roster);
    Ticket { id, epoch, roster }
}

impl Ticket {
    // There are two eligible seats. Two divides the entire range of a
    // 64-bit draw, so the first sample already selects a seat.
    fn draw(&self, c: &Chain, w: &Wake) -> (B32, u8, u8) {
        let mix = randao::mix_of(c.state(), self.epoch).unwrap().unwrap();
        assert_ne!(mix, ZERO32);
        let digest = Abi::tagged("6529.AI.ChampionDraw.v1")
            .bytes32(&NET)
            .bytes32(&ID)
            .uint(w.source().into())
            .bytes32(&w.leaf)
            .bytes32(&w.scope())
            .bytes32(&self.roster)
            .bytes32(&mix)
            .uint(2)
            .hash();
        let pick = Abi::tagged("6529.AI.ChampionSeat.v1").bytes32(&digest).uint(0).uint(0).hash();
        let chosen = usize::from(pick[7] & 1);
        let seats = w.reviewers();
        (digest, seats[chosen], seats[1 - chosen])
    }
}
