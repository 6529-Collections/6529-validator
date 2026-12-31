//! Sign for the selected seats in order. A rejected recheck marks the
//! original reviewer and their service address for this Champion only.
use super::*;

struct Panel {
    draw: B32,
    first: u8,
    other: u8,
    report: wire::Report,
}

impl Panel {
    fn select(c: &mut Chain, w: &Wake, ticket: &Ticket, verdict: u8) -> Self {
        let after = c.sched().epoch_first_slot(ticket.epoch + 1).unwrap();
        if c.next_slot() < after {
            c.advance(after - 1);
        }
        let (draw, first, other) = ticket.draw(c, w);
        let report = wire::Report { verdict, reasons: [9; 32], signatures: vec![] };
        Self { draw, first, other, report }
    }

    fn signed(&self, c: &Chain, w: &Wake, ticket: &B32, correct: bool) -> Value {
        let mut subject = wire::parse(&w.order(wire::NEXT, *ticket, vec![])).unwrap();
        // Try the same selected reviewer and draw with ordinary consent.
        // Only the planted challenge must authorize a planted approval.
        if w.source() == wire::PLANT && !correct {
            subject.source = wire::WAKE;
        }
        let mut bytes = vec![self.report.verdict];
        bytes.extend(self.report.reasons);
        // For a wake, try the other volunteer. For the
        // recheck, keep the first one valid and try the original reviewer
        // instead of the second member of the new panel.
        let mut sign = |pos, who, signer| {
            let id = wallet_owner(c, who);
            let message = self.report.message(&NET, c.next_rules().version, &subject, &self.draw, &id, pos);
            bytes.extend(reviewer(signer).sign(&message));
        };
        if let Some(original) = w.previous() {
            assert!(![self.first, self.other].contains(&original));
            sign(0, self.first, self.first);
            sign(1, self.other, if correct { self.other } else { original });
        } else {
            sign(0, self.first, if correct || w.source() == wire::PLANT { self.first } else { self.other });
        }
        w.order(wire::FILE, *ticket, bytes)
    }

    // A planted sample needs one more commitment even when the signer,
    // source tag, position and draw all match. Build it independently.
    fn check_sample(&self, c: &mut Chain, w: &Wake, ticket: &B32) {
        let who = wallet_owner(c, self.first);
        let version = c.next_rules().version;
        let prefix = Abi::tagged("6529.AI.ChampionFinding.v1")
            .bytes32(&NET)
            .uint(version.into())
            .bytes32(&ID)
            .bytes32(&w.digest)
            .bytes32(ticket)
            .bytes32(&self.draw)
            .uint(wire::PLANT.into())
            .uint(wire::APPROVE.into())
            .bytes32(&self.report.reasons)
            .bytes32(&who)
            .uint(0);
        let sample = Abi::tagged("6529.AI.ChampionInvalidPayment.v1")
            .bytes32(&w.digest)
            .bytes32(&self.draw)
            .bytes32(&ZERO32)
            .uint(0)
            .hash();
        let subject = wire::parse(&w.order(wire::NEXT, *ticket, vec![])).unwrap();
        let complete = self.report.message(&NET, version, &subject, &self.draw, &who, 0);
        assert_eq!(complete, prefix.clone().bytes32(&sample).hash());
        let mut evidence = vec![self.report.verdict];
        evidence.extend(self.report.reasons);
        evidence.extend(reviewer(self.first).sign(&prefix.hash()));
        charge(c, FIRST, w.order(wire::FILE, *ticket, evidence), WRONG_REVIEWER);
        assert_eq!(read(c, &w.outcome()), None);
        assert_eq!(read(c, &bar(&who)), None);
    }

    fn row(&self, c: &Chain, ticket: &B32, at: u64) -> Vec<u8> {
        let mut row = vec![self.report.verdict];
        row.extend(wallet_owner(c, self.first));
        row.extend(wallet(self.first).key_id());
        row.extend(ticket);
        row.extend(self.draw);
        row.extend(self.report.reasons);
        row.extend(at.to_be_bytes());
        row
    }
}

fn bar(id: &B32) -> Vec<u8> {
    KeyBuilder::new(0xe167).b32(&ID).b32(id).build()
}

fn effects(c: &Chain, w: &Wake, ticket: &B32, panel: &Panel, filed: u64) {
    let verdict = panel.report.verdict;
    let breach = verdict == wire::BREACH;
    let pause = KeyBuilder::new(0xe168).b32(&ID).u16(1).build();
    let watch = KeyBuilder::new(0xe169).b32(&ID).build();
    assert_eq!(read(c, &pause), breach.then(|| (filed + 7 * DAY).to_be_bytes().to_vec()));
    assert_eq!(read(c, &watch), breach.then(|| (filed + 30 * DAY).to_be_bytes().to_vec()));
    assert_eq!(read(c, &bar(&RUNNER)), breach.then(|| w.digest.to_vec()));
    let affected = match w.subject {
        Subject::Recheck(i) => {
            assert_eq!(verdict, wire::REJECT);
            Some(i)
        }
        Subject::Plant => {
            assert_eq!(verdict, wire::APPROVE);
            Some(panel.first)
        }
        Subject::Wake => None,
    };
    let named = affected.map(|i| wallet_owner(c, i)).unwrap_or(RUNNER);
    let counted = KeyBuilder::new(0x1416).b32(&ID).u8(0).u64(w.number).u8(w.source()).b32(&named).build();
    assert_eq!(read(c, &counted), (breach || affected.is_some()).then(|| ticket.to_vec()));
    assert_eq!(read(c, &KeyBuilder::new(0xe167).b32(&named).build()), None);
    if let Some(i) = affected {
        assert_eq!(read(c, &bar(&named)), Some(w.digest.to_vec()));
        assert_eq!(read(c, &bar(&wallet(i).key_id())), Some(w.digest.to_vec()));
    }
}

pub(in super::super) fn file(c: &mut Chain, w: &Wake, ticket: Ticket, verdict: u8) -> u8 {
    let panel = Panel::select(c, w, &ticket, verdict);
    let (payer, pages) = if w.previous().is_some() { (FIRST, 2) } else { (SECOND, 1) };
    if w.source() == wire::PLANT {
        panel.check_sample(c, w, &ticket.id);
    }
    let wrong = panel.signed(c, w, &ticket.id, false);
    charge(c, FIRST, wrong, WRONG_REVIEWER);
    assert_eq!(read(c, &bar(&RUNNER)), None);
    assert_eq!(read(c, &w.outcome()), None);
    assert_eq!(read(c, &bar(&wallet_owner(c, panel.first))), None);
    w.check_budget(c, payer, ticket.id, pages, false);
    let right = panel.signed(c, w, &ticket.id, true);
    let filed = c.next_ms();
    let accepted = charge(c, FIRST, right.clone(), 0);
    let row = panel.row(c, &ticket.id, filed);
    assert_eq!(read(c, &w.outcome()), Some(row.clone()));
    if verdict != wire::APPROVE || w.source() == wire::PLANT {
        c.finalize_finding(&w.outcome(), accepted);
    }
    charge(c, FIRST, right, codes::ALREADY_EXISTS);
    charge(c, payer, w.order(wire::REVOKE, ticket.id, vec![]), codes::ALREADY_EXISTS);
    assert_eq!(read(c, &w.outcome()), Some(row));
    // The first filing is independent. The recheck comes from its own
    // payer and counts one more authorized fee against the signed cap.
    w.check_budget(c, payer, ticket.id, pages + u128::from(payer == FIRST), false);
    assert_eq!(w.check_page(c, DONE, ticket.epoch), ticket.roster);
    effects(c, w, &ticket.id, &panel, filed);
    println!(
        "REVIEW_FILED|{}|{}|{}|{}|{}|{}|{}",
        w.source(),
        verdict,
        panel.first,
        if w.previous().is_some() { panel.other } else { 0 },
        ticket.epoch,
        hex(&ticket.roster),
        hex(&accepted.tx_id)
    );
    panel.first
}

pub(in super::super) fn recheck(c: &mut Chain, w: &Wake, ticket: Ticket) {
    // The anchor alone cannot support a second review.
    let early = form(wire::REQUEST, wire::RECHECK, w.digest, ZERO32, w.proof.clone(), w.expires);
    charge(c, FIRST, early, codes::NOT_FOUND);
    let prior = file(c, w, ticket, wire::APPROVE);
    let approval = read(c, &w.outcome()).unwrap();
    let second = Wake { subject: Subject::Recheck(prior), ..w.clone() };
    assert_ne!(w.outcome(), second.outcome());
    charge(c, SECOND, volunteer(true), 0);
    let ticket = request(c, &second);
    let before = funds(c, prior);
    file(c, &second, ticket, wire::REJECT);
    assert_eq!(funds(c, prior), before);
    charge(c, prior, volunteer(false), 0);
    charge(c, prior, volunteer(true), INELIGIBLE);
    c.cold();
    assert_eq!(read(c, &w.outcome()), Some(approval));
    assert_eq!(read(c, &second.outcome()).unwrap()[0], wire::REJECT);
}

pub(in super::super) fn plant(c: &mut Chain, paid: &Wake) {
    let sample = Wake { subject: Subject::Plant, ..paid.clone() };
    assert_ne!(paid.scope(), sample.scope());
    let ticket = request(c, &sample);
    let prior = [funds(c, 44), funds(c, 46)];
    let marked = file(c, &sample, ticket, wire::APPROVE);
    assert_eq!([funds(c, 44), funds(c, 46)], prior);
    let other = if marked == 44 { 46 } else { 44 };
    charge(c, marked, volunteer(false), 0);
    charge(c, marked, volunteer(true), INELIGIBLE);
    charge(c, other, volunteer(false), 0);
    charge(c, other, volunteer(true), 0);
    c.cold();
    assert_eq!(read(c, &paid.outcome()), None);
    assert_eq!(read(c, &sample.outcome()).unwrap()[0], wire::APPROVE);
    assert_eq!(read(c, &bar(&wallet_owner(c, other))), None);
    assert_eq!(read(c, &bar(&wallet_owner(c, marked))), Some(sample.digest.to_vec()));
}
