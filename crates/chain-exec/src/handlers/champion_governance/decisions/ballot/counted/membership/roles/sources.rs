//! Offline evidence reduction for one accepted ordered close.
//!
//! An independent authority must classify every disqualifying predicate
//! under this action and policy, authenticate its complete journal and
//! independently commit the expected declaration, matrix and output root.
//! A roster or a missing journal cannot establish clearance. No authority,
//! record decoder or new execution entry point is installed here.
use super::*;

// The trusted host must supply this capability after checking the upstream
// publication against the accepted close. Neither field is a caller option.
// No non-test code here issues a capability from a claimed digest.
pub(in super::super::super) struct Publication {
    issuer: B32,
    committed: B32,
}

// A transition is an explicitly adjudicated change of one predicate for
// one identity. The sequence is local to that identity and slot. A transfer
// affects both parties' streams. Owed duty remains its own predicate.
#[derive(Clone, Copy)]
pub(in super::super::super) struct Change {
    pub sequence: u64,
    pub time_ms: u64,
    pub ordinal: u64,
    pub after: u8,
    pub evidence: B32,
}

#[derive(Clone, Copy)]
pub(in super::super::super) struct Journal<'a> {
    pub class: u8,
    pub slot: B32,
    pub source: B32,
    // Immediately before opening, even for a clear or not-yet-issued ID.
    pub initial: u8,
    pub baseline: B32,
    pub through: u64,
    pub changes: &'a [Change],
}

#[derive(Clone, Copy)]
pub(in super::super::super) struct Subject<'a> {
    pub number: u64,
    pub who: B32,
    pub journals: &'a [Journal<'a>],
}

// Local limits for preparation only. One subject frame has 8 + 32 + 1
// bytes, a journal has 1 + 32 + 32 + 1 + 32 + 8, a change 8 + 8 + 8 + 1 + 32.
// Check lengths before traversing a submitted list or allocating its buffer.
const CHANGE_BYTES: usize = 57;
const JOURNAL_BYTES: usize = 106;
const MAX_CHANGES: usize = 64;

fn page_size(page: &[Subject<'_>], width: usize) -> Result<(), Fail> {
    if !(1..=MAX_PAGE).contains(&page.len()) || !(4..=MAX_COLUMNS).contains(&width) {
        return Err(invariant());
    }
    let mut bytes = 0usize;
    for subject in page {
        if subject.journals.len() != width {
            return Err(invariant());
        }
        bytes = bytes.checked_add(41).ok_or_else(invariant)?;
        for j in subject.journals {
            if j.changes.len() > MAX_CHANGES || usize::try_from(j.through).ok() != Some(j.changes.len()) {
                return Err(invariant());
            }
            bytes = j
                .changes
                .len()
                .checked_mul(CHANGE_BYTES)
                .and_then(|n| n.checked_add(JOURNAL_BYTES))
                .and_then(|n| n.checked_add(bytes))
                .filter(|n| *n <= MAX_PAGE_BYTES)
                .ok_or_else(invariant)?;
        }
    }
    Ok(())
}

// Each source commits a dense projection over all of its declared slots.
// Seeds exclude the source's own final digest, avoiding a circular hash.
// The ordinary roles::scope binds all final digests to the same cut.
struct Stream {
    source: B32,
    digest: B32,
}

fn streams(
    d: &Domain,
    selected: &State,
    vote: B32,
    context: B32,
    counts: (u64, u64),
    columns: &[Column],
) -> Result<Vec<Stream>, Fail> {
    if columns.len() > MAX_COLUMNS || d.binding.opens >= d.binding.closes {
        return Err(invariant());
    }
    let (app, reg) = selected.roots();
    let mut out = Vec::<Stream>::new();
    for c in columns {
        if out.iter().any(|x| x.source == c.source) {
            continue;
        }
        let mut b = b"6529/champion/role-journal-origin/v1".to_vec();
        for id in [d.network, d.action, d.policy, vote, context, app, reg, c.source] {
            b.extend(id);
        }
        for n in [d.binding.opens, d.binding.closes, counts.0, counts.1] {
            b.extend(n.to_be_bytes());
        }
        let slots = columns.iter().filter(|x| x.source == c.source);
        b.push(u8::try_from(slots.clone().count()).map_err(|_| invariant())?);
        for x in slots {
            b.push(x.class);
            b.extend(x.slot);
        }
        out.push(Stream { source: c.source, digest: keccak256(&b) });
    }
    Ok(out)
}

fn reduce(
    d: &Domain,
    streams: &mut [Stream],
    subject: &Subject<'_>,
    c: &Column,
    j: &Journal<'_>,
) -> Result<Answer, Fail> {
    if (j.class, j.slot, j.source) != (c.class, c.slot, c.source)
        || j.initial > 1
        || j.baseline == ZERO32
        || j.changes.len() > MAX_CHANGES
        || usize::try_from(j.through).ok() != Some(j.changes.len())
    {
        return Err(invariant());
    }
    let current = streams.iter_mut().find(|s| s.source == c.source).ok_or_else(invariant)?;
    let mut b = b"6529/champion/role-journal-cell/v1".to_vec();
    b.extend(current.digest);
    b.extend(subject.number.to_be_bytes());
    b.extend(subject.who);
    b.push(j.class);
    b.extend(j.slot);
    b.extend(j.source);
    b.push(j.initial);
    b.extend(j.baseline);
    b.extend(j.through.to_be_bytes());
    let mut status = j.initial;
    let mut last = None;
    for (i, change) in j.changes.iter().enumerate() {
        let point = (change.time_ms, change.ordinal);
        if change.sequence != u64::try_from(i + 1).map_err(|_| invariant())?
            || !(d.binding.opens..d.binding.closes).contains(&change.time_ms)
            || last.is_some_and(|old| old >= point)
            || change.after > 1
            || change.after == status
            || change.evidence == ZERO32
            || change.evidence == j.baseline
            || j.changes[..i].iter().any(|x| x.evidence == change.evidence)
        {
            return Err(invariant());
        }
        for n in [change.sequence, change.time_ms, change.ordinal] {
            b.extend(n.to_be_bytes());
        }
        b.push(change.after);
        b.extend(change.evidence);
        status = change.after;
        last = Some(point);
    }
    current.digest = keccak256(&b);
    Ok(Answer { class: c.class, slot: c.slot, source: c.source, disqualifies: status })
}

pub(in super::super::super) struct Reduction<'a> {
    d: &'a Domain,
    selected: &'a State,
    context: B32,
    columns: &'a [Column],
    ledger: Ledger<'a>,
    publication: &'a Publication,
    declared: B32,
    matrix: B32,
    rows: State,
    seen: u64,
    casts: u64,
    sources: Vec<Stream>,
}

impl<'a> Reduction<'a> {
    pub(in super::super::super) fn begin(
        d: &'a Domain,
        selected: &'a State,
        context: B32,
        columns: &'a [Column],
        publication: Option<&'a Publication>,
    ) -> Result<Self, Fail> {
        let publication = publication.ok_or_else(invariant)?;
        if publication.committed == ZERO32 || selected.is_witness() {
            return Err(invariant());
        }
        let vote = digest(d)?;
        let ledger = Ledger::on(selected, d, &vote)?;
        let counts = ledger.counts();
        let declared = scope(publication.issuer, context, vote, selected, counts, columns)?;
        if declared == ZERO32 {
            return Err(invariant());
        }
        let sources = streams(d, selected, vote, context, counts, columns)?;
        Ok(Self {
            d,
            selected,
            context,
            columns,
            ledger,
            publication,
            declared,
            matrix: declared,
            rows: State::new(),
            seen: 0,
            casts: 0,
            sources,
        })
    }

    // The consumed builder cannot be reused after a failed page. Every ID
    // needs an explicit journal for every declared predicate before its
    // conflict answer is computed, including non-voters and inactive IDs.
    pub(in super::super::super) fn page(mut self, input: &[Subject<'_>]) -> Result<Self, Fail> {
        page_size(input, self.columns.len())?;
        for subject in input {
            let number = self.seen.checked_add(1).ok_or_else(invariant)?;
            if subject.number != number || number > self.ledger.counts().0 {
                return Err(invariant());
            }
            let (who, marker) = self.ledger.row(number)?;
            if subject.who != who {
                return Err(invariant());
            }
            let _: Principal = typed::get_present(self.selected, &keys::principal(&who), "missing role identity")?;
            let mut answers = Vec::with_capacity(self.columns.len());
            let mut excluded = 0;
            for (c, j) in self.columns.iter().zip(subject.journals) {
                let answer = reduce(self.d, &mut self.sources, subject, c, j)?;
                excluded |= answer.disqualifies;
                answers.push(answer);
            }
            let row = Row { number, who, answers: &answers, excluded };
            self.matrix = step(self.matrix, &row, self.columns)?;
            write_answer(&mut self.rows, &self.context, &row)?;
            self.seen = number;
            if marker.is_some() {
                self.casts = self.casts.checked_add(1).ok_or_else(invariant)?;
            }
        }
        Ok(self)
    }

    pub(in super::super::super) fn finish(self) -> Result<(Issuance, VerifiedRoles), Fail> {
        if (self.seen, self.casts) != self.ledger.counts() {
            return Err(invariant());
        }
        for c in self.columns {
            let source = self.sources.iter().find(|s| s.source == c.source).ok_or_else(invariant)?;
            if source.digest != c.evidence {
                return Err(invariant());
            }
        }
        let issued = Issuance {
            issuer: self.publication.issuer,
            scope: self.declared,
            matrix: self.matrix,
            conflicts: self.rows.roots().0,
        };
        if issued.matrix == ZERO32 || issued.conflicts == ZERO32 || issued.commitment() != self.publication.committed {
            return Err(invariant());
        }
        // Reuse the ordinary final checks. The transcript above already
        // covers and validates every page, without retaining its inputs.
        let roles = Preparation {
            selected: self.selected,
            ledger: self.ledger,
            issued: &issued,
            columns: self.columns,
            context: self.context,
            rows: self.rows,
            matrix: self.matrix,
            seen: self.seen,
            casts: self.casts,
        }
        .finish()?;
        Ok((issued, roles))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: B32 = [51; 32];
    const B: B32 = [52; 32];
    const C: B32 = [53; 32];
    const CLOSE: B32 = [61; 32];
    const SUBJECTS: [B32; 3] = [A, B, C];
    const RISE: Change = Change { sequence: 1, time_ms: 10, ordinal: 1, after: 1, evidence: [71; 32] };
    const FALL: Change = Change { sequence: 2, time_ms: 10, ordinal: 2, after: 0, evidence: [72; 32] };
    const MOVED: Change = Change { time_ms: 13, evidence: [73; 32], ..RISE };
    const OUT: Change = Change { after: 0, ..MOVED };

    type Input<'a> = [[Journal<'a>; 4]; 3];

    fn columns() -> [Column; 4] {
        let mut c = test_columns();
        // One service reports both current and still-owed duties.
        c[3].source = c[2].source;
        c[3].evidence = c[2].evidence;
        c
    }

    fn input<'a>() -> Input<'a> {
        let empty = columns().map(|c| Journal {
            class: c.class,
            source: c.source,
            slot: c.slot,
            initial: 0,
            baseline: [80 + c.class; 32],
            through: 0,
            changes: &[],
        });
        let mut rows = [empty; 3];
        rows[0][0].changes = &[RISE, FALL];
        rows[0][0].through = 2;
        rows[0][1].initial = 1;
        rows[0][1].changes = &[OUT];
        rows[0][1].through = 1;
        rows[1][1].changes = &[MOVED];
        rows[1][1].through = 1;
        rows[2][0].initial = 1;
        rows[2][2].initial = 1;
        rows[2][3].initial = 1;
        rows
    }

    fn subjects<'a>(rows: &'a Input<'a>) -> [Subject<'a>; 3] {
        std::array::from_fn(|i| Subject { number: i as u64 + 1, who: SUBJECTS[i], journals: &rows[i] })
    }

    fn expected(c: &[Column; 4]) -> [[Answer; 4]; 3] {
        [[0, 0, 0, 0], [0, 1, 0, 0], [1, 0, 1, 1]].map(|bits| {
            std::array::from_fn(|i| Answer {
                class: c[i].class,
                slot: c[i].slot,
                source: c[i].source,
                disqualifies: bits[i],
            })
        })
    }

    fn answers<'a>(cells: &'a [[Answer; 4]; 3]) -> [Row<'a>; 3] {
        std::array::from_fn(|i| Row {
            number: i as u64 + 1,
            who: SUBJECTS[i],
            answers: &cells[i],
            excluded: u8::from(i != 0),
        })
    }

    struct Case {
        d: Domain,
        selected: State,
        columns: [Column; 4],
        host: Publication,
    }

    impl Case {
        fn new() -> Self {
            let d = Domain {
                network: [1; 32],
                action: [2; 32],
                policy: [3; 32],
                plan: [4; 32],
                kind: 1,
                mode: 3,
                quorum_bps: 500,
                ranked: vec![[7; 32], [6; 32]],
                binding: Binding {
                    champion: [8; 32],
                    version: 1,
                    source: [9; 32],
                    op: lifecycle::ACT,
                    opens: 10,
                    closes: 20,
                    expires: 50,
                },
            };
            let vote = digest(&d).unwrap();
            let mut selected = State::new();
            for id in [A, B, C] {
                let p = Principal {
                    kind: Principal::PERSON,
                    status: if id == C { Principal::HELD } else { Principal::ACTIVE },
                    anchor: [id[0]; 20],
                    wallets: 1,
                    created_height: 1,
                    ..Default::default()
                };
                typed::put(&mut selected, &keys::principal(&id), &p).unwrap();
                numbers::assign(&mut selected, numbers::kind::PRINCIPAL, &ZERO32, &id, 1).unwrap();
            }
            write(&mut selected, &key(&vote), &d.binding.bytes()).unwrap();
            let counter = Counter { options: 2, count: 1, digest: vote };
            selected.set(&pending(&vote), counter.bytes().to_vec()).unwrap();
            let cast = Marker::checked(2, 19, &d).unwrap();
            selected.set(&voted(&vote, &B), cast.bytes().to_vec()).unwrap();
            let mut columns = columns();
            let counts = Ledger::on(&selected, &d, &vote).unwrap().counts();
            let mut sources = streams(&d, &selected, vote, CLOSE, counts, &columns).unwrap();
            let original = input();
            for subject in subjects(&original) {
                for (c, j) in columns.iter().zip(subject.journals) {
                    reduce(&d, &mut sources, &subject, c, j).unwrap();
                }
            }
            for column in &mut columns {
                column.evidence = sources.iter().find(|s| s.source == column.source).unwrap().digest;
            }
            // Expected role decisions come from the explicit matrix above,
            // independent of the journal reducer's output.
            let cells = expected(&columns);
            let authority = test_issue(&d, &selected, CLOSE, &columns, &answers(&cells)).unwrap();
            let host = Publication { issuer: authority.issuer, committed: authority.commitment() };
            Self { d, selected, columns, host }
        }

        fn start(&self) -> Result<Reduction<'_>, Fail> {
            Reduction::begin(&self.d, &self.selected, CLOSE, &self.columns, Some(&self.host))
        }

        fn run(&self, input: &Input<'_>) -> Result<(Issuance, VerifiedRoles), Fail> {
            self.start()?.page(&subjects(input))?.finish()
        }
    }

    #[test]
    fn close_reduces_all_parties_and_ownership_changes_in_either_page_layout() {
        let c = Case::new();
        let rows = input();
        let s = subjects(&rows);
        let (issued, roles) = c.start().unwrap().page(&s[..1]).unwrap().page(&s[1..]).unwrap().finish().unwrap();
        let (_, one) = c.run(&rows).unwrap();
        assert_eq!(roles.count(), 3);
        assert_eq!(roles.context(), CLOSE);
        assert_eq!(roles.commitment(), c.host.committed);
        assert_eq!(one.commitment(), roles.commitment());
        let cells = expected(&c.columns);
        let ordinary = Preparation::begin(&c.d, &c.selected, CLOSE, &c.columns, Some(&issued))
            .unwrap()
            .page(&answers(&cells))
            .unwrap()
            .finish()
            .unwrap();
        assert_eq!(roles.root(), ordinary.root());
        for (id, bit) in [(A, 0), (B, 1), (C, 1)] {
            let mut raw = tag(PENDING).to_vec();
            raw.push(bit);
            assert_eq!(roles.rows().get(&conflict_key(&CLOSE, &id)).unwrap(), Some(raw));
        }
    }

    #[test]
    fn close_rejects_absent_or_substituted_authority_and_changed_sources() {
        let mut c = Case::new();
        assert!(Reduction::begin(&c.d, &c.selected, CLOSE, &c.columns, None).is_err());
        assert!(Reduction::begin(&c.d, &c.selected, ZERO32, &c.columns, Some(&c.host)).is_err());
        assert!(Reduction::begin(&c.d, &c.selected, [62; 32], &c.columns, Some(&c.host))
            .and_then(|x| x.page(&subjects(&input()))?.finish())
            .is_err());
        let original = c.columns;
        c.columns[0].class = 9;
        assert!(c.start().is_err());
        c.columns = original;
        c.columns[2].evidence = [93; 32];
        assert!(c.start().is_err());
        c.columns = original;
        c.columns[1].source = [94; 32];
        assert!(c.run(&input()).is_err());
        c.columns = original;
        c.host.committed = [95; 32];
        assert!(c.run(&input()).is_err());
        c.host.committed = ZERO32;
        assert!(c.start().is_err());
    }

    #[test]
    fn close_refuses_absent_negative_answers_gaps_and_wrong_subjects() {
        let c = Case::new();
        let rows = input();
        let mut s = subjects(&rows);
        assert!(c.start().unwrap().page(&[]).is_err());
        assert!(c.start().unwrap().page(&s[..2]).unwrap().finish().is_err());
        assert!(c.start().unwrap().page(&s[1..]).is_err());
        assert!(c.start().unwrap().page(&s[..1]).unwrap().page(&s).is_err());
        s[1].who = A;
        assert!(c.start().unwrap().page(&s).is_err());
        s = subjects(&rows);
        s[2].journals = &rows[2][..3];
        assert!(c.start().unwrap().page(&s).is_err());
        let mut changed = rows;
        changed[1][0].baseline = ZERO32;
        assert!(c.run(&changed).is_err());
        changed = rows;
        changed[1][0].initial = 2;
        assert!(c.run(&changed).is_err());
        changed = rows;
        changed[1][0].slot = [96; 32];
        assert!(c.run(&changed).is_err());
        changed = rows;
        changed[1][0].source = [97; 32];
        assert!(c.run(&changed).is_err());
        changed = rows;
        changed[1].swap(2, 3);
        assert!(c.run(&changed).is_err());
    }

    #[test]
    fn close_keeps_transient_effects_and_rejects_invalid_change_sequences() {
        let c = Case::new();
        let mut rows = input();
        // The actor is clear both before and after the two changes.
        rows[0][0].changes = &[];
        assert!(c.run(&rows).is_err());
        rows[0][0].through = 0;
        assert!(c.run(&rows).is_err());
        for bad in [
            Change { sequence: 1, ..FALL },
            Change { sequence: 3, ..FALL },
            Change { ordinal: 1, ..FALL },
            Change { time_ms: 9, ..FALL },
            Change { time_ms: 20, ..FALL },
            Change { after: 1, ..FALL },
            Change { after: 2, ..FALL },
            Change { evidence: ZERO32, ..FALL },
            Change { evidence: RISE.evidence, ..FALL },
            Change { evidence: [99; 32], ..FALL },
        ] {
            let changes = [RISE, bad];
            let mut rows = input();
            rows[0][0].changes = &changes;
            assert!(c.run(&rows).is_err());
        }
        let mut changed = input();
        // A missing transfer must not clear the new owner.
        changed[1][1].changes = &[];
        changed[1][1].through = 0;
        assert!(c.run(&changed).is_err());
        let mut changed = input();
        // Omitting still-owed duty does not change this actor's OR verdict.
        changed[2][3].initial = 0;
        assert!(c.run(&changed).is_err());
    }

    #[test]
    fn close_checks_page_bytes_and_both_number_directions_before_issuance() {
        let rows = input();
        let repeated = [subjects(&rows)[0]; MAX_PAGE + 1];
        assert!(page_size(&repeated, 4).is_err());
        let mut long = input();
        long[0][0].changes = &[RISE; MAX_CHANGES + 1];
        long[0][0].through = (MAX_CHANGES + 1) as u64;
        assert!(page_size(&subjects(&long), 4).is_err());
        let full = Journal { changes: &[RISE; MAX_CHANGES], through: MAX_CHANGES as u64, ..rows[0][0] };
        let journals = [full; MAX_COLUMNS];
        let subjects = [Subject { number: 1, who: A, journals: &journals }; MAX_PAGE];
        assert!(page_size(&subjects, MAX_COLUMNS).is_err());
        for k in [
            keys::number_to_id(numbers::kind::PRINCIPAL, &ZERO32, 3),
            keys::id_to_number(numbers::kind::PRINCIPAL, &ZERO32, &C),
            keys::principal(&C),
        ] {
            let mut c = Case::new();
            c.selected.delete(&k).unwrap();
            assert!(c.run(&rows).is_err());
        }
    }
}
