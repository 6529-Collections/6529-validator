//! Exclusion proofs for an ordered ballot close. `accepted` authenticates
//! the bounded subject lists directly at the close. The dense matrix below
//! remains an independent offline check, with no live matrix issuer.
//! Absence of a record is never authority to clear a role.
use super::*;

pub(in super::super) mod accepted;

// Local bounds per preparation call, not proposed consensus parameters.
#[cfg(test)]
const MAX_COLUMNS: usize = 32;
#[cfg(test)]
const MAX_PAGE: usize = 64;
#[cfg(test)]
const MAX_PAGE_BYTES: usize = 256 * 1024;
const AFFECTED: u8 = 1;
const ROLE: u8 = 2;
const CURRENT: u8 = 3;
const OWED: u8 = 4;

// Slot IDs have meaning only under the exact accepted action and policy.
// One statement may cover multiple slots, but a slot has one source and a
// source has one underlying evidence commitment at this close.
#[cfg(test)]
#[derive(Clone, Copy)]
pub(in super::super) struct Column {
    pub(in super::super) class: u8,
    pub(in super::super) slot: B32,
    pub(in super::super) source: B32,
    pub(in super::super) evidence: B32,
}

// This is the disqualification verdict of a declared predicate, after its
// own policy and ownership checks. It is not a raw "has a role" bit.
#[cfg(test)]
#[derive(Clone, Copy)]
pub(in super::super) struct Answer {
    pub(in super::super) class: u8,
    pub(in super::super) slot: B32,
    pub(in super::super) source: B32,
    pub(in super::super) disqualifies: u8,
}

#[cfg(test)]
#[derive(Clone, Copy)]
pub(in super::super) struct Row<'a> {
    pub(in super::super) number: u64,
    pub(in super::super) who: B32,
    pub(in super::super) answers: &'a [Answer],
    pub(in super::super) excluded: u8,
}

// Independent dense transcript used by the reference tests. The live
// issuer in accepted.rs reads the actual bounded subject lists instead.
#[cfg(test)]
pub(in super::super) struct Issuance {
    issuer: B32,
    scope: B32,
    matrix: B32,
    conflicts: B32,
}

#[cfg(test)]
impl Issuance {
    fn commitment(&self) -> B32 {
        let mut b = b"6529/champion/close-role-issuance/v1".to_vec();
        b.extend(self.issuer);
        b.extend(self.scope);
        b.extend(self.matrix);
        b.extend(self.conflicts);
        keccak256(&b)
    }
}

pub(in super::super) struct VerifiedRoles {
    context: B32,
    rows: State,
    count: u64,
    commitment: B32,
    pub(super) frozen: Option<std::sync::Arc<accepted::Frozen>>,
}

impl VerifiedRoles {
    pub(in super::super) fn context(&self) -> B32 {
        self.context
    }

    pub(in super::super) fn root(&self) -> B32 {
        self.rows.roots().0
    }

    pub(in super::super) fn rows(&self) -> &State {
        &self.rows
    }

    pub(in super::super) fn count(&self) -> u64 {
        self.count
    }

    pub(in super::super) fn commitment(&self) -> B32 {
        self.commitment
    }
}

// The ordered close supplies context before the conflict tree exists. It
// binds the two accepted headers, selected placement and schedule. Bind the
// selected roots again here to prevent resolving IDs against another state.
#[cfg(test)]
fn scope(
    issuer: B32,
    context: B32,
    vote: B32,
    selected: &State,
    counts: (u64, u64),
    columns: &[Column],
) -> Result<B32, Fail> {
    if issuer == ZERO32
        || context == ZERO32
        || vote == ZERO32
        || selected.is_witness()
        || !(4..=MAX_COLUMNS).contains(&columns.len())
    {
        return Err(invariant());
    }
    let n = u8::try_from(columns.len()).map_err(|_| invariant())?;
    let cells = counts.0.checked_mul(u64::from(n)).ok_or_else(invariant)?;
    let (app, registration) = selected.roots();
    let mut b = b"6529/champion/close-role-scope/v1".to_vec();
    for id in [issuer, context, vote, app, registration] {
        b.extend(id);
    }
    for count in [counts.0, counts.1, cells] {
        b.extend(count.to_be_bytes());
    }
    b.push(n);
    let mut covered = [false; 4];
    for (i, c) in columns.iter().enumerate() {
        if !matches!(c.class, AFFECTED | ROLE | CURRENT | OWED)
            || c.slot == ZERO32
            || c.source == ZERO32
            || c.evidence == ZERO32
            || (i > 0 && (columns[i - 1].class, columns[i - 1].slot) >= (c.class, c.slot))
            || columns[..i].iter().any(|p| p.source == c.source && p.evidence != c.evidence)
        {
            return Err(invariant());
        }
        covered[usize::from(c.class - 1)] = true;
        b.push(c.class);
        b.extend(c.slot);
        b.extend(c.source);
        b.extend(c.evidence);
    }
    if !covered.iter().all(|v| *v) {
        return Err(invariant());
    }
    Ok(keccak256(&b))
}

// Page boundaries are deliberately not part of this canonical transcript.
#[cfg(test)]
fn step(previous: B32, row: &Row<'_>, columns: &[Column]) -> Result<B32, Fail> {
    if row.answers.len() != columns.len() || columns.len() > MAX_COLUMNS {
        return Err(invariant());
    }
    let mut b = b"6529/champion/close-role-row/v1".to_vec();
    b.extend(previous);
    b.extend(row.number.to_be_bytes());
    b.extend(row.who);
    b.push(u8::try_from(columns.len()).map_err(|_| invariant())?);
    let mut excluded = 0;
    for (a, c) in row.answers.iter().zip(columns) {
        if (a.class, a.slot, a.source) != (c.class, c.slot, c.source) || a.disqualifies > 1 {
            return Err(invariant());
        }
        b.push(a.class);
        b.extend(a.slot);
        b.extend(a.source);
        b.push(a.disqualifies);
        excluded |= a.disqualifies;
    }
    if row.excluded != excluded {
        return Err(invariant());
    }
    b.push(row.excluded);
    Ok(keccak256(&b))
}

#[cfg(test)]
fn write_answer(rows: &mut State, context: &B32, row: &Row<'_>) -> Result<(), Fail> {
    let key = conflict_key(context, &row.who);
    if rows.get(&key).map_err(AccessError::State)?.is_some() {
        return Err(invariant());
    }
    let mut raw = tag(PENDING).to_vec();
    raw.push(row.excluded);
    rows.set(&key, raw).map_err(AccessError::State)?;
    Ok(())
}

#[cfg(test)]
pub(in super::super) struct Preparation<'a> {
    selected: &'a State,
    ledger: Ledger<'a>,
    issued: &'a Issuance,
    columns: &'a [Column],
    context: B32,
    rows: State,
    matrix: B32,
    seen: u64,
    casts: u64,
}

#[cfg(test)]
impl<'a> Preparation<'a> {
    pub(in super::super) fn begin(
        d: &'a Domain,
        selected: &'a State,
        context: B32,
        columns: &'a [Column],
        issued: Option<&'a Issuance>,
    ) -> Result<Self, Fail> {
        let issued = issued.ok_or_else(invariant)?;
        if selected.is_witness() || issued.scope == ZERO32 || issued.matrix == ZERO32 || issued.conflicts == ZERO32 {
            return Err(invariant());
        }
        let vote = digest(d)?;
        let ledger = Ledger::on(selected, d, &vote)?;
        let matrix = scope(issued.issuer, context, vote, selected, ledger.counts(), columns)?;
        if matrix != issued.scope {
            return Err(invariant());
        }
        Ok(Self { selected, ledger, issued, columns, context, rows: State::new(), matrix, seen: 0, casts: 0 })
    }

    // Consume the unfinished builder. An error never exposes partial output.
    pub(in super::super) fn page(mut self, input: &[Row<'_>]) -> Result<Self, Fail> {
        // u64 number, B32 who, u8 arity, u8 verdict and 66 bytes per answer.
        let bytes = self
            .columns
            .len()
            .checked_mul(66)
            .and_then(|n| n.checked_add(42))
            .and_then(|n| n.checked_mul(input.len()))
            .ok_or_else(invariant)?;
        if !(1..=MAX_PAGE).contains(&input.len()) || bytes > MAX_PAGE_BYTES {
            return Err(invariant());
        }
        let count = self.ledger.counts().0;
        for row in input {
            let number = self.seen.checked_add(1).ok_or_else(invariant)?;
            if number > count || row.number != number || row.answers.len() != self.columns.len() {
                return Err(invariant());
            }
            // Ledger::row checks both number directions and parses the marker.
            // Even an excluded, inactive or abstaining principal needs a row.
            let (who, marker) = self.ledger.row(number)?;
            if row.who != who {
                return Err(invariant());
            }
            let _: Principal = typed::get_present(self.selected, &keys::principal(&who), "missing role identity")?;
            self.matrix = step(self.matrix, row, self.columns)?;
            write_answer(&mut self.rows, &self.context, row)?;
            self.seen = number;
            if marker.is_some() {
                self.casts = self.casts.checked_add(1).ok_or_else(invariant)?;
            }
        }
        Ok(self)
    }

    pub(in super::super) fn finish(self) -> Result<VerifiedRoles, Fail> {
        let commitment = self.issued.commitment();
        if (self.seen, self.casts) != self.ledger.counts()
            || self.matrix != self.issued.matrix
            || self.rows.roots().0 != self.issued.conflicts
            || commitment == ZERO32
        {
            return Err(invariant());
        }
        Ok(VerifiedRoles { context: self.context, rows: self.rows, count: self.seen, commitment, frozen: None })
    }
}

// The following source, slot IDs and facts exist only in isolated tests.
// None of them designate an action, a role holder or a real duty issuer.
#[cfg(test)]
fn test_columns() -> [Column; 4] {
    [AFFECTED, ROLE, CURRENT, OWED].map(|class| Column {
        class,
        slot: [class; 32],
        source: [class + 10; 32],
        evidence: [class + 20; 32],
    })
}

#[cfg(test)]
fn test_answers(bits: [u8; 4]) -> [Answer; 4] {
    test_columns().map(|c| Answer {
        class: c.class,
        slot: c.slot,
        source: c.source,
        disqualifies: bits[usize::from(c.class - 1)],
    })
}

// Stand in for the authenticated upstream decision in tests. This does not
// consult either direction of the number map. The consumer must still do so.
#[cfg(test)]
fn test_issue(
    d: &Domain,
    selected: &State,
    context: B32,
    columns: &[Column],
    rows: &[Row<'_>],
) -> Result<Issuance, Fail> {
    let issuer = [91; 32];
    let vote = digest(d)?;
    let counts = Ledger::on(selected, d, &vote)?.counts();
    let scope = scope(issuer, context, vote, selected, counts, columns)?;
    let mut matrix = scope;
    let mut expected = State::new();
    for row in rows {
        matrix = step(matrix, row, columns)?;
        write_answer(&mut expected, &context, row)?;
    }
    Ok(Issuance { issuer, scope, matrix, conflicts: expected.roots().0 })
}

// Synthetic close fixture for the sibling retained-snapshot tests. An
// explicit bool for every ID is required. The three other test predicates
// are explicitly clear in this fixture, including both duty predicates.
#[cfg(test)]
pub(in super::super) fn fixture(
    d: &Domain,
    selected: &State,
    context: B32,
    answers: &[(B32, bool)],
) -> Result<VerifiedRoles, Fail> {
    let columns = test_columns();
    let clear = test_answers([0, 0, 0, 0]);
    let affected = test_answers([1, 0, 0, 0]);
    let mut rows = Vec::new();
    let mut number = 0u64;
    for &(who, excluded) in answers {
        number = number.checked_add(1).ok_or_else(invariant)?;
        rows.push(Row {
            number,
            who,
            answers: if excluded { &affected } else { &clear },
            excluded: u8::from(excluded),
        });
    }
    let issued = test_issue(d, selected, context, &columns, &rows)?;
    let mut prep = Preparation::begin(d, selected, context, &columns, Some(&issued))?;
    for page in rows.chunks(MAX_PAGE) {
        prep = prep.page(page)?;
    }
    prep.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: B32 = [51; 32];
    const B: B32 = [52; 32];
    const C: B32 = [53; 32];
    const CLOSE: B32 = [61; 32];

    struct Case {
        d: Domain,
        selected: State,
        columns: [Column; 4],
        answers: [[Answer; 4]; 3],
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
            Self {
                d,
                selected,
                columns: test_columns(),
                answers: [test_answers([0, 0, 0, 0]), test_answers([0, 1, 0, 0]), test_answers([0, 0, 1, 1])],
            }
        }

        fn rows(&self) -> [Row<'_>; 3] {
            let row = |i: usize, who| Row {
                number: i as u64 + 1,
                who,
                answers: &self.answers[i],
                excluded: u8::from(i != 0),
            };
            [row(0, A), row(1, B), row(2, C)]
        }

        fn issue(&self) -> Issuance {
            test_issue(&self.d, &self.selected, CLOSE, &self.columns, &self.rows()).unwrap()
        }

        fn begin<'a>(&'a self, issued: &'a Issuance) -> Preparation<'a> {
            Preparation::begin(&self.d, &self.selected, CLOSE, &self.columns, Some(issued)).unwrap()
        }
    }

    #[test]
    fn exact_rows_include_the_abstainer_the_recused_voter_and_the_inactive_identity() {
        let c = Case::new();
        let rows = c.rows();
        let source = c.issue();
        let before = c.selected.roots();
        for at in 1..=rows.len() {
            let mut p = c.begin(&source).page(&rows[..at]).unwrap();
            if at < rows.len() {
                p = p.page(&rows[at..]).unwrap();
            }
            let proved = p.finish().unwrap();
            assert_eq!(proved.context(), CLOSE);
            assert_eq!(proved.count(), 3);
            assert_eq!(proved.root(), source.conflicts);
            assert_eq!(proved.commitment(), source.commitment());
            for (id, bit) in [(A, 0), (B, 1), (C, 1)] {
                let k = conflict_key(&CLOSE, &id);
                let got = proved.rows().get(&k).unwrap().unwrap();
                assert_eq!(got, vec![0xe1, 0x61, 0, 2, bit]);
            }
        }
        assert_eq!(before, c.selected.roots());
    }

    #[test]
    fn no_authority_no_scope_or_wrong_branch_cannot_open() {
        let c = Case::new();
        let d = &c.d;
        let s = &c.selected;
        let cols = &c.columns;
        let mut issued = c.issue();
        assert!(Preparation::begin(d, s, CLOSE, cols, None).is_err());
        assert!(Preparation::begin(d, s, ZERO32, cols, Some(&issued)).is_err());
        assert!(Preparation::begin(d, s, [62; 32], cols, Some(&issued)).is_err());
        let witness = s.witness(&Default::default());
        assert!(Preparation::begin(d, &witness, CLOSE, cols, Some(&issued)).is_err());
        let mut changed = s.fork();
        changed.delete(&keys::principal(&C)).unwrap();
        assert!(Preparation::begin(d, &changed, CLOSE, cols, Some(&issued)).is_err());
        issued.issuer = [92; 32];
        assert!(Preparation::begin(d, s, CLOSE, cols, Some(&issued)).is_err());
        issued = c.issue();
        issued.matrix = ZERO32;
        assert!(Preparation::begin(d, s, CLOSE, cols, Some(&issued)).is_err());
    }

    #[test]
    fn incomplete_unknown_duplicated_or_replaced_authorities_are_refused() {
        let c = Case::new();
        let issued = c.issue();
        let invalid = |cols: &[Column]| Preparation::begin(&c.d, &c.selected, CLOSE, cols, Some(&issued)).is_err();
        assert!(invalid(&[]));
        assert!(invalid(&c.columns[..3]));
        assert!(invalid(&[c.columns[0]; MAX_COLUMNS + 1]));
        for i in 0..4 {
            let mut cols = c.columns;
            cols[i].class = 9;
            assert!(invalid(&cols));
            cols = c.columns;
            cols[i].slot = ZERO32;
            assert!(invalid(&cols));
            cols = c.columns;
            cols[i].source = [64; 32];
            assert!(invalid(&cols));
            cols = c.columns;
            cols[i].evidence = [65; 32];
            assert!(invalid(&cols));
        }
        let mut cols = c.columns;
        cols.swap(1, 2);
        assert!(invalid(&cols));
        cols = c.columns;
        cols[3] = cols[2];
        assert!(invalid(&cols));
        cols = c.columns;
        cols[3].source = cols[2].source;
        assert!(invalid(&cols));
    }

    #[test]
    fn gaps_duplicates_out_of_order_and_incomplete_matrix_never_finish() {
        let c = Case::new();
        let rows = c.rows();
        let issued = c.issue();
        assert!(c.begin(&issued).finish().is_err());
        assert!(c.begin(&issued).page(&[]).is_err());
        assert!(c.begin(&issued).page(&[rows[0]; MAX_PAGE + 1]).is_err());
        assert!(c.begin(&issued).page(&rows[1..]).is_err());
        assert!(c.begin(&issued).page(&[rows[0], rows[0]]).is_err());
        assert!(c.begin(&issued).page(&[rows[0], rows[2]]).is_err());
        let mut bad = rows;
        bad[2].who = A;
        assert!(c.begin(&issued).page(&bad).is_err());
        let short = c.begin(&issued).page(&rows[..2]).unwrap();
        assert!(short.finish().is_err());
        let full = c.begin(&issued).page(&rows).unwrap();
        assert!(full.page(&rows[..1]).is_err());
        // Even a synthetic issuer committing only to the first two cannot
        // override the exact issued domain of the independently opened state.
        let partial = test_issue(&c.d, &c.selected, CLOSE, &c.columns, &rows[..2]).unwrap();
        assert!(c.begin(&partial).page(&rows[..2]).unwrap().finish().is_err());
    }

    #[test]
    fn every_verdict_needs_all_slots_and_the_same_disqualifying_facts() {
        let c = Case::new();
        let issued = c.issue();
        for i in 0..3 {
            let mut bad = c.rows();
            bad[i].answers = &c.answers[i][..3];
            assert!(c.begin(&issued).page(&bad).is_err());
            let mut bad = c.rows();
            bad[i].excluded ^= 1;
            assert!(c.begin(&issued).page(&bad).is_err());
            for col in 0..4 {
                let mut answers = c.answers[i];
                answers[col].disqualifies = 2;
                let mut bad = c.rows();
                bad[i].answers = &answers;
                assert!(c.begin(&issued).page(&bad).is_err());
                answers[col] = c.answers[i][col];
                answers[col].source = [70; 32];
                let mut bad = c.rows();
                bad[i].answers = &answers;
                assert!(c.begin(&issued).page(&bad).is_err());
            }
        }
        // A substitution leaving the binary verdict unchanged must still fail.
        let mut changed = c.rows();
        let different = test_answers([1, 0, 0, 0]);
        changed[1].answers = &different;
        assert!(c.begin(&issued).page(&changed).unwrap().finish().is_err());
        let second = test_issue(&c.d, &c.selected, CLOSE, &c.columns, &changed).unwrap();
        assert_eq!(issued.conflicts, second.conflicts);
        assert_ne!(issued.commitment(), second.commitment());
    }

    #[test]
    fn root_count_marker_and_principal_must_each_be_proved() {
        let mut c = Case::new();
        let mut issued = c.issue();
        issued.conflicts = [75; 32];
        assert!(c.begin(&issued).page(&c.rows()).unwrap().finish().is_err());
        issued = c.issue();
        issued.matrix = [76; 32];
        assert!(c.begin(&issued).page(&c.rows()).unwrap().finish().is_err());
        let vote = digest(&c.d).unwrap();
        c.selected.delete(&voted(&vote, &B)).unwrap();
        issued = c.issue();
        assert!(c.begin(&issued).page(&c.rows()).unwrap().finish().is_err());
        let mut c = Case::new();
        c.selected.delete(&keys::principal(&C)).unwrap();
        issued = c.issue();
        assert!(c.begin(&issued).page(&c.rows()).is_err());
    }

    #[test]
    fn neither_map_direction_can_be_missing_for_an_excluded_identity() {
        let kind = numbers::kind::PRINCIPAL;
        for key in [keys::id_to_number(kind, &ZERO32, &C), keys::number_to_id(kind, &ZERO32, 3)] {
            let mut c = Case::new();
            c.selected.delete(&key).unwrap();
            // Reseal the *changed* state so this exercises the number lookup,
            // rather than the independent state-root mismatch at begin.
            let issued = c.issue();
            assert!(c.begin(&issued).page(&c.rows()).is_err());
        }
    }

    #[test]
    fn no_omitted_predicate_even_with_a_new_synthetic_statement() {
        let c = Case::new();
        let vote = digest(&c.d).unwrap();
        let counts = Ledger::on(&c.selected, &c.d, &vote).unwrap().counts();
        let admits = |columns: &[Column]| scope([91; 32], CLOSE, vote, &c.selected, counts, columns).is_ok();
        assert!(admits(&c.columns));
        for class in [AFFECTED, ROLE, CURRENT, OWED] {
            let mut cols = c.columns;
            let i = usize::from(class - 1);
            if i == 0 {
                cols[0].class = ROLE;
            } else {
                cols[i].class = class - 1;
            }
            assert!(!admits(&cols));
        }
        let mut dupe = c.columns.to_vec();
        dupe.insert(1, dupe[0]);
        assert!(!admits(&dupe));
        let mut unknown = c.columns.to_vec();
        unknown.push(Column { class: 5, ..c.columns[3] });
        assert!(!admits(&unknown));
        // A newly declared fifth predicate is valid only with complete
        // answers for that slot and an independently matching statement.
        let mut extra = c.columns.to_vec();
        extra.push(Column { slot: [85; 32], ..c.columns[3] });
        assert!(admits(&extra));
        assert!(test_issue(&c.d, &c.selected, CLOSE, &extra, &c.rows()).is_err());
    }

    #[test]
    fn fixture_is_deterministic_and_never_fills_missing_answers() {
        let c = Case::new();
        let exact = [(A, false), (B, true), (C, false)];
        let run = |input: &[(B32, bool)]| fixture(&c.d, &c.selected, CLOSE, input);
        let a = run(&exact).unwrap();
        assert_eq!(a.commitment(), run(&exact).unwrap().commitment());
        assert!(run(&exact[..2]).is_err());
        assert!(run(&[exact[1], exact[0], exact[2]]).is_err());
        assert!(run(&[exact[0], exact[0], exact[2]]).is_err());
    }
}

#[cfg(test)]
pub(in super::super) mod sources;
