//! Restart and branch selection over a completed, late, ordinary COUNT.
//! These synthetic headers and grants exercise the authenticated archive
//! readers. They supply no signature, mandate or permission to pay.
use super::super::super::super::super::super::tests::ordinary_pages::accepted_payment;
use super::super::tests::{archive::step, committee};
use super::*;
use crate::{
    consensus::ffg::{ChainCheckpoint, Finality},
    fees::TermIndex,
    handlers::standing::follow::retained::Archive,
};
use chain_state::{Diff, StateCommitment, StateScan, StateView};
use chain_tx::{
    block::SignedBlockHeader,
    ids::NETWORK_ID_CHAIN_1 as NET,
    schedule::{decode_schedule_file, Schedule},
};
use successor::Finding;

struct BlockAt {
    state: State,
    header: SignedBlockHeader,
    fields: StateCommitment,
}

struct Branch {
    blocks: Vec<BlockAt>,
    keys: Vec<Vec<u8>>,
    opening: (Opening, B32),
}

// Only synthetic test states. Bound the fixture explicitly, including
// when a future change adds a new ledger record.
fn changes(a: &State, b: &State) -> Diff {
    let mut out = Diff::new();
    for state in [a, b] {
        let rows = state.range(&[], None, 512).unwrap();
        assert!(rows.len() < 512);
        for (key, _) in rows {
            let v = b.get(&key).unwrap();
            if a.get(&key).unwrap() != v {
                out.insert(key, v);
            }
        }
    }
    out
}

fn create_grant(state: &mut State, c: &Committee, grant: &Capability, tk: &ChampionTermKey) {
    let key = SessionKey {
        key_type: 2,
        status: SessionKey::ACTIVE,
        public_key: c.group_key.to_vec(),
        grant_id: c.grant_id,
        added_height: grant.created_height,
        ..Default::default()
    };
    typed::put(state, &keys::session_key(&c.champion, &c.key_id), &key).unwrap();
    typed::put(state, &keys::capability(&c.grant_id), grant).unwrap();
    typed::put(state, &keys::champion_term_key(&c.champion, c.term), tk).unwrap();
}

fn successor_term(state: &mut State, release: u64, term: u32, installed: u64) -> Committee {
    let start = clock::term_start(release, term).unwrap();
    let (mut c, mut g, mut tk) = committee(start);
    let n = u8::try_from(term).unwrap();
    c.term = term;
    c.revision = term + 1;
    c.at.height = installed;
    c.source[0] = n;
    c.group_key[0] = n;
    c.key_id = chain_tx::ids::key_id(2, &c.group_key);
    c.grant_id[0] = n;
    c.transcript[0] = n;
    c.commitments[0] = n;
    c.bill.term = c.term;
    c.bill.revision = c.revision;
    c.bill.subject = c.source;
    tk.key_id = c.key_id;
    tk.grant_id = c.grant_id;
    g.created_height = installed - 1;
    g.grantee = c.key_id;
    create_grant(state, &c, &g, &tk);
    c
}

impl Branch {
    fn append(&mut self, schedule: &Schedule, slot: u64, s: &State, fork: u8) {
        let parent = self.blocks.last().map_or([7; 32], |b| b.header.block_root());
        let height = 100 + u64::try_from(self.blocks.len()).unwrap();
        let (mut header, fields) = step(schedule, s, slot, height, parent);
        if height == 104 {
            header.proposer_key_id = [fork; 32];
        }
        self.blocks.push(BlockAt { state: s.fork(), header, fields });
    }

    fn make(
        schedule: &Schedule,
        at: u64,
        d: &Domain,
        pages: &[State; 5],
        expected: Expected,
        fork: u8,
        revoke: bool,
    ) -> Self {
        let release = schedule.slot_start_ms(at - 1).unwrap();
        let installed = schedule.slot_start_ms(at).unwrap();
        let width = schedule.slot_start_ms(at + 1).unwrap() - installed;
        let period = clock::CHAMPION_TERM_MS / width;
        assert_eq!(period * width, clock::CHAMPION_TERM_MS);
        let (c, mut g, tk) = committee(release);
        let who = c.champion;
        assert_eq!(d.binding.champion, who);
        g.expires_at = d.binding.closes + 6 * width;
        let Window { row, assignment, .. } = window(&c, release, installed, &g, &tk).unwrap();
        let opening = Opening {
            offer: Offer {
                network: NET,
                champion: who,
                revision: d.binding.version,
                policy: d.policy,
                vote: expected.vote,
                winner: d.ranked[1],
                asset: schedule.rules_at(at).unwrap().currency_asset,
                payment: Payment { recipient: [7; 32], amount: 7, mandate: 0 },
            },
            original: row,
            deadline: d.binding.expires - width,
            envelope_expires: d.binding.expires,
            limits: Limits { per_act: 7, per_day: 10, total_out: 29, max_fee: 18, bytes: 3, work: 4 },
        };
        let mut b = Self {
            blocks: Vec::new(),
            opening: (opening, assignment),
            keys: vec![
                keys::champion_release(&who),
                keys::principal(&who),
                governance::Freeze::key(&who),
                keys::session_key(&who, &c.key_id),
                keys::capability(&c.grant_id),
                keys::finality(),
            ],
        };
        let mut s = pages[0].fork();
        typed::put(
            &mut s,
            &keys::principal(&who),
            &typed::Principal {
                kind: typed::Principal::PERSON,
                status: typed::Principal::ACTIVE,
                flags: chain_tx::champions::PRINCIPAL_CHAMPION,
                ..Default::default()
            },
        )
        .unwrap();
        typed::put(&mut s, &keys::champion_release(&who), &ChampionRelease { slot: at - 1, time_ms: release }).unwrap();
        typed::put(
            &mut s,
            &keys::finality(),
            &Finality {
                finalized: ChainCheckpoint { epoch: schedule.epoch(at - 1).unwrap(), root: [9; 32] },
                ..Default::default()
            },
        )
        .unwrap();
        create_grant(&mut s, &c, &g, &tk);
        b.append(schedule, at - 1, &s, fork);
        decisions::install_review_term(&mut s, &c).unwrap();
        b.append(schedule, at, &s, fork);
        s.apply(&changes(&pages[0], &pages[1])).unwrap();
        b.append(schedule, at + 2, &s, fork);
        s.apply(&changes(&pages[1], &pages[2])).unwrap();
        b.append(schedule, at + 3, &s, fork);
        if revoke {
            g.status = Capability::REVOKED;
            g.version += 1;
            typed::put(&mut s, &keys::capability(&c.grant_id), &g).unwrap();
            let k = keys::session_key(&who, &c.key_id);
            let mut session: SessionKey = typed::get(&s, &k).unwrap();
            session.status = SessionKey::REVOKED;
            session.revoked_height = 104;
            typed::put(&mut s, &k, &session).unwrap();
        }
        let two = successor_term(&mut s, release, 1, 105);
        b.append(schedule, at + 9, &s, fork);
        decisions::install_review_term(&mut s, &two).unwrap();
        let three = successor_term(&mut s, release, 2, 106);
        b.append(schedule, at + period, &s, fork);
        decisions::install_review_term(&mut s, &three).unwrap();
        b.append(schedule, at + period * 2, &s, fork);
        s.apply(&changes(&pages[2], &pages[3])).unwrap();
        b.append(schedule, at + period * 3 + 10, &s, fork);
        s.apply(&changes(&pages[3], &pages[4])).unwrap();
        b.append(schedule, at + period * 3 + 11, &s, fork);
        b
    }
    fn replay(&self, count: usize) -> TermIndex {
        let first = &self.blocks[0];
        let mut idx = TermIndex::start(&first.header, &first.fields, &first.state).unwrap();
        for edge in self.blocks[..count].windows(2) {
            push(&mut idx, &edge[0], &edge[1]).unwrap();
        }
        idx
    }

    fn inspect(
        &self,
        schedule: &Schedule,
        at: u64,
        cx: &Cx<'_>,
        d: &Domain,
        expected: Expected,
        idx: Option<&TermIndex>,
    ) -> Result<(Watermark, Finding), Fail> {
        let mut archive = Archive::new(schedule).unwrap();
        let mut tip = None;
        for b in &self.blocks {
            tip = Some(archive.append(&b.header, &b.fields).unwrap());
            for key in &self.keys {
                let proof = Archive::witness(&b.header, &b.fields, &b.state, key).unwrap();
                archive.retain(proof).unwrap();
            }
        }
        let tip = tip.unwrap();
        let view = archive.view(tip).unwrap();
        let view = match idx {
            Some(index) => view.with_terms(index),
            None => view,
        };
        let state = &self.blocks.last().unwrap().state;
        let timeline = Timeline::open(&view, tip, state, cx.block.time_ms, at, &[]).unwrap();
        assert_eq!(tip.height + 1, cx.block.height);
        let roots = state.roots();
        let source =
            grant::Source { state, cx, timeline: &timeline, champion: d.binding.champion, prefix: tip.root, index: 1 };
        let (survey, mark) = project(source, d, expected, self.opening)?;
        let (_, _, finding) = survey.preview(state, cx, d, mark)?;
        assert_eq!(roots, state.roots());
        Ok((mark, finding))
    }
}

fn push(idx: &mut TermIndex, a: &BlockAt, b: &BlockAt) -> Result<(), crate::ExecError> {
    let delta = a.state.prepare(changes(&a.state, &b.state)).unwrap();
    assert_eq!(delta.roots(), b.state.roots());
    idx.push(&b.header, &b.fields, &a.state, &b.state, &delta)
}

fn run(revoke: bool) {
    let mut entries = decode_schedule_file(include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../chain-node/release/schedule.bin"
    )))
    .unwrap();
    entries.retain(|e| e.rule_version <= 19);
    let at = entries.iter().find(|e| e.rule_version == 19).unwrap().activation_slot;
    let schedule = Schedule::new(entries, NET);
    let opens = schedule.slot_start_ms(at + 2).unwrap();
    let width = schedule.slot_start_ms(at + 3).unwrap() - opens;
    let first = 3 * (clock::CHAMPION_TERM_MS / width) + 8;
    accepted_payment([40; 32], opens, first, |cx, d, expected, pages| {
        let b = Branch::make(&schedule, at, d, &pages, expected, 1, revoke);
        let tip = &b.blocks[8];
        let a = b.replay(9);
        let (mark, result) = b.inspect(&schedule, at, cx, d, expected, Some(&a))?;
        let Finding::Lapsed(pick) = result else { panic!("late tally cannot authorize a new payment") };
        assert_eq!(pick.row.ordinal, if revoke { 2 } else { 1 });
        assert!(cx.block.time_ms >= pick.until && pick.until <= b.opening.0.deadline);
        let cold = b.replay(9);
        let again = b.inspect(&schedule, at, cx, d, expected, Some(&cold))?;
        assert!(again == (mark, result));
        assert!(b.inspect(&schedule, at, cx, d, expected, None).is_err());
        let halfway = b.replay(8);
        assert!(b.inspect(&schedule, at, cx, d, expected, Some(&halfway)).is_err());
        let mut stale = expected;
        stale.prior[0] ^= 1;
        assert!(b.inspect(&schedule, at, cx, d, stale, Some(&a)).is_err());
        let mut incomplete = expected;
        incomplete.index -= 1;
        assert!(b.inspect(&schedule, at, cx, d, incomplete, Some(&a)).is_err());
        // An alternate proposer at close produces a different ancestry
        // but byte-identical ledger state. A prefix cannot cross that fork.
        let sibling = Branch::make(&schedule, at, d, &pages, expected, 2, revoke);
        assert_eq!(tip.state.roots(), sibling.blocks[8].state.roots());
        assert_ne!(tip.header.block_root(), sibling.blocks[8].header.block_root());
        assert!(sibling.inspect(&schedule, at, cx, d, expected, Some(&a)).is_err());
        let mut branch = b.replay(4);
        let mut stale_branch = branch.clone();
        assert!(push(&mut stale_branch, &b.blocks[3], &b.blocks[5]).is_err());
        for edge in sibling.blocks[3..].windows(2) {
            push(&mut branch, &edge[0], &edge[1]).unwrap();
        }
        let (other, selection) = sibling.inspect(&schedule, at, cx, d, expected, Some(&branch))?;
        assert!(selection == result);
        assert_ne!(other.transcript, mark.transcript);
        assert!(b.inspect(&schedule, at, cx, d, expected, Some(&branch)).is_err());
        assert!(b.inspect(&schedule, at, cx, d, expected, Some(&a))? == (mark, result));
        Ok(())
    })
    .unwrap();
}

#[test]
fn restart_and_equal_state_fork_keep_the_original_lapsed_assignment() {
    run(false);
}

#[test]
fn revocation_at_close_selects_only_the_first_eligible_successor_on_late_count() {
    run(true);
}
