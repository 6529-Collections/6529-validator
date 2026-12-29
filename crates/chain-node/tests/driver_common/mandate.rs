//! Recover the mandate from disk under the first chain's rules and check
//! that the other clock still refuses it. The test chooses when to finalize.
use super::*;
use market_clock::story::mandate::{anchor, calendar, combined, run, CHANGE, OPEN};

fn reopen(dir: &Path, schedule: &Schedule, base: B32, tail: &[NewBlock]) -> Node {
    let store = DiskStore::open(dir).unwrap();
    let (node, opened) =
        Node::open(store, &anchor(schedule), schedule.clone(), Arc::new(Keyed), Arc::new(GivenDays::new()), 0).unwrap();
    assert!(opened.left.is_empty(), "{:?}", opened.left);
    assert!(opened.refused.is_empty(), "{:?}", opened.refused);
    assert_eq!(opened.blocks[0].root, base);
    assert_eq!(&opened.blocks[1..], tail);
    assert_eq!(node.tree().head(), base);
    assert_eq!(node.tree().len(), tail.len());
    assert!(node.pool().is_empty());
    node
}

#[test]
fn signed_mandate_history_survives_both_schedule_extensions() {
    exercise(true);
}

#[test]
fn combined_mandate_history_refused_after_restart() {
    exercise(false);
}

fn exercise(first_chain: bool) {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR"));
    fs::create_dir_all(root).unwrap();
    let dir = root.join(format!("mandate-history-{first_chain}-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();

    let all = if first_chain { calendar() } else { market_clock::calendar() };
    let through = |n| {
        let rows = all.entries()[..n].to_vec();
        let schedule = if first_chain { Schedule::new(rows, NETWORK_ID_CHAIN_1) } else { Schedule::action_clock(rows) };
        assert!(schedule.check().is_empty());
        assert_eq!(anchor(&schedule).root, anchor(&all).root);
        schedule
    };
    let mut schedule = through(if first_chain { 18 } else { 19 });
    let mut base = anchor(&schedule).root;
    let mut node = Some(reopen(&dir, &schedule, base, &[]));
    let mut tail = vec![];
    let (mut count, mut volatile, mut durable) = (0, 0, 0);
    let visit = |chain: &Chain, bytes: &[u8]| {
        let slot = chain.slot;
        let b = Step { slot, root: chain.root, bytes: bytes.to_vec(), state: chain.state.copy_full() };
        let mut n = node.take().unwrap();
        tail.extend(accept(&mut n, &b, slot, &[b.root]));
        check_head(&mut n, &b);
        count += 1;

        // Load each block with a user transaction before finalizing it.
        // Replay the charged refusals and compare every state entry.
        let signed = if first_chain {
            (OPEN - 2..=OPEN + 5).contains(&slot) || (CHANGE - 1..=CHANGE + 3).contains(&slot)
        } else {
            (CHANGE - 2..=CHANGE + 1).contains(&slot)
        };
        if signed {
            drop(n);
            n = reopen(&dir, &schedule, base, &tail);
            volatile += 1;
            check_head(&mut n, &b);
        }

        // Install the next schedule only after making its predecessor durable.
        let restart = if first_chain {
            [OPEN - 1, OPEN + 3, OPEN + 5, CHANGE - 1, CHANGE, CHANGE + 2, CHANGE + 3].contains(&slot)
        } else {
            [CHANGE - 1, CHANGE + 1].contains(&slot)
        };
        if tail.len() >= 48 || restart {
            let roots: Vec<_> = tail.drain(..).map(|f| f.root).collect();
            assert_eq!(n.finalize(&b.root).unwrap().finalized, roots);
            base = b.root;
            check_base(&n, &b);
            if restart {
                drop(n);
                if slot == OPEN - 1 {
                    schedule = through(19);
                } else if slot == CHANGE - 1 {
                    schedule = through(20);
                }
                n = reopen(&dir, &schedule, base, &[]);
                durable += 1;
                check_base(&n, &b);
                check_head(&mut n, &b);
            }
        }
        node = Some(n);
    };
    if first_chain {
        run(visit);
        assert_eq!((count, volatile, durable), (241, 13, 7));
        println!("FIRST_MANDATE_NODE|{count}|{volatile}|{durable}|{}", chain_tx::hash::hex(&base));
    } else {
        let refused = combined(visit);
        assert_eq!((count, volatile, durable), (232, 4, 2));
        let n = node.as_mut().unwrap();
        let b = Step {
            slot: CHANGE + 2,
            root: refused.root(),
            bytes: refused.block.encode(),
            state: n.tree().head_state().copy_full(),
        };
        // A well-formed copy is forwarded before the transaction is judged.
        let out = deliver(n, &b, b.slot, Gossip::Accept);
        let [Out::Invalid { root, why, from: 1 }] = out.as_slice() else { panic!("unexpected import: {out:?}") };
        assert_eq!(*root, b.root);
        let no_authority = chain_tx::codes::Reject::header(chain_tx::codes::KEY_NOT_BOUND, 2);
        assert_eq!(why.reject(), Some(no_authority));
        assert_eq!(n.not_valid(&b.root), Some(NotValid::Invalid(Some(no_authority))));
        assert!(!n.tree().holds(&b.root));
        assert_eq!(n.tree().head(), base);
        compare(n.store().finalized_state(), &b.state);
        compare(n.tree().head_state(), &b.state);
        println!("COMBINED_MANDATE_NODE|{count}|{volatile}|{durable}|{}", chain_tx::hash::hex(&base));
    }
    assert!(tail.is_empty());
    drop(node.take());

    let actual = dir.canonicalize().unwrap();
    assert_eq!(actual.parent(), Some(root.canonicalize().unwrap().as_path()));
    assert_eq!(actual.file_name(), dir.file_name());
    fs::remove_dir_all(actual).unwrap();
}
