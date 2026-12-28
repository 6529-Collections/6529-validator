//! Same synthetic chain as the block test, imported through the node's
//! engine and its file store. The test chooses the finalization points.
//! It makes no assumption about votes on an actual network.
use super::*;

#[derive(Debug, Clone, Copy)]
enum Scenario {
    Auction,
    Series(market_clock::story::series::Case),
    Market,
    Work,
    Services,
    Register,
    Draw,
    Crossing,
    Delivery,
}

fn anchor(s: &Schedule, story: Scenario) -> chain_block::anchor::Anchor {
    match story {
        Scenario::Auction => market_clock::starting(s).0,
        Scenario::Series(case) => (case.anchor)(s),
        Scenario::Market | Scenario::Delivery => market_clock::story::accounts(s),
        Scenario::Work => market_clock::story::works::accounts(s),
        Scenario::Services => market_clock::story::services::accounts(s),
        Scenario::Register => market_clock::story::retirement::accounts(s),
        Scenario::Draw => market_clock::story::draws::accounts(s),
        Scenario::Crossing => market_clock::story::crossing::accounts(s),
    }
}
fn cold(dir: &Path, s: &Schedule, base: B32, tail: &[NewBlock], story: Scenario) -> Node {
    let store = DiskStore::open(dir).unwrap();
    let anchor = anchor(s, story);
    let mut days = GivenDays::new();
    // Only the first open is given the synthetic voting days. From the
    // activation boundary onward each restart must recover them from disk.
    let voters = match story {
        Scenario::Delivery => Some(market_clock::story::delivery::voter_lists as fn() -> _),
        Scenario::Series(case) => case.votes,
        _ => None,
    };
    if let Some(voters) = voters.filter(|_| base == anchor.root && tail.is_empty()) {
        use chain_node::engine::daily::OwnDay;
        let mut builder = Chain::new(s.clone());
        for row in s.entries() {
            let day = (row.activation_time_ms / 86_400_000) as u32;
            let lists = voters();
            let item = chain_block::testing::tdh_day_with(&mut builder, day, lists.clone());
            days.give(day, OwnDay { item, lists });
        }
    }
    let (node, opened) = Node::open(store, &anchor, s.clone(), Arc::new(Keyed), Arc::new(days), 0).unwrap();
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
fn signed_auction_and_expiry_survive_disk_replay() {
    exercise(Scenario::Auction);
}

#[test]
fn from_creation_through_loan_settlement_survives_disk_replay() {
    exercise(Scenario::Market);
}

#[test]
fn work_authority_and_spent_approval_survive_disk_replay() {
    exercise(Scenario::Work);
}

#[test]
fn paid_request_panels_and_fault_survive_disk_replay() {
    exercise(Scenario::Services);
}
#[test]
fn a_register_notice_keeps_its_deadline_through_disk_replay() {
    exercise(Scenario::Register);
}
#[test]
fn both_commit_rounds_and_the_move_survive_disk_replay() {
    exercise(Scenario::Draw);
}
#[test]
fn numbered_export_return_and_expiry_survive_disk_replay() {
    exercise(Scenario::Crossing);
}
#[test]
fn funded_delivery_claim_and_both_refunds_survive_disk_replay() {
    exercise(Scenario::Delivery);
}
fn exercise(story: Scenario) {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR"));
    fs::create_dir_all(root).unwrap();
    let dir = root.join(format!("auction-{story:?}-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let s = match story {
        Scenario::Crossing => market_clock::story::crossing::route(),
        Scenario::Delivery => market_clock::story::delivery::route(),
        Scenario::Series(case) => (case.calendar)(),
        _ => market_clock::calendar(),
    };
    let cut = s.entries().last().unwrap().activation_slot;
    let old = Schedule::action_clock(s.entries()[..s.entries().len() - 1].to_vec());
    assert!(old.check().is_empty());
    let mut base = anchor(&old, story).root;
    assert_eq!(anchor(&s, story).root, base);
    let mut node = Some(cold(&dir, &old, base, &[], story));
    let mut tail = Vec::new();
    let mut count = 0;
    let mut reopened = 0;
    // Try both unfinalized and finalized restarts around each change.
    let (volatile, durable): (&[u64], &[u64]) = match story {
        Scenario::Series(case) => (case.volatile, case.durable),
        Scenario::Auction => (&[1, 25, 46, 2640], &[26, 2880]),
        Scenario::Market => (&[12, 18, 61, 97, 5886, 5898, 5901, 5903], &[19, 65, 119, 5888, 5899, 5902, 5905]),
        // Draft signatures, pledged funds, recovery, votes and the acts
        // they permit. Restart on both sides of the account and role delays.
        Scenario::Work => (
            &[6, 11, 23, 36, 48, 78, 89, 2986, 2999, 5903, 5916, 5925, 8808, 8811, 8828, 8848, 8871, 8886],
            &[9, 12, 24, 52, 80, 2989, 5879, 5904, 5918, 8800, 8809, 8814, 8829, 8859, 8877, 8887],
        ),
        // Registration, unit custody, consumption, return and expiry.
        Scenario::Crossing => (&[1, 3, 5, 10, 12, 44, 46, 2924, 2926], &[2, 4, 6, 11, 13, 45, 47, 2925, 2927]),
        // Ballot, register proof, exports and escrow, signer's pending
        // transfer and claim, delayed settlement and both expiry buckets.
        Scenario::Delivery => (
            &[5, 26, 2883, 2885, 2888, 2896, 2902, 5794, 5798, 5800, 25956, 31679, 31683, 92194, 95039],
            &[6, 27, 2884, 2886, 2895, 2903, 5795, 5799, 5801, 25958, 31680, 31684, 31685, 95040],
        ),
        // Commit, refusal, change of round and final consumption.
        Scenario::Draw => (&[3, 7, 36, 38, 67, 188], &[4, 8, 37, 39, 189]),
        // Each vote, original notice, cancellation and new deadline.
        Scenario::Register => (&[1, 8, 10, 19, 29, 40, 20169, 20201], &[2, 9, 20, 30, 41, 20200, 20202]),
        // Request, panel enrollment, test result, complaint, response,
        // next verdict, retirement and bond penalty.
        Scenario::Services => {
            (&[1, 37, 40, 64, 14441, 14444, 14464, 28842, 28847], &[2, 38, 41, 65, 14442, 14445, 28844, 28848])
        }
    };
    let mut visit = |chain: &Chain, bytes: &[u8]| {
        let slot = chain.slot;
        let b = Step { slot, root: chain.root, bytes: bytes.to_vec(), state: chain.state.copy_full() };
        let mut n = node.take().unwrap();
        tail.extend(accept(&mut n, &b, slot, &[b.root]));
        check_head(&mut n, &b);
        count += 1;
        if slot.checked_sub(cut).is_some_and(|n| volatile.contains(&n)) {
            drop(n);
            n = cold(&dir, &s, base, &tail, story);
            reopened += 1;
            check_head(&mut n, &b);
        }
        let restart = slot == cut - 1 || slot.checked_sub(cut).is_some_and(|n| durable.contains(&n));
        if tail.len() >= 48 || restart {
            let roots: Vec<_> = tail.drain(..).map(|f| f.root).collect();
            assert_eq!(n.finalize(&b.root).unwrap().finalized, roots);
            base = b.root;
            check_base(&n, &b);
            if restart {
                drop(n);
                n = cold(&dir, &s, base, &[], story);
                reopened += 1;
                check_base(&n, &b);
                check_head(&mut n, &b);
            }
        }
        node = Some(n);
    };
    let (label, expected) = match story {
        Scenario::Series(case) => {
            case.run(&mut visit);
            (case.name, case.blocks)
        }
        Scenario::Auction => {
            market_clock::run(&mut visit);
            ("NODE", 248)
        }
        Scenario::Market => {
            market_clock::story::run(&mut visit);
            ("STORY_NODE", 342)
        }
        Scenario::Work => {
            market_clock::story::works::run(&mut visit);
            ("WORK_NODE", 513)
        }
        Scenario::Services => {
            market_clock::story::services::run(&mut visit);
            ("SERVICE_NODE", 412)
        }
        Scenario::Register => {
            market_clock::story::retirement::run(&mut visit);
            ("REGISTER_NODE", 511)
        }
        Scenario::Crossing => {
            market_clock::story::crossing::run(&mut visit);
            ("CROSS_NODE", 425)
        }
        Scenario::Delivery => {
            market_clock::story::delivery::run(&mut visit);
            ("DELIVERY_NODE", 983)
        }
        Scenario::Draw => {
            market_clock::story::draws::run(&mut visit);
            ("DRAW_NODE", 247)
        }
    };
    assert_eq!((count, reopened), (expected, volatile.len() + durable.len() + 1));
    assert!(tail.is_empty());
    if matches!(story, Scenario::Series(_)) {
        println!("SERIES_NODE|{label}|{count}|{reopened}|{}", chain_tx::hash::hex(&base));
    } else {
        println!("{label}|{count}|{reopened}|{}", chain_tx::hash::hex(&base));
    }
    drop(node.take());
    let actual = dir.canonicalize().unwrap();
    assert_eq!(actual.parent(), Some(root.canonicalize().unwrap().as_path()));
    assert_eq!(actual.file_name(), dir.file_name());
    fs::remove_dir_all(actual).unwrap();
}

#[test]
fn lanes_history() {
    exercise(Scenario::Series(market_clock::story::series::lanes::CASE));
}

#[test]
fn profile_history() {
    exercise(Scenario::Series(market_clock::story::series::profile::CASE));
}

#[test]
fn access_history() {
    exercise(Scenario::Series(market_clock::story::series::access::CASE));
}

#[test]
fn money_history() {
    exercise(Scenario::Series(market_clock::story::series::payments::CASE));
}

#[test]
fn external_history() {
    exercise(Scenario::Series(market_clock::story::series::external::CASE));
}

#[test]
fn public_wave_history() {
    exercise(Scenario::Series(market_clock::story::series::public_wave::CASE));
}

#[test]
fn legacy_history() {
    exercise(Scenario::Series(market_clock::story::series::legacy::CASE));
}

#[test]
fn legacy_pooled_history() {
    exercise(Scenario::Series(market_clock::story::series::legacy::pooled::CASE));
}

#[test]
fn legacy_gated_history() {
    exercise(Scenario::Series(market_clock::story::series::legacy::gated::CASE));
}

#[test]
fn escrow_history() {
    exercise(Scenario::Series(market_clock::story::series::escrow::CASE));
}

#[test]
fn decisions_history() {
    exercise(Scenario::Series(market_clock::story::series::decisions::CASE));
}

#[test]
fn standing_history() {
    exercise(Scenario::Series(market_clock::story::series::standing::CASE));
}

#[test]
fn private_wave_history() {
    exercise(Scenario::Series(market_clock::story::series::private_wave::CASE));
}

#[test]
fn audit_history() {
    exercise(Scenario::Series(market_clock::story::series::audit::CASE));
}

#[test]
fn model_audit_history() {
    exercise(Scenario::Series(market_clock::story::series::audit::listing::CASE));
}

#[test]
fn pools_history() {
    exercise(Scenario::Series(market_clock::story::series::pools::CASE));
}

#[test]
fn token_lines_history() {
    exercise(Scenario::Series(market_clock::story::series::external::TOKENS));
}

#[test]
fn inference_history() {
    exercise(Scenario::Series(market_clock::story::series::inference::CASE));
}

#[test]
fn council_history() {
    exercise(Scenario::Series(market_clock::story::series::council::CASE));
}

#[test]
fn policies_history() {
    exercise(Scenario::Series(market_clock::story::series::policies::CASE));
}

#[test]
fn council_history_routes() {
    exercise(Scenario::Series(market_clock::story::series::council::ROUTES));
}

#[test]
fn council_history_successor() {
    exercise(Scenario::Series(market_clock::story::series::council::SUCCESSOR));
}

#[test]
fn charters_history() {
    exercise(Scenario::Series(market_clock::story::series::charters::CASE));
}

#[test]
fn offices_history() {
    exercise(Scenario::Series(market_clock::story::series::offices::CASE));
}

#[test]
fn approvals_history() {
    exercise(Scenario::Series(market_clock::story::series::approvals::CASE));
}

#[test]
fn creation_fee_history() {
    exercise(Scenario::Series(market_clock::story::series::legacy::fees::CASE));
}

#[test]
fn audit_expiry() {
    exercise(Scenario::Series(market_clock::story::series::audit::EXPIRY));
}

#[test]
fn listed_audit_expiry() {
    exercise(Scenario::Series(market_clock::story::series::audit::LISTED));
}

#[test]
fn volunteers_history() {
    exercise(Scenario::Series(market_clock::story::series::volunteers::CASE));
}

#[test]
fn catalogue_history() {
    exercise(Scenario::Series(market_clock::story::series::catalogue::CASE));
}

#[test]
fn composing_history() {
    exercise(Scenario::Series(market_clock::story::series::composing::CASE));
}

#[test]
fn resale_history() {
    exercise(Scenario::Series(market_clock::story::series::resale::CASE));
}

#[test]
fn bound_rights_history() {
    exercise(Scenario::Series(market_clock::story::series::bound_rights::CASE));
}

#[test]
fn creation_history() {
    exercise(Scenario::Series(market_clock::story::series::creation::CASE));
}

#[test]
fn custody_history() {
    exercise(Scenario::Series(market_clock::story::series::custody::CASE));
}
