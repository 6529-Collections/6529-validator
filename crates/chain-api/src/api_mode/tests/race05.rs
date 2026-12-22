// Test-only sibling included by mixed05.rs in a detached projection.
#[test]
fn mixed05_snapshot_changes_in_flight() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let req = json!({"opType":0x0701u16,"opVersion":1,"principal":h32(&OWNER),"signer":h(&DIRECT),
        "body":{"matter":1,"targetKind":1,"target":h32(&[0xb1;32]),
          "category":h32(&chain_tx::ids::category_id("Art")),"categoryName":"Art","value":1,"priorVersion":0}});
    for advance in [false, true] {
        let hub = Hub::local();
        hub.set_views(view(0, [9; 32], 1));
        let baseline = post(&hub, "/v1/draft", &req);
        assert_eq!(baseline.status, 200);
        let moved = Arc::new(AtomicUsize::new(0));
        let observed = moved.clone();
        let weak = Arc::downgrade(&hub);
        hub.set_driver(Driver {
            relay: Arc::new(|_, _| panic!("draft must not relay")),
            holds: Arc::new(|_, _| panic!("draft must not submit")),
            read: Arc::new(move || {
                assert_eq!(observed.fetch_add(1, Ordering::SeqCst), 0);
                let mut next = view(0, [0x39; 32], 2);
                if advance {
                    next.head.at.height = 10;
                    next.head.at.slot = 10;
                    next.head.at.time_ms = next.schedule.slot_start_ms(10).unwrap();
                    next.made_ms = next.head.at.time_ms;
                }
                weak.upgrade().unwrap().set_views(next);
                None
            }),
        });
        if EXPECT_MIXED {
            let (batch, ce) = draft_input(&parts(false, 0, false));
            quoted(&hub, &batch, &ce, BASE4, CLIENT4, 1);
            assert_eq!(moved.load(Ordering::SeqCst), 0);
        }
        // Same source snapshot as the baseline. The read driver installs
        // another branch before returning, without threads or a sleep.
        let reply = post(&hub, "/v1/draft", &req);
        assert_eq!(moved.load(Ordering::SeqCst), 1);
        let latest = hub.views().unwrap();
        assert_eq!(latest.head.at.root, [0x39; 32]);
        assert_eq!(latest.head.at.height, if advance { 10 } else { 9 });
        assert_eq!(reply.status, 200);
        assert_eq!(reply.json()["data"]["readAt"], 9);
        assert_eq!(reply.json()["read"]["root"], h32(&[9; 32]));
        assert_eq!(reply.json()["read"], baseline.json()["read"]);
        assert_eq!(reply.headers, baseline.headers);
    }
}
