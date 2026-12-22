// A LiveSource is made only by the crate's fetching code, so a report's
// sources cannot claim a check that never ran.

fn forge(d: compare::hash::FileDigest) -> compare::fetch::LiveSource {
    compare::fetch::LiveSource {
        what: compare::fetch::SourceKind::Unopened,
        arweave_id: None,
        served_by: "gateway".into(),
        digest: d,
        arweave_verified: true,
        peer_reports: 3,
        peer_reports_matched: 3,
        peer_conflicts: vec![],
    }
}

fn main() {
    let _ = forge;
}
