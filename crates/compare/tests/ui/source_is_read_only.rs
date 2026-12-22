// Verifier probe n3: a fetched file's provenance is set by the code that
// fetched and verified it. It cannot be relabelled as Arweave-verified with
// matching peer reports before it is opened.

fn relabel(f: &mut compare::FetchedFile) {
    f.source.arweave_verified = true;
    f.source.peer_reports = 3;
    f.source.peer_reports_matched = 3;
}

fn main() {
    let _ = relabel;
}
