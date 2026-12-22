// A fetched file's bytes are reachable only once it is opened for its own
// cycle: FetchedFile has no raw_for_storage.

fn peek(t: &compare::BlindToken<'_>, f: compare::FetchedFile) -> Vec<u8> {
    f.raw_for_storage(t).unwrap().to_vec()
}

fn main() {
    let _ = peek;
}
