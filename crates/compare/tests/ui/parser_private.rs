// The upload parsers are not public: a live file is parsed only through
// FetchedFile::open, under a BlindToken.

fn main() {
    let _ = compare::upload::parse_upload(b"");
}
