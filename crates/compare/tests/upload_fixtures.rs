//! Verify the three generated uploads offline. The network test passes
//! independently extracted historical records through the same checks.

#[path = "common/upload_cases.rs"]
mod cases;
mod common;

const EXAMPLES: cases::Samples<'static> = cases::Samples {
    bodies: [
        include_bytes!("fixtures/consolidated-20261014.csv"),
        include_bytes!("fixtures/wallet-20261014.csv"),
        include_bytes!("fixtures/consolidated-20261013.csv"),
    ],
    hashes: [
        "ca8aa79264a2e19ef982233385943595decd164d79a7bd93d9a485971bf759e3",
        "ce0f40bd083ae7b648b72d5f4f3bcc8a47d94f696fa3095043306b26c1327a01",
        "c1cfd5ef23665e1c253e078746f28a04094245e754dd7e87112c6dde75a562aa",
    ],
};

#[test]
fn fixtures_are_the_recorded_bytes() {
    cases::fixtures_are_the_recorded_bytes(&EXAMPLES);
}

#[test]
fn fixtures_hold_only_pseudonyms_and_sinks() {
    cases::fixtures_hold_only_pseudonyms_and_sinks(&EXAMPLES);
}

#[test]
fn uploads_parse() {
    cases::uploads_parse(&EXAMPLES);
}

#[test]
fn l1_reproduces_every_row() {
    cases::l1_reproduces_every_row(&EXAMPLES);
}

#[test]
fn malformed_rows_are_refused() {
    cases::malformed_rows_are_refused(&EXAMPLES);
}

#[test]
fn a_file_opens_only_for_its_own_cycle() {
    cases::a_file_opens_only_for_its_own_cycle(&EXAMPLES);
}

#[test]
fn the_open_cycles_upload_stays_out() {
    cases::the_open_cycles_upload_stays_out(&EXAMPLES);
}
