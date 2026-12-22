//! What the blind gate and the report's provenance rule out at compile
//! time (`compare::blind`, "What does not compile"): each program in
//! `tests/ui/` must fail to compile with exactly the errors in its
//! `.stderr` file, on the toolchain `rust-toolchain.toml` pins. A program
//! that compiles, or fails for another reason, fails this test.
//!
//! To refresh the expected errors after a toolchain update, run
//! `TRYBUILD=overwrite cargo test -p compare --test compile_fail` and
//! review the diff.

#[test]
fn the_gate_cannot_be_compiled_around() {
    let t = trybuild::TestCases::new();
    t.compile_fail("tests/ui/*.rs");
}
