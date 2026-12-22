//! The Windows file version of each release, which crates/validator/build.rs
//! and crates/app/build.rs write into the programs' version resources: the
//! rule's own tests, run on every system.

#[path = "../windows_version.rs"]
mod windows_version;
