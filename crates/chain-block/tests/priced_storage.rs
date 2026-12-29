//! Signed storage requests, two independent readers, distinct segment draws.
#![cfg(feature = "test-chain")]
#[path = "common/priced.rs"]
mod priced;

#[test]
fn retained_files_pay_the_provider_once_and_refund_the_rest() {
    priced::run(|_, _| {});
}
