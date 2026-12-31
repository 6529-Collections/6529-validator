//! Check signed requests across an upgrade and cold replay.
#![cfg(feature = "test-chain")]

#[path = "common/market_clock.rs"]
mod clock;

#[test]
fn first_chain_mandate_history() {
    clock::story::mandate::run(|_, _| {});
}

#[test]
fn combined_mandate_history_stays_closed() {
    clock::story::mandate::combined(|_, _| {});
}

#[test]
fn signed_retirement() {
    clock::story::retirement::run(|_, _| {});
}

#[test]
fn signed_draws() {
    clock::story::draws::run(|_, _| {});
}
#[test]
fn signed_crossing() {
    clock::story::crossing::run(|_, _| {});
}
#[test]
fn signed_delivery() {
    clock::story::delivery::run(|_, _| {});
}
#[test]
fn signed_story() {
    clock::story::run(|_, _| {});
}

#[test]
fn signed_work_authority() {
    clock::story::works::run(|_, _| {});
}

#[test]
fn signed_services() {
    clock::story::services::run(|_, _| {});
}

#[test]
fn two_readers_follow_the_clock() {
    clock::run(|_, _| {});
}

#[test]
fn lanes_history() {
    clock::story::series::lanes::CASE.run(|_, _| {});
}

#[test]
fn profile_history() {
    clock::story::series::profile::CASE.run(|_, _| {});
}

#[test]
fn access_history() {
    clock::story::series::access::CASE.run(|_, _| {});
}

#[test]
fn money_history() {
    clock::story::series::payments::CASE.run(|_, _| {});
}

#[test]
fn external_history() {
    clock::story::series::external::CASE.run(|_, _| {});
}

#[test]
fn public_wave_history() {
    clock::story::series::public_wave::CASE.run(|_, _| {});
}

#[test]
fn legacy_history() {
    clock::story::series::legacy::CASE.run(|_, _| {});
}

#[test]
fn legacy_pooled_history() {
    clock::story::series::legacy::pooled::CASE.run(|_, _| {});
}

#[test]
fn legacy_gated_history() {
    clock::story::series::legacy::gated::CASE.run(|_, _| {});
}

#[test]
fn escrow_history() {
    clock::story::series::escrow::CASE.run(|_, _| {});
}

#[test]
fn decisions_history() {
    clock::story::series::decisions::CASE.run(|_, _| {});
}

#[test]
fn standing_history() {
    clock::story::series::standing::CASE.run(|_, _| {});
}

#[test]
fn private_wave_history() {
    clock::story::series::private_wave::CASE.run(|_, _| {});
}

#[test]
fn audit_history() {
    clock::story::series::audit::CASE.run(|_, _| {});
}

#[test]
fn model_audit_history() {
    clock::story::series::audit::listing::CASE.run(|_, _| {});
}

#[test]
fn pools_history() {
    clock::story::series::pools::CASE.run(|_, _| {});
}

#[test]
fn token_lines_history() {
    clock::story::series::external::TOKENS.run(|_, _| {});
}

#[test]
fn inference_history() {
    clock::story::series::inference::CASE.run(|_, _| {});
}

#[test]
fn council_history() {
    clock::story::series::council::CASE.run(|_, _| {});
}

#[test]
fn policies_history() {
    clock::story::series::policies::CASE.run(|_, _| {});
}

#[test]
fn council_history_routes() {
    clock::story::series::council::ROUTES.run(|_, _| {});
}

#[test]
fn council_history_successor() {
    clock::story::series::council::SUCCESSOR.run(|_, _| {});
}

#[test]
fn charters_history() {
    clock::story::series::charters::CASE.run(|_, _| {});
}

#[test]
fn offices_history() {
    clock::story::series::offices::CASE.run(|_, _| {});
}

#[test]
fn approvals_history() {
    clock::story::series::approvals::CASE.run(|_, _| {});
}

#[test]
fn creation_fee_history() {
    clock::story::series::legacy::fees::CASE.run(|_, _| {});
}

#[test]
fn audit_expiry() {
    clock::story::series::audit::EXPIRY.run(|_, _| {});
}

#[test]
fn listed_audit_expiry() {
    clock::story::series::audit::LISTED.run(|_, _| {});
}

#[test]
fn volunteers_history() {
    clock::story::series::volunteers::CASE.run(|_, _| {});
}

#[test]
fn catalogue_history() {
    clock::story::series::catalogue::CASE.run(|_, _| {});
}

#[test]
fn composing_history() {
    clock::story::series::composing::CASE.run(|_, _| {});
}

#[test]
fn resale_history() {
    clock::story::series::resale::CASE.run(|_, _| {});
}

#[test]
fn bound_rights_history() {
    clock::story::series::bound_rights::CASE.run(|_, _| {});
}

#[test]
fn creation_history() {
    clock::story::series::creation::CASE.run(|_, _| {});
}

#[test]
fn custody_history() {
    clock::story::series::custody::CASE.run(|_, _| {});
}
