//! Route a decoded operation to its state transition under the selected definition.
use super::Cx;
use crate::error::Fail;
use chain_state::state::StateWrite;
use chain_tx::devnet::{Body, Family};

pub fn run(s: &mut dyn StateWrite, cx: &Cx<'_>, body: &Body) -> Result<(), Fail> {
    body.check(cx.header, cx.params)?;
    // A member cast or advance needs the frame's authenticated branch.
    // Never reinterpret a joint ballot as a preview weight snapshot.
    if cx.params.joint_19() && body.row().code == chain_tx::champion_governance::VOTE {
        return Err(Fail::field(chain_tx::codes::NOT_AUTHORIZED_FOR_OBJECT, 0));
    }
    if body.is_shared_mandate_v2() {
        return super::shared_issuer::execute(s, cx, body);
    }
    if chain_tx::r19_bridge::delivery_profile(cx.params) {
        use chain_tx::r19_bridge as lock;
        let deferred = lock::person_locks(cx.params)
            && !body.is_delivery()
            && ((body.row().code == lock::CLAIM && cx.header.principal == chain_tx::hash::ZERO32)
                || body.row().code == lock::REFUND);
        if !deferred {
            cx.meter.add(chain_tx::work::lock_extra(body, cx.params))?;
        }
        if body.is_delivery() {
            return super::r19_bridge::personal::execute_delivery(s, cx, body.value());
        }
    }
    if body.is_constitution_text() {
        return super::champion_lifecycle::amendments::text::run(s, cx, body.value());
    }
    let code = body.row().code;
    if body.work_version().is_some() {
        return super::beyond::run_extended(s, cx, code, body.value());
    }
    if chain_tx::beyond::DIRECT.contains(&code) {
        return super::beyond::run(s, cx, code, body.value());
    }
    if code == chain_tx::actions::POST && chain_tx::actions::active(cx.params) {
        return super::ai_payments::request::post(s, cx, body.value());
    }
    if body.is_binding_release() {
        return super::nft_rights::release::dispatch(s, cx, code, body.value());
    }
    if body.is_pool() {
        return super::nft_rights::pool::run(s, cx, code, body.value());
    }
    if cx.params.direct_orders() && matches!(code, 0x1420 | 0x1421) {
        return super::market::orders::run(s, cx, code, body.value());
    }
    if body.is_class_add_v2() {
        return super::nft_rights::add_class(s, cx, body.value());
    }
    if code == chain_tx::champion_anchor::CODE {
        return super::champion_anchor::run(s, cx, body.value());
    }
    match body.row().family {
        Family::Assets => super::r19_assets::run(s, cx, code, body.value()),
        Family::Audit => super::ai_audit::run(s, cx, code, body.value()),
        Family::Champion => super::champion_lifecycle::run(s, cx, code, body.value()),
        Family::Governance => super::champion_governance::run(s, cx, code, body.value()),
        Family::Works => super::nft::works::run(s, cx, code, body.value()),
        Family::Payments => super::ai_payments::run(s, cx, code, body.value()),
        Family::Rights => super::nft_rights::run(s, cx, code, body.value()),
        Family::Market => super::market::extended::run_checked(s, cx, body),
        Family::Bridge => super::r19_bridge::run(s, cx, code, body.value()),
        Family::Standing => super::standing::run(s, cx, code, body.value()),
    }
}
