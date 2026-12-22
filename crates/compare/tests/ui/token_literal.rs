// A BlindToken is issued from the signer state, never built by hand.

struct View;

impl compare::SignerStateView for View {
    fn node_keys(&self) -> Result<Vec<compare::KeyId>, String> {
        Ok(vec![])
    }

    fn key_state(&self, _: &compare::KeyId, _: u32) -> Result<compare::KeyCycleState, String> {
        Ok(compare::KeyCycleState::Voted)
    }
}

fn main() {
    let _token =
        compare::BlindToken { cycle_day: 20_740, signed_in_day: 20_740, keys: vec![], view: &View, observer: false };
}
