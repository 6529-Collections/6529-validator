//! node-ui's fake node offers the page the same settings the node does
//! (B154). Its list lacked always_bridge and bridge_service, so no page test
//! or screenshot drew their rows, and the one for bridge_service threw on
//! every rc.8 home node: Settings did nothing. This crate links both.

use node_api::ports::StatusApi as _;
use node_ui::fake::{FakeNode, Machine, Scenario};

#[test]
fn the_fake_node_offers_every_setting_the_node_does() {
    for machine in [Machine::Mac, Machine::Pc, Machine::Pi] {
        let fake = FakeNode::on(Scenario::Final, machine);
        let setup = fake.setup().expect("the fake node answers setup");
        assert_eq!(setup.configurable, node::api::CONFIGURABLE.map(String::from).to_vec(), "{machine:?}");
    }
}
