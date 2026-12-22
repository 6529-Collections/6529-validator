//! The connect machine's tests: a played network ([`sim`]), the async
//! ladder's tests on the machine ([`ladder_port`]), one test per row of the
//! design's tables ([`table`]), properties over random runs ([`props`]),
//! the inventory's findings ([`findings`]), the holder's proxy for Tor
//! ([`proxy`]) and the vectors' encoding ([`vectors`]).

pub mod sim;

mod findings;
mod ladder_port;
mod props;
mod proxy;
mod table;
mod table_ladder;
mod vectors;
