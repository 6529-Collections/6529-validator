//! Signed wave events: the interim signed event of "6529 Network P2P"
//! (P33-shaped, D111, live on 6529.io since 31 Oct) and its grant proofs,
//! and every step that checks them. Pure: no file, network or clock access;
//! callers pass the time in.
//!
//! Moved from 6529 Core (6529-client, draft A) byte for byte:
//! its `client-codec` modules for these formats and its `client-events`
//! crate. The signed bytes, the ids and every verification answer are
//! unchanged, and the same vectors check them (`tests/`). No new signature
//! format. 6529 Core and the relays (`wave-relay`) use this crate; Core
//! moves to it from its own copy on its own train.
//!
//! The wire formats (`client-codec`):
//! - [`hex`]: `0x` hex.
//! - [`eth`]: keccak256, EIP-191, addresses, secp256k1 recovery.
//! - [`eip712`]: the typed-data words and digests used here.
//! - [`cjson`]: canonical JSON (the web's device-signing form, and the
//!   strict RFC 8785 subset).
//! - [`time`]: UTC calendar arithmetic for signed text.
//! - [`auth`]: the 6529 structured sign-in message and ERC-4361 (SIWE).
//! - [`grant`]: device grants (the sign-in resource and the EIP-712 app
//!   grant "6529 Device Grant") and `DeviceGrantRevocation`.
//! - [`event`]: the interim signed event under "6529 Network P2P".
//!
//! What those bytes mean (`client-events`):
//! - [`verify`]: today's v1 interim events and their grant proofs, as
//!   served by `GET /drops/{id}/signed-events`. The drop-level verdict
//!   matches the web's; [`verify::check_event`] checks one event as a relay
//!   would and names the reason when it fails.
//! - [`merge`]: the P33 section 3.5 merge rules with C10 (an edit resets
//!   endorsements), and the `(t(e), eventId)` display order.
//! - [`revocation`]: wallet-signed revocations of device grants, as relays
//!   and clients check and apply them.
//!
//! Added here: [`anchor`], the rule that from the chain's switch-on an
//! event's `anchor` is a finalized chain height and its claimed time is not
//! before that block's time (waves plan section 1). It changes no signed
//! format: the field exists and is 0 today. Relays apply it only when their
//! operator turns it on.

pub mod anchor;
pub mod auth;
pub mod cjson;
pub mod eip712;
pub mod eth;
pub mod event;
pub mod grant;
pub mod hex;
pub mod merge;
pub mod revocation;
pub mod time;
pub mod verify;

/// A 32-byte hash or key.
pub type B32 = [u8; 32];

/// A 20-byte Ethereum address.
pub type Address = [u8; 20];

pub use event::{Fields, Kind};

/// An event id: the EIP-712 digest of the event's fields.
pub type EventId = B32;
