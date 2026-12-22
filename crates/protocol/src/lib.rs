//! The validator v1 protocol of the network P53 (`the validator rules`):
//! everything between a computed cycle root and a verified certificate.
//!
//! | Module | Source |
//! | --- | --- |
//! | [`ce`] | P28 §2.6: the canonical encoding |
//! | [`schema`] | P53 §7.1: schema IDs, versions (the CycleReport's is 2, and a Grant has 1 and 2, a delegate's) and size bounds |
//! | [`messages`] | P53 §7: Vote, Grant, a delegate's Grant (schemaVersion 2), Certificate, CycleReport (with `historyRoot` and `historyCount`, D130, and the opt-in country, state and metro area, D126 and D127), CompareReport, Evidence and its identity, Roster, TProof and `TStatementV1` (§4.6, 0x5308); the pre-decode peek of §8.4 |
//! | [`proofs`] | P53 §4.6, §8.2, §8.3 (D119): a TProof's validity (the proof systems behind a trait), the `proofs` topic's forwarding rule (first per cycle, program and statement apart from its anchor; four per peer per cycle; the alarm for another root), the sync/proofs answer, the chain to N-1 |
//! | [`window`] | P53 §10: signing windows; time is passed in |
//! | [`delegates`] | P53 §5.2: a contract wallet's delegate for a cycle, in one state of the 6529 chain, and the delegate test; a node with no chain |
//! | [`grants`] | P53 §7.3 grant validity, of either schemaVersion (and no key listed with its negation), §5.3 resolution per identity, no pools |
//! | [`lease`] | P53 §6.2: live accounts, by the lease (the other condition, a key valid after the no-pool rule, is checked by [`roster`]) |
//! | [`cap`] | P53 §6.3: the water-fill (at most five capped, six passes), D115's groups, D97's split; the bound holds on W, whose parties are live accounts only |
//! | [`roster`] | P53 §6.2 live accounts (a key valid after the no-pool rule, and the lease), §6.4 slices, §6.5 roster leaf and LT-sum root; admission within the size bounds |
//! | [`votes`] | P53 §7.2: vote validity, the votes held per cycle (at most four per key) |
//! | [`reports`] | P53 §7.5: report signatures and consistency, D125's dual run; §11.4 and D130: the history more than two thirds of `W` reported for a STRONG cycle, on the roster and certificate a strict majority of the peers asked serve, void keys not counted |
//! | [`checkpoint`] | D156: a joining node's history is a checkpoint's (the network's agreed history of one cycle, its root and roster), taken at the checkpoint's own cycle whoever served it; a later day is endorsed only by the checkpoint's own roster, never by a later Roster object, whose weights no signature covers (AGREE-01) |
//! | [`peerkeys`] | D156: a key's statement that it runs on a machine (its peer ID), and the account it names, for showing who served a joining node its history; it counts for nothing |
//! | [`certificate`] | P53 §9.1-§9.4, §7.4, §7.6: assembly, merge, supersession with signature-checked fetched votes (only from certificates that verify, none for a group whose signers are all void), verification (local or peer roster, cheap checks first), levels; signatures that cancel (one party's keys whose secrets sum to zero) never stop a certificate |
//! | [`exclusion`] | P53 §13.1, D113, D114: evidence and whose fault it is (the named cycle's roster: the node's own, or that of the FINAL certificate with the most signed weight a strict majority of peers serve), the evidence kept (only for a key the named cycle lists, at most 730 cycles back), faults timed by their proof or, for a joining node, per fault by the certificates most peers serve, whole exclusion runs (joined across fewer than 7 cycles) and their nearest steps, incidents with the 7-cycle join margin, the ladder (each incident's step and length fixed when it opens), retention until `e + length + 737` (a prune never recomputes a kept incident), the edges VR14 accepts |
//! | [`provisional`] | The owner's decided items VA1-VA4, VA6, VA17, VA18 (D144; re-exported from `keys`) |
//!
//! Deterministic and pure: no I/O, no clock, no randomness.

#![forbid(unsafe_code)]

pub mod cap;
pub mod ce;
pub mod certificate;
pub mod checkpoint;
pub mod delegates;
pub mod exclusion;
pub mod grants;
pub mod lease;
pub mod messages;
pub mod peerkeys;
pub mod proofs;
pub mod reports;
pub mod roster;
pub mod schema;
pub mod votes;
pub mod window;

pub use keys::provisional;
pub use keys::{Address, B32};
