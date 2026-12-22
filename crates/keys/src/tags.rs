//! Tags of P53 §3.3, P61's tags for the chain's possession proof, proposals,
//! RANDAO reveals and votes, rule version 5's tags for the TDH attestation,
//! and the key type code of P28 §6.1.
//!
//! P53 and P61 (appendix B) propose these tags for P28's registry and do not
//! edit P28, so they stay provisional in the sense of P53 §3.3 until P28
//! adopts them. They are not owner items; the owner items are in
//! [`crate::provisional`].

/// `keyId = H("6529.KeyId.v1", uint8 keyType, bytes32 keccak256(pubkey))`
/// (P28 §2.4), used here exactly as P28 defines it.
pub const KEY_ID: &str = "6529.KeyId.v1";
/// `popDigest` (P53 §5.1).
pub const VALIDATOR_KEY_POP: &str = "6529.ValidatorKeyPoP.v1";
/// `voteDigest` (P53 §7.2).
pub const TDH_VOTE: &str = "6529.TdhVote.v1";
/// `reportDigest` (P53 §7.5).
pub const TDH_REPORT: &str = "6529.TdhReport.v1";
/// The roster leaf (P53 §6.5).
pub const TDH_ROSTER_LEAF: &str = "6529.TdhRosterLeaf.v1";
/// The roster's LT-sum root (P53 §6.5).
pub const TDH_ROSTER_ROOT: &str = "6529.TdhRosterRoot.v1";
/// The cycle root (P53 §4.2), built by `commit::tdh::CycleHeader::root`.
pub const TDH_CYCLE_ROOT: &str = "6529.TdhCycleRoot.v1";
/// `peerKeyDigest` (D156): a validator key names the machine (its libp2p
/// peer ID) it runs on, so a node that took its history from that machine
/// can show which account runs it.
pub const PEER_KEY: &str = "6529.PeerKey.v1";
/// The chain's `popDigest` (P61 §8.1, appendix B): a validator key's
/// possession proof for the one authorization. Not P53's tag above.
pub const CHAIN_KEY_POP: &str = "6529.ChainKeyPoP.v1";
/// The chain's `proposalDigest` (P61 §2.3, appendix B): what a block's
/// proposer signs.
pub const CHAIN_PROPOSAL: &str = "6529.ChainProposal.v1";
/// The chain's `randaoDigest` (P61 §2.3, appendix B): what a proposer's
/// RANDAO reveal signs, one per key and epoch.
pub const CHAIN_RANDAO: &str = "6529.ChainRandao.v1";
/// The chain's `voteDigest` (P61 §8.3, appendix B): what a key's chain vote
/// signs. Not P53's `6529.TdhVote.v1`.
pub const CHAIN_VOTE: &str = "6529.ChainVote.v1";
/// The chain's `rejoinDigest` (P61 8.1, rule version 2's AUTH kind 3):
/// what a lapsed account's own NAMED key signs to put the account back on
/// the candidate list, for one day. Its tag keeps it apart from votes and
/// possession proofs.
pub const CHAIN_REJOIN: &str = "6529.ChainRejoin.v1";
/// `agreeRoot` (rule version 5): a TDH day's `dayRoot` bound to the
/// Ethereum history root and count it was computed from.
pub const TDH_AGREE: &str = "6529.TdhAgree.v1";
/// `attestDigest` (rule version 5's TDH_ATTEST): what a chain key signs to
/// attest one TDH day in one round. Not P53's `6529.TdhVote.v1`.
pub const TDH_ATTEST: &str = "6529.TdhAttest.v1";
/// `ethAttestDigest` (rule version 13's ETH_HEAD_ATTEST): what a chain key
/// signs to attest one finalized Ethereum block in one round.
pub const ETH_ATTEST: &str = "6529.EthAttest.v1";
/// A champion signing service's holder record (the champion-keys crate's
/// prototype, a devnet's only): the service's message key and its
/// Ristretto255 encryption key, for one validator key. No chain rule reads
/// it. `.v2` since the encryption key stopped being an X25519 key, so a
/// record signed for that key doesn't verify.
pub const CHAMPION_HOLDER: &str = "6529.ChampionKeysHolder.v2";
/// `listDigest` of a CHAMPION_LIST record (0x1136): what a champion's
/// key-creation list's endorsers sign, each with its roster key
/// ([`crate::digests::champion_list`]). The record's own tag, so no list
/// digest is a vote, a block, a report or a holder statement.
pub const CHAMPION_LIST: &str = "6529.ChampionList.v1";

/// `bls12_381` in P28 §6.1's consensus key code space. P53 §5.1 uses it with
/// the 48-byte compressed public key.
pub const KEY_TYPE_BLS12_381: u8 = 4;
