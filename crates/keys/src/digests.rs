//! The digests validator keys sign, and the key ID (P53 §5.1, §7.2, §7.5;
//! P61 §8.1 for the chain's possession proof, §2.3 for its proposals and
//! RANDAO reveals, §8.3 for its votes; rule version 5 for the TDH
//! attestation).
//!
//! Each is `H(tag, fields)` of P28 §2.7, built with `commit::abi::Abi`.

use crate::tags;
use crate::{keccak256, Address, B32};
use commit::abi::Abi;

/// The data-source class a vote signs (P53 §7.1, D117), as D118 leaves it.
///
/// D118 makes checked reads mandatory for every node, so a vote is never
/// "taken on trust": the draft's code 3 (`PROVIDER`) is gone. `sourceClass`
/// is 1 or 2, and any other value is invalid (P53 §7.1): decoders reject it
/// as an unknown enum value. The two classes say how finality was
/// established. Under D118 independent weight equals signed weight, so there
/// is no INDEPENDENT level (P53 §9.2) and no class carries a flag for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum SourceClass {
    /// The operator's own consensus client, cross-checked against the light
    /// client, with every read checked (D118).
    OwnNode = 1,
    /// A beacon light client's finalized anchor, with every read from any
    /// server checked against it (D118, P52 Part A).
    Verified = 2,
}

impl SourceClass {
    pub const ALL: [SourceClass; 2] = [SourceClass::OwnNode, SourceClass::Verified];

    pub fn code(self) -> u8 {
        self as u8
    }

    /// The class of a wire code; `None` for 0, for 3 (PROVIDER, retired by
    /// D118) and for anything else.
    pub fn from_code(c: u8) -> Option<Self> {
        match c {
            1 => Some(SourceClass::OwnNode),
            2 => Some(SourceClass::Verified),
            _ => None,
        }
    }
}

/// `keyId = H("6529.KeyId.v1", uint8 4, bytes32 keccak256(pubkey48))`
/// (P53 §5.1, P28 §2.4).
pub fn key_id(pubkey48: &[u8; 48]) -> B32 {
    Abi::tagged(tags::KEY_ID).uint(tags::KEY_TYPE_BLS12_381 as u64).bytes32(&keccak256(pubkey48)).hash()
}

/// `popDigest = H("6529.ValidatorKeyPoP.v1", bytes32 registryDomain,
/// bytes32 keyId, address account)` (P53 §5.1).
pub fn pop_digest(registry_domain: &B32, key_id: &B32, account: &Address) -> B32 {
    Abi::tagged(tags::VALIDATOR_KEY_POP).bytes32(registry_domain).bytes32(key_id).address(account).hash()
}

/// The chain's `popDigest = H("6529.ChainKeyPoP.v1", bytes32 NETWORK_ID,
/// bytes32 keyId, address wallet)` (P61 §8.1). A validator key signs it
/// under the PoP DST to prove possession for the one authorization that
/// `wallet` signs. It differs from [`pop_digest`] on purpose: its own tag,
/// and NETWORK_ID where P53 binds `registryDomain` (P61 §8.1, §1.2).
/// [`crate::bls::PublicKey::verify_chain_pop`] checks a proof over it, built
/// from the key's own keyId.
pub fn chain_pop_digest(network_id: &B32, key_id: &B32, wallet: &Address) -> B32 {
    Abi::tagged(tags::CHAIN_KEY_POP).bytes32(network_id).bytes32(key_id).address(wallet).hash()
}

/// The chain's `proposalDigest = H("6529.ChainProposal.v1", bytes32
/// NETWORK_ID, uint64 slot, bytes32 blockRoot)` (P61 §2.3): what a block's
/// proposer signs.
pub fn chain_proposal_digest(network_id: &B32, slot: u64, block_root: &B32) -> B32 {
    Abi::tagged(tags::CHAIN_PROPOSAL).bytes32(network_id).uint(slot).bytes32(block_root).hash()
}

/// The chain's `randaoDigest(e) = H("6529.ChainRandao.v1", bytes32
/// NETWORK_ID, uint64 e)` (P61 §2.3): what a proposer's RANDAO reveal for
/// epoch `e` signs.
pub fn chain_randao_digest(network_id: &B32, epoch: u64) -> B32 {
    Abi::tagged(tags::CHAIN_RANDAO).bytes32(network_id).uint(epoch).hash()
}

/// The chain's `rejoinDigest = H("6529.ChainRejoin.v1", bytes32 NETWORK_ID,
/// bytes32 account, uint32 day)` (P61 8.1, rule version 2's AUTH kind 3):
/// what a lapsed account's own NAMED key signs, under the vote's DST, to
/// rejoin the candidate list on `day`. The day keeps an old signature from
/// counting again.
pub fn chain_rejoin_digest(network_id: &B32, account: &B32, day: u32) -> B32 {
    Abi::tagged(tags::CHAIN_REJOIN).bytes32(network_id).bytes32(account).uint(u64::from(day)).hash()
}

/// `agreeRoot = H("6529.TdhAgree.v1", bytes32 dayRoot, bytes32 historyRoot,
/// uint64 historyCount)` (rule version 5): a TDH day's `dayRoot` bound to
/// the Ethereum history root and count the node computed it from. An
/// ABSTAIN attestation signs 32 zero bytes in its place, never this hash.
pub fn tdh_agree_root(day_root: &B32, history_root: &B32, history_count: u64) -> B32 {
    Abi::tagged(tags::TDH_AGREE).bytes32(day_root).bytes32(history_root).uint(history_count).hash()
}

/// `attestDigest = H("6529.TdhAttest.v1", bytes32 NETWORK_ID, uint32 day,
/// uint32 round, bytes32 agreeRoot, uint8 sourceClass)` (rule version 5's
/// TDH_ATTEST): what a chain key signs, under the vote's DST, to attest TDH
/// day `day` in `round`, the UTC day of the block that includes it.
/// `agree_root` is [`tdh_agree_root`], or 32 zero bytes for ABSTAIN.
pub fn tdh_attest_digest(network_id: &B32, day: u32, round: u32, agree_root: &B32, source_class: u8) -> B32 {
    Abi::tagged(tags::TDH_ATTEST)
        .bytes32(network_id)
        .uint(u64::from(day))
        .uint(u64::from(round))
        .bytes32(agree_root)
        .uint(u64::from(source_class))
        .hash()
}

/// `ethAttestDigest = H("6529.EthAttest.v1", bytes32 NETWORK_ID, uint64
/// ethChainId, uint32 round, bytes32 attestRoot, uint8 sourceClass)` (rule
/// version 13's ETH_HEAD_ATTEST): what a chain key signs, under the vote's
/// DST, to attest a finalized Ethereum block in `round`, the UTC day of the
/// block that includes it. `attest_root` is
/// `H("6529.EthAttestRoot.v1", headLeaf, eventsRoot)`, chain-tx's
/// `eth_input::attest_root`; the head's number is in its leaf.
pub fn eth_attest_digest(network_id: &B32, chain_id: u64, round: u32, attest_root: &B32, source_class: u8) -> B32 {
    Abi::tagged(tags::ETH_ATTEST)
        .bytes32(network_id)
        .uint(chain_id)
        .uint(u64::from(round))
        .bytes32(attest_root)
        .uint(u64::from(source_class))
        .hash()
}

/// A checkpoint of the chain: an epoch and its block root (P61 §8.3,
/// `ChainCheckpoint`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ChainCheckpoint {
    pub epoch: u64,
    pub root: B32,
}

/// The chain's signed vote (P61 §8.3, `ChainVote`): the slot it votes in,
/// the head of the voter's fork choice, the source and target checkpoints,
/// and the roster root of the slot's day.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ChainVote {
    pub slot: u64,
    pub head: B32,
    pub source: ChainCheckpoint,
    pub target: ChainCheckpoint,
    pub roster_root: B32,
}

/// The chain's `voteDigest = H("6529.ChainVote.v1", bytes32 NETWORK_ID,
/// uint64 slot, bytes32 head, uint64 source.epoch, bytes32 source.root,
/// uint64 target.epoch, bytes32 target.root, bytes32 rosterRoot)` (P61
/// §8.3). Not P53's [`vote_digest`]: its own tag and fields.
pub fn chain_vote_digest(network_id: &B32, vote: &ChainVote) -> B32 {
    Abi::tagged(tags::CHAIN_VOTE)
        .bytes32(network_id)
        .uint(vote.slot)
        .bytes32(&vote.head)
        .uint(vote.source.epoch)
        .bytes32(&vote.source.root)
        .uint(vote.target.epoch)
        .bytes32(&vote.target.root)
        .bytes32(&vote.roster_root)
        .hash()
}

/// `voteDigest = H("6529.TdhVote.v1", bytes32 NETWORK_ID, uint32 cycleDay,
/// bytes32 cycleRoot, uint8 sourceClass)` (P53 §7.2).
pub fn vote_digest(network_id: &B32, cycle_day: u32, cycle_root: &B32, source_class: SourceClass) -> B32 {
    Abi::tagged(tags::TDH_VOTE)
        .bytes32(network_id)
        .uint(cycle_day as u64)
        .bytes32(cycle_root)
        .uint(source_class.code() as u64)
        .hash()
}

/// The `kind` of a report (P53 §7.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum ReportKind {
    Cycle = 1,
    Compare = 2,
}

/// `reportDigest = H("6529.TdhReport.v1", bytes32 NETWORK_ID,
/// uint32 cycleDay, bytes32 keyId, uint8 kind, bytes32 keccak256(CE body))`
/// (P53 §7.5). `body_hash` is `keccak256` of the report's CE body, which
/// `protocol` defines.
pub fn report_digest(network_id: &B32, cycle_day: u32, key_id: &B32, kind: ReportKind, body_hash: &B32) -> B32 {
    Abi::tagged(tags::TDH_REPORT)
        .bytes32(network_id)
        .uint(cycle_day as u64)
        .bytes32(key_id)
        .uint(kind as u64)
        .bytes32(body_hash)
        .hash()
}

/// `peerKeyDigest = H("6529.PeerKey.v1", bytes32 NETWORK_ID,
/// bytes32 keccak256(peerId), bytes32 keyId)` (D156): the key `key_id`
/// runs on the machine whose libp2p peer ID is `peerId`. `peer_id_hash` is
/// `keccak256` of the peer ID as the network names it, its base58 text
/// (`12D3KooW...`). It only says where the key runs, for transparency: it
/// counts for nothing.
pub fn peer_key_digest(network_id: &B32, peer_id_hash: &B32, key_id: &B32) -> B32 {
    Abi::tagged(tags::PEER_KEY).bytes32(network_id).bytes32(peer_id_hash).bytes32(key_id).hash()
}

/// `H("6529.ChampionKeysHolder.v2", bytes32 NETWORK_ID, bytes32 keyId,
/// bytes32 messageKey, bytes32 encKey)`: the key `key_id` says a champion
/// signing service with these two keys holds its seats (the champion-keys
/// crate's `service::Record`, a devnet's only). It counts for nothing on
/// the chain.
pub fn champion_holder_digest(network_id: &B32, key_id: &B32, message_key: &B32, enc_key: &B32) -> B32 {
    Abi::tagged(tags::CHAMPION_HOLDER).bytes32(network_id).bytes32(key_id).bytes32(message_key).bytes32(enc_key).hash()
}

/// The fields of a CHAMPION_LIST record (0x1136) that its `listDigest`
/// covers: a champion's key-creation list, as the record carries it.
/// `seats` is a bitmap over the draw's seat table and `out` over its
/// holders, each least significant bit first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChampionList<'a> {
    pub champion: B32,
    pub term: u32,
    /// The hash of the draw's seat table.
    pub seat_table: B32,
    pub attempt: u32,
    /// 1, the first list; 2, the second.
    pub step: u8,
    pub turn: u32,
    /// The list's seats digest, which round 2 and the transcript name.
    pub digest: B32,
    /// The short mark: 0 at a first list; at a second, 1 for a short one.
    pub mark: u8,
    pub seats: &'a [u8],
    pub out: &'a [u8],
}

/// `listDigest = H("6529.ChampionList.v1", bytes32 NETWORK_ID,
/// bytes32 champion, uint32 term, bytes32 seatTable, uint32 attempt,
/// uint8 step, uint32 turn, bytes32 digest, uint8 mark,
/// bytes32 keccak256(seats), bytes32 keccak256(out))`: what each
/// endorsing holder of a CHAMPION_LIST record signs with its roster key,
/// under [`crate::bls::SIG_DST`]. The bitmaps enter as the keccak-256 of
/// their bytes, so every field is one word. The record's `endorsers`,
/// `signature`, `senderDay` and `senderIndex` are outside it.
pub fn champion_list(network_id: &B32, list: &ChampionList<'_>) -> B32 {
    Abi::tagged(tags::CHAMPION_LIST)
        .bytes32(network_id)
        .bytes32(&list.champion)
        .uint(u64::from(list.term))
        .bytes32(&list.seat_table)
        .uint(u64::from(list.attempt))
        .uint(u64::from(list.step))
        .uint(u64::from(list.turn))
        .bytes32(&list.digest)
        .uint(u64::from(list.mark))
        .bytes32(&keccak256(list.seats))
        .bytes32(&keccak256(list.out))
        .hash()
}

#[cfg(test)]
mod tests {
    use super::*;
    use commit::abi::{tag, word_address, word_u128};

    /// The digests equal `keccak256` of the hand-built ABI words.
    #[test]
    fn digests_match_hand_built_abi_words() {
        let pk = [0xa5u8; 48];
        let mut buf = Vec::new();
        buf.extend_from_slice(&tag("6529.KeyId.v1"));
        buf.extend_from_slice(&word_u128(4));
        buf.extend_from_slice(&keccak256(&pk));
        let kid = key_id(&pk);
        assert_eq!(kid, keccak256(&buf));

        let rd = [1u8; 32];
        let acct = Address([0x22; 20]);
        let mut buf = Vec::new();
        buf.extend_from_slice(&tag("6529.ValidatorKeyPoP.v1"));
        buf.extend_from_slice(&rd);
        buf.extend_from_slice(&kid);
        buf.extend_from_slice(&word_address(&acct));
        assert_eq!(pop_digest(&rd, &kid, &acct), keccak256(&buf));

        let nid = [2u8; 32];
        let root = [3u8; 32];
        let mut buf = Vec::new();
        buf.extend_from_slice(&tag("6529.TdhVote.v1"));
        buf.extend_from_slice(&nid);
        buf.extend_from_slice(&word_u128(20_737));
        buf.extend_from_slice(&root);
        buf.extend_from_slice(&word_u128(2));
        assert_eq!(vote_digest(&nid, 20_737, &root, SourceClass::Verified), keccak256(&buf));

        let body = keccak256(b"body");
        let mut buf = Vec::new();
        buf.extend_from_slice(&tag("6529.TdhReport.v1"));
        buf.extend_from_slice(&nid);
        buf.extend_from_slice(&word_u128(20_737));
        buf.extend_from_slice(&kid);
        buf.extend_from_slice(&word_u128(1));
        buf.extend_from_slice(&body);
        assert_eq!(report_digest(&nid, 20_737, &kid, ReportKind::Cycle, &body), keccak256(&buf));

        let peer = keccak256(b"12D3KooWExamplePeer");
        let mut buf = Vec::new();
        buf.extend_from_slice(&tag("6529.PeerKey.v1"));
        buf.extend_from_slice(&nid);
        buf.extend_from_slice(&peer);
        buf.extend_from_slice(&kid);
        assert_eq!(peer_key_digest(&nid, &peer, &kid), keccak256(&buf));
    }

    /// The chain's popDigest is `keccak256` of its hand-built ABI words, and
    /// never P53's popDigest over the same words.
    #[test]
    fn chain_pop_digest_matches_hand_built_abi_words() {
        let nid = [2u8; 32];
        let kid = key_id(&[0xa5u8; 48]);
        let wallet = Address([0x22; 20]);
        let mut buf = Vec::new();
        buf.extend_from_slice(&tag("6529.ChainKeyPoP.v1"));
        buf.extend_from_slice(&nid);
        buf.extend_from_slice(&kid);
        buf.extend_from_slice(&word_address(&wallet));
        assert_eq!(chain_pop_digest(&nid, &kid, &wallet), keccak256(&buf));
        assert_ne!(chain_pop_digest(&nid, &kid, &wallet), pop_digest(&nid, &kid, &wallet));
    }

    /// The chain's proposal, RANDAO and vote digests are `keccak256` of their
    /// hand-built ABI words (P61 §2.3, §8.3), each field in its place.
    #[test]
    fn chain_digests_match_hand_built_abi_words() {
        let nid = [2u8; 32];
        let root = [3u8; 32];
        let mut buf = Vec::new();
        buf.extend_from_slice(&tag("6529.ChainProposal.v1"));
        buf.extend_from_slice(&nid);
        buf.extend_from_slice(&word_u128(u64::MAX.into()));
        buf.extend_from_slice(&root);
        assert_eq!(chain_proposal_digest(&nid, u64::MAX, &root), keccak256(&buf));

        let mut buf = Vec::new();
        buf.extend_from_slice(&tag("6529.ChainRandao.v1"));
        buf.extend_from_slice(&nid);
        buf.extend_from_slice(&word_u128(17));
        assert_eq!(chain_randao_digest(&nid, 17), keccak256(&buf));

        let vote = ChainVote {
            slot: 1 << 40,
            head: [4; 32],
            source: ChainCheckpoint { epoch: 6, root: [5; 32] },
            target: ChainCheckpoint { epoch: 7, root: [6; 32] },
            roster_root: [7; 32],
        };
        let mut buf = Vec::new();
        buf.extend_from_slice(&tag("6529.ChainVote.v1"));
        buf.extend_from_slice(&nid);
        buf.extend_from_slice(&word_u128(1 << 40));
        buf.extend_from_slice(&[4; 32]);
        buf.extend_from_slice(&word_u128(6));
        buf.extend_from_slice(&[5; 32]);
        buf.extend_from_slice(&word_u128(7));
        buf.extend_from_slice(&[6; 32]);
        buf.extend_from_slice(&[7; 32]);
        assert_eq!(chain_vote_digest(&nid, &vote), keccak256(&buf));

        // Each field moves the digest, and the network binds it.
        let d = chain_vote_digest(&nid, &vote);
        let changed = [
            ChainVote { slot: vote.slot + 1, ..vote },
            ChainVote { head: [9; 32], ..vote },
            ChainVote { source: ChainCheckpoint { epoch: 5, ..vote.source }, ..vote },
            ChainVote { source: ChainCheckpoint { root: [9; 32], ..vote.source }, ..vote },
            ChainVote { target: ChainCheckpoint { epoch: 8, ..vote.target }, ..vote },
            ChainVote { target: ChainCheckpoint { root: [9; 32], ..vote.target }, ..vote },
            ChainVote { roster_root: [9; 32], ..vote },
        ];
        for v in changed {
            assert_ne!(chain_vote_digest(&nid, &v), d, "{v:?}");
        }
        assert_ne!(chain_vote_digest(&[1; 32], &vote), d);
        assert_ne!(chain_proposal_digest(&[1; 32], u64::MAX, &root), chain_proposal_digest(&nid, u64::MAX, &root));
        assert_ne!(chain_randao_digest(&[1; 32], 17), chain_randao_digest(&nid, 17));
    }

    /// Rule version 5's `agreeRoot` and `attestDigest` are `keccak256` of
    /// their hand-built ABI words, every integer one word. The vectors were
    /// computed apart from this crate (Python's Keccak-256 over the same
    /// words) and are pinned, so a change to either digest is caught.
    #[test]
    fn tdh_attest_digests_match_hand_built_abi_words_and_pinned_vectors() {
        let (day_root, history_root, count): (B32, B32, u64) = ([0x11; 32], [0x22; 32], 0x0102_0304_0506_0708);
        let mut buf = Vec::new();
        buf.extend_from_slice(&tag("6529.TdhAgree.v1"));
        buf.extend_from_slice(&day_root);
        buf.extend_from_slice(&history_root);
        buf.extend_from_slice(&word_u128(count.into()));
        let agree = tdh_agree_root(&day_root, &history_root, count);
        assert_eq!(agree, keccak256(&buf));
        let hex = |b: &B32| crate::hex::encode(b);
        assert_eq!(hex(&agree), "ba3d06c450a7754b96b7cc9dc66d34a9f189944acc9eb51ee078ba3264a43669");

        let nid = [2u8; 32];
        let mut buf = Vec::new();
        buf.extend_from_slice(&tag("6529.TdhAttest.v1"));
        buf.extend_from_slice(&nid);
        buf.extend_from_slice(&word_u128(20_780));
        buf.extend_from_slice(&word_u128(20_781));
        buf.extend_from_slice(&agree);
        buf.extend_from_slice(&word_u128(1));
        let d = tdh_attest_digest(&nid, 20_780, 20_781, &agree, 1);
        assert_eq!(d, keccak256(&buf));
        assert_eq!(hex(&d), "a7ef585dda2b2429b748067c43eea6cc6740d9e040256df1e3d53311994e89cf");
        // ABSTAIN signs 32 zero bytes as its agreeRoot.
        let abstain = tdh_attest_digest(&nid, 20_780, 20_781, &[0; 32], 2);
        assert_eq!(hex(&abstain), "529ea030b6a7be9f08af127d09b307b6e80c09395e0edaf64954247464a6d3d1");
        assert_ne!(tdh_agree_root(&[0; 32], &[0; 32], 0), [0; 32], "ABSTAIN is 0, not H of zeros");

        // Each field moves each digest.
        for other in [
            tdh_agree_root(&[0x12; 32], &history_root, count),
            tdh_agree_root(&day_root, &[0x23; 32], count),
            tdh_agree_root(&day_root, &history_root, count + 1),
            tdh_agree_root(&history_root, &day_root, count),
        ] {
            assert_ne!(other, agree);
        }
        for other in [
            tdh_attest_digest(&[3; 32], 20_780, 20_781, &agree, 1),
            tdh_attest_digest(&nid, 20_779, 20_781, &agree, 1),
            tdh_attest_digest(&nid, 20_780, 20_782, &agree, 1),
            tdh_attest_digest(&nid, 20_781, 20_780, &agree, 1),
            tdh_attest_digest(&nid, 20_780, 20_781, &[0x33; 32], 1),
            tdh_attest_digest(&nid, 20_780, 20_781, &[0; 32], 1),
            tdh_attest_digest(&nid, 20_780, 20_781, &agree, 2),
        ] {
            assert_ne!(other, d);
        }
    }

    /// Rule version 13's `ethAttestDigest`: the spec's vector
    /// (vectors-eth.json's headDigests, chain-tx's copy), and chain-tx's
    /// own digest of the same fields, so the key signs what the chain
    /// checks.
    #[test]
    fn the_eth_attest_digest_is_the_specs() {
        let h = |s: &str| -> B32 { crate::hex::decode(s.trim_start_matches("0x")).unwrap().try_into().unwrap() };
        let nid = h("f2da16732d8b1807cf341522824d9942be9c3d21def66ac1ee79610191c7dedf");
        let root = h("ff242747fc8286ca0ca9db465b763d7bb045630b76f96758461a6f22e17f5515");
        let d = eth_attest_digest(&nid, 1, 20_429, &root, 1);
        assert_eq!(crate::hex::encode(&d), "a3d89cd0a99ea864866e60cdf3460f7de16d741a50be02c397178e50ae2f143a");
        for (chain, round, r, class) in
            [(1, 20_429, root, 1), (17_000, 7, [3; 32], 2), (u64::MAX, u32::MAX, [0; 32], 1)]
        {
            assert_eq!(
                eth_attest_digest(&nid, chain, round, &r, class),
                chain_tx::eth_input::attest_digest(&nid, chain, round, &r, class)
            );
        }
        for other in [
            eth_attest_digest(&[1; 32], 1, 20_429, &root, 1),
            eth_attest_digest(&nid, 17_000, 20_429, &root, 1),
            eth_attest_digest(&nid, 1, 20_430, &root, 1),
            eth_attest_digest(&nid, 1, 20_429, &[0; 32], 1),
            eth_attest_digest(&nid, 1, 20_429, &root, 2),
            tdh_attest_digest(&nid, 1, 20_429, &root, 1),
        ] {
            assert_ne!(other, d);
        }
    }

    /// The spec's two CHAMPION_LIST reference vectors, 16 and 128 seats,
    /// computed apart from this crate (Python's Keccak-256): `seats` and
    /// `out`, their keccak-256s and `listDigest`.
    const CHAMPION_LIST_CASES: [(&str, &str, &str, &str, &str); 2] = [
        (
            "eff7",
            "0002",
            "9517c92f36a36c616a581469a789aa0858ad77144f9e3bbde7907750d19895c9",
            "3f36a6d26b0e24b34ebff24e48cf83e846d3c7e6f8fc24b4c3536e4be3fe6e5b",
            "730f7146fb8b44b58b87250537f18e9b46cde707c72f445de4cba06892a963b0",
        ),
        (
            "fff9ffe3fffffffffcffffffffffffff",
            "80000000000004000000000000",
            "a1c07f5e789971f3bb21f30846164d2ad12e73f7d266fd6e31a127a183019acb",
            "6c2523121d157de88af35e1c1c328bca3e7f0d7ebb66d21230c03d5bfc3a7aa8",
            "568c401720a314b69107e02064b0d0759bcaa7d53e54f2a2b4ac289bbfefc4c3",
        ),
    ];

    /// The reference vectors' first ten words, the same in both cases: the
    /// tag's hash, then each field, every uint zero-padded to a word.
    const CHAMPION_LIST_WORDS: [&str; 10] = [
        "51cf5690abae0e832e0db422977f53dfd4288d137c272c36e7a3b827e2fe261c", // bytes32 TAG
        "6529652965296529652965296529652965296529652965296529652965296529", // bytes32 NETWORK_ID
        "1111111111111111111111111111111111111111111111111111111111111111", // bytes32 champion
        "0000000000000000000000000000000000000000000000000000000000000002", // uint32 term
        "2222222222222222222222222222222222222222222222222222222222222222", // bytes32 seatTable
        "0000000000000000000000000000000000000000000000000000000000000001", // uint32 attempt
        "0000000000000000000000000000000000000000000000000000000000000001", // uint8 step
        "0000000000000000000000000000000000000000000000000000000000000003", // uint32 turn
        "3333333333333333333333333333333333333333333333333333333333333333", // bytes32 digest
        "0000000000000000000000000000000000000000000000000000000000000000", // uint8 mark
    ];

    /// `listDigest` is the spec's reference vectors: the digest, each
    /// bitmap's keccak-256, and keccak-256 of the twelve words the vectors
    /// lay out. chain-tx's own ABI encoding of the same fields gives the
    /// same digest. Each field moves it, the two bitmaps' places included, and
    /// the network binds it.
    #[test]
    fn the_champion_list_digest_is_the_reference_vectors() {
        let h = |s: &str| crate::hex::decode(s).unwrap();
        let h32 = |s: &str| -> B32 { crate::hex::decode_fixed(s).unwrap() };
        let nid = h32(CHAMPION_LIST_WORDS[1]);
        for (seats, out, seats_hash, out_hash, digest) in CHAMPION_LIST_CASES {
            let (seats, out) = (h(seats), h(out));
            let list = ChampionList {
                champion: [0x11; 32],
                term: 2,
                seat_table: [0x22; 32],
                attempt: 1,
                step: 1,
                turn: 3,
                digest: [0x33; 32],
                mark: 0,
                seats: &seats,
                out: &out,
            };
            let d = champion_list(&nid, &list);
            assert_eq!(d, h32(digest));
            assert_eq!(keccak256(&seats), h32(seats_hash));
            assert_eq!(keccak256(&out), h32(out_hash));

            let mut words = Vec::new();
            for w in CHAMPION_LIST_WORDS {
                words.extend_from_slice(&h(w));
            }
            words.extend_from_slice(&h(seats_hash));
            words.extend_from_slice(&h(out_hash));
            assert_eq!(words.len(), 12 * 32);
            assert_eq!(keccak256(&words), d);

            let by_chain_tx = chain_tx::hash::Abi::tagged("6529.ChampionList.v1")
                .bytes32(&nid)
                .bytes32(&list.champion)
                .uint(list.term.into())
                .bytes32(&list.seat_table)
                .uint(list.attempt.into())
                .uint(list.step.into())
                .uint(list.turn.into())
                .bytes32(&list.digest)
                .uint(list.mark.into())
                .bytes32(&chain_tx::hash::keccak256(&seats))
                .bytes32(&chain_tx::hash::keccak256(&out))
                .hash();
            assert_eq!(by_chain_tx, d);

            let mut more = seats.clone();
            more.push(0x01);
            for other in [
                ChampionList { champion: [0x12; 32], ..list },
                ChampionList { term: 3, ..list },
                ChampionList { seat_table: [0x23; 32], ..list },
                ChampionList { attempt: 2, ..list },
                ChampionList { step: 2, ..list },
                ChampionList { turn: 4, ..list },
                ChampionList { digest: [0x34; 32], ..list },
                ChampionList { mark: 1, ..list },
                ChampionList { seats: &more, ..list },
                ChampionList { out: &more, ..list },
                ChampionList { seats: &out, out: &seats, ..list },
            ] {
                assert_ne!(champion_list(&nid, &other), d, "{other:?}");
            }
            assert_ne!(champion_list(&[0x65; 32], &list), d);
        }
    }

    /// This crate's keccak-256 gives the reference vectors' hash of the
    /// record body's type string and of the digest's tag, the string copied
    /// as the vectors print it: the keccak-256 here is theirs, and the tag
    /// is the one they were made under.
    #[test]
    fn the_champion_list_tag_and_body_type_hash_are_the_references() {
        let h32 = |s: &str| -> B32 { crate::hex::decode_fixed(s).unwrap() };
        let body = "ChampionListBody(bytes32 champion,uint32 term,bytes32 seatTable,uint32 attempt,uint8 step,uint32 turn,bytes32 digest,uint8 mark,uint32 senderDay,uint32 senderIndex,bytes seats,bytes out,bytes endorsers,bytes signature)";
        assert_eq!(keccak256(body.as_bytes()), h32("030d2a947ca29fb1f70f778d3974bf1586ed403d1c99d7ebc16dd99658335862"));
        let tag_hash = h32("51cf5690abae0e832e0db422977f53dfd4288d137c272c36e7a3b827e2fe261c");
        assert_eq!(keccak256(b"6529.ChampionList.v1"), tag_hash);
        assert_eq!(tag(crate::tags::CHAMPION_LIST), tag_hash);
    }

    #[test]
    fn classes_differ_in_the_digest() {
        let nid = [2u8; 32];
        let root = [3u8; 32];
        assert_ne!(
            vote_digest(&nid, 1, &root, SourceClass::OwnNode),
            vote_digest(&nid, 1, &root, SourceClass::Verified)
        );
        // Only 1 OWN_NODE and 2 VERIFIED are defined (P53 §7.1, D118).
        for c in (0..=255u8).filter(|c| !matches!(c, 1 | 2)) {
            assert_eq!(SourceClass::from_code(c), None);
        }
        for c in SourceClass::ALL {
            assert_eq!(SourceClass::from_code(c.code()), Some(c));
        }
    }
}
