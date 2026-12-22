//! The Manifold claim adapter: `totalMax` of The Memes' lazy claims at B_N,
//! proven against stateRoot(B_N) (P26 §5.2, P27 §5, P53 §11.3), with the
//! code of every contract TDH v1.4 reads proven at the same block (P27 §4.4,
//! P52 §3.2).
//!
//! # The contract and its source
//!
//! `0x26bbea7803dcac346d5f5f135b57cf2c752a02be` is Manifold's
//! `ERC1155LazyPayableClaim`, created in block 19,159,652 (transaction
//! `0x68f9c419…1bde5f`). Sourcify holds an exact match of both its
//! creation and runtime bytecode (solc 0.8.17, 800 optimizer runs, verified
//! 2024-08-08). The four contract sources of that match are byte for byte
//! the files of `manifoldxyz/creator-core-extensions-solidity` at commit
//! `fc084af0ed84d7862dc9d24c67808071ed368c0c` ("add delegatev2 support
//! (#66)", 2024-01-23), under `packages/manifold/contracts/lazyclaim/`
//! (git blob ids `b40d320c` ERC1155LazyPayableClaim.sol, `abaa68dc`
//! LazyPayableClaim.sol, `7e803fbf` IERC1155LazyPayableClaim.sol, `048a3bf9`
//! ILazyPayableClaim.sol). The compiler's storage layout, as Sourcify
//! records it:
//!
//! | Slot | Variable |
//! | ---: | --- |
//! | 0 | `_owner` (Ownable) |
//! | 1-2 | `_admins` (AdminControl's EnumerableSet) |
//! | 3 | `MEMBERSHIP_ADDRESS` |
//! | 4 | `_mintsPerWallet` |
//! | 5 | `_claimMintIndices` |
//! | 6 | `_usedMessages` |
//! | **7** | **`_claims`: `mapping(address => mapping(uint256 => Claim))`** |
//! | **8** | **`_claimTokenIds`: `mapping(address => mapping(uint256 => uint256))`** |
//!
//! `Claim` takes eight slots; its first packs, from the low-order bytes,
//! `uint32 total`, **`uint32 totalMax`** (bits 32-63), `uint32 walletMax`,
//! `uint48 startDate`, `uint48 endDate` and the `uint8` enum
//! `storageProtocol` (bits 192-199; 0 is `INVALID`).
//!
//! # The read
//!
//! `getClaimForToken(creator, tokenId)` returns
//! `_claims[creator][_claimTokenIds[creator][tokenId]]` and reverts with
//! "Claim not initialized" when that claim's `storageProtocol` is
//! `INVALID`. The adapter reproduces it from two storage proofs per Meme:
//!
//! ```text
//! instanceSlot(id) = keccak256(uint256(id) || keccak256(address(memes) || uint256(8)))
//! instanceId       = storage[instanceSlot(id)]                   (0 when empty)
//! claimSlot(inst)  = keccak256(uint256(inst) || keccak256(address(memes) || uint256(7)))
//! word             = storage[claimSlot(instanceId)]               (instance 0 included)
//! protocol         = (word >> 192) & 0xff
//! totalMax         = (word >> 32) & 0xffffffff  if protocol is 1, 2 or 3
//!                  = 0                          if protocol is 0: no claim
//! protocol above 3: the read is refused
//! ```
//!
//! This is P53 §11.3's adapter of `tdh-v1.4` as the reference pins it.
//! The 0 is P26 §5.2's "0 when the token has no claim": the call would
//! revert. A Meme with no instance of its own reads instance 0's claim,
//! which the pinned `initializeClaim` does not refuse, so its slot is proven
//! like any other. The pinned code writes no `storageProtocol` above 3, so
//! a word with one is not this contract's state: UNAVAILABLE
//! ([`claim_total_max_of`]).
//!
//! Both reads are EIP-1186 proofs at B_N named by block hash
//! (EIP-1898), verified with `ethverify::verify_account_proof` against the
//! authenticated stateRoot(B_N), with the account's code hash required to be
//! [`crate::contracts::MANIFOLD_CODE_HASH`] (P27 §5 rule 3). A slot proven
//! empty is PROVEN_ABSENT and reads as zero; a missing proof is UNAVAILABLE
//! and the node does not sign (P53 §11.3). `eth_call` answers are only a
//! cross-check ([`decode_get_claim_for_token`]).
//!
//! # Bound to B_N
//!
//! [`read_floors`] takes the [`Prepared`] input and proves the reads against
//! the header whose hash is that input's B_N hash, which the scan or the
//! cutoff search linked; a header of any other block is refused before a
//! proof is asked for. Its result, a [`FloorRecord`], cannot be made any
//! other way, and [`Prepared::finish`] takes nothing else.
//!
//! # Code at B_N
//!
//! With the floors, [`read_floors`] proves the account of each contract of
//! A_N at B_N with its pinned code hash, and for The Memes, a proxy, its
//! EIP-1967 implementation slot and the implementation's code hash
//! ([`crate::contracts`]). A change of code is caught at the next cutoff, as
//! P27 §4.4 asks; until the rule version changes, such a read is
//! UNAVAILABLE and the node does not sign.
//!
//! # The read set
//!
//! P53 §11.3: every Meme with a first mint in a block
//! `<= B_N` and `minted + adj < edition_floor_threshold` (300), eligible or
//! not ([`read_set`]). P26 §5.2 applies a floor only below that threshold:
//! from 300 copies on no top-up is made and `floor[i]` is 0, whatever
//! `totalMax` is. So the set holds exactly the Memes whose `floor[i]`
//! depends on `totalMax`: the TDH values are those of reading every Meme,
//! and accounting kind 3 (P53 §4.4) records `floor[i]` exactly for every
//! Meme, a Meme minted in the cycle or in the last seconds of the previous
//! day included. The set depends on the logs through B_N alone, never on
//! B_(N-1) or t_(N-1). At the 2026-10-11 cutoff it is Meme 559 alone. The
//! floor is applied exactly as P26 §5.2 states it, by `tdh-core`; this
//! module only reads `totalMax`.

use crate::api;
use crate::canonical::Prepared;
use crate::contracts::{
    LogSource, EIP1967_IMPLEMENTATION_SLOT, LOG_SOURCES, MANIFOLD_CODE_HASH, MANIFOLD_LAZY_CLAIM, MEMES,
};
use crate::error::{Error, Result};
use crate::history::History;
use crate::rpc::RpcClient;
use crate::store::{FloorEntry, FloorRecord, ProvenAccount};
use ethverify::alloy_primitives::keccak256;
use ethverify::{verify_account_proof, Address, Header, Schedule, VerifiedAccount, B256, U256};
use std::collections::{BTreeMap, BTreeSet};
use tdh_core::registry::Registry;
use tdh_core::types::{Collection, Transfer};
use tdh_core::{eligibility, snapshot};

/// The declaration slot of `_claims`.
pub const CLAIMS_SLOT: u64 = 7;
/// The declaration slot of `_claimTokenIds`.
pub const CLAIM_TOKEN_IDS_SLOT: u64 = 8;
/// `getClaimForToken(address,uint256)`.
pub const GET_CLAIM_FOR_TOKEN: [u8; 4] = [0x89, 0x56, 0x96, 0xf2];
/// Storage keys per `eth_getProof` call.
pub const KEYS_PER_PROOF: usize = 64;

fn word_of_address(a: Address) -> B256 {
    let mut w = [0u8; 32];
    w[12..].copy_from_slice(a.as_slice());
    B256::from(w)
}

/// The slot of `m[key]` for a mapping declared at slot `slot`:
/// keccak256(key || slot).
#[must_use]
pub fn mapping_slot(key: B256, slot: B256) -> B256 {
    let mut b = [0u8; 64];
    b[..32].copy_from_slice(key.as_slice());
    b[32..].copy_from_slice(slot.as_slice());
    keccak256(b)
}

/// The slot of `_claimTokenIds[creator][token_id]`.
#[must_use]
pub fn instance_id_slot(creator: Address, token_id: U256) -> B256 {
    let inner = mapping_slot(word_of_address(creator), B256::from(U256::from(CLAIM_TOKEN_IDS_SLOT)));
    mapping_slot(B256::from(token_id), inner)
}

/// The first slot of `_claims[creator][instance_id]`, which holds `totalMax`.
#[must_use]
pub fn claim_slot(creator: Address, instance_id: U256) -> B256 {
    let inner = mapping_slot(word_of_address(creator), B256::from(U256::from(CLAIMS_SLOT)));
    mapping_slot(B256::from(instance_id), inner)
}

/// The fields packed in a claim's first slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClaimWord {
    /// `total`: copies claimed.
    pub total: u32,
    /// `totalMax`: the claim's cap, 0 for none.
    pub total_max: u32,
    /// `walletMax`.
    pub wallet_max: u32,
    /// `startDate`.
    pub start_date: u64,
    /// `endDate`.
    pub end_date: u64,
    /// `storageProtocol`: 0 is `INVALID`, an uninitialized claim.
    pub storage_protocol: u8,
}

/// Unpacks a claim's first slot (Solidity packs from the low-order bytes).
#[must_use]
pub fn decode_claim_word(w: U256) -> ClaimWord {
    let bits = |shift: usize, width: usize| -> u64 {
        let mask = (U256::from(1u8) << width) - U256::from(1u8);
        ((w >> shift) & mask).to::<u64>()
    };
    ClaimWord {
        total: bits(0, 32) as u32,
        total_max: bits(32, 32) as u32,
        wallet_max: bits(64, 32) as u32,
        start_date: bits(96, 48),
        end_date: bits(144, 48),
        storage_protocol: bits(192, 8) as u8,
    }
}

/// The read set of P53 §11.3 at the cutoff block `b_n`:
/// every Meme with a first mint in a block `<= b_n` and `minted + adj <
/// edition_floor_threshold`, eligible or not. A first mint and `minted` are
/// tdh-core's own ([`eligibility::mint_info`] over the canonical transfers
/// through `b_n`): a mint is a transfer from `ZERO` to another address, of
/// any amount, so `ZERO -> ZERO` is none (P26 §3.4, §5.1).
///
/// The set depends only on the logs through B_N, never on B_(N-1) or
/// t_(N-1): a catch-up and a one-day step read the same set.
///
/// # Errors
///
/// [`Error::InputInvalid`] for transfers tdh-core refuses to order (a
/// position given twice), a sum that overflows, or a Meme of the set whose
/// id does not fit the adapter's `u64`.
pub fn read_set(transfers: &[Transfer], reg: &Registry, b_n: u64) -> Result<BTreeSet<u64>> {
    let canonical = snapshot::canonical_transfers(transfers, b_n).map_err(Error::InputInvalid)?;
    let mints = eligibility::mint_info(&canonical).map_err(Error::InputInvalid)?;
    let mut set = BTreeSet::new();
    for ((collection, id), info) in &mints {
        if *collection != Collection::Memes {
            continue;
        }
        // As tdh-core's §5.2: minted + adj, with adj for FirstGM alone.
        let adj = if *id == reg.firstgm_id { i128::from(reg.firstgm_edition_adjustment) } else { 0 };
        if (info.minted as i128) + adj >= i128::from(reg.edition_floor_threshold) {
            continue;
        }
        let id = id
            .to_u128()
            .and_then(|v| u64::try_from(v).ok())
            .ok_or_else(|| Error::InputInvalid(format!("Meme id {id} does not fit the floor adapter")))?;
        set.insert(id);
    }
    Ok(set)
}

/// Fetches B_N's header for `prepared` and keeps it only if its hash is the
/// prepared B_N hash (which the scan or the cutoff search authenticated).
///
/// # Errors
///
/// [`Error::Unavailable`] when no server gives that header.
pub fn fetch_b_n<H: History>(rpc: &RpcClient, schedule: &Schedule, prepared: &Prepared<H>) -> Result<Header> {
    let (number, hash) = (prepared.cutoff().number(), prepared.cutoff().hash());
    rpc.first_ok(&format!("the header of B_N {number}"), "eth_getBlockByNumber", |ep| {
        let h = api::headers(rpc, ep, &[number], schedule)?.remove(0);
        if h.hash() != hash {
            return Err(Error::verify(
                Some(&rpc.endpoint(ep).name),
                ethverify::Error::HeaderHashMismatch { number, expected: hash, computed: h.hash() },
            ));
        }
        Ok(h)
    })
}

/// Reads the floors of `prepared`'s read set at its B_N, and the code of
/// every contract TDH v1.4 reads, each proven against stateRoot(B_N); B_N's
/// header comes from the servers and must hash to the prepared B_N hash
/// ([`fetch_b_n`]).
///
/// # Errors
///
/// [`Error::Unavailable`] when no server gives B_N's header or serves
/// verifying proofs (for example, B_N is older than the servers' proof
/// window, P53 VR5), or a contract's code is not the pinned one.
pub fn read_floors<H: History>(rpc: &RpcClient, schedule: &Schedule, prepared: &Prepared<H>) -> Result<FloorRecord> {
    let b_n = fetch_b_n(rpc, schedule, prepared)?;
    read_floors_at(rpc, &b_n, prepared)
}

/// [`read_floors`] with B_N's header already in hand, as after linking it.
///
/// # Errors
///
/// [`Error::Config`] when `b_n` does not hash to the prepared B_N hash;
/// otherwise as [`read_floors`].
pub fn read_floors_at<H: History>(rpc: &RpcClient, b_n: &Header, prepared: &Prepared<H>) -> Result<FloorRecord> {
    let cutoff = prepared.cutoff();
    if b_n.hash() != cutoff.hash() || b_n.number() != cutoff.number() {
        return Err(Error::Config(format!(
            "the header of block {} {} is not B_N {} {}",
            b_n.number(),
            b_n.hash(),
            cutoff.number(),
            cutoff.hash()
        )));
    }
    let entries = read_floor_entries(rpc, b_n, prepared.read_set())?;
    let mut accounts =
        vec![ProvenAccount { address: MANIFOLD_LAZY_CLAIM, code_hash: MANIFOLD_CODE_HASH, implementation: None }];
    accounts.extend(prove_code(rpc, b_n)?);
    Ok(FloorRecord::new(prepared.day(), cutoff.number(), cutoff.hash(), entries, accounts))
}

/// The floors of `ids` at the header `b_n`, trying the servers in turn;
/// each answer must verify against `b_n`'s stateRoot and answer every slot
/// asked. The caller vouches for `b_n`: the result is plain entries, which
/// no cycle input takes; [`read_floors`] is the bound path.
///
/// # Errors
///
/// [`Error::Unavailable`] when no server serves verifying proofs.
pub fn read_floor_entries(rpc: &RpcClient, b_n: &Header, ids: &BTreeSet<u64>) -> Result<Vec<FloorEntry>> {
    let creator = MEMES.address;
    let instance_keys: Vec<B256> = ids.iter().map(|&id| instance_id_slot(creator, U256::from(id))).collect();
    let instances = proven_slots(rpc, b_n, &instance_keys)?;
    let mut claim_keys: Vec<B256> = Vec::new();
    let mut instance_of = BTreeMap::new();
    for (&id, key) in ids.iter().zip(&instance_keys) {
        let inst = instances[key];
        let slot = claim_slot(creator, inst);
        instance_of.insert(id, (inst, slot));
        if !claim_keys.contains(&slot) {
            claim_keys.push(slot);
        }
    }
    let words = proven_slots(rpc, b_n, &claim_keys)?;
    ids.iter()
        .map(|id| {
            let (inst, slot) = instance_of[id];
            let (total_max, has_claim) = claim_total_max_of(*id, decode_claim_word(words[&slot]))?;
            Ok(FloorEntry { meme_id: *id, instance_id: B256::from(inst), total_max, has_claim })
        })
        .collect()
}

/// P53 §11.3's adapter on a proven claim word of Meme `id`: `(totalMax,
/// has a claim)`. `storageProtocol` 0 (`INVALID`) is no claim, so `totalMax`
/// is 0 whatever bits 32-63 hold (`getClaimForToken` reverts); 1 to 3 is a
/// claim. The pinned code writes no larger value, so a word with one is not
/// this contract's state: UNAVAILABLE, and the node does not sign. The word
/// is read at whatever instance the Meme's slot holds, 0 included.
///
/// # Errors
///
/// [`Error::Unavailable`] for a `storageProtocol` above 3.
pub fn claim_total_max_of(id: u64, w: ClaimWord) -> Result<(u64, bool)> {
    match w.storage_protocol {
        0 => Ok((0, false)),
        1..=3 => Ok((u64::from(w.total_max), true)),
        p => Err(Error::Unavailable {
            what: format!("the claim of Meme {id}: storageProtocol {p} is not a value the pinned code writes"),
            attempts: vec![],
        }),
    }
}

/// The proven values of `keys` in the claim contract's storage at `b_n`.
/// With no keys, the contract's account (and so its code hash) is still
/// proven, once.
fn proven_slots(rpc: &RpcClient, b_n: &Header, keys: &[B256]) -> Result<BTreeMap<B256, U256>> {
    let mut out = BTreeMap::new();
    let chunks: Vec<&[B256]> = if keys.is_empty() { vec![&[]] } else { keys.chunks(KEYS_PER_PROOF).collect() };
    for chunk in chunks {
        let account = rpc.first_ok(&format!("floor proofs at block {}", b_n.number()), "eth_getProof", |ep| {
            let proof = api::get_proof(rpc, ep, MANIFOLD_LAZY_CLAIM, chunk, b_n.hash())?;
            verify_proof_answer(b_n, &proof, chunk).map_err(|e| with_endpoint(rpc, ep, e))
        })?;
        for k in chunk {
            out.insert(*k, account.slot(*k).expect("checked").value);
        }
    }
    Ok(out)
}

fn with_endpoint(rpc: &RpcClient, ep: usize, e: Error) -> Error {
    match e {
        Error::Verify { endpoint: None, error } => Error::verify(Some(&rpc.endpoint(ep).name), error),
        other => other,
    }
}

/// Proves the account of every contract of A_N at `b_n` with its pinned
/// code hash, and for a proxy its EIP-1967 implementation slot and the
/// implementation's code hash (P27 §4.4, P52 §3.2).
///
/// # Errors
///
/// [`Error::Unavailable`] when no server serves a proof that verifies with
/// the pinned code, which a change of code makes permanent.
pub fn prove_code(rpc: &RpcClient, b_n: &Header) -> Result<Vec<ProvenAccount>> {
    let mut out = Vec::new();
    for source in LOG_SOURCES {
        let keys: Vec<B256> = source.implementation.map(|_| EIP1967_IMPLEMENTATION_SLOT).into_iter().collect();
        let account =
            rpc.first_ok(&format!("the code of {} at block {}", source.name, b_n.number()), "eth_getProof", |ep| {
                let proof = api::get_proof(rpc, ep, source.address, &keys, b_n.hash())?;
                verify_code_answer(b_n, &source, &proof).map_err(|e| with_endpoint(rpc, ep, e))
            })?;
        out.push(account);
        if let Some((implementation, code_hash)) = source.implementation {
            rpc.first_ok(&format!("the code of {implementation} at block {}", b_n.number()), "eth_getProof", |ep| {
                let proof = api::get_proof(rpc, ep, implementation, &[], b_n.hash())?;
                verify_account_proof(b_n.state_root(), implementation, code_hash, &proof)
                    .map_err(|e| Error::verify(Some(&rpc.endpoint(ep).name), e))
            })?;
            out.push(ProvenAccount { address: implementation, code_hash, implementation: None });
        }
    }
    Ok(out)
}

/// Verifies an `eth_getProof` answer for a contract of A_N against
/// stateRoot(`b_n`): its pinned code hash and, for a proxy, that its
/// EIP-1967 slot names the pinned implementation.
///
/// # Errors
///
/// [`Error::Verify`] for a proof that fails, another code hash, a missing
/// slot or another implementation.
pub fn verify_code_answer(b_n: &Header, source: &LogSource, proof: &ethverify::AccountProof) -> Result<ProvenAccount> {
    let account = verify_account_proof(b_n.state_root(), source.address, source.code_hash, proof)
        .map_err(|e| Error::verify(None, e))?;
    let implementation = match source.implementation {
        None => None,
        Some((expected, _)) => {
            let slot = account.slot(EIP1967_IMPLEMENTATION_SLOT).ok_or_else(|| {
                Error::verify(
                    None,
                    ethverify::Error::ProofInvalid {
                        address: source.address,
                        slot: Some(EIP1967_IMPLEMENTATION_SLOT),
                        reason: "not in the answer".into(),
                    },
                )
            })?;
            if slot.value != U256::from_be_bytes(word_of_address(expected).0) {
                return Err(Error::verify(
                    None,
                    ethverify::Error::ProofInvalid {
                        address: source.address,
                        slot: Some(EIP1967_IMPLEMENTATION_SLOT),
                        reason: format!("the implementation slot holds {:#x}, the rule pins {expected}", slot.value),
                    },
                ));
            }
            Some(expected)
        }
    };
    Ok(ProvenAccount { address: source.address, code_hash: source.code_hash, implementation })
}

/// Verifies an `eth_getProof` answer of the claim contract against
/// stateRoot(`b_n`), and that it proves every key of `keys`.
///
/// # Errors
///
/// [`Error::Verify`] for a proof that fails, the wrong code hash, or a key
/// the answer left out.
pub fn verify_proof_answer(b_n: &Header, proof: &ethverify::AccountProof, keys: &[B256]) -> Result<VerifiedAccount> {
    let account = verify_account_proof(b_n.state_root(), MANIFOLD_LAZY_CLAIM, MANIFOLD_CODE_HASH, proof)
        .map_err(|e| Error::verify(None, e))?;
    if let Some(k) = keys.iter().find(|k| account.slot(**k).is_none()) {
        return Err(Error::verify(
            None,
            ethverify::Error::ProofInvalid {
                address: MANIFOLD_LAZY_CLAIM,
                slot: Some(*k),
                reason: "not in the answer".into(),
            },
        ));
    }
    Ok(account)
}

/// The calldata of `getClaimForToken(The Memes, id)`.
#[must_use]
pub fn get_claim_for_token_call(id: u64) -> Vec<u8> {
    let mut data = GET_CLAIM_FOR_TOKEN.to_vec();
    data.extend_from_slice(word_of_address(MEMES.address).as_slice());
    data.extend_from_slice(B256::from(U256::from(id)).as_slice());
    data
}

/// `(instanceId, total, totalMax, storageProtocol)` from the ABI-encoded
/// answer of `getClaimForToken`: `(uint256, Claim)` where `Claim` holds a
/// string, so it is encoded behind an offset. A server's answer: every
/// offset and width is checked, nothing can overflow or panic.
///
/// # Errors
///
/// [`Error::Config`] for an answer too short for its offset, an offset
/// that does not fit, or a field wider than its type.
pub fn decode_get_claim_for_token(ret: &[u8]) -> Result<(U256, u32, u32, u8)> {
    let bad = |what: &str| Error::Config(format!("getClaimForToken answer: {what}"));
    let word = |i: usize| -> Result<U256> {
        let start = i.checked_mul(32).ok_or_else(|| bad("offset overflows"))?;
        let end = start.checked_add(32).ok_or_else(|| bad("offset overflows"))?;
        ret.get(start..end).map(U256::from_be_slice).ok_or_else(|| bad("too short"))
    };
    let narrow = |w: U256, bits: usize| -> Result<u64> {
        if w.bit_len() > bits {
            return Err(bad("a field wider than its type"));
        }
        Ok(w.as_limbs()[0])
    };
    let instance = word(0)?;
    let offset = word(1)?;
    let base = usize::try_from(offset).map_err(|_| bad("bad offset"))? / 32;
    let at = |k: usize| base.checked_add(k).ok_or_else(|| bad("offset overflows"));
    let total = narrow(word(at(0)?)?, 32)? as u32;
    let total_max = narrow(word(at(1)?)?, 32)? as u32;
    let protocol = narrow(word(at(5)?)?, 8)? as u8;
    Ok((instance, total, total_max, protocol))
}

/// P53 §4.4's `floorsHash`: keccak256 of the CE `list<(uint256 memeId,
/// uint64 totalMax)>` of the read set, ascending by id: a `uint32` count,
/// then each id as 32 big-endian bytes and each `totalMax` as 8.
#[must_use]
pub fn floors_hash(entries: &[FloorEntry]) -> B256 {
    let mut sorted: Vec<&FloorEntry> = entries.iter().collect();
    sorted.sort_by_key(|e| e.meme_id);
    let mut b = Vec::with_capacity(4 + 40 * sorted.len());
    b.extend_from_slice(&(sorted.len() as u32).to_be_bytes());
    for e in sorted {
        b.extend_from_slice(B256::from(U256::from(e.meme_id)).as_slice());
        b.extend_from_slice(&e.total_max.to_be_bytes());
    }
    keccak256(&b)
}

/// The `claim_total_max` map tdh-core takes: one entry per Meme with a
/// claim. A Meme without one is left out, which tdh-core reads as no claim
/// (P26 §5.2: `floor = 0` when `totalMax` is 0).
#[must_use]
pub fn claim_total_max(entries: &[FloorEntry]) -> BTreeMap<tdh_core::bignum::U256, u128> {
    entries
        .iter()
        .filter(|e| e.has_claim)
        .map(|e| (tdh_core::bignum::U256::from_u128(u128::from(e.meme_id)), u128::from(e.total_max)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Finding 13: an offset near the top of `usize` is an error, not an
    /// overflow panic; so is a field wider than its type.
    #[test]
    fn a_hostile_eth_call_answer_cannot_panic_the_decoder() {
        let mut ret = vec![0u8; 64];
        // offset = usize::MAX rounded down to a word: base + 5 would overflow.
        ret[32..].copy_from_slice(&U256::from(usize::MAX).to_be_bytes::<32>());
        assert!(decode_get_claim_for_token(&ret).is_err());
        let mut ret = vec![0u8; 64];
        ret[32..].copy_from_slice(&U256::from(usize::MAX - 31 - 5 * 32).to_be_bytes::<32>());
        assert!(decode_get_claim_for_token(&ret).is_err());
        // A total wider than 32 bits.
        let mut ret = vec![0u8; 32 * 8];
        ret[32..64].copy_from_slice(&U256::from(64u8).to_be_bytes::<32>());
        ret[64] = 1;
        assert!(decode_get_claim_for_token(&ret).is_err());
        // A well-formed answer still decodes.
        let mut ret = vec![0u8; 32 * 8];
        ret[32..64].copy_from_slice(&U256::from(64u8).to_be_bytes::<32>());
        ret[64 + 31] = 7;
        ret[96 + 31] = 9;
        ret[64 + 5 * 32 + 31] = 2;
        assert_eq!(decode_get_claim_for_token(&ret).unwrap(), (U256::ZERO, 7, 9, 2));
    }
}
