//! 6529 AI's paid channels (P61 "6529 AI's paid channels: rule version
//! 15", 6529 AI's stage 1 page): CHANNEL_OPEN (0x1010),
//! CHANNEL_CLAIM (0x1012) and CHANNEL_CLOSE_COOP (0x1013), and the queue
//! item AI_CHANNEL_SETTLE (0x0F38). A buyer locks an amount for one
//! provider until an end date, under one voucher key; the provider claims
//! the newest voucher it holds; the channel ends by a close both sides
//! sign, or at `settleAt` by the settle item, which returns the rest to the
//! buyer. What the channels put in a rule version's definition (`open`)
//! and its entry (`entry_params`), their bodies, step 6's rules, and the
//! off-chain AiVoucher and AiChannelClose digests the handlers check. Like
//! the model list (`ai_models`) it names no row: the rule version that
//! opens it is composed outside this crate, from `open` over the definition
//! before it. Tests run it under `Rules::ai_channels_preview`.
//!
//! - **Operations**, each at opVersion 1, in 6529 AI's module 0x10. Each is
//!   wallet-only, principal zero always (header row 2's 0x020C otherwise),
//!   and no grant lists them (a CAPABILITY_GRANT that does fails step 5,
//!   0x010D, as for any code outside the grantable list).
//! - **Signers**: one keyType 1 wallet key, the header's `keyId` its
//!   address word, no `authRef`, and one signature (`one_wallet_key`): key
//!   types 3 to 6 fail 0x0204 naming header field 3, a session key's type 2
//!   0x010E naming header field 5, and a further entry 0x010F naming item 2,
//!   whatever policy the wallet holds.
//! - **Fees**: fee mode 3 alone. Modes 0 to 2 fail 0x0309 and a mode above
//!   3 fails 0x010A, header field 11. The three are among
//!   `sponsor::NO_SPONSOR`, so no allowance lists them (0x010D at step 6).
//! - **Wallet classes** (1.29): CHANNEL_OPEN MONEY (`OPEN_CLASS`),
//!   CHANNEL_CLAIM EVERYDAY (`CLAIM_CLASS`), which the lock doesn't hold, and
//!   CHANNEL_CLOSE_COOP EVERYDAY for the channel's provider and MONEY
//!   otherwise (`close_class`), reading the Channel at step 9. A wallet
//!   with a policy signs them when its own key meets the class by the
//!   minimal-set rule, else 0x0212 naming the signature list: the three
//!   take no co-signer. None is a payment.
//! - **Keys**: `params::KEYS_AI_CHANNELS`, five of 6529 AI's sub-block
//!   0x0B60 to 0x0B7F. Step 6 reads the deposit keys; CHANNEL_OPEN's handler
//!   reads the lifetimes and the grace and stores the time they give in the
//!   channel.
//! - **Records**: the Channel (family 0x1204, schema 1), keyed by `channelId
//!   = ObjectId(txId, 0, 0x1204)` of its CHANNEL_OPEN (`channel_id`), and
//!   its money at `Balance[CHANNEL, channelId, assetId]`, holder kind 7.
//! - `minTxRuleVersion` stays: the channels admit only what the rule
//!   versions before them refused at step 1. 6529 AI's vectors use a
//!   stand-in, `VECTORS_MIN_TX_RULE_VERSION`.

use std::sync::OnceLock;

use crate::codes::{self, Reject};
use crate::hash::{keccak256_parts, B32, ZERO32};
use crate::header::TxHeader;
use crate::ops::code;
use crate::params::{key_type, Param, KEYS_AI_CHANNELS};
use crate::rules::Rules;
use crate::schema::{Registry, Ty, Value};
use crate::versions::Definition;
use crate::wallet_rules::{EscrowRead, WalletOp};
use crate::wave_ops::{body, BodyField};

/// The rule version that opens the channels, as their section's title
/// names it; it moves with the section if the channels wait for a later
/// day's rule version.
pub const RULE_VERSION: u32 = 15;

/// The three operations, in the order `open` adds them.
pub const OPS: [u16; 3] = [code::CHANNEL_OPEN, code::CHANNEL_CLAIM, code::CHANNEL_CLOSE_COOP];

/// The Channel family (4.3), and the object kind a `channelId` names.
pub const FAMILY: u16 = 0x1204;
pub const OBJECT_KIND: u16 = crate::ids::kind::CHANNEL;

/// Holder kind 7, CHANNEL (1.6): a channel's money, the holder its
/// `channelId`.
pub const HOLDER_KIND: u8 = 7;

/// The queue item AI_CHANNEL_SETTLE (4.4), in queue 1, EXPIRY.
pub const SETTLE_ITEM: u16 = 0x0F38;

/// Each signature's CE maximum, 65 bytes: step 1 refuses a longer one
/// (0x0109, detail 0).
pub const SIG_MAX: u32 = 65;

/// A voucher key's type: 1 a secp256k1 key by its address word, 2 an
/// Ed25519 public key.
pub const KEY_SECP256K1: u8 = 1;
pub const KEY_ED25519: u8 = 2;

/// The `minTxRuleVersion` 6529 AI's stage 1 vectors were made with, a
/// stand-in from its providers' page: the chain's stays where it is, and a
/// replay of that file runs under this value, the file's own. The one
/// place that names it.
pub const VECTORS_MIN_TX_RULE_VERSION: u32 = 8;

/// CHANNEL_OPEN's class for a wallet with a policy (1.29): MONEY by its
/// kind, since it locks the buyer's money where the buyer's wallet no
/// longer controls it. No payment: it reads no EverydaySpend and charges no
/// bucket.
pub const OPEN_CLASS: WalletOp = WalletOp::Money;

/// CHANNEL_CLAIM's: EVERYDAY, since it only moves money the channel holds
/// into the provider's address. The wallet's lock does not hold it.
pub const CLAIM_CLASS: WalletOp = WalletOp::Everyday;

/// CHANNEL_CLOSE_COOP's, which reads the Channel its `channelId` names, as
/// an escrow's class reads its Escrow: EVERYDAY for the channel's provider,
/// whose address only takes money in while the rest goes back to the buyer;
/// MONEY for its buyer, whose locked money it pays the provider, and for
/// any other wallet or no channel, which the handler then refuses. The
/// wallet's lock holds a provider's close.
pub const CLOSE_PROVIDER_CLASS: WalletOp = WalletOp::Everyday;
pub const CLOSE_OTHER_CLASS: WalletOp = WalletOp::Money;

/// CHANNEL_CLOSE_COOP's class from the read of its Channel (`read`,
/// `wallet_rules::EscrowRead`): `None` when it was not read, which step 9
/// refuses rather than guess.
pub fn close_class(read: EscrowRead) -> Option<WalletOp> {
    match read {
        EscrowRead::NotRead => None,
        EscrowRead::Channel { provider_is_wallet: true } => Some(CLOSE_PROVIDER_CLASS),
        _ => Some(CLOSE_OTHER_CLASS),
    }
}

/// Puts the channels' operations into `d`, over the definition before it:
/// each at opVersion 1, wallet-only, principal zero always. It only adds,
/// and adding them twice changes nothing. The settle item needs no
/// definition field: only CHANNEL_OPEN queues it.
pub fn open(d: &mut Definition) {
    fn add(list: &mut Vec<u16>, c: u16) {
        if !list.contains(&c) {
            list.push(c);
        }
    }
    for c in OPS {
        if !d.ops.contains(&(c, 1)) {
            d.ops.push((c, 1));
        }
        add(&mut d.wallet_only_ops, c);
        add(&mut d.principal_zero_ops, c);
        add(&mut d.principal_zero_only_ops, c);
    }
}

/// Whether `op_type` is one of the channels' three, which take one keyType
/// 1 wallet key and one signature whatever the rule set's key types,
/// `maxCosigners` and the wallet's policy (`envelope::check_header`,
/// `check_signature_list`). Step 1 refuses the three under a rule set that
/// doesn't run them, so the rule reaches only one that does.
pub fn one_wallet_key(op_type: u16) -> bool {
    OPS.contains(&op_type)
}

/// The opening row's entry values for `KEYS_AI_CHANNELS`, keys ascending:
/// CH_MIN_DEPOSIT 0.1 and CH_MAX_DEPOSIT 10 $fake6529 (1e17 and 1e19 base
/// units), CH_MIN_LIFETIME an hour, CH_MAX_LIFETIME 90 days and CH_GRACE
/// 24 hours, in ms.
pub const ENTRY: [(u16, u128); 5] = [
    (0x0B60, 100_000_000_000_000_000),
    (0x0B61, 10_000_000_000_000_000_000),
    (0x0B63, 3_600_000),
    (0x0B64, 7_776_000_000),
    (0x0B65, 86_400_000),
];

/// The keys the row that opens the channels registers, its `keys_added`.
pub const KEYS: [u16; 5] = KEYS_AI_CHANNELS;

/// The opening row's entry params (3.3), each at its key's CE width.
pub fn entry_params() -> Vec<Param> {
    debug_assert!(ENTRY.iter().map(|(k, _)| *k).eq(KEYS_AI_CHANNELS));
    ENTRY
        .iter()
        .filter_map(|&(k, v)| {
            let w = key_type(k)?.width();
            Some((k, v.to_be_bytes().get(16usize.checked_sub(w)?..)?.to_vec()))
        })
        .collect()
}

body! {
    /// CHANNEL_OPEN (0x1010): the buyer locks `amount` for `provider` until
    /// `expiresAt`, under one voucher key.
    ChannelOpen {
        /// The provider's address word.
        provider: B32 = "provider",
        /// The amount to lock, from CH_MIN_DEPOSIT to CH_MAX_DEPOSIT.
        amount: u128 = "amount",
        /// The end date, ms.
        expires_at: u64 = "expiresAt",
        /// `KEY_SECP256K1` or `KEY_ED25519`.
        key_type: u8 = "keyType",
        /// The voucher key: an address word, or an Ed25519 public key.
        key: B32 = "key",
    }
}

body! {
    /// CHANNEL_CLAIM (0x1012): the provider claims the newest voucher of
    /// one channel, the AiVoucher's own fields and the voucher key's
    /// signature.
    ChannelClaim {
        channel_id: B32 = "channelId",
        /// The total the buyer owes on the channel so far.
        cumulative: u128 = "cumulative",
        /// What this voucher adds to the last; at most `cumulative`.
        increase: u128 = "increase",
        seq: u64 = "seq",
        /// The digest of the newest receipt the buyer accepted.
        last_receipt: B32 = "lastReceipt",
        /// The earliest block time the voucher can be claimed at, ms.
        issued_at: u64 = "issuedAt",
        /// 65 bytes for a secp256k1 key, 64 for an Ed25519 key.
        signature: Vec<u8> = "signature",
    }
}

body! {
    /// CHANNEL_CLOSE_COOP (0x1013): close a channel at a total both sides
    /// signed. The side whose wallet sends it may leave its own signature
    /// empty.
    ChannelCloseCoop {
        channel_id: B32 = "channelId",
        /// What the provider takes in all.
        final_paid: u128 = "finalPaid",
        /// The voucher key's signature over the AiChannelClose, or empty.
        payer_sig: Vec<u8> = "payerSig",
        /// The provider's wallet's secp256k1 signature, or empty.
        provider_sig: Vec<u8> = "providerSig",
        /// The close counts while the block's time is below it, ms.
        valid_until: u64 = "validUntil",
    }
}

/// A channel's id: `ObjectId(txId, 0, 0x1204)` of its CHANNEL_OPEN.
pub fn channel_id(tx_id: &B32) -> B32 {
    crate::ids::object_id(tx_id, 0, OBJECT_KIND)
}

/// Whether `w` is an address word: 12 zero bytes, then an address that is
/// not zero. The zero word is not one.
pub fn is_address_word(w: &B32) -> bool {
    w[..12] == [0; 12] && w[12..] != [0; 20]
}

/// A voucher key's signature by its form alone (CHANNEL_CLAIM's step-6
/// check 3, and a close's `payerSig`): 64 or 65 bytes, else 0x0109 naming
/// `field`; 65 of the secp256k1 form (`v` 27 or 28, `r` from 1 to n - 1,
/// `s` from 1 to n/2) or 64 with Ed25519's `s` below the group order, else
/// 0x010D naming `field`.
pub fn check_sig_form(sig: &[u8], field: u32) -> Result<(), Reject> {
    if let Ok(s) = <&[u8; 65]>::try_from(sig) {
        if !crate::sig::is_canonical_secp256k1(s) {
            return Err(Reject::field(codes::FIELD_RULE, field, 0));
        }
        return Ok(());
    }
    if let Ok(s) = <&[u8; 64]>::try_from(sig) {
        if !crate::sig::is_canonical_ed25519(s) {
            return Err(Reject::field(codes::FIELD_RULE, field, 0));
        }
        return Ok(());
    }
    Err(Reject::field(codes::FIELD_BOUND, field, 0))
}

/// Whether `key` is a voucher key of `key_type` by its form: for keyType 1
/// an address word; for keyType 2 an Ed25519 public key in canonical
/// encoding that decodes and is not of small order. False for another
/// type.
pub fn is_voucher_key(key_type: u8, key: &B32) -> bool {
    match key_type {
        KEY_SECP256K1 => is_address_word(key),
        KEY_ED25519 => crate::sig::is_enrollable_ed25519_key(key),
        _ => false,
    }
}

/// CHANNEL_OPEN's step 6, four checks in field order, on the header and the
/// body alone, with the deposit keys of `rules`:
/// 1. `provider` an address word and not the signer's own, the header's
///    `keyId` (0x010D, field 1);
/// 2. `CH_MIN_DEPOSIT <= amount <= CH_MAX_DEPOSIT` (0x0109, field 2);
/// 3. `keyType` 1 or 2 (0x010A, field 4);
/// 4. for keyType 1 `key` an address word, for keyType 2 an Ed25519 public
///    key in canonical encoding that is not of small order (0x010D, field
///    5).
pub fn check_open(o: &ChannelOpen, h: &TxHeader, rules: &Rules) -> Result<(), Reject> {
    if !is_address_word(&o.provider) || o.provider == h.key_id {
        return Err(Reject::field(codes::FIELD_RULE, 1, 0));
    }
    if !(rules.ch_min_deposit..=rules.ch_max_deposit).contains(&o.amount) {
        return Err(Reject::field(codes::FIELD_BOUND, 2, 0));
    }
    if !matches!(o.key_type, KEY_SECP256K1 | KEY_ED25519) {
        return Err(Reject::field(codes::BAD_ENUM, 4, 0));
    }
    if !is_voucher_key(o.key_type, &o.key) {
        return Err(Reject::field(codes::FIELD_RULE, 5, 0));
    }
    Ok(())
}

/// CHANNEL_CLAIM's step 6, in field order:
/// 1. `channelId` not zero (0x010D, field 1);
/// 2. `increase <= cumulative` (0x010D, field 3);
/// 3. `signature` of a voucher key's forms (`check_sig_form`, field 7).
pub fn check_claim(o: &ChannelClaim) -> Result<(), Reject> {
    if o.channel_id == ZERO32 {
        return Err(Reject::field(codes::FIELD_RULE, 1, 0));
    }
    if o.increase > o.cumulative {
        return Err(Reject::field(codes::FIELD_RULE, 3, 0));
    }
    check_sig_form(&o.signature, 7)
}

/// CHANNEL_CLOSE_COOP's step 6, in field order:
/// 1. `channelId` not zero (0x010D, field 1);
/// 2. `payerSig` empty or of a voucher key's forms (`check_sig_form`,
///    field 3);
/// 3. `providerSig` empty or exactly 65 bytes (0x0109, field 4) of the
///    secp256k1 form (0x010D, field 4);
/// 4. not both empty (0x010D, field 4).
pub fn check_close(o: &ChannelCloseCoop) -> Result<(), Reject> {
    if o.channel_id == ZERO32 {
        return Err(Reject::field(codes::FIELD_RULE, 1, 0));
    }
    if !o.payer_sig.is_empty() {
        check_sig_form(&o.payer_sig, 3)?;
    }
    if !o.provider_sig.is_empty() {
        let Ok(s) = <&[u8; 65]>::try_from(o.provider_sig.as_slice()) else {
            return Err(Reject::field(codes::FIELD_BOUND, 4, 0));
        };
        if !crate::sig::is_canonical_secp256k1(s) {
            return Err(Reject::field(codes::FIELD_RULE, 4, 0));
        }
    }
    if o.payer_sig.is_empty() && o.provider_sig.is_empty() {
        return Err(Reject::field(codes::FIELD_RULE, 4, 0));
    }
    Ok(())
}

// ------------------------------------------------ vouchers and closes

/// The structs of 6529 AI's own EIP-712 domain that the channels sign
/// under: the domain, AiVoucher and AiChannelClose, the 6529 AI client's
/// types as its `ai-pay` crate signs them. No transaction signs under the
/// domain, so they stay out of the operation registry.
fn off_chain_types() -> &'static Registry {
    static R: OnceLock<Registry> = OnceLock::new();
    R.get_or_init(|| {
        Registry::with_structs(vec![
            ("EIP712Domain", vec![("name", Ty::Str(64)), ("version", Ty::Str(8)), ("salt", Ty::BytesN(32))]),
            (
                "AiVoucher",
                vec![
                    ("channelId", Ty::BytesN(32)),
                    ("provider", Ty::BytesN(32)),
                    ("networkId", Ty::BytesN(32)),
                    ("cumulative", Ty::Uint(128)),
                    ("increase", Ty::Uint(128)),
                    ("seq", Ty::Uint(64)),
                    ("lastReceipt", Ty::BytesN(32)),
                    ("issuedAt", Ty::Uint(64)),
                    ("issuedAtSeconds", Ty::Uint(64)),
                ],
            ),
            (
                "AiChannelClose",
                vec![
                    ("channelId", Ty::BytesN(32)),
                    ("provider", Ty::BytesN(32)),
                    ("networkId", Ty::BytesN(32)),
                    ("finalPaid", Ty::Uint(128)),
                    ("validUntil", Ty::Uint(64)),
                    ("validUntilSeconds", Ty::Uint(64)),
                ],
            ),
        ])
    })
}

/// AiVoucher's `encodeType`.
pub fn voucher_encode_type() -> &'static str {
    off_chain_types().encode_type("AiVoucher")
}

/// AiChannelClose's `encodeType`.
pub fn close_encode_type() -> &'static str {
    off_chain_types().encode_type("AiChannelClose")
}

/// 6529 AI's domain separator, `EIP712Domain(string name,string
/// version,bytes32 salt)` = {"6529 AI", "1", `registryDomain("6529-ai")`}:
/// the domain of 1.17's ChainServingGrant (`ai_ops::grant_domain_separator`).
pub fn domain_separator() -> B32 {
    crate::ai_ops::grant_domain_separator()
}

/// `keccak256(0x1901 || domainSeparator || hashStruct(name, msg))`; `None`
/// when the message doesn't fit its type, which no body this crate decodes
/// can do.
fn off_chain_digest(name: &str, msg: &Value) -> Option<B32> {
    let h = off_chain_types().hash_struct(name, msg).ok()?;
    Some(keccak256_parts(&[b"\x19\x01", &domain_separator(), &h]))
}

/// The AiVoucher a claim's body carries, as the chain rebuilds it: the
/// channel's `provider`, the chain's own `network_id`, and `issuedAt / 1000`
/// rounded down as `issuedAtSeconds`, with the body's other fields.
pub fn voucher_digest(network_id: &B32, provider: &B32, c: &ChannelClaim) -> Option<B32> {
    let msg = Value::Struct(vec![
        Value::b32(&c.channel_id),
        Value::b32(provider),
        Value::b32(network_id),
        Value::Uint(c.cumulative),
        Value::Uint(c.increase),
        Value::Uint(c.seq.into()),
        Value::b32(&c.last_receipt),
        Value::Uint(c.issued_at.into()),
        Value::Uint((c.issued_at / 1_000).into()),
    ]);
    off_chain_digest("AiVoucher", &msg)
}

/// The AiChannelClose both sides of a close sign, rebuilt the same way:
/// the channel's `provider`, the chain's `network_id` and `validUntil /
/// 1000` rounded down as `validUntilSeconds`.
pub fn close_digest(network_id: &B32, provider: &B32, c: &ChannelCloseCoop) -> Option<B32> {
    let msg = Value::Struct(vec![
        Value::b32(&c.channel_id),
        Value::b32(provider),
        Value::b32(network_id),
        Value::Uint(c.final_paid),
        Value::Uint(c.valid_until.into()),
        Value::Uint((c.valid_until / 1_000).into()),
    ]);
    off_chain_digest("AiChannelClose", &msg)
}

/// Whether `sig` verifies over `digest` under a channel's voucher key: for
/// keyType 1, 65 bytes that recover by secp256k1 to the key's address; for
/// keyType 2, 64 bytes that verify under ZIP-215, the key decoding and not
/// of small order. False for any other length, key type or failure: never
/// an error.
pub fn voucher_key_verifies(v: &impl crate::sig::Verifier, key_type: u8, key: &B32, digest: &B32, sig: &[u8]) -> bool {
    match key_type {
        KEY_SECP256K1 => {
            let Ok(s) = <&[u8; 65]>::try_from(sig) else { return false };
            if !is_address_word(key) {
                return false;
            }
            v.recover_secp256k1(digest, s).is_ok_and(|a| a[..] == key[12..])
        }
        KEY_ED25519 => {
            let Ok(s) = <&[u8; 64]>::try_from(sig) else { return false };
            crate::sig::is_canonical_ed25519(s)
                && crate::sig::is_enrollable_ed25519_key(key)
                && v.verify_ed25519(key, digest, s).is_ok()
        }
        _ => false,
    }
}

/// Whether a provider wallet's 65-byte `sig` recovers by secp256k1 over
/// `digest` to `provider`'s address word: a close's `providerSig`. False
/// for any other length or a failure.
pub fn provider_sig_verifies(v: &impl crate::sig::Verifier, provider: &B32, digest: &B32, sig: &[u8]) -> bool {
    voucher_key_verifies(v, KEY_SECP256K1, provider, digest, sig)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::{hex, unhex32};

    fn b32(s: &str) -> B32 {
        unhex32(s).unwrap()
    }

    /// The three primary types and their type hashes, as P61's section
    /// gives their ends and 6529 AI's vectors give them whole.
    #[test]
    fn the_primary_types_are_the_sections() {
        let r = crate::schema::registry();
        for (c, name, body) in [
            (
                code::CHANNEL_OPEN,
                "ChannelOpen",
                "ChannelOpenBody(bytes32 provider,uint128 amount,uint64 expiresAt,uint8 keyType,bytes32 key)",
            ),
            (
                code::CHANNEL_CLAIM,
                "ChannelClaim",
                "ChannelClaimBody(bytes32 channelId,uint128 cumulative,uint128 increase,uint64 seq,\
                 bytes32 lastReceipt,uint64 issuedAt,bytes signature)",
            ),
            (
                code::CHANNEL_CLOSE_COOP,
                "ChannelCloseCoop",
                "ChannelCloseCoopBody(bytes32 channelId,uint128 finalPaid,bytes payerSig,bytes providerSig,\
                 uint64 validUntil)",
            ),
        ] {
            let o = r.op(c).unwrap();
            assert_eq!(o.primary, Some(name));
            let t = r.encode_type(name);
            assert!(t.starts_with(&format!("{name}(TxHeader header,{name}Body body){body}TxHeader(")), "{t}");
        }
        let th = |n: &str| hex(&r.type_hash(n));
        assert_eq!(th("ChannelOpen"), "0xa50895b740252bf78b3d6e3804f7b7e1376f741d862bac6d384b02d54649c10e");
        assert_eq!(th("ChannelClaim"), "0x8205c38b10b720a7d140563a5562c78c078dfae56d1da987fa7165f72aeaf4f1");
        assert_eq!(th("ChannelCloseCoop"), "0xcde48c70481f1752e08e91663efcd30adc035775ecfefe51ef02d2f81ca58634");
    }

    /// The off-chain domain and types, as 6529 AI's page and its vectors'
    /// `offChainDomain` and `offChainTypes` give them.
    #[test]
    fn the_off_chain_domain_and_types_are_the_pages() {
        assert_eq!(
            hex(&crate::ai_ops::registry_domain()),
            "0x01f526c73688025024ae60ff78aaf44cb0b2a5e53dac8176aff293f02c3f3004"
        );
        assert_eq!(hex(&domain_separator()), "0x19415e644af0cf78d45472e8576773e374c10f390a7462d0566b267e50715eb9");
        assert_eq!(
            voucher_encode_type(),
            "AiVoucher(bytes32 channelId,bytes32 provider,bytes32 networkId,uint128 cumulative,uint128 increase,\
             uint64 seq,bytes32 lastReceipt,uint64 issuedAt,uint64 issuedAtSeconds)"
        );
        assert_eq!(
            close_encode_type(),
            "AiChannelClose(bytes32 channelId,bytes32 provider,bytes32 networkId,uint128 finalPaid,\
             uint64 validUntil,uint64 validUntilSeconds)"
        );
    }

    #[test]
    fn open_adds_the_three_operations_and_nothing_else() {
        let r = Rules::market_preview([1; 32]);
        let b = Definition::of(&r);
        let mut d = b.clone();
        open(&mut d);
        for c in OPS {
            assert!(d.runs(c, 1) && !b.runs(c, 1), "0x{c:04X}");
            assert!(d.wallet_only_ops.contains(&c), "0x{c:04X}");
            assert!(d.principal_zero_ops.contains(&c) && d.principal_zero_only_ops.contains(&c), "0x{c:04X}");
            assert!(!d.grant_ops.contains(&c), "0x{c:04X}: no grant lists it");
        }
        let kept = Definition {
            ops: b.ops.clone(),
            wallet_only_ops: b.wallet_only_ops.clone(),
            principal_zero_ops: b.principal_zero_ops.clone(),
            principal_zero_only_ops: b.principal_zero_only_ops.clone(),
            ..d.clone()
        };
        assert_eq!(kept, b, "nothing else moves");
        let mut again = d.clone();
        open(&mut again);
        assert_eq!(again, d, "a second open changes nothing");
    }

    /// Row 15 is the row that opens the channels: no row before it runs a
    /// channel operation or registers a channel key, so rule versions 1 to
    /// 14 are as they were; row 15, and the switch after it, which keeps
    /// the last row's definition (3.6), run the three and register the
    /// five; rule set L does neither.
    #[test]
    fn row_15_opens_the_channels() {
        for v in 1..=crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
            let d = crate::versions::definition(v).unwrap();
            for c in OPS {
                assert_eq!(d.ops.iter().any(|(op, _)| *op == c), v >= RULE_VERSION, "rule version {v}, 0x{c:04X}");
            }
            for k in KEYS {
                assert_eq!(crate::params::is_registered(v, k), v >= RULE_VERSION, "rule version {v}, 0x{k:04X}");
            }
        }
        for k in KEYS {
            assert!(!crate::params::KEYS_NOT_OPENED.contains(&k));
            assert!(!crate::params::registered_keys_l(1).contains(&k));
        }
        let l = crate::versions::Definition::later();
        assert!(OPS.iter().all(|c| !l.ops.iter().any(|(op, _)| op == c)), "rule set L");
    }

    #[test]
    fn the_preview_runs_the_channels_with_their_entry() {
        let r = Rules::ai_channels_preview([3; 32]);
        assert_eq!(r.version, RULE_VERSION);
        assert!(r.ai_channels());
        for c in OPS {
            assert!(r.runs(c, 1), "0x{c:04X}");
        }
        assert_eq!(
            (r.ch_min_deposit, r.ch_max_deposit, r.ch_min_lifetime, r.ch_max_lifetime, r.ch_grace),
            (10u128.pow(17), 10u128.pow(19), 3_600_000, 90 * 86_400_000, 86_400_000)
        );
        for k in KEYS {
            assert!(r.registered().contains(&k), "0x{k:04X}");
        }
        assert_eq!(r.faults(), Vec::<String>::new());
        assert_eq!(r.min_tx_rule_version, 1, "the chain's minTxRuleVersion stays");
        let row15 = crate::versions::definition(RULE_VERSION).unwrap();
        let mut d = row15.clone();
        open(&mut d);
        assert_eq!(Definition::of(&r), d, "row 15 with the channels");
        assert_eq!(&d, row15, "row 15 opens them already");
    }

    /// 3.2 [15]'s five rules, each at its edge and one past it.
    #[test]
    fn the_keys_rules() {
        let r = Rules::ai_channels_preview([3; 32]);
        let year = 365 * 86_400_000u64;
        type Case = (fn(&mut Rules), &'static str);
        let cases: [Case; 6] = [
            (|r| r.ch_min_deposit = r.ch_max_deposit + 1, "CH_MIN_DEPOSIT at most CH_MAX_DEPOSIT"),
            (|r| (r.ch_min_deposit, r.ch_max_deposit) = (0, 0), "CH_MAX_DEPOSIT from 1 base unit to 21e27"),
            (|r| r.ch_max_deposit = crate::rules::SUPPLY_CAP + 1, "CH_MAX_DEPOSIT from 1 base unit to 21e27"),
            (|r| r.ch_min_lifetime = r.ch_max_lifetime + 1, "CH_MIN_LIFETIME at most CH_MAX_LIFETIME"),
            (|r| r.ch_grace = 0, "CH_GRACE above 0"),
            (|r| r.ch_max_lifetime = 365 * 86_400_000 - r.ch_grace + 1, "CH_MAX_LIFETIME + CH_GRACE at most 365 days"),
        ];
        for (f, why) in cases {
            let mut bad = r.clone();
            f(&mut bad);
            assert!(bad.faults().iter().any(|x| x == why), "{why}: {:?}", bad.faults());
        }
        let edges: [fn(&mut Rules); 4] = [
            |r| r.ch_min_deposit = r.ch_max_deposit,
            |r| (r.ch_min_deposit, r.ch_max_deposit) = (1, 1),
            |r| r.ch_max_deposit = crate::rules::SUPPLY_CAP,
            |r| (r.ch_min_lifetime, r.ch_max_lifetime, r.ch_grace) = (5, 5, 365 * 86_400_000 - 5),
        ];
        for f in edges {
            let mut ok = r.clone();
            f(&mut ok);
            assert_eq!(ok.faults(), Vec::<String>::new());
        }
        let mut wrap = r.clone();
        wrap.ch_max_lifetime = u64::MAX;
        assert!(wrap.faults().iter().any(|x| x == "CH_MAX_LIFETIME + CH_GRACE at most 365 days"));
        assert!(year > r.ch_max_lifetime + r.ch_grace);
        // Without the keys registered, no rule reads them.
        let none = Rules { ch_grace: 0, ..Rules::market_preview([3; 32]) };
        assert!(!none.faults().iter().any(|x| x.starts_with("CH_")));
    }

    #[test]
    fn the_entry_sets_the_five_keys_at_their_widths() {
        let p = entry_params();
        assert_eq!(p.iter().map(|(k, _)| *k).collect::<Vec<_>>(), KEYS.to_vec());
        assert_eq!(p[0].1.len(), 16);
        assert_eq!(p[4].1.len(), 8);
        assert_eq!(KEYS, [0x0B60, 0x0B61, 0x0B63, 0x0B64, 0x0B65]);
    }

    fn header(key_id: B32) -> TxHeader {
        TxHeader { key_id, ..TxHeader::default() }
    }

    fn word(b: u8) -> B32 {
        let mut w = [0; 32];
        w[12..].copy_from_slice(&[b; 20]);
        w
    }

    /// Step 6's refusals, each at its edge.
    #[test]
    fn open_step_6() {
        let r = Rules::ai_channels_preview([3; 32]);
        let me = word(0xA1);
        let h = header(me);
        let ed = b32("9a9be6f480fc2a05530f2ffca5be45b90276f69003c99b1dbedc0c89ef647aea");
        let ok = ChannelOpen { provider: word(0xB2), amount: r.ch_min_deposit, expires_at: 1, key_type: 2, key: ed };
        assert_eq!(check_open(&ok, &h, &r), Ok(()));
        assert_eq!(check_open(&ChannelOpen { amount: r.ch_max_deposit, ..ok.clone() }, &h, &r), Ok(()));
        let code = |o: ChannelOpen| check_open(&o, &h, &r).map_err(|e| (e.code, e.detail));
        assert_eq!(code(ChannelOpen { provider: ZERO32, ..ok.clone() }), Err((0x010D, 0x1_0000)));
        assert_eq!(code(ChannelOpen { provider: me, ..ok.clone() }), Err((0x010D, 0x1_0000)));
        assert_eq!(code(ChannelOpen { provider: [1; 32], ..ok.clone() }), Err((0x010D, 0x1_0000)));
        assert_eq!(code(ChannelOpen { amount: r.ch_min_deposit - 1, ..ok.clone() }), Err((0x0109, 0x2_0000)));
        assert_eq!(code(ChannelOpen { amount: r.ch_max_deposit + 1, ..ok.clone() }), Err((0x0109, 0x2_0000)));
        for t in [0, 3, 255] {
            assert_eq!(code(ChannelOpen { key_type: t, ..ok.clone() }), Err((0x010A, 0x4_0000)));
        }
        assert_eq!(code(ChannelOpen { key_type: 1, ..ok.clone() }), Err((0x010D, 0x5_0000)));
        assert_eq!(code(ChannelOpen { key_type: 1, key: word(0xC3), ..ok.clone() }), Ok(()));
        assert_eq!(code(ChannelOpen { key_type: 1, key: ZERO32, ..ok.clone() }), Err((0x010D, 0x5_0000)));
        // The identity, of small order.
        let mut small = [0u8; 32];
        small[0] = 1;
        assert_eq!(code(ChannelOpen { key: small, ..ok.clone() }), Err((0x010D, 0x5_0000)));
    }

    /// 64 bytes whose `s`, little-endian, is below the group order.
    fn ed_sig() -> Vec<u8> {
        let mut s = vec![0x11; 64];
        s[63] = 0;
        s
    }

    fn secp_sig(s_high: bool, v: u8) -> Vec<u8> {
        let mut s = vec![0x11; 65];
        s[32] = if s_high { 0xff } else { 0x11 };
        s[64] = v;
        s
    }

    #[test]
    fn claim_and_close_step_6() {
        let ok = ChannelClaim {
            channel_id: [7; 32],
            cumulative: 5,
            increase: 5,
            seq: 1,
            last_receipt: ZERO32,
            issued_at: 1,
            signature: secp_sig(false, 27),
        };
        let code = |o: ChannelClaim| check_claim(&o).map_err(|e| (e.code, e.detail));
        assert_eq!(code(ok.clone()), Ok(()));
        assert_eq!(code(ChannelClaim { signature: ed_sig(), ..ok.clone() }), Ok(()));
        assert_eq!(code(ChannelClaim { channel_id: ZERO32, ..ok.clone() }), Err((0x010D, 0x1_0000)));
        assert_eq!(code(ChannelClaim { increase: 6, ..ok.clone() }), Err((0x010D, 0x3_0000)));
        for n in [0, 1, 63, 66] {
            assert_eq!(code(ChannelClaim { signature: vec![1; n], ..ok.clone() }), Err((0x0109, 0x7_0000)), "{n}");
        }
        assert_eq!(code(ChannelClaim { signature: secp_sig(true, 27), ..ok.clone() }), Err((0x010D, 0x7_0000)));
        assert_eq!(code(ChannelClaim { signature: secp_sig(false, 29), ..ok.clone() }), Err((0x010D, 0x7_0000)));
        assert_eq!(code(ChannelClaim { signature: vec![0xff; 64], ..ok.clone() }), Err((0x010D, 0x7_0000)));

        let close = ChannelCloseCoop {
            channel_id: [7; 32],
            final_paid: 1,
            payer_sig: ed_sig(),
            provider_sig: vec![],
            valid_until: 1,
        };
        let code = |o: ChannelCloseCoop| check_close(&o).map_err(|e| (e.code, e.detail));
        assert_eq!(code(close.clone()), Ok(()));
        let wallet_only = ChannelCloseCoop { payer_sig: vec![], provider_sig: secp_sig(false, 28), ..close.clone() };
        assert_eq!(code(wallet_only), Ok(()));
        assert_eq!(code(ChannelCloseCoop { channel_id: ZERO32, ..close.clone() }), Err((0x010D, 0x1_0000)));
        assert_eq!(code(ChannelCloseCoop { payer_sig: vec![1; 63], ..close.clone() }), Err((0x0109, 0x3_0000)));
        let high = ChannelCloseCoop { payer_sig: secp_sig(true, 27), ..close.clone() };
        assert_eq!(code(high), Err((0x010D, 0x3_0000)));
        assert_eq!(code(ChannelCloseCoop { provider_sig: ed_sig(), ..close.clone() }), Err((0x0109, 0x4_0000)));
        assert_eq!(
            code(ChannelCloseCoop { provider_sig: secp_sig(true, 27), ..close.clone() }),
            Err((0x010D, 0x4_0000))
        );
        assert_eq!(code(ChannelCloseCoop { payer_sig: vec![], ..close.clone() }), Err((0x010D, 0x4_0000)));
    }

    /// 1.29's classes as the section gives them, through the table step 9
    /// reads (`wallet_rules::wallet_op_in`): a close's from its Channel.
    #[test]
    fn the_classes() {
        use crate::ops::Op;
        use crate::wallet_rules::{escrow_read, wallet_op_in, EscrowFacts};
        let r = Rules::ai_channels_preview([3; 32]);
        let class = |op: &Op, read| wallet_op_in(op, 0, &r, read);
        let open = Op::ChannelOpen(ChannelOpen::default());
        let claim = Op::ChannelClaim(ChannelClaim::default());
        let close = Op::ChannelCloseCoop(ChannelCloseCoop { channel_id: [7; 32], ..ChannelCloseCoop::default() });
        assert_eq!(class(&open, EscrowRead::NotRead), Some(WalletOp::Money));
        assert_eq!(class(&claim, EscrowRead::NotRead), Some(WalletOp::Everyday));
        assert_eq!(escrow_read(&close), Some([7; 32]));
        assert_eq!((escrow_read(&open), escrow_read(&claim)), (None, None));
        assert_eq!(class(&close, EscrowRead::NotRead), None, "a close's class needs its Channel");
        let mine = EscrowRead::Channel { provider_is_wallet: true };
        let theirs = EscrowRead::Channel { provider_is_wallet: false };
        assert_eq!(class(&close, mine), Some(WalletOp::Everyday));
        assert_eq!(class(&close, theirs), Some(WalletOp::Money));
        assert_eq!(class(&close, EscrowRead::Absent), Some(WalletOp::Money));
        let escrow = EscrowRead::Found(EscrowFacts { asset_id: r.currency_asset, refund_to_wallet: true });
        assert_eq!(class(&close, escrow), Some(WalletOp::Money), "an Escrow's facts are no Channel's");
        assert_eq!(close_class(mine), Some(CLOSE_PROVIDER_CLASS));
    }

    /// 3.2's commit count with the settle item in queue 1: 23,500 RU and 5
    /// records, sparser than ESCROW_END's first class, so the preview
    /// counts row 15's 8,022 and the commit rule holds.
    #[test]
    fn the_settle_item_keeps_the_commit_count() {
        let r = Rules::ai_channels_preview([3; 32]);
        assert_eq!(crate::commit_joint::joint_commit_records(&r, false).0, 8_022);
        assert_eq!(r.system_commit_records().0, 8_022);
        assert!(r.commit_rule_holds());
    }

    #[test]
    fn a_channel_id_is_its_opening_object_id() {
        let t = [9; 32];
        assert_eq!(channel_id(&t), crate::ids::object_id(&t, 0, 0x1204));
        assert_eq!(OBJECT_KIND, FAMILY);
    }
}
