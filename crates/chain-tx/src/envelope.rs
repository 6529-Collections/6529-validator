//! The signed envelope, SignedTx v1 (the network P28 §7, P40 §2):
//!
//! ```text
//! uint16 0x4001 || uint16 1 || bytes32 NETWORK_ID || TxHeader fields 1-15
//!   || uint16 opType || uint16 opVersion || body || list<Signature>
//! ```
//!
//! and its identifier, `txId = keccak256(0x19 || 0x01 || domainSeparator ||
//! hashStruct(<Op>{header, body}))`, which every key type authenticates.

use crate::approvals::KEY_TYPE_CONTRACT;
mod member;
pub use member::{admit_member_draft, MemberDraft};
mod wallet_draft;
pub use wallet_draft::{inspect_wallet_draft, WalletDraft};

use crate::codes::{self, Reject};
use crate::hash::{keccak256, keccak256_parts, word_address, Abi, B32, ZERO32};
use crate::header::{
    decode_signatures, encode_signatures, SigEntry, TxHeader, ROLE_COSIGNER, ROLE_JOINER, ROLE_SIGNER, ROLE_SPONSOR,
    ROLE_WALLET_COSIGNER,
};
use crate::ops::{code, Op};
use crate::passkeys::{KEY_TYPE_P256, KEY_TYPE_WEBAUTHN};
use crate::private_groups;
use crate::rules::{joint_version, Rules};
use crate::schema::devnet_registry as registry;
use crate::schema::{EncodeError, Reader, Ty, Value};
use crate::shared::{self, Policy};
use crate::sig;
use crate::text;
use crate::wallet_delegates::{self as wd, KEY_TYPE_DELEGATE};
use crate::wallet_rules::{self, ROLE_NEW_SIGNER};

/// SignedTx's top-level schema ID and version (P40 §3.4).
pub const SCHEMA_SIGNED_TX: u16 = 0x4001;
pub const SCHEMA_VERSION: u16 = 1;
/// A validator message; rule version 1 carries none.
pub const SCHEMA_VALIDATOR_MSG: u16 = 0x4002;
/// A system transaction: only in its block position, never through CheckTx.
pub const SCHEMA_SYSTEM_TX: u16 = 0x4003;

/// EIP-712 domain fields (P28 §7.6): name, version and salt only.
pub const DOMAIN_NAME: &str = "6529 Network";
pub const DOMAIN_VERSION: &str = "1";

/// `hashStruct(EIP712Domain{name "6529 Network", version "1", salt
/// NETWORK_ID})`.
pub fn domain_separator(network_id: &B32) -> B32 {
    let v =
        Value::Struct(vec![Value::Str(DOMAIN_NAME.into()), Value::Str(DOMAIN_VERSION.into()), Value::b32(network_id)]);
    registry().hash_struct("EIP712Domain", &v).expect("the domain fits its type")
}

/// A transaction as decoded, before any check that needs rules or state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedTx {
    pub network_id: B32,
    pub header: TxHeader,
    pub op_type: u16,
    pub op_version: u16,
    /// The body, as the schema of (opType, opVersion) decodes it. A variant
    /// body (`Registry::variant_cases`, SERVING_GRANT's) is a struct of
    /// two fields: its case, then the case's struct (`payload`).
    pub body: Value,
    pub signatures: Vec<SigEntry>,
}

impl SignedTx {
    /// The EIP-712 primary type of this transaction's operation: for a
    /// variant body, its case's (`Registry::variant_cases`).
    pub fn primary_type(&self) -> Option<&'static str> {
        // Rule version 15's variant forms (proposed): the pair in the
        // body's fields 3 and 4 picks the primary type.
        if crate::proposal_actions::is_variant_form(self.op_type, self.op_version) {
            let f = self.body.as_struct()?;
            let t = u16::try_from(f.get(2)?.as_uint()?).ok()?;
            let v = u16::try_from(f.get(3)?.as_uint()?).ok()?;
            return crate::proposal_actions::variant_primary(self.op_type, self.op_version, (t, v));
        }
        match registry().variant_cases(self.op_type, self.op_version) {
            Some(cases) => self.variant().and_then(|(c, _)| case_primary(cases, c)),
            None => self.encode_registry().primary_type(self.op_type, self.op_version),
        }
    }

    /// A variant body's case and the case's struct; `None` for a body that
    /// is no variant's two fields.
    fn variant(&self) -> Option<(u16, &Value)> {
        let [c, inner] = self.body.as_struct()? else { return None };
        Some((u16::try_from(c.as_uint()?).ok()?, inner))
    }

    /// The body's struct, `<primary>Body`: the body itself, or a variant's
    /// case's struct, which the typed data and the CE after the case hold.
    pub fn payload(&self) -> Option<&Value> {
        match registry().variant_cases(self.op_type, self.op_version) {
            Some(_) => self.variant().map(|(_, inner)| inner),
            None => Some(&self.body),
        }
    }

    /// `payloadHash = hashStruct(<Op>Body)`.
    pub fn payload_hash(&self) -> Result<B32, EncodeError> {
        let p = self.primary_type().ok_or_else(|| EncodeError("unknown operation".into()))?;
        let body = self.payload().ok_or_else(|| EncodeError("a variant body without its case".into()))?;
        self.encode_registry().hash_struct(&format!("{p}Body"), body)
    }

    /// The transaction ID that every signature covers (P28 §7.2).
    pub fn tx_id(&self) -> Result<B32, EncodeError> {
        let p = self.primary_type().ok_or_else(|| EncodeError("unknown operation".into()))?;
        let body = self.payload().ok_or_else(|| EncodeError("a variant body without its case".into()))?;
        let msg = self.encode_registry().hash_struct(p, &Value::Struct(vec![self.header.to_value(), body.clone()]))?;
        Ok(keccak256_parts(&[b"\x19\x01", &domain_separator(&self.network_id), &msg]))
    }

    /// The wire bytes up to and including the body: P40 §13's "unsigned".
    /// A variant body is its `uint16` case, then the case's struct.
    pub fn unsigned_bytes(&self) -> Result<Vec<u8>, EncodeError> {
        let p = self.primary_type().ok_or_else(|| EncodeError("unknown operation".into()))?;
        let body = self.payload().ok_or_else(|| EncodeError("a variant body without its case".into()))?;
        let mut out = Vec::with_capacity(512);
        out.extend_from_slice(&SCHEMA_SIGNED_TX.to_be_bytes());
        out.extend_from_slice(&SCHEMA_VERSION.to_be_bytes());
        out.extend_from_slice(&self.network_id);
        self.header.encode(&mut out);
        out.extend_from_slice(&self.op_type.to_be_bytes());
        out.extend_from_slice(&self.op_version.to_be_bytes());
        if registry().variant_cases(self.op_type, self.op_version).is_some() {
            let (c, _) = self.variant().ok_or_else(|| EncodeError("a variant body without its case".into()))?;
            out.extend_from_slice(&c.to_be_bytes());
        }
        let book = self.encode_registry();
        book.encode(&Ty::Struct(body_struct_in(book, p)), body, &mut out)?;
        Ok(out)
    }

    /// The whole wire form, signatures included.
    pub fn encode(&self) -> Result<Vec<u8>, EncodeError> {
        let mut out = self.unsigned_bytes()?;
        encode_signatures(&self.signatures, &mut out);
        Ok(out)
    }

    /// CE of the signature list.
    pub fn signatures_ce(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_signatures(&self.signatures, &mut out);
        out
    }

    /// Decodes the wire form, refusing every byte string but the canonical
    /// one: CHAIN-SPEC §1.5's step 1, which needs the schema (0x0105), a
    /// defined operation (0x0106) and an (opType, opVersion) with a schema
    /// (0x0107) before it can read the body. Any schema but (0x4001, 1) is
    /// 0x0105, a system transaction's 0x4003 included, as the reference's
    /// `decode_tx_step1` has it.
    ///
    /// A failure in the header or the body carries no detail (0), as
    /// CHAIN-SPEC's vectors pin it (5.5, "Details of the stateless checks"):
    /// step 1 names no field. A failure in the signature list names its
    /// entry, or the list for more than 16 entries (`decode_signatures`).
    ///
    /// A variant body (SERVING_GRANT's) starts with its `uint16` case: one
    /// the operation doesn't define is 0x010A BAD_ENUM, detail 0, before
    /// the case's fields are read.
    ///
    /// The header is untrusted. Only the active rules supplied to
    /// `decode_admitted` can select the additional schemas.
    pub fn decode(bytes: &[u8]) -> Result<SignedTx, Reject> {
        SignedTx::decode_for(bytes, None, &|_, _| true)
    }

    /// Step 1 for a rule set: `decode`, with an (opType, opVersion) that
    /// `rules` does not accept (`Rules::accepts_op`: it does not run it, or
    /// it starts an export or a job while deliveryOpen is 0;
    /// `approvals::runs`: APPROVAL_PROVE while the approvals gate is
    /// closed) refused 0x0107 before the body is read, as the reference's
    /// `decode_tx_step1` refuses one rule version 1 does not accept.
    pub fn decode_admitted(bytes: &[u8], rules: &Rules) -> Result<SignedTx, Reject> {
        SignedTx::decode_for(bytes, Some(rules), &|t, v| rules.accepts_op(t, v) && crate::approvals::runs(rules, t, v))
    }

    fn decode_for(bytes: &[u8], active: Option<&Rules>, runs: &dyn Fn(u16, u16) -> bool) -> Result<SignedTx, Reject> {
        let mut r = Reader::new(bytes);
        let schema = r.u16().map_err(Reject::new)?;
        let version = r.u16().map_err(Reject::new)?;
        if (schema, version) != (SCHEMA_SIGNED_TX, SCHEMA_VERSION) {
            return Err(Reject::new(codes::UNKNOWN_SCHEMA));
        }
        let network_id = r.b32().map_err(Reject::new)?;
        let no_detail = |e: Reject| Reject::new(e.code);
        let header = TxHeader::decode(&mut r).map_err(no_detail)?;
        let op_type = r.u16().map_err(Reject::new)?;
        let op_version = r.u16().map_err(Reject::new)?;
        let rehearsal = active.is_some_and(|rules| rules.private_base_19() || rules.private_full_19());
        let pair = (op_type, op_version);
        let registered = (crate::actions::direct(op_type)
            || crate::actions::HIGH_FILLS.contains(&pair)
            || crate::beyond::VERSIONS.contains(&pair))
            && active.is_some_and(|r| {
                network_id == r.network_id
                    && header.rule_version == r.version
                    && (crate::actions::active(r)
                        || (op_version == 1 && crate::r19_bridge::prior_mirror_exit(op_type, r)))
            });
        let schemas = if registered && crate::actions::HIGH_FILLS.contains(&pair) {
            crate::schema::high_fill_registry()
        } else if rehearsal || (registered && crate::actions::direct(op_type)) {
            registry()
        } else {
            crate::schema::wire_registry()
        };
        // P61: the action is not an envelope. Never use header version alone
        // to opt into the broader private proposal registry.
        let joint_network = active.is_some_and(|r| {
            r.network_id == network_id && header.rule_version == r.version && r.network() && r.joint_19()
        });
        // The three additional types can occur only inside creation. Their
        // action version never gives them a standalone transaction form.
        if joint_network && active.is_some_and(|r| crate::network::listed(r, (op_type, 1))) {
            return Err(Reject::new(codes::UNKNOWN_VERSION));
        }
        let schemas =
            if joint_network && crate::network::OPS.contains(&(op_type, op_version)) { registry() } else { schemas };
        let schemas = if wd::OPS.contains(&op_type)
            && op_version == 1
            && active.is_some_and(|r| {
                r.network_id == network_id
                    && r.version == header.rule_version
                    && r.joint_19()
                    && r.accepts_op(op_type, 1)
                    && wd::ops_open(r, op_type, 1)
            }) {
            crate::schema::joint_delegate_registry()
        } else {
            schemas
        };

        #[cfg(feature = "test-clock")]
        let schemas = if active.is_some_and(|r| {
            r.network_id == network_id
                && header.rule_version == r.version
                && r.runs(op_type, 1)
                && match op_type {
                    0x0906..=0x0908 => r.direct_allowances(),
                    0x1420 | 0x1421 => r.direct_orders(),
                    0x1440 | 0x1441 => r.private_display() || r.private_book(),
                    0x1464 => r.private_set(),
                    _ => false,
                }
        }) {
            crate::schema::display_registry()
        } else {
            schemas
        };
        #[cfg(feature = "test-clock")]
        let schemas = if op_version == 2
            && matches!(op_type, 0x1405 | 0x1440 | 0x1441)
            && active.is_some_and(|r| {
                r.network_id == network_id
                    && r.version == header.rule_version
                    && r.private_pool()
                    && r.accepts_op(op_type, 2)
            }) {
            crate::schema::wallet_pool_registry()
        } else {
            schemas
        };
        let schemas = if (op_type, op_version) == (crate::r19_bridge::REFUND, 2)
            && active.is_some_and(|r| {
                r.network_id == network_id
                    && r.version == header.rule_version
                    && crate::r19_bridge::delivery_profile(r)
                    && r.accepts_op(op_type, op_version)
            }) {
            if Rules::first_codec(&network_id, header.rule_version) {
                crate::schema::joint_delivery_registry()
            } else {
                crate::schema::delivery_registry()
            }
        } else {
            schemas
        };
        #[cfg(feature = "test-clock")]
        let schemas = if (op_type, op_version) == (code::CLASS_ADD, 2)
            && header.joint_version() == 19
            && active.is_some_and(|r| r.network_id == network_id && crate::nft_rights::declarations_enabled(r))
        {
            crate::schema::declaration_registry()
        } else {
            schemas
        };
        let schemas = if (op_type, op_version) == (code::CURATION_POST_SET, 1)
            && active.is_some_and(|r| {
                r.network_id == network_id
                    && r.version == header.rule_version
                    && r.joint_19()
                    && r.accepts_op(op_type, 1)
            }) {
            registry()
        } else {
            schemas
        };
        let schemas = if op_version == 1
            && crate::pools::OPS.contains(&op_type)
            && active.is_some_and(|r| {
                r.network_id == network_id && r.version == header.rule_version && r.joint_19() && r.runs(op_type, 1)
            }) {
            crate::schema::registry()
        } else {
            schemas
        };
        let schemas = if crate::binding_release::FORMS.contains(&(op_type, op_version))
            && active.is_some_and(|r| {
                r.network_id == network_id && r.version == header.rule_version && r.accepts_op(op_type, op_version)
            }) {
            crate::schema::binding_registry()
        } else {
            schemas
        };
        let schemas = if Self::joint_form(&network_id, header.rule_version, op_type, op_version)
            && active.is_some_and(|r| {
                r.network_id == network_id
                    && r.version == header.rule_version
                    && r.joint_19()
                    && r.accepts_op(op_type, op_version)
            }) {
            crate::schema::joint_registry()
        } else {
            schemas
        };
        let schemas = if (op_type, op_version) == crate::champion_governance::rotation::FORM
            || (op_type, op_version) == (crate::champion_lifecycle::ACT, crate::champion_lifecycle::VOTED_ACT_VERSION)
        {
            if !active.is_some_and(|r| {
                r.network_id == network_id && r.version == header.rule_version && r.accepts_op(op_type, op_version)
            }) {
                return Err(Reject::new(codes::UNKNOWN_OP));
            }
            if op_type == crate::champion_governance::RESHARE {
                crate::schema::rotation_registry()
            } else {
                crate::schema::voted_act_registry()
            }
        } else {
            schemas
        };
        let schemas = if (op_type, op_version)
            == (crate::champion_lifecycle::ACT, crate::champion_lifecycle::PERSONAL_ACT_VERSION)
        {
            if !active.is_some_and(|r| {
                r.network_id == network_id && r.version == header.rule_version && r.accepts_op(op_type, op_version)
            }) {
                return Err(Reject::new(codes::UNKNOWN_OP));
            }
            crate::schema::personal_act_registry()
        } else {
            schemas
        };
        let schemas = if (op_type, op_version) == (0x110d, 2) {
            if !active.is_some_and(|r| {
                r.network_id == network_id
                    && r.version == header.rule_version
                    && r.joint_19()
                    && r.accepts_op(op_type, op_version)
            }) {
                return Err(Reject::new(codes::UNKNOWN_OP));
            }
            crate::schema::shared_issuer_registry()
        } else {
            schemas
        };
        if rehearsal
            && runs(code::PROPOSAL_EXECUTE, 2)
            && crate::network::names((op_type, 1)).is_some()
            && !matches!(op_type, code::MAIN_STAGE_SET | 0x0D03 | 0x0D04)
        {
            return Err(Reject::new(codes::UNKNOWN_VERSION));
        }
        let schemas = if op_type == code::MIXED_REQUEST
            && op_version == 1
            && active.is_some_and(|r| {
                r.network_id == network_id
                    && header.rule_version == r.version
                    && r.joint_19()
                    && r.accepts_op(op_type, 1)
            }) {
            crate::schema::mixed_registry()
        } else {
            schemas
        };
        let schemas = if registered && crate::beyond::VERSIONS.contains(&pair) && runs(op_type, op_version) {
            crate::schema::extended_work_registry()
        } else {
            schemas
        };
        let variant_form = crate::proposal_actions::is_variant_form(op_type, op_version);
        let primary = match schemas.op(op_type) {
            // Rule version 15's variant forms (proposed): their primary type
            // is their pair's, read below.
            Some(d) if d.primary.is_some() && variant_form => "",
            Some(d) if d.primary.is_some() => {
                schemas.primary_type(op_type, op_version).ok_or(Reject::new(codes::UNKNOWN_VERSION))?
            }
            _ => return Err(Reject::new(codes::UNKNOWN_OP)),
        };
        if !runs(op_type, op_version) {
            return Err(Reject::new(codes::UNKNOWN_VERSION));
        }
        if variant_form {
            // Step 1: the pair in fields 3 and 4 selects the struct field 5
            // decodes as (the catalogue's N3.9); a pair with no type has no
            // body to decode, 0x010A naming field 3.
            let p = variant_primary_at(schemas, &r, op_type, op_version)?;
            if crate::network::primary(p)
                && (!(rehearsal || joint_network)
                    || !runs(code::PROPOSAL_EXECUTE, 2)
                    || ((joint_network
                        || crate::network::names(crate::network::OUTBOUND).is_some_and(|a| a.create == p))
                        && !active.is_some_and(|r| crate::network::proposal_primary(r, p))))
            {
                return Err(Reject::field(codes::BAD_ENUM, 3, 0));
            }
            let body = schemas.decode_body(body_struct_in(schemas, p), &mut r).map_err(no_detail)?;
            let signatures = decode_signatures(&mut r)?;
            r.finish().map_err(Reject::new)?;
            return Ok(SignedTx { network_id, header, op_type, op_version, body, signatures });
        }
        let body = match schemas.variant_cases(op_type, op_version) {
            Some(cases) => {
                let c = r.u16().map_err(Reject::new)?;
                let p = case_primary(cases, c).ok_or(Reject::new(codes::BAD_ENUM))?;
                let inner = schemas.decode_body(body_struct_in(schemas, p), &mut r).map_err(no_detail)?;
                Value::Struct(vec![Value::Uint(c.into()), inner])
            }
            None => schemas.decode_body(body_struct_in(schemas, primary), &mut r).map_err(no_detail)?,
        };
        let signatures = decode_signatures(&mut r)?;
        r.finish().map_err(Reject::new)?;
        Ok(SignedTx { network_id, header, op_type, op_version, body, signatures })
    }

    /// The block's commitment to this transaction (CHAIN-SPEC §2.4):
    /// `H("6529.TxLeaf.v1", txId, keccak256(CE(signatures)))`. Blocks commit
    /// to the canonical form, never to the bytes a peer carried.
    pub fn tx_leaf(&self, tx_id: &B32) -> B32 {
        tx_leaf(tx_id, &self.signatures_ce())
    }
}

/// `H("6529.TxLeaf.v1", txId, keccak256(CE(signatures)))`.
pub fn tx_leaf(tx_id: &B32, signatures_ce: &[u8]) -> B32 {
    Abi::tagged("6529.TxLeaf.v1").bytes32(tx_id).bytes32(&keccak256(signatures_ce)).hash()
}

/// The primary type of a variant form of rule version 15 (proposed,
/// `proposal_actions::is_variant_form`), read from the reader at the body's
/// start without moving it: the body's first four fields, two fixed-width
/// identifiers or times and the pair, decoded as step 1 decodes a body (a
/// fault with no detail), then the pair's type, or 0x010A naming field 3
/// for a pair with no type.
fn variant_primary_at(
    schemas: &crate::schema::Registry,
    r: &Reader<'_>,
    op_type: u16,
    op_version: u16,
) -> Result<&'static str, Reject> {
    let mut peek = r.clone();
    let lead = if op_type == crate::ops::code::PROPOSAL_CREATE { Ty::Uint(64) } else { Ty::BytesN(32) };
    let mut pair = [0u16; 2];
    for (k, t) in [Ty::BytesN(32), lead, Ty::Uint(16), Ty::Uint(16)].iter().enumerate() {
        let v = schemas.decode(t, &mut peek).map_err(Reject::new)?;
        if k >= 2 {
            let n = v.as_uint().and_then(|n| u16::try_from(n).ok());
            pair[k - 2] = n.ok_or(Reject::field(codes::BAD_ENUM, k as u32 + 1, 0))?;
        }
    }
    crate::proposal_actions::variant_primary(op_type, op_version, (pair[0], pair[1])).ok_or(Reject::field(
        codes::BAD_ENUM,
        3,
        0,
    ))
}

/// A variant body's case's primary type, or `None` for a case the
/// operation doesn't define.
fn case_primary(cases: &[(u16, &'static str)], c: u16) -> Option<&'static str> {
    cases.iter().find(|(k, _)| *k == c).map(|(_, p)| *p)
}

/// The body of `(op_type, op_version)` from its wire bytes, the part of a
/// transaction after its opVersion (a variant body's case first), read as
/// step 1 reads a body, so only the canonical bytes decode: else the
/// decoder's code. Delayed large payments read a held operation's body
/// with it (`holds::check`).
pub fn decode_body_bytes(op_type: u16, op_version: u16, bytes: &[u8]) -> Result<Value, u16> {
    let schemas = crate::schema::wire_registry();
    let primary = match schemas.op(op_type) {
        Some(d) if d.primary.is_some() => schemas.primary_type(op_type, op_version).ok_or(codes::UNKNOWN_VERSION)?,
        _ => return Err(codes::UNKNOWN_OP),
    };
    let mut r = Reader::new(bytes);
    let body = match schemas.variant_cases(op_type, op_version) {
        Some(cases) => {
            let c = r.u16()?;
            let p = case_primary(cases, c).ok_or(codes::BAD_ENUM)?;
            let inner = schemas.decode_body(body_struct_in(schemas, p), &mut r).map_err(|e| e.code)?;
            Value::Struct(vec![Value::Uint(c.into()), inner])
        }
        None => schemas.decode_body(body_struct_in(schemas, primary), &mut r).map_err(|e| e.code)?,
    };
    r.finish()?;
    Ok(body)
}

impl SignedTx {
    /// The body's wire bytes, the part after its opVersion (a variant
    /// body's case first): what a held payment's holdId hashes, and what
    /// `decode_body_bytes` reads back.
    pub fn body_bytes(&self) -> Result<Vec<u8>, EncodeError> {
        let p = self.primary_type().ok_or_else(|| EncodeError("unknown operation".into()))?;
        let body = self.payload().ok_or_else(|| EncodeError("a variant body without its case".into()))?;
        let mut out = Vec::new();
        if registry().variant_cases(self.op_type, self.op_version).is_some() {
            let (c, _) = self.variant().ok_or_else(|| EncodeError("a variant body without its case".into()))?;
            out.extend_from_slice(&c.to_be_bytes());
        }
        let book = self.encode_registry();
        book.encode(&Ty::Struct(body_struct_in(book, p)), body, &mut out)?;
        Ok(out)
    }
}

/// `<Name>Body`, as the registry stores it.
fn body_struct_in(schemas: &crate::schema::Registry, primary: &str) -> &'static str {
    let name = format!("{primary}Body");
    schemas.struct_names().find(|n| *n == name).expect("every primary type has a body")
}

/// A transaction that passed every check that needs no state and no clock
/// (CHAIN-SPEC §1.5 steps 1-6): the decoded transaction, its typed
/// operation, its ID and its size.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Admitted {
    pub tx: SignedTx,
    pub op: Op,
    pub tx_id: B32,
    /// Length of the wire form, signatures included: the bytes a block
    /// stores and fees count (CHAIN-SPEC: fees count the stored bytes).
    pub size: usize,
}

impl Admitted {
    /// Shared operations whose eligibility follows from the admitted body.
    /// Use `shared_account_allowed_in` for rules that also depend on the
    /// active operation table. Signer and account policy checks still apply.
    pub fn shared_account_allowed(&self) -> bool {
        self.shared_admitted()
    }

    /// A shared account can use the additional spending rules only
    /// when the full joint rules are in force.
    pub fn shared_account_allowed_in(&self, rules: &Rules) -> bool {
        // Z-S, J-S and A-S name shared principals explicitly. Keep step 9's
        // MONEY rule even where a single person could sign alone.
        if matches!(self.tx.op_type, 0x1801..=0x1809 | 0x1840..=0x184b | 0x1880..=0x188e) {
            // Units belong to wallets. A shared principal
            // has no receiving wallet for a STAKES subscription and cannot
            // exit or claim against a member's units. It can still submit
            // a refund or TAKE for a subscriber named by the stake.
            match self.tx.op_type {
                0x1883 | 0x1885 => return false,
                0x188a if !matches!(self.tx.body.as_struct().and_then(|f| f.get(3)), Some(Value::Uint(2 | 3))) => {
                    return false;
                }
                _ => {}
            }
            let h = &self.tx.header;
            return crate::actions::active(rules)
                && rules.wallet_cosign_open()
                && rules.accepts_op(self.tx.op_type, 1)
                && self.tx.network_id == rules.network_id
                && h.rule_version == rules.version
                && self.tx.op_version == 1
                && self.op.code() == self.tx.op_type
                && self.op.version() == 1
                && matches!(&self.op, Op::Devnet(body) if body.value() == &self.tx.body)
                && h.principal != ZERO32
                && h.key_type == 1
                && h.auth_ref == ZERO32
                && h.key_id != ZERO32
                && word_address(&h.key_id).is_some()
                && h.fee_mode == 3
                && h.sponsor_ref == ZERO32;
        }
        if (self.tx.op_type, self.tx.op_version) == (0x110d, 2) {
            return rules.joint_19()
                && rules.accepts_op(0x110d, 2)
                && self.tx.network_id == rules.network_id
                && self.tx.header.rule_version == rules.version
                && self.shared_admitted();
        }
        use crate::nft_works::{ACCEPT, BLOB_PUT};
        if !matches!(self.tx.op_type, code::POWER_CANCEL | BLOB_PUT | ACCEPT) {
            return self.shared_account_allowed();
        }
        if !rules.joint_19()
            || !rules.wallet_cosign_open()
            || self.tx.network_id != rules.network_id
            || self.tx.header.rule_version != rules.version
            || self.tx.op_version != 1
            || self.op.code() != self.tx.op_type
            || self.op.version() != self.tx.op_version
        {
            return false;
        }
        match &self.op {
            // D268. Shared accounts use the MONEY default. A person
            // can cancel independently with a different bound wallet.
            Op::PowerCancel(_) => true,
            Op::Devnet(_) => self.policy_class() == Some(shared::class::MONEY),
            _ => false,
        }
    }

    fn allowance_single(&self) -> bool {
        if self.tx.network_id == crate::ids::NETWORK_ID_CHAIN_1 && matches!(self.tx.header.joint_version(), 19 | 20) {
            return matches!(self.op, Op::Devnet(_))
                && self.tx.op_version == 1
                && matches!(self.tx.op_type, 0x0907 | 0x0908)
                && self.op.code() == self.tx.op_type;
        }
        matches!(self.op, Op::Devnet(_))
            && (self.tx.header.joint_version() == 19
                || (self.tx.header.joint_version() == 20 && crate::rules::Rules::allowance2_net(&self.tx.network_id)))
            && crate::rules::Rules::allowance_net(&self.tx.network_id)
            && self.tx.op_version == 1
            && matches!(self.tx.op_type, 0x0907 | 0x0908)
            && self.op.code() == self.tx.op_type
    }

    fn shared_admitted(&self) -> bool {
        if (self.tx.op_type, self.tx.op_version) == (0x110d, 2) {
            return self.tx.network_id == crate::ids::NETWORK_ID_CHAIN_1
                && matches!(self.tx.header.joint_version(), 19 | 20)
                && matches!(&self.op, Op::Devnet(b) if b.is_shared_mandate_v2() && b.value() == &self.tx.body)
                && self.policy_class() == Some(shared::class::MONEY);
        }
        if self.tx.network_id == crate::ids::NETWORK_ID_CHAIN_1
            && matches!(self.tx.header.joint_version(), 19 | 20)
            && crate::versions::JOINT_OPS.contains(&(self.tx.op_type, self.tx.op_version))
        {
            return matches!(self.tx.op_type, 0x0906..=0x0908 | 0x1404 | 0x1441 | 0x1464)
                && self.op.code() == self.tx.op_type
                && self.op.version() == self.tx.op_version
                && (self.allowance_single() || self.policy_class() == Some(shared::class::MONEY));
        }
        if matches!(self.op, Op::Devnet(_)) {
            if self.tx.op_version == 2
                && self.tx.op_type == 0x1441
                && self.op.code() == self.tx.op_type
                && matches!(&self.op, Op::Devnet(b) if b.is_pool())
                && crate::rules::Rules::pool_book_net(&self.tx.network_id)
                && matches!(self.tx.header.joint_version(), 19 | 20)
                && self.policy_class() == Some(shared::class::MONEY)
            {
                return true;
            }
            if self.tx.op_version == 1
                && self.op.code() == self.tx.op_type
                && self.policy_class() == Some(shared::class::MONEY)
            {
                if self.tx.op_type == crate::nft_rights::SET
                    && self.tx.header.joint_version() == 19
                    && crate::rules::Rules::set_net(&self.tx.network_id)
                {
                    return true;
                }
                if self.tx.op_type == crate::nft_rights::END
                    && matches!(self.tx.header.joint_version(), 19 | 20)
                    && crate::rules::Rules::book_net(&self.tx.network_id)
                {
                    return true;
                }
            }
            use crate::r19_assets::{CONFIGURE, REVOKE, SET, TRANSFER};
            return matches!(self.tx.header.joint_version(), 19 | 20)
                && matches!(self.tx.op_type, SET | REVOKE | TRANSFER | CONFIGURE)
                && self.op.code() == self.tx.op_type
                && (self.allowance_single() || self.policy_class() == Some(shared::class::MONEY));
        }
        SHARED_ACCOUNT_OPS.contains(&self.tx.op_type)
    }

    /// Role 0's address when its key is secp256k1 (key type 1): a wallet's,
    /// or a keyType-1 session key's; for key type 5 or 6 (rule version 9,
    /// proposed), the wallet's whose keyId it is, which step 8 holds equal
    /// to the key address it derives; `None` for an Ed25519 key. For
    /// PENDING_CLAIM, the claiming address. Step 9's signer checks and the
    /// Receivable a proven signer gets (1.10) take `wallet_address`
    /// instead, which leaves a session key out: a keyType-1 session key is
    /// no wallet, its grant says what it may sign, and it writes no
    /// Receivable.
    pub fn signer_address(&self) -> Option<[u8; 20]> {
        match self.tx.header.key_type {
            // Rule version 18 (`approvals`): a contract wallet's entry 0 signs
            // for keyId's address, as a wallet; from rule version 19 its
            // delegate's too, which is the wallet's own signature.
            1 | KEY_TYPE_CONTRACT | KEY_TYPE_P256 | KEY_TYPE_WEBAUTHN | KEY_TYPE_DELEGATE => {
                word_address(&self.tx.header.key_id)
            }
            _ => None,
        }
    }

    /// Role 0's address when a wallet signs: `signer_address` for key type
    /// 1, 5 or 6 with no `authRef` (CHAIN-SPEC 1.3), 5 and 6 being rule
    /// version 9's passkeys (proposed), whose address is the wallet's whose
    /// keyId the key is. A secp256k1 session key (key type 1 with an
    /// `authRef`) has an address but is no wallet: "A policy governs wallet
    /// signers only" (1.9), and step 9's signer resolution checks wallet
    /// signers alone, a binding included (step9.py's `wallet`). `None` for
    /// any session key.
    pub fn wallet_address(&self) -> Option<[u8; 20]> {
        self.signer_address().filter(|_| !self.tx.header.is_session_key())
    }

    /// The class whose rule step 9 evaluates when the principal holds a
    /// policy (CHAIN-SPEC 1.9, `shared::class_of`): MONEY, POLICY or
    /// RECOVERY. `None` for an operation no policy governs, or one a
    /// session key or principal zero signs. An operation with no class may
    /// still carry co-signers behind a wallet (1.3): step 9 then checks
    /// them as MONEY's while a policy is in force, and refuses them with
    /// 0x010F while none is (`Recovered::check_signers`).
    ///
    /// A session key's NONCE_SKIP has no class: "A policy governs wallet
    /// signers only" (CHAIN-SPEC 1.9), so the key skips its own namespaces
    /// (P40 §2.4) alone.
    ///
    /// The class reads the body where 1.9 puts membership and delegations
    /// ("membership falls in POLICY, and delegation types 1 (all) and 2
    /// (minting) ... in MONEY"): IDENTITY_JOIN is POLICY; IDENTITY_REMOVE is
    /// POLICY when its `wallet` is not entry 0's, and has no class here
    /// when a wallet removes itself: step 9 makes that a POLICY operation
    /// when a rule in force or pending names the wallet
    /// (`self_removal_governed`), since one member leaving rewrites every
    /// rule; DELEGATION_SET and DELEGATION_REVOKE of use case 1 (all), 2
    /// (minting), 3 (airdrops) or 997 (the primary address, by which readers
    /// attribute money) are MONEY, since each redirects value, any other
    /// none (P61, "Shared accounts and identity policies: rule version 9").
    /// IDENTITY_MERGE (P61, rule version 10) is POLICY: it ends an identity
    /// and moves its wallets, and each side with a policy signs by its
    /// POLICY rule (`merges::side_signed`, which step 9 runs for it in place
    /// of `resolve`). Rule version 13's EXTERNAL_CHECKPOINT_SUBMIT and
    /// EXTERNAL_INPUT_SUBMIT are POLICY, as for a wallet with a policy
    /// (`wallet_rules::CLASSES`, P61 1.20): an identity's policy keeps its
    /// rule for them as it stands, where `shared::class_of`'s table, which
    /// has no row for them, would let one bound wallet sign. Step 1 refuses
    /// both under a rule set that doesn't run them, so their class applies
    /// only from rule version 13. No
    /// policy exists under a rule set that runs these operations before the
    /// shared accounts row, and rule set L runs none of them, so these
    /// classes matter only under `Rules::identity_policies`. Rule version
    /// 17's private groups (1.30): CREATE, RESTART and a PAYER_SET with a
    /// non-zero cap are MONEY, its other wallet operations none
    /// (`private_groups::identity_class`).
    ///
    /// VALIDATOR_SEAT_SET (rule version 12) is POLICY: it names who may hold
    /// the identity's validator seat. Step 1 admits it only from rule
    /// version 12, so no older rule set reaches this arm.
    ///
    /// These are the classes below rule version 12 (`policy_class_in` with
    /// `ptdh_classes` false).
    pub fn policy_class(&self) -> Option<u8> {
        self.policy_class_in(false)
    }

    /// `policy_class` under a rule set that gives the proxy TDH operations
    /// their own classes (`ptdh_classes`, `Rules::ptdh_classes`, rule
    /// version 12): PTDH_GRANT and PTDH_END_SET are MONEY, since each lends
    /// the identity's TDH or lengthens a loan of it; PTDH_REVOKE and
    /// PTDH_RATE stay ungoverned. An op arm, not a `shared::class_of` row,
    /// so rule set L's type-only table and `governed_class` keep their
    /// classes. With `ptdh_classes` false it is `policy_class`.
    pub fn policy_class_in(&self, ptdh_classes: bool) -> Option<u8> {
        let h = &self.tx.header;
        // A group's epoch key (key type 4, P61 "Private groups") is no
        // wallet, and its principal, a group handle, holds no policy.
        if h.is_session_key() || h.principal == ZERO32 || h.key_type == private_groups::KEY_TYPE_EPOCH {
            return None;
        }
        match &self.op {
            Op::Devnet(_) if self.allowance_single() => None,
            // Z-9. Only a personal cancellation can use one bound wallet.
            // Step 9 applies MONEY to a shared account and to co-signers.
            Op::Devnet(body)
                if Rules::first_codec(&self.tx.network_id, h.rule_version)
                    && crate::actions::candidate(h.rule_version)
                    && self.tx.op_version == 1
                    && matches!(self.tx.op_type, 0x1801 | 0x1807)
                    && body.row().code == self.tx.op_type
                    && matches!(body.value().as_struct().and_then(|v| v.get(4)), Some(Value::Uint(1))) =>
            {
                None
            }
            Op::Devnet(body) => body.row().policy_class(),
            Op::IdentityJoin(_) | Op::IdentityMerge(_) | Op::ValidatorSeatSet(_) => Some(shared::class::POLICY),
            Op::ExternalCheckpointSubmit(_) | Op::ExternalInputSubmit(_) => Some(shared::class::POLICY),
            // Contract wallets' approvals (rule version 18): APPROVAL_PROVE
            // under an identity's policy is POLICY, as 0x0D01 and 0x0D02 are.
            Op::ApprovalProve(_) => Some(shared::class::POLICY),
            // Founder-run champions (rule version 17): marking a champion and
            // changing one are POLICY under an identity's policy, which has
            // no STOP class; STORE_ROOT_SET is governed by no rule, as
            // SUBMISSION_CREATE is. Step 1 admits them only from rule version
            // 17.
            Op::ChampionCreate(_) | Op::ChampionUpdate(_) => Some(shared::class::POLICY),
            // Champion key creation (rule version 18, `champion_keys`):
            // releasing a champion is POLICY, as changing one is.
            Op::ChampionRelease(_) => Some(shared::class::POLICY),
            // The decision export (P61 1.28, rule version 18,
            // the draft rules): POLICY
            // whoever owns the decision, as IDENTITY_JOIN is, so an identity
            // with a policy sets where its results go by its POLICY rule,
            // never one bound wallet alone. 1.9's classes and 1.30's table
            // do not list it, so the code's table gives it none.
            Op::DecisionExportSet(_) => Some(shared::class::POLICY),
            // A list is governed by no rule, as STORE_ROOT_SET: a node sends
            // it unattended in its turn.
            Op::StoreRootSet(_) | Op::ChampionList(_) => None,
            // Messaging devices (rule version 18, `mls_devices`): the class
            // MLS_DEVICE_SET's own section names, POLICY, as 1.28 names
            // DECISION_EXPORT_SET's (P61 "Messaging devices and records",
            // "Wallet classes", the draft rules in
            // draft A), since a device it adds reads the identity's private
            // messages. MLS_DEVICE_REMOVE has no class here: one bound wallet
            // signs it. Under a rule set without devices step 1 refuses
            // 0x0210 first, 0x0107.
            Op::MlsDeviceSet(_) => Some(shared::class::POLICY),
            Op::PtdhGrant(_) | Op::PtdhEndSet(_) if ptdh_classes => Some(shared::class::MONEY),
            // The bridge's three (rule version 18), at their classes for a
            // wallet with a policy (`wallet_rules::CLASSES`): a lock and a burn
            // MONEY, a refund POLICY. `shared::class_of`'s table has no row
            // for them, so an identity's policy would let one bound wallet
            // sign. Step 1 refuses each under a rule set that doesn't run it,
            // so these apply only from rule version 18; and step 5 refuses a
            // lock and a burn at any principal but zero, where no class is
            // read, so for those two these arms hold their class should a
            // later row let an identity sign them.
            Op::BridgeLock(_) | Op::BridgeBurn(_) => Some(shared::class::MONEY),
            Op::BridgeRefund(_) => Some(shared::class::POLICY),
            // The decision export and the delivery jobs (P61 1.31, "Class
            // for an identity policy", rule version 18): DECISION_EXPORT
            // signed for an identity with a policy is POLICY, met by the
            // minimal-set rule, so where that rule needs more than one
            // wallet one bound wallet alone is refused; 1.9's classes do not
            // list it, and without this arm one bound wallet would sign it
            // alone. The other three take principal zero alone (step 5), so
            // no identity policy governs them; their arms hold their wallet
            // classes should a later row let an identity sign them.
            Op::DecisionExport(_) | Op::DeliveryFeeClaim(_) | Op::DeliveryJobSettle(_) => Some(shared::class::POLICY),
            Op::DeliveryJobFund(_) => Some(shared::class::MONEY),
            Op::IdentityRemove(r) => (self.wallet_address() != Some(r.wallet)).then_some(shared::class::POLICY),
            Op::DelegationSet(crate::ops::DelegationSet { use_case, .. })
            | Op::DelegationRevoke(crate::ops::DelegationRevoke { use_case, .. }) => {
                use crate::ops::use_case::{AIRDROPS, ALL, MINTING, PRIMARY_ADDRESS};
                matches!(*use_case, ALL | MINTING | AIRDROPS | PRIMARY_ADDRESS).then_some(shared::class::MONEY)
            }
            // P61 "Private groups" (1.30): CREATE, RESTART and a PAYER_SET
            // with a non-zero cap name a payer with a cap, MONEY; the
            // section's other wallet operations have none, one bound wallet
            // signing them. Only a rule set with private groups admits them
            // (step 1), so this reads no rule set.
            o if private_groups::OPS.contains(&o.code()) => private_groups::identity_class(o),
            _ => shared::class_of(self.tx.op_type),
        }
    }

    /// The control change this transaction is under the identity control
    /// rule (`Rules::control_rule`), for an identity with no policy in
    /// force: IDENTITY_JOIN (`CHANGE_JOIN`), IDENTITY_REMOVE whose `wallet`
    /// is not entry 0's (`CHANGE_REMOVE`), or POLICY_SET, the identity's
    /// first policy (`CHANGE_FIRST_POLICY`). `None` for any other operation,
    /// a wallet leaving included, and for a session key or principal zero.
    pub fn control_change(&self) -> Option<u8> {
        let h = &self.tx.header;
        if h.is_session_key() || h.principal == ZERO32 {
            return None;
        }
        match &self.op {
            Op::IdentityJoin(_) => Some(CHANGE_JOIN),
            Op::IdentityRemove(r) => (self.wallet_address() != Some(r.wallet)).then_some(CHANGE_REMOVE),
            Op::PolicySet(_) => Some(CHANGE_FIRST_POLICY),
            _ => None,
        }
    }

    /// The nonce namespace `(principal, keyId, lane)` this transaction
    /// spends (CHAIN-SPEC 1.7). A shared account's has keyId zero: one per
    /// account and lane, whoever signs first, so two fully signed
    /// transactions for one nonce cannot both execute (1.9). An identity's
    /// is entry 0's, with or without a policy: a governed transaction is
    /// replaced by signing again with the same entry 0 and nonce, or by
    /// skipping that nonce.
    ///
    /// A key-epoch transaction (key type 4, P61 "Private groups") spends no
    /// Nonce record: its nonce is its group's epoch, which its effects move.
    /// Its triple here is (g, the epoch key's keyId, 0), which no Nonce
    /// record holds; the mempool keeps such transactions in slots of their
    /// own.
    pub fn nonce_namespace(&self, shared_account: bool) -> (B32, B32, u32) {
        let h = &self.tx.header;
        (h.principal, if shared_account { ZERO32 } else { h.key_id }, h.nonce_lane)
    }
}

/// The control changes of the identity control rule (`Admitted::control_change`),
/// as a ControlChange record's `kind` holds them: a join, the removal of
/// another wallet, and an identity's first policy.
pub const CHANGE_JOIN: u8 = 1;
pub const CHANGE_REMOVE: u8 = 2;
pub const CHANGE_FIRST_POLICY: u8 = 3;

/// CHAIN-SPEC §1.5 steps 1-6, judged by the rule set in force at the
/// block's slot: decoding (1), size (2), network (3), rule version (4), the
/// header, signature-list and grant rules (5), then the body's schema
/// rules (6). The window (7) is `check_window`; the signatures (8) are
/// `verify_signature`, once the signing key is known from state.
///
/// The order is CHAIN-SPEC §1.5's. Decoding (step 1) refuses an unknown
/// schema (0x0105), operation (0x0106), or an (opType, opVersion) with no
/// schema or that the rule set does not run (0x0107), before it reads the
/// body; then a length over its maximum (0x0109), text that is not UTF-8
/// or holds NUL (0x010B) and an unsorted set (0x010C), all of these ahead
/// of size (0x0103) and network (0x0104). Which code a transaction with several faults reports
/// is not consensus: a block that holds an inadmissible transaction is
/// invalid either way.
pub fn admit(bytes: &[u8], rules: &Rules) -> Result<Admitted, Reject> {
    let tx = SignedTx::decode_admitted(bytes, rules)?;
    if bytes.len() > rules.max_tx_bytes {
        return Err(Reject::new(codes::OVERSIZE));
    }
    if tx.network_id != rules.network_id {
        return Err(Reject::new(codes::WRONG_NETWORK));
    }
    if !rules.accepts_rule_version(tx.header.rule_version) {
        return Err(Reject::header(codes::RULE_VERSION_NOT_ACCEPTED, 1));
    }
    check_header(&tx, rules)?;
    check_signature_list(&tx, rules)?;
    if tx.op_type == code::MIXED_REQUEST {
        let h = &tx.header;
        if !rules.joint_19() || !rules.accepts_op(tx.op_type, tx.op_version) || h.rule_version != rules.version {
            return Err(Reject::new(codes::UNKNOWN_VERSION));
        }
        if h.key_type != 1
            || h.auth_ref != crate::hash::ZERO32
            || h.principal == crate::hash::ZERO32
            || tx.signatures.len() != 1
            || crate::hash::word_address(&h.key_id).is_none()
        {
            return Err(Reject::new(codes::KEY_TYPE_NOT_ALLOWED));
        }
        if h.fee_mode != 3 {
            return Err(Reject::header(codes::FEE_MODE_NOT_ALLOWED, 11));
        }
        if h.sponsor_ref != crate::hash::ZERO32 {
            return Err(Reject::header(codes::HEADER_RULE, 12));
        }
    }
    // Every operation a rule set runs has a typed body here (the
    // `every_typed_operation_round_trips...` test), so typing it can't
    // fail for one.
    let pair = (tx.op_type, tx.op_version);
    let op = if crate::beyond::VERSIONS.contains(&pair) {
        crate::devnet::Body::work_revision(tx.op_type, tx.op_version, &tx.body).map(Op::Devnet)
    } else if crate::actions::HIGH_FILLS.contains(&pair) {
        Op::high_fill(tx.op_type, tx.op_version, &tx.body)
    } else if (tx.op_type, tx.op_version) == (code::PROPOSAL_APPROVE, 2) {
        tx.body.as_struct().and_then(crate::network::ProposalApprove2::from_fields).map(Op::ProposalApprove2)
    } else if crate::r19_bridge::person_locks(rules) && (tx.op_type, tx.op_version) == (0x0b08, 2) {
        crate::devnet::Body::decode(tx.op_type, &tx.body).map(Op::Devnet)
    } else if crate::binding_release::FORMS.contains(&(tx.op_type, tx.op_version))
        && crate::binding_release::enabled(rules)
    {
        crate::devnet::Body::binding(tx.op_type, tx.op_version, &tx.body).map(Op::Devnet)
    } else if (tx.op_type, tx.op_version) == crate::champion_governance::rotation::FORM {
        if !rules.accepts_op(tx.op_type, tx.op_version) {
            return Err(Reject::new(codes::UNKNOWN_OP));
        }
        crate::devnet::Body::rotation_v3(&tx.body).map(Op::Devnet)
    } else if (tx.op_type, tx.op_version)
        == (crate::champion_lifecycle::ACT, crate::champion_lifecycle::VOTED_ACT_VERSION)
    {
        if !rules.accepts_op(tx.op_type, tx.op_version) {
            return Err(Reject::new(codes::UNKNOWN_OP));
        }
        crate::devnet::Body::voted_act_v4(&tx.body).map(Op::Devnet)
    } else if (tx.op_type, tx.op_version)
        == (crate::champion_lifecycle::ACT, crate::champion_lifecycle::PERSONAL_ACT_VERSION)
    {
        if !rules.accepts_op(tx.op_type, tx.op_version) {
            return Err(Reject::new(codes::UNKNOWN_OP));
        }
        crate::devnet::Body::personal_act_v3(&tx.body).map(Op::Devnet)
    } else if (tx.op_type, tx.op_version) == (0x110d, 2) {
        if !rules.joint_19() || !rules.accepts_op(tx.op_type, tx.op_version) {
            return Err(Reject::new(codes::UNKNOWN_VERSION));
        }
        crate::devnet::Body::shared_mandate_v2(&tx.body).map(Op::Devnet)
    } else if rules.joint_19() && crate::versions::JOINT_OPS.contains(&(tx.op_type, tx.op_version)) {
        if tx.op_type == crate::champion_lifecycle::CONSTITUTION {
            crate::devnet::Body::decode(tx.op_type, &tx.body).filter(|b| b.is_constitution_text()).map(Op::Devnet)
        } else if (tx.op_type, tx.op_version) == (crate::champion_governance::VOTE, 2) {
            crate::devnet::Body::vote_advance(&tx.body).map(Op::Devnet)
        } else if tx.op_version == 2 && tx.op_type != code::CLASS_ADD {
            crate::devnet::Body::pool_v2(tx.op_type, &tx.body).map(Op::Devnet)
        } else {
            crate::devnet::Body::decode(tx.op_type, &tx.body).map(Op::Devnet)
        }
    } else if tx.op_version == 2 && rules.private_pool() && matches!(tx.op_type, 0x1405 | 0x1440 | 0x1441) {
        crate::devnet::Body::pool_v2(tx.op_type, &tx.body).map(Op::Devnet)
    } else {
        Op::from_value(tx.op_type, &tx.body)
    }
    .ok_or(Reject::new(codes::UNKNOWN_VERSION))?;
    // CAPABILITY_GRANT's rule-version narrowing is step 5's, before step
    // 6's text rule, as the reference runs `check_grant_rule1` before the
    // body rules. Its body has no string in rule version 1, so no code
    // changes; the order is the reference's.
    let grant = matches!(op, Op::CapabilityGrant(_));
    if grant {
        op.check(&tx.header, rules)?;
    }
    // Step 6: the rest of P28 §2.5 for every string of the body, then the
    // operation's own rules.
    check_body_text(&tx.body)?;
    if !grant {
        op.check(&tx.header, rules)?;
    }
    let tx_id = tx.tx_id().map_err(|_| Reject::new(codes::MALFORMED))?;
    Ok(Admitted { tx, op, tx_id, size: bytes.len() })
}

/// Step 6's text rule (CHAIN-SPEC §1.5, P28 §2.5): no string of the body
/// holds a byte-order mark or a noncharacter (0x010B), naming the body
/// field and, in a list, the item. Decoding (step 1) has refused invalid
/// UTF-8 and NUL.
fn check_body_text(body: &Value) -> Result<(), Reject> {
    fn valid(v: &Value) -> bool {
        match v {
            Value::Str(s) => text::is_valid_text(s),
            Value::List(xs) | Value::Struct(xs) => xs.iter().all(valid),
            _ => true,
        }
    }
    for (k, f) in body.as_struct().unwrap_or(&[]).iter().enumerate() {
        let field = k as u32 + 1;
        match f {
            Value::List(items) => {
                if let Some(j) = items.iter().position(|x| !valid(x)) {
                    return Err(Reject::field(codes::BAD_TEXT, field, j as u32 + 1));
                }
            }
            other if !valid(other) => return Err(Reject::field(codes::BAD_TEXT, field, 0)),
            _ => {}
        }
    }
    Ok(())
}

/// Starting at row 20 the first chain excludes both P-256 key types from
/// bridge transfers, decision exports, delivery jobs and batch payments.
/// The effective row governs the signer and ordinary co-signers, even
/// after the currency switch (P61 1.26, 1.28, 1.31 and Batch payments).
/// Role 8 signs a separate member-wallet approval under rule 17.
fn refuses_p256(op_type: u16, key_type: u8, rules: &Rules) -> bool {
    matches!(key_type, KEY_TYPE_P256 | KEY_TYPE_WEBAUTHN)
        && rules.version >= 20
        && rules.network_id == crate::ids::NETWORK_ID_CHAIN_1
        && matches!(
            op_type,
            code::BRIDGE_LOCK
                | code::BRIDGE_BURN
                | code::BRIDGE_REFUND
                | code::DECISION_EXPORT_SET
                | code::DECISION_EXPORT
                | code::DELIVERY_JOB_FUND
                | code::DELIVERY_FEE_CLAIM
                | code::DELIVERY_JOB_SETTLE
                | code::BATCH_TRANSFER
        )
}

/// The header rules (P40 §2.1; CHAIN-SPEC 1.3 and 1.5 step 5) in the
/// reference's order (`check_header_rule1`): the key type (3) first, then
/// the principal (2) and the other fields in order, then the signer rule: a
/// session key signs no wallet-only operation. The AI row's operations take
/// key type 1 alone until a row opens them to 1.29's passkeys and 1.32's
/// co-signers (1.17, `ai::one_wallet_key`): types 3 to 6 fail naming field
/// 3, as a key type the rule set doesn't list does; a session key's 2, row
/// 5's rule. Key type 3, a contract wallet (rule version 18, proposed,
/// `approvals`), passes row 3 only from rule version 18 with the gate open
/// and on an operation the list names for entry 0 with the principal
/// (`approvals::check_key_type`), before row 2 and rows 4 to 6; row 5
/// holds it to no `authRef`, and row 6 keeps lane 15 of a contract
/// wallet's own address account (`approvals::KEPT_LANE`). In row 3
/// APPROVAL_PROVE takes no key type 5 or 6
/// (`approvals::key_type_1_only`). So a shared account's PENDING_CLAIM
/// fails row 3 with a keyType-3 entry 0 (0x0204), and row 2 (0x020C) with
/// a keyType-1 entry 0 and a keyType-3 co-signer, before the signature
/// list's rule. Rule version 19's pools take, in that list's place, a
/// wallet's 1, 5 or 6 and, while the gate is open, a contract wallet's 3
/// or 24 (`pools::check_key_type`); after row 2 they refuse a session key,
/// 0x020D (`pools::check_session_key`).
pub fn check_header(tx: &SignedTx, rules: &Rules) -> Result<(), Reject> {
    let h = &tx.header;
    let pre_identity = h.principal == ZERO32;
    // 3: an enabled key type. Key types 5 and 6 (rule version 9,
    // `passkeys::open`) sign only as a wallet, which row 5 holds to no
    // `authRef`.
    // The NETWORK forms have their own step 5 refusal for every
    // non-wallet key. Shared CREATE pairs retain the existing row.
    if rules.network()
        && (matches!((tx.op_type, tx.op_version), (code::PROPOSAL_APPROVE | code::PROPOSAL_EXECUTE, 2))
            || tx.primary_type().is_some_and(crate::network::primary))
        && !matches!(h.key_type, 1 | 3 | 5 | 6 | 24)
    {
        return Err(Reject::header(codes::WALLET_ONLY_OP, 3));
    }
    if !rules.key_types.contains(&h.key_type) || refuses_p256(tx.op_type, h.key_type, rules) {
        return Err(Reject::header(codes::KEY_TYPE_NOT_ALLOWED, 3));
    }
    // Key type 3 (rule version 18, proposed): below rule version 18, while
    // approvalsContract is zero, or on an operation the list doesn't name
    // for entry 0 with this principal, it fails here whatever the
    // definition lists; and APPROVAL_PROVE by key type 5 or 6
    // (`approvals::check_key_type`).
    crate::approvals::check_key_type(h, tx.op_type, rules)?;
    // Key type 24 (rule version 19, proposed): below rule version 19 or
    // while approvalsContract is zero it fails here whatever the
    // definition lists (`wallet_delegates::check_key_type`). From rule
    // version 19 keyType 3 and 24 stand for entry 0 wherever keyType 1
    // does, but for the section's exceptions here
    // (`wallet_delegates::check_exceptions`).
    crate::wallet_delegates::check_key_type(h, rules)?;
    crate::wallet_delegates::check_exceptions(h, tx.op_type, rules)?;
    crate::pools::check_key_type(h, tx.op_type, rules)?;
    // 3 under a rule set with private groups (P61 "Private groups"): key
    // type 4 on KEY_EPOCH_COMMIT and KEY_EPOCH_PROPOSAL only,
    // KEY_EPOCH_PROPOSAL on key type 4 only, and KEY_EPOCH_COMMIT otherwise
    // on a wallet's key type (1, and 5 or 6 where listed); then the
    // key-epoch envelope's step 5 in place of the rows below. A rule set
    // without private groups holds no key type 4, so it never gets here
    // and keeps its rows.
    if rules.private_groups() {
        if !private_groups::key_type_allowed(tx.op_type, h.key_type, rules) {
            return Err(Reject::header(codes::KEY_TYPE_NOT_ALLOWED, 3));
        }
        if h.key_type == private_groups::KEY_TYPE_EPOCH {
            return private_groups::check_epoch_header(tx, rules);
        }
    }
    // The AI row's operations (1.17): a wallet's key type 1 alone, until a
    // row opens them to 1.29's passkeys (`ai::one_wallet_key`); types
    // 3 to 6 fail here. A session key's type 2 meets row 5's refusal, as
    // 6529 AI's vectors pin it: principal zero takes no authRef.
    // 6529 AI's paid channels (rule version 15) take the same: one keyType 1
    // wallet key (`ai_channels::one_wallet_key`).
    // From rule version 19 they take a contract wallet's keyType 3 and 24
    // as they take keyType 1 (`wallet_delegates::wallet_signer`).
    let one_key = crate::ai::one_wallet_key(tx.op_type, rules) || crate::ai_channels::one_wallet_key(tx.op_type);
    let contract = crate::wallet_delegates::wallet_signer(h.key_type, tx.op_type, rules);
    if !matches!(h.key_type, 1 | 2) && !contract && one_key {
        return Err(Reject::header(codes::KEY_TYPE_NOT_ALLOWED, 3));
    }
    // 2: principal zero for the operations an address account signs, and
    // always for some (CHAIN-SPEC 1.3): rule version 1's BALANCE_TRANSFER;
    // under the later rule versions IDENTITY_CREATE always, and an address
    // account's PENDING_CLAIM, AWARD_DELIVERY_SET and AWARD_CLAIM, whose
    // address may not be bound yet (1.10, 1.13).
    // Rule version 15 (proposed): principal zero for any wallet, bound or
    // not, on PROPOSAL_CREATE opVersion 2, PROPOSAL_APPROVE opVersion 3 and
    // PROPOSAL_EXECUTE opVersion 3, by version, not by code (step 6 refuses
    // CREATE's transfer pair at principal zero, 0x020C).
    // An NFT transit and its return rights name a principal. The earlier
    // test calendar also allowed a wallet with no account.
    let named_mirror =
        matches!(tx.op_type, 0x1460 | 0x1461 | 0x1467 | 0x1468) && crate::r19_bridge::registered_mirrors(rules);
    let zero_allowed = (rules.principal_zero_ops.contains(&tx.op_type)
        && !named_mirror
        && !(tx.op_type == 0x1441 && tx.op_version != 2 && rules.joint_19()))
        || (rules.network() && crate::network::OPS.contains(&(tx.op_type, tx.op_version)))
        || (rules.proposal_actions() && crate::proposal_actions::OPS.contains(&(tx.op_type, tx.op_version)));
    let zero_only = rules.principal_zero_only_ops.contains(&tx.op_type);
    if (pre_identity && !zero_allowed) || (!pre_identity && zero_only) {
        return Err(Reject::header(codes::PRE_IDENTITY_OP, 2));
    }
    // The pools' signer rule, next: a session key fails 0x020D, header
    // field 3, before rows 4 and 5 (`pools::check_session_key`).
    crate::pools::check_session_key(h, tx.op_type)?;
    // 4: an address word for key types 1 and 3, and for 5 and 6, whose
    // word is the wallet's that acts. The zero word is one, as the
    // reference reads it: no wallet signs for address zero, so step 8
    // refuses it (0x0201).
    // Key type 24's word is the wallet's its delegate signs for (rule
    // version 19, proposed).
    let wallet_key = matches!(h.key_type, KEY_TYPE_P256 | KEY_TYPE_WEBAUTHN);
    let contract_key = crate::wallet_delegates::contract_key_type(h.key_type);
    if (h.key_type == 1 || contract_key || wallet_key) && word_address(&h.key_id).is_none() {
        return Err(Reject::header(codes::HEADER_RULE, 4));
    }
    // 5: no grant before an identity exists; a session key of key type 2
    // always names its grant; key types 5 and 6 never do, nor do key types
    // 3 and 24, a contract wallet and its delegate being no session key
    // (rule versions 18 and 19, proposed).
    if (pre_identity && h.auth_ref != ZERO32) || (h.key_type == 2 && h.auth_ref == ZERO32) {
        return Err(Reject::header(codes::HEADER_RULE, 5));
    }
    if (wallet_key || contract_key) && h.auth_ref != ZERO32 {
        return Err(Reject::header(codes::HEADER_RULE, 5));
    }
    // 6: 16 lanes. A contract wallet's own address account keeps lane 15
    // (rule version 18, proposed, `approvals::KEPT_LANE`): a keyType-3
    // entry 0 with principal zero signs in lanes 0 to 14. A shared
    // account's lanes are its own. From rule version 19 (proposed) the kept
    // lane is the appointment's: a keyType-3 entry 0 with principal zero
    // takes it for WALLET_DELEGATE_SET alone, and WALLET_DELEGATE_SET takes
    // no other lane. Step 1 refuses the appointment below rule version 19,
    // so rule version 18's rule stands there.
    if h.nonce_lane > 15 {
        return Err(Reject::header(codes::HEADER_RULE, 6));
    }
    let appointment = tx.op_type == crate::wallet_delegates::WALLET_DELEGATE_SET;
    let kept = h.nonce_lane >= crate::approvals::KEPT_LANE;
    if h.key_type == KEY_TYPE_CONTRACT && pre_identity && kept != appointment {
        return Err(Reject::header(codes::HEADER_RULE, 6));
    }
    // Rule version 19 (proposed): the delegate signs in the wallet's lanes
    // 0 to 14, so it cannot use up the nonce of an appointment the wallet
    // has approved.
    if h.key_type == KEY_TYPE_DELEGATE && pre_identity && h.nonce_lane >= crate::approvals::KEPT_LANE {
        return Err(Reject::header(codes::HEADER_RULE, 6));
    }
    // 7: at most 2^64 - 2, so a next nonce always exists; a NONCE_SKIP to
    // 2^64 - 1 closes the namespace for good (CHAIN-SPEC 1.3).
    if h.nonce == u64::MAX {
        return Err(Reject::header(codes::HEADER_RULE, 7));
    }
    // 8, 9: a window of at most MAX_VALIDITY.
    if h.not_before >= h.expires_at || h.expires_at - h.not_before > rules.max_validity_ms {
        return Err(Reject::header(codes::VALIDITY_TOO_LONG, 9));
    }
    // 10: no operation of rule version 1 reads Ethereum.
    if h.has_eth_ref() {
        return Err(Reject::header(codes::HEADER_RULE, 10));
    }
    // 11: a defined fee mode, enabled for this signer.
    if h.fee_mode > 3 {
        return Err(Reject::header(codes::BAD_ENUM, 11));
    }
    let modes = if pre_identity { &rules.pre_identity_fee_modes } else { &rules.fee_modes };
    if !modes.contains(&h.fee_mode) {
        return Err(Reject::header(codes::FEE_MODE_NOT_ALLOWED, 11));
    }
    // 11: the operations a sponsored mode takes (P61 "Fee sponsors: rule
    // version 11"): never the claims, KEEP, LEAVE or the sponsor
    // operations, and mode 2 never IDENTITY_JOIN.
    if crate::sponsor::mode_refused_in(tx.op_type, h.fee_mode, rules) {
        return Err(Reject::header(codes::FEE_MODE_NOT_ALLOWED, 11));
    }
    // 12: a sponsor reference with fee modes 1 and 2 only, and in mode 2 a
    // sponsor's address word other than entry 0's.
    if (h.sponsor_ref != ZERO32) != matches!(h.fee_mode, 1 | 2) {
        return Err(Reject::header(codes::HEADER_RULE, 12));
    }
    if matches!(h.fee_mode, 1 | 2) {
        crate::sponsor::check_ref(h)?;
    }
    // 14: at most MAX_TX_WORK.
    if h.max_work > rules.max_tx_work {
        return Err(Reject::header(codes::WORK_TOO_HIGH, 14));
    }
    // The signer: only a wallet signs a wallet-only operation (CHAIN-SPEC
    // 1.3, 1.9-1.11).
    if h.is_session_key() && rules.wallet_only_ops.contains(&tx.op_type) {
        return Err(Reject::header(codes::WALLET_ONLY_OP, 3));
    }
    Ok(())
}

/// The index of the first co-signer entry: after role 0, and after the
/// sponsor under fee mode 2 (P40 §2.1; P61 "Fee sponsors: rule version
/// 11", which puts the sponsor's entry at index 1).
fn first_cosigner(h: &TxHeader) -> usize {
    if h.fee_mode == 2 {
        2
    } else {
        1
    }
}

/// The index of a transaction's first co-signer entry: `first_cosigner`'s,
/// and for IDENTITY_JOIN (`JOINER_OPS`) the entry after the joiner, 2, so
/// the joining wallet is never counted as a co-signer. No rule set enables
/// fee mode 2 beside IDENTITY_JOIN. A refusal naming a co-signer names its
/// list entry from here (`shared::signer_item`).
pub fn first_cosigner_of(tx: &SignedTx) -> usize {
    first_cosigner_at(tx.op_type, &tx.header)
}

/// `first_cosigner_of` for an operation `op_type` under header `h`.
fn first_cosigner_at(op_type: u16, h: &TxHeader) -> usize {
    if JOINER_OPS.contains(&op_type) {
        2
    } else {
        first_cosigner(h)
    }
}

/// The list position of a transaction's first co-signer entry, 0-based:
/// after entry 0, a fee mode 2 sponsor or IDENTITY_JOIN's joiner. Rule
/// version 17's step 9 names a role-2 or role-8 entry from it (`cosign`).
pub fn first_cosigner_index(tx: &SignedTx) -> usize {
    first_cosigner_of(tx)
}

/// The item step 9 names co-signer j by, 1-based: `first_cosigner_of`'s
/// entry plus 1 + j. The identity control rule's handler names its
/// signers by it too (chain-exec `control::decide`), so the two agree
/// under every fee mode.
pub fn cosigner_item(op_type: u16, h: &TxHeader, j: usize) -> u32 {
    (first_cosigner_at(op_type, h) + 1 + j) as u32
}

/// The signature-list rules (P40 §2.1; CHAIN-SPEC 1.3 and 1.9; step 5), all
/// 0x010F, each naming its entry 1-based (item 1 for entry 0, j + 1 for
/// co-signer j), as CHAIN-SPEC 5.5 pins them; one co-signer past the rule
/// set's limit names the first co-signer, entry 2, as the reference does.
/// A signature's canonical form (0x0202) is step 8's, as §1.5's table puts
/// it: `verify_signature`, after the body's rules and the window.
///
/// - entry 0 is the signer: role 0 and the header's key type;
/// - under fee mode 2, entry 1 is the sponsor: role 1 SPONSOR and key
///   type 1 (P61 "Fee sponsors: rule version 11"). The list is checked in
///   order, entry 0, then entry 1, then the rest, so a wrong entry 1 is
///   named before a third entry and a wrong entry 0 before a missing
///   entry 1;
/// - the rest are co-signers, members of the account's policy: role 2 and
///   a wallet's key type (`wallet_key_type`), at most `rules.max_cosigners`
///   of them, and only when entry 0 is a wallet (no `authRef`), the
///   principal is not zero or the rule set has wallet policies
///   (`Rules::wallet_policies`, rule version 9: a wallet with principal
///   zero, whose policy step 9 then checks), and the operation is neither
///   IDENTITY_KEEP nor IDENTITY_LEAVE (`SINGLE_SIGNER_OPS`) nor one of the
///   AI row's that no row has opened to 1.32's co-signers (1.17,
///   `ai::one_wallet_key`); otherwise the first co-signer is named
///   (CHAIN-SPEC 1.3). Whether a policy is in
///   force and its rule needs them is step 9's. Under rule version 9's
///   wallet rules, NEW_SIGNER entries (role `ROLE_NEW_SIGNER`, a wallet's
///   key type) come last, after the co-signers, on POLICY_SET and
///   RECOVERY_START at opVersion 2 alone;
/// - an empty list names entry 0, item 1, as the reference does;
/// - every signature has its key type's length (65 bytes for key type 1,
///   64 for key types 2, 5 and 6); the proof is empty for key types 1 and
///   2, and for 5 and 6 (rule version 9, proposed) any the list decodes:
///   its rules are step 8's (`sig::verify_p256_tx`,
///   `sig::verify_webauthn_tx`), with their codes;
/// - IDENTITY_JOIN (1.14, `JOINER_OPS`) carries entry 0 as above and entry
///   1 of role 4 JOINER, a wallet's key type, then at most
///   `rules.max_cosigners` co-signers (role 2, a wallet's key type), the
///   identity's POLICY signers when a policy is in force (1.9 under
///   `Rules::identity_policies`). With one entry the list fails naming item
///   0; a wrong second entry names item 2; a co-signer past the limit names
///   item 3, the first co-signer, and a wrong co-signer its own item. Rule
///   versions 6 to 8 have `max_cosigners` 0, so a third entry there names
///   item 3, as before. A JOINER entry on any other operation fails naming
///   it, as any entry of a role the operation doesn't take does;
/// - a wallet's key type, for a co-signer or a joiner, is 1, and 5 or 6
///   where the rule set lists them (`wallet_key_type`);
/// - IDENTITY_MERGE (P61, rule version 10) carries entry 0 as above, then
///   role-2 entries, then one or more role-5 MERGE_SOURCE entries, each of
///   a wallet's key type (`merges::check_list`). A MERGE_SOURCE entry on
///   any other operation fails by that operation's rule, as an entry of a
///   role it doesn't take: IDENTITY_JOIN's wrong second entry, item 2, or,
///   where no co-signer is taken (`max_cosigners` 0 from rule version 6),
///   the first entry after entry 0, item 2. A NEW_SIGNER entry (role 6) on
///   IDENTITY_MERGE fails as any role but 2 and 5 does.
/// - from rule version 17 (P61 "Co-signing through a wallet's own rules",
///   `cosign::role8_open`), WALLET_COSIGNER entries (role 8) follow the
///   co-signers, and IDENTITY_JOIN's joiner and co-signers, before any
///   NEW_SIGNER entry, each by `cosign::check_entry`; a co-signer after one
///   fails naming the co-signer. Only the other entries count against
///   `max_cosigners`. Where role 8 is not open, a role-8 entry fails as an
///   entry of a role the operation doesn't take, and IDENTITY_MERGE's list
///   takes roles 0, 2 and 5 alone. From the same rule version a member
///   approval at principal zero takes them as groups
///   (`member_groups::open`), on an APPROVE alone: with any other act the
///   first fails 0x010F naming it, before step 6's 0x010D at field 7
///   (`member_groups::check_act`).
/// - from rule version 18 (proposed, `approvals::contract_wallets`), a
///   contract wallet's entry, key type 3, stands as entry 0 with an empty
///   `sig` and `proof`, and as a co-signer (role 2), wherever a co-signer
///   may stand on an operation the list names for one with the header's
///   principal, with an empty `sig` and its 20-byte address as `proof`
///   (`approvals::entry_form`, `cosigner_key_type`), else 0x010F, its
///   item. It is never a sponsor, a joiner, a merge source, a NEW_SIGNER
///   or a role-8 entry. APPROVAL_PROVE's co-signers and role-8 entries are
///   each of key type 1 (`approvals::key_type_1_only`), else 0x010F, its
///   item.
/// - from rule version 19 (proposed, `wallet_delegates::wallet_signer`),
///   rule version 18's list is gone. An entry of key type 3 or 24 stands,
///   in its form (`wallet_delegates::entry_form`), as a co-signer, as
///   IDENTITY_JOIN's joiner and as a merge's entry wherever a keyType-1
///   entry stands in that role. It never stands while the gate is closed,
///   nor on the operations that carry Ethereum's facts and approvals. A
///   sponsor, a NEW_SIGNER and a role-8 entry refuse both, and role 8 is
///   shut when entry 0 is of either (`cosign::role8_open`). A joiner of
///   either key type carries the body's `wallet` as its `proof`, else
///   0x010F, item 2. WALLET_DELEGATE_SET's list is entry 0 and, in fee
///   mode 2, the sponsor's entry; any other entry fails 0x010F, its item.
pub fn check_signature_list(tx: &SignedTx, rules: &Rules) -> Result<(), Reject> {
    let h = &tx.header;
    // P61 "Private groups": the key-epoch envelope's list, one 64-byte
    // signature of key type 4 and no co-signer. Step 5's header rules have
    // refused key type 4 under a rule set without private groups.
    if h.key_type == private_groups::KEY_TYPE_EPOCH && rules.private_groups() {
        return private_groups::check_epoch_signatures(tx);
    }
    let list = |entry: usize| Reject::signatures(codes::SIGNATURE_LIST, entry as u32);
    let first_co = first_cosigner(h);
    let Some(first) = tx.signatures.first() else { return Err(list(1)) };
    if first.role != ROLE_SIGNER || first.key_type != h.key_type {
        return Err(list(1));
    }
    // Entry 0's length and proof, before any co-signer rule (the
    // reference's order).
    check_entry(first, 1, true)?;
    let wallet = |s: &SigEntry| wallet_key_type(s.key_type, rules);
    let cosigner = |s: &SigEntry| cosigner_key_type(s.key_type, tx.op_type, &h.principal, rules);
    // P61, identity merges (rule version 10): IDENTITY_MERGE's entries after
    // entry 0 are role 2, then role 5, each of a wallet's key type
    // (`merges::check_list`). Step 1 has refused the operation under a rule
    // set that does not run it.
    if tx.op_type == code::IDENTITY_MERGE {
        return crate::merges::check_list(&tx.signatures, &h.principal, rules);
    }
    // P61 rule version 17 (`cosign`): WALLET_COSIGNER entries follow the
    // co-signers, where role 8 is open; at principal zero, as a member
    // approval's groups (`member_groups`).
    let groups = crate::member_groups::open(tx.op_type, tx.op_version, h, rules);
    let role8 = groups || crate::cosign::role8_open(tx.op_type, h, rules);
    if JOINER_OPS.contains(&tx.op_type) {
        let Some(joiner) = tx.signatures.get(1) else { return Err(list(0)) };
        // From rule version 19 a contract wallet joins by its approval or
        // by its delegate, its entry carrying the body's `wallet`.
        let joiner_type = wallet(joiner) || wd::wallet_signer(joiner.key_type, tx.op_type, rules);
        check_entry(joiner, 2, joiner.role == ROLE_JOINER && joiner_type)?;
        let joined = tx.body.as_struct().and_then(|f| f.first()).and_then(Value::as_bytes);
        if wd::contract_key_type(joiner.key_type) && joined != Some(joiner.proof.as_slice()) {
            return Err(list(2));
        }
        if role8 {
            role8_cosigner_count(tx, 2, tx.signatures.len(), rules)?;
            return role8_entries(tx, 2, tx.signatures.len(), rules);
        }
        if tx.signatures.len() - 2 > rules.max_cosigners {
            return Err(list(3));
        }
        for (i, s) in tx.signatures.iter().enumerate().skip(2) {
            check_entry(s, i + 1, s.role == ROLE_COSIGNER && cosigner(s))?;
        }
        return Ok(());
    }
    // Fee mode 2's sponsor entry, entry 1, before any further entry (P61
    // "Fee sponsors": entry 0, then entry 1, then the rest).
    for i in 1..first_co {
        let Some(s) = tx.signatures.get(i) else { return Err(list(i + 1)) };
        check_entry(s, i + 1, s.role == ROLE_SPONSOR && s.key_type == 1)?;
    }
    // Rule version 19 (proposed): WALLET_DELEGATE_SET's list is entry 0
    // and, in fee mode 2, the sponsor's entry. Step 1 refuses it below.
    if tx.op_type == wd::WALLET_DELEGATE_SET && tx.signatures.len() > first_co {
        return Err(list(first_co + 1));
    }
    // Rule version 9 (proposed, `wallet_rules`): NEW_SIGNER entries come
    // last, after the co-signers, on POLICY_SET and RECOVERY_START alone;
    // and a wallet with principal zero may carry co-signers, which step 9
    // refuses when it has no policy (step 5 cannot see one).
    let n_new = match wallet_rules::takes_new_signers(tx.op_type, tx.op_version, h, rules) {
        true => tx.signatures[first_co..].iter().rev().take_while(|s| s.role == ROLE_NEW_SIGNER).count(),
        false => 0,
    };
    let first_new = tx.signatures.len() - n_new;
    if role8 {
        // Role 8 is open only where co-signers are (`cosign::role8_open`):
        // a wallet's entry 0, a principal, none of the single-signer
        // operations; or as a member approval's groups at principal zero
        // (`member_groups::open`). After the sponsor's entry above, the
        // co-signers' count first, then each entry in list order, as below.
        role8_cosigner_count(tx, first_co, first_new, rules)?;
        role8_entries(tx, first_co, first_new, rules)?;
        for (i, s) in tx.signatures.iter().enumerate().skip(first_new) {
            check_entry(s, i + 1, s.role == ROLE_NEW_SIGNER && wallet(s))?;
        }
        // Groups ride on an APPROVE alone, before step 6 reads the act.
        if groups {
            crate::member_groups::check_act(tx)?;
        }
        return Ok(());
    }
    let cosigners = &tx.signatures[first_co..first_new];
    let principal_ok = h.principal != ZERO32 || rules.wallet_policies();
    // The AI row's operations take one signature whatever the wallet's
    // policy (1.17, `ai::one_wallet_key`), as IDENTITY_KEEP and
    // IDENTITY_LEAVE do.
    // So do 6529 AI's paid channels (rule version 15).
    let one_signer = SINGLE_SIGNER_OPS.contains(&tx.op_type)
        || crate::ai::one_wallet_key(tx.op_type, rules)
        || crate::ai_channels::one_wallet_key(tx.op_type);
    let may_cosign = !h.is_session_key() && principal_ok && !one_signer;
    if !cosigners.is_empty() && !may_cosign {
        return Err(list(first_co + 1));
    }
    let most = rules.max_cosigners;
    if cosigners.len() > most {
        return Err(list(first_co + 1));
    }
    for (i, s) in tx.signatures.iter().enumerate().skip(first_co) {
        let role_ok = match i {
            _ if i >= first_new => s.role == ROLE_NEW_SIGNER && wallet(s),
            _ => s.role == ROLE_COSIGNER && cosigner(s),
        };
        check_entry(s, i + 1, role_ok)?;
    }
    Ok(())
}

/// Where role 8 is open (P61 rule version 17, `cosign::role8_open`), the
/// entries from `from` up to `to` (0-based) other than role 8 count against
/// `rules.max_cosigners`, as every entry there did before: past it, 0x010F
/// naming the first of them, entry `from`. Role-8 entries count toward
/// 1.1's 16 entries alone.
fn role8_cosigner_count(tx: &SignedTx, from: usize, to: usize, rules: &Rules) -> Result<(), Reject> {
    let at_from = Reject::signatures(codes::SIGNATURE_LIST, crate::cosign::item(from));
    let entries = tx.signatures.get(from..to).ok_or(at_from)?;
    let n2 = entries.iter().filter(|s| s.role != ROLE_WALLET_COSIGNER).count();
    if n2 > rules.max_cosigners {
        return Err(at_from);
    }
    Ok(())
}

/// Step 5 for the entries from `from` up to `to` (0-based) where role 8 is
/// open: the co-signers (role 2, a co-signer's key type,
/// `cosigner_key_type`), then the WALLET_COSIGNER entries
/// (`cosign::check_entry`), in list order. A co-signer after a role-8
/// entry, or an entry of any other role, is 0x010F naming it.
fn role8_entries(tx: &SignedTx, from: usize, to: usize, rules: &Rules) -> Result<(), Reject> {
    let mut seen8 = false;
    let at_from = Reject::signatures(codes::SIGNATURE_LIST, crate::cosign::item(from));
    let entries = tx.signatures.get(from..to).ok_or(at_from)?;
    let cosigner = |s: &SigEntry| cosigner_key_type(s.key_type, tx.op_type, &tx.header.principal, rules);
    // Rule version 18 (proposed): APPROVAL_PROVE's signers are each of key
    // type 1 (`approvals::key_type_1_only`), role 8's among them.
    let key_type_1_only = crate::approvals::key_type_1_only(tx.op_type);
    for (j, s) in entries.iter().enumerate() {
        // At most 16 entries (1.1): `entry` never passes 16.
        let entry = from.saturating_add(j).saturating_add(1);
        if s.role == ROLE_WALLET_COSIGNER {
            crate::cosign::check_entry(s, entry, rules)?;
            if key_type_1_only && s.key_type != 1 {
                return Err(Reject::signatures(codes::SIGNATURE_LIST, crate::cosign::item(from + j)));
            }
            seen8 = true;
        } else {
            let role_ok = s.role == ROLE_COSIGNER && cosigner(s) && !seen8;
            check_entry(s, entry, role_ok)?;
        }
    }
    Ok(())
}

/// Whether a co-signer or a joiner may sign with `key_type`: a wallet's key,
/// type 1, or 5 or 6 where the rule set lists them (rule version 9,
/// `passkeys::open`). A session key (type 2) never co-signs. The wallet that
/// signs KEY_EPOCH_COMMIT's joiner form takes the same key types
/// (`private_groups::key_type_allowed`).
pub(crate) fn wallet_key_type(key_type: u8, rules: &Rules) -> bool {
    key_type == 1 || (matches!(key_type, KEY_TYPE_P256 | KEY_TYPE_WEBAUTHN) && rules.key_types.contains(&key_type))
}

/// Whether a co-signer (role 2) of an `op_type` transaction with
/// `principal` may sign with `key_type`: a wallet's (`wallet_key_type`),
/// or a contract wallet's 3 where the rule set admits it and the list
/// names the operation for a co-signer with that principal (rule version
/// 18, proposed, `approvals::contract_wallets`, `approvals::cosigner_signs`),
/// whose form `check_entry` holds; on APPROVAL_PROVE key type 1 alone
/// (`approvals::key_type_1_only`). A joiner, a merge source, a sponsor and
/// a NEW_SIGNER take `wallet_key_type`'s alone.
pub(crate) fn cosigner_key_type(key_type: u8, op_type: u16, principal: &B32, rules: &Rules) -> bool {
    if crate::approvals::key_type_1_only(op_type) {
        return key_type == 1;
    }
    if refuses_p256(op_type, key_type, rules) {
        return false;
    }
    let contract = key_type == KEY_TYPE_CONTRACT
        && crate::approvals::contract_wallets(rules)
        && crate::approvals::cosigner_signs(principal, op_type);
    wallet_key_type(key_type, rules) || contract || wd::wallet_signer(key_type, op_type, rules)
}

/// One entry of the list, `entry` counted from 1: its role and key type as
/// `role_ok` says, a signature of its key type's length, and an empty
/// proof but for key types 5 and 6, whose proof step 8 checks. A key type
/// 3 entry (rule version 18, proposed) has an empty `sig` and its role's
/// form (`approvals::entry_form`): an empty `proof` as entry 0, a non-zero
/// 20-byte address as a co-signer, and no other role. From rule version
/// 19 a later key type 3 entry has the same form as a joiner or a merge's
/// entry, and a key type 24 entry a 65-byte `sig` with the same proofs
/// (`wallet_delegates::entry_form`).
pub(crate) fn check_entry(s: &SigEntry, entry: usize, role_ok: bool) -> Result<(), Reject> {
    let (want, proof_ok) = match s.key_type {
        1 => (65, s.proof.is_empty()),
        2 => (64, s.proof.is_empty()),
        KEY_TYPE_P256 | KEY_TYPE_WEBAUTHN => (64, true),
        KEY_TYPE_CONTRACT => (0, crate::approvals::entry_form(s) || wd::entry_form(s)),
        KEY_TYPE_DELEGATE => (65, wd::entry_form(s)),
        _ => (0, s.proof.is_empty()),
    };
    if !role_ok || !proof_ok || s.sig.len() != want {
        return Err(Reject::signatures(codes::SIGNATURE_LIST, entry as u32));
    }
    Ok(())
}

/// The operations whose entry 1 is the joining wallet's, role 4 JOINER
/// (CHAIN-SPEC 1.14): IDENTITY_JOIN alone. Step 1 accepts it from rule
/// version 6, so no earlier rule set meets this list.
pub const JOINER_OPS: [u16; 1] = [code::IDENTITY_JOIN];

/// The operations that carry one signature whatever the policy
/// (CHAIN-SPEC 1.3, 5.7): IDENTITY_KEEP and IDENTITY_LEAVE, which 5.7
/// counts per signing wallet. Step 5 refuses co-signers on them.
pub const SINGLE_SIGNER_OPS: [u16; 2] = [code::IDENTITY_KEEP, code::IDENTITY_LEAVE];

/// The operations a shared account may be the principal of (CHAIN-SPEC
/// 1.9; Ruling, spec lane, 2026-11-09): the ones its policy governs but
/// PAYOUT_SET, which is an identity's. Since the reference not
/// AWARD_DELIVERY_SET or AWARD_CLAIM: a shared account is never a validator
/// account, so it holds no award bucket and nothing to claim (1.13).
pub const SHARED_ACCOUNT_OPS: [u16; 5] =
    [code::BALANCE_TRANSFER, code::NONCE_SKIP, code::POLICY_SET, code::RECOVERY_START, code::POLICY_CANCEL];

/// What state says of the principal for step 9's signer check (CHAIN-SPEC
/// 1.9). The executor reads it; the check itself needs no state.
#[derive(Clone, Copy)]
pub enum Account<'a> {
    /// Principal zero: IDENTITY_CREATE, and an address account's
    /// PENDING_CLAIM, AWARD_DELIVERY_SET and AWARD_CLAIM.
    None,
    /// An identity (PERSON): its policy in force if it holds one
    /// (`AccountPolicy[principal]`, a due pending change applied), and
    /// whether an address is bound to it now.
    Identity { policy: Option<&'a Policy>, bound: &'a dyn Fn(&[u8; 20]) -> bool },
    /// An identity with no policy in force under identity policies
    /// (`Rules::identity_policies`), and its `Principal.wallets`: as
    /// `Identity` with no policy, but its first POLICY_SET needs every
    /// wallet bound to it to sign (`first_policy_signers`). Under rule set
    /// L a first policy needs one wallet, as 1.9 writes it: there the
    /// executor names the identity `Identity`. Under the identity control
    /// rule (`control`, `Rules::control_rule`) a control change
    /// (`Admitted::control_change`) takes co-signers instead, each bound to
    /// the identity (`control_signers`); its handler counts the senior ones.
    NoPolicy { bound: &'a dyn Fn(&[u8; 20]) -> bool, wallets: u8, control: bool },
    /// A shared account and its policy in force.
    Shared(&'a Policy),
}

/// What step 8 recovered (CHAIN-SPEC 1.9): the co-signers' addresses,
/// which step 9's `check_signers`, `resolve` and `tip_rule` take once state
/// has said what the principal is. Only `verify_signature` makes one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recovered {
    signer: Option<[u8; 20]>,
    cosigners: Vec<[u8; 20]>,
    /// Rule version 9 (proposed, `wallet_rules`): the NEW_SIGNER entries'
    /// key addresses, in list order.
    new_signers: Vec<[u8; 20]>,
    /// Rule version 17 (`cosign`): each WALLET_COSIGNER entry's wallet and
    /// key address, in list order, strictly ascending.
    wallet_cosigners: Vec<([u8; 20], [u8; 20])>,
    /// Rule version 19 (`wallet_delegates`): each keyType-24 entry's list
    /// index, counted from 0, and the key address d its signature
    /// recovered, in list order. Everywhere else here the entry's address
    /// is its wallet w's.
    keys: Vec<(usize, [u8; 20])>,
}

impl Recovered {
    /// Each keyType-24 entry's list index, counted from 0, and its key
    /// address d, in list order (rule version 19, `wallet_delegates`):
    /// what the one way to sign, the signer rule and the envelope read of
    /// the delegate. Empty for a list with none.
    pub fn delegate_keys(&self) -> &[(usize, [u8; 20])] {
        &self.keys
    }

    /// The NEW_SIGNER entries' key addresses step 8 verified, in list
    /// order: strictly ascending, members of the body's policy, none a
    /// signer's.
    pub fn new_signers(&self) -> &[[u8; 20]] {
        &self.new_signers
    }

    /// The signatures step 8 checked, role 0 and its co-signers.
    pub fn count(&self) -> usize {
        1 + self.cosigners.len()
    }

    /// The WALLET_COSIGNER entries' wallets and key addresses step 8
    /// verified, in list order (P61 rule version 17, `cosign`): each key
    /// over its wallet's message, strictly ascending by (wallet, key
    /// address), no key any earlier entry's.
    pub fn wallet_cosigners(&self) -> &[([u8; 20], [u8; 20])] {
        &self.wallet_cosigners
    }

    /// Role 0's address as step 8 proved it. For a wallet's entry 0 with
    /// no policy (`WalletPolicy::Absent`) it is the keyId's, which entry
    /// 0's recovered or derived key address equals (1.4's check 5); with a
    /// policy (`WalletPolicy::Present`, rule version 9) it is entry 0's own
    /// key address, which step 9 holds to the policy's members. A keyType-1
    /// session key's is its keyId's; a keyType-2 key has none.
    pub fn signer(&self) -> Option<[u8; 20]> {
        self.signer
    }

    /// The co-signers' addresses step 8 recovered over txId, in list
    /// order: what the free `check_signers`, `resolve` and `tip_rule`
    /// take.
    pub fn cosigners(&self) -> &[[u8; 20]] {
        &self.cosigners
    }

    /// Step 9's check of who signed: `check_signers` over what step 8
    /// recovered.
    pub fn check_signers(self, a: &Admitted, account: Account<'_>) -> Result<Signers, Reject> {
        check_signers(a, &self.cosigners, account)
    }

    /// `check_signers` with an IDENTITY_REMOVE of its own signer governed
    /// by the POLICY rule when `leaving` (`self_removal_governed`).
    pub fn check_signers_governed(self, a: &Admitted, account: Account<'_>, leaving: bool) -> Result<Signers, Reject> {
        check_signers_governed(a, &self.cosigners, account, leaving)
    }

    /// `check_signers_governed` with the pTDH classes of rule version 12
    /// when `ptdh_classes` (`check_signers_governed_in`).
    pub fn check_signers_governed_in(
        self,
        a: &Admitted,
        account: Account<'_>,
        leaving: bool,
        ptdh_classes: bool,
    ) -> Result<Signers, Reject> {
        check_signers_governed_in(a, &self.cosigners, account, leaving, ptdh_classes)
    }

    /// Step 9's signer resolution on its own: `resolve` over what step 8
    /// recovered.
    pub fn resolve(&self, a: &Admitted, account: Account<'_>) -> Result<Signers, Reject> {
        resolve(a, &self.cosigners, account)
    }

    /// Step 9's tip rule on its own: `tip_rule` over what step 8
    /// recovered.
    pub fn tip_rule(&self, a: &Admitted, account: Account<'_>) -> Result<(), Reject> {
        tip_rule(a, &self.cosigners, account)
    }
}

/// Step 9's check of who signed (CHAIN-SPEC 1.3, 1.9, 1.12), for the
/// `account` state names. `cosigners` are the addresses step 8 recovered
/// for the co-signers (`Recovered::cosigners`), in list order: this
/// trusts them, so they must come from step 8.
/// - An operation a policy governs (`Admitted::policy_class`), signed
///   by a wallet for an account whose policy is in force: every signer,
///   role 0's address first, a member (0x0205 at its entry), and for an
///   identity a wallet bound to it (0x0205 at its entry); then the
///   minimal-set rule (`Policy::check_direct_signers`, 0x0212).
/// - An operation no policy governs, co-signed behind a wallet for an
///   account whose policy is in force, is checked as a MONEY operation
///   (CHAIN-SPEC 1.9, "Co-signers on an operation no rule governs"):
///   the members, their bindings and the minimal-set rule as above. Its
///   signers then meet MONEY, so it may tip and the fee allowance does
///   not count it.
/// - Any other transaction carries one signer: a co-signer is 0x010F
///   at the first co-signer's entry. Step 5 lets co-signers through
///   behind a wallet, since it cannot tell whether the principal holds
///   a policy. An identity's one wallet signer must be bound to it
///   (0x0205 at entry 0, item 1), with or without a policy (5.7's
///   signer resolution, `accounts.check_policy_signers`). Whether a
///   session key is the principal's is the executor's: it reads the
///   key's record.
/// - An identity with no policy has no RECOVERY rule: RECOVERY_START is
///   0x0212 naming the signature list (CHAIN-SPEC 1.9, after its one
///   signer's checks).
/// - Under identity policies (`Account::NoPolicy`) an identity's first
///   POLICY_SET is signed by every wallet bound to it, entry 0 and its
///   co-signers (`first_policy_signers`: 0x0205 at an unbound signer's
///   entry, 0x0212 item 0 for too few). It is the one operation an
///   identity with no policy signs with co-signers. The classes read the
///   body (`Admitted::policy_class`): with a policy in force,
///   IDENTITY_JOIN and the removal of another wallet need the POLICY
///   rule, and a DELEGATION_SET or DELEGATION_REVOKE of use case 1, 2, 3
///   or 997 the MONEY rule. A wallet's removal of itself needs the POLICY
///   rule too when the policy in force or its pending change names it
///   (`self_removal_governed`, `check_signers_governed`); a wallet no
///   rule names still leaves alone.
/// - A shared account is the principal of five operations only:
///   BALANCE_TRANSFER, NONCE_SKIP, POLICY_SET, RECOVERY_START and
///   POLICY_CANCEL (`SHARED_ACCOUNT_OPS`). Any other, PAYOUT_SET, the
///   proposal operations, AWARD_DELIVERY_SET and AWARD_CLAIM included, is
///   0x0205 naming header field 2, the principal (Ruling, spec lane,
///   2026-11-09; 1.12 for the proposal operations; 1.13 for the award
///   ones).
/// - A session key's signer checks are 1.4's three
///   (`check_session_key`) and no other (CHAIN-SPEC 5.7's signer
///   resolution, the reference's `step9`). No session key exists for a
///   shared account, so for one the first of them fails whatever the
///   operation: 0x0206 naming header field 4, `keyId`, ahead of the
///   five-operation rule. Step 8 refuses a key-type-2 key first, since it
///   reads the key's record for the public key; a secp256k1 session key
///   (keyType 1 with an `authRef`) has only its address recovered there,
///   so it reaches this check. For an identity, whether the key is the
///   principal's is `check_session_key`'s, which reads the key's record:
///   this vouches for no session key, so the caller runs that first.
/// - The details are 5.7's: 0x0205 names the first signer, in list
///   order, that the checks refuse, entry e as signature item e + 1,
///   or header field 2 for a shared account's operation that is not
///   one of its five; 0x010F the first co-signer, item 2; 0x0212 the
///   signature list, item 0.
/// - Then the tip rule (1.9, "A tip is money"): while a policy is in
///   force, a transaction with `tipPerRU` above 0 needs wallet signers
///   that meet the MONEY rule as it stands (evaluated, not the
///   minimal-set rule; signers that are no members count for nothing);
///   a session key never does. Otherwise 0x0213 TIP_NEEDS_MONEY,
///   naming header field 15.
///   IDENTITY_KEEP and IDENTITY_LEAVE carry no tip at all, policy or
///   not (5.7, `NO_TIP_OPS`): the same 0x0213.
/// - And the first half of the daily fee allowance (1.9):
///   `Signers::fee_allowance` says whether the transaction counts
///   against it. The rest of step 9 reads FeeSpend
///   (`check_fee_allowance`).
///
/// `Recovered::check_signers` calls this with what step 8 recovered.
pub fn check_signers(a: &Admitted, cosigners: &[[u8; 20]], account: Account<'_>) -> Result<Signers, Reject> {
    check_signers_governed(a, cosigners, account, false)
}

/// `check_signers`, with an IDENTITY_REMOVE of its own signer a POLICY
/// operation when `leaving` (`self_removal_governed`, under identity
/// policies).
pub fn check_signers_governed(
    a: &Admitted,
    cosigners: &[[u8; 20]],
    account: Account<'_>,
    leaving: bool,
) -> Result<Signers, Reject> {
    check_signers_governed_in(a, cosigners, account, leaving, false)
}

/// `check_signers_governed` with the class each operation takes under
/// `ptdh_classes` (`Admitted::policy_class_in`, rule version 12): step 9
/// passes the flag of the rule set in force.
pub fn check_signers_governed_in(
    a: &Admitted,
    cosigners: &[[u8; 20]],
    account: Account<'_>,
    leaving: bool,
    ptdh_classes: bool,
) -> Result<Signers, Reject> {
    let mut signers = resolve_governed_in(a, cosigners, account, leaving, ptdh_classes)?;
    tip_rule(a, cosigners, account)?;
    if let Some(policy) = in_force(account) {
        signers.fee_allowance = !meets_money(a, cosigners, policy)
            && !meets_policy(a, cosigners, policy)
            && !ALLOWANCE_FREE_OPS.contains(&a.tx.op_type);
    }
    Ok(signers)
}

/// Step 9's signer resolution on its own, 5.7's part 2 for the
/// signatures: `check_signers` before the tip rule, over the co-signers
/// step 8 recovered. CHAIN-SPEC's
/// `step9Order` lists each part that fails run on its own; the other
/// half of the part, principal zero on a bound address, is
/// `ops::check_zero_principal`.
pub fn resolve(a: &Admitted, cosigners: &[[u8; 20]], account: Account<'_>) -> Result<Signers, Reject> {
    resolve_governed(a, cosigners, account, false)
}

/// Whether an IDENTITY_REMOVE is its signer's removal of itself that the
/// POLICY rule governs, under identity policies (`Rules::identity_policies`;
/// the caller asks only then): the wallet removes itself while a policy is
/// in force that names it, or whose pending change does. One stolen member
/// leaving alone would otherwise rewrite every rule to ALL over the rest
/// (1.9's unbinding rule) and drop a pending recovery, so it leaves only
/// with the POLICY rule met by the minimal-set rule. A wallet that no rule
/// in force or pending names still leaves alone. It narrows D194's rule
/// that a wallet always removes itself alone.
pub fn self_removal_governed(a: &Admitted, account: Account<'_>, pending: Option<&Policy>) -> bool {
    match (&a.op, a.wallet_address(), account) {
        (Op::IdentityRemove(r), Some(w), Account::Identity { policy: Some(policy), .. }) if r.wallet == w => {
            policy.member_index(&w).is_some() || pending.is_some_and(|q| q.member_index(&w).is_some())
        }
        _ => false,
    }
}

/// `resolve`, with an IDENTITY_REMOVE of its own signer a POLICY operation
/// when `leaving` (`self_removal_governed`).
pub fn resolve_governed(
    a: &Admitted,
    cosigners: &[[u8; 20]],
    account: Account<'_>,
    leaving: bool,
) -> Result<Signers, Reject> {
    resolve_governed_in(a, cosigners, account, leaving, false)
}

/// `resolve_governed` with the class each operation takes under
/// `ptdh_classes` (`Admitted::policy_class_in`, rule version 12).
pub fn resolve_governed_in(
    a: &Admitted,
    cosigners: &[[u8; 20]],
    account: Account<'_>,
    leaving: bool,
    ptdh_classes: bool,
) -> Result<Signers, Reject> {
    let one_signer = || {
        if cosigners.is_empty() {
            Ok(Signers { cosigners: Vec::new(), fee_allowance: false })
        } else {
            Err(Reject::signatures(codes::SIGNATURE_LIST, first_cosigner_of(&a.tx) as u32 + 1))
        }
    };
    // An operation with no class, co-signed, is checked as MONEY's.
    let class = a
        .policy_class_in(ptdh_classes)
        .or((a.allowance_single() && matches!(account, Account::Shared(_))).then_some(shared::class::MONEY))
        .or(leaving.then_some(shared::class::POLICY))
        .or((!cosigners.is_empty()).then_some(shared::class::MONEY));
    let governed = class.zip(a.wallet_address());
    // An identity with no policy under identity policies signs as an
    // identity with no policy, but for its first POLICY_SET, which every
    // wallet bound to it signs.
    if let (Account::NoPolicy { bound, wallets, control }, Some(role0)) = (account, a.wallet_address()) {
        // Under the identity control rule a control change is signed by
        // wallets bound to p, as many as its signers choose; its handler
        // decides by the senior ones.
        if control && a.control_change().is_some() {
            return control_signers(a, role0, cosigners, bound);
        }
        if !control && a.tx.op_type == code::POLICY_SET {
            return first_policy_signers(role0, cosigners, bound, wallets);
        }
    }
    // An identity's one signer: with no policy in force, or for an
    // operation no rule governs and no co-signer.
    let one_wallet = |policy: Option<&Policy>, bound: &dyn Fn(&[u8; 20]) -> bool| -> Result<Signers, Reject> {
        let one = one_signer()?;
        // A wallet signs only while bound; a session key's record, not a
        // binding, says whose it is (the executor's).
        if a.wallet_address().is_some_and(|w| !bound(&w)) {
            return Err(Reject::signatures(codes::KEY_NOT_BOUND, 1));
        }
        if policy.is_none() && a.tx.op_type == code::RECOVERY_START {
            return Err(Reject::signatures(codes::SIGNER_THRESHOLD, 0));
        }
        Ok(one)
    };
    let (policy, bound) = match account {
        Account::None => return one_signer(),
        Account::Shared(policy) => {
            // No session key exists for a shared account: 1.4's first
            // check, before the account's five operations.
            if a.tx.header.is_session_key() {
                return Err(Reject::header(codes::KEY_REVOKED, 4));
            }
            if !a.shared_account_allowed() {
                return Err(Reject::header(codes::KEY_NOT_BOUND, 2));
            }
            (policy, None)
        }
        Account::Identity { policy: Some(policy), bound } if governed.is_some() => (policy, Some(bound)),
        Account::Identity { policy, bound } => return one_wallet(policy, bound),
        Account::NoPolicy { bound, .. } => return one_wallet(None, bound),
    };
    let Some((class, role0)) = governed else { return one_signer() };
    let first = first_cosigner_of(&a.tx);
    let mut signers = Vec::with_capacity(1 + cosigners.len());
    signers.push(role0);
    signers.extend_from_slice(cosigners);
    if let Some(bound) = bound {
        // An identity's members sign only while bound to it; the
        // reference reads membership, then the binding, signer by
        // signer. A co-signer names its own entry: IDENTITY_JOIN's start
        // after the joiner.
        for (i, s) in signers.iter().enumerate() {
            if policy.member_index(s).is_none() || !bound(s) {
                return Err(Reject::signatures(codes::KEY_NOT_BOUND, shared::signer_item(i, first)));
            }
        }
    }
    policy.check_direct_signers_from(class, &signers, first)?;
    Ok(Signers { cosigners: cosigners.to_vec(), fee_allowance: false })
}

/// A member of a shared account's policy as step 9 reads it from rule
/// version 10 (`Rules::proposals`): a wallet with no wallet policy of its
/// own, or one with its policy in force and whether it is locked
/// (`AccountPolicy[ADDRESS W]`, the wallet rules' record).
#[derive(Clone, Copy, Debug)]
pub enum MemberWallet<'a> {
    Plain,
    Ruled { policy: &'a wallet_rules::WalletPolicy, locked: bool },
}

/// The class a wallet's own rule gives a shared account's operation that
/// it co-signs (the wallet rules' class table, `wallet_rules::wallet_op`):
/// what the wallet would need to make that operation itself. A payment is
/// MONEY, since the wallet's EVERYDAY bucket counts only its own spending;
/// UNLOCK MONEY; LOCK and a revoke, which no shared account signs, POLICY.
/// `None` for an operation the table gives no class (`wallet_op`'s
/// `None`): no member with a wallet policy meets it, so the check fails
/// closed as the wallet rules' judgement does, and nothing reads it as
/// POLICY or exempts it.
pub fn wallet_class(op: &Op, t_ms: u64, currency: &B32) -> Option<u8> {
    wallet_rules::wallet_op(op, t_ms, currency).map(member_class)
}

/// `wallet_class` for a class the table gives.
fn member_class(w: wallet_rules::WalletOp) -> u8 {
    use wallet_rules::WalletOp;
    match w {
        WalletOp::Everyday => shared::class::EVERYDAY,
        WalletOp::Payment { .. } | WalletOp::Money | WalletOp::Unlock => shared::class::MONEY,
        WalletOp::Recovery => shared::class::RECOVERY,
        WalletOp::Stop => shared::class::STOP,
        WalletOp::Policy | WalletOp::Lock | WalletOp::Revoke => shared::class::POLICY,
        WalletOp::Approve { class } => class,
    }
}

/// Which member of a shared account's `policy` each of `keys` counts for
/// from rule version 10 (`check_shared_signers`), by its index in the
/// policy's members: a member's own address, when that member holds no
/// wallet policy, counts for it; any other key for the first member, in
/// the policy's order, whose wallet policy names it. A HELPER key, a
/// member's contact, counts for it only on the four operations it may sign
/// for that wallet (`wallet_rules::HELPER_OPS`), and from rule version 13
/// (`Rules::helpers_never_count_for_members`, P61 1.36) never: a contact
/// helps recover its own wallet, not the shared accounts it is a member
/// of, so its key counts for the first member whose wallet policy lists it
/// as a WALLET, or for none. A key counts for one member at most, so one
/// entry never satisfies two, and a person's plain wallet that is also a
/// key in their wallet's policy counts as the plain wallet. `None` for a
/// key that counts for no member. Every count of a member's keys is this
/// count: step 9's check and the fee's fallback to a member run its body
/// (`key_members`) with the rule set's helper rule; chain-exec's readers
/// and the node's describe call this function.
pub fn shared_key_members(
    policy: &Policy,
    members: &[MemberWallet<'_>],
    keys: &[[u8; 20]],
    op_type: u16,
    rules: &Rules,
) -> Vec<Option<usize>> {
    key_members(policy, members, keys, op_type, rules.helpers_never_count_for_members())
}

/// `shared_key_members` with the rule set's helper rule given:
/// `helpers_never` from rule version 13.
fn key_members(
    policy: &Policy,
    members: &[MemberWallet<'_>],
    keys: &[[u8; 20]],
    op_type: u16,
    helpers_never: bool,
) -> Vec<Option<usize>> {
    let addrs: Vec<Option<[u8; 20]>> = policy.members.iter().map(|m| word_address(&m.id)).collect();
    let helper_counts = !helpers_never && wallet_rules::HELPER_OPS.contains(&op_type);
    let names = |m: &MemberWallet<'_>, k: &[u8; 20]| match m {
        MemberWallet::Plain => false,
        MemberWallet::Ruled { policy, .. } => {
            policy.member(k).is_some_and(|(_, kind)| kind != shared::MEMBER_HELPER || helper_counts)
        }
    };
    keys.iter()
        .map(|k| {
            let own = addrs.iter().zip(members).position(|(w, m)| matches!(m, MemberWallet::Plain) && *w == Some(*k));
            own.or_else(|| addrs.iter().zip(members).position(|(w, m)| w.is_some() && names(m, k)))
        })
        .collect()
}

/// The keys `shared_key_members` counts for member `j`.
fn keys_of(keys: &[[u8; 20]], assigned: &[Option<usize>], j: usize) -> Vec<[u8; 20]> {
    keys.iter().zip(assigned).filter(|(_, a)| **a == Some(j)).map(|(k, _)| *k).collect()
}

/// Whether the keys that count for a member with a wallet policy (`set`,
/// its members bit by bit) meet its rule for `class` by the minimal-set
/// rule: EVERYDAY by MONEY's minimal set, or EVERYDAY's while the wallet is
/// not `locked`; STOP by the STOP rule's, or POLICY's without one; any
/// other class by its own. So no key of the member is superfluous, and no
/// relay can add one or drop one and leave a valid transaction (1.9).
/// Public for chain-api's describe (`POST /v1/describe`), which reports
/// each member's `met` with it, so a change here changes that answer too.
pub fn member_minimal(wp: &wallet_rules::WalletPolicy, class: u8, set: u16, locked: bool) -> bool {
    match class {
        shared::class::EVERYDAY => {
            wp.meets_minimal(shared::class::MONEY, set) || (!locked && wp.meets_minimal(shared::class::EVERYDAY, set))
        }
        shared::class::STOP => wp.meets_minimal(wp.stop_class(), set),
        c => wp.meets_minimal(c, set),
    }
}

/// From rule version 10, when a shared account's fee falls back to a
/// member wallet W (`fees::wallet_payer`), whether the charge counts
/// against W's own daily fee allowance by W's rule: unless the keys that
/// count for W (`shared_key_members`) meet W's MONEY rule as it stands or
/// its POLICY rule by the minimal-set rule, or the operation is a
/// RECOVERY_START or POLICY_CANCEL (W's RECOVERY and STOP classes), as
/// the wallet rules exempt them; from rule version 13
/// (`Rules::shared_cancels_need_waiting`; P61 1.29 and 1.36 in
/// draft B) a POLICY_CANCEL of kind 3 no longer, as rule version 12's
/// cancel rule (P61 1.29) counts a kind 3 cancel for a principal: it stays
/// admitted, since it may find a proposal of the account's, but its charge
/// counts. An operation W's table gives no class (`wallet_class`'s
/// `None`) is not exempt. `keys` are entry 0's proved key address and the
/// co-signers'; `member` is W's index in the account's policy.
pub fn shared_wallet_counts(
    a: &Admitted,
    keys: &[[u8; 20]],
    policy: &Policy,
    members: &[MemberWallet<'_>],
    member: usize,
    t_ms: u64,
    rules: &Rules,
) -> bool {
    let wclass = wallet_class(&a.op, t_ms, &rules.currency_asset);
    wallet_counts(a, keys, policy, members, member, wclass, CountRules::of(rules))
}

/// The rules a later row adds to the count of a shared account's member
/// wallets, as a rule set holds them: rule version 13's helper rule
/// (`Rules::helpers_never_count_for_members`) and its cancel rule
/// (`Rules::shared_cancels_need_waiting`). `Default` is rule version 10's
/// count, with neither.
#[derive(Clone, Copy, Debug, Default)]
struct CountRules {
    helpers_never: bool,
    cancels_wait: bool,
}

impl CountRules {
    fn of(rules: &Rules) -> CountRules {
        CountRules {
            helpers_never: rules.helpers_never_count_for_members(),
            cancels_wait: rules.shared_cancels_need_waiting(),
        }
    }
}

/// `shared_wallet_counts` for the class W's own table gives the operation,
/// `wclass` (`wallet_class`), and the rule set's `count` rules.
fn wallet_counts(
    a: &Admitted,
    keys: &[[u8; 20]],
    policy: &Policy,
    members: &[MemberWallet<'_>],
    member: usize,
    wclass: Option<u8>,
    count: CountRules,
) -> bool {
    let Some(MemberWallet::Ruled { policy: wp, .. }) = members.get(member) else { return false };
    let assigned = key_members(policy, members, keys, a.tx.op_type, count.helpers_never);
    let set = wp.set_of(&keys_of(keys, &assigned, member));
    let counted_cancel =
        count.cancels_wait && matches!(&a.op, Op::PolicyCancel(c) if c.kind == crate::ops::CANCEL_PROPOSAL);
    let exempt = !counted_cancel && matches!(wclass, Some(shared::class::RECOVERY | shared::class::STOP));
    !(exempt || wp.meets(shared::class::MONEY, set) || wp.meets_minimal(shared::class::POLICY, set))
}

/// From rule version 13 (`Rules::shared_cancels_need_waiting`,
/// `shared_cancels`; P61 1.29 and 1.36), step 9's
/// cancel rule for a shared account, once `check_shared_signers` has
/// admitted its keys:
/// - a POLICY_CANCEL of kind 1 or 2 that counts a member with a wallet
///   policy, which a cancel counts by its STOP rule
///   (`wallet_rules::wallet_op`'s Stop), needs a change of the cancel's kind
///   waiting, not yet due, in the account's own record; else 0x1002 naming
///   field 1, inadmissible and free, as rule version 12's cancel rule (P61
///   1.29) refuses a wallet's or an identity's and as its handler would
///   refuse it. `waiting` is that change's kind as the record holds it
///   (`shared_cancels::WAITING_WEAKENING` or `WAITING_RECOVERY`, which kind
///   1 and kind 2 find), `None` with nothing waiting. One whose counted
///   members are all plain wallets is left as rule version 10 shipped it:
///   admitted, and charged when its handler finds nothing to cancel;
/// - a POLICY_CANCEL of kind 4, a control change, is refused 0x1002 naming
///   field 2, inadmissible and free, whoever signs: a shared account never
///   holds a control change (the identity control rule's are an
///   identity's), so its handler refused every one, charged (P61 1.5, 1.29
///   and 1.36).
///
/// Kind 3, any other operation and an earlier rule set: nothing here.
/// `keys` are entry 0's proved key address and the co-signers'.
pub fn shared_cancel_waits(
    a: &Admitted,
    keys: &[[u8; 20]],
    policy: &Policy,
    members: &[MemberWallet<'_>],
    waiting: Option<u8>,
    rules: &Rules,
) -> Result<(), Reject> {
    let Op::PolicyCancel(c) = &a.op else { return Ok(()) };
    if !rules.shared_cancels_need_waiting() {
        return Ok(());
    }
    // The record's kind each cancel kind finds, as its handler maps them;
    // a control change, never a shared account's, none.
    let finds = match c.kind {
        crate::ops::CANCEL_WEAKENING => crate::shared_cancels::WAITING_WEAKENING,
        crate::ops::CANCEL_RECOVERY => crate::shared_cancels::WAITING_RECOVERY,
        crate::ops::CANCEL_CONTROL => return Err(Reject::field(codes::NOT_FOUND, 2, 0)),
        _ => return Ok(()),
    };
    if waiting == Some(finds) {
        return Ok(());
    }
    let assigned = shared_key_members(policy, members, keys, a.tx.op_type, rules);
    let ruled = assigned.iter().flatten().any(|&j| matches!(members.get(j), Some(MemberWallet::Ruled { .. })));
    match ruled {
        true => Err(Reject::field(codes::NOT_FOUND, 1, 0)),
        false => Ok(()),
    }
}

/// Step 9's signer check for a shared account from rule version 10
/// (`Rules::proposals`), for every transaction of the account, a wallet
/// with a policy named by `keyId` included: a member that holds a wallet
/// policy counts by its own rule, not by its address. `role0` is entry 0's
/// key address as step 8 proved it (`Recovered::signer`; with a policy
/// wallet's `keyId`, its member's key, not the `keyId`); `cosigners` the
/// co-signers' key addresses step 8 recovered; `members` what state says of
/// each member of `policy`, in its order.
/// - The session key and the five operations as `resolve_governed` has them
///   (0x0206 header field 4; 0x0205 header field 2).
/// - Each signer key counts for one member at most (`shared_key_members`):
///   one that counts for none is 0x0205 at its entry, one listed twice
///   0x010F at its entry. When `keyId` names a member, entry 0's key counts
///   for that member; when it names none, it is entry 0's own key (never a
///   wallet with a policy outside the account); else 0x0205 at entry 0.
/// - Returns the signers and the member entry 0's key counts for, the
///   member the handler sees as signing and a short account's fee falls
///   back to.
/// - A member with no wallet policy counts when its own address signed. A
///   member with a wallet policy whose keys signed counts when they meet its
///   rule by the minimal-set rule, for the class its own table gives the
///   operation (`wallet_class`, `member_minimal`): a key of it that is not
///   needed, or keys that do not meet its rule, are 0x0212 naming the
///   signature list. So every key counts for a member that counts, and a
///   member's leaked old key that its rule leaves out counts for nothing.
///   An operation its table gives no class (`wallet_op`'s `None`) no
///   such member meets: 0x0212 naming no field, step 9's one reading of
///   a missing class (`wallet_rules::class_or_refused`), as the wallet
///   rules' judgement refuses it.
/// - The members so counted meet the account's rule for the operation's
///   class by the minimal-set rule (`Policy::check_direct_signers_from`):
///   else 0x0212 naming the signature list.
/// - The tip rule and the fee allowance read the members so counted:
///   a tip needs MONEY as it stands (0x0213, header field 15), and the
///   allowance counts the transaction unless they meet MONEY as it stands
///   or POLICY by the minimal-set rule.
pub fn check_shared_signers(
    a: &Admitted,
    role0: Option<[u8; 20]>,
    cosigners: &[[u8; 20]],
    policy: &Policy,
    members: &[MemberWallet<'_>],
    t_ms: u64,
    rules: &Rules,
) -> Result<(Signers, [u8; 20]), Reject> {
    let wop = wallet_rules::wallet_op(&a.op, t_ms, &rules.currency_asset);
    shared_signers(a, role0, cosigners, policy, members, wop, rules.helpers_never_count_for_members())
}

/// `check_shared_signers` for the class each member's own table gives the
/// operation, `wop` (`wallet_rules::wallet_op`), and the rule set's helper
/// rule (`helpers_never`, `key_members`).
fn shared_signers(
    a: &Admitted,
    role0: Option<[u8; 20]>,
    cosigners: &[[u8; 20]],
    policy: &Policy,
    members: &[MemberWallet<'_>],
    wop: Option<wallet_rules::WalletOp>,
    helpers_never: bool,
) -> Result<(Signers, [u8; 20]), Reject> {
    if a.tx.header.is_session_key() {
        return Err(Reject::header(codes::KEY_REVOKED, 4));
    }
    let op_type = a.tx.op_type;
    if !a.shared_account_allowed() {
        return Err(Reject::header(codes::KEY_NOT_BOUND, 2));
    }
    let role0 = role0.ok_or(Reject::header(codes::KEY_REVOKED, 4))?;
    let class = a.policy_class().unwrap_or(shared::class::MONEY);
    let first = first_cosigner_of(&a.tx);
    let keys: Vec<[u8; 20]> = std::iter::once(role0).chain(cosigners.iter().copied()).collect();
    let assigned = key_members(policy, members, &keys, op_type, helpers_never);
    for (i, k) in keys.iter().enumerate() {
        let entry = shared::signer_item(i, first);
        if keys[..i].contains(k) {
            return Err(Reject::signatures(codes::SIGNATURE_LIST, entry));
        }
        if assigned[i].is_none() {
            return Err(Reject::signatures(codes::KEY_NOT_BOUND, entry));
        }
    }
    // Entry 0's member: the operation's signer, and the member a short
    // account's fee falls back to (`fees::wallet_payer`).
    let not_bound = Reject::signatures(codes::KEY_NOT_BOUND, shared::signer_item(0, first));
    let (j0, signer) = assigned[0]
        .and_then(|j| policy.members.get(j).and_then(|m| word_address(&m.id)).map(|w| (j, w)))
        .ok_or(not_bound)?;
    // `keyId` binds: when it names a member, entry 0's key counts for that
    // member (a plain member's own address, as step 8 compares it; a
    // member with a wallet policy, one of its keys), so entry 0's member
    // pays only for what its own keys signed; and a `keyId` that names no
    // member is entry 0's own key, never a wallet with a policy outside the
    // account.
    let key_id = word_address(&a.tx.header.key_id);
    match policy.members.iter().position(|m| key_id.is_some() && word_address(&m.id) == key_id) {
        Some(j) if j != j0 => return Err(not_bound),
        None if key_id != Some(role0) => return Err(not_bound),
        _ => {}
    }
    let threshold = Reject::signatures(codes::SIGNER_THRESHOLD, 0);
    let mut counted: Vec<[u8; 20]> = Vec::new();
    for (j, (m, mw)) in policy.members.iter().zip(members).enumerate() {
        let Some(w) = word_address(&m.id) else { continue };
        let mine = keys_of(&keys, &assigned, j);
        if mine.is_empty() {
            continue;
        }
        if let MemberWallet::Ruled { policy: wp, locked } = mw {
            // An operation the member's table gives no class: no keys of
            // it meet it, so the check fails closed, 0x0212 naming no
            // field, as the wallet rules' judgement refuses it.
            let wclass = member_class(wallet_rules::class_or_refused(wop)?);
            if !member_minimal(wp, wclass, wp.set_of(&mine), *locked) {
                return Err(threshold);
            }
        }
        counted.push(w);
    }
    policy.check_direct_signers_from(class, &counted, first)?;
    let set = counted.iter().filter_map(|w| policy.member_index(w)).filter(|&k| k < 16).fold(0u16, |s, k| s | 1 << k);
    let money = policy.rule(shared::class::MONEY).is_some_and(|r| shared::evaluate(r.nodes, set, None));
    if a.tx.header.tip_per_ru > 0 && !money {
        return Err(Reject::header(codes::TIP_NEEDS_MONEY, 15));
    }
    let policy_met = policy.rule(shared::class::POLICY).is_some_and(|r| shared::minimal_set_ok(r.nodes, set));
    Ok((Signers { cosigners: cosigners.to_vec(), fee_allowance: !money && !policy_met }, signer))
}

/// Step 9's tip rule on its own, 5.7's part 3 (1.9, "A tip is money"):
/// a KEEP or LEAVE carries no tip; while a policy is in force, a tip
/// needs wallet signers that meet the MONEY rule as it stands, and a
/// session key never does. Otherwise 0x0213 TIP_NEEDS_MONEY, naming
/// header field 15, `tipPerRU`.
pub fn tip_rule(a: &Admitted, cosigners: &[[u8; 20]], account: Account<'_>) -> Result<(), Reject> {
    if a.tx.header.tip_per_ru == 0 {
        return Ok(());
    }
    let no_tip = Err(Reject::header(codes::TIP_NEEDS_MONEY, 15));
    if NO_TIP_OPS.contains(&a.tx.op_type) {
        return no_tip;
    }
    match in_force(account) {
        Some(policy) if !meets_money(a, cosigners, policy) => no_tip,
        _ => Ok(()),
    }
}

/// The policy in force for the account state names, if any.
fn in_force(account: Account<'_>) -> Option<&Policy> {
    match account {
        Account::Identity { policy, .. } => policy,
        Account::Shared(policy) => Some(policy),
        Account::None | Account::NoPolicy { .. } => None,
    }
}

/// An identity's first POLICY_SET under identity policies (P61 1.9 under
/// native membership, `Account::NoPolicy`): every wallet bound to the
/// identity signs it, entry 0 and its co-signers. Each signer, in list
/// order, must be bound (0x0205 at its entry) and none listed twice
/// (0x010F at its entry, as step 8 refuses it); then there must be
/// `wallets` of them, `Principal.wallets`, else 0x0212 naming the signature
/// list, item 0. Under "any one wallet" a first policy could come into
/// force with one signature, but one wallet cannot remove another under
/// native membership, and a first policy naming only a thief's wallet
/// would let it remove the owner's. With every wallet's signature the
/// first policy still comes into force at once (the handler's).
fn first_policy_signers(
    role0: [u8; 20],
    cosigners: &[[u8; 20]],
    bound: &dyn Fn(&[u8; 20]) -> bool,
    wallets: u8,
) -> Result<Signers, Reject> {
    let signers: Vec<[u8; 20]> = std::iter::once(role0).chain(cosigners.iter().copied()).collect();
    for (i, s) in signers.iter().enumerate() {
        let entry = i as u32 + 1;
        if signers[..i].contains(s) {
            return Err(Reject::signatures(codes::SIGNATURE_LIST, entry));
        }
        if !bound(s) {
            return Err(Reject::signatures(codes::KEY_NOT_BOUND, entry));
        }
    }
    if signers.len() != usize::from(wallets) {
        return Err(Reject::signatures(codes::SIGNER_THRESHOLD, 0));
    }
    Ok(Signers { cosigners: cosigners.to_vec(), fee_allowance: false })
}

/// A control change's signers under the identity control rule
/// (`Account::NoPolicy` with `control`): entry 0 and its co-signers, each
/// in list order bound to the identity (0x0205 naming its entry) and none
/// listed twice (0x010F naming its entry, as step 8 refuses it). The joiner
/// of an IDENTITY_JOIN is no signer here: its entry is step 8's. How many
/// sign, and which are senior, is the handler's (chain-exec's `control`).
fn control_signers(
    a: &Admitted,
    role0: [u8; 20],
    cosigners: &[[u8; 20]],
    bound: &dyn Fn(&[u8; 20]) -> bool,
) -> Result<Signers, Reject> {
    let item = |i: usize| if i == 0 { 1 } else { cosigner_item(a.tx.op_type, &a.tx.header, i - 1) };
    let signers: Vec<[u8; 20]> = std::iter::once(role0).chain(cosigners.iter().copied()).collect();
    for (i, s) in signers.iter().enumerate() {
        if signers[..i].contains(s) {
            return Err(Reject::signatures(codes::SIGNATURE_LIST, item(i)));
        }
        if !bound(s) {
            return Err(Reject::signatures(codes::KEY_NOT_BOUND, item(i)));
        }
    }
    Ok(Signers { cosigners: cosigners.to_vec(), fee_allowance: false })
}

/// Whether a transaction's wallet signers meet the MONEY rule of the
/// `policy` in force, evaluated as it stands, not by the minimal-set rule
/// (CHAIN-SPEC 1.9): the tip rule's test and the fee allowance's. Signers
/// that are no members count for nothing, and a session key never meets
/// it.
fn meets_money(a: &Admitted, cosigners: &[[u8; 20]], policy: &Policy) -> bool {
    let Some(role0) = a.wallet_address() else { return false };
    let set = std::iter::once(&role0)
        .chain(cosigners)
        .filter_map(|w| policy.member_index(w))
        .filter(|&k| k < 16)
        .fold(0u16, |acc, k| acc | 1 << k);
    policy.rule(shared::class::MONEY).is_some_and(|r| shared::evaluate(r.nodes, set, None))
}

/// Whether a transaction's wallet signers meet the POLICY rule of the
/// `policy` in force by the minimal-set rule (CHAIN-SPEC 1.9): every signer
/// a member, the rule holding with them and failing without any one. Such
/// signers are exempt from the fee allowance, so a RECOVERY quorum that
/// spends it cannot stop the POLICY rule from cancelling its recovery; they
/// may still tip only if they meet MONEY too. A session key never meets it.
fn meets_policy(a: &Admitted, cosigners: &[[u8; 20]], policy: &Policy) -> bool {
    let Some(role0) = a.wallet_address() else { return false };
    let mut set = 0u16;
    for w in std::iter::once(&role0).chain(cosigners) {
        match policy.member_index(w) {
            Some(k) if k < 16 => set |= 1 << k,
            _ => return false,
        }
    }
    policy.rule(shared::class::POLICY).is_some_and(|r| shared::minimal_set_ok(r.nodes, set))
}

/// The operations that never carry a tip (CHAIN-SPEC 5.7): a KEEP or LEAVE
/// with `tipPerRU` above 0 fails step 9's tip rule, 0x0213 naming header
/// field 15, whether the identity holds a policy or not, so one wallet of
/// a held identity cannot pass its locked balance to a proposer as tips.
pub const NO_TIP_OPS: [u16; 2] = [code::IDENTITY_KEEP, code::IDENTITY_LEAVE];

/// The operations that never count against a fee allowance (CHAIN-SPEC
/// 1.9): PENDING_CLAIM, which pays from the claimed credits (1.10), and
/// IDENTITY_KEEP and IDENTITY_LEAVE, which each wallet sends at most once a
/// round (5.7).
pub const ALLOWANCE_FREE_OPS: [u16; 3] = [code::PENDING_CLAIM, code::IDENTITY_KEEP, code::IDENTITY_LEAVE];

/// Step 9's daily fee allowance (CHAIN-SPEC 1.9) for a transaction whose
/// `Signers::fee_allowance` is set: admitted only while `spent_today`,
/// FeeSpend's `spent` when its `day` is the block's and 0 otherwise, is
/// below `policyFeePerDay`; 0x0214 FEE_ALLOWANCE_SPENT otherwise, with no
/// detail. Its `worst()` is not compared with what is left: its charge
/// adds to `spent`, which may pass the allowance once, so the day's first
/// such transaction always passes.
pub fn check_fee_allowance(spent_today: u128, rules: &Rules) -> Result<(), Reject> {
    if spent_today < rules.policy_fee_per_day {
        Ok(())
    } else {
        Err(Reject::new(codes::FEE_ALLOWANCE_SPENT))
    }
}

/// Who signed, as steps 8 and 9 proved it (CHAIN-SPEC 1.9).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signers {
    /// The co-signers' addresses, recovered over txId, in list order:
    /// strictly ascending, none equal to role 0's, and, with role 0's,
    /// members of the account's policy that meet its class's rule. Empty
    /// when the transaction carries none, as it must for an account with no
    /// policy; an operation no policy governs that carries co-signers is
    /// checked as a MONEY operation and returns them.
    pub cosigners: Vec<[u8; 20]>,
    /// Whether the transaction counts against its account's daily fee
    /// allowance (CHAIN-SPEC 1.9): a policy is in force, its wallet
    /// signers, co-signers included, meet neither MONEY as it stands nor
    /// POLICY by the minimal-set rule (a session key meets neither), and it
    /// is no operation of `ALLOWANCE_FREE_OPS`. Step 9 then admits it only
    /// by `check_fee_allowance`, and its charge adds to FeeSpend.
    pub fee_allowance: bool,
}

impl Signers {
    /// The signatures, role 0 and its co-signers.
    pub fn count(&self) -> usize {
        1 + self.cosigners.len()
    }
}

/// CHAIN-SPEC §1.5 step 8: the signatures over txId.
///
/// Role 0's: a wallet's (key type 1) must recover to the address its keyId
/// names. A session key's (key type 2) is checked against the public key
/// state holds for the keyId, `session_key`; `None` means state holds no
/// active key for it (0x0206).
///
/// Each co-signer's (CHAIN-SPEC 1.9) is checked as a wallet's is, and the
/// addresses they recover must be strictly ascending and differ from role
/// 0's (0x010F). They go to step 9 in `Recovered`, whose methods, or the
/// free `check_signers`, `resolve` and `tip_rule` over
/// `Recovered::cosigners`, check them.
///
/// The entries are checked in list order, each in full before the next:
/// first its canonical form, as the reference's `secp_recover` and
/// `zip215_verify` check it (`v` in {27, 28} and `s` at most n/2 for key
/// type 1, `S` below L for key type 2, else 0x0202 naming the entry), then
/// its own verification or recovery. So a bad role-0 signature is
/// reported before a co-signer's non-canonical one. The canonical form is
/// checked here whatever `v` checks, and role 0's after its key is known
/// (0x0206 first for a session key, as the reference has it). Anything
/// else that fails is 0x0201.
///
/// Key types 5 and 6 (rule version 9, proposed) sign as wallets do, for
/// role 0, the joiner and co-signers: the entry's proof carries the key,
/// and its checks run in their own order (`sig::verify_p256_tx`,
/// `sig::verify_webauthn_tx`): the key description (KEY_DESC), a passkey's
/// flags (AUTH_FLAGS) and client data (CLIENT_DATA), then `r` and `s`
/// (0x0201, a high `s` 0x0202) and the signature (0x0201), each naming the
/// entry. The key address derived stands where keyType 1's recovered
/// address does: role 0's must be the keyId's, the joiner's the body's
/// `wallet`, and the co-signers' strictly ascending, none role 0's.
pub fn verify_signature(
    a: &Admitted,
    session_key: Option<&[u8; 32]>,
    v: &impl sig::Verifier,
) -> Result<Recovered, Reject> {
    verify_signature_with(a, session_key, WalletPolicy::Absent, v)
}

/// Whether the wallet a transaction's entry 0 acts for, W (the keyId's
/// address), holds a policy: `AccountPolicy[ADDRESS W]`, which state
/// holds and step 8 reads (rule version 9, proposed; CHAIN-SPEC
/// "Passkeys and native wallets", 1.4's check 5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WalletPolicy {
    /// No policy on W: entry 0's key address, recovered (keyType 1) or
    /// derived (5 and 6), must equal W, else 0x0201 (1.4's check 5). So it
    /// is in every rule version before 9.
    Absent,
    /// A policy on W: 1.4's check 5 is not applied to entry 0. Step 8
    /// proves entry 0's own key address (`Recovered::signer`), and step 9
    /// holds it to the policy's members (0x0205).
    Present,
}

/// `verify_signature` for a wallet whose policy state names: with
/// `WalletPolicy::Absent` exactly `verify_signature`. A session key's
/// entry 0 is checked as before whatever `policy` says.
///
/// The executor reads `AccountPolicy[ADDRESS keyId]` for a wallet's entry
/// 0 and passes `Present` when it exists (chain-exec's `wallet::of_tx`),
/// then step 9 checks `Recovered::signer` against the policy's members
/// (`wallet_rules::judge`). Co-signers then differ from that key address.
/// NEW_SIGNER entries (`wallet_rules::ROLE_NEW_SIGNER`, after the
/// co-signers, rule version 9) are verified as co-signers are; their key
/// addresses ascend strictly, are members of the body's policy and are no
/// other signer's, else 0x010F naming the entry (`Recovered::new_signers`).
///
/// One P-256 key is one signer: an entry of key type 5 or 6 whose key `Q`
/// (`sig::p256_key_bytes`) an earlier entry of the list already carries,
/// under another `req`, rpId or key type, is 0x010F naming it. Its
/// assertion signs neither keyDesc6's `req` nor the choice of key type,
/// so the same key would verify as two key addresses, two members.
pub fn verify_signature_with(
    a: &Admitted,
    session_key: Option<&[u8; 32]>,
    policy: WalletPolicy,
    v: &impl sig::Verifier,
) -> Result<Recovered, Reject> {
    verify_signature_at(a, session_key, policy, false, false, v)
}

/// `verify_signature_with` under a rule set that holds a merge to one key
/// once (`key_once`, `Rules::merge_key_once`, rule version 11): a merge's
/// later entry whose address is entry 0's own key, `Recovered::signer`, is
/// 0x010F naming it, whatever its key type (`merges::check_order_in`).
/// With `key_once` false it is `verify_signature_with`.
pub fn verify_signature_in(
    a: &Admitted,
    session_key: Option<&[u8; 32]>,
    policy: WalletPolicy,
    key_once: bool,
    v: &impl sig::Verifier,
) -> Result<Recovered, Reject> {
    verify_signature_at(a, session_key, policy, key_once, false, v)
}

/// `verify_signature_with` under the rule set `rules`: a merge's one key
/// once from rule version 11 (`Rules::merge_key_once`, as
/// `verify_signature_in` holds it), and from rule version 17 (P61
/// "Co-signing through a wallet's own rules", `Rules::wallet_cosign_open`)
/// a key signs once in a transaction whatever its role, so besides 1.29's
/// rule on `Q`, an entry whose key address equals an earlier entry's,
/// entry 0's, a joiner's, a co-signer's or a WALLET_COSIGNER entry's, is
/// 0x010F naming the later entry. Under every rule set before 17 it is
/// exactly `verify_signature_in` with the rule set's `merge_key_once`.
/// Role-8 entries, which step 5 admits from rule version 17 alone, are
/// held to that rule and their order under any.
pub fn verify_signature_under(
    a: &Admitted,
    session_key: Option<&[u8; 32]>,
    policy: WalletPolicy,
    rules: &Rules,
    v: &impl sig::Verifier,
) -> Result<Recovered, Reject> {
    verify_signature_at(a, session_key, policy, rules.merge_key_once(), rules.wallet_cosign_open(), v)
}

/// `verify_signature_with`, with rule version 11's merge key once when
/// `key_once` and rule version 17's one key once by key address when
/// `one_address`.
fn verify_signature_at(
    a: &Admitted,
    session_key: Option<&[u8; 32]>,
    policy: WalletPolicy,
    key_once: bool,
    one_address: bool,
    v: &impl sig::Verifier,
) -> Result<Recovered, Reject> {
    let refused = |e: sig::SigError, entry: usize| Reject::signatures(e.code(), entry as u32);
    // Step 5 has refused an empty list.
    let entry = a.tx.signatures.first().ok_or(Reject::signatures(codes::SIGNATURE_LIST, 1))?;
    let key_type = a.tx.header.key_type;
    let wallet_entry = !a.tx.header.is_session_key() && matches!(key_type, 1 | KEY_TYPE_P256 | KEY_TYPE_WEBAUTHN);
    // Rule version 19 (`wallet_delegates`): the key addresses d of the
    // keyType-24 entries, with their list indexes, and one key, one entry
    // as it reads them.
    let mut keys: Vec<(usize, [u8; 20])> = Vec::new();
    let mut one_entry = wd::OneEntry::default();
    let signer = if key_type == KEY_TYPE_DELEGATE {
        // A delegate's entry 0 signs the txId for keyId's wallet w, which
        // is its address; its key address d is read beside it.
        let (w, d) = wd::entry_keys(v, a, entry, 0)?;
        keys.push((0, d));
        Some(w)
    } else if key_type == KEY_TYPE_CONTRACT {
        // Rule version 18 (`approvals`): a contract wallet's entry 0 carries
        // no signature. Its address is keyId's, which step 5 held to an
        // address word; the second pass reads its approval (chain-exec's
        // `approvals`).
        Some(word_address(&a.tx.header.key_id).ok_or(Reject::header(codes::HEADER_RULE, 4))?)
    } else if policy == WalletPolicy::Present && wallet_entry {
        // 1.4's check 5 is not applied: entry 0's key address is proved,
        // and step 9 holds it to the policy's members.
        canonical(key_type, &entry.sig, 1)?;
        let proved = sig::wallet_signer(v, &a.tx_id, key_type, &entry.sig, &entry.proof);
        Some(proved.map_err(|e| refused(e, 1))?)
    } else {
        let wallet = || word_address(&a.tx.header.key_id).ok_or(Reject::header(codes::HEADER_RULE, 4));
        let key = match key_type {
            1 => sig::SignerKey::Address(wallet()?),
            // The session key state holds must be the one keyId names (1.3
            // row 4), as the reference checks: else 0x0206.
            2 => match session_key {
                Some(pk) if crate::ids::key_id(2, pk) == a.tx.header.key_id => sig::SignerKey::Ed25519(pk),
                _ => return Err(Reject::header(codes::KEY_REVOKED, 4)),
            },
            // P61 "Private groups": a group's epoch key, A its
            // PrivateGroup's `commitKey`, which the executor reads at step 8
            // and hands over as `session_key` (0x2510 is its, for an absent
            // group). The keyId must be `H("6529.KeyId.v1", 4,
            // keccak256(commitKey))`, else 0x0206; then keyType 2's checks
            // (1.4, ZIP-215).
            private_groups::KEY_TYPE_EPOCH => match session_key {
                Some(pk) if private_groups::epoch_key_id(pk) == a.tx.header.key_id => sig::SignerKey::Ed25519(pk),
                _ => return Err(Reject::header(codes::KEY_REVOKED, 4)),
            },
            KEY_TYPE_P256 => sig::SignerKey::P256(wallet()?),
            KEY_TYPE_WEBAUTHN => sig::SignerKey::WebAuthn(wallet()?),
            // Admission refuses every other key type; a later rule version
            // that enables one adds its check here.
            _ => return Err(Reject::header(codes::KEY_TYPE_NOT_ALLOWED, 3)),
        };
        canonical(key_type, &entry.sig, 1)?;
        sig::verify_tx_signature(v, &a.tx_id, &entry.sig, &entry.proof, key).map_err(|e| refused(e, 1))?;
        a.signer_address()
    };
    // The key-epoch envelope carries one signature and no co-signer, and
    // its key is no wallet's.
    if key_type == private_groups::KEY_TYPE_EPOCH {
        return Ok(Recovered {
            signer: None,
            cosigners: Vec::new(),
            new_signers: Vec::new(),
            wallet_cosigners: Vec::new(),
            keys: Vec::new(),
        });
    }
    // One P-256 key is one signer, whatever key type, `req` or rpId an
    // entry gives it: the keys `Q` the list's keyType 5 and 6 entries carry
    // so far, each once.
    let mut one_key_once = OneKeyOnce::default();
    one_key_once.entry(entry, 1)?;
    // Fee mode 2 (P61 "Fee sponsors: rule version 11"): entry 1 is the
    // sponsor's signature over SponsorApproval(txId, maxFee), which
    // recovers to `sponsorRef`'s address, else 0x0201 naming entry 2.
    let sponsor = crate::sponsor::mode2_sponsor(&a.tx.header);
    if let Some(sponsor) = sponsor {
        let s = a.tx.signatures.get(1).ok_or(Reject::signatures(codes::SIGNATURE_LIST, 2))?;
        let sig: &[u8; 65] = s.sig.as_slice().try_into().map_err(|_| Reject::signatures(codes::SIGNATURE_LIST, 2))?;
        canonical(1, sig, 2)?;
        let digest = crate::sponsor::approval_digest(&a.tx.network_id, &a.tx_id, a.tx.header.max_fee);
        let addr = v.recover_secp256k1(&digest, sig).map_err(|e| refused(e, 2))?;
        if addr != sponsor {
            return Err(Reject::signatures(codes::BAD_SIGNATURE, 2));
        }
    }
    // Rule version 17: the key addresses the list's entries proved so far,
    // each once (`one_address`), whatever its role: entry 0's, then a fee
    // mode 2 sponsor's.
    let mut seen: Vec<[u8; 20]> = signer.into_iter().collect();
    let again = |seen: &[[u8; 20]], addr: &[u8; 20], entry: usize| -> Result<(), Reject> {
        if seen.contains(addr) {
            return Err(Reject::signatures(codes::SIGNATURE_LIST, u32::try_from(entry).unwrap_or(u32::MAX)));
        }
        Ok(())
    };
    // Rule version 19: entry 0 by its address, keyId's, with a delegate's
    // key address beside it, then by its own key address where that is
    // another, a member's key under a wallet's own rules.
    let entry0 = a.signer_address();
    if let Some(w0) = entry0 {
        one_entry.entry(w0, keys.first().map(|(_, d)| *d), false, 1)?;
    }
    if let Some(k0) = signer.filter(|k| Some(*k) != entry0) {
        one_entry.entry(k0, None, false, 1)?;
    }
    if let Some(sponsor) = sponsor {
        if one_address {
            again(&seen, &sponsor, 2)?;
        }
        one_entry.entry(sponsor, None, true, 2)?;
        seen.push(sponsor);
    }
    // 1.14: IDENTITY_JOIN's entry 1 is the joining wallet's, no co-signer:
    // its signature over txId proves, as a wallet's, the body's `wallet`,
    // else 0x0201 naming entry 2 (detail 0x200 << 16 | 2). Its co-signers,
    // if any, follow it (`first_cosigner_of`). From rule version 19 a
    // contract wallet's joiner carries the body's `wallet` (step 5), and a
    // delegate's signs for it (`later_address`).
    if let crate::ops::Op::IdentityJoin(j) = &a.op {
        let joiner = a.tx.signatures.get(1).ok_or(Reject::signatures(codes::SIGNATURE_LIST, 0))?;
        let (joined, key) = later_address(a, joiner, 1, v)?;
        if joined != j.wallet {
            return Err(Reject::signatures(codes::BAD_SIGNATURE, 2));
        }
        one_key_once.entry(joiner, 2)?;
        if one_address {
            again(&seen, &j.wallet, 2)?;
        }
        one_entry.entry(j.wallet, key, false, 2)?;
        keys.extend(key.map(|d| (1, d)));
        seen.push(j.wallet);
    }
    // P61, identity merges (rule version 10): IDENTITY_MERGE's entries after
    // entry 0, roles 2 and 5, in two passes. First each signature over txId,
    // in list order, as a wallet's of any key type the rule set takes for
    // one (`wallet_signature`: its form, then its recovered or derived key
    // address, each failure naming its entry), and before the next entry
    // 1.29's one key signs once for it (`OneKeyOnce`, as every list's step
    // 8 applies it, entry 0's above included); then the addresses' order
    // against entry 0's wallet W, the keyId's (`merges::check_order`).
    // Every address goes on to step 9, roles 2 and 5 alike, in list order:
    // the list's roles say which side each is. With a policy on W
    // (`WalletPolicy::Present`) `signer` is entry 0's own key address, which
    // step 9 holds to W's rule (`merges::entry_wallet_test`); from rule
    // version 11 (`key_once`) no later entry is that key, as the order
    // pass checks it beside W (`merges::check_order_in`).
    if a.tx.op_type == crate::ops::code::IDENTITY_MERGE {
        let entry0 = a.signer_address().ok_or(Reject::header(codes::HEADER_RULE, 4))?;
        let mut later: Vec<(u8, [u8; 20])> = Vec::with_capacity(a.tx.signatures.len().saturating_sub(1));
        for (i, c) in a.tx.signatures.iter().enumerate().skip(1) {
            let (addr, key) = later_address(a, c, i, v)?;
            later.push((c.role, addr));
            one_key_once.entry(c, i + 1)?;
            one_entry.entry(addr, key, false, i + 1)?;
            keys.extend(key.map(|d| (i, d)));
        }
        crate::merges::check_order_in(&entry0, signer.as_ref().filter(|_| key_once), &later)?;
        let cosigners = later.into_iter().map(|(_, x)| x).collect();
        return Ok(Recovered { signer, cosigners, new_signers: Vec::new(), wallet_cosigners: Vec::new(), keys });
    }
    let first_co = first_cosigner_of(&a.tx);
    let mut cosigners: Vec<[u8; 20]> = Vec::with_capacity(a.tx.signatures.len().saturating_sub(first_co));
    let mut new_signers: Vec<[u8; 20]> = Vec::new();
    let mut wallet_cosigners: Vec<([u8; 20], [u8; 20])> = Vec::new();
    for (i, c) in a.tx.signatures.iter().enumerate().skip(first_co) {
        // Rule version 17 (`cosign`): a WALLET_COSIGNER entry over its
        // wallet's message, then 1.29's rule on `Q`, the key address once
        // in the list, and (wallet, key address) strictly ascending.
        if c.role == ROLE_WALLET_COSIGNER {
            let (wallet, addr, q) = crate::cosign::verify_entry(v, &a.tx_id, &a.tx.network_id, c, i + 1)?;
            one_key_once.key(q, i + 1)?;
            again(&seen, &addr, i + 1)?;
            one_entry.entry(addr, None, false, i + 1)?;
            if wallet_cosigners.last().is_some_and(|&last| (wallet, addr) <= last) {
                return Err(Reject::signatures(codes::SIGNATURE_LIST, crate::cosign::item(i)));
            }
            seen.push(addr);
            wallet_cosigners.push((wallet, addr));
            continue;
        }
        let (addr, key) = later_address(a, c, i, v)?;
        one_key_once.entry(c, i + 1)?;
        if one_address {
            again(&seen, &addr, i + 1)?;
        }
        one_entry.entry(addr, key, false, i + 1)?;
        keys.extend(key.map(|d| (i, d)));
        seen.push(addr);
        let out_of_order = |list: &[[u8; 20]]| list.last().is_some_and(|prev| addr <= *prev);
        if c.role == ROLE_NEW_SIGNER {
            // Step 5 has put them after the co-signers.
            if Some(addr) == signer
                || cosigners.contains(&addr)
                || out_of_order(&new_signers)
                || !wallet_rules::body_members(&a.op).contains(&addr)
            {
                return Err(Reject::signatures(codes::SIGNATURE_LIST, i as u32 + 1));
            }
            new_signers.push(addr);
            continue;
        }
        if Some(addr) == signer || out_of_order(&cosigners) {
            return Err(Reject::signatures(codes::SIGNATURE_LIST, i as u32 + 1));
        }
        cosigners.push(addr);
    }
    Ok(Recovered { signer, cosigners, new_signers, wallet_cosigners, keys })
}

/// Step 8 for an entry after entry 0 at list index `i`, counted from 0: its
/// address, and for a keyType-24 entry its key address d beside it (rule
/// version 19, `wallet_delegates::entry_keys`), whose address is the
/// wallet w it signs for. Every other key type's address is
/// `wallet_signature`'s, with no key address.
fn later_address(
    a: &Admitted,
    s: &SigEntry,
    i: usize,
    v: &impl sig::Verifier,
) -> Result<([u8; 20], Option<[u8; 20]>), Reject> {
    if s.key_type == KEY_TYPE_DELEGATE {
        let (w, d) = wd::entry_keys(v, a, s, i)?;
        return Ok((w, Some(d)));
    }
    Ok((wallet_signature(a, s, i + 1, v)?, None))
}

/// 1.29's "One key signs once" over a signature list, entry by entry, at
/// step 8: the P-256 keys `Q` its keyType 5 and 6 entries carry so far,
/// each once. An entry whose `Q` (`sig::p256_key_bytes`) an earlier entry
/// carries, under another `req`, rpId or key type, is 0x010F naming it: its
/// assertion signs neither keyDesc6's `req` nor the choice of key type, so
/// the same key would verify as two key addresses, two members. Every
/// list's step 8 calls it for each entry after that entry's own
/// verification and before the next's (`verify_signature_with`, IDENTITY_JOIN's
/// joiner and IDENTITY_MERGE's entries among them), so a bad signature on an
/// earlier entry is refused before a repeated key on a later one.
#[derive(Clone, Debug, Default)]
pub struct OneKeyOnce(Vec<[u8; 33]>);

impl OneKeyOnce {
    /// Entry `entry` of the list, counted from 1, once step 8 has verified
    /// it.
    pub fn entry(&mut self, s: &SigEntry, entry: usize) -> Result<(), Reject> {
        // Each call follows the entry's own verification, so a keyType 5
        // or 6 proof here decodes and carries its key.
        let q = sig::p256_key_bytes(s.key_type, &s.proof);
        debug_assert!(q.is_some() || !matches!(s.key_type, KEY_TYPE_P256 | KEY_TYPE_WEBAUTHN), "a verified key");
        self.key(q, entry)
    }

    /// The same for an entry's key `q`: `None` for a key type that carries
    /// no P-256 key, which the rule passes.
    pub fn key(&mut self, q: Option<[u8; 33]>, entry: usize) -> Result<(), Reject> {
        if let Some(q) = q {
            if self.0.contains(&q) {
                return Err(Reject::signatures(codes::SIGNATURE_LIST, entry as u32));
            }
            self.0.push(q);
        }
        Ok(())
    }
}

/// Step 8's first pass over a list that holds a keyType-3 entry (rule
/// version 18, proposed, `approvals`): each entry's address, in list order,
/// as signersHash covers it (`approvals::ListEntry`). Entry 0's as step 8
/// proves it under `policy`, keyId's for keyType 3; a fee mode 2 sponsor's
/// recovered over its approval (1.34); IDENTITY_JOIN's joiner's, which is
/// the body's `wallet`; a role-8 entry's key address over its wallet's
/// message, with that wallet (rule version 17); every other entry's as
/// `wallet_signature` proves it, a keyType-3 co-signer's carried. From
/// rule version 19 (`wallet_delegates`) a list that holds a keyType-24
/// entry takes it too. That entry's address is its wallet w, keyId's for
/// entry 0 and the carried address for a later entry, and its key address
/// d is recovered beside it (`ListEntry::key`). A keyType-3 joiner's or
/// merge entry's address is carried as a co-signer's is. Each
/// failure is the code step 8 gives it, naming its entry, in list order.
/// It applies no order rule: those are the third pass's, after the second
/// reads the approvals and the delegates' records (chain-exec's
/// `approvals::step8`), and `verify_signature_under` applies them over the
/// list proven again.
pub fn list_addresses(
    a: &Admitted,
    policy: WalletPolicy,
    v: &impl sig::Verifier,
) -> Result<Vec<crate::approvals::ListEntry>, Reject> {
    use crate::approvals::ListEntry;
    let mut out = Vec::with_capacity(a.tx.signatures.len());
    for (i, s) in a.tx.signatures.iter().enumerate() {
        let entry = i + 1;
        let at = |code: u16| Reject::signatures(code, entry as u32);
        let e = match s.role {
            // Rule version 19: a delegate's entry 0, its wallet w as its
            // address and its key address d beside it.
            _ if i == 0 && s.key_type == KEY_TYPE_DELEGATE => {
                let (w, d) = wd::entry_keys(v, a, s, 0)?;
                ListEntry { key: Some(d), ..ListEntry::new(s.role, s.key_type, w) }
            }
            _ if i == 0 => ListEntry::new(s.role, s.key_type, entry0_address(a, s, policy, v)?),
            ROLE_SPONSOR => {
                let sponsor = crate::sponsor::mode2_sponsor(&a.tx.header).ok_or(at(codes::SIGNATURE_LIST))?;
                let sig: &[u8; 65] = s.sig.as_slice().try_into().map_err(|_| at(codes::SIGNATURE_LIST))?;
                canonical(1, sig, entry)?;
                let digest = crate::sponsor::approval_digest(&a.tx.network_id, &a.tx_id, a.tx.header.max_fee);
                if v.recover_secp256k1(&digest, sig).map_err(|e| at(e.code()))? != sponsor {
                    return Err(at(codes::BAD_SIGNATURE));
                }
                ListEntry::new(s.role, s.key_type, sponsor)
            }
            ROLE_JOINER => {
                let (joiner, key) = later_address(a, s, i, v)?;
                if !matches!(&a.op, crate::ops::Op::IdentityJoin(j) if j.wallet == joiner) {
                    return Err(at(codes::BAD_SIGNATURE));
                }
                ListEntry { key, ..ListEntry::new(s.role, s.key_type, joiner) }
            }
            ROLE_WALLET_COSIGNER => {
                let (wallet, k, _) = crate::cosign::verify_entry(v, &a.tx_id, &a.tx.network_id, s, entry)?;
                ListEntry { role: s.role, key_type: s.key_type, address: k, wallet: Some(wallet), key: None }
            }
            _ => {
                let (address, key) = later_address(a, s, i, v)?;
                ListEntry { key, ..ListEntry::new(s.role, s.key_type, address) }
            }
        };
        out.push(e);
    }
    Ok(out)
}

/// Entry 0's address for `list_addresses`, as `verify_signature_at` proves
/// it: keyId's for keyType 3; for a wallet's keyType 1, 5 or 6 its own key
/// address under a policy on W, else its signature checked against keyId's
/// address, which is the address. A session key is never in such a list.
fn entry0_address(
    a: &Admitted,
    s: &SigEntry,
    policy: WalletPolicy,
    v: &impl sig::Verifier,
) -> Result<[u8; 20], Reject> {
    let h = &a.tx.header;
    let wallet = word_address(&h.key_id).ok_or(Reject::header(codes::HEADER_RULE, 4))?;
    let refused = |e: sig::SigError| Reject::signatures(e.code(), 1);
    match h.key_type {
        KEY_TYPE_CONTRACT => Ok(wallet),
        1 | KEY_TYPE_P256 | KEY_TYPE_WEBAUTHN if !h.is_session_key() => {
            canonical(h.key_type, &s.sig, 1)?;
            if policy == WalletPolicy::Present {
                return sig::wallet_signer(v, &a.tx_id, h.key_type, &s.sig, &s.proof).map_err(refused);
            }
            let key = match h.key_type {
                1 => sig::SignerKey::Address(wallet),
                KEY_TYPE_P256 => sig::SignerKey::P256(wallet),
                _ => sig::SignerKey::WebAuthn(wallet),
            };
            sig::verify_tx_signature(v, &a.tx_id, &s.sig, &s.proof, key).map_err(refused)?;
            Ok(wallet)
        }
        _ => Err(Reject::header(codes::KEY_TYPE_NOT_ALLOWED, 3)),
    }
}

/// Step 8 for a joiner's or a co-signer's entry, `entry` counted from 1:
/// the address a wallet's signature over txId proves, its recovered
/// address for key type 1, its key address for 5 and 6
/// (`sig::wallet_signer`). A signature of the wrong length is 0x010F, its
/// canonical form 0x0202, then the key's own checks, each naming the entry.
fn wallet_signature(a: &Admitted, s: &SigEntry, entry: usize, v: &impl sig::Verifier) -> Result<[u8; 20], Reject> {
    // Rule version 18 (proposed, `approvals`): a contract wallet's co-signer
    // signs nothing here; its address is the one its proof carries, and
    // step 8's second pass reads its approval (chain-exec's `approvals`).
    // Step 5 has held it to role 2 and its form, and from rule version 19
    // to role 2, 4 or 5 and the same form (`wallet_delegates::entry_form`).
    if s.key_type == KEY_TYPE_CONTRACT {
        let carried: Option<[u8; 20]> = s.proof.as_slice().try_into().ok();
        let in_form = s.role != ROLE_SIGNER && wd::entry_form(s);
        return carried.filter(|_| in_form).ok_or(Reject::signatures(codes::SIGNATURE_LIST, entry as u32));
    }
    let want = match s.key_type {
        1 => Some(65),
        KEY_TYPE_P256 | KEY_TYPE_WEBAUTHN => Some(64),
        _ => None,
    };
    if want != Some(s.sig.len()) {
        return Err(Reject::signatures(codes::SIGNATURE_LIST, entry as u32));
    }
    canonical(s.key_type, &s.sig, entry)?;
    sig::wallet_signer(v, &a.tx_id, s.key_type, &s.sig, &s.proof)
        .map_err(|e| Reject::signatures(e.code(), entry as u32))
}

/// Step 8's canonical form of one signature, by its key type (step 5 has
/// checked its length): `v` and a low `s` for key type 1, `S` below L for
/// key type 2 and for a group's epoch key, key type 4 (P61 rule version
/// 17: keyType 2's checks), else 0x0202 naming `entry`. Key types 5 and 6
/// have their low-`s` rule checked in their own order, after the key
/// description and `r`'s range (`sig::check_p256_scalars`), so none is
/// checked here; a 64-byte P-256 signature is never judged by Ed25519's
/// rule.
fn canonical(key_type: u8, s: &[u8], entry: usize) -> Result<(), Reject> {
    let ok = match (key_type, s.len()) {
        (1, 65) => sig::check_secp256k1_encoding(s.try_into().expect("65 bytes")).is_ok(),
        (2 | private_groups::KEY_TYPE_EPOCH, 64) => sig::is_canonical_ed25519(s.try_into().expect("64 bytes")),
        _ => true,
    };
    if ok {
        Ok(())
    } else {
        Err(Reject::signatures(codes::NONCANONICAL_SIGNATURE, entry as u32))
    }
}

/// What state holds of a session key for 1.4's checks:
/// whether its `SessionKey[principal, keyId]` record is ACTIVE, and the
/// grant it is the key of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionKeyState {
    pub active: bool,
    pub grant_id: B32,
}

/// What state holds of the grant `authRef` names, its Capability record:
/// whether it is ACTIVE, its window and the operations it lists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GrantState<'a> {
    pub active: bool,
    pub not_before: u64,
    pub expires_at: u64,
    pub ops: &'a [u16],
}

/// A session key's three checks, of either key type, in CHAIN-SPEC 1.4's
/// order, at a block of time `tau_ms`:
/// 1. its SessionKey record exists, is ACTIVE and is the key of the grant
///    `authRef` names, else 0x0206 naming header field 4, `keyId`;
/// 2. that grant exists, is ACTIVE and `notBefore <= tau < expiresAt`,
///    else 0x0207 naming header field 5, `authRef`;
/// 3. the grant lists the operation, else 0x0208 naming header field 5.
///    A key's NONCE_SKIP, which step 6 holds to its own namespaces
///    (0x020E), and its CAPABILITY_REVOKE of its own grant need no listing;
///    nor, under a rule set with devices (P61 "Messaging devices and
///    records", rule version 18), its MLS_DEVICE_REMOVE of its own device
///    record, which step 6 holds it to (0x020E): the key can already end
///    its own grant, which deletes the record.
///
/// For keyType 2, check 1 is step 8's, since it gives the public key
/// (`verify_signature`), and checks 2 and 3 are step 9's signer
/// resolution; for a secp256k1 session key all three are step 9's (5.7).
/// A session key has none of the wallet signer checks (1.9). A transaction
/// a wallet signs has none of these: it passes. The executor reads the
/// two records.
pub fn check_session_key(
    a: &Admitted,
    key: Option<&SessionKeyState>,
    grant: Option<&GrantState<'_>>,
    tau_ms: u64,
) -> Result<(), Reject> {
    let h = &a.tx.header;
    if !h.is_session_key() {
        return Ok(());
    }
    if !key.is_some_and(|k| k.active && k.grant_id == h.auth_ref) {
        return Err(Reject::header(codes::KEY_REVOKED, 4));
    }
    let Some(g) = grant.filter(|g| g.active && g.not_before <= tau_ms && tau_ms < g.expires_at) else {
        return Err(Reject::header(codes::GRANT_INACTIVE, 5));
    };
    // Offline keys cannot use even the operations ordinary session keys
    // may sign without listing them, including a revocation of their grant.
    #[cfg(feature = "test-clock")]
    if crate::actions::agent_grants::session_forbidden(&a.tx.network_id, g.ops) {
        return Err(Reject::header(codes::OP_NOT_GRANTED, 5));
    }
    let unlisted = match &a.op {
        Op::NonceSkip(_) => true,
        Op::CapabilityRevoke(r) => r.grant_id == h.auth_ref,
        Op::MlsDeviceRemove(r) => r.key_id == h.key_id,
        _ => false,
    };
    if !unlisted && !g.ops.contains(&a.tx.op_type) {
        return Err(Reject::header(codes::OP_NOT_GRANTED, 5));
    }
    Ok(())
}

/// CHAIN-SPEC §1.5 step 7: `notBefore <= tau < expiresAt`, tau the block's
/// slot start time in ms.
pub fn check_window(h: &TxHeader, tau_ms: u64) -> Result<(), Reject> {
    if tau_ms < h.not_before {
        return Err(Reject::header(codes::NOT_YET_VALID, 8));
    }
    if tau_ms >= h.expires_at {
        return Err(Reject::header(codes::EXPIRED, 9));
    }
    Ok(())
}

impl SignedTx {
    /// Select the signing schema for a transaction admitted by the registered
    /// action set. A candidate header alone cannot enable its wallet forms.
    pub fn action_registry(&self, rules: &Rules) -> Option<&'static crate::schema::Registry> {
        (self.network_id == rules.network_id
            && self.header.rule_version == rules.version
            && (crate::actions::active(rules) || crate::r19_bridge::prior_mirror_exit(self.op_type, rules))
            && rules.accepts_op(self.op_type, self.op_version))
        .then(|| self.encode_registry())
    }

    /// Look up the wallet schema only on a complete synthetic schedule.
    /// A header alone cannot select a rehearsal profile.
    #[cfg(feature = "test-clock")]
    pub fn rehearsal_registry(&self, rules: &Rules) -> Option<&'static crate::schema::Registry> {
        (self.network_id == crate::actions::NET
            && self.network_id == rules.network_id
            && self.header.rule_version == rules.version
            && rules.joint_19()
            && rules.runs(self.op_type, self.op_version))
        .then(|| self.encode_registry())
    }

    fn joint_form(network: &B32, version: u32, code: u16, v: u16) -> bool {
        crate::rules::Rules::first_codec(network, version)
            && matches!(joint_version(version), 19 | 20)
            && crate::versions::JOINT_OPS.contains(&(code, v))
    }
    fn encode_registry(&self) -> &'static crate::schema::Registry {
        if Rules::first_codec(&self.network_id, self.header.rule_version)
            && crate::actions::candidate(self.header.rule_version)
        {
            let pair = (self.op_type, self.op_version);
            if crate::beyond::VERSIONS.contains(&pair) {
                return crate::schema::extended_work_registry();
            }
            if crate::actions::HIGH_FILLS.contains(&pair) {
                return crate::schema::high_fill_registry();
            }
        }
        // Pick every inherited primary the same way as the ordinary joint
        // forms, including those whose body has a specialized registry.
        let first = Rules::first_codec(&self.network_id, self.header.rule_version)
            && matches!(self.header.joint_version(), 19 | 20);
        if first {
            if (self.op_type, self.op_version) == crate::champion_governance::rotation::FORM {
                return crate::schema::rotation_registry();
            }
            if (self.op_type, self.op_version)
                == (crate::champion_lifecycle::ACT, crate::champion_lifecycle::VOTED_ACT_VERSION)
            {
                return crate::schema::voted_act_registry();
            }
        }
        if first
            && (self.op_type, self.op_version)
                == (crate::champion_lifecycle::ACT, crate::champion_lifecycle::PERSONAL_ACT_VERSION)
        {
            return crate::schema::personal_act_registry();
        }
        if first && (self.op_type, self.op_version) == (0x110d, 2) {
            return crate::schema::shared_issuer_registry();
        }
        if first && crate::binding_release::FORMS.contains(&(self.op_type, self.op_version)) {
            return crate::schema::binding_registry();
        }
        if first && (self.op_type, self.op_version) == (code::MIXED_REQUEST, 1) {
            return crate::schema::mixed_registry();
        }
        if first && self.op_version == 1 && wd::OPS.contains(&self.op_type) {
            return crate::schema::joint_delegate_registry();
        }

        if first && self.op_type == crate::r19_bridge::REFUND && self.op_version == 2 {
            return crate::schema::joint_delivery_registry();
        }
        if Self::joint_form(&self.network_id, self.header.rule_version, self.op_type, self.op_version) {
            return crate::schema::joint_registry();
        }
        #[cfg(feature = "test-clock")]
        if self.op_version == 2
            && crate::rules::Rules::pool_book_net(&self.network_id)
            && ((self.header.joint_version() == 19 && matches!(self.op_type, 0x1405 | 0x1440 | 0x1441))
                || (self.header.joint_version() == 20 && self.op_type == 0x1441))
        {
            return crate::schema::wallet_pool_registry();
        }
        #[cfg(feature = "test-clock")]
        if self.op_type == crate::r19_bridge::REFUND
            && self.op_version == 2
            && self.header.joint_version() == 19
            && crate::r19_bridge::delivery_domain(&self.network_id)
        {
            return crate::schema::delivery_registry();
        }
        #[cfg(feature = "test-clock")]
        if self.op_type == code::CLASS_ADD
            && self.op_version == 2
            && self.header.joint_version() == 19
            && (crate::nft_rights::writer_domain(&self.network_id)
                || crate::rules::Rules::identity_class_net(&self.network_id))
        {
            return crate::schema::declaration_registry();
        }
        registry()
    }
}

/// These forms have a different body from the one selected by operation
/// code alone. The extended forms also require the active rules.
pub fn wallet_form_registry(
    network: &B32,
    rule: u32,
    code: u16,
    version: u16,
) -> Result<Option<&'static crate::schema::Registry>, Reject> {
    wallet_form_registry_in(network, rule, code, version, None)
}

fn wallet_domain(network: &B32, rule: u32, active: Option<&Rules>) -> bool {
    #[cfg(feature = "test-clock")]
    if *network == crate::actions::NET {
        return active.is_some_and(|r| r.network_id == *network && r.version == rule && r.joint_19());
    }
    let _ = (rule, active);
    *network == crate::ids::NETWORK_ID_CHAIN_1
}

/// Select the exact wallet form under the supplied rules.
pub fn wallet_form_registry_in(
    network: &B32,
    rule: u32,
    code: u16,
    version: u16,
    active: Option<&Rules>,
) -> Result<Option<&'static crate::schema::Registry>, Reject> {
    // Ok(None) leaves ordinary forms to the existing wallet tables. A
    // recognized pair on an unrelated network must never fall through.
    if crate::beyond::VERSIONS.contains(&(code, version)) || crate::actions::HIGH_FILLS.contains(&(code, version)) {
        let Some(r) = active.filter(|r| r.network_id == *network && r.version == rule && crate::actions::active(r))
        else {
            return Err(Reject::new(codes::UNKNOWN_VERSION));
        };
        if !r.accepts_op(code, version) {
            return Err(Reject::new(codes::UNKNOWN_VERSION));
        }
        return Ok(Some(if crate::actions::HIGH_FILLS.contains(&(code, version)) {
            crate::schema::high_fill_registry()
        } else {
            crate::schema::extended_work_registry()
        }));
    }
    let registry = match (code, version) {
        pair if crate::binding_release::FORMS.contains(&pair) => crate::schema::binding_registry(),
        (crate::r19_bridge::REFUND, 2) => crate::schema::joint_delivery_registry(),
        (
            crate::champion_lifecycle::CONSTITUTION
            | crate::nft_rights::pool::CREATE
            | code::CLASS_ADD
            | crate::nft_rights::GRANT
            | crate::nft_rights::END,
            2,
        ) => crate::schema::joint_registry(),
        _ => return Ok(None),
    };
    if !wallet_domain(network, rule, active)
        || !matches!(joint_version(rule), 19 | 20)
        || !crate::versions::definition(rule).is_some_and(|d| d.runs(code, version))
    {
        return Err(Reject::new(codes::UNKNOWN_VERSION));
    }
    Ok(Some(registry))
}

/// Parse just the body used by a fee estimate. The caller must price it
/// with the header and still verify the complete transaction at submit.
pub fn wallet_form_draft(rules: &Rules, code: u16, version: u16, body: &Value) -> Option<Op> {
    use crate::devnet::Body;
    if !rules.joint_19() || !rules.accepts_op(code, version) {
        return None;
    }
    wallet_form_registry_in(&rules.network_id, rules.version, code, version, Some(rules)).ok()??;
    let pair = (code, version);
    if crate::beyond::VERSIONS.contains(&pair) {
        return Body::work_revision(code, version, body).map(Op::Devnet);
    }
    if crate::actions::HIGH_FILLS.contains(&pair) {
        return Op::high_fill(code, version, body);
    }
    if crate::binding_release::FORMS.contains(&pair) {
        return crate::binding_release::enabled(rules).then(|| Body::binding(code, version, body))?.map(Op::Devnet);
    }
    let typed = match pair {
        (crate::r19_bridge::REFUND, 2) if crate::r19_bridge::person_locks(rules) => {
            Body::decode(code, body).filter(Body::is_delivery)
        }
        (crate::champion_lifecycle::CONSTITUTION, 2) => Body::decode(code, body).filter(Body::is_constitution_text),
        (code::CLASS_ADD, 2) => Body::decode(code, body),
        (crate::nft_rights::pool::CREATE | crate::nft_rights::GRANT | crate::nft_rights::END, 2) => {
            Body::pool_v2(code, body)
        }
        _ => None,
    };
    typed.map(Op::Devnet)
}

/// The wallet uses the same operation pair and network as the envelope.
/// A retired or unknown form must never fall back to a different body.
pub fn champion_registry(
    network: &B32,
    rule: u32,
    code: u16,
    version: u16,
) -> Option<&'static crate::schema::Registry> {
    champion_registry_in(network, rule, code, version, None)
}

/// An unscoped read retains the historical network restriction.
pub fn champion_registry_in(
    network: &B32,
    rule: u32,
    code: u16,
    version: u16,
    active: Option<&Rules>,
) -> Option<&'static crate::schema::Registry> {
    if !wallet_domain(network, rule, active)
        || !matches!(joint_version(rule), 19 | 20)
        || !crate::versions::definition(rule)?.runs(code, version)
    {
        return None;
    }
    match (code, version) {
        (0x1103, 3) => Some(crate::schema::personal_act_registry()),
        (0x1103, 4) => Some(crate::schema::voted_act_registry()),
        (0x110d, 2) => Some(crate::schema::shared_issuer_registry()),
        (0x1112, 3) => Some(crate::schema::rotation_registry()),
        (0x1113, 1 | 2) | (0x1114, 1) => Some(crate::schema::joint_registry()),
        _ => None,
    }
}

/// Parse a draft for pricing. Admission still checks its header and signatures.
pub fn champion_draft(rules: &Rules, code: u16, version: u16, body: &Value) -> Option<Op> {
    if !rules.joint_19() || !rules.accepts_op(code, version) {
        return None;
    }
    champion_registry_in(&rules.network_id, rules.version, code, version, Some(rules))?;
    champion_body(code, version, body)
}

/// Bound active approvals by seats, without shrinking historical wire fields.
/// Execution checks the actual holder draw and weights each approved seat.
pub fn champion_body(code: u16, version: u16, body: &Value) -> Option<Op> {
    use crate::devnet::Body;
    let width = crate::champion_keys::JOINT_SEATS.div_ceil(8);
    let fields = body.as_struct()?;
    match (code, version) {
        (0x1103, 3) if fields.get(2)?.as_bytes()?.len() > width => return None,
        (0x1103, 4) if fields.get(28)?.as_bytes()?.get(width..)?.iter().any(|&x| x != 0) => return None,
        (0x1112, 3) => {
            let term = u32::try_from(fields.get(1)?.as_uint()?).ok()?;
            if fields.get(7)?.as_bytes()?.len() > crate::champion_governance::rotation::joint_approval_max(term) {
                return None;
            }
        }
        _ => {}
    }
    let parsed = match (code, version) {
        (0x1103, 3) => Body::personal_act_v3(body),
        (0x1103, 4) => Body::voted_act_v4(body),
        (0x110d, 2) => Body::shared_mandate_v2(body),
        (0x1112, 3) => Body::rotation_v3(body),
        (0x1113, 2) => Body::vote_advance(body),
        (0x1113 | 0x1114, 1) => Body::decode(code, body),
        _ => None,
    };
    parsed.map(Op::Devnet)
}

#[cfg(test)]
mod shared_tests;

#[cfg(test)]
mod inherited;

#[cfg(test)]
mod tests {
    use super::*;

    // Exercise signer resolution after address recovery. The champion's
    // separate consent is checked at execution, never counted as an approval here.
    mod founder_policy {
        use super::*;
        use crate::champions as ch;
        use crate::hash::address_word;
        use crate::shared::{node, PolicyMember, PolicyNode};
        use crate::wallet_rules::{wallet_op, WalletOp};

        const A: [u8; 20] = [1; 20];
        const B: [u8; 20] = [2; 20];
        const C: [u8; 20] = [3; 20];
        const FOUNDER: B32 = [4; 32];
        const CHAMPION: B32 = [5; 32];

        fn founder_op(op: Op) -> Admitted {
            let header = TxHeader {
                rule_version: ch::RULE_VERSION,
                principal: FOUNDER,
                key_type: 1,
                key_id: address_word(&A),
                expires_at: 1,
                ..TxHeader::default()
            };
            match &op {
                Op::ChampionCreate(o) => ch::check_create(o, &header).unwrap(),
                Op::ChampionUpdate(o) => ch::check_update(o).unwrap(),
                _ => unreachable!(),
            }
            let tx = SignedTx {
                network_id: crate::ids::NETWORK_ID_CHAIN_1,
                header,
                op_type: op.code(),
                op_version: op.version(),
                body: op.to_value(),
                signatures: vec![],
            };
            Admitted { tx, op, tx_id: [9; 32], size: 0 }
        }

        fn create() -> Admitted {
            founder_op(Op::ChampionCreate(ch::ChampionCreate {
                champion: CHAMPION,
                charter_hash: [6; 32],
                daily_out_cap: 100,
                consent: vec![0; ch::CONSENT_MAX as usize],
            }))
        }

        // These thresholds belong to one example account. They are not founder counts.
        fn policy(k: u8) -> Policy {
            let m = |i| PolicyNode::new(node::MEMBER, vec![], vec![i]);
            let rule = |n| vec![m(0), m(1), m(2), PolicyNode::new(node::AT_LEAST, vec![0, 1, 2], vec![n])];
            let p = Policy::from_rules(
                [A, B, C].iter().map(|w| PolicyMember { kind: shared::MEMBER_WALLET, id: address_word(w) }).collect(),
                vec![(shared::class::MONEY, rule(1)), (shared::class::POLICY, rule(k))],
            );
            p.check(&crate::rules::Rules::v1(crate::ids::NETWORK_ID_CHAIN_1)).unwrap();
            p.check_direct_only().unwrap();
            p
        }

        fn approvals(
            a: &Admitted,
            policy: Option<&Policy>,
            bound: &[[u8; 20]],
            others: &[[u8; 20]],
        ) -> Result<(), Reject> {
            check_signers(a, others, Account::Identity { policy, bound: &|w| bound.contains(w) }).map(|_| ())
        }

        #[test]
        fn creation_uses_the_founders_own_policy() {
            let op = create();
            let p = policy(2);
            assert_eq!(op.policy_class(), Some(shared::class::POLICY));
            assert_eq!(wallet_op(&op.op, 0, &[0; 32]), Some(WalletOp::Policy));
            assert_eq!(approvals(&op, None, &[A], &[]), Ok(()));
            assert_eq!(approvals(&op, None, &[B], &[]), Err(Reject::signatures(codes::KEY_NOT_BOUND, 1)));
            p.check_direct_signers(shared::class::MONEY, &[A]).unwrap();
            let all = [A, B, C];
            assert_eq!(approvals(&op, Some(&p), &all, &[]), Err(Reject::signatures(codes::SIGNER_THRESHOLD, 0)));
            assert_eq!(approvals(&op, Some(&p), &all, &[B]), Ok(()));
            assert_eq!(approvals(&op, Some(&p), &all, &[C]), Ok(()));
            assert_eq!(approvals(&op, Some(&p), &[A, C], &[B]), Err(Reject::signatures(codes::KEY_NOT_BOUND, 2)));
            assert_eq!(approvals(&op, Some(&p), &all, &[A]), Err(Reject::signatures(codes::SIGNATURE_LIST, 2)));
            let strict = policy(3);
            assert_eq!(approvals(&op, Some(&strict), &all, &[B]), Err(Reject::signatures(codes::SIGNER_THRESHOLD, 0)));
            assert_eq!(approvals(&op, Some(&strict), &all, &[B, C]), Ok(()));
            assert_eq!(
                check_signers(&op, &[B], Account::Shared(&p)).map(|_| ()),
                Err(Reject::header(codes::KEY_NOT_BOUND, 2))
            );
        }

        #[test]
        fn only_pausing_alone_uses_stop_at_the_wallet_layer() {
            let p = policy(2);
            for (fields, paused, expected) in [
                (ch::UPDATE_CHARTER, 0, WalletOp::Policy),
                (ch::UPDATE_CAP, 0, WalletOp::Policy),
                (ch::UPDATE_PAUSED, 1, WalletOp::Stop),
                (ch::UPDATE_PAUSED, 0, WalletOp::Policy),
                (ch::UPDATE_CAP | ch::UPDATE_PAUSED, 1, WalletOp::Policy),
            ] {
                let op = founder_op(Op::ChampionUpdate(ch::ChampionUpdate {
                    champion: CHAMPION,
                    fields,
                    paused,
                    charter_hash: if fields & ch::UPDATE_CHARTER != 0 { [7; 32] } else { [0; 32] },
                    daily_out_cap: if fields & ch::UPDATE_CAP != 0 { 50 } else { 0 },
                }));
                assert_eq!(wallet_op(&op.op, 0, &[0; 32]), Some(expected));
                assert_eq!(op.policy_class(), Some(shared::class::POLICY));
                assert_eq!(
                    approvals(&op, Some(&p), &[A, B, C], &[]),
                    Err(Reject::signatures(codes::SIGNER_THRESHOLD, 0))
                );
                assert_eq!(approvals(&op, Some(&p), &[A, B, C], &[B]), Ok(()));
            }
        }
    }

    #[test]
    fn provider_exit_keeps_the_earlier_step_one_refusal() {
        let mut tx = SignedTx {
            network_id: [7; 32],
            header: TxHeader::default(),
            op_type: 0x1007,
            op_version: 1,
            body: Value::Struct(vec![]),
            signatures: vec![],
        };
        let mut ordinary = Rules::v1(tx.network_id);
        for version in 1..=crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
            ordinary.version = version;
            ordinary.define(crate::versions::definition(version).unwrap());
            for header in [version, 19, crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION, u32::MAX] {
                tx.header.rule_version = header;
                let bytes = tx.encode().unwrap();
                assert_eq!(SignedTx::decode(&bytes), Err(Reject::new(codes::UNKNOWN_OP)));
                assert_eq!(SignedTx::decode_admitted(&bytes, &ordinary), Err(Reject::new(codes::UNKNOWN_OP)));
            }
        }
        for version in [19, 20, crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
            let definition = crate::versions::definition(version).unwrap();
            assert!(definition.runs(tx.op_type, 1));
            assert!(!definition.runs(tx.op_type, 2));
        }
        for version in [19, crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
            let mut active = Rules::rule19_devnet(tx.network_id);
            active.version = version;
            if version == crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
                active.currency_asset = crate::ids::asset_6529();
            }
            assert!(active.private_full_19());
            tx.header.rule_version = version;
            let bytes = tx.encode().unwrap();
            assert_eq!(SignedTx::decode(&bytes), Err(Reject::new(codes::UNKNOWN_OP)));
            let decoded = SignedTx::decode_admitted(&bytes, &active).unwrap();
            assert_eq!(decoded, tx);
            assert_eq!(decoded.encode().unwrap(), bytes);
            active.network_id = crate::ids::NETWORK_ID_CHAIN_1;
            assert_eq!(SignedTx::decode_admitted(&bytes, &active), Err(Reject::new(codes::UNKNOWN_OP)));
        }
        let closed = Rules::rule19_preview(tx.network_id);
        assert_eq!(SignedTx::decode_admitted(&tx.encode().unwrap(), &closed), Err(Reject::new(codes::UNKNOWN_VERSION)));
    }

    #[test]
    fn step_6_text_reaches_every_string_of_a_body() {
        // Rule version 1's strings all pass a narrower alphabet as well, so
        // this rule is checked here on its own: any string field, nested or
        // in a list, names its field and, in a list, its item.
        let s = |t: &str| Value::Str(t.into());
        let ok = Value::Struct(vec![s("plain"), Value::List(vec![s("a"), s("b")]), Value::Uint(1)]);
        assert_eq!(check_body_text(&ok), Ok(()));
        let field = Value::Struct(vec![s("plain"), s("\u{fdd0}")]);
        assert_eq!(check_body_text(&field), Err(Reject::field(codes::BAD_TEXT, 2, 0)));
        let item = Value::Struct(vec![Value::List(vec![s("a"), s("\u{feff}b")])]);
        assert_eq!(check_body_text(&item), Err(Reject::field(codes::BAD_TEXT, 1, 2)));
        let nested = Value::Struct(vec![Value::Uint(0), Value::Struct(vec![Value::Struct(vec![s("x\u{10ffff}")])])]);
        assert_eq!(check_body_text(&nested), Err(Reject::field(codes::BAD_TEXT, 2, 0)));
    }

    /// The decision export's DECISION_EXPORT_SET under an identity's policy
    /// (P61 1.28's class, POLICY whoever owns the decision,
    /// the draft rules): its class comes
    /// from the admitted operation, as IDENTITY_JOIN's does, and the code's
    /// table gives it none. Of a 2-of-3 identity, one bound wallet alone is
    /// refused 0x0212 naming the signature list, and two of the three set
    /// the export. An operation no policy governs still takes one wallet.
    #[test]
    fn an_identitys_decision_export_setting_takes_its_policy_rule() {
        use crate::hash::address_word;
        use crate::shared::{node, PolicyMember, PolicyNode};
        let m = |i: u8| PolicyNode::new(node::MEMBER, vec![], vec![i]);
        let two_of_three = || vec![m(0), m(1), m(2), PolicyNode::new(node::AT_LEAST, vec![0, 1, 2], vec![2])];
        let p = Policy::from_rules(
            (1..=3).map(|i| PolicyMember { kind: shared::MEMBER_WALLET, id: address_word(&[i; 20]) }).collect(),
            vec![(shared::class::MONEY, two_of_three()), (shared::class::POLICY, two_of_three())],
        );
        let (w1, w2) = ([1; 20], [2; 20]);
        let by_w1 = |op: Op| {
            let header = TxHeader {
                rule_version: crate::decisions_export::RULE_VERSION,
                principal: [0x5A; 32],
                key_type: 1,
                key_id: address_word(&w1),
                expires_at: 1,
                ..TxHeader::default()
            };
            let tx = SignedTx {
                network_id: [1; 32],
                header,
                op_type: op.code(),
                op_version: op.version(),
                body: op.to_value(),
                signatures: vec![],
            };
            Admitted { tx, op, tx_id: [9; 32], size: 0 }
        };
        let set = by_w1(Op::DecisionExportSet(crate::wave_ops::DecisionExportSet {
            wave_id: [1; 32],
            decision_id: [2; 32],
            expected_export_version: 0,
            export_line: [0x44; 20],
            export_notice_sec: 86_400,
            export_window_sec: 604_800,
        }));
        assert_eq!(set.policy_class(), Some(shared::class::POLICY));
        assert_eq!(shared::class_of(code::DECISION_EXPORT_SET), None, "the code's table, which rule set L reads");
        let bound = |_: &[u8; 20]| true;
        let identity = || Account::Identity { policy: Some(&p), bound: &bound };
        assert_eq!(
            check_signers(&set, &[], identity()).map(|s| s.cosigners),
            Err(Reject::signatures(codes::SIGNER_THRESHOLD, 0))
        );
        assert_eq!(check_signers(&set, &[w2], identity()).map(|s| s.cosigners), Ok(vec![w2]));
        let profile = by_w1(Op::ProfileReplace(crate::ops::ProfileReplace { expected_version: 0, doc_cid: vec![1] }));
        assert_eq!(check_signers(&profile, &[], identity()).map(|s| s.cosigners), Ok(vec![]));
    }
}
