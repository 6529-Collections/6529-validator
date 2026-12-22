//! Rule version 12's 6529 NFT (the catalogue's NF1, with rule version 7's
//! money model): COLLECTION_CREATE (0x1405), WORK_CREATE (0x1407),
//! CLASS_ADD (0x1411), CREATOR_ACCEPT (0x1410), NFT_MINT (0x1408),
//! NFT_TRANSFER (0x1409) and NFT_BURN (0x140A); and the held sends'
//! RECEIPT_ACCEPT (0x1413) and queue item RECEIPT_END (0x0F86).
//!
//! **Who holds.** Units sit at wallet addresses: a Holding, an Owned
//! counter and a Unit name their holder by its address word (`holder_of`).
//! A mint names an address, a transfer moves units from the signing
//! wallet's address to another, and a burn takes the signing wallet's own.
//! The roles are identities: a collection's controller, a work's maker,
//! controller and creators. Merges run beside rule version 12 and
//! nothing here reads them (1.22): each role is the
//! identity it names, so a merged identity keeps its places and its heir
//! takes none (the catalogue's `heir(x)` is x everywhere). Whether an
//! address counts as a creator's or the controller's is read from the
//! identity its AddressBinding names, and only when units are issued or
//! delivered to it (`creator_side`; 1.22): units issued
//! or delivered to a merged creator's former wallets are not marked primary
//! unless the heir is itself a creator of the work or its controller, and
//! units already marked keep their mark until their next delivery. From
//! rule version 14 the heir rule holds (`Rules::heirs`, `crate::heirs`; P61
//! 1.18, 1.22 and 1.23): in the checks below, "p" is
//! also an identity merged into p; a work's maker and its collection's
//! controller agree when they share an heir (`same_heir`, its reads
//! metered); and an address bound to an heir counts as the creator's or
//! controller's it stands for (`creator_side`, its read metered). Seals
//! stay on the stored creator ids.
//!
//! **Held sends.** Where the rule set holds sends (`Rules::nft_held`),
//! units sent or minted to an address with no Receivable (`proven`) wait
//! in a Receipt (`open_receipt`) until that address takes them
//! (`receipt_accept`), or RECEIPT_END gives them back to their sender
//! (`receipt_end`). Units to an address that has signed land at once.
//!
//! **What rule version 12 opens** is `nft_ops::Open::RV12`: every class is
//! FIXED, FREE and unpriced, so no split is paid; every work is of the
//! waived tier and SOVEREIGN. A handler that meets a value its rule set
//! does not open refuses it 0x010A (`shut`): step 6 refuses the value
//! first, so no state of rule version 12 reaches it, and a later row that
//! opens one cannot stop a block.
//!
//! | Operation | Check, in order | Code | Detail field |
//! | --- | --- | --- | --- |
//! | COLLECTION_CREATE | the signing wallet's currency covers `collectionCreateFee` (skipped at 0) | 0x1007 | 0 |
//! | WORK_CREATE | the named collection exists | 0x1002 | 1 |
//! | WORK_CREATE | it is not retired | 0x3411 | 1 |
//! | WORK_CREATE | p is its controller | 0x1004 | 1 |
//! | WORK_CREATE | it bans no ADD_WORK, pending or past | 0x3404 | 1 |
//! | WORK_CREATE | it bans none of the listed powers | 0x3413 | 12, the entry |
//! | WORK_CREATE | `hasController` is 1 or p is the first creator | 0x1004 | 3 |
//! | WORK_CREATE | each creator exists, ACTIVE or HELD, PERSON or SHARED | 0x100F | 3, the entry |
//! | WORK_CREATE | the floor meets the tier: tier 3 needs it zero | 0x3422 | 10 |
//! | WORK_CREATE | each share's address has signed | 0x3425 | 14 or 15, the share |
//! | WORK_CREATE | `reEditionOf` exists, is OPEN, not retired, of the same content | 0x1002, 0x3410, 0x3411, 0x341C | 17 |
//! | WORK_CREATE | the signing wallet covers `workCreateFee` | 0x1007 | 0 |
//! | CLASS_ADD | the work exists; not retired | 0x1002, 0x3411 | 1 |
//! | CLASS_ADD | a DRAFT's maker is p; an OPEN work's ADD_CLASS is in force and p holds it | 0x1004, 0x3412 | 1 |
//! | CLASS_ADD | `classCount` below `maxWorkClasses` | 0x1006 | 1 |
//! | CLASS_ADD | an ORIGINAL where the work has none | 0x341D | 2 |
//! | CLASS_ADD | a DRAFT has not expired; MINT is in force | 0x3424, 0x3412 | 1 |
//! | CREATOR_ACCEPT | the work exists and is a DRAFT | 0x1002, 0x3410 | 1 |
//! | CREATOR_ACCEPT, accept | not retired; not expired; p a creator; its bit clear | 0x3411, 0x3424, 0x1004, 0x100C | 1 |
//! | CREATOR_ACCEPT, accept | the manifest, class count and floor are the work's | 0x1001 | 2, 3, 4 |
//! | CREATOR_ACCEPT, opening | the collection not retired, bans no ADD_WORK, its controller the maker | 0x3411, 0x3404, 0x1004 | 1 |
//! | CREATOR_ACCEPT, opening | none of the powers banned | 0x3413 | 0 |
//! | CREATOR_ACCEPT, opening | `workCount` below 2^32 - 1; the keys in force | 0x1006 | 1 |
//! | CREATOR_ACCEPT, refuse | p a creator or the maker, or the draft expired | 0x1004 | 1 |
//! | NFT_MINT | the work exists, not retired, OPEN; the class exists | 0x1002, 0x3411, 0x3410; 0x1002 | 1; 2 |
//! | NFT_MINT | MINT in force; the class not closed | 0x3412; 0x3414 | 1; 2 |
//! | NFT_MINT | no award named; p holds MINT; `pay` 0 | 0x341E; 0x3412; 0x3417 | 5; 1; 4 |
//! | NFT_MINT | within the cap and 2^63 - 1; numbered: 16 and `maxMintUnits` | 0x3402; 0x1006 | 3 |
//! | NFT_MINT | an entry by receipt: the minting wallet's and the address's open receipts within their bounds | 0x341B | 3, the entry |
//! | NFT_MINT | an ORIGINAL's first mint: no creator has sealed the content | 0x341C | 2 |
//! | NFT_TRANSFER | the work exists, not retired; the class exists; serial 0 iff pooled | 0x1002, 0x3411; 0x1002; 0x341A | 1; 2; 3 |
//! | NFT_TRANSFER | the recipient is not the sender | 0x3408 | 6 |
//! | NFT_TRANSFER | the holding: unlocked units cover it; a numbered unit exists, held by the signer, unlocked | 0x3405; 0x1002, 0x341A | 4; 3 |
//! | NFT_TRANSFER | `fee` is the class's gift fee, 0 for a FREE gift rule | 0x3417 | 8 |
//! | NFT_TRANSFER | by receipt: the sender's and the recipient's open receipts below their bounds | 0x341B | 6 |
//! | NFT_BURN | the class exists; serial 0 iff pooled | 0x1002; 0x341A | 2; 3 |
//! | NFT_BURN | the holding, as NFT_TRANSFER's | 0x3405; 0x1002, 0x341A | 4; 3 |
//! | RECEIPT_ACCEPT | the Receipt exists; it is the signing wallet's; not expired | 0x1002; 0x1004; 0x3423 | 1 |
//! | RECEIPT_ACCEPT | its work is not retired; `fee` 0 for a FREE gift rule | 0x3411; 0x3417 | 1; 2 |
//!
//! **Work.** Each operation starts with its fixed opWork (chain-tx
//! `work::nft`); the handler adds what the body sizes before its first
//! read of it, and at an ORIGINAL's first mint each creator's seal read.
//! Every check comes before any write.

use chain_econ::arith::{mul_div, mul_div_rem};
use chain_state::keys::{self, HolderKind};
use chain_state::queue;
use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_tx::codes::{self, Reject};
use chain_tx::hash::{address_word, word_address, Abi, B32, ZERO32};
use chain_tx::ids;
use chain_tx::nft_ops::{
    self as no, ClassAdd, CollectionCreate, CreatorAccept, NftBurn, NftMint, NftTransfer, WorkCreate,
};
use chain_tx::numbers::{KIND_COLLECTION, KIND_WORK};
use chain_tx::ops::code;
use chain_tx::work::nft as price;

use super::nft_rights::{effective_binding, release_enabled};
use super::Cx;
use crate::error::{ExecError, Fail};
use crate::heirs;
use crate::items;
use crate::money;
use crate::numbers;
use crate::signer::Signer;
use crate::typed::{
    self, Ban, Collection, Covenant, Holding, NftClass, OriginalSeal, Owned, Power, Principal, Receipt, ReceiptCount,
    Resale, Split, Unit, Work,
};

/// The provenance events (rule N-E, NF1.2) rule version 12 writes.
pub mod event {
    pub const CREATED: u8 = 1;
    pub const CREATOR_ACCEPTED: u8 = 2;
    pub const CLASS_ADDED: u8 = 3;
    /// Rule version 18's content changes (`content`): a renounce's ending
    /// and a cancel, part NF1's; an offer, an acceptance and a freeze, part
    /// NF3's.
    pub const POWER_ENDING: u8 = 5;
    pub const ACT_CANCELLED: u8 = 6;
    pub const MINTED: u8 = 9;
    pub const SENT: u8 = 10;
    pub const RECEIPT_OPENED: u8 = 11;
    pub const RECEIPT_TAKEN: u8 = 12;
    pub const RECEIPT_ENDED: u8 = 13;
    pub const BURNED: u8 = 14;
    pub const CONTENT_OFFERED: u8 = 32;
    pub const CONTENT_ACCEPTED: u8 = 33;
    pub const MODE_FREEZING: u8 = 34;
}

/// The holder of units an address holds: its address word. Who holds NFT
/// units is decided here alone (and in `creator_side`, which reads what
/// the holder is bound to).
pub fn holder_of(w: &[u8; 20]) -> B32 {
    address_word(w)
}

/// Whether units at `holder` count as a creator's or the controller's for
/// the primary mark (NF1.2): the identity the address is bound to is a
/// creator of `work` or its controller, or, under the heir rule
/// (`heir_rule`, `heirs`), the heir of one, which is in its `mergedFrom`.
/// An unbound address never is. The second value is the Principal records
/// read for the heir test, 0 or 1, which the caller meters.
pub fn creator_side<V: StateView + ?Sized>(
    view: &V,
    holder: &B32,
    work: &Work,
    heir_rule: bool,
) -> Result<(bool, u64), ExecError> {
    let Some(a) = word_address(holder) else { return Ok((false, 0)) };
    let Some(p) = money::bound_to(view, &a)? else { return Ok((false, 0)) };
    let named = |x: &B32| work.creators.contains(x) || (work.controller != ZERO32 && *x == work.controller);
    if named(&p) || !heir_rule {
        return Ok((named(&p), 0));
    }
    Ok((heirs::merged_from(view, &p)?.iter().any(named), 1))
}

/// Whether two stored identities have one heir (CREATOR_ACCEPT's opening,
/// the catalogue's check 5): only under the heir rule, each Principal read
/// metered at the rule set's read price. The caller asks only when the ids
/// differ; without the rule two different ids never share one.
fn same_heir<V: StateView + ?Sized>(view: &V, cx: &Cx<'_>, a: &B32, b: &B32) -> Result<bool, Fail> {
    if !cx.params.heirs {
        return Ok(false);
    }
    let (ha, ra) = heirs::heir(view, a)?;
    let (hb, rb) = heirs::heir(view, b)?;
    cx.meter.add(cx.params.prices().read() * (ra + rb))?;
    Ok(ha == hb)
}

/// `root' = H("6529.NftEvent.v1", root, kind, timeMs, cause, a, b, n, v)`
/// (rule N-E): a work's, a unit's or a collection's provenance root after
/// one more event.
#[allow(clippy::too_many_arguments)]
pub fn event_root(root: &B32, kind: u8, time_ms: u64, cause: &B32, a: &B32, b: &B32, n: u64, v: u128) -> B32 {
    Abi::tagged("6529.NftEvent.v1")
        .bytes32(root)
        .uint(kind.into())
        .uint(time_ms.into())
        .bytes32(cause)
        .bytes32(a)
        .bytes32(b)
        .uint(n.into())
        .uint(v)
        .hash()
}

/// An event's `n` for a class and a quantity: the class index in the top 8
/// bits and the quantity, at most 2^56 - 1, in the low 56.
pub fn class_quantity(class_index: u8, quantity: u64) -> u64 {
    (u64::from(class_index) << 56) | quantity.min((1 << 56) - 1)
}

/// Whether a work or collection born in `birth` is retired: the currency in
/// force is another (rule N-X).
fn retired(cx: &Cx<'_>, birth: &B32) -> bool {
    *birth != cx.params.currency_asset
}

/// A signer step 5 refuses for this operation, which stops the block.
fn unexpected(op: u16) -> Fail {
    Fail::Stop(ExecError::Unsupported { what: "a signer step 5 refuses for a 6529 NFT operation", code: op })
}

/// A value the rule set does not open, met by a handler: refused 0x010A
/// naming `field`. Step 6 refuses every such value in a body first, and no
/// class stores one, so rule version 12 reaches none; a refusal, unlike a
/// stop, leaves a later row that opens a value nothing to halt.
fn shut(field: u32) -> Fail {
    Fail::field(codes::BAD_ENUM, field)
}

/// Whether the address an address word names has signed on the chain: its
/// Receivable (1.10), which the envelope writes for every wallet that
/// signs. Units reach an address that has not only by a receipt it takes.
pub fn proven<V: StateView + ?Sized>(view: &V, word: &B32) -> Result<bool, ExecError> {
    match word_address(word) {
        Some(a) => money::proven(view, &a),
        None => Ok(false),
    }
}

fn rule(code: u16, f: u32, i: u32) -> Fail {
    Fail::Rule(Reject::field(code, f, i))
}

/// `Work[workId]`, or 0x1002 naming `field`.
fn existing_work<V: StateView + ?Sized>(view: &V, work_id: &B32, field: u32) -> Result<Work, Fail> {
    let k = keys::work(work_id);
    if !records::exists(view, &k)? {
        return Err(Fail::field(codes::NOT_FOUND, field));
    }
    Ok(typed::get::<Work, _>(view, &k)?)
}

/// `Class[(workId, classIndex)]`, or 0x1002 naming field 2.
fn existing_class<V: StateView + ?Sized>(view: &V, work_id: &B32, class_index: u8) -> Result<NftClass, Fail> {
    let k = keys::nft_class(work_id, class_index);
    if !records::exists(view, &k)? {
        return Err(Fail::field(codes::NOT_FOUND, 2));
    }
    Ok(typed::get::<NftClass, _>(view, &k)?)
}

/// The work's collection, when it is in one; the record is there by
/// invariant.
pub(crate) fn collection_of<V: StateView + ?Sized>(view: &V, work: &Work) -> Result<Option<Collection>, ExecError> {
    if work.collection_id == ZERO32 {
        return Ok(None);
    }
    typed::get_present::<Collection, _>(view, &keys::collection(&work.collection_id), "a work's collection").map(Some)
}

pub(crate) fn covenant_of<V: StateView + ?Sized>(view: &V, work_id: &B32) -> Result<Covenant, ExecError> {
    typed::get_present::<Covenant, _>(view, &keys::covenant(work_id), "a work's covenant")
}

/// Power `power` of a work, when it is in force at `tau` (rule N-W): the
/// covenant lists it, neither of its endings is reached, and the work's
/// collection has no ban of it that holds by `tau`.
pub(crate) fn in_force<'a>(cov: &'a Covenant, coll: Option<&Collection>, power: u8, tau: u64) -> Option<&'a Power> {
    let p = cov.powers.iter().find(|x| x.power == power)?;
    let reached = |ends: u64| ends != 0 && tau >= ends;
    if reached(p.ends_ms) || reached(p.standing_ends_ms) {
        return None;
    }
    if coll.is_some_and(|c| c.bans.iter().any(|b| b.power == power && b.ends_ms <= tau)) {
        return None;
    }
    Some(p)
}

/// A power's holder (rule N-W): the primary creator for CREATOR under
/// PRIMARY, the controller for CONTROLLER; zero, which no signer is,
/// otherwise.
pub(crate) fn holder_principal(p: &Power, work: &Work) -> B32 {
    match (p.holder, p.rule) {
        (no::holder::CREATOR, no::rule::PRIMARY) => work.creators.first().copied().unwrap_or(ZERO32),
        (no::holder::CONTROLLER, _) => work.controller,
        _ => ZERO32,
    }
}

/// Rule F's create fee, `fee`, from the signing wallet `w`'s currency: the
/// check, which comes before any write, and the move, the first effect.
fn create_fee_covered<V: StateView + ?Sized>(view: &V, cx: &Cx<'_>, w: &[u8; 20], fee: u128) -> Result<(), Fail> {
    let cur = &cx.params.currency_asset;
    // The fee reservation has already left whichever balance paid it.
    if fee > 0 && money::balance(view, HolderKind::Address, &address_word(w), cur)? < fee {
        return Err(Fail::Rule(Reject::new(codes::INSUFFICIENT_BALANCE)));
    }
    Ok(())
}

fn take_create_fee(s: &mut dyn StateWrite, cx: &Cx<'_>, w: &[u8; 20], fee: u128) -> Result<(), Fail> {
    if fee > 0 {
        let cur = &cx.params.currency_asset;
        money::debit(s, HolderKind::Address, &address_word(w), cur, fee)?;
        crate::fees::pool_add(s, cur, fee)?;
    }
    Ok(())
}

/// COLLECTION_CREATE.
pub fn collection_create(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &CollectionCreate) -> Result<(), Fail> {
    let Signer::Wallet { address: w } = cx.signer else {
        return Err(unexpected(code::COLLECTION_CREATE));
    };
    let (p, tau) = (cx.header.principal, cx.block.time_ms);
    create_fee_covered(&*s, cx, w, cx.params.collection_create_fee)?;
    take_create_fee(s, cx, w, cx.params.collection_create_fee)?;
    let id = ids::object_id(cx.tx_id, 0, ids::kind::COLLECTION);
    let wallet = address_word(w);
    let bans = o.bans.0.iter().map(|&power| Ban { power, ends_ms: tau, act_by: p, act_wallet: wallet }).collect();
    let c = Collection {
        controller: p,
        creator: p,
        birth_currency: cx.params.currency_asset,
        born_ms: tau,
        conservation_tier: o.conservation_tier,
        delay_days: o.delay_days,
        bans,
        provenance_root: event_root(&ZERO32, event::CREATED, tau, cx.tx_id, &p, &ZERO32, 0, 0),
        metadata_cid: o.metadata_cid.clone(),
        ..Collection::default()
    };
    typed::put(s, &keys::collection(&id), &c)?;
    numbers::assign(s, KIND_COLLECTION, &ZERO32, &id, cx.block.height)?;
    Ok(())
}

/// Whether a principal may be named a creator (WORK_CREATE check 5): it
/// exists, is ACTIVE or HELD, and is PERSON or SHARED.
fn creator_ok<V: StateView + ?Sized>(view: &V, c: &B32) -> Result<bool, ExecError> {
    let k = keys::principal(c);
    if !records::exists(view, &k)? {
        return Ok(false);
    }
    let pr = typed::get::<Principal, _>(view, &k)?;
    Ok(matches!(pr.status, Principal::ACTIVE | Principal::HELD)
        && matches!(pr.kind, Principal::PERSON | Principal::SHARED))
}

/// WORK_CREATE.
pub fn work_create(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &WorkCreate) -> Result<(), Fail> {
    let Signer::Wallet { address: w } = cx.signer else {
        return Err(unexpected(code::WORK_CREATE));
    };
    // The body's reads, before the first of them.
    cx.meter.add(price::work_create_extra(o, cx.params.prices()))?;
    let (p, tau) = (cx.header.principal, cx.block.time_ms);
    // 3: the collection the work joins.
    let coll = if o.collection_id == ZERO32 {
        None
    } else {
        let k = keys::collection(&o.collection_id);
        if !records::exists(&*s, &k)? {
            return Err(Fail::field(codes::NOT_FOUND, 1));
        }
        let c = typed::get::<Collection, _>(&*s, &k)?;
        if retired(cx, &c.birth_currency) {
            return Err(Fail::field(codes::WORK_RETIRED, 1));
        }
        if !heirs::acts_for(&*s, cx.params, &p, &c.controller)? {
            return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 1));
        }
        if c.bans.iter().any(|b| b.power == no::power::ADD_WORK) {
            return Err(Fail::field(codes::COLLECTION_LOCKED, 1));
        }
        if let Some(i) = o.powers.iter().position(|t| c.bans.iter().any(|b| b.power == t.power)) {
            return Err(rule(codes::COVENANT_BANNED, 12, i as u32 + 1));
        }
        Some(c)
    };
    // 4: p is the work's controller or its primary creator.
    if o.has_controller != 1 && o.creators.first() != Some(&p) {
        return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 3));
    }
    // 5: each creator.
    for (i, c) in o.creators.iter().enumerate() {
        if !creator_ok(&*s, c)? {
            return Err(rule(codes::TARGET_INACTIVE, 3, i as u32 + 1));
        }
    }
    // 6: the floor against the tier in force for the work.
    let tier = match (&coll, o.conservation_tier) {
        (Some(c), _) => c.conservation_tier,
        (None, no::tier::UNDECLARED) => no::tier::MUSEUM_GRADE_LITE,
        (None, t) => t,
    };
    let floor_ok = match tier {
        no::tier::CONSERVATION_WAIVED => o.floor == 0,
        _ => no::floor::BODY_ITEMS.iter().all(|i| (o.floor >> (2 * i)) & 0b11 != 0),
    };
    if !floor_ok {
        return Err(Fail::field(codes::FLOOR_UNMET, 10));
    }
    // 7: a split is fixed for good, so each share's address has signed.
    for (f, shares) in [(14, &o.primary_split), (15, &o.resale_split)] {
        for (i, sh) in shares.iter().enumerate() {
            if !proven(&*s, &sh.recipient)? {
                return Err(rule(codes::SPLIT_UNSIGNED, f, i as u32 + 1));
            }
        }
    }
    // 8: the work a re-edition cites, of the same content.
    if o.re_edition_of != ZERO32 {
        let first = existing_work(&*s, &o.re_edition_of, 17)?;
        if first.status != Work::OPEN {
            return Err(Fail::field(codes::WORK_NOT_OPEN, 17));
        }
        if retired(cx, &first.birth_currency) {
            return Err(Fail::field(codes::WORK_RETIRED, 17));
        }
        if first.content_root != o.content_root {
            return Err(Fail::field(codes::ORIGINAL_USED, 17));
        }
    }
    // 9: the create fee.
    create_fee_covered(&*s, cx, w, cx.params.work_create_fee)?;
    take_create_fee(s, cx, w, cx.params.work_create_fee)?;
    let id = ids::object_id(cx.tx_id, 0, ids::kind::WORK);
    let expires_ms =
        tau.checked_add(cx.params.draft_life_ms).ok_or(ExecError::Invariant("a draft's end past 2^64 ms"))?;
    let work = Work {
        collection_id: o.collection_id,
        maker: p,
        controller: if o.has_controller == 1 { p } else { ZERO32 },
        birth_currency: cx.params.currency_asset,
        born_ms: tau,
        status: Work::DRAFT,
        expires_ms,
        creators: o.creators.clone(),
        content_root: o.content_root,
        re_edition_of: o.re_edition_of,
        manifest_hash: o.manifest_hash,
        content_cid: o.content_cid.clone(),
        content_version: 1,
        storage_grade: o.storage_grade,
        mutability: o.mutability,
        conservation_tier: tier,
        floor: o.floor | no::floor::ALWAYS_RECORDED,
        rights: o.rights.clone(),
        no_export: o.no_export,
        provenance_root: event_root(&ZERO32, event::CREATED, tau, cx.tx_id, &p, &o.manifest_hash, 0, 0),
        ..Work::default()
    };
    typed::put(s, &keys::work(&id), &work)?;
    let powers =
        o.powers.iter().map(|t| Power { power: t.power, holder: t.holder, rule: t.rule, ..Power::default() }).collect();
    typed::put(s, &keys::covenant(&id), &Covenant { delay_days: o.delay_days, powers })?;
    typed::put(s, &keys::split(&id, no::split::PRIMARY), &Split { shares: o.primary_split.clone() })?;
    typed::put(s, &keys::split(&id, no::split::RESALE), &Split { shares: o.resale_split.clone() })?;
    Ok(())
}

/// CLASS_ADD.
pub fn class_add(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &ClassAdd) -> Result<(), Fail> {
    if !matches!(cx.signer, Signer::Wallet { .. }) {
        return Err(unexpected(code::CLASS_ADD));
    }
    let (p, tau) = (cx.header.principal, cx.block.time_ms);
    // 3.
    let mut work = existing_work(&*s, &o.work_id, 1)?;
    if retired(cx, &work.birth_currency) {
        return Err(Fail::field(codes::WORK_RETIRED, 1));
    }
    let coll = collection_of(&*s, &work)?;
    let cov = covenant_of(&*s, &o.work_id)?;
    // 4: a draft's classes are its maker's; an OPEN work's the ADD_CLASS
    // holder's.
    let draft = work.status == Work::DRAFT;
    if draft {
        if !heirs::acts_for(&*s, cx.params, &p, &work.maker)? {
            return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 1));
        }
    } else {
        let holder = in_force(&cov, coll.as_ref(), no::power::ADD_CLASS, tau).map(|x| holder_principal(x, &work));
        if !heirs::acts_for(&*s, cx.params, &p, &holder.unwrap_or(ZERO32))? {
            return Err(Fail::field(codes::POWER_NOT_HELD, 1));
        }
    }
    // 5.
    if work.class_count >= cx.params.max_work_classes {
        return Err(Fail::field(codes::LIMIT, 1));
    }
    // 6: one ORIGINAL a work.
    if o.role == no::role::ORIGINAL && work.has_original != 0 {
        return Err(Fail::field(codes::CLASS_RULE, 2));
    }
    if matches!(cx.params.rules.version, 19 | 20) {
        works::check_class(&*s, &work, o, cx.params.joint_19())?;
    }
    // 7 (a window not ended) and 8 (a DECISION's decision) read values
    // rule version 12 does not open.
    let allowed = o.supply_rule == no::supply::FIXED;
    let allowed = allowed
        || matches!(cx.params.rules.version, 19 | 20)
            && cx.params.rules.runs(0x1425, 1)
            && o.supply_rule == no::supply::MARKET;
    if !allowed {
        return Err(shut(4));
    }
    if o.supply_rule == no::supply::MARKET && tau >= o.end_ms {
        return Err(Fail::field(0x3415, 7));
    }
    // 9: a class that could never mint is refused.
    if draft && tau >= work.expires_ms {
        return Err(Fail::field(codes::DRAFT_EXPIRED, 1));
    }
    if in_force(&cov, coll.as_ref(), no::power::MINT, tau).is_none() {
        return Err(Fail::field(codes::POWER_NOT_HELD, 1));
    }
    let class_index = work.class_count + 1;
    if matches!(cx.params.rules.version, 19 | 20) && o.variation == 2 {
        cx.meter.add(cx.params.prices().read() * 2)?;
        works::seed::open(&*s, &work, &o.work_id, class_index)?;
    }
    let r = &o.resale;
    let class = NftClass {
        role: o.role,
        variation: o.variation,
        supply_rule: o.supply_rule,
        cap: o.cap,
        start_ms: o.start_ms,
        end_ms: o.end_ms,
        per_mint_max: o.per_mint_max,
        decision_id: o.decision_id,
        units_per_award: o.units_per_award,
        numbering: o.numbering,
        binding: o.binding,
        sale_handler: o.sale_handler,
        pay_asset: if o.supply_rule == no::supply::MARKET { cx.params.currency_asset } else { ZERO32 },
        price: o.price,
        gift_rule: o.gift_rule,
        gift_fee: o.gift_fee,
        sale_floor: o.sale_floor,
        resale: Resale {
            base: r.base,
            rate_bps: r.rate_bps,
            price_rate_bps: r.price_rate_bps,
            min_per_sale: r.min_per_sale,
            max_per_sale: r.max_per_sale,
            term_end_ms: r.term_end_ms,
            flags: 0,
        },
        ..NftClass::default()
    };
    typed::put(s, &keys::nft_class(&o.work_id, class_index), &class)?;
    work.class_count = class_index;
    if o.role == no::role::ORIGINAL {
        work.has_original = 1;
    }
    if draft {
        // An acceptance covers the classes that exist when the work opens.
        work.accepted = 0;
    }
    work.provenance_root = event_root(
        &work.provenance_root,
        event::CLASS_ADDED,
        tau,
        cx.tx_id,
        &ZERO32,
        &ZERO32,
        u64::from(class_index),
        0,
    );
    typed::put(s, &keys::work(&o.work_id), &work)?;
    Ok(())
}

/// The creator bits of `work` that are p's: the index of each creator id
/// that is p or one of p's `aliases` (`heirs::aliases`, none without the
/// heir rule).
fn creator_bits(work: &Work, p: &B32, aliases: &[B32]) -> u64 {
    let mine = |c: &B32| c == p || aliases.contains(c);
    work.creators.iter().enumerate().filter(|(_, c)| mine(c)).fold(0u64, |m, (i, _)| m | 1 << i)
}

/// CREATOR_ACCEPT.
pub fn creator_accept(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &CreatorAccept) -> Result<(), Fail> {
    if !matches!(cx.signer, Signer::Wallet { .. }) {
        return Err(unexpected(code::CREATOR_ACCEPT));
    }
    let (p, tau) = (cx.header.principal, cx.block.time_ms);
    // 3.
    let mut work = existing_work(&*s, &o.work_id, 1)?;
    if work.status != Work::DRAFT {
        return Err(Fail::field(codes::WORK_NOT_OPEN, 1));
    }
    if o.accept == no::accept::REFUSE {
        return refuse(s, cx, o, &work);
    }
    // 4.
    if retired(cx, &work.birth_currency) {
        return Err(Fail::field(codes::WORK_RETIRED, 1));
    }
    if tau >= work.expires_ms {
        return Err(Fail::field(codes::DRAFT_EXPIRED, 1));
    }
    let aliases = heirs::aliases(&*s, cx.params, &p)?;
    let mine = creator_bits(&work, &p, &aliases);
    if mine == 0 {
        return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 1));
    }
    if work.accepted & mine == mine {
        return Err(Fail::field(codes::NO_CHANGE, 1));
    }
    for (same, f) in
        [(o.manifest_hash == work.manifest_hash, 2), (o.class_count == work.class_count, 3), (o.floor == work.floor, 4)]
    {
        if !same {
            return Err(Fail::field(codes::STALE_VERSION, f));
        }
    }
    let n = work.creators.len();
    let all = if n == 64 { u64::MAX } else { (1u64 << n) - 1 };
    let accepted = work.accepted | mine;
    let opens = accepted == all;
    let mut opening = None;
    if opens {
        cx.meter.add(price::ACCEPT_OPENS)?;
        // 5: what WORK_CREATE tested that can have changed, again.
        let coll = collection_of(&*s, &work)?;
        let cov = covenant_of(&*s, &o.work_id)?;
        let primary = typed::get_present::<Split, _>(&*s, &keys::split(&o.work_id, no::split::PRIMARY), "a split")?;
        let resale = typed::get_present::<Split, _>(&*s, &keys::split(&o.work_id, no::split::RESALE), "a split")?;
        if let Some(c) = &coll {
            if retired(cx, &c.birth_currency) {
                return Err(Fail::field(codes::WORK_RETIRED, 1));
            }
            if c.bans.iter().any(|b| b.power == no::power::ADD_WORK) {
                return Err(Fail::field(codes::COLLECTION_LOCKED, 1));
            }
            if work.maker != c.controller && !same_heir(&*s, cx, &work.maker, &c.controller)? {
                return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 1));
            }
            if cov.powers.iter().any(|x| c.bans.iter().any(|b| b.power == x.power)) {
                return Err(Fail::Rule(Reject::new(codes::COVENANT_BANNED)));
            }
            if c.work_count >= u64::from(u32::MAX) {
                return Err(Fail::field(codes::LIMIT, 1));
            }
        }
        let k = &cx.params;
        if n > usize::from(k.max_work_creators)
            || primary.shares.len() > usize::from(k.max_split_recipients)
            || resale.shares.len() > usize::from(k.max_split_recipients)
            || work.class_count > k.max_work_classes
        {
            return Err(Fail::field(codes::LIMIT, 1));
        }
        opening = Some((coll, cov.delay_days));
    }
    // Effects: each bit this sets, its event in index order.
    for (i, c) in work.creators.iter().enumerate() {
        if mine >> i & 1 == 1 && work.accepted >> i & 1 == 0 {
            work.provenance_root = event_root(
                &work.provenance_root,
                event::CREATOR_ACCEPTED,
                tau,
                cx.tx_id,
                c,
                &work.manifest_hash,
                u64::from(work.class_count),
                u128::from(work.floor),
            );
        }
    }
    work.accepted = accepted;
    if let Some((coll, delay)) = opening {
        work.status = Work::OPEN;
        work.expires_ms = 0;
        numbers::assign(s, KIND_WORK, &ZERO32, &o.work_id, cx.block.height)?;
        if let Some(mut c) = coll {
            c.work_count += 1;
            c.work_delay_max = c.work_delay_max.max(delay);
            typed::put(s, &keys::collection(&work.collection_id), &c)?;
        }
    }
    typed::put(s, &keys::work(&o.work_id), &work)?;
    Ok(())
}

/// CREATOR_ACCEPT's refusal: a creator or the maker, or anyone once the
/// draft has expired, deletes it whole.
fn refuse(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &CreatorAccept, work: &Work) -> Result<(), Fail> {
    let p = cx.header.principal;
    let aliases = heirs::aliases(&*s, cx.params, &p)?;
    let named = creator_bits(work, &p, &aliases) != 0 || work.maker == p || aliases.contains(&work.maker);
    if !named && cx.block.time_ms < work.expires_ms {
        return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 1));
    }
    cx.meter.add(price::refuse_extra(u64::from(work.class_count), cx.params.prices()))?;
    for i in 1..=work.class_count {
        records::remove(s, &keys::nft_class(&o.work_id, i))?;
    }
    records::remove(s, &keys::split(&o.work_id, no::split::PRIMARY))?;
    records::remove(s, &keys::split(&o.work_id, no::split::RESALE))?;
    records::remove(s, &keys::covenant(&o.work_id))?;
    if matches!(cx.params.rules.version, 19 | 20) {
        cx.meter.add(cx.params.prices().read() * (u64::from(work.class_count) + 3))?;
        if cx.params.rules.private_identity_class() {
            cx.meter.add(chain_tx::work::identity::decline_extra(&cx.params.rules, work.class_count))?;
            super::nft_rights::identity::discard(s, &o.work_id, work.class_count)?;
            if chain_tx::nft_rights::composition_profile(&cx.params.rules) {
                cx.meter.add(cx.params.prices().read() * 2)?;
                super::nft_rights::discard_composition(s, &o.work_id)?;
            }
            if cx.params.joint_19() {
                for index in 1..=work.class_count {
                    let k = keys::KeyBuilder::new(0x1768).b32(&o.work_id).u8(index).build();
                    if records::exists(s, &k)? {
                        records::remove(s, &k)?;
                    }
                }
            }
        } else if chain_tx::nft_rights::declarations_enabled(&cx.params.rules) {
            let reads = chain_tx::nft_rights::declaration_cleanup_reads(u64::from(work.class_count));
            cx.meter.add(cx.params.prices().read() * reads)?;
            super::nft_rights::discard_declarations(s, &o.work_id, work.class_count)?;
        }
        works::drop_draft(s, &o.work_id, work.class_count, cx.params.joint_19())?;
    }
    records::remove(s, &keys::work(&o.work_id))?;
    Ok(())
}

/// A count of units and the clock it carries (rule N-K): a Holding's or an
/// Owned counter's quantity, average acquisition time, last update and
/// quantity-time.
struct Clock {
    quantity: u128,
    avg_acquired_ms: u64,
    last_update_ms: u64,
    qty_ms: u128,
}

fn arithmetic() -> Fail {
    Fail::Rule(Reject::new(codes::ARITHMETIC))
}

impl Clock {
    /// Brings `qtyMs` up to `t`. Every change does this first.
    fn update(&mut self, t: u64) -> Result<(), Fail> {
        let held =
            self.quantity.checked_mul(u128::from(t.saturating_sub(self.last_update_ms))).ok_or_else(arithmetic)?;
        self.qty_ms = self.qty_ms.checked_add(held).ok_or_else(arithmetic)?;
        self.last_update_ms = t;
        Ok(())
    }

    /// Acquires `q` units at `t`: the average time moves toward `t`.
    fn acquire(&mut self, q: u128, t: u64) -> Result<(), Fail> {
        self.update(t)?;
        let total = self.quantity.checked_add(q).ok_or_else(arithmetic)?;
        // (avg x Q + t x q) / (Q + q), as avg + (t - avg) x q / (Q + q):
        // every acquisition so far was at or before t.
        let step = mul_div(u128::from(t.saturating_sub(self.avg_acquired_ms)), q, total).ok_or_else(arithmetic)?;
        self.avg_acquired_ms += u64::try_from(step).map_err(|_| arithmetic())?;
        self.quantity = total;
        Ok(())
    }

    /// Disposes of `q` units at `t`: `qtyMs` falls by their share, the
    /// average time stays.
    fn dispose(&mut self, q: u128, t: u64) -> Result<(), Fail> {
        self.update(t)?;
        let share = mul_div(self.qty_ms, q, self.quantity).ok_or_else(arithmetic)?;
        self.qty_ms -= share;
        self.quantity -= q;
        Ok(())
    }
}

fn owned_clock(o: &Owned) -> Clock {
    Clock {
        quantity: o.quantity,
        avg_acquired_ms: o.avg_acquired_ms,
        last_update_ms: o.last_update_ms,
        qty_ms: o.qty_ms,
    }
}

fn set_owned(o: &mut Owned, c: Clock) {
    (o.quantity, o.avg_acquired_ms, o.last_update_ms, o.qty_ms) =
        (c.quantity, c.avg_acquired_ms, c.last_update_ms, c.qty_ms);
}

/// `(avg x F + b x q) / (F + q)`, floored, in 256-bit intermediates.
pub(crate) fn blend(avg: u128, f: u64, b: u128, q: u64) -> Result<u128, Fail> {
    let total = u128::from(f) + u128::from(q);
    if total == 0 {
        return Ok(0);
    }
    if b >= avg {
        return Ok(avg + mul_div(b - avg, u128::from(q), total).ok_or_else(arithmetic)?);
    }
    let (down, rem) = mul_div_rem(avg - b, u128::from(q), total).ok_or_else(arithmetic)?;
    Ok(avg - down - u128::from(rem != 0))
}

/// One holder's records of one class: its Holding and its Owned counters
/// of the work and, for a work in a collection, of the collection. The
/// market's settlement moves units through it too (`market`).
pub(crate) struct Holder {
    pub(crate) holder: B32,
    pub(crate) holding: Holding,
    pub(crate) work: Owned,
    pub(crate) collection: Option<Owned>,
}

impl Holder {
    pub(crate) fn read<V: StateView + ?Sized>(
        view: &V,
        work_id: &B32,
        class_index: u8,
        w: &Work,
        holder: &B32,
    ) -> Result<Holder, Fail> {
        Ok(Holder {
            holder: *holder,
            holding: typed::get::<Holding, _>(view, &keys::holding(work_id, class_index, holder))?,
            work: typed::get::<Owned, _>(view, &keys::owned(Owned::WORK, work_id, holder))?,
            collection: match w.collection_id {
                c if c == ZERO32 => None,
                c => Some(typed::get::<Owned, _>(view, &keys::owned(Owned::COLLECTION, &c, holder))?),
            },
        })
    }

    fn holding_clock(&self) -> Clock {
        let h = &self.holding;
        Clock {
            quantity: u128::from(h.quantity),
            avg_acquired_ms: h.avg_acquired_ms,
            last_update_ms: h.last_update_ms,
            qty_ms: h.qty_ms,
        }
    }

    /// Acquires `q` units at `t` and unit basis `b` (rules N-K and N-O): the
    /// Holding and both Owned counters, the Owned without a basis.
    pub(crate) fn acquire(&mut self, q: u64, t: u64, b: u128) -> Result<(), Fail> {
        let free = self.holding.quantity - self.holding.lots_out;
        self.holding.avg_basis = blend(self.holding.avg_basis, free, b, q)?;
        let mut c = self.holding_clock();
        c.acquire(u128::from(q), t)?;
        self.set_holding(c)?;
        for o in std::iter::once(&mut self.work).chain(self.collection.as_mut()) {
            let mut c = owned_clock(o);
            c.acquire(u128::from(q), t)?;
            set_owned(o, c);
        }
        Ok(())
    }

    /// Disposes of `q` units at `t`; the averages stay.
    pub(crate) fn dispose(&mut self, q: u64, t: u64) -> Result<(), Fail> {
        let mut c = self.holding_clock();
        c.dispose(u128::from(q), t)?;
        self.set_holding(c)?;
        for o in std::iter::once(&mut self.work).chain(self.collection.as_mut()) {
            let mut c = owned_clock(o);
            c.dispose(u128::from(q), t)?;
            set_owned(o, c);
        }
        Ok(())
    }

    // Only the INDIVIDUATE row admits a class numbered on claim. A serial
    // remains individual even when it returns through a timed-out receipt.
    // Individuated units stay in Owned, but leave the pooled holding for good.
    pub(crate) fn acquire_for(&mut self, q: u64, t: u64, b: u128, class: &NftClass, serial: u64) -> Result<(), Fail> {
        if class.numbering == no::numbering::ON_CLAIM && serial != 0 {
            self.move_numbered(q, t, true)
        } else {
            self.acquire(q, t, b)
        }
    }

    pub(crate) fn dispose_for(&mut self, q: u64, t: u64, class: &NftClass, serial: u64) -> Result<(), Fail> {
        if class.numbering == no::numbering::ON_CLAIM && serial != 0 {
            self.move_numbered(q, t, false)
        } else {
            self.dispose(q, t)
        }
    }

    fn move_numbered(&mut self, q: u64, t: u64, receive: bool) -> Result<(), Fail> {
        if q != 1 {
            return Err(Fail::field(codes::UNIT_STATE, 3));
        }
        for o in std::iter::once(&mut self.work).chain(self.collection.as_mut()) {
            let mut c = owned_clock(o);
            if receive {
                c.acquire(1, t)?;
            } else if c.quantity != 0 {
                c.dispose(1, t)?;
            } else {
                return Err(ExecError::Invariant("a numbered unit without a work balance").into());
            }
            set_owned(o, c);
        }
        Ok(())
    }

    fn set_holding(&mut self, c: Clock) -> Result<(), Fail> {
        let h = &mut self.holding;
        h.quantity = u64::try_from(c.quantity).map_err(|_| arithmetic())?;
        (h.avg_acquired_ms, h.last_update_ms, h.qty_ms) = (c.avg_acquired_ms, c.last_update_ms, c.qty_ms);
        Ok(())
    }

    /// All earlier rule rows keep patronIndex at zero. Only a draft
    /// distribution can advance it, so older writes read no extra keys.
    pub(crate) fn write_class(
        &self,
        s: &mut dyn StateWrite,
        work_id: &B32,
        class_index: u8,
        w: &Work,
        _class: &NftClass,
    ) -> Result<(), Fail> {
        if _class.patron_index != 0 {
            let mut copy = Holder {
                holder: self.holder,
                holding: self.holding.clone(),
                work: self.work.clone(),
                collection: self.collection.clone(),
            };
            crate::handlers::nft_rights::pot::checkpoint(s, work_id, class_index, &mut copy, _class)?;
            return copy.write(s, work_id, class_index, w);
        }
        self.write(s, work_id, class_index, w)
    }

    /// Writes the three records; at quantity 0 with no receipt open they
    /// are deleted (rule N-K).
    pub(crate) fn write(&self, s: &mut dyn StateWrite, work_id: &B32, class_index: u8, w: &Work) -> Result<(), Fail> {
        let k = keys::holding(work_id, class_index, &self.holder);
        if self.holding.quantity == 0 && self.holding.open_receipts == 0 {
            records::remove(s, &k)?;
        } else {
            typed::put(s, &k, &self.holding)?;
        }
        let owned = |o: &Owned, k: Vec<u8>, s: &mut dyn StateWrite| -> Result<(), Fail> {
            if o.quantity == 0 && o.open_receipts == 0 {
                records::remove(s, &k)?;
            } else {
                typed::put(s, &k, o)?;
            }
            Ok(())
        };
        owned(&self.work, keys::owned(Owned::WORK, work_id, &self.holder), s)?;
        if let Some(c) = &self.collection {
            owned(c, keys::owned(Owned::COLLECTION, &w.collection_id, &self.holder), s)?;
        }
        Ok(())
    }

    /// The holding test (NFT_TRANSFER check 5, NFT_BURN check 4) for `q`
    /// pooled units: its units no lock or grant holds cover them.
    fn covers(&self, q: u64) -> bool {
        self.holding.quantity.saturating_sub(self.holding.locked).saturating_sub(self.holding.granted) >= q
    }

    /// Which of `q` pooled units leave (rule N-K): unplaced first, then
    /// ordinary, then primary. Returns the primary units among them, and
    /// lowers the marks.
    pub(crate) fn take_marks(&mut self, q: u64) -> u64 {
        let h = &mut self.holding;
        let unplaced = q.min(h.unplaced_qty);
        let ordinary = (q - unplaced).min(h.quantity - h.primary_qty - h.unplaced_qty);
        let primary = q - unplaced - ordinary;
        h.unplaced_qty -= unplaced;
        h.primary_qty -= primary;
        primary
    }
}

/// A numbered unit held by `holder` that may move or burn: it exists, else
/// 0x1002 field 3; it is HELD by `holder` with no lock, else 0x341A field 3.
fn held_unit<V: StateView + ?Sized>(
    view: &V,
    work_id: &B32,
    class_index: u8,
    serial: u64,
    holder: &B32,
) -> Result<Unit, Fail> {
    let u = owned_unit(view, work_id, class_index, serial, holder)?;
    if u.flags & Unit::LOCKS != 0 {
        return Err(Fail::field(codes::UNIT_STATE, 3));
    }
    Ok(u)
}

fn owned_unit<V: StateView + ?Sized>(
    view: &V,
    work_id: &B32,
    class_index: u8,
    serial: u64,
    holder: &B32,
) -> Result<Unit, Fail> {
    let u = existing_unit(view, work_id, class_index, serial)?;
    if u.status != Unit::HELD || u.holder != *holder {
        return Err(Fail::field(codes::UNIT_STATE, 3));
    }
    Ok(u)
}

fn existing_unit<V: StateView + ?Sized>(view: &V, work_id: &B32, class_index: u8, serial: u64) -> Result<Unit, Fail> {
    let k = keys::unit(work_id, class_index, serial);
    if !records::exists(view, &k)? {
        return Err(Fail::field(codes::NOT_FOUND, 3));
    }
    Ok(typed::get::<Unit, _>(view, &k)?)
}

/// A unit leaves its holder at `t` (rule N-K's tenure).
pub(crate) fn leave(u: &mut Unit, t: u64) {
    let tenure = t.saturating_sub(u.acquired_ms);
    u.total_held_ms = u.total_held_ms.saturating_add(tenure);
    u.longest_tenure_ms = u.longest_tenure_ms.max(tenure);
}

/// An address's open receipts as sender or recipient.
fn receipt_count<V: StateView + ?Sized>(view: &V, side: u8, party: &B32) -> Result<ReceiptCount, ExecError> {
    typed::get::<ReceiptCount, _>(view, &keys::receipt_count(side, party))
}

/// Check 7's bound: `k` more receipts keep the sender's and the
/// recipient's open receipts within `maxReceiptsPerSender` and
/// `maxReceiptsPerRecipient`, counting the `s_more` and `r_more` this
/// transaction has opened already.
fn receipt_room<V: StateView + ?Sized>(
    view: &V,
    cx: &Cx<'_>,
    from: &B32,
    to: &B32,
    k: u64,
    (s_more, r_more): (u64, u64),
) -> Result<bool, ExecError> {
    let sent = u64::from(receipt_count(view, ReceiptCount::SENDER, from)?.open) + s_more + k;
    let got = u64::from(receipt_count(view, ReceiptCount::RECIPIENT, to)?.open) + r_more + k;
    Ok(sent <= u64::from(cx.params.max_receipts_per_sender) && got <= u64::from(cx.params.max_receipts_per_recipient))
}

/// Writes `r` (sender, recipient, work, class, serial, quantity, origin,
/// basis and primary units set) as the transaction's `k`-th receipt, from
/// 1 in its body's order, with `expiresMs` the block's time plus
/// `receiptExpiryMs`; raises both counts; queues RECEIPT_END at the
/// expiry. Returns the receiptId.
fn open_receipt(s: &mut dyn StateWrite, cx: &Cx<'_>, k: u32, mut r: Receipt) -> Result<B32, Fail> {
    let id = ids::receipt_id(cx.tx_id, k);
    let sk = keys::receipt_count(ReceiptCount::SENDER, &r.sender);
    let mut sc = typed::get::<ReceiptCount, _>(&*s, &sk)?;
    sc.open = sc.open.checked_add(1).ok_or_else(arithmetic)?;
    typed::put(s, &sk, &sc)?;
    let rk = keys::receipt_count(ReceiptCount::RECIPIENT, &r.recipient);
    let mut rc = typed::get::<ReceiptCount, _>(&*s, &rk)?;
    rc.open = rc.open.checked_add(1).ok_or_else(arithmetic)?;
    typed::put(s, &rk, &rc)?;
    r.expires_ms = cx
        .block
        .time_ms
        .checked_add(cx.params.receipt_expiry_ms)
        .ok_or(ExecError::Invariant("a receipt's end past 2^64 ms"))?;
    typed::put(s, &keys::receipt(&id), &r)?;
    queue::add(s, queue::EXPIRY, cx.block.time_ms, items::receipt_end(&id, r.expires_ms))?;
    Ok(id)
}

/// The sender's records stay, at quantity 0 if need be, with `n` more
/// receipts open (or fewer, for `n` below 0), so a return rewrites records
/// that exist and creates none.
fn keep_for_return(h: &mut Holder, n: i64) {
    let add = |x: &mut u32| *x = x.saturating_add_signed(n as i32);
    add(&mut h.holding.open_receipts);
    add(&mut h.work.open_receipts);
    if let Some(c) = h.collection.as_mut() {
        add(&mut c.open_receipts);
    }
}

/// NFT_MINT.
pub fn mint(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &NftMint) -> Result<(), Fail> {
    let Signer::Wallet { address: mw } = cx.signer else {
        return Err(unexpected(code::NFT_MINT));
    };
    // The entries' reads, before the first of them.
    cx.meter.add(price::MINT_ENTRY * o.mints.len() as u64)?;
    let (p, tau, minter) = (cx.header.principal, cx.block.time_ms, holder_of(mw));
    // 3.
    let mut work = existing_work(&*s, &o.work_id, 1)?;
    if retired(cx, &work.birth_currency) {
        return Err(Fail::field(codes::WORK_RETIRED, 1));
    }
    if work.status != Work::OPEN {
        return Err(Fail::field(codes::WORK_NOT_OPEN, 1));
    }
    let mut class = existing_class(&*s, &o.work_id, o.class_index)?;
    // 4.
    let coll = collection_of(&*s, &work)?;
    let cov = covenant_of(&*s, &o.work_id)?;
    let Some(mint_power) = in_force(&cov, coll.as_ref(), no::power::MINT, tau) else {
        return Err(Fail::field(codes::POWER_NOT_HELD, 1));
    };
    if class.closes_ms != 0 && tau >= class.closes_ms {
        return Err(Fail::field(codes::CLASS_CLOSED, 2));
    }
    // 5: no award but in a DECISION class; then the supply rule's path.
    if class.supply_rule != no::supply::DECISION && (o.result_time != 0 || o.award_index != 0) {
        return Err(Fail::field(codes::MINT_NOT_AUTHORIZED, 5));
    }
    if class.supply_rule == no::supply::RECIPE && chain_tx::nft_rights::declarations_enabled(&cx.params.rules) {
        // NF4.11, NF4.13 ask 5. Recipe outputs are issued only by RECIPE_RUN.
        return Err(Fail::field(0x3416, 2));
    }
    if class.supply_rule != no::supply::FIXED {
        return Err(shut(2));
    }
    if !heirs::acts_for(&*s, cx.params, &p, &holder_principal(mint_power, &work))? {
        return Err(Fail::field(codes::POWER_NOT_HELD, 1));
    }
    if o.pay != 0 {
        return Err(Fail::field(codes::PRICE_MISMATCH, 4));
    }
    let seed = if matches!(cx.params.rules.version, 19 | 20) && class.numbering == 3 {
        cx.meter.add(cx.params.prices().read() * 3)?;
        Some(works::seed::open(&*s, &work, &o.work_id, o.class_index)?)
    } else {
        None
    };
    // 6: the supply, in 256-bit arithmetic as the sum of at most 16
    // quantities below 2^63 fits in u128.
    let sum: u128 = o.mints.iter().map(|m| u128::from(m.quantity)).sum();
    let after = u128::from(class.minted) + sum;
    if (class.cap != 0 && after > u128::from(class.cap)) || after > u128::from(no::MAX_QUANTITY) {
        return Err(Fail::field(codes::SUPPLY_CAP, 3));
    }
    let numbered = class.numbering == no::numbering::AT_MINT;
    let numbered = numbered || seed.is_some();
    if numbered && (sum > u128::from(no::MAX_MINT_UNITS) || sum > u128::from(cx.params.max_mint_units)) {
        return Err(Fail::field(codes::LIMIT, 3));
    }
    if numbered {
        cx.meter.add(cx.params.prices().absent() * sum as u64)?;
    }
    let identity = cx.params.rules.private_identity_class()
        && (cx.params.rules.version == 19 || (cx.params.rules.version == 20 && cx.params.rules.joint_19()))
        && cx.params.nft_held()
        && super::nft_rights::identity::numbered(&class);
    if class.binding != no::binding::FREE && !identity {
        return Err(shut(2));
    }
    // All recipients share the class and the block time.
    let bound = identity && effective_binding(s, cx, &o.work_id, o.class_index, &class)? == no::binding::IDENTITY;
    // 7: the landing test, entry by entry. An entry lands at an address
    // that has signed; to one that never has it goes by receipt (one a
    // numbered unit), within the open receipts' bounds.
    let held = cx.params.nft_held();
    let mut lands = Vec::with_capacity(o.mints.len());
    let (mut s_more, mut r_more): (u64, Vec<(B32, u64)>) = (0, Vec::new());
    for (i, m) in o.mints.iter().enumerate() {
        if !held {
            lands.push(true);
            continue;
        }
        let prices = cx.params.prices();
        cx.meter.add(prices.read())?;
        // A third party must accept a bound item even at an address that has signed.
        let ok = proven(&*s, &m.recipient)? && (!bound || m.recipient == minter);
        let ok = if ok && lots::active(&class, tau) && m.recipient != minter {
            let mut h = typed::get::<Holding, _>(&*s, &keys::holding(&o.work_id, o.class_index, &m.recipient))?;
            lots::room(&mut h, &[typed::Lot { quantity: m.quantity, high: 0 }])?
        } else {
            ok
        };
        if !ok {
            let k = if numbered { m.quantity } else { 1 };
            if s_more == 0 {
                cx.meter.add(price::minter_records(prices))?;
            }
            cx.meter.add(price::receipt(prices) * k)?;
            let before = r_more.iter().find(|(a, _)| *a == m.recipient).map_or(0, |x| x.1);
            if !receipt_room(&*s, cx, &minter, &m.recipient, k, (s_more, before))? {
                return Err(rule(codes::RECEIPT_LIMIT, 3, i as u32 + 1));
            }
            s_more += k;
            match r_more.iter_mut().find(|(a, _)| *a == m.recipient) {
                Some(x) => x.1 += k,
                None => r_more.push((m.recipient, k)),
            }
        }
        lands.push(ok);
    }
    // 8: an ORIGINAL's first mint, each creator's seal.
    let first_original = class.role == no::role::ORIGINAL && class.minted == 0;
    let mut seals = Vec::new();
    if first_original {
        cx.meter.add(cx.params.prices().read() * work.creators.len() as u64)?;
        for c in &work.creators {
            let k = keys::original_seal(c, &work.content_root);
            let present = records::exists(&*s, &k)?;
            let seal = typed::get::<OriginalSeal, _>(&*s, &k)?;
            let live = present && seal.currency == cx.params.currency_asset;
            if live && (work.re_edition_of == ZERO32 || seal.work_id != work.re_edition_of) {
                return Err(Fail::field(codes::ORIGINAL_USED, 2));
            }
            if !live {
                seals.push(k);
            }
        }
    }
    if let Some(x) = &seed {
        cx.meter.add(price::seed_work(sum as u64, cx.params))?;
        works::seed::commit(s, cx, o, x, class.minted + 1, sum as u64, &lands)?;
    }
    // Effects. 2: `minted` rises by the sum.
    let minted_before = class.minted;
    class.minted = u64::try_from(after).map_err(|_| arithmetic())?;
    let mut serial = minted_before;
    // The receipts this mint has opened: the next is the `nth + 1`-th.
    let mut nth = 0u32;
    // Whether the minting wallet counts as a creator's, read once.
    let mut minter_side = None;
    for (m, ok) in o.mints.iter().zip(lands) {
        if !ok {
            // By receipt: nobody acquires; the minting wallet's records stay
            // for the return, at quantity 0 if it holds none.
            let primary = match minter_side {
                Some(x) => x,
                None => {
                    let (x, reads) = creator_side(&*s, &minter, &work, cx.params.heirs)?;
                    cx.meter.add(cx.params.prices().read() * reads)?;
                    minter_side = Some(x);
                    x
                }
            };
            let mut mh = Holder::read(&*s, &o.work_id, o.class_index, &work, &minter)?;
            keep_for_return(&mut mh, if numbered { m.quantity as i64 } else { 1 });
            mh.write_class(s, &o.work_id, o.class_index, &work, &class)?;
            class.pending_qty = class.pending_qty.checked_add(m.quantity).ok_or_else(arithmetic)?;
            let base = Receipt {
                sender: minter,
                recipient: m.recipient,
                work_id: o.work_id,
                class_index: o.class_index,
                origin: Receipt::MINT,
                ..Receipt::default()
            };
            if numbered {
                for _ in 0..m.quantity {
                    serial += 1;
                    nth += 1;
                    let id = open_receipt(s, cx, nth, Receipt { serial, quantity: 1, ..base.clone() })?;
                    let minted = event_root(
                        &ZERO32,
                        event::MINTED,
                        tau,
                        cx.tx_id,
                        &m.recipient,
                        &ZERO32,
                        class_quantity(o.class_index, 1),
                        0,
                    );
                    let unit = Unit {
                        seed_state: u8::from(seed.is_some()),
                        status: Unit::PENDING,
                        lock_ref: id,
                        flags: if primary { Unit::PRIMARY_PENDING } else { 0 },
                        history_root: event_root(
                            &minted,
                            event::RECEIPT_OPENED,
                            tau,
                            cx.tx_id,
                            &minter,
                            &m.recipient,
                            class_quantity(o.class_index, 1),
                            0,
                        ),
                        ..Unit::default()
                    };
                    typed::put(s, &keys::unit(&o.work_id, o.class_index, serial), &unit)?;
                }
            } else {
                let primary_qty = if primary { m.quantity } else { 0 };
                nth += 1;
                open_receipt(s, cx, nth, Receipt { quantity: m.quantity, primary_qty, ..base })?;
                let n = class_quantity(o.class_index, m.quantity);
                work.provenance_root =
                    event_root(&work.provenance_root, event::MINTED, tau, cx.tx_id, &m.recipient, &ZERO32, n, 0);
                work.provenance_root = event_root(
                    &work.provenance_root,
                    event::RECEIPT_OPENED,
                    tau,
                    cx.tx_id,
                    &minter,
                    &m.recipient,
                    n,
                    0,
                );
            }
            continue;
        }
        // 3: the issue rule, direct to each address, at basis 0.
        let mut r = Holder::read(&*s, &o.work_id, o.class_index, &work, &m.recipient)?;
        if lots::active(&class, tau) {
            lots::acquire(&mut r.holding, vec![], m.quantity, 0)?;
        }
        r.acquire(m.quantity, tau, 0)?;
        // An unpaid issue to a creator's or the controller's wallet stays
        // primary until its first delivery to anyone else.
        let (primary, reads) = creator_side(&*s, &m.recipient, &work, cx.params.heirs)?;
        cx.meter.add(cx.params.prices().read() * reads)?;
        if numbered {
            for _ in 0..m.quantity {
                serial += 1;
                let unit = Unit {
                    seed_state: u8::from(seed.is_some()),
                    holder: m.recipient,
                    status: Unit::HELD,
                    flags: if primary { Unit::PRIMARY_PENDING } else { 0 },
                    acquired_ms: tau,
                    holder_count: 1,
                    history_root: event_root(
                        &ZERO32,
                        event::MINTED,
                        tau,
                        cx.tx_id,
                        &m.recipient,
                        &ZERO32,
                        class_quantity(o.class_index, 1),
                        0,
                    ),
                    ..Unit::default()
                };
                typed::put(s, &keys::unit(&o.work_id, o.class_index, serial), &unit)?;
            }
        } else {
            if primary {
                r.holding.primary_qty += m.quantity;
            }
            // 5: the work's root takes MINTED once per entry of a pooled
            // class.
            work.provenance_root = event_root(
                &work.provenance_root,
                event::MINTED,
                tau,
                cx.tx_id,
                &m.recipient,
                &ZERO32,
                class_quantity(o.class_index, m.quantity),
                0,
            );
        }
        r.write_class(s, &o.work_id, o.class_index, &work, &class)?;
    }
    // 4: the seals, under each creator's own id, naming the first work.
    let first = if work.re_edition_of == ZERO32 { o.work_id } else { work.re_edition_of };
    for k in seals {
        typed::put(s, &k, &OriginalSeal { work_id: first, currency: cx.params.currency_asset })?;
    }
    typed::put(s, &keys::nft_class(&o.work_id, o.class_index), &class)?;
    if !numbered {
        typed::put(s, &keys::work(&o.work_id), &work)?;
    }
    Ok(())
}

/// The class and work a send or a burn of `serial` reads: the class exists,
/// else 0x1002 field 2, and `serial` is 0 exactly when it is pooled, else
/// 0x341A field 3.
fn class_for_serial<V: StateView + ?Sized>(
    view: &V,
    work_id: &B32,
    class_index: u8,
    serial: u64,
) -> Result<NftClass, Fail> {
    let class = existing_class(view, work_id, class_index)?;
    if class.numbering == no::numbering::ON_CLAIM {
        return Ok(class);
    }
    if (serial == 0) != (class.numbering == no::numbering::NONE) {
        return Err(Fail::field(codes::UNIT_STATE, 3));
    }
    Ok(class)
}

/// NFT_TRANSFER, from the signing wallet's address.
pub fn transfer(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &NftTransfer) -> Result<(), Fail> {
    let Signer::PreIdentity { address: w } = cx.signer else {
        return Err(unexpected(code::NFT_TRANSFER));
    };
    if o.serial != 0 {
        cx.meter.add(cx.params.prices().read())?;
    }
    let (from, tau) = (holder_of(w), cx.block.time_ms);
    // 3.
    let mut work = existing_work(&*s, &o.work_id, 1)?;
    if retired(cx, &work.birth_currency) {
        return Err(Fail::field(codes::WORK_RETIRED, 1));
    }
    let mut class = class_for_serial(&*s, &o.work_id, o.class_index, o.serial)?;
    // A returned mint always needs a new receipt, even after release.
    // Inspect the unit once, before the recipient and ownership checks.
    let identity = cx.params.rules.private_identity_class()
        && cx.params.nft_held()
        && super::nft_rights::identity::numbered(&class);
    if !identity && (class.binding != no::binding::FREE || class.gift_rule != no::gift::FREE) {
        return Err(shut(2));
    }
    let inspected = if identity { Some(existing_unit(s, &o.work_id, o.class_index, o.serial)?) } else { None };
    let placing = inspected.as_ref().is_some_and(|u| u.flags & Unit::UNPLACED != 0);
    if identity && !placing && effective_binding(s, cx, &o.work_id, o.class_index, &class)? != no::binding::FREE {
        return Err(Fail::field(0x3418, 2));
    }
    // 5: the recipient, then the holding test.
    if o.recipient == from {
        return Err(Fail::field(codes::NFT_SELF_TRANSFER, 6));
    }
    let mut sender = Holder::read(&*s, &o.work_id, o.class_index, &work, &from)?;
    let unit = match o.serial {
        0 if !sender.covers(o.quantity) => return Err(Fail::field(codes::INSUFFICIENT_HOLDING, 4)),
        0 => None,
        _ if identity => {
            let u = inspected.ok_or(ExecError::Invariant("missing numbered unit"))?;
            if u.status != Unit::HELD || u.holder != from || u.flags & Unit::LOCKS != 0 {
                return Err(Fail::field(codes::UNIT_STATE, 3));
            }
            Some(u)
        }
        n => Some(held_unit(&*s, &o.work_id, o.class_index, n, &from)?),
    };
    let sent_lots = if o.serial == 0 && lots::active(&class, tau) {
        lots::take(&mut sender.holding, o.quantity, true)?
    } else {
        vec![]
    };
    // 5.1: the landing test. An address that has signed takes the units
    // at once; one that never has gets a receipt. The covenant decides
    // whether the work is ISSUED; no rule version 12 work lists a taking
    // power.
    let lands = if cx.params.nft_held() {
        let prices = cx.params.prices();
        cx.meter.add(prices.read())?;
        let ok = proven(&*s, &o.recipient)? && !placing;
        let ok = if ok && !sent_lots.is_empty() {
            let mut h = typed::get::<Holding, _>(&*s, &keys::holding(&o.work_id, o.class_index, &o.recipient))?;
            lots::room(&mut h, &sent_lots)?
        } else {
            ok
        };
        if !ok {
            cx.meter.add(price::receipt(prices))?;
        }
        ok
    } else {
        true
    };
    // 5.2: a FREE gift rule takes no gift fee.
    if o.fee != 0 {
        return Err(Fail::field(codes::PRICE_MISMATCH, 8));
    }
    // 7: a receipt's counts.
    if !lands && !receipt_room(&*s, cx, &from, &o.recipient, 1, (0, 0))? {
        return Err(Fail::field(codes::RECEIPT_LIMIT, 6));
    }
    if !lands {
        // By receipt: the sender disposes of the units and nobody acquires
        // them; its records stay for the return.
        keep_for_return(&mut sender, 1);
        class.pending_qty = class.pending_qty.checked_add(o.quantity).ok_or_else(arithmetic)?;
        let base = Receipt {
            sender: from,
            recipient: o.recipient,
            work_id: o.work_id,
            class_index: o.class_index,
            origin: if placing && release_enabled(&cx.params.rules) { Receipt::MINT } else { Receipt::TRANSFER },
            ..Receipt::default()
        };
        match unit {
            None => {
                let primary_qty = sender.take_marks(o.quantity);
                let avg_basis = sender.holding.avg_basis;
                sender.dispose(o.quantity, tau)?;
                open_receipt(
                    s,
                    cx,
                    1,
                    Receipt { lots: sent_lots, quantity: o.quantity, avg_basis, primary_qty, ..base },
                )?;
                work.provenance_root = event_root(
                    &work.provenance_root,
                    event::RECEIPT_OPENED,
                    tau,
                    cx.tx_id,
                    &from,
                    &o.recipient,
                    class_quantity(o.class_index, o.quantity),
                    0,
                );
                typed::put(s, &keys::work(&o.work_id), &work)?;
            }
            Some(mut u) => {
                sender.dispose_for(1, tau, &class, o.serial)?;
                leave(&mut u, tau);
                let id = open_receipt(s, cx, 1, Receipt { serial: o.serial, quantity: 1, ..base })?;
                u.holder = ZERO32;
                u.status = Unit::PENDING;
                u.lock_ref = id;
                u.nonce += 1;
                u.history_root = event_root(
                    &u.history_root,
                    event::RECEIPT_OPENED,
                    tau,
                    cx.tx_id,
                    &from,
                    &o.recipient,
                    class_quantity(o.class_index, 1),
                    0,
                );
                typed::put(s, &keys::unit(&o.work_id, o.class_index, o.serial), &u)?;
            }
        }
        sender.write_class(s, &o.work_id, o.class_index, &work, &class)?;
        typed::put(s, &keys::nft_class(&o.work_id, o.class_index), &class)?;
        return Ok(());
    }
    // Effects: the sender disposes of the units and the recipient acquires
    // them at the sender's basis, in one step.
    let (to_creator, reads) = creator_side(&*s, &o.recipient, &work, cx.params.heirs)?;
    cx.meter.add(cx.params.prices().read() * reads)?;
    let mut recipient = Holder::read(&*s, &o.work_id, o.class_index, &work, &o.recipient)?;
    let basis = sender.holding.avg_basis;
    match unit {
        None => {
            let primary = sender.take_marks(o.quantity);
            sender.dispose(o.quantity, tau)?;
            if !sent_lots.is_empty() {
                lots::acquire(&mut recipient.holding, sent_lots, o.quantity, basis)?;
            }
            recipient.acquire(o.quantity, tau, basis)?;
            if to_creator {
                recipient.holding.primary_qty += primary;
            }
            work.provenance_root = event_root(
                &work.provenance_root,
                event::SENT,
                tau,
                cx.tx_id,
                &from,
                &o.recipient,
                class_quantity(o.class_index, o.quantity),
                0,
            );
            typed::put(s, &keys::work(&o.work_id), &work)?;
        }
        Some(mut u) => {
            // A numbered unit's primary mark is its flag alone.
            let primary = u.flags & Unit::PRIMARY_PENDING != 0;
            sender.dispose_for(1, tau, &class, o.serial)?;
            recipient.acquire_for(1, tau, u.basis, &class, o.serial)?;
            leave(&mut u, tau);
            u.holder = o.recipient;
            u.acquired_ms = tau;
            u.holder_count = u.holder_count.saturating_add(1);
            u.transfer_count = u.transfer_count.saturating_add(1);
            u.nonce += 1;
            if primary && !to_creator {
                u.flags &= !Unit::PRIMARY_PENDING;
            }
            u.history_root = event_root(
                &u.history_root,
                event::SENT,
                tau,
                cx.tx_id,
                &from,
                &o.recipient,
                class_quantity(o.class_index, 1),
                0,
            );
            typed::put(s, &keys::unit(&o.work_id, o.class_index, o.serial), &u)?;
        }
    }
    sender.write_class(s, &o.work_id, o.class_index, &work, &class)?;
    recipient.write_class(s, &o.work_id, o.class_index, &work, &class)?;
    Ok(())
}

// Earlier placements used transfer receipts. Only a unit that still
// carries its original mark qualifies for that exception while bound.
fn check_delivery(s: &dyn StateView, cx: &Cx<'_>, id: &B32, r: &Receipt, class: &NftClass) -> Result<Unit, Fail> {
    if r.serial == 0 || r.quantity != 1 || !matches!(r.origin, Receipt::MINT | Receipt::TRANSFER) {
        return Err(ExecError::Invariant("invalid numbered receipt").into());
    }
    let binding = effective_binding(s, cx, &r.work_id, r.class_index, class)?;
    let key = keys::unit(&r.work_id, r.class_index, r.serial);
    let unit = typed::get_present::<Unit, _>(s, &key, "a receipt's unit")?;
    if unit.status != Unit::PENDING || unit.holder != ZERO32 || unit.lock_ref != *id || unit.flags & Unit::LOCKS != 0 {
        return Err(ExecError::Invariant("receipt does not hold its unit").into());
    }
    if r.origin == Receipt::TRANSFER && unit.flags & Unit::UNPLACED == 0 && binding != no::binding::FREE {
        return Err(Fail::field(0x3418, 1));
    }
    Ok(unit)
}

/// A receipt's units reach `to`: its recipient, which takes them
/// (RECEIPT_TAKEN), or its sender, to which they come back
/// (RECEIPT_ENDED, `back`). The stored sender's `openReceipts` fall; `to`
/// acquires the quantity at `tau` with the basis that left; the class's
/// `pendingQty` falls; both counts fall, each deleted at 0; the Receipt is
/// deleted. `cause` is the event's: the claim's txId, or the receiptId for
/// the queue item.
fn settle(
    s: &mut dyn StateWrite,
    tau: u64,
    cause: &B32,
    (id, r): (&B32, &Receipt),
    to: &B32,
    taker: Option<&Cx<'_>>,
    rules: Option<&chain_tx::rules::Rules>,
) -> Result<(), Fail> {
    // No taker: the units go back to their sender (RECEIPT_END).
    let back = taker.is_none();
    let mut work = typed::get_present::<Work, _>(&*s, &keys::work(&r.work_id), "a receipt's work")?;
    let ck = keys::nft_class(&r.work_id, r.class_index);
    let mut class = typed::get_present::<NftClass, _>(&*s, &ck, "a receipt's class")?;
    let identity = rules.is_some_and(chain_tx::rules::Rules::private_identity_class)
        && super::nft_rights::identity::numbered(&class);
    let releases = identity && rules.is_some_and(release_enabled);
    // Prepaid returns never look up terms. A taker proves the unit
    // before the first write, and delivery reuses that read.
    let checked = match taker {
        Some(cx) if releases => Some(check_delivery(s, cx, id, r, &class)?),
        _ => None,
    };
    records::remove(s, &keys::receipt(id))?;
    if !back {
        let mut sh = Holder::read(&*s, &r.work_id, r.class_index, &work, &r.sender)?;
        keep_for_return(&mut sh, -1);
        sh.write_class(s, &r.work_id, r.class_index, &work, &class)?;
    }
    let mut t = Holder::read(&*s, &r.work_id, r.class_index, &work, to)?;
    if back {
        keep_for_return(&mut t, -1);
    }
    let keep = match taker {
        None => true,
        Some(cx) => {
            let (side, reads) = creator_side(&*s, to, &work, cx.params.heirs)?;
            cx.meter.add(cx.params.prices().read() * reads)?;
            side
        }
    };
    let kind = if back { event::RECEIPT_ENDED } else { event::RECEIPT_TAKEN };
    let n = class_quantity(r.class_index, r.quantity);
    if r.serial == 0 {
        if lots::active(&class, tau) {
            lots::acquire(&mut t.holding, r.lots.clone(), r.quantity, r.avg_basis)?;
        }
        t.acquire(r.quantity, tau, r.avg_basis)?;
        if keep {
            t.holding.primary_qty += r.primary_qty;
        }
        work.provenance_root = event_root(&work.provenance_root, kind, tau, cause, &r.sender, &r.recipient, n, 0);
        typed::put(s, &keys::work(&r.work_id), &work)?;
    } else {
        let uk = keys::unit(&r.work_id, r.class_index, r.serial);
        let mut u = match checked {
            Some(u) => u,
            None => typed::get_present::<Unit, _>(&*s, &uk, "a receipt's unit")?,
        };
        t.acquire_for(1, tau, u.basis, &class, r.serial)?;
        let first = u.holder_count == 0;
        u.holder = *to;
        u.status = Unit::HELD;
        u.lock_ref = ZERO32;
        u.acquired_ms = tau;
        u.nonce += 1;
        if !back || first {
            u.holder_count = u.holder_count.saturating_add(1);
        }
        if !back && r.origin == Receipt::TRANSFER {
            u.transfer_count = u.transfer_count.saturating_add(1);
        }
        if identity {
            if !back {
                u.flags &= !Unit::UNPLACED;
            } else if !releases || r.origin == Receipt::MINT {
                u.flags |= Unit::UNPLACED;
            }
        }
        if !keep {
            u.flags &= !Unit::PRIMARY_PENDING;
        }
        u.history_root = event_root(&u.history_root, kind, tau, cause, &r.sender, &r.recipient, n, 0);
        typed::put(s, &uk, &u)?;
    }
    t.write_class(s, &r.work_id, r.class_index, &work, &class)?;
    class.pending_qty -= r.quantity;
    typed::put(s, &ck, &class)?;
    for (side, party) in [(ReceiptCount::SENDER, &r.sender), (ReceiptCount::RECIPIENT, &r.recipient)] {
        let ck = keys::receipt_count(side, party);
        let mut c = typed::get::<ReceiptCount, _>(&*s, &ck)?;
        c.open -= 1;
        if c.open == 0 {
            records::remove(s, &ck)?;
        } else {
            typed::put(s, &ck, &c)?;
        }
    }
    Ok(())
}

/// RECEIPT_ACCEPT: the receiving wallet takes a receipt's units.
pub fn receipt_accept(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &no::ReceiptAccept) -> Result<(), Fail> {
    let Signer::PreIdentity { address: w } = cx.signer else {
        return Err(unexpected(code::RECEIPT_ACCEPT));
    };
    let k = keys::receipt(&o.receipt_id);
    if !records::exists(&*s, &k)? {
        return Err(Fail::field(codes::NOT_FOUND, 1));
    }
    let r = typed::get::<Receipt, _>(&*s, &k)?;
    let a = holder_of(w);
    if r.recipient != a {
        return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 1));
    }
    if cx.block.time_ms >= r.expires_ms {
        return Err(Fail::field(codes::RECEIPT_EXPIRED, 1));
    }
    let work = typed::get_present::<Work, _>(&*s, &keys::work(&r.work_id), "a receipt's work")?;
    if retired(cx, &work.birth_currency) {
        return Err(Fail::field(codes::WORK_RETIRED, 1));
    }
    let class = typed::get_present::<NftClass, _>(&*s, &keys::nft_class(&r.work_id, r.class_index), "its class")?;
    if class.gift_rule != no::gift::FREE {
        return Err(shut(1));
    }
    if o.fee != 0 {
        return Err(Fail::field(codes::PRICE_MISMATCH, 2));
    }
    settle(s, cx.block.time_ms, cx.tx_id, (&o.receipt_id, &r), &a, Some(cx), Some(&cx.params.rules))
}

/// The queue item RECEIPT_END at `now`: a receipt still open at its expiry
/// goes back to its sender. It reads no binding, runs whether or not the
/// work is retired, writes only records that exist, and fails only on a
/// broken invariant.
pub fn receipt_end(s: &mut dyn StateWrite, id: &B32, now: u64) -> Result<(), ExecError> {
    receipt_end_in(s, id, now, None)
}
pub(crate) fn receipt_end_in(
    s: &mut dyn StateWrite,
    id: &B32,
    now: u64,
    rules: Option<&chain_tx::rules::Rules>,
) -> Result<(), ExecError> {
    let k = keys::receipt(id);
    if !records::exists(&*s, &k)? {
        return Ok(());
    }
    let r = typed::get::<Receipt, _>(&*s, &k)?;
    if r.expires_ms > now {
        return Ok(());
    }
    settle(s, now, id, (id, &r), &r.sender, None, rules).map_err(|f| match f {
        Fail::Stop(e) => e,
        Fail::Rule(_) => ExecError::Invariant("a receipt's return refused"),
    })
}

fn burn_clears_grants(unit: &Unit) -> bool {
    unit.flags & !Unit::PRIMARY_PENDING == 1 << 8 && unit.lock_ref == ZERO32 && unit.vault_hash == ZERO32
}

/// NFT_BURN, of the signing wallet's own units.
pub fn burn(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &NftBurn) -> Result<(), Fail> {
    let Signer::PreIdentity { address: w } = cx.signer else {
        return Err(unexpected(code::NFT_BURN));
    };
    burn_for_wallet(s, cx, o, w)
}
pub(super) fn burn_recipe(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &NftBurn) -> Result<(), Fail> {
    if !chain_tx::nft_rights::composition_profile(&cx.params.rules) {
        return burn(s, cx, o);
    }
    let Signer::Wallet { address } = cx.signer else {
        return Err(unexpected(code::NFT_BURN));
    };
    burn_for_wallet(s, cx, o, address)
}
fn burn_for_wallet(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &NftBurn, w: &[u8; 20]) -> Result<(), Fail> {
    if o.serial != 0 {
        cx.meter.add(cx.params.prices().read())?;
    }
    let (holder, tau) = (holder_of(w), cx.block.time_ms);
    // A gift condition never prevents a holder from burning an item.
    let mut class = class_for_serial(&*s, &o.work_id, o.class_index, o.serial)?;
    let mut work = typed::get_present::<Work, _>(&*s, &keys::work(&o.work_id), "a class's work")?;
    // 4.
    let mut h = Holder::read(&*s, &o.work_id, o.class_index, &work, &holder)?;
    let unit = match o.serial {
        0 if !h.covers(o.quantity) => return Err(Fail::field(codes::INSUFFICIENT_HOLDING, 4)),
        0 => None,
        n => {
            let mut u = owned_unit(&*s, &o.work_id, o.class_index, n, &holder)?;
            if u.flags & Unit::LOCKS != 0 {
                // A burn can end a paired hold only while the unit is bound.
                // After release, the normal end of the hold comes first.
                if class.numbering != no::numbering::AT_MINT
                    || class.schedule_steps != 0
                    || effective_binding(s, cx, &o.work_id, o.class_index, &class)? != no::binding::IDENTITY
                {
                    return Err(Fail::field(codes::UNIT_STATE, 3));
                }
                let lock = chain_tx::nft_rights::lock_profile(&cx.params.rules, chain_tx::nft_rights::UNLOCK)
                    && u.flags & !Unit::PRIMARY_PENDING == 1 << 9
                    && u.lock_ref != ZERO32
                    && u.vault_hash == ZERO32;
                if !lock && (!cx.params.rules.private_book() || !burn_clears_grants(&u)) {
                    return Err(Fail::field(codes::UNIT_STATE, 3));
                }
                cx.meter.add(cx.params.prices().read())?;
                let item = chain_tx::nft_rights::Item { work: o.work_id, class: o.class_index, serial: n };
                if lock {
                    super::nft_rights::locks::burn(s, cx, &mut u, item)?;
                } else {
                    super::nft_rights::book::burn_grants(s, cx, &mut u, item)?;
                }
            }
            Some(u)
        }
    };
    if chain_tx::nft_rights::enabled(&cx.params.rules) && unit.as_ref().is_some_and(|u| u.vault_hash != ZERO32) {
        return Err(Fail::field(0x3481, 3));
    }
    class.burned += o.quantity;
    match unit {
        None => {
            h.take_marks(o.quantity);
            if lots::active(&class, tau) {
                lots::take(&mut h.holding, o.quantity, false)?;
            }
            h.dispose(o.quantity, tau)?;
            work.provenance_root = event_root(
                &work.provenance_root,
                event::BURNED,
                tau,
                cx.tx_id,
                &holder,
                &ZERO32,
                class_quantity(o.class_index, o.quantity),
                0,
            );
            typed::put(s, &keys::work(&o.work_id), &work)?;
        }
        Some(mut u) => {
            h.dispose_for(1, tau, &class, o.serial)?;
            leave(&mut u, tau);
            u.status = Unit::BURNED;
            u.holder = ZERO32;
            u.lock_ref = ZERO32;
            u.flags = 0;
            u.nonce += 1;
            u.history_root = event_root(
                &u.history_root,
                event::BURNED,
                tau,
                cx.tx_id,
                &holder,
                &ZERO32,
                class_quantity(o.class_index, 1),
                0,
            );
            typed::put(s, &keys::unit(&o.work_id, o.class_index, o.serial), &u)?;
        }
    }
    h.write_class(s, &o.work_id, o.class_index, &work, &class)?;
    typed::put(s, &keys::nft_class(&o.work_id, o.class_index), &class)?;
    Ok(())
}

pub mod content;
pub(crate) mod lots;
pub mod works;

#[cfg(test)]
mod tests;

#[cfg(test)]
mod vectors;

#[cfg(test)]
mod heir_vectors;
