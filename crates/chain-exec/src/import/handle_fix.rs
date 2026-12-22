//! Kind 3, the handle corrections (P61 "Handle corrections: rule version
//! 13", 3.2 and 4.7,): each entry of a Handle fixes
//! v1 file (`chain_tx::handle_fix`) whose keccak256 is `handleFixFileHash`
//! (0x0695) gives a lost handle back to the identity the identity move
//! left without it, as a first HANDLE_CLAIM writes it, and only when the
//! identity still has no handle and the handle is free, so it takes
//! nothing from anyone. Its cursor is `HandleFixImport` (0x013C).
//!
//! - **The plan** ([`FixPlan`]): one unit per entry, in the file's order.
//!   Each costs [`UNIT_RU`], 8,400 RU (`IMPORT_UNIT_RU` and its reads of
//!   Handle and Principal at a present read's price, whatever they find),
//!   and counts [`UNIT_RECORDS`], 2, whether it writes or skips; the cursor
//!   is its one record a block. Nothing else is read or written once a
//!   block.
//! - **Each unit** ([`unit`]) at the block's time τ, never refused, reads
//!   `Principal[p]` and `Handle[h]` and writes only when both gates pass:
//!   1. `Principal[p]` exists, its status is ACTIVE (not HELD, MERGING or
//!      MERGED) and its handle is empty;
//!   2. `Handle[h]` is absent, or RESERVED with `reservedUntil` at most τ.
//!
//!   Then `Handle[h]` = (p, CLAIMED, τ, 0) and `Principal[p].handle` = h,
//!   nothing else: no HandleClaimAt, no HandleTakeBack, no queue item, no
//!   fee. Otherwise it skips with its reason, which the runner reports for
//!   the node's log (`ImportRun::skipped`); a skip moves only `next`.
//! - **Its files** are named by their hashes, `handleFixes-` and 64
//!   lowercase hex digits, a run each; the start check needs the file of
//!   an open run and of each run a later entry starts
//!   (`check_started_at`), refusing 0x2C27 field 8 for no file or another
//!   hash and field 9 for a broken one.
//! - **It waits** until IdentityImport has completed and, where WavesImport
//!   exists, until that has too, and runs after the waves import in the
//!   same `importRecordsPerBlock`.

use std::sync::Arc;

use chain_state::keys;
use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_tx::handle_fix::{self as file, HandleFix};
use chain_tx::hash::B32;
use chain_tx::rules::Rules;

use super::{FileRefused, Kind, Plan, Units, IMPORT_UNIT_RU};
use crate::error::ExecError;
use crate::typed::{self, Handle, Principal};

/// This kind's number.
pub const KIND: u8 = 3;
/// `handleFixFileHash` (0x0695, bytes32): the Handle fixes v1 file's
/// keccak256.
pub const HANDLE_FIX_FILE_HASH: u16 = chain_tx::params::HANDLE_FIX_FILE_HASH;
/// The files' name in messages; each file is `handleFixes-` and its hash
/// (`chain_tx::handle_fix::file_name`).
pub const FILE: &str = "handleFixes";
/// 0x2C27 GENESIS_FILES' fields: no file of a needed hash under its name,
/// or its keccak256 not that hash; and a file that breaks Handle fixes v1.
pub const FIELD_MISSING: u32 = 8;
pub const FIELD_BROKEN: u32 = 9;
/// Each unit's price: `IMPORT_UNIT_RU`, 1,000, and its reads of Handle and
/// Principal at a present read's price, 3,700 each, whatever they find:
/// 8,400.
pub const UNIT_RU: u64 = IMPORT_UNIT_RU + 2 * chain_tx::work::COLD_PRESENT_READ;
/// The records each unit counts, written or not: Handle[h] and
/// Principal[p].
pub const UNIT_RECORDS: u64 = 2;

/// The skips' reasons, as the node logs them.
pub const SKIP_NO_IDENTITY: &str = "no identity";
pub const SKIP_NOT_ACTIVE: &str = "not ACTIVE";
pub const SKIP_HAS_HANDLE: &str = "a handle already";
pub const SKIP_CLAIMED: &str = "the handle CLAIMED";
pub const SKIP_RESERVED: &str = "the handle RESERVED";
/// A Handle record of a status neither CLAIMED nor RESERVED, which no code
/// writes: gate 2 does not pass, so the unit writes nothing and the node
/// logs it.
pub const SKIP_UNKNOWN: &str = "the handle of no known status";

/// The handle corrections, as the runner sees them.
#[derive(Clone, Copy, Debug)]
pub struct HandleFixes;

impl Kind for HandleFixes {
    fn id(&self) -> u8 {
        KIND
    }
    fn name(&self) -> &'static str {
        "handle fixes"
    }
    fn file_name(&self) -> &'static str {
        FILE
    }
    fn hash_key(&self) -> u16 {
        HANDLE_FIX_FILE_HASH
    }
    fn hash_key_name(&self) -> &'static str {
        "handleFixFileHash"
    }
    fn refusal_fields(&self) -> (u32, u32) {
        (FIELD_MISSING, FIELD_BROKEN)
    }
    fn cursor_key(&self) -> Vec<u8> {
        keys::handle_fix_import()
    }
    /// 4.7's rules: exact CE of Handle fixes v1, at least one entry,
    /// principals strictly ascending, valid handles, no handle twice.
    fn plan(&self, file_hash: B32, bytes: &[u8], _rules: &Rules) -> Result<Arc<dyn Plan>, FileRefused> {
        let fixes = file::read(bytes).map_err(|e| broken(&e))?;
        Ok(Arc::new(FixPlan { file_hash, fixes }))
    }
    fn per_hash_files(&self) -> bool {
        true
    }
    fn file_name_of(&self, hash: &B32) -> String {
        file::file_name(hash)
    }
}

/// A file's refusal, field 9, with the rule it breaks.
fn broken(e: &file::Broken) -> FileRefused {
    let rule = match e {
        file::Broken::NotHandleFixesV1 | file::Broken::NotExact(_) => 0,
        file::Broken::NoEntry => 1,
        file::Broken::NotAscending(_) => 2,
        file::Broken::NotAHandle(_) => 3,
        file::Broken::HandleTwice(_) => 4,
    };
    FileRefused::Broken { file: FILE, field: FIELD_BROKEN, rule, why: e.to_string() }
}

/// A file's plan: its entries, one unit each.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FixPlan {
    file_hash: B32,
    fixes: Vec<HandleFix>,
}

impl FixPlan {
    /// The plan of a file that passed the rules (`chain_tx::handle_fix::read`).
    pub fn new(file_hash: B32, fixes: Vec<HandleFix>) -> FixPlan {
        FixPlan { file_hash, fixes }
    }

    /// Its entries, in the file's order.
    pub fn fixes(&self) -> &[HandleFix] {
        &self.fixes
    }
}

impl Plan for FixPlan {
    fn kind(&self) -> u8 {
        KIND
    }
    fn file_hash(&self) -> B32 {
        self.file_hash
    }
    fn count(&self) -> u64 {
        self.fixes.len() as u64
    }
    fn unit_records(&self, _u: u64) -> u64 {
        UNIT_RECORDS
    }
    fn once_records(&self) -> u64 {
        0
    }
    fn unit_ru(&self) -> u64 {
        UNIT_RU
    }
    /// Its units read the block's time: with none, the block stops.
    fn block<'a>(
        &'a self,
        _s: &dyn StateWrite,
        _start_ms: u64,
        _height: u64,
    ) -> Result<Box<dyn Units + 'a>, ExecError> {
        Err(ExecError::Invariant("the handle corrections' units without the block's time"))
    }
    fn block_at<'a>(
        &'a self,
        _s: &dyn StateWrite,
        _start_ms: u64,
        _height: u64,
        time_ms: Option<u64>,
    ) -> Result<Box<dyn Units + 'a>, ExecError> {
        let tau = time_ms.ok_or(ExecError::Invariant("the handle corrections' units without the block's time"))?;
        Ok(Box::new(Fixes { plan: self, tau }))
    }
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

/// A block's writer of the plan's units, at the block's time `tau`.
struct Fixes<'a> {
    plan: &'a FixPlan,
    tau: u64,
}

impl Units for Fixes<'_> {
    fn write(&mut self, s: &mut dyn StateWrite, u: u64) -> Result<(), ExecError> {
        self.write_unit(s, u).map(|_| ())
    }
    fn write_unit(&mut self, s: &mut dyn StateWrite, u: u64) -> Result<Option<&'static str>, ExecError> {
        let fix = usize::try_from(u)
            .ok()
            .and_then(|i| self.plan.fixes.get(i))
            .ok_or(ExecError::Invariant("a unit past the plan"))?;
        unit(s, &fix.principal, &fix.handle, self.tau)
    }
    fn finish(self: Box<Self>, _s: &mut dyn StateWrite) -> Result<(), ExecError> {
        Ok(())
    }
}

/// `Handle[h]`'s key, for a handle the file's rules held to 15 bytes.
fn handle_key(h: &str) -> Result<Vec<u8>, ExecError> {
    if h.len() > chain_tx::text::HANDLE_MAX {
        return Err(ExecError::Invariant("a handle fix over 15 bytes past the start check"));
    }
    Ok(keys::handle(h))
}

/// The unit's two gates for the entry (p, h) at block time `tau`, in order:
/// `Principal[p]` exists, is ACTIVE and has no handle; then `Handle[h]` is
/// absent, or RESERVED with `reservedUntil` at most `tau`. `None` when both
/// pass, else the skip's reason. A Handle record of no known status is
/// neither absent nor RESERVED, so gate 2 does not pass: the unit skips it
/// (`SKIP_UNKNOWN`) and never stops the block, as "A unit is never refused"
/// says.
pub fn gate<V: StateView + ?Sized>(view: &V, p: &B32, h: &str, tau: u64) -> Result<Option<&'static str>, ExecError> {
    let pk = keys::principal(p);
    if !records::exists(view, &pk)? {
        return Ok(Some(SKIP_NO_IDENTITY));
    }
    let principal = typed::get::<Principal, _>(view, &pk)?;
    if principal.status != Principal::ACTIVE {
        return Ok(Some(SKIP_NOT_ACTIVE));
    }
    if !principal.handle.is_empty() {
        return Ok(Some(SKIP_HAS_HANDLE));
    }
    let hk = handle_key(h)?;
    if !records::exists(view, &hk)? {
        return Ok(None);
    }
    let held = typed::get::<Handle, _>(view, &hk)?;
    match held.status {
        Handle::CLAIMED => Ok(Some(SKIP_CLAIMED)),
        Handle::RESERVED if held.reserved_until <= tau => Ok(None),
        Handle::RESERVED => Ok(Some(SKIP_RESERVED)),
        _ => Ok(Some(SKIP_UNKNOWN)),
    }
}

/// One unit for the entry (p, h) at block time `tau`: when both gates pass
/// (`gate`), `Handle[h]` = (p, CLAIMED, tau, 0) and `Principal[p].handle` =
/// h, what a first HANDLE_CLAIM writes, and nothing else; else nothing.
/// Returns the skip's reason, `None` when it wrote.
pub fn unit(s: &mut dyn StateWrite, p: &B32, h: &str, tau: u64) -> Result<Option<&'static str>, ExecError> {
    if let Some(why) = gate(&*s, p, h, tau)? {
        return Ok(Some(why));
    }
    let pk = keys::principal(p);
    let mut principal = typed::get::<Principal, _>(&*s, &pk)?;
    let claimed = Handle { principal_id: *p, status: Handle::CLAIMED, since: tau, reserved_until: 0 };
    typed::put(s, &handle_key(h)?, &claimed)?;
    principal.handle = h.to_string();
    typed::put(s, &pk, &principal)?;
    Ok(None)
}

#[cfg(test)]
mod tests;
