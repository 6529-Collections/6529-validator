//! A voter's credit in a decision from the pTDH row, for creditSource 1
//! (TDH), P65 section 5 (3 is reserved from rule version 7):
//!
//! ```text
//! own(p)       = T of section 4, cap(p) over the wallets P69 reads
//! out(p, d)    = outU + heldU + outA + heldA + Out[(p, WAVE, w)] + Out[(p, DECISION, d)]    live + held
//! inOf(h, d)   = h.inU + h.inA + In[(h, WAVE, w)] + In[(h, DECISION, d)]
//! in(p, d)     = inOf(p, d) + the sum of inOf(wallet i) over the bits of p.receivingMask
//! credit(p, d) = max(0, own - out) + in
//! ```
//!
//! w is d's wave. VOTE_SET's check 15 takes `floor(credit x factor /
//! 10,000)`; the vote scan takes the credit unscaled.
//!
//! **The order of reads**, the same for VOTE_SET and the vote scan, after
//! `cap(p)` and P69's record:
//! 1. p's PtdhHolder; absent, `out` and `in` are 0 and nothing more is read;
//! 2. `Out[(p, WAVE, w)]` and `Out[(p, DECISION, d)]`, only while
//!    `narrowKeys > 0`;
//! 3. the first test: with `own' = max(0, own - out) + inU + inA`, scaled
//!    for VOTE_SET, a need within `own'` is answered with `own'`, so a
//!    grant nobody uses costs no more reads;
//! 4. `In[(p, WAVE, w)]` and `In[(p, DECISION, d)]`, only while p holds In
//!    records (`inKeys` above `[inU > 0] + [inA > 0]`);
//! 5. for each set mask bit, ascending, that wallet's PtdhHolder and its two
//!    In records under step 4's rule.
//!
//! The wallets come from the BoundAt reads `cap(p)` made, never read again.
//! VOTE_SET charges each read as it is made (`waves::Reader`); the vote
//! scan's check is charged `room_reads` up front, so its reads are free
//! (`Free`).

use chain_state::keys;
use chain_state::records;
use chain_state::state::StateView;
use chain_tx::hash::{address_word, B32};

use super::signer;
use super::{holder, key};
use crate::error::{ExecError, Fail};
use crate::typed::{self, PtdhHolder, PtdhIn, PtdhOut, Record};
use crate::waves::Reader;

/// How a credit's records are read.
pub trait Source {
    /// The record at `key`, `None` when absent.
    fn read<R: Record, V: StateView + ?Sized>(&mut self, view: &V, key: Vec<u8>) -> Result<Option<R>, Fail>;
}

/// VOTE_SET's reads: charged at the rule set's read price as made.
impl Source for Reader<'_> {
    fn read<R: Record, V: StateView + ?Sized>(&mut self, view: &V, key: Vec<u8>) -> Result<Option<R>, Fail> {
        Reader::read::<R, V>(self, view, key)
    }
}

/// The vote scan's reads: its check paid for them before it ran.
pub struct Free;

impl Source for Free {
    fn read<R: Record, V: StateView + ?Sized>(&mut self, view: &V, key: Vec<u8>) -> Result<Option<R>, Fail> {
        if !records::exists(view, &key)? {
            return Ok(None);
        }
        Ok(Some(typed::get::<R, _>(view, &key)?))
    }
}

/// The decision a credit is for: its id and its wave's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Contest {
    pub wave: B32,
    pub decision: B32,
}

/// What p's credit starts from: T and the factor (10,000 for the scan).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Own {
    pub t: u128,
    pub factor: u32,
}

/// The two In records of holder `id` in contest `c`, when it holds any.
fn in_records<S: Source + ?Sized, V: StateView + ?Sized>(
    src: &mut S,
    view: &V,
    kind: u8,
    id: &B32,
    h: &PtdhHolder,
    c: &Contest,
) -> Result<u128, Fail> {
    let mut sum = 0u128;
    if h.holds_in_records() {
        for (k, kid) in [(key::WAVE, &c.wave), (key::DECISION, &c.decision)] {
            if let Some(r) = src.read::<PtdhIn, V>(view, keys::ptdh_in(kind, id, k, kid))? {
                sum += u128::from(r.amount);
            }
        }
    }
    Ok(sum)
}

/// p's credit in contest `c`, scaled by `own.factor`, reading only as far
/// as `need` requires: when `need` fits `own'`, `own'` is the answer.
/// `wallets` is p's BoundAt list as `cap(p)` read it.
pub fn credit<S: Source + ?Sized, V: StateView + ?Sized>(
    src: &mut S,
    view: &V,
    p: &B32,
    wallets: &[[u8; 20]],
    c: &Contest,
    own: Own,
    need: u128,
) -> Result<u128, Fail> {
    // 1.
    let Some(h) = src.read::<PtdhHolder, V>(view, keys::ptdh_holder(holder::PRINCIPAL, p))? else {
        return Ok(signer::scaled(own.t, own.factor));
    };
    // 2. Held amounts count: they leave the grantor's out only at the
    // settle, after a vote scan has cut the grantee's votes over them.
    let mut out = u128::from(h.out_u) + u128::from(h.held_u) + u128::from(h.out_a) + u128::from(h.held_a);
    if h.narrow_keys > 0 {
        for (k, kid) in [(key::WAVE, &c.wave), (key::DECISION, &c.decision)] {
            if let Some(o) = src.read::<PtdhOut, V>(view, keys::ptdh_out(p, k, kid))? {
                out += u128::from(o.amount) + u128::from(o.held);
            }
        }
    }
    // 3.
    let mut total = own.t.saturating_sub(out) + u128::from(h.in_u) + u128::from(h.in_a);
    let first = signer::scaled(total, own.factor);
    if need <= first {
        return Ok(first);
    }
    // 4.
    total += in_records(src, view, holder::PRINCIPAL, p, &h, c)?;
    // 5. A plain wallet's grants count for the identity it is bound to.
    for i in 0..16usize {
        if h.receiving_mask & (1 << i) == 0 {
            continue;
        }
        let w = wallets.get(i).ok_or(ExecError::Invariant("a receiving-mask bit past the identity's wallets"))?;
        let word = address_word(w);
        if let Some(wh) = src.read::<PtdhHolder, V>(view, keys::ptdh_holder(holder::ADDRESS, &word))? {
            total += u128::from(wh.in_u) + u128::from(wh.in_a);
            total += in_records(src, view, holder::ADDRESS, &word, &wh, c)?;
        }
    }
    Ok(signer::scaled(total, own.factor))
}

/// The pTDH part of the vote scan's room test (P65 section 5), from p's
/// PtdhHolder alone: the most reads steps 1 to 5 can make,
/// `1 + 2 [narrowKeys > 0] + 2 [p holds In records] + 3 x
/// popcount(receivingMask)`. P69's record is the caller's, where defined.
pub fn room_reads<V: StateView + ?Sized>(view: &V, p: &B32) -> Result<u64, ExecError> {
    let hk = keys::ptdh_holder(holder::PRINCIPAL, p);
    if !records::exists(view, &hk)? {
        return Ok(1);
    }
    let h = typed::get::<PtdhHolder, _>(view, &hk)?;
    Ok(1 + 2 * u64::from(h.narrow_keys > 0)
        + 2 * u64::from(h.holds_in_records())
        + 3 * u64::from(h.receiving_mask.count_ones()))
}

/// What a holder receives in a contest, by key: its UNLIMITED and
/// ALL_DECISIONS summary and its In records under the decision's wave and
/// the decision.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Received {
    pub unlimited: u64,
    pub all_decisions: u64,
    pub wave: u64,
    pub decision: u64,
}

impl Received {
    pub fn total(&self) -> u128 {
        u128::from(self.unlimited) + u128::from(self.all_decisions) + u128::from(self.wave) + u128::from(self.decision)
    }
}

/// A voter's credit in a contest part by part, every record read: the
/// node's read of P65 section 5's terms, which sections 14 and 16 ask
/// clients to be able to show. `credit()` is `credit`'s value with `need`
/// past every part, unscaled.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Parts {
    /// T: `cap(p)` over the wallets P69 reads.
    pub own: u128,
    /// Out by key, live and held: UNLIMITED, ALL_DECISIONS, the wave's and
    /// the decision's.
    pub out_unlimited: u64,
    pub held_unlimited: u64,
    pub out_all_decisions: u64,
    pub held_all_decisions: u64,
    pub out_wave: u64,
    pub held_wave: u64,
    pub out_decision: u64,
    pub held_decision: u64,
    /// What p receives itself, and through each bound wallet whose
    /// receiving-mask bit is set, BoundAt order.
    pub received: Received,
    pub wallets: Vec<([u8; 20], Received)>,
}

impl Parts {
    /// `out(p, d)`, live and held.
    pub fn out(&self) -> u128 {
        [
            self.out_unlimited,
            self.held_unlimited,
            self.out_all_decisions,
            self.held_all_decisions,
            self.out_wave,
            self.held_wave,
            self.out_decision,
            self.held_decision,
        ]
        .iter()
        .map(|x| u128::from(*x))
        .sum()
    }

    /// `in(p, d)`: p's own and its wallets'.
    pub fn received(&self) -> u128 {
        self.received.total() + self.wallets.iter().map(|(_, r)| r.total()).sum::<u128>()
    }

    /// `credit(p, d) = max(0, own - out) + in`, unscaled.
    pub fn credit(&self) -> u128 {
        self.own.saturating_sub(self.out()) + self.received()
    }
}

fn read_opt<R: Record, V: StateView + ?Sized>(view: &V, key: Vec<u8>) -> Result<Option<R>, ExecError> {
    if !records::exists(view, &key)? {
        return Ok(None);
    }
    typed::get::<R, _>(view, &key).map(Some)
}

fn received_of<V: StateView + ?Sized>(
    view: &V,
    kind: u8,
    id: &B32,
    h: &PtdhHolder,
    c: &Contest,
) -> Result<Received, ExecError> {
    let amount = |k: u8, kid: &B32| -> Result<u64, ExecError> {
        Ok(read_opt::<PtdhIn, V>(view, keys::ptdh_in(kind, id, k, kid))?.map_or(0, |r| r.amount))
    };
    Ok(Received {
        unlimited: h.in_u,
        all_decisions: h.in_a,
        wave: amount(key::WAVE, &c.wave)?,
        decision: amount(key::DECISION, &c.decision)?,
    })
}

/// p's credit in contest `c` part by part, T being `own` and `wallets` p's
/// BoundAt list as `cap(p)` reads it, every record read (no first test,
/// no charge): for the node's reads.
pub fn parts<V: StateView + ?Sized>(
    view: &V,
    p: &B32,
    wallets: &[[u8; 20]],
    c: &Contest,
    own: u128,
) -> Result<Parts, ExecError> {
    let mut out = Parts { own, ..Parts::default() };
    let Some(h) = read_opt::<PtdhHolder, V>(view, keys::ptdh_holder(holder::PRINCIPAL, p))? else {
        return Ok(out);
    };
    (out.out_unlimited, out.held_unlimited, out.out_all_decisions, out.held_all_decisions) =
        (h.out_u, h.held_u, h.out_a, h.held_a);
    if let Some(o) = read_opt::<PtdhOut, V>(view, keys::ptdh_out(p, key::WAVE, &c.wave))? {
        (out.out_wave, out.held_wave) = (o.amount, o.held);
    }
    if let Some(o) = read_opt::<PtdhOut, V>(view, keys::ptdh_out(p, key::DECISION, &c.decision))? {
        (out.out_decision, out.held_decision) = (o.amount, o.held);
    }
    out.received = received_of(view, holder::PRINCIPAL, p, &h, c)?;
    for (i, w) in wallets.iter().enumerate().take(16) {
        if h.receiving_mask & (1 << i) == 0 {
            continue;
        }
        let word = address_word(w);
        if let Some(wh) = read_opt::<PtdhHolder, V>(view, keys::ptdh_holder(holder::ADDRESS, &word))? {
            out.wallets.push((*w, received_of(view, holder::ADDRESS, &word, &wh, c)?));
        }
    }
    Ok(out)
}
