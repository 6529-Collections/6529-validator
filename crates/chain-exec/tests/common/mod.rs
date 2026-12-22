//! What the integration tests share.

use std::collections::BTreeSet;
use std::fmt::Debug;

use chain_state::state::StateView;
use chain_state::State;

pub mod bls;

/// A witness that leaves out a record must stop the block, never turn one
/// outcome into another. For each key a step read, the step runs again on
/// two witnesses of `s` without it: one of what the step touched, and one
/// of every record `s` holds and every key the step touched, so a step
/// that took a missing record for an absent one could carry on through
/// records the witness does hold. `again` gives the step's outcome on a
/// witness, or `None` when the block stops. Each run must stop, except
/// that a record `s` doesn't hold may still show absent through a
/// neighbour the witness carries, and the step then gives `did` again.
/// Returns how many records the witness of what the step touched could
/// not leave out.
#[allow(dead_code)]
pub fn leave_one_out<T: PartialEq + Debug>(
    s: &State,
    read: &BTreeSet<Vec<u8>>,
    touched: &BTreeSet<Vec<u8>>,
    did: &T,
    step: &str,
    again: impl Fn(&State) -> Option<T>,
) -> usize {
    let mut all: BTreeSet<Vec<u8>> = s.entries().unwrap().into_iter().map(|(k, _)| k).collect();
    all.extend(touched.iter().cloned());
    let mut needed = 0;
    for k in read {
        let held = s.get(k).unwrap().is_some();
        for (i, base) in [touched, &all].into_iter().enumerate() {
            let mut fewer = base.clone();
            fewer.remove(k);
            match again(&s.witness(&fewer)) {
                None => needed += usize::from(i == 0),
                Some(other) => {
                    assert!(!held, "{step}: without a record it read, {other:?}, not a stop");
                    assert_eq!(&other, did, "{step}: without an absent record it read");
                }
            }
        }
    }
    needed
}

/// The JSON text with every integer of more than 15 digits outside a
/// string turned into a string, its sign with it, so none passes through
/// an f64: the vectors write amounts past 2^64 as numbers, and some below
/// -2^63, as 7.5's foldWalk's `ZPaidMore`. A '-' that
/// starts no number stays as written.
#[allow(dead_code)]
pub fn exact(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 1024);
    let (mut in_str, mut escaped) = (false, false);
    let chars: Vec<char> = text.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if in_str {
            out.push(c);
            match (escaped, c) {
                (true, _) => escaped = false,
                (false, '\\') => escaped = true,
                (false, '"') => in_str = false,
                _ => {}
            }
            i += 1;
            continue;
        }
        if c == '"' {
            in_str = true;
            out.push(c);
            i += 1;
            continue;
        }
        let negative = c == '-' && chars.get(i + 1).is_some_and(|d| d.is_ascii_digit());
        if c.is_ascii_digit() || negative {
            let start = i;
            if negative {
                i += 1;
            }
            while i < chars.len() && chars[i].is_ascii_digit() {
                i += 1;
            }
            let digits: String = chars[start..i].iter().collect();
            if i < chars.len() && matches!(chars[i], '.' | 'e' | 'E') {
                // A number with a fraction or an exponent, such as section
                // 3's deletionSize hours: no count or
                // amount, so it stays as written, and `int` refuses it.
                out.push_str(&digits);
                while i < chars.len() && matches!(chars[i], '0'..='9' | '.' | 'e' | 'E' | '+' | '-') {
                    out.push(chars[i]);
                    i += 1;
                }
                continue;
            }
            if digits.trim_start_matches('-').len() > 15 {
                out.push('"');
                out.push_str(&digits);
                out.push('"');
            } else {
                out.push_str(&digits);
            }
            continue;
        }
        out.push(c);
        i += 1;
    }
    out
}

/// The transaction `h` and `op` make, as admitted, signed by role 0
/// alone: what step 9's signer resolution takes.
#[allow(dead_code)]
pub fn admitted(h: &chain_tx::header::TxHeader, op: &chain_tx::ops::Op) -> chain_tx::envelope::Admitted {
    let sig = chain_tx::header::SigEntry { role: 0, key_type: h.key_type, sig: vec![], proof: vec![] };
    let tx = chain_tx::envelope::SignedTx {
        network_id: [0; 32],
        header: h.clone(),
        op_type: op.code(),
        op_version: 1,
        body: op.to_value(),
        signatures: vec![sig],
    };
    chain_tx::envelope::Admitted { tx, op: op.clone(), tx_id: [0; 32], size: 0 }
}

/// Step 9's signer check, chain-tx's `resolve`, of principal `p`'s
/// operation `op_type` signed by the wallets `signers`, role 0 first, over
/// what execution reads of the account at `time_ms`: 0, or the refusal's
/// code. `resolve` reads the header and opType alone, so the body is a
/// stand-in.
#[allow(dead_code)]
pub fn signer_code(view: &dyn StateView, p: &[u8; 32], op_type: u16, signers: &[[u8; 20]], time_ms: u64) -> u16 {
    match signer_check(view, p, op_type, signers, time_ms) {
        Ok(()) => 0,
        Err(chain_exec::Fail::Rule(r)) => r.code,
        Err(chain_exec::Fail::Stop(e)) => panic!("{e}"),
    }
}

/// `signer_code`'s check, as step 9 ends it: passed, refused, or the block
/// stopped.
#[allow(dead_code)]
pub fn signer_check(
    view: &dyn StateView,
    p: &[u8; 32],
    op_type: u16,
    signers: &[[u8; 20]],
    time_ms: u64,
) -> Result<(), chain_exec::Fail> {
    use chain_exec::typed::{self, Principal};
    let pr = typed::get::<Principal, _>(view, &chain_state::keys::principal(p)).unwrap();
    let key_id = chain_tx::hash::address_word(&signers[0]);
    let h = chain_tx::header::TxHeader { principal: *p, key_type: 1, key_id, ..Default::default() };
    let mut a = admitted(&h, &chain_tx::ops::Op::IdentityKeep);
    a.tx.op_type = op_type;
    chain_exec::signer::with_account(view, p, &pr, time_ms, |account| {
        chain_tx::envelope::resolve(&a, &signers[1..], account)
    })
    .map(|_| ())
}

/// Step 9's work bound (5.4, chain-tx's) for `op` signed by `secp`
/// secp256k1 signatures for principal `p`, the policy read counted when
/// `p` holds an AccountPolicy in `view`.
#[allow(dead_code)]
pub fn work_bound(
    view: &dyn StateView,
    p: &[u8; 32],
    op: &chain_tx::ops::Op,
    secp: usize,
    params: &chain_exec::Params,
) -> u64 {
    let sig = |role| chain_tx::header::SigEntry { role, key_type: 1, sig: vec![], proof: vec![] };
    let sigs: Vec<_> = (0..secp).map(|i| sig(if i == 0 { 0 } else { 2 })).collect();
    let has_policy = chain_exec::tx::policy_read_bytes(view, p).unwrap().is_some();
    chain_exec::work::admission_bound(op, &sigs, params, has_policy).unwrap()
}

/// An integer `exact`'s text gives as a number or, past 15 digits, as a
/// string.
/// 8.1's fix figures at the launch values (the reference lines
/// 49786-49832, the work rows at lines 49773-49784) under `p`'s rows: the
/// bound, 308,484 candidates and 13,796 admitted address accounts of 16
/// NAMED keys with a lapse pass under way, and a day of 13,796 one-key
/// accounts, each with the group table's distinct listed wallets' leaves;
/// and from rule version 2 on (`seat_order`) one AuthSource an admitted
/// address account for the seat's order at WORK_FIX_SEAT. Returns (bound,
/// one-key day).
#[allow(dead_code)]
pub fn fix_figures(p: &chain_exec::prices::Prices, seat_order: bool) -> (u64, u64) {
    let r1 = chain_tx::rules::Rules::v1([0; 32]);
    let (cands, lim, per) =
        (r1.max_candidates(), u64::from(r1.max_roster_keys), u64::from(r1.max_validator_keys_per_account));
    let chunks = u64::from(chain_exec::consensus::lapse::chunks(&r1));
    let listed = chain_exec::consensus::cap::listed_wallets(&chain_exec::consensus::cap::groups_v1());
    let f = p.fix();
    let seat = if seat_order { f.seat() } else { 0 };
    let account = f.account() + f.key() * per + f.party() + seat;
    let bound =
        f.previous() * lim + f.candidate() * cands + account * lim + p.fix_chunk() * chunks + listed * f.party();
    let day = lim * (f.previous() + f.candidate() + f.account() + f.key() + f.party() + seat) + listed * f.party();
    (bound, day)
}

#[allow(dead_code)]
pub fn int(v: &serde_json::Value) -> u128 {
    match v {
        serde_json::Value::Number(n) => u128::from(n.as_u64().unwrap_or_else(|| panic!("not a whole number: {n}"))),
        serde_json::Value::String(s) => s.parse().unwrap_or_else(|_| panic!("not a decimal: {s}")),
        other => panic!("not an integer: {other}"),
    }
}

/// A node on one fork, as the tests' worlds are: each day's list of
/// `lists`, served under the rosterRoot of that day's Roster record in
/// `view` and under no other root (`RosterStore`). Each root is read once.
#[allow(dead_code)]
pub struct OneFork<'a> {
    lists: &'a dyn chain_exec::consensus::RosterLists,
    view: &'a dyn StateView,
    roots: std::cell::RefCell<std::collections::BTreeMap<u32, Option<[u8; 32]>>>,
}

#[allow(dead_code)]
impl<'a> OneFork<'a> {
    pub fn new(lists: &'a dyn chain_exec::consensus::RosterLists, view: &'a dyn StateView) -> OneFork<'a> {
        OneFork { lists, view, roots: Default::default() }
    }

    fn holds(&self, day: u32, root: &[u8; 32]) -> Result<bool, chain_exec::ExecError> {
        if let Some(r) = self.roots.borrow().get(&day) {
            return Ok(r.as_ref() == Some(root));
        }
        let k = chain_state::keys::roster(day);
        let r = match chain_state::records::exists(self.view, &k)? {
            true => Some(chain_exec::typed::get::<chain_exec::typed::Roster, _>(self.view, &k)?.roster_root),
            false => None,
        };
        self.roots.borrow_mut().insert(day, r);
        Ok(r.as_ref() == Some(root))
    }
}

impl chain_exec::consensus::RosterStore for OneFork<'_> {
    fn len(&self, day: u32, root: &[u8; 32]) -> Result<Option<u32>, chain_exec::ExecError> {
        match self.holds(day, root)? {
            true => self.lists.len(day).map(Some),
            false => Ok(None),
        }
    }

    fn entry(
        &self,
        day: u32,
        root: &[u8; 32],
        i: u32,
    ) -> Result<chain_exec::consensus::RosterEntry, chain_exec::ExecError> {
        match self.holds(day, root)? {
            true => self.lists.entry(day, i),
            false => Err(chain_exec::ExecError::Invariant("no roster list under that root")),
        }
    }
}
