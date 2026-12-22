//! P26 §7.1's transaction netting (D131, uniform since 2026-10-15) beyond
//! the vectors.
//!
//! Properties on random inputs. The histories come from a pre-netting
//! ledger, so they pass §7.1's underflow test; they have consolidations,
//! batches with repeated ids, mints, burns to `ZERO` and `DEAD`, `DEAD`
//! senders, zero amounts, self-transfers and the FirstGM burn hash.
//!
//! - `net_pairs` is the text's pairing: `net(w)` for every address, a sink
//!   included; sources and destinations in ascending address order; the
//!   head rule. Its pairs are a function of `net` alone.
//! - Every token's moving transfers in a transaction are replaced by their
//!   pairs at the position of the first, whatever their number or kind: a
//!   group of one transfer is replayed unchanged, and zero-amount and
//!   self-transfers stay in place.
//! - Steps inside a transaction change no output (§7.1's Property).
//!   Inserting a round trip `X1 -> X2 -> ... -> Xn -> X1` anywhere in a
//!   transaction, through `DEAD` too, reordering a transaction's transfers,
//!   splitting a transfer, routing one through another address, or
//!   replacing a token's transfers by their pairs, one to three times,
//!   leaves every output of `compute_cycle` unchanged, and every stack,
//!   entry by entry and sinks included, at every transaction boundary,
//!   whenever the input still passes the underflow test. A step sent by
//!   `ZERO` is a mint, which §5 counts before netting (vector 40), so the
//!   rewrites add no send from `ZERO`.
//! - At every transaction boundary the stacks hold what the net movements
//!   give: outside the sinks the running sum of `net(w)`, which is the count
//!   before netting; a sink the sum of its positive `net(w)`, as a sink is
//!   credited and never debited (and `ZERO` not in the FirstGM burn
//!   transaction). So per token the total held, sinks included, changes at
//!   each boundary by exactly the copies the sinks issue net, less what
//!   `ZERO` nets in the FirstGM burn transaction.
//!
//! The last tests pin cases: the three inserted steps that changed the
//! result under the first version of the rule (first appearance, sinks not
//! netted against themselves, a trigger condition) now change nothing;
//! §5.2's held-copy test reads the stacks after netting; one timestamp and
//! txHash per transaction (§3.2); and the `2^64` bound on a net movement.
//! The Python reference (`run_vectors.py`, run as a black box on the same
//! inputs written as vectors) gives the same values.

use std::collections::{BTreeMap, BTreeSet};

use tdh_b::consolidation::{clusters, pair_state, ClusterMap, ClusterRules};
use tdh_b::decode::{DelegationEvent, DelegationKind, Transfer};
use tdh_b::primitives::{Address, B256, DEAD};
use tdh_b::tdh::{
    check_transactions, check_underflow, compute_cycle, net_pairs, net_transactions, replay, CycleInput, CycleResult,
    InputInvalid, Movement, RangeLimit, Stacks, TokenKey, TransactionField,
};
use tdh_b::{Registry, U256};

const B: u64 = 26_165_481;
const T: u64 = 1_791_676_799;
const DAY: u64 = 86_400;
const WALLETS: u64 = 6;
const ZERO: Address = Address::ZERO;

/// xorshift64*, deterministic.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Rng {
        Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
    }

    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn percent(&mut self, p: u64) -> bool {
        self.below(100) < p
    }

    /// Uniform in `1..=n`, `n >= 1`.
    fn upto(&mut self, n: u128) -> u128 {
        1 + u128::from(self.below(u64::try_from(n).expect("small")))
    }

    fn pick<X: Copy>(&mut self, xs: &[X]) -> X {
        xs[self.below(xs.len() as u64) as usize]
    }

    fn shuffle<X>(&mut self, xs: &mut [X]) {
        for i in (1..xs.len()).rev() {
            let j = self.below(i as u64 + 1) as usize;
            xs.swap(i, j);
        }
    }
}

/// Wallet `i`, never a sink.
fn wallet(i: u64) -> Address {
    let mut a = [0u8; 20];
    a[0] = 0x40;
    a[19] = i as u8;
    Address(a)
}

fn some_wallet(rng: &mut Rng) -> Address {
    wallet(1 + rng.below(WALLETS))
}

/// A wallet, or now and then a sink.
fn anyone(rng: &mut Rng) -> Address {
    match rng.below(10) {
        0 => ZERO,
        1 => DEAD,
        _ => some_wallet(rng),
    }
}

/// A wallet, or now and then `DEAD`: anyone but `ZERO`, whose sends are mints.
fn not_zero(rng: &mut Rng) -> Address {
    if rng.percent(20) {
        DEAD
    } else {
        some_wallet(rng)
    }
}

fn reg() -> Registry {
    Registry::tdh_v1_4()
}

fn hash_of(block: u64, tx_index: u64) -> B256 {
    let mut h = [0u8; 32];
    h[0] = 0x7a;
    h[16..24].copy_from_slice(&block.to_be_bytes());
    h[24..].copy_from_slice(&tx_index.to_be_bytes());
    h
}

fn moves(x: &Transfer) -> bool {
    x.amount > 0 && x.from != x.to
}

/// Pre-netting counts per `(Meme id, wallet)`, as P26 §7.1's underflow test keeps them.
#[derive(Clone, Default)]
struct Ledger(BTreeMap<(U256, Address), u128>);

impl Ledger {
    fn count(&self, id: U256, w: Address) -> u128 {
        self.0.get(&(id, w)).copied().unwrap_or(0)
    }

    fn can_send(&self, reg: &Registry, id: U256, from: Address, to: Address, amount: u128) -> bool {
        amount == 0 || from == to || reg.is_sink(&from) || self.count(id, from) >= amount
    }

    fn apply(&mut self, reg: &Registry, x: &Transfer) {
        if !moves(x) {
            return;
        }
        let amount = u128::from(x.amount);
        if !reg.is_sink(&x.from) {
            let c = self.0.get_mut(&(x.token_id, x.from)).expect("a holder");
            *c = c.checked_sub(amount).expect("no underflow");
        }
        *self.0.entry((x.token_id, x.to)).or_insert(0) += amount;
    }

    /// A wallet that holds `id`, with its count.
    fn holder(&self, rng: &mut Rng, id: U256) -> Option<(Address, u128)> {
        let held: Vec<(Address, u128)> =
            (1..=WALLETS).map(wallet).map(|w| (w, self.count(id, w))).filter(|(_, c)| *c > 0).collect();
        (!held.is_empty()).then(|| rng.pick(&held))
    }
}

/// One transaction: the transfers of one `(block, txIndex)`.
#[derive(Clone, Debug)]
struct Tx {
    block: u64,
    tx_index: u64,
    timestamp: u64,
    tx_hash: B256,
    transfers: Vec<Transfer>,
}

impl Tx {
    fn new(block: u64, tx_index: u64, timestamp: u64, tx_hash: B256) -> Tx {
        Tx { block, tx_index, timestamp, tx_hash, transfers: Vec::new() }
    }

    /// `logIndex` is block-wide and counts the block's logs in transaction
    /// order (P26 §3.1), so each transaction's logs start at
    /// `1,000 * txIndex`: transactions of one block never share a
    /// `(block, logIndex)`, and `txIndex` never falls as `logIndex` rises.
    fn first_log_index(&self) -> u64 {
        1_000 * self.tx_index
    }

    fn transfer(&self, log_index: u64, batch_pos: u64, id: U256, from: Address, to: Address, amount: u128) -> Transfer {
        Transfer {
            block: self.block,
            tx_index: self.tx_index,
            log_index,
            batch_pos,
            timestamp: self.timestamp,
            tx_hash: self.tx_hash,
            contract: reg().memes,
            token_id: id,
            from,
            to,
            amount: u64::try_from(amount).expect("below 2^64"),
        }
    }
}

/// Appends transfers to one transaction while the underflow test before
/// netting allows them.
struct Builder<'a> {
    reg: &'a Registry,
    ledger: &'a mut Ledger,
    minted: &'a mut BTreeSet<U256>,
    tx: Tx,
    next_log: u64,
}

impl Builder<'_> {
    fn push(&mut self, rng: &mut Rng, id: U256, from: Address, to: Address, amount: u128) -> bool {
        if !self.ledger.can_send(self.reg, id, from, to, amount) {
            return false;
        }
        // a copy of a Meme with E = 0 makes the input invalid, so DEAD only
        // sends a Meme that has a positive mint
        if from == DEAD && amount > 0 && !self.minted.contains(&id) {
            return false;
        }
        let (log, batch) = match self.tx.transfers.last() {
            // another element of the same TransferBatch log, its id possibly repeated
            Some(p) if p.from == from && p.to == to && rng.percent(30) => (p.log_index, p.batch_pos + 1),
            _ => {
                self.next_log += 2;
                (self.next_log - 2, 0)
            }
        };
        let x = self.tx.transfer(log, batch, id, from, to, amount);
        self.ledger.apply(self.reg, &x);
        if from == ZERO && amount > 0 {
            self.minted.insert(id);
        }
        self.tx.transfers.push(x);
        true
    }
}

/// One to three movement patterns of random Memes.
fn random_tx(rng: &mut Rng, b: &mut Builder) {
    for _ in 0..1 + rng.below(3) {
        let id = U256::from_u64(1 + rng.below(3));
        let holder = b.ledger.holder(rng, id);
        match rng.below(9) {
            // a plain send, to a sink now and then
            0 => {
                if let Some((a, c)) = holder {
                    let (to, k) = (anyone(rng), rng.upto(c));
                    b.push(rng, id, a, to, k);
                }
            }
            // a pass-through A -> W -> C, W sometimes DEAD
            1 => {
                if let Some((a, c)) = holder {
                    let w = if rng.percent(15) { DEAD } else { some_wallet(rng) };
                    let k = rng.upto(c);
                    if b.push(rng, id, a, w, k) {
                        let to = anyone(rng);
                        b.push(rng, id, w, to, k);
                    }
                }
            }
            // out and back, the rest sold on
            2 => {
                if let Some((a, c)) = holder {
                    let (w, k) = (some_wallet(rng), rng.upto(c));
                    if b.push(rng, id, a, w, k) {
                        let back = rng.upto(k);
                        b.push(rng, id, w, a, back);
                        if back < k {
                            let to = anyone(rng);
                            b.push(rng, id, w, to, k - back);
                        }
                    }
                }
            }
            // a mint forwarded together with older copies
            3 => {
                let (r, k) = (some_wallet(rng), rng.upto(3));
                b.push(rng, id, ZERO, r, k);
                let c = b.ledger.count(id, r);
                if c > 0 {
                    let (to, k) = (anyone(rng), rng.upto(c));
                    b.push(rng, id, r, to, k);
                }
            }
            // a mint burned in the same transaction
            4 => {
                let (a, k) = (some_wallet(rng), rng.upto(3));
                if b.push(rng, id, ZERO, a, k) {
                    let sink = if rng.percent(50) { ZERO } else { DEAD };
                    let burned = rng.upto(k);
                    b.push(rng, id, a, sink, burned);
                }
            }
            // DEAD sends: fresh copies from a credit-only account
            5 => {
                let (to, k) = (some_wallet(rng), rng.upto(2));
                b.push(rng, id, DEAD, to, k);
            }
            // kept transfers: a zero amount and a self-transfer
            6 => {
                let (x, y) = (anyone(rng), anyone(rng));
                b.push(rng, id, x, y, 0);
                if let Some((a, c)) = holder {
                    let k = rng.upto(c);
                    b.push(rng, id, a, a, k);
                }
            }
            // two sellers through one marketplace to two buyers
            7 => {
                let w = some_wallet(rng);
                let mut got = 0;
                for _ in 0..2 {
                    if let Some((a, c)) = b.ledger.holder(rng, id).filter(|(a, _)| *a != w) {
                        let k = rng.upto(c);
                        if b.push(rng, id, a, w, k) {
                            got += k;
                        }
                    }
                }
                if got > 0 {
                    let (first, to) = (rng.upto(got), anyone(rng));
                    b.push(rng, id, w, to, first);
                    if first < got {
                        let to = anyone(rng);
                        b.push(rng, id, w, to, got - first);
                    }
                }
            }
            // a chain A -> W1 -> W2 -> C
            _ => {
                if let Some((a, c)) = holder {
                    let (w1, w2, k) = (some_wallet(rng), some_wallet(rng), rng.upto(c));
                    if b.push(rng, id, a, w1, k) && b.push(rng, id, w1, w2, k) {
                        let to = anyone(rng);
                        b.push(rng, id, w2, to, k);
                    }
                }
            }
        }
    }
}

#[derive(Clone, Debug)]
struct History {
    /// In canonical order, each `(block, txIndex)` once.
    txs: Vec<Tx>,
    events: Vec<DelegationEvent>,
}

impl History {
    fn transfers(&self) -> Vec<Transfer> {
        self.txs.iter().flat_map(|t| t.transfers.iter().cloned()).collect()
    }

    fn run(&self) -> Result<CycleResult, InputInvalid> {
        let input = CycleInput {
            cutoff_block: B,
            cutoff_timestamp: T,
            transfers: self.transfers(),
            delegation_events: self.events.clone(),
            ..CycleInput::default()
        };
        compute_cycle(&input, &reg())
    }

    /// Whether the transfers pass §7.1's underflow test before netting.
    fn passes_underflow(&self) -> bool {
        let transfers = self.transfers();
        check_underflow(&sorted(&transfers), &reg()).is_ok()
    }

    /// The pre-netting ledger before transaction `i`.
    fn ledger_before(&self, i: usize) -> Ledger {
        let reg = reg();
        let mut l = Ledger::default();
        for x in self.txs[..i].iter().flat_map(|t| &t.transfers) {
            l.apply(&reg, x);
        }
        l
    }

    fn cluster_map(&self) -> ClusterMap {
        let reg = reg();
        let mut kept: Vec<&DelegationEvent> = self.events.iter().filter(|e| e.is_kept(&reg)).collect();
        kept.sort_by_key(|e| e.position());
        ClusterMap::new(clusters(&pair_state(kept), ClusterRules::of(&reg)))
    }

    /// The stacks after each transaction: the replay of the netted movements
    /// up to that transaction's boundary.
    fn boundary_stacks(&self) -> Vec<Stacks> {
        let reg = reg();
        let transfers = self.transfers();
        let movements = net_transactions(&sorted(&transfers)).expect("in range");
        let map = self.cluster_map();
        self.txs
            .iter()
            .map(|tx| {
                let end = movements.partition_point(|m| (m.position.0, m.position.1) <= (tx.block, tx.tx_index));
                replay(&movements[..end], &map, &reg).expect("no underflow after the test before netting")
            })
            .collect()
    }
}

/// A random history: confirmed pairs, first mints, then mixed transactions,
/// several of them sharing a block.
fn history(rng: &mut Rng) -> History {
    let reg = reg();
    let mut events = Vec::new();
    for i in 0..rng.below(4) {
        let (a, b) = (some_wallet(rng), some_wallet(rng));
        if a != b {
            for (k, (w1, w2)) in [(a, b), (b, a)].into_iter().enumerate() {
                events.push(DelegationEvent {
                    block: 1_500 + i,
                    tx_index: k as u64,
                    log_index: k as u64,
                    kind: DelegationKind::Register,
                    w1,
                    w2,
                    collection: reg.memes,
                    use_case: reg.consolidation_use_case,
                    timestamp: None,
                });
            }
        }
    }
    let mut ledger = Ledger::default();
    let mut minted = BTreeSet::new();
    let mut txs = Vec::new();
    for i in 0..3 + rng.below(5) {
        let block = 1_000 + i;
        let tx = Tx::new(block, 0, T - (400 - i) * DAY, hash_of(block, 0));
        let mut b = Builder { reg: &reg, ledger: &mut ledger, minted: &mut minted, tx, next_log: 0 };
        let (id, to, k) = (U256::from_u64(1 + rng.below(3)), some_wallet(rng), rng.upto(4));
        b.push(rng, id, ZERO, to, k);
        txs.push(b.tx);
    }
    let (mut block, mut tx_index) = (2_000, 0);
    for _ in 0..5 + rng.below(30) {
        if rng.percent(60) {
            block += 10;
            tx_index = 0;
        } else {
            tx_index += 10;
        }
        let timestamp = T - 300 * DAY + (block - 2_000) / 10 * 5 * DAY + block % 7;
        let tx_hash = if rng.percent(4) { reg.firstgm_burn_tx } else { hash_of(block, tx_index) };
        let tx = Tx::new(block, tx_index, timestamp, tx_hash);
        let next_log = tx.first_log_index();
        let mut b = Builder { reg: &reg, ledger: &mut ledger, minted: &mut minted, tx, next_log };
        random_tx(rng, &mut b);
        if !b.tx.transfers.is_empty() {
            txs.push(b.tx);
        }
    }
    History { txs, events }
}

fn sorted(transfers: &[Transfer]) -> Vec<&Transfer> {
    let mut v: Vec<&Transfer> = transfers.iter().collect();
    v.sort_by_key(|x| x.key());
    v
}

/// `(block, txIndex, contract, tokenId)` to the movements of that group, in order.
fn groups(movements: &[Movement]) -> BTreeMap<(u64, u64, TokenKey), Vec<Movement>> {
    let mut g: BTreeMap<(u64, u64, TokenKey), Vec<Movement>> = BTreeMap::new();
    for m in movements {
        g.entry((m.position.0, m.position.1, (m.contract, m.token_id))).or_default().push(m.clone());
    }
    g
}

// ---- the pairing of the text ----

/// `net(w)` of every address over `m`, sinks included; zeros dropped.
fn net_of(m: &[&Transfer]) -> BTreeMap<Address, i128> {
    let mut net: BTreeMap<Address, i128> = BTreeMap::new();
    for x in m {
        *net.entry(x.from).or_insert(0) -= i128::from(x.amount);
        *net.entry(x.to).or_insert(0) += i128::from(x.amount);
    }
    net.retain(|_, n| *n != 0);
    net
}

/// The pairs move exactly `net(w)` for every address, sinks included, with
/// sources and destinations in ascending address order under the head rule:
/// both coordinates ascend and no pair repeats. That is the one plan with
/// these sums whose pairs form such a chain, so it pins the pairing.
#[test]
fn net_pairs_follow_the_text() {
    let pool: Vec<Address> = (1..=4).map(wallet).chain([ZERO, DEAD]).collect();
    let mut rng = Rng::new(0x9a17);
    let tx = Tx::new(3_000, 0, T - DAY, hash_of(3_000, 0));
    let (mut with_sinks, mut several) = (0, 0);
    for _ in 0..5_000 {
        let mut m: Vec<Transfer> = (0..1 + rng.below(8))
            .map(|j| {
                let amount = if rng.percent(10) { 0 } else { rng.upto(4) };
                tx.transfer(j, 0, U256::ONE, rng.pick(&pool), rng.pick(&pool), amount)
            })
            .collect();
        let refs: Vec<&Transfer> = m.iter().collect();
        let pairs = net_pairs(&refs).expect("in range");
        let mut moved: BTreeMap<Address, i128> = BTreeMap::new();
        for &(from, to, k) in &pairs {
            assert!(k > 0 && from != to, "{pairs:?}");
            *moved.entry(from).or_insert(0) -= i128::from(k);
            *moved.entry(to).or_insert(0) += i128::from(k);
        }
        let net = net_of(&refs);
        assert_eq!(moved, net, "{m:?}");
        for w in pairs.windows(2) {
            let ((f0, t0, _), (f1, t1, _)) = (w[0], w[1]);
            assert!(f0 <= f1 && t0 <= t1 && (f0, t0) != (f1, t1), "{pairs:?}");
        }
        with_sinks += usize::from(net.keys().any(|a| *a == ZERO || *a == DEAD));
        several += usize::from(pairs.len() > 1);
        // a function of net alone: any order of the steps, or a round trip
        // added among them, gives the same pairs
        rng.shuffle(&mut m);
        let (x, w, k) = (rng.pick(&pool), rng.pick(&pool), rng.upto(3));
        let at = rng.below(m.len() as u64 + 1) as usize;
        m.insert(at, tx.transfer(0, 0, U256::ONE, x, w, k));
        let back = at + 1 + rng.below((m.len() - at) as u64) as usize;
        m.insert(back, tx.transfer(0, 0, U256::ONE, w, x, k));
        let refs: Vec<&Transfer> = m.iter().collect();
        assert_eq!(net_pairs(&refs), Ok(pairs), "{m:?}");
    }
    assert!(with_sinks > 1_000 && several > 1_000, "{with_sinks} with sinks, {several} with several pairs");
}

/// Vector 38's group, logged out of address order: sources a1 (2), c3 (3);
/// destinations b2 (4), d4 (1). And vector 40's mint burned to `ZERO` in one
/// transaction: `ZERO` nets to zero, so there is no pair.
#[test]
fn pairs_follow_address_order() {
    let (s1, d2, s2, d1, w) = (addr(0xa1), addr(0xb2), addr(0xc3), addr(0xd4), addr(0xee));
    let tx = Tx::new(2_000, 2, T - 10 * DAY, hash_of(2_000, 2));
    let id = U256::ONE;
    let m = [
        tx.transfer(0, 0, id, s1, w, 2),
        tx.transfer(1, 0, id, s2, w, 3),
        tx.transfer(2, 0, id, w, d1, 1),
        tx.transfer(3, 0, id, w, d2, 4),
    ];
    let refs: Vec<&Transfer> = m.iter().collect();
    assert_eq!(net_pairs(&refs), Ok(vec![(s1, d2, 2), (s2, d2, 2), (s2, d1, 1)]));
    let a = addr(0xa1);
    let m = [tx.transfer(0, 0, id, ZERO, a, 1), tx.transfer(1, 0, id, a, ZERO, 1)];
    let refs: Vec<&Transfer> = m.iter().collect();
    assert_eq!(net_pairs(&refs), Ok(vec![]));
    assert_eq!(net_transactions(&refs), Ok(vec![]));
}

/// Random transactions with no history: netting reads one transaction at a
/// time and needs none.
fn random_transactions(rng: &mut Rng, pool: &[Address]) -> Vec<Transfer> {
    let mut out = Vec::new();
    for t in 0..1 + rng.below(6) {
        let block = 3_000 + t / 2;
        let tx = Tx::new(block, t % 2, T - 50 * DAY + block, hash_of(block, t % 2));
        let mut log = 0;
        for _ in 0..1 + rng.below(8) {
            let id = U256::from_u64(1 + rng.below(2));
            let (from, to) = (rng.pick(pool), rng.pick(pool));
            let amount = if rng.percent(15) { 0 } else { rng.upto(3) };
            let batch = if rng.percent(20) && log > 0 { 1 } else { 0 };
            if batch == 0 {
                log += 1;
            }
            out.push(tx.transfer(log, batch, id, from, to, amount));
        }
    }
    out.sort_by_key(|x| x.key());
    out.dedup_by_key(|x| x.key());
    out
}

/// Per transaction and token, the moving transfers are replaced by
/// `net_pairs` of them, with the transaction's timestamp and txHash, at the
/// first one's position, whether there is one or many and whoever they
/// involve; a single moving transfer comes out as it went in. Zero-amount
/// and self-transfers stay in place.
#[test]
fn every_group_is_replaced_by_its_pairs() {
    let pool: Vec<Address> = (1..=4).map(wallet).chain([ZERO, DEAD]).collect();
    let mut rng = Rng::new(0x9a1e);
    let (mut single, mut many, mut sinks) = (0, 0, 0);
    for _ in 0..3_000 {
        let transfers = random_transactions(&mut rng, &pool);
        let refs = sorted(&transfers);
        let plain: Vec<Movement> = refs.iter().map(|x| Movement::from(*x)).collect();
        let out = groups(&net_transactions(&refs).expect("in range"));
        for (key, before) in groups(&plain) {
            let after = out.get(&key).cloned().unwrap_or_default();
            let group: Vec<&Transfer> =
                refs.iter().copied().filter(|x| (x.block, x.tx_index, (x.contract, x.token_id)) == key).collect();
            let m: Vec<&Transfer> = group.iter().copied().filter(|x| moves(x)).collect();
            let kept_before: Vec<Movement> = group.iter().copied().filter(|x| !moves(x)).map(Movement::from).collect();
            let Some(first) = m.first().map(|x| Movement::from(*x)) else {
                assert_eq!(after, before, "group {key:?} moves nothing");
                continue;
            };
            let (pairs, kept): (Vec<Movement>, Vec<Movement>) =
                after.into_iter().partition(|p| p.position == first.position);
            assert_eq!(kept, kept_before, "kept transfers stay in place");
            let want: Vec<Movement> = net_pairs(&m)
                .expect("in range")
                .into_iter()
                .map(|(from, to, amount)| Movement { from, to, amount, ..first.clone() })
                .collect();
            assert_eq!(pairs, want, "group {key:?}");
            if m.len() == 1 {
                assert_eq!(pairs, vec![first], "one transfer");
                single += 1;
            } else {
                many += 1;
            }
            sinks += usize::from(m.iter().any(|x| [ZERO, DEAD].contains(&x.from) || [ZERO, DEAD].contains(&x.to)));
        }
    }
    assert!(single > 1_000 && many > 1_000 && sinks > 1_000, "{single} single, {many} many, {sinks} with sinks");
}

// ---- steps inside a transaction change no output ----

/// A rewriting of one transaction's steps that keeps every address's net
/// movement of every token, and adds no send from `ZERO`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Rewrite {
    /// A round trip `X1 -> X2 -> ... -> Xn -> X1` of `k` copies, `n` in
    /// 2..=4, through `DEAD` too, its legs in order at random positions.
    RoundTrip,
    /// The transaction's transfers in a random order.
    Reorder,
    /// A moving transfer split in two.
    Split,
    /// A moving transfer `A -> C` routed through `W`: `A -> W`, `W -> C`.
    PassThrough,
    /// One token's moving transfers replaced by their pairs at the first;
    /// not when `ZERO` both sends and receives that token there, since the
    /// pairs would mint less.
    Pairs,
}

const REWRITES: [Rewrite; 5] =
    [Rewrite::RoundTrip, Rewrite::Reorder, Rewrite::Split, Rewrite::PassThrough, Rewrite::Pairs];

/// Assign log indexes from the transaction's first position. A step may
/// share the previous batch only if both steps have the same sender,
/// recipient and contract. Every transfer in this test is a Meme.
fn rekey(rng: &mut Rng, tx: &mut Tx) {
    let (mut log, mut batch) = (tx.first_log_index(), 0);
    let mut previous: Option<(Address, Address)> = None;
    for (j, x) in tx.transfers.iter_mut().enumerate() {
        let further = j > 0 && rng.percent(25);
        if further && previous == Some((x.from, x.to)) {
            batch += 1;
        } else if j > 0 {
            (log, batch) = (log + 1, 0);
        }
        previous = Some((x.from, x.to));
        (x.log_index, x.batch_pos) = (log, batch);
    }
}

/// `X1 -> X2 -> ... -> Xn -> X1`: `n` addresses, no `ZERO`, neighbours
/// distinct, cyclically.
fn cycle_from(rng: &mut Rng, x1: Address) -> Vec<Address> {
    let n = 2 + rng.below(3) as usize;
    let mut c = vec![x1];
    while c.len() < n {
        let next = not_zero(rng);
        let last = c.len() + 1 == n;
        if next != c[c.len() - 1] && !(last && next == x1) {
            c.push(next);
        }
    }
    c
}

/// `h` with `rewrite` applied to transaction `i`, or `None` where it does not apply.
fn rewritten(h: &History, rng: &mut Rng, i: usize, rewrite: Rewrite) -> Option<History> {
    let mut out = h.clone();
    let tx = &mut out.txs[i];
    let moving: Vec<usize> = (0..tx.transfers.len()).filter(|&j| moves(&tx.transfers[j])).collect();
    match rewrite {
        Rewrite::RoundTrip => {
            let id = if moving.is_empty() || rng.percent(30) {
                U256::from_u64(1 + rng.below(3))
            } else {
                tx.transfers[rng.pick(&moving)].token_id
            };
            let present: Vec<Address> =
                tx.transfers.iter().flat_map(|x| [x.from, x.to]).filter(|a| *a != ZERO).collect();
            let (x1, k) = match rng.below(5) {
                0 => (DEAD, rng.upto(3)),
                1 | 2 => {
                    let (a, c) = h.ledger_before(i).holder(rng, id)?;
                    (a, rng.upto(c))
                }
                _ if !present.is_empty() => (rng.pick(&present), rng.upto(3)),
                _ => return None,
            };
            let c = cycle_from(rng, x1);
            let legs: Vec<Transfer> =
                (0..c.len()).map(|j| tx.transfer(0, 0, id, c[j], c[(j + 1) % c.len()], k)).collect();
            let mut at: Vec<usize> =
                (0..legs.len()).map(|_| rng.below(tx.transfers.len() as u64 + 1) as usize).collect();
            at.sort_unstable();
            // from the last leg back, so each lands before the legs after it
            for (leg, p) in legs.into_iter().zip(at).rev() {
                tx.transfers.insert(p, leg);
            }
        }
        Rewrite::Reorder => {
            if tx.transfers.len() < 2 {
                return None;
            }
            rng.shuffle(&mut tx.transfers);
        }
        Rewrite::Split => {
            let splittable: Vec<usize> = moving.into_iter().filter(|&j| tx.transfers[j].amount >= 2).collect();
            if splittable.is_empty() {
                return None;
            }
            let j = rng.pick(&splittable);
            let mut rest = tx.transfers[j].clone();
            let k = u64::try_from(rng.upto(u128::from(rest.amount - 1))).expect("small");
            tx.transfers[j].amount = k;
            rest.amount -= k;
            tx.transfers.insert(j + 1, rest);
        }
        Rewrite::PassThrough => {
            if moving.is_empty() {
                return None;
            }
            let j = rng.pick(&moving);
            let w = not_zero(rng);
            let mut on = tx.transfers[j].clone();
            if w == on.from || w == on.to {
                return None;
            }
            tx.transfers[j].to = w;
            on.from = w;
            tx.transfers.insert(j + 1, on);
        }
        Rewrite::Pairs => {
            if moving.is_empty() {
                return None;
            }
            let first = tx.transfers[rng.pick(&moving)].clone();
            let token = (first.contract, first.token_id);
            let in_group = |x: &Transfer| moves(x) && (x.contract, x.token_id) == token;
            let m: Vec<&Transfer> = tx.transfers.iter().filter(|x| in_group(x)).collect();
            if m.iter().any(|x| x.from == ZERO) && m.iter().any(|x| x.to == ZERO) {
                return None;
            }
            let pairs = net_pairs(&m).expect("in range");
            let at = tx.transfers.iter().position(in_group).expect("the group's first");
            let mut steps = Vec::with_capacity(tx.transfers.len());
            for (j, x) in tx.transfers.iter().enumerate() {
                if j == at {
                    steps.extend(pairs.iter().map(|&(from, to, amount)| Transfer {
                        from,
                        to,
                        amount,
                        ..first.clone()
                    }));
                } else if !in_group(x) {
                    steps.push(x.clone());
                }
            }
            tx.transfers = steps;
        }
    }
    rekey(rng, tx);
    Some(out)
}

/// One to three rewrites, of one transaction or several, change neither the
/// result of `compute_cycle` nor any stack at any transaction boundary,
/// sinks included, so neither the total held at a boundary. A rewrite whose
/// input fails the underflow test before netting is counted and dropped.
#[test]
fn steps_inside_a_transaction_change_no_output() {
    let mut rng = Rng::new(0x0bac);
    let (mut tried, mut refused) = (BTreeMap::new(), 0);
    for n in 0..1_000 {
        let h = history(&mut rng);
        let base = h.run().unwrap_or_else(|e| panic!("history {n} is valid: {e}"));
        let base_stacks = h.boundary_stacks();
        for _ in 0..5 {
            let mut with = h.clone();
            let mut applied = Vec::new();
            for _ in 0..1 + rng.below(3) {
                let i = rng.below(with.txs.len() as u64) as usize;
                let r = rng.pick(&REWRITES);
                match rewritten(&with, &mut rng, i, r) {
                    Some(next) if next.passes_underflow() => {
                        with = next;
                        applied.push(r);
                    }
                    Some(_) => refused += 1,
                    None => {}
                }
            }
            if applied.is_empty() {
                continue;
            }
            let got = with.run().unwrap_or_else(|e| panic!("history {n} with {applied:?}: {e}"));
            assert_eq!(got, base, "history {n}: {applied:?} changed the result");
            assert_eq!(with.boundary_stacks(), base_stacks, "history {n}: {applied:?} changed a stack");
            for r in applied {
                *tried.entry(r).or_insert(0) += 1;
            }
        }
    }
    println!("rewrites applied: {tried:?}; refused by the underflow test: {refused}");
    assert!(REWRITES.iter().all(|r| tried.get(r).is_some_and(|&t| t > 500)), "{tried:?}, {refused} refused");
}

// ---- the stacks hold the net movements at every boundary ----

#[test]
fn stacks_hold_the_net_movements_at_every_boundary() {
    let reg = reg();
    let mut rng = Rng::new(0x5a1d);
    let (mut boundaries, mut sink_sends, mut uncredited) = (0, 0, 0);
    for _ in 0..400 {
        let h = history(&mut rng);
        let stacks = h.boundary_stacks();
        let mut want: BTreeMap<(TokenKey, Address), u128> = BTreeMap::new();
        let mut before = Ledger::default();
        let mut total: BTreeMap<TokenKey, u128> = BTreeMap::new();
        for (tx, s) in h.txs.iter().zip(&stacks) {
            let mut issued: BTreeMap<TokenKey, i128> = BTreeMap::new();
            let ids: BTreeSet<U256> = tx.transfers.iter().map(|x| x.token_id).collect();
            for id in ids {
                let token = (reg.memes, id);
                let m: Vec<&Transfer> = tx.transfers.iter().filter(|x| x.token_id == id).collect();
                for (w, n) in net_of(&m) {
                    let credit = if !reg.is_sink(&w) {
                        n
                    } else if n < 0 {
                        // a source: credit-only, never debited
                        *issued.entry(token).or_insert(0) -= n;
                        sink_sends += 1;
                        0
                    } else if w == ZERO && tx.tx_hash == reg.firstgm_burn_tx {
                        *issued.entry(token).or_insert(0) -= n;
                        uncredited += 1;
                        0
                    } else {
                        n
                    };
                    let e = want.entry((token, w)).or_insert(0);
                    *e = u128::try_from(i128::try_from(*e).unwrap() + credit).expect("no negative count");
                }
            }
            for x in &tx.transfers {
                before.apply(&reg, x);
            }
            let keys: BTreeSet<&(TokenKey, Address)> = s.keys().chain(want.keys()).collect();
            let mut held: BTreeMap<TokenKey, u128> = BTreeMap::new();
            for key in keys {
                let ((token, w), got) = (key, s.get(key).map_or(0, |st| st.len()));
                assert_eq!(got, want.get(key).copied().unwrap_or(0), "{w}, {token:?}, after {}", tx.block);
                if !reg.is_sink(w) {
                    assert_eq!(got, before.count(token.1, *w), "{w}: the count before netting");
                }
                *held.entry(*token).or_insert(0) += got;
            }
            // per token, sinks included, the total held changes by what the
            // sinks issue net, less what ZERO nets in the FirstGM burn transaction
            for (token, now) in &held {
                let prev = total.get(token).copied().unwrap_or(0);
                let change = issued.get(token).copied().unwrap_or(0);
                assert_eq!(i128::try_from(*now).unwrap() - i128::try_from(prev).unwrap(), change, "{token:?}");
            }
            total = held;
            boundaries += 1;
        }
    }
    assert!(boundaries > 5_000 && sink_sends > 1_000 && uncredited > 0, "{boundaries}, {sink_sends}, {uncredited}");
}

// ---- pinned cases ----

fn addr(b: u8) -> Address {
    let mut a = [0u8; 20];
    a[19] = b;
    Address(a)
}

/// A Memes #1 transfer in transaction 0 of `block`, `days` days before `T`.
fn meme1(block: u64, log: u64, days: u64, from: Address, to: Address, amount: u64) -> Transfer {
    Transfer {
        block,
        tx_index: 0,
        log_index: log,
        batch_pos: 0,
        timestamp: T - days * DAY,
        tx_hash: hash_of(block, 0),
        contract: reg().memes,
        token_id: U256::ONE,
        from,
        to,
        amount,
    }
}

fn confirmed(a: Address, b: Address) -> Vec<DelegationEvent> {
    let reg = reg();
    [(a, b), (b, a)]
        .into_iter()
        .enumerate()
        .map(|(i, (w1, w2))| DelegationEvent {
            block: 1_100 + i as u64,
            tx_index: 0,
            log_index: 0,
            kind: DelegationKind::Register,
            w1,
            w2,
            collection: reg.memes,
            use_case: reg.consolidation_use_case,
            timestamp: None,
        })
        .collect()
}

fn run(transfers: &[Transfer], events: &[DelegationEvent]) -> Result<CycleResult, InputInvalid> {
    let input = CycleInput {
        cutoff_block: B,
        cutoff_timestamp: T,
        transfers: transfers.to_vec(),
        delegation_events: events.to_vec(),
        ..CycleInput::default()
    };
    compute_cycle(&input, &reg())
}

/// `(balance, raw)` of the identity with these wallets; `(0, 0)` without a record.
fn identity(transfers: &[Transfer], events: &[DelegationEvent], wallets: &[Address]) -> (u128, u128) {
    let res = run(transfers, events).expect("a result");
    let mut key = wallets.to_vec();
    key.sort();
    res.identities.get(&key).map_or((0, 0), |r| (r.balance, r.raw))
}

/// {A, C} consolidated. A -> C, B -> C, A -> D in one transaction: sources
/// A (2), B (1), destinations C (2), D (1), so (A, C, 2) carries both of
/// A's copies and (B, D, 1) is fresh. Under the first rule nobody both sent
/// and received, so the steps were replayed in log order ({A, C} raw 210),
/// and a round trip X -> W -> X in the same transaction made the group
/// netted (raw 500). Now both give 500.
#[test]
fn a_round_trip_beside_a_group_changes_nothing() {
    let (a, b, c, d, x, w) = (addr(0xa1), addr(0xb2), addr(0xc3), addr(0xd4), addr(0xe5), addr(0xf6));
    let base = vec![
        meme1(1001, 0, 300, ZERO, a, 1),
        meme1(1002, 0, 200, ZERO, a, 1),
        meme1(1003, 0, 100, ZERO, b, 1),
        meme1(1004, 0, 50, ZERO, x, 1),
        meme1(2000, 0, 10, a, c, 1),
        meme1(2000, 1, 10, b, c, 1),
        meme1(2000, 2, 10, a, d, 1),
    ];
    let mut round_trip = base.clone();
    round_trip.extend([meme1(2000, 3, 10, x, w, 1), meme1(2000, 4, 10, w, x, 1)]);
    let ev = confirmed(a, c);
    assert_eq!(run(&round_trip, &ev), run(&base, &ev));
    assert_eq!(identity(&base, &ev, &[a, c]), (2, 500));
    assert_eq!(identity(&base, &ev, &[d]), (1, 10));
    assert_eq!(identity(&base, &ev, &[x]), (1, 50));
    assert_eq!(identity(&base, &ev, &[w]), (0, 0));
}

/// {A, C} consolidated. B -> W, A -> W, W -> C, W -> D: sources A, B and
/// destinations C, D in address order, so (A, C, 1) carries A's T-300d copy
/// and (B, D, 1) is fresh. Under the first rule B, the first sender, was
/// the first source ({A, C} raw 10), and a round trip A -> X -> A before
/// the sale made A first (raw 300). Now both give 300.
#[test]
fn a_round_trip_before_a_sale_changes_nothing() {
    let (a, b, c, d, x, w) = (addr(0xa1), addr(0xb2), addr(0xc3), addr(0xd4), addr(0xe5), addr(0xf6));
    let base = vec![
        meme1(1001, 0, 300, ZERO, a, 1),
        meme1(1002, 0, 100, ZERO, b, 1),
        meme1(2000, 2, 10, b, w, 1),
        meme1(2000, 3, 10, a, w, 1),
        meme1(2000, 4, 10, w, c, 1),
        meme1(2000, 5, 10, w, d, 1),
    ];
    let mut round_trip = base.clone();
    round_trip.extend([meme1(2000, 0, 10, a, x, 1), meme1(2000, 1, 10, x, a, 1)]);
    let ev = confirmed(a, c);
    assert_eq!(run(&round_trip, &ev), run(&base, &ev));
    assert_eq!(identity(&base, &ev, &[a, c]), (1, 300));
    assert_eq!(identity(&base, &ev, &[d]), (1, 10));
}

/// {A, B} consolidated. DEAD -> V, A -> V 2, V -> B 2, V -> DEAD: DEAD
/// nets to zero like any other address, so the one pair (A, B, 2) carries
/// both of A's T-300d copies and DEAD holds nothing. Under the first rule
/// DEAD's send and receipt were not netted ({A, B} raw 310, DEAD 1 copy),
/// and a round trip X -> DEAD -> X shifted the pairing (raw 20, DEAD 2
/// copies). Now both give raw 600 and no DEAD record.
#[test]
fn a_round_trip_through_a_sink_changes_nothing() {
    let (a, b, x, v) = (addr(0xa1), addr(0xb2), addr(0xe5), addr(0xf6));
    let base = vec![
        meme1(1001, 0, 300, ZERO, a, 2),
        meme1(1002, 0, 50, ZERO, x, 1),
        meme1(2000, 0, 10, DEAD, v, 1),
        meme1(2000, 1, 10, a, v, 2),
        meme1(2000, 2, 10, v, b, 2),
        meme1(2000, 3, 10, v, DEAD, 1),
    ];
    let mut round_trip = base.clone();
    round_trip.extend([meme1(2000, 4, 10, x, DEAD, 1), meme1(2000, 5, 10, DEAD, x, 1)]);
    let ev = confirmed(a, b);
    assert_eq!(run(&round_trip, &ev), run(&base, &ev));
    assert_eq!(identity(&base, &ev, &[a, b]), (2, 600));
    assert_eq!(identity(&base, &ev, &[DEAD]), (0, 0));
    assert_eq!(identity(&base, &ev, &[x]), (1, 50));
}

/// P26 §5.2's held-copy test reads the stacks, which §7.1 builds after
/// netting. Meme 2 has E = 0 (a zero-amount creation mint only). DEAD sends a
/// copy to A, who returns it in the same transaction: DEAD and A net to
/// zero, no stack holds a copy and the cycle has a result. In two
/// transactions DEAD is credited with the copy and the input is invalid.
#[test]
fn a_zero_edition_copy_out_and_back_to_dead_is_not_held() {
    let (a, b) = (addr(0xa1), addr(0xb2));
    let meme2 = |block, log, days, from, to, amount| Transfer {
        token_id: U256::from_u64(2),
        ..meme1(block, log, days, from, to, amount)
    };
    let mut transfers =
        vec![meme1(1001, 0, 100, ZERO, b, 1), meme2(1002, 0, 50, ZERO, a, 0), meme2(2000, 0, 10, DEAD, a, 1)];
    let mut back = meme2(2000, 1, 10, a, DEAD, 1);
    transfers.push(back.clone());
    let res = run(&transfers, &[]).expect("no stack holds the copy");
    assert_eq!(res.editions[&U256::from_u64(2)], 0);
    assert_eq!(res.identities.len(), 1, "only B has a record");
    assert_eq!(identity(&transfers, &[], &[b]), (1, 100));
    // the return in a later transaction of the same block: not netted
    back.tx_index = 1;
    transfers.pop();
    transfers.push(back);
    assert_eq!(run(&transfers, &[]), Err(InputInvalid::ZeroEditionHeld { meme_id: U256::from_u64(2) }));
}

/// P26 §3.2: every transfer of a transaction, a zero-amount or
/// self-transfer included, carries the transaction's timestamp and txHash.
/// Transactions of one block may differ in txHash; a transaction above `B`
/// is not an input.
#[test]
fn a_transaction_has_one_timestamp_and_one_tx_hash() {
    let (a, b) = (addr(0xa1), addr(0xb2));
    let base = vec![meme1(1001, 0, 100, ZERO, a, 2), meme1(2000, 0, 10, a, b, 1)];
    let invalid = |block, tx_index, field| Err(InputInvalid::InconsistentTransaction { block, tx_index, field });
    let mut t = base.clone();
    t.push(Transfer { amount: 0, tx_hash: hash_of(9, 9), ..meme1(2000, 1, 10, a, b, 0) });
    assert_eq!(run(&t, &[]), invalid(2000, 0, TransactionField::TxHash));
    let mut t = base.clone();
    t.push(Transfer { timestamp: T - 10 * DAY + 1, ..meme1(2000, 1, 10, b, b, 1) });
    assert_eq!(run(&t, &[]), invalid(2000, 0, TransactionField::Timestamp));
    let mut t = base.clone();
    t.push(Transfer { timestamp: T - 10 * DAY + 1, tx_hash: hash_of(9, 9), ..meme1(2000, 1, 10, a, b, 1) });
    assert_eq!(run(&t, &[]), invalid(2000, 0, TransactionField::Timestamp), "both differ: the timestamp is named");
    // another transaction of the block, with its own hash (and its own log:
    // logIndex is block-wide, P26 §3.1)
    let mut t = base.clone();
    t.push(Transfer { tx_index: 1, tx_hash: hash_of(2000, 1), ..meme1(2000, 1, 10, a, b, 1) });
    let refs = sorted(&t);
    assert_eq!(check_transactions(&refs), Ok(()));
    assert!(run(&t, &[]).is_ok());
    // at the first transaction's logIndex it claims that log's position
    let mut t = base.clone();
    t.push(Transfer { tx_index: 1, tx_hash: hash_of(2000, 1), ..meme1(2000, 0, 10, a, b, 1) });
    assert_eq!(run(&t, &[]), Err(InputInvalid::InconsistentLogPosition { block: 2000, log_index: 0, tx_index: 1 }));
    // above B: not an input
    let mut t = base.clone();
    t.extend([meme1(B + 1, 0, 0, a, b, 1), Transfer { tx_hash: hash_of(9, 9), ..meme1(B + 1, 1, 0, b, a, 1) }]);
    assert_eq!(run(&t, &[]), run(&base, &[]));
}

/// Several transfers net to a movement of up to `2^64 - 1` copies, and
/// transfers that cancel move nothing however large; a net movement of
/// `2^64` puts the cycle outside the range (P26 §7.1, §8.7).
#[test]
fn a_net_movement_is_below_2_64() {
    let reg = reg();
    let (r, a) = (wallet(1), wallet(2));
    let tx = Tx::new(2_000, 0, T - 10 * DAY, hash_of(2_000, 0));
    let (max, half) = (u128::from(u64::MAX), 1u128 << 63);
    let m = [
        tx.transfer(0, 0, U256::ONE, ZERO, r, half),
        tx.transfer(1, 0, U256::ONE, ZERO, r, half - 1),
        tx.transfer(2, 0, U256::ONE, r, a, half),
        tx.transfer(3, 0, U256::ONE, r, a, half - 1),
    ];
    let refs: Vec<&Transfer> = m.iter().collect();
    check_underflow(&refs, &reg).expect("R forwards what it receives");
    let out = net_transactions(&refs).expect("in range");
    assert_eq!(out.len(), 1);
    assert_eq!((out[0].from, out[0].to, u128::from(out[0].amount)), (ZERO, a, max));
    let stacks = replay(&out, &ClusterMap::default(), &reg).expect("replay");
    assert_eq!(stacks[&((reg.memes, U256::ONE), a)].len(), max);
    // DEAD and A send each other 2^64 - 1 copies twice: nothing moves
    let m = [
        tx.transfer(0, 0, U256::ONE, DEAD, a, max),
        tx.transfer(1, 0, U256::ONE, a, DEAD, max),
        tx.transfer(2, 0, U256::ONE, DEAD, a, max),
        tx.transfer(3, 0, U256::ONE, a, DEAD, max),
    ];
    let refs: Vec<&Transfer> = m.iter().collect();
    check_underflow(&refs, &reg).expect("A returns what it receives");
    assert_eq!(net_transactions(&refs), Ok(vec![]));
    // one copy more, sent by DEAD, whose sends are not mints: 2^64
    let m = [
        tx.transfer(0, 0, U256::ONE, DEAD, r, max),
        tx.transfer(1, 0, U256::ONE, DEAD, r, 1),
        tx.transfer(2, 0, U256::ONE, r, a, max),
        tx.transfer(3, 0, U256::ONE, r, a, 1),
    ];
    let refs: Vec<&Transfer> = m.iter().collect();
    let out_of_range = InputInvalid::OutOfRange(RangeLimit::NetMovement {
        block: 2_000,
        tx_index: 0,
        contract: reg.memes,
        token_id: U256::ONE,
    });
    assert_eq!(net_pairs(&refs), Err(out_of_range.clone()));
    assert_eq!(net_transactions(&refs), Err(out_of_range.clone()));
    assert_eq!(out_of_range.section(), "7.1/8.7");
    let mut t = vec![meme1(1001, 0, 100, ZERO, wallet(3), 1)];
    t.extend(m.iter().cloned());
    assert_eq!(run(&t, &[]), Err(out_of_range));
}
