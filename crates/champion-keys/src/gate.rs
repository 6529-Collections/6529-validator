//! The check each chain-champion-keys message passes before a node
//! forwards it: [`check`], a pure function of the message's bytes and a
//! [`GateView`] of what the node's service holds.
//!
//! A message is Rejected only on what every node has before the topic
//! delivers anything: its bytes, the network id and the genesis committee.
//! One that fails on what a node learns later (the seat table, a holder's
//! record, a proof of two records) is Ignored, as a node that learned it
//! first would otherwise blame an honest peer that had not. One the view
//! can't check yet is Accepted: the service checks every message itself.
//! Within a run a view only grows, so an older one Rejects nothing a newer
//! one Accepts. Across versions of this code the same must hold, by the
//! rule at [`check`].
//!
//! No release carries this topic without this gate, the node's use of it,
//! p2p's Ignore of a first byte it doesn't know (`p2p::chain::precheck`),
//! and the p2p rule that an Ignore verdict on this topic, the gate's or
//! that one, costs its relay nothing. Only those verdicts are free: a
//! message with no verdict in time, a copy of an accepted message that
//! comes after gossipsub forgot it, and one over the sender's rate still
//! count towards its relay's ignore load. A node that passed the topic's
//! messages on unchecked would forward what gated nodes Reject, and they
//! would lower its score, which counts for blocks too.

use std::collections::{BTreeMap, BTreeSet};

use chain_tx::hash::B32;

use crate::lists::{Ask, ASK};
use crate::service::{Committee, Proposal, Record, PROPOSAL, RECORD};
use crate::wire::{body_cap, Envelope};

/// What gossip is told of a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Forwarded.
    Accept,
    /// Not forwarded, and its relayer not blamed.
    Ignore,
    /// Not forwarded, and its relayer blamed.
    Reject,
}

/// One committee as a view holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Seats {
    pub(crate) seats: u16,
    pub(crate) threshold: u16,
    /// The runner's validator key.
    pub(crate) runner: B32,
    /// Each seat's holder, by validator key, once the table is fixed, and
    /// none before.
    pub(crate) holders: Vec<B32>,
}

/// What [`check`] reads: the genesis alone ([`GateView::genesis`]), or what
/// the service held at a step ([`crate::service::Out::gate`]). Never
/// changed once made.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GateView {
    pub(crate) network_id: B32,
    /// The genesis committee's champion id and term.
    pub(crate) genesis: (B32, u64),
    /// The committees, by champion id and term.
    pub(crate) committees: BTreeMap<(B32, u64), Seats>,
    /// The message key of each checked record, by validator key.
    pub(crate) keys: BTreeMap<B32, [u8; 32]>,
    /// The digest of each checked record ([`Record::signed_digest`]), by
    /// validator key: that record come again needs no point check.
    pub(crate) digests: BTreeMap<B32, B32>,
    /// The validator keys proven to have signed two records.
    pub(crate) two_records: BTreeSet<B32>,
}

impl GateView {
    /// What every node has before the topic delivers anything: the chain's
    /// network id and the genesis committee, with no table and no record.
    pub fn genesis(network_id: B32, cfg: &Committee) -> GateView {
        let seats = Seats { seats: cfg.seats, threshold: cfg.threshold, runner: cfg.runner, holders: Vec::new() };
        GateView {
            network_id,
            genesis: (cfg.champion_id, cfg.term),
            committees: BTreeMap::from([((cfg.champion_id, cfg.term), seats)]),
            keys: BTreeMap::new(),
            digests: BTreeMap::new(),
            two_records: BTreeSet::new(),
        }
    }
}

/// The verdict on a message's `bytes` under `view`.
///
/// What this Rejects is a contract between versions. A Reject lowers the
/// score of the peer that forwarded the message, on the one chain score
/// that counts for blocks too, so every version that carries this topic
/// must Reject the same messages, or an honest node forwarding what its
/// version passes is scored down by nodes of another. A change that
/// narrows what passes goes in as Ignore first, and becomes Reject only
/// once no supported version forwards the old form. A change that widens
/// what passes (a body cap raised, a key form refused before now taken)
/// needs a new topic name, or the same staging: first a version that
/// Ignores the new form, then, once no supported version Rejects it, one
/// that sends it.
///
/// A first byte that is no message this code knows, neither a record, a
/// proposal, an ask nor a known kind, is Ignored, not Rejected, so a new
/// kind needs no staging. An empty message, a bad form, another network, a
/// body over its cap and an unusable key stay Reject, under the rule above.
pub fn check(view: &GateView, bytes: &[u8]) -> Verdict {
    match bytes.first() {
        Some(&RECORD) => check_record(view, bytes),
        Some(&PROPOSAL) => check_proposal(view, bytes),
        Some(&ASK) => check_ask(view, bytes),
        Some(&code) if crate::wire::Kind::from_code(code).is_none() => Verdict::Ignore,
        _ => check_envelope(view, bytes),
    }
}

/// A refusal on a committee's seats or caps: Reject for the genesis
/// committee's, which every node has from the start, and Ignore for a
/// later one's, which a node may not have yet. A change to the caps
/// ([`body_cap`], the largest body) follows the rule at [`check`].
fn refused(view: &GateView, committee: (B32, u64)) -> Verdict {
    if committee == view.genesis {
        Verdict::Reject
    } else {
        Verdict::Ignore
    }
}

/// A message of a committee the view doesn't hold, on its form alone: of
/// the champion the node runs, Accepted from the term before the one it
/// runs to two terms after, and Ignored outside; of another champion,
/// Accepted. Never Rejected for its term, so a node behind or ahead
/// refuses nobody honest.
///
/// Another champion's messages stay Accepted on their form, by design: on
/// a mesh shared by nodes that run different champions, a node that
/// doesn't run that champion still has to forward its messages, or they
/// reach only the nodes whose mesh links happen to run it. The topic's
/// rates hold the junk this lets through; on a network of one committee,
/// such messages are all junk, and the rates are all that holds them.
fn unheld(view: &GateView, (champion, term): (B32, u64)) -> Verdict {
    let (running, t) = view.genesis;
    if champion != running || (t.saturating_sub(1)..=t.saturating_add(2)).contains(&term) {
        Verdict::Accept
    } else {
        Verdict::Ignore
    }
}

fn check_envelope(view: &GateView, bytes: &[u8]) -> Verdict {
    let Ok(e) = Envelope::decode(bytes) else { return Verdict::Reject };
    if e.session.network_id != view.network_id {
        return Verdict::Reject;
    }
    let id = (e.session.champion_id, e.session.term);
    let Some(c) = view.committees.get(&id) else { return unheld(view, id) };
    if e.seat >= c.seats || e.body.len() > body_cap(e.kind, c.seats, c.threshold) {
        return refused(view, id);
    }
    // Until the table is fixed and the holder's record checked, the
    // service checks the signature itself.
    let Some(holder) = c.holders.get(usize::from(e.seat)) else { return Verdict::Accept };
    if view.two_records.contains(holder) {
        return Verdict::Ignore;
    }
    match view.keys.get(holder) {
        Some(key) if e.verify(key).is_err() => Verdict::Ignore,
        _ => Verdict::Accept,
    }
}

/// A record is wanted while any committee's table isn't fixed, and after
/// only from a seat's holder or a runner. Its BLS signature is left to the
/// service, off the delivery path.
fn check_record(view: &GateView, bytes: &[u8]) -> Verdict {
    let Ok(r) = Record::decode(bytes) else { return Verdict::Reject };
    record_verdict(view, &r, Record::keys_usable)
}

/// [`check_record`] past decoding, `usable` its point checks
/// ([`Record::keys_usable`]): a checked record come again, by its digest,
/// takes none.
fn record_verdict(view: &GateView, r: &Record, usable: impl FnOnce(&Record) -> bool) -> Verdict {
    if r.network_id != view.network_id {
        return Verdict::Reject;
    }
    if view.digests.get(&r.key_id) == Some(&r.signed_digest()) {
        return Verdict::Accept;
    }
    if !usable(r) {
        return Verdict::Reject;
    }
    let wanted =
        view.committees.values().any(|c| c.holders.is_empty() || c.holders.contains(&r.key_id) || c.runner == r.key_id);
    if wanted {
        Verdict::Accept
    } else {
        Verdict::Ignore
    }
}

fn check_proposal(view: &GateView, bytes: &[u8]) -> Verdict {
    let Ok(p) = Proposal::decode(bytes) else { return Verdict::Reject };
    if p.session.network_id != view.network_id {
        return Verdict::Reject;
    }
    let id = (p.session.champion_id, p.session.term);
    let Some(c) = view.committees.get(&id) else { return unheld(view, id) };
    if view.two_records.contains(&c.runner) {
        return Verdict::Ignore;
    }
    // Until the runner's record is checked, the service checks it itself.
    let Some(key) = view.keys.get(&c.runner) else { return Verdict::Accept };
    let digest = p.signed_digest();
    if p.proposer == *key && crate::msgkey::verify(key, &digest, &p.sig) {
        Verdict::Accept
    } else {
        Verdict::Ignore
    }
}

/// An ask for messages by hash ([`Ask`]), unsigned, on its form alone: of a
/// committee the view holds, Accepted, and of one it doesn't, as
/// [`unheld`], so an ask goes as far as the messages it asks for. A bad
/// form or another network is Rejected, under the rule at [`check`].
fn check_ask(view: &GateView, bytes: &[u8]) -> Verdict {
    let Ok(ask) = Ask::decode(bytes) else { return Verdict::Reject };
    if ask.session.network_id != view.network_id {
        return Verdict::Reject;
    }
    let id = (ask.session.champion_id, ask.session.term);
    if view.committees.contains_key(&id) {
        Verdict::Accept
    } else {
        unheld(view, id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::msgkey::{EncKey, MessageKey};
    use crate::wire::Kind;
    use crate::Session;

    const NET: B32 = [1; 32];
    const CHAMPION: B32 = [2; 32];
    const HOLDER: B32 = [8; 32];
    const RUNNER: B32 = [7; 32];

    fn committee(term: u64) -> Committee {
        Committee {
            champion_id: CHAMPION,
            term,
            seats: 16,
            threshold: 11,
            epoch: 1,
            runner: RUNNER,
            ops: Vec::new(),
            wait_ms: 30_000,
            max_per_hour: 10,
        }
    }

    fn session(term: u64) -> Session {
        Session { network_id: NET, champion_id: CHAMPION, term, attempt: 0 }
    }

    /// A fixed table: seats 0 to 7 the holder's, 8 to 15 the runner's.
    fn holders() -> Vec<B32> {
        (0..16).map(|s| if s < 8 { HOLDER } else { RUNNER }).collect()
    }

    /// The keys of one run: the holder's and the runner's message keys, a
    /// stranger's, and the holder's record.
    struct Keys {
        holder: MessageKey,
        runner: MessageKey,
        stranger: MessageKey,
        record: Record,
    }

    impl Keys {
        fn new() -> Keys {
            let mut rng = rand_core::OsRng;
            let holder = MessageKey::generate(&mut rng);
            let enc_key = EncKey::generate(&mut rng).public();
            let record =
                Record { network_id: NET, key_id: HOLDER, message_key: holder.public(), enc_key, sig: [5; 96] };
            Keys { holder, runner: MessageKey::generate(&mut rng), stranger: MessageKey::generate(&mut rng), record }
        }

        /// The views of one run at term 1, oldest first: the genesis's, the
        /// table fixed, the holder's and the runner's records checked, and
        /// the holder proven to have two.
        fn views(&self) -> Vec<GateView> {
            let genesis = GateView::genesis(NET, &committee(1));
            let mut table = genesis.clone();
            if let Some(c) = table.committees.get_mut(&(CHAMPION, 1)) {
                c.holders = holders();
            }
            let mut records = table.clone();
            records.keys = BTreeMap::from([(HOLDER, self.holder.public()), (RUNNER, self.runner.public())]);
            records.digests = BTreeMap::from([(HOLDER, self.record.signed_digest())]);
            let mut pair = records.clone();
            pair.two_records.insert(HOLDER);
            vec![genesis, table, records, pair]
        }

        fn envelope(&self, term: u64, seat: u16, key: &MessageKey) -> Vec<u8> {
            Envelope::new(session(term), Kind::Round1, seat, vec![3; 40], key).unwrap().encode_with(5).unwrap()
        }

        fn record(&self, key_id: B32, key: &MessageKey) -> Vec<u8> {
            let enc_key = EncKey::generate(&mut rand_core::OsRng).public();
            Record { network_id: NET, key_id, message_key: key.public(), enc_key, sig: [5; 96] }.encode_with(5)
        }

        fn proposal(&self, term: u64, key: &MessageKey) -> Vec<u8> {
            Proposal::new(session(term), 0, Vec::new(), vec![9; 100], key).unwrap().encode().unwrap()
        }

        /// Messages of every kind the gate tells apart, each with its name.
        fn messages(&self) -> Vec<(&'static str, Vec<u8>)> {
            let mut over_cap = Envelope::new(session(1), Kind::Round1, 3, vec![3; 40], &self.holder).unwrap();
            over_cap.body = vec![3; body_cap(Kind::Round1, 16, 11) + 1];
            let mut elsewhere = Envelope::new(session(1), Kind::Round1, 3, vec![3; 40], &self.holder).unwrap();
            elsewhere.session.network_id = [9; 32];
            let record_elsewhere = Record { network_id: [9; 32], ..self.record.clone() };
            let unusable = Record { message_key: [0; 32], ..self.record.clone() };
            let mut proposal_elsewhere = Proposal::new(session(1), 0, Vec::new(), vec![9; 100], &self.runner).unwrap();
            proposal_elsewhere.session.network_id = [9; 32];
            let proposal = self.proposal(1, &self.runner);
            vec![
                ("the holder's envelope", self.envelope(1, 3, &self.holder)),
                ("the runner's envelope", self.envelope(1, 9, &self.runner)),
                ("a stranger's envelope", self.envelope(1, 3, &self.stranger)),
                ("a seat past the committee", self.envelope(1, 16, &self.holder)),
                ("a body over its cap", over_cap.encode_with(5).unwrap()),
                ("another network's envelope", elsewhere.encode_with(5).unwrap()),
                ("the next term's envelope", self.envelope(2, 100, &self.stranger)),
                ("an envelope three terms on", self.envelope(4, 3, &self.holder)),
                ("a malformed envelope", self.envelope(1, 3, &self.holder)[..60].to_vec()),
                ("the holder's record", self.record.encode_with(5)),
                ("a stranger's record", self.record([6; 32], &self.stranger)),
                ("another network's record", record_elsewhere.encode_with(5)),
                ("a record with an unusable key", unusable.encode_with(5)),
                ("a malformed record", self.record.encode_with(5)[..100].to_vec()),
                ("the runner's proposal", proposal.clone()),
                ("a stranger's proposal", self.proposal(1, &self.stranger)),
                ("another network's proposal", proposal_elsewhere.encode().unwrap()),
                ("a malformed proposal", proposal[..proposal.len() - 1].to_vec()),
            ]
        }

        fn message(&self, name: &str) -> Vec<u8> {
            self.messages().into_iter().find(|(n, _)| *n == name).unwrap().1
        }
    }

    /// Valid messages are Accepted. A bad form, another network, an
    /// unusable key, and a seat or a body past the genesis committee's are
    /// Rejected in every view. A record of a key outside the fixed table is
    /// Ignored.
    #[test]
    fn a_valid_message_is_accepted_and_a_bad_form_rejected() {
        let keys = Keys::new();
        let views = keys.views();
        for name in ["the holder's envelope", "the runner's envelope", "the holder's record", "the runner's proposal"] {
            assert_eq!(check(&views[2], &keys.message(name)), Verdict::Accept, "{name}");
        }
        for name in [
            "a seat past the committee",
            "a body over its cap",
            "another network's envelope",
            "a malformed envelope",
            "another network's record",
            "a record with an unusable key",
            "a malformed record",
            "another network's proposal",
            "a malformed proposal",
        ] {
            for (i, v) in views.iter().enumerate() {
                assert_eq!(check(v, &keys.message(name)), Verdict::Reject, "{name}, view {i}");
            }
        }
        for (i, v) in views.iter().enumerate().skip(1) {
            assert_eq!(check(v, &keys.message("a stranger's record")), Verdict::Ignore, "view {i}");
        }
    }

    /// Every view of a run Rejects the same messages: a Reject rests on
    /// nothing a node learns after the genesis. A record of a key outside
    /// the later table is Accepted before the table and Ignored after it.
    #[test]
    fn every_view_of_a_run_rejects_the_same_messages() {
        let keys = Keys::new();
        let views = keys.views();
        for (name, m) in keys.messages() {
            let rejected: Vec<bool> = views.iter().map(|v| check(v, &m) == Verdict::Reject).collect();
            assert!(rejected.iter().all(|r| *r == rejected[0]), "{name}: Rejected in views {rejected:?}");
        }
        let outside = keys.record([6; 32], &keys.stranger);
        assert_eq!((check(&views[0], &outside), check(&views[1], &outside)), (Verdict::Accept, Verdict::Ignore));
    }

    /// A holder with two records: a message under the record a view doesn't
    /// hold is Ignored there and Accepted where that record is held, never
    /// Rejected; once the pair is proven, both are Ignored. A proposal
    /// under a key other than the runner's held one is Ignored.
    #[test]
    fn a_message_under_the_other_of_two_records_is_ignored() {
        let keys = Keys::new();
        let mut rng = rand_core::OsRng;
        let second = MessageKey::generate(&mut rng);
        let first_held = keys.views()[2].clone();
        let mut second_held = first_held.clone();
        second_held.keys.insert(HOLDER, second.public());
        let (under_first, under_second) = (keys.envelope(1, 3, &keys.holder), keys.envelope(1, 3, &second));
        assert_eq!(check(&first_held, &under_first), Verdict::Accept);
        assert_eq!(check(&first_held, &under_second), Verdict::Ignore);
        assert_eq!(check(&second_held, &under_second), Verdict::Accept);
        assert_eq!(check(&second_held, &under_first), Verdict::Ignore);
        for mut v in [first_held.clone(), second_held] {
            v.two_records.insert(HOLDER);
            assert_eq!(check(&v, &under_first), Verdict::Ignore);
            assert_eq!(check(&v, &under_second), Verdict::Ignore);
        }
        let other_runner = MessageKey::generate(&mut rng);
        assert_eq!(check(&first_held, &keys.proposal(1, &other_runner)), Verdict::Ignore);
    }

    /// What a view can't check yet is Accepted: every message on its form
    /// before the table and the records, a signature under no checked
    /// record, and a term next to the one the node runs.
    #[test]
    fn what_the_view_cannot_check_is_accepted() {
        let keys = Keys::new();
        let views = keys.views();
        let (genesis, table) = (&views[0], &views[1]);
        for name in [
            "the holder's envelope",
            "a stranger's envelope",
            "the next term's envelope",
            "the holder's record",
            "a stranger's record",
            "a stranger's proposal",
        ] {
            assert_eq!(check(genesis, &keys.message(name)), Verdict::Accept, "{name}, with no table");
        }
        for name in ["a stranger's envelope", "a stranger's proposal", "the next term's envelope"] {
            assert_eq!(check(table, &keys.message(name)), Verdict::Accept, "{name}, with no record");
        }
    }

    /// The node runs term 5. A message of a term the view doesn't hold is
    /// Accepted on its form from term 4 to term 7 and Ignored outside, and
    /// one of another champion is Accepted. Terms 4 and 6, held, are
    /// checked under their committees, and a seat past one of them is
    /// Ignored, not Rejected, as only the genesis committee's seats are
    /// known to every node.
    #[test]
    fn a_term_without_a_view_is_checked_on_its_form_within_the_window() {
        let keys = Keys::new();
        let genesis = GateView::genesis(NET, &committee(5));
        let window = [(3, Verdict::Ignore), (4, Verdict::Accept), (6, Verdict::Accept), (7, Verdict::Accept)];
        for (term, verdict) in window.into_iter().chain([(8, Verdict::Ignore)]) {
            assert_eq!(check(&genesis, &keys.envelope(term, 100, &keys.stranger)), verdict, "term {term}");
            assert_eq!(check(&genesis, &keys.proposal(term, &keys.stranger)), verdict, "term {term}'s proposal");
        }
        let elsewhere = Session { champion_id: [3; 32], ..session(99) };
        let other = Envelope::new(elsewhere, Kind::Round1, 100, vec![3; 40], &keys.stranger).unwrap();
        assert_eq!(check(&genesis, &other.encode_with(5).unwrap()), Verdict::Accept, "another champion");

        let mut held = genesis.clone();
        let seats = Seats { seats: 16, threshold: 11, runner: RUNNER, holders: holders() };
        for term in [4, 6] {
            held.committees.insert((CHAMPION, term), seats.clone());
        }
        held.keys.insert(HOLDER, keys.holder.public());
        for term in [4, 6] {
            assert_eq!(check(&held, &keys.envelope(term, 3, &keys.holder)), Verdict::Accept, "term {term}");
            assert_eq!(check(&held, &keys.envelope(term, 3, &keys.stranger)), Verdict::Ignore, "term {term}, stranger");
            assert_eq!(check(&held, &keys.envelope(term, 16, &keys.holder)), Verdict::Ignore, "term {term}, seat 16");
        }
        assert_eq!(check(&held, &keys.envelope(5, 16, &keys.holder)), Verdict::Reject, "term 5, seat 16");
    }

    /// Of two views of one run, the older Rejects nothing the newer
    /// Accepts, so a node behind blames no peer for a message a node ahead
    /// forwards.
    #[test]
    fn an_older_view_rejects_nothing_a_newer_one_accepts() {
        let keys = Keys::new();
        let views = keys.views();
        let mut accepted = 0;
        for (name, m) in keys.messages() {
            for (newer, v) in views.iter().enumerate() {
                if check(v, &m) != Verdict::Accept {
                    continue;
                }
                accepted += 1;
                for (older, o) in views[..newer].iter().enumerate() {
                    assert_ne!(check(o, &m), Verdict::Reject, "{name}: view {older} Rejects what view {newer} Accepts");
                }
            }
        }
        assert!(accepted >= 20, "{accepted} Accepts");
    }

    /// The held record come again, under any counter, is Accepted with no
    /// point check. Before it is held, and for a second record of its key,
    /// the points are checked, and the second is passed on as the proof.
    #[test]
    fn a_held_record_come_again_takes_no_point_check() {
        let keys = Keys::new();
        let views = keys.views();
        let counted = |view: &GateView, r: &Record| {
            let mut checks = 0;
            let verdict = record_verdict(view, r, |r| {
                checks += 1;
                r.keys_usable()
            });
            (verdict, checks)
        };
        assert_eq!(counted(&views[2], &keys.record), (Verdict::Accept, 0), "held");
        assert_eq!(counted(&views[1], &keys.record), (Verdict::Accept, 1), "not held yet");
        let second = Record { enc_key: EncKey::generate(&mut rand_core::OsRng).public(), ..keys.record.clone() };
        assert_eq!(counted(&views[2], &second), (Verdict::Accept, 1), "a second record of the key");
        assert_eq!(check(&views[2], &keys.record.encode_with(9)), Verdict::Accept, "another counter");
    }

    /// An ask, unsigned, is checked on its form: of the committee a view
    /// holds, Accepted in every view, and another network's, a malformed
    /// one and its first byte alone Rejected in every view. A node that
    /// runs term 5 Accepts an ask of a term it doesn't hold from term 4 to
    /// term 7 and Ignores one outside, and Accepts another champion's, as
    /// it does an envelope or a proposal ([`unheld`]).
    #[test]
    fn an_ask_is_checked_on_its_form_and_its_committee() {
        let ask = |s: Session| Ask { session: s, hashes: vec![[4; 32]; 2] }.encode(5).unwrap();
        let held = ask(session(1));
        let elsewhere = ask(Session { network_id: [9; 32], ..session(1) });
        let refused = [
            ("another network's ask", elsewhere),
            ("a malformed ask", held[..held.len() - 1].to_vec()),
            ("the ask's first byte alone", vec![ASK]),
        ];
        for (i, v) in Keys::new().views().iter().enumerate() {
            assert_eq!(check(v, &held), Verdict::Accept, "view {i}");
            for (name, m) in &refused {
                assert_eq!(check(v, m), Verdict::Reject, "{name}, view {i}");
            }
        }
        let genesis = GateView::genesis(NET, &committee(5));
        let window = [(3, Verdict::Ignore), (4, Verdict::Accept), (7, Verdict::Accept), (8, Verdict::Ignore)];
        for (term, verdict) in window {
            assert_eq!(check(&genesis, &ask(session(term))), verdict, "term {term}");
        }
        let other = Session { champion_id: [3; 32], ..session(99) };
        assert_eq!(check(&genesis, &ask(other)), Verdict::Accept, "another champion");
    }

    /// A first byte that is no message this code knows, neither a record, a
    /// proposal, an ask nor a known kind, is Ignored in every view, whatever
    /// follows: a later version's new kind is not this one's to refuse (the
    /// rule at [`check`]). The codes: 0x00, the one just above the last
    /// kind, one below a record, the one just above an ask, and 0xFF. An
    /// empty message is still Rejected.
    #[test]
    fn a_kind_this_code_does_not_know_is_ignored_in_every_view() {
        let keys = Keys::new();
        let views = keys.views();
        let codes: [u8; 5] = [0x00, Kind::Endorse.code() + 1, RECORD - 1, ASK + 1, 0xFF];
        for code in codes {
            assert!(
                Kind::from_code(code).is_none() && code != RECORD && code != PROPOSAL && code != ASK,
                "{code:#04x}"
            );
            let mut envelope = keys.message("the holder's envelope");
            envelope[0] = code;
            for m in [envelope, vec![code]] {
                for (i, v) in views.iter().enumerate() {
                    assert_eq!(check(v, &m), Verdict::Ignore, "{code:#04x}, {} bytes, view {i}", m.len());
                }
            }
        }
        for (i, v) in views.iter().enumerate() {
            assert_eq!(check(v, &[]), Verdict::Reject, "the empty message, view {i}");
        }
    }
}
