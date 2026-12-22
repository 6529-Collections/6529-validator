//! Network shapes for the Network page (B96): `SCENARIO+small` and
//! `SCENARIO+single` in fake_node. Each is one made-up network, told the
//! same way on every page that reads it: who is on each day's roster, who
//! signed it and when, where each machine runs as its reports say, and
//! which machines this one is connected to. The days, certificates and the
//! network view of a shaped scenario all come from [`FakeNode::shape_members`].

use super::*;
use node_api::status::{
    ConnectionView, MemberAccount, MemberMachine, MemberReport, MembersView, LINK_DIRECT, LINK_TOR, MEMBER_MISSED,
    MEMBER_NOT_YET, MEMBER_SIGNED, PEER_BOOTSTRAP, PEER_UNKNOWN, PEER_VALIDATOR,
};
use std::collections::BTreeMap;

/// A network's shape.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shape {
    /// Three accounts and six validators: the holder's three computers
    /// (this one at home, an office PC and a Pi), a data-center operator's
    /// two servers, and one more validator at home; some signed today,
    /// some not yet (`+small`).
    Small,
    /// One account, as on mainnet's first days: three data-center servers
    /// sign, and this computer's key counts from tomorrow (`+single`).
    Single,
}

/// The data-center operator of the small network (synthetic).
pub const OPERATOR: &str = "0x5eed0000000000000000000000000000000000ab";
/// The small network's third account, a holder at home (synthetic).
pub const THIRD_ACCOUNT: &str = "0xb07a00000000000000000000000000000000e4d2";

// Made-up peer IDs of machines this node is connected to.
const PEER_DE: &str = "12D3KooWExamp1eFakeNodeOnlyPeerDataCenterDE11111111111";
const PEER_US: &str = "12D3KooWExamp1eFakeNodeOnlyPeerDataCenterUS22222222222";
const PEER_OFFICE: &str = "12D3KooWExamp1eFakeNodeOnlyPeerOfficePC333333333333333";
const PEER_OTHER: &str = "12D3KooWExamp1eFakeNodeOnlyPeerWatcher44444444444444444";

/// One key of a shaped network and the machine it runs on.
#[derive(Clone, Debug)]
pub(super) struct Member {
    pub wallet: &'static str,
    /// The account's TDH of the day before (made up, the same each day).
    pub tdh: u64,
    pub key_id: &'static str,
    pub code: &'static str,
    /// Its share in the account's authorization, out of 10,000.
    pub share: u64,
    pub own: bool,
    /// The first day it is on the roster.
    pub from: u32,
    /// The days on the roster it didn't sign.
    pub missed: fn(u32) -> bool,
    /// When it signs, seconds into the day.
    pub at: u64,
    /// It hasn't signed yet today, while the day is being signed.
    pub pending: bool,
    pub infra: Option<&'static str>,
    pub continent: Option<&'static str>,
    pub country: Option<&'static str>,
    pub software: &'static str,
    pub source: &'static str,
    /// The peer ID of its machine, when this node is connected to it.
    pub peer: Option<&'static str>,
}

fn never(_: u32) -> bool {
    false
}

/// One day of a shaped network: each account on its roster and its keys,
/// with the weight each holds and whether it signed.
pub(super) struct ShapeDay {
    pub w: u64,
    pub accounts: Vec<ShapeAccount>,
}

/// One account on a shaped day's roster.
pub(super) struct ShapeAccount {
    pub wallet: &'static str,
    pub tdh: u64,
    pub weight: u64,
    /// This node's own key is on the roster through it (node core.rs
    /// `account_weights`), so the meter draws it as yours.
    pub own_key: bool,
    pub keys: Vec<ShapeKey>,
}

impl ShapeAccount {
    /// The part of its weight that signed.
    fn signed(&self) -> u64 {
        self.keys.iter().filter(|k| k.signed.is_some()).map(|k| k.weight).sum()
    }
}

/// One key on a shaped day's roster: its slice and when it signed.
pub(super) struct ShapeKey {
    pub m: Member,
    pub weight: u64,
    pub signed: Option<u64>,
}

impl ShapeDay {
    fn signed(&self) -> u64 {
        self.accounts.iter().map(ShapeAccount::signed).sum()
    }
}

impl FakeNode {
    /// The network's keys, the holder's first.
    pub(super) fn shape_members(&self) -> Vec<Member> {
        let Some(shape) = self.shape else { return vec![] };
        let v = CURRENT_VERSION;
        match shape {
            Shape::Small => vec![
                // This computer: it first signed Mon 2 Nov and was off Thu 5
                // Nov (FIRST_SIGNED, MISSED), as the rest of the fake says.
                Member {
                    wallet: ACCOUNT,
                    tdh: HOLDER_TDH,
                    key_id: KEY,
                    code: "9f3a2c71",
                    share: 6_000,
                    own: true,
                    from: if self.later() { self.today() + 1 } else { FIRST_DAY },
                    missed: |d| d == FIRST_DAY || d == MISSED,
                    at: 16 * 60,
                    pending: false,
                    infra: Some("home"),
                    continent: Some("EUROPE"),
                    country: None,
                    software: v,
                    source: "VERIFIED",
                    peer: None,
                },
                Member {
                    wallet: ACCOUNT,
                    tdh: HOLDER_TDH,
                    key_id: OTHER_KEY,
                    code: "4c1b77e0",
                    share: 3_000,
                    own: false,
                    from: FIRST_DAY,
                    missed: never,
                    at: 41 * 60,
                    pending: false,
                    infra: Some("office"),
                    continent: Some("EUROPE"),
                    country: None,
                    software: v,
                    source: "VERIFIED",
                    peer: Some(PEER_OFFICE),
                },
                // The Pi misses one day in four, as the +keys3 reports say.
                Member {
                    wallet: ACCOUNT,
                    tdh: HOLDER_TDH,
                    key_id: THIRD_KEY,
                    code: "e5d35c73",
                    share: 1_000,
                    own: false,
                    from: FIRST_DAY,
                    missed: |d| d % 4 == 1,
                    at: 3 * HOUR + 12 * 60,
                    pending: false,
                    infra: Some("home"),
                    continent: Some("EUROPE"),
                    country: None,
                    software: v,
                    source: "VERIFIED",
                    peer: None,
                },
                Member {
                    wallet: OPERATOR,
                    tdh: 2_904_113,
                    key_id: "0xd1e5000000000000000000000000000000000000000000000000000000000de1",
                    code: "a81f03d2",
                    share: 5_000,
                    own: false,
                    from: FIRST_DAY,
                    missed: never,
                    at: 31 * 60,
                    pending: false,
                    infra: Some("rack"),
                    continent: Some("EUROPE"),
                    country: Some("DE"),
                    software: v,
                    source: "OWN_NODE",
                    peer: Some(PEER_DE),
                },
                Member {
                    wallet: OPERATOR,
                    tdh: 2_904_113,
                    key_id: "0xd1e5000000000000000000000000000000000000000000000000000000000de2",
                    code: "5c0e9b47",
                    share: 5_000,
                    own: false,
                    from: FIRST_DAY,
                    missed: |d| d == FIRST_DAY + 7,
                    at: 2 * HOUR + 40 * 60,
                    pending: true,
                    infra: Some("rack"),
                    continent: Some("NORTH_AMERICA"),
                    country: Some("US"),
                    software: "0.1.0-rc.4",
                    source: "OWN_NODE",
                    peer: Some(PEER_US),
                },
                Member {
                    wallet: THIRD_ACCOUNT,
                    tdh: 611_402,
                    key_id: "0xb07a00000000000000000000000000000000000000000000000000000000e4d2",
                    code: "3f9d8e21",
                    share: 10_000,
                    own: false,
                    from: FIRST_DAY + 8,
                    missed: |d| d == FIRST_DAY + 11,
                    at: 2 * HOUR + 40 * 60,
                    pending: true,
                    infra: Some("home"),
                    continent: Some("ASIA"),
                    country: None,
                    software: v,
                    source: "VERIFIED",
                    peer: None,
                },
            ],
            // The holder's three data-center servers; this computer's key
            // is authorized from tomorrow (the Authorized story), so it is
            // on no roster yet.
            Shape::Single => [
                (
                    "0xc0de00000000000000000000000000000000000000000000000000000000a001",
                    "0d4e7a91",
                    "DE",
                    "EUROPE",
                    21,
                    FIRST_DAY,
                    never as fn(u32) -> bool,
                ),
                (
                    "0xc0de00000000000000000000000000000000000000000000000000000000a002",
                    "7b21c5e8",
                    "US",
                    "NORTH_AMERICA",
                    22,
                    FIRST_DAY,
                    never,
                ),
                (
                    "0xc0de00000000000000000000000000000000000000000000000000000000a003",
                    "c93f0a56",
                    "JP",
                    "ASIA",
                    24,
                    FIRST_SIGNED,
                    |d| d == FIRST_DAY + 5,
                ),
            ]
            .into_iter()
            .map(|(key_id, code, country, continent, min, from, missed)| Member {
                wallet: ACCOUNT,
                tdh: HOLDER_TDH,
                key_id,
                code,
                share: 3_333,
                own: false,
                from,
                missed,
                at: min * 60,
                pending: false,
                infra: Some("rack"),
                continent: Some(continent),
                country: Some(country),
                software: v,
                source: "VERIFIED",
                peer: None,
            })
            .collect(),
        }
    }

    /// When `m` signed `day`, if it did (protocol time).
    fn shape_signed(&self, m: &Member, day: u32) -> Option<u64> {
        if day < m.from || day > self.today() || (m.missed)(day) {
            return None;
        }
        let t = u64::from(day) * DAY + m.at;
        let open = self.s().now() < u64::from(day) * DAY + 19 * HOUR;
        (!(day == self.today() && open && m.pending) && t <= self.s().now()).then_some(t)
    }

    /// The roster of `day` and who signed it; `None` before the network's
    /// first day.
    pub(super) fn shape_day(&self, day: u32) -> Option<ShapeDay> {
        if self.shape.is_none() || day < FIRST_DAY || day > self.today() {
            return None;
        }
        let mut accounts: Vec<ShapeAccount> = vec![];
        for m in self.shape_members().into_iter().filter(|m| day >= m.from) {
            let signed = self.shape_signed(&m, day);
            match accounts.iter_mut().find(|a| a.wallet == m.wallet) {
                Some(a) => a.keys.push(ShapeKey { m, weight: 0, signed }),
                None => accounts.push(ShapeAccount {
                    wallet: m.wallet,
                    tdh: m.tdh,
                    weight: m.tdh,
                    own_key: false,
                    keys: vec![ShapeKey { m, weight: 0, signed }],
                }),
            }
        }
        // Each key's slice of its account: its share of the shares on the
        // roster, the rest to the heaviest (P53 §6.4's integer split).
        for a in &mut accounts {
            let shares: u64 = a.keys.iter().map(|k| k.m.share).sum();
            for k in &mut a.keys {
                k.weight = a.weight * k.m.share / shares.max(1);
            }
            let rest = a.weight - a.keys.iter().map(|k| k.weight).sum::<u64>();
            a.keys[0].weight += rest;
            a.keys.sort_by_key(|k| std::cmp::Reverse(k.weight));
            // Its account counts as this node's on the meter only while
            // this node's own key is on the roster (node core.rs).
            a.own_key = a.keys.iter().any(|k| k.m.own);
        }
        accounts.sort_by_key(|a| std::cmp::Reverse(a.weight));
        Some(ShapeDay { w: accounts.iter().map(|a| a.weight).sum(), accounts })
    }

    /// `base`, a certificate of `day`, with the shaped network's figures.
    pub(super) fn shape_cert(&self, day: u32, base: &CertificateView) -> CertificateView {
        let Some(d) = self.shape_day(day) else { return base.clone() };
        let mut c = base.clone();
        let signed = d.signed();
        let own_node: u64 = d
            .accounts
            .iter()
            .flat_map(|a| &a.keys)
            .filter(|k| k.signed.is_some() && k.m.source == "OWN_NODE")
            .map(|k| k.weight)
            .sum();
        c.w = d.w;
        c.signed_weight = signed;
        c.weight_own_node = own_node;
        c.weight_verified = signed - own_node;
        c.raw_registered_tdh = d.accounts.iter().map(|a| a.tdh).sum();
        c.raw_signed_tdh = signed;
        c.level = if 3 * signed > 2 * d.w {
            "STRONG"
        } else if 2 * signed > d.w {
            "MAJORITY"
        } else {
            "WEAK"
        }
        .into();
        c.signing_accounts = d.accounts.iter().filter(|a| a.signed() > 0).count() as u32;
        let keys: u32 = d.accounts.iter().map(|a| a.keys.len() as u32).sum();
        c.roster_count = keys;
        c.key_count = keys;
        c.signed_keys = d.accounts.iter().flat_map(|a| &a.keys).filter(|k| k.signed.is_some()).count() as u32;
        c.roster_accounts = d.accounts.len() as u32;
        if d.accounts.len() < 6 && !c.flags.iter().any(|f| f == "CAP_INACTIVE") {
            c.flags.insert(0, "CAP_INACTIVE".into());
        }
        let mut sw: Vec<u64> =
            d.accounts.iter().filter(|a| !a.own_key).map(ShapeAccount::signed).filter(|w| *w > 0).collect();
        sw.sort_unstable_by(|a, b| b.cmp(a));
        let mut uw: Vec<u64> =
            d.accounts.iter().filter(|a| !a.own_key).map(|a| a.weight - a.signed()).filter(|w| *w > 0).collect();
        uw.sort_unstable_by(|a, b| b.cmp(a));
        c.signer_weights = sw;
        c.unsigned_weights = uw;
        let own = d.accounts.iter().find(|a| a.own_key);
        c.own_weight = own.map(|a| a.weight);
        c.own_signed = own.map_or(0, ShapeAccount::signed);
        // Agreed when the key that took it past two thirds signed.
        let mut times: Vec<(u64, u64)> =
            d.accounts.iter().flat_map(|a| &a.keys).filter_map(|k| k.signed.map(|t| (t, k.weight))).collect();
        times.sort_unstable();
        let mut sum = 0;
        c.strong_unix = times.into_iter().find_map(|(t, w)| {
            sum += w;
            (3 * sum > 2 * d.w).then_some(t)
        });
        c
    }

    /// `NetworkView.members` of `day` (node members.rs).
    pub(super) fn shape_members_view(&self, day: u32) -> Option<MembersView> {
        let d = self.shape_day(day)?;
        let now = self.s().now();
        let closes = u64::from(day) * DAY + 19 * HOUR;
        let count = |m: &Member, from: u32| (from..day).filter(|x| self.shape_signed(m, *x).is_some()).count() as u32;
        let accounts = d
            .accounts
            .iter()
            .map(|a| MemberAccount {
                wallet: a.wallet.into(),
                tdh: a.tdh,
                weight: a.weight,
                // Marked as the holder's whenever its authorization lists
                // this node's key, even one that counts from tomorrow.
                own: a.own_key || (a.wallet == ACCOUNT && self.granted()),
                machines: a
                    .keys
                    .iter()
                    .map(|ShapeKey { m, weight, signed }| {
                        let first = (FIRST_DAY..=day).find(|x| self.shape_signed(m, *x).is_some());
                        let last = (FIRST_DAY..=day).rev().find(|x| self.shape_signed(m, *x).is_some());
                        // This node holds every day's final certificate
                        // from the network's first day, or the key's first.
                        let known = |n: u32| day.saturating_sub(day.saturating_sub(n).max(FIRST_DAY).max(m.from));
                        MemberMachine {
                            key_id: m.key_id.into(),
                            code: m.code.into(),
                            weight: *weight,
                            own: m.own,
                            today: if signed.is_some() {
                                MEMBER_SIGNED
                            } else if now < closes {
                                MEMBER_NOT_YET
                            } else {
                                MEMBER_MISSED
                            }
                            .into(),
                            signed_unix: *signed,
                            first_signed_day: first,
                            first_signed_sure: true,
                            last_signed_day: last,
                            unknown_after_last: Some(0),
                            signed_7: count(m, day.saturating_sub(7).max(FIRST_DAY)),
                            signed_30: count(m, day.saturating_sub(30).max(FIRST_DAY)),
                            known_7: known(7),
                            known_30: known(30),
                            unknown_7: 0,
                            unknown_30: 0,
                            report: last.map(|r| MemberReport {
                                cycle_day: r,
                                infrastructure: m.infra.map(str::to_string),
                                continent: m.continent.map(str::to_string),
                                country: m.country.map(str::to_string),
                                state: None,
                                metro: None,
                                software: Some(m.software.into()),
                                source_class: Some(m.source.into()),
                            }),
                            // A data center reaches its peers directly,
                            // and works out where a data center's machine
                            // runs from its address (B78); at home, Tor.
                            link: m
                                .peer
                                .filter(|_| self.shape_connected())
                                .map(|_| if self.rack() { LINK_DIRECT } else { LINK_TOR }.into()),
                            place: m
                                .peer
                                .filter(|_| self.shape_connected() && self.rack() && m.infra == Some("rack"))
                                .and_then(|_| match m.country {
                                    Some("DE") => Some("Frankfurt (europe-west3) · data center · Google".to_string()),
                                    Some("US") => {
                                        Some("Council Bluffs (us-central1) · data center · Google".to_string())
                                    }
                                    _ => None,
                                }),
                            // On the roster since a later day than the
                            // network's first (node members.rs).
                            listed_from: (m.from > FIRST_DAY && m.from <= day).then_some(m.from),
                        }
                    })
                    .collect(),
            })
            .collect();
        Some(MembersView { cycle_day: day, w: d.w, signers_from: Some(FIRST_DAY), accounts })
    }

    /// Connected at all: as the status says.
    fn shape_connected(&self) -> bool {
        !matches!(self.s(), Scenario::NoPeers | Scenario::JoinConnecting | Scenario::TorBlocked) && !self.welcome()
    }

    /// `NetworkView.connections`: every connection runs through Tor at
    /// home, directly in a data center. The built-in peers first, then the validators whose
    /// statements name an account, then one that named none.
    pub(super) fn shape_connections(&self) -> Vec<ConnectionView> {
        if self.shape.is_none() || !self.shape_connected() {
            return vec![];
        }
        let link = if self.rack() { LINK_DIRECT } else { LINK_TOR };
        let built = |id: &str| ConnectionView {
            peer_id: id.into(),
            link: link.into(),
            role: PEER_BOOTSTRAP.into(),
            built_in: true,
            accounts: vec![],
            keys: vec![],
            agent_release: None,
        };
        let mut out = vec![built(crate::peers::FAKE_PEER_A), built(crate::peers::FAKE_PEER_B)];
        if self.shape == Some(Shape::Single) {
            out.push(built(crate::peers::FAKE_PEER_C));
            return out;
        }
        for m in self.shape_members() {
            if let Some(p) = m.peer {
                match out.iter_mut().find(|c| c.peer_id == p) {
                    Some(c) => c.keys.push(m.key_id.into()),
                    None => out.push(ConnectionView {
                        peer_id: p.into(),
                        link: link.into(),
                        role: PEER_VALIDATOR.into(),
                        built_in: false,
                        accounts: vec![m.wallet.into()],
                        keys: vec![m.key_id.into()],
                        agent_release: None,
                    }),
                }
            }
        }
        out.push(ConnectionView {
            peer_id: PEER_OTHER.into(),
            link: link.into(),
            role: PEER_UNKNOWN.into(),
            built_in: false,
            accounts: vec![],
            keys: vec![],
            agent_release: None,
        });
        out
    }

    /// The shaped network view: its roster, members and connections over
    /// `v`, the scenario's own.
    pub(super) fn shape_network(&self, mut v: NetworkView) -> NetworkView {
        let Some(shape) = self.shape else { return v };
        let today = self.today();
        // A joiner downloading the history has checked day one's
        // certificate from the release's checkpoint (B93); one that hasn't
        // reached a peer that serves certificates has checked nothing.
        let blind = matches!(self.s(), Scenario::JoinConnecting | Scenario::JoinReported);
        let day = if blind { None } else { Some(today) };
        let d = day.and_then(|x| self.shape_day(x));
        if let Some(d) = &d {
            v.accounts = d.accounts.len() as u32;
            v.keys = d.accounts.iter().map(|a| a.keys.len() as u32).sum();
            v.w = d.w;
            v.parties = v.accounts;
            v.cap_inactive = v.accounts < 6;
            let mut rw: Vec<u64> = d.accounts.iter().filter(|a| !a.own_key).map(|a| a.weight).collect();
            rw.sort_unstable_by(|a, b| b.cmp(a));
            v.roster_weights = rw;
            v.own_weight = d.accounts.iter().find(|a| a.own_key).map(|a| a.weight);
        }
        v.members = day.and_then(|x| self.shape_members_view(x));
        // Where today's signers run, one count per key, from the members.
        let mut cont: BTreeMap<String, u32> = BTreeMap::new();
        let mut kinds: BTreeMap<String, u32> = BTreeMap::new();
        for m in v.members.iter().flat_map(|m| &m.accounts).flat_map(|a| &a.machines) {
            if let Some(r) = &m.report {
                if let Some(c) = &r.continent {
                    *cont.entry(c.clone()).or_default() += 1;
                }
                if let Some(k) = &r.infrastructure {
                    let name = match k.as_str() {
                        "home" => "Home",
                        "office" => "Office",
                        "rack" => "Rack",
                        _ => "OffGrid",
                    };
                    *kinds.entry(name.into()).or_default() += 1;
                }
            }
        }
        v.continents = cont.into_iter().collect();
        v.places = kinds.into_iter().collect();
        if matches!(self.s(), Scenario::JoinDownloading) {
            if let Some(c) = v.reported.first().cloned() {
                let mut c = self.shape_cert(c.cycle_day, &c);
                c.verified_here = true;
                c.reported_by = 0;
                v.recent = vec![c];
                v.reported = vec![];
                v.unheld = vec![];
                v.latest_certified_day = Some(FIRST_DAY);
            }
        } else {
            // A reported certificate states its keys and signers, never
            // the accounts on its roster (node api.rs reported_views).
            for c in v.reported.iter_mut() {
                *c = self.shape_cert(c.cycle_day, c);
                c.roster_accounts = 0;
            }
        }
        let (keys, accounts) = match shape {
            Shape::Small => (6, 3),
            Shape::Single => (4, 1),
        };
        v.next_keys = Some(keys);
        v.next_accounts = Some(accounts);
        v.connections = self.shape_connections();
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One story: the members add up to the certificate and the roster,
    /// the holder's account is marked, and every signed key is on time.
    #[test]
    fn a_shaped_network_adds_up() {
        for (scenario, shape) in [(Scenario::Window, Shape::Small), (Scenario::Authorized, Shape::Single)] {
            let f = FakeNode::new(scenario).with_shape(shape);
            let n = f.network();
            let m = n.members.as_ref().expect("members of today");
            assert_eq!(m.cycle_day, f.today());
            assert_eq!(m.w, n.w);
            assert_eq!(m.accounts.len() as u32, n.accounts);
            assert_eq!(m.accounts.iter().map(|a| a.machines.len() as u32).sum::<u32>(), n.keys);
            for a in &m.accounts {
                assert_eq!(a.machines.iter().map(|k| k.weight).sum::<u64>(), a.weight, "{}", a.wallet);
                // rc.26: the days signed are counted over the days known.
                for k in &a.machines {
                    assert!(k.signed_7 <= k.known_7 && k.signed_30 <= k.known_30, "{k:?}");
                }
            }
            assert!(m.accounts.windows(2).all(|x| x[0].weight >= x[1].weight), "heaviest first");
            let c = f.record(f.today()).and_then(|r| r.certificate).expect("today's certificate");
            let signed: u64 = m
                .accounts
                .iter()
                .flat_map(|a| &a.machines)
                .filter(|k| k.today == MEMBER_SIGNED)
                .map(|k| k.weight)
                .sum();
            assert_eq!(c.signed_weight, signed);
            assert_eq!(c.w, n.w);
            assert_eq!(c.key_count, n.keys);
            assert_eq!(n.connections.len() as u32, f.status().net.peers);
            assert!(m.accounts.iter().any(|a| a.own && a.wallet == ACCOUNT));
        }
        let small = FakeNode::new(Scenario::Window).with_shape(Shape::Small).network();
        let m = small.members.unwrap();
        assert_eq!((m.accounts.len(), m.accounts.iter().map(|a| a.machines.len()).sum::<usize>()), (3, 6));
        let today: Vec<&str> = m.accounts.iter().flat_map(|a| &a.machines).map(|k| k.today.as_str()).collect();
        assert!(today.contains(&MEMBER_SIGNED) && today.contains(&MEMBER_NOT_YET), "{today:?}");
        // A joiner that hasn't checked a day has no members.
        let blind = FakeNode::new(Scenario::JoinReported).with_shape(Shape::Small).network();
        assert!(blind.members.is_none());
    }
}
