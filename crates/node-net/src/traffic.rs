//! The node's hourly line of what its peer-to-peer streams carried
//! (`p2p::traffic`): by host where a home runs two (the session host and
//! the onion host), by protocol, and within each gossipsub by topic and by
//! control part, the most bytes first, with the total since the network
//! started. It counts each protocol's payload on its streams, before
//! yamux's frames, Noise and Tor's cells: over Tor the wire carries more,
//! the more so the smaller the writes. Every name in it is one of this
//! release's own, from `p2p::traffic`'s fixed lists; no text from a peer
//! reaches it, so it names no peer, address or key.

use std::sync::Arc;
use std::time::Duration;

use p2p::traffic::{Traffic, TrafficCounts, CHAIN_GOSSIPSUB, DAILY_GOSSIPSUB, PROBE_BYTES};

/// The first line comes this long after the network starts, so a run that
/// restarts within the hour still says what it carried; then one every
/// [`LINE_EVERY`].
pub const FIRST_LINE: Duration = Duration::from_secs(10 * 60);
/// The time between two lines after the first.
pub const LINE_EVERY: Duration = Duration::from_secs(3600);
/// A protocol, a topic or a control part that carried fewer bytes than
/// this, in and out together, in the line's span folds into "others".
pub const FOLD_BELOW: u64 = 100_000;
/// The label of the delay probe's pings, counted apart from the other
/// pings.
pub const DELAY_PROBE: &str = "delay probe";

/// Logs [`line`] for the hosts' counts: after [`FIRST_LINE`], then every
/// [`LINE_EVERY`], while the network's runtime runs. `onion` is a home's
/// onion host's, beside `session`'s; without it the one host is not named.
/// With the chain's sink, the line ends with the transaction lists' hold
/// copies since the start ([`crate::chain::ChainSink::hold_copies`]).
pub(crate) async fn log_hourly(
    session: Arc<Traffic>,
    onion: Option<Arc<Traffic>>,
    chain: Option<Arc<dyn crate::chain::ChainSink>>,
) {
    let mut before = (TrafficCounts::default(), TrafficCounts::default());
    let mut first = true;
    loop {
        tokio::time::sleep(if first { FIRST_LINE } else { LINE_EVERY }).await;
        let span = if first { "the first 10 minutes" } else { "the last hour" };
        first = false;
        let now = (session.counts(), onion.as_ref().map(|t| t.counts()).unwrap_or_default());
        let text = if onion.is_some() {
            line(span, &[("session host", &before.0, &now.0), ("onion host", &before.1, &now.1)])
        } else {
            line(span, &[("", &before.0, &now.0)])
        };
        if let Some(l) = text {
            match chain.as_ref().map(|c| c.hold_copies()) {
                Some(n) => tracing::info!("{l}; chain-tx hold copies since the start: {n}"),
                None => tracing::info!("{l}"),
            }
        }
        before = now;
    }
}

/// `1 KB` below a megabyte, `12.3 MB` below a gigabyte, else `4.56 GB`,
/// each as it rounds, as the Ethereum RPC's line has them: a copy of
/// node-compute's `source::data_size`, so the two hourly lines read alike.
/// A copy, not shared: neither crate depends on the other, and nine lines
/// don't earn a crate of their own. `the_sizes_read_as_the_rpc_lines`
/// pins the same cases as node-compute's.
fn data_size(b: u64) -> String {
    if b < 999_500 {
        format!("{} KB", b.div_ceil(1000))
    } else if b < 999_950_000 {
        format!("{:.1} MB", b as f64 / 1e6)
    } else {
        format!("{:.2} GB", b as f64 / 1e9)
    }
}

/// One protocol's bytes in the span: read, written, and within a
/// gossipsub its parts.
#[derive(Debug, PartialEq, Eq)]
struct Item {
    label: String,
    read: u64,
    written: u64,
    parts: Vec<(String, u64, u64)>,
}

/// Each of `(read, written)` in `now` less in `before`.
fn less(now: (u64, u64), before: Option<&(u64, u64)>) -> (u64, u64) {
    let b = before.copied().unwrap_or_default();
    (now.0.saturating_sub(b.0), now.1.saturating_sub(b.1))
}

/// Pairs by the most bytes first, then by name.
fn most_first<T>(v: &mut [T], key: impl Fn(&T) -> (u64, &str)) {
    v.sort_by(|a, b| {
        let (ka, kb) = (key(a), key(b));
        kb.0.cmp(&ka.0).then(ka.1.cmp(kb.1))
    });
}

/// What one host's streams carried between `before` and `now`, by
/// protocol, the delay probe's pings out of "ping", the most first.
fn items(before: &TrafficCounts, now: &TrafficCounts) -> Vec<Item> {
    let mut out: Vec<Item> = now
        .protocols
        .iter()
        .map(|(label, &c)| {
            let (read, written) = less(c, before.protocols.get(label));
            let mut parts: Vec<(String, u64, u64)> = Vec::new();
            if label == DAILY_GOSSIPSUB || label == CHAIN_GOSSIPSUB {
                let empty = Default::default();
                let was = before.gossip.get(label).unwrap_or(&empty);
                for (name, &p) in now.gossip.get(label).into_iter().flatten() {
                    let (r, w) = less(p, was.get(name));
                    if r + w > 0 {
                        parts.push((name.clone(), r, w));
                    }
                }
                most_first(&mut parts, |p| (p.1 + p.2, p.0.as_str()));
            }
            Item { label: label.clone(), read, written, parts }
        })
        .collect();
    let probe = now.probes.saturating_sub(before.probes) * PROBE_BYTES;
    let mut delay = None;
    if let Some(ping) = out.iter_mut().find(|i| i.label == "ping") {
        let (r, w) = (probe.min(ping.read), probe.min(ping.written));
        ping.read -= r;
        ping.written -= w;
        delay = Some(Item { label: DELAY_PROBE.to_string(), read: r, written: w, parts: Vec::new() });
    }
    out.extend(delay);
    out.retain(|i| i.read + i.written > 0);
    most_first(&mut out, |i| (i.read + i.written, i.label.as_str()));
    out
}

/// `name 1.2 MB in, 3.4 MB out`.
fn both(name: &str, read: u64, written: u64) -> String {
    format!("{name} {} in, {} out", data_size(read), data_size(written))
}

/// `entries`, those under [`FOLD_BELOW`] together as `and N KB of others`
/// (`N KB of others` alone when none is over).
fn folded(entries: Vec<(String, u64)>) -> String {
    let mut shown = Vec::new();
    let mut others = 0u64;
    for (text, bytes) in entries {
        if bytes < FOLD_BELOW {
            others += bytes;
        } else {
            shown.push(text);
        }
    }
    if others > 0 {
        shown.push(if shown.is_empty() {
            format!("{} of others", data_size(others))
        } else {
            format!("and {} of others", data_size(others))
        });
    }
    shown.join(", ")
}

/// The line: what the streams of each of `hosts` (its name, its counts at
/// the span's start and now) carried in `span` ("the last hour"), and in
/// all since the network started. `None` when they carried nothing. A host
/// named "" is the node's only one, and its name is left out.
///
/// The bytes are each protocol's payload on its streams, multistream-select's
/// negotiation included: what yamux's frames, Noise and Tor's cells add
/// below them is not in it. In brackets after each host's totals, what its
/// connections carried with yamux's frames and Noise's (Tor's cells still
/// not in it). A gossipsub's parts are each part's own protobuf in its
/// RPCs, so they add up to a little less than its streams.
pub fn line(span: &str, hosts: &[(&str, &TrafficCounts, &TrafficCounts)]) -> Option<String> {
    let (mut read, mut written, mut all_read, mut all_written) = (0u64, 0u64, 0u64, 0u64);
    let mut sections = Vec::new();
    // The only host's connections' bytes, given with the line's totals.
    let mut only = None;
    for &(name, before, now) in hosts {
        let items = items(before, now);
        let r: u64 = items.iter().map(|i| i.read).sum();
        let w: u64 = items.iter().map(|i| i.written).sum();
        read += r;
        written += w;
        all_read += now.protocols.values().map(|c| c.0).sum::<u64>();
        all_written += now.protocols.values().map(|c| c.1).sum::<u64>();
        let entries = items
            .iter()
            .map(|i| {
                let mut text = both(&i.label, i.read, i.written);
                if !i.parts.is_empty() {
                    let parts = i.parts.iter().map(|(n, r, w)| (both(n, *r, *w), r + w)).collect();
                    text.push_str(&format!(" ({})", folded(parts)));
                }
                (text, i.read + i.written)
            })
            .collect();
        let body = if items.is_empty() { "nothing".to_string() } else { folded(entries) };
        // What its connections carried below the streams, yamux's frames
        // and Noise's included, where counted: in brackets after its totals.
        let (cr, cw) = less(now.connections, Some(&before.connections));
        let with = (cr + cw > 0).then(|| format!("{} in, {} out with yamux and Noise", data_size(cr), data_size(cw)));
        if name.is_empty() {
            only = with;
            sections.push(body);
        } else {
            let totals = both(name, r, w);
            sections.push(match with {
                Some(with) => format!("{totals} ({with}): {body}"),
                None => format!("{totals}: {body}"),
            });
        }
    }
    if read == 0 && written == 0 {
        return None;
    }
    let only = only.map(|with| format!(" ({with})")).unwrap_or_default();
    Some(format!(
        "Peer-to-peer streams in {span}: {} in, {} out, as each protocol's payload, before yamux, Noise and \
         Tor{only}; {}; {} in, {} out since the network started",
        data_size(read),
        data_size(written),
        sections.join("; "),
        data_size(all_read),
        data_size(all_written)
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn counts(protocols: &[(&str, u64, u64)], gossip: &[(&str, &str, u64, u64)], probes: u64) -> TrafficCounts {
        let mut g: BTreeMap<String, BTreeMap<String, (u64, u64)>> = BTreeMap::new();
        for &(sub, part, r, w) in gossip {
            g.entry(sub.to_string()).or_default().insert(part.to_string(), (r, w));
        }
        TrafficCounts {
            protocols: protocols.iter().map(|&(l, r, w)| (l.to_string(), (r, w))).collect(),
            gossip: g,
            probes,
            connections: (0, 0),
        }
    }

    /// What the connections carried below the streams, where counted: in
    /// brackets after each host's own totals, or the line's for the only
    /// host.
    #[test]
    fn the_connections_bytes_follow_each_hosts() {
        let zero = TrafficCounts::default();
        let mut s = counts(&[("chain-votes", 2_000_000, 1_000_000)], &[], 0);
        s.connections = (2_600_000, 1_900_000);
        assert_eq!(
            line("the last hour", &[("session host", &zero, &s)]).unwrap(),
            "Peer-to-peer streams in the last hour: 2.0 MB in, 1.0 MB out, as each protocol's payload, before \
             yamux, Noise and Tor; session host 2.0 MB in, 1.0 MB out (2.6 MB in, 1.9 MB out with yamux and \
             Noise): chain-votes 2.0 MB in, 1.0 MB out; 2.0 MB in, 1.0 MB out since the network started"
        );
        assert_eq!(
            line("the last hour", &[("", &zero, &s)]).unwrap(),
            "Peer-to-peer streams in the last hour: 2.0 MB in, 1.0 MB out, as each protocol's payload, before \
             yamux, Noise and Tor (2.6 MB in, 1.9 MB out with yamux and Noise); chain-votes 2.0 MB in, 1.0 MB out; \
             2.0 MB in, 1.0 MB out since the network started"
        );
    }

    /// The sizes read as the Ethereum RPC's line has them (node-compute's
    /// `source::data_size`, the same cases).
    #[test]
    fn the_sizes_read_as_the_rpc_lines() {
        assert_eq!(
            [999_499, 999_500, 999_949_999, 999_950_000].map(data_size),
            ["1000 KB", "1.0 MB", "999.9 MB", "1.00 GB"].map(String::from)
        );
    }

    /// Two hosts: each named, its protocols the most first, the chain
    /// gossipsub's parts inside it, the delay probe out of the pings, the
    /// small ones folded, and the totals since the start.
    #[test]
    fn the_line_names_each_hosts_protocols_the_most_first() {
        let zero = TrafficCounts::default();
        let session = counts(
            &[
                ("chain gossipsub", 18_000_000, 12_000_000),
                ("chain-votes", 9_800_000, 7_700_000),
                ("ping", 400_000, 400_000),
                ("identify", 60_000, 20_000),
                ("sync/votes", 1_000, 2_000),
            ],
            &[
                ("chain gossipsub", "chain-block", 9_100_000, 7_000_000),
                ("chain gossipsub", "IHAVE", 3_200_000, 2_100_000),
                ("chain gossipsub", "chain-tx", 2_000_000, 1_500_000),
                ("chain gossipsub", "GRAFT", 40_000, 30_000),
            ],
            0,
        );
        // 30,000 probes: 960 KB each way of the onion host's pings.
        let onion = counts(&[("ping", 1_300_000, 1_300_000), ("gossipsub", 260_000, 170_000)], &[], 30_000);
        let l = line("the last hour", &[("session host", &zero, &session), ("onion host", &zero, &onion)]).unwrap();
        assert_eq!(
            l,
            "Peer-to-peer streams in the last hour: 29.8 MB in, 21.6 MB out, as each protocol's payload, before \
             yamux, Noise and Tor; session host 28.3 MB in, 20.1 MB out: chain gossipsub 18.0 MB in, 12.0 MB out \
             (chain-block 9.1 MB in, 7.0 MB out, IHAVE 3.2 MB in, 2.1 MB out, chain-tx 2.0 MB in, 1.5 MB out, and 70 \
             KB of others), chain-votes 9.8 MB in, 7.7 MB out, ping 400 KB in, 400 KB out, and 83 KB of others; onion \
             host 1.6 MB in, 1.5 MB out: delay probe 960 KB in, 960 KB out, ping 340 KB in, 340 KB out, gossipsub 260 \
             KB in, 170 KB out; 29.8 MB in, 21.6 MB out since the network started"
        );
    }

    /// The next line counts from the last one's counts: an hour that
    /// carried nothing new logs no line, and one that did names only what
    /// it carried, while the totals since the start keep growing.
    #[test]
    fn each_line_counts_from_the_last() {
        let hour1 = counts(&[("ping", 500_000, 500_000), ("chain-votes", 2_000_000, 1_000_000)], &[], 0);
        assert!(line("the last hour", &[("", &hour1, &hour1)]).is_none(), "nothing new");
        let hour2 = counts(&[("ping", 900_000, 900_000), ("chain-votes", 2_000_000, 1_000_000)], &[], 0);
        assert_eq!(
            line("the last hour", &[("", &hour1, &hour2)]).unwrap(),
            "Peer-to-peer streams in the last hour: 400 KB in, 400 KB out, as each protocol's payload, before yamux, \
             Noise and Tor; ping 400 KB in, 400 KB out; 2.9 MB in, 1.9 MB out since the network started"
        );
        assert_eq!(
            line("the first 10 minutes", &[("", &TrafficCounts::default(), &hour1)]).unwrap(),
            "Peer-to-peer streams in the first 10 minutes: 2.5 MB in, 1.5 MB out, as each protocol's payload, before \
             yamux, Noise and Tor; chain-votes 2.0 MB in, 1.0 MB out, ping 500 KB in, 500 KB out; 2.5 MB in, 1.5 MB \
             out since the network started"
        );
    }

    /// A host that carried only a little: all of it folded.
    #[test]
    fn a_host_with_only_small_counts_folds_them_all() {
        let zero = TrafficCounts::default();
        let small = counts(&[("identify", 10_000, 5_000), ("kad", 3_000, 2_000)], &[], 0);
        let l = line("the last hour", &[("", &zero, &small)]).unwrap();
        assert!(l.contains("Tor; 20 KB of others; 13 KB in, 7 KB out since"), "{l}");
    }
}
