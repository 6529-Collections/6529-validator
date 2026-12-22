//! The providers' published address lists: AWS `ip-ranges.json`, Google
//! Cloud `cloud.json`, Azure service tags and Oracle Cloud
//! `public_ip_ranges.json`.
//!
//! Each list becomes a sorted set of address intervals. Parsing is strict
//! about the fields this crate reads and ignores the rest, so a provider
//! adding a field does not break a validator. Errors name the entry, never
//! its prefix.

use std::net::IpAddr;

use serde::Deserialize;

/// A set of IPv4 and IPv6 address intervals.
#[derive(Clone, Debug, Default)]
pub(crate) struct RangeSet {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

impl RangeSet {
    fn insert(&mut self, cidr: &str) -> Result<(), ()> {
        let (addr, len) = cidr.trim().split_once('/').ok_or(())?;
        if len.is_empty() || len.len() > 3 || !len.bytes().all(|b| b.is_ascii_digit()) {
            return Err(());
        }
        let len: u32 = len.parse().map_err(|_| ())?;
        match addr.parse::<IpAddr>().map_err(|_| ())? {
            IpAddr::V4(a) if len <= 32 => {
                let host = u32::MAX.checked_shr(len).unwrap_or(0);
                let start = u32::from(a) & !host;
                self.v4.push((start, start | host));
            }
            IpAddr::V6(a) if len <= 128 => {
                let host = u128::MAX.checked_shr(len).unwrap_or(0);
                let start = u128::from(a) & !host;
                self.v6.push((start, start | host));
            }
            _ => return Err(()),
        }
        Ok(())
    }

    /// Sorts and merges overlapping or adjacent intervals.
    fn finish(mut self) -> RangeSet {
        fn merge<T: Copy + Ord>(v: &mut Vec<(T, T)>, next: impl Fn(T) -> Option<T>) {
            v.sort_unstable();
            let mut out: Vec<(T, T)> = Vec::with_capacity(v.len());
            for &(start, end) in v.iter() {
                if let Some(last) = out.last_mut() {
                    if next(last.1).is_none_or(|n| start <= n) {
                        last.1 = last.1.max(end);
                        continue;
                    }
                }
                out.push((start, end));
            }
            *v = out;
        }
        merge(&mut self.v4, |x: u32| x.checked_add(1));
        merge(&mut self.v6, |x: u128| x.checked_add(1));
        self
    }

    pub(crate) fn contains(&self, addr: IpAddr) -> bool {
        fn find<T: Copy + Ord>(v: &[(T, T)], x: T) -> bool {
            // The last interval starting at or before x.
            let i = v.partition_point(|&(start, _)| start <= x);
            i > 0 && x <= v[i - 1].1
        }
        match addr.to_canonical() {
            IpAddr::V4(a) => find(&self.v4, u32::from(a)),
            IpAddr::V6(a) => find(&self.v6, u128::from(a)),
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }

    fn from_prefixes<'a>(prefixes: impl IntoIterator<Item = &'a str>) -> Result<RangeSet, String> {
        let mut set = RangeSet::default();
        for (i, p) in prefixes.into_iter().enumerate() {
            set.insert(p).map_err(|()| format!("entry {i} is not a valid IP prefix"))?;
        }
        if set.is_empty() {
            return Err("the list has no prefixes".to_string());
        }
        Ok(set.finish())
    }
}

fn json<'a, T: Deserialize<'a>>(bytes: &'a [u8]) -> Result<T, String> {
    // Azure's file starts with a UTF-8 byte order mark.
    let bytes = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
    serde_json::from_slice(bytes).map_err(|e| format!("not the expected JSON: {}", e.classify_name()))
}

trait ClassifyName {
    fn classify_name(&self) -> &'static str;
}

impl ClassifyName for serde_json::Error {
    fn classify_name(&self) -> &'static str {
        match self.classify() {
            serde_json::error::Category::Io => "I/O error",
            serde_json::error::Category::Syntax => "syntax error",
            serde_json::error::Category::Data => "missing or mistyped field",
            serde_json::error::Category::Eof => "truncated",
        }
    }
}

/// AWS `ip-ranges.json`: every prefix of every service. The `AMAZON`
/// service is the superset; the others repeat parts of it.
pub(crate) fn parse_aws(bytes: &[u8]) -> Result<RangeSet, String> {
    #[derive(Deserialize)]
    struct File {
        prefixes: Vec<V4>,
        ipv6_prefixes: Vec<V6>,
    }
    #[derive(Deserialize)]
    struct V4 {
        ip_prefix: String,
    }
    #[derive(Deserialize)]
    struct V6 {
        ipv6_prefix: String,
    }
    let file: File = json(bytes)?;
    RangeSet::from_prefixes(
        file.prefixes
            .iter()
            .map(|p| p.ip_prefix.as_str())
            .chain(file.ipv6_prefixes.iter().map(|p| p.ipv6_prefix.as_str())),
    )
}

/// Google Cloud `cloud.json`: the external ranges available to customers.
/// (`goog.json`, Google's own services, is a different list and not used.)
pub(crate) fn parse_google_cloud(bytes: &[u8]) -> Result<RangeSet, String> {
    #[derive(Deserialize)]
    struct File {
        prefixes: Vec<Prefix>,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Prefix {
        ipv4_prefix: Option<String>,
        ipv6_prefix: Option<String>,
    }
    let file: File = json(bytes)?;
    let mut out = Vec::with_capacity(file.prefixes.len());
    for (i, p) in file.prefixes.iter().enumerate() {
        match (&p.ipv4_prefix, &p.ipv6_prefix) {
            (Some(a), None) | (None, Some(a)) => out.push(a.as_str()),
            _ => return Err(format!("entry {i} needs exactly one of ipv4Prefix and ipv6Prefix")),
        }
    }
    RangeSet::from_prefixes(out)
}

/// Azure service tags (`ServiceTags_Public_*.json`): the `AzureCloud` tag,
/// which covers all of Azure's public address space. Regional tags such as
/// `AzureCloud.<region>` are subsets; other tags are services within it.
pub(crate) fn parse_azure(bytes: &[u8]) -> Result<RangeSet, String> {
    #[derive(Deserialize)]
    struct File {
        values: Vec<Value>,
    }
    #[derive(Deserialize)]
    struct Value {
        name: String,
        properties: Properties,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Properties {
        address_prefixes: Vec<String>,
    }
    let file: File = json(bytes)?;
    let mut tags = file.values.iter().filter(|v| v.name == "AzureCloud");
    let tag = tags.next().ok_or_else(|| "no AzureCloud service tag".to_string())?;
    if tags.next().is_some() {
        return Err("more than one AzureCloud service tag".to_string());
    }
    RangeSet::from_prefixes(tag.properties.address_prefixes.iter().map(String::as_str))
}

/// Oracle Cloud `public_ip_ranges.json`: every region's IPv4 and IPv6
/// CIDRs.
pub(crate) fn parse_oracle(bytes: &[u8]) -> Result<RangeSet, String> {
    #[derive(Deserialize)]
    struct File {
        regions: Vec<Region>,
    }
    #[derive(Deserialize)]
    struct Region {
        cidrs: Vec<Cidr>,
        #[serde(default)]
        ipv6_cidrs: Vec<Cidr>,
    }
    #[derive(Deserialize)]
    struct Cidr {
        cidr: String,
    }
    let file: File = json(bytes)?;
    RangeSet::from_prefixes(
        file.regions.iter().flat_map(|r| r.cidrs.iter().chain(&r.ipv6_cidrs)).map(|c| c.cidr.as_str()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn set_contains_and_merges() {
        let set = RangeSet::from_prefixes([
            "198.51.100.0/26",
            "198.51.100.64/26",
            "198.51.100.200/32",
            "2001:db8::/48",
            "203.0.113.7/24",
        ])
        .unwrap();
        assert_eq!(set.v4.len(), 3);
        assert!(set.contains(ip("198.51.100.0")));
        assert!(set.contains(ip("198.51.100.127")));
        assert!(!set.contains(ip("198.51.100.128")));
        assert!(set.contains(ip("198.51.100.200")));
        assert!(!set.contains(ip("198.51.100.201")));
        // Host bits are masked: 203.0.113.7/24 is 203.0.113.0/24.
        assert!(set.contains(ip("203.0.113.0")));
        assert!(set.contains(ip("203.0.113.255")));
        assert!(!set.contains(ip("192.0.2.1")));
        assert!(set.contains(ip("2001:db8::ffff")));
        assert!(!set.contains(ip("2001:db8:1::1")));
        assert!(set.contains(ip("::ffff:198.51.100.1")));
    }

    #[test]
    fn whole_space_and_single_hosts() {
        let set = RangeSet::from_prefixes(["0.0.0.0/0", "::/0"]).unwrap();
        assert!(set.contains(ip("203.0.113.1")));
        assert!(set.contains(ip("2001:db8::1")));
        let set = RangeSet::from_prefixes(["192.0.2.1/32", "2001:db8::1/128"]).unwrap();
        assert!(set.contains(ip("192.0.2.1")));
        assert!(!set.contains(ip("192.0.2.2")));
        assert!(set.contains(ip("2001:db8::1")));
        assert!(!set.contains(ip("2001:db8::2")));
    }

    #[test]
    fn rejects_bad_prefixes_without_echoing_them() {
        for bad in ["192.0.2.0", "192.0.2.0/33", "2001:db8::/129", "192.0.2.0/-1", "x/8", "192.0.2.0/ 8", ""] {
            let err = RangeSet::from_prefixes([bad]).unwrap_err();
            assert_eq!(err, "entry 0 is not a valid IP prefix", "{bad}");
        }
        assert_eq!(RangeSet::from_prefixes([]).unwrap_err(), "the list has no prefixes");
    }

    #[test]
    fn aws_format() {
        let text = br#"{"syncToken":"1","createDate":"2026-10-01-00-00-00",
            "prefixes":[{"ip_prefix":"198.51.100.0/26","region":"example-1","service":"AMAZON","network_border_group":"example-1"}],
            "ipv6_prefixes":[{"ipv6_prefix":"2001:db8:1::/48","region":"example-1","service":"AMAZON","network_border_group":"example-1"}]}"#;
        let set = parse_aws(text).unwrap();
        assert!(set.contains(ip("198.51.100.1")));
        assert!(set.contains(ip("2001:db8:1::1")));
        assert!(parse_aws(br#"{"prefixes":[]}"#).is_err());
    }

    #[test]
    fn google_format() {
        let text = br#"{"syncToken":"1","creationTime":"x","prefixes":[
            {"ipv4Prefix":"198.51.100.64/26","service":"Google Cloud","scope":"example1"},
            {"ipv6Prefix":"2001:db8:5::/48","service":"Google Cloud","scope":"example1"}]}"#;
        let set = parse_google_cloud(text).unwrap();
        assert!(set.contains(ip("198.51.100.65")));
        assert!(set.contains(ip("2001:db8:5::1")));
        let both = br#"{"prefixes":[{"ipv4Prefix":"198.51.100.64/26","ipv6Prefix":"2001:db8::/32"}]}"#;
        assert!(parse_google_cloud(both).is_err());
    }

    #[test]
    fn azure_format_uses_only_the_azurecloud_tag() {
        let text = "\u{feff}{\"changeNumber\":1,\"cloud\":\"Public\",\"values\":[\
            {\"name\":\"AzureCloud\",\"id\":\"AzureCloud\",\"properties\":{\"addressPrefixes\":[\"198.51.100.128/26\"]}},\
            {\"name\":\"AzureFrontDoor.Frontend\",\"id\":\"x\",\"properties\":{\"addressPrefixes\":[\"192.0.2.0/25\"]}}]}";
        let set = parse_azure(text.as_bytes()).unwrap();
        assert!(set.contains(ip("198.51.100.129")));
        assert!(!set.contains(ip("192.0.2.1")));
        assert!(parse_azure(br#"{"values":[]}"#).is_err());
    }

    #[test]
    fn oracle_format() {
        let text = br#"{"last_updated_timestamp":"x","regions":[{"region":"example-4",
            "cidrs":[{"cidr":"198.51.100.192/27","tags":["OCI"]}],"ipv6_cidrs":[{"cidr":"2001:db8:6::/48","tags":["OCI"]}]}]}"#;
        let set = parse_oracle(text).unwrap();
        assert!(set.contains(ip("198.51.100.200")));
        assert!(set.contains(ip("2001:db8:6::1")));
    }

    #[test]
    fn json_errors_do_not_quote_input() {
        let err = parse_aws(b"{\"prefixes\": [\"203.0.113.5\"]}").unwrap_err();
        assert!(!err.contains("203.0.113"), "{err}");
    }
}
