//! Provider mapping: published lists first, then the announcing network
//! through the curated ASN table, then "unknown" (P53 §15.3, D124).

mod common;

use common::{databases, secret};
use geo::{asn_entry, Confidence, Databases, ProviderClass, ProviderLabel, ProviderStep, Source, ASN_TABLE};

fn provider(dbs: &Databases, addr: &str) -> ProviderLabel {
    dbs.lookup(&secret(addr)).unwrap().provider
}

#[test]
fn published_lists_label_their_providers() {
    let dbs = databases();
    for (addr, class, source) in [
        ("198.51.100.10", ProviderClass::Aws, Source::AwsIpRanges),
        ("2001:db8:1::10", ProviderClass::Aws, Source::AwsIpRanges),
        ("198.51.100.70", ProviderClass::GoogleCloud, Source::GoogleCloudRanges),
        ("198.51.100.130", ProviderClass::Azure, Source::AzureServiceTags),
        ("2001:db8:4::10", ProviderClass::Azure, Source::AzureServiceTags),
        ("198.51.100.200", ProviderClass::Oracle, Source::OracleIpRanges),
    ] {
        let p = provider(&dbs, addr);
        assert_eq!(p.class, class, "{addr}");
        assert_eq!(p.step, ProviderStep::PublishedList, "{addr}");
        assert_eq!(p.confidence, Confidence::Single, "{addr}");
        assert_eq!(p.sources, [source], "{addr}");
    }
}

#[test]
fn only_the_azurecloud_tag_counts() {
    // 192.0.2.0/25 is in the fixture's AzureFrontDoor.Frontend tag only.
    let p = provider(&databases(), "192.0.2.10");
    assert_eq!(p.class, ProviderClass::Unknown);
}

#[test]
fn overlapping_lists_conflict() {
    // 198.51.100.240/28 is in both the AWS and the Oracle fixture lists.
    let p = provider(&databases(), "198.51.100.245");
    assert_eq!(p.class, ProviderClass::Unknown);
    assert_eq!(p.step, ProviderStep::Unlabelled);
    assert_eq!(p.confidence, Confidence::Conflict);
    assert_eq!(p.sources, [Source::AwsIpRanges, Source::OracleIpRanges]);
}

#[test]
fn asn_step_agreed() {
    // DB-IP and IPinfo both say AS24940.
    let p = provider(&databases(), "203.0.113.10");
    assert_eq!(p.class, ProviderClass::Hetzner);
    assert_eq!(p.step, ProviderStep::Asn);
    assert_eq!(p.confidence, Confidence::Agreed);
    assert_eq!(p.sources, [Source::DbipAsnLite, Source::IpinfoLite]);
}

#[test]
fn asn_step_single() {
    // Only DB-IP has an ASN (AS14061); IPinfo's record has none.
    let p = provider(&databases(), "203.0.113.70");
    assert_eq!(p.class, ProviderClass::DigitalOcean);
    assert_eq!(p.step, ProviderStep::Asn);
    assert_eq!(p.confidence, Confidence::Single);
    assert_eq!(p.sources, [Source::DbipAsnLite]);
}

#[test]
fn asn_step_conflict_never_guesses() {
    // DB-IP says AS24940 (Hetzner), IPinfo says AS16276 (OVH).
    let p = provider(&databases(), "203.0.113.200");
    assert_eq!(p.class, ProviderClass::Unknown);
    assert_eq!(p.confidence, Confidence::Conflict);
    assert_eq!(p.sources, [Source::DbipAsnLite, Source::IpinfoLite]);
    // Either database alone labels it.
    let p = provider(&databases().without(Source::IpinfoLite), "203.0.113.200");
    assert_eq!(p.class, ProviderClass::Hetzner);
    let p = provider(&databases().without(Source::DbipAsnLite), "203.0.113.200");
    assert_eq!(p.class, ProviderClass::Ovh);
}

#[test]
fn unlisted_asns_are_unknown_not_residential() {
    // Documentation ASNs (RFC 5398), which the table does not list.
    for addr in ["198.51.100.10", "2001:db8::10"] {
        let dbs = databases().without(Source::AwsIpRanges);
        let p = provider(&dbs, addr);
        assert_eq!(p.class, ProviderClass::Unknown, "{addr}");
        assert_eq!(p.confidence, Confidence::Missing, "{addr}");
        assert_eq!(p.class.hosting(), None);
    }
}

#[test]
fn mixed_asns_defer_to_the_providers_list() {
    // 2001:db8:2::/48 is AS15169 (Google) in both databases, but not in the
    // loaded Google Cloud list: Google itself says it is not a cloud
    // address.
    let p = provider(&databases(), "2001:db8:2::10");
    assert_eq!(p.class, ProviderClass::Unknown);
    assert_eq!(p.confidence, Confidence::Missing);
    // Without the list, the ASN labels it, but only as single: both
    // databases name AS15169, yet that does not make the address a cloud
    // one, since Google runs its own services there too.
    let p = provider(&databases().without(Source::GoogleCloudRanges), "2001:db8:2::10");
    assert_eq!(p.class, ProviderClass::GoogleCloud);
    assert_eq!(p.step, ProviderStep::Asn);
    assert_eq!(p.confidence, Confidence::Single);
    assert_eq!(p.sources, [Source::DbipAsnLite, Source::IpinfoLite]);

    // The same for Microsoft's AS8075 and the Azure service tags.
    assert_eq!(provider(&databases(), "2001:db8:3::10").class, ProviderClass::Unknown);
    let p = provider(&databases().without(Source::AzureServiceTags), "2001:db8:3::10");
    assert_eq!(p.class, ProviderClass::Azure);
    assert_eq!(p.confidence, Confidence::Single);
}

#[test]
fn mixed_asns_never_yield_agreed() {
    // Every mixed row: Google's AS15169 and AS19527, Microsoft's AS8068 and
    // AS8075.
    let mixed: Vec<u32> = ASN_TABLE.iter().filter(|e| e.mixed).map(|e| e.asn).collect();
    assert_eq!(mixed, [8068, 8075, 15169, 19527]);
    // An unmixed ASN named by both databases is agreed (AS24940, Hetzner).
    assert_eq!(provider(&databases(), "203.0.113.10").confidence, Confidence::Agreed);
}

#[test]
fn published_list_wins_over_the_asn() {
    // 198.51.100.0/26 is on AWS's list though both databases name a
    // documentation ASN: the list decides (bring-your-own-IP space looks
    // like this the other way round).
    let p = provider(&databases(), "198.51.100.10");
    assert_eq!(p.class, ProviderClass::Aws);
    assert_eq!(p.step, ProviderStep::PublishedList);
}

#[test]
fn asn_table_lookups() {
    let expected = [
        (8068, ProviderClass::Azure),
        (8075, ProviderClass::Azure),
        (8560, ProviderClass::OtherHosting),
        (8987, ProviderClass::Aws),
        (12876, ProviderClass::Scaleway),
        (14061, ProviderClass::DigitalOcean),
        (14618, ProviderClass::Aws),
        (15169, ProviderClass::GoogleCloud),
        (16276, ProviderClass::Ovh),
        (16509, ProviderClass::Aws),
        (19527, ProviderClass::GoogleCloud),
        (20473, ProviderClass::Vultr),
        (24940, ProviderClass::Hetzner),
        (30633, ProviderClass::OtherHosting),
        (31898, ProviderClass::Oracle),
        (36351, ProviderClass::OtherHosting),
        (37963, ProviderClass::Alibaba),
        (40021, ProviderClass::Contabo),
        (45090, ProviderClass::Tencent),
        (45102, ProviderClass::Alibaba),
        (47583, ProviderClass::OtherHosting),
        (51167, ProviderClass::Contabo),
        (54825, ProviderClass::OtherHosting),
        (59253, ProviderClass::OtherHosting),
        (59642, ProviderClass::OtherHosting),
        (60781, ProviderClass::OtherHosting),
        (63949, ProviderClass::LinodeAkamai),
        (132203, ProviderClass::Tencent),
        (136907, ProviderClass::OtherHosting),
        (141995, ProviderClass::Contabo),
        (197540, ProviderClass::OtherHosting),
        (212317, ProviderClass::Hetzner),
        (213230, ProviderClass::Hetzner),
        (215859, ProviderClass::Hetzner),
        (396356, ProviderClass::OtherHosting),
        (396982, ProviderClass::GoogleCloud),
    ];
    assert_eq!(ASN_TABLE.len(), expected.len());
    for (asn, class) in expected {
        assert_eq!(asn_entry(asn).map(|e| e.class), Some(class), "AS{asn}");
    }
    // OVH Telecom is an ISP, not OVHcloud hosting; documentation ASNs are
    // nobody.
    for asn in [35540, 64496, 64511, 0] {
        assert_eq!(asn_entry(asn), None, "AS{asn}");
    }
    assert!(asn_entry(15169).unwrap().mixed);
    assert!(!asn_entry(16509).unwrap().mixed);
    for e in ASN_TABLE {
        assert!(!e.holder.is_empty(), "AS{}", e.asn);
    }
}

/// A cloud region table in scripts/cloud_regions.py's format: AWS's
/// 198.51.100.0/26 in eu-central-1, Hetzner's 203.0.113.0/24 in
/// Falkenstein.
fn regions() -> geo::CloudRegions {
    let mut b = b"6529-cloud-regions 1
"
    .to_vec();
    b.extend(2u16.to_be_bytes());
    b.extend([1, 12]);
    b.extend(b"eu-central-1--");
    b.extend([2, 11]);
    b.extend(b"FalkensteinDE");
    b.push(2);
    for (id, first, last, place) in
        [(1u8, [198, 51, 100, 0], [198, 51, 100, 63], 0u16), (8, [203, 0, 113, 0], [203, 0, 113, 255], 1)]
    {
        b.push(id);
        b.extend(1u32.to_be_bytes());
        b.extend(first);
        b.extend(last);
        b.extend(place.to_be_bytes());
        b.extend(0u32.to_be_bytes());
    }
    geo::CloudRegions::from_bytes(b).unwrap()
}

/// B78: a data center's address gets the region or city its provider's
/// list gives, an address of no provider none, and the region stays out
/// of the payload.
#[test]
fn a_data_centers_address_gets_its_region() {
    use geo::{CountryCode, Settings};
    let dbs = databases().with_cloud_regions(regions());
    let aws = dbs.lookup(&secret("198.51.100.10")).unwrap();
    assert_eq!(aws.provider.class, ProviderClass::Aws);
    let r = aws.region.clone().expect("a region");
    assert_eq!((r.label(), r.country), ("Frankfurt (eu-central-1)".to_string(), CountryCode::new("DE")));
    let payload = serde_json::to_string(&aws.payload(&Settings::default())).unwrap();
    assert!(!payload.contains("eu-central-1") && !payload.contains("Frankfurt"), "{payload}");
    // Hetzner by its ASN: the geofeed's city.
    let h = dbs.lookup(&secret("203.0.113.10")).unwrap();
    assert_eq!((h.provider.class, h.region.map(|r| r.label())), (ProviderClass::Hetzner, Some("Falkenstein".into())));
    // In AWS's list, past the table's range: no region.
    assert_eq!(dbs.lookup(&secret("198.51.100.70")).unwrap().region, None);
    // No provider: no region.
    assert_eq!(dbs.lookup(&secret("192.0.2.200")).unwrap().region, None);
}
