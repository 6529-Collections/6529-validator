//! Provider classes and the curated ASN table.
//!
//! P53 §15.3: provider shares come from the providers' published address
//! lists, then the network that announces an address, then "unknown",
//! never "not cloud". This module holds the second step's table. The first
//! step is in `ranges.rs`.

use std::fmt;

use serde::{Deserialize, Serialize};

/// What kind of network a validator's public address belongs to.
///
/// New providers may be added; the enum is `#[non_exhaustive]` so that
/// adding one does not break callers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ProviderClass {
    /// Amazon Web Services.
    Aws,
    /// Google Cloud.
    GoogleCloud,
    /// Microsoft Azure.
    Azure,
    /// Oracle Cloud Infrastructure.
    Oracle,
    /// Hetzner.
    Hetzner,
    /// OVHcloud.
    Ovh,
    /// DigitalOcean.
    #[serde(rename = "digitalocean")]
    DigitalOcean,
    /// Linode, now Akamai Connected Cloud.
    LinodeAkamai,
    /// Vultr.
    Vultr,
    /// Scaleway.
    Scaleway,
    /// Contabo.
    Contabo,
    /// Alibaba Cloud.
    Alibaba,
    /// Tencent Cloud.
    Tencent,
    /// A hosting or cloud provider not named above.
    OtherHosting,
    /// A residential internet service provider. Never inferred by this
    /// crate's bundled data, which cannot tell home lines from others; set
    /// by the operator.
    ResidentialIsp,
    /// A mobile carrier. Like [`ProviderClass::ResidentialIsp`], set by the
    /// operator only.
    MobileCarrier,
    /// Not known. Never read as "not cloud" (D124).
    Unknown,
}

impl ProviderClass {
    /// Every class, in declaration order.
    pub const ALL: [ProviderClass; 17] = [
        ProviderClass::Aws,
        ProviderClass::GoogleCloud,
        ProviderClass::Azure,
        ProviderClass::Oracle,
        ProviderClass::Hetzner,
        ProviderClass::Ovh,
        ProviderClass::DigitalOcean,
        ProviderClass::LinodeAkamai,
        ProviderClass::Vultr,
        ProviderClass::Scaleway,
        ProviderClass::Contabo,
        ProviderClass::Alibaba,
        ProviderClass::Tencent,
        ProviderClass::OtherHosting,
        ProviderClass::ResidentialIsp,
        ProviderClass::MobileCarrier,
        ProviderClass::Unknown,
    ];

    /// Whether the class is a hosting or cloud provider: `Some(true)` for
    /// the named providers and [`ProviderClass::OtherHosting`],
    /// `Some(false)` for residential and mobile networks, and `None` for
    /// [`ProviderClass::Unknown`], which D124 says is never "not cloud".
    pub fn hosting(&self) -> Option<bool> {
        match self {
            ProviderClass::ResidentialIsp | ProviderClass::MobileCarrier => Some(false),
            ProviderClass::Unknown => None,
            _ => Some(true),
        }
    }

    /// A label for people, such as "Google Cloud" or "residential ISP".
    pub fn label(&self) -> &'static str {
        match self {
            ProviderClass::Aws => "AWS",
            ProviderClass::GoogleCloud => "Google Cloud",
            ProviderClass::Azure => "Azure",
            ProviderClass::Oracle => "Oracle Cloud",
            ProviderClass::Hetzner => "Hetzner",
            ProviderClass::Ovh => "OVHcloud",
            ProviderClass::DigitalOcean => "DigitalOcean",
            ProviderClass::LinodeAkamai => "Linode/Akamai",
            ProviderClass::Vultr => "Vultr",
            ProviderClass::Scaleway => "Scaleway",
            ProviderClass::Contabo => "Contabo",
            ProviderClass::Alibaba => "Alibaba Cloud",
            ProviderClass::Tencent => "Tencent Cloud",
            ProviderClass::OtherHosting => "other hosting",
            ProviderClass::ResidentialIsp => "residential ISP",
            ProviderClass::MobileCarrier => "mobile carrier",
            ProviderClass::Unknown => "unknown",
        }
    }
}

impl fmt::Display for ProviderClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// One row of the curated ASN table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AsnEntry {
    /// The autonomous system number.
    pub asn: u32,
    /// The class every address it announces gets.
    pub class: ProviderClass,
    /// Short name of the network operator. Several ASNs can share a name.
    /// The lookup uses the ASN, class and mixed flag only.
    pub holder: &'static str,
    /// The network also carries the provider's own non-cloud services
    /// (Google's AS15169 and AS19527, Microsoft's AS8068 and AS8075). Such a
    /// row labels an address only when that provider's published list is
    /// not loaded (when the list is loaded and the address is not on it,
    /// the provider itself says the address is not a customer machine), and
    /// then only with confidence `single`, never `agreed`: two databases
    /// naming the same ASN do not make the address a cloud one.
    pub mixed: bool,
}

const fn row(asn: u32, class: ProviderClass, holder: &'static str) -> AsnEntry {
    AsnEntry { asn, class, holder, mixed: false }
}

const fn mixed(asn: u32, class: ProviderClass, holder: &'static str) -> AsnEntry {
    AsnEntry { asn, class, holder, mixed: true }
}

/// The curated ASN table, sorted by ASN.
///
/// The operator names and classifications were checked against IPtoASN
/// and DB-IP. See the network provider section of `crates/geo/DATA-LICENSES.md`
/// for the source files and the review procedure.
///
/// Only hosting and cloud networks are listed. An access network can
/// serve homes, offices and data centres. An ASN alone cannot distinguish
/// them. We omit OVH Telecom (AS35540), Akamai's CDN networks and Amazon's
/// corporate network (AS7224).
pub const ASN_TABLE: &[AsnEntry] = &[
    mixed(8068, ProviderClass::Azure, "Microsoft"),
    mixed(8075, ProviderClass::Azure, "Microsoft"),
    row(8560, ProviderClass::OtherHosting, "IONOS"),
    row(8987, ProviderClass::Aws, "Amazon"),
    row(12876, ProviderClass::Scaleway, "Scaleway"),
    row(14061, ProviderClass::DigitalOcean, "DigitalOcean"),
    row(14618, ProviderClass::Aws, "Amazon"),
    mixed(15169, ProviderClass::GoogleCloud, "Google"),
    row(16276, ProviderClass::Ovh, "OVHcloud"),
    row(16509, ProviderClass::Aws, "Amazon"),
    mixed(19527, ProviderClass::GoogleCloud, "Google"),
    row(20473, ProviderClass::Vultr, "Vultr"),
    row(24940, ProviderClass::Hetzner, "Hetzner"),
    row(30633, ProviderClass::OtherHosting, "Leaseweb"),
    row(31898, ProviderClass::Oracle, "Oracle"),
    row(36351, ProviderClass::OtherHosting, "IBM"),
    row(37963, ProviderClass::Alibaba, "Alibaba"),
    row(40021, ProviderClass::Contabo, "Contabo"),
    row(45090, ProviderClass::Tencent, "Tencent"),
    row(45102, ProviderClass::Alibaba, "Alibaba"),
    row(47583, ProviderClass::OtherHosting, "Hostinger"),
    row(51167, ProviderClass::Contabo, "Contabo"),
    row(54825, ProviderClass::OtherHosting, "Packet"),
    row(59253, ProviderClass::OtherHosting, "Leaseweb"),
    row(59642, ProviderClass::OtherHosting, "Cherry Servers"),
    row(60781, ProviderClass::OtherHosting, "Leaseweb"),
    row(63949, ProviderClass::LinodeAkamai, "Akamai"),
    row(132203, ProviderClass::Tencent, "Tencent"),
    row(136907, ProviderClass::OtherHosting, "Huawei"),
    row(141995, ProviderClass::Contabo, "Contabo"),
    row(197540, ProviderClass::OtherHosting, "netcup"),
    row(212317, ProviderClass::Hetzner, "Hetzner"),
    row(213230, ProviderClass::Hetzner, "Hetzner"),
    row(215859, ProviderClass::Hetzner, "Hetzner"),
    row(396356, ProviderClass::OtherHosting, "Latitude.sh"),
    row(396982, ProviderClass::GoogleCloud, "Google"),
];

/// The table row for an ASN, if any.
pub fn asn_entry(asn: u32) -> Option<&'static AsnEntry> {
    ASN_TABLE.binary_search_by_key(&asn, |e| e.asn).ok().map(|i| &ASN_TABLE[i])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_is_sorted_without_duplicates() {
        for pair in ASN_TABLE.windows(2) {
            assert!(pair[0].asn < pair[1].asn, "{} then {}", pair[0].asn, pair[1].asn);
        }
    }

    #[test]
    fn table_never_claims_residential_or_mobile() {
        for e in ASN_TABLE {
            assert_eq!(e.class.hosting(), Some(true), "AS{}", e.asn);
        }
    }

    #[test]
    fn every_named_provider_has_a_row() {
        for class in ProviderClass::ALL {
            let expected = class.hosting() == Some(true) && class != ProviderClass::OtherHosting;
            let has = ASN_TABLE.iter().any(|e| e.class == class);
            if expected {
                assert!(has, "{class:?}");
            }
        }
    }

    #[test]
    fn serde_names() {
        let names: Vec<String> = ProviderClass::ALL.iter().map(|c| serde_json::to_string(c).unwrap()).collect();
        assert_eq!(
            names.join(","),
            "\"aws\",\"google_cloud\",\"azure\",\"oracle\",\"hetzner\",\"ovh\",\"digitalocean\",\
             \"linode_akamai\",\"vultr\",\"scaleway\",\"contabo\",\"alibaba\",\"tencent\",\
             \"other_hosting\",\"residential_isp\",\"mobile_carrier\",\"unknown\""
        );
        for class in ProviderClass::ALL {
            let text = serde_json::to_string(&class).unwrap();
            assert_eq!(serde_json::from_str::<ProviderClass>(&text).unwrap(), class);
        }
    }

    #[test]
    fn hosting_never_reads_unknown_as_not_cloud() {
        assert_eq!(ProviderClass::Unknown.hosting(), None);
        assert_eq!(ProviderClass::ResidentialIsp.hosting(), Some(false));
        assert_eq!(ProviderClass::MobileCarrier.hosting(), Some(false));
        assert_eq!(ProviderClass::OtherHosting.hosting(), Some(true));
        assert_eq!(ProviderClass::Hetzner.hosting(), Some(true));
    }
}
