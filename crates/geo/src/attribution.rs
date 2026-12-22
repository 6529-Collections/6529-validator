//! The attributions the interface must show, word for word.
//!
//! DB-IP (CC BY 4.0) requires a link back to DB-IP.com on every page that
//! shows a result from its data; IPinfo (CC BY-SA 4.0) asks for credit as
//! the data source; the state name table, compiled into the crate, holds
//! GeoNames admin1 names (CC BY 4.0); the metro list draws on UN DESA's
//! World Urbanization Prospects (CC BY 3.0 IGO). `DATA-LICENSES.md` cites
//! the pages these terms come from.

use crate::location::Source;

/// One attribution: the exact words to show, and where they link.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Attribution {
    /// A stable identifier, such as `"dbip"`.
    pub id: &'static str,
    /// The words to show, exactly.
    pub text: &'static str,
    /// The address the words link to.
    pub link: &'static str,
    /// The same as HTML, where the publisher gives a snippet.
    pub html: &'static str,
    /// The licence's short name.
    pub licence: &'static str,
    /// The licence's address.
    pub licence_link: &'static str,
    /// What the interface shows that needs this attribution.
    pub shown_with: &'static str,
    /// The labels' sources this attribution covers; empty for the metro
    /// list, which is not a label source.
    pub sources: &'static [Source],
}

const ALL: [Attribution; 4] = [
    Attribution {
        id: "dbip",
        text: "IP Geolocation by DB-IP",
        link: "https://db-ip.com",
        html: "<a href='https://db-ip.com'>IP Geolocation by DB-IP</a>",
        licence: "CC BY 4.0",
        licence_link: "https://creativecommons.org/licenses/by/4.0/",
        shown_with: "the detected country, state and provider class. The state table is \
                     DB-IP IP-to-City Lite trimmed to nine countries, with state names mapped to \
                     ISO 3166-2 codes",
        sources: &[Source::DbipCountryLite, Source::DbipAsnLite, Source::DbipCityLite],
    },
    Attribution {
        id: "ipinfo",
        text: "IP address data is powered by IPinfo",
        link: "https://ipinfo.io",
        html: "<a href=\"https://ipinfo.io\">IP address data is powered by IPinfo</a>",
        licence: "CC BY-SA 4.0",
        licence_link: "https://creativecommons.org/licenses/by-sa/4.0/",
        shown_with: "the detected country and provider class",
        sources: &[Source::IpinfoLite],
    },
    Attribution {
        id: "geonames",
        text: "Contains GeoNames data, geonames.org",
        link: "https://www.geonames.org/",
        html: "Contains <a href=\"https://www.geonames.org/\">GeoNames</a> data, geonames.org",
        licence: "CC BY 4.0",
        licence_link: "https://creativecommons.org/licenses/by/4.0/",
        shown_with: "the detected state, and wherever the software's licences are listed. The state name table \
                     (tables/states.tsv, compiled into the crate) holds GeoNames admin1 names, which map \
                     DB-IP's state names to ISO 3166-2 codes",
        sources: &[Source::DbipCityLite],
    },
    Attribution {
        id: "un-wup-2018",
        text: "Metro areas: United Nations, Department of Economic and Social Affairs, Population \
               Division (2018). World Urbanization Prospects: The 2018 Revision",
        link: "https://population.un.org/wup/",
        html: "Metro areas: <a href=\"https://population.un.org/wup/\">United Nations, Department of \
               Economic and Social Affairs, Population Division (2018). World Urbanization \
               Prospects: The 2018 Revision</a>",
        licence: "CC BY 3.0 IGO",
        licence_link: "https://creativecommons.org/licenses/by/3.0/igo/",
        shown_with: "the list of metro areas the operator chooses from",
        sources: &[],
    },
];

/// Every attribution the interface may need: DB-IP, IPinfo, GeoNames (the
/// state name table) and the metro list's source.
/// [`crate::Databases::attribution`] gives the ones for the data actually
/// loaded.
pub fn attribution() -> &'static [Attribution] {
    &ALL
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_texts() {
        let by_id = |id: &str| attribution().iter().find(|a| a.id == id).unwrap();
        let dbip = by_id("dbip");
        assert_eq!(dbip.text, "IP Geolocation by DB-IP");
        assert_eq!(dbip.html, "<a href='https://db-ip.com'>IP Geolocation by DB-IP</a>");
        assert_eq!(by_id("ipinfo").text, "IP address data is powered by IPinfo");
        // The state name table's GeoNames aliases are CC BY 4.0 and ship in
        // every build.
        let geonames = by_id("geonames");
        assert_eq!(geonames.text, "Contains GeoNames data, geonames.org");
        assert_eq!(
            (geonames.licence, geonames.licence_link),
            ("CC BY 4.0", "https://creativecommons.org/licenses/by/4.0/")
        );
        assert_eq!(geonames.sources, [Source::DbipCityLite]);
        assert!(by_id("un-wup-2018").text.contains("World Urbanization Prospects"));
        for a in attribution() {
            assert!(a.html.contains(a.link), "{}", a.id);
            assert!(a.link.starts_with("https://") && a.licence_link.starts_with("https://"), "{}", a.id);
        }
    }
}
