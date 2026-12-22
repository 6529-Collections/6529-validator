// Command gen writes the geo crate's test data: in tests/fixtures/data, three
// small MMDB files in the schemas of DB-IP IP-to-Country Lite, DB-IP
// IP-to-ASN Lite and IPinfo Lite and four provider lists in the formats of
// AWS, Google Cloud, Azure and Oracle Cloud; and, in tests/fixtures, a small
// MMDB file in the schema of DB-IP IP-to-City Lite, from which
// scripts/fetch_data.py --regenerate-fixtures builds the state table
// (data/dbip-city-states.bin) and writes data/manifest.json.
//
// Every network is a documentation range (RFC 5737, RFC 3849). ASNs that
// should be unknown are documentation ASNs (RFC 5398); the others are the
// real ASNs of the providers the tests expect, so the curated ASN table is
// exercised. The MMDB files are written with MaxMind's own writer and a fixed
// build time, so the output is reproducible.
//
// Run from this directory: go run .
package main

import (
	"fmt"
	"net"
	"os"
	"path/filepath"

	"github.com/maxmind/mmdbwriter"
	"github.com/maxmind/mmdbwriter/mmdbtype"
)

// 2026-10-01T00:00:00Z.
const buildEpoch = 1790812800

const outDir = "../data"

type entry struct {
	network string
	value   mmdbtype.DataType
}

func dbipCountry(iso, name, continent string) mmdbtype.Map {
	return mmdbtype.Map{
		"continent": mmdbtype.Map{
			"code":  mmdbtype.String(continent),
			"names": mmdbtype.Map{"en": mmdbtype.String(continent)},
		},
		"country": mmdbtype.Map{
			"iso_code":             mmdbtype.String(iso),
			"is_in_european_union": mmdbtype.Bool(iso == "DE" || iso == "FR" || iso == "NL"),
			"names":                mmdbtype.Map{"en": mmdbtype.String(name)},
		},
	}
}

func dbipAsn(asn uint32, org string) mmdbtype.Map {
	return mmdbtype.Map{
		"autonomous_system_number":       mmdbtype.Uint32(asn),
		"autonomous_system_organization": mmdbtype.String(org),
	}
}

func ipinfo(asn, asName, asDomain, cc, country, continentCode, continent string) mmdbtype.Map {
	m := mmdbtype.Map{
		"country_code":   mmdbtype.String(cc),
		"country":        mmdbtype.String(country),
		"continent_code": mmdbtype.String(continentCode),
		"continent":      mmdbtype.String(continent),
	}
	if asn != "" {
		m["asn"] = mmdbtype.String(asn)
		m["as_name"] = mmdbtype.String(asName)
		m["as_domain"] = mmdbtype.String(asDomain)
	}
	return m
}

func dbipCity(iso string, subdivision mmdbtype.Map) mmdbtype.Map {
	m := mmdbtype.Map{
		"city":    mmdbtype.Map{"names": mmdbtype.Map{"en": mmdbtype.String("Example")}},
		"country": mmdbtype.Map{"iso_code": mmdbtype.String(iso)},
		"location": mmdbtype.Map{
			"latitude":  mmdbtype.Float64(0),
			"longitude": mmdbtype.Float64(0),
		},
	}
	if subdivision != nil {
		m["subdivisions"] = mmdbtype.Slice{subdivision}
	}
	return m
}

func named(name string) mmdbtype.Map {
	return mmdbtype.Map{"names": mmdbtype.Map{"en": mmdbtype.String(name)}}
}

func writeMmdb(name, dbType string, entries []entry) {
	tree, err := mmdbwriter.New(mmdbwriter.Options{
		BuildEpoch:              buildEpoch,
		DatabaseType:            dbType,
		Description:             map[string]string{"en": "geo crate test fixture, documentation ranges only"},
		IncludeReservedNetworks: true,
		IPVersion:               6,
		Languages:               []string{"en"},
		RecordSize:              24,
	})
	check(err)
	for _, e := range entries {
		_, network, err := net.ParseCIDR(e.network)
		check(err)
		check(tree.Insert(network, e.value))
	}
	f, err := os.Create(name)
	check(err)
	_, err = tree.WriteTo(f)
	check(err)
	check(f.Close())
}

func writeText(name, text string) {
	check(os.WriteFile(filepath.Join(outDir, name), []byte(text), 0o644))
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

const aws = `{
  "syncToken": "1790812800",
  "createDate": "2026-10-01-00-00-00",
  "prefixes": [
    {"ip_prefix": "198.51.100.0/26", "region": "example-1", "service": "AMAZON", "network_border_group": "example-1"},
    {"ip_prefix": "198.51.100.0/26", "region": "example-1", "service": "EC2", "network_border_group": "example-1"},
    {"ip_prefix": "198.51.100.240/28", "region": "example-2", "service": "AMAZON", "network_border_group": "example-2"}
  ],
  "ipv6_prefixes": [
    {"ipv6_prefix": "2001:db8:1::/48", "region": "example-3", "service": "AMAZON", "network_border_group": "example-3"}
  ]
}
`

const googleCloud = `{
  "syncToken": "1790812800",
  "creationTime": "2026-10-01T00:00:00.000000",
  "prefixes": [
    {"ipv4Prefix": "198.51.100.64/26", "service": "Google Cloud", "scope": "example1"}
  ]
}
`

// The real file starts with a UTF-8 byte order mark; so does this one.
const azure = "\ufeff" + `{
  "changeNumber": 1,
  "cloud": "Public",
  "values": [
    {"name": "AzureCloud", "id": "AzureCloud", "properties": {"changeNumber": 1, "region": "", "regionId": 0, "platform": "Azure", "systemService": "", "addressPrefixes": ["198.51.100.128/26", "2001:db8:4::/48"], "networkFeatures": ["API", "NSG"]}},
    {"name": "AzureCloud.examplewest", "id": "AzureCloud.examplewest", "properties": {"changeNumber": 1, "region": "examplewest", "regionId": 18, "platform": "Azure", "systemService": "", "addressPrefixes": ["198.51.100.128/27"], "networkFeatures": ["API", "NSG"]}},
    {"name": "AzureFrontDoor.Frontend", "id": "AzureFrontDoor.Frontend", "properties": {"changeNumber": 1, "region": "", "regionId": 0, "platform": "Azure", "systemService": "AzureFrontDoor", "addressPrefixes": ["192.0.2.0/25"], "networkFeatures": ["API", "NSG"]}}
  ]
}
`

const oracle = `{
  "last_updated_timestamp": "2026-10-01T00:00:00.000000",
  "regions": [
    {"region": "example-4", "cidrs": [{"cidr": "198.51.100.192/26", "tags": ["OCI"]}], "ipv6_cidrs": []}
  ]
}
`

func main() {
	check(os.MkdirAll(outDir, 0o755))

	data := func(name string) string { return filepath.Join(outDir, name) }

	writeMmdb(data("dbip-country-lite.mmdb"), "DBIP-Country-Lite", []entry{
		{"203.0.113.0/24", dbipCountry("DE", "Germany", "EU")},
		{"198.51.100.0/24", dbipCountry("US", "United States", "NA")},
		{"192.0.2.0/25", dbipCountry("FR", "France", "EU")},
		{"192.0.2.128/26", dbipCountry("NL", "Netherlands", "EU")},
		// DB-IP's "unknown".
		{"192.0.2.192/27", dbipCountry("ZZ", "Unknown", "")},
		// 192.0.2.224/27 is in no file.
		{"2001:db8::/32", dbipCountry("JP", "Japan", "AS")},
		{"2001:db8:5::/48", dbipCountry("IN", "India", "AS")},
		{"2001:db8:6::/48", dbipCountry("AR", "Argentina", "SA")},
		{"2001:db8:7::/48", dbipCountry("RU", "Russia", "EU")},
		// A home line in Greece (its global IPv6 address): the owner's case.
		{"2001:db8:8::/48", dbipCountry("GR", "Greece", "EU")},
	})

	writeMmdb(data("dbip-asn-lite.mmdb"), "DBIP-ASN-Lite (compat=GeoLite2-ASN)", []entry{
		{"203.0.113.0/26", dbipAsn(24940, "Hetzner Online GmbH")},
		{"203.0.113.64/26", dbipAsn(14061, "DigitalOcean, LLC")},
		{"203.0.113.128/25", dbipAsn(24940, "Hetzner Online GmbH")},
		{"198.51.100.0/24", dbipAsn(64496, "Documentation ASN")},
		{"192.0.2.0/25", dbipAsn(64497, "Documentation ASN")},
		{"2001:db8::/32", dbipAsn(64498, "Documentation ASN")},
		{"2001:db8:2::/48", dbipAsn(15169, "Google LLC")},
		{"2001:db8:3::/48", dbipAsn(8075, "Microsoft Corporation")},
	})

	writeMmdb(data("ipinfo-lite.mmdb"), "ipinfo lite fixture", []entry{
		{"203.0.113.0/26", ipinfo("AS24940", "Hetzner Online GmbH", "hetzner.com", "DE", "Germany", "EU", "Europe")},
		{"203.0.113.64/26", ipinfo("", "", "", "DE", "Germany", "EU", "Europe")},
		{"203.0.113.128/25", ipinfo("AS16276", "OVH SAS", "ovhcloud.com", "DE", "Germany", "EU", "Europe")},
		{"198.51.100.0/24", ipinfo("AS64496", "Documentation ASN", "example.net", "US", "United States", "NA", "North America")},
		{"192.0.2.0/25", ipinfo("AS64497", "Documentation ASN", "example.net", "BE", "Belgium", "EU", "Europe")},
		{"2001:db8::/32", ipinfo("AS64498", "Documentation ASN", "example.net", "JP", "Japan", "AS", "Asia")},
		{"2001:db8:2::/48", ipinfo("AS15169", "Google LLC", "google.com", "JP", "Japan", "AS", "Asia")},
		{"2001:db8:3::/48", ipinfo("AS8075", "Microsoft Corporation", "microsoft.com", "JP", "Japan", "AS", "Asia")},
		{"2001:db8:5::/48", ipinfo("AS64499", "Documentation ASN", "example.net", "IN", "India", "AS", "Asia")},
		{"2001:db8:6::/48", ipinfo("AS64499", "Documentation ASN", "example.net", "AR", "Argentina", "SA", "South America")},
		{"2001:db8:7::/48", ipinfo("AS64499", "Documentation ASN", "example.net", "RU", "Russia", "EU", "Europe")},
		{"2001:db8:8::/48", ipinfo("AS64500", "Documentation ASN", "example.net", "GR", "Greece", "EU", "Europe")},
	})

	// DB-IP City Lite gives the state as a name (subdivisions[0].names.en);
	// one record also carries an ISO code, which the fetch script checks
	// against the name.
	writeMmdb("../dbip-city-lite-fixture.mmdb", "DBIP-City-Lite", []entry{
		{"198.51.100.0/26", dbipCity("US", named("California"))},
		{"198.51.100.64/26", dbipCity("US", mmdbtype.Map{
			"iso_code": mmdbtype.String("WA"),
			"names":    mmdbtype.Map{"en": mmdbtype.String("Washington")},
		})},
		{"198.51.100.128/26", dbipCity("US", nil)},
		{"198.51.100.192/27", dbipCity("US", named("Texas"))},
		{"198.51.100.224/28", dbipCity("US", named("Texas"))},
		{"198.51.100.240/28", dbipCity("RU", named("St.-Petersburg"))},
		{"203.0.113.0/24", dbipCity("DE", named("Bavaria"))},
		{"192.0.2.0/25", dbipCity("FR", named("Île-de-France"))},
		{"192.0.2.128/26", dbipCity("BR", named("São Paulo"))},
		{"2001:db8::/32", dbipCity("JP", named("Tokyo"))},
		{"2001:db8:5::/48", dbipCity("IN", named("Orissa"))},
		{"2001:db8:6::/48", dbipCity("AR", named("Buenos Aires F.D."))},
		{"2001:db8:7::/48", dbipCity("RU", named("Crimea"))},
	})

	writeText("aws-ip-ranges.json", aws)
	writeText("google-cloud.json", googleCloud)
	writeText("azure-service-tags.json", azure)
	writeText("oracle-public-ip-ranges.json", oracle)

	fmt.Println("now run: python ../../../scripts/fetch_data.py --regenerate-fixtures")
}
