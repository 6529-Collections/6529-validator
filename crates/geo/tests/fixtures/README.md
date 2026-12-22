# Location and hosting examples

The [location tests](../lookup.rs) use invented records to check what
a validator reports when two location databases disagree. No live
address lookup is needed.

The [generator](gen/main.go) assigns examples to the documentation ranges
`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` and `2001:db8::/32`.
It uses real provider network numbers to exercise the lookup table.
Numbers from 64496 to 64511 stand for unknown providers.

## Compare a few addresses

| Address | Country and state | Provider |
| --- | --- | --- |
| `203.0.113.10` | Both databases report Germany. | Both identify Hetzner. |
| `203.0.113.70` | Both report Germany. | One identifies DigitalOcean. |
| `203.0.113.200` | Both report Germany. | The providers disagree. |
| `198.51.100.10` | Both report the US. The state table gives California. | AWS |
| `198.51.100.245` | The state record conflicts with the country. | The AWS and Oracle entries overlap. |
| `192.0.2.10` | France and Belgium conflict. | Unknown |
| `192.0.2.200` | The only result is the unknown country code `ZZ`. | Unknown |
| `192.0.2.230` | No entry | Unknown |

The [manifest](data/manifest.json) gives the size and SHA-256 digest of
each file the reader opens. The synthetic City file in this folder
supplies the input for the [state table](../states.rs). The
[provider tests](../provider.rs) also cover overlapping ranges.

The certificates and key under `tls` belong to the local test server at
`echo.test`. Anyone can read that key. Use it only in tests. The
[data licenses](../../DATA-LICENSES.md) describe the separate sources
for real location records.
