# Location data and licenses

The `geo` crate uses a validator's public IP address to look up its
location and network provider. The operator can choose a metro area.
The validator does not infer the metro area from the IP address.

We use publicly available data to label locations and hosting providers.
We claim no rights in that third-party data. Our [software license](../../LICENSE)
covers our code. Each data source has its own terms.

This repository includes [tables](tables) of state names, metro areas
and cloud regions, and a [network provider table](src/provider.rs).
The production IP databases come separately. The files with similar
names in [the tests](tests/fixtures/README.md) use synthetic data.

Include `DATA-LICENSES.md` when you distribute the data. Use
[`geo::attribution()`](src/attribution.rs) for the exact words and
links. [`Databases::attribution()`](src/lookup.rs) selects credits for
the sources a node loads. The metro area list has its own credit.

| Where to show the credit | Credit |
| --- | --- |
| Country, state or provider from DB-IP | [IP Geolocation by DB-IP](https://db-ip.com) |
| Country or provider from IPinfo | [IP address data is powered by IPinfo](https://ipinfo.io) |
| State from the name table and the list of software licenses | [Contains GeoNames data, geonames.org](https://www.geonames.org/) |
| Metro area list | Metro areas: [United Nations, Department of Economic and Social Affairs, Population Division (2018). World Urbanization Prospects: The 2018 Revision](https://population.un.org/wup/) |

## Databases supplied separately

The [packaging record](../../packaging/geo-data.json) names the
November 2026 country and network databases from DB-IP. It records
the download URLs, file sizes and SHA-256 digests.

The [download script](scripts/fetch_data.py) can prepare a larger data
directory. Its manifest records the file sizes and SHA-256 digests.
The reader checks the files against the manifest. The script also
uses four cloud providers' address lists, described below.

### DB-IP

[DB-IP](https://db-ip.com) publishes three Lite databases under
[Creative Commons Attribution 4.0 International](https://creativecommons.org/licenses/by/4.0/)
(CC BY 4.0). Their monthly downloads use these names under
`https://download.db-ip.com/free/`. The project recorded these terms
on 15 October 2026.

| DB-IP page | Download | Local file |
| --- | --- | --- |
| [IP-to-Country Lite](https://db-ip.com/db/download/ip-to-country-lite) | `dbip-country-lite-YYYY-MM.mmdb.gz` | `dbip-country-lite.mmdb`, unchanged after decompression |
| [IP-to-ASN Lite](https://db-ip.com/db/download/ip-to-asn-lite) | `dbip-asn-lite-YYYY-MM.mmdb.gz` | `dbip-asn-lite.mmdb`, unchanged after decompression |
| [IP-to-City Lite](https://db-ip.com/db/download/ip-to-city-lite) | `dbip-city-lite-YYYY-MM.mmdb.gz` | `dbip-city-states.bin`, adapted as described below |

For web apps, DB-IP requires a link to DB-IP.com on each page that
displays or uses a result.
The [local page](../node-ui/assets/setup.js) links to DB-IP.com in its
country credit. DB-IP gives this HTML example.

```html
<a href='https://db-ip.com'>IP Geolocation by DB-IP</a>
```

The state database adapts IP-to-City Lite for Argentina, Australia,
Brazil, Canada, China, India, Mexico, Russia and the United States.
For networks in those countries, the script keeps the country and,
when available, the first-level subdivision. It maps names to ISO 3166-2 codes with
[the state table](tables/states.tsv). It combines adjacent networks
with the same code. It drops cities, coordinates and all other fields.
The script removes the full City database after processing it.

### IPinfo Lite

[IPinfo Lite](https://ipinfo.io/lite) uses
[Creative Commons Attribution-ShareAlike 4.0 International](https://creativecommons.org/licenses/by-sa/4.0/)
(CC BY-SA 4.0). The [database guide](https://ipinfo.io/developers/ipinfo-lite-database)
describes the download. The project recorded these terms on
15 October 2026.

The script reads `https://ipinfo.io/data/ipinfo_lite.mmdb` with an
account token and keeps `ipinfo-lite.mmdb` unchanged. Without a token,
the script skips that download. It can keep an existing verified copy.
Where IPinfo data contributes to a result, credit
[IP address data is powered by IPinfo](https://ipinfo.io).
The ShareAlike condition applies to adaptations of the database.

## Cloud regions

The [binary table](tables/cloud-regions.bin) maps address ranges to
regions or cities. The [builder](scripts/cloud_regions.py) uses the
providers' lists and geofeeds. The [source record](tables/cloud-regions.json)
gives the build date, URLs, sizes, SHA-256 digests and terms recorded
for each list. The [region names](tables/cloud-regions.tsv) come from
the providers' own pages. The table header lists those sources.

The project checked the lists and region names on 4 November 2026.
The builder recorded the nine inputs on 21 December 2026. Its source
record identifies no license specific to those lists. The table keeps
ranges and the region or city each provider reports. The repository
omits the raw lists. Check the provider's terms before distributing
data from a list.

### Check the table

From the repository root, test the
[replay script](scripts/replay_cloud_regions.py) on invented ranges.

~~~sh
python -I -B crates/geo/scripts/replay_cloud_regions.py --self-test
~~~

To reproduce the table, put the nine original lists in a separate
directory. Name each file after its `provider` in the source record,
followed by `.raw`. For example, use `aws.raw` and `google_cloud.raw`.
Run the same script with `--from-directory` and that directory in
place of `--self-test`.

You can also try `--fetch` to use the public URLs. Providers replace
their lists. On 22 December 2026, four public lists differed from the
recorded inputs. You need the original versions to reproduce this
build. The script stops if any size or SHA-256 digest differs.
To write a missing table, add `--output crates/geo/tables/cloud-regions.bin`.
The script checks the result before writing it and refuses to replace
an existing file. Use this replay script for the check. The builder does
not support the `--check` option in the region table header.

### Address lists

The download script uses all four lists. They help distinguish hosting
networks from other networks that share a provider.

| Provider and list | What the table keeps | Source notes |
| --- | --- | --- |
| [Amazon Web Services](https://ip-ranges.amazonaws.com/ip-ranges.json), `aws-ip-ranges.json` | `region` | [AWS describes the ranges](https://docs.aws.amazon.com/vpc/latest/userguide/aws-ip-ranges.html) for identifying traffic. The [site terms](https://aws.amazon.com/terms/) cover documentation on docs.aws.amazon.com under [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/). The project found no terms specific to the separate address list. |
| [Google Cloud](https://www.gstatic.com/ipranges/cloud.json), `google-cloud.json` | `scope` | The [Compute Engine FAQ](https://docs.cloud.google.com/compute/docs/faq) describes the external ranges. The region names refer to [Google's regions and zones](https://docs.cloud.google.com/compute/docs/regions-zones), documented under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). |
| [Microsoft Azure](https://www.microsoft.com/en-us/download/details.aspx?id=56519), `azure-service-tags.json` | `AzureCloud.<region>` tags | The source record identifies the [14 December 2026 file](https://download.microsoft.com/download/7/1/d/71d86715-5596-4529-9b13-da13a5de5b63/ServiceTags_Public_20261214.json). The weekly download page links to Microsoft's site terms. |
| [Oracle Cloud Infrastructure](https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json), `oracle-public-ip-ranges.json` | `region` | [Oracle's address range guide](https://docs.oracle.com/en-us/iaas/Content/General/Concepts/addressranges.htm) describes how to identify the ranges. |

### Geofeeds

The table takes the city and country for each range from five
providers' RFC 8805 geofeeds.

- [DigitalOcean](https://digitalocean.com/geo/google.csv)
- [Linode/Akamai](https://geoip.linode.com/)
- [Vultr](https://geofeed.constant.com/)
- [Hetzner](https://www.hetzner.com/geofeed.csv)
- [Contabo](https://geofeed.contabo.de/geofeed.csv)

## State and province names

[The state table](tables/states.tsv) covers the nine countries listed
in the DB-IP section. It combines ISO codes and GeoNames aliases.

- ISO 3166-2 codes and official names from ISO's [Online Browsing
  Platform](https://www.iso.org/obp/ui/). On 15 October 2026, the project also consulted
  the Wikipedia entry for each country.

  - [Argentina (AR)](https://en.wikipedia.org/wiki/ISO_3166-2:AR)
  - [Australia (AU)](https://en.wikipedia.org/wiki/ISO_3166-2:AU)
  - [Brazil (BR)](https://en.wikipedia.org/wiki/ISO_3166-2:BR)
  - [Canada (CA)](https://en.wikipedia.org/wiki/ISO_3166-2:CA)
  - [China (CN)](https://en.wikipedia.org/wiki/ISO_3166-2:CN)
  - [India (IN)](https://en.wikipedia.org/wiki/ISO_3166-2:IN)
  - [Mexico (MX)](https://en.wikipedia.org/wiki/ISO_3166-2:MX)
  - [Russia (RU)](https://en.wikipedia.org/wiki/ISO_3166-2:RU)
  - [United States (US)](https://en.wikipedia.org/wiki/ISO_3166-2:US)

- [GeoNames admin1 names](https://download.geonames.org/export/dump/admin1CodesASCII.txt)
  as aliases, read on 15 October 2026. The [GeoNames source list](https://download.geonames.org/export/dump/readme.txt)
  identifies the file. The data uses
  [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
  [Contains GeoNames data, geonames.org](https://www.geonames.org/).

[ISO’s policy on codes](https://www.iso.org/iso-3166-country-codes.html)
covers the use of codes. Check [ISO's copyright terms](https://www.iso.org/copyright.html)
separately for a table of names.

The aliases help match DB-IP names to ISO codes. [`StateCode::name()`](src/state.rs)
returns the English name. Keep the GeoNames credit with the
software licenses and the state result.

## Metro areas

[The metro table](tables/metros.tsv) has 426 rows. The project used
the names and countries of urban agglomerations of about one million
people or more in 2018. It omitted population figures. In the nine
countries listed above, the project recorded one or more states or
provinces for each area.

**Source.** United Nations, Department of Economic and Social Affairs,
Population Division (2018). [World Urbanization Prospects: The 2018
Revision, Online Edition](https://population.un.org/wup/).
The data file is `WUP2018-F12-Cities_Over_300K`. The license recorded
for the file is [Creative Commons Attribution 3.0 IGO](https://creativecommons.org/licenses/by/3.0/igo/)
(CC BY 3.0 IGO). On 15 October 2026 the project found that statement
in a copy of the dataset. The [2018 report](https://population.un.org/wup/assets/Publications/WUP2018-Report.pdf#page=4)
also carries that license. The report and the original workbook are
separate publications. See the [UN download center](https://population.un.org/wup/downloads).

Five entries in the hand-built table carry the release’s original
`Metro::size_unverified` flag. The
[UN data booklet](https://digitallibrary.un.org/record/3799524) puts
all five above one million residents in 2018. See the table entries
for Chandigarh and Guwahati on page 18, Tiruchirappalli on page 19,
Mendoza on page 25 and Providence on page 28.

The 426 areas form a selection. For example, the booklet also lists
Bekasi. The project has yet to compare every row with the original
F12 file.

### Sources for each metro area's boundaries

The `source` column gives a key for each row in the nine countries
listed above. The other 208 rows use `-`. The last column summarizes
the checks recorded on 15 October 2026. The links include later
references for readers. The table gives the states or provinces the
project recorded for each area. It omits boundary geometry.

| Key | Source | Extent of the check |
| --- | --- | --- |
| `omb-2023` | US Office of Management and Budget, [Census Bureau's note on Bulletin 23-01](https://www.census.gov/programs-surveys/acs/geography-acs/geography-boundaries-by-year/2023.html), 21 July 2023. Each metropolitan statistical area's title lists the states it reaches. | All 38 US rows in the Census Bureau's [2023 metropolitan totals](https://www2.census.gov/programs-surveys/popest/datasets/2020-2023/metro/totals/), file `cbsa-est2023-alldata.csv`. |
| `statcan-2021` | [Statistics Canada](https://www12.statcan.gc.ca/census-recensement/2021/ref/dict/98-301-x2021001-eng.pdf#page=87), census metropolitan areas of the 2021 Census. | The [Institut de la statistique du Québec](https://statistique.quebec.ca/statistiques/divisions-territoriales/nom-code_dt/15_1.htm) lists Ottawa - Gatineau (505) as the area split between Ontario and Quebec. |
| `abs-gccsa` | [Australian Bureau of Statistics](https://www.abs.gov.au/statistics/standards/australian-statistical-geography-standard-asgs/edition-3-july-2021-june-2026/main-structure-and-greater-capital-city-statistical-areas), ASGS Edition 3, Greater Capital City Statistical Areas. | The table puts each area within its state. No separate check. |
| `br-rm` | [Brazilian Constitution](https://www.planalto.gov.br/ccivil_03/constituicao/constituicao.htm), article 25, paragraph 3. States establish metropolitan regions by complementary law. | No separate check. |
| `br-ride-df` | Brasília, RIDE-DF. Lei Complementar 94/1998 as amended by [Lei Complementar 163/2018](https://planalto.gov.br/ccivil_03/leis/lcp/lcp163.htm). | A secondary summary names the Federal District, 29 municipalities in Goiás and four in Minas Gerais. |
| `ncr-cncr` | Delhi plus surrounding towns in the [Regional Plan 2021](https://ncrpb.nic.in/pdf_files/07modified_ch03_%20aims%2Cobjective%26policyzones.pdf#page=4), section 3.2.2. | The row combines Delhi with towns in Haryana and Uttar Pradesh. The plan describes the towns separately from Delhi. |
| `conapo-2015` | SEDATU, CONAPO and INEGI, [Delimitación de las zonas metropolitanas de México 2015](https://ide.sedatu.gob.mx/documents/411/download#page=55). | All 12 Mexican rows in a secondary copy of the table. |
| `indec` | [INDEC](https://www.indec.gob.ar/dbindec/folleto_gba.pdf#page=4). Gran Buenos Aires covers the City of Buenos Aires and 24 partidos of Buenos Aires Province. Gran Córdoba, Gran Rosario and Gran Mendoza lie in their provinces. | Secondary summaries of the INDEC definition for Gran Buenos Aires. |
| `wup-unit` | The 2018 Revision's units for India outside Delhi, Russia and China. Each uses the principal city's state. | No separate check. The rows exclude extensions into Moscow Oblast, Leningrad Oblast, Punjab and Haryana where the project had no verified boundary. |

## Network providers

[The provider table](src/provider.rs) groups 36 autonomous system
numbers (ASNs) by hosting provider. Several networks can belong to
one operator. For example, AS14618 and AS16509 both map to AWS.

We checked every number on 22 December 2026. We matched the AS
description in [IPtoASN](https://iptoasn.com/) against the organization
in [DB-IP’s IP to ASN Lite](https://db-ip.com/db/download/ip-to-asn-lite).
We wrote short operator names and assigned the hosting classes.
Neither database determines whether a network also carries other
traffic. The [lookup](src/lookup.rs) treats four Microsoft and Google
networks as mixed and gives the providers’ own address lists precedence.

| Download used for the check | License | SHA-256 of the compressed file |
| --- | --- | --- |
| [IPtoASN, combined IPv4 and IPv6](https://iptoasn.com/data/ip2asn-combined.tsv.gz) by Frank Denis | [Public Domain Dedication and License 1.0](https://opendatacommons.org/licenses/pddl/1-0/) | `1634a0e449f3ee11088bba85493447a51007b44dff3ac18328f1f2d9127c0a9e` |
| [DB-IP, December 2026](https://download.db-ip.com/free/dbip-asn-lite-2026-12.csv.gz) | [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) | `a376057e9bccfdce28dc9e64e9912a5a12d0bc56ef1989eddcbcb9056b940be1` |

The IPtoASN download changes in place. To repeat the check, group
the rows in each file by the ASN in column 3. Compare column 5 in
IPtoASN with column 4 in DB-IP. Check differences in operator names
before updating the table. The client does not download either file
to perform this check.

## Test data

[The fixture generator](tests/fixtures/gen) uses MaxMind's
`mmdbwriter` under Apache-2.0. Its MaxMind DB test files use
documentation address ranges. The download script's
`--regenerate-fixtures` option builds a state table from the synthetic
City file. OpenSSL generated the [test certificates and key](tests/fixtures/tls)
for `echo.test`. Only the tests trust them.
