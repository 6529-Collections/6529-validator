// Command benchcity writes a synthetic MMDB file in the schema of DB-IP
// IP-to-City Lite and of about its size (some 125 MB), to measure the fetch
// script's walk of the City file:
//
//	go run ./benchcity -out /tmp/city-bench.mmdb        (from tests/fixtures/gen)
//	python ../../../scripts/fetch_data.py --measure /tmp/city-bench.mmdb
//
// The file holds no real geolocation data. Its networks are generated: most
// of the public IPv4 space in blocks of /16 to /28, each /8 mostly one
// country, and a sample of IPv6 /32 allocations with smaller networks
// inside, each with a random city record. In the nine D127 countries a
// record's subdivision is a state from tables/states.tsv, by name, so every
// name maps. The output is not committed; with the same seed it is the same
// file.
package main

import (
	"bufio"
	"flag"
	"fmt"
	"math/rand"
	"net"
	"os"
	"strings"

	"github.com/maxmind/mmdbwriter"
	"github.com/maxmind/mmdbwriter/mmdbtype"
)

// 2026-10-01T00:00:00Z.
const buildEpoch = 1790812800

type country struct {
	iso, continent string
	weight         float64
	regions        []string
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// The nine D127 countries' state names, from tables/states.tsv.
func readStates(path string) map[string][]string {
	f, err := os.Open(path)
	check(err)
	defer f.Close()
	out := map[string][]string{}
	scan := bufio.NewScanner(f)
	for scan.Scan() {
		line := scan.Text()
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "code\t") {
			continue
		}
		cols := strings.Split(line, "\t")
		cc, _, isState := strings.Cut(cols[0], "-")
		if isState {
			out[cc] = append(out[cc], cols[2])
		}
	}
	check(scan.Err())
	return out
}

func main() {
	out := flag.String("out", "", "the MMDB file to write")
	statesPath := flag.String("states", "../../../tables/states.tsv", "tables/states.tsv")
	seed := flag.Int64("seed", 1, "random seed")
	citiesPerRegion := flag.Int("cities", 300, "city records per state or region")
	v6Allocations := flag.Int("v6-allocations", 40000, "IPv6 /32 allocations")
	v6Networks := flag.Int("v6-networks", 40, "smaller IPv6 networks inside each allocation")
	flag.Parse()
	if *out == "" {
		check(fmt.Errorf("-out is required"))
	}
	rng := rand.New(rand.NewSource(*seed))

	states := readStates(*statesPath)
	d127 := []struct {
		iso, continent string
		weight         float64
	}{
		{"US", "NA", 0.38}, {"CN", "AS", 0.10}, {"CA", "NA", 0.03}, {"AU", "OC", 0.02}, {"BR", "SA", 0.03},
		{"IN", "AS", 0.03}, {"MX", "NA", 0.01}, {"RU", "EU", 0.03}, {"AR", "SA", 0.01},
	}
	var countries []country
	for _, c := range d127 {
		countries = append(countries, country{c.iso, c.continent, c.weight, states[c.iso]})
	}
	// Other countries share the rest of the space, each with ten regions.
	others := strings.Fields("DE FR GB JP KR IT ES NL SE NO FI DK PL CZ AT CH BE PT IE GR TR IL SA AE EG ZA NG KE " +
		"ID TH VN PH MY SG TW HK PK BD IR UA RO HU BG RS HR SK SI LT LV EE CL CO PE VE UY NZ")
	for _, iso := range others {
		regions := make([]string, 10)
		for i := range regions {
			regions[i] = fmt.Sprintf("Region %d", i+1)
		}
		countries = append(countries, country{iso, "EU", 0.34 / float64(len(others)), regions})
	}

	// City records, by country and region.
	records := make([][][]mmdbtype.Map, len(countries))
	for ci, c := range countries {
		records[ci] = make([][]mmdbtype.Map, len(c.regions))
		for ri, region := range c.regions {
			for k := 0; k < *citiesPerRegion; k++ {
				records[ci][ri] = append(records[ci][ri], mmdbtype.Map{
					"city":      mmdbtype.Map{"names": mmdbtype.Map{"en": mmdbtype.String(fmt.Sprintf("City %s %d-%d", c.iso, ri, k))}},
					"continent": mmdbtype.Map{"code": mmdbtype.String(c.continent), "names": mmdbtype.Map{"en": mmdbtype.String(c.continent)}},
					"country": mmdbtype.Map{
						"iso_code":             mmdbtype.String(c.iso),
						"is_in_european_union": mmdbtype.Bool(false),
						"names":                mmdbtype.Map{"en": mmdbtype.String("Country " + c.iso)},
					},
					"location": mmdbtype.Map{
						"latitude":  mmdbtype.Float64(rng.Float64()*180 - 90),
						"longitude": mmdbtype.Float64(rng.Float64()*360 - 180),
					},
					"subdivisions": mmdbtype.Slice{mmdbtype.Map{"names": mmdbtype.Map{"en": mmdbtype.String(region)}}},
				})
			}
		}
	}
	pickCountry := func() int {
		x := rng.Float64()
		for i, c := range countries {
			if x < c.weight {
				return i
			}
			x -= c.weight
		}
		return len(countries) - 1
	}

	tree, err := mmdbwriter.New(mmdbwriter.Options{
		BuildEpoch:              buildEpoch,
		DatabaseType:            "DBIP-City-Lite",
		Description:             map[string]string{"en": "synthetic benchmark file in the schema of DB-IP City Lite; no real data"},
		IncludeReservedNetworks: true,
		IPVersion:               6,
		Languages:               []string{"en"},
		RecordSize:              28,
	})
	check(err)

	// A run of networks: mostly the same city, then another city of the
	// same region, then anywhere in the country.
	type cursor struct{ c, r, k int }
	next := func(cur cursor) cursor {
		switch x := rng.Float64(); {
		case x < 0.55:
			return cur
		case x < 0.80:
			cur.k = rng.Intn(*citiesPerRegion)
		default:
			cur.r = rng.Intn(len(countries[cur.c].regions))
			cur.k = rng.Intn(*citiesPerRegion)
		}
		return cur
	}
	fresh := func(c int) cursor {
		return cursor{c, rng.Intn(len(countries[c].regions)), rng.Intn(*citiesPerRegion)}
	}
	// Prefix lengths of IPv4 blocks, /16 to /28.
	weights := []float64{1, 1, 2, 3, 5, 8, 12, 14, 34, 8, 5, 4, 3}
	prefix := func() int {
		total := 0.0
		for _, w := range weights {
			total += w
		}
		x := rng.Float64() * total
		for i, w := range weights {
			if x < w {
				return 16 + i
			}
			x -= w
		}
		return 24
	}

	v4 := 0
	for first := 1; first < 224; first++ {
		if first == 10 || first == 127 {
			continue
		}
		home := pickCountry()
		cur := fresh(home)
		for addr := uint32(first) << 24; addr < uint32(first+1)<<24; {
			p := prefix()
			// Aligned: a block of /p starts at a multiple of its size.
			for p > 8 && addr&(1<<(32-p)-1) != 0 {
				p++
			}
			size := uint32(1) << (32 - p)
			if rng.Float64() < 0.03 {
				cur = fresh(pickCountry())
			} else if cur.c != home && rng.Float64() < 0.5 {
				cur = fresh(home)
			} else {
				cur = next(cur)
			}
			if rng.Float64() >= 0.04 {
				ip := net.IPv4(byte(addr>>24), byte(addr>>16), byte(addr>>8), byte(addr)).To4()
				check(tree.Insert(&net.IPNet{IP: ip, Mask: net.CIDRMask(p, 32)}, records[cur.c][cur.r][cur.k]))
				v4++
			}
			addr += size
		}
	}

	v6 := 0
	seen := map[uint32]bool{}
	for len(seen) < *v6Allocations {
		top := uint32(0x2001+rng.Intn(0x2c0f-0x2001+1))<<16 | uint32(rng.Intn(1<<16))
		// Teredo (2001::/32) and 6to4 (2002::/16) are the writer's aliases
		// of the IPv4 tree.
		if seen[top] || top == 0x2001_0000 || top>>16 == 0x2002 {
			continue
		}
		seen[top] = true
		home := pickCountry()
		cur := fresh(home)
		base := make(net.IP, 16)
		base[0], base[1], base[2], base[3] = byte(top>>24), byte(top>>16), byte(top>>8), byte(top)
		check(tree.Insert(&net.IPNet{IP: base, Mask: net.CIDRMask(32, 128)}, records[cur.c][cur.r][cur.k]))
		v6++
		for i := 0; i < *v6Networks; i++ {
			cur = next(cur)
			p := 36 + rng.Intn(13)
			ip := make(net.IP, 16)
			copy(ip, base)
			sub := uint16(rng.Intn(1 << 16))
			ip[4], ip[5] = byte(sub>>8), byte(sub)
			check(tree.Insert(&net.IPNet{IP: ip.Mask(net.CIDRMask(p, 128)), Mask: net.CIDRMask(p, 128)}, records[cur.c][cur.r][cur.k]))
			v6++
		}
	}

	f, err := os.Create(*out)
	check(err)
	n, err := tree.WriteTo(f)
	check(err)
	check(f.Close())
	fmt.Printf("wrote %s: %d bytes, %d IPv4 and %d IPv6 networks inserted\n", *out, n, v4, v6)
}
