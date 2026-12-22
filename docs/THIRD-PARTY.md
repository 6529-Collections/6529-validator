# Third-party material

The [Apache License 2.0](../LICENSE) covers 6529 Validator’s own code.
The project retains copyright notices and identifies its changes in
[NOTICE](../NOTICE).

We use [publicly available data](../crates/geo/DATA-LICENSES.md) to
label locations and hosting providers. We claim no rights in third-party
data. Each source has its own terms.

The source tree includes six modified Rust crates, test data, tables,
fonts and icons. Cargo downloads other crates as needed.

A release package can also contain a Tor bridge program, IP databases
and installer code. The notices for a source checkout alone do not
cover those additions. Check the contents of the package you distribute
to determine [what to keep with it](#what-to-keep-with-a-distribution).

## Source in this repository

### Modified Rust crates

The [workspace manifest](../Cargo.toml) selects these local copies in
`[patch.crates-io]`. Search for `6529validator patch` to find the code
comments. Keep the copyright headers and notices of changes with the files.

| Crate and version | Authors and terms | What changed |
| --- | --- | --- |
| [tor-guardmgr 0.49.0](../vendor/tor-guardmgr/Cargo.toml) and [tor-circmgr 0.49.0](../vendor/tor-circmgr/Cargo.toml) | The Tor Project, Inc. Both offer MIT or Apache-2.0. This project uses Apache-2.0. | A Tor client can maintain vanguards and use bridges while another client holds the state lock. It takes over the vanguard file when it acquires the lock. |
| [libp2p-websocket 0.46.0](../vendor/libp2p-websocket/LICENSE) | Copyright 2017-2020 Parity Technologies (UK) Ltd. MIT. | The caller can pass a TLS configuration to the client. A bootstrap listener can use a self-signed certificate on port 443. Noise checks the peer inside that connection. |
| [yamux 0.14.1](../vendor/yamux/Cargo.toml) and [libp2p-yamux 0.48.0](../vendor/libp2p-yamux/LICENSE) | Copyright 2018-2019 Parity Technologies (UK) Ltd. and 2023 Protocol Labs. This project uses yamux under Apache-2.0, one of its two options. The other is MIT. libp2p-yamux uses MIT. | A caller can set the time between round-trip pings. The validator uses a longer interval over Tor. |
| [libp2p-gossipsub 0.50.0](../vendor/libp2p-gossipsub/LICENSE) | Copyright 2019 Parity Technologies (UK) Ltd. Copyright 2020, 2025 Sigma Prime Pty Ltd. MIT. | The changes bound PRUNE backoffs and stream attempts, track IDONTWANT IDs in a set and check frame lengths. They also address read errors, RPC byte counts and transaction forwarding. |

The Tor changes are in `tor-guardmgr/src/lib.rs`, `src/vanguards.rs`,
`src/vanguards/set.rs` and `tor-circmgr/src/build.rs`. The WebSocket
change is in `libp2p-websocket/src/tls.rs`. The yamux changes cover
`src/lib.rs`, `src/connection.rs`, `src/connection/rtt.rs` and
`src/connection/stream.rs`, plus `libp2p-yamux/src/lib.rs`. The
gossipsub changes are under `libp2p-gossipsub/src/`. All six crates
are under [vendor](../vendor).

The three libp2p directories include the MIT notices from their source
headers. The other three crates use the [Apache license text](../LICENSE)
in the root of this repository.

### Data and test cases

| Files | Source and use |
| --- | --- |
| [TDH core](../crates/tdh-core), [valid cases](../vectors/tdh) and [malformed cases](../vectors/tdh-no-vector) | 6529's TDH v1.4 reference calculation and examples. Apache-2.0. The valid set has 108 cases. The other 17 test how the reader rejects malformed input. |
| [Location tables](../crates/geo/tables) and [network providers](../crates/geo/src/provider.rs) | The [data credits](../crates/geo/DATA-LICENSES.md) cover GeoNames, United Nations population data, metro area boundaries, IPtoASN, DB-IP and nine hosting providers. Keep the credits with the tables. |
| [Ethereum epoch roots](../crates/eth/src/pre_merge_epochs.txt) | 1,897 roots from Ethereum history before the Merge. The original comparison used EIP-7643, EthereumJS's Portal client, the Portal network's accumulator repository and go-ethereum's era1 list. |
| [eth](../crates/eth/tests/fixtures/README.md), [ethverify](../crates/ethverify/tests/fixtures/README.md), [ethverify-b](../crates/ethverify-b/tests/fixtures/README.md) and [lightclient](../crates/lightclient/tests/fixtures/README.md) fixtures | Public Ethereum mainnet and Sepolia blocks, receipts, proofs, beacon updates and a slice of an era1 archive. The records can include addresses from the chain. |
| [TDH upload comparison](../crates/compare/tests/fixtures/README.md) | The [generator](../crates/compare/tests/fixtures/generate.py) invents the sample holdings. The optional test downloads three historical uploads from Arweave. Those uploads stay outside this repository and its license. |
| [Payment test cases](../crates/chain-exec/src/handlers/ai_payments/wire.json) | Copyright 2026 The 6529 AI Authors. Apache-2.0. This project adapted parts A and C1 to keep seven payment bodies, their network and one winning ticket's provider and digest. |
| [Wave event cases](../crates/wave-events/tests/vectors/PROVENANCE.md) | Examples shared with the 6529 frontend and backend. The fixture records the two source revisions. |
| [BLS12-381 cases](../crates/keys/tests/vectors/bls12-381-tests.json) and [keystore tests](../crates/keys/src/keystore.rs) | Test keys only. The BLS examples transcribe values from `ethereum/bls12-381-tests`, also in `consensus-spec-tests`. The keystore examples come from EIP-2335. Both sources use CC0. |
| [Location tests](../crates/geo/tests/fixtures/README.md) | Synthetic MaxMind DB files, address lists and test certificates. The generator uses MaxMind's `mmdbwriter` under Apache-2.0. The certificate and key for `echo.test` are test fixtures. |

The Ethereum fixture notes identify the sources, including PublicNode,
dRPC, Lodestar, Nimbus's era1 mirror and 6529's JSON-RPC server.

### Fonts and marks

The local page embeds the original [font files](../crates/node-ui/assets/fonts/README.md).
The SIL Open Font License 1.1 applies to each. Include the full text
and copyright notices with the fonts, including in binary distributions.

| Font | Notice and license |
| --- | --- |
| Montserrat Variable, version 8.000, weights 100–900 | Copyright 2011 The Montserrat Project Authors. [OFL.txt](../crates/node-ui/assets/fonts/OFL.txt). |
| Source Code Pro Regular, weight 400 | Copyright 2010, 2012 Adobe Systems Incorporated, with Reserved Font Name "Source". [SourceCodePro-OFL.txt](../crates/node-ui/assets/fonts/SourceCodePro-OFL.txt). |

The license bars selling the fonts by themselves. It restricts use of
the reserved name "Source" for a modified font.

The [icons](../packaging/icons) use the 6529 mark from 6529.io's favicon.
The originals are `public/favicon.svg` and `public/6529.svg` in
`6529seize-frontend`. Section 6 of [LICENSE](../LICENSE) covers the
limited uses of names and marks.

## Dependencies of the validator and the app

[Cargo.lock](../Cargo.lock) records the crate versions.
[The license policy](../deny.toml) lists the terms the project accepts.
The policy allows Apache-2.0 with or without the LLVM exception, MIT,
MIT-0, BSD-1-Clause, BSD-2-Clause, BSD-3-Clause, ISC, 0BSD, BSL-1.0,
CC0-1.0, CDLA-Permissive-2.0, MPL-2.0, Unicode-3.0, Unlicense and Zlib.
Run `cargo deny --locked check licenses` to check the dependency graph
against that policy. The check does not produce the license texts.

- The `webpki-roots` crate carries Mozilla's root certificates under
  CDLA-Permissive-2.0.
- The `option-ext` crate uses MPL-2.0. The source for the version in
  the lockfile is [option-ext 0.2.0](https://crates.io/crates/option-ext/0.2.0).
  This project uses the upstream crate unchanged.
- Windows builds can include the IANA time zone database through
  `jiff-tzdb` 0.1.10. The project's license record identifies the
  2026f data as public domain.

### Windows and macOS app

The [app manifest](../crates/app/Cargo.toml) selects the window, web
view and tray libraries by platform. These are the main dependencies.
Use the lockfile and each package's own notices for the full list.

| Crates | Version | License | Platform |
| --- | --- | --- | --- |
| `tao` | 0.37.2 | Apache-2.0 | Windows and macOS |
| `wry` | 0.57.1 | Apache-2.0 OR MIT | Windows and macOS |
| `tray-icon` | 0.26.1 | MIT OR Apache-2.0 | Windows and macOS |
| `muda` | 0.21.2 | Apache-2.0 OR MIT | Windows and macOS |
| `dpi` | 0.1.2 | Apache-2.0 AND MIT | Windows and macOS |
| `keyboard-types`, `cookie` | 0.8.3 and 0.18.3 | MIT OR Apache-2.0 | Windows and macOS |
| `raw-window-handle` | 0.6.2 | MIT OR Apache-2.0 OR Zlib | Windows and macOS |
| `webview2-com`, `webview2-com-sys`, `webview2-com-macros` | 0.39.1, 0.39.1 and 0.8.1 | MIT. Copyright 2021 Bill Avery. | Windows |
| `dunce` | 1.0.5 | CC0-1.0 OR MIT-0 OR Apache-2.0 | Windows |
| `windows-version` | 0.1.7 | MIT OR Apache-2.0 | Windows |
| `objc2-app-kit`, `objc2-web-kit`, `objc2-core-graphics` | 0.3.2 | Zlib OR Apache-2.0 OR MIT | macOS |
| `objc2-exception-helper` | 0.1.1 | Zlib OR Apache-2.0 OR MIT | macOS |
| `objc2-foundation` | 0.3.2 | MIT | macOS |
| `core-foundation`, `core-graphics`, `core-graphics-types`, `foreign-types` and its helpers, `dirs`, `png`, `fdeflate`, `miniz_oxide` | See Cargo.lock | MIT OR Apache-2.0. `miniz_oxide` also offers Zlib. | macOS |

On Windows, the MSVC build links `WebView2LoaderStatic.lib` from
Microsoft's WebView2 SDK 1.0.3650.58 through `webview2-com-sys`.
The Rust bindings use MIT. The loader has its own terms.

> Copyright (C) Microsoft Corporation. All rights reserved.

Keep the [WebView2 SDK BSD 3-Clause license](../packaging/licenses/WebView2-SDK.txt)
with the loader. The source package is `Microsoft.Web.WebView2`
1.0.3650.58 on NuGet. Windows supplies the WebView2 runtime separately.
The macOS app uses the system's WKWebView.

## Components distributed with release packages

These entries identify the versions in the packaging records. The
repository contains definitions and license files. It does not contain
the finished installers, the production IP databases or the lyrebird
executable.

### Tor bridge program

The validator starts lyrebird as a separate process for Tor bridges.
It communicates through pipes and a local port. The
[transport record](../packaging/transports.json) identifies lyrebird
0.10.2, Go 1.26.12 and the SHA-256 digest of the source archive.
The build includes obfs4, WebTunnel, Snowflake and meek_lite.

Copyright The Tor Project and the authors of lyrebird and Snowflake.
The upstream [lyrebird project](https://gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/lyrebird)
tags commit `0b5d00a0abb2ba558b242713be19a96b377a64fd` as `0.10.2`.
Its `LICENSE` covers BSD-2-Clause and BSD-3-Clause material.
Two files use GPL-3.0-or-later under `LICENSE-GPL3.txt`.

- `transports/meeklite/transport.go`
- `internal/x25519ell2/x25519ell2.go`

The combined lyrebird program is distributed under GPL version 3 or
later. Keep the license texts and provide the complete corresponding
source for the program you distribute. The transport record identifies
the source archive by name, size and digest. The archive is separate.

Go's standard library and runtime use BSD-3-Clause. Keep Google's
`PATENTS` grant. The upstream program's `go.sum` identifies its modules.
The packaging notices group them by the following terms.

| Terms | Examples recorded for the program |
| --- | --- |
| Apache-2.0 | AWS SDK modules, smithy-go, golang/mock, tjfoc/gmsm and parts of klauspost/compress |
| MIT | pion modules, xtaci's kcp-go and smux, klauspost's cpuid and reedsolomon, andybalholm/brotli, patrickmn/go-cache, txthinking's socks5 and runnergroup, theodorsm/covert-dtls and the Tor Project's webtunnel |
| BSD-3-Clause | golang.org/x/crypto, net, sys, text and time, refraction-networking/utls, google/uuid, miekg/dns, filippo.io/edwards25519, yawning/edwards25519-extra, wlynxg/anet, the Tor Project's ptutil and snowflake/v2 |
| BSD-2-Clause | pkg/errors |
| ISC | realclientip-go |
| CC0-1.0 | dchest/siphash, the Tor Project's goptlib and parts of pion |

### Windows installers

Copyright (c) .NET Foundation and contributors.
The [Windows installer definitions](../packaging/windows) use WiX.
The packaging record names WiX Toolset 5.0.2, tag `v5.0.2` at
[commit `aa65968c419420d32e3e1b647aea0082f5ca5b78`](https://github.com/wixtoolset/wix/tree/aa65968c419420d32e3e1b647aea0082f5ca5b78).

- `Setup.exe` uses the Burn engine, `wixstdba.exe` and its `thm.xml`
  theme. The source folders are `src/burn`, `src/ext/Bal/wixstdba`
  and `src/ext/Bal/stdbas`.
- The MSI uses `utilca.dll` as `Wix4UtilCA_X64` for `WixQuietExec`.
  Its source is under `src/ext/Util/ca`.
- The linked libraries come from `src/libs/dutil`, `src/libs/wcautil`
  and `src/api/burn/balutil`.

Section 3 of the [Microsoft Reciprocal License](../packaging/licenses/MS-RL.txt)
requires the source for a distributed file that contains WiX code,
together with the license. Keep the copyright, patent, trademark and
attribution notices.

### IP databases

[The packaging record](../packaging/geo-data.json) lists DB-IP
IP-to-Country Lite and IP-to-ASN Lite for November 2026. Keep the
manifest and [data credits](../crates/geo/DATA-LICENSES.md) with the
data. Credit [IP Geolocation by DB-IP](https://db-ip.com) under
[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).

The optional state database adapts DB-IP IP-to-City Lite. The optional
IPinfo Lite database uses CC BY-SA 4.0. The data credits describe both
and list the sources for the cloud region table.

## What to keep with a distribution

1. Include [LICENSE](../LICENSE) and [NOTICE](../NOTICE). Retain the
   third-party copyright lines, change notices and license texts for
   files you distribute.
2. For a binary, account for the dependencies of each program and
   platform you ship. Include the licenses and applicable NOTICE files
   for those dependencies, including bundled native code. Identify the
   corresponding source for MPL-2.0 files.
3. Include the two font licenses and the credits for any data you
   distribute. Keep the visible attributions in the interface.
4. Check separately for the WebView2 loader, WiX code and lyrebird.
   Keep the relevant licenses and provide the source required for the
   material you ship.

Packaged releases collect notices in `THIRD-PARTY-LICENSES`. On Linux,
look under `/usr/share/doc/6529-validator/` in the package. In the macOS
app, look under `Contents/Resources/`. The Windows installer uses
`THIRD-PARTY-LICENSES.txt` beside `validator.exe`. This source tree
includes [selected license texts](../packaging/licenses). A local Cargo
build does not generate the release notice collection.
