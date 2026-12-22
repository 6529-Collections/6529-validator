//! Keccak-256, program B's own code (P52 §3.7: natively, program B "uses its
//! own keccak code"), and the hashes of empty objects that the yellow paper
//! and the execution specifications name.
//!
//! Written from FIPS 202 (the Keccak-p[1600, 24] permutation and the sponge
//! construction) and the Keccak team's reference description. Ethereum's
//! keccak256 is the sponge with rate 1,088 bits (136 bytes), capacity 512 and
//! the original Keccak padding: a 0x01 domain byte and a final 0x80 bit
//! (pad10*1). FIPS 202's SHA3-256 is the same sponge with domain byte 0x06,
//! which the tests use to check the permutation against NIST's vectors.
//!
//! [`keccak_f1600`] is the one function a zkVM build swaps for its
//! accelerated permutation; everything else is plain byte handling.

use crate::types::Hash32;

/// Sponge rate of a 256-bit Keccak: (1600 - 2 * 256) / 8 bytes.
const RATE: usize = 136;

/// ι's round constants RC[i], from FIPS 202 Algorithms 5 (rc) and 6. The
/// tests rebuild them from the LFSR.
const ROUND_CONSTANTS: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

/// ρ's rotation offsets, indexed by lane x + 5y (FIPS 202 Algorithm 2). The
/// tests rebuild them from the (x, y) -> (y, 2x + 3y) walk.
const RHO: [u32; 25] = [0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14];

/// Keccak-p[1600, 24]: the 24-round permutation on 25 64-bit lanes, lane
/// (x, y) at index x + 5y, each lane's bytes little-endian.
pub fn keccak_f1600(a: &mut [u64; 25]) {
    for rc in ROUND_CONSTANTS {
        // θ: XOR each lane with the parities of two neighbouring columns.
        let mut c = [0u64; 5];
        for (x, col) in c.iter_mut().enumerate() {
            *col = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                a[x + 5 * y] ^= d;
            }
        }
        // ρ and π: B[y, 2x + 3y] = rot(A[x, y], r[x, y]).
        let mut b = [0u64; 25];
        for x in 0..5 {
            for y in 0..5 {
                b[y + 5 * ((2 * x + 3 * y) % 5)] = a[x + 5 * y].rotate_left(RHO[x + 5 * y]);
            }
        }
        // χ: A[x, y] = B[x, y] ^ (!B[x + 1, y] & B[x + 2, y]).
        for y in 0..5 {
            for x in 0..5 {
                a[x + 5 * y] = b[x + 5 * y] ^ (!b[(x + 1) % 5 + 5 * y] & b[(x + 2) % 5 + 5 * y]);
            }
        }
        // ι.
        a[0] ^= rc;
    }
}

fn absorb_block(state: &mut [u64; 25], block: &[u8]) {
    for (lane, bytes) in state.iter_mut().zip(block.chunks_exact(8)) {
        *lane ^= u64::from_le_bytes(bytes.try_into().expect("8 bytes"));
    }
    keccak_f1600(state);
}

/// The 256-bit sponge over `data` with the given domain byte (0x01 for
/// Keccak, 0x06 for SHA3) and pad10*1.
fn sponge256(data: &[u8], domain: u8) -> Hash32 {
    let mut state = [0u64; 25];
    let mut blocks = data.chunks_exact(RATE);
    for block in &mut blocks {
        absorb_block(&mut state, block);
    }
    let rest = blocks.remainder();
    let mut last = [0u8; RATE];
    last[..rest.len()].copy_from_slice(rest);
    last[rest.len()] ^= domain;
    last[RATE - 1] ^= 0x80;
    absorb_block(&mut state, &last);
    let mut out = [0u8; 32];
    for (chunk, lane) in out.chunks_exact_mut(8).zip(state) {
        chunk.copy_from_slice(&lane.to_le_bytes());
    }
    out
}

/// keccak256 of `data`, as Ethereum defines it.
pub fn keccak256(data: &[u8]) -> Hash32 {
    sponge256(data, 0x01)
}

/// Root of an empty Merkle-Patricia trie: keccak256(rlp("")) = keccak256(0x80).
pub const EMPTY_TRIE_ROOT: Hash32 = [
    0x56, 0xe8, 0x1f, 0x17, 0x1b, 0xcc, 0x55, 0xa6, 0xff, 0x83, 0x45, 0xe6, 0x92, 0xc0, 0xf8, 0x6e, 0x5b, 0x48, 0xe0,
    0x1b, 0x99, 0x6c, 0xad, 0xc0, 0x01, 0x62, 0x2f, 0xb5, 0xe3, 0x63, 0xb4, 0x21,
];

/// Hash of an empty ommer list: keccak256(rlp([])) = keccak256(0xc0). Every
/// proof-of-stake header carries it.
pub const EMPTY_OMMERS_HASH: Hash32 = [
    0x1d, 0xcc, 0x4d, 0xe8, 0xde, 0xc7, 0x5d, 0x7a, 0xab, 0x85, 0xb5, 0x67, 0xb6, 0xcc, 0xd4, 0x1a, 0xd3, 0x12, 0x45,
    0x1b, 0x94, 0x8a, 0x74, 0x13, 0xf0, 0xa1, 0x42, 0xfd, 0x40, 0xd4, 0x93, 0x47,
];

/// Code hash of an account without code: keccak256 of the empty string.
pub const EMPTY_CODE_HASH: Hash32 = [
    0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c, 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7, 0x03, 0xc0, 0xe5, 0x00, 0xb6,
    0x53, 0xca, 0x82, 0x27, 0x3b, 0x7b, 0xfa, 0xd8, 0x04, 0x5d, 0x85, 0xa4, 0x70,
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex::decode_fixed;

    fn h(s: &str) -> Hash32 {
        decode_fixed::<32>(s).unwrap()
    }

    fn sha3_256(data: &[u8]) -> Hash32 {
        sponge256(data, 0x06)
    }

    /// Bytes 0, 1, 2, ... modulo 251: a pattern whose period does not
    /// divide the rate.
    fn pattern(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i % 251) as u8).collect()
    }

    #[test]
    fn round_constants_follow_the_lfsr() {
        // FIPS 202 Algorithm 5: rc(t) is bit 0 of the LFSR x^8 + x^6 + x^5 +
        // x^4 + 1 after t steps; RC[i] has bit 2^j - 1 = rc(j + 7i), j = 0..6.
        fn rc(t: usize) -> u64 {
            let mut r: u16 = 1;
            for _ in 0..t % 255 {
                r <<= 1;
                if r & 0x100 != 0 {
                    r ^= 0x171;
                }
            }
            u64::from(r & 1)
        }
        for (i, &constant) in ROUND_CONSTANTS.iter().enumerate() {
            let built = (0..7).fold(0u64, |acc, j| acc | (rc(j + 7 * i) << ((1 << j) - 1)));
            assert_eq!(built, constant, "round {i}");
        }
    }

    #[test]
    fn rotation_offsets_follow_the_walk() {
        // FIPS 202 Algorithm 2: from (x, y) = (1, 0), lane (x, y) at step t
        // rotates by (t + 1)(t + 2) / 2 mod 64, then (x, y) -> (y, 2x + 3y).
        let mut built = [0u32; 25];
        let (mut x, mut y) = (1usize, 0usize);
        for t in 0..24u32 {
            built[x + 5 * y] = ((t + 1) * (t + 2) / 2) % 64;
            (x, y) = (y, (2 * x + 3 * y) % 5);
        }
        assert_eq!(built, RHO);
    }

    #[test]
    fn sha3_256_matches_nist() {
        // FIPS 202's SHA3-256 example values, and OpenSSL's SHA3-256 (Python
        // hashlib) around the rate boundaries.
        assert_eq!(sha3_256(b""), h("0xa7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"));
        assert_eq!(sha3_256(b"abc"), h("0x3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"));
        assert_eq!(
            sha3_256(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            h("0x41c0dba2a9d6240849100376a8235e2c82e1b9998a999e21db32dd97496d3376")
        );
        assert_eq!(
            sha3_256(
                b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
            ),
            h("0x916f6061fe879741ca6469b43971dfdb28b1a32dc36cb3254e812be27aad1d18")
        );
        assert_eq!(
            sha3_256(&vec![b'a'; 1_000_000]),
            h("0x5c8875ae474a3634ba4fd55ec85bffd661f32aca75c6d699d0cdcb6c115891c1")
        );
        let cases = [
            (1, "0x5d53469f20fef4f8eab52b88044ede69c77a6a68a60728609fc4a65ff531e7d0"),
            (135, "0xfded8fd9d6551c601eeb3b7c6bc5e5cfd8aad1d015b7e9aaa9c9b9475231d5e2"),
            (136, "0xcf3ccff92480a29160c2d38317c430e14749bfee1788106957dfe73f8c4930e5"),
            (137, "0xce9d7dc90913ee5d92745019479a5352c6d6279bef18ed07dc0a83ee8084daca"),
            (271, "0x0153fcdb6825d836b10835ccb3999dc1d8b68492f77e7e38afa31f8e244bd7af"),
            (272, "0xb7ccd55b6c2c3fa144c9e0624059294975a348b02f321abe289701d3012f7794"),
            (273, "0x4827800416bd25b01f53360454943ef688112eaee40422929a59af596a2c0be7"),
            (1000, "0x48e66a01861d0eadaacdb7a6ae7db6b9ac79242ecced4154a9fbb33c4e3cc571"),
        ];
        for (n, expected) in cases {
            assert_eq!(sha3_256(&pattern(n)), h(expected), "length {n}");
        }
    }

    #[test]
    fn keccak256_known_answers() {
        // The Keccak team's keccak256("") and keccak256("abc"); the rest from
        // XKCP's Keccak[r=1088, c=512] (pycryptodome) on the same inputs as
        // the SHA3 cases, crossing one and two rate boundaries.
        assert_eq!(keccak256(b""), h("0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"));
        assert_eq!(keccak256(b"abc"), h("0x4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"));
        assert_eq!(
            keccak256(b"The quick brown fox jumps over the lazy dog"),
            h("0x4d741b6f1eb29cb2a9b9911c82f56fa8d73b04959d3d9d222895df6c0b28aa15")
        );
        assert_eq!(
            keccak256(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            h("0x45d3b367a6904e6e8d502ee04999a7c27647f91fa845d456525fd352ae3d7371")
        );
        assert_eq!(
            keccak256(&vec![b'a'; 1_000_000]),
            h("0xfadae6b49f129bbb812be8407b7b2894f34aecf6dbd1f9b0f0c7e9853098fc96")
        );
        let cases = [
            (1, "0xbc36789e7a1e281436464229828f817d6612f7b477d66591ff96a9e064bcc98a"),
            (135, "0xcbdfd9dee5faad3818d6b06f95a219fd290b0e1706f6a82e5a595b9ce9faca62"),
            (136, "0x7ce759f1ab7f9ce437719970c26b0a66ff11fe3e38e17df89cf5d29c7d7f807e"),
            (137, "0xac73d4fae68b8453f764007c1a20ce95994187861f0c3227a3a8e99a73a3b1db"),
            (271, "0x27eceb59ebc3dc8a04a5b135be641591a7278540e4556a2ba9f408194e666ec3"),
            (272, "0x8e2476e65823b24d96ebe239f2c1534cdf763e689e2410c3b1cb0c74e6177bfc"),
            (273, "0x3f02f134370e4debb95140ef49ddd3aed8c65ff1ed83a43f1b269421f179c5f9"),
            (1000, "0xaf692982e84a5a9688359025660a7857cd28ee7c8d867cfa1677baf2e6d1f63b"),
        ];
        for (n, expected) in cases {
            assert_eq!(keccak256(&pattern(n)), h(expected), "length {n}");
        }
    }

    #[test]
    fn empty_constants_are_the_hashes_they_name() {
        assert_eq!(keccak256(&[0x80]), EMPTY_TRIE_ROOT);
        assert_eq!(keccak256(&[0xc0]), EMPTY_OMMERS_HASH);
        assert_eq!(keccak256(&[]), EMPTY_CODE_HASH);
    }

    #[test]
    fn the_crate_has_no_dependencies() {
        // P52 §3.7: program B shares nothing with program A but the
        // specification, and natively hashes with its own keccak. Any
        // `[dependencies]` entry (tiny-keccak was one) breaks that.
        let manifest = include_str!("../Cargo.toml");
        let section = manifest.split("\n[dependencies]").nth(1).unwrap_or("");
        let body = section.split("\n[").next().unwrap_or("");
        let listed: Vec<&str> = body.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).collect();
        assert!(listed.is_empty(), "program B must not depend on other crates: {listed:?}");
    }
}
