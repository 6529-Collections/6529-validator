//! P28's own vectors (§4.11, §6.6, appendix A), P53 §3.1's network values
//! and P26 §10's registry hash.

use tdh_b::abi::tag;
use tdh_b::commit::{
    cid, network_id, registry_domain, roster_root, tdh_rule_id, validator_v1, ExportHeader, RosterLeaf, WalletLeaf,
};
use tdh_b::primitives::{b256_from_hex, keccak256, to_hex, Address, B256, ZERO_B256};
use tdh_b::tree::{lt_proof, lt_root, lt_root_from_top, lt_sum_root, lt_top, lt_verify, node, SumError};
use tdh_b::Registry;

fn hx(s: &str) -> B256 {
    b256_from_hex(s).expect("32-byte hex")
}

fn rep(byte: u8) -> Address {
    Address([byte; 20])
}

#[test]
fn appendix_a_network_and_tags() {
    let genesis = keccak256(b"example genesis commitment");
    assert_eq!(genesis, hx("0x142b99b0a73b278bc1fefb70e9eb7da7a2d8c0b695e70fca04799a067ca1212c"));
    assert_eq!(
        network_id("6529-devnet-1", &genesis),
        hx("0x53929f81f84ac199d1155e0cff0ae25cc43ca45d7434abdabf675c583f1c02b5")
    );
    assert_eq!(tag("6529.MerkleNode.v1"), hx("0x43332606081b0acd6a569fa4ba32297773ae067c609ddc4d24cad45c4d97fe94"));
    assert_eq!(tag("6529.TdhWalletLeaf.v1"), hx("0x3ef30cf9989b2acc9dd89d0061d0f8395d5ee0dc2d6b7e3bf34e72cd691a9d7e"));
    assert_eq!(
        tag("6529.DecisionMessage.v1"),
        hx("0x711e179936ff876fd0e97cdf7eaa37db530d64429790398044d5ecf13b333c35")
    );
}

#[test]
fn p53_network_values() {
    assert_eq!(
        validator_v1::genesis_commitment(),
        hx("0x05eb09bc3525f6e121674468220dd8c766451772faa99763fb20fd17bad7dee8")
    );
    assert_eq!(validator_v1::network_id(), hx("0x305a60a8768fcb3908a775373e58a0f8c60642dba778d8158c8cbd75284cd102"));
    assert_eq!(
        validator_v1::registry_domain(),
        hx("0xa4d41ae1171d32737944fb118f91b8dba1d7084559658d457310a4bf12e52bf0")
    );
    assert_eq!(registry_domain("6529-validator"), validator_v1::registry_domain());
}

/// P26 §10 for `tdh-v1.4` (D136, D137): the registry hash, with the two
/// consolidation fields after `consolidation_max_wallets`, and the rule ID
/// that P53 and P26 §10 quote. The retired `tdh-v1.0` registry, three
/// wallets and no gate fields, had `0x74b4a8f9...63d3`.
#[test]
fn registry_hash_tdh_v1_4() {
    let reg = Registry::tdh_v1_4();
    reg.validate().unwrap();
    assert_eq!(tdh_b::RULE_VERSION, "tdh-v1.4");
    assert_eq!(reg.hash(), hx("0x3cfa0e6eae7b8769516597e117ecd55580ecb6b75194139f053d3e0ec09d9f36"));
    assert_eq!(
        tdh_rule_id(tdh_b::RULE_VERSION, &reg.hash()),
        hx("0x772d61ed465c80ed3a801927d81183895e4d1f37b069bb9ceaef959a7418ab3f")
    );
    // each new field enters the hash
    let mut other = reg.clone();
    other.consolidation_ungated_max_wallets = 4;
    assert_ne!(other.hash(), reg.hash());
    let mut other = reg.clone();
    other.consolidation_gate_activation_s += 1;
    assert_ne!(other.hash(), reg.hash());
}

/// The five leaves of P28 §4.11.
fn section_4_11_leaves() -> (Vec<WalletLeaf>, [B256; 4]) {
    let x = cid(&[rep(0x11), rep(0x33)]).unwrap();
    let c22 = cid(&[rep(0x22)]).unwrap();
    let c44 = cid(&[rep(0x44)]).unwrap();
    let c55 = cid(&[rep(0x55)]).unwrap();
    let leaf = |w: u8, cid: B256, i: u64, wt: u64, n: u8| WalletLeaf {
        wallet: rep(w),
        cid,
        identity_tdh: i,
        wallet_tdh: wt,
        wallet_count: n,
    };
    (
        vec![
            leaf(0x11, x, 1500, 1000, 2),
            leaf(0x22, c22, 250, 250, 1),
            leaf(0x33, x, 1500, 400, 2),
            leaf(0x44, c44, 0, 0, 1),
            leaf(0x55, c55, 77, 77, 1),
        ],
        [x, c22, c44, c55],
    )
}

#[test]
fn section_4_11_tree_vector() {
    let (leaves, [x, c22, c44, c55]) = section_4_11_leaves();
    assert_eq!(x, hx("0xcdee55c0e111c2a4cc7cad2d3f9f65f752f4a6c36082f45e258638ba5dd0afcb"));
    assert_eq!(c22, hx("0x8fc6d9e3416c326a713c42349054a4e77b0273481ed91688b4cc78ff9c55fdbe"));
    assert_eq!(c44, hx("0x8fd288634907f377c5948d76373b1ce54dd86e532f6c75132f9bea1eb9af0788"));
    assert_eq!(c55, hx("0xd2efc0371dd92f5829ffe60ac44ad0bece2bf56b3eb1c5f660fa07949eaec6e1"));
    let l: Vec<B256> = leaves.iter().map(WalletLeaf::hash).collect();
    let expected = [
        "0x005264c8752c7274f89dd66a99cd739157773a98d3efcd2cb25fddb56f00f2b3",
        "0x6654f70f47cb662d8e7564f16d23e50b3227cad7481c505462d9d8a77f8809e1",
        "0x76471551fdae3278e713848a7b327b4bb06b3ae9aebd2ed0287d250f3db111a1",
        "0x67f4e0ff443258a34a09db2657838f172168cad45195e03aad48273ef46e874b",
        "0xf81ac8ff2dcc842a7eb5dcce1d7666c5baed3041baba55a2822f23bdccb0c94f",
    ];
    for (i, e) in expected.iter().enumerate() {
        assert_eq!(to_hex(&l[i]), *e, "L{i}");
    }
    let n01 = node(&l[0], &l[1]);
    let n23 = node(&l[2], &l[3]);
    let n0123 = node(&n01, &n23);
    assert_eq!(n01, hx("0x31e396e1440a58c45844c56e5ca67629b33b606c318f95ed46600ce0d458a02d"));
    assert_eq!(n0123, hx("0x4cd66bd7697eedd2b5579b607d32b06b2229594327bcb19212e462355172aae3"));
    let top = lt_top(&l);
    assert_eq!(top, node(&n0123, &l[4]));
    assert_eq!(top, hx("0x21fdd4b984cf0643cc2099d912fd866feefc40f4d973fc0184302022c60c6bb0"));
    assert_eq!(
        lt_root("6529.TdhWalletRoot.v1", &l),
        hx("0x0e83847e3e2988382cfeea799feb510e088af122c8978ade3b19da2a287b9ac9")
    );
    assert_eq!(
        lt_root("6529.TdhWalletRoot.v1", &l[..1]),
        hx("0x8c1f0c3a6b7375da3fec06336de8e8c7b0be10596675696940e1ed25ee88d9df")
    );
    assert_eq!(
        lt_root("6529.TdhWalletRoot.v1", &[]),
        hx("0x050255c7eaea8b83a08b806d8e0bb60f8f05789acfa7a6f30d67be6721376899")
    );
    assert_eq!(lt_root_from_top("6529.TdhWalletRoot.v1", 0, &ZERO_B256), lt_root("6529.TdhWalletRoot.v1", &[]));
    // proofs: L2 index 2, siblings [L3, N01, L4]; L4 index 4, siblings [N0123]
    assert_eq!(lt_proof(&l, 2), vec![l[3], n01, l[4]]);
    assert_eq!(lt_proof(&l, 4), vec![n0123]);
    assert!(lt_verify(&l[2], 2, 5, &[l[3], n01, l[4]], &top));
    assert!(lt_verify(&l[4], 4, 5, &[n0123], &top));
    // the same path does not verify against a different count
    assert!(!lt_verify(&l[4], 4, 6, &[n0123], &top));
}

/// P28 §4.11's export header: the appendix A NETWORK_ID, day 20,737, cutoff
/// block 26,165,481 stamped 1,791,676,799, walletCount 5, identityCount 4,
/// totalTDH 1,827, the §4.11 walletRoot, and keccak256 of placeholder strings
/// for the other hash fields. P28 names those strings only in its generator
/// script, which program B may not read; they were recovered by searching
/// `"example <field>"` phrases against the published hash: "example rule",
/// "example eth cycle", "example cutoff", "example accounting", and a zero
/// prevExportHash (the genesis value of P28 §4.5).
#[test]
fn section_4_11_export_hash() {
    let (leaves, _) = section_4_11_leaves();
    let l: Vec<B256> = leaves.iter().map(WalletLeaf::hash).collect();
    let header = ExportHeader {
        network_id: network_id("6529-devnet-1", &keccak256(b"example genesis commitment")),
        cycle_day: 20_737,
        boundary: 20_737 * 86_400,
        tdh_rule_id: keccak256(b"example rule"),
        eth_cycle_commitment: keccak256(b"example eth cycle"),
        cutoff_number: 26_165_481,
        cutoff_hash: keccak256(b"example cutoff"),
        cutoff_timestamp: 1_791_676_799,
        accounting_root: keccak256(b"example accounting"),
        wallet_root: lt_root("6529.TdhWalletRoot.v1", &l),
        wallet_count: 5,
        identity_count: 4,
        total_tdh: 1_827,
        prev_export_hash: ZERO_B256,
    };
    assert_eq!(header.hash(), hx("0x3d50a0ece059a5ac675b8237e26deca937430b8e324fb28525d57dd495d197c1"));
}

fn roster_leaf(b: u8, weight: u64) -> RosterLeaf {
    RosterLeaf { key_type: 1, key_id: rep(b).to_word(), weight, attest_key_id: ZERO_B256 }
}

#[test]
fn section_6_6_roster_vector() {
    let leaves = [roster_leaf(0xaa, 600), roster_leaf(0xbb, 300), roster_leaf(0xcc, 300)];
    assert_eq!(leaves[0].hash(), hx("0x2f2e5b08fc3cba70f383f22ff8fbabd40a6ecec2d67deedcfcd8156438084751"));
    assert_eq!(leaves[1].hash(), hx("0x4fd58b24902124a96eb837114cd4bc55e1c26ad0af3a6dd05f93fb114213fc83"));
    assert_eq!(leaves[2].hash(), hx("0x43895c303fdce4e0602946c2eaf056c5aaef9c3874bfbca0f17c5a3cf4a4db64"));
    let entries: Vec<_> = leaves.iter().map(RosterLeaf::entry).collect();
    assert_eq!(entries[0], (leaves[0].hash(), 600));
    let (top, w) = tdh_b::tree::lt_sum_top(&entries).unwrap();
    assert_eq!(top, hx("0x1cd4a3ca3e65c3aaf87d8409dab196d9617fa004fadf41cc97056a1a27944e27"));
    assert_eq!(w, 1200);
    assert_eq!(2 * w / 3 + 1, 801);
    let (root, w) = roster_root(&leaves).unwrap();
    assert_eq!(w, 1200);
    assert_eq!(root, hx("0x5aff2602a7f928dab662f38b2d13873e3d11639590ec3d87592ec680f963ea96"));
}

/// P28 §6.1: a roster leaf's weight is engine voting power, `> 0`; and W is
/// a checked uint64 sum.
#[test]
fn roster_refuses_zero_weight_and_overflow() {
    let zero = [roster_leaf(0xaa, 600), roster_leaf(0xbb, 0), roster_leaf(0xcc, 300)];
    assert_eq!(roster_root(&zero), Err(SumError::ZeroWeight { index: 1 }));
    assert_eq!(roster_root(&[roster_leaf(0xaa, 0)]), Err(SumError::ZeroWeight { index: 0 }));
    let big = [roster_leaf(0xaa, u64::MAX), roster_leaf(0xbb, 1)];
    assert_eq!(roster_root(&big), Err(SumError::Overflow));
    // the empty roster: n = 0, zero top, W = 0
    let (root, w) = roster_root(&[]).unwrap();
    assert_eq!(w, 0);
    assert_eq!(root, lt_sum_root("6529.RosterRoot.v1", &[]).unwrap().0);
}

#[test]
fn rule_id_binds_the_registry() {
    let reg = Registry::tdh_v1_4();
    let id = tdh_rule_id("tdh-v1.4", &reg.hash());
    assert_ne!(id, tdh_rule_id("tdh-v1.0", &reg.hash()));
    assert_ne!(id, tdh_rule_id("tdh-v1.5", &reg.hash()));
    let mut other = reg.clone();
    other.season_starts.push(tdh_b::U256::from_u64(600));
    assert_ne!(id, tdh_rule_id("tdh-v1.4", &other.hash()));
}

/// D168's vector: P28 §4.11's five wallets plus the zero address (identity
/// and wallet TDH 900) and the dead address (100), each its own identity.
/// Program A pins the same values (`crates/commit/src/tdh.rs`,
/// `d168_vector_with_sinks`).
#[test]
fn d168_vector_with_sinks() {
    let zero = Address::ZERO;
    let dead = tdh_b::primitives::DEAD;
    let one = |w: Address, i: u64| WalletLeaf {
        wallet: w,
        cid: cid(&[w]).unwrap(),
        identity_tdh: i,
        wallet_tdh: i,
        wallet_count: 1,
    };
    let (rest, _) = section_4_11_leaves();
    let mut leaves = vec![one(zero, 900), one(dead, 100)];
    leaves.extend(rest);
    assert!(leaves.windows(2).all(|w| w[0].wallet < w[1].wallet));
    let l: Vec<B256> = leaves.iter().map(WalletLeaf::hash).collect();
    assert_eq!(to_hex(&cid(&[zero]).unwrap()), "0x6420d6452d15eda5c55e5a601d7e4e802482c22c5d7b1177553daac5adfbf2ae");
    assert_eq!(to_hex(&cid(&[dead]).unwrap()), "0xb6aa3c4c98799abbf65bb237fc43ed9aa2648019d49b367dbea7b2d3997becc1");
    assert_eq!(to_hex(&l[0]), "0x56f4bb977567b52130979e1420c783f36b0fb07caede2119e73c4d1106ef09a4");
    assert_eq!(to_hex(&l[1]), "0xb9b849db83b60fc8610ef6e2dc5f02426e210aae291c6a2340eb868266dfb49f");
    assert_eq!(to_hex(&lt_top(&l)), "0x99841f9338dae5add66dec2583059d7aaa19f2fc9e87bc79eb20377a0a8de735");
    let root = lt_root("6529.TdhWalletRoot.v1", &l);
    assert_eq!(to_hex(&root), "0x64d9437a22354788c2ce13860feaf33d5485ca27587d5cd0fd16d6484cf6dcf2");
    let header = ExportHeader {
        network_id: network_id("6529-devnet-1", &keccak256(b"example genesis commitment")),
        cycle_day: 20_737,
        boundary: 20_737 * 86_400,
        tdh_rule_id: keccak256(b"example rule"),
        eth_cycle_commitment: keccak256(b"example eth cycle"),
        cutoff_number: 26_165_481,
        cutoff_hash: keccak256(b"example cutoff"),
        cutoff_timestamp: 1_791_676_799,
        accounting_root: keccak256(b"example accounting"),
        wallet_root: root,
        wallet_count: 7,
        identity_count: 6,
        total_tdh: 2_827,
        prev_export_hash: ZERO_B256,
    };
    assert_eq!(to_hex(&header.hash()), "0x9f0438d0a49128bee3bbeecaa6707e4b98486be97c4af529c705cfdd97fb89c1");
}

/// D168's chain 2, computed by program B's own encoder: the history pin of
/// cycle 20762 (validator rc.8's checkpoint), the genesis commitment over
/// the chain ID, the first signed day 20765 and the TDH v1.4 rule, and the
/// NETWORK_ID. Program A pins the same (`node_api::network`,
/// `mainnet_chain_2_is_d168s_values`).
#[test]
fn d168_chain_2_network_id() {
    use tdh_b::abi::{bytes32, h, uint};
    let chain_id = "6529-validator-2";
    let pin = h(
        "6529.HistoryPin.v1",
        &[
            uint(20_762),
            uint(26_344_898),
            bytes32(&hx("0x4866d84ac6fffa87c41b0a8361fb7d8718333dd99f48ca37cef72e83e51e48d9")),
            uint(417_475),
        ],
    );
    let rule = tdh_rule_id("tdh-v1.4", &Registry::tdh_v1_4().hash());
    let genesis =
        h("6529.Genesis.v1", &[bytes32(&keccak256(chain_id.as_bytes())), uint(20_765), bytes32(&rule), bytes32(&pin)]);
    assert_eq!(to_hex(&genesis), "0xe97d178382e428ca19ee6db38cd96002a1f7d1d1addb1b04210f7fcfb91b1392");
    assert_eq!(
        to_hex(&network_id(chain_id, &genesis)),
        "0x25e6b17a932ef0ac9ee3d4931c7fa43f6a90758493f8939617d28dbfe043a070"
    );
    assert_eq!(registry_domain("6529-validator"), validator_v1::registry_domain(), "grants carry over");
}
