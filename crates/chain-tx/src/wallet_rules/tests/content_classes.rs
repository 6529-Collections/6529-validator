//! The spec's class vectors for the 6529 NFT's content changes
//! (`vectors-nft-content.json`'s `contentClasses`, P61 "6529 NFT content
//! changes: rule version 18", written by the reference's
//! `vectors_nft_content.py` through its class step), replayed through
//! `judge` over the default wallet, and an identity's policy class.
//!
//! `wallet`: each operation signed by P, B, R, or P and B, the wallet
//! locked or not, at rule versions 17 and 18. At rule version 18 each is
//! `judge`'s verdict under the content changes: the code the file names,
//! or admitted, on MONEY's rule ("MONEY") or by one member alone
//! ("one member", a revoke's path). At rule version 17 no row runs the
//! four, so step 1 refuses each 0x0107 before step 9 reads a class, and
//! the file admits none there. `identity`: an identity's policy class for
//! each (1.30), MONEY for the renounce and the offer, none for the cancel
//! and the acceptance, at rule version 18, and none at rule version 17,
//! where no row runs them.

use super::*;
use serde_json::Value as J;

fn vectors() -> J {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/vectors/spec/vectors-nft-content.json");
    serde_json::from_str(&std::fs::read_to_string(path).expect("vectors-nft-content.json")).expect("its JSON")
}

fn code_named(name: &str) -> u16 {
    match name {
        "POWER_RENOUNCE" => code::POWER_RENOUNCE,
        "CONTENT_SET" => code::CONTENT_SET,
        "POWER_CANCEL" => code::POWER_CANCEL,
        "CONTENT_ACCEPT" => code::CONTENT_ACCEPT,
        o => panic!("no operation {o}"),
    }
}

/// Row 17's definition, the row before rule version 18: it runs none of
/// the four.
fn row_17_runs(op_type: u16) -> bool {
    crate::versions::definition(17).expect("row 17").runs(op_type, 1)
}

#[test]
fn the_spec_class_vectors_for_the_content_changes() {
    let v = vectors();
    let c = &v["contentClasses"];
    let pol = default_wallet();
    let content = crate::content::opened(rules());
    let mut seen = [0usize; 2];
    for r in c["wallet"].as_array().unwrap() {
        let op_type = code_named(r["op"].as_str().unwrap());
        let signers: Vec<[u8; 20]> = r["signers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| match x.as_str().unwrap() {
                "P" => P,
                "B" => B,
                "R" => R,
                o => panic!("no signer {o}"),
            })
            .collect();
        let locked = r["locked"].as_bool().unwrap();
        let (result, rule) = (r["result"].as_str().unwrap(), r["ruleMet"].as_str());
        let what = format!("{} at {}, {:?} {}", r["op"], r["ruleVersion"], r["signers"], locked);
        match r["ruleVersion"].as_u64() {
            Some(17) => {
                // At rule version 17 the file gives a class step's result
                // (SIGNER_THRESHOLD, or KEY_NOT_BOUND for R). Ours never
                // reaches a class step for the four there: step 1 refuses
                // each 0x0107 first, since row 17 runs none of them. So the
                // replay holds that, and that the file admits none, and not
                // the file's result itself.
                assert!(!row_17_runs(op_type), "{what}: row 17 runs none of the four");
                assert_ne!(result, "admitted", "{what}");
                seen[0] += 1;
            }
            Some(18) => {
                assert!(content.runs(op_type, 1), "{what}");
                let st = WalletState { locked, ..state(&pol) };
                let set = signers.iter().fold(0u16, |s, a| s | 1 << [P, B, R].iter().position(|x| x == a).unwrap());
                let got = judge(&st, &adm(zero_op(op_type, 1), 0, 0), &signers, 1_000, &content);
                match result {
                    "admitted" => {
                        let verdict = got.unwrap_or_else(|e| panic!("{what}: {e:?}"));
                        let path = verdict.path;
                        match rule {
                            Some("MONEY") => {
                                assert!(pol.meets(class::MONEY, set), "{what}");
                                assert!(matches!(path, Path::Money | Path::Revoke), "{what}: {path:?}");
                            }
                            Some("one member") => {
                                assert_eq!((path, set.count_ones()), (Path::Revoke, 1), "{what}");
                            }
                            o => panic!("{what}: rule {o:?}"),
                        }
                    }
                    "SIGNER_THRESHOLD" => {
                        assert_eq!(got.map_err(|e| e.code), Err(codes::SIGNER_THRESHOLD), "{what}");
                        assert_eq!(rule, Some("MONEY"), "{what}");
                    }
                    "KEY_NOT_BOUND" => {
                        assert_eq!(got.map_err(|e| e.code), Err(codes::KEY_NOT_BOUND), "{what}");
                        assert_eq!(rule, None, "{what}");
                    }
                    o => panic!("{what}: result {o}"),
                }
                seen[1] += 1;
            }
            o => panic!("{what}: rule version {o:?}"),
        }
    }
    assert_eq!(seen, [24, 24], "six cases of each operation at each rule version");
    let mut n = 0;
    for r in c["identity"].as_array().unwrap() {
        let op_type = code_named(r["op"].as_str().unwrap());
        let want = match r["class"].as_str().unwrap() {
            "MONEY" => Some(class::MONEY),
            "POLICY" => Some(class::POLICY),
            "none" => None,
            o => panic!("class {o}"),
        };
        match r["ruleVersion"].as_u64() {
            Some(17) => {
                assert!(!row_17_runs(op_type), "0x{op_type:04X}");
                assert_eq!(want, None, "0x{op_type:04X} at rule version 17");
            }
            Some(18) => assert_eq!(crate::shared::class_of(op_type), want, "0x{op_type:04X}"),
            o => panic!("rule version {o:?}"),
        }
        n += 1;
    }
    assert_eq!(n, 8, "each operation at each rule version");
}
