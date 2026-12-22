//! A stand-in wallet's signer for `tools/send-e2e.mjs`: a devnet key signs
//! the EIP-712 digest the page's draft hashes to, as a wallet's
//! `eth_signTypedData_v4` would (RFC 6979, low `s`, `v` 27 or 28). Never a
//! real wallet's key: validators hold none (P53 §14).
//!
//! ```text
//! cargo run -p node-ui --example sign_digest -- address <secret>
//! cargo run -p node-ui --example sign_digest -- serve <secret>
//! ```
//!
//! `address` prints the key's address. `serve` reads one digest a line on
//! stdin (`0x` and 64 hex digits) and prints its 65-byte signature a line,
//! until stdin closes, so the driver starts it once.

use std::io::{BufRead, Write};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (cmd, secret) = match args.as_slice() {
        [c, s] => (c.as_str(), s.as_str()),
        _ => usage(),
    };
    let secret: [u8; 32] = keys::hex::decode_fixed::<32>(secret).unwrap_or_else(|e| fail(&format!("the secret: {e}")));
    match cmd {
        "address" => {
            let a = keys::eip712::address_of_secret(&secret)
                .unwrap_or_else(|_| fail("the secret isn't a secp256k1 scalar"));
            println!("{}", keys::hex::encode0x(&a.0));
        }
        "serve" => {
            let stdin = std::io::stdin();
            let mut out = std::io::stdout().lock();
            for line in stdin.lock().lines() {
                let line = line.unwrap_or_else(|e| fail(&format!("stdin: {e}")));
                let digest = match keys::hex::decode_fixed::<32>(line.trim()) {
                    Ok(d) => d,
                    Err(e) => {
                        let _ = writeln!(out, "error {e}");
                        let _ = out.flush();
                        continue;
                    }
                };
                match keys::eip712::sign(&secret, &digest) {
                    Ok(sig) => {
                        let _ = writeln!(out, "{}", keys::hex::encode0x(&sig));
                    }
                    Err(_) => {
                        let _ = writeln!(out, "error the secret isn't a secp256k1 scalar");
                    }
                }
                let _ = out.flush();
            }
        }
        _ => usage(),
    }
}

fn usage() -> ! {
    fail("usage: sign_digest address <secret> | sign_digest serve <secret>")
}

fn fail(msg: &str) -> ! {
    eprintln!("sign_digest: {msg}");
    std::process::exit(2)
}
