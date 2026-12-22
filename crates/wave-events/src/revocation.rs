//! Revocations of device grants, as they travel between relays and clients
//! (R16 M3): a wallet-signed EIP-712 `DeviceGrantRevocation`, checked by
//! anyone against the grant it names.
//!
//! After a revocation, an event of that grant counts only if its `seq` is
//! at most the cutoff and its claimed time at most the revocation time.
//! Events held from before stay. Until events carry finalized anchors (v2),
//! a stolen key can still sign with an unused `seq` under the cutoff and a
//! backdated time: the cutoff stops new signing in the normal case, not a
//! careful attacker. A reused `seq` is a fork (P33 section 5.5).

use crate::grant::{AppDomains, Revocation};
use crate::verify::{GrantCheck, GrantProof, Reject, SignedEvent, grant_status};
use crate::{eth, hex};
use serde::{Deserialize, Serialize};

/// A revocation as carried: the signed terms and the wallet's signature.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedRevocation {
    pub grant_id: String,
    pub seq_cutoff: u64,
    /// Epoch milliseconds.
    pub revoked_at: u64,
    pub wallet_signature: String,
}

/// Why a revocation does not verify.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RevocationReject {
    Decode,
    /// It names another grant than the proof given.
    OtherGrant,
    /// The grant proof itself does not verify.
    Grant,
    /// The grant is sound but signed on a host this verifier does not take
    /// ([`crate::grant::AppDomains`]); a verifier configured with that host
    /// takes the revocation.
    GrantHost,
    /// A contract wallet would have to be asked on Ethereum.
    ContractWallet,
    /// Not the grant's wallet signature.
    Signature,
}

impl std::fmt::Display for RevocationReject {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            RevocationReject::Decode => "revocation: decode",
            RevocationReject::OtherGrant => "revocation: names another grant",
            RevocationReject::Grant => "revocation: the grant does not verify",
            RevocationReject::GrantHost => "revocation: the grant was signed on a host not taken here",
            RevocationReject::ContractWallet => "revocation: a contract wallet needs an Ethereum check",
            RevocationReject::Signature => "revocation: not signed by the grant's wallet",
        })
    }
}

impl SignedRevocation {
    /// The terms as the wallet signed them.
    pub fn terms(&self) -> Option<Revocation> {
        Some(Revocation {
            grant_id: hex::decode_fixed::<32>(&self.grant_id)?,
            seq_cutoff: self.seq_cutoff,
            revoked_at_ms: self.revoked_at,
        })
    }

    /// Checks the revocation against the grant it names: the grant proof
    /// verifies, and the grant's wallet signed the revocation. A sign-in
    /// grant counts on the built-in app hosts only.
    pub fn verify(&self, grant: &GrantProof) -> Result<(), RevocationReject> {
        self.verify_with(grant, &AppDomains::builtin())
    }

    /// [`SignedRevocation::verify`], with sign-in grants counting on any of
    /// `domains`.
    pub fn verify_with(&self, grant: &GrantProof, domains: &AppDomains) -> Result<(), RevocationReject> {
        let terms = self.terms().ok_or(RevocationReject::Decode)?;
        if !grant.id.eq_ignore_ascii_case(&self.grant_id) {
            return Err(RevocationReject::OtherGrant);
        }
        match grant_status(grant, domains) {
            Ok(GrantCheck::Verified) => {}
            Ok(_) => return Err(RevocationReject::ContractWallet),
            Err(Reject::GrantHost) => return Err(RevocationReject::GrantHost),
            Err(_) => return Err(RevocationReject::Grant),
        }
        let sig = hex::decode(&self.wallet_signature).ok_or(RevocationReject::Decode)?;
        match eth::recover_prehash(&terms.digest(), &sig) {
            Some(a) if eth::lower(&a).eq_ignore_ascii_case(&grant.wallet) => Ok(()),
            _ => Err(RevocationReject::Signature),
        }
    }

    /// Whether this revocation refuses an event (of its grant, past the
    /// cutoff).
    pub fn revokes(&self, e: &SignedEvent) -> bool {
        e.auth_ref.eq_ignore_ascii_case(&self.grant_id) && (e.seq > self.seq_cutoff || e.claimed_time > self.revoked_at)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::grant::{AppGrant, DEFAULT_SCOPES};

    // Hardhat account 0 and 1: public test keys.
    const WALLET: &str = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
    const OTHER: &str = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d";

    fn sign(key: &str, digest: &[u8; 32]) -> String {
        let k = k256::ecdsa::SigningKey::from_slice(&hex::decode(key).unwrap()).unwrap();
        let (sig, recid) = k.sign_prehash_recoverable(digest).unwrap();
        let mut b = sig.to_bytes().to_vec();
        b.push(27 + recid.to_byte());
        hex::encode_0x(&b)
    }

    fn grant() -> GrantProof {
        let k = k256::ecdsa::SigningKey::from_slice(&hex::decode(WALLET).unwrap()).unwrap();
        let app = AppGrant {
            version: 1,
            wallet: eth::address_of(k.verifying_key()),
            device_key: [7u8; 32],
            scopes: DEFAULT_SCOPES.map(String::from).to_vec(),
            mls: None,
            issued_at_seconds: 1_792_324_800,
            expires_at_seconds: 1_807_876_800,
            origin: "6529 Desktop".into(),
        };
        GrantProof {
            id: hex::encode_0x(&app.digest()),
            message: app.message_text(),
            wallet_signature: sign(WALLET, &app.digest()),
            chain_id: 1,
            wallet: eth::lower(&app.wallet),
            device_key: hex::encode_0x(&app.device_key),
            scopes: app.scopes.clone(),
            domain: "6529 Desktop".into(),
            expires_at: app.expires_at_seconds * 1000,
            revoked_at: None,
        }
    }

    fn revocation(g: &GrantProof, key: &str) -> SignedRevocation {
        let terms = Revocation {
            grant_id: hex::decode_fixed::<32>(&g.id).unwrap(),
            seq_cutoff: 100,
            revoked_at_ms: 1_800_000_000_000,
        };
        SignedRevocation {
            grant_id: g.id.clone(),
            seq_cutoff: terms.seq_cutoff,
            revoked_at: terms.revoked_at_ms,
            wallet_signature: sign(key, &terms.digest()),
        }
    }

    #[test]
    fn only_the_grants_wallet_can_revoke_it() {
        let g = grant();
        assert_eq!(revocation(&g, WALLET).verify(&g), Ok(()));
        assert_eq!(revocation(&g, OTHER).verify(&g), Err(RevocationReject::Signature));
        let mut moved = revocation(&g, WALLET);
        moved.seq_cutoff += 1;
        assert_eq!(moved.verify(&g), Err(RevocationReject::Signature), "the terms are signed");
        let mut other = g.clone();
        other.id = format!("0x{}", "11".repeat(32));
        assert_eq!(revocation(&g, WALLET).verify(&other), Err(RevocationReject::OtherGrant));
    }

    #[test]
    fn it_refuses_events_past_the_cutoff() {
        let g = grant();
        let r = revocation(&g, WALLET);
        let e = |seq: u64, t: u64, auth: &str| SignedEvent {
            id: String::new(),
            kind: 1,
            kind_version: 1,
            wave: "w".into(),
            author: g.wallet.clone(),
            key_type: 2,
            device_key: g.device_key.clone(),
            auth_ref: auth.into(),
            seq,
            anchor: 0,
            claimed_time: t,
            refs: vec![],
            body: None,
            body_hash: String::new(),
            body_size: 0,
            signature: String::new(),
        };
        assert!(!r.revokes(&e(100, 1_800_000_000_000, &g.id)), "at the cutoff: kept");
        assert!(r.revokes(&e(101, 1_799_000_000_000, &g.id)), "a later seq");
        assert!(r.revokes(&e(50, 1_800_000_000_001, &g.id)), "a later time");
        assert!(!r.revokes(&e(500, 1_900_000_000_000, "0xother")), "another grant");
    }
}
