//! Messaging devices (P61 "Messaging devices and records", rule version
//! 18, proposed): a session key's messaging device, MlsDevice, P31's
//! family 0x0205 with that section's layout.

use chain_state::keys::family as fam;
use chain_tx::hash::B32;

use super::record;

record! {
    /// `MlsDevice[(principalId, keyId)]` (0x0205): the device of p's
    /// session key `keyId`, as a wallet or the key set it. Deleted, never
    /// marked, when it is removed or its key ends.
    MlsDevice = fam::MLS_DEVICE;
    /// 1 when created, one more with each set.
    version: u32 = "version",
    /// The device's MLS signature key, Ed25519; only a wallet sets it.
    mls_sig_key: B32 = "mlsSigKey",
    /// MLS ciphersuite numbers, each non-zero; only a wallet sets them.
    suites: Vec<u16> = "suites",
    /// The device's last-resort KeyPackage, never parsed.
    last_resort_kp: Vec<u8> = "lastResortKP",
    /// Its inbox provider's locator.
    inbox: Vec<u8> = "inbox",
    /// Milliseconds: no later than the key's grant, at most 90 days after
    /// the set.
    expires_at: u64 = "expiresAt",
    /// 1 ACTIVE.
    status: u8 = "status",
}

#[cfg(test)]
mod tests {
    use super::super::check::check;
    use super::*;

    #[test]
    fn the_struct_matches_its_family() {
        check(MlsDevice {
            version: 2,
            mls_sig_key: [1; 32],
            suites: vec![1, 0x004E],
            last_resort_kp: vec![2; 2_772],
            inbox: vec![3; 32],
            expires_at: 4,
            status: 1,
        });
    }
}
