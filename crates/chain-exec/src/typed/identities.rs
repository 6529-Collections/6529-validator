//! Rule version 6's records (P61 1.14, identities on the chain): native
//! membership's wait and log, the identity import's cursor, and
//! delegations. DelegationByDelegate and DelegationByCollection
//! are presence families, written with no fields beside each Delegation.

use chain_state::keys::family as fam;
use chain_tx::hash::B32;

use super::record;

record! {
    /// `LeftAt[address]` (0x0114): when a wallet was removed from an
    /// identity, and which; deleted when it binds again.
    LeftAt = fam::LEFT_AT;
    left_ms: u64 = "leftMs",
    from: B32 = "from",
}

record! {
    /// `HandleClaimAt[principalId]` (0x0132, P61 rule version 8): when the
    /// identity last claimed a handle. Written by every HANDLE_CLAIM under
    /// the handle limits, never by the import or IDENTITY_CREATE: absent
    /// means no wait.
    HandleClaimAt = fam::HANDLE_CLAIM_AT;
    last_claim_ms: u64 = "lastClaimMs",
}

record! {
    /// `HandleTakeBack[principalId]` (0x0133, P61's identity extras, E15):
    /// the one name the identity may take back, the latest it gave up by a
    /// HANDLE_RELEASE or a rename that was no take-back. A take-back
    /// deletes it, and so does HANDLE_COOLDOWN_END with the reservation
    /// it names. Absent (an empty handle) means no name to take back.
    HandleTakeBack = fam::HANDLE_TAKE_BACK;
    handle: String = "handle",
}

record! {
    /// `ValidatorSeat[principalId]` (0x0134, rule version 12): the
    /// account an identity with a policy names for its cluster's validator
    /// seat, the address word of a wallet bound to it, and the height
    /// VALIDATOR_SEAT_SET set it. Absent means none named.
    ValidatorSeat = fam::VALIDATOR_SEAT;
    account: B32 = "account",
    set_height: u64 = "setHeight",
}

record! {
    /// `IdentityImport`, the singleton (0x0115): the import's cursor.
    /// "Completed" is the record present with `next == count`.
    IdentityImport = fam::IDENTITY_IMPORT;
    /// The `importFileHash` that started it.
    file_hash: B32 = "fileHash",
    /// The plan's units.
    count: u64 = "count",
    /// The next unit; `count` once done.
    next: u64 = "next",
    /// The activating slot's start time.
    start_ms: u64 = "startMs",
    /// The block whose units reached `count`; 0 before.
    done_height: u64 = "doneHeight",
}

impl IdentityImport {
    /// Whether every unit of the plan has run.
    pub fn completed(&self) -> bool {
        self.next == self.count
    }
}

record! {
    /// `MembershipLog`, the singleton (0x0117): every binding and
    /// unbinding under native membership, as a hash chain.
    MembershipLog = fam::MEMBERSHIP_LOG;
    head: B32 = "head",
    changes: u64 = "changes",
    /// The wallets bound now.
    wallets: u32 = "wallets",
}

impl MembershipLog {
    /// A binding.
    pub const BIND: u8 = 1;
    /// An unbinding.
    pub const UNBIND: u8 = 2;

    /// The log after one more change: `head = H("6529.MembershipChange.v1",
    /// bytes32 head, uint8 op, bytes32 principalId, bytes32 wallet word)`,
    /// one more change, and one wallet more for a BIND, one fewer for an
    /// UNBIND. `None` past a counter's range.
    pub fn append(&self, op: u8, principal: &B32, wallet: &[u8; 20]) -> Option<MembershipLog> {
        let head = chain_tx::hash::Abi::tagged("6529.MembershipChange.v1")
            .bytes32(&self.head)
            .uint(op.into())
            .bytes32(principal)
            .address(wallet)
            .hash();
        let wallets = match op {
            MembershipLog::BIND => self.wallets.checked_add(1)?,
            MembershipLog::UNBIND => self.wallets.checked_sub(1)?,
            _ => return None,
        };
        Some(MembershipLog { head, changes: self.changes.checked_add(1)?, wallets })
    }
}

record! {
    /// `MembershipDay[day]` (0x0118): MembershipLog as the parent of day
    /// N's first block left it, and that parent's height.
    MembershipDay = fam::MEMBERSHIP_DAY;
    height: u64 = "height",
    head: B32 = "head",
    changes: u64 = "changes",
    wallets: u32 = "wallets",
}

record! {
    /// `IdentitySwitch`, the singleton (0x0119, the identity lead's ruling
    /// of 22 Nov): what the TDH programs read for the switch to the chain's
    /// membership, written once by the identity import's first unit and
    /// never deleted. Absent reads all zero: no switch.
    IdentitySwitch = fam::IDENTITY_SWITCH;
    /// Day C: the cycleDay of IdentityImport.startMs, the activating
    /// entry's activationTimeMs.
    day_c: u32 = "dayC",
    /// The file's tdhDay, whose clusters its wallet lists equal.
    tdh_day: u32 = "tdhDay",
    /// B_T: the file's freezeBlock, that day's cutoff block.
    freeze_block: u64 = "freezeBlock",
    /// The file's keccak256, importFileHash.
    file_hash: B32 = "fileHash",
}

record! {
    /// `Delegation[(scope, holder, collection, delegate, useCase, allTokens,
    /// tokenId)]` (0x0120), its key `chain_state::keys::DelegationKey`.
    Delegation = fam::DELEGATION;
    /// Unix seconds, as NFTDelegation stores it.
    expiry: u64 = "expiry",
    /// 1 IMPORTED, 2 SET.
    source: u8 = "source",
    set_height: u64 = "setHeight",
    /// The NFTDelegation registration of an imported record; 0 for SET.
    eth_block: u64 = "ethBlock",
    log_index: u32 = "logIndex",
    /// The wallet that signed a SET; the delegator of an imported record.
    set_by: [u8; 20] = "setBy",
}

impl Delegation {
    pub const IMPORTED: u8 = 1;
    pub const SET: u8 = 2;
    /// Scope 1: the holder is a principal id.
    pub const IDENTITY: u8 = 1;
    /// Scope 2: the holder is a wallet's address word.
    pub const ADDRESS: u8 = 2;
}

#[cfg(test)]
mod tests {
    use super::super::check::check;
    use super::*;

    #[test]
    fn every_struct_matches_its_family() {
        check(LeftAt { left_ms: 5, from: [1; 32] });
        check(ValidatorSeat { account: [9; 32], set_height: 12 });
        check(IdentityImport { file_hash: [2; 32], count: 9, next: 3, start_ms: 4, done_height: 0 });
        check(MembershipLog { head: [3; 32], changes: 2, wallets: 2 });
        check(MembershipDay { height: 8, head: [3; 32], changes: 2, wallets: 2 });
        check(IdentitySwitch { day_c: 20_782, tdh_day: 20_781, freeze_block: 24_100_000, file_hash: [4; 32] });
        check(Delegation { expiry: 1, source: 1, set_height: 2, eth_block: 3, log_index: 4, set_by: [5; 20] });
    }

    #[test]
    fn the_log_appends() {
        let l = MembershipLog::default().append(MembershipLog::BIND, &[1; 32], &[2; 20]).unwrap();
        assert_eq!((l.changes, l.wallets), (1, 1));
        let want = chain_tx::hash::Abi::tagged("6529.MembershipChange.v1")
            .bytes32(&[0; 32])
            .uint(1)
            .bytes32(&[1; 32])
            .bytes32(&chain_tx::hash::address_word(&[2; 20]))
            .hash();
        assert_eq!(l.head, want);
        let u = l.append(MembershipLog::UNBIND, &[1; 32], &[2; 20]).unwrap();
        assert_eq!((u.changes, u.wallets), (2, 0));
        assert_eq!(u.append(MembershipLog::UNBIND, &[1; 32], &[2; 20]), None, "no wallet to unbind");
        assert_eq!(l.append(3, &[1; 32], &[2; 20]), None);
    }
}
