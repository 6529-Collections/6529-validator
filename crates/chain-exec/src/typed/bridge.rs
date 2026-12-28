//! The records of the outbox (P61 1.25, "Outbox", family group 0x0F) and
//! the bridge (1.26, "Bridge", group 0x16), which open at rule version 18:
//! the catalogue's, field for field. The delivery jobs' records come with
//! "Decision export and delivery jobs" (1.31).

use chain_state::keys::family as fam;
use chain_tx::hash::B32;

use super::record;

record! {
    /// An irrevocable NETWORK authorization. The destination consumes its ID once.
    OutboundAuthorization = fam::OUTBOUND_AUTHORIZATION;
    network_id: B32 = "networkId",
    authority: B32 = "authority",
    proposal_id: B32 = "proposalId",
    policy_hash: B32 = "policyHash",
    action_hash: B32 = "actionHash",
    destination_chain_id: u64 = "destinationChainId",
    receiver: [u8; 20] = "receiver",
    action_type: B32 = "actionType",
    payload_hash: B32 = "payloadHash",
    issued_at_ms: u64 = "issuedAtMs",
    valid_from_ms: u64 = "validFromMs",
    valid_until_ms: u64 = "validUntilMs",
}

record! {
    /// `OutboxEntry[index]`: a pending entry, every field of the
    /// catalogue's (`seq` and `prevExpiresAt` 0 for kinds 3 and 4),
    /// `hookRef` the issuing part's reference, not hashed. Deleted when the
    /// entry ends; its leaf under `outboxRoot` is permanent.
    OutboxEntry = fam::OUTBOX_ENTRY;
    issuer_kind: u8 = "issuerKind",
    issuer: B32 = "issuer",
    policy_hash: B32 = "policyHash",
    line: [u8; 20] = "line",
    seq: u64 = "seq",
    kind: u16 = "kind",
    data_hash: B32 = "dataHash",
    not_before: u64 = "notBefore",
    notice_sec: u32 = "noticeSec",
    expires_at: u64 = "expiresAt",
    origin: B32 = "origin",
    hook_ref: B32 = "hookRef",
    entry_id: B32 = "entryId",
    register_line: u16 = "registerLine",
    prev_expires_at: u64 = "prevExpiresAt",
}

record! {
    /// `OutboxState`, the singleton: the entries ever written.
    OutboxState = fam::OUTBOX_STATE;
    count: u64 = "count",
}

record! {
    /// `OutboxRegister[registerLine]`: the latest deadline of an entry
    /// written to the register. Permanent.
    OutboxRegister = fam::OUTBOX_REGISTER;
    last_deadline: u64 = "lastDeadline",
}

record! {
    /// `BridgeLine[lineId]`: a line, its one contract in rule version 18,
    /// its limits and its eight counters, which only rise.
    BridgeLine = fam::BRIDGE_LINE;
    kind: u8 = "kind",
    status: u8 = "status",
    asset_id: B32 = "assetId",
    remote_token: B32 = "remoteToken",
    contracts: Vec<B32> = "contracts",
    seen: Vec<u64> = "seen",
    register_line: u16 = "registerLine",
    force_index: u8 = "forceIndex",
    faults: u32 = "faults",
    cap: u128 = "cap",
    cap_block: u64 = "capBlock",
    cap_log_index: u32 = "capLogIndex",
    min_amount: u128 = "minAmount",
    next_min: u128 = "nextMin",
    next_min_from_ms: u64 = "nextMinFromMs",
    out: u128 = "out",
    refunded: u128 = "refunded",
    executed: u128 = "executed",
    in_: u128 = "in",
    destroyed: u128 = "destroyed",
    short: u128 = "short",
    skipped: u128 = "skipped",
    lost: u128 = "lost",
    remote_min: u128 = "remoteMin",
    move_register: u16 = "moveRegister",
    move_index: u8 = "moveIndex",
    line_address: B32 = "lineAddress",
    next_index: u8 = "nextIndex",
    force_address: B32 = "forceAddress",
}

impl BridgeLine {
    /// `seen[0]`, the last record of the line's one contract handled.
    pub fn seen0(&self) -> u64 {
        self.seen.first().copied().unwrap_or(0)
    }

    /// Sets `seen[0]`.
    pub fn set_seen0(&mut self, seq: u64) {
        match self.seen.first_mut() {
            Some(s) => *s = seq,
            None => self.seen.push(seq),
        }
    }

    /// One more fault, stopping at 2^32 - 1.
    pub fn fault(&mut self) {
        self.faults = self.faults.saturating_add(1);
    }
}

record! {
    /// `BridgeTransfer[n]`: a transfer in flight, deleted when it ends.
    BridgeTransfer = fam::BRIDGE_TRANSFER;
    line_id: B32 = "lineId",
    holder_kind: u8 = "holderKind",
    holder: B32 = "holder",
    amount: u128 = "amount",
    outbox_index: u64 = "outboxIndex",
    expires_at_sec: u64 = "expiresAtSec",
}

record! {
    /// `BridgeContract[addressWord]`: a contract's line and place in it.
    BridgeContract = fam::BRIDGE_CONTRACT;
    line_id: B32 = "lineId",
    index: u8 = "index",
    closed_register: u16 = "closedRegister",
    open_register: u16 = "openRegister",
    withdrawn: u8 = "withdrawn",
    last_seen: u64 = "lastSeen",
}

record! {
    /// `BridgeState`, the singleton: the lines made, the transfers ever
    /// numbered, and the faults no line stands behind.
    BridgeState = fam::BRIDGE_STATE;
    lines: u32 = "lines",
    transfer_count: u64 = "transferCount",
    faults: u32 = "faults",
}

record! {
    /// `BridgeSkip[(lineId, index, seq)]`: a deposit not credited, and why.
    BridgeSkip = fam::BRIDGE_SKIP;
    reason: u8 = "reason",
}

#[cfg(test)]
mod tests {
    use super::super::check::check;
    use super::*;

    #[test]
    fn each_is_its_familys() {
        check(OutboxEntry {
            issuer_kind: 3,
            issuer: [1; 32],
            policy_hash: [2; 32],
            line: [3; 20],
            seq: 0,
            kind: 3,
            data_hash: [4; 32],
            not_before: 5,
            notice_sec: 0,
            expires_at: 6,
            origin: [7; 32],
            hook_ref: [8; 32],
            entry_id: [9; 32],
            register_line: 2,
            prev_expires_at: 0,
        });
        check(OutboxState { count: 3 });
        check(OutboxRegister { last_deadline: 9 });
        check(BridgeLine {
            kind: 1,
            status: 1,
            asset_id: [1; 32],
            remote_token: [2; 32],
            contracts: vec![[3; 32]],
            seen: vec![4],
            register_line: 2,
            faults: 1,
            cap: 10,
            min_amount: 1,
            out: 5,
            in_: 1,
            line_address: [3; 32],
            next_index: 1,
            force_address: [3; 32],
            ..BridgeLine::default()
        });
        check(BridgeTransfer {
            line_id: [1; 32],
            holder_kind: 2,
            holder: [2; 32],
            amount: 3,
            outbox_index: 4,
            expires_at_sec: 5,
        });
        check(BridgeContract {
            line_id: [1; 32],
            index: 0,
            closed_register: 2,
            open_register: 0,
            withdrawn: 0,
            last_seen: 0,
        });
        check(BridgeState { lines: 1, transfer_count: 2, faults: 3 });
        check(BridgeSkip { reason: 2 });
    }
}
