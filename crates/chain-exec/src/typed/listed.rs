//! Rule version 18's records of the listed contracts (P61 1.24, "Listed
//! contracts on the Ethereum input"), family group 0x0E: a line, the
//! line an address has, and the delivery's place.

use chain_state::keys::family as fam;
use chain_tx::hash::B32;

use super::record;

record! {
    /// `EthLine[line]`: a listed contract's line, its key's fields and its
    /// life: `state` 1 LISTED, 2 LIVE, 3 ENDED, 4 DRAINED; `provenAt` the
    /// head whose proof made it live; `fromBlock` the first Ethereum block
    /// whose events count, `endBlock`, when set, the first that does not;
    /// `endTime` a register's end by time; `doneNumber` and
    /// `doneTimestamp` once drained; `codeChanged` 1 once a proof has shown
    /// other code. Permanent.
    EthLine = fam::ETH_LINE;
    account: [u8; 20] = "account",
    code_hash: B32 = "codeHash",
    role: u8 = "role",
    rank: u8 = "rank",
    share: u8 = "share",
    state: u8 = "state",
    listed_ms: u64 = "listedMs",
    proven_at: u64 = "provenAt",
    from_block: u64 = "fromBlock",
    end_block: u64 = "endBlock",
    end_time: u64 = "endTime",
    done_number: u64 = "doneNumber",
    done_timestamp: u64 = "doneTimestamp",
    code_changed: u8 = "codeChanged",
}

record! {
    /// `EthLineOf[account]`: the line an address has. Permanent: one
    /// address, one line, for the chain's life.
    EthLineOf = fam::ETH_LINE_OF;
    line: u16 = "line",
}

record! {
    /// `EthDeliver`, the singleton: the link the next carried event must
    /// open (`expect`, NO_EVENTS when every event of the committed head is
    /// delivered), the head's events delivered so far, the delivered point
    /// (`doneNumber`, `doneTimestamp`), and `ending`, bit i - 1 for each
    /// line i ENDED and not yet DRAINED; and the committed head's
    /// `eventsRoot`, which its `itemLeaf` reads at completion (1.24's
    /// record).
    EthDeliver = fam::ETH_DELIVER;
    expect: B32 = "expect",
    delivered: u32 = "delivered",
    done_number: u64 = "doneNumber",
    done_timestamp: u64 = "doneTimestamp",
    ending: u32 = "ending",
    root: B32 = "root",
}

#[cfg(test)]
mod tests {
    use super::super::check::check;
    use super::*;

    #[test]
    fn each_is_its_familys() {
        check(EthLine {
            account: [1; 20],
            code_hash: [2; 32],
            role: 4,
            rank: 1,
            share: 1,
            state: 2,
            listed_ms: 3,
            proven_at: 4,
            from_block: 5,
            end_block: 6,
            end_time: 7,
            done_number: 8,
            done_timestamp: 9,
            code_changed: 1,
        });
        check(EthLineOf { line: 32 });
        check(EthDeliver {
            expect: [3; 32],
            delivered: 5,
            done_number: 64,
            done_timestamp: 70,
            ending: 1 << 31,
            root: [4; 32],
        });
    }
}
