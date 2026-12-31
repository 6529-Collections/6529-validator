//! NFT bridge settings and their lifetime across schedule entries (NF6.5, NF6.13).
use super::{Param, ETH_LINES};
use crate::eth_lines::{EthLineParam, EthLineRole};
use crate::rules::{Rules, DAY_MS};

/// nftBridge.<i> is key 0x105F + i, with i from 1 to 3.
pub const NFT_BRIDGE_BASE: u16 = 0x105F;
pub const MAX_NFT_BRIDGES: u16 = 0x1063;
pub const NFT_WINDOW_SEC: u16 = 0x1064;
pub const NFT_RETURN_WAIT_MS: u16 = 0x1065;
pub const KEYS_NFT_BRIDGES: [u16; 6] = [0x1060, 0x1061, 0x1062, MAX_NFT_BRIDGES, NFT_WINDOW_SEC, NFT_RETURN_WAIT_MS];

/// The layout holds three bridges. At the lines' full shares, the
/// Ethereum item has room for one pair of mirrors (NF6.5).
const LAUNCH_LIMIT: u8 = 1;

pub(super) fn index(key: u16) -> Option<usize> {
    (NFT_BRIDGE_BASE + 1..MAX_NFT_BRIDGES).contains(&key).then(|| usize::from(key - NFT_BRIDGE_BASE - 1))
}

/// The opening lists no contracts or operators.
pub fn nft_bridge_entry() -> Vec<Param> {
    let mut entry: Vec<_> = KEYS_NFT_BRIDGES[..3].iter().map(|&k| (k, vec![0; NftBridgeParam::LEN])).collect();
    entry.push((MAX_NFT_BRIDGES, vec![LAUNCH_LIMIT]));
    entry.push((NFT_WINDOW_SEC, 604_800u64.to_be_bytes().to_vec()));
    entry.push((NFT_RETURN_WAIT_MS, (30 * DAY_MS).to_be_bytes().to_vec()));
    entry
}

/// The two line numbers stay with this bridge even after it closes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct NftBridgeParam {
    pub mirror721_line: u16,
    pub mirror1155_line: u16,
    pub closing: u8,
}

impl NftBridgeParam {
    pub const LEN: usize = 5;

    /// Two big-endian line numbers followed by one byte.
    pub fn encode(&self) -> [u8; Self::LEN] {
        let [a, b] = self.mirror721_line.to_be_bytes();
        let [c, d] = self.mirror1155_line.to_be_bytes();
        [a, b, c, d, self.closing]
    }

    /// Five zero bytes mean unset. The schedule checks both lines and
    /// the flag after it has read all the keys in this entry.
    pub fn decode(raw: [u8; Self::LEN]) -> Option<Self> {
        let [a, b, c, d, closing] = raw;
        (raw != [0; Self::LEN]).then_some(Self {
            mirror721_line: u16::from_be_bytes([a, b]),
            mirror1155_line: u16::from_be_bytes([c, d]),
            closing,
        })
    }

    fn lines(self) -> [u16; 2] {
        [self.mirror721_line, self.mirror1155_line]
    }
}

impl Rules {
    /// Only the registered first-chain action profile reads the mirror settings.
    pub fn nft_bridge_settings(&self) -> bool {
        self.network_id == crate::ids::NETWORK_ID_CHAIN_1
            && self.holds_key(MAX_NFT_BRIDGES)
            && crate::actions::active(self)
    }

    /// Each mirror can serve one slot of one bridge. A line number is
    /// one-based and may be any uint16 on the wire.
    fn distinct_mirrors(&self) -> bool {
        let mut named = [false; ETH_LINES as usize];
        for number in self.nft_bridges.iter().flatten().flat_map(|b| b.lines()) {
            let Some(i) = number.checked_sub(1).map(usize::from) else { return false };
            let Some(line) = self.eth_line_params.get(i) else { return false };
            if line.role != EthLineRole::NFT_MIRROR || named[i] {
                return false;
            }
            named[i] = true;
        }
        true
    }

    pub(crate) fn nft_bridge_faults(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        let limit = usize::from(self.max_nft_bridges);
        if !(1..=self.nft_bridges.len()).contains(&limit) {
            out.push("maxNftBridges from 1 to 3");
        } else if self.max_nft_bridges > LAUNCH_LIMIT {
            out.push("one NFT bridge fits at the mirrors' full shares (NF6.5)");
        }
        // A listed line consumes room even before an entry pairs it.
        let mirrors = self.eth_line_params.iter().filter(|l| l.role == EthLineRole::NFT_MIRROR).count();
        if mirrors > 2 * usize::from(LAUNCH_LIMIT) {
            out.push("at most two NFT mirror lines fit at their full shares (NF6.5)");
        }
        if self.nft_bridges.iter().flatten().count() > limit {
            out.push("at most maxNftBridges NFT bridges may be set");
        }
        if self.nft_bridges.iter().flatten().any(|b| b.closing > 1) {
            out.push("nftBridge closing must be 0 or 1");
        }
        if !self.distinct_mirrors() {
            out.push("each NFT bridge names two distinct lines of role 8 used by no other bridge");
        }
        // NF6.13 uses the whole lifetime from N3.2. The latest start
        // and the notice can each add one notice period before the window.
        let life = 2 * u64::from(self.outbox_notice_max_sec) + u64::from(self.outbox_window_max_sec);
        if !(u64::from(self.outbox_window_min_sec)..=life).contains(&self.nft_window_sec) {
            out.push("outboxWindowMinSec <= nftWindowSec <= outboxLifeMaxSec");
        }
        if !(DAY_MS..=365 * DAY_MS).contains(&self.nft_return_wait_ms) {
            out.push("nftReturnWaitMs from 1 to 365 days");
        }
        out
    }

    /// A bridge must already be closing when either mirror gets an end
    /// block. Read the previous entry, even if this one also sets closing.
    pub fn nft_bridge_changes(
        &self,
        before: &[Option<NftBridgeParam>; 3],
        previous_lines: Option<&[EthLineParam; ETH_LINES as usize]>,
    ) -> Vec<&'static str> {
        let mut out = Vec::new();
        // NF6.10 preserves custody across a change of currency. The new
        // period may close existing mirrors and return outstanding copies,
        // but it cannot choose a new line or pair.
        let carry = !self.nft_bridge_settings() && crate::r19_bridge::registered_mirrors(self);
        for (old, now) in before.iter().zip(&self.nft_bridges) {
            if carry && old.is_none() && now.is_some() {
                out.push("the currency switch cannot add an NFT bridge");
                break;
            }
            if let Some(old) = old {
                if now.is_none_or(|b| old.lines() != b.lines() || old.closing > b.closing) {
                    out.push("a set NFT bridge keeps its lines and cannot reopen");
                    break;
                }
            }
        }
        for (i, line) in self.eth_line_params.iter().enumerate() {
            if carry
                && line.role == EthLineRole::NFT_MIRROR
                && previous_lines.is_none_or(|p| p[i].role != EthLineRole::NFT_MIRROR)
            {
                out.push("the currency switch cannot add an NFT mirror");
                break;
            }
            if line.role != EthLineRole::NFT_MIRROR
                || line.last_block == 0
                || previous_lines.is_some_and(|p| p[i].last_block == line.last_block)
            {
                continue;
            }
            let closing =
                before.iter().flatten().any(|b| b.closing == 1 && b.lines().iter().any(|&n| usize::from(n) == i + 1));
            if !closing {
                out.push("a mirror may get a lastBlock only after its NFT bridge starts closing");
                break;
            }
        }
        out
    }
}

#[cfg(test)]
mod tests;
