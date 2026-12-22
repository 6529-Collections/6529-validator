//! Profile statements (D192): a slot's Statement record.

use chain_state::keys::family as fam;
use chain_tx::hash::B32;

use super::record;

record! {
    /// `Statement[(principalId, statementId)]` (0x0106): one slot's
    /// statement, `statementId` the slot's `DerivedId(principalId, slot,
    /// 0x0106)` (`chain_tx::statements::statement_id`). A stored one has
    /// version 1 or more, so an absent slot reads as version 0.
    Statement = fam::STATEMENT;
    /// Non-zero; 0x8000 to 0xFFFF the wallet-only class.
    statement_type: u16 = "type",
    version: u32 = "version",
    /// The document's commitment, P40 5.2's, docClass 2.
    content_hash: B32 = "contentHash",
    /// Who signed the SET that wrote this version: [`Statement::BY_WALLET`]
    /// or [`Statement::BY_SESSION_KEY`]. Each SET rewrites it.
    set_by: u8 = "setBy",
}

impl Statement {
    /// `setBy` 1: a wallet bound to the identity signed the SET (keyType 1,
    /// no `authRef`).
    pub const BY_WALLET: u8 = 1;
    /// `setBy` 2: a session key signed it (an `authRef` present), the
    /// device the holder gave the key to.
    pub const BY_SESSION_KEY: u8 = 2;
}

#[cfg(test)]
mod tests {
    use super::super::check::check;
    use super::*;

    #[test]
    fn the_struct_matches_its_family() {
        check(Statement { statement_type: 0x8001, version: 3, content_hash: [7; 32], set_by: Statement::BY_WALLET });
        check(Statement {
            statement_type: 0x0001,
            version: 1,
            content_hash: [7; 32],
            set_by: Statement::BY_SESSION_KEY,
        });
    }
}
