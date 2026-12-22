//! NF6 immutable attestor lists in family 0x1767, isolated from the
//! historical rehearsal family. No class, custody or payment is created.
use super::{get, header, indexed, key, save, Cx};
use crate::{
    error::Fail,
    signer::Signer,
    typed::{self, Principal},
};
use chain_state::{keys, records, state::StateWrite};
use chain_tx::{hash::address_word, ids, nft_rights::attestor::checked_members, schema::Value};

const ATTESTOR_SET: u16 = 0x1767;

pub fn run(s: &mut dyn StateWrite, cx: &Cx<'_>, body: &Value) -> Result<(), Fail> {
    let (threshold, members) = checked_members(body, cx.header, &cx.params.rules)?;
    // Only the principal authenticated directly under MONEY at step 9 can
    // count as maker. A cosigner does not add another approval.
    let maker = match cx.signer {
        Signer::Wallet { address } | Signer::Member { address } if address_word(address) == cx.header.key_id => {
            cx.header.principal
        }
        _ => return Err(Fail::field(0x1004, 0)),
    };
    let id = ids::object_id(cx.tx_id, 0, ATTESTOR_SET);
    let k = key(ATTESTOR_SET, &id);
    if get(s, &k)?.is_some() {
        return Err(Fail::field(0x1003, 0));
    }
    let mut independent = 0u8;
    let mut own = false;
    for (i, member) in members.iter().enumerate() {
        cx.meter.add(chain_tx::work::attestor_member_work(&cx.params.rules))?;
        // Missing records decode as all zeroes. Read the policy's presence
        // only. A HELD member can be listed but cannot approve.
        let principal: Principal = typed::get(s, &keys::principal(member))?;
        let policy = records::exists(s, &keys::account_policy(member))?;
        indexed(
            matches!(principal.kind, Principal::PERSON | Principal::SHARED)
                && matches!(principal.status, Principal::ACTIVE | Principal::HELD),
            0x100f,
            i,
        )?;
        if principal.status == Principal::ACTIVE {
            if principal.kind == Principal::PERSON && !policy {
                independent += 1;
            } else if *member == maker {
                own = true;
            }
        }
    }
    if threshold > independent + u8::from(own) {
        return Err(Fail::field(0x34b9, 1));
    }
    let mut b = header(ATTESTOR_SET);
    b.extend([1, threshold]);
    b.extend(maker);
    b.extend(cx.block.time_ms.to_be_bytes());
    b.extend((members.len() as u32).to_be_bytes());
    for member in members {
        b.extend(member);
    }
    b.extend(0u32.to_be_bytes());
    save(s, &k, Some(b))
}
