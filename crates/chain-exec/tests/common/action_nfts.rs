//! Typed fields shared by isolated transactions and longer block runs.
use super::{b, person, z, Value, B32, L, N, S};
use chain_tx::{nft_ops::*, ops::Op};
pub(super) const ROOT: B32 = [0x35; 32];
pub(super) const MANIFEST: B32 = [0x54; 32];
pub(super) fn work(owner: B32) -> Op {
    let share = || Share { recipient_kind: recipient::ADDRESS, recipient: owner, bps: 10000 };
    Op::WorkCreate(Box::new(WorkCreate {
        creators: vec![person(1)],
        content_root: ROOT,
        manifest_hash: MANIFEST,
        storage_grade: 3,
        mutability: 2,
        has_controller: 1,
        conservation_tier: tier::CONSERVATION_WAIVED,
        rights: Rights { basis: 1, ..Default::default() },
        powers: vec![
            PowerTerm { power: power::MINT, holder: 1, rule: 1 },
            PowerTerm { power: power::ADD_CLASS, holder: 1, rule: 1 },
        ],
        delay_days: 7,
        primary_split: vec![share()],
        resale_split: vec![share()],
        ..Default::default()
    }))
}
pub(super) fn class(id: B32, seeded: bool) -> Op {
    Op::ClassAdd(Box::new(ClassAdd {
        work_id: id,
        role: role::EDITION,
        variation: if seeded { 2 } else { 1 },
        numbering: if seeded { 3 } else { 4 },
        supply_rule: supply::FIXED,
        cap: 10,
        binding: 1,
        sale_handler: sale::NONE,
        gift_rule: gift::FREE,
        ..Default::default()
    }))
}
pub(super) fn mint(id: B32, index: u8, to: B32, n: u64) -> Op {
    Op::NftMint(NftMint {
        work_id: id,
        class_index: index,
        mints: vec![MintEntry { recipient_kind: recipient::ADDRESS, recipient: to, quantity: n }],
        ..Default::default()
    })
}
pub(super) fn terms(id: B32, vault: bool, distributions: bool) -> Value {
    let mut body = class(id, false);
    let Op::ClassAdd(data) = &mut body else { unreachable!() };
    data.numbering = numbering::AT_MINT;
    let mut fields = body.to_value().as_struct().unwrap().to_vec();
    fields.extend([
        z(),
        z(),
        N(0),
        z(),
        L(vec![]),
        N(vault.into()),
        N(0),
        N(0),
        N(0),
        z(),
        N(0),
        N(0),
        z(),
        N(0),
        z(),
        z(),
        N(if distributions { 2 } else { 0 }),
        N(0),
        N(0),
        if distributions { b([0x55; 32]) } else { z() },
        L(vec![]),
        N(0),
        N(0),
    ]);
    S(fields)
}
pub(super) fn pooled(id: B32, vault: bool) -> Value {
    let mut body = terms(id, vault, !vault);
    let S(v) = &mut body else { unreachable!() };
    v[9] = N(numbering::NONE.into());
    body
}
