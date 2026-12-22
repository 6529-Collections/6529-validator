//! PROVIDER_REGISTER (0x1004), PROVIDER_UPDATE (0x1005) and SERVING_GRANT
//! (0x1009): P61 1.17, the AI row, as 6529 AI's docs/chain-transactions.md
//! at draft A revises it. The wallet of an address account signs each,
//! principal zero. For the first two the provider is that account, its ID
//! the wallet's address word, the header's `keyId`; for SERVING_GRANT it is
//! the body's `account`, whoever signed. Step 6 has checked the bodies
//! (chain-tx `ai_ops`).
//!
//! | Operation | # | Check, in order | On failure |
//! | --- | ---: | --- | --- |
//! | PROVIDER_REGISTER | 1 | no Provider record for the signer's address word | 0x1003, 0 |
//! | PROVIDER_UPDATE | 1 | a Provider record for the signer's address word | 0x1002, 0 |
//! | PROVIDER_UPDATE | 2 | its `version` is `expectedVersion` | 0x1001, field 1 |
//! | PROVIDER_UPDATE | 3 | `pause` 1 only on ACTIVE, 2 only on PAUSED | 0x305C, field 6 |
//! | PROVIDER_UPDATE | 4 | the record changes: `pause` not 0, or a field the body names differs | 0x100C, 0 |
//! | PROVIDER_UPDATE | 5 | `version` below 2^32 - 1 | 0x1008, field 1 |
//! | SERVING_GRANT | 1 | the block's time below `postBefore`, and at most 7 days below it | 0x100E, 0x1006, field 6 |
//! | SERVING_GRANT | 1, the signed form | `anchorEpoch` below the block's epoch | 0x1002, field 7 |
//! | SERVING_GRANT | 1, the signed form | `epochAt(t - maxGrantPostMs)` at most `anchorEpoch` | 0x1006, field 7 |
//! | SERVING_GRANT | 1, the signed form | after 3,700 RU, a `RandaoMix[anchorEpoch]` record | 0x1002, field 7 |
//! | SERVING_GRANT | 1, the signed form | that record's mix `anchorMix` | 0x1001, field 8 |
//! | SERVING_GRANT | 2 | a Provider record for `account` | 0x1002, field 1 |
//! | SERVING_GRANT | 3 | `authVersion` the record's `grantVersion` plus 1 | 0x1001, field 2 |
//! | SERVING_GRANT | 4 | the signed form, under row 9's wallet policies: no AccountPolicy at `account` (rule versions 10-11: the read is made without charge; from rule version 12 it costs 3,700 RU, and nothing when the poster is `account`) | 0x1004, field 1 |
//! | SERVING_GRANT | 4 | the signed form: `signature` recovers to `account` over the rebuilt ChainServingGrant | 0x3043, field 9 |
//! | SERVING_GRANT | 5 | each key, in order, no other provider's | 0x3008, field 3, the item |
//! | SERVING_GRANT | 6 | as many proofs as new keys, keys seated again among them | 0x3008, field 4 |
//! | SERVING_GRANT | 7 | the j-th proof verifies for the j-th new key, under ZIP-215 | 0x3008, field 4, item j |
//! | SERVING_GRANT | 8 | `nextKeyIndex` plus the new keys at most 65,535 | 0x1006, field 3 |
//!
//! **Effects.** PROVIDER_REGISTER: `Provider[w]` = (1, ACTIVE, the body's
//! `offers`, `classes`, `docCid`, `docHash` and `contact`, 0, the block's
//! time, 0, empty), and w's PROVIDER number (kind 11, scope zero):
//! NumberCounter, NumberToId and IdToNumber. PROVIDER_UPDATE: the body's
//! five fields replace the record's, `status` changes as `pause` asks, and
//! `version` rises by 1; `grantVersion`, `registeredAt`, `nextKeyIndex`,
//! `keys` and the number stay. SERVING_GRANT: each new key, in the order
//! of `keys`, takes index `nextKeyIndex`, which then rises by 1, with a
//! ServingKey active from the second hour boundary after the block's time
//! and a ServingKeyOwner naming the index, rewritten for a key seated
//! again; each index of the record's `keys` the grant leaves out gets
//! `retiredAt` the next hour boundary; `keys` becomes the listed keys'
//! indexes, ascending, and `grantVersion` the grant's `authVersion`.
//!
//! **Work** (1.17, 5.4): PROVIDER_REGISTER's and PROVIDER_UPDATE's opWork,
//! added whole when they start (`chain_tx::work::ai`), holds their reads;
//! neither adds anything after. PROVIDER_REGISTER reads Provider,
//! NumberCounter (kind 11) and IdToNumber; PROVIDER_UPDATE reads Provider
//! alone. SERVING_GRANT starts with its own, then adds each cost line at
//! the check it names (`grant`). The state bytes count themselves as the
//! records are written (`meter`).
//!
//! **The anchor.** A signed grant names an ended epoch of the chain and its
//! RANDAO mix. Check 1 takes it only in a block of a later epoch, no more
//! than `maxGrantPostMs` after the anchor's epoch ended, and only while the
//! chain still holds that epoch's mix, the same one: so a signed grant
//! lands at most 7 days after the end of the epoch it names, wherever its
//! `postBefore` falls. The epochs are the chain's clock (`Params::epochs`,
//! 4.5's `epochAt`, 0 before genesis); the record is the registration
//! tree's `RandaoMix[anchorEpoch]`, read by exact key, the one read of that
//! tree a transaction's handler makes.

use chain_state::keys;
use chain_state::records;
use chain_state::state::StateWrite;
use chain_tx::ai_ops::{
    self as ao, pause, status, ProviderRegister, ProviderUpdate, ServingGrant, HOUR_MS, MAX_GRANT_POST_MS,
    MAX_KEY_INDEXES,
};
use chain_tx::codes;
use chain_tx::hash::{address_word, ZERO32};
use chain_tx::work::ai as price;

use super::Cx;
use crate::error::Fail;
use crate::numbers;
use crate::typed::{self, Provider, ServingKey, ServingKeyOwner};

/// PROVIDER_REGISTER (1.17): the signer's record and its PROVIDER number.
pub fn register(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &ProviderRegister) -> Result<(), Fail> {
    let w = cx.header.key_id;
    let k = keys::provider(&w);
    if records::exists(&*s, &k)? {
        return Err(Fail::field(codes::ALREADY_EXISTS, 0));
    }
    let p = Provider {
        version: 1,
        status: status::ACTIVE,
        offers: o.offers,
        classes: o.classes,
        doc_cid: o.doc_cid.clone(),
        doc_hash: o.doc_hash,
        contact: o.contact.clone(),
        grant_version: 0,
        registered_at: cx.block.time_ms,
        next_key_index: 0,
        keys: Vec::new(),
    };
    typed::put(s, &k, &p)?;
    numbers::assign(s, numbers::kind::PROVIDER, &ZERO32, &w, cx.block.height)?;
    Ok(())
}

/// PROVIDER_UPDATE (1.17), checks 1 to 5 in order on the signer's record.
pub fn update(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &ProviderUpdate) -> Result<(), Fail> {
    let k = keys::provider(&cx.header.key_id);
    if !records::exists(&*s, &k)? {
        return Err(Fail::field(codes::NOT_FOUND, 0));
    }
    let mut p = typed::get::<Provider, _>(&*s, &k)?;
    if chain_tx::ai_payments::accounting(&cx.params.rules)
        && super::ai_payments::bond(s, &cx.header.key_id, &cx.params.currency_asset)?.status >= 4
    {
        return Err(Fail::field(0x3013, 0));
    }
    if p.version != o.expected_version {
        return Err(Fail::field(codes::STALE_VERSION, 1));
    }
    let to = match (o.pause, p.status) {
        (pause::KEEP, now) => now,
        (pause::PAUSE, status::ACTIVE) => status::PAUSED,
        (pause::RESUME, status::PAUSED) => status::ACTIVE,
        _ => return Err(Fail::field(codes::STATUS, 6)),
    };
    let same = o.offers == p.offers
        && o.classes == p.classes
        && o.doc_cid == p.doc_cid
        && o.doc_hash == p.doc_hash
        && o.contact == p.contact;
    if o.pause == pause::KEEP && same {
        return Err(Fail::field(codes::NO_CHANGE, 0));
    }
    if p.version == u32::MAX {
        return Err(Fail::field(codes::ARITHMETIC, 1));
    }
    p.version += 1;
    p.status = to;
    p.offers = o.offers;
    p.classes = o.classes;
    p.doc_cid = o.doc_cid.clone();
    p.doc_hash = o.doc_hash;
    p.contact = o.contact.clone();
    typed::put(s, &k, &p)?;
    Ok(())
}

/// SERVING_GRANT (1.17), checks 1 to 8 in order on `account`'s record,
/// metered as it goes: 6,000 a listed key at the start, the anchor's read
/// in the signed form at check 1, in the signed form at check 4 the policy
/// read where it is priced (from rule version 12, unless the poster is
/// `account`) and then the recovery, a ServingKeyOwner read before each
/// key's check 5, an Ed25519 price before each proof's check 7, and a
/// ServingKey read for each key it retires.
pub fn grant(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &ServingGrant) -> Result<(), Fail> {
    let listed = o.keys();
    cx.meter.add(price::GRANT_PER_KEY * listed.len() as u64)?;
    // Check 1: the block's time below postBefore, so the subtraction never
    // wraps, then the 7 days.
    let t = cx.block.time_ms;
    if o.post_before() <= t {
        return Err(Fail::field(codes::EXPIRED_AT_EXECUTION, 6));
    }
    if o.post_before() - t > MAX_GRANT_POST_MS {
        return Err(Fail::field(codes::LIMIT, 6));
    }
    // Check 1's anchor, the signed form's, in order: an epoch that has
    // ended, and not more than maxGrantPostMs before the block, both before
    // any read; then the epoch's RandaoMix record, priced as a present
    // read, and its mix.
    if let ServingGrant::Post(b) = o {
        let clock = &cx.params.epochs;
        if b.anchor_epoch >= clock.epoch_at(t) {
            return Err(Fail::field(codes::NOT_FOUND, ao::GRANT_ANCHOR_EPOCH_FIELD));
        }
        if clock.epoch_at(t.saturating_sub(MAX_GRANT_POST_MS)) > b.anchor_epoch {
            return Err(Fail::field(codes::LIMIT, ao::GRANT_ANCHOR_EPOCH_FIELD));
        }
        cx.meter.add(price::GRANT_ANCHOR_READ)?;
        let mix = chain_state::randao::mix_of(&*s, b.anchor_epoch)?;
        if mix.is_none() {
            return Err(Fail::field(codes::NOT_FOUND, ao::GRANT_ANCHOR_EPOCH_FIELD));
        }
        if mix != Some(b.anchor_mix) {
            return Err(Fail::field(codes::STALE_VERSION, ao::GRANT_ANCHOR_MIX_FIELD));
        }
    }
    // Check 2.
    let account = o.account();
    let pid = address_word(account);
    let pk = keys::provider(&pid);
    if !records::exists(&*s, &pk)? {
        return Err(Fail::field(codes::NOT_FOUND, 1));
    }
    let mut p = typed::get::<Provider, _>(&*s, &pk)?;
    if chain_tx::ai_payments::accounting(&cx.params.rules)
        && super::ai_payments::bond(s, &pid, &cx.params.currency_asset)?.status >= 4
    {
        return Err(Fail::field(0x3013, 0));
    }
    // Check 3: exactly one above the record's, so a grant that lands ends
    // every other grant signed for its version. Step 6 holds authVersion
    // to at least 1.
    if o.auth_version().checked_sub(1) != Some(p.grant_version) {
        return Err(Fail::field(codes::STALE_VERSION, 2));
    }
    // Check 4, the signed form. Its first test, under row 9's wallet
    // policies (`ai::signed_grant_reads_policy`): `account` holds no wallet
    // policy, else 0x1004 naming field 1, so a key the policy dropped can't
    // keep setting the wallet's serving keys: rule version 12's test, which
    // rule versions 10 and 11 run too. 1.17, rule versions 10-11: the read
    // is made without charge. From rule version 12, where the row is opened
    // to 1.32's co-signers and 1.29's passkeys
    // (`ai::signed_grant_prices_policy_read`), it costs 3,700 RU first, and
    // nothing when the poster is `account`, whose record step 8 has read. Then the wallet's signature over the
    // ChainServingGrant the chain rebuilds on its own network.
    if let ServingGrant::Post(b) = o {
        if chain_tx::ai::signed_grant_reads_policy(&cx.params.rules) {
            if chain_tx::ai::signed_grant_prices_policy_read(&cx.params.rules) && cx.header.key_id != pid {
                cx.meter.add(price::GRANT_POLICY_READ)?;
            }
            if crate::wallet::record_bytes(&*s, account)?.is_some() {
                return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 1));
            }
        }
        cx.meter.add(price::GRANT_RECOVERY)?;
        // The one way to sign (rule version 18, whatever the gate): the
        // signature is the wallet's key's, so a wallet that signs by
        // approval fails it, its read inside the recovery's price.
        if crate::approvals::key_refused(&*s, &cx.params.rules, account)? {
            return Err(Fail::field(codes::BAD_PATH_OR_SIG, ao::GRANT_SIGNATURE_FIELD));
        }
        let sig: Option<&[u8; 65]> = b.signature.as_slice().try_into().ok();
        let signer = ao::grant_digest(&cx.params.rules.network_id, b)
            .zip(sig)
            .and_then(|(d, sig)| chain_tx::sig::recover_secp256k1(&d, sig).ok());
        if signer.as_ref() != Some(account) {
            return Err(Fail::field(codes::BAD_PATH_OR_SIG, ao::GRANT_SIGNATURE_FIELD));
        }
    }
    // Check 5: each key no other provider's. A key with no owner record,
    // or one of this provider's retired keys, is new; one of its kept keys
    // keeps its index.
    let mut kept = Vec::with_capacity(listed.len());
    let mut new = Vec::new();
    for (i, k) in listed.iter().enumerate() {
        cx.meter.add(price::GRANT_OWNER_READ)?;
        if cx.params.rules.runs(0x1035, 1) && super::ai_audit::verify_key_taken(s, k, &cx.params.currency_asset)? {
            return Err(Fail::Rule(field_item(0x3008, 3, i)));
        }
        let ok = keys::serving_key_owner(k);
        let owner = if records::exists(&*s, &ok)? { Some(typed::get::<ServingKeyOwner, _>(&*s, &ok)?) } else { None };
        match owner {
            Some(w) if w.provider != pid => return Err(Fail::Rule(field_item(codes::SERVING_KEY, 3, i))),
            Some(w) if p.keys.contains(&w.key_index) => kept.push(Some(w.key_index)),
            _ => {
                kept.push(None);
                new.push(*k);
            }
        }
    }
    // Check 6: one proof for each new key.
    let proofs = o.key_proofs();
    if proofs.len() != new.len() {
        return Err(Fail::field(codes::SERVING_KEY, 4));
    }
    // Check 7: the j-th proof by the j-th new key, over its digest on this
    // network, under ZIP-215.
    for (j, (k, proof)) in new.iter().zip(proofs).enumerate() {
        cx.meter.add(price::GRANT_PROOF)?;
        let digest = ao::pop_digest(&cx.params.rules.network_id, k, account);
        let sig: Option<&[u8; 64]> = proof.as_slice().try_into().ok();
        if sig.is_none_or(|sig| chain_tx::sig::verify_ed25519(k, &digest, sig).is_err()) {
            return Err(Fail::Rule(field_item(codes::SERVING_KEY, 4, j)));
        }
    }
    // Check 8: an index for each new key, never reused.
    if u32::from(p.next_key_index) + new.len() as u32 > MAX_KEY_INDEXES {
        return Err(Fail::field(codes::LIMIT, 3));
    }
    // The effects. A new key takes the next index from the second hour
    // boundary; its owner record names it, rewritten for a key seated
    // again, whose old index keeps its retiredAt.
    let hour = t / HOUR_MS;
    let mut indexes = Vec::with_capacity(listed.len());
    for (k, slot) in listed.iter().zip(kept) {
        if let Some(i) = slot {
            indexes.push(i);
            continue;
        }
        let i = p.next_key_index;
        p.next_key_index += 1;
        let key = ServingKey { public_key: *k, active_from: (hour + 2) * HOUR_MS, retired_at: 0 };
        typed::put(s, &keys::serving_key(&pid, i), &key)?;
        typed::put(s, &keys::serving_key_owner(k), &ServingKeyOwner { provider: pid, key_index: i })?;
        indexes.push(i);
    }
    // Each index the grant leaves out stops at the next hour boundary.
    for &i in p.keys.iter().filter(|i| !indexes.contains(i)) {
        cx.meter.add(price::GRANT_RETIRE_READ)?;
        let sk = keys::serving_key(&pid, i);
        let mut key = typed::get_present::<ServingKey, _>(&*s, &sk, "a listed key's ServingKey record")?;
        key.retired_at = (hour + 1) * HOUR_MS;
        typed::put(s, &sk, &key)?;
    }
    indexes.sort_unstable();
    p.keys = indexes;
    p.grant_version = o.auth_version();
    typed::put(s, &pk, &p)?;
    Ok(())
}

/// A failure naming body field `field` and list item `i`, 0-based here.
fn field_item(code: u16, field: u32, i: usize) -> chain_tx::codes::Reject {
    chain_tx::codes::Reject::field(code, field, i as u32 + 1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handlers::testkit::cx;
    use crate::params::{Block, Params};
    use crate::signer::Signer;
    use chain_state::state::StateView;
    use chain_state::{Overlay, State};
    use chain_tx::codes::Reject;
    use chain_tx::header::TxHeader;
    use chain_tx::rules::Rules;

    const ONION: [u8; 39] = {
        let mut c = [7u8; 39];
        c[0] = 0xbd;
        c[1] = 0x03;
        c[36] = 3;
        c
    };

    fn wallet() -> chain_tx::hash::B32 {
        chain_tx::hash::address_word(&[0x42; 20])
    }

    /// `f` in a block at `time_ms` under the row's rule set, on its own
    /// clock from time 0 (`Params::lone`).
    fn go<F>(s: &mut dyn StateWrite, time_ms: u64, f: F) -> Result<(), Fail>
    where
        F: FnOnce(&mut dyn StateWrite, &Cx<'_>) -> Result<(), Fail>,
    {
        go_under(&Params::lone(Rules::ai_preview([0; 32])), s, time_ms, f)
    }

    fn go_under<F>(p: &Params, s: &mut dyn StateWrite, time_ms: u64, f: F) -> Result<(), Fail>
    where
        F: FnOnce(&mut dyn StateWrite, &Cx<'_>) -> Result<(), Fail>,
    {
        let header = TxHeader { key_type: 1, key_id: wallet(), fee_mode: 3, ..TxHeader::default() };
        let signer = Signer::PreIdentity { address: [0x42; 20] };
        let block = Block { height: 1_031, time_ms };
        let c = Cx { block: &block, ..cx(&header, &signer, p) };
        f(s, &c)
    }

    fn body() -> ProviderRegister {
        ProviderRegister { offers: 2, classes: 0, doc_cid: vec![], doc_hash: [0; 32], contact: vec![ONION.to_vec()] }
    }

    fn update_of(r: &ProviderRegister, expected_version: u32, pause: u8) -> ProviderUpdate {
        ProviderUpdate {
            expected_version,
            offers: r.offers,
            classes: r.classes,
            doc_cid: r.doc_cid.clone(),
            doc_hash: r.doc_hash,
            pause,
            contact: r.contact.clone(),
        }
    }

    fn provider<V: StateView + ?Sized>(s: &V) -> Provider {
        typed::get::<Provider, _>(s, &keys::provider(&wallet())).unwrap()
    }

    #[test]
    fn register_writes_the_record_and_the_number() {
        let mut s = State::new();
        let b = body();
        go(&mut s, 1_797_330_930_000, |s, cx| register(s, cx, &b)).unwrap();
        let p = provider(&s);
        assert_eq!((p.version, p.status, p.offers, p.registered_at), (1, status::ACTIVE, 2, 1_797_330_930_000));
        assert_eq!((p.grant_version, p.next_key_index, p.keys.len()), (0, 0, 0));
        assert_eq!(p.contact, b.contact);
        let kind = numbers::kind::PROVIDER;
        assert_eq!(numbers::number_of(&s, kind, &ZERO32, &wallet()).unwrap(), Some(1));
        assert_eq!(numbers::next(&s, kind, &ZERO32).unwrap(), 2);
        assert_eq!(numbers::id_of(&s, kind, &ZERO32, 1).unwrap(), wallet());
        // A second registration fails, and writes nothing.
        let mut o = Overlay::new(&s);
        assert_eq!(
            go(&mut o, 1_797_330_990_000, |s, cx| register(s, cx, &b)),
            Err(Fail::Rule(Reject::new(codes::ALREADY_EXISTS)))
        );
        assert!(o.into_diff().is_empty());
    }

    #[test]
    fn updates_checks_in_order() {
        let mut s = State::new();
        let b = body();
        go(&mut s, 1_000, |s, cx| register(s, cx, &b)).unwrap();
        let run = |s: &State, u: &ProviderUpdate| {
            let mut o = Overlay::new(s);
            let r = go(&mut o, 2_000, |s, cx| update(s, cx, u));
            (r, o.into_diff().is_empty())
        };
        let fail = |code, field| (Err(Fail::field(code, field)), true);
        // 1: no record.
        assert_eq!(run(&State::new(), &update_of(&b, 1, 1)), fail(codes::NOT_FOUND, 0));
        // 2: a stale version, above or below.
        assert_eq!(run(&s, &update_of(&b, 2, 1)), fail(codes::STALE_VERSION, 1));
        // 3: resume while ACTIVE.
        assert_eq!(run(&s, &update_of(&b, 1, pause::RESUME)), fail(codes::STATUS, 6));
        // 4: nothing changes.
        assert_eq!(run(&s, &update_of(&b, 1, pause::KEEP)), fail(codes::NO_CHANGE, 0));
        // A pause, then a pause while PAUSED, then a resume that changes a
        // contact too.
        go(&mut s, 2_000, |s, cx| update(s, cx, &update_of(&b, 1, pause::PAUSE))).unwrap();
        let p = provider(&s);
        assert_eq!((p.version, p.status, p.registered_at), (2, status::PAUSED, 1_000));
        assert_eq!(run(&s, &update_of(&b, 2, pause::PAUSE)), fail(codes::STATUS, 6));
        let mut moved = update_of(&b, 2, pause::RESUME);
        moved.contact.push(vec![4, 192, 0, 2, 10, 6, 0x11, 0xb1]);
        go(&mut s, 3_000, |s, cx| update(s, cx, &moved)).unwrap();
        let p = provider(&s);
        assert_eq!((p.version, p.status, p.contact.len()), (3, status::ACTIVE, 2));
        // A field alone is a change.
        let mut doc = update_of(&b, 3, pause::KEEP);
        doc.contact = moved.contact.clone();
        doc.offers = 3;
        doc.classes = 1;
        assert_eq!(run(&s, &doc), (Ok(()), false));
        // 5: the version at 2^32 - 1.
        let mut top = provider(&s);
        top.version = u32::MAX;
        typed::put(&mut s, &keys::provider(&wallet()), &top).unwrap();
        let mut last = update_of(&b, u32::MAX, pause::PAUSE);
        last.contact = moved.contact.clone();
        assert_eq!(run(&s, &last), fail(codes::ARITHMETIC, 1));
    }

    /// A serving key of the tests' pool.
    fn key(k: u8) -> chain_tx::testing::SessionKey {
        chain_tx::testing::SessionKey::from_seed(&[0x5e, k])
    }

    /// An own-form grant for `wallet()`'s record of the pool's keys `ks`,
    /// with a proof by each key of `by`, for the key in the same place of
    /// `ks`, on the tests' network.
    fn own_grant(auth_version: u64, ks: &[u8], by: &[u8], post_before: u64) -> ServingGrant {
        let account = [0x42; 20];
        let proof = |(k, by): (&u8, &u8)| {
            let pk = key(*k).public_key();
            key(*by).sign(&ao::pop_digest(&[0; 32], &pk, &account)).to_vec()
        };
        ServingGrant::Own(ao::ServingGrantOwn {
            account,
            auth_version,
            keys: ks.iter().map(|k| key(*k).public_key()).collect(),
            key_proofs: ks.iter().zip(by).map(proof).collect(),
            key_count: ks.len() as u8,
            post_before,
            post_before_seconds: ao::secs(post_before),
        })
    }

    /// SERVING_GRANT's checks 1 to 8 in order, each writing nothing, then a
    /// grant that seats two keys and one that leaves the first out.
    #[test]
    fn grants_checks_in_order() {
        let mut s = State::new();
        let t = 10 * HOUR_MS + 1;
        go(&mut s, t, |s, cx| register(s, cx, &body())).unwrap();
        let run = |s: &State, g: &ServingGrant| {
            let mut o = Overlay::new(s);
            let r = go(&mut o, t, |s, cx| grant(s, cx, g));
            (r, o.into_diff().is_empty())
        };
        let fail = |code, field, item| (Err(Fail::Rule(Reject::field(code, field, item))), true);
        let open = t + HOUR_MS;
        // 1: postBefore at the block's time, then more than 7 days past it.
        assert_eq!(run(&s, &own_grant(1, &[1], &[1], t)), fail(codes::EXPIRED_AT_EXECUTION, 6, 0));
        let far = t + MAX_GRANT_POST_MS + 1;
        assert_eq!(run(&s, &own_grant(1, &[1], &[1], far)), fail(codes::LIMIT, 6, 0));
        // 2: no record for the account.
        let mut stranger = own_grant(1, &[1], &[1], open);
        if let ServingGrant::Own(b) = &mut stranger {
            b.account = [0x43; 20];
        }
        assert_eq!(run(&s, &stranger), fail(codes::NOT_FOUND, 1, 0));
        // 3: a version ahead of the record's next.
        assert_eq!(run(&s, &own_grant(2, &[1], &[1], open)), fail(codes::STALE_VERSION, 2, 0));
        // 1, the signed form's anchor, in order: an epoch not yet ended; one
        // ended more than 7 days before the block; one whose RandaoMix
        // record the chain doesn't hold; one whose mix differs.
        let now = Params::lone(Rules::ai_preview([0; 32])).epochs.epoch_at(t);
        assert!(now > 1);
        let signed = |anchor_epoch: u64, anchor_mix: chain_tx::hash::B32, post_before: u64| {
            ServingGrant::Post(ao::ServingGrantPost {
                account: [0x42; 20],
                auth_version: 1,
                post_before,
                anchor_epoch,
                anchor_mix,
                signature: vec![0; 65],
                ..Default::default()
            })
        };
        assert_eq!(run(&s, &signed(now, [9; 32], open)), fail(codes::NOT_FOUND, 7, 0));
        let week_on = t + MAX_GRANT_POST_MS + 2 * HOUR_MS;
        let mut o = Overlay::new(&s);
        let late = go(&mut o, week_on, |s, cx| grant(s, cx, &signed(1, [9; 32], week_on + HOUR_MS)));
        assert_eq!((late, o.into_diff().is_empty()), fail(codes::LIMIT, 7, 0));
        assert_eq!(run(&s, &signed(now - 1, [9; 32], open)), fail(codes::NOT_FOUND, 7, 0));
        typed::put(&mut s, &keys::randao_mix(now - 1), &crate::typed::RandaoMix { mix: [9; 32] }).unwrap();
        assert_eq!(run(&s, &signed(now - 1, [8; 32], open)), fail(codes::STALE_VERSION, 8, 0));
        // `Params::new` has no clock, so every time is epoch 0: the held
        // anchor reads as not yet ended, refused rather than numbered from
        // time 0.
        let mut o = Overlay::new(&s);
        let none = Params::new(Rules::ai_preview([0; 32]));
        let r = go_under(&none, &mut o, t, |s, cx| grant(s, cx, &signed(now - 1, [9; 32], open)));
        assert_eq!((r, o.into_diff().is_empty()), fail(codes::NOT_FOUND, 7, 0));
        // 4: the signed form, its anchor held, with a signature that
        // recovers no address.
        assert_eq!(run(&s, &signed(now - 1, [9; 32], open)), fail(codes::BAD_PATH_OR_SIG, 9, 0));
        // 5: another provider's key, the second listed.
        let other = ServingKeyOwner { provider: [7; 32], key_index: 0 };
        typed::put(&mut s, &keys::serving_key_owner(&key(9).public_key()), &other).unwrap();
        assert_eq!(run(&s, &own_grant(1, &[1, 9], &[1, 9], open)), fail(codes::SERVING_KEY, 3, 2));
        // 6: a new key without its proof.
        assert_eq!(run(&s, &own_grant(1, &[1, 2], &[1], open)), fail(codes::SERVING_KEY, 4, 0));
        // 7: the second proof made by another key.
        assert_eq!(run(&s, &own_grant(1, &[1, 2], &[1, 3], open)), fail(codes::SERVING_KEY, 4, 2));
        // 8: no key index left.
        let mut full = s.copy_full();
        let mut p = provider(&s);
        p.next_key_index = 65_535;
        typed::put(&mut full, &keys::provider(&wallet()), &p).unwrap();
        assert_eq!(run(&full, &own_grant(1, &[1], &[1], open)), fail(codes::LIMIT, 3, 0));
        // Two keys seated from the second hour boundary; then the first left
        // out, which stops at the next.
        go(&mut s, t, |s, cx| grant(s, cx, &own_grant(1, &[1, 2], &[1, 2], open))).unwrap();
        let p = provider(&s);
        assert_eq!((p.grant_version, p.next_key_index, p.keys), (1, 2, vec![0, 1]));
        let first = |s: &State| typed::get::<ServingKey, _>(s, &keys::serving_key(&wallet(), 0)).unwrap();
        assert_eq!((first(&s).active_from, first(&s).retired_at), (12 * HOUR_MS, 0));
        go(&mut s, t, |s, cx| grant(s, cx, &own_grant(2, &[2], &[], open))).unwrap();
        assert_eq!((first(&s).retired_at, provider(&s).keys), (11 * HOUR_MS, vec![1]));
        let owner = typed::get::<ServingKeyOwner, _>(&s, &keys::serving_key_owner(&key(2).public_key())).unwrap();
        assert_eq!((owner.provider, owner.key_index), (wallet(), 1));
    }
}
