//! One public service reference per candidate in ballot order. Keep it
//! outside the historical receipt so the original record encoding and all
//! completed decisions remain unchanged.
use super::*;
use crate::handlers::champion_lifecycle::service::{self, Pair};

fn key(digest: &B32) -> Vec<u8> {
    KeyBuilder::new(ACTS).u8(3).b32(digest).build()
}

pub(super) enum Evidence<'a> {
    Verdicts(&'a [lifecycle::Proof]),
    #[cfg(test)]
    Fixture,
}

pub(super) fn check(s: &dyn StateWrite, cx: &Cx<'_>, a: &Action, evidence: Evidence<'_>) -> Result<Vec<Pair>, Fail> {
    let r = &a.request;
    if read(s, &key(&r.digest))?.is_some() || !(1..=8).contains(&a.payments.len()) {
        return Err(invariant());
    }
    match evidence {
        Evidence::Verdicts(proofs) => {
            require(a.payments.len() == proofs.len(), 0x3112)?;
            a.payments
                .iter()
                .zip(proofs)
                .map(|(payment, proof)| {
                    let act = payment::body(r, payment);
                    service::review(s, cx, &r.champion, r.version, &act, proof)
                })
                .collect()
        }
        #[cfg(test)]
        Evidence::Fixture => {
            let env = Env { block: *cx.block, params: cx.params, tdh: cx.tdh, entry_ordinal: cx.entry_ordinal };
            a.payments
                .iter()
                .map(|payment| service::fixture(s, &env, &r.champion, &payment::body(r, payment)))
                .collect()
        }
    }
}

#[cfg(test)]
pub(super) fn save(s: &mut dyn StateWrite, digest: &B32, pairs: &[Pair]) -> Result<(), Fail> {
    if !(1..=8).contains(&pairs.len()) {
        return Err(invariant());
    }
    let mut data = Vec::with_capacity(pairs.len() * Pair::WIDTH);
    for pair in pairs {
        pair.append(&mut data);
    }
    write(s, &key(digest), &data)
}

#[cfg(test)]
pub(super) fn load(s: &dyn StateWrite, a: &Action) -> Result<Vec<Pair>, Fail> {
    let data = read(s, &key(&a.request.digest))?.ok_or_else(invariant)?;
    let n = a.payments.len();
    if !(1..=8).contains(&n) || data.len() != n * Pair::WIDTH {
        return Err(invariant());
    }
    data.chunks_exact(Pair::WIDTH).map(Pair::parse).collect()
}

#[cfg(test)]
pub(super) fn clear(s: &mut dyn StateWrite, digest: &B32) -> Result<(), Fail> {
    remove(s, &key(digest))
}
