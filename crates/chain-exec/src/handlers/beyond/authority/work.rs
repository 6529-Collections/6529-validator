//! Declaration effects for WORK_CREATE and checks when its creators open it.
use super::{current_work, put_terms, terms, Party, WorkTerms};
use crate::{
    error::Fail,
    handlers::{
        beyond::{
            court, fund,
            roles::records::{class_life, load, ClassLife},
        },
        network, nft, Cx,
    },
    typed::{self, NftClass, Principal},
};
use chain_state::{
    keys, records,
    state::{StateView, StateWrite},
};
use chain_tx::{
    beyond::authority::{decode_work, PartyIn},
    codes::{self, Reject},
    hash::{uint_word, B32},
    ids,
    nft_ops::numbering,
    schema::Value,
};

impl From<&PartyIn> for Party {
    fn from(p: &PartyIn) -> Self {
        Self {
            kind: p.kind,
            flags: p.flags,
            reference: p.reference,
            class_index: p.class_index,
            serial: p.serial,
            a: p.a,
            b: p.b,
            ms: p.ms,
            min_score: p.min_score,
            ..Self::default()
        }
    }
}

fn check_party(s: &dyn StateView, cx: &Cx<'_>, p: &Party, index: u32) -> Result<(), Fail> {
    let bad = |code| Fail::Rule(Reject::field(code, 20, index));
    let k = match p.kind {
        1 => {
            if p.reference == network::account() {
                return Err(bad(0x3802));
            }
            let pr: Principal = typed::get(s, &keys::principal(&p.reference))?;
            if !matches!(pr.kind, Principal::PERSON | Principal::SHARED)
                || !matches!(pr.status, Principal::ACTIVE | Principal::HELD)
            {
                return Err(bad(codes::TARGET_INACTIVE));
            }
            return Ok(());
        }
        2 => keys::attestor_set(&p.reference),
        3 => keys::decision(&p.reference),
        5 if p.ms > cx.params.max_lock_ms => return Err(bad(0x3478)),
        10 => keys::group_def(&p.reference, p.group_version()),
        _ => return Ok(()),
    };
    if !records::exists(s, &k)? {
        return Err(bad(codes::NOT_FOUND));
    }
    Ok(())
}

pub fn work_create(s: &mut dyn StateWrite, cx: &Cx<'_>, body: &Value) -> Result<(), Fail> {
    let d = decode_work(body, &cx.params.rules)?;
    // This uses the normal paid creation path. All effects, including the
    // creation fee, roll back together if a declared party does not resolve.
    nft::work_create(s, cx, &d.common)?;
    if !d.has_terms() {
        return Ok(());
    }
    let w = ids::object_id(cx.tx_id, 0, ids::kind::WORK);
    cx.meter.add(1_000 * d.parties.len() as u64)?;
    let mut parties = Vec::with_capacity(d.parties.len());
    for (i, p) in d.parties.iter().enumerate() {
        let party = Party::from(p);
        check_party(s, cx, &party, i as u32 + 1)?;
        parties.push(party);
    }
    if d.features & (1 << 5) == 0 && current_work(s, &w)?.conservation_tier != 3 {
        return Err(Fail::field(0x3801, 19));
    }
    if d.party_indices.iter().any(|i| *i != 0) {
        let mut cov = nft::covenant_of(s, &w)?;
        for (power, index) in cov.powers.iter_mut().zip(&d.party_indices) {
            power.reference = uint_word((*index).into());
        }
        typed::put(s, &keys::covenant(&w), &cov)?;
    }
    put_terms(s, &w, &WorkTerms { profile: d.profile, features: d.features, parties })
}

/// Some references cannot be checked before the class, reach or account
/// declarations. Resolve them before admitting the creators' final acceptance.
pub fn check_accept(s: &dyn StateView, cx: &Cx<'_>, w: &B32) -> Result<(), Fail> {
    let t = terms(s, w)?;
    let work = current_work(s, w)?;
    let mut needs_court = nft::covenant_of(s, w)?.powers.iter().any(|p| p.holder == 7);
    for p in t.parties {
        if !matches!(p.kind, 4 | 5 | 6 | 7 | 9) {
            continue;
        }
        cx.meter.add(1_000)?;
        let missing = || Fail::field(0x3802, 1);
        match p.kind {
            4 => needs_court = true,
            7 => {
                if !fund::account_exists(s, w, p.reference[31])? {
                    return Err(missing());
                }
            }
            _ => {
                let c = p.class_index;
                if c == 0 || c > work.class_count || !records::exists(s, &keys::nft_class(w, c))? {
                    return Err(missing());
                }
                if p.kind == 5 {
                    let life = load::<ClassLife>(s, &class_life(w, c))?.ok_or_else(missing)?;
                    if life.life_flags & 2 == 0 || (life.term_ms != 0 && life.grid_ms == 0 && life.term_end_ms == 0) {
                        return Err(missing());
                    }
                } else {
                    let class: NftClass = typed::get(s, &keys::nft_class(w, c))?;
                    if class.numbering == numbering::NONE {
                        return Err(missing());
                    }
                }
            }
        }
    }
    if needs_court {
        cx.meter.add(1_000)?;
        if court::court_of(s, w)? == 0 {
            return Err(Fail::field(0x3840, 1));
        }
    }
    Ok(())
}
