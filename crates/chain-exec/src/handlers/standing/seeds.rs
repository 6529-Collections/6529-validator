//! ST.7 uses the parent's mix before the block reveal. This rule has no
//! randomness service, so no requests are pending between blocks.
use super::*;

fn cursor_key() -> Vec<u8> {
    chain_state::keys::st_seed_cursor()
}
fn group_key(g: u32) -> Vec<u8> {
    chain_state::keys::st_day_seeds(g)
}

struct Group {
    resume: u32,
    slots: [B32; 32],
    present: u32,
}
impl Group {
    fn load(s: &dyn StateView, g: u32) -> Exec<Self> {
        let Some(b) = read(s, &group_key(g))? else { return Ok(Self { resume: 0, slots: [ZERO32; 32], present: 0 }) };
        let mut r = Cursor(&b);
        if r.u32()? != 32 {
            return Err(CORRUPT);
        }
        let mut slots = [ZERO32; 32];
        let mut present = 0u32;
        for (i, slot) in slots.iter_mut().enumerate() {
            *slot = r.next()?;
            if *slot != ZERO32 {
                present |= 1 << i;
            }
        }
        let resume = r.u32()?;
        r.end()?;
        Ok(Self { resume, slots, present })
    }
    fn save(&self, s: &mut dyn StateWrite, g: u32) -> Exec<()> {
        put(
            s,
            &group_key(g),
            &[&32u32.to_be_bytes()[..], self.slots.as_flattened(), &self.resume.to_be_bytes()].concat(),
        )
    }
}
fn present(s: &dyn StateView, d: u32) -> Exec<Group> {
    let g = Group::load(s, d / 32)?;
    if g.present & (1 << (d % 32)) == 0 {
        return Err(CORRUPT);
    }
    Ok(g)
}
pub(super) fn seed(s: &dyn StateView, d: u32) -> Exec<B32> {
    Ok(present(s, d)?.slots[(d % 32) as usize])
}
pub(super) fn resume(s: &dyn StateView, d: u32) -> Exec<u32> {
    Ok(present(s, d)?.resume)
}

/// Called once in the block, after switch deletion and before settle.
/// A missing cursor starts at activation. A missing RANDAO record is invalid.
pub fn seed_apply(s: &mut dyn StateWrite, env: &Env<'_>) -> Exec<u64> {
    let day = env.block.cycle_day().ok_or(CORRUPT)?;
    let height = env.block.height;
    let mut resume = 0;
    let mut first = day;
    let mut prior = None;
    if let Some(b) = read(s, &cursor_key())? {
        let mut r = Cursor(&b);
        let last = r.u32()?;
        if r.next::<52>()? != [0; 52] {
            return Err(CORRUPT);
        }
        let at = r.u64()?;
        resume = r.u32()?;
        r.end()?;
        if day < last || height < at || resume > last {
            return Err(CORRUPT);
        }
        if last == day {
            present(s, day)?;
            return Ok(0);
        }
        if at == height {
            return Err(CORRUPT);
        }
        let slots = DAY.checked_div(env.params.rules.slot_ms.into()).ok_or(CORRUPT)?;
        if last + 1 < day || (height - at).saturating_mul(2) < slots {
            resume = day
        }
        first = (last + 1).max(day.saturating_sub(63));
        prior = Some(last / 32);
    }
    let mix = crate::typed::get_present::<crate::typed::RandaoState, _>(
        s,
        &chain_state::keys::randao_state(),
        "standing seed needs parent RANDAO",
    )?
    .mix;
    for g in first / 32..=day / 32 {
        let mut group = Group::load(s, g)?;
        group.resume = resume;
        for d in first.max(g * 32)..=day.min(g * 32 + 31) {
            let i = d % 32;
            if group.present & (1 << i) != 0 {
                return Err(CORRUPT);
            }
            group.present |= 1 << i;
            group.slots[i as usize] = Abi::tagged("6529.StandingSeed.v1").uint(d.into()).bytes32(&mix).hash();
        }
        group.save(s, g)?;
    }
    if let Some(old) = prior {
        for g in old.saturating_sub(2)..=old {
            if g < (day / 32).saturating_sub(2) {
                drop_key(s, &group_key(g))?
            }
        }
    }
    put(s, &cursor_key(), &[&day.to_be_bytes()[..], &[0; 52], &height.to_be_bytes(), &resume.to_be_bytes()].concat())?;
    Ok(u64::from(day - first + 1) * 2000)
}
