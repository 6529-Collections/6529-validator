//! Each Champion has a distinct FIFO. A held digest belongs to one
//! Champion. Neither appending nor resuming scans earlier entries.
use super::*;

fn ends(id: &B32) -> Vec<u8> {
    KeyBuilder::new(PENDING).u8(3).b32(id).build()
}
#[cfg(test)]
fn link(digest: &B32) -> Vec<u8> {
    KeyBuilder::new(PENDING).u8(4).b32(digest).build()
}

fn pair(s: &dyn StateWrite, key: &[u8]) -> Result<Option<(B32, B32)>, Fail> {
    let Some(bytes) = read_word::<64>(s, key)? else { return Ok(None) };
    let a = bytes[..32].try_into().map_err(|_| invariant())?;
    let b = bytes[32..].try_into().map_err(|_| invariant())?;
    Ok(Some((a, b)))
}

#[cfg(test)]
fn put(s: &mut dyn StateWrite, key: &[u8], a: &B32, b: &B32) -> Result<(), Fail> {
    let mut bytes = a.to_vec();
    bytes.extend(b);
    write(s, key, &bytes)
}

#[cfg(test)]
fn check(s: &dyn StateWrite, id: &B32) -> Result<Option<(B32, B32)>, Fail> {
    let Some((head, tail)) = pair(s, &ends(id))? else { return Ok(None) };
    if head == ZERO32 || tail == ZERO32 || pair(s, &link(&tail))? != Some((*id, ZERO32)) {
        return Err(invariant());
    }
    Ok(Some((head, tail)))
}

#[cfg(test)]
pub(super) fn append(s: &mut dyn StateWrite, id: &B32, digest: &B32) -> Result<(), Fail> {
    require(*id != ZERO32 && *digest != ZERO32, codes::FIELD_RULE)?;
    if pair(s, &link(digest))?.is_some() {
        return Err(invariant());
    }
    let first = if let Some((head, tail)) = check(s, id)? {
        put(s, &link(&tail), id, digest)?;
        head
    } else {
        *digest
    };
    put(s, &link(digest), id, &ZERO32)?;
    put(s, &ends(id), &first, digest)
}

pub(super) fn present(s: &dyn StateWrite, id: &B32) -> Result<bool, Fail> {
    Ok(pair(s, &ends(id))?.is_some())
}

#[cfg(test)]
pub(super) fn head(s: &dyn StateWrite, id: &B32) -> Result<Option<B32>, Fail> {
    Ok(check(s, id)?.map(|(first, _)| first))
}

#[cfg(test)]
pub(super) fn pop(s: &mut dyn StateWrite, id: &B32, digest: &B32) -> Result<(), Fail> {
    let (head, tail) = check(s, id)?.ok_or_else(invariant)?;
    let (owner, next) = pair(s, &link(digest))?.ok_or_else(invariant)?;
    if owner != *id || head != *digest || next == head || (head == tail) != (next == ZERO32) {
        return Err(invariant());
    }
    if next == ZERO32 {
        remove(s, &ends(id))?;
    } else {
        if pair(s, &link(&next))?.is_none_or(|(who, _)| who != *id) {
            return Err(invariant());
        }
        put(s, &ends(id), &next, &tail)?;
    }
    remove(s, &link(digest))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chain_state::State;

    #[test]
    fn holds_use_separate_queues_and_keep_their_admission_order() {
        let mut s = State::new();
        let a = [2; 32];
        let b = [3; 32];
        let empty = s.roots();
        for i in 1..=24u8 {
            append(&mut s, &a, &[i; 32]).unwrap();
            append(&mut s, &b, &[100 + i; 32]).unwrap();
        }
        let before = s.roots();
        assert!(append(&mut s, &b, &[1; 32]).is_err());
        assert!(pop(&mut s, &b, &[1; 32]).is_err());
        assert!(pop(&mut s, &a, &[2; 32]).is_err());
        assert_eq!(s.roots(), before);
        for (id, offset) in [(b, 100), (a, 0)] {
            for i in 1..=24u8 {
                let digest = [offset + i; 32];
                assert_eq!(head(&s, &id).unwrap(), Some(digest));
                pop(&mut s, &id, &digest).unwrap();
            }
            assert!(head(&s, &id).unwrap().is_none());
        }
        assert_eq!(s.roots(), empty);
    }
}
