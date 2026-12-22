//! Read the typed registration produced by the joint role operations.
//! Editing a role today never changes today's effective membership.
use crate::error::{ExecError, Fail};
use chain_state::{keys, records, state::StateWrite};
use chain_tx::{champion_lifecycle as ch, codes, hash::B32, schema::Value};

fn broken() -> Fail {
    ExecError::Invariant("invalid Champion role interval").into()
}

pub(crate) fn enrolled(s: &dyn StateWrite, id: &B32, who: &B32, role: u16, epoch: u64) -> Result<bool, Fail> {
    let key = match role {
        ch::RUNNER => keys::runner_opt_in(id, who),
        ch::WATCHER => keys::watcher(id, who),
        ch::EXECUTOR => keys::executor(id, who),
        _ => return Err(Fail::field(codes::UNKNOWN_OP, 0)),
    };
    let row = records::read(s, &key)?;
    let [Value::Uint(version), Value::Uint(from), Value::Uint(before), Value::Uint(after)] = row.as_slice() else {
        return Err(broken());
    };
    if *before > 1 || *after > 1 || *from > u128::from(epoch) + 1 {
        return Err(broken());
    }
    if *version == 0 {
        if (*from, *before, *after) != (0, 0, 0) {
            return Err(broken());
        }
        return Ok(false);
    }
    // The writer always projects a nonzero effective day at version 1
    // and later. A zero day never gives a role retroactive effect.
    if *from == 0 {
        return Err(broken());
    }
    let active = if *from <= u128::from(epoch) { *after } else { *before };
    Ok(active == 1)
}
