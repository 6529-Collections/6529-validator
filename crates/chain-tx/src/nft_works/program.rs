//! Fixed-size declarations for the work's code and state graph.
use super::*;
use Ty::{BytesN, List, Struct, Uint};

pub fn nested() -> Vec<(&'static str, Fields)> {
    vec![
        ("Dep", vec![("grade", Uint(8)), ("ref", BytesN(32))]),
        ("State", vec![("manifestHash", BytesN(32)), ("contentRoot", BytesN(32)), ("flags", Uint(8))]),
        (
            "Transition",
            vec![("from", Uint(8)), ("to", Uint(8)), ("trigger", Uint(8)), ("arg", Uint(64)), ("ref", BytesN(32))],
        ),
    ]
}

pub fn fields(code: u16) -> Fields {
    match code {
        SCRIPT_SET => vec![
            ("workId", BytesN(32)),
            ("scriptGrade", Uint(8)),
            ("script", BytesN(32)),
            ("runtime", BytesN(32)),
            ("profileHash", BytesN(32)),
            ("deps", List(Box::new(Struct("Dep")), 16)),
        ],
        MACHINE_SET => vec![
            ("workId", BytesN(32)),
            ("scope", Uint(8)),
            ("states", List(Box::new(Struct("State")), 20)),
            ("transitions", List(Box::new(Struct("Transition")), 40)),
        ],
        _ => vec![
            ("workId", BytesN(32)),
            ("classIndex", Uint(8)),
            ("serial", Uint(64)),
            ("transition", Uint(8)),
            ("resultTime", Uint(64)),
        ],
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Script {
    pub work: B32,
    pub grade: u8,
    pub script: B32,
    pub runtime: B32,
    pub profile: B32,
    pub deps: Vec<(u8, B32)>,
}
#[derive(Debug, PartialEq, Eq, Clone, Copy, PartialOrd, Ord)]
pub struct Edge {
    pub from: u8,
    pub to: u8,
    pub trigger: u8,
    pub arg: u64,
    pub reference: B32,
}
#[derive(Debug, PartialEq, Eq)]
pub struct Machine {
    pub work: B32,
    pub scope: u8,
    pub states: Vec<(B32, B32)>,
    pub edges: Vec<Edge>,
}
#[derive(Debug, PartialEq, Eq)]
pub struct Fire {
    pub work: B32,
    pub index: u8,
    pub serial: u64,
    pub transition: u8,
    pub result: u64,
}

fn small(v: &Value) -> Result<u8, Reject> {
    v.as_uint().and_then(|x| x.try_into().ok()).ok_or(Reject::new(codes::MALFORMED))
}
fn large(v: &Value) -> Result<u64, Reject> {
    v.as_uint().and_then(|x| x.try_into().ok()).ok_or(Reject::new(codes::MALFORMED))
}
fn pair(v: &Value, f: u32, i: u32) -> Result<u8, Reject> {
    let n = small(v)?;
    if matches!(n, 1 | 2) {
        Ok(n)
    } else {
        Err(Reject::field(codes::BAD_ENUM, f, i))
    }
}

pub fn parse(code: u16, a: &[Value]) -> Result<Action, Reject> {
    parse_at(code, a, 8, 16, 32)
}

pub(super) fn parse_at(
    code: u16,
    a: &[Value],
    max_script_deps: usize,
    max_machine_states: usize,
    max_machine_transitions: usize,
) -> Result<Action, Reject> {
    let bad = Reject::new(codes::MALFORMED);
    if a.len() != fields(code).len() {
        return Err(bad);
    }
    let work = word(&a[0], 1, 0)?;
    if code == STATE_FIRE {
        let index = small(&a[1])?;
        let serial = large(&a[2])?;
        if (index == 0) != (serial == 0) {
            return Err(Reject::field(codes::FIELD_RULE, 3, 0));
        }
        return Ok(Action::Fire(Fire { work, index, serial, transition: small(&a[3])?, result: large(&a[4])? }));
    }
    let scope = pair(&a[1], 2, 0)?;
    if code == SCRIPT_SET {
        let script = word(&a[2], 3, 0)?;
        let runtime = word(&a[3], 4, 0)?;
        let profile = word(&a[4], 5, 0)?;
        let list = a[5].as_list().ok_or(bad)?;
        if list.len() > max_script_deps {
            return Err(Reject::field(codes::FIELD_BOUND, 6, 0));
        }
        let mut deps = Vec::new();
        for (i, v) in list.iter().enumerate() {
            let i = i as u32 + 1;
            let [g, r] = v.as_struct().ok_or(bad)? else { return Err(bad) };
            let grade = pair(g, 6, i)?;
            let id = word(r, 6, i)?;
            if deps.iter().any(|&(_, prev)| id == prev) {
                return Err(Reject::field(codes::FIELD_RULE, 6, i));
            }
            deps.push((grade, id));
        }
        return Ok(Action::Script(Script { work, grade: scope, script, runtime, profile, deps }));
    }
    let list = a[2].as_list().ok_or(bad)?;
    if !(2..=max_machine_states).contains(&list.len()) {
        return Err(Reject::field(codes::FIELD_BOUND, 3, 0));
    }
    let mut states = Vec::new();
    for (i, v) in list.iter().enumerate() {
        let i = i as u32 + 1;
        let [m, c, f] = v.as_struct().ok_or(bad)? else { return Err(bad) };
        let m = word(m, 3, i)?;
        let c = word(c, 3, i)?;
        if small(f)? != 0 {
            return Err(Reject::field(codes::FIELD_RULE, 3, i));
        }
        states.push((m, c));
    }
    let list = a[3].as_list().ok_or(bad)?;
    if !(1..=max_machine_transitions).contains(&list.len()) {
        return Err(Reject::field(codes::FIELD_BOUND, 4, 0));
    }
    let mut edges = Vec::new();
    for (i, v) in list.iter().enumerate() {
        let i = i as u32 + 1;
        let [f, t, k, a, r] = v.as_struct().ok_or(bad)? else { return Err(bad) };
        let (from, to, trigger, arg, reference) = (small(f)?, small(t)?, small(k)?, large(a)?, r.as_b32().ok_or(bad)?);
        let edge = Edge { from, to, trigger, arg, reference };
        let valid = match trigger {
            1 | 2 => arg > 0 && reference == ZERO32,
            3 | 4 => arg == 0 && reference == ZERO32,
            5 => reference != ZERO32,
            6 => reference != ZERO32 && (1..=u64::from(u32::MAX)).contains(&arg),
            _ => return Err(Reject::field(codes::BAD_ENUM, 4, i)),
        };
        if !valid
            || usize::from(from.max(to)) >= states.len()
            || from == to
            || trigger != 3 && to < from
            || scope == 1 && !matches!(trigger, 1 | 4 | 5)
            || edges.last().is_some_and(|prev| *prev >= edge)
        {
            return Err(Reject::field(codes::FIELD_RULE, 4, i));
        }
        edges.push(edge);
    }
    Ok(Action::Machine(Machine { work, scope, states, edges }))
}
