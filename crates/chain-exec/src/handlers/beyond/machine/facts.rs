//! Work out which paths can stop a transfer before anyone accepts the draft.
use super::*;

fn lazy(e: &Transition) -> bool {
    matches!(e.trigger, 10..=13 | 15)
}
fn clock(e: &Transition) -> bool {
    matches!(e.trigger, 10..=12)
}

impl Table {
    fn mask(&self, test: impl Fn(u8) -> bool) -> u32 {
        (0..self.machine.states.len() as u8).filter(|&i| test(i)).fold(0, |m, i| m | bit(i))
    }
    pub(super) fn blocking(&self) -> u32 {
        let mut result = self.mask(|i| self.flags(i) & 3 != 0);
        for d in &self.terms.derive {
            if self.flags(d.shows) & 3 != 0 {
                result |= bit(d.work_state) | bit(d.unit_state);
            }
        }
        result
    }

    fn walk(&self, mut reached: u32, forward: bool, pass: impl Fn(usize, &Transition) -> bool) -> u32 {
        loop {
            let prev = reached;
            for (i, e) in self.machine.transitions.iter().enumerate() {
                let (a, b) = (self.terms.from_masks[i], bit(e.to));
                let (src, dst) = if forward { (a, b) } else { (b, a) };
                if src & reached != 0 && pass(i, e) {
                    reached |= dst;
                }
            }
            if prev == reached {
                return reached;
            }
        }
    }
    fn free_step(&self, i: usize, e: &Transition) -> bool {
        e.trigger == 3 && e.reference == ZERO32 && self.terms.while_masks[i] == 0 && self.terms.edge_flags[i] == 0
    }
    // The least set of unit states reached only through the holder's own acts.
    fn own(&self) -> u32 {
        let mut own = 0u32;
        loop {
            let mut enters = 0u32;
            let mut other = 0u32;
            for (i, e) in self.machine.transitions.iter().enumerate() {
                if e.to <= self.terms.work_states {
                    continue;
                }
                enters |= bit(e.to);
                if e.trigger != 3 && (!clock(e) || self.terms.from_masks[i] & !own != 0) {
                    other |= bit(e.to);
                }
            }
            let next = enters & !other;
            if own == next {
                return own;
            }
            own = next;
        }
    }
    // Keep only the blocks with an immediate path back to a lasting clear state.
    fn self_blocks(&self, own: u32, blocked: u32, vacant: u32) -> u32 {
        let bad = self.walk(blocked | vacant, false, |_, e| lazy(e));
        let clear = self.mask(|i| i >= self.terms.work_states) & !bad;
        let mut candidates = own & self.mask(|i| self.flags(i) & 3 != 0);
        for d in &self.terms.derive {
            if self.flags(d.shows) & 3 != 0 {
                candidates &= !bit(d.unit_state);
            }
        }
        loop {
            let prev = candidates;
            // A multi-source edge can include vertices outside the mask. Restrict
            // its target as well so those other sources cannot become a route out.
            let can_leave = self.walk(clear, false, |i, e| self.free_step(i, e) && bit(e.to) & (prev | clear) != 0);
            candidates &= can_leave;
            for (i, e) in self.machine.transitions.iter().enumerate() {
                if lazy(e) && bit(e.to) & prev == 0 {
                    candidates &= !self.terms.from_masks[i];
                }
            }
            if candidates == prev {
                return candidates;
            }
        }
    }

    fn reach_facts(&self, owned: u32) -> u8 {
        let start = self.terms.work_states;
        let mut facts = u8::from(self.machine.states.iter().any(|s| s.flags & 0x30 != 0));
        let mut wake = false;
        for (i, e) in self.machine.transitions.iter().enumerate() {
            let src = self.terms.from_masks[i];
            let flags = self.flags(e.to);
            if flags & 0x20 != 0 {
                facts |= 4;
            }
            if flags & 0xc != 0 && !matches!(e.trigger, 3 | 12) && !(matches!(e.trigger, 10 | 11) && src & !owned == 0)
            {
                facts |= 2;
            }
            if src & bit(start) != 0
                && (clock(e) || e.trigger == 3 && self.terms.while_masks[i] == 0 && self.terms.edge_flags[i] == 0)
            {
                wake = true;
            }
        }
        if self.terms.derive.iter().any(|d| self.flags(d.shows) & 4 != 0)
            || usize::from(start) < self.machine.states.len() && self.flags(start) & 4 != 0 && !wake
        {
            facts |= 2;
        }
        facts
    }

    pub(super) fn compute(&mut self, parties: &[authority::Party]) {
        let ws = self.terms.work_states;
        let blocked = self.blocking();
        let vacant = self.mask(|i| self.flags(i) & 8 != 0);
        let own = self.own();
        let mask = self.self_blocks(own, blocked, vacant);
        let clear = self.mask(|_| true) & !(blocked | vacant);
        let by_holder = self.walk(clear, false, |i, e| self.free_step(i, e));
        let by_clock = self.walk(clear, false, |_, e| clock(e));
        let any = self.walk(clear, false, |_, _| true);
        let out = |m: u32| {
            if m & !by_holder == 0 {
                1
            } else if m & !by_clock == 0 {
                2
            } else if m & !any == 0 {
                3
            } else {
                0
            }
        };
        let mut external = 0;
        let mut terminal = bit(ws) - 1;
        let mut fields = 0u32;
        for (i, e) in self.machine.transitions.iter().enumerate() {
            terminal &= !self.terms.from_masks[i];
            if e.from < ws && matches!(e.trigger, 13 | 15) {
                fields |= bit(e.reference[31]);
            }
            if e.trigger != 3 && !clock(e) {
                external |= bit(e.to);
            }
        }
        let external = self.walk(external, true, |_, _| true);
        let mut freezing = Vec::new();
        for (i, e) in self.machine.transitions.iter().enumerate() {
            let mut reached = self.walk(bit(e.to), true, |_, t| lazy(t)) & blocked;
            let (kind, firer) = match e.trigger {
                1 | 2 | 5 | 6 => (5, e.trigger),
                3 => (3, 0),
                4 => (2, 6),
                7 => (if parties[e.arg as usize - 1].kind == 7 { 10 } else { 1 }, e.arg as u8),
                8 => (6, 0),
                9 => (7, 0),
                10..=12 => {
                    if self.terms.from_masks[i] & external != 0 {
                        continue;
                    }
                    reached &= !mask;
                    (4, 0)
                }
                13 | 15 => (8, e.reference[31]),
                14 => (9, 0),
                _ => unreachable!(),
            };
            if reached != 0 {
                freezing.push(Freeze {
                    edge: i as u8,
                    firer_kind: kind,
                    firer,
                    state: reached.trailing_zeros() as u8,
                    out_kind: out(reached),
                });
            }
        }
        for start in
            [(ws > 0).then_some(0), (usize::from(ws) < self.machine.states.len()).then_some(ws)].into_iter().flatten()
        {
            if blocked & bit(start) != 0 {
                freezing.push(Freeze { edge: 255, firer_kind: 4, firer: 0, state: start, out_kind: out(bit(start)) });
            }
        }
        self.terms.reach_facts = self.reach_facts(own);
        self.terms.terminal_mask = terminal;
        self.terms.lazy_fields = fields.count_ones() as u8;
        self.terms.blockable = u8::from(freezing.iter().any(|x| x.firer_kind != 3));
        self.terms.self_block_mask = mask;
        self.terms.freezing = freezing;
    }
}
