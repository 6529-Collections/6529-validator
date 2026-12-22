// An admitted upload's cycle cannot be changed.

fn relabel(u: &mut compare::Upload) {
    u.cycle_day = 20_739;
}

fn main() {
    let _ = relabel;
}
