//! Synthetic receipt projections only. No execution or grant authority.
use super::*;

#[test]
fn retained_pairs_are_metered_even_after_a_long_closed_interval() {
    fixture(|cx, d, seal, first, state, at| {
        let price = cx.params.rules.prices().read();
        for skipped in [1, 48, 174, u64::from(u32::MAX) - first.ordinal] {
            let mut j = initial(d, seal)?;
            let chosen = Session { ordinal: first.ordinal + skipped, ..first };
            j.bridge(first.ordinal, chosen.ordinal - 1, [88; 32])?;
            assert_eq!(j.sequence, (skipped + 1) * 3);
            start(&mut j, chosen, 2, true)?;
            let accepted = proof(&j, cx, at)?;
            let registry = j.bind(cx, d, state, &accepted)?;
            let before = cx.meter.ru_used();
            let mut order = registry.open(cx, d)?;
            assert!(order.advance()?);
            assert!(order.selected.last == chosen);
            assert_eq!(cx.meter.ru_used() - before, 4 * price);
            assert!(order.advance().is_err());

            // Bare rows do not authenticate the missing predecessors.
            let mut raw = Order::open(cx, d, &registry.rows, registry.seal())?;
            assert!(raw.advance().is_err());
            let short = Meter::new(4 * price - 1, 0, 0);
            let low = Cx { meter: &short, ..*cx };
            let mut unfunded = registry.open(&low, d)?;
            assert!(unfunded.advance().is_err());
            assert!(unfunded.selected.last == seal.opening.original);
            assert!(!unfunded.already_pinned());

            let mut sibling = initial(d, seal)?;
            sibling.bridge(first.ordinal, chosen.ordinal - 1, [89; 32])?;
            start(&mut sibling, chosen, 2, true)?;
            assert!(sibling.bind(cx, d, state, &accepted).is_err());
        }
        Ok(())
    });
}

#[test]
fn skipped_range_must_be_complete_adjacent_and_nonreplayable() {
    fixture(|_, d, seal, first, _, _| {
        let original = seal.opening.original;
        let mut j = begin(d, seal, original.ordinal)?;
        let n = first.ordinal;
        assert!(j.bridge(n, n, [70; 32]).is_err());
        start(&mut j, original, 1, true)?;
        assert!(j.bridge(n, n, [70; 32]).is_err());
        emit(&mut j, original, 1, Transition::End, original.ends)?;
        let before = (j.sequence, j.transcript, j.rows.roots());
        for (a, b, mark) in [
            (n - 1, n, [70; 32]),
            (n, n - 1, [70; 32]),
            (n + 1, n + 3, [70; 32]),
            (n, u64::from(u32::MAX) + 1, [70; 32]),
            (n, n, ZERO32),
        ] {
            assert!(j.bridge(a, b, mark).is_err());
            assert_eq!((j.sequence, j.transcript, j.rows.roots()), before);
        }
        j.bridge(n, n + 3, [70; 32])?;
        assert!(j.bridge(n, n + 3, [70; 32]).is_err());
        for ordinal in [n, n + 3, n + 5] {
            let gap = Session { ordinal, ..first };
            assert!(start(&mut j, gap, 2, true).is_err());
        }
        let chosen = Session { ordinal: n + 4, ..first };
        start(&mut j, chosen, 2, true)?;
        assert!(j.pinned == Some(chosen));
        assert!(j.bridge(n + 5, n + 7, [71; 32]).is_err());
        Ok(())
    });
}
