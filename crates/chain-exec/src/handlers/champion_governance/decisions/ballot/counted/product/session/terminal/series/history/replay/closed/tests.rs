use super::*;

// All potential payment times. The two direct suffix rows represent
// a still-open parent and an appointment in the ordered same-block prefix.
#[test]
fn a_closed_range_never_hides_the_opening_close_or_live_terms() {
    for opening in [1, 23, u32::MAX - 178] {
        for distance in [0, 1, 2, 3, 5, 49, 175, 176] {
            let complete = opening + distance;
            for at_close in opening - 1..=complete + 1 {
                let b = Bound { opening, complete, at_close, indexed: complete };
                let mut current = opening;
                let mut direct = Vec::new();
                let mut spans = 0;
                loop {
                    let through = if let Some((last, pre_close)) = b.span(current) {
                        spans += 1;
                        assert!(opening < current && current <= last && last <= complete);
                        if pre_close {
                            assert!(last <= at_close);
                        } else {
                            assert!(current > at_close + 1);
                        }
                        last
                    } else {
                        direct.push(current);
                        current
                    };
                    if through == complete + 2 {
                        break;
                    }
                    current = through.checked_add(1).unwrap();
                }
                assert!(direct.len() <= 4 && spans <= 2);
                for retained in [opening, at_close + 1, complete + 1, complete + 2] {
                    assert!(direct.contains(&retained));
                }
            }
        }
    }
}

#[test]
fn first_missing_receipt_cannot_justify_a_later_interval() {
    let b = Bound { opening: 1, complete: 175, at_close: 20, indexed: 57 };
    assert_eq!(b.span(1), None);
    assert_eq!(b.span(2), Some((20, true)));
    assert_eq!(b.span(21), None);
    assert_eq!(b.span(22), Some((57, false)));
    assert_eq!(b.span(58), None);
    assert_eq!(b.span(160), None);
    assert_eq!(b.span(176), None);
}
