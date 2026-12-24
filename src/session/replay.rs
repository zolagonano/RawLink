//! Bit i records the authenticated packet max_pn - i.
#[derive(Debug, Default)]
pub struct ReplayWindow {
    max_pn: u64,
    bitmap: u128,
}
impl ReplayWindow {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn is_duplicate(&self, pn: u64) -> bool {
        if pn > self.max_pn {
            return false;
        }
        let age = self.max_pn - pn;
        pn == 0 || age >= 128 || self.bitmap & (1 << age) != 0
    }
    pub fn mark(&mut self, pn: u64) -> bool {
        if self.is_duplicate(pn) {
            return false;
        }
        if pn > self.max_pn {
            let shift = pn - self.max_pn;
            self.bitmap = if shift >= 128 {
                0
            } else {
                self.bitmap << shift
            };
            self.max_pn = pn;
        }
        self.bitmap |= 1 << (self.max_pn - pn);
        true
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn jumps_leave_gaps_unmarked() {
        let mut w = ReplayWindow::new();
        for pn in 1..=70 {
            assert!(w.mark(pn));
        }
        assert!(w.mark(80));
        assert!((71..80).all(|pn| !w.is_duplicate(pn)));
        assert!(w.mark(140));
        assert!((81..140).all(|pn| !w.is_duplicate(pn)));
        assert!(w.mark(140 + (1 << 32)));
        assert!(!w.is_duplicate(139 + (1 << 32)));
    }

    #[test]
    fn accepts_first_and_sequential_pns() {
        let mut w = ReplayWindow::new();
        assert!(!w.is_duplicate(1));
        assert!(w.mark(1));
        for pn in 2..200u64 {
            assert!(!w.is_duplicate(pn), "pn {pn} wrongly flagged");
            assert!(w.mark(pn), "pn {pn} mark failed");
        }
    }

    #[test]
    fn rejects_exact_replays() {
        let mut w = ReplayWindow::new();
        for pn in 1..50u64 {
            w.mark(pn);
        }
        for pn in 1..50u64 {
            assert!(w.is_duplicate(pn), "replay of pn {pn} not detected");
            assert!(!w.mark(pn), "replay of pn {pn} re-marked");
        }
    }

    #[test]
    fn rejects_replays_older_than_window() {
        let mut w = ReplayWindow::new();
        for pn in 1..500u64 {
            w.mark(pn);
        }
        assert!(w.is_duplicate(1));
        assert!(w.is_duplicate(300));
        assert!(w.is_duplicate(371)); // 499 - 128 → just outside window
        // 500 was never received and is above max → genuinely new.
        assert!(!w.is_duplicate(500));
    }

    #[test]
    fn handles_reordered_arrival() {
        let mut w = ReplayWindow::new();
        assert!(w.mark(10));
        // Late arrival within the window is accepted once.
        assert!(!w.is_duplicate(8));
        assert!(w.mark(8));
        assert!(w.is_duplicate(8));
        // Jump the window far ahead; now pn=1 is older than the window.
        assert!(w.mark(200));
        assert!(w.is_duplicate(1));
        assert!(!w.mark(1));
    }

    #[test]
    fn rejects_pn_zero() {
        let mut w = ReplayWindow::new();
        assert!(w.is_duplicate(0));
        assert!(!w.mark(0));
    }

    #[test]
    fn window_shifts_correctly_across_word_boundary() {
        let mut w = ReplayWindow::new();
        for pn in 1..=200u64 {
            assert!(w.mark(pn));
        }
        // pn 100 is 100 below max 200 → still inside the 128-bit window.
        assert!(w.is_duplicate(100));
        // pn 71 is 129 below max 200 → outside → treated as replay by age.
        assert!(w.is_duplicate(71));
        // A brand-new far-future pn clears the bitmap and stays acceptable.
        assert!(w.mark(10_000));
        // 9_999 sits inside the fresh window but was never marked after the
        // jump — standard sliding-window semantics treat it as new (the
        // per-stream DATA offset check is the second line of defense).
        assert!(!w.is_duplicate(9_999));
        assert!(!w.is_duplicate(10_050));
        // 9_700 is 300 below max → rejected by age.
        assert!(w.is_duplicate(9_700));
    }
}
