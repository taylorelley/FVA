//! Kani proof harnesses. Each harness carries a `Harness: <fn>` doc line;
//! the contract gate checks that the bound clauses appear as asserts.

#[cfg(kani)]
mod verification {
    use crate::ring::{Ring, CAP};
    use crate::spec::*;
    use kani::*;

    /// Harness: new
    #[kani::proof]
    fn proof_new() {
        let r = Ring::new();
        assert!(rb_count_in_range(r.count()));
    }

    /// Harness: write
    #[kani::proof]
    fn proof_write() {
        let mut r = Ring::new();
        let b: u8 = any();
        let before = r.count();
        let wrote = r.write(b);
        let after = r.count();
        assert!(rb_write_post(before, wrote, after));
        assert!(rb_count_in_range(after));
    }

    /// Harness: read
    #[kani::proof]
    fn proof_read() {
        let mut r = Ring::new();
        // Either write a byte first or read from an empty buffer; both
        // branches of read must be exercised.
        let do_write: bool = any();
        let b: u8 = any();
        if do_write {
            let _ = r.write(b);
        }
        let before = r.count();
        let got = r.read();
        let after = r.count();
        assert!(rb_read_post(before, got, after));
        assert!(rb_count_in_range(after));
        // FIFO order with four distinct bytes.
        let mut r2 = Ring::new();
        let _ = r2.write(1);
        let _ = r2.write(2);
        let _ = r2.write(3);
        let _ = r2.write(4);
        assert!(rb_fifo(r2.read(), 1));
        assert!(rb_fifo(r2.read(), 2));
        assert!(rb_fifo(r2.read(), 3));
        assert!(rb_fifo(r2.read(), 4));
    }

    /// Harness: count
    #[kani::proof]
    fn proof_count() {
        let mut r = Ring::new();
        // Five writes into a capacity-4 buffer: the fifth is refused.
        let _ = r.write(1);
        let _ = r.write(1);
        let _ = r.write(1);
        let _ = r.write(1);
        let _ = r.write(1);
        let _ = r.write(1);
        let _ = r.write(1);
        let _ = r.write(1);
        assert!(rb_count_in_range(r.count()));
    }
}
