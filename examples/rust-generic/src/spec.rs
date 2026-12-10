//! Locked spec predicates for the ring buffer. [RB-001]
//!
//! Plain Rust functions: the Kani backend binds contracts to these by
//! name; proof harnesses must assert exactly the bound clauses.

/// The stored count never exceeds capacity.
pub fn rb_count_in_range(count: usize) -> bool {
    count <= CAP_PREDICATE
}

/// Capacity as the spec sees it.
pub const CAP_PREDICATE: usize = 4;

/// After a write attempt: a successful write stores one more byte, a
/// refused write changes nothing.
pub fn rb_write_post(before: usize, wrote: bool, after: usize) -> bool {
    (wrote && after == before + 1) || (!wrote && after == before)
}

/// After a read attempt: a successful read removes one byte and returns
/// it, an empty-buffer read returns None and changes nothing.
pub fn rb_read_post(before: usize, got: Option<u8>, after: usize) -> bool {
    (got.is_some() && after + 1 == before) || (got.is_none() && after == before)
}

/// A read returns exactly the byte written oldest-first.
pub fn rb_fifo(got: Option<u8>, expected: u8) -> bool {
    got == Some(expected)
}
