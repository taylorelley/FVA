//! Plain Rust tests of the ring buffer (the `test` gate runs cargo test).

use ring_buffer_kani::ring::Ring;

#[test]
fn rb001_new_is_empty() {
    let r = Ring::new();
    assert_eq!(r.count(), 0);
}

#[test]
fn rb002_write_read_fifo() {
    let mut r = Ring::new();
    assert!(r.write(1));
    assert!(r.write(2));
    assert_eq!(r.read(), Some(1));
    assert_eq!(r.read(), Some(2));
    assert_eq!(r.read(), None);
}

#[test]
fn rb003_full_refuses() {
    let mut r = Ring::new();
    for i in 0..4 {
        assert!(r.write(i));
    }
    assert!(!r.write(5));
    assert_eq!(r.count(), 4);
}
