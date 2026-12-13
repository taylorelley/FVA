//! TYPE-CHECK STUB, NOT KANI. Mirrors the signatures of the Kani API the
//! generated shim harnesses use (`kani::any`, `kani::assume`,
//! `#[kani::proof]`) so they can be type-checked with `--cfg kani` where
//! Kani is not installed. It verifies nothing and must never be used to
//! run harnesses. The real harnesses run with `cargo kani` in CI.
pub use kani_macros::proof;

pub trait Arbitrary {
    fn any() -> Self;
}

macro_rules! arbitrary_int {
    ($($t:ty),*) => { $(impl Arbitrary for $t { fn any() -> Self { 0 } })* };
}
arbitrary_int!(i8, u8, i16, u16, i32, u32, i64, u64, i128, u128, isize, usize);

pub fn any<T: Arbitrary>() -> T {
    T::any()
}

pub fn assume(_cond: bool) {}
