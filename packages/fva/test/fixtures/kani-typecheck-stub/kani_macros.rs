//! TYPE-CHECK STUB, NOT KANI. Used only by packages/fva/test/shim.test.ts
//! to check that generated `#[cfg(kani)]` harnesses compile where Kani is
//! not installed. `#[kani::proof]` here is an identity attribute: nothing
//! is verified. The real harnesses run with `cargo kani` in CI.
extern crate proc_macro;
use proc_macro::TokenStream;

#[proc_macro_attribute]
pub fn proof(_attr: TokenStream, item: TokenStream) -> TokenStream {
    item
}
