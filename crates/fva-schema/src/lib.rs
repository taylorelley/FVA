//! Shared result schema types.
//!
//! The single source of truth is `schema/result.schema.json` at the repo
//! root. Rust types are generated from it (M3); this crate is the scaffold
//! that the generated module will live in. Hand-written verdict types are
//! forbidden once codegen lands (ADR-0003).

/// Version of the result schema this crate was generated against.
pub const SCHEMA_VERSION: &str = "0.1.0";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_version_is_set() {
        assert!(!SCHEMA_VERSION.is_empty());
    }
}
