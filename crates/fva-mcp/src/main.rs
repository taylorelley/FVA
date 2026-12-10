//! `fva-mcp` — the FVA tool layer.
//!
//! M0 scaffold: prints the version. M3 turns this into the MCP server and
//! its CLI twin (brief section 4: "MCP server ... Read-only tools by
//! default; anything that writes needs an approval token from the harness").

use fva_schema::SCHEMA_VERSION;

fn main() {
    println!(
        "fva-mcp {} (schema {})",
        env!("CARGO_PKG_VERSION"),
        SCHEMA_VERSION
    );
}

#[cfg(test)]
mod tests {
    #[test]
    fn version_is_printed() {
        // Scaffold test: the binary's version string is stable.
        assert!(env!("CARGO_PKG_VERSION") == "0.1.0");
    }
}
