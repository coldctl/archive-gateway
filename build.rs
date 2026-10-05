fn main() {
    // Bundled DuckDB 1.4.4 uses Restart Manager for Windows file-lock diagnostics.
    // This is an OS library, not an additional deployed runtime.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        println!("cargo:rustc-link-lib=rstrtmgr");
    }
}
