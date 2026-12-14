//! The Java Card runtime (rjcvm) is an optional part of the core,
//! kept in the `rjcvm` submodule and built as the `rjcvm` crate
//! (crates/rjcvm, which makes the same decision).  With the submodule
//! checked out the core calls it (`cfg(javacard)`, src/javacard/mod.rs); without it, the
//! hooks of src/javacard/mod.rs answer as a card without applets.
use std::path::Path;

fn main() {
    println!("cargo::rustc-check-cfg=cfg(javacard)");
    let dir = std::env::var("CARGO_MANIFEST_DIR").unwrap();
    let rjcvm = Path::new(&dir).join("../../rjcvm");
    let jc = rjcvm.join("src/jc");
    // the runtime's sources, or the submodule's folder until it is checked out (a
    // path that does not exist would run this script again at every build)
    if let Some(watched) = [&jc, &rjcvm].into_iter().find(|p| p.exists()) {
        println!("cargo::rerun-if-changed={}", watched.display());
    }
    println!("cargo::rerun-if-env-changed=FREEEUICC_NO_JAVACARD");
    if jc.join("mod.rs").is_file() && std::env::var_os("FREEEUICC_NO_JAVACARD").is_none() {
        println!("cargo::rustc-cfg=javacard");
    }
}
