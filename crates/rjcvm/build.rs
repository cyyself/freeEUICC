//! The Java Card runtime (rjcvm) is an optional part of the eUICC,
//! kept in the `rjcvm` submodule.  With the submodule checked out this
//! crate is that runtime (`cfg(javacard)`); without it, or with
//! FREEEUICC_NO_JAVACARD set, it is empty and the core answers as a card without
//! applets.  crates/freeeuicc/build.rs makes the same decision.
use std::path::Path;

fn main() {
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
