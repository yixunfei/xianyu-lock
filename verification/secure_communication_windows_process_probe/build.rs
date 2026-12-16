use std::{env, path::PathBuf};

fn main() {
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let manifest_dir = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap());
    let runner_dir = manifest_dir.join("../../windows/runner");
    let source = runner_dir.join("rollback_anchor_store.cpp");
    let header = runner_dir.join("rollback_anchor_store.h");

    println!("cargo:rerun-if-changed={}", source.display());
    println!("cargo:rerun-if-changed={}", header.display());
    for library in ["bcrypt", "crypt32", "ole32", "shell32", "version"] {
        println!("cargo:rustc-link-lib={library}");
    }

    cc::Build::new()
        .cpp(true)
        .std("c++17")
        .define("NOMINMAX", None)
        .define("UNICODE", None)
        .define("_UNICODE", None)
        .define("CVT_ROLLBACK_ANCHOR_PROCESS_PROBE", None)
        .flag_if_supported("/W4")
        .flag_if_supported("/WX")
        .flag_if_supported("/EHsc")
        .file(source)
        .compile("cvt_windows_rollback_anchor_store");
}
