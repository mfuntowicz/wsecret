fn main() {
    // angt/secret v0.21, pinned at bc582b032b4c3b9420968936f251ba4d89bd3403.
    // The adapter includes the shared NOMAIN primitives, which in turn include
    // vendored libhydrogen 6c58976. One translation unit avoids duplicate symbols.
    cc::Build::new()
        .file("secret_api.c")
        .opt_level(3)
        .std("c11")
        .warnings(false)
        .compile("hydrogen");

    // impl/random/windows.h resolves RtlGenRandom (SystemFunction036) from advapi32.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        println!("cargo:rustc-link-lib=advapi32");
    }

    println!("cargo:rerun-if-changed=secret_api.c");
    println!("cargo:rerun-if-changed=secret_api.h");
    println!("cargo:rerun-if-changed=upstream-secret.c");
    println!("cargo:rerun-if-changed=libhydrogen/hydrogen.c");
    println!("cargo:rerun-if-changed=libhydrogen/hydrogen.h");
}
