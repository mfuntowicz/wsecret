fn main() {
    // Vendored libhydrogen, pinned to upstream commit 6c58976 (the same source
    // angt/secret vendors). Built as a static library; no bindgen, no libclang.
    cc::Build::new()
        .file("libhydrogen/hydrogen.c")
        .opt_level(3)
        .warnings(false)
        .compile("hydrogen");

    // impl/random/windows.h resolves RtlGenRandom (SystemFunction036) from advapi32.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        println!("cargo:rustc-link-lib=advapi32");
    }

    println!("cargo:rerun-if-changed=libhydrogen/hydrogen.c");
    println!("cargo:rerun-if-changed=libhydrogen/hydrogen.h");
}
