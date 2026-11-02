fn main() {
    // Build the vendored libhydrogen exactly as the upstream submodule ships it.
    cc::Build::new()
        .file("libhydrogen/hydrogen.c")
        .opt_level(3)
        .warnings(false)
        .compile("hydrogen");

    // impl/random/windows.h pulls in RtlGenRandom (SystemFunction036) from advapi32.
    println!("cargo:rustc-link-lib=advapi32");
    println!("cargo:rerun-if-changed=libhydrogen/hydrogen.c");
}
