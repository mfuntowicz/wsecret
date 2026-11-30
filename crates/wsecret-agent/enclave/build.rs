use std::env;
use std::path::{Path, PathBuf};

fn main() {
    for argument in [
        "/ENCLAVE",
        "/NODEFAULTLIB",
        "/INCREMENTAL:NO",
        "/INTEGRITYCHECK",
        "/GUARD:MIXED",
    ] {
        println!("cargo:rustc-link-arg={argument}");
    }
    let sdk = sdk_root().expect("Windows SDK root was not found");
    let architecture = match env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("aarch64") => "arm64",
        Ok("x86_64") => "x64",
        other => panic!("unsupported VBS enclave architecture: {other:?}"),
    };
    let versions = sdk.join("Lib");
    let mut candidates: Vec<_> = std::fs::read_dir(&versions)
        .expect("Windows SDK Lib directory was not found")
        .filter_map(std::result::Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.join("um")
                .join(architecture)
                .join("vertdll.lib")
                .is_file()
        })
        .collect();
    candidates.sort_by(|left, right| {
        let version = |path: &Path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .unwrap_or_default()
                .split('.')
                .map(|part| part.parse::<u64>().unwrap_or(0))
                .collect::<Vec<_>>()
        };
        version(left).cmp(&version(right))
    });
    let selected = candidates
        .pop()
        .expect("an SDK with vertdll.lib is required for VBS enclaves");
    for name in ["vertdll.lib", "bcrypt.lib"] {
        let library = selected.join("um").join(architecture).join(name);
        if !library.is_file() {
            panic!(
                "the Windows SDK enclave library is required: {}",
                library.display()
            );
        }
        println!("cargo:rustc-link-arg={}", library.display());
    }
    let ucrt = selected
        .join("ucrt_enclave")
        .join(architecture)
        .join("ucrt.lib");
    if !ucrt.is_file() {
        panic!(
            "the Windows SDK enclave UCRT is required: {}",
            ucrt.display()
        );
    }
    println!("cargo:rustc-link-arg={}", ucrt.display());
    let vc_tools = env::var_os("VCToolsInstallDir")
        .map(PathBuf::from)
        .or_else(|| env::var_os("WSECRET_ENCLAVE_VCTOOLS").map(PathBuf::from))
        .expect("run in a Visual Studio developer environment or set WSECRET_ENCLAVE_VCTOOLS");
    let enclave_crt = vc_tools.join("lib").join(architecture).join("enclave");
    for library in ["libvcruntime.lib", "libcmt.lib"] {
        let library = enclave_crt.join(library);
        if !library.is_file() {
            panic!("the MSVC enclave CRT is required: {}", library.display());
        }
        println!("cargo:rustc-link-arg={}", library.display());
    }
    println!("cargo:rerun-if-env-changed=VCToolsInstallDir");
    println!("cargo:rerun-if-env-changed=WSECRET_ENCLAVE_VCTOOLS");
    println!("cargo:rerun-if-changed=build.rs");
}

fn sdk_root() -> Option<PathBuf> {
    if let Some(root) = env::var_os("WindowsSdkDir") {
        let root = PathBuf::from(root);
        if root.join("Lib").is_dir() {
            return Some(root);
        }
    }
    let program_files = env::var_os("ProgramFiles(x86)")?;
    let root = PathBuf::from(program_files).join("Windows Kits").join("10");
    root.join("Lib").is_dir().then_some(root)
}
