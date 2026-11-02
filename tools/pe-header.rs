//! A minimal PE (Portable Executable) header reader, shared by the
//! `tests/subsystem.rs` files of the three binary crates — each includes it with
//! `#[path = "../../../tools/pe-header.rs"] mod pe_header;`.
//!
//! It answers exactly one question: which Windows subsystem the image was
//! linked for. `IMAGE_SUBSYSTEM_WINDOWS_GUI` (2) means Windows never allocates
//! a console for the process (the black `conhost` window defect);
//! `IMAGE_SUBSYSTEM_WINDOWS_CUI` (3) means a console binary, which is correct
//! for the `wsecret` CLI and wrong for the GUI apps. The field is read straight
//! from the image because it is the *only* thing that decides console
//! allocation — nothing at runtime can change it.
//!
//! The parse validates every step and returns `io::Error` instead of panicking,
//! so a truncated file fails the test with a message rather than a stack trace.
#![allow(dead_code)]

use std::io;
use std::path::Path;

/// `IMAGE_SUBSYSTEM_WINDOWS_GUI`: a GUI binary; Windows allocates no console.
pub const WINDOWS_GUI: u16 = 2;

/// `IMAGE_SUBSYSTEM_WINDOWS_CUI`: a console binary.
pub const WINDOWS_CUI: u16 = 3;

/// `IMAGE_DOS_SIGNATURE` (`MZ`).
const MZ: &[u8] = b"MZ";

/// The PE signature that follows the DOS stub.
const PE_SIGNATURE: &[u8] = b"PE\0\0";

/// Offset of `e_lfanew` in the DOS header.
const E_LFANEW: usize = 0x3C;

/// Size of the COFF file header that follows the PE signature.
const COFF_HEADER_LEN: usize = 20;

/// `Subsystem` offset in the optional header — the same for PE32 and PE32+
/// (PE32 has `BaseOfData` plus a 4-byte `ImageBase`, PE32+ an 8-byte
/// `ImageBase`; the totals match up to and past this field).
const SUBSYSTEM_OFFSET: usize = 68;

fn bad(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what)
}

fn u16_at(data: &[u8], at: usize) -> io::Result<u16> {
    let bytes = data
        .get(at..at + 2)
        .ok_or_else(|| bad("image is shorter than the header it claims"))?;
    Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn u32_at(data: &[u8], at: usize) -> io::Result<u32> {
    let bytes = data
        .get(at..at + 4)
        .ok_or_else(|| bad("image is shorter than the header it claims"))?;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

/// Read the `Subsystem` field of the PE optional header of `path`.
pub fn subsystem(path: &Path) -> io::Result<u16> {
    let data = std::fs::read(path)?;
    if data.get(..2) != Some(MZ) {
        return Err(bad("not an MZ image"));
    }
    let pe = u32_at(&data, E_LFANEW)? as usize;
    if data.get(pe..pe + 4) != Some(PE_SIGNATURE) {
        return Err(bad("not a PE image"));
    }
    let optional = pe + 4 + COFF_HEADER_LEN;
    let magic = u16_at(&data, optional)?;
    // 0x10b = PE32, 0x20b = PE32+; both place `Subsystem` at +68.
    if magic != 0x10B && magic != 0x20B {
        return Err(bad("not a PE optional header"));
    }
    u16_at(&data, optional + SUBSYSTEM_OFFSET)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    #[test]
    fn a_non_pe_file_is_an_error_not_a_panic() {
        let dir = std::env::temp_dir().join(format!("pe-header-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("not-an-image.bin");
        std::fs::write(&path, b"MZ but then nonsense").unwrap();
        assert!(subsystem(&path).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
