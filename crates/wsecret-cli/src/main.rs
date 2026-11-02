//! `wsecret` — the command-line entry point.
//!
//! Everything of substance lives in [`wsecret_cli`]; this file only hands the
//! process arguments over and exits with the code the library computed. There is
//! no `unwrap`, no `panic!` and no `unsafe` on this path.

#![deny(unsafe_code)]

fn main() {
    std::process::exit(wsecret_cli::run_env(std::env::args_os()));
}
