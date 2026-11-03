//! Source-level pins for the two view-layout fixes whose facts live only in
//! `src/ui/views.rs` (`docs/UI-DESIGN.md` §11, post-audit fixes 2 and 4).
//!
//! Why source scans: `windows-reactor` 0.100 exposes no introspectable view
//! tree outside its own test harness (`ViewKind` is crate-private), so an
//! accelerator binding or a stretch alignment cannot be asserted from a unit
//! test. These tests are the regression tripwire; the behavioural and visual
//! pins are the tests named after each fix in `src/` and the screenshots in
//! `docs/evidence-ui-after/`.
// Tests may scan and panic freely; the library must not.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

/// The view source under test (stable path: this file lives in `tests/`).
const VIEWS: &str = include_str!("../src/ui/views.rs");

/// Post-audit fix 2 (`docs/UI-DESIGN.md` §11): **`Enter` must never copy a
/// secret.** The only `Enter` accelerator in the whole UI binds `Msg::Unlock`
/// (via `unlock_enter_accelerator`, which takes no message precisely so no
/// other binding can be built), `Msg::Copy` is click-only, and the only
/// accelerators in the codebase are the two the pinned toolkit supports:
/// `Enter` and `Ctrl+R` (`docs/APP-UX.md` §2).
#[test]
fn fix2_enter_is_never_bound_to_copy() {
    // "AcceleratorKey::Enter" is spelled through the join so this test's own
    // text cannot satisfy the scan below.
    let enter = ["AcceleratorKey", "Enter"].join("::");
    assert_eq!(
        VIEWS.matches(&enter).count(),
        // The one binding lives in `unlock_enter_accelerator`.
        1,
        "Enter must be bound in exactly one place (unlock_enter_accelerator)"
    );

    // Every accelerator binding in the file goes through one of the two
    // helpers; no ad-hoc `key_accelerators(...)` may appear.
    for line in VIEWS
        .lines()
        .filter(|line| line.contains("key_accelerators("))
    {
        assert!(
            line.contains("unlock_enter_accelerator(context)")
                || line.contains("refresh_accelerator(context)"),
            "only unlock_enter_accelerator / refresh_accelerator may bind keys: {line}"
        );
    }

    // `Msg::Copy` is wired to a click and nothing else.
    let copy_msg = ["Msg", "Copy"].join("::");
    for line in VIEWS.lines().filter(|line| line.contains(&copy_msg)) {
        assert!(
            line.contains("click("),
            "a secret copy must be a deliberate click, never a key: {line}"
        );
        assert!(
            !line.to_ascii_lowercase().contains("accelerat"),
            "Copy must not carry a key accelerator: {line}"
        );
    }
}

/// Post-audit fix 4 (`docs/UI-DESIGN.md` §11): **the SSH column must fill its
/// width.** The measured failure was a content-hugging page stack (cards
/// 554 DIP inside a 790 DIP column, expander 137 DIP, ~30 % dead space). The
/// page content is rows of a single `Grid` STAR column now; the left-aligned
/// hugging stack must not come back.
#[test]
fn fix4_ssh_page_content_fills_its_column() {
    assert!(
        !VIEWS.contains("HorizontalAlignment::Left"),
        "the SSH page stack must not hug its content again"
    );
    let star_column = [".columns([GridLength::", "STAR", "])"].join("");
    assert!(
        VIEWS.contains(&star_column),
        "the SSH page is laid out in a single STAR column"
    );
    // The rows are explicitly stretched grid cells (not hugging panels).
    let stretch_rows = VIEWS
        .lines()
        .filter(|line| line.contains("HorizontalAlignment::Stretch"))
        .count();
    assert!(
        stretch_rows >= 2,
        "grid rows are explicitly stretched (found {stretch_rows} stretch sites)"
    );
}
