//! Source-level pins for the view-layout fixes whose facts live only in
//! `src/ui/views.rs` (`docs/UI-DESIGN.md` §11, `docs/UI-REDESIGN.md` §5/§7).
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

/// Post-audit fix 2 (`docs/UI-DESIGN.md` §11), extended by `docs/UI-REDESIGN.md`
/// §7: **no accelerator maps to `Msg::Copy`.**
///
/// `Enter` has exactly two bindings, both structural helpers that take no
/// clipboard-reaching message: `unlock_enter_accelerator` (Unlock) and
/// `select_first_accelerator` (select the first match / open the group at the
/// group level — a selection change or a level change, never a clipboard
/// write). Copy stays a deliberate click.
#[test]
fn fix2_enter_is_never_bound_to_copy() {
    // "AcceleratorKey::Enter" is spelled through the join so this test's own
    // text cannot satisfy the scan below.
    let enter = ["AcceleratorKey", "Enter"].join("::");
    assert_eq!(
        VIEWS.matches(&enter).count(),
        // The two bindings named above, one each.
        2,
        "Enter is bound in exactly two places (unlock, select-first-match)"
    );

    // Every accelerator binding in the file goes through one of the three
    // helpers; no ad-hoc `key_accelerators(...)` may appear.
    for line in VIEWS
        .lines()
        .filter(|line| line.contains("key_accelerators("))
    {
        assert!(
            line.contains("unlock_enter_accelerator(context)")
                || line.contains("select_first_accelerator(context")
                || line.contains("refresh_accelerator(context)"),
            "only the three named helpers may bind keys: {line}"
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

    // No helper that builds accelerators may reach the clipboard: the three
    // closures are the only message sources inside one.
    for (name, message) in [
        ("unlock_enter_accelerator", "Msg::Unlock"),
        ("select_first_accelerator", "Msg::SelectFirstMatch"),
        ("refresh_accelerator", "Msg::Refresh"),
    ] {
        let start = VIEWS
            .find(&format!("fn {name}("))
            .unwrap_or_else(|| panic!("{name} exists"));
        let body = &VIEWS[start..];
        let end = body.find("\n}").expect("the helper closes");
        let body = &body[..end];
        assert!(body.contains(message), "{name} builds {message}");
        assert!(
            !body.contains(&copy_msg) && !body.to_ascii_lowercase().contains("reveal"),
            "{name} must not reach copy or reveal"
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

/// `DEVIATIONS.md` D29: the `PasswordBox` is bound **two-way**, and that is load
/// bearing — `.password(self.passphrase.to_string())` writes the model's value
/// (a write only lands when the value really changed, so the caret is never
/// touched), and `on_password_changed` keeps the model equal to the box's text,
/// so every planned write is value-equal and XAML's dependency-property
/// equality check discards it. The two documented killers must never come back:
/// `password_optional(None)` (the toolkit's `ClearProperty` — "it removes the
/// written character every time I hit a key") and a write that is not the box's
/// text. The Windows Hello plate (`DEVIATIONS.md` D41) must not regress any of
/// this.
#[test]
fn d29_the_password_box_stays_two_way_bound() {
    // Exactly one bound `PasswordBox` property write: the model's value.
    let writes = VIEWS.matches(".password(").count();
    assert_eq!(
        writes, 1,
        "exactly one .password( write, on the passphrase box"
    );
    assert!(
        VIEWS.contains(".password(self.passphrase.to_string())"),
        "the box is bound to the model (the write half of the two-way binding, D29)"
    );
    // The other half: the box's edits flow back into the model, redacted.
    assert!(
        VIEWS.contains("on_password_changed"),
        "the box's edits flow back into the model (the read half, D29)"
    );
    assert!(
        VIEWS.contains("Msg::PassphraseChanged(Redacted(value))"),
        "the edit path goes through the redacted wrapper (R3-L-02)"
    );
    // `password_optional` is `ClearProperty`: it *empties* the property on every
    // render — the reported character-eating defect. The call form must never
    // return (the D29 comments may keep naming it as the thing that broke).
    assert!(
        !VIEWS.contains(".password_optional("),
        "the ClearProperty path must never come back (D29)"
    );
}
