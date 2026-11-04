//! The reveal window: a secret, on screen, only while it is focused.
//!
//! Three rules make this window different from every other one
//! (`docs/APP-UX.md` §3):
//!
//! 1. **Nothing is drawn until `WDA_EXCLUDEFROMCAPTURE` is confirmed.** The window
//!    opens showing a placeholder, a background task finds its `HWND` (by owning
//!    process + title, since `windows-reactor` 0.100 exposes no handle) and applies
//!    the affinity; only the read-back success message switches the view to the
//!    secret.
//! 2. **It hides when it loses focus.** A 250 ms chain of background tasks compares
//!    `GetForegroundWindow()` with this window's handle and closes the window as
//!    soon as they differ. Closing drops the [`SecretText`], which wipes it.
//! 3. **The text is not selectable**, so `Ctrl+C` cannot put the secret on the
//!    clipboard behind the 30-second auto-clear's back.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use windows_reactor::*;

use crate::secret::SecretText;
use crate::sys;

use super::tokens as t;
use super::widgets as w;

/// Title of the reveal window; also how its `HWND` is found.
pub const REVEAL_TITLE: &str = "wsecret reveal";

/// How often the focus watch polls, and how long the window may go unfocused at
/// start-up before it closes itself.
const FOCUS_POLL: Duration = Duration::from_millis(250);
const FOCUS_GRACE: Duration = Duration::from_secs(3);

/// How many reveal windows exist right now.
///
/// A window's component cannot message its parent in `windows-reactor` 0.100 (the
/// `LocalSender` is `!Send`, and a new window gets an independent pump), so the
/// count is a process-wide atomic: the shell reads it to refuse a second reveal
/// window and to label the button. It is never a security decision.
static OPEN_REVEALS: AtomicUsize = AtomicUsize::new(0);

/// Whether a reveal window is currently open.
pub fn reveal_window_open() -> bool {
    OPEN_REVEALS.load(Ordering::Relaxed) > 0
}

/// What the reveal window is asked to show.
///
/// `Clone` is required by the toolkit's `Input` contract, and `PartialEq` compares
/// the secret in constant time (`docs/APP-UX.md` §6, API gap 2).
#[derive(Clone, Debug, PartialEq)]
pub struct RevealInput {
    /// The entry name, shown as the window's heading.
    pub name: String,
    /// The decrypted secret. Wiped when the window (and its input) is dropped.
    pub secret: SecretText,
    /// Print one `SMOKE reveal_*` line when the guard resolves and when the window
    /// hides itself. Only ever set by the smoke path (`docs/APP-UX.md` §5).
    pub report: bool,
}

/// Messages the reveal window sends itself.
#[derive(Debug)]
pub enum RevealMsg {
    Guarded(Box<Result<isize, String>>),
    FocusCheck(Box<FocusState>),
    /// The window's light/dark scheme, so the recess is the right tone.
    ColorSchemeChanged(ColorScheme),
}

/// The result of one foreground comparison.
#[derive(Debug)]
pub struct FocusState {
    mine: bool,
}

/// The reveal window's component.
#[derive(Debug)]
pub struct RevealView {
    name: String,
    secret: SecretText,
    guarded: bool,
    guard_error: Option<String>,
    hwnd: isize,
    seen_focus: bool,
    opened: Instant,
    report: bool,
    scheme: ColorScheme,
}

impl Component for RevealView {
    type Input = RevealInput;
    type Message = RevealMsg;

    fn create(input: &RevealInput, context: &ComponentContext<Self>) -> Self {
        OPEN_REVEALS.fetch_add(1, Ordering::Relaxed);
        let _ = context.spawn_background(|_token| {
            // Wait for our own window to exist *with its title applied*, then protect
            // it. Nothing but the outcome crosses back.
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                let hwnd = sys::find_own_window(Some(REVEAL_TITLE));
                if hwnd != sys::NO_HWND && sys::is_visible(hwnd) {
                    let outcome = match sys::exclude_from_capture(hwnd) {
                        Ok(_) => {
                            // Bring it forward so the focus watch has something to
                            // compare against, and so the user sees it.
                            sys::set_foreground(hwnd);
                            Ok(hwnd)
                        }
                        Err(error) => Err(error),
                    };
                    return RevealMsg::Guarded(Box::new(outcome));
                }
                if Instant::now() > deadline {
                    return RevealMsg::Guarded(Box::new(Err(
                        "the reveal window never appeared".to_string()
                    )));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        });

        Self {
            name: input.name.clone(),
            secret: input.secret.clone(),
            guarded: false,
            guard_error: None,
            hwnd: sys::NO_HWND,
            seen_focus: false,
            opened: Instant::now(),
            report: input.report,
            scheme: ColorScheme::Dark,
        }
    }

    fn update(&mut self, message: RevealMsg, context: &ComponentContext<Self>) {
        match message {
            RevealMsg::Guarded(outcome) => match *outcome {
                Ok(hwnd) => {
                    self.hwnd = hwnd;
                    self.guarded = true;
                    if self.report {
                        println!("SMOKE reveal_window=guarded hwnd=0x{hwnd:X}");
                    }
                    self.schedule_focus_check(context);
                }
                Err(error) => {
                    if self.report {
                        println!("SMOKE reveal_window=unguarded reason={error}");
                    }
                    self.guard_error = Some(error);
                    // Keep watching anyway: if the window is alive it still has to
                    // close when the user moves on.
                    self.schedule_focus_check(context);
                }
            },
            RevealMsg::FocusCheck(state) => {
                if state.mine {
                    self.seen_focus = true;
                } else if self.seen_focus || self.opened.elapsed() > FOCUS_GRACE {
                    if self.report {
                        println!(
                            "SMOKE reveal_hidden=focus_lost after_ms={}",
                            self.opened.elapsed().as_millis()
                        );
                    }
                    // Hide by closing: dropping the component drops `SecretText`,
                    // which wipes the secret.
                    let _ = context.window().request_close();
                    return;
                }
                self.schedule_focus_check(context);
            }
            RevealMsg::ColorSchemeChanged(scheme) => self.scheme = scheme,
        }
    }

    fn view(&self, _input: &RevealInput, context: &mut ViewContext<Self>) -> View {
        context.window_title(REVEAL_TITLE);
        context.on_color_scheme(context.callback(RevealMsg::ColorSchemeChanged));
        context.window_visuals(
            WindowVisuals::new()
                // Zero glass: the reveal window shows a secret and is
                // capture-excluded, so it paints no translucent material at all
                // (`docs/UI-REDESIGN.md` §8 C3).
                .backdrop(WindowBackdrop::None)
                .client_size(620.0, 240.0)
                .constraints(WindowConstraints {
                    min_width: Some(420.0),
                    min_height: Some(200.0),
                    max_width: None,
                    max_height: None,
                }),
        );
        let heading = TextBlock::new()
            .text(self.name.clone())
            .font_size(t::SUBTITLE_SIZE)
            .font_weight(t::SUBTITLE_WEIGHT);
        let body = match (&self.guard_error, self.guarded) {
            (Some(error), _) => StackPanel::new().spacing(t::SPACE_2).keyed_children(vec![
                KeyedView::new(
                    "error",
                    TextBlock::new()
                        .text("Screenshot protection could not be applied, so the secret is not shown.")
                        .text_wrapping(TextWrapping::Wrap)
                        .foreground(ThemeBrush::SystemCritical)
                        .font_size(t::BODY_SIZE),
                ),
                KeyedView::new(
                    "detail",
                    TextBlock::new()
                        .text(error.clone())
                        .text_wrapping(TextWrapping::Wrap)
                        .font_size(t::BODY_SIZE),
                ),
            ]),
            (None, false) => StackPanel::new().spacing(t::SPACE_2).keyed_children(vec![KeyedView::new(
                "waiting",
                TextBlock::new()
                    .text("Applying WDA_EXCLUDEFROMCAPTURE before the secret is drawn…")
                    .text_wrapping(TextWrapping::Wrap)
                    .font_size(t::BODY_SIZE),
            )]),
            (None, true) => StackPanel::new().spacing(t::SPACE_2).keyed_children(vec![
                KeyedView::new(
                    "secret",
                    // The secret sits on the opaque recess, never on glass
                    // (`docs/UI-REDESIGN.md` §8 C2): a card fill would put the
                    // glyphs over a translucent material.
                    w::totp_plate(
                        self.scheme,
                        TextBlock::new()
                            .text(self.secret.to_display_string().to_string())
                            .font_size(t::TITLE_SIZE)
                            .font_weight(t::TITLE_WEIGHT)
                            // Not selectable: Ctrl+C would bypass the clipboard policy.
                            .is_text_selection_enabled(false)
                            .text_wrapping(TextWrapping::Wrap),
                    ),
                ),
                KeyedView::new(
                    "hint",
                    w::muted(
                        TextBlock::new()
                            .text("Capture-excluded. This window hides as soon as it loses focus.")
                            .text_wrapping(TextWrapping::Wrap)
                            .font_size(t::CAPTION_SIZE),
                    ),
                ),
            ]),
        };
        Border::new()
            .padding(Thickness::uniform(t::SPACE_4))
            .content(StackPanel::new().spacing(t::SPACE_3).keyed_children(vec![
                KeyedView::new("heading", heading),
                KeyedView::new("body", body),
            ]))
    }
}

impl Drop for RevealView {
    fn drop(&mut self) {
        OPEN_REVEALS.fetch_sub(1, Ordering::Relaxed);
    }
}

impl RevealView {
    /// Queue the next foreground comparison.
    fn schedule_focus_check(&self, context: &ComponentContext<Self>) {
        let hwnd = self.hwnd;
        let _ = context.spawn_background(move |token| {
            if !token.is_cancelled() {
                std::thread::sleep(FOCUS_POLL);
            }
            let mine = hwnd != sys::NO_HWND && sys::foreground_window() == hwnd;
            RevealMsg::FocusCheck(Box::new(FocusState { mine }))
        });
    }
}
