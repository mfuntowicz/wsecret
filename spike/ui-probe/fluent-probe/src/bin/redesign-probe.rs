//! S2 probe for the Win11 redesign (`docs/UI-REDESIGN.md` S0).
//!
//! Mounts the five things the redesign adds and that the pinned toolkit has never
//! drawn here, so the material decision (Acrylic vs Mica) is made on measurement
//! rather than on documentation:
//!
//! 1. a `WindowBackdrop::Acrylic` window (`PROBE_BACKDROP=acrylic|mica|none`);
//! 2. a **full-bleed** chrome bar — a `Border` with a 3 % white fill and a 1 DIP
//!    bottom seam, spanning the client area edge to edge;
//! 3. rows with **no rest fill** (ground), one hovered, one pressed with
//!    `Border::scale(0.985)` + `scale_transition(120 ms)`;
//! 4. a TOTP countdown drawn as a `Rectangle` pair (track + fill) instead of
//!    `ProgressRing`/`ProgressBar`, which are accent-only;
//! 5. the opaque `WELL` recess under the secret mask.
//!
//! It prints `PROBE_*` lines only and closes itself after `PROBE_HOLD_MS`
//! (default 7000). Run it, photograph it with `spike/ui-probe/shotbytitle.ps1`
//! (title `redesign-probe`), and keep the numbers in `docs/UI-DESIGN-IMPL.md`.

use std::time::{Duration, Instant};

use windows_reactor::*;

const TITLE: &str = "redesign-probe";

/// The declared tokens of `docs/UI-REDESIGN.md` §2, copied here on purpose: the
/// probe must not depend on the app (it is a separate workspace).
const CHROME: Color = Color::argb(0x08, 0xFF, 0xFF, 0xFF);
const SEAM: Color = Color::argb(0x4D, 0x00, 0x00, 0x00);
const HOVER: Color = Color::argb(0x0F, 0xFF, 0xFF, 0xFF);
const PRESS: Color = Color::argb(0x1A, 0xFF, 0xFF, 0xFF);
const WELL: Color = Color::rgb(0x1A, 0x1A, 0x1A);
const WELL_LINE: Color = Color::rgb(0x3A, 0x3A, 0x3A);
const TRACK: Color = Color::argb(0x19, 0xFF, 0xFF, 0xFF);
const RIM: Color = Color::argb(0x24, 0xFF, 0xFF, 0xFF);
const MUTED: f64 = 0.62;

struct Probe {
    started: Instant,
    painted: Option<Instant>,
}

#[derive(Debug)]
enum Msg {
    FirstFrame,
    Close,
}

fn variant() -> String {
    std::env::var("PROBE_BACKDROP").unwrap_or_else(|_| "acrylic".to_string())
}

impl Component for Probe {
    type Input = ();
    type Message = Msg;

    fn create(_input: &(), context: &ComponentContext<Self>) -> Self {
        let started = Instant::now();
        let hold = std::env::var("PROBE_HOLD_MS")
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(7000);
        // The first frame is reported once, from a task that returns immediately:
        // window creation, backdrop attachment and the first render all happen
        // before this message is delivered.
        let _ = context.spawn_background(|_token| Msg::FirstFrame);
        let _ = context.spawn_background(move |token| {
            if !token.is_cancelled() {
                std::thread::sleep(Duration::from_millis(hold));
            }
            Msg::Close
        });
        Self {
            started,
            painted: None,
        }
    }

    fn update(&mut self, message: Msg, context: &ComponentContext<Self>) {
        match message {
            Msg::FirstFrame => {
                let paint = self.started.elapsed();
                self.painted = Some(Instant::now());
                println!(
                    "PROBE backdrop={} paint_ms={}",
                    variant(),
                    paint.as_millis()
                );
            }
            Msg::Close => {
                if self.painted.is_none() {
                    println!("PROBE first_frame=false");
                }
                let _ = context.window().request_close();
            }
        }
    }

    fn view(&self, _input: &(), context: &mut ViewContext<Self>) -> View {
        context.window_title(TITLE);
        let backdrop = match variant().as_str() {
            "mica" => WindowBackdrop::Mica,
            "none" => WindowBackdrop::None,
            _ => WindowBackdrop::Acrylic,
        };
        context.window_visuals(
            WindowVisuals::new()
                .backdrop(backdrop)
                .client_size(420.0, 640.0),
        );
        // Full-bleed: nothing pads the root, so the chrome bar reaches both edges.
        Grid::new()
            .rows([GridLength::Auto, GridLength::STAR])
            .children((
                Border::new().grid_row(0).content(self.chrome_bar()),
                Border::new()
                    .grid_row(1)
                    .padding(Thickness::new(16.0, 12.0, 16.0, 16.0))
                    .content(self.body()),
            ))
    }
}

impl Probe {
    fn chrome_bar(&self) -> View {
        let segment = |label: &str, selected: bool| -> View {
            let text = if selected {
                TextBlock::new().text(label).font_size(12.0)
            } else {
                TextBlock::new()
                    .text(label)
                    .font_size(12.0)
                    .opacity(MUTED)
            };
            Border::new()
                .background(if selected {
                    Brush::Solid(Color::rgb(0xF2, 0xF2, 0xF2))
                } else {
                    Brush::Solid(Color::transparent())
                })
                .corner_radius(CornerRadius::uniform(4.0))
                .height(32.0)
                .padding(Thickness::new(12.0, 0.0, 12.0, 0.0))
                .content(text.vertical_alignment(VerticalAlignment::Center))
        };
        let lock = Border::new()
            .background(Brush::Solid(Color::rgb(0xF2, 0xF2, 0xF2)))
            .corner_radius(CornerRadius::uniform(4.0))
            .height(32.0)
            .padding(Thickness::new(12.0, 0.0, 12.0, 0.0))
            .content(
                TextBlock::new()
                    .text("Lock")
                    .font_size(12.0)
                    .vertical_alignment(VerticalAlignment::Center),
            );
        Border::new()
            .background(Brush::Solid(CHROME))
            .border_brush(Brush::Solid(SEAM))
            .border_thickness(Thickness::new(0.0, 0.0, 0.0, 1.0))
            .padding(Thickness::new(16.0, 8.0, 16.0, 8.0))
            .content(
                Grid::new()
                    .columns([
                        GridLength::Auto,
                        GridLength::Auto,
                        GridLength::STAR,
                        GridLength::Auto,
                    ])
                    .column_spacing(8.0)
                    .children((
                        Border::new()
                            .grid_column(0)
                            .content(segment("Vault", true)),
                        Border::new()
                            .grid_column(1)
                            .content(segment("SSH keys", false)),
                        Border::new().grid_column(3).content(lock),
                    )),
            )
    }

    fn card(&self) -> View {
        let head = TextBlock::new().text("card: r8, fill + hairline + rim").font_size(14.0);
        let inner = Border::new()
            .border_brush(Brush::Solid(RIM))
            .border_thickness(Thickness::new(0.0, 1.0, 0.0, 0.0))
            .content(head);
        Border::new()
            .background(ThemeBrush::CardBackground)
            .border_brush(ThemeBrush::CardStroke)
            .border_thickness(Thickness::uniform(1.0))
            .corner_radius(CornerRadius::uniform(8.0))
            .padding(Thickness::uniform(16.0))
            .content(inner)
    }

    fn well(&self) -> View {
        Border::new()
            .background(Brush::Solid(WELL))
            .border_brush(Brush::Solid(WELL_LINE))
            .border_thickness(Thickness::uniform(1.0))
            .corner_radius(CornerRadius::uniform(4.0))
            .height(32.0)
            .padding(Thickness::new(8.0, 0.0, 8.0, 0.0))
            .content(
                TextBlock::new()
                    .text("••••••••")
                    .font_size(14.0)
                    .vertical_alignment(VerticalAlignment::Center),
            )
    }

    fn track(&self, remaining: u64, period: u64) -> View {
        let left = remaining as f64 / period as f64;
        Border::new()
            .background(Brush::Solid(TRACK))
            .corner_radius(CornerRadius::uniform(2.0))
            .height(4.0)
            .content(
                Grid::new()
                    .columns([GridLength::Star(left), GridLength::Star(1.0 - left)])
                    .height(4.0)
                    .children((
                        Border::new().grid_column(0).content(
                            Rectangle::new()
                                .fill(Color::rgb(0xF2, 0xF2, 0xF2))
                                .radius_x(2.0)
                                .radius_y(2.0)
                                .height(4.0),
                        ),
                        Border::new().grid_column(1),
                    )),
            )
    }

    fn row(&self, name: &str, phase: u8) -> View {
        let overlay = match phase {
            1 => Brush::Solid(HOVER),
            2 => Brush::Solid(PRESS),
            _ => Brush::Solid(Color::transparent()),
        };
        let scale = if phase == 2 { 0.985 } else { 1.0 };
        let label = TextBlock::new().text(name).font_size(14.0);
        Border::new()
            .height(40.0)
            .padding(Thickness::new(0.0, 0.0, 0.0, 4.0))
            .content(
                Border::new()
                    .corner_radius(CornerRadius::uniform(4.0))
                    .height(36.0)
                    .scale(scale)
                    .scale_transition(Duration::from_millis(120))
                    .content(
                        Grid::new().rows([GridLength::STAR]).children((
                            Border::new()
                                .background(overlay)
                                .corner_radius(CornerRadius::uniform(4.0)),
                            Border::new()
                                .padding(Thickness::new(8.0, 0.0, 8.0, 0.0))
                                .content(label.vertical_alignment(VerticalAlignment::Center)),
                        )),
                    ),
            )
    }

    fn body(&self) -> View {
        let caption = |text: &str| TextBlock::new().text(text).font_size(12.0).opacity(MUTED);
        StackPanel::new().spacing(12.0).keyed_children(vec![
            KeyedView::new("caption-row", caption("rows: ground at rest, hover 6 %, press 10 % + 0.985")),
            KeyedView::new("row0", self.row("Dev   github", 0)),
            KeyedView::new("row1", self.row("Dev   deploy (hover)", 1)),
            KeyedView::new("row2", self.row("Private   gmail (press)", 2)),
            KeyedView::new("row3", self.row("Games   steam", 0)),
            KeyedView::new("card", self.card()),
            KeyedView::new("caption-well", caption("the opaque well: no glass under a secret")),
            KeyedView::new("well", self.well()),
            KeyedView::new("caption-track", caption("TOTP track: Rectangle pair, 24 s of 30 s")),
            KeyedView::new("track", self.track(24, 30)),
            KeyedView::new("caption-rim", caption("dark theme only: one 1 DIP top rim")),
        ])
    }
}

fn main() -> std::process::ExitCode {
    match App::run_component::<Probe>(()) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!(
                "PROBE_ERR code=0x{:08X} message={}",
                error.code().0 as u32,
                error.message()
            );
            std::process::ExitCode::FAILURE
        }
    }
}
