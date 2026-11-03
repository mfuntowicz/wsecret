//! Bisecting probe: `PROBE_VARIANT` selects which widget subtree to mount.
//! Findings: `docs/UI-DESIGN-IMPL.md`.

use std::time::Duration;

use windows_reactor::*;

const TITLE: &str = "fluent-probe";

struct Probe {
    enter_hits: u32,
    typed: String,
}

#[derive(Debug)]
enum Msg {
    Enter,
    Typed(String),
    Close,
}

impl Component for Probe {
    type Input = ();
    type Message = Msg;

    fn create(_input: &(), context: &ComponentContext<Self>) -> Self {
        let hold = std::env::var("PROBE_HOLD_MS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(7000);
        let _ = context.spawn_background(move |token| {
            if !token.is_cancelled() {
                std::thread::sleep(Duration::from_millis(hold));
            }
            Msg::Close
        });
        println!("PROBE_MOUNTED variant={}", variant());
        Self {
            enter_hits: 0,
            typed: String::new(),
        }
    }

    fn update(&mut self, message: Msg, context: &ComponentContext<Self>) {
        match message {
            Msg::Enter => {
                self.enter_hits += 1;
                println!("PROBE_ACCEL enter_hits={}", self.enter_hits);
            }
            Msg::Typed(value) => {
                self.typed = value;
                println!("PROBE_TYPED {}", self.typed);
            }
            Msg::Close => {
                println!("PROBE_CLOSING");
                let _ = context.window().request_close();
            }
        }
    }

    fn view(&self, _input: &(), context: &mut ViewContext<Self>) -> View {
        context.window_title(TITLE);
        context.window_visuals(
            WindowVisuals::new()
                .backdrop(WindowBackdrop::Mica)
                .client_size(900.0, 760.0),
        );
        let body = Border::new()
            .padding(Thickness::uniform(16.0))
            .content(self.body(context));
        match variant().as_str() {
            "titlebar" => TitleBar::new()
                .title("fluent-probe")
                .preferred_height(WindowTitleBarHeight::Tall)
                .slots([SlotView::new(TitleBarSlot::Content, body)]),
            _ => body,
        }
    }
}

fn variant() -> String {
    std::env::var("PROBE_VARIANT").unwrap_or_else(|_| "base".to_string())
}

impl Probe {
    fn body(&self, context: &mut ViewContext<Self>) -> View {
        let caption = |text: &str| {
            TextBlock::new()
                .text(text)
                .font_size(11.0)
                .foreground(ThemeBrush::PrimaryText)
        };
        let mut items: Vec<KeyedView> = Vec::new();
        items.push(KeyedView::new(
            "base",
            TextBlock::new().text("base text, weight SEMI_BOLD").font_weight(FontWeight::SEMI_BOLD),
        ));
        let v = variant();
        if v == "glyph" || v == "all" {
            items.push(KeyedView::new(
                "c-glyph",
                caption("glyphs: SymbolIcon | FontIcon | TextBlock glyph"),
            ));
            items.push(KeyedView::new(
                "glyph",
                StackPanel::new()
                    .orientation(Orientation::Horizontal)
                    .spacing(12.0)
                    .children((
                        SymbolIcon::new().symbol(Symbol::Find),
                        SymbolIcon::new().symbol(Symbol::Refresh),
                        SymbolIcon::new().symbol(Symbol::Copy),
                        SymbolIcon::new().symbol(Symbol::Setting),
                        FontIcon::new().glyph("\u{E72E}"),
                        FontIcon::new().glyph("\u{E896}"),
                        FontIcon::new().glyph("\u{E8A9}"),
                        FontIcon::new().glyph("\u{E8C7}"),
                        FontIcon::new().glyph("\u{E945}"),
                        TextBlock::new().text("\u{E72E} \u{E896} \u{E8A9}").font_size(20.0),
                    )),
            ));
        }
        if v == "card" || v == "all" {
            items.push(KeyedView::new(
                "card",
                Border::new()
                    .background(ThemeBrush::CardBackground)
                    .border_brush(ThemeBrush::CardStroke)
                    .border_thickness(Thickness::uniform(1.0))
                    .corner_radius(CornerRadius::uniform(12.0))
                    .opacity_transition(Duration::from_millis(180))
                    .scale_transition(Duration::from_millis(180))
                    .padding(Thickness::uniform(16.0))
                    .content(TextBlock::new().text("card: radius 12, transitions 180 ms")),
            ));
        }
        if v == "list" || v == "all" {
            let rows: Vec<KeyedView> = ["alpha", "beta-totp32", "gamma-ssh"]
                .into_iter()
                .map(|name| {
                    KeyedView::new(
                        name,
                        ListViewItem::new().height(36.0).content(
                            StackPanel::new()
                                .orientation(Orientation::Horizontal)
                                .spacing(8.0)
                                .children((
                                    FontIcon::new().glyph("\u{E72E}"),
                                    TextBlock::new().text(name),
                                )),
                        ),
                    )
                })
                .collect();
            items.push(KeyedView::new(
                "list",
                ListView::new()
                    .selection_mode(ListViewSelectionMode::Single)
                    .collection_slot(ListViewSlot::Items, rows),
            ));
        }
        if v == "infobar" || v == "all" {
            items.push(KeyedView::new(
                "infobar",
                InfoBar::new()
                    .severity(InfoBarSeverity::Error)
                    .is_open(true)
                    .is_closable(true)
                    .title("Could not unlock")
                    .message("inline error, closable"),
            ));
        }
        if v == "glyphs2" {
            let strip = |label: &str, glyph: &str| {
                StackPanel::new()
                    .orientation(Orientation::Horizontal)
                    .spacing(8.0)
                    .children((
                        FontIcon::new().glyph(glyph),
                        TextBlock::new().text(label).font_size(11.0),
                    ))
            };
            items.push(KeyedView::new(
                "glyphs2",
                StackPanel::new().spacing(6.0).children((
                    TextBlock::new().text("reference + candidates").font_size(11.0),
                    StackPanel::new()
                        .orientation(Orientation::Horizontal)
                        .spacing(14.0)
                        .children((
                            strip("E72E lock", "\u{E72E}"),
                            strip("E121", "\u{E121}"),
                            strip("E823", "\u{E823}"),
                            strip("E916", "\u{E916}"),
                            strip("E895", "\u{E895}"),
                            strip("E784", "\u{E784}"),
                            strip("E785", "\u{E785}"),
                            strip("E786", "\u{E786}"),
                        )),
                    StackPanel::new()
                        .orientation(Orientation::Horizontal)
                        .spacing(14.0)
                        .children((
                            strip("E8A7", "\u{E8A7}"),
                            strip("E8B8", "\u{E8B8}"),
                            strip("E8C7", "\u{E8C7}"),
                            strip("E945", "\u{E945}"),
                            strip("E968", "\u{E968}"),
                            strip("E969", "\u{E969}"),
                            strip("E971", "\u{E971}"),
                            strip("E789", "\u{E789}"),
                        )),
                    StackPanel::new()
                        .orientation(Orientation::Horizontal)
                        .spacing(14.0)
                        .children((
                            StackPanel::new().orientation(Orientation::Horizontal).spacing(8.0).children((
                                SymbolIcon::new().symbol(Symbol::Clock),
                                TextBlock::new().text("Sym Clock").font_size(11.0),
                            )),
                            StackPanel::new().orientation(Orientation::Horizontal).spacing(8.0).children((
                                SymbolIcon::new().symbol(Symbol::Sync),
                                TextBlock::new().text("Sym Sync").font_size(11.0),
                            )),
                            StackPanel::new().orientation(Orientation::Horizontal).spacing(8.0).children((
                                SymbolIcon::new().symbol(Symbol::ProtectedDocument),
                                TextBlock::new().text("Sym ProtDoc").font_size(11.0),
                            )),
                            StackPanel::new().orientation(Orientation::Horizontal).spacing(8.0).children((
                                SymbolIcon::new().symbol(Symbol::Link),
                                TextBlock::new().text("Sym Link").font_size(11.0),
                            )),
                        )),
                )),
            ));
        }
        if v == "dialog" {
            items.push(KeyedView::new(
                "dialog",
                ContentDialog::new()
                    .is_open(true)
                    .title("Dialog title")
                    .primary_button_text("Primary")
                    .close_button_text("Close")
                    .on_closed(context.callback(|result: ContentDialogResult| {
                        println!("PROBE_DIALOG {result:?}");
                        Msg::Enter
                    }))
                    .content(TextBlock::new().text("dialog content")),
            ));
        }
        if v == "keys" {
            items.push(KeyedView::new(
                "typed-echo",
                TextBlock::new().text(format!("typed=[{}]", self.typed)),
            ));
            items.push(KeyedView::new(
                "keys-box",
                TextBox::new()
                    .placeholder_text("type here")
                    .text(self.typed.clone())
                    .on_text_changed(context.callback(Msg::Typed)),
            ));
        }
        if v == "appbarbutton" {
            items.push(KeyedView::new(
                "appbarbutton",
                AppBarButton::new()
                    .label("Standalone")
                    .on_click(context.callback(|()| Msg::Enter)),
            ));
        }
        if v == "cmdbar" || v == "cmdbar-bare" || v == "cmdbar-noicon" {
            let bar = match v.as_str() {
                "cmdbar-bare" => CommandBar::new().into(),
                "cmdbar-noicon" => CommandBar::new().slots([SlotView::new(
                    CommandBarSlot::PrimaryCommands,
                    AppBarButton::new()
                        .label("Add")
                        .on_click(context.callback(|()| Msg::Enter)),
                )]),
                _ => CommandBar::new().slots([
                    SlotView::new(
                        CommandBarSlot::PrimaryCommands,
                        AppBarButton::new().label("Refresh").slots([SlotView::new(
                            AppBarButtonSlot::Icon,
                            SymbolIcon::new().symbol(Symbol::Refresh),
                        )]),
                    ),
                    SlotView::new(
                        CommandBarSlot::PrimaryCommands,
                        AppBarButton::new()
                            .label("Add")
                            .on_click(context.callback(|()| Msg::Enter))
                            .slots([SlotView::new(
                                AppBarButtonSlot::Icon,
                                SymbolIcon::new().symbol(Symbol::Add),
                            )]),
                    ),
                ]),
            };
            items.push(KeyedView::new("cmdbar", bar));
        }
        if v == "expander" || v == "all" {
            items.push(KeyedView::new(
                "expander",
                Expander::new().is_expanded(true).slots([
                    SlotView::new(
                        ExpanderSlot::Header,
                        TextBlock::new().text("Add a key (expander header)"),
                    ),
                    SlotView::new(
                        ExpanderSlot::Content,
                        TextBox::new().placeholder_text("expander content textbox"),
                    ),
                ]),
            ));
        }
        if v == "suggest" || v == "all" {
            items.push(KeyedView::new(
                "suggest",
                AutoSuggestBox::new()
                    .placeholder_text("search (AutoSuggestBox)")
                    .items_source(vec!["alpha", "beta", "gamma"]),
            ));
        }
        if v == "progress" || v == "all" {
            items.push(KeyedView::new(
                "progress",
                StackPanel::new()
                    .orientation(Orientation::Horizontal)
                    .spacing(12.0)
                    .children((
                        ProgressRing::new()
                            .minimum(0.0)
                            .maximum(30.0)
                            .value(12.0)
                            .width(32.0)
                            .height(32.0),
                        ProgressRing::new()
                            .is_indeterminate(true)
                            .is_active(true)
                            .width(32.0)
                            .height(32.0),
                        ProgressBar::new()
                            .minimum(0.0)
                            .maximum(30.0)
                            .value(12.0)
                            .width(160.0),
                    )),
            ));
        }
        if v == "accel" || v == "all" {
            items.push(KeyedView::new(
                "accel",
                StackPanel::new()
                    .orientation(Orientation::Horizontal)
                    .spacing(12.0)
                    .children((
                        TextBlock::new().text(format!("enter_hits={}", self.enter_hits)),
                        Button::new()
                            .key_accelerators(KeyAccelerators::new([KeyAccelerator::new(
                                AcceleratorKey::Enter,
                                AcceleratorModifiers::None,
                                context.callback(|()| Msg::Enter),
                            )]))
                            .on_click(context.callback(|()| Msg::Enter))
                            .content("Enter accelerator"),
                        Button::new()
                            .key_accelerators(KeyAccelerators::new([KeyAccelerator::new(
                                AcceleratorKey::R,
                                AcceleratorModifiers::Control,
                                context.callback(|()| Msg::Enter),
                            )]))
                            .on_click(context.callback(|()| Msg::Enter))
                            .content("Ctrl+R accelerator"),
                    )),
            ));
        }
        if v == "nav" || v == "all" {
            items.push(KeyedView::new(
                "nav",
                NavigationView::new()
                    .pane_display_mode(NavigationViewPaneDisplayMode::Left)
                    .open_pane_length(200.0)
                    .is_back_button_visible(NavigationViewBackButtonVisible::Collapsed)
                    .is_pane_toggle_button_visible(false)
                    .height(300.0)
                    .on_selected_tag_changed(context.callback(|tag: Option<String>| {
                        println!("PROBE_NAV {tag:?}");
                        Msg::Enter
                    }))
                    .slots([
                        SlotView::collection(
                            NavigationViewSlot::MenuItems,
                            [
                                KeyedView::new(
                                    "vault",
                                    NavigationViewItem::new().tag("vault").is_selected(true).slots([
                                        SlotView::new(
                                            NavigationViewItemSlot::Icon,
                                            SymbolIcon::new().symbol(Symbol::List),
                                        ),
                                        SlotView::new(
                                            NavigationViewItemSlot::Content,
                                            TextBlock::new().text("Vault"),
                                        ),
                                    ]),
                                ),
                                KeyedView::new(
                                    "ssh",
                                    NavigationViewItem::new().tag("ssh").slots([
                                        SlotView::new(
                                            NavigationViewItemSlot::Icon,
                                            FontIcon::new().glyph("\u{E72E}"),
                                        ),
                                        SlotView::new(
                                            NavigationViewItemSlot::Content,
                                            TextBlock::new().text("SSH keys"),
                                        ),
                                    ]),
                                ),
                            ],
                        ),
                        SlotView::new(
                            NavigationViewSlot::Content,
                            TextBlock::new().text("nav content"),
                        ),
                    ]),
            ));
        }
        StackPanel::new().spacing(12.0).keyed_children(items)
    }
}

fn main() -> std::process::ExitCode {
    match App::run_component::<Probe>(()) {
        Ok(()) => {
            println!("PROBE_OK");
            std::process::ExitCode::SUCCESS
        }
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
