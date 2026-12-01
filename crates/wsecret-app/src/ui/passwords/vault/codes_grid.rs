use super::{Msg, VaultModel};
use crate::ui::passwords::{
    app::{self, PasswordsApp},
    codes::CodeDisplay,
    contracts::SharedState,
    design::{controls, typography, Palette},
};
use windows_reactor::*;

pub fn codes_grid(
    model: &VaultModel,
    shared: &SharedState,
    palette: &Palette,
    width: f64,
    context: &mut ViewContext<PasswordsApp>,
) -> View {
    let columns = if width >= 1250.0 {
        4
    } else if width >= 900.0 {
        3
    } else if width >= 600.0 {
        2
    } else {
        1
    };
    let items = model.visible_items(shared);
    let mut cards = Vec::new();
    for (index, item) in items.iter().enumerate() {
        let id = item.id;
        let code = model.code_view(id);
        let label = code
            .as_ref()
            .map(|code| code.label.as_str())
            .unwrap_or(&item.title);
        let heading = Grid::new()
            .columns([GridLength::Auto, GridLength::STAR])
            .column_spacing(12.0)
            .children((
                Border::new()
                    .grid_column(0)
                    .content(super::view::website_icon(
                        model.code_website(id).unwrap_or(""),
                        palette,
                    )),
                typography::body_strong(palette, super::view::display_name(label))
                    .grid_column(1)
                    .vertical_alignment(VerticalAlignment::Center)
                    .text_trimming(TextTrimming::CharacterEllipsis),
            ));
        let (value, seconds, period, enabled) = match code.as_ref() {
            Some(code) => match &code.display {
                CodeDisplay::Ready(snapshot) => (
                    snapshot
                        .code
                        .as_bytes()
                        .chunks(3)
                        .map(|part| String::from_utf8_lossy(part))
                        .collect::<Vec<_>>()
                        .join(" "),
                    snapshot.remaining_seconds,
                    code.period,
                    true,
                ),
                CodeDisplay::Invalid(_) => ("Unavailable".to_string(), 0, code.period, false),
            },
            None => ("Loading…".to_string(), 0, 30, false),
        };
        let progress = Grid::new()
            .height(6.0)
            .columns([
                GridLength::Star((seconds as f64).max(0.001)),
                GridLength::Star((period.saturating_sub(seconds) as f64).max(0.001)),
            ])
            .children((
                Border::new()
                    .grid_column(0)
                    .background(super::detail::countdown_color(seconds))
                    .corner_radius(3.0),
                Border::new().grid_column(1).background(palette.divider),
            ));
        let card = Button::new()
            .horizontal_alignment(HorizontalAlignment::Stretch)
            .horizontal_content_alignment(HorizontalAlignment::Stretch)
            .is_enabled(enabled)
            .automation_name(format!(
                "Copy code for {}",
                super::view::display_name(label)
            ))
            .on_click(context.callback(move |()| app::Msg::Vault(Msg::CopyCode(id))))
            .content(controls::porcelain_panel(
                palette,
                StackPanel::new().spacing(16.0).children((
                    heading,
                    typography::detail_title(palette, value).font_size(32.0),
                    progress,
                    typography::secondary(
                        palette,
                        if enabled {
                            format!("{seconds}s · Click to copy")
                        } else {
                            "Code unavailable".to_string()
                        },
                    ),
                )),
            ));
        cards.push(
            Border::new()
                .grid_row((index / columns) as i32)
                .grid_column((index % columns) as i32)
                .content(card),
        );
    }
    let rows = items.len().div_ceil(columns).max(1);
    let grid = Grid::new()
        .columns(vec![GridLength::STAR; columns])
        .rows(vec![GridLength::Auto; rows])
        .row_spacing(16.0)
        .column_spacing(16.0)
        .keyed_children(cards.into_iter().enumerate());
    let search = TextBox::new()
        .text(&shared.search_query)
        .placeholder_text("Search codes")
        .height(44.0)
        .automation_name("Search codes")
        .on_text_changed(context.callback(|query: String| app::Msg::Vault(Msg::Search(query))));
    let notice = model
        .notice()
        .map(|notice| notice.message())
        .unwrap_or_default();
    Border::new()
        .background(palette.list)
        .padding(24.0)
        .content(
            Grid::new()
                .rows([GridLength::Auto, GridLength::STAR])
                .row_spacing(20.0)
                .children((
                    StackPanel::new().spacing(12.0).grid_row(0).children((
                        typography::pane_heading(palette, "Codes"),
                        search,
                        typography::secondary(palette, notice),
                    )),
                    ScrollViewer::new()
                        .grid_row(1)
                        .horizontal_scroll_bar_visibility(ScrollBarVisibility::Disabled)
                        .content(grid),
                )),
        )
}
