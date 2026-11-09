//! Typed text roles. Every helper returns `TextBlock` so callers can still add
//! wrapping, trimming, alignment, and selection behavior without restyling it.

use windows_reactor::{AutomationExt, AutomationHeadingLevel, Color, FontWeight, TextBlock};

use super::{palette::Palette, tokens};

fn styled(text: impl Into<String>, size: f64, weight: FontWeight, color: Color) -> TextBlock {
    TextBlock::new()
        .text(text)
        .font_size(size)
        .font_weight(weight)
        .foreground(color)
}

/// Detail title — 32 DIP semibold, Automation heading level 1.
pub fn detail_title(palette: &Palette, text: impl Into<String>) -> TextBlock {
    styled(
        text,
        tokens::DETAIL_TITLE_SIZE,
        tokens::WEIGHT_SEMIBOLD,
        palette.primary_text,
    )
    .automation_heading_level(AutomationHeadingLevel::Level1)
}

/// Pane heading — 28 DIP semibold, Automation heading level 2.
pub fn pane_heading(palette: &Palette, text: impl Into<String>) -> TextBlock {
    styled(
        text,
        tokens::PANE_HEADING_SIZE,
        tokens::WEIGHT_SEMIBOLD,
        palette.primary_text,
    )
    .automation_heading_level(AutomationHeadingLevel::Level2)
}

/// Card/section heading — 20 DIP semibold, Automation heading level 3.
pub fn section_heading(palette: &Palette, text: impl Into<String>) -> TextBlock {
    styled(
        text,
        tokens::SECTION_HEADING_SIZE,
        tokens::WEIGHT_SEMIBOLD,
        palette.primary_text,
    )
    .automation_heading_level(AutomationHeadingLevel::Level3)
}

/// Primary field value — 16 DIP regular.
pub fn value(palette: &Palette, text: impl Into<String>) -> TextBlock {
    styled(
        text,
        tokens::VALUE_SIZE,
        tokens::WEIGHT_REGULAR,
        palette.primary_text,
    )
}

/// Body and item title — 16 DIP regular.
pub fn body(palette: &Palette, text: impl Into<String>) -> TextBlock {
    styled(
        text,
        tokens::BODY_SIZE,
        tokens::WEIGHT_REGULAR,
        palette.primary_text,
    )
}

/// Emphasized body/item title — 16 DIP semibold.
pub fn body_strong(palette: &Palette, text: impl Into<String>) -> TextBlock {
    styled(
        text,
        tokens::BODY_SIZE,
        tokens::WEIGHT_SEMIBOLD,
        palette.primary_text,
    )
}

/// Navigation label — 16 DIP regular.
pub fn navigation(palette: &Palette, text: impl Into<String>) -> TextBlock {
    styled(
        text,
        tokens::NAVIGATION_SIZE,
        tokens::WEIGHT_REGULAR,
        palette.primary_text,
    )
}

/// Selected navigation label — same 16 DIP step, semibold as a non-color cue.
pub fn navigation_selected(palette: &Palette, text: impl Into<String>) -> TextBlock {
    styled(
        text,
        tokens::NAVIGATION_SIZE,
        tokens::WEIGHT_SEMIBOLD,
        palette.primary_text,
    )
}

/// Action label — 16 DIP semibold. Action controls override the foreground for
/// on-accent and disabled variants.
pub fn action(palette: &Palette, text: impl Into<String>) -> TextBlock {
    styled(
        text,
        tokens::ACTION_SIZE,
        tokens::WEIGHT_SEMIBOLD,
        palette.primary_text,
    )
}

/// Supporting/body-secondary copy — 14 DIP regular in secondary ink.
pub fn secondary(palette: &Palette, text: impl Into<String>) -> TextBlock {
    styled(
        text,
        tokens::SECONDARY_SIZE,
        tokens::WEIGHT_REGULAR,
        palette.secondary_text,
    )
}

/// Field label — 13 DIP semibold.
pub fn field_label(palette: &Palette, text: impl Into<String>) -> TextBlock {
    styled(
        text,
        tokens::LABEL_SIZE,
        tokens::WEIGHT_SEMIBOLD,
        palette.primary_text,
    )
}

/// Metadata and timestamps — 12 DIP regular in secondary ink.
pub fn metadata(palette: &Palette, text: impl Into<String>) -> TextBlock {
    styled(
        text,
        tokens::METADATA_SIZE,
        tokens::WEIGHT_REGULAR,
        palette.secondary_text,
    )
}

/// Badge text — 12 DIP semibold.
pub fn badge(palette: &Palette, text: impl Into<String>) -> TextBlock {
    styled(
        text,
        tokens::METADATA_SIZE,
        tokens::WEIGHT_SEMIBOLD,
        palette.primary_text,
    )
}

/// Validation/error text — 13 DIP regular.
pub fn error(palette: &Palette, text: impl Into<String>) -> TextBlock {
    styled(
        text,
        tokens::LABEL_SIZE,
        tokens::WEIGHT_REGULAR,
        palette.error,
    )
}

/// Positive status text — 13 DIP regular.
pub fn success(palette: &Palette, text: impl Into<String>) -> TextBlock {
    styled(
        text,
        tokens::LABEL_SIZE,
        tokens::WEIGHT_REGULAR,
        palette.success,
    )
}

/// Warning status text — 13 DIP regular.
pub fn warning(palette: &Palette, text: impl Into<String>) -> TextBlock {
    styled(
        text,
        tokens::LABEL_SIZE,
        tokens::WEIGHT_REGULAR,
        palette.warning,
    )
}
