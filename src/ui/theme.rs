//! Obsidian-Ink dark palette and `gpui-kit` theme configuration.

use gpui_kit::{
    App, Hsla,
    component::{Theme, ThemeMode},
    rgb, rgba,
};

/// Color tokens for the Obsidian-Ink dark theme.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DarkPalette {
    pub canvas: Hsla,
    pub surface: Hsla,
    pub surface_elevated: Hsla,
    pub surface_recessed: Hsla,
    pub border: Hsla,
    pub border_subtle: Hsla,
    pub text_primary: Hsla,
    pub text_secondary: Hsla,
    pub text_dim: Hsla,
    pub emerald: Hsla,
    pub emerald_hover: Hsla,
    pub emerald_active: Hsla,
    pub emerald_ink: Hsla,
    pub emerald_tint: Hsla,
    pub emerald_border: Hsla,
    pub emerald_text: Hsla,
    pub amber_tint: Hsla,
    pub amber_border: Hsla,
    pub amber_text: Hsla,
    pub danger: Hsla,
    pub danger_tint: Hsla,
}

impl DarkPalette {
    /// Returns the Obsidian-Ink dark palette.
    pub fn new() -> Self {
        Self {
            canvas: Hsla::from(rgb(0x0D1117)),
            surface: Hsla::from(rgb(0x131922)),
            surface_elevated: Hsla::from(rgb(0x1A222E)),
            surface_recessed: Hsla::from(rgb(0x0A0E14)),
            border: Hsla::from(rgb(0x253041)),
            border_subtle: Hsla::from(rgb(0x1C2533)),
            text_primary: Hsla::from(rgb(0xEDF2F7)),
            text_secondary: Hsla::from(rgb(0x9AA6BA)),
            text_dim: Hsla::from(rgb(0x6E7C91)),
            emerald: Hsla::from(rgb(0x10B981)),
            emerald_hover: Hsla::from(rgb(0x22C990)),
            emerald_active: Hsla::from(rgb(0x0C9B6B)),
            emerald_ink: Hsla::from(rgb(0x06241B)),
            emerald_tint: Hsla::from(rgba(0x10B98128)),
            emerald_border: Hsla::from(rgba(0x10B98166)),
            emerald_text: Hsla::from(rgb(0x6EE7B7)),
            amber_tint: Hsla::from(rgba(0xF59E0B22)),
            amber_border: Hsla::from(rgba(0xF59E0B55)),
            amber_text: Hsla::from(rgb(0xFCD34D)),
            danger: Hsla::from(rgb(0xF87171)),
            danger_tint: Hsla::from(rgba(0xEF444424)),
        }
    }
}

impl Default for DarkPalette {
    fn default() -> Self {
        Self::new()
    }
}

/// Switches `gpui-kit` to dark mode and applies the Obsidian-Ink palette tokens.
pub fn apply_dark_theme(cx: &mut App) {
    Theme::change(ThemeMode::Dark, None, cx);

    let p = DarkPalette::new();
    Theme::update(cx, |theme| {
        theme.colors.background = p.canvas;
        theme.colors.foreground = p.text_primary;

        theme.colors.secondary = p.surface;
        theme.colors.secondary_foreground = p.text_primary;
        theme.colors.secondary_hover = p.surface_elevated;
        theme.colors.secondary_active = p.surface_elevated;

        theme.colors.muted = p.surface_recessed;
        theme.colors.muted_foreground = p.text_secondary;

        theme.colors.accent = p.surface_elevated;
        theme.colors.accent_foreground = p.text_primary;

        theme.colors.border = p.border;
        theme.colors.input = p.border;
        theme.colors.ring = p.emerald;
        theme.colors.caret = p.emerald;
        theme.colors.selection = Hsla::from(rgba(0x10B98140));

        theme.colors.primary = p.emerald;
        theme.colors.primary_foreground = p.emerald_ink;
        theme.colors.primary_hover = p.emerald_hover;
        theme.colors.primary_active = p.emerald_active;

        theme.colors.button = p.surface_elevated;
        theme.colors.button_foreground = p.text_primary;
        theme.colors.button_hover = Hsla::from(rgb(0x232D3D));
        theme.colors.button_active = p.surface;

        theme.colors.button_primary = p.emerald;
        theme.colors.button_primary_foreground = p.emerald_ink;
        theme.colors.button_primary_hover = p.emerald_hover;
        theme.colors.button_primary_active = p.emerald_active;

        theme.colors.danger = p.danger;
        theme.colors.danger_foreground = p.canvas;

        theme.colors.scrollbar = p.canvas;
        theme.colors.scrollbar_thumb = p.border;
        theme.colors.scrollbar_thumb_hover = p.text_dim;
    });
}
