//! Obsidian-Ink (dark) and Paper-Ink (light) palettes, radius tokens, and `gpui-kit` theme configuration.

use gpui_kit::{
    App, Hsla,
    component::{Theme, ThemeMode},
    rgb, rgba,
};

/// Compact corner radius for small badges, tags, and matrix cells.
pub const RADIUS_SM: f32 = 4.0;
/// Standard corner radius for buttons, inputs, and segmented controls.
pub const RADIUS_MD: f32 = 6.0;
/// Larger corner radius for cards, panes, and trace blocks.
pub const RADIUS_LG: f32 = 8.0;

/// Color tokens for the RAES-128 workbench themes.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct WorkbenchPalette {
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
    pub button_hover: Hsla,
    pub selection: Hsla,
}

/// Backward-compatible alias for the Obsidian-Ink dark palette type.
pub type DarkPalette = WorkbenchPalette;

impl WorkbenchPalette {
    /// Returns the Obsidian-Ink dark palette.
    pub fn dark() -> Self {
        Self {
            canvas: Hsla::from(rgb(0x0D1117)),
            surface: Hsla::from(rgb(0x131922)),
            surface_elevated: Hsla::from(rgb(0x1A222E)),
            surface_recessed: Hsla::from(rgb(0x0A0E14)),
            border: Hsla::from(rgb(0x253041)),
            border_subtle: Hsla::from(rgb(0x1C2533)),
            text_primary: Hsla::from(rgb(0xEDF2F7)),
            text_secondary: Hsla::from(rgb(0x9AA6BA)),
            text_dim: Hsla::from(rgb(0x8594A8)),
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
            button_hover: Hsla::from(rgb(0x232D3D)),
            selection: Hsla::from(rgba(0x10B98140)),
        }
    }

    /// Returns the Paper-Ink light palette.
    pub fn light() -> Self {
        Self {
            canvas: Hsla::from(rgb(0xF8FAFC)),
            surface: Hsla::from(rgb(0xFFFFFF)),
            surface_elevated: Hsla::from(rgb(0xF1F5F9)),
            surface_recessed: Hsla::from(rgb(0xEDF2F7)),
            border: Hsla::from(rgb(0xCBD5E1)),
            border_subtle: Hsla::from(rgb(0xE2E8F0)),
            text_primary: Hsla::from(rgb(0x0F172A)),
            text_secondary: Hsla::from(rgb(0x475569)),
            text_dim: Hsla::from(rgb(0x526075)),
            emerald: Hsla::from(rgb(0x047857)),
            emerald_hover: Hsla::from(rgb(0x065F46)),
            emerald_active: Hsla::from(rgb(0x064E3B)),
            emerald_ink: Hsla::from(rgb(0xFFFFFF)),
            emerald_tint: Hsla::from(rgba(0x0596691F)),
            emerald_border: Hsla::from(rgba(0x05966955)),
            emerald_text: Hsla::from(rgb(0x065F46)),
            amber_tint: Hsla::from(rgba(0xD977061F)),
            amber_border: Hsla::from(rgba(0xD9770655)),
            amber_text: Hsla::from(rgb(0x92400E)),
            danger: Hsla::from(rgb(0xB91C1C)),
            danger_tint: Hsla::from(rgba(0xDC26261A)),
            button_hover: Hsla::from(rgb(0xE2E8F0)),
            selection: Hsla::from(rgba(0x04785730)),
        }
    }

    /// Returns the palette matching `is_dark`.
    pub fn for_theme(is_dark: bool) -> Self {
        if is_dark {
            Self::dark()
        } else {
            Self::light()
        }
    }

    /// Returns the default Obsidian-Ink dark palette.
    pub fn new() -> Self {
        Self::dark()
    }
}

impl Default for WorkbenchPalette {
    fn default() -> Self {
        Self::new()
    }
}

/// Applies the selected `ThemeMode` and corresponding `WorkbenchPalette` tokens to `gpui-kit`.
pub fn apply_theme(mode: ThemeMode, cx: &mut App) {
    Theme::change(mode, None, cx);

    let p = WorkbenchPalette::for_theme(matches!(mode, ThemeMode::Dark));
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
        theme.colors.selection = p.selection;

        theme.colors.primary = p.emerald;
        theme.colors.primary_foreground = p.emerald_ink;
        theme.colors.primary_hover = p.emerald_hover;
        theme.colors.primary_active = p.emerald_active;

        theme.colors.button = p.surface_elevated;
        theme.colors.button_foreground = p.text_primary;
        theme.colors.button_hover = p.button_hover;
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

/// Switches `gpui-kit` to dark mode and applies the Obsidian-Ink palette tokens.
pub fn apply_dark_theme(cx: &mut App) {
    apply_theme(ThemeMode::Dark, cx);
}

/// Switches `gpui-kit` to light mode and applies the Paper-Ink palette tokens.
pub fn apply_light_theme(cx: &mut App) {
    apply_theme(ThemeMode::Light, cx);
}

#[cfg(test)]
mod tests {
    use super::*;
    use gpui_kit::Rgba;

    fn srgb_to_linear(channel: f32) -> f64 {
        let c = f64::from(channel).clamp(0.0, 1.0);
        if c <= 0.04045 {
            c / 12.92
        } else {
            ((c + 0.055) / 1.055).powf(2.4)
        }
    }

    fn relative_luminance(c: Rgba) -> f64 {
        0.2126 * srgb_to_linear(c.r) + 0.7152 * srgb_to_linear(c.g) + 0.0722 * srgb_to_linear(c.b)
    }

    fn composite_over(fg: Hsla, bg: Rgba) -> Rgba {
        let f = fg.to_rgb();
        let alpha = f.a.clamp(0.0, 1.0);
        Rgba {
            r: f.r * alpha + bg.r * (1.0 - alpha),
            g: f.g * alpha + bg.g * (1.0 - alpha),
            b: f.b * alpha + bg.b * (1.0 - alpha),
            a: 1.0,
        }
    }

    fn contrast_ratio(fg: Rgba, bg: Rgba) -> f64 {
        let l1 = relative_luminance(fg);
        let l2 = relative_luminance(bg);
        let (lighter, darker) = if l1 >= l2 { (l1, l2) } else { (l2, l1) };
        (lighter + 0.05) / (darker + 0.05)
    }

    fn assert_palette_wcag_aa(mode: &str, p: &WorkbenchPalette) {
        let canvas = p.canvas.to_rgb();
        let surface = p.surface.to_rgb();
        let surface_elevated = p.surface_elevated.to_rgb();
        let surface_recessed = p.surface_recessed.to_rgb();
        let emerald = p.emerald.to_rgb();
        let emerald_hover = p.emerald_hover.to_rgb();
        let emerald_active = p.emerald_active.to_rgb();
        let danger = p.danger.to_rgb();
        let button_hover = p.button_hover.to_rgb();

        let emerald_on_surface = composite_over(p.emerald_tint, surface);
        let emerald_on_elevated = composite_over(p.emerald_tint, surface_elevated);
        let emerald_on_recessed = composite_over(p.emerald_tint, surface_recessed);
        let amber_on_surface = composite_over(p.amber_tint, surface);
        let amber_on_elevated = composite_over(p.amber_tint, surface_elevated);
        let amber_on_recessed = composite_over(p.amber_tint, surface_recessed);
        let danger_on_canvas = composite_over(p.danger_tint, canvas);

        let pairs = [
            ("text_primary on canvas", p.text_primary.to_rgb(), canvas),
            ("text_primary on surface", p.text_primary.to_rgb(), surface),
            (
                "text_primary on surface_elevated",
                p.text_primary.to_rgb(),
                surface_elevated,
            ),
            (
                "text_primary on surface_recessed",
                p.text_primary.to_rgb(),
                surface_recessed,
            ),
            (
                "text_primary on button_hover",
                p.text_primary.to_rgb(),
                button_hover,
            ),
            (
                "text_primary on emerald_tint/surface",
                p.text_primary.to_rgb(),
                emerald_on_surface,
            ),
            (
                "text_primary on amber_tint/surface",
                p.text_primary.to_rgb(),
                amber_on_surface,
            ),
            (
                "text_secondary on canvas",
                p.text_secondary.to_rgb(),
                canvas,
            ),
            (
                "text_secondary on surface",
                p.text_secondary.to_rgb(),
                surface,
            ),
            (
                "text_secondary on surface_elevated",
                p.text_secondary.to_rgb(),
                surface_elevated,
            ),
            (
                "text_secondary on surface_recessed",
                p.text_secondary.to_rgb(),
                surface_recessed,
            ),
            ("text_dim on canvas", p.text_dim.to_rgb(), canvas),
            ("text_dim on surface", p.text_dim.to_rgb(), surface),
            (
                "text_dim on surface_elevated",
                p.text_dim.to_rgb(),
                surface_elevated,
            ),
            (
                "text_dim on surface_recessed",
                p.text_dim.to_rgb(),
                surface_recessed,
            ),
            (
                "text_dim on danger_tint/canvas",
                p.text_dim.to_rgb(),
                danger_on_canvas,
            ),
            ("emerald_ink on emerald", p.emerald_ink.to_rgb(), emerald),
            (
                "emerald_ink on emerald_hover",
                p.emerald_ink.to_rgb(),
                emerald_hover,
            ),
            (
                "emerald_ink on emerald_active",
                p.emerald_ink.to_rgb(),
                emerald_active,
            ),
            ("emerald_text on surface", p.emerald_text.to_rgb(), surface),
            (
                "emerald_text on surface_recessed",
                p.emerald_text.to_rgb(),
                surface_recessed,
            ),
            (
                "emerald_text on emerald_tint/surface",
                p.emerald_text.to_rgb(),
                emerald_on_surface,
            ),
            (
                "emerald_text on emerald_tint/surface_elevated",
                p.emerald_text.to_rgb(),
                emerald_on_elevated,
            ),
            (
                "emerald_text on emerald_tint/surface_recessed",
                p.emerald_text.to_rgb(),
                emerald_on_recessed,
            ),
            ("amber_text on surface", p.amber_text.to_rgb(), surface),
            (
                "amber_text on amber_tint/surface",
                p.amber_text.to_rgb(),
                amber_on_surface,
            ),
            (
                "amber_text on amber_tint/surface_elevated",
                p.amber_text.to_rgb(),
                amber_on_elevated,
            ),
            (
                "amber_text on amber_tint/surface_recessed",
                p.amber_text.to_rgb(),
                amber_on_recessed,
            ),
            (
                "amber_text on surface_recessed",
                p.amber_text.to_rgb(),
                surface_recessed,
            ),
            (
                "danger on danger_tint/canvas",
                p.danger.to_rgb(),
                danger_on_canvas,
            ),
            ("canvas on danger", canvas, danger),
        ];

        for (label, fg, bg) in pairs {
            let ratio = contrast_ratio(fg, bg);
            assert!(
                ratio >= 4.5,
                "[{mode}] {label} contrast ratio {ratio:.2}:1 is below WCAG AA 4.5:1"
            );
        }
    }

    #[test]
    fn text_dim_matches_wcag_aa_hex() {
        let p = DarkPalette::new();
        assert_eq!(p.text_dim, Hsla::from(rgb(0x8594A8)));
    }

    #[test]
    fn all_active_text_background_pairs_meet_wcag_aa() {
        assert_palette_wcag_aa("dark", &WorkbenchPalette::dark());
        assert_palette_wcag_aa("light", &WorkbenchPalette::light());
    }

    #[test]
    fn radius_scale_and_for_theme_select_expected_palettes() {
        assert!(RADIUS_SM < RADIUS_MD && RADIUS_MD < RADIUS_LG);
        assert_eq!(WorkbenchPalette::for_theme(true), WorkbenchPalette::dark());
        assert_eq!(
            WorkbenchPalette::for_theme(false),
            WorkbenchPalette::light()
        );
        assert_eq!(DarkPalette::new(), WorkbenchPalette::dark());
    }
}
