use std::path::{Path, PathBuf};

use gpui_kit::{
    App, AppContext, ClipboardItem, Context, Div, ElementId, Entity, FocusHandle,
    IntoElement, KeyBinding, ParentElement, PathPromptOptions, Render, Role, SharedString, Styled,
    TestSupportExt, Window, div, prelude::*, px, relative,
};
use gpui_kit::component::{
    ActiveTheme, Disableable, Sizable, StyledExt, ThemeMode,
    button::{Button, ButtonVariants as _},
    h_flex,
    input::{Enter as InputEnter, Input, InputState, Textarea, TextareaState},
    scroll::ScrollableElement,
    v_flex,
};

use crate::aes::{CipherMode, FirstBlockModeTrace, PaddingMode, format_trace_text};
use crate::ui::controller::{
    CiphertextFormat, CryptoRequest, KeyFormat, PlaintextFormat, STANDARD_TEST_VECTORS,
    TestVectorPreset, generate_random_hex_16, run_decrypt, run_encrypt,
};
use crate::ui::file_crypto::{
    FileCryptoRequest, MAX_FILE_SIZE_BYTES, decrypt_file, encrypt_file, suggested_output_path,
};
use crate::ui::theme::{RADIUS_LG, RADIUS_MD, RADIUS_SM, WorkbenchPalette, apply_theme};
use crate::ui::trace_view::render_visual_trace;

gpui_kit::actions!(
    raes_128,
    [
        SwitchToTextTab,
        SwitchToFileTab,
        SwitchToTraceTab,
        TriggerPrimaryAction,
        ToggleSidebar,
    ]
);

/// Registers global keyboard shortcuts for the `RaesApp` key context.
pub fn register_keybindings(cx: &mut App) {
    cx.bind_keys([
        KeyBinding::new("ctrl-1", SwitchToTextTab, Some("RaesApp")),
        KeyBinding::new("cmd-1", SwitchToTextTab, Some("RaesApp")),
        KeyBinding::new("ctrl-2", SwitchToFileTab, Some("RaesApp")),
        KeyBinding::new("cmd-2", SwitchToFileTab, Some("RaesApp")),
        KeyBinding::new("ctrl-3", SwitchToTraceTab, Some("RaesApp")),
        KeyBinding::new("cmd-3", SwitchToTraceTab, Some("RaesApp")),
        KeyBinding::new("ctrl-enter", TriggerPrimaryAction, Some("RaesApp")),
        KeyBinding::new("cmd-enter", TriggerPrimaryAction, Some("RaesApp")),
        KeyBinding::new("ctrl-b", ToggleSidebar, Some("RaesApp")),
        KeyBinding::new("cmd-b", ToggleSidebar, Some("RaesApp")),
    ]);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WorkspaceTab {
    Text,
    File,
    Trace,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileBusyState {
    Encrypting,
    Decrypting,
}

#[derive(Debug, Clone)]
struct LastFileSummary {
    encrypt_op: bool,
    mode: CipherMode,
    input_bytes: usize,
    output_bytes: usize,
    output_path: PathBuf,
}

/// Interactive desktop application view for pure-Rust AES-128 encryption and decryption.
pub struct RaesApp {
    focus_handle: FocusHandle,
    active_tab: WorkspaceTab,
    sidebar_collapsed: bool,
    mode: CipherMode,
    padding_mode: PaddingMode,
    key_format: KeyFormat,
    iv_format: KeyFormat,
    plaintext_format: PlaintextFormat,
    ciphertext_format: CiphertextFormat,
    key_input: Entity<InputState>,
    iv_input: Entity<InputState>,
    input_text: Entity<TextareaState>,
    output_text: Entity<TextareaState>,
    file_input_path: Entity<InputState>,
    file_output_path: Entity<InputState>,
    file_busy: Option<FileBusyState>,
    last_file_summary: Option<LastFileSummary>,
    last_trace: Option<FirstBlockModeTrace>,
    trace_show_all_rounds: bool,
    trace_show_round_keys: bool,
    status_message: SharedString,
    status_is_error: bool,
}

impl RaesApp {
    /// Creates a new `RaesApp` view with default CBC mode and initialized text inputs.
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let focus_handle = cx.focus_handle();
        window.focus(&focus_handle, cx);

        let key_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("16-byte UTF-8 key or 32-char hex"));
        let iv_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("32-char hex IV or 16-byte UTF-8"));
        let input_text = cx.new(|cx| {
            TextareaState::new(window, cx)
                .placeholder("Enter plaintext to encrypt or ciphertext to decrypt...")
        });
        let output_text = cx.new(|cx| {
            TextareaState::new(window, cx)
                .placeholder("Result will appear here...")
        });
        let file_input_path = cx.new(|cx| {
            InputState::new(window, cx).placeholder("Path to input file on disk...")
        });
        let file_output_path = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Path to output file (leave blank to auto-suggest)...")
        });

        Self {
            focus_handle,
            active_tab: WorkspaceTab::Text,
            sidebar_collapsed: false,
            mode: CipherMode::Cbc,
            padding_mode: PaddingMode::Pkcs7,
            key_format: KeyFormat::Utf8,
            iv_format: KeyFormat::Hex,
            plaintext_format: PlaintextFormat::Utf8,
            ciphertext_format: CiphertextFormat::Hex,
            key_input,
            iv_input,
            input_text,
            output_text,
            file_input_path,
            file_output_path,
            file_busy: None,
            last_file_summary: None,
            last_trace: None,
            trace_show_all_rounds: false,
            trace_show_round_keys: false,
            status_message: "Ready".into(),
            status_is_error: false,
        }
    }

    fn set_status(&mut self, message: impl Into<SharedString>, is_error: bool) {
        self.status_message = message.into();
        self.status_is_error = is_error;
    }

    fn switch_tab(&mut self, tab: WorkspaceTab, cx: &mut Context<Self>) {
        self.active_tab = tab;
        cx.notify();
    }

    fn toggle_sidebar(&mut self, cx: &mut Context<Self>) {
        self.sidebar_collapsed = !self.sidebar_collapsed;
        let status = if self.sidebar_collapsed {
            "Sidebar hidden"
        } else {
            "Sidebar shown"
        };
        self.set_status(status, false);
        cx.notify();
    }

    fn trigger_primary_action(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        match self.active_tab {
            WorkspaceTab::Text => self.run_operation(true, window, cx),
            WorkspaceTab::File => {
                if self.file_busy.is_none() {
                    self.run_file_operation(true, window, cx);
                }
            }
            WorkspaceTab::Trace => {}
        }
    }

    fn run_operation(&mut self, encrypt_op: bool, window: &mut Window, cx: &mut Context<Self>) {
        let key_text = self.key_input.read(cx).value();
        let iv_text = self.iv_input.read(cx).value();
        let input_text = self.input_text.read(cx).value();

        let req = CryptoRequest {
            mode: self.mode,
            padding: self.padding_mode,
            key_format: self.key_format,
            key_text: key_text.as_ref(),
            iv_format: self.iv_format,
            iv_text: iv_text.as_ref(),
            plaintext_format: self.plaintext_format,
            ciphertext_format: self.ciphertext_format,
            input_text: input_text.as_ref(),
        };

        let result = if encrypt_op {
            run_encrypt(&req)
        } else {
            run_decrypt(&req)
        };

        match result {
            Ok(res) => {
                let output = res.output;
                self.output_text
                    .update(cx, |state, cx| state.set_value(output, window, cx));
                self.last_trace = res.trace;
                let status = if encrypt_op {
                    format!(
                        "Encrypted {} bytes -> {} bytes ({}, {})",
                        res.input_bytes,
                        res.output_bytes,
                        self.mode.name(),
                        self.ciphertext_format.label()
                    )
                } else if res.utf8_fallback_hex {
                    format!(
                        "Decrypted {} bytes -> {} bytes ({}, non-UTF-8 shown as hex)",
                        res.input_bytes,
                        res.output_bytes,
                        self.mode.name()
                    )
                } else {
                    format!(
                        "Decrypted {} bytes -> {} bytes ({})",
                        res.input_bytes,
                        res.output_bytes,
                        self.mode.name()
                    )
                };
                self.set_status(status, false);
            }
            Err(err) => {
                self.set_status(format!("Error: {err}"), true);
            }
        }
        cx.notify();
    }

    fn load_test_vector_preset(
        &mut self,
        preset: TestVectorPreset,
        switch_to_text: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.mode = preset.mode;
        self.padding_mode = preset.padding;
        self.key_format = preset.key_format;
        self.iv_format = preset.iv_format;
        self.plaintext_format = preset.plaintext_format;
        self.ciphertext_format = preset.ciphertext_format;

        self.key_input
            .update(cx, |state, cx| state.set_value(preset.key_text, window, cx));
        self.iv_input
            .update(cx, |state, cx| state.set_value(preset.iv_text, window, cx));
        self.input_text
            .update(cx, |state, cx| state.set_value(preset.plaintext_text, window, cx));
        self.output_text
            .update(cx, |state, cx| state.set_value("", window, cx));

        if switch_to_text {
            self.active_tab = WorkspaceTab::Text;
        }

        self.set_status(
            format!(
                "Loaded preset {} (expected ciphertext: {})",
                preset.label, preset.expected_ciphertext_hex
            ),
            false,
        );
        cx.notify();
    }

    fn apply_test_vector_preset(
        &mut self,
        preset: TestVectorPreset,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.load_test_vector_preset(preset, true, window, cx);
    }

    fn run_trace_empty_demo(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.load_test_vector_preset(STANDARD_TEST_VECTORS[0], false, window, cx);
        self.active_tab = WorkspaceTab::Trace;
        self.run_operation(true, window, cx);
    }

    fn run_file_operation(
        &mut self,
        encrypt_op: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.file_busy.is_some() {
            return;
        }

        let mode = self.mode;
        let key_format = self.key_format;
        let key_text = self.key_input.read(cx).value().to_string();
        let iv_format = self.iv_format;
        let iv_text = self.iv_input.read(cx).value().to_string();
        let in_val = self.file_input_path.read(cx).value();
        let out_val = self.file_output_path.read(cx).value();

        let in_raw = in_val.trim().to_string();
        let out_raw = out_val.trim();

        let output_path = if !in_raw.is_empty() && out_raw.is_empty() {
            let suggested = suggested_output_path(Path::new(&in_raw), encrypt_op);
            let suggested_str = suggested.to_string_lossy().into_owned();
            self.file_output_path
                .update(cx, |state, cx| state.set_value(suggested_str, window, cx));
            suggested
        } else {
            PathBuf::from(out_raw)
        };

        self.file_busy = Some(if encrypt_op {
            FileBusyState::Encrypting
        } else {
            FileBusyState::Decrypting
        });
        let busy_status = if encrypt_op {
            "Encrypting file..."
        } else {
            "Decrypting file..."
        };
        self.set_status(busy_status, false);
        cx.notify();

        cx.spawn_in(window, async move |this, cx| {
            let result = cx
                .background_executor()
                .spawn(async move {
                    let input_path = PathBuf::from(&in_raw);
                    let req = FileCryptoRequest {
                        mode,
                        key_format,
                        key_text: &key_text,
                        iv_format,
                        iv_text: &iv_text,
                        input_path: &input_path,
                        output_path: &output_path,
                    };
                    if encrypt_op {
                        encrypt_file(&req)
                    } else {
                        decrypt_file(&req)
                    }
                })
                .await;

            let _ = this.update_in(cx, |this, _window, cx| {
                this.file_busy = None;
                match result {
                    Ok(res) => {
                        this.last_trace = res.trace;
                        this.last_file_summary = Some(LastFileSummary {
                            encrypt_op,
                            mode,
                            input_bytes: res.input_bytes,
                            output_bytes: res.output_bytes,
                            output_path: res.output_path.clone(),
                        });
                        let verb = if encrypt_op {
                            "Encrypted file"
                        } else {
                            "Decrypted file"
                        };
                        this.set_status(
                            format!(
                                "{verb}: {} bytes -> {} bytes ({}) -> {}",
                                res.input_bytes,
                                res.output_bytes,
                                mode.name(),
                                res.output_path.display()
                            ),
                            false,
                        );
                    }
                    Err(err) => {
                        this.set_status(format!("Error: {err}"), true);
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn browse_input_file(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.file_busy.is_some() {
            return;
        }
        let receiver = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("Select input file".into()),
        });

        cx.spawn_in(window, async move |this, cx| {
            let Ok(result) = receiver.await else {
                return;
            };

            match result {
                Ok(Some(paths)) => {
                    let Some(selected) = paths.into_iter().next() else {
                        return;
                    };
                    let _ = this.update_in(cx, |this, window, cx| {
                        let selected_str = selected.to_string_lossy().into_owned();
                        this.file_input_path
                            .update(cx, |state, cx| state.set_value(selected_str, window, cx));
                        if this.file_output_path.read(cx).value().trim().is_empty() {
                            let suggested = suggested_output_path(&selected, true)
                                .to_string_lossy()
                                .into_owned();
                            this.file_output_path
                                .update(cx, |state, cx| state.set_value(suggested, window, cx));
                        }
                        this.set_status(
                            format!("Selected input file: {}", selected.display()),
                            false,
                        );
                        cx.notify();
                    });
                }
                Ok(None) => {}
                Err(err) => {
                    let _ = this.update_in(cx, |this, _window, cx| {
                        this.set_status(
                            format!("Error: failed to open file picker: {err}"),
                            true,
                        );
                        cx.notify();
                    });
                }
            }
        })
        .detach();
    }

    fn browse_output_file(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.file_busy.is_some() {
            return;
        }
        let out_val = self.file_output_path.read(cx).value();
        let in_val = self.file_input_path.read(cx).value();
        let out_trimmed = out_val.trim();
        let in_trimmed = in_val.trim();

        let dir = non_empty_parent(out_trimmed)
            .or_else(|| non_empty_parent(in_trimmed))
            .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));

        let suggested_name = if !out_trimmed.is_empty() {
            Path::new(out_trimmed)
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
        } else if !in_trimmed.is_empty() {
            suggested_output_path(Path::new(in_trimmed), true)
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
        } else {
            None
        };

        let receiver = cx.prompt_for_new_path(&dir, suggested_name.as_deref());

        cx.spawn_in(window, async move |this, cx| {
            let Ok(result) = receiver.await else {
                return;
            };

            match result {
                Ok(Some(selected)) => {
                    let _ = this.update_in(cx, |this, window, cx| {
                        let selected_str = selected.to_string_lossy().into_owned();
                        this.file_output_path
                            .update(cx, |state, cx| state.set_value(selected_str, window, cx));
                        this.set_status(
                            format!("Selected output file: {}", selected.display()),
                            false,
                        );
                        cx.notify();
                    });
                }
                Ok(None) => {}
                Err(err) => {
                    let _ = this.update_in(cx, |this, _window, cx| {
                        this.set_status(
                            format!("Error: failed to open save dialog: {err}"),
                            true,
                        );
                        cx.notify();
                    });
                }
            }
        })
        .detach();
    }
}

fn non_empty_parent(raw: &str) -> Option<PathBuf> {
    if raw.is_empty() {
        return None;
    }
    Path::new(raw)
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .map(Path::to_path_buf)
}

const fn mode_button_id(mode: CipherMode) -> &'static str {
    match mode {
        CipherMode::Ecb => "mode-ecb",
        CipherMode::Cbc => "mode-cbc",
        CipherMode::Pcbc => "mode-pcbc",
        CipherMode::Cfb => "mode-cfb",
        CipherMode::Ofb => "mode-ofb",
        CipherMode::Ctr => "mode-ctr",
    }
}

fn format_length_indicator(text: &str, format: KeyFormat) -> String {
    match format {
        KeyFormat::Utf8 => format!("{} / 16 bytes", text.len()),
        KeyFormat::Hex => format!("{} / 32 hex chars", text.trim().len()),
    }
}

/// Formats the live 16-byte AES block and padding summary for the text input header.
pub fn format_block_meter(
    input: &str,
    plaintext_format: PlaintextFormat,
    mode: CipherMode,
    padding: PaddingMode,
) -> String {
    let len = match plaintext_format {
        PlaintextFormat::Utf8 => input.len(),
        PlaintextFormat::Hex => {
            let cleaned: String = input
                .chars()
                .filter(|c| !c.is_ascii_whitespace())
                .collect();
            if !cleaned.is_empty()
                && (cleaned.len() % 2 != 0 || cleaned.chars().any(|c| !c.is_ascii_hexdigit()))
            {
                return "Invalid hex".to_string();
            }
            cleaned.len() / 2
        }
    };

    if len == 0 {
        return "0 B · 0 blocks".to_string();
    }

    if !mode.uses_padding() {
        return format!("{len} B · Stream (no pad)");
    }

    match padding {
        PaddingMode::Pkcs7 => {
            let pad = 16 - (len % 16);
            let blocks = (len + pad) / 16;
            let unit = if blocks == 1 { "block" } else { "blocks" };
            format!("{len} B · {blocks} {unit} (+{pad} B PKCS#7)")
        }
        PaddingMode::None => {
            if len % 16 == 0 {
                let blocks = len / 16;
                let unit = if blocks == 1 { "block" } else { "blocks" };
                format!("{len} B · {blocks} {unit} (Raw)")
            } else {
                format!("{len} B · Unaligned (needs 16 B mult)")
            }
        }
    }
}

fn format_byte_size(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KiB ({bytes} B)", bytes as f64 / 1024.0)
    } else {
        format!("{:.2} MiB ({bytes} B)", bytes as f64 / (1024.0 * 1024.0))
    }
}

fn format_file_inspection(path_raw: &str, mode: CipherMode) -> (String, bool) {
    let trimmed = path_raw.trim();
    if trimmed.is_empty() {
        return (
            "Select a source file to inspect its size and AES-128 block layout.".to_string(),
            false,
        );
    }

    let path = Path::new(trimmed);
    match std::fs::metadata(path) {
        Ok(meta) if meta.is_file() => {
            let len = meta.len();
            let size_label = format_byte_size(len);
            let layout_label = if mode.uses_padding() {
                let pad = 16 - (len % 16);
                let blocks = (len + pad) / 16;
                let unit = if blocks == 1 { "block" } else { "blocks" };
                format!("{blocks} {unit} (+{pad} B PKCS#7)")
            } else {
                "Stream (no pad)".to_string()
            };

            if len > MAX_FILE_SIZE_BYTES {
                (
                    format!("Source: {size_label} · {layout_label} · Exceeds 128 MiB limit"),
                    true,
                )
            } else {
                (
                    format!("Source: {size_label} · {layout_label} · Within 128 MiB limit"),
                    false,
                )
            }
        }
        _ => (
            "Path will be validated when encryption or decryption starts.".to_string(),
            false,
        ),
    }
}

fn segmented_track(p: &WorkbenchPalette) -> Div {
    h_flex()
        .gap_0p5()
        .p(px(3.0))
        .rounded(px(RADIUS_MD))
        .bg(p.surface_recessed)
        .border_1()
        .border_color(p.border)
}

fn segment_button(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    active: bool,
    disabled: bool,
) -> Button {
    let btn = Button::new(id).small().label(label).disabled(disabled);
    if active {
        btn.secondary()
    } else {
        btn.ghost()
    }
}

fn section_label(text: impl Into<SharedString>, p: &WorkbenchPalette) -> Div {
    div()
        .text_size(px(12.0))
        .font_semibold()
        .text_color(p.text_primary)
        .child(text.into())
}

impl RaesApp {
    fn render_nav_item(
        &self,
        id: &'static str,
        label: &'static str,
        tab: WorkspaceTab,
        p: &WorkbenchPalette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let active = self.active_tab == tab;
        let indicator = div().w(px(3.0)).h(px(18.0)).rounded(px(RADIUS_SM));
        let indicator = if active {
            indicator.bg(p.emerald)
        } else {
            indicator
        };

        let btn = Button::new(id).small().w_full().label(label);
        let btn = if active {
            btn.secondary()
        } else {
            btn.ghost()
        };

        h_flex()
            .items_center()
            .gap_1p5()
            .w_full()
            .child(indicator)
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .child(btn.on_click(cx.listener(move |this, _, _, cx| {
                        this.switch_tab(tab, cx);
                    }))),
            )
    }

    fn render_mode_row(
        &self,
        modes: [CipherMode; 3],
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        h_flex().gap_1().children(modes.into_iter().map(|mode| {
            segment_button(
                mode_button_id(mode),
                mode.name(),
                self.mode == mode,
                false,
            )
            .flex_1()
            .on_click(cx.listener(move |this, _, _, cx| {
                this.mode = mode;
                this.set_status(format!("Mode set to {}", mode.name()), false);
                cx.notify();
            }))
        }))
    }

    fn render_sidebar(&self, p: &WorkbenchPalette, cx: &mut Context<Self>) -> impl IntoElement {
        let mono_font = cx.theme().mono_font_family.clone();
        let requires_iv = self.mode.requires_iv();
        let uses_padding = self.mode.uses_padding();

        let key_len_text =
            format_length_indicator(self.key_input.read(cx).value().as_ref(), self.key_format);
        let iv_len_text = if requires_iv {
            format_length_indicator(self.iv_input.read(cx).value().as_ref(), self.iv_format)
        } else {
            "Not required".to_string()
        };

        let mut brand_mark = v_flex()
            .id("app-brand-mark")
            .test_support()
            .aria_label("AES-128 4x4 state mark")
            .gap(px(1.5));
        for r in 0..4 {
            let mut row = h_flex().gap(px(1.5));
            for c in 0..4 {
                let cell_color = if r == c { p.emerald } else { p.border };
                row = row.child(div().w(px(3.5)).h(px(3.5)).bg(cell_color));
            }
            brand_mark = brand_mark.child(row);
        }

        div()
            .id("workbench-sidebar")
            .test_support()
            .w(px(308.0))
            .flex_shrink_0()
            .h_full()
            .flex()
            .flex_col()
            .bg(p.surface_recessed)
            .border_r_1()
            .border_color(p.border)
            // Brand Header
            .child(
                div()
                    .px_4()
                    .py_3()
                    .border_b_1()
                    .border_color(p.border_subtle)
                    .child(
                        h_flex()
                            .items_center()
                            .gap_2p5()
                            .child(brand_mark)
                            .child(
                                h_flex()
                                    .items_baseline()
                                    .gap_2()
                                    .child(
                                        div()
                                            .id("app-title")
                                            .test_support()
                                            .aria_label("RAES-128")
                                            .text_size(px(20.0))
                                            .font_semibold()
                                            .text_color(p.text_primary)
                                            .child("RAES-128"),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(12.0))
                                            .text_color(p.text_secondary)
                                            .child("FIPS 197"),
                                    ),
                            ),
                    ),
            )
            // Scrollable Sidebar Body
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .overflow_y_scrollbar()
                    .child(
                        v_flex()
                            .w_full()
                            // Vertical Workspace Navigation
                            .child(
                                v_flex()
                                    .px_3()
                                    .py_2p5()
                                    .gap_1()
                                    .child(self.render_nav_item(
                                        "tab-text",
                                        "Text",
                                        WorkspaceTab::Text,
                                        p,
                                        cx,
                                    ))
                                    .child(self.render_nav_item(
                                        "tab-file",
                                        "File",
                                        WorkspaceTab::File,
                                        p,
                                        cx,
                                    ))
                                    .child(self.render_nav_item(
                                        "tab-trace",
                                        "Trace",
                                        WorkspaceTab::Trace,
                                        p,
                                        cx,
                                    )),
                            )
                            // Cipher Parameters Inspector
                            .child(
                                v_flex()
                                    .px_3p5()
                                    .py_3()
                                    .gap_3()
                                    .border_t_1()
                                    .border_color(p.border_subtle)
                                    // Cipher mode
                                    .child(
                                        v_flex()
                                            .gap_1p5()
                                            .child(
                                                h_flex()
                                                    .justify_between()
                                                    .items_center()
                                                    .child(section_label("Cipher mode", p))
                                                    .child(
                                                        div()
                                                            .text_size(px(11.0))
                                                            .text_color(p.text_dim)
                                                            .child(if requires_iv {
                                                                "IV req."
                                                            } else {
                                                                "No IV"
                                                            }),
                                                    ),
                                            )
                                            .child(
                                                v_flex()
                                                    .gap_1()
                                                    .p(px(3.0))
                                                    .rounded(px(RADIUS_LG))
                                                    .bg(p.canvas)
                                                    .border_1()
                                                    .border_color(p.border)
                                                    .child(self.render_mode_row(
                                                        [
                                                            CipherMode::Ecb,
                                                            CipherMode::Cbc,
                                                            CipherMode::Pcbc,
                                                        ],
                                                        cx,
                                                    ))
                                                    .child(self.render_mode_row(
                                                        [
                                                            CipherMode::Cfb,
                                                            CipherMode::Ofb,
                                                            CipherMode::Ctr,
                                                        ],
                                                        cx,
                                                    )),
                                            ),
                                    )
                                    // Key
                                    .child(
                                        v_flex()
                                            .gap_1p5()
                                            .child(
                                                h_flex()
                                                    .justify_between()
                                                    .items_center()
                                                    .gap_2()
                                                    .child(section_label("Key", p))
                                                    .child(
                                                        segmented_track(p)
                                                            .child(
                                                                segment_button(
                                                                    "key-fmt-utf8",
                                                                    "UTF-8",
                                                                    self.key_format
                                                                        == KeyFormat::Utf8,
                                                                    false,
                                                                )
                                                                .on_click(cx.listener(
                                                                    |this, _, _, cx| {
                                                                        this.key_format =
                                                                            KeyFormat::Utf8;
                                                                        this.set_status(
                                                                            "Key format set to UTF-8 (16 B)",
                                                                            false,
                                                                        );
                                                                        cx.notify();
                                                                    },
                                                                )),
                                                            )
                                                            .child(
                                                                segment_button(
                                                                    "key-fmt-hex",
                                                                    "Hex",
                                                                    self.key_format
                                                                        == KeyFormat::Hex,
                                                                    false,
                                                                )
                                                                .on_click(cx.listener(
                                                                    |this, _, _, cx| {
                                                                        this.key_format =
                                                                            KeyFormat::Hex;
                                                                        this.set_status(
                                                                            "Key format set to Hex (32 chars)",
                                                                            false,
                                                                        );
                                                                        cx.notify();
                                                                    },
                                                                )),
                                                            ),
                                                    ),
                                            )
                                            .child(
                                                h_flex()
                                                    .gap_1p5()
                                                    .items_center()
                                                    .child(
                                                        Input::new(&self.key_input)
                                                            .id("key-input")
                                                            .aria_label("AES-128 Key")
                                                            .flex_1(),
                                                    )
                                                    .child(
                                                        Button::new("btn-gen-key")
                                                            .small()
                                                            .outline()
                                                            .label("Random")
                                                            .accessibility_label(
                                                                "Generate random 128-bit key",
                                                            )
                                                            .on_click(cx.listener(
                                                                |this, _, window, cx| {
                                                                    this.key_format =
                                                                        KeyFormat::Hex;
                                                                    let hex =
                                                                        generate_random_hex_16();
                                                                    this.key_input.update(
                                                                        cx,
                                                                        |state, cx| {
                                                                            state.set_value(
                                                                                hex, window, cx,
                                                                            )
                                                                        },
                                                                    );
                                                                    this.set_status(
                                                                        "Generated random 128-bit key (Hex)",
                                                                        false,
                                                                    );
                                                                    cx.notify();
                                                                },
                                                            )),
                                                    ),
                                            )
                                            .child(
                                                div()
                                                    .text_size(px(12.0))
                                                    .font_family(mono_font.clone())
                                                    .text_color(p.text_secondary)
                                                    .child(key_len_text),
                                            ),
                                    )
                                    // IV / Counter
                                    .child(
                                        v_flex()
                                            .gap_1p5()
                                            .child(
                                                h_flex()
                                                    .justify_between()
                                                    .items_center()
                                                    .gap_2()
                                                    .child(section_label("IV / Counter", p))
                                                    .child(
                                                        segmented_track(p)
                                                            .child(
                                                                segment_button(
                                                                    "iv-fmt-hex",
                                                                    "Hex",
                                                                    self.iv_format
                                                                        == KeyFormat::Hex,
                                                                    !requires_iv,
                                                                )
                                                                .on_click(cx.listener(
                                                                    |this, _, _, cx| {
                                                                        this.iv_format =
                                                                            KeyFormat::Hex;
                                                                        this.set_status(
                                                                            "IV format set to Hex (32 chars)",
                                                                            false,
                                                                        );
                                                                        cx.notify();
                                                                    },
                                                                )),
                                                            )
                                                            .child(
                                                                segment_button(
                                                                    "iv-fmt-utf8",
                                                                    "UTF-8",
                                                                    self.iv_format
                                                                        == KeyFormat::Utf8,
                                                                    !requires_iv,
                                                                )
                                                                .on_click(cx.listener(
                                                                    |this, _, _, cx| {
                                                                        this.iv_format =
                                                                            KeyFormat::Utf8;
                                                                        this.set_status(
                                                                            "IV format set to UTF-8 (16 B)",
                                                                            false,
                                                                        );
                                                                        cx.notify();
                                                                    },
                                                                )),
                                                            ),
                                                    ),
                                            )
                                            .child(
                                                h_flex()
                                                    .gap_1p5()
                                                    .items_center()
                                                    .child(
                                                        Input::new(&self.iv_input)
                                                            .id("iv-input")
                                                            .aria_label("Initialization Vector")
                                                            .disabled(!requires_iv)
                                                            .flex_1(),
                                                    )
                                                    .child(
                                                        Button::new("btn-gen-iv")
                                                            .small()
                                                            .outline()
                                                            .label("Random")
                                                            .accessibility_label(
                                                                "Generate random 128-bit IV",
                                                            )
                                                            .disabled(!requires_iv)
                                                            .on_click(cx.listener(
                                                                |this, _, window, cx| {
                                                                    this.iv_format = KeyFormat::Hex;
                                                                    let hex =
                                                                        generate_random_hex_16();
                                                                    this.iv_input.update(
                                                                        cx,
                                                                        |state, cx| {
                                                                            state.set_value(
                                                                                hex, window, cx,
                                                                            )
                                                                        },
                                                                    );
                                                                    this.set_status(
                                                                        "Generated random 128-bit IV (Hex)",
                                                                        false,
                                                                    );
                                                                    cx.notify();
                                                                },
                                                            )),
                                                    ),
                                            )
                                            .child(
                                                div()
                                                    .text_size(px(12.0))
                                                    .font_family(mono_font)
                                                    .text_color(if requires_iv {
                                                        p.text_secondary
                                                    } else {
                                                        p.text_dim
                                                    })
                                                    .child(iv_len_text),
                                            ),
                                    )
                                    // Padding
                                    .child(
                                        v_flex()
                                            .gap_1p5()
                                            .child(
                                                h_flex()
                                                    .justify_between()
                                                    .items_center()
                                                    .gap_2()
                                                    .child(section_label("Padding", p))
                                                    .child(
                                                        div()
                                                            .text_size(px(11.0))
                                                            .text_color(p.text_dim)
                                                            .child(if !uses_padding {
                                                                "Stream mode"
                                                            } else {
                                                                ""
                                                            }),
                                                    ),
                                            )
                                            .child(
                                                segmented_track(p)
                                                    .w_full()
                                                    .child(
                                                        segment_button(
                                                            "pad-pkcs7",
                                                            PaddingMode::Pkcs7.label(),
                                                            self.padding_mode == PaddingMode::Pkcs7,
                                                            !uses_padding,
                                                        )
                                                        .flex_1()
                                                        .on_click(cx.listener(|this, _, _, cx| {
                                                            this.padding_mode = PaddingMode::Pkcs7;
                                                            this.set_status(
                                                                "Padding set to PKCS#7",
                                                                false,
                                                            );
                                                            cx.notify();
                                                        })),
                                                    )
                                                    .child(
                                                        segment_button(
                                                            "pad-none",
                                                            PaddingMode::None.label(),
                                                            self.padding_mode == PaddingMode::None,
                                                            !uses_padding,
                                                        )
                                                        .flex_1()
                                                        .on_click(cx.listener(|this, _, _, cx| {
                                                            this.padding_mode = PaddingMode::None;
                                                            this.set_status(
                                                                "Padding set to None (Raw)",
                                                                false,
                                                            );
                                                            cx.notify();
                                                        })),
                                                    ),
                                            ),
                                    ),
                            )
                            // Test Vectors List
                            .child(
                                v_flex()
                                    .px_3p5()
                                    .py_3()
                                    .gap_1p5()
                                    .border_t_1()
                                    .border_color(p.border_subtle)
                                    .child(section_label("Test vectors", p))
                                    .children(STANDARD_TEST_VECTORS.into_iter().map(|preset| {
                                        Button::new(SharedString::from(format!(
                                            "preset-{}",
                                            preset.id
                                        )))
                                        .small()
                                        .outline()
                                        .w_full()
                                        .label(format!("{} ({})", preset.label, preset.mode.name()))
                                        .on_click(cx.listener(move |this, _, window, cx| {
                                            this.apply_test_vector_preset(preset, window, cx);
                                        }))
                                    })),
                            ),
                    ),
            )
    }

    fn render_toolbar(&self, p: &WorkbenchPalette, cx: &mut Context<Self>) -> impl IntoElement {
        let uses_padding = self.mode.uses_padding();
        let output_empty = self.output_text.read(cx).value().is_empty();
        let file_busy = self.file_busy.is_some();
        let file_input_empty = self.file_input_path.read(cx).value().trim().is_empty();
        let file_output_empty = self.file_output_path.read(cx).value().trim().is_empty();
        let toggle_label = if self.sidebar_collapsed {
            "Show Sidebar"
        } else {
            "Hide Sidebar"
        };
        let is_dark = cx.theme().is_dark();
        let (theme_label, theme_aria) = if is_dark {
            ("Light", "Switch to Light Theme")
        } else {
            ("Dark", "Switch to Dark Theme")
        };

        let (title, subtitle) = match self.active_tab {
            WorkspaceTab::Text => (
                "Text Cipher",
                format!(
                    "AES-128-{} · {}",
                    self.mode.name(),
                    if uses_padding {
                        self.padding_mode.label()
                    } else {
                        "Stream"
                    }
                ),
            ),
            WorkspaceTab::File => (
                "File Cipher",
                format!(
                    "AES-128-{} · {}",
                    self.mode.name(),
                    if uses_padding {
                        self.padding_mode.label()
                    } else {
                        "Stream"
                    }
                ),
            ),
            WorkspaceTab::Trace => {
                let trace_sub = match &self.last_trace {
                    Some(trace) => format!(
                        "AES-128-{} · {} · Core: {}",
                        trace.mode.name(),
                        trace.operation.label(),
                        trace.block_trace.direction.label()
                    ),
                    None => "No trace captured yet".to_string(),
                };
                ("Step-by-Step Trace", trace_sub)
            }
        };

        let actions = match self.active_tab {
            WorkspaceTab::Text => h_flex()
                .flex_shrink_0()
                .gap_2()
                .items_center()
                .child(
                    Button::new("btn-encrypt")
                        .small()
                        .primary()
                        .label("Encrypt")
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.run_operation(true, window, cx);
                        })),
                )
                .child(
                    Button::new("btn-decrypt")
                        .small()
                        .outline()
                        .label("Decrypt")
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.run_operation(false, window, cx);
                        })),
                )
                .child(
                    Button::new("btn-swap")
                        .small()
                        .ghost()
                        .label("Use Output as Input")
                        .disabled(output_empty)
                        .on_click(cx.listener(|this, _, window, cx| {
                            let output = this.output_text.read(cx).value();
                            this.input_text
                                .update(cx, |state, cx| state.set_value(output, window, cx));
                            this.output_text
                                .update(cx, |state, cx| state.set_value("", window, cx));
                            this.set_status("Moved output to input", false);
                            cx.notify();
                        })),
                )
                .child(
                    Button::new("btn-clear")
                        .small()
                        .ghost()
                        .label("Clear")
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.input_text
                                .update(cx, |state, cx| state.set_value("", window, cx));
                            this.output_text
                                .update(cx, |state, cx| state.set_value("", window, cx));
                            this.set_status("Cleared", false);
                            cx.notify();
                        })),
                )
                .into_any_element(),
            WorkspaceTab::File => h_flex()
                .flex_shrink_0()
                .gap_2()
                .items_center()
                .child(
                    Button::new("btn-file-encrypt")
                        .small()
                        .primary()
                        .label("Encrypt File")
                        .disabled(file_busy)
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.run_file_operation(true, window, cx);
                        })),
                )
                .child(
                    Button::new("btn-file-decrypt")
                        .small()
                        .outline()
                        .label("Decrypt File")
                        .disabled(file_busy)
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.run_file_operation(false, window, cx);
                        })),
                )
                .child(
                    Button::new("btn-file-swap")
                        .small()
                        .ghost()
                        .label("Use Output as Input")
                        .disabled(file_output_empty || file_busy)
                        .on_click(cx.listener(|this, _, window, cx| {
                            let output = this.file_output_path.read(cx).value();
                            this.file_input_path
                                .update(cx, |state, cx| state.set_value(output, window, cx));
                            this.file_output_path
                                .update(cx, |state, cx| state.set_value("", window, cx));
                            this.set_status("Moved output file path to input", false);
                            cx.notify();
                        })),
                )
                .child(
                    Button::new("btn-file-clear")
                        .small()
                        .ghost()
                        .label("Clear Paths")
                        .disabled((file_input_empty && file_output_empty) || file_busy)
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.file_input_path
                                .update(cx, |state, cx| state.set_value("", window, cx));
                            this.file_output_path
                                .update(cx, |state, cx| state.set_value("", window, cx));
                            this.set_status("Cleared file paths", false);
                            cx.notify();
                        })),
                )
                .into_any_element(),
            WorkspaceTab::Trace => {
                let keys_button = Button::new("trace-toggle-keys")
                    .small()
                    .label("Round Keys");
                let keys_button = if self.trace_show_round_keys {
                    keys_button.secondary()
                } else {
                    keys_button.outline()
                };

                h_flex()
                    .flex_shrink_0()
                    .gap_2()
                    .items_center()
                    .child(
                        segmented_track(p)
                            .child(
                                segment_button(
                                    "trace-mode-summary",
                                    "Initial / R1 / Final",
                                    !self.trace_show_all_rounds,
                                    false,
                                )
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.trace_show_all_rounds = false;
                                    this.set_status(
                                        "Showing summary trace (Initial Round, Round 1, Final Round)",
                                        false,
                                    );
                                    cx.notify();
                                })),
                            )
                            .child(
                                segment_button(
                                    "trace-mode-all",
                                    "All 10 Rounds",
                                    self.trace_show_all_rounds,
                                    false,
                                )
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.trace_show_all_rounds = true;
                                    this.set_status(
                                        "Showing full 10-round trace and all 11 round keys",
                                        false,
                                    );
                                    cx.notify();
                                })),
                            ),
                    )
                    .child(keys_button.on_click(cx.listener(|this, _, _, cx| {
                        this.trace_show_round_keys = !this.trace_show_round_keys;
                        if this.trace_show_round_keys {
                            this.set_status("Showing expanded round keys", false);
                        } else {
                            this.set_status("Hidden expanded round keys", false);
                        }
                        cx.notify();
                    })))
                    .child(
                        Button::new("btn-copy-trace")
                            .small()
                            .outline()
                            .label("Copy Trace")
                            .disabled(self.last_trace.is_none())
                            .on_click(cx.listener(|this, _, _, cx| {
                                let text = this
                                    .last_trace
                                    .as_ref()
                                    .map(|t| format_trace_text(t, this.trace_show_all_rounds));
                                match text {
                                    Some(text) if !text.is_empty() => {
                                        cx.write_to_clipboard(ClipboardItem::new_string(text));
                                        this.set_status("Copied trace to clipboard", false);
                                    }
                                    _ => {
                                        this.set_status("No trace to copy", false);
                                    }
                                }
                                cx.notify();
                            })),
                    )
                    .into_any_element()
            }
        };

        h_flex()
            .h(px(52.0))
            .flex_shrink_0()
            .w_full()
            .px_5()
            .border_b_1()
            .border_color(p.border)
            .bg(p.surface)
            .justify_between()
            .items_center()
            .gap_3()
            .child(
                h_flex()
                    .flex_shrink_0()
                    .gap_1p5()
                    .items_center()
                    .child(
                        Button::new("btn-toggle-sidebar")
                            .small()
                            .ghost()
                            .label(toggle_label)
                            .accessibility_label(toggle_label)
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.toggle_sidebar(cx);
                            })),
                    )
                    .child(
                        Button::new("btn-toggle-theme")
                            .small()
                            .ghost()
                            .label(theme_label)
                            .accessibility_label(theme_aria)
                            .on_click(cx.listener(move |_this, _, _, cx| {
                                let next_mode = if cx.theme().is_dark() {
                                    ThemeMode::Light
                                } else {
                                    ThemeMode::Dark
                                };
                                apply_theme(next_mode, cx);
                                cx.notify();
                            })),
                    ),
            )
            .child(
                h_flex()
                    .flex_1()
                    .min_w_0()
                    .overflow_hidden()
                    .items_baseline()
                    .gap_3()
                    .child(
                        div()
                            .flex_shrink_0()
                            .text_size(px(15.0))
                            .font_semibold()
                            .text_color(p.text_primary)
                            .child(title),
                    )
                    .child(
                        div()
                            .min_w_0()
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .text_ellipsis()
                            .text_size(px(12.0))
                            .text_color(p.text_secondary)
                            .child(subtitle),
                    ),
            )
            .child(actions)
    }

    fn render_text_workspace(&self, p: &WorkbenchPalette, cx: &mut Context<Self>) -> impl IntoElement {
        let mono_font = cx.theme().mono_font_family.clone();
        let output_empty = self.output_text.read(cx).value().is_empty();
        let meter_text = format_block_meter(
            self.input_text.read(cx).value().as_ref(),
            self.plaintext_format,
            self.mode,
            self.padding_mode,
        );

        h_flex()
            .size_full()
            .min_h_0()
            // Left Pane: Input
            .child(
                v_flex()
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .border_r_1()
                    .border_color(p.border)
                    .child(
                        h_flex()
                            .h(px(40.0))
                            .flex_shrink_0()
                            .px_4()
                            .gap_2()
                            .bg(p.surface)
                            .border_b_1()
                            .border_color(p.border_subtle)
                            .justify_between()
                            .items_center()
                            .child(section_label("Input", p))
                            .child(
                                div()
                                    .id("text-block-meter")
                                    .test_support()
                                    .aria_label(meter_text.clone())
                                    .min_w_0()
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_ellipsis()
                                    .font_family(mono_font.clone())
                                    .text_size(px(12.0))
                                    .text_color(p.text_secondary)
                                    .child(meter_text),
                            )
                            .child(
                                segmented_track(p)
                                    .child(
                                        segment_button(
                                            "pt-fmt-utf8",
                                            PlaintextFormat::Utf8.label(),
                                            self.plaintext_format == PlaintextFormat::Utf8,
                                            false,
                                        )
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.plaintext_format = PlaintextFormat::Utf8;
                                            this.set_status("Plaintext format set to UTF-8", false);
                                            cx.notify();
                                        })),
                                    )
                                    .child(
                                        segment_button(
                                            "pt-fmt-hex",
                                            PlaintextFormat::Hex.label(),
                                            self.plaintext_format == PlaintextFormat::Hex,
                                            false,
                                        )
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.plaintext_format = PlaintextFormat::Hex;
                                            this.set_status("Plaintext format set to Hex", false);
                                            cx.notify();
                                        })),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .id("input-text")
                            .test_support()
                            .flex()
                            .flex_col()
                            .flex_1()
                            .min_h_0()
                            .w_full()
                            .p_3()
                            .bg(p.canvas)
                            .font_family(mono_font.clone())
                            .child(
                                Textarea::new(&self.input_text)
                                    .accessibility_id("input-text")
                                    .aria_label("Input Text")
                                    .appearance(false)
                                    .h(relative(1.0)),
                            ),
                    ),
            )
            // Right Pane: Output
            .child(
                v_flex()
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .child(
                        h_flex()
                            .h(px(40.0))
                            .flex_shrink_0()
                            .px_4()
                            .bg(p.surface)
                            .border_b_1()
                            .border_color(p.border_subtle)
                            .justify_between()
                            .items_center()
                            .child(section_label("Output", p))
                            .child(
                                h_flex()
                                    .gap_2()
                                    .items_center()
                                    .child(
                                        segmented_track(p)
                                            .child(
                                                segment_button(
                                                    "ct-fmt-hex",
                                                    CiphertextFormat::Hex.label(),
                                                    self.ciphertext_format == CiphertextFormat::Hex,
                                                    false,
                                                )
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    this.ciphertext_format = CiphertextFormat::Hex;
                                                    this.set_status(
                                                        "Ciphertext format set to Hex",
                                                        false,
                                                    );
                                                    cx.notify();
                                                })),
                                            )
                                            .child(
                                                segment_button(
                                                    "ct-fmt-base64",
                                                    CiphertextFormat::Base64.label(),
                                                    self.ciphertext_format
                                                        == CiphertextFormat::Base64,
                                                    false,
                                                )
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    this.ciphertext_format =
                                                        CiphertextFormat::Base64;
                                                    this.set_status(
                                                        "Ciphertext format set to Base64",
                                                        false,
                                                    );
                                                    cx.notify();
                                                })),
                                            ),
                                    )
                                    .child(
                                        Button::new("btn-copy")
                                            .small()
                                            .ghost()
                                            .label("Copy Output")
                                            .disabled(output_empty)
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                let text = this.output_text.read(cx).value();
                                                if text.is_empty() {
                                                    this.set_status("Nothing to copy", false);
                                                } else {
                                                    cx.write_to_clipboard(
                                                        ClipboardItem::new_string(text.to_string()),
                                                    );
                                                    this.set_status(
                                                        "Copied output to clipboard",
                                                        false,
                                                    );
                                                }
                                                cx.notify();
                                            })),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .id("output-text")
                            .test_support()
                            .flex()
                            .flex_col()
                            .flex_1()
                            .min_h_0()
                            .w_full()
                            .p_3()
                            .bg(p.canvas)
                            .font_family(mono_font)
                            .child(
                                Textarea::new(&self.output_text)
                                    .accessibility_id("output-text")
                                    .aria_label("Output Text")
                                    .readonly(true)
                                    .appearance(false)
                                    .h(relative(1.0)),
                            ),
                    ),
            )
    }

    fn render_file_workspace(
        &self,
        p: &WorkbenchPalette,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let mono_font = cx.theme().mono_font_family.clone();
        let is_busy = self.file_busy.is_some();
        let sidebar_w = if self.sidebar_collapsed {
            px(0.0)
        } else {
            px(308.0)
        };
        let stage_w = window.viewport_size().width - sidebar_w;
        let stacked = stage_w < px(760.0);

        let source_card = v_flex()
            .id("file-source-card")
            .test_support()
            .p_4()
            .gap_3()
            .rounded(px(RADIUS_LG))
            .bg(p.surface)
            .border_1()
            .border_color(p.border)
            .child(
                v_flex()
                    .gap_1()
                    .child(section_label("Source file", p))
                    .child(
                        div()
                            .text_size(px(12.0))
                            .text_color(p.text_secondary)
                            .child("Choose any binary or text file on disk."),
                    ),
            )
            .child(
                Input::new(&self.file_input_path)
                    .id("file-input-path")
                    .aria_label("Input File Path")
                    .w_full(),
            )
            .child(
                h_flex().child(
                    Button::new("btn-browse-input")
                        .small()
                        .outline()
                        .label("Browse...")
                        .disabled(is_busy)
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.browse_input_file(window, cx);
                        })),
                ),
            );
        let source_card = if stacked {
            source_card.w_full()
        } else {
            source_card.flex_1().min_w_0()
        };

        let center_indicator = v_flex()
            .items_center()
            .justify_center()
            .gap_1()
            .px_1()
            .child(
                div()
                    .text_size(px(18.0))
                    .text_color(p.text_secondary)
                    .child(if stacked { "↓" } else { "→" }),
            )
            .child(
                div()
                    .font_family(mono_font)
                    .text_size(px(12.0))
                    .text_color(p.text_secondary)
                    .child(format!("AES-128-{}", self.mode.name())),
            );

        let dest_card = v_flex()
            .id("file-destination-card")
            .test_support()
            .p_4()
            .gap_3()
            .rounded(px(RADIUS_LG))
            .bg(p.surface_recessed)
            .border_1()
            .border_color(p.border_subtle)
            .child(
                v_flex()
                    .gap_1()
                    .child(section_label("Destination file", p))
                    .child(
                        div()
                            .text_size(px(12.0))
                            .text_color(p.text_secondary)
                            .child("Leave blank to auto-suggest a safe output path."),
                    ),
            )
            .child(
                Input::new(&self.file_output_path)
                    .id("file-output-path")
                    .aria_label("Output File Path")
                    .w_full(),
            )
            .child(
                h_flex().child(
                    Button::new("btn-browse-output")
                        .small()
                        .outline()
                        .label("Save As...")
                        .disabled(is_busy)
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.browse_output_file(window, cx);
                        })),
                ),
            );
        let dest_card = if stacked {
            dest_card.w_full()
        } else {
            dest_card.flex_1().min_w_0()
        };

        let transfer_row = if stacked {
            v_flex()
                .w_full()
                .gap_3()
                .items_center()
                .child(source_card)
                .child(center_indicator)
                .child(dest_card)
                .into_any_element()
        } else {
            h_flex()
                .w_full()
                .gap_4()
                .items_stretch()
                .child(source_card)
                .child(center_indicator)
                .child(dest_card)
                .into_any_element()
        };

        let mut content = v_flex().w_full().p_6().gap_5();
        if let Some(busy) = self.file_busy {
            let msg = match busy {
                FileBusyState::Encrypting => "Encrypting file...",
                FileBusyState::Decrypting => "Decrypting file...",
            };
            content = content.child(
                div()
                    .id("file-busy-banner")
                    .test_support()
                    .aria_label(msg)
                    .w_full()
                    .px_4()
                    .py_2p5()
                    .rounded(px(RADIUS_LG))
                    .bg(p.emerald_tint)
                    .border_1()
                    .border_color(p.emerald_border)
                    .text_size(px(12.0))
                    .font_semibold()
                    .text_color(p.emerald_text)
                    .child(msg),
            );
        }

        let (inspection_text, exceeds_limit) =
            format_file_inspection(self.file_input_path.read(cx).value().as_ref(), self.mode);
        let last_run_text = self.last_file_summary.as_ref().map(|summary| {
            let verb = if summary.encrypt_op {
                "Encrypted"
            } else {
                "Decrypted"
            };
            format!(
                "Last run: {verb} {} B -> {} B (AES-128-{}) -> {}",
                summary.input_bytes,
                summary.output_bytes,
                summary.mode.name(),
                summary.output_path.display(),
            )
        });
        let info_aria = match &last_run_text {
            Some(run) => format!("{inspection_text}\n{run}"),
            None => inspection_text.clone(),
        };

        let mut info_panel = v_flex()
            .id("file-info-panel")
            .test_support()
            .aria_label(info_aria)
            .w_full()
            .gap_2p5()
            .p_4()
            .rounded(px(RADIUS_LG))
            .bg(p.surface)
            .border_1()
            .border_color(p.border)
            .child(section_label("File inspection", p))
            .child(
                div()
                    .text_size(px(12.0))
                    .text_color(if exceeds_limit {
                        p.danger
                    } else {
                        p.text_secondary
                    })
                    .child(inspection_text),
            );

        if let Some(run_text) = last_run_text {
            info_panel = info_panel.child(
                h_flex()
                    .w_full()
                    .pt_2p5()
                    .gap_3()
                    .justify_between()
                    .items_center()
                    .border_t_1()
                    .border_color(p.border_subtle)
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .font_family(cx.theme().mono_font_family.clone())
                            .text_size(px(12.0))
                            .text_color(p.text_primary)
                            .child(run_text),
                    )
                    .child(
                        Button::new("btn-file-view-trace")
                            .small()
                            .outline()
                            .label("Inspect Block-0 Trace")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.switch_tab(WorkspaceTab::Trace, cx);
                            })),
                    ),
            );
        }

        content = content
            .child(transfer_row)
            .child(info_panel)
            .child(
                div()
                    .text_size(px(12.0))
                    .text_color(p.text_secondary)
                    .child(
                        "Supports arbitrary binary files up to 128 MiB. Input files are never overwritten in place; output is written atomically via a temporary file.",
                    ),
            );

        div()
            .flex_1()
            .min_h_0()
            .size_full()
            .overflow_y_scrollbar()
            .child(content)
    }

    fn render_trace_workspace(
        &self,
        p: &WorkbenchPalette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let mono_font = cx.theme().mono_font_family.clone();
        let formatted_trace = self
            .last_trace
            .as_ref()
            .map(|t| format_trace_text(t, self.trace_show_all_rounds))
            .unwrap_or_default();

        let empty_actions = if self.last_trace.is_none() {
            vec![
                Button::new("btn-trace-empty-demo")
                    .small()
                    .primary()
                    .label("Run FIPS 197 App. B Demo")
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.run_trace_empty_demo(window, cx);
                    }))
                    .into_any_element(),
                Button::new("btn-trace-empty-text")
                    .small()
                    .outline()
                    .label("Go to Text Cipher")
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.switch_tab(WorkspaceTab::Text, cx);
                    }))
                    .into_any_element(),
            ]
        } else {
            Vec::new()
        };

        div()
            .id("trace-output")
            .test_support()
            .aria_label("Step-by-Step Trace")
            .aria_value(SharedString::from(formatted_trace))
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .size_full()
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .overflow_y_scrollbar()
                    .p_5()
                    .child(render_visual_trace(
                        self.last_trace.as_ref(),
                        self.trace_show_all_rounds,
                        self.trace_show_round_keys,
                        mono_font,
                        empty_actions,
                        p,
                    )),
            )
    }

    fn render_status_bar(&self, p: &WorkbenchPalette, cx: &Context<Self>) -> impl IntoElement {
        let mono_font = cx.theme().mono_font_family.clone();
        let uses_padding = self.mode.uses_padding();

        let (status_bg, status_border, status_text_color) = if self.status_is_error {
            (p.danger_tint, p.danger, p.danger)
        } else {
            (p.surface, p.border, p.text_secondary)
        };

        let summary = format!(
            "AES-128-{} · {} · {} → {}",
            self.mode.name(),
            if uses_padding {
                self.padding_mode.label()
            } else {
                "Stream"
            },
            self.plaintext_format.label(),
            self.ciphertext_format.label()
        );

        h_flex()
            .h(px(32.0))
            .flex_shrink_0()
            .w_full()
            .px_4()
            .border_t_1()
            .border_color(status_border)
            .bg(status_bg)
            .justify_between()
            .items_center()
            .gap_3()
            .child(
                div()
                    .id("status-message")
                    .role(Role::Status)
                    .test_support()
                    .aria_label(self.status_message.clone())
                    .text_size(px(12.0))
                    .text_color(status_text_color)
                    .child(self.status_message.clone()),
            )
            .child(
                div()
                    .font_family(mono_font)
                    .text_size(px(12.0))
                    .text_color(p.text_dim)
                    .child(summary),
            )
    }
}

impl Render for RaesApp {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let p = WorkbenchPalette::for_theme(cx.theme().is_dark());

        let workspace_content = match self.active_tab {
            WorkspaceTab::Text => self.render_text_workspace(&p, cx).into_any_element(),
            WorkspaceTab::File => self.render_file_workspace(&p, window, cx).into_any_element(),
            WorkspaceTab::Trace => self.render_trace_workspace(&p, cx).into_any_element(),
        };

        let mut main_row = h_flex().flex_1().min_h_0().w_full();
        if !self.sidebar_collapsed {
            main_row = main_row.child(self.render_sidebar(&p, cx));
        }
        main_row = main_row.child(
            div()
                .id("workbench-main")
                .test_support()
                .flex()
                .flex_col()
                .flex_1()
                .min_w_0()
                .min_h_0()
                .h_full()
                .bg(p.canvas)
                .child(self.render_toolbar(&p, cx))
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .flex_1()
                        .min_h_0()
                        .w_full()
                        .child(workspace_content),
                ),
        );

        v_flex()
            .key_context("RaesApp")
            .track_focus(&self.focus_handle)
            .on_action(cx.listener(|this, _: &SwitchToTextTab, _, cx| {
                this.switch_tab(WorkspaceTab::Text, cx);
            }))
            .on_action(cx.listener(|this, _: &SwitchToFileTab, _, cx| {
                this.switch_tab(WorkspaceTab::File, cx);
            }))
            .on_action(cx.listener(|this, _: &SwitchToTraceTab, _, cx| {
                this.switch_tab(WorkspaceTab::Trace, cx);
            }))
            .on_action(cx.listener(|this, _: &TriggerPrimaryAction, window, cx| {
                this.trigger_primary_action(window, cx);
            }))
            .on_action(cx.listener(|this, action: &InputEnter, window, cx| {
                if action.secondary {
                    this.trigger_primary_action(window, cx);
                }
            }))
            .on_action(cx.listener(|this, _: &ToggleSidebar, _, cx| {
                this.toggle_sidebar(cx);
            }))
            .size_full()
            .bg(p.canvas)
            .text_color(p.text_primary)
            // Main Split Row
            .child(main_row)
            // Slim IDE-Style Bottom Status Bar
            .child(self.render_status_bar(&p, cx))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_block_meter_covers_empty_pkcs7_raw_stream_and_hex() {
        assert_eq!(
            format_block_meter("", PlaintextFormat::Utf8, CipherMode::Cbc, PaddingMode::Pkcs7),
            "0 B · 0 blocks"
        );
        assert_eq!(
            format_block_meter(
                "Hello RAES-128!",
                PlaintextFormat::Utf8,
                CipherMode::Cbc,
                PaddingMode::Pkcs7
            ),
            "15 B · 1 block (+1 B PKCS#7)"
        );
        assert_eq!(
            format_block_meter(
                "0123456789abcdef",
                PlaintextFormat::Utf8,
                CipherMode::Cbc,
                PaddingMode::Pkcs7
            ),
            "16 B · 2 blocks (+16 B PKCS#7)"
        );
        assert_eq!(
            format_block_meter(
                "0123456789abcdef",
                PlaintextFormat::Utf8,
                CipherMode::Ecb,
                PaddingMode::None
            ),
            "16 B · 1 block (Raw)"
        );
        assert_eq!(
            format_block_meter(
                "short",
                PlaintextFormat::Utf8,
                CipherMode::Ecb,
                PaddingMode::None
            ),
            "5 B · Unaligned (needs 16 B mult)"
        );
        assert_eq!(
            format_block_meter(
                "Hello RAES-128!",
                PlaintextFormat::Utf8,
                CipherMode::Ctr,
                PaddingMode::Pkcs7
            ),
            "15 B · Stream (no pad)"
        );
        assert_eq!(
            format_block_meter(
                "3243f6a8 885a308d 313198a2 e0370734",
                PlaintextFormat::Hex,
                CipherMode::Ecb,
                PaddingMode::None
            ),
            "16 B · 1 block (Raw)"
        );
        assert_eq!(
            format_block_meter(
                "abc",
                PlaintextFormat::Hex,
                CipherMode::Cbc,
                PaddingMode::Pkcs7
            ),
            "Invalid hex"
        );
        assert_eq!(
            format_block_meter(
                "zzzz",
                PlaintextFormat::Hex,
                CipherMode::Cbc,
                PaddingMode::Pkcs7
            ),
            "Invalid hex"
        );
    }
}
