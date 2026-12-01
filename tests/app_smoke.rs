use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use gpui_kit::test::{TestQueryExt, TestWindowExt};
use gpui_kit::{
    AnyWindowHandle, AppContext, Bounds, Point, TestAppContext, Window, WindowBounds,
    WindowOptions, px, size,
};

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        static DIR_COUNTER: AtomicU64 = AtomicU64::new(0);
        let pid = std::process::id();
        loop {
            let seq = DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!("raes_128_smoke_{label}_{pid}_{seq}"));
            match std::fs::create_dir(&path) {
                Ok(()) => return Self { path },
                Err(err) if err.kind() == ErrorKind::AlreadyExists => continue,
                Err(err) => panic!("failed to create temp dir {}: {err}", path.display()),
            }
        }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn open_test_app_with_size(cx: &mut TestAppContext, width: f32, height: f32) -> AnyWindowHandle {
    cx.update(|cx| {
        gpui_kit::init(cx);
        raes_128::register_keybindings(cx);
        raes_128::apply_dark_theme(cx);
    });

    let (handle, _) = cx.update(|cx| {
        gpui_kit::open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(Bounds {
                    origin: Point::default(),
                    size: size(px(width), px(height)),
                })),
                ..Default::default()
            },
            cx,
            |window, cx| cx.new(|cx| raes_128::RaesApp::new(window, cx)),
        )
        .expect("open test window")
    });

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
    })
    .expect("render initial frame");

    handle
}

fn open_test_app(cx: &mut TestAppContext) -> AnyWindowHandle {
    open_test_app_with_size(cx, 1200., 820.)
}

fn output_text_value(window: &Window) -> String {
    window
        .find_by_label("Output Text")
        .value()
        .expect("output textarea should expose a value")
        .to_string()
}

fn trace_text_value(window: &Window) -> String {
    window
        .find_by_label("Step-by-Step Trace")
        .value()
        .expect("trace textarea should expose a value")
        .to_string()
}

fn status_text(window: &Window) -> String {
    window
        .find("status-message")
        .label()
        .expect("status label should be set")
        .to_string()
}

#[gpui_kit::test]
fn renders_raes_app_shell(cx: &mut TestAppContext) {
    let handle = open_test_app(cx);

    cx.update_window(handle, |_, window, _| {
        let title = window.find("app-title");
        assert!(title.visible());
        assert_eq!(title.label(), Some("RAES-128"));
    })
    .expect("update test window");
}

#[gpui_kit::test]
fn encrypts_and_decrypts_cbc_through_ui(cx: &mut TestAppContext) {
    let handle = open_test_app(cx);

    cx.update_window(handle, |_, window, cx| {
        window.click("key-input", cx);
        window.input("0123456789abcdef", cx);

        window.click("iv-input", cx);
        window.input("000102030405060708090a0b0c0d0e0f", cx);

        window.click("input-text", cx);
        window.input("Hello RAES-128!", cx);

        window.click("btn-encrypt", cx);

        let ciphertext = output_text_value(window);
        assert!(!ciphertext.is_empty(), "ciphertext should not be empty");
        assert!(
            ciphertext.bytes().all(|b| b.is_ascii_hexdigit()),
            "ciphertext should be valid hex, got {ciphertext:?}"
        );

        let status = status_text(window);
        assert!(
            status.starts_with("Encrypted"),
            "expected Encrypted status, got {status:?}"
        );

        window.click("btn-swap", cx);
        window.click("btn-decrypt", cx);

        assert_eq!(output_text_value(window), "Hello RAES-128!");
        let status = status_text(window);
        assert!(
            status.starts_with("Decrypted"),
            "expected Decrypted status, got {status:?}"
        );
    })
    .expect("run cbc ui test");
}

#[gpui_kit::test]
fn encrypts_ecb_without_iv_through_ui(cx: &mut TestAppContext) {
    let handle = open_test_app(cx);

    cx.update_window(handle, |_, window, cx| {
        window.click("mode-ecb", cx);
        assert_eq!(window.find("btn-gen-iv").disabled(), Some(true));
        window.click("iv-input", cx);
        window.input("ignored", cx);
        assert_eq!(window.find("iv-input").value(), Some(""));

        window.click("key-input", cx);
        window.input("0123456789abcdef", cx);

        window.click("input-text", cx);
        window.input("ECB mode test", cx);

        window.click("btn-encrypt", cx);

        let ciphertext = output_text_value(window);
        assert!(!ciphertext.is_empty(), "ECB ciphertext should not be empty");
        let status = status_text(window);
        assert!(
            status.starts_with("Encrypted"),
            "expected Encrypted status, got {status:?}"
        );

        window.click("btn-swap", cx);
        window.click("btn-decrypt", cx);

        assert_eq!(output_text_value(window), "ECB mode test");
    })
    .expect("run ecb ui test");
}

#[gpui_kit::test]
fn shows_error_on_invalid_key_length(cx: &mut TestAppContext) {
    let handle = open_test_app(cx);

    cx.update_window(handle, |_, window, cx| {
        window.click("key-input", cx);
        window.input("short", cx);

        window.click("input-text", cx);
        window.input("hello", cx);

        window.click("btn-encrypt", cx);

        let status = status_text(window);
        assert!(
            status.contains("invalid key length"),
            "expected invalid key length error, got {status:?}"
        );
    })
    .expect("run invalid key length ui test");
}

#[gpui_kit::test]
fn encrypts_and_decrypts_file_through_ui(cx: &mut TestAppContext) {
    let dir = TempDirGuard::new("file_round_trip");
    let source_path = dir.path().join("payload.bin");
    let enc_path = dir.path().join("payload.bin.enc");
    let restored_path = dir.path().join("payload.bin.restored");

    let original_bytes = b"\x00\x01\xffHello binary RAES-128!\xfe\x80";
    std::fs::write(&source_path, original_bytes).expect("write source file");

    let source_str = source_path.to_string_lossy().into_owned();
    let enc_str = enc_path.to_string_lossy().into_owned();
    let restored_str = restored_path.to_string_lossy().into_owned();

    let handle = open_test_app(cx);

    cx.update_window(handle, |_, window, cx| {
        window.click("tab-file", cx);

        window.click("key-input", cx);
        window.input("0123456789abcdef", cx);

        window.click("iv-input", cx);
        window.input("000102030405060708090a0b0c0d0e0f", cx);

        window.click("file-input-path", cx);
        window.input(&source_str, cx);

        window.click("file-output-path", cx);
        window.input(&enc_str, cx);

        window.click("btn-file-encrypt", cx);

        let busy_banner = window.find("file-busy-banner");
        assert!(busy_banner.visible(), "expected file-busy-banner to be visible");
        assert_eq!(busy_banner.label(), Some("Encrypting file..."));
        assert_eq!(window.find("btn-file-encrypt").disabled(), Some(true));
        assert_eq!(window.find("btn-file-decrypt").disabled(), Some(true));
        assert_eq!(window.find("btn-browse-input").disabled(), Some(true));
        assert_eq!(window.find("btn-browse-output").disabled(), Some(true));
    })
    .expect("start file encrypt ui test");

    cx.run_until_parked();

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);

        assert!(
            window.try_find("file-busy-banner").is_none(),
            "file-busy-banner should clear after completion"
        );
        assert_eq!(window.find("btn-file-encrypt").disabled(), None);

        let status = status_text(window);
        assert!(
            status.starts_with("Encrypted file"),
            "expected Encrypted file status, got {status:?}"
        );
        assert!(enc_path.exists(), "encrypted output file should exist");
        let encrypted_bytes = std::fs::read(&enc_path).expect("read encrypted file");
        assert_ne!(
            encrypted_bytes.as_slice(),
            original_bytes,
            "encrypted file bytes should differ from plaintext"
        );

        window.click("btn-file-swap", cx);
        window.click("file-output-path", cx);
        window.input(&restored_str, cx);

        window.click("btn-file-decrypt", cx);
        let busy_banner = window.find("file-busy-banner");
        assert!(busy_banner.visible());
        assert_eq!(busy_banner.label(), Some("Decrypting file..."));
        assert_eq!(window.find("btn-file-decrypt").disabled(), Some(true));
    })
    .expect("start file decrypt ui test");

    cx.run_until_parked();

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);

        assert!(window.try_find("file-busy-banner").is_none());
        let status = status_text(window);
        assert!(
            status.starts_with("Decrypted file"),
            "expected Decrypted file status, got {status:?}"
        );
        let restored_bytes = std::fs::read(&restored_path).expect("read restored file");
        assert_eq!(
            restored_bytes.as_slice(),
            original_bytes,
            "decrypted file bytes should match original bytes"
        );
    })
    .expect("finish file decrypt ui test");
}

#[gpui_kit::test]
fn shows_error_when_file_input_and_output_paths_match(cx: &mut TestAppContext) {
    let dir = TempDirGuard::new("file_same_path");
    let file_path = dir.path().join("do_not_clobber.bin");
    let original_bytes = b"preserve-original-file-contents";
    std::fs::write(&file_path, original_bytes).expect("write source file");

    let file_str = file_path.to_string_lossy().into_owned();
    let handle = open_test_app(cx);

    cx.update_window(handle, |_, window, cx| {
        window.click("tab-file", cx);

        window.click("key-input", cx);
        window.input("0123456789abcdef", cx);

        window.click("iv-input", cx);
        window.input("000102030405060708090a0b0c0d0e0f", cx);

        window.click("file-input-path", cx);
        window.input(&file_str, cx);

        window.click("file-output-path", cx);
        window.input(&file_str, cx);

        window.click("btn-file-encrypt", cx);
    })
    .expect("trigger same-path file encrypt");

    cx.run_until_parked();

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);

        assert!(window.try_find("file-busy-banner").is_none());
        let status = status_text(window);
        assert!(
            status.starts_with("Error:") && status.contains("same file"),
            "expected same-file error status, got {status:?}"
        );
        let after_bytes = std::fs::read(&file_path).expect("read original file");
        assert_eq!(
            after_bytes.as_slice(),
            original_bytes,
            "original file bytes should remain untouched"
        );
    })
    .expect("run same-path error ui test");
}

#[gpui_kit::test]
fn shows_step_by_step_trace_after_encrypt_and_toggles_all_rounds(cx: &mut TestAppContext) {
    let handle = open_test_app(cx);

    cx.update_window(handle, |_, window, cx| {
        window.click("key-input", cx);
        window.input("0123456789abcdef", cx);

        window.click("iv-input", cx);
        window.input("000102030405060708090a0b0c0d0e0f", cx);

        window.click("input-text", cx);
        window.input("Hello RAES-128!", cx);

        window.click("btn-encrypt", cx);
        let enc_status = status_text(window);
        assert!(
            enc_status.starts_with("Encrypted"),
            "expected Encrypted status before tab switch, got {enc_status:?}"
        );
        window.click("tab-trace", cx);

        assert_eq!(status_text(window), enc_status);

        let summary_trace = trace_text_value(window);
        assert!(summary_trace.contains("AES-128-CBC"));
        assert!(summary_trace.contains("Initial Round"));
        assert!(summary_trace.contains("Round 1"));
        assert!(summary_trace.contains("SubBytes"));
        assert!(summary_trace.contains("ShiftRows"));
        assert!(summary_trace.contains("MixColumns"));
        assert!(summary_trace.contains("AddRoundKey"));
        assert!(summary_trace.contains("Final Round"));
        assert!(!summary_trace.contains("Round 5"));

        window.click("trace-mode-all", cx);
        let full_trace = trace_text_value(window);
        assert!(full_trace.contains("Round 5"));
        assert!(full_trace.contains("K5"));

        window.click("trace-mode-summary", cx);
        let back_to_summary = trace_text_value(window);
        assert!(!back_to_summary.contains("Round 5"));
    })
    .expect("run trace encrypt and toggle ui test");
}

#[gpui_kit::test]
fn captures_trace_for_decrypt_and_file_operations(cx: &mut TestAppContext) {
    let dir = TempDirGuard::new("trace_file_ops");
    let source_path = dir.path().join("trace_input.bin");
    let enc_path = dir.path().join("trace_input.bin.enc");
    std::fs::write(&source_path, b"Trace file payload!").expect("write source file");

    let source_str = source_path.to_string_lossy().into_owned();
    let enc_str = enc_path.to_string_lossy().into_owned();
    let handle = open_test_app(cx);

    cx.update_window(handle, |_, window, cx| {
        window.click("key-input", cx);
        window.input("0123456789abcdef", cx);

        window.click("iv-input", cx);
        window.input("000102030405060708090a0b0c0d0e0f", cx);

        window.click("input-text", cx);
        window.input("Hello RAES-128!", cx);

        window.click("btn-encrypt", cx);
        window.click("btn-swap", cx);
        window.click("btn-decrypt", cx);
        window.click("tab-trace", cx);

        let dec_trace = trace_text_value(window);
        assert!(dec_trace.contains("Operation:             Decrypt"));
        assert!(dec_trace.contains("InvSubBytes"));
        assert!(dec_trace.contains("InvShiftRows"));
        assert!(dec_trace.contains("InvMixColumns"));

        window.click("tab-file", cx);
        window.click("file-input-path", cx);
        window.input(&source_str, cx);
        window.click("file-output-path", cx);
        window.input(&enc_str, cx);
        window.click("btn-file-encrypt", cx);
    })
    .expect("start trace file encrypt ui test");

    cx.run_until_parked();

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);
        window.click("tab-trace", cx);

        let file_enc_trace = trace_text_value(window);
        assert!(file_enc_trace.contains("Operation:             Encrypt"));
        assert!(file_enc_trace.contains("SubBytes"));
    })
    .expect("run trace decrypt and file ui test");
}

#[gpui_kit::test]
fn verifies_fips_197_appendix_b_preset_and_raw_block_round_trip(cx: &mut TestAppContext) {
    let handle = open_test_app(cx);

    cx.update_window(handle, |_, window, cx| {
        window.click("preset-fips197-app-b", cx);
        window.click("btn-encrypt", cx);

        assert_eq!(output_text_value(window), "3925841d02dc09fbdc118597196a0b32");

        window.click("tab-trace", cx);
        let trace = trace_text_value(window);
        assert!(trace.contains("AES-128-ECB"));
        assert!(trace.contains("3243f6a8885a308d313198a2e0370734"));
        assert!(trace.contains("3925841d02dc09fbdc118597196a0b32"));
        assert!(trace.contains("d4 e0 b8 1e"));
        assert!(trace.contains("d4bf5d30e0b452aeb84111f11e2798e5"));

        window.click("tab-text", cx);
        window.click("btn-swap", cx);
        window.click("btn-decrypt", cx);

        assert_eq!(output_text_value(window), "3243f6a8885a308d313198a2e0370734");
        let status = status_text(window);
        assert!(
            status.starts_with("Decrypted"),
            "expected Decrypted status, got {status:?}"
        );
        assert!(
            !status.contains("non-UTF-8"),
            "expected hex plaintext decrypt without non-UTF-8 fallback wording, got {status:?}"
        );
    })
    .expect("run fips 197 appendix b preset ui test");
}

#[gpui_kit::test]
fn rejects_unaligned_plaintext_in_none_padding_mode_and_disables_padding_for_ctr(
    cx: &mut TestAppContext,
) {
    let handle = open_test_app(cx);

    cx.update_window(handle, |_, window, cx| {
        window.click("mode-ctr", cx);
        assert_eq!(window.find("pad-pkcs7").disabled(), Some(true));
        assert_eq!(window.find("pad-none").disabled(), Some(true));

        window.click("mode-ecb", cx);
        assert_eq!(window.find("pad-none").disabled(), None);
        window.click("pad-none", cx);

        window.click("key-input", cx);
        window.input("0123456789abcdef", cx);

        window.click("input-text", cx);
        window.input("short", cx);

        window.click("btn-encrypt", cx);

        let status = status_text(window);
        assert!(
            status.starts_with("Error:") && status.contains("invalid plaintext length"),
            "expected invalid plaintext length error, got {status:?}"
        );
    })
    .expect("run none padding error and ctr disable ui test");
}

#[gpui_kit::test]
fn renders_dark_theme_and_visual_trace_explorer(cx: &mut TestAppContext) {
    let handle = open_test_app(cx);

    let is_dark = cx.update(|cx| gpui_kit::component::Theme::global(cx).is_dark());
    assert!(is_dark, "expected dark theme to be active");

    cx.update_window(handle, |_, window, cx| {
        window.click("tab-trace", cx);
        assert!(window.find("trace-empty").visible());

        window.click("tab-text", cx);
        window.click("preset-fips197-app-b", cx);
        window.click("btn-encrypt", cx);
        window.click("tab-trace", cx);

        assert!(window.find("trace-flow").visible());
        assert!(window.find("trace-round-0").visible());
        let round_0_desc = window.find("trace-round-0-desc");
        assert!(round_0_desc.visible());
        assert!(
            round_0_desc.label().is_some_and(|text| text.contains("K0")),
            "expected round 0 description to contain K0, got {:?}",
            round_0_desc.label()
        );
        assert!(window.find("trace-round-1").visible());
        let round_1_desc = window.find("trace-round-1-desc");
        assert!(round_1_desc.visible());
        assert!(
            round_1_desc
                .label()
                .is_some_and(|text| text.contains("SubBytes")),
            "expected round 1 description to contain SubBytes, got {:?}",
            round_1_desc.label()
        );

        let viewport_top = window.find("trace-output").bounds().origin.y;
        let round_10_top = window.find("trace-round-10").bounds().origin.y;
        window.scroll(
            "trace-output",
            gpui_kit::ScrollDelta::Pixels(gpui_kit::point(px(0.), viewport_top - round_10_top)),
            cx,
        );
        assert!(window.find("trace-round-10").visible());
        let round_10_desc = window.find("trace-round-10-desc");
        assert!(round_10_desc.visible());
        assert!(
            round_10_desc
                .label()
                .is_some_and(|text| text.contains("K10")),
            "expected round 10 description to contain K10, got {:?}",
            round_10_desc.label()
        );

        window.scroll(
            "trace-output",
            gpui_kit::ScrollDelta::Pixels(gpui_kit::point(px(0.), px(2000.))),
            cx,
        );
        window.click("trace-toggle-keys", cx);
        assert!(window.find("trace-round-keys").visible());

        window.click("trace-mode-all", cx);
        let viewport_top = window.find("trace-output").bounds().origin.y;
        let round_5_top = window.find("trace-round-5").bounds().origin.y;
        window.scroll(
            "trace-output",
            gpui_kit::ScrollDelta::Pixels(gpui_kit::point(px(0.), viewport_top - round_5_top)),
            cx,
        );
        assert!(window.find("trace-round-5").visible());
    })
    .expect("run dark theme and visual trace explorer ui test");
}

#[gpui_kit::test]
fn renders_split_pane_workbench_layout(cx: &mut TestAppContext) {
    let handle = open_test_app(cx);

    cx.update_window(handle, |_, window, cx| {
        let sidebar = window.find("workbench-sidebar");
        let main = window.find("workbench-main");
        assert!(sidebar.visible());
        assert!(main.visible());
        assert!(
            sidebar.bounds().origin.x < main.bounds().origin.x,
            "expected sidebar left of main stage: sidebar={:?}, main={:?}",
            sidebar.bounds(),
            main.bounds()
        );

        let input_bounds = window.find("input-text").bounds();
        let output_bounds = window.find("output-text").bounds();
        assert!(
            input_bounds.origin.x < output_bounds.origin.x,
            "expected side-by-side input/output panes: input={input_bounds:?}, output={output_bounds:?}"
        );
        assert!(
            input_bounds.size.height > px(300.) && output_bounds.size.height > px(300.),
            "expected tall full-height editor panes: input={input_bounds:?}, output={output_bounds:?}"
        );

        window.click("tab-trace", cx);
        assert!(window.find("workbench-sidebar").visible());
        assert!(window.find("key-input").visible());
        assert!(window.find("trace-output").visible());
    })
    .expect("run split-pane workbench layout ui test");
}

#[gpui_kit::test]
fn preset_click_from_file_or_trace_switches_to_text_tab(cx: &mut TestAppContext) {
    let handle = open_test_app(cx);

    cx.update_window(handle, |_, window, cx| {
        window.click("tab-file", cx);
        assert!(window.find("file-source-card").visible());

        window.click("preset-fips197-app-b", cx);
        assert!(window.find("input-text").visible());

        window.click("tab-trace", cx);
        assert!(window.find("trace-output").visible());

        window.click("preset-fips197-app-b", cx);
        assert!(window.find("input-text").visible());
    })
    .expect("run preset switch to text tab ui test");
}

#[gpui_kit::test]
fn disables_empty_action_controls_until_data_is_populated(cx: &mut TestAppContext) {
    let handle = open_test_app(cx);

    cx.update_window(handle, |_, window, cx| {
        assert_eq!(window.find("btn-copy").disabled(), Some(true));
        assert_eq!(window.find("btn-swap").disabled(), Some(true));

        window.click("tab-trace", cx);
        assert_eq!(window.find("btn-copy-trace").disabled(), Some(true));

        window.click("tab-file", cx);
        assert_eq!(window.find("btn-file-swap").disabled(), Some(true));
        assert_eq!(window.find("btn-file-clear").disabled(), Some(true));

        window.click("file-input-path", cx);
        window.input("sample.bin", cx);
        assert_eq!(window.find("btn-file-clear").disabled(), None);
        assert_eq!(window.find("btn-file-swap").disabled(), Some(true));

        window.click("file-output-path", cx);
        window.input("sample.bin.enc", cx);
        assert_eq!(window.find("btn-file-swap").disabled(), None);
        assert_eq!(window.find("btn-file-clear").disabled(), None);

        window.click("tab-text", cx);
        window.click("preset-fips197-app-b", cx);
        window.click("btn-encrypt", cx);

        assert_eq!(window.find("btn-copy").disabled(), None);
        assert_eq!(window.find("btn-swap").disabled(), None);

        window.click("tab-trace", cx);
        assert_eq!(window.find("btn-copy-trace").disabled(), None);
    })
    .expect("run empty-state disabled controls ui test");
}

#[gpui_kit::test]
fn actionable_trace_empty_state_buttons_work(cx: &mut TestAppContext) {
    let handle = open_test_app(cx);

    cx.update_window(handle, |_, window, cx| {
        window.click("tab-trace", cx);
        assert!(window.find("trace-empty").visible());
        assert!(window.find("btn-trace-empty-demo").visible());
        assert!(window.find("btn-trace-empty-text").visible());

        window.click("btn-trace-empty-text", cx);
        assert!(window.find("input-text").visible());

        window.click("tab-trace", cx);
        assert!(window.find("trace-empty").visible());
        window.click("btn-trace-empty-demo", cx);

        assert!(window.try_find("trace-empty").is_none());
        assert!(window.find("trace-flow").visible());
        assert!(window.find("trace-round-0").visible());
    })
    .expect("run actionable trace empty state ui test");
}

#[gpui_kit::test]
fn keyboard_shortcuts_switch_tabs_toggle_sidebar_and_encrypt(cx: &mut TestAppContext) {
    let handle = open_test_app(cx);

    cx.update_window(handle, |_, window, cx| {
        window.press("ctrl-2", cx);
        assert!(window.find("file-source-card").visible());

        window.press("ctrl-3", cx);
        assert!(window.find("trace-output").visible());

        window.press("ctrl-1", cx);
        assert!(window.find("input-text").visible());

        window.press("ctrl-b", cx);
        assert!(window.try_find("workbench-sidebar").is_none());
        assert_eq!(window.find("btn-toggle-sidebar").label(), Some("Show Sidebar"));

        window.press("ctrl-b", cx);
        assert!(window.find("workbench-sidebar").visible());
        assert_eq!(window.find("btn-toggle-sidebar").label(), Some("Hide Sidebar"));

        window.click("preset-fips197-app-b", cx);
        window.click("input-text", cx);
        window.press("ctrl-enter", cx);

        assert_eq!(output_text_value(window), "3925841d02dc09fbdc118597196a0b32");
    })
    .expect("run keyboard shortcuts ui test");
}

#[gpui_kit::test]
fn sidebar_collapse_toggle_and_narrow_file_stacking(cx: &mut TestAppContext) {
    let handle = open_test_app_with_size(cx, 840., 700.);

    cx.update_window(handle, |_, window, cx| {
        assert!(window.find("workbench-sidebar").visible());
        assert_eq!(window.find("btn-toggle-sidebar").label(), Some("Hide Sidebar"));

        window.click("tab-file", cx);
        let source = window.find("file-source-card").bounds();
        let dest = window.find("file-destination-card").bounds();
        assert!(
            source.origin.y < dest.origin.y && source.origin.y + source.size.height <= dest.origin.y,
            "expected vertical non-overlapping stacking on narrow window: source={source:?}, dest={dest:?}"
        );

        window.click("btn-toggle-sidebar", cx);
        assert!(window.try_find("workbench-sidebar").is_none());
        assert_eq!(window.find("btn-toggle-sidebar").label(), Some("Show Sidebar"));

        let source_expanded = window.find("file-source-card").bounds();
        let dest_expanded = window.find("file-destination-card").bounds();
        assert!(
            source_expanded.origin.x < dest_expanded.origin.x,
            "expected horizontal side-by-side cards after collapsing sidebar: source={source_expanded:?}, dest={dest_expanded:?}"
        );

        window.click("btn-toggle-sidebar", cx);
        assert!(window.find("workbench-sidebar").visible());
        assert_eq!(window.find("btn-toggle-sidebar").label(), Some("Hide Sidebar"));
    })
    .expect("run sidebar collapse and narrow file stacking ui test");
}

#[gpui_kit::test]
fn preset_buttons_render_clean_labels_with_mode(cx: &mut TestAppContext) {
    let handle = open_test_app(cx);

    cx.update_window(handle, |_, window, _| {
        let expected = [
            ("preset-fips197-app-b", "FIPS 197 App. B (ECB)"),
            ("preset-fips197-app-c1", "FIPS 197 App. C.1 (ECB)"),
            ("preset-nist-cbc-f21", "NIST CBC F.2.1 (CBC)"),
        ];

        for (id, expected_label) in expected {
            let btn = window.find(id);
            assert!(btn.visible(), "expected preset button {id} to be visible");
            let label = btn
                .label()
                .expect("preset button should expose its label");
            assert!(
                !label.contains("› "),
                "preset button {id} should not contain decorative prefix: {label:?}"
            );
            assert_eq!(label, expected_label);
        }
    })
    .expect("verify preset button labels");
}

#[gpui_kit::test]
fn theme_toggle_switches_between_dark_and_light_across_tabs(cx: &mut TestAppContext) {
    let handle = open_test_app(cx);

    assert!(
        cx.update(|cx| gpui_kit::component::Theme::global(cx).is_dark()),
        "expected default theme to be dark"
    );

    cx.update_window(handle, |_, window, cx| {
        let toggle = window.find("btn-toggle-theme");
        assert!(toggle.visible());
        assert_eq!(toggle.label(), Some("Switch to Light Theme"));

        window.click("btn-toggle-theme", cx);
        assert_eq!(
            window.find("btn-toggle-theme").label(),
            Some("Switch to Dark Theme")
        );
    })
    .expect("toggle to light theme");

    assert!(
        !cx.update(|cx| gpui_kit::component::Theme::global(cx).is_dark()),
        "expected theme to switch to light"
    );

    cx.update_window(handle, |_, window, cx| {
        window.click("tab-file", cx);
        assert!(window.find("file-source-card").visible());
        assert!(window.find("file-destination-card").visible());
        assert!(window.find("file-info-panel").visible());

        window.click("tab-text", cx);
        window.click("preset-fips197-app-b", cx);
        window.click("btn-encrypt", cx);

        window.click("tab-trace", cx);
        assert!(window.find("trace-flow").visible());
        assert!(window.find("trace-round-0").visible());

        window.click("btn-toggle-theme", cx);
        assert_eq!(
            window.find("btn-toggle-theme").label(),
            Some("Switch to Light Theme")
        );
    })
    .expect("visit file and trace in light theme and toggle back to dark");

    assert!(
        cx.update(|cx| gpui_kit::component::Theme::global(cx).is_dark()),
        "expected theme to switch back to dark"
    );
}

#[gpui_kit::test]
fn brand_mark_and_live_block_meter_reflect_input_and_mode(cx: &mut TestAppContext) {
    let handle = open_test_app(cx);

    cx.update_window(handle, |_, window, cx| {
        let brand_mark = window.find("app-brand-mark");
        assert!(brand_mark.visible());
        assert_eq!(brand_mark.label(), Some("AES-128 4x4 state mark"));

        let meter = window.find("text-block-meter");
        assert!(meter.visible());
        assert_eq!(meter.label(), Some("0 B · 0 blocks"));

        window.click("input-text", cx);
        window.input("Hello RAES-128!", cx);
        assert_eq!(
            window.find("text-block-meter").label(),
            Some("15 B · 1 block (+1 B PKCS#7)")
        );

        window.click("mode-ctr", cx);
        assert_eq!(
            window.find("text-block-meter").label(),
            Some("15 B · Stream (no pad)")
        );

        window.click("preset-fips197-app-b", cx);
        assert_eq!(
            window.find("text-block-meter").label(),
            Some("16 B · 1 block (Raw)")
        );
    })
    .expect("verify brand mark and live block meter");
}

#[gpui_kit::test]
fn file_info_panel_displays_metadata_and_opens_trace(cx: &mut TestAppContext) {
    let dir = TempDirGuard::new("file_info_panel");
    let source_path = dir.path().join("inspect.bin");
    let enc_path = dir.path().join("inspect.bin.enc");
    std::fs::write(&source_path, b"0123456789abcdefghijklmn").expect("write temp file");

    let source_str = source_path.to_string_lossy().into_owned();
    let enc_str = enc_path.to_string_lossy().into_owned();
    let handle = open_test_app(cx);

    cx.update_window(handle, |_, window, cx| {
        window.click("tab-file", cx);
        assert!(window.find("file-info-panel").visible());

        window.click("key-input", cx);
        window.input("0123456789abcdef", cx);
        window.click("iv-input", cx);
        window.input("000102030405060708090a0b0c0d0e0f", cx);

        window.click("file-input-path", cx);
        window.input(&source_str, cx);
        window.click("file-output-path", cx);
        window.input(&enc_str, cx);

        let info_panel = window.find("file-info-panel");
        let info_label = info_panel
            .label()
            .expect("file-info-panel should expose inspection label");
        assert!(
            info_label.contains("24 B") && info_label.contains("2 blocks (+8 B PKCS#7)"),
            "expected byte count and block layout in file-info-panel, got {info_label:?}"
        );
        assert!(window.try_find("btn-file-view-trace").is_none());

        window.click("btn-file-encrypt", cx);
    })
    .expect("inspect file and start encryption");

    cx.run_until_parked();

    cx.update_window(handle, |_, window, cx| {
        window.render_frame(cx);

        let info_panel = window.find("file-info-panel");
        let info_label = info_panel
            .label()
            .expect("file-info-panel should expose last run summary");
        assert!(
            info_label.contains("Last run: Encrypted 24 B -> 32 B (AES-128-CBC)"),
            "expected last run summary in file-info-panel, got {info_label:?}"
        );

        assert!(window.find("btn-file-view-trace").visible());
        window.click("btn-file-view-trace", cx);
        assert!(window.find("trace-flow").visible());
    })
    .expect("verify file info panel last run and open trace");
}

#[gpui_kit::test]
fn random_buttons_use_clear_labels_and_tab_switches_preserve_status(cx: &mut TestAppContext) {
    let handle = open_test_app(cx);

    cx.update_window(handle, |_, window, cx| {
        assert_eq!(
            window.find("btn-gen-key").label(),
            Some("Generate random 128-bit key")
        );
        assert_eq!(
            window.find("btn-gen-iv").label(),
            Some("Generate random 128-bit IV")
        );

        window.click("key-input", cx);
        window.input("short", cx);
        window.click("input-text", cx);
        window.input("hello", cx);
        window.click("btn-encrypt", cx);

        let err_status = status_text(window);
        assert!(
            err_status.contains("invalid key length"),
            "expected invalid key length error, got {err_status:?}"
        );

        window.click("tab-file", cx);
        assert_eq!(status_text(window), err_status);

        window.click("tab-trace", cx);
        assert_eq!(status_text(window), err_status);

        window.click("tab-text", cx);
        assert_eq!(status_text(window), err_status);
    })
    .expect("verify random button labels and preserved status across tab switches");
}
