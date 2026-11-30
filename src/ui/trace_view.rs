//! Visual GPUI renderer for block-0 AES-128 step-by-step traces.

use gpui_kit::{
    AnyElement, InteractiveElement, IntoElement, ParentElement, SharedString, Styled,
    TestSupportExt, div, px,
};
use gpui_kit::component::{StyledExt, h_flex, v_flex};

use crate::aes::{BLOCK_SIZE, FirstBlockModeTrace, RoundTrace, TraceStep, hex_encode};
use crate::ui::theme::DarkPalette;

/// Compares `curr` against `prev` and marks each byte position `0..16` that changed.
/// When `prev` is `None` (initial input state), all entries are `false`.
pub fn changed_byte_mask(
    prev: Option<&[u8; BLOCK_SIZE]>,
    curr: &[u8; BLOCK_SIZE],
) -> [bool; BLOCK_SIZE] {
    match prev {
        None => [false; BLOCK_SIZE],
        Some(prev_bytes) => std::array::from_fn(|i| prev_bytes[i] != curr[i]),
    }
}

/// Formats a 16-byte block into four space-separated 8-character lowercase hex words.
pub fn format_grouped_hex_16(bytes: &[u8; BLOCK_SIZE]) -> String {
    let hex = hex_encode(bytes);
    format!(
        "{} {} {} {}",
        &hex[0..8],
        &hex[8..16],
        &hex[16..24],
        &hex[24..32]
    )
}

/// Renders the visual block-0 AES-128 trace (data flow, round keys, and 4x4 state matrices).
pub fn render_visual_trace(
    trace: Option<&FirstBlockModeTrace>,
    show_all_rounds: bool,
    show_round_keys: bool,
    mono_font: SharedString,
) -> AnyElement {
    let p = DarkPalette::new();

    let Some(trace) = trace else {
        return div()
            .id("trace-empty")
            .test_support()
            .w_full()
            .bg(p.surface)
            .border_1()
            .border_color(p.border)
            .rounded(px(8.0))
            .p_6()
            .child(
                v_flex()
                    .w_full()
                    .items_center()
                    .justify_center()
                    .child(
                        div()
                            .text_size(px(13.0))
                            .text_color(p.text_secondary)
                            .child(
                                "No trace captured yet. Run Encrypt or Decrypt in the Text or File tab to inspect block-0 AES-128 state transformations.",
                            ),
                    ),
            )
            .into_any_element();
    };

    let mut root = v_flex()
        .gap_4()
        .w_full()
        .child(render_flow_strip(trace, &p, mono_font.clone()));

    if show_round_keys {
        root = root.child(render_round_keys_card(
            trace,
            show_all_rounds,
            &p,
            mono_font.clone(),
        ));
    }

    let rounds: Vec<&RoundTrace> = if show_all_rounds {
        trace.block_trace.all_rounds().iter().collect()
    } else {
        trace.block_trace.summary_rounds().into_iter().collect()
    };

    let mut prev_state: Option<[u8; BLOCK_SIZE]> = Some(trace.block_trace.cipher_input);
    for round in rounds {
        if !show_all_rounds && round.round_index == 10 {
            prev_state = trace
                .block_trace
                .rounds
                .get(9)
                .and_then(|r| r.steps.last())
                .map(|s| s.state);
        }

        let show_legend = round.round_index == 1;
        root = root.child(render_round_card(
            round,
            &mut prev_state,
            show_legend,
            &p,
            mono_font.clone(),
        ));
    }

    root.into_any_element()
}

fn render_flow_strip(
    trace: &FirstBlockModeTrace,
    p: &DarkPalette,
    mono_font: SharedString,
) -> AnyElement {
    let source_hex = if trace.source_block.is_empty() {
        "(empty)".to_string()
    } else {
        hex_encode(&trace.source_block)
    };
    let aes_in_hex = hex_encode(&trace.block_trace.cipher_input);
    let aes_out_hex = hex_encode(&trace.block_trace.cipher_output);
    let mode_out_hex = if trace.result_block.is_empty() {
        "(empty)".to_string()
    } else {
        hex_encode(&trace.result_block)
    };

    let mut flow_row = h_flex()
        .gap_2()
        .items_center()
        .flex_wrap()
        .child(render_flow_box(
            "Source block",
            source_hex,
            FlowTone::Neutral,
            p,
            mono_font.clone(),
        ));

    if let Some(iv) = &trace.iv {
        flow_row = flow_row
            .child(render_arrow(p))
            .child(render_flow_box(
                "IV / Counter",
                hex_encode(iv),
                FlowTone::Amber,
                p,
                mono_font.clone(),
            ));
    }

    flow_row = flow_row
        .child(render_arrow(p))
        .child(render_flow_box(
            "AES input",
            aes_in_hex,
            FlowTone::Neutral,
            p,
            mono_font.clone(),
        ))
        .child(render_arrow(p))
        .child(render_flow_box(
            "AES output",
            aes_out_hex,
            FlowTone::Neutral,
            p,
            mono_font.clone(),
        ))
        .child(render_arrow(p))
        .child(render_flow_box(
            "Mode output",
            mode_out_hex,
            FlowTone::Emerald,
            p,
            mono_font,
        ));

    div()
        .id("trace-flow")
        .test_support()
        .w_full()
        .bg(p.surface)
        .border_1()
        .border_color(p.border)
        .rounded(px(8.0))
        .p_3()
        .child(
            v_flex()
                .gap_2p5()
                .w_full()
                .child(
                    v_flex()
                        .gap_0p5()
                        .child(
                            div()
                                .text_size(px(13.0))
                                .font_semibold()
                                .text_color(p.text_primary)
                                .child("Block-0 data flow"),
                        )
                        .child(
                            div()
                                .text_size(px(12.0))
                                .text_color(p.text_secondary)
                                .child(trace.note.clone()),
                        ),
                )
                .child(flow_row),
        )
        .into_any_element()
}

#[derive(Clone, Copy)]
enum FlowTone {
    Neutral,
    Amber,
    Emerald,
}

fn render_flow_box(
    label: &'static str,
    hex_value: String,
    tone: FlowTone,
    p: &DarkPalette,
    mono_font: SharedString,
) -> AnyElement {
    let (bg, border, label_color, value_color) = match tone {
        FlowTone::Neutral => (
            p.surface_recessed,
            p.border_subtle,
            p.text_secondary,
            p.text_primary,
        ),
        FlowTone::Amber => (p.amber_tint, p.amber_border, p.amber_text, p.text_primary),
        FlowTone::Emerald => (
            p.emerald_tint,
            p.emerald_border,
            p.emerald_text,
            p.text_primary,
        ),
    };

    v_flex()
        .gap_0p5()
        .px_2p5()
        .py_1p5()
        .rounded(px(6.0))
        .bg(bg)
        .border_1()
        .border_color(border)
        .child(
            div()
                .text_size(px(11.0))
                .text_color(label_color)
                .child(label),
        )
        .child(
            div()
                .font_family(mono_font)
                .text_size(px(12.0))
                .text_color(value_color)
                .child(hex_value),
        )
        .into_any_element()
}

fn render_arrow(p: &DarkPalette) -> AnyElement {
    div()
        .text_size(px(13.0))
        .text_color(p.text_dim)
        .px_0p5()
        .child("→")
        .into_any_element()
}

fn render_round_keys_card(
    trace: &FirstBlockModeTrace,
    show_all_rounds: bool,
    p: &DarkPalette,
    mono_font: SharedString,
) -> AnyElement {
    let indices: Vec<usize> = if show_all_rounds {
        (0..=10).collect()
    } else {
        vec![0, 1, 10]
    };

    let items = indices.into_iter().map(|idx| {
        let key_hex = format_grouped_hex_16(&trace.block_trace.round_keys[idx]);
        h_flex()
            .gap_2()
            .items_center()
            .px_2p5()
            .py_1()
            .rounded(px(6.0))
            .bg(p.surface_recessed)
            .border_1()
            .border_color(p.border_subtle)
            .child(
                div()
                    .w(px(28.0))
                    .font_family(mono_font.clone())
                    .text_size(px(12.0))
                    .font_semibold()
                    .text_color(p.amber_text)
                    .child(format!("K{idx}")),
            )
            .child(
                div()
                    .font_family(mono_font.clone())
                    .text_size(px(12.0))
                    .text_color(p.text_primary)
                    .child(key_hex),
            )
    });

    div()
        .id("trace-round-keys")
        .test_support()
        .w_full()
        .bg(p.surface)
        .border_1()
        .border_color(p.border)
        .rounded(px(8.0))
        .p_3()
        .child(
            v_flex()
                .gap_2()
                .w_full()
                .child(
                    h_flex()
                        .justify_between()
                        .items_center()
                        .child(
                            div()
                                .text_size(px(13.0))
                                .font_semibold()
                                .text_color(p.text_primary)
                                .child("Expanded round keys"),
                        )
                        .child(
                            div()
                                .text_size(px(11.0))
                                .text_color(p.text_secondary)
                                .child(if show_all_rounds {
                                    "K0..=K10"
                                } else {
                                    "K0, K1, K10"
                                }),
                        ),
                )
                .child(h_flex().gap_2().flex_wrap().children(items)),
        )
        .into_any_element()
}

fn render_round_card(
    round: &RoundTrace,
    prev_state: &mut Option<[u8; BLOCK_SIZE]>,
    show_legend: bool,
    p: &DarkPalette,
    mono_font: SharedString,
) -> AnyElement {
    let mut header = h_flex()
        .justify_between()
        .items_center()
        .gap_2()
        .w_full()
        .child(
            div()
                .text_size(px(13.0))
                .font_semibold()
                .text_color(p.text_primary)
                .child(round.title.clone()),
        );

    if show_legend {
        header = header.child(
            div()
                .text_size(px(11.0))
                .text_color(p.text_secondary)
                .child("Highlighted cells changed from previous step"),
        );
    }

    let mut steps_row = h_flex().gap_2().items_start().flex_wrap();
    for (idx, step) in round.steps.iter().enumerate() {
        if idx > 0 {
            steps_row = steps_row.child(div().pt(px(58.0)).child(render_arrow(p)));
        }

        let mask = changed_byte_mask(prev_state.as_ref(), &step.state);
        let has_prev = prev_state.is_some();
        *prev_state = Some(step.state);

        steps_row = steps_row.child(render_step_block(
            step,
            &mask,
            has_prev,
            p,
            mono_font.clone(),
        ));
    }

    div()
        .id(SharedString::from(format!(
            "trace-round-{}",
            round.round_index
        )))
        .test_support()
        .w_full()
        .bg(p.surface)
        .border_1()
        .border_color(p.border)
        .rounded(px(8.0))
        .p_3()
        .child(
            h_flex()
                .items_stretch()
                .gap_3()
                .w_full()
                .child(div().w(px(3.0)).rounded(px(2.0)).bg(p.emerald))
                .child(v_flex().flex_1().gap_2p5().child(header).child(steps_row)),
        )
        .into_any_element()
}

fn render_step_block(
    step: &TraceStep,
    mask: &[bool; BLOCK_SIZE],
    has_prev: bool,
    p: &DarkPalette,
    mono_font: SharedString,
) -> AnyElement {
    let mut matrix = v_flex().gap_1();
    for r in 0..4 {
        let mut row = h_flex().gap_1();
        for c in 0..4 {
            let idx = c * 4 + r;
            let byte_hex = format!("{:02x}", step.state[idx]);
            let changed = mask[idx];

            let (cell_bg, cell_border, cell_text) = if changed {
                (p.emerald_tint, p.emerald_border, p.emerald_text)
            } else if has_prev {
                (p.surface_recessed, p.border_subtle, p.text_secondary)
            } else {
                (p.surface_recessed, p.border_subtle, p.text_primary)
            };

            let mut cell = div()
                .w(px(34.0))
                .h(px(26.0))
                .rounded(px(4.0))
                .bg(cell_bg)
                .border_1()
                .border_color(cell_border)
                .flex()
                .items_center()
                .justify_center()
                .font_family(mono_font.clone())
                .text_size(px(12.0))
                .text_color(cell_text);

            if changed {
                cell = cell.font_semibold();
            }

            row = row.child(cell.child(byte_hex));
        }
        matrix = matrix.child(row);
    }

    let flat_hex = hex_encode(&step.state);
    let mut block = v_flex()
        .gap_1p5()
        .p_2()
        .rounded(px(6.0))
        .bg(p.surface_elevated)
        .border_1()
        .border_color(p.border_subtle)
        .child(
            div()
                .text_size(px(12.0))
                .font_semibold()
                .text_color(p.text_primary)
                .child(step.name),
        )
        .child(matrix)
        .child(
            v_flex()
                .font_family(mono_font.clone())
                .text_size(px(11.0))
                .text_color(p.text_secondary)
                .child(flat_hex[0..16].to_string())
                .child(flat_hex[16..32].to_string()),
        );

    if let Some(rk) = &step.round_key {
        let grouped = format_grouped_hex_16(rk);
        block = block.child(
            v_flex()
                .gap_0p5()
                .bg(p.amber_tint)
                .border_1()
                .border_color(p.amber_border)
                .rounded(px(4.0))
                .px_2()
                .py_1()
                .child(
                    div()
                        .text_size(px(11.0))
                        .font_semibold()
                        .text_color(p.amber_text)
                        .child("⊕ Round key"),
                )
                .child(
                    v_flex()
                        .font_family(mono_font)
                        .text_size(px(11.0))
                        .text_color(p.amber_text)
                        .child(grouped[0..17].to_string())
                        .child(grouped[18..35].to_string()),
                ),
        );
    }

    block.into_any_element()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn changed_byte_mask_returns_all_false_when_prev_is_none() {
        let curr = [0x42u8; BLOCK_SIZE];
        let mask = changed_byte_mask(None, &curr);
        assert_eq!(mask, [false; BLOCK_SIZE]);
    }

    #[test]
    fn changed_byte_mask_marks_exact_changed_positions() {
        let prev = [0u8; BLOCK_SIZE];
        let mut curr = prev;
        curr[0] = 0x19;
        curr[5] = 0xa0;
        curr[15] = 0xff;

        let mask = changed_byte_mask(Some(&prev), &curr);
        let mut expected = [false; BLOCK_SIZE];
        expected[0] = true;
        expected[5] = true;
        expected[15] = true;

        assert_eq!(mask, expected);
    }

    #[test]
    fn format_grouped_hex_16_formats_four_eight_char_words() {
        let bytes: [u8; BLOCK_SIZE] = [
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
            0x4f, 0x3c,
        ];
        assert_eq!(
            format_grouped_hex_16(&bytes),
            "2b7e1516 28aed2a6 abf71588 09cf4f3c"
        );
    }
}
