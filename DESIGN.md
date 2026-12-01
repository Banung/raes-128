# RAES-128 Design Direction

## Product Identity

**RAES-128** is a local desktop AES-128 (FIPS 197) encryption, decryption, and step-by-step trace workbench built in Rust with `gpui-kit`. It executes all cryptographic operations locally without network calls, combining block/stream mode processing with an interactive Block-0 round state inspector.

### Target Audience

- **Cryptography students** studying how `SubBytes`, `ShiftRows`, `MixColumns`, and `AddRoundKey` transform the 4x4 byte state matrix across Rounds 0 through 10.
- **Educators** demonstrating ECB, CBC, PCBC, CFB, OFB, and CTR data flow and NIST/FIPS 197 test vectors in real time.
- **Developers** verifying AES-128 cipher outputs, padding behavior (PKCS#7 and None (Raw)), and test vector compliance locally.

---

## Visual Language and Liveliness Dials

Dial: ENERGY 1 / RHYTHM 2 / MOTION 1

RAES-128 uses a calm, high-clarity engineering workbench aesthetic across two WCAG AA verified themes (**Obsidian-Ink Dark** as default, and **Paper-Ink Light** for daylight use and white-background technical report screenshots):

- **ENERGY 1 (Restrained):** Neutral slate surfaces carry all structural chrome. Color is strictly functional: emerald signals primary execution and modified state bytes, amber identifies XOR key-schedule material, and crimson/coral-red is reserved for validation and I/O errors.
- **RHYTHM 2 (Structured Density):** Generous 16px-20px spacing separates workspace panes, while tight 4px-6px grids pack 4x4 hex matrices, grouped round keys, and parameter controls into scannable engineering blocks without decorative clutter.
- **MOTION 1 (Functional Feedback):** State transitions rely on crisp hover/active token shifts, deterministic tab switches, and instant matrix diff highlights rather than decorative animations.

---

## Cryptographic Identity Motifs

To anchor the interface in AES-128 without decorative clutter, the workbench design specifies two domain-specific structural motifs:

1. **4x4 AES State-Matrix Brand Mark:** A geometric 4x4 grid mark positioned in the sidebar header alongside `RAES-128` (`FIPS 197`), visually echoing the 16-byte state array transformed across Rounds 0 through 10.
2. **Live 16-Byte Block and Padding Meter:** A compact 16-cell block occupancy indicator tied to the input payload, distinguishing active data bytes (`emerald_tint` / `emerald_border`) from PKCS#7 padding bytes (`amber_tint` / `amber_border`) and displaying block alignment boundaries (`16B` blocks) at a glance.

---

## Color Palettes (`src/ui/theme.rs`)

`WorkbenchPalette` (with `DarkPalette` preserved as a type alias) provides both themes via `WorkbenchPalette::dark()`, `WorkbenchPalette::light()`, and `WorkbenchPalette::for_theme(is_dark)`. All active foreground/background pairs are verified by unit tests in `src/ui/theme.rs` to meet or exceed WCAG AA (>= 4.5:1) using exact sRGB relative luminance and alpha-composited tint backgrounds.

### Obsidian-Ink (Dark, Default)

| Token | Hex / RGBA | WCAG AA Contrast Ratio | Purpose |
| :--- | :--- | :--- | :--- |
| `canvas` | `#0D1117` | Base background | Main application window and workspace backdrop |
| `surface` | `#131922` | Base surface | Top toolbar, pane headers, trace cards, and status bar |
| `surface_elevated` | `#1A222E` | Base surface | Interactive controls, buttons, and step-by-step matrix blocks |
| `surface_recessed` | `#0A0E14` | Base surface | Left inspector sidebar, matrix cells, and recessed inputs |
| `border` | `#253041` | Structural | Primary panel dividers, card outlines, and input borders |
| `border_subtle` | `#1C2533` | Structural | Internal header dividers and nested matrix cell borders |
| `text_primary` | `#EDF2F7` | 16.80:1 (`canvas`), 15.67:1 (`surface`), 14.21:1 (`surface_elevated`), 17.17:1 (`surface_recessed`) | Headings, active labels, hex payloads, and state matrix bytes |
| `text_secondary` | `#9AA6BA` | 7.69:1 (`canvas`), 7.18:1 (`surface`), 6.51:1 (`surface_elevated`), 7.86:1 (`surface_recessed`) | Subtitles, step captions, unchanged state bytes, and metadata |
| `text_dim` | `#8594A8` | 6.13:1 (`canvas`), 5.71:1 (`surface`), 5.18:1 (`surface_elevated`), 6.26:1 (`surface_recessed`), 5.39:1 (`danger_tint`/`canvas`) | Quiet helper labels, trace flow arrows, `0/16 Δ` counters, and status summary |
| `emerald` | `#10B981` | Accent fill | Reserved for primary execution CTAs, focus ring, caret, active nav marker, and transient busy state (never configuration toggles or decorative stripes) |
| `emerald_hover` | `#22C990` | Accent hover | Hover state for primary execution buttons |
| `emerald_active` | `#0C9B6B` | Accent active | Pressed state for primary execution buttons |
| `emerald_ink` | `#06241B` | 6.49:1 (`emerald`), 7.70:1 (`emerald_hover`), 4.64:1 (`emerald_active`) | Foreground text on solid emerald primary buttons |
| `emerald_tint` | `#10B98128` | Composite tint | Background fill for changed state cells, Final Round (`R10`) badge, and Mode output pill |
| `emerald_border` | `#10B98166` | Composite border | Border around changed matrix cells, Final Round (`R10`) badge, and Mode output pill |
| `emerald_text` | `#6EE7B7` | 9.01:1 (`emerald_tint`/`surface`), 8.09:1 (`emerald_tint`/`surface_elevated`) | Changed byte values, non-zero diff counters, Final Round (`R10`) badge, and Mode output label |
| `amber_tint` | `#F59E0B22` | Composite tint | Background fill for XOR round key blocks and keystream pills |
| `amber_border` | `#F59E0B55` | Composite border | Border around XOR round key blocks and keystream pills |
| `amber_text` | `#FCD34D` | 9.76:1 (`amber_tint`/`surface`), 8.77:1 (`amber_tint`/`surface_elevated`), 13.41:1 (`surface_recessed`) | Round key indices (`K0`-`K10`), `⊕ Round key` headers, and key hex |
| `danger` | `#F87171` | 6.02:1 (`danger_tint`/`canvas`), 6.84:1 (`canvas` on `danger`) | Error status text, error status border, and theme danger foreground |
| `danger_tint` | `#EF444424` | Composite tint | Status bar background when reporting validation or file errors |
| `button_hover` | `#232D3D` | Interactive hover | Secondary button hover background (`text_primary` contrast verified >= 4.5:1) |
| `selection` | `#10B98140` | Interactive highlight | Text selection highlight fill |

### Paper-Ink (Light, Toggleable)

Designed for bright daylight environments and white-background technical report screenshots. All active text/background pairs achieve >= 5.2:1 contrast:

| Token | Hex / RGBA | WCAG AA Contrast Ratio | Purpose |
| :--- | :--- | :--- | :--- |
| `canvas` | `#F8FAFC` | Base background | Main application window and workspace backdrop |
| `surface` | `#FFFFFF` | Base surface | Top toolbar, pane headers, trace cards, and status bar |
| `surface_elevated` | `#F1F5F9` | Base surface | Interactive controls, buttons, and step-by-step matrix blocks |
| `surface_recessed` | `#EDF2F7` | Base surface | Left inspector sidebar, matrix cells, and recessed inputs |
| `border` | `#CBD5E1` | Structural | Primary panel dividers, card outlines, and input borders |
| `border_subtle` | `#E2E8F0` | Structural | Internal header dividers and nested matrix cell borders |
| `text_primary` | `#0F172A` | 17.06:1 (`canvas`), 17.85:1 (`surface`), 16.30:1 (`surface_elevated`), 15.85:1 (`surface_recessed`) | Headings, active labels, hex payloads, and state matrix bytes |
| `text_secondary` | `#475569` | 7.24:1 (`canvas`), 7.58:1 (`surface`), 6.92:1 (`surface_elevated`), 6.73:1 (`surface_recessed`) | Subtitles, step captions, unchanged state bytes, and metadata |
| `text_dim` | `#526075` | 6.10:1 (`canvas`), 6.39:1 (`surface`), 5.83:1 (`surface_elevated`), 5.67:1 (`surface_recessed`), 5.22:1 (`danger_tint`/`canvas`) | Quiet helper labels, trace flow arrows, `0/16 Δ` counters, and status summary |
| `emerald` | `#047857` | Accent fill | Primary execution CTAs, focus ring, caret, and active nav marker |
| `emerald_hover` | `#065F46` | Accent hover | Hover state for primary execution buttons |
| `emerald_active` | `#064E3B` | Accent active | Pressed state for primary execution buttons |
| `emerald_ink` | `#FFFFFF` | 5.48:1 (`emerald`), 7.68:1 (`emerald_hover`), 9.72:1 (`emerald_active`) | Foreground text on solid emerald primary buttons |
| `emerald_tint` | `#0596691F` | Composite tint | Background fill for changed state cells, Final Round (`R10`) badge, and Mode output pill |
| `emerald_border` | `#05966955` | Composite border | Border around changed matrix cells, Final Round (`R10`) badge, and Mode output pill |
| `emerald_text` | `#065F46` | 6.64:1 (`emerald_tint`/`surface`), 6.10:1 (`emerald_tint`/`surface_elevated`) | Changed byte values, non-zero diff counters, Final Round (`R10`) badge, and Mode output label |
| `amber_tint` | `#D977061F` | Composite tint | Background fill for XOR round key blocks and keystream pills |
| `amber_border` | `#D9770655` | Composite border | Border around XOR round key blocks and keystream pills |
| `amber_text` | `#92400E` | 6.23:1 (`amber_tint`/`surface`), 5.72:1 (`amber_tint`/`surface_elevated`), 6.29:1 (`surface_recessed`) | Round key indices (`K0`-`K10`), `⊕ Round key` headers, and key hex |
| `danger` | `#B91C1C` | 5.29:1 (`danger_tint`/`canvas`), 6.18:1 (`canvas` on `danger`) | Error status text, error status border, and theme danger foreground |
| `danger_tint` | `#DC26261A` | Composite tint | Status bar background when reporting validation or file errors |
| `button_hover` | `#E2E8F0` | Interactive hover | Secondary button hover background (`text_primary` contrast verified >= 4.5:1) |
| `selection` | `#04785730` | Interactive highlight | Text selection highlight fill |

`apply_theme(mode, cx)` drives both themes uniformly (`apply_dark_theme` and `apply_light_theme` delegate to it), mapping all `WorkbenchPalette` surface, semantic, `button_hover`, and `selection` tokens into `gpui-kit`.

---

## Border Radius Scale (`src/ui/theme.rs`)

RAES-128 standardizes corner radii across three tokenized constants rather than ad-hoc pixel literals:

| Token | Value | Usage |
| :--- | :--- | :--- |
| `RADIUS_SM` | `4.0` (`4px`) | Compact badges, status pills, byte-diff chips, and 4x4 matrix cells |
| `RADIUS_MD` | `6.0` (`6px`) | Interactive buttons, text/hex inputs, segmented tracks, and nav items |
| `RADIUS_LG` | `8.0` (`8px`) | Workspace cards, trace step containers, and key-schedule panels |

---

## Typography Rationale

RAES-128 pairs two font families provided by `gpui-kit`:

1. **System Sans-Serif (`ui` chrome):** Used for workspace titles, navigation labels, cipher mode selectors, step captions, and status notifications. It keeps navigation and explanatory prose compact and native to the host OS.
2. **Monospace (`cx.theme().mono_font_family`):** Used for 128-bit keys, 128-bit IVs, plaintext/ciphertext hex streams, 4x4 AES state matrices, grouped round keys (`K0`-`K10`), byte-change counters (`16/16 Δ`), round-index badges (`R0`-`R10`), and status-bar cipher summaries. Fixed character advance guarantees that every 2-digit hex byte aligns vertically across rows, columns, and round-to-round comparisons. All monospace hex, counter, and status-summary readouts enforce a minimum `12px` size floor so dense byte strings remain legible without squinting.

---

## Layout and Component Hierarchy

The desktop shell is organized as a focused split-pane workbench (`1200x820` default window):

1. **Collapsible Left Inspector Sidebar (`workbench-sidebar`):** Houses the `RAES-128` (`FIPS 197`) header, workspace navigation (`Text`, `File`, `Trace`), and persistent cipher configuration (Cipher Mode: `ECB`, `CBC`, `PCBC`, `CFB`, `OFB`, `CTR`; Padding: `PKCS#7`, `None (Raw)`; 128-bit Key and IV inputs with format toggles and random generation; and NIST/FIPS 197 test vector presets). Making the sidebar collapsible preserves full horizontal space for wide 4-column round trace layouts on smaller desktop viewports.
2. **Contextual Top Toolbar:** Displays the active workspace title and subtitle on the left and task-specific primary/secondary actions on the right (such as Encrypt/Decrypt/Use Output as Input/Clear in the Text Cipher toolbar, with Copy Output in the Output pane header; Encrypt File/Decrypt File in File Cipher; and round/key visibility toggles plus Copy Trace in Step-by-Step Trace).
3. **Three Task-Driven Workspaces:**
   - **Text Cipher:** Split dual-pane editor for plaintext and ciphertext with per-pane format controls (`UTF-8`, `Hex`, `Base64`).
   - **File Cipher:** Source and destination file path selectors for streaming block/file encryption and decryption.
   - **Step-by-Step Trace:** Displays the Block-0 mode data flow (`AES input -> AES output -> Mode output`), expandable `K0`-`K10` round keys, and round cards containing 4x4 state matrices with byte-level diff masks.
4. **Slim Bottom Status Bar (`32px`):** Shows live operation feedback or error state on the left and a compact cipher summary (`AES-128-<MODE> · <Padding/Stream> · <InputFmt> → <OutputFmt>`) on the right.

---

## Dual-Theme Workbench Rationale

RAES-128 defaults to **Obsidian-Ink (Dark)** and supports toggling to **Paper-Ink (Light)**:

- **Reduced eye strain during hex inspection (Obsidian-Ink Dark):** Cryptographic verification requires scanning dense grids of hexadecimal bytes, 32-character keys, and multi-round state matrices over extended sessions. A low-glare `#0D1117` canvas lowers background luminance while keeping `#EDF2F7` byte glyphs crisp, and subtle translucent fills (`emerald_tint` at ~16% alpha, `amber_tint` at ~13% alpha) keep `emerald_text` at 8.09:1-9.01:1 and `amber_text` at 8.77:1-9.76:1.
- **Daylight clarity and white-paper documentation (Paper-Ink Light):** Toggleable light mode provides a `#F8FAFC` / `#FFFFFF` paper surface with `#0F172A` ink and deepened emerald/amber semantic tokens (`>= 5.2:1` contrast across all pairs), ensuring crisp readability under bright ambient lighting and clean integration in white-background technical reports.
