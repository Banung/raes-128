# raes-128

A pure-Rust AES-128 encryption and decryption desktop application built with [`gpui-kit`](https://crates.io/crates/gpui-kit) and zero external cryptography dependencies.

## Features

- **Pure-Rust AES-128 (FIPS 197)**: Implements SubBytes, ShiftRows, MixColumns, AddRoundKey, 128-bit key expansion, and inverse round transformations from scratch in `src/aes/`.
- **6 Modes of Operation**: Supports **ECB**, **CBC**, **PCBC**, **CFB**, **OFB**, and **CTR**, with selectable **PKCS#7** or **None (Raw)** block padding for ECB/CBC/PCBC (automatically disabled for stream modes CFB/OFB/CTR).
- **Flexible Key & IV Inputs**:
  - Toggle Key and IV/Counter inputs between **UTF-8 (16 B)** and **Hex (32 chars)** with live length indicators.
  - Built-in **Random** 128-bit generator for keys and IVs.
  - IV controls automatically disable when **ECB** mode is selected.
- **Plaintext & Ciphertext Encoding**: Toggle Plaintext input/output between **UTF-8** and **Hex**, and Ciphertext between **Hex** and **Base64** (with automatic hex fallback display when UTF-8 decrypted bytes are non-UTF-8).
- **1-Click NIST Test Vector Presets**: Load **FIPS 197 App. B**, **FIPS 197 App. C.1**, or **NIST CBC F.2.1** directly in the Text workspace for instant GUI and Step-by-Step Trace verification.
- **Text, File & Trace Workspaces**:
  - Switch between **Text**, **File**, and **Trace** tabs while keeping Cipher Mode, Key, and IV/Counter configuration synchronized.
  - **Disk File Encryption & Decryption**: Encrypt and decrypt arbitrary binary files up to **128 MiB** directly from disk using native **Browse...** and **Save As...** file picker dialogs or editable path inputs.
  - **Smart Output Paths & Safety**: Leaving the output path blank auto-suggests `.enc` on encryption and strips `.enc` (or appends `.dec`) on decryption. Input files are never overwritten in place, and writes are performed atomically via a temporary file.
- **Step-by-Step Trace Explorer**:
  - Automatically captures the AES-128 block-0 trace from both **Text** and **File** Encrypt/Decrypt operations across all 6 cipher modes.
  - Visualizes the **Block-0 data flow** strip (`Source block` → optional `IV / Counter` → `AES input` → `AES output` → `Mode output`) alongside **4x4 column-major byte matrices** with emerald highlights for bytes that changed from the previous step.
  - Defaults to the summary view (**Initial / R1 / Final**): **Initial Round**, complete **Round 1** (`SubBytes`, `ShiftRows`, `MixColumns`, `AddRoundKey` or their inverse equivalents), and **Final Round**.
  - Switch to **All 10 Rounds** (`0..=10`), toggle the expandable **Round Keys** schedule (`K0..=K10`), or click **Copy Trace** to copy the formatted monospace report to the clipboard.
- **Split-Pane Desktop Workbench (Obsidian-Ink Dark UI)**: Full-bleed `1200×820` desktop shell built on the Obsidian-Ink palette (`#0D1117` canvas, `#131922` surfaces, `#10B981` emerald primary accents) featuring a persistent left parameter/navigation sidebar (`Text`, `File`, `Trace`, 3×2 cipher mode selector, Key/IV inputs with format toggles and random generators, Padding selector, and 1-click NIST presets), a contextual top action toolbar, 50/50 side-by-side full-height monospace Input/Output panes, a horizontal two-stage file pipeline, a full-height scrollable visual Trace canvas, and a slim IDE-style live status bar.

## Commands

Build the project:

```bash
cargo build
```

Run the desktop application:

```bash
cargo run
```

Run all unit and headless UI integration tests:

```bash
cargo test
```

Run Clippy across all targets:

```bash
cargo clippy --all-targets
```
