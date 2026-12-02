<p align="center">
  <strong>English</strong> | <a href="README.ko.md">한국어</a> | <a href="README.ja.md">日本語</a>
</p>

# Dandi (단디)

> **Fast, open-source macOS, Windows & Linux archiver that never breaks filenames.**
>
> *Dandi (단디)* — Korean dialect for **"tightly, properly, without a hitch."**

---

## Why Dandi?

Sharing archives across macOS, Windows, and Linux still corrupts filenames and breaks security assumptions:

- **macOS → Windows**: macOS writes Korean (`한` → `ㅎ+ㅏ+ㄴ`), Japanese dakuten (`が` → `か+゙`), European accents (`é`, `ü`, `ñ`), and Vietnamese tone marks as **Unicode NFD** and leaks `__MACOSX/`, `.DS_Store`, and `._*`. Dandi packs **Unicode NFC UTF-8** (ZIP Bit 11) with zero OS junk by default.
- **Windows → macOS**: Legacy Windows ZIPs omit Bit 11 and store raw **CP949**, **Shift_JIS (incl. `0x5C` byte)**, **GB18030/GBK**, **Big5**, **Windows-1251/IBM866**, or **Windows-1252** bytes. Dandi runs **archive-wide corpus detection** independent of OS locale and offers a 1-click preview switcher and NFC repair (`dandi fix`).
- **Big, private, or `.rar` files**: Splits archives into `.z01`/`.zip` (PKWARE) or `.001` volumes for mail and messenger limits, writes `.7z` with AES-256 that also hides file names, and opens RAR4/RAR5 with a pure-Rust, GPL-compatible reader — every extracted byte still goes through the same safety checks.
- **Real-world edge cases & safety**: Writes UTC `0x5455` timestamps, preserves Unix `+x` modes and safe intra-archive relative symlinks, blocks **Zip Slip**, **symlink chaining**, and **Zip Bombs**, sanitizes Windows illegal characters and reserved names (`CON`, `NUL`, `COM1`–`9`), handles case-insensitive collisions without silent overwrite, and propagates Windows `Zone.Identifier` ADS.

---

## Download & Install

Grab the latest pre-built desktop installers and CLI archives from **[GitHub Releases](https://github.com/ITP-Adieum/dandi/releases/latest)** (every release includes `SHA256SUMS.txt` and `LICENSE`):

| Platform | Desktop App *(includes bundled `dandi` CLI & shell scripts)* | Standalone CLI |
|---|---|---|
| **macOS (Apple Silicon)** | `Dandi-v*-macos-arm64.dmg` (or `.app.tar.gz`) | `dandi-v*-macos-arm64.tar.gz` |
| **Windows (x64)** | `Dandi-v*-windows-x64-setup.exe` (per-user) / `.msi` (per-machine) | `dandi-v*-windows-x64.zip` |
| **Linux (x64)** | — | `dandi-v*-linux-x64.tar.gz` |
| **From source (Cargo)** | See [`CONTRIBUTING.md`](CONTRIBUTING.md) | `cargo install --git https://github.com/ITP-Adieum/dandi dandi-cli` |

> Pre-built v0.1.0 releases are currently unsigned — see [First-Launch Instructions (Unsigned Builds)](#first-launch-instructions-unsigned-builds) below.

---

## Verified Scorecard & Performance

Every change is graded by [`dandi-eval`](docs/EVAL_RUBRIC.md) against real native OS tools (macOS `ditto`/`unzip` and real Windows Explorer COM / `Expand-Archive`):

| Category | Score | Highlights |
|---|---:|---|
| Cross-OS Native Compatibility | **30 / 30** | Real macOS ↔ Windows Explorer round-trips, `.app` `+x` & symlinks, UTC `0x5455`, ZIP64, ZIP & 7z AES-256 Unicode passwords, `.7z`/`.rar`/`.tar.*`, split `.z01`/`.001` sets (cross-checked with Info-ZIP & libarchive) |
| Multilingual & Encoding Fidelity | **25 / 25** | All-script NFD → NFC, CP949, Shift_JIS (`0x5C`), GB18030, Big5, Cyrillic, `0x7075` CRC32 validation |
| Security & Filesystem Safety | **20 / 20** | Zip Slip (ZIP & RAR), symlink escape, Zip Bomb `SafetyBudget` (ZIP, TAR & RAR), Windows reserved names & `MAX_PATH`, collision safety |
| Performance & Efficiency | **15 / 15** | **454 MB/s** parallel Deflate pack (`rayon` + `zlib-rs`) + Smart Store; **718 MB/s** streaming unpack |
| Reliability & Smart UX | **10 / 10** | Smart Extraction (no `foo/foo/` double-wrap or tarbombs), instant cancel & rollback, implicit dirs |
| **Total** | **100 / 100** | **0 skipped, 0 security blockers** |

---

## Quickstart (CLI)

```bash
# Install from source
cargo install --path crates/dandi-cli

# Pack files or folders into a clean cross-OS UTF-8 NFC ZIP (auto-excludes OS junk)
dandi pack ./project -o project.zip

# Unpack ZIP, 7z, RAR, or TAR (.tar/.tgz/.tar.gz/.tar.zst/.tar.bz2/.tar.xz) with Smart layout
dandi unpack archive.zip --dest ./out --mode smart

# Split into 25 MB volumes: project.z01, project.z02, ..., project.zip (or --split-style numeric -> .001)
dandi pack ./project -o project.zip --split 25M

# High-compression .7z with AES-256 (file names encrypted too), split into .7z.001, .7z.002, ...
dandi pack ./project -o project.7z --format 7z --password '단디-7z!2026' --split 100M

# Open any volume of a split set, or a .rar / .part1.rar
dandi unpack project.z01 --dest ./out
dandi unpack photos.part2.rar --dest ./out

# Inspect format, corpus-detected encoding, and synthesized folder tree
dandi inspect legacy_cp949.zip

# Override filename encoding for ambiguous legacy archives
dandi list legacy.zip --encoding cp949
dandi unpack legacy.zip --dest ./out --encoding shift_jis

# Repair a legacy CP949/Shift_JIS/NFD ZIP into a clean UTF-8 NFC ZIP
dandi fix broken.zip -o clean_nfc.zip
```

All commands also support `--json` for scripting and automation.

---

## Desktop App & Right-Click Shell Integration

The Tauri v2 desktop app (`apps/desktop`) is a thin shell over `dandi-core` with drag-and-drop inspect/pack, a ZIP (Max Compatibility) / 7z (High Compression + AES-256) format picker, split volumes (10 / 25 / 100 MB or custom), live encoding switching, Smart/Direct/Wrap extraction, overwrite guard, expandable extraction warnings, and cancellation.

### Right-click menu

The installers set it up for you; nothing to run by hand.

- **Windows**: the `-setup.exe` (per-user) and `.msi` installers add Explorer entries under `HKCU` — no Administrator prompt, no Win10/Win11 duplication — and uninstalling removes every key they added.
- **macOS**: the first launch of `Dandi.app` adds Finder Quick Actions to `~/Library/Services/` (Finder → right-click → Quick Actions). They run in the background without opening the main window and work on local folders, iCloud Drive, and external drives. If you start Dandi straight from Downloads, macOS runs it from a temporary copy, so registration waits until you move it to Applications.
- **On / off**: the gear button in the top bar → **Right-click menu**. The switch shows what is actually registered. Turning it off is remembered across launches, reinstalls, and updates.

The desktop and shell menus support 15 languages. [ko, en, ja, zh-Hans, zh-Hant, es, fr, de, pt-BR, ru, it, vi, th, id, tr](packaging/menu-labels.tsv)

| Language | Files & folders | Archives |
| --- | --- | --- |
| English | Compress with Dandi | Extract with Dandi · Open with Dandi |
| 한국어 | 단디로 압축 | 단디로 압축 풀기 · 단디로 열기 |
| 日本語 | Dandiで圧縮 | Dandiで展開 · Dandiで開く |

Labels follow Dandi's display language, set with the gear button → **Language** (default **System**: the OS language, or English when the OS language is not supported). Archive entries cover `.zip`, `.z01`, `.7z`, `.rar`, `.001`, `.tar`, `.tgz`, `.gz`, `.zst`, `.bz2`, `.xz`, `.tzst`, `.tbz2`, and `.txz`.

Windows notes:
- On Windows 11 the entries are under **Show more options** (Shift+F10). The top-level Windows 11 menu needs a signed app package, which unsigned builds cannot provide.
- Extract / Open work on up to 100 selected archives. Compress makes one archive per selected item, and Windows hides it when more than 15 items are selected.
- The `.msi` installs for all users, but it can only add and remove the menu for the account that runs the installer.

### Manual scripts

For the standalone CLI archives, or to re-register by hand:

```bash
# macOS — from Dandi.app, an extracted dandi-v*-macos-arm64.tar.gz, or a git checkout
/Applications/Dandi.app/Contents/Resources/packaging/macos/install-quick-actions.sh
# Optional flags: --lang zh-Hant --dandi-bin /path/to/dandi --restart-finder --dry-run
/Applications/Dandi.app/Contents/Resources/packaging/macos/uninstall-quick-actions.sh
```

```powershell
# Windows — use $env:ProgramFiles\Dandi for .msi installs, or .\packaging\windows in a CLI archive / checkout
powershell -ExecutionPolicy Bypass -File "$env:LOCALAPPDATA\Dandi\packaging\windows\install-context-menu.ps1"
# Optional flags: -Language pt-BR -DandiBin C:\path\to\dandi.exe -DesktopBin C:\path\to\dandi-desktop.exe -DryRun
powershell -ExecutionPolicy Bypass -File "$env:LOCALAPPDATA\Dandi\packaging\windows\uninstall-context-menu.ps1"
```

---

## First-Launch Instructions (Unsigned Builds)

Pre-built releases may be unsigned while code-signing certificates are being provisioned:

- **macOS**: Drag `Dandi.app` to `/Applications`. If Gatekeeper warns about an unidentified developer, either:
  1. Open **System Settings → Privacy & Security → Open Anyway**, or
  2. Clear the quarantine attribute in Terminal:
     ```bash
     xattr -dr com.apple.quarantine /Applications/Dandi.app
     # For the standalone CLI binary:
     xattr -d com.apple.quarantine /path/to/dandi
     ```
- **Windows**: If Microsoft Defender SmartScreen displays *"Windows protected your PC"*, click **More info** → **Run anyway**. Always verify downloads against `SHA256SUMS.txt` on the release page.

### When the right-click menu doesn't show

Dandi opens a short guide the first time it finds the menu registered. Reopen it any time from the gear button → **Right-click menu** → **Can't see the right-click menu?**

- **macOS**: Finder only reads new Quick Actions when it starts. Let Dandi restart Finder, or relaunch it yourself (Option-right-click Finder in the Dock → **Relaunch**, or log out and back in). If Quick Actions still shows only **Customize…**, click **Open Settings** in the guide. It opens Finder's Quick Actions list in System Settings, where you check the Dandi items. If that list does not open, go to **System Settings → General → Login Items & Extensions**, click ⓘ next to **Finder** under Extensions, and check the Dandi items.
- **Windows 11**: right-click → **Show more options** (or Shift+F10). Dandi is in that classic menu. Windows 10 shows it directly.

---

## Architecture

```text
dandi/
├── crates/
│   ├── dandi-core/    # Deep engine: codec (NFC/CP949/Shift_JIS/GB18030), safety, ExtractionSink, zip/7z/rar/tar, split volumes
│   ├── dandi-cli/     # Thin CLI (`pack`, `unpack`, `list`, `inspect`, `fix`)
│   └── dandi-eval/    # 100-point automated compatibility, security & performance harness
├── apps/
│   └── desktop/       # Thin Tauri v2 + React/TypeScript GUI (macOS + Windows)
├── packaging/
│   ├── macos/         # Headless Finder Quick Actions installer/uninstaller
│   └── windows/       # Per-user HKCU Explorer context menu installer/uninstaller
└── docs/
    ├── ARCHITECTURE.md
    ├── ISSUE_AUDIT.md
    └── EVAL_RUBRIC.md
```

---

## Roadmap

- [x] **M0 — Research & Architecture**: 24-bug cross-archiver audit ([`docs/ISSUE_AUDIT.md`](docs/ISSUE_AUDIT.md)), deep-module architecture ([`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)), 100-point eval rubric ([`docs/EVAL_RUBRIC.md`](docs/EVAL_RUBRIC.md)).
- [x] **M1 — Core Engine + CLI + Eval Harness**: `dandi-core`, `dandi-cli`, `dandi-eval` scoring **100/100** with real macOS ↔ Windows round-trips, hardened in M1.5 with `ExtractionSink`, structured warnings, and `SanitizedPath`.
- [x] **M2 — Tauri v2 Desktop GUI**: Drag-and-drop inspect/pack, archive tree preview, 1-click legacy encoding switcher, NFC repair, smart extraction, progress & clean cancellation.
- [x] **M3 — OS Shell Integration & Automated Releases**: Desktop warning/overwrite UX, macOS Finder Quick Actions, Windows HKCU Explorer context menu, cross-OS GitHub release pipeline with SHA-256 checksums, and multilingual OSS docs.
- [x] **M4 — Split Volumes, .7z Creation & .rar Reading**: PKWARE `.z01`/`.zip` and numeric `.001` split write/read with streaming volume discovery, `.7z` packing with AES-256 + encrypted names, RAR4/RAR5 extraction via the pure-Rust `rars` crate (no RARLAB code), desktop format & split pickers.

---

## Contributing & Security

- Read [`CONTRIBUTING.md`](CONTRIBUTING.md) for local build instructions, coding standards, and `dandi-eval` merge gates.
- Read [`SECURITY.md`](SECURITY.md) for Dandi's security threat model and private vulnerability reporting process.

## License & Trademark

- **Source Code**: Licensed under the [GNU General Public License v3.0](LICENSE) (`GPL-3.0-only`) © [ITP-Adieum](https://github.com/ITP-Adieum). Free for personal and commercial/company use.
- **Trademark**: The **Dandi** name and logo are trademarks of ITP-Adieum and are not covered by the GPL-3.0 license. Forks must use a distinct name and icon.
- **Commercial / Dual Licensing**: Commercial redistribution or proprietary embedding licenses are available from ITP-Adieum.
- **RAR support**: `.rar` reading uses the Apache-2.0 [`rars`](https://crates.io/crates/rars) crate. Dandi contains no RARLAB UnRAR code, whose license is incompatible with the GPL; Dandi cannot create `.rar` archives.
