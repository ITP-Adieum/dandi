<p align="center">
  <a href="README.md">English</a> | <a href="README.ko.md">한국어</a> | <strong>日本語</strong>
</p>

# Dandi (단디)

> **ファイル名が絶対に文字化けしない、高速・安全なオープンソース macOS / Windows / Linux アーカイバ**
>
> *Dandi (단디)* — 韓国語の方言で **「きっちり・抜かりなく・確実に」** を意味します。

---

## なぜ Dandi なのか？

macOS・Windows・Linux 間でアーカイブを共有すると、いまでも日常的にファイル名破損やセキュリティ事故が発生します。

- **macOS → Windows**: macOS は日本語の濁点・半濁点（`が` → `か+゙`、`ぱ` → `は+゚`）、韓国語（`한` → `ㅎ+ㅏ+ㄴ`）、欧州アクセント記号（`é`, `ü`）を **Unicode NFD** で保存し、`__MACOSX/` や `.DS_Store`、`._*` を混入させます。Dandi は既定で **Unicode NFC UTF-8（ZIP Bit 11）** に正規化し、OS 不要ファイルを除外します。
- **Windows → macOS**: 従来の Windows ツールが作成した ZIP は UTF-8 フラグなしで **Shift_JIS（`0x5C` バイトを含む `表`・`能`・`ソ` 等）**、**CP949**、**GB18030/GBK**、**Big5**、**Windows-1251/IBM866**、**Windows-1252** を格納するため macOS で文字化けします。Dandi は OS ロケールに依存しない **アーカイブ全体のコーパス自動判定** とワンクリック切り替え、NFC 修復（`dandi fix`）を提供します。
- **大容量・機密・`.rar` ファイル**: メールやメッセンジャーの容量制限に合わせて `.z01`/`.zip`（PKWARE）または `.001` に分割し、ファイル名まで隠す AES-256 の `.7z` を作成し、RAR4/RAR5 を GPL 互換の純 Rust リーダーで展開します。展開される全バイトは同じ安全検査を通ります。
- **実運用エッジケースと安全性**: UTC `0x5455` タイムスタンプの付与、macOS `.app` の実行権限（`+x`）と安全な相対シンボリックリンク保持、**Zip Slip・シンボリックリンク脱出・Zip Bomb** の防御、Windows 禁止文字・予約デバイス名（`CON`, `NUL`, `COM1`–`9`）のサニタイズ、大文字・小文字衝突の安全な回避、Windows `Zone.Identifier` ADS の引き継ぎを備えています。

---

## ダウンロード & インストール

最新のデスクトップインストーラおよび CLI アーカイブは **[GitHub Releases](https://github.com/ITP-Adieum/dandi/releases/latest)** からダウンロードできます（各リリースに `SHA256SUMS.txt` と `LICENSE` を同梱）。

| プラットフォーム | デスクトップアプリ *(`dandi` CLI・右クリック統合スクリプト同梱)* | 単体 CLI |
|---|---|---|
| **macOS (Apple Silicon)** | `Dandi-v*-macos-arm64.dmg`（または `.app.tar.gz`） | `dandi-v*-macos-arm64.tar.gz` |
| **Windows (x64)** | `Dandi-v*-windows-x64-setup.exe`（ユーザー単位） / `.msi`（全ユーザー） | `dandi-v*-windows-x64.zip` |
| **Linux (x64)** | — | `dandi-v*-linux-x64.tar.gz` |
| **ソースからビルド (Cargo)** | [`CONTRIBUTING.md`](CONTRIBUTING.md) を参照 | `cargo install --git https://github.com/ITP-Adieum/dandi dandi-cli` |

> 現在の v0.1.0 ビルドは未署名です。初回起動方法は [未署名ビルドの初回起動手順](#未署名ビルドの初回起動手順) をご確認ください。

---

## 検証済み 100/100 スコアカード & パフォーマンス

すべての変更は、実際の macOS（`ditto`/`unzip`）および Windows（Explorer COM / `Expand-Archive`）に対して自動評価ハーネス（[`dandi-eval`](docs/EVAL_RUBRIC.md)）で採点されます。

| カテゴリ | スコア | 主な検証項目 |
|---|---:|---|
| クロス OS ネイティブ互換性 | **30 / 30** | 実機 macOS ↔ Windows エクスプローラー往復、`.app` `+x`/シンボリックリンク、UTC `0x5455`、ZIP64、ZIP・7z AES-256 Unicode パスワード、`.7z`/`.rar`/`.tar.*`、分割 `.z01`/`.001`（Info-ZIP・libarchive で相互検証） |
| 多言語 & 文字コード精度 | **25 / 25** | 多言語 NFD → NFC、Shift_JIS（`0x5C`）、CP949、GB18030、Big5、キリル文字、`0x7075` CRC32 検証 |
| セキュリティ & ファイルシステム安全性 | **20 / 20** | Zip Slip（ZIP・RAR）、シンボリックリンク脱出、Zip Bomb `SafetyBudget`（ZIP・TAR・RAR）、Windows 予約名・長パス（`MAX_PATH`）、衝突保護 |
| パフォーマンス & 効率 | **15 / 15** | 並列 Deflate 圧縮 **454 MB/s**（`rayon` + `zlib-rs`）+ Smart Store、ストリーミング展開 **718 MB/s** |
| 信頼性 & スマート UX | **10 / 10** | スマート展開（`foo/foo/` 二重フォルダや tarbomb 防止）、即時キャンセルとロールバック、暗黙ディレクトリ補完 |
| **合計** | **100 / 100** | **スキップ 0 件・セキュリティブロッカー 0 件** |

---

## クイックスタート (CLI)

```bash
# ソースからインストール
cargo install --path crates/dandi-cli

# クロス OS 標準 UTF-8 NFC ZIP を作成（OS 不要ファイル自動除外）
dandi pack ./project -o project.zip

# ZIP / 7z / RAR / TAR（.tar/.tgz/.tar.gz/.tar.zst/.tar.bz2/.tar.xz）をスマート展開
dandi unpack archive.zip --dest ./out --mode smart

# 25 MB ごとに分割: project.z01, project.z02, ..., project.zip（--split-style numeric なら .001）
dandi pack ./project -o project.zip --split 25M

# AES-256 の高圧縮 .7z（ファイル名も暗号化）を .7z.001, .7z.002, ... に分割
dandi pack ./project -o project.7z --format 7z --password '단디-7z!2026' --split 100M

# 分割セットのどのパートからでも、または .rar / .part1.rar を展開
dandi unpack project.z01 --dest ./out
dandi unpack photos.part2.rar --dest ./out

# 形式・自動判定文字コード・フォルダツリーを確認
dandi inspect legacy_sjis.zip

# 曖昧なレガシー書庫の文字コードを手動指定
dandi list legacy.zip --encoding shift_jis
dandi unpack legacy.zip --dest ./out --encoding cp949

# 文字化けする旧 ZIP をクリーンな UTF-8 NFC ZIP に修復
dandi fix broken.zip -o clean_nfc.zip
```

全コマンドでスクリプト連携用の `--json` 出力に対応しています。

---

## デスクトップアプリ & 右クリック統合

Tauri v2 デスクトップアプリ（`apps/desktop`）は `dandi-core` 上の軽量 GUI で、ドラッグ＆ドロップによるプレビュー・圧縮、ZIP（最大互換性）/ 7z（高圧縮 + AES-256）の形式選択、分割圧縮（10 / 25 / 100 MB・カスタム）、文字コード即時切替、スマート／そのまま／フォルダ作成モード、上書き保護、展開時警告の詳細表示、キャンセル機能を備えています。

### 右クリックメニュー

インストーラーが自動で登録します。手動で実行するものはありません。

- **Windows**: `-setup.exe`（ユーザー単位）と `.msi` のインストーラーがエクスプローラーのメニューを `HKCU` に登録します。管理者権限の確認はなく、Win10/Win11 で重複もしません。アンインストールすると追加したキーをすべて削除します。
- **macOS**: `Dandi.app` の初回起動時に Finder クイックアクションを `~/Library/Services/` に追加します（Finder → 右クリック → クイックアクション）。メインウィンドウを開かずバックグラウンドで実行され、ローカル・iCloud Drive・外付けドライブのいずれでも動作します。ダウンロードフォルダから直接起動すると macOS は一時コピーから実行するため、アプリケーションフォルダへ移動してから登録します。
- **オン / オフ**: 上部バーの歯車ボタン → **右クリックメニュー**。スイッチは実際の登録状態を表示します。オフにした設定は再起動・再インストール・アップデート後も保持されます。

アプリとコンテキストメニューは15言語に対応しています。 [ko, en, ja, zh-Hans, zh-Hant, es, fr, de, pt-BR, ru, it, vi, th, id, tr](packaging/menu-labels.tsv)

| 言語 | ファイル・フォルダ | アーカイブ |
| --- | --- | --- |
| English | Compress with Dandi | Extract with Dandi · Open with Dandi |
| 한국어 | 단디로 압축 | 단디로 압축 풀기 · 단디로 열기 |
| 日本語 | Dandiで圧縮 | Dandiで展開 · Dandiで開く |

メニュー名は Dandi の表示言語に従います。歯車ボタン → **言語** で選べ、既定の **システム言語** は OS の言語を使い、未対応の言語なら英語になります。アーカイブ用メニューは `.zip`, `.z01`, `.7z`, `.rar`, `.001`, `.tar`, `.tgz`, `.gz`, `.zst`, `.bz2`, `.xz`, `.tzst`, `.tbz2`, `.txz` に表示されます。

Windows の注意点:
- Windows 11 では **その他のオプションを確認**（Shift+F10）の中に表示されます。Windows 11 の最上位メニューには署名済みアプリパッケージが必要なため、未署名ビルドでは対応できません。
- 展開 / 開くは最大 100 個まで同時に選択できます。圧縮は選択した項目ごとにアーカイブを 1 つ作り、15 個を超えて選択すると Windows がメニューを隠します。
- `.msi` は全ユーザー向けにインストールされますが、メニューの追加・削除はインストーラーを実行したアカウントにのみ行われます。

### 手動スクリプト

単体 CLI アーカイブを使う場合や、手動で登録し直す場合：

```bash
# macOS — Dandi.app、展開した dandi-v*-macos-arm64.tar.gz、または git チェックアウトから
/Applications/Dandi.app/Contents/Resources/packaging/macos/install-quick-actions.sh
# オプション: --lang zh-Hant --dandi-bin /path/to/dandi --restart-finder --dry-run
/Applications/Dandi.app/Contents/Resources/packaging/macos/uninstall-quick-actions.sh
```

```powershell
# Windows — .msi の場合は $env:ProgramFiles\Dandi、CLI アーカイブ・チェックアウトでは .\packaging\windows を使用
powershell -ExecutionPolicy Bypass -File "$env:LOCALAPPDATA\Dandi\packaging\windows\install-context-menu.ps1"
# オプション: -Language pt-BR -DandiBin C:\path\to\dandi.exe -DesktopBin C:\path\to\dandi-desktop.exe -DryRun
powershell -ExecutionPolicy Bypass -File "$env:LOCALAPPDATA\Dandi\packaging\windows\uninstall-context-menu.ps1"
```

---

## 未署名ビルドの初回起動手順

コード署名証明書の導入前のビルドでは、OS の保護警告が表示される場合があります。

- **macOS**: `Dandi.app` を `/Applications` に移動後、Gatekeeper の警告が表示された場合は次のいずれかを実行してください。
  1. **システム設定 → プライバシーとセキュリティ → このまま開く** をクリック（英語 UI: **System Settings → Privacy & Security → Open Anyway**）
  2. ターミナルで隔離属性を解除:
     ```bash
     xattr -dr com.apple.quarantine /Applications/Dandi.app
     # CLI バイナリ単体の場合:
     xattr -d com.apple.quarantine /path/to/dandi
     ```
- **Windows**: Microsoft Defender SmartScreen が表示された場合は **詳細情報** → **実行** をクリックしてください。リリースページの `SHA256SUMS.txt` でハッシュ値を確認することを推奨します。

### 右クリックメニューが表示されないとき

Dandi はメニューの登録を初めて確認したときに短い案内を表示します。歯車ボタン → **右クリックメニュー** → **右クリックメニューが表示されませんか？** からいつでも開き直せます。

- **macOS**: Finder は起動時にしか新しいクイックアクションを読み込みません。案内から Finder を再起動するか、自分で再起動してください。Dock の Finder を Option-右クリック → **再度開く**、またはログアウトして再ログインします。それでもクイックアクションに **カスタマイズ…** しか表示されない場合は、案内の **設定を開く** をクリックしてください。システム設定の Finder クイックアクション一覧が開くので、Dandi の項目にチェックを入れます。一覧が開かない場合は **システム設定 → 一般 → ログイン項目と機能拡張** に進んでください。機能拡張の **Finder** の横にある ⓘ をクリックし、Dandi の項目にチェックを入れます。
- **Windows 11**: 右クリック → **その他のオプションを確認**（または Shift+F10）の中に Dandi があります。Windows 10 ではそのまま表示されます。

---

## ロードマップ

- [x] **M0 — 調査 & 設計**: 既存アーカイバの 24 件の実バグ調査（[`docs/ISSUE_AUDIT.md`](docs/ISSUE_AUDIT.md)）、ディープモジュール設計（[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)）、100 点評価基準（[`docs/EVAL_RUBRIC.md`](docs/EVAL_RUBRIC.md)）。
- [x] **M1 — コアエンジン + CLI + 自動評価ハーネス**: `dandi-core` / `dandi-cli` / `dandi-eval` で **100/100** を達成。M1.5 にて `ExtractionSink`・構造化警告・`SanitizedPath` を強化。
- [x] **M2 — Tauri v2 デスクトップ GUI**: ドラッグ＆ドロップ、ツリープレビュー、ワンクリック文字コード切替、NFC 修復、スマート展開、進捗・キャンセル。
- [x] **M3 — OS シェル統合 & 自動リリースパイプライン**: デスクトップ警告/上書き UI、macOS Finder クイックアクション、Windows HKCU エクスプローラー統合、クロス OS リリースワークフローと SHA-256 チェックサム、多言語ドキュメント。
- [x] **M4 — 分割圧縮・.7z 作成・.rar 展開**: PKWARE `.z01`/`.zip` と数字形式 `.001` の分割書き込み/読み込み（ボリューム自動検出・ストリーミング）、AES-256 + ファイル名暗号化の `.7z` 作成、純 Rust の `rars` クレートによる RAR4/RAR5 展開（RARLAB コードなし）、デスクトップの形式・分割選択。

---

## コントリビューション & セキュリティ

- 開発環境・コーディング規約・`dandi-eval` ゲートについては [`CONTRIBUTING.md`](CONTRIBUTING.md) をご覧ください。
- セキュリティ脅威モデルと脆弱性の非公開報告手順は [`SECURITY.md`](SECURITY.md) をご覧ください。

## ライセンスと商標

- **ソースコード**: [GNU General Public License v3.0](LICENSE)（`GPL-3.0-only`）© [ITP-Adieum](https://github.com/ITP-Adieum)。個人利用・商用利用ともに無料です。
- **商標**: **Dandi** の名称およびロゴは ITP-Adieum の商標であり、GPL-3.0 ライセンスには含まれません。フォーク版では別の名称とアイコンを使用してください。
- **商用 / デュアルライセンス**: プロプライエタリ製品への組み込みや商用再配布については ITP-Adieum までお問い合わせください。
- **RAR 対応**: `.rar` の展開には Apache-2.0 の [`rars`](https://crates.io/crates/rars) クレートを使用します。GPL と互換性のない RARLAB UnRAR のコードは含まれておらず、Dandi は `.rar` を作成できません。
