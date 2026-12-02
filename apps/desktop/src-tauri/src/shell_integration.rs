//! Explorer / Finder right-click menu registration.
//!
//! The packaging scripts (`packaging/windows/*.ps1`, `packaging/macos/*.sh`) are the only
//! code that writes or removes menu entries; the NSIS hooks, the MSI fragment and this
//! module all run them. This module only reads the current registration directly, and
//! keeps the user's on/off choice in `context-menu.state` so that app launches and NSIS
//! reinstalls respect it (`hooks.nsh` reads the same file).

use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};

use crate::error::CommandError;

pub const STATE_FILE_NAME: &str = "context-menu.state";

/// What Finder's own "Quick Actions › Customize…" opens: the Finder list in the Extensions
/// settings (macOS 13+; on 15+ that pane lives under General › Login Items & Extensions).
pub const FINDER_QUICK_ACTIONS_SETTINGS_URL: &str =
    "x-apple.systempreferences:com.apple.ExtensionsPreferences?extensionPointIdentifier=com.apple.finder-quick-actions";
/// General › Login Items & Extensions, for when the Finder list cannot be opened directly.
pub const LOGIN_ITEMS_SETTINGS_URL: &str =
    "x-apple.systempreferences:com.apple.LoginItems-Settings.extension";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MenuLocale {
    En,
    Ko,
    Ja,
    #[serde(rename = "zh-Hans")]
    ZhHans,
    #[serde(rename = "zh-Hant")]
    ZhHant,
    Es,
    Fr,
    De,
    #[serde(rename = "pt-BR")]
    PtBr,
    Ru,
    It,
    Vi,
    Th,
    Id,
    Tr,
}

impl MenuLocale {
    pub fn code(self) -> &'static str {
        match self {
            MenuLocale::En => "en",
            MenuLocale::Ko => "ko",
            MenuLocale::Ja => "ja",
            MenuLocale::ZhHans => "zh-Hans",
            MenuLocale::ZhHant => "zh-Hant",
            MenuLocale::Es => "es",
            MenuLocale::Fr => "fr",
            MenuLocale::De => "de",
            MenuLocale::PtBr => "pt-BR",
            MenuLocale::Ru => "ru",
            MenuLocale::It => "it",
            MenuLocale::Vi => "vi",
            MenuLocale::Th => "th",
            MenuLocale::Id => "id",
            MenuLocale::Tr => "tr",
        }
    }

    fn parse(raw: &str) -> Option<Self> {
        use serde::de::value::{Error, StrDeserializer};
        Self::deserialize(StrDeserializer::<Error>::new(raw)).ok()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ContextMenuStatus {
    /// `"windows"`, `"macos"`, or `"unsupported"`; the settings text differs per OS.
    pub platform: &'static str,
    pub registered: bool,
    /// Windows 11 keeps classic menu entries under "Show more options".
    pub windows11: bool,
}

/// The user's last explicit choice. `On(None)` comes from files written without a locale.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Preference {
    On(Option<MenuLocale>),
    Off,
}

impl Preference {
    fn parse(raw: &str) -> Option<Self> {
        let mut parts = raw.split_whitespace();
        match parts.next()? {
            "off" => Some(Preference::Off),
            "on" => Some(Preference::On(parts.next().and_then(MenuLocale::parse))),
            _ => None,
        }
    }

    fn serialize(self) -> String {
        match self {
            Preference::Off => "off".to_string(),
            Preference::On(Some(locale)) => format!("on {}", locale.code()),
            Preference::On(None) => "on".to_string(),
        }
    }
}

/// Where the menu lives for this process.
#[derive(Clone, Debug)]
pub enum MenuTarget {
    /// Finder Quick Actions folder (`~/Library/Services` in release builds).
    MacServices(PathBuf),
    /// HKCU sub key that holds `*\shell`, `Directory\shell`, … (`Software\Classes`).
    WindowsRegistry(String),
    Unsupported,
}

#[derive(Clone, Debug)]
pub struct ShellIntegration {
    pub scripts_dir: PathBuf,
    pub cli_bin: Option<PathBuf>,
    pub desktop_bin: Option<PathBuf>,
    pub state_file: PathBuf,
    pub target: MenuTarget,
    /// macOS App Translocation: the app runs from a random read-only copy whose path
    /// disappears after quit, so baking it into the menu would break it.
    pub translocated: bool,
}

impl ShellIntegration {
    /// Resolves paths for the running app. Debug builds keep the menu and the state file
    /// in a sandbox that Explorer / Finder never read, so `tauri dev` cannot change a
    /// developer's real menu or the installed app's recorded choice (same config dir).
    pub fn for_app(resource_dir: &Path, config_dir: &Path) -> Self {
        let sandbox = config_dir.join("dev-sandbox");
        let exe = std::env::current_exe().ok();
        let exe_dir = exe.as_deref().and_then(Path::parent).map(Path::to_path_buf);
        let cli_name = if cfg!(windows) { "dandi.exe" } else { "dandi" };
        let cli_bin = exe_dir
            .as_ref()
            .map(|dir| dir.join(cli_name))
            .filter(|p| p.is_file());
        let translocated = exe
            .as_deref()
            .map(|p| p.to_string_lossy().contains("/AppTranslocation/"))
            .unwrap_or(false);

        let target = if cfg!(target_os = "macos") {
            let services = if cfg!(debug_assertions) {
                Some(sandbox.join("Services"))
            } else {
                home_dir().map(|h| h.join("Library").join("Services"))
            };
            services.map_or(MenuTarget::Unsupported, MenuTarget::MacServices)
        } else if cfg!(windows) {
            let root = if cfg!(debug_assertions) {
                r"Software\DandiDev\Classes"
            } else {
                r"Software\Classes"
            };
            MenuTarget::WindowsRegistry(root.to_string())
        } else {
            MenuTarget::Unsupported
        };

        let platform_dir = if cfg!(windows) { "windows" } else { "macos" };
        Self {
            scripts_dir: resource_dir.join("packaging").join(platform_dir),
            cli_bin,
            desktop_bin: exe,
            state_file: if cfg!(debug_assertions) {
                sandbox.join(STATE_FILE_NAME)
            } else {
                config_dir.join(STATE_FILE_NAME)
            },
            target,
            translocated,
        }
    }

    pub fn status(&self) -> ContextMenuStatus {
        let platform = match self.target {
            MenuTarget::MacServices(_) => "macos",
            MenuTarget::WindowsRegistry(_) => "windows",
            MenuTarget::Unsupported => "unsupported",
        };
        ContextMenuStatus {
            platform,
            registered: self.is_registered(),
            windows11: matches!(self.target, MenuTarget::WindowsRegistry(_))
                && windows_build().is_some_and(|build| is_windows11_build(&build)),
        }
    }

    /// Finder reads new Quick Actions only when it starts, so the app offers a restart.
    pub fn restart_finder(&self) -> Result<(), CommandError> {
        if !matches!(self.target, MenuTarget::MacServices(_)) {
            return Err(CommandError::invalid_input(
                "Restarting Finder is only available on macOS.",
            ));
        }
        let mut cmd = Command::new("/usr/bin/killall");
        cmd.arg("Finder");
        run_script(cmd)
    }

    /// Toggle from the settings menu: applies the change and records the choice.
    pub fn set_enabled(
        &self,
        enabled: bool,
        locale: MenuLocale,
    ) -> Result<ContextMenuStatus, CommandError> {
        self.ensure_supported()?;
        if enabled {
            if self.translocated {
                return Err(CommandError::invalid_input(
                    "Move Dandi to Applications to enable Finder Quick Actions.",
                ));
            }
            self.run_install(locale)?;
            self.write_preference(Preference::On(Some(locale)))?;
        } else {
            self.run_uninstall()?;
            self.write_preference(Preference::Off)?;
        }
        Ok(self.status())
    }

    /// Runs at startup and whenever the display language changes.
    ///
    /// - no choice recorded yet (first run): apply the display language to installer-created entries
    /// - `off`: never touch the menu
    /// - `on`: keep it registered, relabelled to `locale`
    pub fn sync(&self, locale: MenuLocale) -> Result<ContextMenuStatus, CommandError> {
        if self.translocated || matches!(self.target, MenuTarget::Unsupported) {
            return Ok(self.status());
        }
        match self.read_preference() {
            None => {
                self.run_install(locale)?;
                self.write_preference(Preference::On(Some(locale)))?;
            }
            Some(Preference::Off) => {}
            Some(Preference::On(previous)) => {
                if !self.is_registered() || previous != Some(locale) {
                    self.run_install(locale)?;
                    self.write_preference(Preference::On(Some(locale)))?;
                }
            }
        }
        Ok(self.status())
    }

    fn ensure_supported(&self) -> Result<(), CommandError> {
        if matches!(self.target, MenuTarget::Unsupported) {
            return Err(CommandError::invalid_input(
                "Right-click menu integration is only available on Windows and macOS.",
            ));
        }
        Ok(())
    }

    fn read_preference(&self) -> Option<Preference> {
        let raw = std::fs::read_to_string(&self.state_file).ok()?;
        Preference::parse(&raw)
    }

    fn write_preference(&self, pref: Preference) -> Result<(), CommandError> {
        if let Some(parent) = self.state_file.parent() {
            std::fs::create_dir_all(parent).map_err(|e| {
                CommandError::internal(format!("cannot create {}: {e}", parent.display()))
            })?;
        }
        // No trailing newline: hooks.nsh compares the first three bytes against "off".
        std::fs::write(&self.state_file, pref.serialize()).map_err(|e| {
            CommandError::internal(format!("cannot write {}: {e}", self.state_file.display()))
        })
    }

    fn is_registered(&self) -> bool {
        match &self.target {
            MenuTarget::MacServices(dir) => mac_services_registered(dir),
            MenuTarget::WindowsRegistry(root) => windows_registry_registered(root),
            MenuTarget::Unsupported => false,
        }
    }

    fn run_install(&self, locale: MenuLocale) -> Result<(), CommandError> {
        match &self.target {
            MenuTarget::MacServices(dir) => {
                let mut cmd = Command::new("/bin/bash");
                cmd.arg(self.scripts_dir.join("install-quick-actions.sh"));
                if let Some(cli) = &self.cli_bin {
                    cmd.arg("--dandi-bin").arg(cli);
                }
                cmd.arg("--services-dir")
                    .arg(dir)
                    .args(["--lang", locale.code()]);
                run_script(cmd)
            }
            MenuTarget::WindowsRegistry(root) => {
                let mut cmd =
                    powershell_command(&self.scripts_dir.join("install-context-menu.ps1"));
                if let Some(cli) = &self.cli_bin {
                    cmd.arg("-DandiBin").arg(cli);
                }
                if let Some(desktop) = &self.desktop_bin {
                    cmd.arg("-DesktopBin").arg(desktop);
                }
                cmd.args(["-Language", locale.code()])
                    .arg("-RegistryRoot")
                    .arg(format!(r"HKCU:\{root}"));
                run_script(cmd)
            }
            MenuTarget::Unsupported => Ok(()),
        }
    }

    fn run_uninstall(&self) -> Result<(), CommandError> {
        match &self.target {
            MenuTarget::MacServices(dir) => {
                let mut cmd = Command::new("/bin/bash");
                cmd.arg(self.scripts_dir.join("uninstall-quick-actions.sh"))
                    .arg("--services-dir")
                    .arg(dir);
                run_script(cmd)
            }
            MenuTarget::WindowsRegistry(root) => {
                let mut cmd =
                    powershell_command(&self.scripts_dir.join("uninstall-context-menu.ps1"));
                cmd.arg("-RegistryRoot").arg(format!(r"HKCU:\{root}"));
                run_script(cmd)
            }
            MenuTarget::Unsupported => Ok(()),
        }
    }
}

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
}

fn run_script(mut cmd: Command) -> Result<(), CommandError> {
    let output = cmd
        .output()
        .map_err(|e| CommandError::internal(format!("cannot run menu script: {e}")))?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let detail = stderr
        .lines()
        .chain(stdout.lines())
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("no output");
    Err(CommandError::internal(format!(
        "menu script failed ({}): {detail}",
        output.status
    )))
}

fn powershell_command(script: &Path) -> Command {
    // Absolute path so a `powershell.exe` planted on PATH or in the working directory is
    // never picked up.
    let system_root = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let exe = system_root
        .join("System32")
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe");
    let mut cmd = Command::new(exe);
    cmd.args([
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
    ])
    .arg(script);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

/// Registered when both the compress and extract Quick Actions are present. They are
/// found by the `DandiQuickAction` key that `install-quick-actions.sh` writes, because
/// the folder names follow the menu language.
fn mac_services_registered(dir: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    let mut compress = false;
    let mut extract = false;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("workflow") {
            continue;
        }
        let Ok(plist) = std::fs::read_to_string(path.join("Contents").join("Info.plist")) else {
            continue;
        };
        match quick_action_id(&plist) {
            Some("compress") => compress = true,
            Some("extract") => extract = true,
            _ => {}
        }
    }
    compress && extract
}

fn quick_action_id(plist: &str) -> Option<&str> {
    let after_key = plist.split("<key>DandiQuickAction</key>").nth(1)?;
    let value = after_key.trim_start().strip_prefix("<string>")?;
    value.split("</string>").next()
}

/// Windows 11 reports itself as 10.0 and is told apart by build number.
fn is_windows11_build(build: &str) -> bool {
    build.trim().parse::<u32>().is_ok_and(|n| n >= 22000)
}

#[cfg(windows)]
fn windows_build() -> Option<String> {
    use winreg::enums::HKEY_LOCAL_MACHINE;
    use winreg::RegKey;

    RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion")
        .and_then(|key| key.get_value("CurrentBuildNumber"))
        .ok()
}

#[cfg(not(windows))]
fn windows_build() -> Option<String> {
    None
}

#[cfg(windows)]
fn windows_registry_registered(root: &str) -> bool {
    use winreg::enums::HKEY_CURRENT_USER;
    use winreg::RegKey;

    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    [
        r"*\shell\DandiCompress\command",
        r"Directory\shell\DandiCompress\command",
        r"SystemFileAssociations\.zip\shell\DandiExtract\command",
        r"SystemFileAssociations\.zip\shell\DandiOpen\command",
    ]
    .iter()
    .all(|sub| hkcu.open_subkey(format!(r"{root}\{sub}")).is_ok())
}

#[cfg(not(windows))]
fn windows_registry_registered(_root: &str) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn preference_round_trips_and_tolerates_unknown_locale() {
        for pref in [
            Preference::Off,
            Preference::On(None),
            Preference::On(Some(MenuLocale::Ko)),
            Preference::On(Some(MenuLocale::Ja)),
        ] {
            assert_eq!(Preference::parse(&pref.serialize()), Some(pref));
        }
        assert_eq!(Preference::parse("on xx\n"), Some(Preference::On(None)));
        assert_eq!(Preference::parse(" off \r\n"), Some(Preference::Off));
        assert_eq!(Preference::parse("garbage"), None);
        assert_eq!(Preference::parse(""), None);
        let catalog = include_str!("../../../../packaging/menu-labels.tsv");
        for row in catalog.lines().skip(1) {
            let code = row.split('\t').next().unwrap();
            assert_eq!(MenuLocale::parse(code).unwrap().code(), code);
        }
        assert!(Preference::Off.serialize().starts_with("off"));
        assert!(!Preference::On(Some(MenuLocale::En))
            .serialize()
            .starts_with("off"));
    }

    #[test]
    fn windows11_is_build_22000_or_later() {
        assert!(!is_windows11_build("19045"));
        assert!(is_windows11_build("22000"));
        assert!(is_windows11_build("26100\n"));
        assert!(!is_windows11_build(""));
        assert!(!is_windows11_build("abc"));
    }

    #[test]
    fn quick_action_id_reads_marker_value() {
        let plist = "<dict>\n  <key>DandiQuickAction</key>\n  <string>extract</string>\n";
        assert_eq!(quick_action_id(plist), Some("extract"));
        assert_eq!(quick_action_id("<dict></dict>"), None);
    }

    #[test]
    fn unsupported_target_reports_unsupported_and_rejects_toggle() {
        let dir = TempDir::new().unwrap();
        let shell = ShellIntegration {
            scripts_dir: dir.path().to_path_buf(),
            cli_bin: None,
            desktop_bin: None,
            state_file: dir.path().join(STATE_FILE_NAME),
            target: MenuTarget::Unsupported,
            translocated: false,
        };
        assert_eq!(
            shell.sync(MenuLocale::En).unwrap(),
            ContextMenuStatus {
                platform: "unsupported",
                registered: false,
                windows11: false
            }
        );
        assert!(shell.set_enabled(true, MenuLocale::En).is_err());
        assert!(shell.restart_finder().is_err());
        assert!(!shell.state_file.exists());
    }

    /// Runs the real `packaging/macos` scripts against a temporary Services folder. The
    /// scripts skip the Finder cache refresh for any folder other than ~/Library/Services.
    #[cfg(target_os = "macos")]
    mod macos_scripts {
        use super::*;

        fn sandbox() -> (TempDir, ShellIntegration) {
            let dir = TempDir::new().unwrap();
            let scripts_dir =
                Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../packaging/macos");
            let cli = dir.path().join("dandi");
            std::fs::write(&cli, "#!/bin/sh\n").unwrap();
            let mut perms = std::fs::metadata(&cli).unwrap().permissions();
            std::os::unix::fs::PermissionsExt::set_mode(&mut perms, 0o755);
            std::fs::set_permissions(&cli, perms).unwrap();
            let shell = ShellIntegration {
                scripts_dir,
                cli_bin: Some(cli),
                desktop_bin: None,
                state_file: dir.path().join("config").join(STATE_FILE_NAME),
                target: MenuTarget::MacServices(dir.path().join("Services")),
                translocated: false,
            };
            (dir, shell)
        }

        fn services(shell: &ShellIntegration) -> &Path {
            match &shell.target {
                MenuTarget::MacServices(dir) => dir,
                _ => unreachable!(),
            }
        }

        fn workflow_names(shell: &ShellIntegration) -> Vec<String> {
            let mut names: Vec<String> = std::fs::read_dir(services(shell))
                .map(|rd| {
                    rd.flatten()
                        .map(|e| e.file_name().to_string_lossy().into_owned())
                        .collect()
                })
                .unwrap_or_default();
            names.sort();
            names
        }

        fn state(shell: &ShellIntegration) -> String {
            std::fs::read_to_string(&shell.state_file).unwrap_or_default()
        }

        #[test]
        fn first_run_registers_then_toggle_and_relabel() {
            let (_dir, shell) = sandbox();
            assert!(!shell.status().registered);

            let status = shell.sync(MenuLocale::Ko).unwrap();
            assert!(status.registered);
            assert_eq!(state(&shell), "on ko");
            let names = workflow_names(&shell);
            assert!(
                names.contains(&"단디로 압축.workflow".to_string()),
                "{names:?}"
            );
            assert!(names.contains(&"단디로 압축 풀기.workflow".to_string()));

            // Language change replaces the labels instead of adding a second set.
            shell.sync(MenuLocale::En).unwrap();
            let names = workflow_names(&shell);
            assert!(names.contains(&"Compress with Dandi.workflow".to_string()));
            assert!(!names.iter().any(|n| n.starts_with("단디")), "{names:?}");
            assert_eq!(state(&shell), "on en");

            let status = shell.set_enabled(false, MenuLocale::En).unwrap();
            assert!(!status.registered);
            assert!(workflow_names(&shell).is_empty());
            assert_eq!(state(&shell), "off");

            // Turned off: later launches and language changes leave it alone.
            assert!(!shell.sync(MenuLocale::Ja).unwrap().registered);
            assert_eq!(state(&shell), "off");

            let status = shell.set_enabled(true, MenuLocale::Ja).unwrap();
            assert!(status.registered);
            assert!(workflow_names(&shell).contains(&"Dandiで圧縮.workflow".to_string()));
            assert_eq!(state(&shell), "on ja");
        }

        #[test]
        fn first_run_relabels_installer_registration() {
            let (_dir, shell) = sandbox();
            shell.run_install(MenuLocale::Ja).unwrap();

            assert!(shell.sync(MenuLocale::Ko).unwrap().registered);
            assert!(workflow_names(&shell).contains(&"단디로 압축.workflow".to_string()));
            assert_eq!(state(&shell), "on ko");
        }

        #[test]
        fn translocated_first_run_waits_for_a_stable_location() {
            let (_dir, mut shell) = sandbox();
            shell.translocated = true;
            assert!(!shell.sync(MenuLocale::En).unwrap().registered);
            assert!(!shell.state_file.exists());
        }

        #[test]
        fn translocated_relabel_preserves_stable_registration() {
            let (_dir, mut shell) = sandbox();
            shell.sync(MenuLocale::En).unwrap();
            shell.translocated = true;
            assert!(shell.sync(MenuLocale::Ko).unwrap().registered);
            assert!(workflow_names(&shell).contains(&"Compress with Dandi.workflow".to_string()));
            assert_eq!(state(&shell), "on en");
        }

        fn run_script(shell: &ShellIntegration, home: &Path, script: &str, args: &[&str]) {
            let output = Command::new("/bin/bash")
                .arg(shell.scripts_dir.join(script))
                .args(args)
                .env("HOME", home)
                .stdin(std::process::Stdio::null())
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
        }

        fn plist_print(plist: &Path, key: &str) -> Option<String> {
            let output = Command::new("/usr/libexec/PlistBuddy")
                .args(["-c", &format!("Print '{key}'")])
                .arg(plist)
                .output()
                .unwrap();
            output
                .status
                .success()
                .then(|| String::from_utf8_lossy(&output.stdout).trim().to_string())
        }

        /// Finder's Quick Actions list (macOS 26) reads FinderActive / FinderOrdering, so
        /// the scripts write and remove those keys too. `--pbs-plist` and a throwaway HOME
        /// keep the real `pbs` preferences and Finder out of the test.
        #[test]
        fn scripts_write_and_remove_finder_quick_action_keys() {
            let (dir, shell) = sandbox();
            let home = dir.path().join("home");
            std::fs::create_dir_all(&home).unwrap();
            let pbs = dir.path().join("pbs.plist");
            std::fs::write(
                &pbs,
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict>\
                 <key>FinderActive</key><dict><key>APPEXTENSION-other</key><true/></dict>\
                 <key>FinderOrdering</key><dict><key>APPEXTENSION-other</key><integer>4</integer></dict>\
                 </dict></plist>\n",
            )
            .unwrap();
            let services = services(&shell).to_str().unwrap().to_string();
            let pbs_arg = pbs.to_str().unwrap().to_string();
            let cli = shell
                .cli_bin
                .as_ref()
                .unwrap()
                .to_str()
                .unwrap()
                .to_string();
            let install = |lang: &str| {
                run_script(
                    &shell,
                    &home,
                    "install-quick-actions.sh",
                    &[
                        "--dandi-bin",
                        &cli,
                        "--services-dir",
                        &services,
                        "--pbs-plist",
                        &pbs_arg,
                        "--lang",
                        lang,
                    ],
                )
            };
            let key = |table: &str, name: &str| {
                format!(":{table}:SERVICE-(null) - {name} - runWorkflowAsService")
            };

            install("ko");
            assert_eq!(
                plist_print(&pbs, &key("FinderActive", "단디로 압축")).as_deref(),
                Some("true")
            );
            assert_eq!(
                plist_print(&pbs, &key("FinderOrdering", "단디로 압축")).as_deref(),
                Some("5")
            );
            assert_eq!(
                plist_print(&pbs, &key("FinderOrdering", "단디로 압축 풀기")).as_deref(),
                Some("6")
            );
            assert!(plist_print(
                &pbs,
                ":NSServicesStatus:(null) - 단디로 압축 - runWorkflowAsService:enabled_context_menu"
            )
            .is_some());

            // A language switch replaces the keys instead of leaving the old labels behind.
            install("en");
            assert!(plist_print(&pbs, &key("FinderActive", "단디로 압축")).is_none());
            assert_eq!(
                plist_print(&pbs, &key("FinderActive", "Extract with Dandi")).as_deref(),
                Some("true")
            );

            // Workflows deleted by hand still get their keys removed.
            let moved = dir.path().join("moved-by-hand");
            std::fs::rename(&services, &moved).unwrap();
            run_script(
                &shell,
                &home,
                "uninstall-quick-actions.sh",
                &["--services-dir", &services, "--pbs-plist", &pbs_arg],
            );
            let all = plist_print(&pbs, ":").unwrap();
            assert!(!all.contains("Dandi"), "{all}");
            assert_eq!(
                plist_print(&pbs, ":FinderOrdering:APPEXTENSION-other").as_deref(),
                Some("4")
            );
            assert!(std::fs::read_dir(home).unwrap().next().is_none());
        }

        #[test]
        fn removed_entries_are_restored_while_preference_is_on() {
            let (_dir, shell) = sandbox();
            shell.sync(MenuLocale::En).unwrap();
            shell.run_uninstall().unwrap();
            assert!(!shell.status().registered);
            assert!(shell.sync(MenuLocale::En).unwrap().registered);
        }
    }

    /// Writes under a throwaway HKCU key, so it only runs on CI runners.
    #[cfg(windows)]
    #[test]
    fn windows_scripts_register_and_remove_under_temporary_root() {
        if std::env::var_os("CI").is_none() {
            eprintln!("skipped: registry test runs only when CI is set");
            return;
        }
        let dir = TempDir::new().unwrap();
        let root = format!(r"Software\DandiTest-{}\Classes", std::process::id());
        let shell = ShellIntegration {
            scripts_dir: Path::new(env!("CARGO_MANIFEST_DIR")).join(r"..\..\..\packaging\windows"),
            cli_bin: None,
            desktop_bin: None,
            state_file: dir.path().join(STATE_FILE_NAME),
            target: MenuTarget::WindowsRegistry(root.clone()),
            translocated: false,
        };
        let result = std::panic::catch_unwind(|| {
            assert!(shell.sync(MenuLocale::Ko).unwrap().registered);
            assert!(!shell.set_enabled(false, MenuLocale::Ko).unwrap().registered);
            assert!(shell.set_enabled(true, MenuLocale::Ja).unwrap().registered);
            assert!(!shell.set_enabled(false, MenuLocale::Ja).unwrap().registered);
        });
        let parent = root.trim_end_matches(r"\Classes");
        let _ = winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER).delete_subkey_all(parent);
        if let Err(panic) = result {
            std::panic::resume_unwind(panic);
        }
    }
}
