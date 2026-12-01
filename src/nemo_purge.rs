//! TBFDesk 1.4.28: "uninstall AND delete the configuration" (operator request 2026-12-01).
//!
//! An uninstall keeps the configuration on purpose (upstream behaviour): a reinstall then
//! continues with the same ID, device key, server settings and last policy, and shows no
//! provisioning window. When the operator wants a machine to start fresh, the uninstall
//! can now also delete it:
//!
//! - Windows: `--uninstall` asks once (Yes/No, default No) on an interactive desktop;
//!   `--uninstall --purge-config` deletes and `--uninstall --keep-config` keeps without
//!   asking; a non-interactive run (session 0: SCCM, SSH, a SYSTEM task) keeps it. The
//!   deletion runs inside the elevated uninstall script, after the service and every
//!   TBFDesk process are stopped -- the `--uninstall` process itself is killed by that
//!   script, so nothing after `uninstall_me` would run.
//! - Linux: `apt purge` (res/DEBIAN/postrm, `purge` branch); `apt remove` keeps it.
//!
//! What goes: the app's config directory of the service profile and of EVERY user
//! profile -- the next install imports the installing user's config
//! (platform/windows.rs get_import_config) and the service copies root's config to the
//! user's (Linux), so deleting only one of them would bring the identity back. Also the
//! pre-rename "RustDesk" directories, but only when they carry a TBFDesk option
//! (`nemo-...`): `Config::migrate_legacy_app_name` copies a RustDesk-named config into an
//! empty TBFDesk directory on the first start, so a stale pre-rename copy would resurrect
//! the old ID; an upstream RustDesk install on the same machine has no `nemo-` options
//! and is left alone.

/// Options only TBFDesk writes. A RustDesk-named config directory holding one of them was
/// written by a pre-rename TBFDesk, not by an upstream RustDesk install.
pub const TBFDESK_CONFIG_MARKER: &str = "nemo-";

/// Command-line flags of `--uninstall`.
pub const PURGE_FLAG: &str = "--purge-config";
pub const KEEP_FLAG: &str = "--keep-config";

/// What the arguments of `--uninstall` decide, before asking anybody.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PurgeChoice {
    /// `--purge-config`: delete without asking.
    Purge,
    /// `--keep-config`: keep without asking.
    Keep,
    /// No flag: ask on an interactive desktop, keep otherwise.
    Ask,
}

/// `args` = everything after the program name, starting with `--uninstall`. An explicit
/// keep wins over an explicit purge (the safe side when both are given).
pub fn purge_choice(args: &[String]) -> PurgeChoice {
    if args.iter().any(|a| a == KEEP_FLAG) {
        PurgeChoice::Keep
    } else if args.iter().any(|a| a == PURGE_FLAG) {
        PurgeChoice::Purge
    } else {
        PurgeChoice::Ask
    }
}

/// The batch lines that delete the configuration on Windows, appended to the uninstall
/// script (run elevated, after the service and the processes are stopped).
///
/// - `<app>` under the service profile (`%SystemRoot%\ServiceProfiles\LocalService`, where
///   hbb_common's `patch()` puts the service's config) and under the system profile (the
///   unpatched path, in case anything ever wrote there);
/// - `<app>` under every user profile in `%SystemDrive%\Users`;
/// - `<legacy>` at the same places, only when one of its `<legacy>*.toml` files contains
///   [`TBFDESK_CONFIG_MARKER`] (findstr guard).
///
/// Every path ends in the app or legacy directory name: nothing above it is ever named
/// in an `rd`. `app` and `legacy` are fixed identifiers (no quotes or `%`), checked by
/// the caller's tests.
pub fn windows_purge_script(app: &str, legacy: &str) -> String {
    let mut s = String::new();
    s.push_str("\nrem TBFDesk: delete the configuration (uninstall --purge-config)\n");
    let system_roots = [
        "%SystemRoot%\\ServiceProfiles\\LocalService\\AppData\\Roaming",
        "%SystemRoot%\\System32\\config\\systemprofile\\AppData\\Roaming",
    ];
    for root in system_roots {
        s.push_str(&format!(
            "if exist \"{root}\\{app}\" rd /s /q \"{root}\\{app}\"\n"
        ));
    }
    s.push_str(&format!(
        "for /d %%u in (\"%SystemDrive%\\Users\\*\") do if exist \"%%~u\\AppData\\Roaming\\{app}\" rd /s /q \"%%~u\\AppData\\Roaming\\{app}\"\n"
    ));
    if !legacy.is_empty() && legacy != app {
        let marker = TBFDESK_CONFIG_MARKER;
        for root in system_roots {
            s.push_str(&format!(
                "findstr /m /c:\"{marker}\" \"{root}\\{legacy}\\config\\{legacy}*.toml\" >nul 2>&1 && rd /s /q \"{root}\\{legacy}\"\n"
            ));
        }
        s.push_str(&format!(
            "for /d %%u in (\"%SystemDrive%\\Users\\*\") do findstr /m /c:\"{marker}\" \"%%~u\\AppData\\Roaming\\{legacy}\\config\\{legacy}*.toml\" >nul 2>&1 && rd /s /q \"%%~u\\AppData\\Roaming\\{legacy}\"\n"
        ));
    }
    s
}

/// Windows: ask the operator at the machine whether to delete the configuration too.
/// Yes/No, No is the default button. Only call it on an interactive desktop.
#[cfg(windows)]
pub fn ask_purge_windows() -> bool {
    use winapi::um::winuser::{
        MessageBoxW, IDYES, MB_DEFBUTTON2, MB_ICONQUESTION, MB_SETFOREGROUND, MB_TOPMOST,
        MB_YESNO,
    };
    let wide = |s: &str| s.encode_utf16().chain(std::iter::once(0)).collect::<Vec<u16>>();
    let text = wide(&crate::client::translate(
        "nemo_uninstall_purge_question".to_owned(),
    ));
    let caption = wide(&crate::get_display_name());
    let answer = unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            text.as_ptr(),
            caption.as_ptr(),
            MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2 | MB_TOPMOST | MB_SETFOREGROUND,
        )
    };
    answer == IDYES
}

/// Windows: is this process on an interactive desktop? Session 0 (a service, a SYSTEM
/// scheduled task, OpenSSH, deployment tools) has none: a message box there would wait
/// forever for a click nobody can make.
#[cfg(windows)]
pub fn interactive_windows() -> bool {
    !matches!(
        crate::platform::windows::get_session_id_of_process(std::process::id()),
        Some(0) | None
    )
}

/// Windows `--uninstall`: decide whether the configuration goes too.
#[cfg(windows)]
pub fn decide_windows(args: &[String]) -> bool {
    match purge_choice(args) {
        PurgeChoice::Purge => true,
        PurgeChoice::Keep => false,
        PurgeChoice::Ask => {
            if interactive_windows() {
                ask_purge_windows()
            } else {
                hbb_common::log::info!("uninstall: no interactive desktop, the configuration is kept (use --purge-config to delete it)");
                false
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn flags_decide_without_asking_and_keep_wins() {
        assert_eq!(purge_choice(&args(&["--uninstall"])), PurgeChoice::Ask);
        assert_eq!(purge_choice(&args(&["--uninstall", PURGE_FLAG])), PurgeChoice::Purge);
        assert_eq!(purge_choice(&args(&["--uninstall", KEEP_FLAG])), PurgeChoice::Keep);
        assert_eq!(
            purge_choice(&args(&["--uninstall", PURGE_FLAG, KEEP_FLAG])),
            PurgeChoice::Keep
        );
    }

    #[test]
    fn the_windows_purge_removes_only_app_and_marked_legacy_dirs() {
        let s = windows_purge_script("TBFDesk", "RustDesk");
        let rds: Vec<&str> = s.lines().filter(|l| l.contains("rd /s /q")).collect();
        // service profile, system profile, every user profile -- app and legacy each
        assert_eq!(rds.len(), 6, "{s}");
        for l in &rds {
            let target = l.rsplit("rd /s /q ").next().unwrap().trim();
            assert!(
                target.ends_with("\\TBFDesk\"") || target.ends_with("\\RustDesk\""),
                "rd target must be the app or legacy dir itself: {l}"
            );
        }
        // every legacy deletion is guarded by the TBFDesk marker
        for l in rds.iter().filter(|l| l.contains("\\RustDesk\"")) {
            assert!(
                l.contains("findstr /m /c:\"nemo-\"") && l.contains("&& rd /s /q"),
                "legacy dir deleted without the nemo- guard: {l}"
            );
        }
        // the service's real config place (hbb_common patch()) and all user profiles
        assert!(s.contains("%SystemRoot%\\ServiceProfiles\\LocalService\\AppData\\Roaming\\TBFDesk"));
        assert!(s.contains("for /d %%u in (\"%SystemDrive%\\Users\\*\")"));
        assert!(s.contains("%%~u\\AppData\\Roaming\\TBFDesk"));
    }

    #[test]
    fn no_legacy_lines_when_the_names_match() {
        let s = windows_purge_script("RustDesk", "RustDesk");
        assert!(!s.contains("findstr"));
        assert_eq!(s.lines().filter(|l| l.contains("rd /s /q")).count(), 3);
    }

    #[test]
    fn app_and_legacy_names_are_plain_identifiers() {
        // The script quotes them but does not escape them: they must stay plain.
        for name in [
            hbb_common::config::DEFAULT_APP_NAME,
            hbb_common::config::LEGACY_APP_NAME,
        ] {
            assert!(
                !name.is_empty()
                    && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
                "{name}"
            );
        }
    }
}
