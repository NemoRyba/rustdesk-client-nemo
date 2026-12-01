#[cfg(any(target_os = "windows", target_os = "macos"))]
use crate::client::translate;
#[cfg(not(debug_assertions))]
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use crate::platform::breakdown_callback;
#[cfg(not(debug_assertions))]
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use hbb_common::platform::register_breakdown_handler;
use hbb_common::{config, log};
#[cfg(windows)]
use tauri_winrt_notification::{Duration, Sound, Toast};

#[macro_export]
macro_rules! my_println{
    ($($arg:tt)*) => {
        #[cfg(not(windows))]
        println!("{}", format_args!($($arg)*));
        #[cfg(windows)]
        crate::platform::message_box(
            &format!("{}", format_args!($($arg)*))
        );
    };
}

// TBFDesk: the only help the shipped client has. main.rs has a clap block, but it is
// behind the `cli` feature which release builds do not enable, so without this the
// binary had no `--help` at all and asking for one crashed in the Sciter shutdown path.
// Printed before any UI is created, so it is safe on every platform.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn print_help() {
    println!(
        r#"TBFDesk {} (built {})

USAGE:
    tbfdesk [FLAG] [ARGS]
    tbfdesk                       start the graphical client

CONNECT
    --connect <id> [password]     open a remote-control session
    --file-transfer <id> [pw]     open a file-transfer session
    --port-forward <id> [pw]      open a port-forward session
    --rdp <id> [pw]               open an RDP session

    --password-stdin              read the peer password from stdin instead
    --password-file <path>        read it from a file (must not be group/other readable)

INFORMATION
    --version                     print the version and exit
    --build-date                  print the build date and exit
    --get-id                      print this machine's TBFDesk id
    --help, -h                    show this help

CONFIGURATION
    --set-id <id>                 change this machine's id
    --password <pw>               set the permanent password
    --option <key> [value] [--force]  read or write a config option
    --config <path|host=..,key=..>  import a configuration
    --import-config <path>        import a configuration file
    --import-setup <path|->       import a TBFDesk setup string: the device key AND
                                  the server settings, in one value from the
                                  dashboard. Everything a fresh client needs.
                                  `-` reads it from standard input. Repeatable (a
                                  setup string plus a separate bare device key).
                                  On an installed Windows client it configures the
                                  SERVICE. A literal string also works, but warns.

    Most CONFIGURATION and SERVICE commands require an installed client and
    administrative privileges.

SERVICE / INSTALLATION (platform dependent, may need privileges)
    <installer>.exe --silent-install [--import-setup <path|->]...
                                  install unattended and, with --import-setup, provision
                                  the service in the same call -- no GUI. Exit 0 done,
                                  1 install/provisioning failed, 2 bad setup value
                                  (nothing installed).
    --install, --silent-install, --uninstall
    --install-service, --uninstall-service
    --server, --service, --tray, --cm
    --elevate, --run-as-system

SECURITY NOTE
    Anything passed on the command line is visible to every other process on the
    machine -- it appears in `ps` and in shell history. For the peer password use
    --password-stdin or --password-file; the positional form still works but warns.

    --option will not print or accept a private key (nemo-device-key); use the
    client's "Import device key" dialog or --import-setup <path|->. Options that
    decide which keys this client trusts need an explicit --force.
"#,
        crate::VERSION,
        crate::BUILD_DATE
    );
}

/// shared by flutter and sciter main function
///
/// [Note]
/// If it returns [`None`], then the process will terminate, and flutter gui will not be started.
/// If it returns [`Some`], then the process will continue, and flutter gui will be started.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
/// H26: config options that are long-term PRIVATE KEYS. Never printed, never taken
/// from argv. `nemo-device-key` holds a full Ed25519 secret -- the Layer 1 proof that
/// this machine is a fleet member. The supported way in is the client's "Import device
/// key" dialog, which does not put it in a process list, a shell history, a tmux
/// capture or a sudo audit trail.
const OPTION_SECRET_KEYS: &[&str] = &["nemo-device-key"];

/// H26: options that decide WHO THIS CLIENT TRUSTS. Rewriting one silently repoints the
/// client at an attacker's infrastructure, so they need an explicit `--force` and are
/// logged when changed.
///
/// `custom-rendezvous-server`, `api-server` and `relay-server` are deliberately NOT here:
/// `--option custom-rendezvous-server` is the documented provisioning workflow (see the
/// comment on the `--server` arm), and gating it would break the runbook for no gain --
/// they say which server to talk to, while these say which keys to believe.
const OPTION_TRUST_ROOT_KEYS: &[&str] = &[
    "key",
    "nemo-management-server",
    "nemo-management-public-key",
    "nemo-api-cert-fingerprint",
    "nemo-peer-keys",
];

/// What `--option` is allowed to do with a given key. Split out from the CLI arm so the
/// policy is testable: on Linux `is_installed()` is a `/usr` path-prefix test, so the arm
/// itself is unreachable from any build that is not actually installed.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum OptionCliAction {
    Read,
    Write,
    /// Refused, with the message to print.
    Refuse(&'static str),
}

pub(crate) fn option_cli_action(key: &str, has_value: bool, force: bool) -> OptionCliAction {
    if OPTION_SECRET_KEYS.contains(&key) {
        // Both directions: never print it, and never accept it from argv either --
        // writing it here would put the secret in `ps` and in shell history.
        return OptionCliAction::Refuse(
            "Refusing to read or write a private key from the command line. \
             Use the client's \"Import device key\" dialog.",
        );
    }
    if !has_value {
        return OptionCliAction::Read;
    }
    if OPTION_TRUST_ROOT_KEYS.contains(&key) && !force {
        return OptionCliAction::Refuse(
            "Refusing to rewrite a trust root without --force. \
             It decides which keys this client believes.",
        );
    }
    OptionCliAction::Write
}

pub fn core_main() -> Option<Vec<String>> {
    if !crate::common::global_init() {
        return None;
    }
    crate::load_custom_client();
    // RENAMING-PLAN Layer 2. Has to run here: `load_custom_client()` above is the last
    // thing that can still change APP_NAME, and the first config read is already a few
    // lines below (the `pre-elevate-service` lookup), well before `init_log`. So the
    // migration happens first and the report is logged once there is somewhere to log to.
    let config_migration = config::Config::migrate_legacy_app_name();
    #[cfg(windows)]
    if !crate::platform::windows::bootstrap() {
        // return None to terminate the process
        return None;
    }
    let mut args = Vec::new();
    let mut flutter_args = Vec::new();
    let mut i = 0;
    let mut _is_elevate = false;
    let mut _is_run_as_system = false;
    let mut _is_quick_support = false;
    let mut _is_flutter_invoke_new_connection = false;
    let mut no_server = false;
    let mut arg_exe = Default::default();
    for arg in std::env::args() {
        if i == 0 {
            arg_exe = arg;
        } else if i > 0 {
            #[cfg(feature = "flutter")]
            if [
                "--connect",
                "--play",
                "--file-transfer",
                "--view-camera",
                "--port-forward",
                "--terminal",
                "--rdp",
            ]
            .contains(&arg.as_str())
            {
                _is_flutter_invoke_new_connection = true;
            }
            if arg == "--elevate" {
                _is_elevate = true;
            } else if arg == "--run-as-system" {
                _is_run_as_system = true;
            } else if arg == "--quick_support" {
                _is_quick_support = true;
            } else if arg == "--no-server" {
                no_server = true;
            } else {
                args.push(arg);
            }
        }
        i += 1;
    }
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    if args.is_empty() {
        #[cfg(target_os = "linux")]
        let should_check_start_tray = crate::check_process("--server", false);
        // We can use `crate::check_process("--server", false)` on Windows.
        // Because `--server` process is the System user's process. We can't get the arguments in `check_process()`.
        // We can assume that self service running means the server is also running on Windows.
        #[cfg(target_os = "windows")]
        let should_check_start_tray = crate::platform::is_self_service_running()
            && crate::platform::is_cur_exe_the_installed();
        if should_check_start_tray && !crate::check_process("--tray", true) {
            #[cfg(target_os = "linux")]
            hbb_common::allow_err!(crate::platform::check_autostart_config());
            hbb_common::allow_err!(crate::run_me(vec!["--tray"]));
        }
    }
    #[cfg(not(debug_assertions))]
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    register_breakdown_handler(breakdown_callback);
    #[cfg(target_os = "linux")]
    #[cfg(feature = "flutter")]
    {
        let (k, v) = ("LIBGL_ALWAYS_SOFTWARE", "1");
        if config::option2bool(
            "allow-always-software-render",
            &config::Config::get_option("allow-always-software-render"),
        ) {
            std::env::set_var(k, v);
        } else {
            std::env::remove_var(k);
        }
    }
    #[cfg(windows)]
    if args.contains(&"--connect".to_string()) || args.contains(&"--view-camera".to_string()) {
        hbb_common::platform::windows::start_cpu_performance_monitor();
    }
    #[cfg(feature = "flutter")]
    if _is_flutter_invoke_new_connection {
        return core_main_invoke_new_connection(std::env::args());
    }
    let click_setup = cfg!(windows) && args.is_empty() && crate::common::is_setup(&arg_exe);
    if click_setup && !config::is_disable_installation() {
        args.push("--install".to_owned());
        flutter_args.push("--install".to_string());
    }
    if args.contains(&"--noinstall".to_string()) {
        args.clear();
    }
    if args.len() > 0 {
        if args[0] == "--version" {
            println!("{}", crate::VERSION);
            return None;
        } else if args[0] == "--build-date" {
            println!("{}", crate::BUILD_DATE);
            return None;
        } else if args[0] == "--help" || args[0] == "-h" || args[0] == "-?" {
            // TBFDesk: `--help` used to fall through to ui::start(), which builds the
            // Sciter window *before* dispatching the command, logs "Wrong command" and
            // then aborts inside libsciter's atexit handler -- exit 134 + a coredump on
            // Linux, 0xC0000409 on Windows, and not one byte of output. Handle it here,
            // before any UI exists. The clap help in main.rs is behind the `cli` feature,
            // which shipped builds do not enable, so this is the only help users get.
            print_help();
            return None;
        }
    }
    #[cfg(windows)]
    {
        _is_quick_support |= !crate::platform::is_installed()
            && args.is_empty()
            && (is_quick_support_exe(&arg_exe)
                || config::LocalConfig::get_option("pre-elevate-service") == "Y"
                || (!click_setup && crate::platform::is_elevated(None).unwrap_or(false)));
        crate::portable_service::client::set_quick_support(_is_quick_support);
    }
    let mut log_name = "".to_owned();
    // Keep portable-service logs under a stable directory name.
    let has_portable_service_shmem_arg = args
        .iter()
        .any(|arg| arg.starts_with("--portable-service-shmem-name="));
    if has_portable_service_shmem_arg {
        log_name = "portable-service".to_owned();
    } else if args.len() > 0 && args[0].starts_with("--") {
        let name = args[0].replace("--", "");
        if !name.is_empty() {
            log_name = name;
        }
    }
    // TBFDesk: a debug run (RUST_LOG set) shows the log live in the shell it was started
    // from, not only in the file. The release exe on Windows has no console of its own
    // (windows_subsystem = "windows"), so attach the parent's first; stdout/stderr that
    // were redirected (`> file`) are already valid and left alone.
    let debug_run = std::env::var_os("RUST_LOG").is_some();
    // The provisioning commands report what they did on stdout; the exe has no console
    // of its own, so borrow the launching one (or keep a redirect / the installer's pipe).
    let cli_report = matches!(
        args.first().map(String::as_str),
        Some("--import-setup") | Some("--silent-install")
    );
    #[cfg(windows)]
    if debug_run || cli_report {
        crate::platform::windows::attach_parent_console();
    }
    let _ = cli_report;
    let log_handle = hbb_common::init_log(false, &log_name);
    if debug_run {
        if let Some(mut handle) = log_handle {
            handle
                .adapt_duplication_to_stderr(hbb_common::flexi_logger::Duplicate::All)
                .ok();
        }
    }
    if let Some(m) = config_migration {
        log::info!(
            "carried {} config file(s) from {:?} to {:?}: {}",
            m.copied.len(),
            m.from,
            m.to,
            m.copied.join(", ")
        );
    }

    // linux uni (url) go here.
    #[cfg(all(target_os = "linux", feature = "flutter"))]
    if args.len() > 0 && args[0].starts_with(&crate::get_uri_prefix()) {
        return try_send_by_dbus(args[0].clone());
    }

    #[cfg(windows)]
    if !crate::platform::is_installed()
        && args.is_empty()
        && _is_quick_support
        && !_is_elevate
        && !_is_run_as_system
    {
        use crate::portable_service::client;
        if let Err(e) = client::start_portable_service(client::StartPara::Direct) {
            log::error!("Failed to start portable service: {:?}", e);
        }
    }
    #[cfg(windows)]
    if !crate::platform::is_installed() && (_is_elevate || _is_run_as_system) {
        crate::platform::elevate_or_run_as_system(click_setup, _is_elevate, _is_run_as_system);
        return None;
    }
    #[cfg(all(feature = "flutter", feature = "plugin_framework"))]
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    init_plugins(&args);
    if args.is_empty() || crate::common::is_empty_uni_link(&args[0]) {
        #[cfg(target_os = "macos")]
        {
            crate::platform::macos::try_remove_temp_update_dir(None);
        }

        #[cfg(windows)]
        {
            crate::platform::try_remove_temp_update_files();
            hbb_common::config::PeerConfig::preload_peers();
        }
        std::thread::spawn(move || crate::start_server(false, no_server));
    } else {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        // Root CLI management commands must talk to the user `--server` main IPC.
        // Example: `sudo rustdesk --option custom-rendezvous-server` should query the
        // user's IPC instead of root's `/tmp/<app>-0/ipc`; `connect()` still limits this
        // routing to empty-postfix main IPC only.
        let _user_main_ipc_scope = if crate::platform::is_installed()
            && is_root()
            && is_user_main_ipc_scope_cli_command(&args)
        {
            Some(crate::ipc::UserMainIpcScope::new())
        } else {
            None
        };

        #[cfg(windows)]
        {
            use crate::platform;
            if args[0] == "--uninstall" {
                // TBFDesk 1.4.28: optionally delete the configuration too, so a new
                // install starts fresh (nemo_purge.rs). Decided BEFORE the uninstall
                // script runs: that script kills this process.
                let purge = crate::nemo_purge::decide_windows(&args);
                if purge {
                    log::info!("uninstall: the configuration will be deleted (service profile + every user profile)");
                }
                if let Err(err) = platform::uninstall_me_purge(true, purge) {
                    log::error!("Failed to uninstall: {}", err);
                }
                return None;
            } else if args[0] == "--update" {
                if config::is_disable_installation() {
                    return None;
                }

                let text = match crate::platform::prepare_custom_client_update() {
                    Err(e) => {
                        log::error!("Error preparing custom client update: {}", e);
                        "Update failed!".to_string()
                    }
                    Ok(false) => "Update failed!".to_string(),
                    Ok(true) => match platform::update_me(false) {
                        Ok(_) => "Updated successfully!".to_string(),
                        Err(err) => {
                            log::error!("Failed with error: {err}");
                            "Update failed!".to_string()
                        }
                    },
                };
                Toast::new(Toast::POWERSHELL_APP_ID)
                    .title("TBFDesk")
                    .text1(&translate(text))
                    .sound(Some(Sound::Default))
                    .duration(Duration::Short)
                    .show()
                    .ok();
                return None;
            } else if args[0] == "--after-install" {
                if let Err(err) = platform::run_after_install() {
                    log::error!("Failed to after-install: {}", err);
                }
                return None;
            } else if args[0] == "--before-uninstall" {
                if let Err(err) = platform::run_before_uninstall() {
                    log::error!("Failed to before-uninstall: {}", err);
                }
                return None;
            } else if args[0] == "--silent-install" {
                if config::is_disable_installation() {
                    return None;
                }
                // TBFDesk: provisioning in the same unattended call, no GUI --
                //   <installer>.exe --silent-install --import-setup <file|string|-> [--import-setup ...]
                // Every value is read and validated BEFORE installing, so a typo or a
                // truncated paste leaves no half-provisioned machine (exit 2, nothing done).
                let mut setup_texts = Vec::new();
                for (i, value) in crate::nemo_setup::import_setup_values(&args).iter().enumerate() {
                    match crate::nemo_setup::read_setup_arg(value).and_then(|text| {
                        crate::nemo_setup::provisioning_values(&text).map(|_| text)
                    }) {
                        Ok(text) => setup_texts.push(text),
                        Err(err) => {
                            // Never echo the value: a setup string carries the device key.
                            println!("--import-setup #{}: {} -- nothing installed", i + 1, err);
                            log::error!("silent install refused: --import-setup #{}: {}", i + 1, err);
                            std::process::exit(2);
                        }
                    }
                }
                #[cfg(not(windows))]
                let options = "desktopicon startmenu";
                #[cfg(windows)]
                let options = "desktopicon startmenu printer";
                // Debug only when asked: any extra argument used to switch it on, which now
                // includes every --import-setup.
                let debug = args.iter().any(|a| a == "--debug");
                let res = platform::install_me(options, "".to_owned(), true, debug);
                let installed = res.is_ok();
                let text = match res {
                    Ok(_) => translate("Installation Successful!".to_string()),
                    Err(err) => {
                        println!("Failed with error: {err}");
                        translate("Installation failed!".to_string())
                    }
                };
                Toast::new(Toast::POWERSHELL_APP_ID)
                    .title("TBFDesk")
                    .text1(&text)
                    .sound(Some(Sound::Default))
                    .duration(Duration::Short)
                    .show()
                    .ok();
                // An exit code a deployment tool can act on (the installer waits for us and
                // passes it through).
                if !installed {
                    std::process::exit(1);
                }
                if !setup_texts.is_empty() {
                    std::process::exit(nemo_provision_via_installed_exe(&setup_texts));
                }
                return None;
            } else if args[0] == "--uninstall-cert" {
                #[cfg(windows)]
                hbb_common::allow_err!(crate::platform::windows::uninstall_cert());
                return None;
            } else if args[0] == "--install-idd" {
                #[cfg(windows)]
                if crate::virtual_display_manager::is_virtual_display_supported() {
                    hbb_common::allow_err!(
                        crate::virtual_display_manager::rustdesk_idd::install_update_driver()
                    );
                }
                return None;
            } else if args[0] == "--portable-service" {
                crate::platform::elevate_or_run_as_system(
                    click_setup,
                    _is_elevate,
                    _is_run_as_system,
                );
                return None;
            } else if args[0] == "--uninstall-amyuni-idd" {
                #[cfg(windows)]
                hbb_common::allow_err!(
                    crate::virtual_display_manager::amyuni_idd::uninstall_driver()
                );
                return None;
            } else if args[0] == "--install-remote-printer" {
                #[cfg(windows)]
                if crate::platform::is_win_10_or_greater() {
                    match remote_printer::install_update_printer(&crate::get_app_name()) {
                        Ok(_) => {
                            log::info!("Remote printer installed/updated successfully");
                        }
                        Err(e) => {
                            log::error!("Failed to install/update the remote printer: {}", e);
                        }
                    }
                } else {
                    log::error!("Win10 or greater required!");
                }
                return None;
            } else if args[0] == "--uninstall-remote-printer" {
                #[cfg(windows)]
                if crate::platform::is_win_10_or_greater() {
                    remote_printer::uninstall_printer(&crate::get_app_name());
                    log::info!("Remote printer uninstalled");
                }
                return None;
            }
        }
        #[cfg(target_os = "macos")]
        {
            use crate::platform;
            if args[0] == "--update" {
                if args.len() > 1 && args[1].ends_with(".dmg") {
                    // Version check is unnecessary unless downgrading to an older version
                    // that lacks "update dmg" support. This is a special case since we cannot
                    // detect the version before extracting the DMG, so we skip the check.
                    let dmg_path = &args[1];
                    println!("Updating from DMG: {}", dmg_path);
                    match platform::update_from_dmg(dmg_path) {
                        Ok(_) => {
                            println!("Update process from DMG started successfully.");
                            // The new process will handle the rest. We can exit.
                        }
                        Err(err) => {
                            eprintln!("Failed to start update from DMG: {}", err);
                        }
                    }
                } else {
                    println!("Starting update process...");
                    log::info!("Starting update process...");
                    let _text = match platform::update_me() {
                        Ok(_) => {
                            println!("{}", translate("Updated successfully!".to_string()));
                            log::info!("Updated successfully!");
                        }
                        Err(err) => {
                            eprintln!("Update failed with error: {}", err);
                            log::error!("Update failed with error: {err}");
                        }
                    };
                }
                return None;
            }
        }
        if args[0] == "--remove" {
            if args.len() == 2 {
                // sleep a while so that process of removed exe exit
                std::thread::sleep(std::time::Duration::from_secs(1));
                std::fs::remove_file(&args[1]).ok();
                return None;
            }
        } else if args[0] == "--tray" {
            if !crate::check_process("--tray", true) {
                crate::tray::start_tray();
            }
            return None;
        } else if args[0] == "--install-service" {
            log::info!("start --install-service");
            crate::platform::install_service();
            return None;
        } else if args[0] == "--uninstall-service" {
            log::info!("start --uninstall-service");
            crate::platform::uninstall_service(false, true);
            return None;
        } else if args[0] == "--service" {
            log::info!("start --service");
            crate::start_os_service();
            return None;
        } else if args[0] == "--server" {
            log::info!("start --server with user {}", crate::username());
            #[cfg(target_os = "linux")]
            {
                hbb_common::allow_err!(crate::platform::check_autostart_config());
                std::process::Command::new("pkill")
                    .arg("-f")
                    .arg(&format!("{} --tray", crate::get_app_name().to_lowercase()))
                    .status()
                    .ok();
                hbb_common::allow_err!(crate::run_me(vec!["--tray"]));
            }
            #[cfg(windows)]
            crate::privacy_mode::restore_reg_connectivity(true, false);
            #[cfg(any(target_os = "linux", target_os = "windows"))]
            {
                crate::start_server(true, false);
            }
            #[cfg(target_os = "macos")]
            {
                let handler = std::thread::spawn(move || crate::start_server(true, false));
                crate::tray::start_tray();
                // prevent server exit when encountering errors from tray
                hbb_common::allow_err!(handler.join());
            }
            return None;
        } else if args[0] == "--import-config" {
            if args.len() == 2 {
                let filepath;
                let path = std::path::Path::new(&args[1]);
                if !path.is_absolute() {
                    let mut cur = std::env::current_dir().unwrap();
                    cur.push(path);
                    filepath = cur.to_str().unwrap().to_string();
                } else {
                    filepath = path.to_str().unwrap().to_string();
                }
                // H27: this rewrites the calling user's WHOLE identity -- id, key pair,
                // permanent password, rendezvous/relay/api servers and every option
                // including nemo-device-key and nemo-management-public-key -- from a
                // file anyone could drop. It was the only config-mutating arm with no
                // gate at all. Use the same one its five neighbours use.
                //
                // Safe for the Windows installer: both `{import_config}` splice points
                // in platform::windows run AFTER `{copy_exe}`, so is_installed() holds,
                // and the service it creates has no `obj=` so it runs as LocalSystem,
                // where is_root() is is_local_system().
                if crate::platform::is_installed() && is_root() {
                    import_config(&filepath);
                } else {
                    println!("Installation and administrative privileges required!");
                }
            }
            return None;
        } else if args[0] == "--password" {
            if config::is_disable_settings() {
                println!("Settings are disabled!");
                return None;
            }
            if config::Config::is_disable_change_permanent_password() {
                println!("Changing permanent password is disabled!");
                return None;
            }
            if args.len() == 2 {
                if crate::platform::is_installed() && is_root() {
                    if let Err(err) = crate::ipc::set_permanent_password(args[1].to_owned()) {
                        println!("{err}");
                    } else {
                        println!("Done!");
                    }
                } else {
                    println!("Installation and administrative privileges required!");
                }
            }
            return None;
        } else if args[0] == "--set-unlock-pin" {
            if config::Config::is_disable_unlock_pin() {
                println!("Unlock PIN is disabled!");
                return None;
            }
            #[cfg(feature = "flutter")]
            if args.len() == 2 {
                if crate::platform::is_installed() && is_root() {
                    if let Err(err) = crate::ipc::set_unlock_pin(args[1].to_owned(), false) {
                        println!("{err}");
                    } else {
                        println!("Done!");
                    }
                } else {
                    println!("Installation and administrative privileges required!");
                }
            }
            return None;
        } else if args[0] == "--get-id" {
            println!("{}", crate::ipc::get_id());
            return None;
        } else if args[0] == "--set-id" {
            if config::is_disable_settings() {
                println!("Settings are disabled!");
                return None;
            }
            if config::Config::is_disable_change_id() {
                println!("Changing ID is disabled!");
                return None;
            }
            if args.len() == 2 {
                if crate::platform::is_installed() && is_root() {
                    let old_id = crate::ipc::get_id();
                    let mut res = crate::ui_interface::change_id_shared(args[1].to_owned(), old_id);
                    if res.is_empty() {
                        res = "Done!".to_owned();
                    }
                    println!("{}", res);
                } else {
                    println!("Installation and administrative privileges required!");
                }
            }
            return None;
        } else if args[0] == "--config" {
            if args.len() == 2 && !args[0].contains("host=") {
                if crate::platform::is_installed() && is_root() {
                    // encrypted string used in renaming exe.
                    let name = if args[1].ends_with(".exe") {
                        args[1].to_owned()
                    } else {
                        format!("{}.exe", args[1])
                    };
                    if let Ok(lic) = crate::custom_server::get_custom_server_from_string(&name) {
                        if !lic.host.is_empty() {
                            crate::ui_interface::set_option("key".into(), lic.key);
                            crate::ui_interface::set_option(
                                "custom-rendezvous-server".into(),
                                lic.host,
                            );
                            crate::ui_interface::set_option("api-server".into(), lic.api);
                            crate::ui_interface::set_option("relay-server".into(), lic.relay);
                        }
                    }
                } else {
                    println!("Installation and administrative privileges required!");
                }
            }
            return None;
        } else if args[0] == "--import-setup" {
            // Unattended provisioning: the same string the UI's import dialog takes,
            // from a file (the dashboard's download) or inline. Deliberately NOT gated
            // on an installed client - the point is to configure a machine before
            // anyone logs into its UI, which is also why it prints what it changed
            // instead of succeeding silently.
            // Repeatable (a setup string plus a separately handed-out device key), and `-`
            // reads standard input:  --import-setup <file|string|-> [--import-setup ...]
            let values = crate::nemo_setup::import_setup_values(&args);
            if values.is_empty() {
                println!("Usage: --import-setup <file|string|-> [--import-setup ...]. See --help.");
                return None;
            }
            // An INSTALLED Windows client is configured through its SERVICE: that process
            // takes the incoming sessions and keeps its own config, so writing this console
            // user's config -- all this command used to do -- changed nothing for it.
            #[cfg(windows)]
            if crate::platform::is_installed() {
                let mut texts = Vec::new();
                for (i, value) in values.iter().enumerate() {
                    match crate::nemo_setup::read_setup_arg(value) {
                        Ok(text) => texts.push(text),
                        Err(err) => {
                            println!("--import-setup #{}: {}", i + 1, err);
                            std::process::exit(2);
                        }
                    }
                }
                // A just-installed service may still be starting: the installer asks for
                // a longer wait (nemo_provision_via_installed_exe).
                let wait = std::env::var("TBFDESK_PROVISION_WAIT_SECS")
                    .ok()
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(30);
                std::process::exit(nemo_provision_service(&texts, std::time::Duration::from_secs(wait)));
            }
            // 1.4.28 (Ubuntu lab): an installed Linux client imported as root wrote only
            // root's config, while the logged-in user's `rustdesk --server` -- the process
            // that polls and takes the sessions -- kept its own config until the service
            // restarted: the dashboard showed "server key only". Root's config is written
            // as before; then the service is restarted (it copies root's config to the
            // user's as it starts) -- nemo_linux_restart_service_last. NOT an IPC push: the
            // root -> user main IPC has no peer authentication, and another local user could
            // answer on that socket path and receive the device key.
            #[cfg(target_os = "linux")]
            let linux_restart = crate::platform::is_installed() && is_root();
            let mut failed = false;
            for arg in &values {
                match crate::nemo_setup::import_setup(arg) {
                    Ok(outcome) => {
                        if outcome.applied.is_empty() {
                            println!(
                                "Setup string applied: this client was already configured this way."
                            );
                        } else {
                            println!("Setup string applied:");
                            for line in outcome.applied {
                                println!("  {}", line);
                            }
                        }
                        // A half-applied bundle used to exit 0 with a cheerful list. Say
                        // which values did NOT stick and why, and fail, so an unattended
                        // provisioning run cannot report success for a machine that cannot
                        // reach the server.
                        if !outcome.refused.is_empty() {
                            println!("NOT applied — this client is not fully provisioned:");
                            for line in outcome.refused {
                                println!("  {}", line);
                            }
                            failed = true;
                        }
                    }
                    Err(err) => {
                        // This used to print and still exit 0.
                        println!("Could not import that setup string: {}", err);
                        failed = true;
                    }
                }
            }
            if failed {
                // Never restart the service for an import that did not (fully) apply.
                std::process::exit(1);
            }
            #[cfg(target_os = "linux")]
            if linux_restart {
                nemo_linux_restart_service_last();
            }
            return None;
        } else if args[0] == "--option" {
            if config::is_disable_settings() {
                println!("Settings are disabled!");
                return None;
            }
            // R6-13: args[1] used to be indexed unconditionally, so a bare `--option`
            // (no key at all) panicked instead of erroring. And `--force` was counted
            // as a positional the same way any real value was, so `--option key
            // --force` (key, no value, just the flag) silently wrote the literal
            // string "--force" as the option's value. Separate the `--force` FLAG
            // from the positional key/value first; only a positional arg is ever
            // treated as the value.
            let positional: Vec<&str> = args[1..]
                .iter()
                .map(String::as_str)
                .filter(|a| *a != "--force")
                .collect();
            let Some(&key) = positional.first() else {
                println!("Usage: --option <key> [value] [--force]. See --help.");
                return None;
            };
            if crate::platform::is_installed() && is_root() {
                // H26. Hygiene, not a privilege boundary -- the caller is already root
                // and can read the config file directly. What it buys is that the device
                // private key stops landing in terminal scrollback, `script`/tmux
                // captures, CI logs and sudo audit trails, and that a trust-root repoint
                // stops being a one-liner you can fat-finger.
                let value = positional.get(1).copied();
                let has_value = value.is_some();
                let force = args.iter().any(|x| x == "--force");
                match option_cli_action(key, has_value, force) {
                    OptionCliAction::Refuse(msg) => println!("{msg} (option: {key})"),
                    OptionCliAction::Read => {
                        let options = crate::ipc::get_options();
                        println!("{}", options.get(key).unwrap_or(&"".to_owned()));
                    }
                    OptionCliAction::Write => {
                        if OPTION_TRUST_ROOT_KEYS.contains(&key) {
                            // Not an audit trail -- there is none for the CLI -- but it
                            // puts the change in the client log next to what followed it.
                            log::warn!(
                                "CLI trust-root rewrite: {} changed via --force (exe {:?})",
                                key,
                                std::env::current_exe().ok()
                            );
                        }
                        // has_value guarantees Write is only reachable with Some(v).
                        crate::ipc::set_option(key, value.unwrap_or_default());
                    }
                }
            } else {
                println!("Installation and administrative privileges required!");
            }
            return None;
        } else if args[0] == "--assign" {
            if config::Config::no_register_device() {
                println!("Cannot assign an unregistrable device!");
            } else if crate::platform::is_installed() && is_root() {
                let max = args.len() - 1;
                let pos = args.iter().position(|x| x == "--token").unwrap_or(max);
                if pos < max {
                    let token = args[pos + 1].to_owned();
                    let id = crate::ipc::get_id();
                    let uuid = crate::encode64(hbb_common::get_uuid());
                    let get_value = |c: &str| {
                        let pos = args.iter().position(|x| x == c).unwrap_or(max);
                        if pos < max {
                            Some(args[pos + 1].to_owned())
                        } else {
                            None
                        }
                    };
                    let user_name = get_value("--user_name");
                    let strategy_name = get_value("--strategy_name");
                    let address_book_name = get_value("--address_book_name");
                    let address_book_tag = get_value("--address_book_tag");
                    let address_book_alias = get_value("--address_book_alias");
                    let address_book_password = get_value("--address_book_password");
                    let address_book_note = get_value("--address_book_note");
                    let device_group_name = get_value("--device_group_name");
                    let note = get_value("--note");
                    let device_username = get_value("--device_username");
                    let device_name = get_value("--device_name");
                    let mut body = serde_json::json!({
                        "id": id,
                        "uuid": uuid,
                    });
                    let header = "Authorization: Bearer ".to_owned() + &token;
                    if user_name.is_none()
                        && strategy_name.is_none()
                        && address_book_name.is_none()
                        && device_group_name.is_none()
                        && note.is_none()
                        && device_username.is_none()
                        && device_name.is_none()
                    {
                        println!(
                            r#"At least one of the following options is required:
  --user_name
  --strategy_name
  --address_book_name
  --device_group_name
  --note
  --device_username
  --device_name"#
                        );
                    } else {
                        if let Some(name) = user_name {
                            body["user_name"] = serde_json::json!(name);
                        }
                        if let Some(name) = strategy_name {
                            body["strategy_name"] = serde_json::json!(name);
                        }
                        if let Some(name) = address_book_name {
                            body["address_book_name"] = serde_json::json!(name);
                            if let Some(name) = address_book_tag {
                                body["address_book_tag"] = serde_json::json!(name);
                            }
                            if let Some(name) = address_book_alias {
                                body["address_book_alias"] = serde_json::json!(name);
                            }
                            if let Some(name) = address_book_password {
                                body["address_book_password"] = serde_json::json!(name);
                            }
                            if let Some(name) = address_book_note {
                                body["address_book_note"] = serde_json::json!(name);
                            }
                        }
                        if let Some(name) = device_group_name {
                            body["device_group_name"] = serde_json::json!(name);
                        }
                        if let Some(name) = note {
                            body["note"] = serde_json::json!(name);
                        }
                        if let Some(name) = device_username {
                            body["device_username"] = serde_json::json!(name);
                        }
                        if let Some(name) = device_name {
                            body["device_name"] = serde_json::json!(name);
                        }
                        let url = crate::ui_interface::get_api_server() + "/api/devices/cli";
                        match crate::post_request_sync(url, body.to_string(), &header) {
                            Err(err) => println!("{}", err),
                            Ok(text) => {
                                if text.is_empty() {
                                    println!("Done!");
                                } else {
                                    println!("{}", text);
                                }
                            }
                        }
                    }
                } else {
                    println!("--token is required!");
                }
            } else {
                println!("Installation and administrative privileges required!");
            }
            return None;
        } else if args[0] == "--deploy" {
            if config::Config::no_register_device() {
                println!("Cannot deploy an unregistrable device!");
            } else if crate::platform::is_installed() && is_root() {
                let max = args.len() - 1;
                let pos = args.iter().position(|x| x == "--token").unwrap_or(max);
                if pos >= max {
                    println!("--token is required!");
                    return None;
                }
                let token = args[pos + 1].to_owned();
                let get_value = |c: &str| {
                    let pos = args.iter().position(|x| x == c).unwrap_or(max);
                    if pos < max {
                        Some(args[pos + 1].to_owned())
                    } else {
                        None
                    }
                };
                let new_id = get_value("--id");
                let local_id = crate::ipc::get_id();
                let id_to_deploy = new_id.clone().unwrap_or_else(|| local_id.clone());
                let uuid = crate::encode64(hbb_common::get_uuid());
                let pk = crate::encode64(
                    hbb_common::config::Config::get_key_pair().1,
                );
                let body = serde_json::json!({
                    "id": id_to_deploy,
                    "uuid": uuid,
                    "pk": pk,
                });
                let header = "Authorization: Bearer ".to_owned() + &token;
                let url = crate::ui_interface::get_api_server() + "/api/devices/deploy";
                match crate::post_request_sync(url, body.to_string(), &header) {
                    Err(err) => {
                        println!("Request failed: {}", err);
                        std::process::exit(1);
                    }
                    Ok(text) => {
                        let parsed: serde_json::Value =
                            serde_json::from_str(&text).unwrap_or(serde_json::Value::Null);
                        let result = parsed["result"].as_str().unwrap_or("");
                        match result {
                            "OK" => {
                                if let Some(ref new_id) = new_id {
                                    if *new_id != local_id {
                                        if let Err(err) =
                                            crate::ipc::set_config("id", new_id.clone())
                                        {
                                            println!(
                                                "Failed to persist deployed id locally: {}",
                                                err
                                            );
                                            std::process::exit(1);
                                        }
                                    }
                                }
                                if let Err(err) = crate::ipc::notify_deployed() {
                                    log::warn!("Failed to notify deployed state: {}", err);
                                }
                                println!("Device deployed.");
                            }
                            "NOT_ENABLED" => {
                                println!("Server does not require deployment.");
                                std::process::exit(3);
                            }
                            "INVALID_INPUT" => {
                                println!("Invalid input.");
                                std::process::exit(5);
                            }
                            "ID_TAKEN" => {
                                println!(
                                    "Id `{}` is already used by another machine on the server.",
                                    id_to_deploy
                                );
                                std::process::exit(6);
                            }
                            _ => {
                                if text.is_empty() {
                                    println!("Unknown response.");
                                } else {
                                    println!("{}", text);
                                }
                                std::process::exit(1);
                            }
                        }
                    }
                }
            } else {
                println!("Installation and administrative privileges required!");
            }
            return None;
        } else if args[0] == "--check-hwcodec-config" {
            #[cfg(feature = "hwcodec")]
            crate::ipc::hwcodec_process();
            return None;
        } else if args[0] == "--terminal-helper" {
            // Terminal helper process - runs as user to create ConPTY
            // This is needed because ConPTY has compatibility issues with CreateProcessAsUserW
            #[cfg(target_os = "windows")]
            {
                let helper_args: Vec<String> = args[1..].to_vec();
                if let Err(e) = crate::server::terminal_helper::run_terminal_helper(&helper_args) {
                    log::error!("Terminal helper failed: {}", e);
                }
            }
            return None;
        } else if args[0] == "--terminal" || args[0] == "--terminal-admin" {
            // TBFDesk: console session of the Sciter UI (src/nemo_console.rs, never
            // returns). The Flutter build opens its in-app terminal for these instead.
            #[cfg(all(not(feature = "flutter"), any(windows, target_os = "linux")))]
            crate::nemo_console::run(&args[1..], args[0] == "--terminal-admin");
        } else if args[0] == "--cm" {
            // call connection manager to establish connections
            // meanwhile, return true to call flutter window to show control panel
            crate::ui_interface::start_option_status_sync();
        } else if args[0] == "--cm-no-ui" {
            #[cfg(feature = "flutter")]
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            {
                crate::ui_interface::start_option_status_sync();
                crate::flutter::connection_manager::start_cm_no_ui();
            }
            // TBFDesk: the Sciter build has a windowless CM too; without it this
            // branch returned at once and the --server never reached a CM.
            #[cfg(not(feature = "flutter"))]
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            {
                crate::ui_interface::start_option_status_sync();
                crate::ui_cm_interface::start_cm_no_ui();
            }
            return None;
        } else if args[0] == "--whiteboard" {
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            {
                crate::whiteboard::run();
            }
            return None;
        } else if args[0] == "-gtk-sudo" {
            // rustdesk service kill `rustdesk --` processes
            #[cfg(target_os = "linux")]
            if args.len() > 2 {
                crate::platform::gtk_sudo::exec();
            }
            return None;
        } else {
            #[cfg(all(feature = "flutter", feature = "plugin_framework"))]
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            if args[0] == "--plugin-install" {
                if args.len() == 2 {
                    crate::plugin::change_uninstall_plugin(&args[1], false);
                } else if args.len() == 3 {
                    crate::plugin::install_plugin_with_url(&args[1], &args[2]);
                }
                return None;
            } else if args[0] == "--plugin-uninstall" {
                if args.len() == 2 {
                    crate::plugin::change_uninstall_plugin(&args[1], true);
                }
                return None;
            }
        }
    }
    //_async_logger_holder.map(|x| x.flush());
    #[cfg(feature = "flutter")]
    return Some(flutter_args);
    #[cfg(not(feature = "flutter"))]
    return Some(args);
}

#[inline]
#[cfg(all(feature = "flutter", feature = "plugin_framework"))]
#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn init_plugins(args: &Vec<String>) {
    if args.is_empty() || "--server" == (&args[0] as &str) {
        #[cfg(debug_assertions)]
        let load_plugins = true;
        #[cfg(not(debug_assertions))]
        let load_plugins = crate::platform::is_installed();
        if load_plugins {
            crate::plugin::init();
        }
    } else if "--service" == (&args[0] as &str) {
        hbb_common::allow_err!(crate::plugin::remove_uninstalled());
    }
}

fn import_config(path: &str) {
    use hbb_common::{config::*, get_exe_time, get_modified_time};
    let path2 = path.replace(".toml", "2.toml");
    let path2 = std::path::Path::new(&path2);
    let path = std::path::Path::new(path);
    log::info!("import config from {:?} and {:?}", path, path2);
    let config: Config = load_path(path.into());
    if config.is_empty() {
        log::info!("Empty source config, skipped");
        return;
    }
    if get_modified_time(&path) > get_modified_time(&Config::file())
        && get_modified_time(&path) < get_exe_time()
    {
        // H27: this said `if ... .is_err() { log::info!("config written") }` -- it logged
        // success exactly when the write FAILED, and said nothing when it succeeded. A
        // failed import was therefore completely silent.
        match store_path(Config::file(), config) {
            Ok(()) => log::info!("config written"),
            Err(err) => log::error!("failed to write config: {err}"),
        }
    }
    let config2: Config2 = load_path(path2.into());
    // H27: the Config2 branch had neither the emptiness guard nor the exe-time upper
    // bound its Config sibling has, so an existing-but-empty `<path>2.toml` wiped the
    // whole options map -- key, custom-rendezvous-server, api-server, nemo-device-key,
    // nemo-management-*. (A *missing* path2 was already safe: get_modified_time returns
    // UNIX_EPOCH, so the `>` below is false.)
    if config2 == Config2::default() {
        log::info!("Empty source config2, skipped");
        return;
    }
    if get_modified_time(&path2) > get_modified_time(&Config2::file())
        && get_modified_time(&path2) < get_exe_time()
    {
        match store_path(Config2::file(), config2) {
            Ok(()) => log::info!("config2 written"),
            Err(err) => log::error!("failed to write config2: {err}"),
        }
    }
}

/// invoke a new connection
///
/// [Note]
/// this is for invoke new connection from dbus.
/// If it returns [`None`], then the process will terminate, and flutter gui will not be started.
/// If it returns [`Some`], then the process will continue, and flutter gui will be started.
#[cfg(feature = "flutter")]
fn core_main_invoke_new_connection(args: std::env::Args) -> Option<Vec<String>> {
    let mut authority = None;
    let mut id = None;
    let mut param_array = vec![];
    // H25 parity with Sciter: --password-file / --password-stdin, never the password on
    // argv. Resolved here once: a running instance gets it inside the URL below (D-Bus /
    // window message), this process's own Flutter UI takes it via
    // main_nemo_take_boot_password when it parses the same flags.
    let (secret, argv) =
        crate::ui_interface::peer_password_from_secret_flags(&args.collect::<Vec<String>>());
    if let Some(p) = secret.as_ref() {
        crate::ui_interface::nemo_set_boot_peer_password(p.clone());
        param_array.push(format!(
            "password={}",
            url::form_urlencoded::byte_serialize(p.as_bytes()).collect::<String>()
        ));
    }
    let mut args = argv.into_iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--connect" | "--play" | "--file-transfer" | "--view-camera" | "--port-forward"
            | "--terminal" | "--rdp" => {
                authority = Some((&arg.to_string()[2..]).to_owned());
                id = args.next();
            }
            "--password" => {
                if let Some(password) = args.next() {
                    param_array.push(format!("password={password}"));
                }
            }
            "--relay" => {
                param_array.push(format!("relay=true"));
            }
            // inner
            "--switch_uuid" => {
                if let Some(switch_uuid) = args.next() {
                    param_array.push(format!("switch_uuid={switch_uuid}"));
                }
            }
            _ => {}
        }
    }
    let mut uni_links = Default::default();
    if let Some(authority) = authority {
        if let Some(mut id) = id {
            let app_name = crate::get_app_name();
            let ext = format!(".{}", app_name.to_lowercase());
            if id.ends_with(&ext) {
                id = id.replace(&ext, "");
            }
            let params = param_array.join("&");
            let params_flag = if params.is_empty() { "" } else { "?" };
            uni_links = format!(
                "{}{}/{}{}{}",
                crate::get_uri_prefix(),
                authority,
                id,
                params_flag,
                params
            );
        }
    }
    if uni_links.is_empty() {
        return None;
    }

    #[cfg(target_os = "linux")]
    return try_send_by_dbus(uni_links);

    #[cfg(windows)]
    {
        use winapi::um::winuser::WM_USER;
        let res = crate::platform::send_message_to_hnwd(
            &crate::platform::FLUTTER_RUNNER_WIN32_WINDOW_CLASS,
            &crate::get_app_name(),
            (WM_USER + 2) as _, // referred from unilinks desktop pub
            uni_links.as_str(),
            false,
        );
        return if res { None } else { Some(Vec::new()) };
    }
    #[cfg(target_os = "macos")]
    {
        return if let Err(_) = crate::ipc::send_url_scheme(uni_links) {
            Some(Vec::new())
        } else {
            None
        };
    }
}

#[cfg(all(target_os = "linux", feature = "flutter"))]
fn try_send_by_dbus(uni_links: String) -> Option<Vec<String>> {
    use crate::dbus::invoke_new_connection;

    match invoke_new_connection(uni_links) {
        Ok(()) => {
            return None;
        }
        Err(err) => {
            log::error!("{}", err.as_ref());
            // return Some to invoke this url by self
            return Some(Vec::new());
        }
    }
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn is_root() -> bool {
    #[cfg(windows)]
    {
        return crate::platform::is_elevated(None).unwrap_or_default()
            || crate::platform::is_root();
    }
    #[allow(unreachable_code)]
    crate::platform::is_root()
}

/// Unattended provisioning of an installed client (`--silent-install --import-setup`, or
/// `--import-setup` on an installed client): push setup strings / bare device keys -- already
/// read -- into the RUNNING service, then read its options back and verify every value
/// stuck. Prints what changed, never a secret. Exit code: 0 provisioned, 1 the service did
/// not take it (or did not answer), 2 unusable input.
#[cfg(windows)]
fn nemo_provision_service(texts: &[String], wait: std::time::Duration) -> i32 {
    let mut values: Vec<(String, String)> = Vec::new();
    for (i, text) in texts.iter().enumerate() {
        match crate::nemo_setup::provisioning_values(text) {
            Ok(v) => {
                for (key, value) in v {
                    values.retain(|(k, _)| k != &key); // a later value wins
                    values.push((key, value));
                }
            }
            Err(err) => {
                println!("--import-setup #{}: {} -- not provisioned", i + 1, err);
                return 2;
            }
        }
    }
    match crate::ipc::nemo_push_options_to_service(values.clone(), wait) {
        Ok(after) => {
            let missing: Vec<&str> = values
                .iter()
                .filter(|(k, v)| after.get(k) != Some(v))
                .map(|(k, _)| k.as_str())
                .collect();
            println!("TBFDesk service provisioned:");
            for (key, value) in &values {
                match key.as_str() {
                    "nemo-device-key" => println!("  device key: imported"),
                    crate::nemo_setup::OPTION_MANAGEMENT_ENABLED
                    | crate::nemo_setup::OPTION_SETUP_OVERRIDES_EXE => {}
                    _ => println!("  {}: {}", key, value),
                }
            }
            if !missing.is_empty() {
                println!("NOT applied by the service: {}", missing.join(", "));
                log::error!("unattended provisioning: the service did not take {}", missing.join(", "));
                return 1;
            }
            log::info!("unattended provisioning: {} option(s) pushed into the service and verified", values.len());
            0
        }
        Err(err) => {
            println!("NOT provisioned: {}", err);
            log::error!("unattended provisioning failed: {}", err);
            1
        }
    }
}

/// 1.4.28: the LAST step of a successful root `--import-setup` on an installed Linux client:
/// root's config holds the new settings now, and the service copies it to the logged-in
/// user's config as it starts, so restart it. Deferred (`--no-block`) and only after every
/// line of output is flushed. An installed unit from before 1.4.28 still has ExecStop
/// `pkill -f "rustdesk --"`, which also matches this `rustdesk --import-setup` -- so SIGTERM
/// is ignored for the few microseconds left (the 1.4.28 unit anchors the pattern to the
/// service's own processes). Only when systemd runs and the unit exists; a second restart
/// by the one-file script is harmless. A failed systemctl call says so and exits 1.
/// Never prints a secret.
#[cfg(target_os = "linux")]
fn nemo_linux_restart_service_last() -> ! {
    use std::io::Write;
    let systemd = std::path::Path::new("/run/systemd/system").is_dir();
    let unit = ["/usr/lib/systemd/system/rustdesk.service", "/etc/systemd/system/rustdesk.service", "/lib/systemd/system/rustdesk.service"]
        .iter()
        .any(|p| std::path::Path::new(p).exists());
    if !(systemd && unit) {
        println!("Restart the TBFDesk service (or reboot) so it uses the new settings.");
        std::io::stdout().flush().ok();
        std::process::exit(0);
    }
    std::io::stdout().flush().ok();
    std::io::stderr().flush().ok();
    unsafe {
        hbb_common::libc::signal(hbb_common::libc::SIGTERM, hbb_common::libc::SIG_IGN);
    }
    // --no-block: systemctl only queues the restart, so it returns before the stop runs.
    let queued = std::process::Command::new("systemctl")
        .args(["--no-block", "try-restart", "rustdesk"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !queued {
        println!(
            "Could not restart the TBFDesk service: run `sudo systemctl restart rustdesk` (or reboot) so it uses the new key."
        );
        log::warn!("unattended provisioning: systemctl --no-block try-restart rustdesk failed");
        std::io::stdout().flush().ok();
        std::process::exit(1);
    }
    println!("The TBFDesk service is being restarted to use the new key.");
    log::info!("unattended provisioning: service restart queued (systemctl --no-block try-restart rustdesk)");
    std::io::stdout().flush().ok();
    std::process::exit(0);
}

/// `--silent-install --import-setup`: this process is the installer's TEMPORARY copy, and
/// the service only talks to its own executable (ipc/auth.rs rejects an executable
/// mismatch, deliberately). So the provisioning is handed to the binary that was just
/// installed -- each setup text on its STDIN, never on its command line, where any local
/// user could read the device key from the process list. Its report goes to our stdout;
/// its exit code is ours.
#[cfg(windows)]
fn nemo_provision_via_installed_exe(texts: &[String]) -> i32 {
    use std::io::Write;
    let exe = crate::platform::windows::get_install_info().3;
    if !std::path::Path::new(&exe).exists() {
        println!("NOT provisioned: the installed client was not found at {}", exe);
        return 1;
    }
    for (i, text) in texts.iter().enumerate() {
        let mut child = match std::process::Command::new(&exe)
            .args(["--import-setup", "-"])
            .env("TBFDESK_PROVISION_WAIT_SECS", "120")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::inherit())
            .stderr(std::process::Stdio::inherit())
            .spawn()
        {
            Ok(child) => child,
            Err(err) => {
                println!("NOT provisioned: could not start {}: {}", exe, err);
                return 1;
            }
        };
        if let Some(mut stdin) = child.stdin.take() {
            if let Err(err) = stdin.write_all(text.as_bytes()) {
                println!("NOT provisioned: --import-setup #{}: {}", i + 1, err);
                return 1;
            }
        } // dropped here: EOF for the reader
        let code = child.wait().ok().and_then(|s| s.code()).unwrap_or(1);
        if code != 0 {
            return code;
        }
    }
    0
}

#[cfg(any(target_os = "linux", target_os = "macos", test))]
fn is_user_main_ipc_scope_cli_command(args: &[String]) -> bool {
    matches!(
        args.first().map(String::as_str),
        Some("--password")
            | Some("--set-unlock-pin")
            | Some("--get-id")
            | Some("--set-id")
            | Some("--config")
            | Some("--import-setup")
            | Some("--option")
            | Some("--assign")
            | Some("--deploy")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| value.to_string()).collect()
    }

    #[test]
    fn user_main_ipc_scope_cli_command_matches_management_commands_only() {
        for command in [
            "--password",
            "--set-unlock-pin",
            "--get-id",
            "--set-id",
            "--config",
            // Writes the same config options --config does (and a device key), so
            // `sudo tbfdesk --import-setup ...` has to land in the USER's config rather
            // than root's - the same routing bug --option was fixed for.
            "--import-setup",
            "--option",
            "--assign",
            "--deploy",
        ] {
            assert!(is_user_main_ipc_scope_cli_command(&args(&[command])));
        }

        for command in [
            "--service",
            "--server",
            "--tray",
            "--cm",
            "--check-hwcodec-config",
            "--connect",
        ] {
            assert!(!is_user_main_ipc_scope_cli_command(&args(&[command])));
        }
    }
}

/// Check if the executable is a Quick Support version.
/// Note: This function must be kept in sync with `libs/portable/src/main.rs`.
#[cfg(windows)]
#[inline]
fn is_quick_support_exe(exe: &str) -> bool {
    let exe = exe.to_lowercase();
    exe.contains("-qs-") || exe.contains("-qs.exe") || exe.contains("_qs.exe")
}

#[cfg(test)]
mod nemo_h26_tests {
    use super::{option_cli_action, OptionCliAction};

    /// H26. The device key is a full Ed25519 secret and the Layer 1 proof that this
    /// machine is a fleet member; making it reachable from argv puts it in `ps`, shell
    /// history and sudo audit trails. Refused in BOTH directions.
    #[test]
    fn a_private_key_is_never_read_or_written_from_argv() {
        assert!(matches!(
            option_cli_action("nemo-device-key", false, false),
            OptionCliAction::Refuse(_)
        ));
        // --force must not buy a way past it.
        assert!(matches!(
            option_cli_action("nemo-device-key", true, true),
            OptionCliAction::Refuse(_)
        ));
    }

    /// A trust root decides which keys this client believes, so rewriting one is
    /// deliberate or not at all. Reading one stays free -- it is not a secret.
    #[test]
    fn a_trust_root_needs_force_to_write_but_not_to_read() {
        for key in ["key", "nemo-management-public-key", "nemo-peer-keys"] {
            assert_eq!(option_cli_action(key, false, false), OptionCliAction::Read, "{key}");
            assert!(
                matches!(option_cli_action(key, true, false), OptionCliAction::Refuse(_)),
                "{key} should need --force"
            );
            assert_eq!(option_cli_action(key, true, true), OptionCliAction::Write, "{key}");
        }
    }

    /// The documented provisioning workflow must keep working ungated: these say WHICH
    /// server to talk to, not which keys to believe.
    #[test]
    fn the_provisioning_options_stay_ungated() {
        for key in ["custom-rendezvous-server", "api-server", "relay-server"] {
            assert_eq!(option_cli_action(key, true, false), OptionCliAction::Write, "{key}");
        }
    }
}
