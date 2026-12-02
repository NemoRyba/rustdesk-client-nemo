mod keyboard;
/// cbindgen:ignore
pub mod platform;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub use platform::{
    clip_cursor, get_cursor, get_cursor_data, get_cursor_pos, get_focused_display,
    set_cursor_pos, start_os_service,
};
#[cfg(not(any(target_os = "ios")))]
/// cbindgen:ignore
mod server;
#[cfg(not(any(target_os = "ios")))]
pub use self::server::*;
mod client;
mod lan;
#[cfg(not(any(target_os = "ios")))]
mod rendezvous_mediator;
#[cfg(not(any(target_os = "ios")))]
pub use self::rendezvous_mediator::*;
/// cbindgen:ignore
pub mod common;
#[cfg(not(any(target_os = "ios")))]
pub mod ipc;
#[cfg(not(any(
    target_os = "android",
    target_os = "ios",
    feature = "cli",
    feature = "flutter"
)))]
pub mod ui;
mod version;
pub use version::*;
#[cfg(any(target_os = "android", target_os = "ios", feature = "flutter"))]
mod bridge_generated;
#[cfg(any(target_os = "android", target_os = "ios", feature = "flutter"))]
pub mod flutter;
#[cfg(any(target_os = "android", target_os = "ios", feature = "flutter"))]
pub mod flutter_ffi;
use common::*;
mod auth_2fa;
// Also on Android / iOS (FLUTTER-PORT §10 mobile 9): there it is started from the
// Flutter init and polls while the app runs.
#[cfg(feature = "nemo-management-client")]
mod nemo_management_client;
// First-run provisioning in one importable string (device key + the server settings a
// fresh client cannot reach the server without). Unconditional: the CLI import path and
// the UI binding both need it, on every platform.
pub mod nemo_setup;
// Server-distributed direct endpoints + the optional SPA knock. Unconditional: the
// controller path in client.rs reads it on every platform, and a workstation with no
// endpoint pushed to it simply finds an empty map.
pub mod nemo_direct;
pub mod nemo_control;
// 1.4.29: slots, frame cap and deadlines for incoming connections before the login.
pub mod nemo_prelogin;
// Uninstall "and delete the configuration" (Windows prompt / --purge-config, Linux purge).
pub mod nemo_purge;
// "Open log folder" / "Copy recent log" in the ⋮ menu: the main log and the session log
// together, redacted, so a support exchange is one paste.
// Also on mobile: "Share log" collects through it (open_folder is desktop-only in use).
pub mod nemo_logs;
// Console (terminal) session of the Sciter UI in the computer's own terminal window; the
// Flutter UI has its in-app terminal page instead.
#[cfg(all(not(feature = "flutter"), any(windows, target_os = "linux")))]
pub mod nemo_console;
#[cfg(feature = "cli")]
pub mod cli;
#[cfg(not(target_os = "ios"))]
mod clipboard;
#[cfg(not(any(target_os = "android", target_os = "ios", feature = "cli")))]
pub mod core_main;
mod custom_server;
mod lang;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
mod port_forward;

#[cfg(all(feature = "flutter", feature = "plugin_framework"))]
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub mod plugin;

#[cfg(not(any(target_os = "android", target_os = "ios")))]
mod tray;

#[cfg(not(any(target_os = "android", target_os = "ios")))]
mod whiteboard;

#[cfg(not(any(target_os = "android", target_os = "ios")))]
mod updater;

mod ui_cm_interface;
mod ui_interface;
mod ui_session_interface;

mod hbbs_http;

#[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
pub mod clipboard_file;

pub mod privacy_mode;

#[cfg(windows)]
pub mod virtual_display_manager;

mod kcp_stream;
