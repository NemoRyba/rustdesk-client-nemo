use std::{
    collections::HashMap,
    future::Future,
    net::{SocketAddr, ToSocketAddrs},
    sync::{Arc, Mutex, RwLock},
    task::Poll,
};

use serde_json::{json, Map, Value};

#[cfg(not(target_os = "ios"))]
use hbb_common::whoami;
use hbb_common::{
    allow_err,
    anyhow::{anyhow, Context},
    async_recursion::async_recursion,
    bail, base64,
    bytes::Bytes,
    config::{
        self, keys, use_ws, Config, LocalConfig, CONNECT_TIMEOUT, READ_TIMEOUT, RENDEZVOUS_PORT,
    },
    futures::future::join_all,
    futures_util::future::poll_fn,
    get_version_number, log,
    message_proto::*,
    protobuf::{Enum, Message as _},
    nemo_device_auth_payload,
    rendezvous_proto::*,
    socket_client,
    sodiumoxide::crypto::{box_, secretbox, sign},
    tcp::{Role, SessionKey},
    timeout,
    tls::{get_cached_tls_accept_invalid_cert, get_cached_tls_type, upsert_tls_cache, TlsType},
    tokio::{
        self,
        net::UdpSocket,
        time::{Duration, Instant, Interval},
    },
    ResultType, Stream,
};

use crate::{
    hbbs_http::{create_http_client_async, create_http_client_async_pinned, get_url_for_tls},
    ui_interface::{get_api_server as ui_get_api_server, get_option, is_installed, set_option},
};

#[derive(Debug, Eq, PartialEq)]
pub enum GrabState {
    Ready,
    Run,
    Wait,
    Exit,
}

pub type NotifyMessageBox = fn(String, String, String, String) -> dyn Future<Output = ()>;

// the executable name of the portable version
pub const PORTABLE_APPNAME_RUNTIME_ENV_KEY: &str = "RUSTDESK_APPNAME";

pub const PLATFORM_WINDOWS: &str = "Windows";
pub const PLATFORM_LINUX: &str = "Linux";
pub const PLATFORM_MACOS: &str = "Mac OS";
pub const PLATFORM_ANDROID: &str = "Android";

pub const TIMER_OUT: Duration = Duration::from_secs(1);
pub const DEFAULT_KEEP_ALIVE: i32 = 60_000;

const MIN_VER_MULTI_UI_SESSION: &str = "1.2.4";

pub mod input {
    pub const MOUSE_TYPE_MOVE: i32 = 0;
    pub const MOUSE_TYPE_DOWN: i32 = 1;
    pub const MOUSE_TYPE_UP: i32 = 2;
    pub const MOUSE_TYPE_WHEEL: i32 = 3;
    pub const MOUSE_TYPE_TRACKPAD: i32 = 4;
    /// Relative mouse movement type for gaming/3D applications.
    /// This type sends delta (dx, dy) values instead of absolute coordinates.
    /// NOTE: This is only supported by the Flutter client. The Sciter client (deprecated)
    /// does not support relative mouse mode due to:
    /// 1. Fixed send_mouse() function signature that doesn't allow type differentiation
    /// 2. Lack of pointer lock API in Sciter/TIS
    /// 3. No OS cursor control (hide/show/clip) FFI bindings in Sciter UI
    pub const MOUSE_TYPE_MOVE_RELATIVE: i32 = 5;

    /// Mask to extract the mouse event type from the mask field.
    /// The lower 3 bits contain the event type (MOUSE_TYPE_*), giving a valid range of 0-7.
    /// Currently defined types use values 0-5; values 6 and 7 are reserved for future use.
    pub const MOUSE_TYPE_MASK: i32 = 0x7;

    pub const MOUSE_BUTTON_LEFT: i32 = 0x01;
    pub const MOUSE_BUTTON_RIGHT: i32 = 0x02;
    pub const MOUSE_BUTTON_WHEEL: i32 = 0x04;
    pub const MOUSE_BUTTON_BACK: i32 = 0x08;
    pub const MOUSE_BUTTON_FORWARD: i32 = 0x10;
}

lazy_static::lazy_static! {
    pub static ref SOFTWARE_UPDATE_URL: Arc<Mutex<String>> = Default::default();
    // Auto-update: lowercase-hex SHA-256 of the artifact SOFTWARE_UPDATE_URL points at, taken
    // from the verified management manifest (see do_check_software_update). Written and
    // cleared together with SOFTWARE_UPDATE_URL; updater.rs must compare the downloaded file
    // against it before handing anything to the installer. "" = no verified offer pending.
    pub static ref NEMO_UPDATE_SHA256: Mutex<String> = Mutex::new(String::new());
    // The offered version itself (e.g. "1.4.16"), for what the user is shown.
    pub static ref NEMO_UPDATE_VERSION: Mutex<String> = Mutex::new(String::new());
    pub static ref DEVICE_ID: Arc<Mutex<String>> = Default::default();
    pub static ref DEVICE_NAME: Arc<Mutex<String>> = Default::default();
    static ref PUBLIC_IPV6_ADDR: Arc<Mutex<(Option<SocketAddr>, Option<Instant>)>> = Default::default();
}

lazy_static::lazy_static! {
    // Is server process, with "--server" args
    static ref IS_SERVER: bool = std::env::args().nth(1) == Some("--server".to_owned());
    // Is server logic running. The server code can invoked to run by the main process if --server is not running.
    static ref SERVER_RUNNING: Arc<RwLock<bool>> = Default::default();
    static ref IS_MAIN: bool = std::env::args().nth(1).map_or(true, |arg| !arg.starts_with("--"));
    static ref IS_CM: bool = std::env::args().nth(1) == Some("--cm".to_owned()) || std::env::args().nth(1) == Some("--cm-no-ui".to_owned());
}

pub struct SimpleCallOnReturn {
    pub b: bool,
    pub f: Box<dyn Fn() + Send + 'static>,
}

impl Drop for SimpleCallOnReturn {
    fn drop(&mut self) {
        if self.b {
            (self.f)();
        }
    }
}

pub fn global_init() -> bool {
    #[cfg(target_os = "linux")]
    {
        if !crate::platform::linux::is_x11() {
            crate::server::wayland::init();
        }
    }
    true
}

pub fn global_clean() {}

#[inline]
pub fn set_server_running(b: bool) {
    *SERVER_RUNNING.write().unwrap() = b;
}

#[inline]
pub fn is_support_multi_ui_session(ver: &str) -> bool {
    is_support_multi_ui_session_num(hbb_common::get_version_number(ver))
}

#[inline]
pub fn is_support_multi_ui_session_num(ver: i64) -> bool {
    ver >= hbb_common::get_version_number(MIN_VER_MULTI_UI_SESSION)
}

#[inline]
#[cfg(feature = "unix-file-copy-paste")]
pub fn is_support_file_copy_paste(ver: &str) -> bool {
    is_support_file_copy_paste_num(hbb_common::get_version_number(ver))
}

#[inline]
#[cfg(feature = "unix-file-copy-paste")]
pub fn is_support_file_copy_paste_num(ver: i64) -> bool {
    ver >= hbb_common::get_version_number("1.3.8")
}

pub fn is_support_remote_print(ver: &str) -> bool {
    hbb_common::get_version_number(ver) >= hbb_common::get_version_number("1.3.9")
}

pub fn is_support_file_paste_if_macos(ver: &str) -> bool {
    hbb_common::get_version_number(ver) >= hbb_common::get_version_number("1.3.9")
}

#[inline]
pub fn is_support_screenshot(ver: &str) -> bool {
    is_support_multi_ui_session_num(hbb_common::get_version_number(ver))
}

#[inline]
pub fn is_support_screenshot_num(ver: i64) -> bool {
    ver >= hbb_common::get_version_number("1.4.0")
}

#[inline]
pub fn is_support_file_transfer_resume(ver: &str) -> bool {
    is_support_file_transfer_resume_num(hbb_common::get_version_number(ver))
}

#[inline]
pub fn is_support_file_transfer_resume_num(ver: i64) -> bool {
    ver >= hbb_common::get_version_number("1.4.2")
}

/// Minimum server version required for relative mouse mode support.
/// This constant must mirror Flutter's `kMinVersionForRelativeMouseMode` in `consts.dart`.
const MIN_VERSION_RELATIVE_MOUSE_MODE: &str = "1.4.5";

#[inline]
pub fn is_support_relative_mouse_mode(ver: &str) -> bool {
    is_support_relative_mouse_mode_num(hbb_common::get_version_number(ver))
}

#[inline]
pub fn is_support_relative_mouse_mode_num(ver: i64) -> bool {
    ver >= hbb_common::get_version_number(MIN_VERSION_RELATIVE_MOUSE_MODE)
}

// is server process, with "--server" args
#[inline]
pub fn is_server() -> bool {
    *IS_SERVER
}

#[inline]
pub fn need_fs_cm_send_files() -> bool {
    #[cfg(windows)]
    {
        is_server()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

#[inline]
pub fn is_main() -> bool {
    *IS_MAIN
}

#[inline]
pub fn is_cm() -> bool {
    *IS_CM
}

// Is server logic running.
#[inline]
pub fn is_server_running() -> bool {
    *SERVER_RUNNING.read().unwrap()
}

#[inline]
pub fn valid_for_numlock(evt: &KeyEvent) -> bool {
    if let Some(key_event::Union::ControlKey(ck)) = evt.union {
        let v = ck.value();
        (v >= ControlKey::Numpad0.value() && v <= ControlKey::Numpad9.value())
            || v == ControlKey::Decimal.value()
    } else {
        false
    }
}

/// Set sound input device.
pub fn set_sound_input(device: String) {
    let prior_device = get_option("audio-input".to_owned());
    if prior_device != device {
        log::info!("switch to audio input device {}", device);
        std::thread::spawn(move || {
            set_option("audio-input".to_owned(), device);
        });
    } else {
        log::info!("audio input is already set to {}", device);
    }
}

/// Get system's default sound input device name.
#[inline]
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub fn get_default_sound_input() -> Option<String> {
    #[cfg(not(target_os = "linux"))]
    {
        use cpal::traits::{DeviceTrait, HostTrait};
        let host = cpal::default_host();
        let dev = host.default_input_device();
        return if let Some(dev) = dev {
            match dev.name() {
                Ok(name) => Some(name),
                Err(_) => None,
            }
        } else {
            None
        };
    }
    #[cfg(target_os = "linux")]
    {
        let input = crate::platform::linux::get_default_pa_source();
        return if let Some(input) = input {
            Some(input.1)
        } else {
            None
        };
    }
}

#[inline]
#[cfg(any(target_os = "android", target_os = "ios"))]
pub fn get_default_sound_input() -> Option<String> {
    None
}

#[cfg(feature = "use_rubato")]
pub fn resample_channels(
    data: &[f32],
    sample_rate0: u32,
    sample_rate: u32,
    channels: u16,
) -> Vec<f32> {
    use rubato::{
        InterpolationParameters, InterpolationType, Resampler, SincFixedIn, WindowFunction,
    };
    let params = InterpolationParameters {
        sinc_len: 256,
        f_cutoff: 0.95,
        interpolation: InterpolationType::Nearest,
        oversampling_factor: 160,
        window: WindowFunction::BlackmanHarris2,
    };
    let mut resampler = SincFixedIn::<f64>::new(
        sample_rate as f64 / sample_rate0 as f64,
        params,
        data.len() / (channels as usize),
        channels as _,
    );
    let mut waves_in = Vec::new();
    if channels == 2 {
        waves_in.push(
            data.iter()
                .step_by(2)
                .map(|x| *x as f64)
                .collect::<Vec<_>>(),
        );
        waves_in.push(
            data.iter()
                .skip(1)
                .step_by(2)
                .map(|x| *x as f64)
                .collect::<Vec<_>>(),
        );
    } else {
        waves_in.push(data.iter().map(|x| *x as f64).collect::<Vec<_>>());
    }
    if let Ok(x) = resampler.process(&waves_in) {
        if x.is_empty() {
            Vec::new()
        } else if x.len() == 2 {
            x[0].chunks(1)
                .zip(x[1].chunks(1))
                .flat_map(|(a, b)| a.into_iter().chain(b))
                .map(|x| *x as f32)
                .collect()
        } else {
            x[0].iter().map(|x| *x as f32).collect()
        }
    } else {
        Vec::new()
    }
}

#[cfg(feature = "use_dasp")]
pub fn audio_resample(
    data: &[f32],
    sample_rate0: u32,
    sample_rate: u32,
    channels: u16,
) -> Vec<f32> {
    use dasp::{interpolate::linear::Linear, signal, Signal};
    let n = data.len() / (channels as usize);
    let n = n * sample_rate as usize / sample_rate0 as usize;
    if channels == 2 {
        let mut source = signal::from_interleaved_samples_iter::<_, [_; 2]>(data.iter().cloned());
        let a = source.next();
        let b = source.next();
        let interp = Linear::new(a, b);
        let mut data = Vec::with_capacity(n << 1);
        for x in source
            .from_hz_to_hz(interp, sample_rate0 as _, sample_rate as _)
            .take(n)
        {
            data.push(x[0]);
            data.push(x[1]);
        }
        data
    } else {
        let mut source = signal::from_iter(data.iter().cloned());
        let a = source.next();
        let b = source.next();
        let interp = Linear::new(a, b);
        source
            .from_hz_to_hz(interp, sample_rate0 as _, sample_rate as _)
            .take(n)
            .collect()
    }
}

#[cfg(feature = "use_samplerate")]
pub fn audio_resample(
    data: &[f32],
    sample_rate0: u32,
    sample_rate: u32,
    channels: u16,
) -> Vec<f32> {
    use samplerate::{convert, ConverterType};
    convert(
        sample_rate0 as _,
        sample_rate as _,
        channels as _,
        ConverterType::SincBestQuality,
        data,
    )
    .unwrap_or_default()
}

pub fn audio_rechannel(
    input: Vec<f32>,
    in_hz: u32,
    out_hz: u32,
    in_chan: u16,
    output_chan: u16,
) -> Vec<f32> {
    if in_chan == output_chan {
        return input;
    }
    let mut input = input;
    input.truncate(input.len() / in_chan as usize * in_chan as usize);
    match (in_chan, output_chan) {
        (1, 2) => audio_rechannel_1_2(&input, in_hz, out_hz),
        (1, 3) => audio_rechannel_1_3(&input, in_hz, out_hz),
        (1, 4) => audio_rechannel_1_4(&input, in_hz, out_hz),
        (1, 5) => audio_rechannel_1_5(&input, in_hz, out_hz),
        (1, 6) => audio_rechannel_1_6(&input, in_hz, out_hz),
        (1, 7) => audio_rechannel_1_7(&input, in_hz, out_hz),
        (1, 8) => audio_rechannel_1_8(&input, in_hz, out_hz),
        (2, 1) => audio_rechannel_2_1(&input, in_hz, out_hz),
        (2, 3) => audio_rechannel_2_3(&input, in_hz, out_hz),
        (2, 4) => audio_rechannel_2_4(&input, in_hz, out_hz),
        (2, 5) => audio_rechannel_2_5(&input, in_hz, out_hz),
        (2, 6) => audio_rechannel_2_6(&input, in_hz, out_hz),
        (2, 7) => audio_rechannel_2_7(&input, in_hz, out_hz),
        (2, 8) => audio_rechannel_2_8(&input, in_hz, out_hz),
        (3, 1) => audio_rechannel_3_1(&input, in_hz, out_hz),
        (3, 2) => audio_rechannel_3_2(&input, in_hz, out_hz),
        (3, 4) => audio_rechannel_3_4(&input, in_hz, out_hz),
        (3, 5) => audio_rechannel_3_5(&input, in_hz, out_hz),
        (3, 6) => audio_rechannel_3_6(&input, in_hz, out_hz),
        (3, 7) => audio_rechannel_3_7(&input, in_hz, out_hz),
        (3, 8) => audio_rechannel_3_8(&input, in_hz, out_hz),
        (4, 1) => audio_rechannel_4_1(&input, in_hz, out_hz),
        (4, 2) => audio_rechannel_4_2(&input, in_hz, out_hz),
        (4, 3) => audio_rechannel_4_3(&input, in_hz, out_hz),
        (4, 5) => audio_rechannel_4_5(&input, in_hz, out_hz),
        (4, 6) => audio_rechannel_4_6(&input, in_hz, out_hz),
        (4, 7) => audio_rechannel_4_7(&input, in_hz, out_hz),
        (4, 8) => audio_rechannel_4_8(&input, in_hz, out_hz),
        (5, 1) => audio_rechannel_5_1(&input, in_hz, out_hz),
        (5, 2) => audio_rechannel_5_2(&input, in_hz, out_hz),
        (5, 3) => audio_rechannel_5_3(&input, in_hz, out_hz),
        (5, 4) => audio_rechannel_5_4(&input, in_hz, out_hz),
        (5, 6) => audio_rechannel_5_6(&input, in_hz, out_hz),
        (5, 7) => audio_rechannel_5_7(&input, in_hz, out_hz),
        (5, 8) => audio_rechannel_5_8(&input, in_hz, out_hz),
        (6, 1) => audio_rechannel_6_1(&input, in_hz, out_hz),
        (6, 2) => audio_rechannel_6_2(&input, in_hz, out_hz),
        (6, 3) => audio_rechannel_6_3(&input, in_hz, out_hz),
        (6, 4) => audio_rechannel_6_4(&input, in_hz, out_hz),
        (6, 5) => audio_rechannel_6_5(&input, in_hz, out_hz),
        (6, 7) => audio_rechannel_6_7(&input, in_hz, out_hz),
        (6, 8) => audio_rechannel_6_8(&input, in_hz, out_hz),
        (7, 1) => audio_rechannel_7_1(&input, in_hz, out_hz),
        (7, 2) => audio_rechannel_7_2(&input, in_hz, out_hz),
        (7, 3) => audio_rechannel_7_3(&input, in_hz, out_hz),
        (7, 4) => audio_rechannel_7_4(&input, in_hz, out_hz),
        (7, 5) => audio_rechannel_7_5(&input, in_hz, out_hz),
        (7, 6) => audio_rechannel_7_6(&input, in_hz, out_hz),
        (7, 8) => audio_rechannel_7_8(&input, in_hz, out_hz),
        (8, 1) => audio_rechannel_8_1(&input, in_hz, out_hz),
        (8, 2) => audio_rechannel_8_2(&input, in_hz, out_hz),
        (8, 3) => audio_rechannel_8_3(&input, in_hz, out_hz),
        (8, 4) => audio_rechannel_8_4(&input, in_hz, out_hz),
        (8, 5) => audio_rechannel_8_5(&input, in_hz, out_hz),
        (8, 6) => audio_rechannel_8_6(&input, in_hz, out_hz),
        (8, 7) => audio_rechannel_8_7(&input, in_hz, out_hz),
        _ => input,
    }
}

macro_rules! audio_rechannel {
    ($name:ident, $in_channels:expr, $out_channels:expr) => {
        fn $name(input: &[f32], in_hz: u32, out_hz: u32) -> Vec<f32> {
            use fon::{chan::Ch32, Audio, Frame};
            let mut in_audio =
                Audio::<Ch32, $in_channels>::with_silence(in_hz, input.len() / $in_channels);
            for (x, y) in input.chunks_exact($in_channels).zip(in_audio.iter_mut()) {
                let mut f = Frame::<Ch32, $in_channels>::default();
                let mut i = 0;
                for c in f.channels_mut() {
                    *c = x[i].into();
                    i += 1;
                }
                *y = f;
            }
            Audio::<Ch32, $out_channels>::with_audio(out_hz, &in_audio)
                .as_f32_slice()
                .to_owned()
        }
    };
}

audio_rechannel!(audio_rechannel_1_2, 1, 2);
audio_rechannel!(audio_rechannel_1_3, 1, 3);
audio_rechannel!(audio_rechannel_1_4, 1, 4);
audio_rechannel!(audio_rechannel_1_5, 1, 5);
audio_rechannel!(audio_rechannel_1_6, 1, 6);
audio_rechannel!(audio_rechannel_1_7, 1, 7);
audio_rechannel!(audio_rechannel_1_8, 1, 8);
audio_rechannel!(audio_rechannel_2_1, 2, 1);
audio_rechannel!(audio_rechannel_2_3, 2, 3);
audio_rechannel!(audio_rechannel_2_4, 2, 4);
audio_rechannel!(audio_rechannel_2_5, 2, 5);
audio_rechannel!(audio_rechannel_2_6, 2, 6);
audio_rechannel!(audio_rechannel_2_7, 2, 7);
audio_rechannel!(audio_rechannel_2_8, 2, 8);
audio_rechannel!(audio_rechannel_3_1, 3, 1);
audio_rechannel!(audio_rechannel_3_2, 3, 2);
audio_rechannel!(audio_rechannel_3_4, 3, 4);
audio_rechannel!(audio_rechannel_3_5, 3, 5);
audio_rechannel!(audio_rechannel_3_6, 3, 6);
audio_rechannel!(audio_rechannel_3_7, 3, 7);
audio_rechannel!(audio_rechannel_3_8, 3, 8);
audio_rechannel!(audio_rechannel_4_1, 4, 1);
audio_rechannel!(audio_rechannel_4_2, 4, 2);
audio_rechannel!(audio_rechannel_4_3, 4, 3);
audio_rechannel!(audio_rechannel_4_5, 4, 5);
audio_rechannel!(audio_rechannel_4_6, 4, 6);
audio_rechannel!(audio_rechannel_4_7, 4, 7);
audio_rechannel!(audio_rechannel_4_8, 4, 8);
audio_rechannel!(audio_rechannel_5_1, 5, 1);
audio_rechannel!(audio_rechannel_5_2, 5, 2);
audio_rechannel!(audio_rechannel_5_3, 5, 3);
audio_rechannel!(audio_rechannel_5_4, 5, 4);
audio_rechannel!(audio_rechannel_5_6, 5, 6);
audio_rechannel!(audio_rechannel_5_7, 5, 7);
audio_rechannel!(audio_rechannel_5_8, 5, 8);
audio_rechannel!(audio_rechannel_6_1, 6, 1);
audio_rechannel!(audio_rechannel_6_2, 6, 2);
audio_rechannel!(audio_rechannel_6_3, 6, 3);
audio_rechannel!(audio_rechannel_6_4, 6, 4);
audio_rechannel!(audio_rechannel_6_5, 6, 5);
audio_rechannel!(audio_rechannel_6_7, 6, 7);
audio_rechannel!(audio_rechannel_6_8, 6, 8);
audio_rechannel!(audio_rechannel_7_1, 7, 1);
audio_rechannel!(audio_rechannel_7_2, 7, 2);
audio_rechannel!(audio_rechannel_7_3, 7, 3);
audio_rechannel!(audio_rechannel_7_4, 7, 4);
audio_rechannel!(audio_rechannel_7_5, 7, 5);
audio_rechannel!(audio_rechannel_7_6, 7, 6);
audio_rechannel!(audio_rechannel_7_8, 7, 8);
audio_rechannel!(audio_rechannel_8_1, 8, 1);
audio_rechannel!(audio_rechannel_8_2, 8, 2);
audio_rechannel!(audio_rechannel_8_3, 8, 3);
audio_rechannel!(audio_rechannel_8_4, 8, 4);
audio_rechannel!(audio_rechannel_8_5, 8, 5);
audio_rechannel!(audio_rechannel_8_6, 8, 6);
audio_rechannel!(audio_rechannel_8_7, 8, 7);

pub struct CheckTestNatType {
    is_direct: bool,
}

impl CheckTestNatType {
    pub fn new() -> Self {
        Self {
            is_direct: Config::get_socks().is_none() && !config::use_ws(),
        }
    }
}

impl Drop for CheckTestNatType {
    fn drop(&mut self) {
        let is_direct = Config::get_socks().is_none() && !config::use_ws();
        if self.is_direct != is_direct {
            test_nat_type();
        }
    }
}

pub fn test_nat_type() {
    // TBFDesk: the NAT test talks to the rendezvous server only. With none configured
    // (a fresh, unprovisioned client) there is nothing in the company network to ask, and
    // the upstream loop retried an empty address forever ("failed to lookup address").
    // (get_rendezvous_server() appends ":21116" to an empty host, so check the host.)
    let server = Config::get_rendezvous_server();
    if server.split(':').next().unwrap_or("").trim().is_empty() {
        log::info!("NAT test skipped: no rendezvous server configured");
        return;
    }
    test_ipv6_sync();
    use std::sync::atomic::{AtomicBool, Ordering};
    std::thread::spawn(move || {
        static IS_RUNNING: AtomicBool = AtomicBool::new(false);
        if IS_RUNNING.load(Ordering::SeqCst) {
            return;
        }
        IS_RUNNING.store(true, Ordering::SeqCst);

        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        crate::ipc::get_socks_ws();
        let is_direct = Config::get_socks().is_none() && !config::use_ws();
        if !is_direct {
            Config::set_nat_type(NatType::SYMMETRIC as _);
            IS_RUNNING.store(false, Ordering::SeqCst);
            return;
        }

        let mut i = 0;
        loop {
            match test_nat_type_() {
                Ok(true) => break,
                Err(err) => {
                    log::error!("test nat: {}", err);
                }
                _ => {}
            }
            if Config::get_nat_type() != 0 {
                break;
            }
            i = i * 2 + 1;
            if i > 300 {
                i = 300;
            }
            std::thread::sleep(std::time::Duration::from_secs(i));
        }

        IS_RUNNING.store(false, Ordering::SeqCst);
    });
}

#[tokio::main(flavor = "current_thread")]
async fn test_nat_type_() -> ResultType<bool> {
    log::info!("Testing nat ...");
    let start = std::time::Instant::now();
    let server1 = Config::get_rendezvous_server();
    let server2 = crate::increase_port(&server1, -1);
    let mut msg_out = RendezvousMessage::new();
    let serial = Config::get_serial();
    msg_out.set_test_nat_request(TestNatRequest {
        serial,
        ..Default::default()
    });
    let mut port1 = 0;
    let mut port2 = 0;
    let mut local_addr = None;
    for i in 0..2 {
        let server = if i == 0 { &*server1 } else { &*server2 };
        let mut socket =
            socket_client::connect_tcp_local(server, local_addr, CONNECT_TIMEOUT).await?;
        if i == 0 {
            // reuse the local addr is required for nat test
            local_addr = Some(socket.local_addr());
            Config::set_option(
                "local-ip-addr".to_owned(),
                socket.local_addr().ip().to_string(),
            );
        }
        socket.send(&msg_out).await?;
        if let Some(msg_in) = get_next_nonkeyexchange_msg(&mut socket, None).await {
            if let Some(rendezvous_message::Union::TestNatResponse(tnr)) = msg_in.union {
                log::debug!("Got nat response from {}: port={}", server, tnr.port);
                if i == 0 {
                    port1 = tnr.port;
                } else {
                    port2 = tnr.port;
                }
                if let Some(cu) = tnr.cu.as_ref() {
                    Config::set_option(
                        "rendezvous-servers".to_owned(),
                        cu.rendezvous_servers.join(","),
                    );
                    Config::set_serial(cu.serial);
                }
            }
        } else {
            break;
        }
    }
    let ok = port1 > 0 && port2 > 0;
    if ok {
        let t = if port1 == port2 {
            NatType::ASYMMETRIC
        } else {
            NatType::SYMMETRIC
        };
        Config::set_nat_type(t as _);
        log::info!("Tested nat type: {:?} in {:?}", t, start.elapsed());
    }
    Ok(ok)
}

pub async fn get_rendezvous_server(ms_timeout: u64) -> (String, Vec<String>, bool) {
    #[cfg(any(target_os = "android", target_os = "ios"))]
    let (mut a, mut b) = get_rendezvous_server_(ms_timeout);
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    let (mut a, mut b) = get_rendezvous_server_(ms_timeout).await;
    #[cfg(windows)]
    if let Ok(lic) = crate::platform::get_license_from_exe_name() {
        if !lic.host.is_empty() {
            a = lic.host;
        }
    }
    let mut b: Vec<String> = b
        .drain(..)
        .map(|x| socket_client::check_port(x, config::RENDEZVOUS_PORT))
        .collect();
    let c = if b.contains(&a) {
        b = b.drain(..).filter(|x| x != &a).collect();
        true
    } else {
        a = b.pop().unwrap_or(a);
        false
    };
    (a, b, c)
}

#[inline]
#[cfg(any(target_os = "android", target_os = "ios"))]
fn get_rendezvous_server_(_ms_timeout: u64) -> (String, Vec<String>) {
    (
        Config::get_rendezvous_server(),
        Config::get_rendezvous_servers(),
    )
}

#[inline]
#[cfg(not(any(target_os = "android", target_os = "ios")))]
async fn get_rendezvous_server_(ms_timeout: u64) -> (String, Vec<String>) {
    crate::ipc::get_rendezvous_server(ms_timeout).await
}

#[inline]
#[cfg(any(target_os = "android", target_os = "ios"))]
pub async fn get_nat_type(_ms_timeout: u64) -> i32 {
    Config::get_nat_type()
}

#[inline]
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub async fn get_nat_type(ms_timeout: u64) -> i32 {
    crate::ipc::get_nat_type(ms_timeout).await
}

// used for client to test which server is faster in case stop-servic=Y
#[tokio::main(flavor = "current_thread")]
async fn test_rendezvous_server_() {
    let servers = Config::get_rendezvous_servers();
    if servers.len() <= 1 {
        return;
    }
    let mut futs = Vec::new();
    for host in servers {
        futs.push(tokio::spawn(async move {
            let tm = std::time::Instant::now();
            if socket_client::connect_tcp(
                crate::check_port(&host, RENDEZVOUS_PORT),
                CONNECT_TIMEOUT,
            )
            .await
            .is_ok()
            {
                let elapsed = tm.elapsed().as_micros();
                Config::update_latency(&host, elapsed as _);
            } else {
                Config::update_latency(&host, -1);
            }
        }));
    }
    join_all(futs).await;
    Config::reset_online();
}

// #[cfg(any(target_os = "android", target_os = "ios", feature = "cli"))]
pub fn test_rendezvous_server() {
    std::thread::spawn(test_rendezvous_server_);
}

pub fn refresh_rendezvous_server() {
    #[cfg(any(target_os = "android", target_os = "ios", feature = "cli"))]
    test_rendezvous_server();
    #[cfg(not(any(target_os = "android", target_os = "ios", feature = "cli")))]
    std::thread::spawn(|| {
        if crate::ipc::test_rendezvous_server().is_err() {
            test_rendezvous_server();
        }
    });
}

pub fn run_me<T: AsRef<std::ffi::OsStr>>(args: Vec<T>) -> std::io::Result<std::process::Child> {
    run_me_with_env(args, &[])
}

/// The environment variable that hands a session's connection token to a child window
/// (Sciter "Transfer file" from a session): the child logs in with it, without asking
/// for the password again and without the password on a command line, which any local
/// process can read. The child removes it from its own environment at once
/// (`take_conn_token_from_env`). Same user only: /proc/<pid>/environ is private.
pub const ENV_CONN_TOKEN: &str = "TBFDESK_CONN_TOKEN";

/// Read and remove the connection token a parent window handed over (ENV_CONN_TOKEN).
pub fn take_conn_token_from_env() -> Option<String> {
    let token = std::env::var(ENV_CONN_TOKEN).ok().filter(|t| !t.is_empty());
    std::env::remove_var(ENV_CONN_TOKEN);
    token
}

/// `run_me` with extra environment variables for the child only.
pub fn run_me_with_env<T: AsRef<std::ffi::OsStr>>(
    args: Vec<T>,
    envs: &[(&str, &str)],
) -> std::io::Result<std::process::Child> {
    #[cfg(target_os = "linux")]
    if let Ok(appdir) = std::env::var("APPDIR") {
        let appimage_cmd = std::path::Path::new(&appdir).join("AppRun");
        if appimage_cmd.exists() {
            log::info!("path: {:?}", appimage_cmd);
            return std::process::Command::new(appimage_cmd)
                .args(&args)
                .envs(envs.iter().copied())
                .spawn();
        }
    }
    // Linux: current_exe() names the deleted file after a package upgrade under this
    // running process (FT-11); exe_for_spawn() starts the binary installed in its place.
    #[cfg(target_os = "linux")]
    let cmd = crate::platform::linux::exe_for_spawn()?;
    #[cfg(not(target_os = "linux"))]
    let cmd = std::env::current_exe()?;
    let mut cmd = std::process::Command::new(cmd);
    #[cfg(windows)]
    let mut force_foreground = false;
    #[cfg(windows)]
    {
        let arg_strs = args
            .iter()
            .map(|x| x.as_ref().to_string_lossy())
            .collect::<Vec<_>>();
        if arg_strs == vec!["--install"] || arg_strs == &["--noinstall"] {
            cmd.env(crate::platform::SET_FOREGROUND_WINDOW, "1");
            force_foreground = true;
        }
    }
    let result = cmd.args(&args).envs(envs.iter().copied()).spawn();
    match result.as_ref() {
        Ok(_child) =>
        {
            #[cfg(windows)]
            if force_foreground {
                unsafe { winapi::um::winuser::AllowSetForegroundWindow(_child.id() as u32) };
            }
        }
        Err(err) => log::error!("run_me: {err:?}"),
    }
    result
}

#[inline]
pub fn username() -> String {
    // fix bug of whoami
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    return whoami::username().trim_end_matches('\0').to_owned();
    #[cfg(any(target_os = "android", target_os = "ios"))]
    return DEVICE_NAME.lock().unwrap().clone();
}

// Exactly the implementation of "whoami::hostname()".
// This wrapper is to suppress warnings.
#[inline(always)]
#[cfg(not(target_os = "ios"))]
pub fn whoami_hostname() -> String {
    let mut hostname = whoami::fallible::hostname().unwrap_or_else(|_| "localhost".to_string());
    hostname.make_ascii_lowercase();
    hostname
}

#[inline]
pub fn hostname() -> String {
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        #[allow(unused_mut)]
        let mut name = whoami_hostname();
        // some time, there is .local, some time not, so remove it for osx
        #[cfg(target_os = "macos")]
        if name.ends_with(".local") {
            name = name.trim_end_matches(".local").to_owned();
        }
        name
    }
    #[cfg(any(target_os = "android", target_os = "ios"))]
    return DEVICE_NAME.lock().unwrap().clone();
}

// Upstream security port (rustdesk bdb38c473): validate peer/connect ids that cross an
// untrusted boundary before they are stored or written into command/script contexts
// (e.g. Windows shortcut creation, LAN discovery), preventing injection via a crafted id
// like `1" & oWS.Run("cmd.exe /k ...`. Max length aligned with the server's peer-id cap.
const MAX_UNTRUSTED_PEER_ID_LEN: usize = 253;
const UNTRUSTED_PEER_ID_FORBIDDEN_CHARS: &[char] = &['"', '<', '>', '/', '\\', '|', '?', '*'];

pub fn is_valid_untrusted_peer_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_UNTRUSTED_PEER_ID_LEN
        && !id.chars().any(|ch| {
            ch.is_control() || ch.is_whitespace() || UNTRUSTED_PEER_ID_FORBIDDEN_CHARS.contains(&ch)
        })
}

#[inline]
pub fn get_sysinfo() -> serde_json::Value {
    use hbb_common::sysinfo::System;
    let mut system = System::new();
    system.refresh_memory();
    system.refresh_cpu();
    let memory = system.total_memory();
    let memory = (memory as f64 / 1024. / 1024. / 1024. * 100.).round() / 100.;
    let cpus = system.cpus();
    let cpu_name = cpus.first().map(|x| x.brand()).unwrap_or_default();
    let cpu_name = cpu_name.trim_end();
    let cpu_freq = cpus.first().map(|x| x.frequency()).unwrap_or_default();
    let cpu_freq = (cpu_freq as f64 / 1024. * 100.).round() / 100.;
    let cpu = if cpu_freq > 0. {
        format!("{}, {}GHz, ", cpu_name, cpu_freq)
    } else {
        "".to_owned() // android
    };
    let num_cpus = num_cpus::get();
    let num_pcpus = num_cpus::get_physical();
    let mut os = system.distribution_id();
    os = format!("{} / {}", os, system.long_os_version().unwrap_or_default());
    #[cfg(windows)]
    {
        os = format!("{os} - {}", system.os_version().unwrap_or_default());
    }
    let hostname = hostname(); // sys.hostname() return localhost on android in my test
    #[cfg(any(target_os = "android", target_os = "ios"))]
    let out;
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    let mut out;
    out = json!({
        "cpu": format!("{cpu}{num_cpus}/{num_pcpus} cores"),
        "memory": format!("{memory}GB"),
        "os": os,
        "hostname": hostname,
    });
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        let username = crate::platform::get_active_username();
        if !username.is_empty() && (!cfg!(windows) || username != "SYSTEM") {
            out["username"] = json!(username);
        }
    }
    out
}

#[inline]
pub fn check_port<T: std::string::ToString>(host: T, port: i32) -> String {
    hbb_common::socket_client::check_port(host, port)
}

#[inline]
pub fn increase_port<T: std::string::ToString>(host: T, offset: i32) -> String {
    hbb_common::socket_client::increase_port(host, offset)
}

pub const POSTFIX_SERVICE: &'static str = "_service";

#[inline]
pub fn is_control_key(evt: &KeyEvent, key: &ControlKey) -> bool {
    if let Some(key_event::Union::ControlKey(ck)) = evt.union {
        ck.value() == key.value()
    } else {
        false
    }
}

#[inline]
pub fn is_modifier(evt: &KeyEvent) -> bool {
    if let Some(key_event::Union::ControlKey(ck)) = evt.union {
        let v = ck.value();
        v == ControlKey::Alt.value()
            || v == ControlKey::Shift.value()
            || v == ControlKey::Control.value()
            || v == ControlKey::Meta.value()
            || v == ControlKey::RAlt.value()
            || v == ControlKey::RShift.value()
            || v == ControlKey::RControl.value()
            || v == ControlKey::RWin.value()
    } else {
        false
    }
}

pub fn check_software_update() {
    if is_custom_client() {
        return;
    }
    let opt = LocalConfig::get_option(keys::OPTION_ENABLE_CHECK_UPDATE);
    if config::option2bool(keys::OPTION_ENABLE_CHECK_UPDATE, &opt) {
        std::thread::spawn(move || allow_err!(do_check_software_update()));
    }
}

// Auto-update: the stock check (hbb_common::version_check_request, hardcoded to
// api.rustdesk.com) is no longer called anywhere in this fork, so nothing here can reach
// upstream. Updates come ONLY from the management server: GET
// <nemo-management-server>/nemo/api/update/latest answers {version,url,sha256,sig}, where
// `sig` is the management Ed25519 key over "version|url|sha256". The manifest is accepted
// only when nemo_verify_update_manifest passes (signature by the pinned
// `nemo-management-public-key`, artifact url on the management server's own origin);
// then, and only for a version newer than this build, SOFTWARE_UPDATE_URL becomes the
// artifact url and NEMO_UPDATE_SHA256 the digest updater.rs must check before installing.
// Unmanaged (no management server) => nothing is contacted and a stale offer is cleared.
// A 404 means the operator has published nothing: that is Ok(()), not an error — the
// daily updater and the UI notice would otherwise log it forever.
// Plain fn on purpose: http_request_sync owns its own tokio runtime, and nesting that in
// a `#[tokio::main]` fn panics at runtime ("Cannot start a runtime from within a runtime").
pub fn do_check_software_update() -> hbb_common::ResultType<()> {
    let server = nemo_management_server_url();
    if server.is_empty() {
        nemo_set_update_offer("", "", "");
        return Ok(());
    }
    let mgmt_pk_b64 = Config::get_option("nemo-management-public-key");
    if mgmt_pk_b64.trim().is_empty() {
        nemo_set_update_offer("", "", "");
        bail!("nemo-management-public-key is not configured; cannot verify an update manifest");
    }
    let Some(server_origin) = nemo_url_origin(&server) else {
        nemo_set_update_offer("", "", "");
        bail!("nemo-management-server is not an http(s) URL: {}", server);
    };
    let headers = json!({ "Accept": "application/json" }).to_string();
    let raw = http_request_sync(
        format!("{server}/nemo/api/update/latest"),
        "get".to_owned(),
        None,
        headers,
    )?;
    // http_request_sync yields {"status_code","headers","body"} (see http_request_http).
    let http: Value = serde_json::from_str(&raw)?;
    let status = http["status_code"].as_u64().unwrap_or(0);
    if status == 404 {
        nemo_set_update_offer("", "", "");
        return Ok(());
    }
    if status != 200 {
        nemo_set_update_offer("", "", "");
        bail!(
            "management server returned HTTP {} for the update manifest",
            status
        );
    }
    let body = http["body"].as_str().unwrap_or_default();
    // Only the package for this platform counts; none published for it = no offer.
    let Some(body) = nemo_update_platform().and_then(|p| nemo_platform_manifest(body, p)) else {
        nemo_set_update_offer("", "", "");
        return Ok(());
    };
    let body = body.as_str();
    let Some(manifest) = nemo_verify_update_manifest(body, mgmt_pk_b64.trim(), &server_origin)
    else {
        nemo_set_update_offer("", "", "");
        bail!(
            "update manifest from {} rejected (signature, shape or origin)",
            server
        );
    };
    if get_version_number(&manifest.version) > get_version_number(crate::VERSION) {
        log::info!(
            "Nemo update {} offered by the management server (this build: {})",
            manifest.version,
            crate::VERSION
        );
        // An installer hosted by the server (uploaded in the dashboard) is fetched from
        // the management server THIS client is configured with: behind two NATs the
        // server is one address inside the company and another on the internet, and the
        // url can only name one of them. The signed sha256 is what makes it safe.
        let download = match nemo_hosted_update_path(&manifest.url) {
            Some(path) => format!("{server}{path}"),
            None => manifest.url.clone(),
        };
        log::info!("Nemo update download: {}", download);
        nemo_set_update_offer(&manifest.version, &download, &manifest.sha256);
        // Flutter: tells the main window an update is on offer (the banner). The resolved
        // download URL, not the manifest's: the manifest url can name the server's other
        // address. Nothing in the UI downloads it (main_set_common refuses); the banner
        // asks the service, which verifies the SHA-256.
        #[cfg(feature = "flutter")]
        {
            let mut m = HashMap::new();
            m.insert("name", "check_software_update_finish");
            m.insert("url", &download);
            if let Ok(data) = serde_json::to_string(&m) {
                let _ = crate::flutter::push_global_event(crate::flutter::APP_TYPE_MAIN, data);
            }
        }
    } else {
        nemo_set_update_offer("", "", "");
    }
    Ok(())
}

// Auto-update: the offer is one unit — url and digest are always written together, so
// updater.rs can never pair a fresh url with a stale digest (or the other way round).
fn nemo_set_update_offer(version: &str, url: &str, sha256: &str) {
    *SOFTWARE_UPDATE_URL.lock().unwrap() = url.to_owned();
    *NEMO_UPDATE_SHA256.lock().unwrap() = sha256.to_owned();
    *NEMO_UPDATE_VERSION.lock().unwrap() = version.to_owned();
}

/// Which user interface this build carries: "flutter" or "sciter". Both ship in parallel
/// from the same source; the installer file name, the update channel, the build line in
/// the main window, the install page, Apps & Features and the dashboard tell them apart.
pub const NEMO_UI_KIND: &str = if cfg!(feature = "flutter") { "flutter" } else { "sciter" };

/// NEMO_UI_KIND as people read it.
pub fn nemo_ui_label() -> &'static str {
    if cfg!(feature = "flutter") {
        "Flutter"
    } else {
        "Sciter"
    }
}

/// Which published package this client installs: on Windows "windows-x64" (the Sciter
/// installer, the manifest's top level -- where every client before the Flutter port
/// looks) or "windows-x64-flutter" (the Flutter installer, under `platforms`); on Linux
/// "linux-deb" / "linux-rpm" / "linux-arch" by the package manager that owns the
/// installed program. One channel per UI, so an update never switches a machine from one
/// UI to the other (reinstalling does). None = nothing can update this client in place
/// (portable, not installed from a package, another OS). Asked once per process.
pub fn nemo_update_platform() -> Option<&'static str> {
    static PLATFORM: std::sync::OnceLock<Option<&'static str>> = std::sync::OnceLock::new();
    *PLATFORM.get_or_init(|| {
        #[cfg(windows)]
        return Some(if cfg!(feature = "flutter") { "windows-x64-flutter" } else { "windows-x64" });
        #[cfg(target_os = "linux")]
        {
            if !crate::platform::is_installed() {
                return None;
            }
            let exe = std::env::current_exe().ok()?;
            let owned_by = |cmd: &str, flag: &str| {
                std::process::Command::new(cmd)
                    .arg(flag)
                    .arg(&exe)
                    .output()
                    .map(|o| o.status.success())
                    .unwrap_or(false)
            };
            // One channel per UI here too: a Flutter package must never be updated with
            // the Sciter one (or the other way round).
            let fl = cfg!(feature = "flutter");
            if owned_by("dpkg", "-S") {
                return Some(if fl { "linux-deb-flutter" } else { "linux-deb" });
            }
            if owned_by("rpm", "-qf") {
                return Some(if fl { "linux-rpm-flutter" } else { "linux-rpm" });
            }
            if owned_by("pacman", "-Qo") {
                return Some(if fl { "linux-arch-flutter" } else { "linux-arch" });
            }
            return None;
        }
        #[allow(unreachable_code)]
        None
    })
}

/// The {version,url,sha256,sig} object for `platform` out of the server's manifest, in
/// the shape nemo_verify_update_manifest checks. Windows is the top level (empty when
/// only Linux packages are published); the others come from `platforms`, signed over
/// the same "version|url|sha256" string. None = nothing published for this platform.
pub fn nemo_platform_manifest(body: &str, platform: &str) -> Option<String> {
    let v: Value = serde_json::from_str(body).ok()?;
    if platform == "windows-x64" {
        let has = v.get("url").and_then(|u| u.as_str()).map_or(false, |u| !u.is_empty());
        return has.then(|| body.to_owned());
    }
    let a = v.get("platforms")?.get(platform)?;
    Some(
        json!({
            "version": v.get("version")?,
            "url": a.get("url")?,
            "sha256": a.get("sha256")?,
            "sig": a.get("sig")?,
        })
        .to_string(),
    )
}

#[inline]
pub fn get_app_name() -> String {
    hbb_common::config::APP_NAME.read().unwrap().clone()
}

/// TODO 17 / RENAMING-PLAN Layer 0: the name a human SEES, kept separate from
/// `get_app_name()` (`APP_NAME`, still "RustDesk"), which is the machine IDENTITY --
/// the config directory, the service name, the registry key, the URI scheme and the exe
/// file name all derive from it, and moving those needs the migration RENAMING-PLAN.md
/// defers.
///
/// Windows Start-menu search does not index any of that: it indexes the SHORTCUT file
/// name and the exe's version-info. So the searchable name can be fixed on its own, with
/// no re-registration and no config move, by using this for labels only.
/// Keep in step with `build.rs`'s version-info strings, which cannot read this
/// constant (build.rs is compiled before the crate).
pub const DISPLAY_NAME: &str = "TBFDesk";

#[inline]
pub fn get_display_name() -> String {
    DISPLAY_NAME.to_owned()
}

/// RENAMING-PLAN Layer 5. Its one caller is `lang::translate`, where a `false` turns on
/// "rewrite the word RustDesk in every translated string into the app name". That rewrite
/// is for custom-client builds whose name came from an embedded blob; this fork's own
/// strings are already branded (892 values across 49 locales), and the handful that still
/// say RustDesk say it on purpose -- the AGPL attribution and two upstream doc links. So
/// the predicate is "nothing overrode the name", exactly as before Layer 1, rather than a
/// literal that the rename would have flipped.
#[inline]
pub fn is_rustdesk() -> bool {
    hbb_common::config::APP_NAME
        .read()
        .unwrap()
        .eq(hbb_common::config::DEFAULT_APP_NAME)
}

#[inline]
pub fn get_uri_prefix() -> String {
    format!("{}://", get_app_name().to_lowercase())
}

#[cfg(target_os = "macos")]
pub fn get_full_name() -> String {
    format!(
        "{}.{}",
        hbb_common::config::ORG.read().unwrap(),
        hbb_common::config::APP_NAME.read().unwrap(),
    )
}

pub fn is_setup(name: &str) -> bool {
    name.to_lowercase().ends_with("install.exe")
}

pub fn get_custom_rendezvous_server(custom: String) -> String {
    #[cfg(windows)]
    if let Ok(lic) = crate::platform::windows::get_license_from_exe_name() {
        if !lic.host.is_empty() {
            return lic.host.clone();
        }
    }
    if !custom.is_empty() {
        return custom;
    }
    if !config::PROD_RENDEZVOUS_SERVER.read().unwrap().is_empty() {
        return config::PROD_RENDEZVOUS_SERVER.read().unwrap().clone();
    }
    "".to_owned()
}

#[inline]
pub fn get_api_server(api: String, custom: String) -> String {
    if Config::no_register_device() {
        return "".to_owned();
    }
    let mut res = get_api_server_(api, custom);
    if res.ends_with('/') {
        res.pop();
    }
    if res.starts_with("https")
        && res.ends_with(":21114")
        && get_builtin_option(keys::OPTION_ALLOW_HTTPS_21114) != "Y"
    {
        return res.replace(":21114", "");
    }
    res
}

fn get_api_server_(api: String, custom: String) -> String {
    #[cfg(windows)]
    if let Ok(lic) = crate::platform::windows::get_license_from_exe_name() {
        if !lic.api.is_empty() {
            return lic.api.clone();
        }
        // Nemo: a locked exe named `host=…,key=…` with NO explicit `api=` should
        // use the TBFDesk API on the same host over HTTPS:21120 — not RustDesk's
        // default derivation http://host:21114 (which isn't served here).
        if !lic.host.is_empty() {
            let host = lic.host.split(':').next().unwrap_or(lic.host.as_str());
            return format!("https://{}:21120", host);
        }
    }
    if !api.is_empty() {
        return api.to_owned();
    }
    let s0 = get_custom_rendezvous_server(custom);
    if !s0.is_empty() {
        let s = crate::increase_port(&s0, -2);
        if s == s0 {
            return format!("http://{}:{}", s, config::RENDEZVOUS_PORT - 2);
        } else {
            return format!("http://{}", s);
        }
    }
    // Standalone fork (2026-09-28): the stock fallback here was RustDesk's own
    // "https://admin.rustdesk.com" -- so a client with no licence, no api option and
    // no custom-rendezvous-server (a fresh install before provisioning) would send its
    // address-book/login/currentUser requests to a third party's server by default.
    // This fork always has its own server; there is nothing correct to fall back to,
    // so fall back to nothing. Every caller of get_api_server() already treats an
    // empty string as "no request" (see is_public()'s callers) rather than dereferencing it.
    String::new()
}

#[inline]
pub fn is_public(url: &str) -> bool {
    let url = url.to_ascii_lowercase();
    url.contains("rustdesk.com/") || url.ends_with("rustdesk.com")
}

pub fn get_udp_punch_enabled() -> bool {
    config::option2bool(
        keys::OPTION_ENABLE_UDP_PUNCH,
        &get_local_option(keys::OPTION_ENABLE_UDP_PUNCH),
    )
}

pub fn get_ipv6_punch_enabled() -> bool {
    config::option2bool(
        keys::OPTION_ENABLE_IPV6_PUNCH,
        &get_local_option(keys::OPTION_ENABLE_IPV6_PUNCH),
    )
}

pub fn get_local_option(key: &str) -> String {
    let v = LocalConfig::get_option(key);
    if key == keys::OPTION_ENABLE_UDP_PUNCH || key == keys::OPTION_ENABLE_IPV6_PUNCH {
        if v.is_empty() {
            if !is_public(&Config::get_rendezvous_server()) {
                return "N".to_owned();
            }
        }
    }
    v
}

pub fn get_audit_server(api: String, custom: String, typ: String) -> String {
    let url = get_api_server(api, custom);
    if url.is_empty() || is_public(&url) {
        return "".to_owned();
    }
    // TBFDesk: the sink is the device-key-authenticated route on the management
    // API (server nemo_management.rs `client_audit`), not RustDesk Pro's
    // /api/audit/{typ}, which this server never served.
    format!("{}/nemo/api/client/audit/{}", url, typ)
}

/// Check if we should use raw TCP proxy for API calls.
/// Returns true if USE_RAW_TCP_FOR_API builtin option is "Y", WebSocket is off,
/// and the target URL belongs to the configured non-public API host.
#[inline]
fn should_use_raw_tcp_for_api(url: &str) -> bool {
    get_builtin_option(keys::OPTION_USE_RAW_TCP_FOR_API) == "Y"
        && !use_ws()
        && is_tcp_proxy_api_target(url)
}

/// Check if we can attempt raw TCP proxy fallback for this target URL.
#[inline]
fn can_fallback_to_raw_tcp(url: &str) -> bool {
    !use_ws() && is_tcp_proxy_api_target(url)
}

#[inline]
fn should_use_tcp_proxy_for_api_url(url: &str, api_url: &str) -> bool {
    if api_url.is_empty() || is_public(api_url) {
        return false;
    }

    let target_host = url::Url::parse(url)
        .ok()
        .and_then(|parsed| parsed.host_str().map(|host| host.to_ascii_lowercase()));
    let api_host = url::Url::parse(api_url)
        .ok()
        .and_then(|parsed| parsed.host_str().map(|host| host.to_ascii_lowercase()));

    matches!((target_host, api_host), (Some(target), Some(api)) if target == api)
}

#[inline]
fn is_tcp_proxy_api_target(url: &str) -> bool {
    should_use_tcp_proxy_for_api_url(url, &ui_get_api_server())
}

fn tcp_proxy_log_target(url: &str) -> String {
    url::Url::parse(url)
        .ok()
        .map(|parsed| {
            let mut redacted = format!("{}://", parsed.scheme());
            let Some(host) = parsed.host() else {
                return "<invalid-url>".to_owned();
            };
            redacted.push_str(&host.to_string());
            if let Some(port) = parsed.port() {
                redacted.push(':');
                redacted.push_str(&port.to_string());
            }
            redacted.push_str(parsed.path());
            redacted
        })
        .unwrap_or_else(|| "<invalid-url>".to_owned())
}

#[inline]
fn get_tcp_proxy_addr() -> String {
    check_port(Config::get_rendezvous_server(), RENDEZVOUS_PORT)
}

/// Send an HTTP request via the rendezvous server's TCP proxy using protobuf.
/// Connects with `connect_tcp` + `secure_tcp`, sends `HttpProxyRequest`,
/// receives `HttpProxyResponse`.
///
/// The entire operation (connect + handshake + send + receive) is wrapped in
/// an overall timeout of `CONNECT_TIMEOUT + READ_TIMEOUT` so that a stall at
/// any stage cannot block the caller indefinitely.
async fn tcp_proxy_request(
    method: &str,
    url: &str,
    body: &[u8],
    headers: Vec<HeaderEntry>,
) -> ResultType<HttpProxyResponse> {
    let tcp_addr = get_tcp_proxy_addr();
    if tcp_addr.is_empty() {
        bail!("No rendezvous server configured for TCP proxy");
    }

    let parsed = url::Url::parse(url)?;
    let path = if let Some(query) = parsed.query() {
        format!("{}?{}", parsed.path(), query)
    } else {
        parsed.path().to_string()
    };

    log::debug!(
        "Sending {} {} via TCP proxy to {}",
        method,
        parsed.path(),
        tcp_addr
    );

    let overall_timeout = CONNECT_TIMEOUT + READ_TIMEOUT;
    timeout(overall_timeout, async {
        let mut conn = socket_client::connect_tcp(&*tcp_addr, CONNECT_TIMEOUT).await?;
        let key = crate::get_key(true).await;
        secure_tcp_silent(&mut conn, &key).await?;

        let mut req = HttpProxyRequest::new();
        req.method = method.to_uppercase();
        req.path = path;
        req.headers = headers.into();
        req.body = Bytes::from(body.to_vec());

        let mut msg_out = RendezvousMessage::new();
        msg_out.set_http_proxy_request(req);
        conn.send(&msg_out).await?;

        match conn.next().await {
            Some(Ok(bytes)) => {
                let msg_in = RendezvousMessage::parse_from_bytes(&bytes)?;
                match msg_in.union {
                    Some(rendezvous_message::Union::HttpProxyResponse(resp)) => Ok(resp),
                    _ => bail!("Unexpected response from TCP proxy"),
                }
            }
            Some(Err(e)) => bail!("TCP proxy read error: {}", e),
            None => bail!("TCP proxy connection closed without response"),
        }
    })
    .await?
}

/// Build HeaderEntry list from "Key: Value" style header string (used by post_request).
/// If the caller supplies a Content-Type header it overrides the default `application/json`.
fn parse_simple_header(header: &str) -> Vec<HeaderEntry> {
    let mut entries = Vec::new();
    let mut has_content_type = false;
    if !header.is_empty() {
        let tmp: Vec<&str> = header.splitn(2, ": ").collect();
        if tmp.len() == 2 {
            if tmp[0].eq_ignore_ascii_case("Content-Type") {
                has_content_type = true;
            }
            entries.push(HeaderEntry {
                name: tmp[0].into(),
                value: tmp[1].into(),
                ..Default::default()
            });
        }
    }
    if !has_content_type {
        entries.insert(
            0,
            HeaderEntry {
                name: "Content-Type".into(),
                value: "application/json".into(),
                ..Default::default()
            },
        );
    }
    entries
}

/// POST request via TCP proxy.
async fn post_request_via_tcp_proxy(url: &str, body: &str, header: &str) -> ResultType<String> {
    let headers = parse_simple_header(header);
    let resp = tcp_proxy_request("POST", url, body.as_bytes(), headers).await?;
    if !resp.error.is_empty() {
        bail!("TCP proxy error: {}", resp.error);
    }
    Ok(String::from_utf8_lossy(&resp.body).to_string())
}

fn http_proxy_response_to_json(resp: HttpProxyResponse) -> ResultType<String> {
    if !resp.error.is_empty() {
        bail!("TCP proxy error: {}", resp.error);
    }

    let mut response_headers = Map::new();
    for entry in resp.headers.iter() {
        response_headers.insert(entry.name.to_lowercase(), json!(entry.value));
    }

    let mut result = Map::new();
    result.insert("status_code".to_string(), json!(resp.status));
    result.insert("headers".to_string(), Value::Object(response_headers));
    result.insert(
        "body".to_string(),
        json!(String::from_utf8_lossy(&resp.body)),
    );

    serde_json::to_string(&result).map_err(|e| anyhow!("Failed to serialize response: {}", e))
}

fn parse_json_header_entries(header: &str) -> ResultType<Vec<HeaderEntry>> {
    // No header is not a malformed header. Every caller passes "" when it has none to
    // send (`httpRequest`'s `headers=""` default), and serde_json::from_str("") is an
    // error — "EOF while parsing a value at line 1 column 0" — so the request failed
    // before a byte went out. That is what the login gate showed instead of signing in:
    // /api/login-key and /api/login are the two calls that carry no header, so NO
    // client could log in, and with no session token there was no address book either
    // (OPEN-TODOS 22). Inherited from upstream's tcp-proxy refactor (#14633), which
    // dropped the `if !header.is_empty()` guard this restores.
    if header.trim().is_empty() {
        return Ok(Vec::new());
    }
    // The Sciter UI passes headers as plain lines — `getHttpHeaders()` returns
    // "Authorization: Bearer <token>" — which is what this function took before
    // upstream's tcp-proxy refactor made it JSON-only. Nothing updated the UI, so every
    // authenticated call it makes (the address book above all) failed with "expected
    // value at line 1 column 1" and never left the machine. Accept both shapes: a JSON
    // object, or one `Name: value` per line.
    let text = header.trim();
    if !text.starts_with('{') {
        let mut out = Vec::new();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let Some((name, value)) = line.split_once(':') else {
                bail!("HTTP header information parsing failed!");
            };
            let name = name.trim();
            if name.is_empty() {
                bail!("HTTP header information parsing failed!");
            }
            out.push(HeaderEntry {
                name: name.to_owned(),
                value: value.trim().into(),
                ..Default::default()
            });
        }
        return Ok(out);
    }
    let v: Value = serde_json::from_str(header)?;
    if let Value::Object(obj) = v {
        Ok(obj
            .iter()
            .map(|(key, value)| HeaderEntry {
                name: key.clone(),
                value: value.as_str().unwrap_or_default().into(),
                ..Default::default()
            })
            .collect())
    } else {
        Err(anyhow!("HTTP header information parsing failed!"))
    }
}

/// Returns (status_code, body_text). Separating status so the wrapper can decide on fallback.
async fn post_request_http(url: &str, body: &str, header: &str) -> ResultType<(u16, String)> {
    let proxy_conf = Config::get_socks();
    let tls_url = get_url_for_tls(url, &proxy_conf);
    let tls_type = get_cached_tls_type(tls_url);
    let danger_accept_invalid_cert = get_cached_tls_accept_invalid_cert(tls_url);
    let response = post_request_(
        url,
        tls_url,
        body.to_owned(),
        header,
        tls_type,
        danger_accept_invalid_cert,
        danger_accept_invalid_cert,
    )
    .await?;
    let status = response.status().as_u16();
    let text = response.text().await?;
    Ok((status, text))
}

/// Try `http_fn` first; on connection failure or 5xx, fall back to `tcp_fn`
/// if the URL is eligible. 4xx responses are returned as-is.
async fn with_tcp_proxy_fallback<HttpFut, TcpFut>(
    url: &str,
    method: &str,
    http_fn: HttpFut,
    tcp_fn: TcpFut,
) -> ResultType<String>
where
    HttpFut: Future<Output = ResultType<(u16, String)>>,
    TcpFut: Future<Output = ResultType<String>>,
{
    // A4: a pinned nemo-api URL must never use the raw-TCP path (it does its own,
    // unpinned TLS). The pinned HTTP result is authoritative — a cert-mismatch error
    // propagates instead of being retried unpinned.
    let pinned = nemo_pin_for_url(url).is_some();
    if !pinned && should_use_raw_tcp_for_api(url) {
        return tcp_fn.await;
    }

    let http_result = http_fn.await;
    let should_fallback = match &http_result {
        Err(_) => true,
        Ok((status, _)) => *status >= 500,
    };

    if should_fallback && !pinned && can_fallback_to_raw_tcp(url) {
        log::warn!(
            "HTTP {} to {} failed or 5xx (result: {:?}), trying TCP proxy fallback",
            method,
            tcp_proxy_log_target(url),
            http_result
                .as_ref()
                .map(|(s, _)| *s)
                .map_err(|e| e.to_string()),
        );
        match tcp_fn.await {
            Ok(resp) => return Ok(resp),
            Err(tcp_err) => {
                log::warn!("TCP proxy fallback also failed: {:?}", tcp_err);
            }
        }
    }

    http_result.map(|(_status, text)| text)
}

/// POST request with raw TCP proxy support.
/// - If `USE_RAW_TCP_FOR_API` is "Y" and WS is off, goes directly through TCP proxy.
/// - Otherwise tries HTTP first; on connection failure or 5xx status,
///   falls back to TCP proxy if WS is off.
/// - 4xx responses are returned as-is (server is reachable, business logic error).
/// - If fallback also fails, returns the original HTTP result (text or error).
pub async fn post_request(url: String, body: String, header: &str) -> ResultType<String> {
    with_tcp_proxy_fallback(
        &url,
        "POST",
        post_request_http(&url, &body, header),
        post_request_via_tcp_proxy(&url, &body, header),
    )
    .await
}

// A4: the host of a URL, lower-cased, or None.
fn url_host(url: &str) -> Option<String> {
    url::Url::parse(url.trim())
        .ok()
        .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()))
}

// A4: parse a SHA-256 fingerprint (any punctuation/case, e.g. "AA:BB:.." or "aabb..")
// into 32 raw bytes. None if it is not exactly 32 bytes of hex.
pub fn parse_fingerprint_hex(s: &str) -> Option<[u8; 32]> {
    let hex: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if hex.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

// A4: if a nemo-api cert-fingerprint PIN is configured AND `url` targets the nemo-api
// host (the api-server or the management-server), return the 32-byte pin. Callers then
// use a pinning TLS client and refuse the accept-invalid/native-tls fallback for that
// URL, so a MITM cert is rejected instead of silently accepted. None => unchanged
// behavior (the pin is opt-in; empty by default).
pub fn nemo_pin_for_url(url: &str) -> Option<[u8; 32]> {
    let pin = Config::get_option("nemo-api-cert-fingerprint");
    let pin = pin.trim();
    if pin.is_empty() {
        return None;
    }
    let host = url_host(url)?;
    let api_host = url_host(&Config::get_option("api-server"));
    let mgmt_host = url_host(&Config::get_option("nemo-management-server"));
    if Some(&host) != api_host.as_ref() && Some(&host) != mgmt_host.as_ref() {
        return None;
    }
    match parse_fingerprint_hex(pin) {
        Some(fp) => Some(fp),
        None => {
            log::warn!("nemo-api-cert-fingerprint is set but not a 32-byte SHA-256 hex; ignoring");
            None
        }
    }
}

// A4: perform a single request with the pinned TLS client — no accept-invalid / native-tls
// fallback (that would defeat the pin), and no tls-cache write.
async fn pinned_request(
    fp: [u8; 32],
    url: &str,
    method: &str,
    body: Option<String>,
    header: &str,
) -> ResultType<reqwest::Response> {
    let client = create_http_client_async_pinned(fp);
    let mut req = match method.to_ascii_lowercase().as_str() {
        "get" => client.get(url),
        "post" => client.post(url),
        "put" => client.put(url),
        "delete" => client.delete(url),
        _ => return Err(anyhow!("The HTTP request method is not supported!")),
    };
    for entry in parse_json_header_entries(header)? {
        req = req.header(entry.name, entry.value);
    }
    if method.eq_ignore_ascii_case("post") {
        req = req.header("Content-Type", "application/json");
    }
    if let Some(b) = body {
        req = req.body(b);
    }
    match req.timeout(std::time::Duration::from_secs(12)).send().await {
        Ok(resp) => Ok(resp),
        Err(e) => Err(anyhow!(
            "pinned request to {} failed (cert not matching the pinned fingerprint?): {:?}",
            url,
            e
        )),
    }
}

#[async_recursion]
async fn post_request_(
    url: &str,
    tls_url: &str,
    body: String,
    header: &str,
    tls_type: Option<TlsType>,
    danger_accept_invalid_cert: Option<bool>,
    original_danger_accept_invalid_cert: Option<bool>,
) -> ResultType<reqwest::Response> {
    // A4: a pinned nemo-api URL uses the pinning client and NEVER the accept-invalid /
    // native-tls fallback ladder (that would defeat the pin). Opt-in; None = unchanged.
    if let Some(fp) = nemo_pin_for_url(url) {
        return pinned_request(fp, url, "post", Some(body), header).await;
    }
    let mut req = create_http_client_async(
        tls_type.unwrap_or(TlsType::Rustls),
        danger_accept_invalid_cert.unwrap_or(false),
    )
    .post(url);
    if !header.is_empty() {
        let tmp: Vec<&str> = header.split(": ").collect();
        if tmp.len() == 2 {
            req = req.header(tmp[0], tmp[1]);
        }
    }
    req = req.header("Content-Type", "application/json");
    let to = std::time::Duration::from_secs(12);
    if tls_type.is_some() && danger_accept_invalid_cert.is_some() {
        // This branch is used to reduce a `clone()` when both `tls_type` and
        // `danger_accept_invalid_cert` are cached.
        match req.body(body.clone()).timeout(to).send().await {
            Ok(resp) => {
                upsert_tls_cache(
                    tls_url,
                    tls_type.unwrap_or(TlsType::Rustls),
                    danger_accept_invalid_cert.unwrap_or(false),
                );
                Ok(resp)
            }
            Err(e) => Err(anyhow!("{:?}", e)),
        }
    } else {
        match req.body(body.clone()).timeout(to).send().await {
            Ok(resp) => {
                upsert_tls_cache(
                    tls_url,
                    tls_type.unwrap_or(TlsType::Rustls),
                    danger_accept_invalid_cert.unwrap_or(false),
                );
                Ok(resp)
            }
            Err(e) => {
                if (tls_type.is_none() || danger_accept_invalid_cert.is_none()) && e.is_request() {
                    if danger_accept_invalid_cert.is_none() {
                        log::warn!(
                            "HTTP request failed: {:?}, try again, danger accept invalid cert",
                            e
                        );
                        post_request_(
                            url,
                            tls_url,
                            body,
                            header,
                            tls_type,
                            Some(true),
                            original_danger_accept_invalid_cert,
                        )
                        .await
                    } else {
                        log::warn!("HTTP request failed: {:?}, try again with native-tls", e);
                        post_request_(
                            url,
                            tls_url,
                            body,
                            header,
                            Some(TlsType::NativeTls),
                            original_danger_accept_invalid_cert,
                            original_danger_accept_invalid_cert,
                        )
                        .await
                    }
                } else {
                    Err(anyhow!("{:?}", e))
                }
            }
        }
    }
}

#[tokio::main(flavor = "current_thread")]
pub async fn post_request_sync(url: String, body: String, header: &str) -> ResultType<String> {
    post_request(url, body, header).await
}

lazy_static::lazy_static! {
    // Result slot for the login gate's certificate probe. " " = a probe is in
    // flight; otherwise the JSON body from /api/tls-cert-info (or {"error":...}).
    static ref NEMO_CERT_INFO_RESULT: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());
}

// Start an async probe of the server's certificate summary. Reading a cert is a
// non-sensitive diagnostic, so this ALWAYS accepts an invalid/self-signed cert
// (even when the user has insecure-TLS disabled for real auth) — the login gate
// must be able to show the certificate so the user can decide whether to trust
// it. Non-blocking: the .tis polls nemo_cert_info_result().
pub fn nemo_cert_info_start(url: String) {
    *NEMO_CERT_INFO_RESULT.lock().unwrap() = " ".to_owned();
    std::thread::spawn(move || {
        let r = nemo_cert_info_fetch(url);
        *NEMO_CERT_INFO_RESULT.lock().unwrap() = r;
    });
}

pub fn nemo_cert_info_result() -> String {
    NEMO_CERT_INFO_RESULT.lock().unwrap().clone()
}

#[tokio::main(flavor = "current_thread")]
async fn nemo_cert_info_fetch(url: String) -> String {
    // Rustls accept-invalid: the same path the login request uses successfully
    // for the self-signed cert (it also bypasses the IP-not-in-SAN hostname
    // mismatch, so the probe works when connecting by bare IP).
    let client = create_http_client_async(TlsType::Rustls, true);
    match client
        .post(url.as_str())
        .timeout(std::time::Duration::from_secs(8))
        .send()
        .await
    {
        Ok(resp) => resp.text().await.unwrap_or_default(),
        Err(e) => {
            let msg = e
                .to_string()
                .replace('\\', " ")
                .replace('"', "'")
                .replace('\n', " ");
            format!("{{\"error\":\"{}\"}}", msg)
        }
    }
}

#[async_recursion]
async fn get_http_response_async(
    url: &str,
    tls_url: &str,
    method: &str,
    body: Option<String>,
    header: &str,
    tls_type: Option<TlsType>,
    danger_accept_invalid_cert: Option<bool>,
    original_danger_accept_invalid_cert: Option<bool>,
) -> ResultType<reqwest::Response> {
    // A4: pinned nemo-api URL -> pinning client, no accept-invalid/native-tls fallback.
    if let Some(fp) = nemo_pin_for_url(url) {
        return pinned_request(fp, url, method, body, header).await;
    }
    let http_client = create_http_client_async(
        tls_type.unwrap_or(TlsType::Rustls),
        danger_accept_invalid_cert.unwrap_or(false),
    );
    let normalized_method = method.to_ascii_lowercase();
    let mut http_client = match normalized_method.as_str() {
        "get" => http_client.get(url),
        "post" => http_client.post(url),
        "put" => http_client.put(url),
        "delete" => http_client.delete(url),
        _ => return Err(anyhow!("The HTTP request method is not supported!")),
    };
    for entry in parse_json_header_entries(header)? {
        http_client = http_client.header(entry.name, entry.value);
    }

    if tls_type.is_some() && danger_accept_invalid_cert.is_some() {
        if let Some(b) = body {
            http_client = http_client.body(b);
        }
        match http_client
            .timeout(std::time::Duration::from_secs(12))
            .send()
            .await
        {
            Ok(resp) => {
                upsert_tls_cache(
                    tls_url,
                    tls_type.unwrap_or(TlsType::Rustls),
                    danger_accept_invalid_cert.unwrap_or(false),
                );
                Ok(resp)
            }
            Err(e) => Err(anyhow!("{:?}", e)),
        }
    } else {
        if let Some(b) = body.clone() {
            http_client = http_client.body(b);
        }

        match http_client
            .timeout(std::time::Duration::from_secs(12))
            .send()
            .await
        {
            Ok(resp) => {
                upsert_tls_cache(
                    tls_url,
                    tls_type.unwrap_or(TlsType::Rustls),
                    danger_accept_invalid_cert.unwrap_or(false),
                );
                Ok(resp)
            }
            Err(e) => {
                if (tls_type.is_none() || danger_accept_invalid_cert.is_none()) && e.is_request() {
                    if danger_accept_invalid_cert.is_none() {
                        log::warn!(
                            "HTTP request failed: {:?}, try again, danger accept invalid cert",
                            e
                        );
                        get_http_response_async(
                            url,
                            tls_url,
                            method,
                            body,
                            header,
                            tls_type,
                            Some(true),
                            original_danger_accept_invalid_cert,
                        )
                        .await
                    } else {
                        log::warn!("HTTP request failed: {:?}, try again with native-tls", e);
                        get_http_response_async(
                            url,
                            tls_url,
                            method,
                            body,
                            header,
                            Some(TlsType::NativeTls),
                            original_danger_accept_invalid_cert,
                            original_danger_accept_invalid_cert,
                        )
                        .await
                    }
                } else {
                    Err(anyhow!("{:?}", e))
                }
            }
        }
    }
}

/// Returns (status_code, json_string) so the caller can inspect the status
/// without re-parsing the serialized JSON.
async fn http_request_http(
    url: &str,
    method: &str,
    body: Option<String>,
    header: &str,
) -> ResultType<(u16, String)> {
    let proxy_conf = Config::get_socks();
    let tls_url = get_url_for_tls(url, &proxy_conf);
    let tls_type = get_cached_tls_type(tls_url);
    let danger_accept_invalid_cert = get_cached_tls_accept_invalid_cert(tls_url);
    let response = get_http_response_async(
        url,
        tls_url,
        method,
        body,
        header,
        tls_type,
        danger_accept_invalid_cert,
        danger_accept_invalid_cert,
    )
    .await?;
    // Serialize response headers
    let mut response_headers = Map::new();
    for (key, value) in response.headers() {
        response_headers.insert(key.to_string(), json!(value.to_str().unwrap_or("")));
    }

    let status_code = response.status().as_u16();
    let response_body = response.text().await?;

    // Construct the JSON object
    let mut result = Map::new();
    result.insert("status_code".to_string(), json!(status_code));
    result.insert("headers".to_string(), Value::Object(response_headers));
    result.insert("body".to_string(), json!(response_body));

    // Convert map to JSON string
    let json_str = serde_json::to_string(&result)
        .map_err(|e| anyhow!("Failed to serialize response: {}", e))?;
    Ok((status_code, json_str))
}

/// HTTP request with raw TCP proxy support.
#[tokio::main(flavor = "current_thread")]
pub async fn http_request_sync(
    url: String,
    method: String,
    body: Option<String>,
    header: String,
) -> ResultType<String> {
    with_tcp_proxy_fallback(
        &url,
        &method,
        http_request_http(&url, &method, body.clone(), &header),
        http_request_via_tcp_proxy(&url, &method, body.as_deref(), &header),
    )
    .await
}

/// General HTTP request via TCP proxy. Header is a JSON string (used by http_request_sync).
/// Returns a JSON string with status_code, headers, body (same format as http_request_sync).
async fn http_request_via_tcp_proxy(
    url: &str,
    method: &str,
    body: Option<&str>,
    header: &str,
) -> ResultType<String> {
    let headers = parse_json_header_entries(header)?;
    let body_bytes = body.unwrap_or("").as_bytes();

    let resp = tcp_proxy_request(method, url, body_bytes, headers).await?;
    http_proxy_response_to_json(resp)
}

#[inline]
pub fn make_privacy_mode_msg_with_details(
    state: back_notification::PrivacyModeState,
    details: String,
    impl_key: String,
) -> Message {
    let mut misc = Misc::new();
    let mut back_notification = BackNotification {
        details,
        impl_key,
        ..Default::default()
    };
    back_notification.set_privacy_mode_state(state);
    misc.set_back_notification(back_notification);
    let mut msg_out = Message::new();
    msg_out.set_misc(misc);
    msg_out
}

#[inline]
pub fn make_privacy_mode_msg(
    state: back_notification::PrivacyModeState,
    impl_key: String,
) -> Message {
    make_privacy_mode_msg_with_details(state, "".to_owned(), impl_key)
}

pub fn is_keyboard_mode_supported(
    keyboard_mode: &KeyboardMode,
    version_number: i64,
    peer_platform: &str,
) -> bool {
    match keyboard_mode {
        KeyboardMode::Legacy => true,
        KeyboardMode::Map => {
            if peer_platform.to_lowercase() == crate::PLATFORM_ANDROID.to_lowercase() {
                false
            } else {
                version_number >= hbb_common::get_version_number("1.2.0")
            }
        }
        KeyboardMode::Translate => version_number >= hbb_common::get_version_number("1.2.0"),
        KeyboardMode::Auto => version_number >= hbb_common::get_version_number("1.2.0"),
    }
}

pub fn get_supported_keyboard_modes(version: i64, peer_platform: &str) -> Vec<KeyboardMode> {
    KeyboardMode::iter()
        .filter(|&mode| is_keyboard_mode_supported(mode, version, peer_platform))
        .map(|&mode| mode)
        .collect::<Vec<_>>()
}

pub fn make_fd_to_json(id: i32, path: String, entries: &Vec<FileEntry>) -> String {
    let fd_json = _make_fd_to_json(id, path, entries);
    serde_json::to_string(&fd_json).unwrap_or("".into())
}

pub fn _make_fd_to_json(id: i32, path: String, entries: &Vec<FileEntry>) -> Map<String, Value> {
    let mut fd_json = serde_json::Map::new();
    fd_json.insert("id".into(), json!(id));
    fd_json.insert("path".into(), json!(path));

    let mut entries_out = vec![];
    for entry in entries {
        let mut entry_map = serde_json::Map::new();
        entry_map.insert("entry_type".into(), json!(entry.entry_type.value()));
        entry_map.insert("name".into(), json!(entry.name));
        entry_map.insert("size".into(), json!(entry.size));
        entry_map.insert("modified_time".into(), json!(entry.modified_time));
        entries_out.push(entry_map);
    }
    fd_json.insert("entries".into(), json!(entries_out));
    fd_json
}

pub fn make_vec_fd_to_json(fds: &[FileDirectory]) -> String {
    let mut fd_jsons = vec![];

    for fd in fds.iter() {
        let fd_json = _make_fd_to_json(fd.id, fd.path.clone(), &fd.entries);
        fd_jsons.push(fd_json);
    }

    serde_json::to_string(&fd_jsons).unwrap_or("".into())
}

pub fn make_empty_dirs_response_to_json(res: &ReadEmptyDirsResponse) -> String {
    let mut map: Map<String, Value> = serde_json::Map::new();
    map.insert("path".into(), json!(res.path));

    let mut fd_jsons = vec![];

    for fd in res.empty_dirs.iter() {
        let fd_json = _make_fd_to_json(fd.id, fd.path.clone(), &fd.entries);
        fd_jsons.push(fd_json);
    }
    map.insert("empty_dirs".into(), fd_jsons.into());

    serde_json::to_string(&map).unwrap_or("".into())
}

/// The function to handle the url scheme sent by the system.
///
/// 1. Try to send the url scheme from ipc.
/// 2. If failed to send the url scheme, we open a new main window to handle this url scheme.
pub fn handle_url_scheme(url: String) {
    #[cfg(not(target_os = "ios"))]
    if let Err(err) = crate::ipc::send_url_scheme(url.clone()) {
        log::debug!("Send the url to the existing flutter process failed, {}. Let's open a new program to handle this.", err);
        let _ = crate::run_me(vec![url]);
    }
}

#[inline]
pub fn encode64<T: AsRef<[u8]>>(input: T) -> String {
    #[allow(deprecated)]
    base64::encode(input)
}

#[inline]
pub fn decode64<T: AsRef<[u8]>>(input: T) -> Result<Vec<u8>, base64::DecodeError> {
    #[allow(deprecated)]
    base64::decode(input)
}

pub async fn get_key(sync: bool) -> String {
    #[cfg(windows)]
    if let Ok(lic) = crate::platform::windows::get_license_from_exe_name() {
        if !lic.key.is_empty() {
            return lic.key;
        }
    }
    #[cfg(target_os = "ios")]
    let mut key = Config::get_option("key");
    #[cfg(not(target_os = "ios"))]
    let mut key = if sync {
        Config::get_option("key")
    } else {
        let mut options = crate::ipc::get_options_async().await;
        options.remove("key").unwrap_or_default()
    };
    if key.is_empty() {
        key = config::RS_PUB_KEY.to_owned();
    }
    key
}

pub fn pk_to_fingerprint(pk: Vec<u8>) -> String {
    let s: String = pk.iter().map(|u| format!("{:02x}", u)).collect();
    s.chars()
        .enumerate()
        .map(|(i, c)| {
            if i > 0 && i % 4 == 0 {
                format!(" {}", c)
            } else {
                format!("{}", c)
            }
        })
        .collect()
}

#[inline]
pub async fn get_next_nonkeyexchange_msg(
    conn: &mut Stream,
    timeout: Option<u64>,
) -> Option<RendezvousMessage> {
    let timeout = timeout.unwrap_or(READ_TIMEOUT);
    for _ in 0..2 {
        if let Some(Ok(bytes)) = conn.next_timeout(timeout).await {
            if let Ok(msg_in) = RendezvousMessage::parse_from_bytes(&bytes) {
                match &msg_in.union {
                    Some(rendezvous_message::Union::KeyExchange(_)) => {
                        continue;
                    }
                    _ => {
                        return Some(msg_in);
                    }
                }
            }
        }
        break;
    }
    None
}

#[cfg(all(target_os = "windows", not(target_pointer_width = "64")))]
pub fn check_process(arg: &str, same_session_id: bool) -> bool {
    let mut path = std::env::current_exe().unwrap_or_default();
    if let Ok(linked) = path.read_link() {
        path = linked;
    }
    let Some(filename) = path.file_name() else {
        return false;
    };
    let filename = filename.to_string_lossy().to_string();
    match crate::platform::windows::get_pids_with_first_arg_check_session(
        &filename,
        arg,
        same_session_id,
    ) {
        Ok(pids) => {
            let self_pid = hbb_common::sysinfo::Pid::from_u32(std::process::id());
            pids.into_iter().filter(|pid| *pid != self_pid).count() > 0
        }
        Err(e) => {
            log::error!("Failed to check process with arg: \"{}\", {}", arg, e);
            false
        }
    }
}

#[allow(unused_mut)]
#[cfg(not(all(target_os = "windows", not(target_pointer_width = "64"))))]
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub fn check_process(arg: &str, mut same_uid: bool) -> bool {
    #[cfg(target_os = "macos")]
    if !crate::platform::is_root() && !same_uid {
        log::warn!("Can not get other process's command line arguments on macos without root");
        same_uid = true;
    }
    use hbb_common::sysinfo::System;
    let mut sys = System::new();
    sys.refresh_processes();
    let mut path = std::env::current_exe().unwrap_or_default();
    if let Ok(linked) = path.read_link() {
        path = linked;
    }
    let path = path.to_string_lossy().to_lowercase();
    let my_uid = sys
        .process((std::process::id() as usize).into())
        .map(|x| x.user_id())
        .unwrap_or_default();
    for (_, p) in sys.processes().iter() {
        let mut cur_path = p.exe().to_path_buf();
        if let Ok(linked) = cur_path.read_link() {
            cur_path = linked;
        }
        if cur_path.to_string_lossy().to_lowercase() != path {
            continue;
        }
        if p.pid().to_string() == std::process::id().to_string() {
            continue;
        }
        if same_uid && p.user_id() != my_uid {
            continue;
        }
        // on mac, p.cmd() get "/Applications/RustDesk.app/Contents/MacOS/RustDesk", "XPC_SERVICE_NAME=com.carriez.RustDesk_server"
        let parg = if p.cmd().len() <= 1 { "" } else { &p.cmd()[1] };
        if arg.is_empty() {
            if !parg.starts_with("--") {
                return true;
            }
        } else if arg == parg {
            return true;
        }
    }
    false
}

// S-C: upstream's rendezvous key exchange, unchanged, moved into its own fn so
// `secure_tcp_impl` can keep exactly ONE fail-closed check that neither the websocket
// skip nor an early return can step around.
async fn nemo_rendezvous_key_exchange(
    conn: &mut Stream,
    key: &str,
    log_on_success: bool,
) -> ResultType<()> {
    let rs_pk = get_rs_pk(key);
    let Some(rs_pk) = rs_pk else {
        bail!("Handshake failed: invalid public key from rendezvous server");
    };
    // S-C: the `?` on this 18s READ_TIMEOUT already fails closed — an Elapsed error
    // propagates to the caller and the connection is dropped. Do NOT "fix" it into a
    // silent continue: that would hand back an unsecured link.
    match timeout(READ_TIMEOUT, conn.next()).await? {
        Some(Ok(bytes)) => {
            if let Ok(msg_in) = RendezvousMessage::parse_from_bytes(&bytes) {
                match msg_in.union {
                    Some(rendezvous_message::Union::KeyExchange(ex)) => {
                        if ex.keys.len() != 1 {
                            bail!("Handshake failed: invalid key exchange message");
                        }
                        let their_pk_b = sign::verify(&ex.keys[0], &rs_pk)
                            .map_err(|_| anyhow!("Signature mismatch in key exchange"))?;
                        let server_eph_pk = get_pk(&their_pk_b)
                            .context("Wrong their public length in key exchange")?;
                        let (asymmetric_value, symmetric_value, key) =
                            create_symmetric_key_msg(server_eph_pk);
                        // H5: prove this machine is a provisioned fleet member, not just
                        // a host that knows the server's public key -- which is not a
                        // secret: it ships in every client config and inside the
                        // host=..,key=.. licence name. Without this, Layer 1 is enforced
                        // at the management API but NOT at the rendezvous transport, so a
                        // keyless host completes the handshake and registers.
                        let mut msg_out = RendezvousMessage::new();
                        match nemo_device_ed25519() {
                            Some((device_pk, device_sk)) => {
                                let peer_id = Config::get_id();
                                let sig = sign::sign(
                                    &nemo_device_auth_payload(
                                        &server_eph_pk,
                                        &asymmetric_value,
                                        &symmetric_value,
                                        &peer_id,
                                    ),
                                    &device_sk,
                                );
                                let auth = NemoClientAuth {
                                    client_box_pk: asymmetric_value,
                                    sealed_key: symmetric_value,
                                    device_pub: Bytes::from(device_pk.as_ref().to_vec()),
                                    peer_id,
                                    sig: Bytes::from(sig),
                                    ..Default::default()
                                };
                                msg_out.set_nemo_sealed_auth(NemoSealedAuth {
                                    sealed: nemo_seal_client_auth(&auth, &rs_pk)?,
                                    ..Default::default()
                                });
                            }
                            None => {
                                // No device key imported. Send the unauthenticated reply
                                // the server has always accepted; hbbs decides whether
                                // that is allowed, using the same require_device_key flag
                                // the management API uses. Keeping the decision on the
                                // server is the point -- a client cannot talk its way in
                                // by choosing the other branch.
                                log::warn!(
                                    "No device key imported: connecting to the rendezvous \
                                     WITHOUT a Layer 1 proof. The server will refuse this \
                                     if require-device-key is on."
                                );
                                msg_out.set_key_exchange(KeyExchange {
                                    keys: vec![asymmetric_value, symmetric_value],
                                    ..Default::default()
                                });
                            }
                        }
                        timeout(CONNECT_TIMEOUT, conn.send(&msg_out)).await??;
                        conn.set_key(key);
                        if log_on_success {
                            log::info!("Connection secured");
                        }
                    }
                    // S-C: upstream silently left the link in the clear here. Name the
                    // discarded variant (`None` = a message with no oneof set) so an
                    // operator can see WHY a connection came up unsecured.
                    other => {
                        log::warn!(
                            "Rendezvous connection left UNSECURED: expected KeyExchange, got {:?}",
                            other
                        );
                    }
                }
            }
        }
        _ => {}
    }
    Ok(())
}

async fn secure_tcp_impl(conn: &mut Stream, key: &str, log_on_success: bool) -> ResultType<()> {
    // Skip additional encryption when using WebSocket connections (wss://)
    // as WebSocket Secure (wss://) already provides transport layer encryption.
    // This doesn't affect the end-to-end encryption between clients,
    // it only avoids redundant encryption between client and server.
    // S-C: this used to be an early `return Ok(())`; it is a plain branch now, so the
    // single enforcement point below cannot be skipped by turning websockets on.
    let skipped_for_ws = use_ws();
    if !skipped_for_ws {
        nemo_rendezvous_key_exchange(conn, key, log_on_success).await?;
    }
    // Fail closed, at ONE point, unconditionally. `nemo_rendezvous_key_exchange` above
    // does NOT bail when the server answers with something other than a KeyExchange --
    // it logs and returns Ok, leaving the link in the clear -- so this is what actually
    // prevents a plaintext rendezvous connection. It used to be gated on
    // `nemo-require-secure-rendezvous` plus a kx-seen ratchet, which meant the shipped
    // default was upstream's silent plaintext fallback.
    //
    // The websocket skip counts as secure only when the endpoint we are configured to
    // dial really is wss://; plain ws:// carries the handshake in the clear. Note
    // check_ws() only yields wss:// for a DOMAIN endpoint whose api-server is https, so
    // an IP-based websocket rendezvous now fails closed. That is correct, and it also
    // closes the plain-ws:// bypass (H42).
    if !conn.is_secured() && !(skipped_for_ws && nemo_rendezvous_ws_is_tls()) {
        bail!("Refusing an unencrypted rendezvous connection: no KeyExchange completed and the endpoint is not wss://. The server needs --key-exchange=require (or offer); `off` is a debugging option only.");
    }
    Ok(())
}

/// Encrypt the RequestRelay control frame on a connection to hbbr.
///
/// Same signed KeyExchange as the rendezvous handshake, but deliberately separate:
/// it does NOT touch the rendezvous kx-seen ratchet (that records something about the
/// *rendezvous* server), and it is hardcoded fail-closed rather than gated on an
/// option. Without it the server licence key and both peer ids crossed the wire in
/// the clear on every relayed session.
///
/// Only the control frame is covered. The caller must call `conn.clear_key()` right
/// after sending it, because everything after belongs to the two peers and is already
/// end-to-end encrypted -- re-encrypting it would cost throughput for nothing, and the
/// relay stops decrypting at exactly the same point.
pub async fn secure_relay_tcp(conn: &mut Stream, key: &str) -> ResultType<()> {
    let Some(rs_pk) = get_rs_pk(key) else {
        bail!("Relay handshake failed: invalid server public key");
    };
    let bytes = match timeout(READ_TIMEOUT, conn.next()).await? {
        Some(Ok(bytes)) => bytes,
        _ => bail!("Relay handshake failed: no key exchange offer from the relay"),
    };
    let msg_in = RendezvousMessage::parse_from_bytes(&bytes)?;
    let Some(rendezvous_message::Union::KeyExchange(ex)) = msg_in.union else {
        bail!("Relay handshake failed: expected a KeyExchange offer");
    };
    if ex.keys.len() != 1 {
        bail!("Relay handshake failed: invalid key exchange message");
    }
    let their_pk_b = sign::verify(&ex.keys[0], &rs_pk)
        .map_err(|_| anyhow!("Relay handshake failed: signature mismatch"))?;
    let (asymmetric_value, symmetric_value, key) = create_symmetric_key_msg(
        get_pk(&their_pk_b).context("Relay handshake failed: wrong public key length")?,
    );
    let mut msg_out = RendezvousMessage::new();
    msg_out.set_key_exchange(KeyExchange {
        keys: vec![asymmetric_value, symmetric_value],
        ..Default::default()
    });
    timeout(CONNECT_TIMEOUT, conn.send(&msg_out)).await??;
    conn.set_key(key);
    Ok(())
}

pub async fn secure_tcp(conn: &mut Stream, key: &str) -> ResultType<()> {
    secure_tcp_impl(conn, key, true).await
}

async fn secure_tcp_silent(conn: &mut Stream, key: &str) -> ResultType<()> {
    secure_tcp_impl(conn, key, false).await
}

#[inline]
fn get_pk(pk: &[u8]) -> Option<[u8; 32]> {
    if pk.len() == 32 {
        let mut tmp = [0u8; 32];
        tmp[..].copy_from_slice(&pk);
        Some(tmp)
    } else {
        None
    }
}

#[inline]
pub fn get_rs_pk(str_base64: &str) -> Option<sign::PublicKey> {
    if let Ok(pk) = crate::decode64(str_base64) {
        get_pk(&pk).map(|x| sign::PublicKey(x))
    } else {
        None
    }
}

pub fn decode_id_pk(signed: &[u8], key: &sign::PublicKey) -> ResultType<(String, [u8; 32])> {
    let res = IdPk::parse_from_bytes(
        &sign::verify(signed, key).map_err(|_| anyhow!("Signature mismatch"))?,
    )?;
    if let Some(pk) = get_pk(&res.pk) {
        Ok((res.id, pk))
    } else {
        bail!("Wrong their public length");
    }
}

/// Seal a fresh session key to the peer. We are the side that generates it, so we
/// are the INITIATOR for SEC-14 purposes (see `hbb_common::tcp::Role`).
///
/// The sealed payload is `key || SESSION_KEY_V1`, one byte longer than it used to
/// be. That byte is what tells the responder to use per-direction nonces, and it
/// rides INSIDE the box on purpose: an on-path attacker cannot strip it to force
/// the old shared nonce space back without holding the peer's secret key.
///
/// `Encrypt::decode` refuses a bare 32-byte key, so no shape exists in which the two
/// directions share a nonce space -- not for an on-path attacker, and not for an
/// un-updated peer either.
pub fn create_symmetric_key_msg(their_pk_b: [u8; 32]) -> (Bytes, Bytes, SessionKey) {
    let their_pk_b = box_::PublicKey(their_pk_b);
    let (our_pk_b, out_sk_b) = box_::gen_keypair();
    let key = secretbox::gen_key();
    let nonce = box_::Nonce([0u8; box_::NONCEBYTES]);
    let mut payload = key.0.to_vec();
    payload.push(hbb_common::tcp::SESSION_KEY_V1);
    let sealed_key = box_::seal(&payload, &nonce, &their_pk_b, &out_sk_b);
    (
        Vec::from(our_pk_b.0).into(),
        sealed_key.into(),
        SessionKey::new(key, Role::Initiator),
    )
}

// B (encrypted direct-IP): the management server pushes a signed `nemo-peer-keys` map
// ("id,pkB64;id,pkB64", pk = the peer's registered Ed25519 identity key) inside the
// signed policy, so it is anchored by the same server key the controller already trusts
// as rs_pk. This lets a controller verify a direct-IP peer's self-signed `SignedId`
// with no rendezvous broker, no TOFU/MITM window, and no connect-time round-trip.
// Returns the peer's Ed25519 public key for the given id, if the server pushed one.
pub fn nemo_peer_ed25519_pk(id: &str) -> Option<sign::PublicKey> {
    if id.is_empty() {
        return None;
    }
    let map = Config::get_option("nemo-peer-keys");
    if map.is_empty() {
        return None;
    }
    for entry in map.split(';') {
        let mut it = entry.splitn(2, ',');
        if it.next().map(|e| e.trim()) != Some(id) {
            continue;
        }
        if let Some(pkb64) = it.next() {
            return get_rs_pk(pkb64.trim());
        }
    }
    None
}

// Select the anchored Ed25519 key to verify a direct peer's `SignedId`, keyed by the id
// the peer *claims* inside it. The claimed id is parsed WITHOUT trusting the signature
// (sodiumoxide `sign::sign` == 64-byte signature || message) purely to pick a candidate
// key; the caller then verifies the signature against it, so a spoofed id cannot succeed
// unless the attacker also holds that id's private key.
pub fn nemo_anchored_key_for_signed_id(signed: &[u8]) -> Option<sign::PublicKey> {
    if signed.len() <= sign::SIGNATUREBYTES {
        return None;
    }
    let claimed = IdPk::parse_from_bytes(&signed[sign::SIGNATUREBYTES..]).ok()?;
    nemo_peer_ed25519_pk(&claimed.id)
}

#[inline]
pub fn using_public_server() -> bool {
    if nemo_exe_custom_server_configured() {
        return false;
    }
    crate::get_custom_rendezvous_server(get_option("custom-rendezvous-server")).is_empty()
}

#[inline]
pub fn nemo_exe_custom_server_configured() -> bool {
    // An imported setup string is an explicit re-provisioning by the operator and
    // outranks the server baked into the exe's file name. Without this, a client
    // installed from a `host=…,key=…,relay=….exe` stays locked to that name for good:
    // `ui_interface::set_option` drops the four server keys and
    // `nemo_preserve_locked_server_options` re-writes them on every `set_options`, so an
    // imported bundle applied only the keys NOT in that list. See
    // `nemo_setup::OPTION_SETUP_OVERRIDES_EXE`.
    if nemo_setup_overrides_exe_name() {
        return false;
    }
    if !config::EXE_RENDEZVOUS_SERVER.read().unwrap().trim().is_empty() {
        return true;
    }
    #[cfg(windows)]
    if let Ok(lic) = crate::platform::get_license_from_exe_name() {
        return !lic.host.trim().is_empty();
    }
    false
}

/// Has a setup string been imported into this machine? Then it, not the exe file name,
/// defines which server this client belongs to.
#[inline]
pub fn nemo_setup_overrides_exe_name() -> bool {
    config::Config::get_option(crate::nemo_setup::OPTION_SETUP_OVERRIDES_EXE) == "Y"
}

#[inline]
pub fn nemo_company_network_only() -> bool {
    get_option("nemo-company-network-only") == "Y"
}

#[inline]
pub fn nemo_public_network_blocked() -> bool {
    // Nemo: this fork is private-network-only. The public RustDesk network is
    // never a valid target, regardless of options; the public rendezvous server
    // list (RENDEZVOUS_SERVERS) is also emptied in hbb_common so there is no
    // fallback to reach.
    true
}

// Nemo S-A: the controller must NOT fall back to a plaintext session when the
// peer's key is absent or mismatched, and the controlled side must REFUSE an
// unencrypted session — instead of the upstream silent downgrade to plaintext.
//
// DEFAULT ON. The party best placed to induce the handshake fault that triggers
// the downgrade is hbbr: create_relay_connection_ clears the control-frame key
// (server.rs) before the peer-to-peer bytes flow, so the relay sits in the byte
// path of every relayed session and runs no Layer 1. One flipped byte in the
// peer's SignedId makes decode_id_pk fail, and the old default handed the relay
// exactly the plaintext session it had corrupted the frame to get.
//
// So an UNSET key has to mean "required", not "ask the policy": a machine that
// has never polled, or whose policy stopped carrying the key (apply_policy
// clears on omit, nemo_management_client.rs), must still fail closed.
//
// Only an explicit "N" disables it. That is the un-brick path — pushable in a
// signed policy, or settable locally in the config file to recover a fleet that
// locked itself out. The relay can reach neither.
pub fn nemo_require_encrypted_session() -> bool {
    Config::get_option("nemo-require-encrypted-session") != "N"
}

// #2: is this source TBFDesk ID on the admin's server-pushed blocklist? The list
// (`nemo-blocked-ids`, comma-separated) arrives inside the signed management
// policy, so a controlled machine can refuse a blocked peer even if that peer
// connects directly with a modified client.
pub fn nemo_id_is_blocked(id: &str) -> bool {
    let id = id.trim();
    if id.is_empty() {
        return false;
    }
    Config::get_option("nemo-blocked-ids")
        .split(',')
        .any(|b| !b.trim().is_empty() && b.trim() == id)
}

lazy_static::lazy_static! {
    // S-B scope b: the ephemeral sealedbox keypair for ONE login attempt. Its public
    // half travels inside the sealed login payload as `reply_pk`; the secret half
    // never leaves this process, so the server's `sealed_access_token` is readable
    // only by the client that actually asked for it — closing "a MITM who replays the
    // exchange still ends up with a valid session". Overwritten on every
    // nemo_seal_login call: one login attempt is in flight at a time.
    static ref NEMO_LOGIN_REPLY_KEYPAIR: std::sync::Mutex<Option<(box_::PublicKey, box_::SecretKey)>> =
        std::sync::Mutex::new(None);
}

// Nemo S-B: seal the login credential to the server's login-encryption key so the
// domain password is confidential regardless of TLS. `key_b64`/`sig_b64` come from
// GET /api/login-key; the key is authenticated against the management signing key
// this client already trusts. Returns base64 of a NaCl sealedbox of
// {username,password,ts}, or "" on any failure (no trust anchor, bad sig, bad key)
// so the caller can decide whether to fall back or refuse.
pub fn nemo_seal_login(_key_b64: &str, signed_key_b64: &str, username: &str, password: &str) -> String {
    use hbb_common::sodiumoxide::crypto::{box_, sealedbox, sign};
    // Authenticate the server's login-encryption key: verify the ATTACHED signature
    // with the management signing key we already trust, recovering the key bytes.
    let mgmt_pk_b64 = Config::get_option("nemo-management-public-key");
    if mgmt_pk_b64.trim().is_empty() || signed_key_b64.trim().is_empty() {
        return String::new(); // no trust anchor / unsigned -> refuse to seal
    }
    let mgmt_pk = match get_rs_pk(mgmt_pk_b64.trim()) {
        Some(pk) => pk,
        None => return String::new(),
    };
    let signed = match decode64(signed_key_b64) {
        Ok(b) => b,
        _ => return String::new(),
    };
    let key_bytes = match sign::verify(&signed, &mgmt_pk) {
        Ok(m) => m,
        Err(_) => return String::new(),
    };
    if key_bytes.len() != box_::PUBLICKEYBYTES {
        return String::new();
    }
    let server_pk = match box_::PublicKey::from_slice(&key_bytes) {
        Some(pk) => pk,
        None => return String::new(),
    };
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // A8: include a random per-request nonce so the server's at-most-once replay guard
    // (sealed_login_guard) actually engages — without it the server's empty-nonce branch
    // accepts, leaving a captured sealed blob replayable within the ts window.
    let nonce = encode64(&hbb_common::sodiumoxide::randombytes::randombytes(16));
    // S-B scope b: mint this attempt's reply keypair and stash the secret half, so
    // nemo_open_login_reply() can open the `sealed_access_token` the server returns.
    // Stashed only here, AFTER every validation above has passed, so a refused seal
    // never clobbers a keypair a previous attempt is still waiting on. A server that
    // does not know this extension simply ignores reply_pk and answers with today's
    // cleartext access_token, so an un-upgraded server keeps working.
    let (reply_pk, reply_sk) = box_::gen_keypair();
    let reply_pk_b64 = encode64(reply_pk.as_ref());
    if let Ok(mut slot) = NEMO_LOGIN_REPLY_KEYPAIR.lock() {
        *slot = Some((reply_pk, reply_sk));
    }
    // Layer 1: the login is a management-plane request, so it carries the device
    // signature exactly like the poll ("nemo-poll") and the address book ("nemo-ab") —
    // INSIDE the sealed payload, bound to the credential it authorises. Empty strings
    // when no device key is imported: the server decides (require_device_key).
    let (device_key_pub, device_key_sig) = nemo_device_sign("nemo-login", &Config::get_id());
    let payload = serde_json::json!({
        "username": username,
        "password": password,
        "ts": ts,
        "nonce": nonce,
        "reply_pk": reply_pk_b64,
        "device_key_pub": device_key_pub,
        "device_key_sig": device_key_sig,
    })
    .to_string();
    encode64(sealedbox::seal(payload.as_bytes(), &server_pk))
}

// P-2 (Android device-key at rest): on a phone every process of the app shares one uid,
// so a console session -- which runs as that same uid -- can read the app's config files
// even at mode 600. To keep the Ed25519 device-key seed from being a `cat`-able secret in
// `TBFDesk2.toml`, Android stores it WRAPPED by a non-exportable AES-256-GCM key held in
// the Android Keystore (alias in KeystoreHelper.kt). The wrapped value lives under the
// SAME option name `nemo-device-key` with a `ks1:` prefix, so every list, log-redaction
// and script-secret filter keyed on that name keeps working unchanged; a value with no
// prefix is legacy plaintext, migrated to wrapped on first load.
//
// Honest scope (do NOT claim "P-2 closed"): the Keystore authorises by CALLING UID, and
// the console shell has the same uid and SELinux domain, so it too could ask keystore2 to
// unwrap. This removes the plaintext at rest and forces an attacker to run Keystore-calling
// code inside the app's context instead of reading a file -- a bar-raise, not a boundary.
// A hard boundary needs the console shell to run under a different uid, out of scope here.
pub const NEMO_DEVICE_KEY_WRAP_PREFIX: &str = "ks1:";

// In-memory cache of the unwrapped key, keyed on the exact stored blob, so the UI render
// path (`nemo_device_key_present`) and every poll do not hit the Keystore per call. Cleared
// on store; repopulated by the next load.
#[cfg(target_os = "android")]
static NEMO_DEVICE_KEY_CACHE: std::sync::Mutex<Option<(String, String)>> =
    std::sync::Mutex::new(None);

// Serialises the WHOLE load/store on Android. Without it, two threads on first launch (the UI
// gate and the management poll) can both migrate the legacy plaintext at once: the Keystore's
// get-or-generate would generate the wrapping key twice under the one alias (the second
// overwrites the first), so the blob written by the losing thread can never be unwrapped and
// the device key is LOST. Held across the read+decide+wrap/unwrap so only one migration runs.
#[cfg(target_os = "android")]
static NEMO_DEVICE_KEY_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Persist the device key. Android wraps it with the Keystore AES key (`ks1:` blob) so no
/// plaintext seed reaches the toml; every other platform keeps the historical plaintext
/// (desktop relies on OS user-account isolation, a different threat model). Empty clears it.
pub fn nemo_device_key_store(plaintext: &str) {
    let plaintext = plaintext.trim();
    #[cfg(target_os = "android")]
    {
        // Serialise with load() so a store never races a concurrent first-launch migration.
        let _lock = NEMO_DEVICE_KEY_LOCK.lock();
        if let Ok(mut c) = NEMO_DEVICE_KEY_CACHE.lock() {
            *c = None;
        }
        if plaintext.is_empty() {
            Config::set_option("nemo-device-key".to_owned(), String::new());
            return;
        }
        if plaintext.starts_with(NEMO_DEVICE_KEY_WRAP_PREFIX) {
            // Already a wrapped blob -- e.g. a settings save that round-trips the value the
            // UI read back. Store verbatim; never re-wrap (that would double-encrypt it).
            Config::set_option("nemo-device-key".to_owned(), plaintext.to_owned());
            return;
        }
        match scrap::android::ffi::nemo_device_key_wrap(plaintext) {
            Some(blob) => {
                Config::set_option(
                    "nemo-device-key".to_owned(),
                    format!("{}{}", NEMO_DEVICE_KEY_WRAP_PREFIX, blob),
                );
            }
            None => {
                // Fail closed: never fall back to writing the plaintext seed. Store nothing;
                // the import's read-back compare then reports the key as refused rather than
                // silently leaking it. (AndroidKeyStore is present on every supported device,
                // so this is the "no secure keystore at all" edge, not a normal path.)
                log::error!(
                    "nemo device key: Keystore wrap failed; refusing to store the key in cleartext"
                );
            }
        }
        return;
    }
    #[cfg(not(target_os = "android"))]
    Config::set_option("nemo-device-key".to_owned(), plaintext.to_owned());
}

/// Read the device key back as the plaintext base64 seed. Android unwraps the `ks1:` blob
/// via the Keystore (and transparently migrates a legacy plaintext value to wrapped on the
/// first read); on unwrap failure it returns empty WITHOUT logging the value and without
/// touching the stored blob. Every other platform returns the stored value unchanged.
pub fn nemo_device_key_load() -> String {
    let raw = Config::get_option("nemo-device-key");
    let raw = raw.trim();
    if raw.is_empty() {
        return String::new();
    }
    #[cfg(target_os = "android")]
    {
        // Serialise the whole read+decide+migrate so only one thread ever migrates (see the
        // lock's comment), then RE-READ under the lock: another thread may have migrated the
        // value while we waited, in which case we must take the unwrap path, not re-migrate.
        let _lock = NEMO_DEVICE_KEY_LOCK.lock();
        let raw = Config::get_option("nemo-device-key");
        let raw = raw.trim();
        if raw.is_empty() {
            return String::new();
        }
        if let Some(blob) = raw.strip_prefix(NEMO_DEVICE_KEY_WRAP_PREFIX) {
            if let Ok(c) = NEMO_DEVICE_KEY_CACHE.lock() {
                if let Some((cached_raw, pt)) = c.as_ref() {
                    if cached_raw == raw {
                        return pt.clone();
                    }
                }
            }
            match scrap::android::ffi::nemo_device_key_unwrap(blob) {
                Some(pt) => {
                    if let Ok(mut c) = NEMO_DEVICE_KEY_CACHE.lock() {
                        *c = Some((raw.to_owned(), pt.clone()));
                    }
                    return pt;
                }
                None => {
                    log::error!("nemo device key: Keystore unwrap failed; treating as absent");
                    return String::new();
                }
            }
        }
        // No prefix: a legacy plaintext key from before this change. Migrate it to a wrapped
        // blob so it stops being cat-able, but keep working even if the Keystore refuses the
        // wrap (return the plaintext we already have rather than brick provisioning).
        match scrap::android::ffi::nemo_device_key_wrap(raw) {
            // Only replace the plaintext once the blob is proven to round-trip back to the
            // exact same key: a wrap that cannot be unwrapped (keystore churn, a wrong key)
            // must never overwrite the only copy of the seed.
            Some(blob)
                if scrap::android::ffi::nemo_device_key_unwrap(&blob).as_deref() == Some(raw) =>
            {
                let stored = format!("{}{}", NEMO_DEVICE_KEY_WRAP_PREFIX, blob);
                Config::set_option("nemo-device-key".to_owned(), stored.clone());
                if let Ok(mut c) = NEMO_DEVICE_KEY_CACHE.lock() {
                    *c = Some((stored, raw.to_owned()));
                }
                log::info!("nemo device key: migrated a legacy plaintext key into the Keystore");
            }
            _ => {
                log::error!(
                    "nemo device key: could not migrate the legacy key into the Keystore \
                     (round-trip check failed); left as plaintext"
                );
            }
        }
        return raw.to_owned();
    }
    #[cfg(not(target_os = "android"))]
    raw.to_owned()
}

// S-DUALKEY: the imported device key (config `nemo-device-key`, base64 of the
// 64-byte Ed25519 secret key laid out seed(32)||public(32)). None when it is
// absent or malformed. Lives here (always compiled) so both the management poll
// and the Sciter UI bridge can reach it regardless of feature gating. On Android the
// stored value is Keystore-wrapped; `nemo_device_key_load` returns the plaintext seed.
pub fn nemo_device_ed25519() -> Option<(
    hbb_common::sodiumoxide::crypto::sign::PublicKey,
    hbb_common::sodiumoxide::crypto::sign::SecretKey,
)> {
    use hbb_common::sodiumoxide::crypto::sign;
    let sk_b64 = nemo_device_key_load();
    let sk_b64 = sk_b64.trim();
    if sk_b64.is_empty() {
        return None;
    }
    let sk_bytes = decode64(sk_b64).ok()?;
    // from_slice requires exactly 64 bytes; the public half is bytes[32..64].
    let sk = sign::SecretKey::from_slice(&sk_bytes)?;
    let pk = sign::PublicKey::from_slice(&sk_bytes[32..64])?;
    Some((pk, sk))
}

// Layer 1: is a usable device key imported? The same test the signing paths apply
// (present AND well-formed), so a malformed key gates exactly like a missing one. The
// provisioning gate in App.render and the Sciter binding of the same name key off this.
pub fn nemo_device_key_present() -> bool {
    nemo_device_ed25519().is_some()
}

// M1-CLAIM: a device key can be present, well-formed, genuinely issued by this server
// -- and STILL be refused, because an unbound key is a one-shot provisioning token and
// the server will not honour it until the operator confirms, in the dashboard, that this
// machine is the one it was issued to. Without this the client passes its provisioning
// gate (it has a key), shows an ID, and then silently fails every connection: the poll
// is a 403 and the rendezvous handshake is dropped. The poll carries the only readable
// explanation, so it records it here for the UI.
//
// Process-global rather than a config option on purpose: it is a live report about the
// last poll, not a setting, and a stale value written to disk would outlive the
// approval it describes.
pub const NEMO_CLAIM_NONE: &str = "";
pub const NEMO_CLAIM_PENDING: &str = "pending";
pub const NEMO_CLAIM_DENIED: &str = "denied";
/// 1.4.28: the server sent a SIGNED notice that this machine was removed from the fleet
/// (nemo_management_client::verify_removed_notice). The gate shows the provisioning card.
pub const NEMO_CLAIM_REMOVED: &str = "removed";
static NEMO_CLAIM_STATUS: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());

pub fn nemo_set_claim_status(status: &str) {
    // A poisoned lock means a panic elsewhere; the UI losing this string is not worth
    // propagating it.
    if let Ok(mut s) = NEMO_CLAIM_STATUS.lock() {
        if *s != status {
            *s = status.to_owned();
        }
    }
}

/// "" (nothing to report), "pending" (waiting for the operator), "denied" or "removed".
pub fn nemo_claim_status() -> String {
    NEMO_CLAIM_STATUS
        .lock()
        .map(|s| s.clone())
        .unwrap_or_default()
}

// Settings: a NON-SECRET fingerprint of the imported device key, so the operator can
// confirm WHICH key this machine holds without the private seed ever crossing to
// script. The public half (bytes 32..64 of the Ed25519 secret) is exactly what the
// server pins/binds -- it matches the value shown in the dashboard's Device keys panel
// and in the server's "device_key_pub" rejection log -- so it is safe to display and
// useful to compare. Empty when no (valid) device key is imported. This is deliberately
// the ONE device-key value the UI may read back; get_option still filters the secret
// seed (see nemo_is_script_secret), so a remote operator watching the screen cannot
// clone the machine's identity from it.
pub fn nemo_device_key_fingerprint() -> String {
    match nemo_device_ed25519() {
        Some((pk, _sk)) => encode64(pk.as_ref()),
        None => String::new(),
    }
}

// R6-14: the "Import device key" dialog used to hand whatever was pasted straight to
// set_option with no check at all. A typo or a copy-paste mistake (wrong field, a
// trailing space eaten by a browser, half the key) still closed the dialog as if it
// had worked, and the machine silently fell straight back to "not yet provisioned" --
// same underlying bug shape as N9/M21, just for a secret instead of a hostname.
//
// This checks more than nemo_device_ed25519() does, on purpose: libsodium's 64-byte
// "expanded" secret key is laid out seed(32)||precomputed-public(32), and
// PublicKey::from_slice on the second half only checks its LENGTH -- it does not
// recompute it, so any 64 well-formed-length bytes "parse". A pasted key generated
// by this server's own `sign::gen_keypair()` always has that second half correctly
// derived from the seed; nothing else plausibly does. Re-deriving the keypair from
// the candidate's seed half with keypair_from_seed and comparing catches exactly the
// pastes worth catching (truncated, garbled, wrong field, a relay/admin key instead
// of a device key) while every genuine device key still passes, since re-deriving a
// genuine key's seed reproduces the exact same 64 bytes it started as.
//
// The candidate is never written to Config, so the dialog can validate before it
// commits rather than after the machine is already locked out.
pub fn nemo_device_key_candidate_valid(candidate: &str) -> bool {
    use hbb_common::sodiumoxide::crypto::sign;
    let candidate = candidate.trim();
    if candidate.is_empty() {
        return false;
    }
    let Ok(sk_bytes) = decode64(candidate) else {
        return false;
    };
    let Some(seed) = sign::Seed::from_slice(&sk_bytes[..sk_bytes.len().min(sign::SEEDBYTES)])
    else {
        return false;
    };
    let (_, derived_sk) = sign::keypair_from_seed(&seed);
    sk_bytes.len() == sign::SECRETKEYBYTES && derived_sk.as_ref() == sk_bytes.as_slice()
}

// S-DUALKEY: sign "{domain}:{id}:{ts}" with the imported device key. The domain
// separates endpoints ("nemo-poll" for the policy poll, "nemo-ab" for the address
// book) so a captured signature for one cannot be replayed against the other.
// Returns (device_key_pub_b64, device_key_sig_b64), or ("","") with no device key.
pub fn nemo_device_sign(domain: &str, id: &str) -> (String, String) {
    use hbb_common::sodiumoxide::crypto::sign;
    let Some((pk, sk)) = nemo_device_ed25519() else {
        return (String::new(), String::new());
    };
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let signed = sign::sign(format!("{}:{}:{}", domain, id, ts).as_bytes(), &sk);
    (encode64(pk.as_ref()), encode64(&signed))
}

// #43: sign a policy report so the server can bind its EXACT bytes to this machine's
// device key: attached Ed25519 over "nemo-policy-report:{id}:{ts}:{sha256hex(report)}".
// A separate signature (rather than extending "nemo-poll") keeps the poll proof exactly
// what older servers verify. Empty when no device key is imported.
pub fn nemo_device_sign_report(id: &str, report: &str) -> String {
    let Some((_, sk)) = nemo_device_ed25519() else {
        return String::new();
    };
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    nemo_sign_policy_report_with(&sk, id, ts, report)
}

/// Pure half of `nemo_device_sign_report` (key and time passed in), for the unit tests.
pub fn nemo_sign_policy_report_with(
    sk: &hbb_common::sodiumoxide::crypto::sign::SecretKey,
    id: &str,
    ts: u64,
    report: &str,
) -> String {
    use hbb_common::sodiumoxide::crypto::{hash::sha256, sign};
    let digest: String = sha256::hash(report.as_bytes())
        .0
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let msg = format!("nemo-policy-report:{id}:{ts}:{digest}");
    encode64(&sign::sign(msg.as_bytes(), sk))
}

// S-B/S-DUALKEY step 3: open a server response sealed to our device key with a NaCl
// sealedbox (Ed25519 -> Curve25519). Returns the plaintext, or None on any failure.
pub fn nemo_unseal_with_device_key(sealed_b64: &str) -> Option<Vec<u8>> {
    let (pk, sk) = nemo_device_ed25519()?;
    nemo_unseal_with_device_keys(sealed_b64, &pk, &sk)
}

// Pure helper (keys passed in) so the crypto is unit-testable without config.
pub fn nemo_unseal_with_device_keys(
    sealed_b64: &str,
    pk: &hbb_common::sodiumoxide::crypto::sign::PublicKey,
    sk: &hbb_common::sodiumoxide::crypto::sign::SecretKey,
) -> Option<Vec<u8>> {
    use hbb_common::sodiumoxide::crypto::{sealedbox, sign};
    let ciphertext = decode64(sealed_b64.trim()).ok()?;
    let curve_pk = sign::to_curve25519_pk(pk).ok()?;
    let curve_sk = sign::to_curve25519_sk(sk).ok()?;
    sealedbox::open(&ciphertext, &curve_pk, &curve_sk).ok()
}

// A6: open a SIGN-then-SEAL blob from the server (used for the sealed address book):
// unseal to our device key, THEN verify the inner Ed25519 signature against the trusted
// management public key. Returns the recovered plaintext only if BOTH succeed, so a
// forged sealed list (sealedbox has no sender auth) is rejected. None on any failure.
pub fn nemo_open_sealed_signed(sealed_b64: &str) -> Option<Vec<u8>> {
    use hbb_common::sodiumoxide::crypto::sign;
    let opened = nemo_unseal_with_device_key(sealed_b64)?;
    let mgmt_pk_b64 = Config::get_option("nemo-management-public-key");
    let pk = get_rs_pk(mgmt_pk_b64.trim())?;
    sign::verify(&opened, &pk).ok()
}

// A1: seal a client->server request secret (the poll's session access_token) to the
// server's MANAGEMENT key so a MITM cannot read it — independent of TLS. Reuses the
// Ed25519 `nemo-management-public-key` the client already trusts/pins (convert to
// Curve25519, then sealedbox), so it needs no extra round-trip and no ephemeral key.
// Returns base64 ciphertext, or None when no mgmt key is configured (caller then sends
// the plaintext field for backward compatibility, protected only by TLS).
pub fn nemo_seal_to_mgmt_key(plaintext: &[u8]) -> Option<String> {
    use hbb_common::sodiumoxide::crypto::{sealedbox, sign};
    let mgmt_pk_b64 = Config::get_option("nemo-management-public-key");
    let pk = get_rs_pk(mgmt_pk_b64.trim())?;
    let curve_pk = sign::to_curve25519_pk(&pk).ok()?;
    Some(encode64(&sealedbox::seal(plaintext, &curve_pk)))
}

// T23: seal a NemoClientAuth to the rendezvous server's long-term key, so device_pub
// and peer_id stop crossing the wire in the clear on every connection. The session key
// INSIDE is still sealed to the per-connection ephemeral, so forward secrecy is
// unchanged; the inner message and its signature payload are untouched.
fn nemo_seal_client_auth(auth: &NemoClientAuth, rs_pk: &sign::PublicKey) -> ResultType<Bytes> {
    use hbb_common::sodiumoxide::crypto::sealedbox;
    let curve_pk = sign::to_curve25519_pk(rs_pk)
        .map_err(|_| anyhow!("server public key does not convert to curve25519"))?;
    Ok(Bytes::from(sealedbox::seal(
        &auth.write_to_bytes()?,
        &curve_pk,
    )))
}

// S-B scope b: wrap a whole client->server request body in a sealed envelope, so no
// readable credential leaves this process even if TLS is stripped. The sealed
// plaintext is the JSON body we would have POSTed today plus a fresh `ts`/`nonce`;
// the envelope is sealed to the management key this client already trusts (see
// nemo_seal_to_mgmt_key). The caller then POSTs exactly {"sealed_request":"<base64>"}.
// None when no mgmt key is configured or the body is not a JSON object — the caller
// then falls back to today's plaintext body (nemo_sealed_request_enabled gates that).
pub fn nemo_seal_envelope(body_json: &str) -> Option<String> {
    let payload = nemo_envelope_payload(body_json)?;
    nemo_seal_to_mgmt_key(payload.as_bytes())
}

// Pure half of nemo_seal_envelope (no config, no crypto) so the envelope shape stays
// unit-testable. The inserts deliberately OVERWRITE any caller-supplied ts/nonce: a
// stale or caller-chosen value must never reach the server's 300s replay window or
// its at-most-once nonce guard.
fn nemo_envelope_payload(body_json: &str) -> Option<String> {
    let value: Value = serde_json::from_str(body_json).ok()?;
    let Value::Object(mut map) = value else {
        return None;
    };
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    map.insert("ts".to_owned(), Value::from(ts));
    map.insert(
        "nonce".to_owned(),
        Value::from(encode64(
            &hbb_common::sodiumoxide::randombytes::randombytes(16),
        )),
    );
    Some(Value::Object(map).to_string())
}

// S-B scope b kill switch: "v1" => send sealed request envelopes (management poll and
// /api/ab/get). Anything else — including the default "" — keeps today's plaintext
// bodies, so neither a fleet that has not been flipped nor a server that cannot open
// envelopes changes behaviour.
pub fn nemo_sealed_request_enabled() -> bool {
    Config::get_option("nemo-sealed-request") == "v1"
}

// The kx-seen ratchet that used to guard the enforcement below is gone with it.
// It existed because enforcement was a managed policy flag, so a mistaken push could
// brick every client's rendezvous against a server that answers no KeyExchange; the
// ratchet made the flag only ever harden a path already observed to work. Enforcement
// is now unconditional and the flag no longer controls it, so there is nothing left to
// ratchet -- a server that cannot complete the handshake is a broken server, and
// `--key-exchange=require` is its default.

/// NOTE: despite the name, this no longer decides whether the rendezvous is secured --
/// every frame on that plane is encrypted unconditionally. Its ONLY remaining effect is
/// to skip the unkeyed UDP punch (`rendezvous_mediator.rs`), which sends PunchHoleSent
/// to the peer as a plain datagram. Kept pending the review of whether UDP punching is
/// wanted on this topology; renaming it would churn the managed-policy key and the
/// admin UI for no behaviour change.
pub fn nemo_require_secure_rendezvous() -> bool {
    Config::get_option("nemo-require-secure-rendezvous") == "Y"
}

// S-C helper: is the rendezvous endpoint we are configured to dial really wss://?
// Asking hbb_common the same question the ws client asks keeps the answer identical to
// the URL actually dialled, and keeps secure_tcp_impl's signature (shared by five call
// sites) untouched. NOTE check_ws() only yields wss:// for a DOMAIN endpoint whose
// api-server is https; a bare IP always gets plain ws://, so under
// `nemo-require-secure-rendezvous=Y` an IP-based websocket rendezvous fails closed —
// which is correct, a ws:// handshake is in the clear.
pub fn nemo_rendezvous_ws_is_tls() -> bool {
    hbb_common::websocket::check_ws(&Config::get_rendezvous_server()).starts_with("wss://")
}

// S-B scope b: open the login reply the server sealed to the ephemeral `reply_pk` this
// process sent in its sealed login payload. The secret half never left
// NEMO_LOGIN_REPLY_KEYPAIR, so an attacker holding the full transcript still cannot
// read the session token. "" on any failure (no login in flight, bad base64, wrong
// key) — the caller must treat that as a failed login, never as an empty token.
pub fn nemo_open_login_reply(sealed_b64: &str) -> String {
    use hbb_common::sodiumoxide::crypto::sealedbox;
    // Never panic on the login path, not even on a poisoned lock.
    let guard = match NEMO_LOGIN_REPLY_KEYPAIR.lock() {
        Ok(g) => g,
        Err(_) => return String::new(),
    };
    let Some((pk, sk)) = guard.as_ref() else {
        return String::new(); // no login attempt in flight
    };
    let Ok(ciphertext) = decode64(sealed_b64.trim()) else {
        return String::new();
    };
    match sealedbox::open(&ciphertext, pk, sk) {
        Ok(plain) => String::from_utf8(plain).unwrap_or_default(),
        Err(_) => String::new(),
    }
}

// Auto-update / Layer 1: the management server base URL as the poll dials it — trimmed,
// no trailing '/', "" when this client is unmanaged. Endpoints append "/nemo/api/...".
pub fn nemo_management_server_url() -> String {
    Config::get_option("nemo-management-server")
        .trim()
        .trim_end_matches('/')
        .to_owned()
}

// Auto-update: the ASCII origin ("scheme://host[:port]", default port elided) of an
// http(s)-style URL, or None for anything without a tuple origin (unparsable, file:,
// data:, ...). Comparing PARSED origins — never string prefixes — is what makes "url is
// on the management server" hold: "https://mgmt:21120@evil.example/x" starts with
// "https://mgmt:21120" yet fetches from evil.example.
fn nemo_url_origin(url: &str) -> Option<String> {
    let origin = url::Url::parse(url.trim()).ok()?.origin();
    if !origin.is_tuple() {
        return None;
    }
    Some(origin.ascii_serialization())
}

/// The server's hosted-installer route.
pub const NEMO_HOSTED_UPDATE_PREFIX: &str = "/nemo/api/update/file/";

/// `/nemo/api/update/file/<name>` if `url` points at an installer the management server
/// hosts itself (any host, no query or fragment, a plain file name), else None.
pub fn nemo_hosted_update_path(url: &str) -> Option<String> {
    let u = url::Url::parse(url.trim()).ok()?;
    if !matches!(u.scheme(), "http" | "https") || u.query().is_some() || u.fragment().is_some() {
        return None;
    }
    let name = u.path().strip_prefix(NEMO_HOSTED_UPDATE_PREFIX)?;
    let plain = !name.is_empty()
        && !name.starts_with('.')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_');
    plain.then(|| format!("{NEMO_HOSTED_UPDATE_PREFIX}{name}"))
}

// Auto-update: a verified update offer from the management server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NemoUpdateManifest {
    pub version: String,
    pub url: String,
    pub sha256: String,
}

// Auto-update: parse and verify a manifest {version,url,sha256,sig}. `sig` is base64 of
// sign::sign_detached over the exact bytes "version|url|sha256" by the management
// Ed25519 key (`mgmt_pk_b64`: the pinned `nemo-management-public-key`). Accepted only if
// ALL hold: every field is a non-empty string; the signature verifies over the raw field
// values (no trimming or case-folding before the check — the server signs what it
// stores); `sha256` is exactly 64 hex digits and `version` contains no '|', so the signed
// string splits back into exactly one (version,url,sha256) — otherwise a signed manifest
// could be re-split into a different url with the same concatenation; and `url` is on
// `server_origin` (parsed origins equal: scheme, host AND port). None on ANY failure.
// Pure (no config) so the contract the server codes against is unit-testable.
pub fn nemo_verify_update_manifest(
    json: &str,
    mgmt_pk_b64: &str,
    server_origin: &str,
) -> Option<NemoUpdateManifest> {
    fn field<'a>(v: &'a Value, k: &str) -> Option<&'a str> {
        v.get(k)?.as_str().filter(|s| !s.is_empty())
    }
    let v: Value = serde_json::from_str(json).ok()?;
    let version = field(&v, "version")?;
    let url = field(&v, "url")?;
    let sha256 = field(&v, "sha256")?;
    let sig_b64 = field(&v, "sig")?;
    let mgmt_pk = get_rs_pk(mgmt_pk_b64.trim())?;
    let sig = sign::Signature::from_bytes(&decode64(sig_b64.trim()).ok()?).ok()?;
    let signed = format!("{}|{}|{}", version, url, sha256);
    if !sign::verify_detached(&sig, signed.as_bytes(), &mgmt_pk) {
        return None;
    }
    // Canonical split of the signed string (see above).
    if version.contains('|') {
        return None;
    }
    if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    // Same origin as the management server, by parsed origin (never a prefix test) --
    // unless it is the server's own hosted installer, which the caller fetches from its
    // own management server whatever host the url names (nemo_hosted_update_path).
    if nemo_hosted_update_path(url).is_none() && nemo_url_origin(url)? != nemo_url_origin(server_origin)? {
        return None;
    }
    Some(NemoUpdateManifest {
        version: version.to_owned(),
        url: url.to_owned(),
        sha256: sha256.to_ascii_lowercase(),
    })
}

pub struct ThrottledInterval {
    interval: Interval,
    next_tick: Instant,
    min_interval: Duration,
}

impl ThrottledInterval {
    pub fn new(i: Interval) -> ThrottledInterval {
        let period = i.period();
        ThrottledInterval {
            interval: i,
            next_tick: Instant::now(),
            min_interval: Duration::from_secs_f64(period.as_secs_f64() * 0.9),
        }
    }

    pub async fn tick(&mut self) -> Instant {
        let instant = poll_fn(|cx| self.poll_tick(cx));
        instant.await
    }

    pub fn poll_tick(&mut self, cx: &mut std::task::Context<'_>) -> Poll<Instant> {
        match self.interval.poll_tick(cx) {
            Poll::Ready(instant) => {
                let now = Instant::now();
                if self.next_tick <= now {
                    self.next_tick = now + self.min_interval;
                    Poll::Ready(instant)
                } else {
                    // This call is required since tokio 1.27
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

pub type RustDeskInterval = ThrottledInterval;

#[inline]
pub fn rustdesk_interval(i: Interval) -> ThrottledInterval {
    ThrottledInterval::new(i)
}

pub fn load_custom_client() {
    // The rendezvous transport defaults to TCP, so no client->server message goes out
    // unencrypted. UDP registration has no key exchange and no device-key proof, and hbbs
    // now refuses it by default.
    //
    // Seeded into DEFAULT_SETTINGS rather than flipping is_udp_disabled()'s comparator:
    // seven UI sites read the RAW option string and compare == "Y", so a comparator-only
    // change would leave every checkbox and toggle lying about the effective transport.
    // DEFAULT_SETTINGS is consulted last, so custom.txt, a managed policy and an explicit
    // user choice all still win.
    //
    // This does NOT disable UDP hole punching -- that is enable-udp-punch, a separate
    // switch on a separate path.
    config::DEFAULT_SETTINGS
        .write()
        .unwrap()
        .insert(keys::OPTION_DISABLE_UDP.to_owned(), "Y".to_owned());
    #[cfg(debug_assertions)]
    if let Ok(data) = std::fs::read_to_string("./custom.txt") {
        read_custom_client(data.trim());
        return;
    }
    let Some(path) = std::env::current_exe().map_or(None, |x| x.parent().map(|x| x.to_path_buf()))
    else {
        return;
    };
    #[cfg(target_os = "macos")]
    let path = path.join("../Resources");
    let path = path.join("custom.txt");
    if path.is_file() {
        let Ok(data) = std::fs::read_to_string(&path) else {
            log::error!("Failed to read custom client config");
            return;
        };
        read_custom_client(&data.trim());
    }
}

fn read_custom_client_advanced_settings(
    settings: serde_json::Value,
    map_display_settings: &HashMap<String, &&str>,
    map_local_settings: &HashMap<String, &&str>,
    map_settings: &HashMap<String, &&str>,
    map_buildin_settings: &HashMap<String, &&str>,
    is_override: bool,
) {
    let mut display_settings = if is_override {
        config::OVERWRITE_DISPLAY_SETTINGS.write().unwrap()
    } else {
        config::DEFAULT_DISPLAY_SETTINGS.write().unwrap()
    };
    let mut local_settings = if is_override {
        config::OVERWRITE_LOCAL_SETTINGS.write().unwrap()
    } else {
        config::DEFAULT_LOCAL_SETTINGS.write().unwrap()
    };
    let mut server_settings = if is_override {
        config::OVERWRITE_SETTINGS.write().unwrap()
    } else {
        config::DEFAULT_SETTINGS.write().unwrap()
    };
    let mut buildin_settings = config::BUILTIN_SETTINGS.write().unwrap();

    if let Some(settings) = settings.as_object() {
        for (k, v) in settings {
            let Some(v) = v.as_str() else {
                continue;
            };
            if let Some(k2) = map_display_settings.get(k) {
                display_settings.insert(k2.to_string(), v.to_owned());
            } else if let Some(k2) = map_local_settings.get(k) {
                local_settings.insert(k2.to_string(), v.to_owned());
            } else if let Some(k2) = map_settings.get(k) {
                server_settings.insert(k2.to_string(), v.to_owned());
            } else if let Some(k2) = map_buildin_settings.get(k) {
                buildin_settings.insert(k2.to_string(), v.to_owned());
            } else {
                let k2 = k.replace("_", "-");
                let k = k2.replace("-", "_");
                // display
                display_settings.insert(k.clone(), v.to_owned());
                display_settings.insert(k2.clone(), v.to_owned());
                // local
                local_settings.insert(k.clone(), v.to_owned());
                local_settings.insert(k2.clone(), v.to_owned());
                // server
                server_settings.insert(k.clone(), v.to_owned());
                server_settings.insert(k2.clone(), v.to_owned());
                // buildin
                buildin_settings.insert(k.clone(), v.to_owned());
                buildin_settings.insert(k2.clone(), v.to_owned());
            }
        }
    }
}

#[inline]
#[cfg(target_os = "macos")]
pub fn get_dst_align_rgba() -> usize {
    // https://developer.apple.com/forums/thread/712709
    // Memory alignment should be multiple of 64.
    if crate::ui_interface::use_texture_render() {
        64
    } else {
        1
    }
}

#[inline]
#[cfg(not(target_os = "macos"))]
pub fn get_dst_align_rgba() -> usize {
    1
}

pub fn read_custom_client(config: &str) {
    let Ok(data) = decode64(config) else {
        log::error!("Failed to decode custom client config");
        return;
    };
    const KEY: &str = "5Qbwsde3unUcJBtrx9ZkvUmwFNoExHzpryHuPUdqlWM=";
    let Some(pk) = get_rs_pk(KEY) else {
        log::error!("Failed to parse public key of custom client");
        return;
    };
    let Ok(data) = sign::verify(&data, &pk) else {
        log::error!("Failed to dec custom client config");
        return;
    };
    let Ok(mut data) =
        serde_json::from_slice::<std::collections::HashMap<String, serde_json::Value>>(&data)
    else {
        log::error!("Failed to parse custom client config");
        return;
    };

    if let Some(app_name) = data.remove("app-name") {
        if let Some(app_name) = app_name.as_str() {
            *config::APP_NAME.write().unwrap() = app_name.to_owned();
        }
    }

    let mut map_display_settings = HashMap::new();
    for s in keys::KEYS_DISPLAY_SETTINGS {
        map_display_settings.insert(s.replace("_", "-"), s);
    }
    let mut map_local_settings = HashMap::new();
    for s in keys::KEYS_LOCAL_SETTINGS {
        map_local_settings.insert(s.replace("_", "-"), s);
    }
    let mut map_settings = HashMap::new();
    for s in keys::KEYS_SETTINGS {
        map_settings.insert(s.replace("_", "-"), s);
    }
    let mut buildin_settings = HashMap::new();
    for s in keys::KEYS_BUILDIN_SETTINGS {
        buildin_settings.insert(s.replace("_", "-"), s);
    }
    if let Some(default_settings) = data.remove("default-settings") {
        read_custom_client_advanced_settings(
            default_settings,
            &map_display_settings,
            &map_local_settings,
            &map_settings,
            &buildin_settings,
            false,
        );
    }
    if let Some(overwrite_settings) = data.remove("override-settings") {
        read_custom_client_advanced_settings(
            overwrite_settings,
            &map_display_settings,
            &map_local_settings,
            &map_settings,
            &buildin_settings,
            true,
        );
    }
    for (k, v) in data {
        if let Some(v) = v.as_str() {
            config::HARD_SETTINGS
                .write()
                .unwrap()
                .insert(k, v.to_owned());
        };
    }
}

#[inline]
pub fn is_empty_uni_link(arg: &str) -> bool {
    let prefix = crate::get_uri_prefix();
    if !arg.starts_with(&prefix) {
        return false;
    }
    arg[prefix.len()..].chars().all(|c| c == '/')
}

pub fn get_hwid() -> Bytes {
    use hbb_common::sha2::{Digest, Sha256};

    let uuid = hbb_common::get_uuid();
    let mut hasher = Sha256::new();
    hasher.update(&uuid);
    Bytes::from(hasher.finalize().to_vec())
}

#[inline]
pub fn get_builtin_option(key: &str) -> String {
    config::BUILTIN_SETTINGS
        .read()
        .unwrap()
        .get(key)
        .cloned()
        .unwrap_or_default()
}

/// RENAMING-PLAN Layer 5. This asks "did an embedded custom-client blob override the app
/// name?" -- the only writer of `APP_NAME` besides the default is `read_custom_client()`.
/// It was spelled `!= "RustDesk"` because that WAS the default; after Layer 1 that literal
/// would make it unconditionally true, which silently turns on the "powered by" link and
/// replaces five option defaults in `index.tis` (language, approve mode, whitelist, two
/// Y/N pairs). Comparing against the compiled-in default keeps the original meaning and
/// stays correct through any future rename.
#[inline]
pub fn is_custom_client() -> bool {
    get_app_name() != hbb_common::config::DEFAULT_APP_NAME
}

pub fn verify_login(_raw: &str, _id: &str) -> bool {
    true
    /*
    if is_custom_client() {
        return true;
    }
    #[cfg(debug_assertions)]
    return true;
    let Ok(pk) = crate::decode64("IycjQd4TmWvjjLnYd796Rd+XkK+KG+7GU1Ia7u4+vSw=") else {
        return false;
    };
    let Some(key) = get_pk(&pk).map(|x| sign::PublicKey(x)) else {
        return false;
    };
    let Ok(v) = crate::decode64(raw) else {
        return false;
    };
    let raw = sign::verify(&v, &key).unwrap_or_default();
    let v_str = std::str::from_utf8(&raw)
        .unwrap_or_default()
        .split(":")
        .next()
        .unwrap_or_default();
    v_str == id
    */
}

#[inline]
pub fn is_udp_disabled() -> bool {
    Config::get_option(keys::OPTION_DISABLE_UDP) == "Y"
}

// this crate https://github.com/yoshd/stun-client supports nat type
async fn stun_ipv6_test(stun_server: &str) -> ResultType<(SocketAddr, String)> {
    use std::net::ToSocketAddrs;
    use stunclient::StunClient;
    let local_addr = SocketAddr::from(([0u16; 8], 0)); // [::]:0
    let socket = UdpSocket::bind(&local_addr).await?;
    let Some(stun_addr) = stun_server
        .to_socket_addrs()?
        .filter(|x| x.is_ipv6())
        .next()
    else {
        bail!(
            "Failed to resolve STUN ipv6 server address: {}",
            stun_server
        );
    };
    let client = StunClient::new(stun_addr);
    let addr = client.query_external_address_async(&socket).await?;
    Ok(if addr.ip().is_ipv6() {
        (addr, stun_server.to_owned())
    } else {
        bail!("STUN server returned non-IPv6 address: {}", addr)
    })
}

async fn stun_ipv4_test(stun_server: &str) -> ResultType<(SocketAddr, String)> {
    use std::net::ToSocketAddrs;
    use stunclient::StunClient;
    let local_addr = SocketAddr::from(([0u8; 4], 0));
    let socket = UdpSocket::bind(&local_addr).await?;
    let Some(stun_addr) = stun_server
        .to_socket_addrs()?
        .filter(|x| x.is_ipv4())
        .next()
    else {
        bail!(
            "Failed to resolve STUN ipv4 server address: {}",
            stun_server
        );
    };
    let client = StunClient::new(stun_addr);
    let addr = client.query_external_address_async(&socket).await?;
    Ok(if addr.ip().is_ipv4() {
        (addr, stun_server.to_owned())
    } else {
        bail!("STUN server returned non-IPv6 address: {}", addr)
    })
}

static STUNS_V4: [&str; 3] = [
    "stun.l.google.com:19302",
    "stun.cloudflare.com:3478",
    "stun.nextcloud.com:3478",
];

static STUNS_V6: [&str; 3] = [
    "stun.l.google.com:19302",
    "stun.cloudflare.com:3478",
    "stun.nextcloud.com:3478",
];

pub async fn test_nat_ipv4() -> ResultType<(SocketAddr, String)> {
    // TBFDesk: public STUN servers are never contacted (see test_ipv6).
    if crate::nemo_public_network_blocked() {
        bail!("public STUN disabled in TBF company network mode");
    }
    use hbb_common::futures::future::{select_ok, FutureExt};
    let tests = STUNS_V4
        .iter()
        .map(|&stun| stun_ipv4_test(stun).boxed())
        .collect::<Vec<_>>();

    match select_ok(tests).await {
        Ok(res) => {
            return Ok(res.0);
        }
        Err(e) => {
            bail!(
                "Failed to get public IPv4 address via public STUN servers: {}",
                e
            );
        }
    };
}

async fn test_bind_ipv6() -> ResultType<SocketAddr> {
    let local_addr = SocketAddr::from(([0u16; 8], 0)); // [::]:0
    let socket = UdpSocket::bind(local_addr).await?;
    let addr = STUNS_V6[0]
        .to_socket_addrs()?
        .filter(|x| x.is_ipv6())
        .next()
        .ok_or_else(|| {
            anyhow!(
                "Failed to resolve STUN ipv6 server address: {}",
                STUNS_V6[0]
            )
        })?;
    socket.connect(addr).await?;
    Ok(socket.local_addr()?)
}

pub async fn test_ipv6() -> Option<tokio::task::JoinHandle<()>> {
    // TBFDesk: no public hosts, ever. Upstream asks public STUN servers (Google,
    // Cloudflare, Nextcloud) for this machine's public IPv6 address -- at start, on every
    // connect and on every punch request. A company-network client has no business
    // contacting them; IPv6 hole punching through a public STUN result is simply off.
    if crate::nemo_public_network_blocked() {
        return None;
    }
    if PUBLIC_IPV6_ADDR
        .lock()
        .unwrap()
        .1
        .map(|x| x.elapsed().as_secs() < 60)
        .unwrap_or(false)
    {
        return None;
    }
    PUBLIC_IPV6_ADDR.lock().unwrap().1 = Some(Instant::now());

    match test_bind_ipv6().await {
        Ok(mut addr) => {
            if let std::net::IpAddr::V6(ip) = addr.ip() {
                if !ip.is_loopback()
                    && !ip.is_unspecified()
                    && !ip.is_multicast()
                    && (ip.segments()[0] & 0xe000) == 0x2000
                {
                    addr.set_port(0);
                    PUBLIC_IPV6_ADDR.lock().unwrap().0 = Some(addr);
                    log::debug!("Found public IPv6 address locally: {}", addr);
                }
            }
        }
        Err(e) => {
            log::warn!("Failed to bind IPv6 socket: {}", e);
        }
    }
    // Interestingly, on my macOS, sometimes my ipv6 works, sometimes not (test with ping6 or https://test-ipv6.com/).
    // I checked ifconfig, could not see any difference. Both secure ipv6 and temporary ipv6 are there.
    // So we can not rely on the local ipv6 address queries with if_addrs.
    // above test_bind_ipv6 is safer, because it can fail in this case.
    /*
    std::thread::spawn(|| {
        if let Ok(ifaces) = if_addrs::get_if_addrs() {
            for iface in ifaces {
                if let if_addrs::IfAddr::V6(v6) = iface.addr {
                    let ip = v6.ip;
                    if !ip.is_loopback()
                        && !ip.is_unspecified()
                        && !ip.is_multicast()
                        && !ip.is_unique_local()
                        && !ip.is_unicast_link_local()
                        && (ip.segments()[0] & 0xe000) == 0x2000
                    {
                        // only use the first one, on mac, the first one is the stable
                        // one, the last one is the temporary one. The middle ones are deperecated.
                        *PUBLIC_IPV6_ADDR.lock().unwrap() =
                            Some((SocketAddr::from((ip, 0)), Instant::now()));
                        log::debug!("Found public IPv6 address locally: {}", ip);
                        break;
                    }
                }
            }
        }
    });
    */

    Some(tokio::spawn(async {
        use hbb_common::futures::future::{select_ok, FutureExt};
        let tests = STUNS_V6
            .iter()
            .map(|&stun| stun_ipv6_test(stun).boxed())
            .collect::<Vec<_>>();

        match select_ok(tests).await {
            Ok(res) => {
                let mut addr = res.0 .0;
                addr.set_port(0); // Set port to 0 to avoid conflicts
                PUBLIC_IPV6_ADDR.lock().unwrap().0 = Some(addr);
                log::debug!(
                    "Found public IPv6 address via STUN server {}: {}",
                    res.0 .1,
                    addr
                );
            }
            Err(e) => {
                log::error!("Failed to get public IPv6 address: {}", e);
            }
        };
    }))
}

pub async fn punch_udp(
    socket: Arc<UdpSocket>,
    listen: bool,
) -> ResultType<Option<bytes::BytesMut>> {
    let mut retry_interval = Duration::from_millis(20);
    const MAX_INTERVAL: Duration = Duration::from_millis(200);
    const MAX_TIME: Duration = Duration::from_secs(20);
    let mut packets_sent = 0;
    socket.send(&[]).await.ok();
    packets_sent += 1;
    let mut last_send_time = Instant::now();
    let tm = Instant::now();
    let mut data = [0u8; 1500];

    loop {
        tokio::select! {
            _ = hbb_common::sleep(retry_interval.as_secs_f32()) => {
                if tm.elapsed() > MAX_TIME {
                    bail!("UDP punch is timed out, stop sending packets after {:?} packets", packets_sent);
                }
                let elapsed = last_send_time.elapsed();

                if elapsed >= retry_interval {
                    socket.send(&[]).await.ok();
                    packets_sent += 1;

                    // Exponentially increase interval to reduce network pressure
                    retry_interval = std::cmp::min(
                        Duration::from_millis((retry_interval.as_millis() as f64 * 1.5) as u64),
                        MAX_INTERVAL
                    );
                    last_send_time = Instant::now();
                }
            }
            res = socket.recv(&mut data) => match res {
                Err(e) => bail!("UDP punch failed, {packets_sent} packets sent: {e}"),
                Ok(n) => {
                    // log::debug!("UDP punch succeeded after sending {} packets after {:?}", packets_sent, tm.elapsed());
                    if listen {
                        if n == 0 {
                            continue;
                        }
                        return Ok(Some(bytes::BytesMut::from(&data[..n])));
                    }
                    return Ok(None);
                }
            }
        }
    }
}

fn test_ipv6_sync() {
    #[tokio::main(flavor = "current_thread")]
    async fn func() {
        if let Some(job) = test_ipv6().await {
            job.await.ok();
        }
    }
    std::thread::spawn(func);
}

pub async fn get_ipv6_socket() -> Option<(Arc<UdpSocket>, bytes::Bytes)> {
    let Some(addr) = PUBLIC_IPV6_ADDR.lock().unwrap().0 else {
        return None;
    };

    match UdpSocket::bind(addr).await {
        Err(err) => {
            log::warn!("Failed to create UDP socket for IPv6: {err}");
        }
        Ok(socket) => {
            if let Ok(local_addr_v6) = socket.local_addr() {
                return Some((
                    Arc::new(socket),
                    hbb_common::AddrMangle::encode(local_addr_v6).into(),
                ));
            }
        }
    }
    None
}

// The color is the same to `str2color()` in flutter.
pub fn str2color(s: &str, alpha: u8) -> u32 {
    let bytes = s.as_bytes();
    // dart code `160 << 16 + 114 << 8 + 91` results `0`.
    let mut hash: u32 = 0;
    for &byte in bytes {
        let code = byte as u32;
        hash = code.wrapping_add((hash << 5).wrapping_sub(hash));
    }

    hash = hash % 16777216;
    let rgb = hash & 0xFF7FFF;

    (alpha as u32) << 24 | rgb
}

/// Check control permission state from a u64 bitmap.
/// Each permission uses 2 bits: 0 = not set, 1 = disable, 2 = enable, 3 = invalid (treated as not set)
/// Returns: Some(true) = enabled, Some(false) = disabled, None = not set or invalid
pub fn get_control_permission(
    permissions: u64,
    permission: hbb_common::rendezvous_proto::control_permissions::Permission,
) -> Option<bool> {
    use hbb_common::protobuf::Enum;
    let index = permission.value();
    if index >= 0 && index < 32 {
        let shift = index * 2;
        let value = (permissions >> shift) & 0b11;
        match value {
            1 => Some(false), // disable
            2 => Some(true),  // enable
            _ => None,        // 0 = not set, 3 = invalid
        }
    } else {
        None
    }
}

/// Tests that mutate the process-global `Config` must hold this.
///
/// `cargo test` runs the whole suite in ONE process, in parallel, and `Config` is a
/// process global backed by the user's config file — so two tests writing the same
/// option key race. That is not hypothetical: the sealed-envelope round trip here and
/// the setup-import test in `nemo_setup` both write `nemo-management-public-key`, and
/// the first one to finish restored it under the other's feet.
#[cfg(test)]
pub(crate) static CONFIG_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Take `CONFIG_TEST_LOCK`, ignoring poisoning: a panic in one config test must not turn
/// every other config test into a second, confusing failure.
#[cfg(test)]
pub(crate) fn lock_config_for_test() -> std::sync::MutexGuard<'static, ()> {
    CONFIG_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hbb_common::tokio::{
        self,
        time::{interval, interval_at, sleep, Duration, Instant, Interval},
    };
    use std::collections::HashSet;

    #[test]
    fn device_key_candidate_valid_matches_the_generation_algorithm() {
        use hbb_common::sodiumoxide::crypto::sign;
        let (_, sk) = sign::gen_keypair();
        let real = encode64(sk.as_ref());
        assert!(nemo_device_key_candidate_valid(&real), "a genuine generated key must validate");
        // Whitespace a paste commonly picks up must not fail it.
        assert!(nemo_device_key_candidate_valid(&format!("  {real}\n")));

        assert!(!nemo_device_key_candidate_valid(""), "empty");
        assert!(!nemo_device_key_candidate_valid("   "), "whitespace only");
        assert!(!nemo_device_key_candidate_valid("not base64 at all!!"), "not base64");
        assert!(!nemo_device_key_candidate_valid(&real[..real.len() - 8]), "truncated");
        assert!(!nemo_device_key_candidate_valid(&(real.clone() + "AAAA")), "padded longer");
        // A well-formed but foreign 64-byte blob (e.g. someone pasted a relay key or
        // random base64 of the right length) must still fail: it has to parse as an
        // actual Ed25519 secret key, not just be the right number of bytes.
        assert!(!nemo_device_key_candidate_valid(&base64::encode([7u8; 64])));
        // The device key's public HALF specifically, not the whole secret key --
        // easy to paste by mistake if a public key was generated alongside it.
        assert!(!nemo_device_key_candidate_valid(&base64::encode(sk.public_key().as_ref())));
    }

    // A4: fingerprint parsing accepts colon/upper/lower and rejects wrong lengths.
    #[test]
    fn parse_fingerprint_hex_forms() {
        let colon = "7F:58:FD:D6:0F:75:A6:05:22:42:FA:66:87:18:13:88:93:60:04:0D:0B:07:F5:87:6F:72:9B:B2:CD:9E:9F:F4";
        let plain = "7f58fdd60f75a605224 2fa668718138893 60040d0b07f5876f729bb2cd9e9ff4"; // spaces + case
        let a = parse_fingerprint_hex(colon).expect("colon form");
        let b = parse_fingerprint_hex(plain).expect("plain form");
        assert_eq!(a, b);
        assert_eq!(a[0], 0x7f);
        assert_eq!(a[31], 0xf4);
        // Wrong length -> None (never a partial/padded pin).
        assert!(parse_fingerprint_hex("aa:bb:cc").is_none());
        assert!(parse_fingerprint_hex("").is_none());
    }

    #[test]
    fn url_host_extraction() {
        assert_eq!(url_host("https://192.168.0.176:21120/nemo/api/client/policy").as_deref(), Some("192.168.0.176"));
        assert_eq!(url_host("https://TBFDesk.example.com/api/ab/get").as_deref(), Some("tbfdesk.example.com"));
        assert_eq!(url_host("not a url"), None);
    }

    // Upstream security port (bdb38c473): peer-id validation for injection prevention.
    #[test]
    fn untrusted_peer_id_validation() {
        let cases = [
            ("123456789", true),
            ("m\u{00FC}nchen-pc", true),
            ("192.168.1.10:21118", true),
            ("9123456234@public", true),
            (r#"1" & oWS.Run("cmd.exe /k whoami /priv",1,False) & ""#, false),
            ("", false),
            ("peer id", false),
            ("peer\nid", false),
            ("peer/id", false),
            ("peer?id", false),
        ];
        for (id, expected) in cases {
            assert_eq!(is_valid_untrusted_peer_id(id), expected, "{id:?}");
        }
    }

    #[inline]
    fn get_timestamp_secs() -> u128 {
        (std::time::SystemTime::UNIX_EPOCH
            .elapsed()
            .unwrap()
            .as_millis()
            + 500)
            / 1000
    }

    fn interval_maker() -> Interval {
        interval(Duration::from_secs(1))
    }

    fn interval_at_maker() -> Interval {
        interval_at(
            Instant::now() + Duration::from_secs(1),
            Duration::from_secs(1),
        )
    }

    // ThrottledInterval tick at the same time as tokio interval, if no sleeps
    #[allow(non_snake_case)]
    #[tokio::test]
    async fn test_RustDesk_interval() {
        let base_intervals = [interval_maker, interval_at_maker];
        for maker in base_intervals.into_iter() {
            let mut tokio_timer = maker();
            let mut tokio_times = Vec::new();
            let mut timer = rustdesk_interval(maker());
            let mut times = Vec::new();
            loop {
                tokio::select! {
                    _ = timer.tick() => {
                        if tokio_times.len() >= 10 && times.len() >= 10 {
                            break;
                        }
                        times.push(get_timestamp_secs());
                    }
                    _ = tokio_timer.tick() => {
                        if tokio_times.len() >= 10 && times.len() >= 10 {
                            break;
                        }
                        tokio_times.push(get_timestamp_secs());
                    }
                }
            }
            assert_eq!(times, tokio_times);
        }
    }

    #[tokio::test]
    async fn test_tokio_time_interval_sleep() {
        let mut timer = interval_maker();
        let mut times = Vec::new();
        sleep(Duration::from_secs(3)).await;
        loop {
            tokio::select! {
                _ = timer.tick() => {
                    times.push(get_timestamp_secs());
                    if times.len() == 5 {
                        break;
                    }
                }
            }
        }
        let times2: HashSet<u128> = HashSet::from_iter(times.clone());
        assert_eq!(times.len(), times2.len() + 3);
    }

    // ThrottledInterval tick less times than tokio interval, if there're sleeps
    #[allow(non_snake_case)]
    #[tokio::test]
    async fn test_RustDesk_interval_sleep() {
        let base_intervals = [interval_maker, interval_at_maker];
        for (i, maker) in base_intervals.into_iter().enumerate() {
            let mut timer = rustdesk_interval(maker());
            let mut times = Vec::new();
            sleep(Duration::from_secs(3)).await;
            loop {
                tokio::select! {
                    _ = timer.tick() => {
                        times.push(get_timestamp_secs());
                        if times.len() == 5 {
                            break;
                        }
                    }
                }
            }
            // No multiple ticks in the `interval` time.
            // Values in "times" are unique and are less than normal tokio interval.
            // See previous test (test_tokio_time_interval_sleep) for comparison.
            let times2: HashSet<u128> = HashSet::from_iter(times.clone());
            assert_eq!(times.len(), times2.len(), "test: {}", i);
        }
    }

    #[test]
    fn test_duration_multiplication() {
        let dur = Duration::from_secs(1);

        assert_eq!(dur * 2, Duration::from_secs(2));
        assert_eq!(
            Duration::from_secs_f64(dur.as_secs_f64() * 0.9),
            Duration::from_millis(900)
        );
        assert_eq!(
            Duration::from_secs_f64(dur.as_secs_f64() * 0.923),
            Duration::from_millis(923)
        );
        assert_eq!(
            Duration::from_secs_f64(dur.as_secs_f64() * 0.923 * 1e-3),
            Duration::from_micros(923)
        );
        assert_eq!(
            Duration::from_secs_f64(dur.as_secs_f64() * 0.923 * 1e-6),
            Duration::from_nanos(923)
        );
        assert_eq!(
            Duration::from_secs_f64(dur.as_secs_f64() * 0.923 * 1e-9),
            Duration::from_nanos(1)
        );
        assert_eq!(
            Duration::from_secs_f64(dur.as_secs_f64() * 0.5 * 1e-9),
            Duration::from_nanos(1)
        );
        assert_eq!(
            Duration::from_secs_f64(dur.as_secs_f64() * 0.499 * 1e-9),
            Duration::from_nanos(0)
        );
    }

    #[test]
    fn test_is_public() {
        // Test URLs containing "rustdesk.com/"
        assert!(is_public("https://rustdesk.com/"));
        assert!(is_public("https://www.rustdesk.com/"));
        assert!(is_public("https://api.rustdesk.com/v1"));
        assert!(is_public("https://API.RUSTDESK.COM/v1"));
        assert!(is_public("https://rustdesk.com/path"));

        // Test URLs ending with "rustdesk.com"
        assert!(is_public("rustdesk.com"));
        assert!(is_public("https://rustdesk.com"));
        assert!(is_public("https://RustDesk.com"));
        assert!(is_public("http://www.rustdesk.com"));
        assert!(is_public("https://api.rustdesk.com"));

        // Test non-public URLs
        assert!(!is_public("https://example.com"));
        assert!(!is_public("https://custom-server.com"));
        assert!(!is_public("http://192.168.1.1"));
        assert!(!is_public("localhost"));
        assert!(!is_public("https://rustdesk.computer.com"));
        assert!(!is_public("rustdesk.comhello.com"));
    }

    #[test]
    fn test_should_use_tcp_proxy_for_api_url() {
        assert!(should_use_tcp_proxy_for_api_url(
            "https://admin.example.com/api/login",
            "https://admin.example.com"
        ));
        assert!(should_use_tcp_proxy_for_api_url(
            "https://admin.example.com:21114/api/login",
            "https://admin.example.com"
        ));
        assert!(!should_use_tcp_proxy_for_api_url(
            "https://api.telegram.org/bot123/sendMessage",
            "https://admin.example.com"
        ));
        assert!(!should_use_tcp_proxy_for_api_url(
            "https://admin.rustdesk.com/api/login",
            "https://admin.rustdesk.com"
        ));
        assert!(!should_use_tcp_proxy_for_api_url(
            "https://admin.example.com/api/login",
            "not a url"
        ));
        assert!(!should_use_tcp_proxy_for_api_url(
            "not a url",
            "https://admin.example.com"
        ));
    }

    #[test]
    fn test_get_tcp_proxy_addr_normalizes_bare_ipv6_host() {
        struct RestoreCustomRendezvousServer(String);

        impl Drop for RestoreCustomRendezvousServer {
            fn drop(&mut self) {
                Config::set_option(
                    keys::OPTION_CUSTOM_RENDEZVOUS_SERVER.to_string(),
                    self.0.clone(),
                );
            }
        }

        // This writes the process-global Config, so it has to serialise with the other
        // config-writing tests: `nemo_setup`'s import test asserts on
        // `custom-rendezvous-server` right after setting it, and would read this test's
        // "1:2" instead. It restored the value but never took the lock, so the two raced
        // and which one failed depended on thread scheduling.
        let _config_guard = lock_config_for_test();
        let _restore = RestoreCustomRendezvousServer(Config::get_option(
            keys::OPTION_CUSTOM_RENDEZVOUS_SERVER,
        ));
        Config::set_option(
            keys::OPTION_CUSTOM_RENDEZVOUS_SERVER.to_string(),
            "1:2".to_string(),
        );

        assert_eq!(get_tcp_proxy_addr(), format!("[1:2]:{RENDEZVOUS_PORT}"));
    }

    #[tokio::test]
    async fn test_http_request_via_tcp_proxy_rejects_invalid_header_json() {
        let result = http_request_via_tcp_proxy("not a url", "get", None, "{").await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_http_request_via_tcp_proxy_rejects_non_object_header_json() {
        let err = http_request_via_tcp_proxy("not a url", "get", None, "[]")
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("HTTP header information parsing failed!"));
    }

    /// No header must mean "send no headers", not "fail the request".
    ///
    /// `httpRequest(url, #post, body, ok, err)` defaults `headers` to "", and the two
    /// calls the login gate makes — /api/login-key and /api/login — use that default.
    /// While "" was a parse error the gate could only ever show
    /// "EOF while parsing a value at line 1 column 0" and no client could sign in; with
    /// no session token the address book then stayed empty for everyone. Reproduced in
    /// the lab against a real server before this was fixed.
    #[test]
    fn an_empty_header_means_no_headers_not_a_failed_request() {
        assert!(parse_json_header_entries("").unwrap().is_empty());
        assert!(parse_json_header_entries("   ").unwrap().is_empty());
        // A header that is genuinely malformed is still an error.
        assert!(parse_json_header_entries("{oops").is_err());
        assert!(parse_json_header_entries("[]").is_err());
    }

    /// The Sciter UI sends `Name: value` lines, not JSON. Upstream's tcp-proxy refactor
    /// made this parser JSON-only and nothing updated the UI, so every authenticated
    /// call it makes failed with "expected value at line 1 column 1" before reaching
    /// the network — which is what an operator saw as an address book that never
    /// loaded. Both shapes must work.
    #[test]
    fn a_plain_header_line_is_accepted_as_well_as_json() {
        let from_line =
            parse_json_header_entries("Authorization: Bearer abc123").expect("line form");
        assert_eq!(from_line.len(), 1);
        assert_eq!(from_line[0].name, "Authorization");
        assert_eq!(from_line[0].value, "Bearer abc123");
        // Several lines, and the JSON form, agree.
        let two = parse_json_header_entries("Authorization: Bearer abc123\nX-Nemo-Token: t")
            .expect("two lines");
        assert_eq!(two.len(), 2);
        let as_json =
            parse_json_header_entries(r#"{"Authorization":"Bearer abc123"}"#).expect("json form");
        assert_eq!(as_json[0].name, from_line[0].name);
        assert_eq!(as_json[0].value, from_line[0].value);
        // Still rejected: a line that is not a header at all.
        assert!(parse_json_header_entries("not a header").is_err());
    }

    #[test]
    fn test_parse_json_header_entries_preserves_single_content_type() {
        let headers = parse_json_header_entries(
            r#"{"Content-Type":"text/plain","Authorization":"Bearer token"}"#,
        )
        .unwrap();

        assert_eq!(
            headers
                .iter()
                .filter(|entry| entry.name.eq_ignore_ascii_case("Content-Type"))
                .count(),
            1
        );
        assert_eq!(
            headers
                .iter()
                .find(|entry| entry.name.eq_ignore_ascii_case("Content-Type"))
                .map(|entry| entry.value.as_str()),
            Some("text/plain")
        );
    }

    #[test]
    fn test_parse_json_header_entries_does_not_add_default_content_type() {
        let headers = parse_json_header_entries(r#"{"Authorization":"Bearer token"}"#).unwrap();

        assert!(!headers
            .iter()
            .any(|entry| entry.name.eq_ignore_ascii_case("Content-Type")));
    }

    #[test]
    fn test_parse_simple_header_respects_custom_content_type() {
        let headers = parse_simple_header("Content-Type: text/plain");

        assert_eq!(
            headers
                .iter()
                .filter(|entry| entry.name.eq_ignore_ascii_case("Content-Type"))
                .count(),
            1
        );
        assert_eq!(
            headers
                .iter()
                .find(|entry| entry.name.eq_ignore_ascii_case("Content-Type"))
                .map(|entry| entry.value.as_str()),
            Some("text/plain")
        );
    }

    #[test]
    fn test_parse_simple_header_preserves_non_content_type_header() {
        let headers = parse_simple_header("Authorization: Bearer token");

        assert!(headers.iter().any(|entry| {
            entry.name.eq_ignore_ascii_case("Authorization")
                && entry.value.as_str() == "Bearer token"
        }));
        assert_eq!(
            headers
                .iter()
                .filter(|entry| entry.name.eq_ignore_ascii_case("Content-Type"))
                .count(),
            1
        );
        assert_eq!(
            headers
                .iter()
                .find(|entry| entry.name.eq_ignore_ascii_case("Content-Type"))
                .map(|entry| entry.value.as_str()),
            Some("application/json")
        );
    }

    #[test]
    fn test_tcp_proxy_log_target_redacts_query_only() {
        assert_eq!(
            tcp_proxy_log_target("https://example.com/api/heartbeat?token=secret"),
            "https://example.com/api/heartbeat"
        );
    }

    #[test]
    fn test_tcp_proxy_log_target_brackets_ipv6_host_with_port() {
        assert_eq!(
            tcp_proxy_log_target("https://[2001:db8::1]:21114/api/heartbeat?token=secret"),
            "https://[2001:db8::1]:21114/api/heartbeat"
        );
    }

    #[test]
    fn test_http_proxy_response_to_json() {
        let mut resp = HttpProxyResponse {
            status: 200,
            body: br#"{"ok":true}"#.to_vec().into(),
            ..Default::default()
        };
        resp.headers.push(HeaderEntry {
            name: "Content-Type".into(),
            value: "application/json".into(),
            ..Default::default()
        });

        let json = http_proxy_response_to_json(resp).unwrap();
        let value: Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["status_code"], 200);
        assert_eq!(value["headers"]["content-type"], "application/json");
        assert_eq!(value["body"], r#"{"ok":true}"#);

        let err = http_proxy_response_to_json(HttpProxyResponse {
            error: "dial failed".into(),
            ..Default::default()
        })
        .unwrap_err()
        .to_string();
        assert!(err.contains("TCP proxy error: dial failed"));
    }

    #[test]
    fn test_mouse_event_constants_and_mask_layout() {
        use super::input::*;

        // Verify MOUSE_TYPE constants are unique and within the mask range.
        let types = [
            MOUSE_TYPE_MOVE,
            MOUSE_TYPE_DOWN,
            MOUSE_TYPE_UP,
            MOUSE_TYPE_WHEEL,
            MOUSE_TYPE_TRACKPAD,
            MOUSE_TYPE_MOVE_RELATIVE,
        ];

        let mut seen = std::collections::HashSet::new();
        for t in types.iter() {
            assert!(seen.insert(*t), "Duplicate mouse type: {}", t);
            assert_eq!(
                *t & MOUSE_TYPE_MASK,
                *t,
                "Mouse type {} exceeds mask {}",
                t,
                MOUSE_TYPE_MASK
            );
        }

        // The mask layout is: lower 3 bits for type, upper bits for buttons (shifted by 3).
        let combined_mask = MOUSE_TYPE_DOWN | ((MOUSE_BUTTON_LEFT | MOUSE_BUTTON_RIGHT) << 3);
        assert_eq!(combined_mask & MOUSE_TYPE_MASK, MOUSE_TYPE_DOWN);
        assert_eq!(combined_mask >> 3, MOUSE_BUTTON_LEFT | MOUSE_BUTTON_RIGHT);
    }

    // S-B scope b: the contract the server side codes against — sealed request
    // envelope, fresh nonce per call, and the sealed login reply. All of it needs the
    // process-global `nemo-management-public-key`, and tests run in parallel, so it
    // stays in ONE test fn with a Drop guard that restores the operator's real value
    // even if an assert panics.
    #[test]
    fn nemo_sealed_envelope_and_login_reply_round_trip() {
        use hbb_common::sodiumoxide::crypto::{box_, sealedbox, sign};

        struct RestoreMgmtKey(String);
        impl Drop for RestoreMgmtKey {
            fn drop(&mut self) {
                Config::set_option("nemo-management-public-key".to_string(), self.0.clone());
            }
        }
        let _config_guard = lock_config_for_test();
        let _restore = RestoreMgmtKey(Config::get_option("nemo-management-public-key"));

        // The Ed25519 management key this client trusts; sealing converts it to Curve25519.
        let (mgmt_pk, mgmt_sk) = sign::gen_keypair();
        Config::set_option(
            "nemo-management-public-key".to_string(),
            encode64(mgmt_pk.as_ref()),
        );
        let mgmt_curve_pk = sign::to_curve25519_pk(&mgmt_pk).unwrap();
        let mgmt_curve_sk = sign::to_curve25519_sk(&mgmt_sk).unwrap();

        // Envelope round trip: the server opens it with its management secret key and
        // finds the original body plus the ts/nonce its replay guard needs.
        let sealed =
            nemo_seal_envelope(r#"{"id":"123456789","token":"secret"}"#).expect("envelope sealed");
        let opened = sealedbox::open(&decode64(&sealed).unwrap(), &mgmt_curve_pk, &mgmt_curve_sk)
            .expect("envelope opens with the management key");
        let v: Value = serde_json::from_slice(&opened).unwrap();
        assert_eq!(v["id"], "123456789");
        assert_eq!(v["token"], "secret");
        assert!(v["ts"].as_u64().unwrap_or(0) > 1_600_000_000);
        assert!(!v["nonce"].as_str().unwrap_or_default().is_empty());
        // A body that is not a JSON object is never sealed; the caller must fall back.
        assert!(nemo_seal_envelope("not json").is_none());
        assert!(nemo_seal_envelope("[1,2,3]").is_none());

        // A8: a fresh nonce per call, or the server's at-most-once guard never engages.
        let a: Value = serde_json::from_str(&nemo_envelope_payload("{}").unwrap()).unwrap();
        let b: Value = serde_json::from_str(&nemo_envelope_payload("{}").unwrap()).unwrap();
        assert_ne!(a["nonce"], b["nonce"]);

        // Login round trip: the server opens the credential with its login key, seals
        // the token to the reply_pk it finds inside, and only this process can read it.
        let (login_pk, login_sk) = box_::gen_keypair();
        let signed_key_b64 = encode64(&sign::sign(login_pk.as_ref(), &mgmt_sk));
        let sealed_login = nemo_seal_login("", &signed_key_b64, "alice", "hunter2");
        assert!(!sealed_login.is_empty());
        let opened = sealedbox::open(&decode64(&sealed_login).unwrap(), &login_pk, &login_sk)
            .expect("login opens with the server login key");
        let v: Value = serde_json::from_slice(&opened).unwrap();
        assert_eq!(v["username"], "alice");
        assert_eq!(v["password"], "hunter2");
        // Layer 1: the device signature travels INSIDE the sealed login. Only presence is
        // asserted — a parallel test may hold a device key, so the values vary.
        assert!(v["device_key_pub"].is_string());
        assert!(v["device_key_sig"].is_string());
        let reply_pk = box_::PublicKey::from_slice(
            &decode64(v["reply_pk"].as_str().expect("reply_pk present")).unwrap(),
        )
        .expect("reply_pk is a box_ public key");
        let sealed_token = encode64(&sealedbox::seal(b"session-token", &reply_pk));
        assert_eq!(nemo_open_login_reply(&sealed_token), "session-token");
    }

    // Garbage in, "" out — a failed open must never look like an empty-but-valid token.
    #[test]
    fn nemo_open_login_reply_rejects_garbage() {
        assert_eq!(nemo_open_login_reply("not base64 @@@"), "");
        assert_eq!(nemo_open_login_reply(""), "");
        assert_eq!(
            nemo_open_login_reply(&encode64(b"too short to be a sealedbox")),
            ""
        );
    }

    // Auto-update: the manifest contract the server signs against (server-api computes
    // `sig` at serve time over "version|url|sha256"). Pure — keys are passed in, no
    // process-global config is touched.
    #[test]
    fn nemo_update_manifest_verification() {
        use hbb_common::sodiumoxide::crypto::sign;
        use serde_json::json;

        let (mgmt_pk, mgmt_sk) = sign::gen_keypair();
        let mgmt_pk_b64 = encode64(mgmt_pk.as_ref());
        let origin = "https://mgmt.example.com:21120";
        let sha = "ab".repeat(32);
        let manifest = |version: &str, url: &str, sha256: &str, sk: &sign::SecretKey| {
            let sig = sign::sign_detached(format!("{version}|{url}|{sha256}").as_bytes(), sk);
            json!({
                "version": version,
                "url": url,
                "sha256": sha256,
                "sig": encode64(sig.as_ref()),
            })
            .to_string()
        };
        let good_url = "https://mgmt.example.com:21120/nemo/update/tbfdesk-9.9.9-x86-sciter.exe";
        let good = manifest("9.9.9", good_url, &sha, &mgmt_sk);
        let m = nemo_verify_update_manifest(&good, &mgmt_pk_b64, origin).expect("verifies");
        assert_eq!(
            m,
            NemoUpdateManifest {
                version: "9.9.9".to_owned(),
                url: good_url.to_owned(),
                sha256: sha.clone(),
            }
        );
        // An upper-case digest still verifies (signed raw) and is normalised for the
        // file check; a default port is normalised on both sides of the origin test.
        let upper = manifest("9.9.9", good_url, &sha.to_ascii_uppercase(), &mgmt_sk);
        assert_eq!(
            nemo_verify_update_manifest(&upper, &mgmt_pk_b64, origin)
                .unwrap()
                .sha256,
            sha
        );
        let default_port = manifest("9.9.9", "https://mgmt.example.com/x.exe", &sha, &mgmt_sk);
        assert!(nemo_verify_update_manifest(
            &default_port,
            &mgmt_pk_b64,
            "https://mgmt.example.com:443"
        )
        .is_some());

        // Wrong key: signed by someone who is not the management server, or verified
        // against a key that is not the pinned one.
        let (other_pk, other_sk) = sign::gen_keypair();
        let forged = manifest("9.9.9", good_url, &sha, &other_sk);
        assert!(nemo_verify_update_manifest(&forged, &mgmt_pk_b64, origin).is_none());
        assert!(nemo_verify_update_manifest(&good, &encode64(other_pk.as_ref()), origin).is_none());
        assert!(nemo_verify_update_manifest(&good, "not base64 @@@", origin).is_none());

        // Tampered field: the signature no longer covers what is presented.
        let other_sha = "cd".repeat(32);
        for (k, val) in [
            (
                "url",
                "https://mgmt.example.com:21120/nemo/update/other.exe",
            ),
            ("sha256", other_sha.as_str()),
            ("version", "9.9.10"),
        ] {
            let mut v: Value = serde_json::from_str(&good).unwrap();
            v[k] = json!(val);
            assert!(
                nemo_verify_update_manifest(&v.to_string(), &mgmt_pk_b64, origin).is_none(),
                "{k}"
            );
        }

        // Signed by the real key, but the artifact is not on the management origin.
        for url in [
            "https://evil.example.com/tbfdesk.exe",       // other host
            "http://mgmt.example.com:21120/tbfdesk.exe",  // scheme downgrade
            "https://mgmt.example.com:21121/tbfdesk.exe", // other port
            "https://mgmt.example.com:21120@evil.example.com/tbfdesk.exe", // userinfo prefix trick
            "https://mgmt.example.com:21120.evil.example.com/tbfdesk.exe", // prefix trick (bad port)
            "ftp://mgmt.example.com:21120/tbfdesk.exe",                    // other scheme
            "file:///C:/tbfdesk.exe",                                      // opaque origin
            "not a url",
        ] {
            let off = manifest("9.9.9", url, &sha, &mgmt_sk);
            assert!(
                nemo_verify_update_manifest(&off, &mgmt_pk_b64, origin).is_none(),
                "{url}"
            );
        }

        // Per-platform packages: Windows is the top level, Linux packages come out of
        // `platforms` re-shaped into the same signed object.
        let multi = json!({
            "version": "9.9.9", "url": "https://h/nemo/api/update/file/w.exe", "sha256": sha, "sig": "S1",
            "platforms": {"linux-deb": {"url": "https://h/nemo/api/update/file/x.deb", "sha256": sha, "sig": "S2"}}
        })
        .to_string();
        assert_eq!(nemo_platform_manifest(&multi, "windows-x64").as_deref(), Some(multi.as_str()));
        let deb: Value = serde_json::from_str(&nemo_platform_manifest(&multi, "linux-deb").unwrap()).unwrap();
        assert_eq!(deb["version"], "9.9.9");
        assert_eq!(deb["url"], "https://h/nemo/api/update/file/x.deb");
        assert_eq!(deb["sig"], "S2");
        assert!(nemo_platform_manifest(&multi, "linux-rpm").is_none(), "no rpm published");
        let linux_only = json!({"version": "9.9.9", "url": "", "sha256": "", "sig": "",
            "platforms": {"linux-deb": {"url": "u", "sha256": sha, "sig": "S2"}}}).to_string();
        assert!(nemo_platform_manifest(&linux_only, "windows-x64").is_none(), "no Windows installer");
        // One channel per UI on Windows: Sciter = top level, Flutter = its own entry. A
        // Flutter client never takes the Sciter installer, nor the other way round.
        let both = json!({
            "version": "9.9.9", "url": "https://h/nemo/api/update/file/tbfdesk-9.9.9-x64-install.exe",
            "sha256": sha, "sig": "S1",
            "platforms": {"windows-x64-flutter": {"url": "https://h/nemo/api/update/file/tbfdesk-flutter-9.9.9-x64-install.exe", "sha256": sha, "sig": "S3"}}
        })
        .to_string();
        let fl: Value = serde_json::from_str(&nemo_platform_manifest(&both, "windows-x64-flutter").unwrap()).unwrap();
        assert_eq!(fl["url"], "https://h/nemo/api/update/file/tbfdesk-flutter-9.9.9-x64-install.exe");
        assert_eq!(fl["sig"], "S3");
        let sc: Value = serde_json::from_str(&nemo_platform_manifest(&both, "windows-x64").unwrap()).unwrap();
        assert_eq!(sc["url"], "https://h/nemo/api/update/file/tbfdesk-9.9.9-x64-install.exe");
        let sciter_only = json!({"version": "9.9.9", "url": "https://h/nemo/api/update/file/w.exe",
            "sha256": sha, "sig": "S1"}).to_string();
        assert!(nemo_platform_manifest(&sciter_only, "windows-x64-flutter").is_none(),
            "no Flutter installer published: a Flutter client gets no offer, never the Sciter one");

        // The server's own hosted installer is accepted whatever host the url names: a
        // server between two NATs has a different address on each side, and the client
        // fetches the PATH from its own management server (do_check_software_update).
        let hosted = manifest(
            "9.9.9",
            "https://203.0.113.7:31120/nemo/api/update/file/tbfdesk-9.9.9-x64-install.exe",
            &sha,
            &mgmt_sk,
        );
        assert!(nemo_verify_update_manifest(&hosted, &mgmt_pk_b64, origin).is_some());
        assert_eq!(
            nemo_hosted_update_path("https://203.0.113.7:31120/nemo/api/update/file/tbfdesk-9.9.9-x64-install.exe").as_deref(),
            Some("/nemo/api/update/file/tbfdesk-9.9.9-x64-install.exe")
        );
        // ...but only a plain file name under that route: no query, no fragment, no
        // traversal, no other route, no other scheme.
        for url in [
            "https://evil.example.com/nemo/api/update/file/x.exe?redirect=1",
            "https://evil.example.com/nemo/api/update/file/x.exe#frag",
            "https://evil.example.com/nemo/api/update/file/../latest",
            "https://evil.example.com/nemo/api/update/file/",
            "https://evil.example.com/nemo/api/update/file/.hidden",
            "https://evil.example.com/nemo/api/update/latest",
            "ftp://evil.example.com/nemo/api/update/file/x.exe",
        ] {
            assert!(nemo_hosted_update_path(url).is_none(), "{url}");
            let off = manifest("9.9.9", url, &sha, &mgmt_sk);
            assert!(
                nemo_verify_update_manifest(&off, &mgmt_pk_b64, origin).is_none(),
                "{url}"
            );
        }

        // Shape: not JSON, missing/empty fields, a digest that is not 64 hex, '|' in
        // version (would make the signed string ambiguous).
        assert!(nemo_verify_update_manifest("not json", &mgmt_pk_b64, origin).is_none());
        assert!(nemo_verify_update_manifest("{}", &mgmt_pk_b64, origin).is_none());
        let mut v: Value = serde_json::from_str(&good).unwrap();
        v.as_object_mut().unwrap().remove("sig");
        assert!(nemo_verify_update_manifest(&v.to_string(), &mgmt_pk_b64, origin).is_none());
        let mut v: Value = serde_json::from_str(&good).unwrap();
        v["sig"] = json!("");
        assert!(nemo_verify_update_manifest(&v.to_string(), &mgmt_pk_b64, origin).is_none());
        let short_sha = manifest("9.9.9", good_url, "deadbeef", &mgmt_sk);
        assert!(nemo_verify_update_manifest(&short_sha, &mgmt_pk_b64, origin).is_none());
        let piped = manifest("9.9|9", good_url, &sha, &mgmt_sk);
        assert!(nemo_verify_update_manifest(&piped, &mgmt_pk_b64, origin).is_none());

        // The origin helper itself: lower-cased host, default port elided, non-tuple => None.
        assert_eq!(
            nemo_url_origin("https://Mgmt.Example.com:443/a/b?c").as_deref(),
            Some("https://mgmt.example.com")
        );
        assert_eq!(
            nemo_url_origin(" http://192.168.0.176:21120/ ").as_deref(),
            Some("http://192.168.0.176:21120")
        );
        assert!(nemo_url_origin("file:///etc/passwd").is_none());
        assert!(nemo_url_origin("").is_none());
    }

    // Layer 1: the provisioning gate keys off this — no key (or a malformed one) must
    // read as "not provisioned"; a real 64-byte key reads as present. The Drop guard
    // restores the operator's value even if an assert panics.
    #[test]
    fn nemo_device_key_present_reflects_config() {
        use hbb_common::sodiumoxide::crypto::sign;

        struct RestoreDeviceKey(String);
        impl Drop for RestoreDeviceKey {
            fn drop(&mut self) {
                Config::set_option("nemo-device-key".to_string(), self.0.clone());
            }
        }
        let _restore = RestoreDeviceKey(Config::get_option("nemo-device-key"));

        Config::set_option("nemo-device-key".to_string(), String::new());
        assert!(!nemo_device_key_present());
        Config::set_option(
            "nemo-device-key".to_string(),
            encode64(b"not a 64-byte key"),
        );
        assert!(!nemo_device_key_present());
        let (_, sk) = sign::gen_keypair();
        Config::set_option("nemo-device-key".to_string(), encode64(sk.as_ref()));
        assert!(nemo_device_key_present());
    }

    // S-A: the plaintext-downgrade switch must read as ON unless an operator
    // explicitly turned it off. hbbr sits in the byte path of every relayed session
    // and runs no Layer 1, so one flipped byte in the peer's SignedId used to buy it
    // a fully plaintext session. "Unset" therefore has to mean "required": a machine
    // that has never polled, or whose policy stopped carrying the key (apply_policy
    // clears on omit), must still refuse to run in the clear. The Drop guard restores
    // the operator's value even if an assert panics.
    #[test]
    fn nemo_require_encrypted_session_defaults_on() {
        struct RestoreFlag(String);
        impl Drop for RestoreFlag {
            fn drop(&mut self) {
                Config::set_option(
                    "nemo-require-encrypted-session".to_string(),
                    self.0.clone(),
                );
            }
        }
        let _restore = RestoreFlag(Config::get_option("nemo-require-encrypted-session"));

        // Unset: fresh install, never polled, or a policy that stopped sending the key.
        Config::set_option("nemo-require-encrypted-session".to_string(), String::new());
        assert!(
            nemo_require_encrypted_session(),
            "an unset nemo-require-encrypted-session must fail CLOSED"
        );
        // Explicitly required.
        Config::set_option(
            "nemo-require-encrypted-session".to_string(),
            "Y".to_string(),
        );
        assert!(nemo_require_encrypted_session());
        // The one escape hatch: an explicit "N" (signed policy, or local recovery).
        Config::set_option(
            "nemo-require-encrypted-session".to_string(),
            "N".to_string(),
        );
        assert!(!nemo_require_encrypted_session());
        // Nothing else is an opt-out — not lowercase, not garbage.
        for v in ["n", "0", "no", "false", "off"] {
            Config::set_option("nemo-require-encrypted-session".to_string(), v.to_string());
            assert!(
                nemo_require_encrypted_session(),
                "{v:?} must not disable the fail-closed default"
            );
        }
    }
}
