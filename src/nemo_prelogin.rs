//! 1.4.29: limits for incoming connections that have not logged in yet.
//!
//! Before 1.4.29 the controlled side's direct port (21118 by default) accepted every TCP
//! connection, buffered frames of up to ~1 GiB before anyone had logged in, and kept a
//! connection open for as long as the peer sent something. None of that gives access (the
//! password, the control ticket and the encryption still decide that), but a stranger who
//! reaches an open port could tie up the service's memory and threads.
//!
//! The limits, each with its own log line (grep for `pre-login limit`):
//! - **Slots** (direct port only): at most [`DIRECT_MAX_TOTAL`] connections that have not
//!   logged in yet, at most [`DIRECT_MAX_PER_SOURCE`] from one address (IPv6: one /64).
//!   More are closed at once, before the handshake. Relay connections are not counted: the
//!   server mediated them, and relay stays the way in while the direct slots are full.
//! - **Frame size** (every incoming connection): [`PRELOGIN_MAX_FRAME`] until the login
//!   succeeds, then the normal (unlimited) framing.
//! - **Deadlines** (every incoming connection): the first login request within
//!   [`FIRST_LOGIN_REQUEST_DEADLINE`], the login done within [`LOGIN_DEADLINE`] (covers
//!   typing a password, 2FA and a person clicking Accept).
//!
//! Log lines repeat at most once per minute per limit and address; the next line says how
//! many were left out, so a flood cannot fill the disk.

use hbb_common::log;
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

/// Connections on the direct port that have not logged in yet, all addresses together.
pub const DIRECT_MAX_TOTAL: usize = 16;
/// ... from one address (IPv4) or one /64 (IPv6).
pub const DIRECT_MAX_PER_SOURCE: usize = 4;
/// Largest frame accepted before the login. A login request is a few KB; the control
/// ticket inside it lists target ids under company-only, so this leaves room for a fleet
/// of tens of thousands of machines and still bounds 16 pending connections to 16 MiB.
pub const PRELOGIN_MAX_FRAME: usize = 1024 * 1024;
/// A controller sends its login request right after the handshake; a terminal login with
/// an administrator account waits for the user to type the account first.
pub const FIRST_LOGIN_REQUEST_DEADLINE: Duration = Duration::from_secs(120);
/// Password retries, 2FA, the person at the computer clicking Accept.
pub const LOGIN_DEADLINE: Duration = Duration::from_secs(600);

const LOG_EVERY: Duration = Duration::from_secs(60);
const LOG_MAP_MAX: usize = 4096;

/// The address a per-source limit counts under: IPv4 as is (also when it arrives as an
/// IPv4-mapped IPv6 address on the dual-stack listener), IPv6 by its /64, since one
/// subscriber usually holds a whole /64.
pub fn source_key(ip: IpAddr) -> String {
    match ip.to_canonical() {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => {
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
        }
    }
}

#[derive(Default, Debug)]
pub struct Limiter {
    total: usize,
    per_source: HashMap<String, usize>,
}

/// Why a connection was refused, with the counts at that moment (for the log line).
#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    Total { pending: usize },
    PerSource { source: String, pending: usize },
}

/// One pending (not yet logged in) direct connection. Dropping it frees the slot: on login
/// ([`crate::server::connection::Connection`] drops it), and on every other way the
/// connection ends, because the connection owns it.
pub struct Slot {
    limiter: Arc<Mutex<Limiter>>,
    source: String,
}

impl std::fmt::Debug for Slot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Slot({})", self.source)
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut l = self.limiter.lock().unwrap();
        l.total = l.total.saturating_sub(1);
        if let Some(n) = l.per_source.get_mut(&self.source) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                l.per_source.remove(&self.source);
            }
        }
    }
}

pub fn try_acquire_in(
    limiter: &Arc<Mutex<Limiter>>,
    ip: IpAddr,
    max_total: usize,
    max_per_source: usize,
) -> Result<Slot, Refusal> {
    let source = source_key(ip);
    let mut l = limiter.lock().unwrap();
    let from_source = l.per_source.get(&source).copied().unwrap_or(0);
    if from_source >= max_per_source {
        return Err(Refusal::PerSource {
            source,
            pending: from_source,
        });
    }
    if l.total >= max_total {
        return Err(Refusal::Total { pending: l.total });
    }
    l.total += 1;
    *l.per_source.entry(source.clone()).or_insert(0) += 1;
    Ok(Slot {
        limiter: limiter.clone(),
        source,
    })
}

lazy_static::lazy_static! {
    static ref DIRECT: Arc<Mutex<Limiter>> = Default::default();
    static ref LOG_STATE: Mutex<HashMap<String, (Instant, u32)>> = Default::default();
}

/// A slot on the direct port for a connection from `addr`, or the refusal (already logged).
pub fn try_acquire_direct(addr: SocketAddr, port: i32) -> Option<Slot> {
    match try_acquire_in(&DIRECT, addr.ip(), DIRECT_MAX_TOTAL, DIRECT_MAX_PER_SOURCE) {
        Ok(slot) => Some(slot),
        Err(refusal) => {
            log_refusal(&refusal, addr, port);
            None
        }
    }
}

fn log_refusal(refusal: &Refusal, addr: SocketAddr, port: i32) {
    let (key, text) = match refusal {
        Refusal::PerSource { source, pending } => (
            format!("source {}", source),
            format!(
                "Direct port {}: refused a connection from {} (pre-login limit: {} connections from this address are still logging in, limit {}). \
                 Normal for a port scan or a flood; a real controller retrying fast can hit it too. Relay connections still work.",
                port, addr, pending, DIRECT_MAX_PER_SOURCE
            ),
        ),
        Refusal::Total { pending } => (
            "total".to_owned(),
            format!(
                "Direct port {}: refused a connection from {} (pre-login limit: {} connections are still logging in, limit {} for all addresses). \
                 Someone is opening many connections to this port; relay connections still work. Check the router's port forward / knock.",
                port, addr, pending, DIRECT_MAX_TOTAL
            ),
        ),
    };
    if let Some(left_out) = log_due(&key) {
        if left_out > 0 {
            log::warn!("{} (+{} more like this in the last minute)", text, left_out);
        } else {
            log::warn!("{}", text);
        }
    }
}

/// `Some(n)` when a line for `key` may be written now (n = lines left out since the last
/// one), `None` while it is throttled. At most one line per key per minute.
pub fn log_due(key: &str) -> Option<u32> {
    log_due_at(&mut LOG_STATE.lock().unwrap(), key, Instant::now())
}

fn log_due_at(map: &mut HashMap<String, (Instant, u32)>, key: &str, now: Instant) -> Option<u32> {
    if let Some((last, left_out)) = map.get_mut(key) {
        if now.saturating_duration_since(*last) < LOG_EVERY {
            *left_out = left_out.saturating_add(1);
            return None;
        }
        let n = *left_out;
        *last = now;
        *left_out = 0;
        return Some(n);
    }
    if map.len() >= LOG_MAP_MAX {
        // A flood from many addresses: forget the old entries rather than grow.
        map.retain(|_, (last, _)| now.saturating_duration_since(*last) < LOG_EVERY);
        if map.len() >= LOG_MAP_MAX {
            map.clear();
        }
    }
    map.insert(key.to_owned(), (now, 0));
    Some(0)
}

/// The deadline a connection that is not logged in has passed, if any (the close reason
/// sent to the controller and the log text).
pub fn deadline_passed(
    started: Instant,
    login_request_seen: bool,
    now: Instant,
) -> Option<(&'static str, String)> {
    let age = now.saturating_duration_since(started);
    if !login_request_seen && age >= FIRST_LOGIN_REQUEST_DEADLINE {
        return Some((
            "No login request in time",
            format!(
                "pre-login limit: no login request within {} s after the handshake",
                FIRST_LOGIN_REQUEST_DEADLINE.as_secs()
            ),
        ));
    }
    if age >= LOGIN_DEADLINE {
        return Some((
            "Login not completed in time",
            format!(
                "pre-login limit: not logged in within {} min (password, 2FA or the Accept click did not complete)",
                LOGIN_DEADLINE.as_secs() / 60
            ),
        ));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn per_source_and_total_caps_and_release_on_drop() {
        let l: Arc<Mutex<Limiter>> = Default::default();
        let a: Vec<Slot> = (0..4)
            .map(|_| try_acquire_in(&l, ip("192.0.2.1"), 6, 4).unwrap())
            .collect();
        assert_eq!(
            try_acquire_in(&l, ip("192.0.2.1"), 6, 4).unwrap_err(),
            Refusal::PerSource {
                source: "192.0.2.1".into(),
                pending: 4
            }
        );
        let b1 = try_acquire_in(&l, ip("192.0.2.2"), 6, 4).unwrap();
        let _b2 = try_acquire_in(&l, ip("192.0.2.2"), 6, 4).unwrap();
        assert_eq!(
            try_acquire_in(&l, ip("192.0.2.3"), 6, 4).unwrap_err(),
            Refusal::Total { pending: 6 }
        );
        drop(b1);
        let _c = try_acquire_in(&l, ip("192.0.2.3"), 6, 4).unwrap();
        drop(a);
        {
            let g = l.lock().unwrap();
            assert_eq!(g.total, 2);
            assert!(!g.per_source.contains_key("192.0.2.1"));
        }
        // Freed slots are usable again by the address that held them.
        assert!(try_acquire_in(&l, ip("192.0.2.1"), 6, 4).is_ok());
    }

    #[test]
    fn source_key_groups_ipv6_by_64_and_unmaps_ipv4() {
        assert_eq!(source_key(ip("::ffff:192.0.2.7")), "192.0.2.7");
        assert_eq!(source_key(ip("192.0.2.7")), "192.0.2.7");
        assert_eq!(
            source_key(ip("2001:db8:1:2:aaaa::1")),
            source_key(ip("2001:db8:1:2:bbbb::9"))
        );
        assert_ne!(
            source_key(ip("2001:db8:1:2::1")),
            source_key(ip("2001:db8:1:3::1"))
        );
        let l: Arc<Mutex<Limiter>> = Default::default();
        let _s: Vec<Slot> = (0..2)
            .map(|i| try_acquire_in(&l, ip(&format!("2001:db8::{}", i + 1)), 16, 2).unwrap())
            .collect();
        assert!(try_acquire_in(&l, ip("2001:db8::99"), 16, 2).is_err());
    }

    #[test]
    fn log_lines_throttled_with_count_of_left_out() {
        let mut m = HashMap::new();
        let t0 = Instant::now();
        assert_eq!(log_due_at(&mut m, "k", t0), Some(0));
        assert_eq!(log_due_at(&mut m, "k", t0 + Duration::from_secs(1)), None);
        assert_eq!(log_due_at(&mut m, "k", t0 + Duration::from_secs(2)), None);
        assert_eq!(log_due_at(&mut m, "other", t0 + Duration::from_secs(2)), Some(0));
        assert_eq!(log_due_at(&mut m, "k", t0 + Duration::from_secs(61)), Some(2));
        assert_eq!(log_due_at(&mut m, "k", t0 + Duration::from_secs(62)), None);
    }

    #[test]
    fn log_map_stays_bounded_under_a_flood_of_keys() {
        let mut m = HashMap::new();
        let t0 = Instant::now();
        for i in 0..(LOG_MAP_MAX * 3) {
            log_due_at(&mut m, &format!("source {}", i), t0);
        }
        assert!(m.len() <= LOG_MAP_MAX);
    }

    #[test]
    fn deadlines() {
        let t0 = Instant::now();
        assert!(deadline_passed(t0, false, t0 + Duration::from_secs(119)).is_none());
        assert_eq!(
            deadline_passed(t0, false, t0 + Duration::from_secs(120)).unwrap().0,
            "No login request in time"
        );
        // Login request sent, person still deciding: allowed up to 10 min.
        assert!(deadline_passed(t0, true, t0 + Duration::from_secs(599)).is_none());
        assert_eq!(
            deadline_passed(t0, true, t0 + Duration::from_secs(600)).unwrap().0,
            "Login not completed in time"
        );
    }
}
