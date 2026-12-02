use hbb_common::{
    anyhow::{anyhow, Context},
    bail,
    config::{self, keys, Config, LocalConfig},
    log,
    sodiumoxide::crypto::sign,
    ResultType,
};
use serde_derive::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    sync::{Mutex, MutexGuard, Once},
    time::{Duration, Instant},
};

const POLL_INITIAL_DELAY_SECS: u64 = 10;
const POLL_INTERVAL_SECS: u64 = 30;
const OPTION_NEMO_MANAGEMENT_ENABLED: &str = "nemo-management-enabled";
const OPTION_NEMO_MANAGEMENT_SERVER: &str = "nemo-management-server";
const OPTION_NEMO_MANAGEMENT_PUBLIC_KEY: &str = "nemo-management-public-key";
const OPTION_NEMO_MANAGEMENT_LAST_POLICY: &str = "nemo-management-last-policy";
const OPTION_NEMO_COMPANY_NETWORK_ONLY: &str = "nemo-company-network-only";
const OPTION_NEMO_PERMANENT_PASSWORD: &str = "nemo-permanent-password";
const OPTION_NEMO_OUTBOUND_ENABLED: &str = "nemo-outbound-enabled";
const OPTION_NEMO_OUTBOUND_TARGETS: &str = "nemo-outbound-targets";
// Scope (b): "v1" => wrap the whole poll body in one sealedbox to the management
// key (see poll_request_body). "" (the default) = today's plaintext body.
const OPTION_NEMO_SEALED_REQUEST: &str = "nemo-sealed-request";
// Scope (c): "Y" => fail closed on an unsecured rendezvous connection. "" (the
// default) = today's behaviour. Only plumbed here; read by the rendezvous side.
const OPTION_NEMO_REQUIRE_SECURE_RENDEZVOUS: &str = "nemo-require-secure-rendezvous";
// Auto-update: "Y" => OUR updater (signed manifest from the management server,
// verified against the pinned management key) may run. Enabled only by this Nemo
// policy key — the stock `allow-auto-update` stays in POLICY_DENIED_KEYS, so the
// upstream updater has no way in. "" (the default) = no updater at all.
const OPTION_NEMO_AUTO_UPDATE: &str = "nemo-auto-update";
const OPTION_NEMO_UPDATE_VERSION: &str = "nemo-update-version";
// TBFDesk 1.4.28: which policy the server applied (server 1.1.21+), shown next to the
// registration status. Source: device | device-inline | global (nobody signed in),
// user | default | user-inline | admin | global (a signed-in user). Name: the named
// policy's name, ABSENT when there is none. Informational, like "nemo-logged-in-user".
const OPTION_NEMO_POLICY_SOURCE: &str = "nemo-policy-source";
const OPTION_NEMO_POLICY_NAME: &str = "nemo-policy-name";
const OPTION_NEMO_LOGGED_IN_USER: &str = "nemo-logged-in-user";
const MANAGED_SECRET_PLACEHOLDER: &str = "<managed-secret>";
const NEMO_MANAGEMENT_SETTINGS: &[&str] = &[
    OPTION_NEMO_MANAGEMENT_ENABLED,
    OPTION_NEMO_MANAGEMENT_SERVER,
    OPTION_NEMO_MANAGEMENT_PUBLIC_KEY,
    OPTION_NEMO_COMPANY_NETWORK_ONLY,
    OPTION_NEMO_OUTBOUND_ENABLED,
    OPTION_NEMO_OUTBOUND_TARGETS,
    // Friendly per-client name. Admin can push it as a managed default; if the
    // policy has allow_user_override the user may change it locally, otherwise
    // it is locked (see apply_policy_option).
    "nemo-alias",
    // Identity-based policy signalling (read by the UI login gate).
    // NOTE: "nemo-require-login" is deliberately NOT managed here. Managed keys are
    // applied into OVERWRITE_SETTINGS (in-memory only), and is_option_can_save()
    // then refuses to persist them, so Config::set_option would silently drop the
    // flag. The login gate must know it at startup BEFORE the first policy poll
    // (otherwise the full UI flashes for ~10s before the gate appears), so
    // apply_policy() persists it explicitly to CONFIG2.options via set_option --
    // which only works while the key is absent from OVERWRITE_SETTINGS.
    OPTION_NEMO_LOGGED_IN_USER,
    // TBFDesk 1.4.28: the applied policy's source and name. Unlisted, option_scope()
    // would drop them. Like the user above they live only in the policy maps, so a
    // policy that stops sending one clears it (clear_policy_maps).
    OPTION_NEMO_POLICY_SOURCE,
    OPTION_NEMO_POLICY_NAME,
    // S-B item 5: SHA-256 fingerprint to pin the nemo-api TLS cert to. Managed so a
    // whole fleet can be pinned centrally; persisted durably by apply_policy (like
    // api-server) so it is available at the very first request before any poll.
    "nemo-api-cert-fingerprint",
    // Scope (b)/(c) kill switches. Both default to "" = exactly today's behaviour.
    // They MUST be listed here: option_scope() drops any key that is not, so without
    // these two entries the server could push them and every client would silently
    // discard them.
    OPTION_NEMO_SEALED_REQUEST,
    OPTION_NEMO_REQUIRE_SECURE_RENDEZVOUS,
    // Auto-update: same reason — an unlisted key is dropped by option_scope().
    OPTION_NEMO_AUTO_UPDATE,
    // The version the server publishes (server-driven rollout): a newer one makes a
    // client with automatic updates check now rather than at its next daily check.
    OPTION_NEMO_UPDATE_VERSION,
    // The server's allowed clock difference (server 1.1.19+): the clock warning and the
    // policy-age window use the server's own limit.
    OPTION_NEMO_CLOCK_TOLERANCE,
];

/// Direct endpoints + the SPA knock. Kept as its own slice so the owning module
/// (`nemo_direct`) declares its own keys and this list cannot drift from it; the two are
/// concatenated by `is_nemo_management_setting`. Every one of these is subject to the
/// policy's `allow_user_override`, which is exactly the semantics asked for: an admin can
/// lock the knock down fleet-wide, or push it as a default a technician may adjust.
use crate::nemo_direct::NEMO_DIRECT_SETTINGS;

fn is_nemo_management_setting(key: &str) -> bool {
    NEMO_MANAGEMENT_SETTINGS.contains(&key)
        || NEMO_DIRECT_SETTINGS.contains(&key)
        || crate::nemo_control::NEMO_CONTROL_SETTINGS.contains(&key)
}

#[derive(Clone, Copy)]
enum ManagedOptionScope {
    Settings,
    Local,
    Display,
    BuiltIn,
}

#[derive(Default, Deserialize, Serialize, Clone)]
struct ManagementPolicy {
    #[serde(default)]
    allow_user_override: bool,
    #[serde(default)]
    options: HashMap<String, String>,
}

#[derive(Serialize)]
struct ClientPolicyRequest {
    id: String,
    uuid: String,
    policy_version: String,
    /// Logged-in user's session token, so the server returns that user's policy.
    /// A1: omitted from the wire when `sealed_token` is present (sealed to the mgmt
    /// key so a MITM cannot read it); kept for backward compat when sealing is not
    /// possible (no mgmt key).
    #[serde(skip_serializing_if = "String::is_empty")]
    access_token: String,
    /// A1: base64 sealedbox({token, ts}) to the server's management key — confidential
    /// regardless of TLS. Present instead of `access_token` when a mgmt key is set.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    sealed_token: String,
    /// This peer's hostname, so the server can label the address book with which
    /// computer an ID belongs to.
    hostname: String,
    /// S-DUALKEY: the provisioned device public key + a signature over
    /// "nemo-poll:{id}:{ts}", proving this client holds its own private key.
    /// Empty when no device key has been imported (server falls back to auth mode
    /// "default").
    #[serde(default, skip_serializing_if = "String::is_empty")]
    device_key_pub: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    device_key_sig: String,
    /// S-B/S-DUALKEY step 3: "v1" advertises that this client can unseal a policy
    /// response sealed to its device key. Empty when no device key is imported.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    sealed: String,
    /// This build, for the dashboard's "who runs what" during an update rollout.
    client_version: String,
    /// "flutter" or "sciter" (NEMO_UI_KIND): which UI, and so which update channel.
    client_ui: String,
    /// #43: what this process did with the last policy it was handed (JSON text, see
    /// build_policy_report), so the dashboard shows the policy actually applied. Rides
    /// inside the poll body, which is sealed to the management key whenever one is
    /// configured; `applied_policy_sig` binds its exact bytes to the device key. Empty
    /// without a device key (the server would not trust an unsigned report).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    applied_policy: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    applied_policy_sig: String,
}

// Device-key sign/unseal helpers live in crate::common (always compiled) so the
// Sciter UI bridge can reach them too; re-exported here for the poll's use.
use crate::common::{nemo_device_sign, nemo_unseal_with_device_key};

fn nemo_sign_poll(id: &str) -> (String, String) {
    nemo_device_sign("nemo-poll", id)
}

#[derive(Deserialize)]
struct HttpResponse {
    status_code: u16,
    body: String,
    /// Lower-case header name -> value (common::http_request_sync).
    #[serde(default)]
    headers: HashMap<String, String>,
}

/// This computer's clock minus the server's, from the response's HTTP Date header
/// (whole seconds; positive = this computer is ahead). None without a usable header.
fn clock_skew_secs(headers: &HashMap<String, String>, now: u64) -> Option<i64> {
    let date = headers.get("date")?;
    let server = chrono::DateTime::parse_from_rfc2822(date.trim()).ok()?.timestamp();
    Some(now as i64 - server)
}

/// The server's "Allowed clock difference" (seconds, both ways), pushed in every policy
/// since server 1.1.19. None from an older server, whose limit was fixed: 60 s ahead /
/// 300 s behind.
pub const OPTION_NEMO_CLOCK_TOLERANCE: &str = "nemo-clock-tolerance-secs";

fn server_clock_tolerance() -> Option<u64> {
    Config::get_option(OPTION_NEMO_CLOCK_TOLERANCE)
        .trim()
        .parse::<u64>()
        .ok()
        .filter(|s| *s > 0)
}

/// The clock part of "nemo-policy-problem" ("stale|N" = N min ahead, "future|N" = N min
/// behind), or None while the clock is inside the limits. Pure: `tolerance` from the
/// server (both ways), or None = the old fixed limits (60 s ahead / 300 s behind) -- which
/// is also the window servers up to 1.1.20 apply to the poll's device-key signature,
/// whatever tolerance they push.
fn clock_problem_within(skew_secs: i64, tolerance: Option<u64>) -> Option<String> {
    let minutes = |secs: u64| (secs + 59) / 60;
    let (ahead, behind) = match tolerance {
        Some(t) => (t as i64, t as i64),
        None => (60, 300),
    };
    if skew_secs > ahead {
        Some(format!("stale|{}", minutes(skew_secs as u64)))
    } else if skew_secs < -behind {
        Some(format!("future|{}", minutes(skew_secs.unsigned_abs())))
    } else {
        None
    }
}

/// Why the server REFUSED this poll, as the "nemo-policy-problem" code -- or None for a
/// refusal that is reported as a plain failure (`failed|...`, after a few in a row).
///
/// The server's answer decides, the clock only explains it. Until 1.4.28 the clock
/// (from the response's Date header) was judged FIRST, on every response, against a
/// fixed 60 s: a never-provisioned PC 2 min fast that the server refused for a missing
/// device key, or a pending key claim, only ever said "this computer's clock is 2 min
/// ahead" (field report 2026-11-30). Now:
/// - "... expired" (sealed credential / device-key signature): the clock IS the reason ->
///   stale|N / future|N;
/// - no device key on this machine -> `nokey`; a claim pending / denied -> `claim-pending`
///   / `claim-denied` (whatever the clock says);
/// - our device key refused: if this clock is outside the window servers up to 1.1.20
///   check the key's signature with (60 s ahead / 300 s behind, hard-coded there), that
///   is the reason -> stale|N / future|N; otherwise -> `key-refused` (replaced or deleted
///   in the dashboard).
///
/// A 200 never comes here: its policy is applied (problem cleared) or refused with its own
/// code (note_policy_refused). Pure.
fn refused_poll_problem(
    status: u16,
    server_msg: &str,
    has_device_key: bool,
    skew_secs: Option<i64>,
) -> Option<String> {
    if status != 403 {
        return None;
    }
    let lowered = server_msg.to_ascii_lowercase();
    let minutes = |secs: u64| (secs + 59) / 60;
    let clock = |skew: i64| -> Option<String> {
        if skew > 0 {
            Some(format!("stale|{}", minutes(skew as u64)))
        } else if skew < 0 {
            Some(format!("future|{}", minutes(skew.unsigned_abs())))
        } else {
            None
        }
    };
    // "sealed credential expired" (the envelope's time stamp), or a server that names an
    // expired device-key signature the same way.
    if lowered.contains("expired") {
        return skew_secs.and_then(clock);
    }
    if !has_device_key {
        return Some("nokey".to_owned());
    }
    if lowered.contains("awaiting operator confirmation") {
        return Some("claim-pending".to_owned());
    }
    if lowered.contains("claim was denied") {
        return Some("claim-denied".to_owned());
    }
    if lowered.contains("device key") {
        if let Some(problem) = skew_secs.and_then(|s| clock_problem_within(s, None)) {
            return Some(problem);
        }
        return Some("key-refused".to_owned());
    }
    None
}

#[derive(Deserialize)]
struct ClientPolicyPayload {
    id: String,
    /// A2: epoch seconds the server stamped this policy. Used for anti-replay /
    /// anti-rollback (monotonic high-water + absolute staleness). 0 = older server
    /// that does not stamp it (accepted for backward compat, logged).
    #[serde(default)]
    issued_ts: u64,
    /// Server-issued session revocation: terminate any session that is open when a
    /// value NEWER than the one we last acted on arrives. Carried inside the signed
    /// (and, when sealed, encrypted) payload, so it inherits the poll's authenticity
    /// — a MITM cannot forge or strip it without breaking the signature.
    /// 0 / absent = nothing to do (older server, or no revocation issued).
    #[serde(default)]
    terminate_sessions_before: u64,
    /// #43: the server's content id for `policy`, inside the signed payload. Echoed back
    /// on the next poll once applied. Empty from servers older than 1.1.16.
    #[serde(default)]
    policy_ref: String,
    policy: ManagementPolicy,
}

#[derive(Deserialize)]
struct ClientPolicyResponse {
    #[serde(default)]
    signed_payload: String,
    #[serde(default)]
    payload: Option<ClientPolicyPayload>,
    /// S-B/S-DUALKEY step 3: base64(sealedbox(sign::sign(payload_json), our device
    /// key)). Present instead of signed_payload/payload when the server sealed the
    /// response to us.
    #[serde(default)]
    sealed_payload: Option<String>,
}

// Once the server has answered us with a SEALED policy response, a later plaintext
// response is a downgrade attempt (a MITM stripping the seal); refuse it. Persisted
// so the ratchet survives restarts. Keyed off the config option below.
const OPTION_NEMO_POLICY_SEAL_SEEN: &str = "nemo-policy-seal-seen";

fn policy_seal_ratchet_engaged() -> bool {
    Config::get_option(OPTION_NEMO_POLICY_SEAL_SEEN) == "Y"
}
fn engage_policy_seal_ratchet() {
    if !policy_seal_ratchet_engaged() {
        Config::set_option(OPTION_NEMO_POLICY_SEAL_SEEN.to_owned(), "Y".to_owned());
    }
}

// A2: highest policy issued_ts we have accepted, persisted so anti-rollback survives
// restarts. The monotonic check is clock-skew-free (compares two server timestamps);
// the absolute window bounds how long a captured fixed blob stays replayable.
const OPTION_NEMO_POLICY_ISSUED_TS: &str = "nemo-policy-issued-ts";
// Generous both ways so NTP-synced fleet clocks never reject a genuine response, while
// still ageing out a replayed fixed blob within the window.
const POLICY_MAX_AGE_SECS: u64 = 600;
const POLICY_MAX_FUTURE_SECS: u64 = 600;

fn persisted_policy_issued_ts() -> u64 {
    Config::get_option(OPTION_NEMO_POLICY_ISSUED_TS)
        .trim()
        .parse::<u64>()
        .unwrap_or(0)
}

/// A2 high-water bookkeeping for this process.
///
/// The server stamps `issued_ts` with its own clock on EVERY response, so writing each new
/// value to disk rewrote TBFDesk2.toml on every 30 s poll although nothing had changed --
/// and on Linux/macOS the user's `--server` then pushed its whole config to root each time
/// ("config updated, sync to root", server.rs `sync_and_watch_config_dir`). Now:
/// - `seen` (memory) advances on every accepted poll, so within a process the rollback
///   check is exactly as tight as before;
/// - the disk copy is written only when the accepted payload differs from the one this
///   process last wrote it for (and once per process start). It then names the first
///   response that carried the content now in force, so after a restart every response
///   with OLDER content is still refused. What a restarted client still accepts is a
///   response with the content already in force (harmless), inside the age window that
///   bounds every replay anyway.
///
/// "Differs" is judged on the UNMASKED payload (`policy_content_digest`, secrets included,
/// held in memory only). Judging the stored blob, where a password or knock key is a
/// placeholder, would let a pre-rotation response back in after a restart.
struct IssuedTsTracker {
    seen: u64,
    persisted_for: Option<[u8; 32]>,
}

impl IssuedTsTracker {
    const fn new() -> Self {
        Self {
            seen: 0,
            persisted_for: None,
        }
    }

    /// The high-water the next policy is checked against: never below the disk copy.
    fn high_water(&self, persisted: u64) -> u64 {
        self.seen.max(persisted)
    }

    /// Record an ACCEPTED policy (`content` = `policy_content_digest`). `Some(ts)` = write
    /// `ts` to disk now; `None` = the disk copy already covers this content.
    fn accept(&mut self, issued_ts: u64, content: [u8; 32], persisted: u64) -> Option<u64> {
        self.seen = self.seen.max(issued_ts);
        let changed = self.persisted_for != Some(content);
        self.persisted_for = Some(content);
        (changed && issued_ts > persisted).then_some(issued_ts)
    }
}

static ISSUED_TS: Mutex<IssuedTsTracker> = Mutex::new(IssuedTsTracker::new());

fn issued_ts_tracker() -> MutexGuard<'static, IssuedTsTracker> {
    // A poisoned lock means a panic elsewhere; the high-water itself is still valid.
    ISSUED_TS.lock().unwrap_or_else(|e| e.into_inner())
}

fn policy_issued_ts_high_water() -> u64 {
    let persisted = persisted_policy_issued_ts();
    issued_ts_tracker().high_water(persisted)
}

// ---- 1.4.28 outage grace for control tickets (nemo_control::TicketClock) ----------------
//
// A target may honour an expired ticket only while it is itself cut off from the server.
// - ServerContact (memory, this process): grace is possible only after this process made at
//   least one poll attempt and the latest COMPLETED attempt got no HTTP answer at all
//   (network / TLS level). Any answer -- 200, 403, a refusal -- ends it, and so does a poll
//   skipped before a request went out; a poll still in flight changes nothing (review F4).
//   Before the first attempt (a fresh --server) a target is strict.
// - The last server contact: server time (issued_ts) of the newest ACCEPTED policy with the
//   local time it arrived. In its own small file per process ROLE (review F1: never
//   LocalConfig, which the window and the --server share on Linux and each rewrite
//   wholesale), written only when it advanced >= 300 s. Grace ends once max(contact,
//   policy high-water) passes the ticket's expiry; the cap is measured in server time.
// The same contact drives the 7-day expiry of cached ENABLERS (expire_cached_enablers).

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) struct ServerContact {
    /// This process attempted at least one poll.
    pub attempted: bool,
    /// The latest completed attempt got no HTTP answer.
    pub unreachable: bool,
}

impl ServerContact {
    /// A poll starts. Leaves `unreachable` alone: a request in flight is no news.
    fn on_attempt(&mut self) {
        self.attempted = true;
    }
    /// The server answered (any HTTP status).
    fn on_answer(&mut self) {
        self.unreachable = false;
    }
    /// The poll was skipped before a request went out: no evidence of an outage.
    fn on_skipped(&mut self) {
        self.unreachable = false;
    }
    /// The request got no HTTP answer at all.
    fn on_no_answer(&mut self) {
        self.unreachable = true;
    }
    /// May an expired ticket be honoured at all right now?
    pub(crate) fn grace_possible(&self, polling_enabled: bool) -> bool {
        polling_enabled && self.attempted && self.unreachable
    }
}

static SERVER_CONTACT: Mutex<ServerContact> = Mutex::new(ServerContact {
    attempted: false,
    unreachable: false,
});

fn server_contact() -> MutexGuard<'static, ServerContact> {
    SERVER_CONTACT.lock().unwrap_or_else(|e| e.into_inner())
}

/// One poll's outcome for ServerContact: answered / no answer, or (dropped undecided) skipped.
struct PollOutcome {
    decided: bool,
}

impl PollOutcome {
    fn start() -> Self {
        server_contact().on_attempt();
        Self { decided: false }
    }
    fn answered(&mut self) {
        self.decided = true;
        server_contact().on_answer();
    }
    fn no_answer(&mut self) {
        self.decided = true;
        server_contact().on_no_answer();
    }
}

impl Drop for PollOutcome {
    fn drop(&mut self) {
        if !self.decided {
            server_contact().on_skipped();
        }
    }
}

/// Persist the stamp only when it advanced at least this far.
const LAST_CONTACT_PERSIST_STEP_SECS: u64 = 300;
/// The 7-day limit for the outage grace AND for cached enablers (server time).
pub(crate) const CONTACT_TTL_SECS: u64 = 7 * 24 * 3600;

/// (server ts, local ts) of the last accepted policy in this process.
static LAST_CONTACT: Mutex<(u64, u64)> = Mutex::new((0, 0));

/// The process that checks tickets (the --server; the app itself on Android) and every
/// other process (the window) keep separate stamps, so no process rewrites another's.
fn contact_role() -> &'static str {
    if crate::common::is_server() || cfg!(target_os = "android") {
        "server"
    } else {
        "ui"
    }
}

fn contact_file() -> std::path::PathBuf {
    Config::path(format!("nemo-server-contact-{}", contact_role()))
}

/// Write a small file next to the config, atomically (tmp + fsync + rename), readable by
/// this user only (0600 on Unix; the config dir's ACL on Windows).
fn write_small_file(path: &std::path::Path, text: &str) -> std::io::Result<()> {
    use std::io::Write;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("tmp");
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp)?;
    file.write_all(text.as_bytes())?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&tmp, path)
}

fn parse_contact(raw: &str) -> (u64, u64) {
    let mut it = raw.trim().splitn(2, ':');
    let s = it.next().and_then(|v| v.trim().parse::<u64>().ok()).unwrap_or(0);
    let l = it.next().and_then(|v| v.trim().parse::<u64>().ok()).unwrap_or(0);
    (s, l)
}

fn read_contact_file() -> (u64, u64) {
    std::fs::read_to_string(contact_file())
        .map(|t| parse_contact(&t))
        .unwrap_or((0, 0))
}

/// Record an ACCEPTED policy as server contact.
fn note_server_contact(server_ts: u64, local_ts: u64) {
    {
        let mut last = LAST_CONTACT.lock().unwrap_or_else(|e| e.into_inner());
        if server_ts >= last.0 {
            *last = (server_ts, local_ts);
        }
    }
    let persisted = read_contact_file();
    if persisted.0 == 0 || server_ts >= persisted.0.saturating_add(LAST_CONTACT_PERSIST_STEP_SECS) {
        if let Err(err) = write_small_file(&contact_file(), &format!("{server_ts}:{local_ts}")) {
            log::warn!("Nemo management: could not store the last server contact: {}", err);
        }
    }
}

/// Review F3: a stamp dated (server or local time) more than the clock tolerance ahead of
/// this machine's clock is not believed -- a future local time would freeze the elapsed
/// time and with it the grace cap and the enabler expiry.
fn sane_contact(contact: (u64, u64), local_now: u64, tolerance: u64) -> (u64, u64) {
    let limit = local_now.saturating_add(tolerance);
    if contact.0 > limit || contact.1 > limit {
        (0, 0)
    } else {
        contact
    }
}

fn contact_tolerance() -> u64 {
    server_clock_tolerance().unwrap_or(300).clamp(300, 3600)
}

/// The newer of the in-memory and this role's persisted contact, sane ones only.
fn last_server_contact(local_now: u64) -> (u64, u64) {
    let tol = contact_tolerance();
    let mem = sane_contact(*LAST_CONTACT.lock().unwrap_or_else(|e| e.into_inner()), local_now, tol);
    let disk = sane_contact(read_contact_file(), local_now, tol);
    if mem.0 >= disk.0 {
        mem
    } else {
        disk
    }
}

/// Server time now, estimated from a contact: its server ts plus the local time since.
pub(crate) fn estimate_server_now(contact: (u64, u64), local_now: u64) -> u64 {
    let (server_ts, local_ts) = contact;
    if server_ts == 0 || local_ts == 0 {
        return local_now;
    }
    server_ts.saturating_add(local_now.saturating_sub(local_ts))
}

/// (server time of the last contact, server time now): the contact stamp, but never older
/// than the persisted policy high-water (review F3: a missing stamp must not read as
/// "no contact since the epoch").
fn contact_times(local_now: u64) -> (u64, u64) {
    let contact = last_server_contact(local_now);
    let last = contact.0.max(policy_issued_ts_high_water());
    (last, estimate_server_now(contact, local_now))
}

/// The grace facts for nemo_control: (last server contact in server time, server time now,
/// whether a grace is possible at all -- never without any known contact).
pub(crate) fn grace_facts(local_now: u64) -> (u64, u64, bool) {
    let (last, server_now) = contact_times(local_now);
    let possible = grace_allowed(last, *server_contact(), management_enabled());
    (last, server_now, possible)
}

/// Pure: a grace needs a known last contact (review F3) and the contact state's yes.
fn grace_allowed(last: u64, contact: ServerContact, polling_enabled: bool) -> bool {
    last > 0 && contact.grace_possible(polling_enabled)
}

// ---- review F2: logins admitted under the grace are reported once the server is back -----
//
// The session audit of a graced login cannot be delivered (the api host just gave no
// answer, that is what the grace means). Kept in a bounded list next to the config by the
// --server that admitted it, and posted after the next accepted poll.

const GRACE_AUDIT_MAX: usize = 50;
static GRACE_AUDIT_LOCK: Mutex<()> = Mutex::new(());
static GRACE_AUDIT_DELIVERING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn grace_audit_file() -> std::path::PathBuf {
    Config::path("nemo-grace-logins.json")
}

fn read_grace_audits() -> Vec<serde_json::Value> {
    std::fs::read_to_string(grace_audit_file())
        .ok()
        .and_then(|t| serde_json::from_str::<Vec<serde_json::Value>>(&t).ok())
        .unwrap_or_default()
}

fn write_grace_audits(list: &[serde_json::Value]) {
    let path = grace_audit_file();
    if list.is_empty() {
        std::fs::remove_file(&path).ok();
        return;
    }
    if let Ok(text) = serde_json::to_string(list) {
        if let Err(err) = write_small_file(&path, &text) {
            log::warn!("Nemo management: could not store a graced login for later reporting: {}", err);
        }
    }
}

/// Keep the newest GRACE_AUDIT_MAX entries.
fn bounded_push(list: &mut Vec<serde_json::Value>, v: serde_json::Value) {
    list.push(v);
    if list.len() > GRACE_AUDIT_MAX {
        let drop = list.len() - GRACE_AUDIT_MAX;
        list.drain(..drop);
    }
}

/// connection.rs: the live audit post of a login admitted under the outage grace FAILED
/// (the normal case: the api host just gave no answer). Kept, without the post's own
/// signature fields, and reported after the next accepted poll. Only the ticket-checking
/// process admits sessions, so only it writes this file. The lock is held for the
/// read-modify-write only (never across a network call).
pub(crate) fn queue_grace_audit(v: serde_json::Value) {
    let mut v = v;
    if let Some(map) = v.as_object_mut() {
        map.remove("device_key_pub");
        map.remove("device_key_sig");
    }
    v["graced_at"] = serde_json::json!(epoch_now());
    let _g = GRACE_AUDIT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut list = read_grace_audits();
    bounded_push(&mut list, v);
    write_grace_audits(&list);
}

/// Drop the entries in `delivered` from the queue as it is NOW (entries queued meanwhile
/// stay).
fn remove_delivered(current: Vec<serde_json::Value>, delivered: &[serde_json::Value]) -> Vec<serde_json::Value> {
    current.into_iter().filter(|e| !delivered.contains(e)).collect()
}

/// Post the queued graced logins on a thread, each signed on its own (the device proof
/// covers the second it was made, so the posts are spaced >= 1 s apart: one proof reused
/// for a batch reads as a replay to the server). Only the ticket-checking process (the
/// --server; the app on Android) delivers -- on Linux the window shares the config dir.
fn deliver_grace_audits() {
    if contact_role() != "server"
        || read_grace_audits().is_empty()
        || GRACE_AUDIT_DELIVERING.swap(true, std::sync::atomic::Ordering::SeqCst)
    {
        return;
    }
    std::thread::spawn(|| {
        let url = crate::get_audit_server(
            Config::get_option("api-server"),
            Config::get_option("custom-rendezvous-server"),
            "conn".to_owned(),
        );
        let pending = {
            let _g = GRACE_AUDIT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            read_grace_audits()
        };
        let mut delivered = Vec::new();
        if !url.is_empty() {
            for (i, entry) in pending.iter().enumerate() {
                if i > 0 {
                    std::thread::sleep(Duration::from_millis(1_100));
                }
                let (pk, sig) = nemo_device_sign("nemo-audit", &Config::get_id());
                if pk.is_empty() {
                    break;
                }
                let mut v = entry.clone();
                v["device_key_pub"] = serde_json::json!(pk);
                v["device_key_sig"] = serde_json::json!(sig);
                v["delivered_late"] = serde_json::json!(true);
                let ok = crate::post_request_sync(url.clone(), v.to_string(), "")
                    .ok()
                    .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
                    .map(|r| r.get("error").is_none())
                    .unwrap_or(false);
                if ok {
                    delivered.push(entry.clone());
                }
            }
        }
        if !delivered.is_empty() {
            let _g = GRACE_AUDIT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let left = remove_delivered(read_grace_audits(), &delivered);
            write_grace_audits(&left);
            log::info!(
                "Nemo management: reported {} login(s) admitted under the outage grace ({} left)",
                delivered.len(),
                left.len()
            );
        }
        GRACE_AUDIT_DELIVERING.store(false, std::sync::atomic::Ordering::SeqCst);
    });
}

/// Digest of everything an accepted response carries except its issue time: every option
/// VALUE (secrets too -- this never leaves memory), `allow_user_override` and
/// `terminate_sessions_before`. Independent of the HashMap's iteration order.
fn policy_content_digest(policy: &ManagementPolicy, terminate_sessions_before: u64) -> [u8; 32] {
    use hbb_common::sodiumoxide::crypto::hash::sha256;
    let mut entries: Vec<(&str, &str)> = policy
        .options
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    entries.sort_unstable();
    let mut bytes = Vec::new();
    bytes.push(policy.allow_user_override as u8);
    bytes.extend_from_slice(&terminate_sessions_before.to_le_bytes());
    // Length-prefixed, so no two different maps can encode to the same bytes.
    for (k, v) in entries {
        for s in [k, v] {
            bytes.extend_from_slice(&(s.len() as u64).to_le_bytes());
            bytes.extend_from_slice(s.as_bytes());
        }
    }
    sha256::hash(&bytes).0
}

// A2: reject a replayed/rolled-back policy. `now` is the client clock (epoch secs).
// Pure so it is unit-testable. Returns Ok(()) to accept, Err(reason) to refuse.
/// Persisted high-water mark of the last revocation we honoured, so the directive is
/// idempotent: the server keeps sending the same timestamp until it issues a new one,
/// and we must not re-kill sessions that were opened legitimately after we acted.
const OPTION_NEMO_TERMINATE_ACKED: &str = "nemo-terminate-acked";

fn terminate_acked() -> u64 {
    Config::get_option(OPTION_NEMO_TERMINATE_ACKED)
        .parse::<u64>()
        .unwrap_or(0)
}

fn apply_session_revocation(terminate_sessions_before: u64) {
    if terminate_sessions_before == 0 {
        return;
    }
    // Only the process that hosts the sessions may honour (and ack) a revocation. The
    // window process polls too (start_server(false) starts this client), and on Linux it
    // shares the config with the user's --server: when the window polled first it acked
    // the revocation with no session to close, and the --server then saw it as already
    // honoured -- Block / Cut never ended the session while a TBFDesk window was open
    // (lab, 2026-11-18: acked 07:14:21, the blocked session still running minutes later).
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    if !crate::common::is_server_running() {
        return;
    }
    let acked = terminate_acked();
    if terminate_sessions_before <= acked {
        return; // already honoured this one
    }
    // Record BEFORE acting. If the process dies mid-teardown the sessions are gone
    // with it anyway, whereas recording afterwards could re-fire the kill on every
    // poll if the write failed.
    Config::set_option(
        OPTION_NEMO_TERMINATE_ACKED.to_owned(),
        terminate_sessions_before.to_string(),
    );
    // Also on Android: a phone that is being controlled must drop its sessions when the
    // server revokes them, same as a desktop host. iOS has no host side (no server module).
    #[cfg(not(target_os = "ios"))]
    {
        let n = crate::server::terminate_all_authed_sessions(&format!(
            "server revoked sessions (terminate_sessions_before={terminate_sessions_before})"
        ));
        if n > 0 {
            log::warn!("Server-issued revocation closed {n} session(s)");
        }
    }
}

fn check_policy_freshness(issued_ts: u64, high_water: u64, now: u64) -> Result<(), String> {
    check_policy_freshness_within(issued_ts, high_water, now, POLICY_MAX_AGE_SECS, POLICY_MAX_FUTURE_SECS)
}

/// The age window for a policy: the fixed 600 s, widened when the server allows a larger
/// clock difference -- a client that far off still gets its poll accepted, so it must
/// also accept the policy that comes back (+60 s for the round trip). Anti-rollback
/// (high-water) is unaffected, so a wider window never lets an OLDER policy back in.
fn policy_freshness_window() -> (u64, u64) {
    let widened = server_clock_tolerance().map(|t| t.saturating_add(60)).unwrap_or(0);
    (POLICY_MAX_AGE_SECS.max(widened), POLICY_MAX_FUTURE_SECS.max(widened))
}

fn check_policy_freshness_within(
    issued_ts: u64,
    high_water: u64,
    now: u64,
    max_age: u64,
    max_future: u64,
) -> Result<(), String> {
    // R6-12: there is no backward-compatibility exemption. issued_ts is inside the
    // SIGNED payload, so a MITM cannot forge one by stripping the stamp off a current
    // response — but the previous `issued_ts == 0` bypass didn't defend against that;
    // it defended against breaking policy sync with a pre-A2 server that never sent a
    // stamp. This fleet no longer runs one, so the bypass only ever gave a captured
    // pre-A2 (or briefly-downgraded) response permanent, unaged replayability. A
    // missing stamp is now refused outright, the same as an out-of-window one.
    if issued_ts == 0 {
        return Err("policy has no issued_ts (unstamped/pre-rollback-protection responses are refused)".to_owned());
    }
    // Anti-rollback: never step to an OLDER policy than one we already applied.
    if issued_ts < high_water {
        return Err(format!(
            "policy issued_ts {issued_ts} is older than last-applied {high_water} (rollback/replay refused)"
        ));
    }
    // Absolute staleness: a captured fixed blob (issued_ts == high_water) ages out here,
    // so a MITM cannot pin the client to a stale-but-not-older policy indefinitely.
    if now.saturating_sub(issued_ts) > max_age {
        return Err(format!(
            "policy issued_ts {issued_ts} is stale (> {max_age}s old; replay refused)"
        ));
    }
    if issued_ts.saturating_sub(now) > max_future {
        return Err(format!(
            "policy issued_ts {issued_ts} is too far in the future (> {max_future}s; refused)"
        ));
    }
    Ok(())
}

// #43: what THIS process last did with a policy, reported on the next poll so the
// dashboard shows the policy actually applied (or refused, and why) instead of only the
// one the server assigns. Per process on purpose: the service and the user's window poll
// separately, and after a restart nothing is applied until the first poll lands.
#[derive(Clone, Debug, PartialEq, Serialize)]
struct PolicyRefusal {
    code: &'static str,
    issued_ts: u64,
    at: u64,
}

struct AppliedPolicyState {
    applied_ref: String,
    applied_at: u64,
    refused: Option<PolicyRefusal>,
}

static APPLIED_POLICY: Mutex<AppliedPolicyState> = Mutex::new(AppliedPolicyState {
    applied_ref: String::new(),
    applied_at: 0,
    refused: None,
});

fn epoch_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn note_policy_applied(policy_ref: &str) {
    {
        let mut s = APPLIED_POLICY.lock().unwrap();
        s.applied_ref = policy_ref.to_owned();
        s.applied_at = epoch_now();
        s.refused = None;
    }
    set_policy_problem("");
}

/// `code` is one of the fixed reasons the server knows (nemo_management::POLICY_REFUSAL_CODES);
/// nothing the server sent is echoed back.
fn note_policy_refused(code: &'static str, issued_ts: u64) {
    let now = epoch_now();
    APPLIED_POLICY.lock().unwrap().refused = Some(PolicyRefusal {
        code,
        issued_ts,
        at: now,
    });
    set_policy_problem(&policy_problem_for_refusal(code, issued_ts, now));
}

/// Why this machine is NOT running the server's current policy, for the window ("" = it
/// is). Without it a refused policy was silent: the client kept the last one it accepted
/// (by design -- a policy holds until a server replaces it), so e.g. a PC whose clock was an
/// hour off kept "outgoing connections disabled" long after the admin allowed it, and the
/// only trace was a log line. "code|detail": `stale|N` = this clock is N min ahead of the
/// server, `future|N` = N min behind, `failed|<error>` = the server could not be polled.
/// A plain, unmanaged option, so the window (which shows this process's options over IPC)
/// sees it.
pub const OPTION_NEMO_POLICY_PROBLEM: &str = "nemo-policy-problem";

/// Keys only a server policy may set -- never a stored setting, and no UI offers them.
/// They reach a window's option map from the policy (OVERWRITE), and a window saves its
/// WHOLE map on any settings change. `Config::set_options` drops only the keys the policy
/// holds at that very moment, so a save that landed while a policy was being swapped (or
/// before the cached one was restored at startup) stored e.g. outbound=N as a plain
/// setting. A policy only owns OVERWRITE, so nothing ever cleared that copy: the machine
/// stayed "outgoing connections disabled" after the admin allowed it, while the dashboard
/// showed the current policy applied (Ubuntu 26.04 field report, 2026-11-17).
fn is_policy_only_key(key: &str) -> bool {
    key == OPTION_NEMO_OUTBOUND_ENABLED
        || key == OPTION_NEMO_OUTBOUND_TARGETS
        || key == OPTION_NEMO_CLOCK_TOLERANCE
        // TBFDesk 1.4.28: what the window shows as the applied policy. A stored copy
        // would outlive a policy that no longer sends the key (a stale name or user).
        || key == OPTION_NEMO_POLICY_SOURCE
        || key == OPTION_NEMO_POLICY_NAME
        || key == OPTION_NEMO_LOGGED_IN_USER
        // 1.4.28: the SPA knock secrets live only in memory (secret_policy_keys masks them
        // in the cached blob); a stored plain copy -- a window save of the whole option map
        // -- would outlive the policy and survive a removal.
        || key == crate::nemo_direct::OPTION_KNOCK_KEY
        || key == crate::nemo_direct::OPTION_KNOCK_HMAC_KEY
        || key == crate::nemo_direct::OPTION_KNOCK_KEYS
        || crate::nemo_control::NEMO_CONTROL_SETTINGS.contains(&key)
}

/// Drop policy-only keys from a settings map before it is stored. `Config::set_options`
/// REPLACES the stored map, so this also removes a copy stored earlier.
pub(crate) fn strip_policy_only_keys(options: &mut HashMap<String, String>) {
    options.retain(|k, _| !is_policy_only_key(k));
}

/// Delete stray stored copies of policy-only keys: heals a machine that stored one, at
/// startup and on every applied policy, without anyone editing a config file.
fn scrub_stored_policy_only_keys() {
    let stored: Vec<String> = hbb_common::config::Config2::get()
        .options
        .keys()
        .filter(|k| is_policy_only_key(k))
        .cloned()
        .collect();
    for k in stored {
        log::warn!(
            "Nemo management: removed a stored copy of {} -- only the server policy may set it",
            k
        );
        Config::set_option(k, String::new());
    }
}

fn set_policy_problem(value: &str) {
    if Config::get_option(OPTION_NEMO_POLICY_PROBLEM) != value {
        Config::set_option(OPTION_NEMO_POLICY_PROBLEM.to_owned(), value.to_owned());
    }
}

/// Pure: the status text for a refusal. The policy's issue time is the SERVER's clock,
/// so for the freshness refusals the gap is this computer's clock error.
fn policy_problem_for_refusal(code: &str, issued_ts: u64, now: u64) -> String {
    let minutes = |secs: u64| (secs + 59) / 60;
    match code {
        "stale" => format!("stale|{}", minutes(now.saturating_sub(issued_ts))),
        "future" => format!("future|{}", minutes(issued_ts.saturating_sub(now))),
        _ => code.to_owned(),
    }
}

/// The poll itself failed (unreachable, refused by the server, ...). Shown only after
/// several in a row, so one network hiccup does not flash a warning; never replaces a
/// refusal reason recorded for the same attempt.
fn note_poll_failed(consecutive: u32, err: &str) {
    if consecutive < 3 {
        return;
    }
    let current = Config::get_option(OPTION_NEMO_POLICY_PROBLEM);
    if !current.is_empty() && !current.starts_with("failed|") {
        return;
    }
    let short: String = err.replace(['\n', '|'], " ").chars().take(160).collect();
    set_policy_problem(&format!("failed|{short}"));
}

/// Maps check_policy_freshness's refusal to its report code (unit-tested against it).
fn freshness_refusal_code(reason: &str) -> &'static str {
    if reason.contains("no issued_ts") {
        "unstamped"
    } else if reason.contains("older than last-applied") {
        "rollback"
    } else if reason.contains("too far in the future") {
        "future"
    } else if reason.contains("stale") {
        "stale"
    } else {
        "other"
    }
}

/// Options the user changed locally where the policy allowed it (allow_user_override):
/// names only, never values; never secrets or management/authorization keys.
fn overridden_policy_keys(policy: &ManagementPolicy) -> Vec<String> {
    if !policy.allow_user_override {
        return Vec::new();
    }
    let mut keys: Vec<String> = policy
        .options
        .iter()
        .filter(|(k, _)| {
            !secret_policy_keys().contains(&k.as_str())
                && !is_nemo_management_setting(k)
                && !k.starts_with("nemo-")
        })
        .filter(|(k, v)| match option_scope(k) {
            Some(ManagedOptionScope::Settings) => Config::get_option(k) != **v,
            Some(ManagedOptionScope::Local) => LocalConfig::get_option(k) != **v,
            _ => false,
        })
        .map(|(k, _)| k.clone())
        .collect();
    keys.sort();
    keys.truncate(64);
    keys
}

/// The report JSON (pure: role and override list passed in, for the unit tests).
fn policy_report_json(role: &str, overridden: &[String]) -> String {
    let s = APPLIED_POLICY.lock().unwrap();
    serde_json::json!({
        "role": role,
        "ref": s.applied_ref,
        "applied_at": s.applied_at,
        "refused": s.refused,
        "overridden": overridden,
    })
    .to_string()
}

fn build_policy_report() -> String {
    let role = if crate::common::is_server() { "service" } else { "ui" };
    policy_report_json(role, &overridden_policy_keys(&previous_policy()))
}

/// TBFDesk: re-apply the last policy this client ACCEPTED (cached in
/// `nemo-management-last-policy`, written only after verification, secrets replaced by a
/// placeholder) to the in-memory managed maps, before any poll. Without it every managed
/// restriction that lives only in those maps (outbound disabled / allowed targets,
/// company-network-only, the cert pin, ...) was gone after a restart until the first
/// SUCCESSFUL poll -- offline, or with the management API unreachable, indefinitely.
/// Lab 2026-11-09: policy "outbound disabled", client restarted with the server down ->
/// it connected anyway. The next successful poll replaces everything exactly as before.
/// Once per process; also called by the client's outbound check, because a session
/// process (Sciter --connect / --terminal) never starts the poll.
/// Deliberately NOT conditional on `management_enabled()`: the management dialog (both
/// UIs) lets the user untick "enabled" or blank the server, and the policy does not lock
/// those keys. Gating on them made "untick, restart" lift every restriction. A policy,
/// once accepted, holds until a SERVER replaces it; switching the poll off only stops
/// the updates.
pub(crate) fn restore_cached_policy() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        scrub_stored_policy_only_keys();
        scrub_cached_policy_secrets();
        // 1.4.28: a machine the server removed shows the provisioning card right away.
        if removed_marker_present() {
            crate::common::nemo_set_claim_status(crate::common::NEMO_CLAIM_REMOVED);
        }
        // Enablers that are past their life are not restored at all.
        expire_cached_enablers();
        let p = previous_policy();
        let mut n = 0;
        for (key, value) in &p.options {
            if value == MANAGED_SECRET_PLACEHOLDER
                || key == OPTION_NEMO_PERMANENT_PASSWORD
                || policy_key_denied(key)
            {
                continue;
            }
            if let Some(scope) = option_scope(key) {
                apply_policy_option(scope, key, value, p.allow_user_override);
                n += 1;
            }
        }
        if n > 0 {
            log::info!(
                "Nemo management: re-applied {} option(s) of the cached policy until the next poll",
                n
            );
        }
    });
}

pub(crate) fn start() {
    restore_cached_policy();
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        std::thread::spawn(|| {
            std::thread::sleep(Duration::from_secs(POLL_INITIAL_DELAY_SECS));
            let mut failures = 0u32;
            loop {
                if management_enabled() {
                    match sync_policy() {
                        Ok(_) => failures = 0,
                        Err(err) => {
                            log::warn!("Nemo management sync failed: {}", err);
                            failures = failures.saturating_add(1);
                            note_poll_failed(failures, &err.to_string());
                        }
                    }
                }
                // 1.4.28: also when polling is off or refused -- an enabler outlives the
                // server's word by at most CONTACT_TTL_SECS.
                expire_cached_enablers();
                std::thread::sleep(Duration::from_secs(POLL_INTERVAL_SECS));
            }
        });
    });
}

fn management_enabled() -> bool {
    Config::get_option(OPTION_NEMO_MANAGEMENT_ENABLED) == "Y"
        && !Config::get_option(OPTION_NEMO_MANAGEMENT_SERVER).trim().is_empty()
}

/// Scope (b) / Layer 1: turn the plain poll body into `{"sealed_request": "<b64>"}`
/// and nothing else. The sealed plaintext is the body we would have posted today, so
/// A1's `sealed_token` and everything else rides inside the envelope unchanged.
///
/// Layer 1 makes the envelope MANDATORY whenever a management public key is
/// configured (`mgmt_key_configured`), independent of the `nemo-sealed-request`
/// flag: the body carries the device signature and the session token, and a
/// plaintext fallback would hand both to a TLS-stripping MITM. So with a key present
/// a failed seal yields `None` — the caller skips this poll and retries next tick —
/// and never the plaintext body. This adds no brick surface: the only way sealing
/// fails with a key present is a key that get_rs_pk rejects, and that same key
/// already fails verified_payload, so policy sync was dead regardless.
///
/// Without a management key today's behaviour stands: the plain body; and if the
/// flag is set anyway, the B1 brick lesson applies — post the plain body and warn,
/// because losing policy sync forever is worse than a readable poll. (The flag still
/// gates /api/ab/get, see common::nemo_sealed_request_enabled.)
///
/// `seal` is injected rather than called directly so every branch is testable
/// without a management key in Config.
fn poll_request_body(
    plain: String,
    seal_enabled: bool,
    mgmt_key_configured: bool,
    seal: impl Fn(&str) -> Option<String>,
) -> Option<String> {
    if !seal_enabled && !mgmt_key_configured {
        return Some(plain);
    }
    match seal(&plain) {
        Some(sealed) => Some(serde_json::json!({ "sealed_request": sealed }).to_string()),
        None if mgmt_key_configured => None,
        None => {
            log::warn!("Nemo management: nemo-sealed-request is set but this client cannot seal the poll (no management public key?); posting the unsealed body");
            Some(plain)
        }
    }
}

// Layer 1: an unprovisioned machine is refused on every poll (every 30s); the line
// that says what to do is printed at most once per DEVICE_KEY_REJECTION_LOG_INTERVAL
// so the log stays readable. std Mutex, not tokio: the poll loop is a plain thread.
const DEVICE_KEY_REJECTION_LOG_INTERVAL: Duration = Duration::from_secs(60);
static LAST_DEVICE_KEY_REJECTION_LOG: Mutex<Option<Instant>> = Mutex::new(None);

fn device_key_rejection_log_due() -> bool {
    // A poisoned lock means a panic elsewhere, not a throttling decision: log anyway.
    let Ok(mut last) = LAST_DEVICE_KEY_REJECTION_LOG.lock() else {
        return true;
    };
    rejection_log_due(&mut last, Instant::now(), DEVICE_KEY_REJECTION_LOG_INTERVAL)
}

// Pure so the throttle is unit-testable: true (and records `now`) when no line has
// been printed within `interval`.
fn rejection_log_due(last: &mut Option<Instant>, now: Instant, interval: Duration) -> bool {
    if let Some(t) = *last {
        if now.duration_since(t) < interval {
            return false;
        }
    }
    *last = Some(now);
    true
}

// The server's ApiError shape is `{"error": "<message>"}`; surface that verbatim so
// the operator reads the server's own reason. Anything else (an intermediary's HTML
// page, an empty body) is bounded so it cannot flood the log.
fn http_error_message(body: &str) -> String {
    serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .and_then(|v| v.get("error")?.as_str().map(str::to_owned))
        .unwrap_or_else(|| body.chars().take(200).collect())
}

/// TBFDesk 1.4.28: the policy line THIS OS user's poll applied, in the per-OS-user
/// LocalConfig (read in-process by the Flutter window, nemo_policy.dart). The window's
/// option map mirrors the SERVICE's options, and the Windows SYSTEM --server (Linux: a
/// --server whose token is cached from its own start) polls without this user's token
/// -- the same reason as nemo_control::LOCAL_USER_TICKET.
const LOCAL_USER_POLICY_SOURCE: &str = "nemo-user-policy-source";
const LOCAL_USER_POLICY_NAME: &str = "nemo-user-policy-name";
const LOCAL_USER_POLICY_USER: &str = "nemo-user-policy-user";

/// "" for all three when the poll carried no user or the sign-in is dropped. Never from
/// the --server: its in-memory LocalConfig is not this window's.
fn remember_user_policy(source: &str, name: &str, user: &str) {
    if crate::common::is_server() {
        return;
    }
    for (key, value) in [
        (LOCAL_USER_POLICY_SOURCE, source),
        (LOCAL_USER_POLICY_NAME, name),
        (LOCAL_USER_POLICY_USER, user),
    ] {
        if LocalConfig::get_option(key) != value {
            LocalConfig::set_option(key.to_owned(), value.to_owned());
        }
    }
}

fn sync_policy() -> ResultType<()> {
    // 1.4.28 outage grace: every poll counts as an attempt; its outcome (answer / no answer
    // / skipped, when dropped undecided) is recorded below.
    let mut outcome = PollOutcome::start();
    let server = Config::get_option(OPTION_NEMO_MANAGEMENT_SERVER);
    let public_key = Config::get_option(OPTION_NEMO_MANAGEMENT_PUBLIC_KEY);
    let id = Config::get_id();
    if id.is_empty() {
        bail!("client id is not ready");
    }
    // Identity-based policy: send the logged-in user's token so the server returns that
    // user's policy (empty when nobody is logged in). A1: seal it to the mgmt key so a
    // MITM on the poll channel cannot read the session token; fall back to plaintext only
    // when no mgmt key is configured (then TLS is the sole protection).
    let polled_token = LocalConfig::get_option("access_token");
    let access_token = polled_token.clone();
    let (access_token, sealed_token) = if access_token.is_empty() {
        (String::new(), String::new())
    } else {
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let blob = serde_json::json!({ "token": access_token, "ts": ts }).to_string();
        match crate::common::nemo_seal_to_mgmt_key(blob.as_bytes()) {
            Some(sealed) => (String::new(), sealed),
            None => (access_token, String::new()),
        }
    };
    let request = ClientPolicyRequest {
        id: id.clone(),
        uuid: crate::common::encode64(hbb_common::get_uuid()),
        policy_version: Config::get_option(OPTION_NEMO_MANAGEMENT_LAST_POLICY),
        access_token,
        sealed_token,
        // Report our hostname so the server can label the address book.
        hostname: crate::common::hostname(),
        device_key_pub: String::new(),
        device_key_sig: String::new(),
        sealed: String::new(),
        client_version: crate::VERSION.to_owned(),
        client_ui: crate::common::NEMO_UI_KIND.to_owned(),
        applied_policy: String::new(),
        applied_policy_sig: String::new(),
    };
    let (device_key_pub, device_key_sig) = nemo_sign_poll(&id);
    // Layer 1: remembered so the server's refusal can be explained below. The poll
    // still goes out WITHOUT a device key — the server records this peer's auth mode
    // ("default") for the Peers dashboard before it refuses, and that column is the
    // rollout instrument.
    let has_device_key = !device_key_pub.is_empty();
    // Only advertise seal support when we actually hold a device key to unseal with.
    let sealed = if device_key_pub.is_empty() {
        String::new()
    } else {
        "v1".to_owned()
    };
    // #43: report what this process did with the last policy -- only with a device key,
    // because the server trusts the report only under its signature.
    let (applied_policy, applied_policy_sig) = if has_device_key {
        let report = build_policy_report();
        let sig = crate::common::nemo_device_sign_report(&id, &report);
        if sig.is_empty() { (String::new(), String::new()) } else { (report, sig) }
    } else {
        (String::new(), String::new())
    };
    let request = ClientPolicyRequest {
        device_key_pub,
        device_key_sig,
        sealed,
        applied_policy,
        applied_policy_sig,
        ..request
    };
    let mgmt_key_configured = !public_key.trim().is_empty();
    let Some(body) = poll_request_body(
        serde_json::to_string(&request)?,
        crate::common::nemo_sealed_request_enabled(),
        mgmt_key_configured,
        crate::common::nemo_seal_envelope,
    ) else {
        // Layer 1: a management key is configured, so the envelope is mandatory and
        // the plaintext body must not go out. The body is always a serialized struct,
        // so the only cause left is the key itself.
        let cause = if crate::common::get_rs_pk(public_key.trim()).is_none() {
            "nemo-management-public-key is not a valid Ed25519 public key"
        } else {
            "sealing to the management public key failed"
        };
        log::error!(
            "Nemo management: Layer 1 requires the poll to be sealed while a management public key is configured, but {}; skipping this poll (not posting plaintext), retrying next tick",
            cause
        );
        bail!("poll skipped: sealed envelope required but could not be built ({cause})");
    };
    let headers = serde_json::json!({
        "Accept": "application/json",
        "Content-Type": "application/json"
    })
    .to_string();
    let raw = match crate::common::http_request_sync(
        policy_url(&server),
        "post".to_owned(),
        Some(body),
        headers,
    ) {
        Ok(raw) => {
            outcome.answered();
            raw
        }
        Err(err) => {
            outcome.no_answer();
            return Err(err);
        }
    };
    let http: HttpResponse = serde_json::from_str(&raw)?;
    // 1.4.28: a SIGNED "removed" notice (HTTP 410). An unsigned 404/403 drops nothing --
    // the 7-day enabler expiry handles a server that just stops answering.
    if http.status_code == 410 {
        match verify_removed_notice(
            &http.body,
            &public_key,
            &id,
            policy_issued_ts_high_water(),
            epoch_now(),
            contact_tolerance(),
            policy_freshness_window().0,
        ) {
            Ok(issued_ts) => {
                apply_removed_notice(issued_ts);
                return Ok(());
            }
            Err(why) => log::warn!("Nemo management: ignored a removed notice: {}", why),
        }
    }
    if http.status_code != 200 {
        let server_msg = http_error_message(&http.body);
        // Name the refusal's real reason in the window (refused_poll_problem); the clock
        // only when it is that reason.
        let skew = clock_skew_secs(&http.headers, epoch_now());
        if let Some(problem) =
            refused_poll_problem(http.status_code, &server_msg, has_device_key, skew)
        {
            set_policy_problem(&problem);
        }
        // Layer 1: the server refuses (403) a poll without a valid, PINNED device
        // signature. Keyed off the status + our own key presence, not the server's
        // wording, so a reworded message cannot silence it; the wording is echoed.
        if http.status_code == 403 && !has_device_key {
            if device_key_rejection_log_due() {
                log::error!(
                    "Nemo management: the server REFUSED this client's poll (HTTP 403: {}) and NO DEVICE KEY is provisioned on this machine. Layer 1 requires one: import the device key issued for this machine (main window -> Import device key, or the licence-name bootstrap). Policy sync is blocked until then. (repeats at most once per minute)",
                    server_msg
                );
            }
            // Ok, not bail!: the throttled line above IS the report. An Err here
            // would make start() print an unthrottled warn every 30s on top of it
            // and defeat the once-per-minute rule.
            return Ok(());
        }
        // M1-CLAIM: the server distinguishes "your key is wrong" from "your key is
        // right, but a human has not confirmed this machine yet". Matched on the
        // server's two refusal constants (nemo_management::DEVICE_KEY_CLAIM_PENDING /
        // _DENIED) because a 403 alone cannot tell the two apart -- and telling the user
        // to re-import a perfectly good key, which is what the branch below used to say,
        // sends them to fix the one thing that is not broken.
        let lowered = server_msg.to_ascii_lowercase();
        if http.status_code == 403 && lowered.contains("awaiting operator confirmation") {
            crate::common::nemo_set_claim_status(crate::common::NEMO_CLAIM_PENDING);
            if device_key_rejection_log_due() {
                log::warn!(
                    "Nemo management: this machine's device key is not bound to an id yet. The server has the request (HTTP 403: {}) and this client stays refused until an administrator approves it in the dashboard (Peers, or Settings -> Device keys). Nothing to fix here. (repeats at most once per minute)",
                    server_msg
                );
            }
            // Ok, not bail!: the throttled line is the whole report, and this is a
            // normal step of provisioning rather than an error to retry louder.
            return Ok(());
        }
        if http.status_code == 403 && lowered.contains("claim was denied") {
            crate::common::nemo_set_claim_status(crate::common::NEMO_CLAIM_DENIED);
            switch_off_auto_update("an administrator denied this machine's device-key claim (not managed)");
            if device_key_rejection_log_due() {
                log::error!(
                    "Nemo management: an administrator DENIED this machine's device-key claim (HTTP 403: {}). It will not ask again: the denial has to be cleared, or a new key issued, in the dashboard. (repeats at most once per minute)",
                    server_msg
                );
            }
            return Ok(());
        }
        if http.status_code == 403 && lowered.contains("device key") {
            // We DO hold a device key and the server still refused it: either this clock
            // is outside the window the server checks the key's signature with (servers up
            // to 1.1.20: 60 s ahead, hard-coded), or the key is not the one pinned for this
            // id (rotated, re-provisioned, deleted, or never pinned).
            if let Some(clock) = skew.and_then(|s| clock_problem_within(s, None)) {
                bail!(
                    "management server refused this client's device key (HTTP 403: {}) -- this computer's clock is off ({}, server Date header), outside the window the server accepts the key's signature in; fix the clock (automatic date and time)",
                    server_msg,
                    clock
                );
            }
            bail!(
                "management server refused this client's device key (HTTP 403: {}). The key on this machine is not the one pinned for id {} — re-pin it in the dashboard's Device keys panel or import the currently pinned key",
                server_msg,
                id
            );
        }
        bail!(
            "management server returned HTTP {} ({})",
            http.status_code,
            server_msg
        );
    }
    // M1-CLAIM: the server accepted this poll, so whatever claim was pending is settled.
    crate::common::nemo_set_claim_status(crate::common::NEMO_CLAIM_NONE);
    let response: ClientPolicyResponse = serde_json::from_str(&http.body)?;
    let was_sealed = response.sealed_payload.is_some();
    // #43: every refusal from here on is a policy the server DID hand over and this client
    // would not take -- exactly what the dashboard could not see. Recorded with a fixed
    // reason code and reported on the next poll.
    let payload = match verified_payload(response, public_key.trim()) {
        Ok(payload) => payload,
        Err(err) => {
            note_policy_refused("signature", 0);
            return Err(err);
        }
    };
    // Anti-downgrade ratchet: once we have received a sealed response, a later
    // UNSEALED one means a MITM stripped the seal — refuse it. (A server that
    // genuinely stops sealing would also stop pushing secrets, but we must not let
    // an attacker choose the plaintext path for us.)
    if was_sealed {
        engage_policy_seal_ratchet();
    } else if policy_seal_ratchet_engaged() {
        // B1: only enforce the ratchet while we STILL hold a device key. Without one we
        // cannot unseal anyway, so a plaintext response is legitimate (config reset / key
        // removed) — refusing it forever would brick policy sync. With a key present, an
        // unsealed response is the downgrade signal, so refuse it.
        if crate::common::nemo_device_ed25519().is_some() {
            note_policy_refused("downgrade", payload.issued_ts);
            bail!("management policy response was not sealed but this client holds a device key and requires sealing (possible downgrade attack). If this client was intentionally deprovisioned, clear option nemo-policy-seal-seen or re-pin its device key.");
        }
        log::warn!("Nemo management: seal ratchet was engaged but no device key is present now; accepting plaintext policy and clearing the ratchet");
        Config::set_option(OPTION_NEMO_POLICY_SEAL_SEEN.to_owned(), String::new());
    }
    if payload.id != id {
        note_policy_refused("id-mismatch", payload.issued_ts);
        bail!("management policy id mismatch");
    }
    // A2: anti-replay / anti-rollback. The response is authenticated (signature verified
    // above), but a MITM can REPLAY an old authentic response to roll security state
    // backward (revert a rotated password, clear the blocklist, drop require-encrypted).
    // Reject anything older than the newest policy we have applied, and age out a fixed
    // stale blob. Applies to sealed and plaintext responses alike (issued_ts is signed).
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let high_water = policy_issued_ts_high_water();
    let (max_age, max_future) = policy_freshness_window();
    if let Err(reason) =
        check_policy_freshness_within(payload.issued_ts, high_water, now, max_age, max_future)
    {
        note_policy_refused(freshness_refusal_code(&reason), payload.issued_ts);
        bail!("management policy rejected: {reason}");
    }
    // check_policy_freshness already refused issued_ts == 0, so this is always > 0.
    // The in-memory high-water advances on every accepted poll; the disk copy only when
    // the content changed (IssuedTsTracker) -- the stamp itself moves on every poll, and
    // writing it each time was a config write + root sync every 30 s. Still BEFORE
    // apply_policy, as before: a crash mid-apply must not leave the new content cached
    // with the old high-water on disk.
    let content = policy_content_digest(&payload.policy, payload.terminate_sessions_before);
    let persisted = persisted_policy_issued_ts();
    let persist = issued_ts_tracker().accept(payload.issued_ts, content, persisted);
    note_server_contact(payload.issued_ts, now);
    // 1.4.28: a verified, accepted policy ends a removed state (re-provisioned).
    clear_removed_marker();
    deliver_grace_audits();
    if let Some(ts) = persist {
        Config::set_option(OPTION_NEMO_POLICY_ISSUED_TS.to_owned(), ts.to_string());
    }
    // Read the two signals before apply_policy() consumes the payload. The server
    // inserts `nemo-logged-in-user` iff it resolved our token to a live session,
    // and inserts `nemo-require-login=Y` only on the no-user path. So "require
    // login, but the server saw no user" means our token was NOT recognised.
    // Session revocation. Deliberately acted on BEFORE apply_policy: if an operator
    // cut this device, the sessions should drop even if applying the rest of the
    // policy were to fail. Idempotent via a persisted high-water mark, so a repeated
    // poll carrying the same value does not keep killing freshly-opened sessions.
    apply_session_revocation(payload.terminate_sessions_before);
    let server_saw_user = payload.policy.options.contains_key("nemo-logged-in-user");
    let server_requires_login = payload
        .policy
        .options
        .get("nemo-require-login")
        .map_or(false, |v| v == "Y");
    let control_ticket = payload
        .policy
        .options
        .get(crate::nemo_control::OPTION_CONTROL_TICKET)
        .cloned()
        .unwrap_or_default();
    let published_version = payload
        .policy
        .options
        .get(OPTION_NEMO_UPDATE_VERSION)
        .cloned()
        .unwrap_or_default();
    // TBFDesk 1.4.28: the policy line this poll applies, for remember_user_policy.
    let shown_source = payload
        .policy
        .options
        .get(OPTION_NEMO_POLICY_SOURCE)
        .cloned()
        .unwrap_or_default();
    let shown_name = payload
        .policy
        .options
        .get(OPTION_NEMO_POLICY_NAME)
        .cloned()
        .unwrap_or_default();
    let shown_user = payload
        .policy
        .options
        .get(OPTION_NEMO_LOGGED_IN_USER)
        .cloned()
        .unwrap_or_default();
    let policy_ref = payload.policy_ref.clone();
    let issued_ts = payload.issued_ts;
    let mut policy = payload.policy;
    // 1.4.29: automatic updates only on MANAGED machines -- ones whose poll proved an
    // approved device key, which is exactly when the server seals the answer. A policy
    // that arrives unsealed (server key only; a server with "Require a provisioned device
    // key" off) cannot switch them on, whatever it says. Server 1.1.22 withholds the key
    // itself; this covers older servers.
    note_auto_update_withheld(withhold_auto_update_unless_managed(&mut policy, was_sealed));
    if let Err(err) = apply_policy(policy) {
        note_policy_refused("apply-failed", issued_ts);
        return Err(err);
    }
    note_policy_applied(&policy_ref);
    // This process polled with this OS user's token (or none): its ticket is that user's.
    crate::nemo_control::remember_user_ticket(&control_ticket);
    // TBFDesk 1.4.28: the window mirrors the SERVICE's options, and the SYSTEM --server
    // polls without this user's token (nemo_control LOCAL_USER_TICKET); keep what THIS
    // user's poll applied per OS user.
    remember_user_policy(&shown_source, &shown_name, &shown_user);
    nudge_updater(&published_version);
    // Stale-session self-heal: we polled WITH a token, yet the server signalled
    // require-login and did not recognise us (server restart wiped its in-memory
    // sessions, or the user was disabled/expired). Drop the dead token so the UI
    // login gate returns instead of the client believing it is still signed in.
    // Race-safe: only clear if the stored token is still exactly the one we polled
    // with, so a login that completed during this request is never discarded.
    if server_requires_login
        && !server_saw_user
        && !polled_token.is_empty()
        && LocalConfig::get_option("access_token") == polled_token
    {
        log::info!("Nemo management: session token rejected by server; clearing stale login");
        LocalConfig::set_option("access_token".to_owned(), String::new());
        crate::nemo_control::remember_user_ticket("");
        remember_user_policy("", "", ""); // TBFDesk 1.4.28
        crate::ui_interface::refresh_options();
    }
    Ok(())
}

/// Server-driven rollout: a published version newer than this build. Once per version
/// per process:
/// - the installed service process (Windows, Linux) with automatic updates on asks the
///   updater to check now instead of at its next daily check; the updater fetches and
///   verifies the signed manifest, hashes the file, asks the user, and installs only
///   outside sessions;
/// - any other process (the user's main window) refreshes the offer, so the window can
///   say that an update exists.
fn nudge_updater(published: &str) {
    static LAST: Mutex<String> = Mutex::new(String::new());
    if published.is_empty()
        || hbb_common::get_version_number(published) <= hbb_common::get_version_number(crate::VERSION)
    {
        return;
    }
    let Ok(mut last) = LAST.lock() else { return };
    if *last == published {
        return;
    }
    *last = published.to_owned();
    drop(last);
    #[cfg(any(target_os = "windows", target_os = "linux"))]
    if crate::platform::is_installed() && crate::is_server() {
        if Config::get_option(OPTION_NEMO_AUTO_UPDATE) == "Y" {
            log::info!("Nemo update {} published (this build {}): checking now", published, crate::VERSION);
            hbb_common::allow_err!(crate::updater::manually_check_update());
        }
        return;
    }
    std::thread::spawn(|| hbb_common::allow_err!(crate::common::do_check_software_update()));
}

fn verified_payload(
    response: ClientPolicyResponse,
    public_key: &str,
) -> ResultType<ClientPolicyPayload> {
    if public_key.is_empty() {
        // Nemo hardening (S1): refuse unsigned policy. Without a configured
        // management public key the client cannot verify the server, so an
        // unsigned payload is forgeable (a MITM could push a password or
        // enable remote config). `nemo-management-allow-unsigned=Y` is a
        // dev/lab-only escape hatch that is compiled out of release builds.
        if nemo_allow_unsigned_policy() {
            log::warn!("Nemo management public key empty; applying UNSIGNED policy (dev override)");
            // A sealed response cannot be honoured without a signing key to verify
            // it against; only the plaintext dev path is meaningful here.
            if let Some(payload) = response.payload {
                return Ok(payload);
            }
            bail!("sealed policy response but no management public key to verify it");
        }
        bail!("management public key not configured; refusing unsigned policy");
    }
    let pk = crate::common::get_rs_pk(public_key).ok_or_else(|| anyhow!("invalid public key"))?;
    // S-B/S-DUALKEY step 3: sealed response — unseal to the device key, THEN verify
    // the Ed25519 signature that was sealed inside (sign-then-seal). This keeps the
    // exact S1 anti-forgery property (a MITM cannot forge policy) while adding
    // confidentiality (a MITM cannot read the pushed password / peer list).
    if let Some(sealed_b64) = response.sealed_payload.as_deref() {
        let opened = nemo_unseal_with_device_key(sealed_b64)
            .ok_or_else(|| anyhow!("could not unseal management policy response to device key"))?;
        let payload = sign::verify(&opened, &pk)
            .map_err(|_| anyhow!("sealed policy signature mismatch"))?;
        return serde_json::from_slice(&payload)
            .context("invalid sealed management payload");
    }
    let Some(_payload) = &response.payload else {
        bail!("management response has neither a signed nor a sealed payload");
    };
    if response.signed_payload.is_empty() {
        bail!("management response is unsigned");
    }
    let signed = crate::common::decode64(&response.signed_payload)?;
    let payload = sign::verify(&signed, &pk).map_err(|_| anyhow!("signature mismatch"))?;
    serde_json::from_slice(&payload).context("invalid signed management payload")
}

// L-fix: the unsigned-policy escape hatch must not exist in release builds. In a
// debug build it is still a runtime opt-in (`nemo-management-allow-unsigned=Y`).
#[cfg(debug_assertions)]
fn nemo_allow_unsigned_policy() -> bool {
    Config::get_option("nemo-management-allow-unsigned") == "Y"
}
#[cfg(not(debug_assertions))]
fn nemo_allow_unsigned_policy() -> bool {
    false
}

fn apply_policy(policy: ManagementPolicy) -> ResultType<()> {
    let previous = previous_policy();
    clear_applied_policy(&previous);
    scrub_stored_policy_only_keys();
    // Persist STARTUP-CRITICAL connectivity options durably HERE — after the
    // previous policy's copy has been cleared from the in-memory OVERWRITE map and
    // BEFORE the loop below re-applies it — because is_option_can_save() refuses to
    // persist a key that is currently in OVERWRITE. Without this these live only in
    // OVERWRITE (empty at startup and briefly during each poll), so at launch,
    // before the first poll, the client cannot reach the server: `api-server` falls
    // back to the default http://<host>:21114 derivation, and `allow-insecure-tls-
    // fallback` is off so TLS to the self-signed https API is rejected
    // ("untrusted root"). Reading them back later still prefers the OVERWRITE
    // (managed) value; this is only the durable startup fallback.
    for k in [
        "api-server",
        "allow-insecure-tls-fallback",
    ] {
        if let Some(v) = policy.options.get(k) {
            if !v.trim().is_empty() {
                Config::set_option(k.to_owned(), v.clone());
            }
        }
    }
    // Scope (b)/(c) flags — same startup-critical reason as the block above (the
    // rendezvous mediator comes up ~10s before the first poll, so an OVERWRITE-only
    // value is off on every boot) and the same placement constraint, only more
    // sharply: unlike "nemo-require-login" these two ARE in NEMO_MANAGEMENT_SETTINGS,
    // so once the loop below has put them into OVERWRITE_SETTINGS, is_option_can_save()
    // would refuse the write and set_option would DELETE the persisted copy instead.
    // Hence here, between the clear and the re-apply.
    // unwrap_or_default() is deliberate and must stay: a policy that STOPS sending the
    // key CLEARS it, which is the un-brick path for a fleet locked out by its own flag.
    for k in [
        OPTION_NEMO_SEALED_REQUEST,
        OPTION_NEMO_REQUIRE_SECURE_RENDEZVOUS,
        // Auto-update: the updater must know at startup whether it may run, and a
        // policy that stops sending the key must switch it OFF — same clear-on-omit.
        OPTION_NEMO_AUTO_UPDATE,
    ] {
        Config::set_option(
            k.to_owned(),
            policy.options.get(k).cloned().unwrap_or_default(),
        );
    }
    // Review finding: the cert pin used to be write-once — set only when non-empty, with
    // no way to clear it. One malformed or hostile value permanently killed the only
    // channel that could deliver a correction (policy arrives over the pinned URL), and
    // it survived reboots. Now it has the same clear-on-omit semantics as the flags
    // above, and a value that is not a SHA-256 fingerprint is refused rather than stored.
    {
        let k = "nemo-api-cert-fingerprint";
        let v = policy.options.get(k).cloned().unwrap_or_default();
        let v = if v.trim().is_empty() {
            String::new()
        } else if crate::common::parse_fingerprint_hex(v.trim()).is_some() {
            v
        } else {
            log::warn!(
                "Nemo management: ignoring malformed {} (expected 64 hex digits); leaving the pin unset",
                k
            );
            String::new()
        };
        Config::set_option(k.to_owned(), v);
    }
    apply_permanent_password(&policy);
    for (key, value) in &policy.options {
        if key == OPTION_NEMO_PERMANENT_PASSWORD {
            continue;
        }
        if policy_key_denied(key) {
            log::warn!(
                "Nemo management: refusing policy key '{}' — it is not applicable to a managed client (see POLICY_DENIED_KEYS)",
                key
            );
            continue;
        }
        if let Some(scope) = option_scope(key) {
            apply_policy_option(scope, key, value, policy.allow_user_override);
        }
    }
    // Canonical (sorted) text, so an unchanged policy is an unchanged value and
    // set_option skips the write -- see canonical_policy_json.
    Config::set_option(
        OPTION_NEMO_MANAGEMENT_LAST_POLICY.to_owned(),
        canonical_policy_json(&policy_for_storage(&policy))?,
    );
    // Persist the require-login flag durably so the UI login gate is correct at
    // the very next startup, before the first policy poll completes (avoids a
    // flash of the full UI when login is required).
    Config::set_option(
        "nemo-require-login".to_owned(),
        policy
            .options
            .get("nemo-require-login")
            .cloned()
            .unwrap_or_default(),
    );
    // S-A: persist the require-encrypted-session flag so the peer handshake can
    // read it (controller refuses plaintext fallback; controlled refuses an
    // unencrypted session) from the very next connection.
    // The flag now DEFAULTS ON — common.rs::nemo_require_encrypted_session treats
    // anything but an explicit "N" as "required" — so this unwrap_or_default() is
    // fail-closed: a policy that STOPS sending the key returns the machine to
    // "encryption required", it does not re-open the plaintext fallback. Turning
    // the fallback back on takes an explicit, signed "N". Do not "fix" this into
    // a skip-on-absent: clearing must land on the safe side.
    Config::set_option(
        "nemo-require-encrypted-session".to_owned(),
        policy
            .options
            .get("nemo-require-encrypted-session")
            .cloned()
            .unwrap_or_default(),
    );
    // #3-push: persist the address-book version so the UI can notice an ACL change
    // on the next poll and re-fetch the address book (no dedicated push channel).
    Config::set_option(
        "nemo-ab-version".to_owned(),
        policy
            .options
            .get("nemo-ab-version")
            .cloned()
            .unwrap_or_default(),
    );
    // #2: persist the pushed blocklist of source IDs so the controlled side can
    // reject an incoming connection from a blocked peer even if that peer bypasses
    // the server (direct/modified client). Signed, so it can't be forged.
    Config::set_option(
        "nemo-blocked-ids".to_owned(),
        policy
            .options
            .get("nemo-blocked-ids")
            .cloned()
            .unwrap_or_default(),
    );
    // B: persist the signed `{id -> Ed25519 pubkey}` map so a controller can verify a
    // direct-IP peer's SignedId (server-anchored encryption with no rendezvous broker).
    // Signed by the same server key trusted as rs_pk, so it can't be forged.
    Config::set_option(
        "nemo-peer-keys".to_owned(),
        policy
            .options
            .get("nemo-peer-keys")
            .cloned()
            .unwrap_or_default(),
    );
    crate::ui_interface::refresh_options();
    Ok(())
}

/// The cached policy as stored in `nemo-management-last-policy`: the `ManagementPolicy`
/// shape (so `previous_policy()` reads old and new blobs alike) with the option keys
/// SORTED. `options` is a HashMap deserialised fresh from every poll, and a HashMap
/// serialises in a different order per instance, so the very same policy came out as a
/// different string each time and `Config::set_option` -- which skips an unchanged value
/// -- stored TBFDesk2.toml on every 30 s poll (and, on Linux/macOS, the user's `--server`
/// then synced the whole config to root: "config updated, sync to root").
fn canonical_policy_json(policy: &ManagementPolicy) -> serde_json::Result<String> {
    #[derive(Serialize)]
    struct Canonical<'a> {
        allow_user_override: bool,
        options: BTreeMap<&'a str, &'a str>,
    }
    serde_json::to_string(&Canonical {
        allow_user_override: policy.allow_user_override,
        options: policy
            .options
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect(),
    })
}

fn previous_policy() -> ManagementPolicy {
    serde_json::from_str::<ManagementPolicy>(&Config::get_option(
        OPTION_NEMO_MANAGEMENT_LAST_POLICY,
    ))
    .unwrap_or_default()
}

// Review finding (CRITICAL): apply_policy forwards any key that `option_scope` accepts,
// which is every member of hbb_common's KEYS_SETTINGS — including `allow-auto-update`.
// The updater it enables does NOT update this fork: the version URL is hardcoded to
// upstream (`hbb_common/src/lib.rs`, api.rustdesk.com), so a single pushed policy makes
// every Windows workstation silently install stock RustDesk over the hardened build with
// a privileged installer. That removes the login gate, sealed login, signed policy,
// blocked-ids, the cert pin and the licence-named-exe provisioning in one step, and it
// survives the compromise — no key rotation or server rebuild undoes it.
//
// A managed fleet is updated by the operator's own deployment tooling, never by a key a
// policy can set, so these keys are refused here. This is the security boundary: it must
// live on the client, because a compromised server cannot be trusted to omit the key.
// NOTE: the dashboard still offers an "Auto update" checkbox; it is now inert for managed
// clients and should be removed server-side too.
const POLICY_DENIED_KEYS: &[&str] = &["allow-auto-update", "auto-update-check-interval"];

fn policy_key_denied(key: &str) -> bool {
    POLICY_DENIED_KEYS.contains(&key)
}

fn apply_permanent_password(policy: &ManagementPolicy) {
    let Some(password) = policy.options.get(OPTION_NEMO_PERMANENT_PASSWORD) else {
        return;
    };
    if crate::common::is_server() {
        // Re-asserted on every poll (set_permanent_password writes nothing when the stored
        // hash already matches); only an actual change is worth a log line.
        let before = Config::get_local_permanent_password_storage_and_salt();
        Config::set_permanent_password(password);
        if Config::get_local_permanent_password_storage_and_salt() != before {
            log::info!("Nemo management applied incoming access password");
        }
    } else if crate::ui_interface::set_permanent_password_with_result(password.to_owned()) {
        log::info!("Nemo management applied incoming access password through IPC");
    } else {
        log::warn!("Nemo management failed to apply incoming access password");
    }
}

fn policy_for_storage(policy: &ManagementPolicy) -> ManagementPolicy {
    let mut stored = policy.clone();
    for key in secret_policy_keys() {
        if stored.options.contains_key(*key) {
            stored
                .options
                .insert((*key).to_owned(), MANAGED_SECRET_PLACEHOLDER.to_owned());
        }
    }
    stored
}

fn secret_policy_keys() -> &'static [&'static str] {
    &[
        OPTION_NEMO_PERMANENT_PASSWORD,
        keys::OPTION_DEFAULT_CONNECT_PASSWORD,
        keys::OPTION_PROXY_PASSWORD,
        keys::OPTION_PRESET_ADDRESS_BOOK_PASSWORD,
        // The SPA keys are shared secrets with the fwknopd on the edge: anyone holding
        // them can open the forwarded port for themselves. They are applied live (into
        // the in-memory policy maps) but masked out of the blob we persist, so a stolen
        // config file does not hand over the fleet's knock. The cost is that a freshly
        // started client cannot knock until its first poll lands (~10s), and until then
        // its direct attempts fall back to the relay — which is the right trade.
        crate::nemo_direct::OPTION_KNOCK_KEY,
        crate::nemo_direct::OPTION_KNOCK_HMAC_KEY,
        // 1.4.28: the per-target knock keys too -- the same secrets, one pair per target.
        crate::nemo_direct::OPTION_KNOCK_KEYS,
    ]
}

/// 1.4.28: rewrite a cached policy blob that still holds a secret in clear (written by an
/// older build, e.g. nemo-knock-keys before 1.4.28). Runs once per process start; on Linux
/// the user --server's config is then synced to root's as usual.
fn scrub_cached_policy_secrets() {
    let raw = Config::get_option(OPTION_NEMO_MANAGEMENT_LAST_POLICY);
    if raw.trim().is_empty() {
        return;
    }
    let previous = previous_policy();
    let clear: Vec<&str> = secret_policy_keys()
        .iter()
        .copied()
        .filter(|k| {
            previous
                .options
                .get(*k)
                .map_or(false, |v| v != MANAGED_SECRET_PLACEHOLDER && !v.is_empty())
        })
        .collect();
    if clear.is_empty() {
        return;
    }
    match canonical_policy_json(&policy_for_storage(&previous)) {
        Ok(text) => {
            Config::set_option(OPTION_NEMO_MANAGEMENT_LAST_POLICY.to_owned(), text);
            log::warn!(
                "Nemo management: masked {} in the cached policy (stored in clear by an older build)",
                clear.join(", ")
            );
        }
        Err(err) => log::warn!("Nemo management: could not rewrite the cached policy: {}", err),
    }
}

// ---- 1.4.28: a removed machine keeps no advantage (operator decision 2026-12-01) ---------
//
// ENABLERS -- what lets this machine reach or control other machines -- are dropped once
// the server has not handed over a policy for CONTACT_TTL_SECS (server time, like the
// grace cap), and at once on a signed "removed" notice. RESTRICTIONS (outbound off,
// blocked ids, require-*, policy locks) stay sticky as before (tbfdesk-policy-sticky).
const ENABLER_POLICY_KEYS: &[&str] = &[
    crate::nemo_direct::OPTION_DIRECT_ENDPOINTS,
    crate::nemo_direct::OPTION_KNOCK_KEYS,
    crate::nemo_direct::OPTION_KNOCK_KEY,
    crate::nemo_direct::OPTION_KNOCK_HMAC_KEY,
    "nemo-peer-keys",
    crate::nemo_control::OPTION_CONTROL_TICKET,
    // The dashboard's default connect password: what this machine, as a controller, tries
    // on every target (BuiltIn scope; client.rs). An enabler like the rest.
    keys::OPTION_DEFAULT_CONNECT_PASSWORD,
];

/// Pure: are cached enablers past their life? `last` = server time of the last contact
/// (0 = none known, so nothing vouches for them).
fn enablers_due(last: u64, server_now: u64) -> bool {
    last == 0 || server_now > last.saturating_add(CONTACT_TTL_SECS)
}

/// Is `key` held in a policy map of this process (where restore / apply put it)?
fn policy_map_holds(key: &str) -> bool {
    match option_scope(key) {
        Some(ManagedOptionScope::BuiltIn) => config::BUILTIN_SETTINGS
            .read()
            .map(|m| m.contains_key(key))
            .unwrap_or(false),
        Some(scope) => {
            let (default_map, overwrite_map) = policy_maps(scope);
            default_map.read().map(|m| m.contains_key(key)).unwrap_or(false)
                || overwrite_map.read().map(|m| m.contains_key(key)).unwrap_or(false)
        }
        None => false,
    }
}

/// The persisted nemo-peer-keys copy is the policy's only when it equals what the cached
/// policy delivered. A value an operator pinned by hand (--option nemo-peer-keys ... --force,
/// an unmanaged controller -- LAB.md recipe A) is a trust root and is never touched.
fn stored_peer_keys_from_policy(cached: &ManagementPolicy) -> bool {
    let stored = hbb_common::config::Config2::get()
        .options
        .get("nemo-peer-keys")
        .cloned()
        .unwrap_or_default();
    peer_keys_are_the_policys(&stored, cached.options.get("nemo-peer-keys").map(String::as_str))
}

/// Pure: is the stored peer-key map the one the cached policy delivered?
fn peer_keys_are_the_policys(stored: &str, cached: Option<&str>) -> bool {
    !stored.trim().is_empty() && cached == Some(stored)
}

/// May this process clear the signed-in user's ticket? It lives in LocalConfig, which on
/// Linux the window and the --server share and each rewrite wholesale (review F1): only
/// the window (or the one Android process); the --server never presents it anyway.
fn user_ticket_clearable() -> bool {
    (!crate::common::is_server() || cfg!(target_os = "android"))
        && !LocalConfig::get_option(crate::nemo_control::LOCAL_USER_TICKET)
            .trim()
            .is_empty()
}

/// Is any POLICY-DERIVED enabler left -- exactly what drop_cached_enablers can remove?
/// Values set locally by hand do not count (an unmanaged machine has nothing to expire).
fn policy_enabler_present() -> bool {
    let cached = previous_policy();
    cached
        .options
        .keys()
        .any(|k| ENABLER_POLICY_KEYS.contains(&k.as_str()))
        || ENABLER_POLICY_KEYS.iter().any(|k| policy_map_holds(k))
        || stored_peer_keys_from_policy(&cached)
        || user_ticket_clearable()
}

/// Drop every policy-derived enabler: the live policy maps, the persisted peer-key copy
/// (only when it is the policy's), the signed-in user's ticket and the cached policy blob
/// (so a restart does not restore them). Silent when there is nothing to drop.
fn drop_cached_enablers(why: &str) {
    if !policy_enabler_present() {
        return;
    }
    let mut cached = previous_policy();
    if stored_peer_keys_from_policy(&cached) {
        Config::set_option("nemo-peer-keys".to_owned(), String::new());
    }
    for key in ENABLER_POLICY_KEYS {
        if let Some(scope) = option_scope(key) {
            clear_policy_option(scope, key);
        }
    }
    if user_ticket_clearable() {
        crate::nemo_control::remember_user_ticket("");
    }
    let before = cached.options.len();
    cached
        .options
        .retain(|k, _| !ENABLER_POLICY_KEYS.contains(&k.as_str()));
    if cached.options.len() != before {
        if let Ok(text) = canonical_policy_json(&policy_for_storage(&cached)) {
            Config::set_option(OPTION_NEMO_MANAGEMENT_LAST_POLICY.to_owned(), text);
        }
    }
    log::warn!(
        "Nemo management: dropped the cached direct endpoints, knock keys, peer keys, default connect password and control tickets ({}); restrictions stay",
        why
    );
    crate::ui_interface::refresh_options();
}

/// Expire policy-derived enablers when no policy arrived for CONTACT_TTL_SECS (server time).
fn expire_cached_enablers() {
    if !policy_enabler_present() {
        return;
    }
    let now = epoch_now();
    // Review 6: no usable stamp (first start after the upgrade; or one rejected because this
    // clock is far behind) and no poll attempt yet in this process: the high-water alone is
    // too old a witness (written only when the content changes) -- wait for one attempt.
    if last_server_contact(now).0 == 0 && !server_contact().attempted {
        return;
    }
    let (last, server_now) = contact_times(now);
    if enablers_due(last, server_now) {
        drop_cached_enablers(if last == 0 {
            "no server contact known"
        } else {
            "no policy from the server for 7 days"
        });
    }
}

/// "Removed" survives a restart (review 8): a marker next to the config, cleared by an
/// accepted policy or a successful import (clear_removed_marker).
fn removed_marker_file() -> std::path::PathBuf {
    Config::path("nemo-removed")
}

fn removed_marker_present() -> bool {
    removed_marker_file().exists()
}

/// Called on an accepted policy and after a successful setup import.
pub(crate) fn clear_removed_marker() {
    if removed_marker_present() {
        std::fs::remove_file(removed_marker_file()).ok();
        log::info!("Nemo management: this machine is provisioned again (removed marker cleared)");
    }
    if crate::common::nemo_claim_status() == crate::common::NEMO_CLAIM_REMOVED {
        crate::common::nemo_set_claim_status(crate::common::NEMO_CLAIM_NONE);
    }
}

/// The signed notice a server sends (HTTP 410) for a machine it removed.
#[derive(Deserialize)]
struct RemovedBody {
    #[serde(default)]
    error: String,
    removed_notice: Option<RemovedNotice>,
}

#[derive(Deserialize)]
struct RemovedNotice {
    #[serde(default)]
    server_public_key: String,
    #[serde(default)]
    signed_payload: String,
}

#[derive(Deserialize)]
struct RemovedPayload {
    #[serde(default)]
    kind: String,
    #[serde(default)]
    id: String,
    #[serde(default)]
    issued_ts: u64,
}

/// Pure: verify a "removed" notice (HTTP 410 body) against the PINNED management key.
/// Ok(issued_ts) only when it is signed by that key (same method as a policy's
/// signed_payload), names this id, is newer than the newest policy this machine accepted
/// (a re-provisioned machine ignores an old notice) and not more than `tolerance` ahead
/// of this clock.
fn verify_removed_notice(
    body: &str,
    pinned_pk_b64: &str,
    my_id: &str,
    high_water: u64,
    now: u64,
    tolerance: u64,
    max_age: u64,
) -> Result<u64, String> {
    let body: RemovedBody = serde_json::from_str(body).map_err(|_| "not a removed notice".to_owned())?;
    if body.error != "removed" {
        return Err("not a removed notice".to_owned());
    }
    let notice = body.removed_notice.ok_or("no signed notice")?;
    let pinned = pinned_pk_b64.trim();
    let pk = crate::common::get_rs_pk(pinned).ok_or("no pinned management key")?;
    if !notice.server_public_key.trim().is_empty() && notice.server_public_key.trim() != pinned {
        return Err("signed by another server key".to_owned());
    }
    let signed = crate::common::decode64(&notice.signed_payload).map_err(|_| "malformed notice".to_owned())?;
    let payload = sign::verify(&signed, &pk).map_err(|_| "signature mismatch".to_owned())?;
    let p: RemovedPayload = serde_json::from_slice(&payload).map_err(|_| "malformed notice payload".to_owned())?;
    if p.kind != "nemo-removed" {
        return Err("not a removed notice".to_owned());
    }
    if p.id != my_id {
        return Err("the notice names another machine".to_owned());
    }
    if p.issued_ts <= high_water {
        return Err("older than the newest policy this machine accepted".to_owned());
    }
    if p.issued_ts > now.saturating_add(tolerance) {
        return Err("dated in the future".to_owned());
    }
    // Same age limit as a policy (policy_freshness_window): a captured notice ages out.
    if now > p.issued_ts.saturating_add(max_age) {
        return Err("too old".to_owned());
    }
    Ok(p.issued_ts)
}

/// Pure: drop `nemo-auto-update` from a policy that did not arrive sealed to this
/// machine's device key (`apply_policy` then clears the stored value: clear-on-omit).
/// True when a "Y" was withheld.
fn withhold_auto_update_unless_managed(policy: &mut ManagementPolicy, was_sealed: bool) -> bool {
    if was_sealed {
        return false;
    }
    policy
        .options
        .remove(OPTION_NEMO_AUTO_UPDATE)
        .map_or(false, |v| v == "Y")
}

/// Logs the managed/unmanaged decision on a change only (polls repeat every 30 s).
fn note_auto_update_withheld(withheld: bool) {
    static LAST: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);
    let now = if withheld { 2 } else { 1 };
    if LAST.swap(now, std::sync::atomic::Ordering::Relaxed) == now || !withheld {
        return;
    }
    log::warn!(
        "Nemo management: automatic updates stay OFF on this computer although its policy turns them on: \
         the policy arrived without device-key proof, so this is not a managed machine (Key auth \"server key only\" \
         in the dashboard). Import the setup string from the dashboard (Settings -> Device keys) and approve the machine to make it managed."
    );
}

/// 1.4.29: a machine the administrator removed or whose claim was denied is no longer
/// managed: automatic updates off now, not at the next accepted policy.
fn switch_off_auto_update(why: &str) {
    if Config::get_option(OPTION_NEMO_AUTO_UPDATE) != "Y" {
        return;
    }
    // The policy's value sits in OVERWRITE_SETTINGS, which get_option reads first;
    // set_option alone is refused there and would leave the updater on until a restart.
    drop_auto_update_from_policy_maps();
    Config::set_option(OPTION_NEMO_AUTO_UPDATE.to_owned(), String::new());
    // ...and out of the cached blob, or the restart's restore would switch it on again.
    let mut cached = previous_policy();
    if cached.options.remove(OPTION_NEMO_AUTO_UPDATE).is_some() {
        if let Ok(text) = canonical_policy_json(&policy_for_storage(&cached)) {
            Config::set_option(OPTION_NEMO_MANAGEMENT_LAST_POLICY.to_owned(), text);
        }
    }
    log::warn!("Nemo management: automatic updates switched OFF: {}", why);
}

fn drop_auto_update_from_policy_maps() {
    if let Some(scope) = option_scope(OPTION_NEMO_AUTO_UPDATE) {
        clear_policy_option(scope, OPTION_NEMO_AUTO_UPDATE);
    }
}

/// A verified removal: no enabler survives, restrictions stay, the window shows why. Acts
/// and logs on the transition only (the server repeats the notice on every poll).
fn apply_removed_notice(issued_ts: u64) {
    let already = removed_marker_present()
        && crate::common::nemo_claim_status() == crate::common::NEMO_CLAIM_REMOVED;
    drop_cached_enablers("this machine was removed by the administrator");
    switch_off_auto_update("this machine was removed by the administrator (not managed any more)");
    crate::common::nemo_set_claim_status(crate::common::NEMO_CLAIM_REMOVED);
    set_policy_problem("removed");
    if already {
        return;
    }
    if let Err(err) = write_small_file(&removed_marker_file(), &issued_ts.to_string()) {
        log::warn!("Nemo management: could not store the removed state: {}", err);
    }
    log::warn!(
        "Nemo management: the server sent a signed notice (issued {}) that this machine was REMOVED; a new setup string is needed to use it again",
        issued_ts
    );
}

fn policy_url(server: &str) -> String {
    let server = server.trim().trim_end_matches('/');
    if server.ends_with("/nemo/api/client/policy") {
        server.to_owned()
    } else {
        format!("{server}/nemo/api/client/policy")
    }
}

fn clear_policy_maps(policy: &ManagementPolicy) {
    for key in policy.options.keys() {
        if let Some(scope) = option_scope(key) {
            clear_policy_option(scope, key);
        }
    }
}

/// 1.4.28 (Windows lab, rc2): every key THIS process has put into the policy maps, by a
/// restore of the cached policy or by an applied one. The stored blob is not a reliable
/// record of that: it can be replaced underneath (on Windows the window's config takes the
/// service's newer blob), and then a restored override -- e.g. a blocked-era
/// nemo-outbound-enabled=N -- was never cleared: the window kept refusing every connect
/// although its poll reported the new policy applied.
static APPLIED_MAP_KEYS: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());

fn applied_map_keys() -> MutexGuard<'static, BTreeSet<String>> {
    APPLIED_MAP_KEYS.lock().unwrap_or_else(|e| e.into_inner())
}

/// Before a new policy goes in: clear every key the previous one (as stored) carried AND
/// every key this process applied itself, so the new policy removes all it no longer
/// carries -- in every process role.
fn clear_applied_policy(previous: &ManagementPolicy) {
    clear_policy_maps(previous);
    let keys: Vec<String> = applied_map_keys().iter().cloned().collect();
    for key in keys {
        if let Some(scope) = option_scope(&key) {
            clear_policy_option(scope, &key);
        }
    }
    applied_map_keys().clear();
}

fn apply_policy_option(
    scope: ManagedOptionScope,
    key: &str,
    value: &str,
    allow_user_override: bool,
) {
    applied_map_keys().insert(key.to_owned());
    if matches!(scope, ManagedOptionScope::BuiltIn) {
        config::BUILTIN_SETTINGS
            .write()
            .unwrap()
            .insert(key.to_owned(), value.to_owned());
        return;
    }
    let (default_map, overwrite_map) = policy_maps(scope);
    // Authorization keys are never user-adjustable (see nemo_control).
    let allow_user_override =
        allow_user_override && !crate::nemo_control::NEMO_CONTROL_SETTINGS.contains(&key);
    if allow_user_override {
        overwrite_map.write().unwrap().remove(key);
        default_map
            .write()
            .unwrap()
            .insert(key.to_owned(), value.to_owned());
    } else {
        default_map.write().unwrap().remove(key);
        overwrite_map
            .write()
            .unwrap()
            .insert(key.to_owned(), value.to_owned());
    }
}

fn clear_policy_option(scope: ManagedOptionScope, key: &str) {
    applied_map_keys().remove(key);
    if matches!(scope, ManagedOptionScope::BuiltIn) {
        config::BUILTIN_SETTINGS.write().unwrap().remove(key);
        return;
    }
    let (default_map, overwrite_map) = policy_maps(scope);
    default_map.write().unwrap().remove(key);
    overwrite_map.write().unwrap().remove(key);
}

fn policy_maps(
    scope: ManagedOptionScope,
) -> (
    &'static std::sync::RwLock<HashMap<String, String>>,
    &'static std::sync::RwLock<HashMap<String, String>>,
) {
    match scope {
        ManagedOptionScope::Settings => (&config::DEFAULT_SETTINGS, &config::OVERWRITE_SETTINGS),
        ManagedOptionScope::Local => (
            &config::DEFAULT_LOCAL_SETTINGS,
            &config::OVERWRITE_LOCAL_SETTINGS,
        ),
        ManagedOptionScope::Display => (
            &config::DEFAULT_DISPLAY_SETTINGS,
            &config::OVERWRITE_DISPLAY_SETTINGS,
        ),
        ManagedOptionScope::BuiltIn => unreachable!(),
    }
}

fn option_scope(key: &str) -> Option<ManagedOptionScope> {
    if keys::KEYS_SETTINGS.contains(&key) || is_nemo_management_setting(key) {
        Some(ManagedOptionScope::Settings)
    } else if keys::KEYS_LOCAL_SETTINGS.contains(&key) {
        Some(ManagedOptionScope::Local)
    } else if keys::KEYS_DISPLAY_SETTINGS.contains(&key) {
        Some(ManagedOptionScope::Display)
    } else if keys::KEYS_BUILDIN_SETTINGS.contains(&key) {
        Some(ManagedOptionScope::BuiltIn)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use hbb_common::sodiumoxide::crypto::{sealedbox, sign};

    // 1.4.29: automatic updates only when the policy proved this machine's device key
    // (sealed); an unsealed "Y" is dropped so apply_policy's clear-on-omit switches it off.
    #[test]
    fn auto_update_withheld_unless_sealed() {
        use super::{withhold_auto_update_unless_managed, ManagementPolicy, OPTION_NEMO_AUTO_UPDATE};
        let mk = |v: &str| {
            let mut p = ManagementPolicy { allow_user_override: true, options: Default::default() };
            p.options.insert(OPTION_NEMO_AUTO_UPDATE.to_owned(), v.to_owned());
            p.options.insert("direct-server".to_owned(), "Y".to_owned());
            p
        };
        let mut sealed = mk("Y");
        assert!(!withhold_auto_update_unless_managed(&mut sealed, true));
        assert_eq!(sealed.options.get(OPTION_NEMO_AUTO_UPDATE).map(String::as_str), Some("Y"));
        let mut unsealed = mk("Y");
        assert!(withhold_auto_update_unless_managed(&mut unsealed, false));
        assert!(!unsealed.options.contains_key(OPTION_NEMO_AUTO_UPDATE));
        assert_eq!(unsealed.options.get("direct-server").map(String::as_str), Some("Y"));
        // An unsealed "N" is dropped too (same effect: off), but nothing was withheld.
        let mut off = mk("N");
        assert!(!withhold_auto_update_unless_managed(&mut off, false));
        assert!(!off.options.contains_key(OPTION_NEMO_AUTO_UPDATE));
    }

    // S-B/S-DUALKEY step 3: a payload the SERVER sealed to our device pubkey
    // (Ed25519 -> Curve25519 -> sealedbox) is opened by our device secret key, and
    // by no one else. Mirrors seal_to_device_key on the server.
    #[test]
    fn device_key_seal_roundtrip() {
        hbb_common::sodiumoxide::init().ok();
        let (pk, sk) = sign::gen_keypair();
        // Server side: seal to the Curve25519 form of the Ed25519 public key.
        let curve_pk = sign::to_curve25519_pk(&pk).unwrap();
        let sealed = crate::common::encode64(&sealedbox::seal(b"managed-password", &curve_pk));
        // Client side: our unseal helper recovers it.
        let opened =
            crate::common::nemo_unseal_with_device_keys(&sealed, &pk, &sk).expect("unseal");
        assert_eq!(opened, b"managed-password");
        // A different device key cannot open it.
        let (pk2, sk2) = sign::gen_keypair();
        assert!(crate::common::nemo_unseal_with_device_keys(&sealed, &pk2, &sk2).is_none());
        // Garbage ciphertext -> None, never a panic.
        assert!(crate::common::nemo_unseal_with_device_keys("!!!not-base64!!!", &pk, &sk).is_none());
    }

    // A2: anti-replay / anti-rollback freshness gate.
    #[test]
    fn policy_freshness_rejects_replay_and_rollback() {
        use super::check_policy_freshness;
        let now = 1_000_000u64;
        // Fresh, advancing: accepted.
        assert!(check_policy_freshness(now, 0, now).is_ok());
        assert!(check_policy_freshness(now, now - 100, now).is_ok());
        // Equal to high-water but still fresh (same-second re-issue): accepted.
        assert!(check_policy_freshness(now - 10, now - 10, now).is_ok());
        // Older than the high-water mark (rollback to an earlier policy): refused.
        assert!(check_policy_freshness(now - 100, now - 10, now).is_err());
        // Fixed stale blob equal to high-water but aged past the window: refused.
        assert!(check_policy_freshness(now - 601, now - 601, now).is_err());
        // Absurd future timestamp: refused.
        assert!(check_policy_freshness(now + 601, 0, now).is_err());
        // R6-12: issued_ts == 0 (unstamped, e.g. a pre-A2 or downgraded server) is
        // refused outright -- there is no backward-compatibility exemption. A captured
        // unstamped response must not be replayable forever just because rejecting it
        // would have broken sync with an old server this fleet no longer runs.
        assert!(check_policy_freshness(0, now, now).is_err());
        assert!(check_policy_freshness(0, 0, now).is_err(), "no exemption even with an empty high-water mark");
    }

    // Scope (b): the poll body is today's plain shape while nemo-sealed-request is
    // unset, and exactly {"sealed_request": ...} with no other key once it is set.
    #[test]
    fn poll_body_is_plain_until_sealing_is_enabled() {
        use super::poll_request_body;
        let plain = r#"{"id":"123","sealed_token":"AAAA","hostname":"pc"}"#.to_owned();
        // Option unset (today's fleet): byte-for-byte the body we post today, and the
        // injected sealer is never consulted.
        assert_eq!(
            poll_request_body(plain.clone(), false, false, |_| -> Option<String> {
                panic!("must not seal while the option is unset")
            }),
            Some(plain.clone())
        );
        // Opted in: one key and one key only, and nothing else reaches the wire.
        let sealed = poll_request_body(plain.clone(), true, false, |_| Some("c2VhbGVk".to_owned()))
            .expect("sealed body");
        let v: serde_json::Value = serde_json::from_str(&sealed).expect("json object");
        let obj = v.as_object().expect("object");
        assert_eq!(obj.len(), 1);
        assert_eq!(obj["sealed_request"], "c2VhbGVk");
        assert!(!sealed.contains("sealed_token"));
        assert!(!sealed.contains("hostname"));
        // B1 (no management key): opted in but unable to seal -> keep syncing in the
        // clear, never go dark.
        assert_eq!(
            poll_request_body(plain.clone(), true, false, |_| None),
            Some(plain.clone())
        );
    }

    // Layer 1: with a management public key configured the envelope is mandatory —
    // a sealer that fails means NO body (skip this poll), never the plaintext, and
    // the `nemo-sealed-request` flag no longer matters either way.
    #[test]
    fn poll_body_is_never_plaintext_while_a_management_key_is_configured() {
        use super::poll_request_body;
        let plain = r#"{"id":"123","sealed_token":"AAAA","hostname":"pc"}"#.to_owned();
        // Sealer fails, flag set or unset: skip, never plaintext.
        assert!(poll_request_body(plain.clone(), true, true, |_| None).is_none());
        assert!(poll_request_body(plain.clone(), false, true, |_| None).is_none());
        // Sealer works with the flag UNSET: still sealed (mandatory, not opt-in).
        let sealed = poll_request_body(plain.clone(), false, true, |_| Some("c2VhbGVk".to_owned()))
            .expect("sealed body");
        let v: serde_json::Value = serde_json::from_str(&sealed).expect("json object");
        let obj = v.as_object().expect("object");
        assert_eq!(obj.len(), 1);
        assert_eq!(obj["sealed_request"], "c2VhbGVk");
        assert!(!sealed.contains("sealed_token"));
        assert!(!sealed.contains("hostname"));
        assert!(!sealed.contains("123"));
    }

    // Layer 1: the "import a device key" line is printed at most once per interval.
    #[test]
    fn device_key_rejection_log_is_rate_limited() {
        use super::rejection_log_due;
        use std::time::{Duration, Instant};
        let interval = Duration::from_secs(60);
        let t0 = Instant::now();
        let at = |secs: u64| t0 + Duration::from_secs(secs);
        let mut last = None;
        assert!(rejection_log_due(&mut last, at(0), interval));
        // Every 30s poll inside the window stays quiet...
        assert!(!rejection_log_due(&mut last, at(30), interval));
        assert!(!rejection_log_due(&mut last, at(59), interval));
        // ...and the window restarts from the line that was printed, not from a
        // suppressed one.
        assert!(rejection_log_due(&mut last, at(60), interval));
        assert!(!rejection_log_due(&mut last, at(90), interval));
        assert!(rejection_log_due(&mut last, at(121), interval));
    }

    // Layer 1: the server's `{"error": ...}` is surfaced verbatim; anything else is
    // bounded so an intermediary's HTML page cannot flood the log.
    #[test]
    fn http_error_message_prefers_the_api_error_field() {
        use super::http_error_message;
        assert_eq!(
            http_error_message(r#"{"error":"a provisioned device key is required"}"#),
            "a provisioned device key is required"
        );
        assert_eq!(http_error_message(r#"{"other":"x"}"#), r#"{"other":"x"}"#);
        assert_eq!(http_error_message("plain text"), "plain text");
        assert_eq!(http_error_message(""), "");
        assert_eq!(http_error_message(&"x".repeat(1000)).len(), 200);
    }
}

// #43: the applied-policy report. Process-global state, so these tests serialise on one
// guard; nothing else in the unit tests touches APPLIED_POLICY (sync_policy never runs here).
#[cfg(test)]
mod applied_policy_tests {
    use super::*;
    use hbb_common::sodiumoxide::crypto::{hash::sha256, sign};

    static GUARD: Mutex<()> = Mutex::new(());

    #[test]
    fn a_window_save_never_stores_what_only_the_policy_may_set() {
        let mut saved: HashMap<String, String> = [
            ("nemo-outbound-enabled", "N"),
            ("nemo-outbound-targets", "123"),
            ("nemo-require-control-ticket", "Y"),
            ("nemo-control-epoch", "7"),
            // TBFDesk 1.4.28: the applied policy's source/name and the signed-in user
            ("nemo-policy-source", "user"),
            ("nemo-policy-name", "Office"),
            ("nemo-logged-in-user", "bob"),
            // user settings stay, including the user-settable network mode
            ("nemo-company-network-only", "Y"),
            ("custom-rendezvous-server", "tbf.example"),
            ("enable-clipboard", "N"),
        ]
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
        strip_policy_only_keys(&mut saved);
        let mut keys: Vec<&str> = saved.keys().map(String::as_str).collect();
        keys.sort();
        assert_eq!(keys, ["custom-rendezvous-server", "enable-clipboard", "nemo-company-network-only"]);
    }

    #[test]
    fn the_clock_is_judged_by_the_servers_date_header_with_the_servers_limits() {
        let headers: HashMap<String, String> =
            [("date".to_owned(), "Tue, 17 Nov 2026 14:51:13 GMT".to_owned())].into();
        let server = 1_794_927_073u64; // 2026-11-17T14:51:13Z
        assert_eq!(clock_skew_secs(&headers, server + 3900), Some(3900));
        assert_eq!(clock_skew_secs(&headers, server - 30), Some(-30));
        assert_eq!(clock_skew_secs(&HashMap::new(), server), None);
        // The old fixed window: > 60 s ahead or > 300 s behind.
        assert_eq!(clock_problem_within(60, None), None);
        assert_eq!(clock_problem_within(61, None).as_deref(), Some("stale|2"));
        assert_eq!(clock_problem_within(3900, None).as_deref(), Some("stale|65"));
        assert_eq!(clock_problem_within(-300, None), None);
        assert_eq!(clock_problem_within(-301, None).as_deref(), Some("future|6"));
        assert_eq!(clock_problem_within(-3600, None).as_deref(), Some("future|60"));
    }

    #[test]
    fn a_refused_poll_names_the_servers_reason_before_the_clock() {
        let ahead_2min = Some(120);
        let key_required = "a provisioned device key is required";
        // Field report 2026-11-30: a PC 2 min fast WITHOUT a device key was told only
        // "clock 2 min ahead". The missing key is the reason; the clock is not named.
        assert_eq!(refused_poll_problem(403, key_required, false, ahead_2min).as_deref(), Some("nokey"));
        // A pending / denied claim is the reason whatever the clock says.
        let pending = "device key is not bound yet: awaiting operator confirmation";
        assert_eq!(refused_poll_problem(403, pending, true, ahead_2min).as_deref(), Some("claim-pending"));
        assert_eq!(refused_poll_problem(403, "your device-key claim was denied", true, Some(-900)).as_deref(), Some("claim-denied"));
        // Our key refused while this clock is outside the window servers <= 1.1.20 check the
        // key's signature with (60 s ahead): that IS the reason ("server key only" in the
        // dashboard, reproduced in the lab with the VM clock +2 min).
        assert_eq!(refused_poll_problem(403, key_required, true, ahead_2min).as_deref(), Some("stale|2"));
        assert_eq!(refused_poll_problem(403, key_required, true, Some(-301)).as_deref(), Some("future|6"));
        // ... and inside it, the key itself was replaced or deleted.
        assert_eq!(refused_poll_problem(403, key_required, true, Some(30)).as_deref(), Some("key-refused"));
        assert_eq!(refused_poll_problem(403, key_required, true, None).as_deref(), Some("key-refused"));
        // The server's clock refusal: the clock is the reason, in either direction.
        let expired = "sealed credential expired; please retry";
        assert_eq!(refused_poll_problem(403, expired, false, Some(400)).as_deref(), Some("stale|7"));
        assert_eq!(refused_poll_problem(403, expired, true, Some(-4000)).as_deref(), Some("future|67"));
        assert_eq!(refused_poll_problem(403, expired, true, None), None);
        let sig_expired = "device key signature expired: clock difference";
        assert_eq!(refused_poll_problem(403, sig_expired, true, Some(150)).as_deref(), Some("stale|3"));
        // Anything else is a plain failure, reported after a few in a row.
        assert_eq!(refused_poll_problem(500, key_required, false, ahead_2min), None);
        assert_eq!(refused_poll_problem(403, "forbidden", true, ahead_2min), None);
    }

    #[test]
    fn the_servers_configured_clock_tolerance_is_used_both_ways() {
        // Old server (nothing pushed): fixed 60 s ahead / 300 s behind.
        assert_eq!(clock_problem_within(120, None).as_deref(), Some("stale|2"));
        assert_eq!(clock_problem_within(-200, None), None);
        // Server allows 30 min both ways: 20 min off is fine, 31 is not.
        assert_eq!(clock_problem_within(20 * 60, Some(1800)), None);
        assert_eq!(clock_problem_within(-20 * 60, Some(1800)), None);
        assert_eq!(clock_problem_within(31 * 60, Some(1800)).as_deref(), Some("stale|31"));
        assert_eq!(clock_problem_within(-31 * 60, Some(1800)).as_deref(), Some("future|31"));
        // A policy 20 min old (this clock 20 min fast) is accepted inside a 30 min window,
        // refused by the fixed 10 min one; anti-rollback holds either way.
        let now = 1_800_000_000;
        assert!(check_policy_freshness_within(now - 1200, 0, now, 1860, 1860).is_ok());
        assert!(check_policy_freshness(now - 1200, 0, now).is_err());
        assert!(check_policy_freshness_within(now - 1200, now - 1000, now, 1860, 1860).is_err());
    }

    #[test]
    fn a_wrong_clock_is_reported_in_minutes_the_right_way_round() {
        let now = 1_800_000_000;
        // This PC an hour ahead: the server's fresh policy looks an hour old.
        assert_eq!(policy_problem_for_refusal("stale", now - 3600, now), "stale|60");
        // This PC 61 minutes behind: the policy looks 61 minutes in the future.
        assert_eq!(policy_problem_for_refusal("future", now + 61 * 60, now), "future|61");
        // Partial minutes round up, so "11 min" is never shown as within tolerance.
        assert_eq!(policy_problem_for_refusal("stale", now - 601, now), "stale|11");
        assert_eq!(policy_problem_for_refusal("signature", 0, now), "signature");
        assert_eq!(policy_problem_for_refusal("rollback", now - 5, now), "rollback");
    }

    #[test]
    fn freshness_refusals_map_to_the_codes_the_server_knows() {
        let now = 1_800_000_000;
        let code = |issued: u64, high: u64| freshness_refusal_code(&check_policy_freshness(issued, high, now).unwrap_err());
        assert_eq!(code(0, 0), "unstamped");
        assert_eq!(code(now - 10, now), "rollback");
        assert_eq!(code(now - POLICY_MAX_AGE_SECS - 1, 0), "stale");
        assert_eq!(code(now + POLICY_MAX_FUTURE_SECS + 1, 0), "future");
        assert_eq!(freshness_refusal_code("something new"), "other");
        // That every code the client emits is one the server accepts is checked across
        // both repos by tests/contracts/check_policy_report_contract.py.
    }

    #[test]
    fn report_carries_the_outcome_and_clears_a_refusal_on_success() {
        let _g = GUARD.lock().unwrap();
        note_policy_applied("0123456789abcdef");
        note_policy_refused("rollback", 42);
        let v: serde_json::Value = serde_json::from_str(&policy_report_json("service", &[])).unwrap();
        assert_eq!(v["role"], "service");
        assert_eq!(v["ref"], "0123456789abcdef", "the last GOOD policy stays reported");
        assert_eq!(v["refused"]["code"], "rollback");
        assert_eq!(v["refused"]["issued_ts"], 42);
        note_policy_applied("fedcba9876543210");
        let v: serde_json::Value = serde_json::from_str(&policy_report_json("ui", &["enable-audio".to_owned()])).unwrap();
        assert_eq!(v["ref"], "fedcba9876543210");
        assert!(v["refused"].is_null(), "a successful apply clears the refusal");
        assert_eq!(v["overridden"][0], "enable-audio");
        assert!(v["applied_at"].as_u64().unwrap() > 0);
    }

    #[test]
    fn overridden_keys_never_include_secrets_or_management_keys() {
        let mut p = ManagementPolicy { allow_user_override: true, options: HashMap::new() };
        for k in secret_policy_keys() {
            p.options.insert((*k).to_owned(), "secret-value".to_owned());
        }
        p.options.insert("nemo-require-login".to_owned(), "Y".to_owned());
        p.options.insert(OPTION_NEMO_MANAGEMENT_SERVER.to_owned(), "https://x".to_owned());
        assert!(overridden_policy_keys(&p).is_empty(), "secrets and nemo-* keys are never reported");
        p.allow_user_override = false;
        p.options.insert("enable-audio".to_owned(), "N".to_owned());
        assert!(overridden_policy_keys(&p).is_empty(), "nothing is overridable without allow_user_override");
    }

    // Contract with the server (nemo_management::verify_policy_report_sig): attached
    // Ed25519 over "nemo-policy-report:{id}:{ts}:{sha256hex(report)}". Verified here the
    // way the server does it, so a format drift on either side fails a test.
    #[test]
    fn report_signature_matches_the_server_contract() {
        let (pk, sk) = sign::gen_keypair();
        let report = r#"{"role":"service","ref":"0123456789abcdef"}"#;
        let sig_b64 = crate::common::nemo_sign_policy_report_with(&sk, "12513041", 1_800_000_000, report);
        let msg = sign::verify(&crate::common::decode64(&sig_b64).unwrap(), &pk).expect("valid signature");
        let msg = String::from_utf8(msg).unwrap();
        let parts: Vec<&str> = msg.splitn(4, ':').collect();
        let digest: String = sha256::hash(report.as_bytes()).0.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(parts, vec!["nemo-policy-report", "12513041", "1800000000", digest.as_str()]);
    }
}

// Config churn (Ubuntu field report 2026-11-17: "config updated, sync to root" every 30 s):
// the server re-sends an unchanged policy on every poll with a fresh issued_ts, and the
// client deserialises it into a fresh HashMap each time. Neither may turn into a config
// write. Pure: nothing here touches Config or the process-global tracker.
#[cfg(test)]
mod config_churn_tests {
    use super::*;

    const POLICY: &[(&str, &str)] = &[
        ("api-server", "https://mgmt.example:21114"),
        ("allow-insecure-tls-fallback", "N"),
        ("custom-rendezvous-server", "tbf.example"),
        ("relay-server", "tbf.example"),
        ("direct-server", "Y"),
        ("direct-access-port", "21118"),
        ("enable-audio", "N"),
        ("enable-clipboard", "Y"),
        ("enable-file-transfer", "Y"),
        ("nemo-alias", "Empfang"),
        ("nemo-ab-version", "17"),
        ("nemo-blocked-ids", "111111111,222222222"),
        ("nemo-clock-tolerance-secs", "600"),
        ("nemo-control-epoch", "1794927000"),
        ("nemo-knock-key", "dGVzdC1rbm9jay1rZXk="),
        ("nemo-outbound-enabled", "Y"),
        ("nemo-outbound-targets", "*"),
        ("nemo-peer-keys", "111111111,AAAA;222222222,BBBB"),
        ("nemo-permanent-password", "test-password-1"),
        ("nemo-require-encrypted-session", "Y"),
        ("nemo-update-version", "1.4.24"),
    ];

    /// One poll's policy as the client gets it: a FRESH deserialisation (fresh HashMap,
    /// fresh iteration order), with the JSON members in the given order.
    fn poll(entries: &[(&str, &str)], reversed: bool) -> ManagementPolicy {
        let mut members: Vec<String> = entries
            .iter()
            .map(|(k, v)| {
                format!(
                    "{}:{}",
                    serde_json::to_string(k).unwrap(),
                    serde_json::to_string(v).unwrap()
                )
            })
            .collect();
        if reversed {
            members.reverse();
        }
        let json = format!(
            r#"{{"allow_user_override":false,"options":{{{}}}}}"#,
            members.join(",")
        );
        serde_json::from_str(&json).unwrap()
    }

    /// POLICY with one value replaced.
    fn with<'a>(key: &'a str, value: &'a str) -> Vec<(&'a str, &'a str)> {
        assert!(POLICY.iter().any(|(k, _)| *k == key), "{key} is not in POLICY");
        POLICY
            .iter()
            .map(|&(k, v)| if k == key { (k, value) } else { (k, v) })
            .collect()
    }

    fn stored(p: &ManagementPolicy) -> String {
        canonical_policy_json(&policy_for_storage(p)).unwrap()
    }

    /// One ACCEPTED poll against `t` and a simulated disk copy of the high-water, the way
    /// sync_policy runs it. true = this poll wrote the config.
    fn accept(
        t: &mut IssuedTsTracker,
        disk: &mut u64,
        issued_ts: u64,
        p: &ManagementPolicy,
        terminate: u64,
    ) -> bool {
        assert!(
            check_policy_freshness(issued_ts, t.high_water(*disk), issued_ts).is_ok(),
            "the poll at {issued_ts} must be accepted"
        );
        match t.accept(issued_ts, policy_content_digest(p, terminate), *disk) {
            Some(ts) => {
                *disk = ts;
                true
            }
            None => false,
        }
    }

    #[test]
    fn an_unchanged_policy_is_stored_as_the_same_text_on_every_poll() {
        let first = stored(&poll(POLICY, false));
        for i in 0..64 {
            assert_eq!(
                stored(&poll(POLICY, i % 2 == 1)),
                first,
                "poll {i}: same policy, different stored text = a config write on every poll"
            );
        }
        // Still exactly what previous_policy() parses, secrets still masked.
        let parsed: ManagementPolicy = serde_json::from_str(&first).unwrap();
        assert_eq!(canonical_policy_json(&parsed).unwrap(), first);
        assert_eq!(parsed.options.len(), POLICY.len());
        assert_eq!(parsed.options[OPTION_NEMO_PERMANENT_PASSWORD], MANAGED_SECRET_PLACEHOLDER);
        assert_eq!(parsed.options[crate::nemo_direct::OPTION_KNOCK_KEY], MANAGED_SECRET_PLACEHOLDER);
        assert!(!first.contains("test-password-1"));
        // A blob stored by an older build (HashMap order) reads back to the same policy:
        // the first poll after the update rewrites it once, then never again.
        let legacy = serde_json::to_string(&policy_for_storage(&poll(POLICY, true))).unwrap();
        let legacy: ManagementPolicy = serde_json::from_str(&legacy).unwrap();
        assert_eq!(stored(&legacy), first);
        // A real change is still a different value, so it is still written at once.
        assert_ne!(stored(&poll(&with("enable-audio", "Y"), false)), first);
        let mut overridable = poll(POLICY, false);
        overridable.allow_user_override = true;
        assert_ne!(stored(&overridable), first);
    }

    #[test]
    fn the_content_digest_ignores_order_but_sees_every_value() {
        let base = policy_content_digest(&poll(POLICY, false), 0);
        assert_eq!(policy_content_digest(&poll(POLICY, true), 0), base);
        assert_ne!(policy_content_digest(&poll(&with("enable-audio", "Y"), false), 0), base);
        // Secrets count, although the stored blob masks them.
        let rotated = poll(&with("nemo-permanent-password", "test-password-2"), false);
        assert_eq!(stored(&rotated), stored(&poll(POLICY, false)));
        assert_ne!(policy_content_digest(&rotated, 0), base);
        let mut overridable = poll(POLICY, false);
        overridable.allow_user_override = true;
        assert_ne!(policy_content_digest(&overridable, 0), base);
        assert_ne!(policy_content_digest(&poll(POLICY, false), 1_800_000_000), base);
        // Length-prefixed: moving a character between key and value is a different map.
        let a = ManagementPolicy {
            allow_user_override: false,
            options: [("ab".to_owned(), "c".to_owned())].into_iter().collect(),
        };
        let b = ManagementPolicy {
            allow_user_override: false,
            options: [("a".to_owned(), "bc".to_owned())].into_iter().collect(),
        };
        assert_ne!(policy_content_digest(&a, 0), policy_content_digest(&b, 0));
    }

    #[test]
    fn an_unchanged_policy_never_rewrites_the_high_water_but_still_blocks_rollback() {
        let t0 = 1_800_000_000u64;
        let mut t = IssuedTsTracker::new();
        let mut disk = 0u64;
        // First poll of a process: written once.
        assert!(accept(&mut t, &mut disk, t0, &poll(POLICY, false), 0));
        assert_eq!(disk, t0);
        // A day of unchanged polls, 30 s apart, each a fresh stamp: no write at all.
        let mut ts = t0;
        for i in 0..2880 {
            ts += 30;
            assert!(
                !accept(&mut t, &mut disk, ts, &poll(POLICY, i % 2 == 1), 0),
                "unchanged policy at {ts} wrote the config"
            );
        }
        assert_eq!(disk, t0);
        // ...yet in memory the high-water followed every poll, so inside this process a
        // response older than the last one is refused exactly as before.
        assert_eq!(t.high_water(disk), ts);
        assert!(check_policy_freshness(ts - 30, t.high_water(disk), ts).is_err());

        // A real change is written at once, then nothing again while it stays.
        ts += 30;
        let changed = poll(&with("enable-audio", "Y"), false);
        assert!(accept(&mut t, &mut disk, ts, &changed, 0));
        assert_eq!(disk, ts);
        let applied_at = ts;
        for _ in 0..10 {
            ts += 30;
            assert!(!accept(&mut t, &mut disk, ts, &poll(&with("enable-audio", "Y"), true), 0));
        }
        assert_eq!(disk, applied_at);

        // A rotated password is a change, although the stored (masked) blob is identical.
        ts += 30;
        let mut rotated = poll(&with("nemo-permanent-password", "test-password-2"), false);
        rotated.options.insert("enable-audio".to_owned(), "Y".to_owned());
        assert_eq!(stored(&rotated), stored(&changed));
        assert!(accept(&mut t, &mut disk, ts, &rotated, 0), "a rotated secret must move the high-water");
        let rotated_at = ts;
        // So do a session cut and a flip of allow_user_override.
        ts += 30;
        assert!(accept(&mut t, &mut disk, ts, &rotated, ts - 5));
        ts += 30;
        let mut overridable = rotated.clone();
        overridable.allow_user_override = true;
        assert!(accept(&mut t, &mut disk, ts, &overridable, ts - 35));
        let last_change = ts;

        // Restart: a new process starts from the disk copy. A replay of anything from
        // before the last change (here the pre-rotation password, still inside the age
        // window) is refused; the first poll of the new process writes once.
        let mut t2 = IssuedTsTracker::new();
        let now = last_change + 60;
        assert_eq!(t2.high_water(disk), last_change);
        assert!(check_policy_freshness(rotated_at - 30, t2.high_water(disk), now).is_err());
        assert!(check_policy_freshness(last_change - 1, t2.high_water(disk), now).is_err());
        assert!(accept(&mut t2, &mut disk, now, &overridable, last_change - 35));
        assert!(!accept(&mut t2, &mut disk, now + 30, &overridable, last_change - 35));
    }

    #[test]
    fn a_same_second_change_needs_no_write_but_is_remembered() {
        let t0 = 1_800_000_000u64;
        let mut t = IssuedTsTracker::new();
        let mut disk = 0u64;
        assert!(accept(&mut t, &mut disk, t0, &poll(POLICY, false), 0));
        // Same stamp, other content: the disk copy already equals that stamp.
        let changed = poll(&with("enable-audio", "Y"), false);
        assert!(!accept(&mut t, &mut disk, t0, &changed, 0));
        // ...and the next poll with that content does not write either.
        assert!(!accept(&mut t, &mut disk, t0 + 30, &changed, 0));
        assert_eq!(disk, t0);
    }
}

#[cfg(test)]
mod outage_grace_tests {
    use super::{
        bounded_push, enablers_due, estimate_server_now, grace_allowed, parse_contact,
        sane_contact, verify_removed_notice, ServerContact, CONTACT_TTL_SECS, GRACE_AUDIT_MAX,
    };
    use hbb_common::sodiumoxide::crypto::sign;

    #[test]
    fn grace_needs_polling_on_and_a_latest_attempt_without_any_answer() {
        // A fresh process (an old persisted stamp changes nothing): strict until it polled.
        let mut c = ServerContact::default();
        assert!(!c.grace_possible(true), "no attempt yet -> strict");
        // An attempt in flight is no news (review F4).
        c.on_attempt();
        assert!(!c.grace_possible(true));
        c.on_no_answer();
        assert!(c.grace_possible(true));
        assert!(!c.grace_possible(false), "polling switched off -> strict");
        // The next poll is under way: the grace stays while it is in flight ...
        c.on_attempt();
        assert!(c.grace_possible(true), "a request in flight does not end the grace");
        // ... and ends with ANY HTTP answer -- 200 or a 403 refusal alike.
        c.on_answer();
        assert!(!c.grace_possible(true), "any HTTP answer ends the grace");
        // Unreachable again -> possible again; a poll skipped before any request ends it.
        c.on_attempt();
        c.on_no_answer();
        assert!(c.grace_possible(true));
        c.on_attempt();
        c.on_skipped();
        assert!(!c.grace_possible(true));
    }

    #[test]
    fn no_grace_without_any_known_contact() {
        let mut c = ServerContact::default();
        c.on_attempt();
        c.on_no_answer();
        assert!(!grace_allowed(0, c, true), "no stamp and no policy high-water -> strict");
        assert!(grace_allowed(1_000, c, true));
        assert!(!grace_allowed(1_000, c, false));
    }

    #[test]
    fn server_time_is_estimated_from_the_last_contact() {
        assert_eq!(parse_contact("1000:2000"), (1000, 2000));
        assert_eq!(parse_contact(""), (0, 0));
        assert_eq!(parse_contact("garbage"), (0, 0));
        assert_eq!(parse_contact("1000"), (1000, 0));
        // An hour of local time since the contact = an hour of server time.
        assert_eq!(estimate_server_now((1_000, 50_000), 53_600), 4_600);
        // A local clock that went back: no negative elapsed time.
        assert_eq!(estimate_server_now((1_000, 50_000), 40_000), 1_000);
        // No contact (or no local time for it): the local clock is all there is.
        assert_eq!(estimate_server_now((0, 0), 77), 77);
        assert_eq!(estimate_server_now((1_000, 0), 77), 77);
    }

    #[test]
    fn a_stamp_from_the_future_is_not_believed() {
        // review F3: a future local time would freeze the elapsed time (and the caps).
        assert_eq!(sane_contact((1_000, 2_000), 2_000, 300), (1_000, 2_000));
        assert_eq!(sane_contact((1_000, 2_301), 2_000, 300), (0, 0));
        assert_eq!(sane_contact((2_301, 1_000), 2_000, 300), (0, 0));
        assert_eq!(sane_contact((2_300, 2_300), 2_000, 300), (2_300, 2_300));
    }

    #[test]
    fn cached_enablers_expire_seven_days_after_the_last_policy() {
        assert!(enablers_due(0, 5), "nothing vouches for them");
        assert!(!enablers_due(1_000, 1_000 + CONTACT_TTL_SECS), "exactly 7 days: still valid");
        assert!(enablers_due(1_000, 1_000 + CONTACT_TTL_SECS + 1));
        assert!(!enablers_due(1_000, 2_000));
    }

    #[test]
    fn the_per_target_knock_keys_never_reach_the_stored_blob() {
        use super::{is_policy_only_key, policy_for_storage, ManagementPolicy, MANAGED_SECRET_PLACEHOLDER};
        let mut p = ManagementPolicy::default();
        p.options.insert(crate::nemo_direct::OPTION_KNOCK_KEYS.to_owned(), "t1=k:h".to_owned());
        p.options.insert(crate::nemo_direct::OPTION_KNOCK_KEY.to_owned(), "k".to_owned());
        p.options.insert("nemo-outbound-enabled".to_owned(), "N".to_owned());
        let stored = policy_for_storage(&p);
        assert_eq!(stored.options[crate::nemo_direct::OPTION_KNOCK_KEYS], MANAGED_SECRET_PLACEHOLDER);
        assert_eq!(stored.options[crate::nemo_direct::OPTION_KNOCK_KEY], MANAGED_SECRET_PLACEHOLDER);
        assert_eq!(stored.options["nemo-outbound-enabled"], "N", "a restriction is stored as is");
        // A plain stored copy (a window save) is scrubbed and stripped like other policy-only keys.
        for k in [
            crate::nemo_direct::OPTION_KNOCK_KEYS,
            crate::nemo_direct::OPTION_KNOCK_KEY,
            crate::nemo_direct::OPTION_KNOCK_HMAC_KEY,
        ] {
            assert!(is_policy_only_key(k), "{k}");
        }
    }

    #[test]
    fn a_restored_override_is_cleared_by_a_policy_that_no_longer_carries_it() {
        use super::{
            apply_policy_option, clear_applied_policy, option_scope, ManagementPolicy,
            OPTION_NEMO_OUTBOUND_ENABLED, OPTION_NEMO_OUTBOUND_TARGETS,
        };
        use hbb_common::config::{self, Config};
        let scope = option_scope(OPTION_NEMO_OUTBOUND_ENABLED).expect("a management setting");
        // restore_cached_policy() puts a cached blob's options into the maps like this (a
        // blocked-era policy: outbound off, one target).
        apply_policy_option(scope, OPTION_NEMO_OUTBOUND_ENABLED, "N", false);
        apply_policy_option(scope, OPTION_NEMO_OUTBOUND_TARGETS, "123456789", false);
        assert_eq!(Config::get_option(OPTION_NEMO_OUTBOUND_ENABLED), "N");
        assert!(crate::client::nemo_outbound_decision("987654321").is_err());
        // The stored blob was replaced underneath (Windows: the window's config took the
        // service's newer blob, which no longer carries the keys). A new policy without
        // them is applied: apply_policy starts with clear_applied_policy(previous blob).
        clear_applied_policy(&ManagementPolicy::default());
        for key in [OPTION_NEMO_OUTBOUND_ENABLED, OPTION_NEMO_OUTBOUND_TARGETS] {
            assert!(config::OVERWRITE_SETTINGS.read().unwrap().get(key).is_none(), "{key}");
            assert!(config::DEFAULT_SETTINGS.read().unwrap().get(key).is_none(), "{key}");
        }
        assert_ne!(Config::get_option(OPTION_NEMO_OUTBOUND_ENABLED), "N");
        assert!(crate::client::nemo_outbound_decision("987654321").is_ok());
        // An override applied with user override allowed (DEFAULT map) is cleared too.
        apply_policy_option(scope, OPTION_NEMO_OUTBOUND_ENABLED, "N", true);
        clear_applied_policy(&ManagementPolicy::default());
        assert!(config::DEFAULT_SETTINGS.read().unwrap().get(OPTION_NEMO_OUTBOUND_ENABLED).is_none());
        assert!(crate::client::nemo_outbound_decision("987654321").is_ok());
    }

    // 1.4.29 review: a policy-delivered "Y" lives in the policy maps; switching it off
    // must take it out of them, or get_option keeps answering "Y" until a restart.
    #[test]
    fn auto_update_is_switched_off_in_the_policy_layer() {
        use super::{apply_policy_option, drop_auto_update_from_policy_maps, option_scope, OPTION_NEMO_AUTO_UPDATE};
        use hbb_common::config::{self, Config};
        let scope = option_scope(OPTION_NEMO_AUTO_UPDATE).expect("a management setting");
        apply_policy_option(scope, OPTION_NEMO_AUTO_UPDATE, "Y", false);
        assert_eq!(Config::get_option(OPTION_NEMO_AUTO_UPDATE), "Y");
        drop_auto_update_from_policy_maps();
        assert!(config::OVERWRITE_SETTINGS.read().unwrap().get(OPTION_NEMO_AUTO_UPDATE).is_none());
        assert!(config::DEFAULT_SETTINGS.read().unwrap().get(OPTION_NEMO_AUTO_UPDATE).is_none());
        assert_ne!(Config::get_option(OPTION_NEMO_AUTO_UPDATE), "Y");
    }

    #[test]
    fn a_hand_pinned_peer_key_map_is_not_the_policys() {
        use super::peer_keys_are_the_policys;
        // LAB.md recipe A: an unmanaged controller with nemo-peer-keys set by hand.
        assert!(!peer_keys_are_the_policys("123=AAAA", None));
        // A managed machine whose operator pinned a different map by hand (--force).
        assert!(!peer_keys_are_the_policys("123=AAAA", Some("123=BBBB")));
        // The copy the policy delivered.
        assert!(peer_keys_are_the_policys("123=AAAA", Some("123=AAAA")));
        assert!(!peer_keys_are_the_policys("", Some("")));
    }

    #[test]
    fn only_delivered_graced_logins_leave_the_queue() {
        use super::remove_delivered;
        let a = serde_json::json!({"conn_id": 1});
        let b = serde_json::json!({"conn_id": 2});
        let c = serde_json::json!({"conn_id": 3}); // queued while the posts ran
        let left = remove_delivered(vec![a.clone(), b.clone(), c.clone()], &[a.clone()]);
        assert_eq!(left, vec![b, c]);
    }

    #[test]
    fn the_graced_login_list_is_bounded() {
        let mut list = Vec::new();
        for i in 0..(GRACE_AUDIT_MAX + 7) {
            bounded_push(&mut list, serde_json::json!({ "n": i }));
        }
        assert_eq!(list.len(), GRACE_AUDIT_MAX);
        assert_eq!(list[0]["n"], 7, "the oldest are dropped");
        assert_eq!(list[GRACE_AUDIT_MAX - 1]["n"], GRACE_AUDIT_MAX + 6);
    }

    fn notice(sk: &sign::SecretKey, pk_b64: &str, kind: &str, id: &str, ts: u64) -> String {
        let payload = serde_json::json!({ "kind": kind, "id": id, "issued_ts": ts }).to_string();
        let signed = sign::sign(payload.as_bytes(), sk);
        serde_json::json!({
            "error": "removed",
            "removed_notice": {
                "server_public_key": pk_b64,
                "signed_payload": crate::common::encode64(&signed),
            }
        })
        .to_string()
    }

    #[test]
    fn only_a_signed_fresh_removed_notice_for_this_machine_counts() {
        hbb_common::sodiumoxide::init().ok();
        let (pk, sk) = sign::gen_keypair();
        let pinned = crate::common::encode64(pk.as_ref());
        let ok = |body: &str| verify_removed_notice(body, &pinned, "352069946", 5_000, 10_000, 300, 600);
        // Valid.
        assert_eq!(ok(&notice(&sk, &pinned, "nemo-removed", "352069946", 9_500)), Ok(9_500));
        // Another machine; another kind; not newer than the accepted-policy high-water (a
        // re-provisioned machine ignores an old notice); from the future.
        assert!(ok(&notice(&sk, &pinned, "nemo-removed", "111111111", 9_500)).is_err());
        assert!(ok(&notice(&sk, &pinned, "nemo-other", "352069946", 9_500)).is_err());
        assert!(ok(&notice(&sk, &pinned, "nemo-removed", "352069946", 5_000)).is_err());
        assert!(ok(&notice(&sk, &pinned, "nemo-removed", "352069946", 10_301)).is_err());
        // Signed by another key (also when it names itself as the server key).
        let (rpk, rsk) = sign::gen_keypair();
        let rogue = crate::common::encode64(rpk.as_ref());
        assert!(ok(&notice(&rsk, &pinned, "nemo-removed", "352069946", 9_500)).is_err());
        assert!(ok(&notice(&rsk, &rogue, "nemo-removed", "352069946", 9_500)).is_err());
        // Unsigned or other bodies: nothing.
        assert!(ok(r#"{"error":"removed"}"#).is_err());
        assert!(ok(r#"{"error":"peer not found"}"#).is_err());
        assert!(ok("not json").is_err());
        // No pinned key on this machine: nothing can be verified.
        assert!(verify_removed_notice(
            &notice(&sk, &pinned, "nemo-removed", "352069946", 9_500),
            "",
            "352069946",
            5_000,
            10_000,
            300,
            600
        )
        .is_err());
        // Older than the policy age window: a captured notice ages out.
        assert!(ok(&notice(&sk, &pinned, "nemo-removed", "352069946", 9_399)).is_err());
        assert_eq!(ok(&notice(&sk, &pinned, "nemo-removed", "352069946", 9_400)), Ok(9_400));
    }
}
