// SPDX-License-Identifier: Apache-2.0

// The console core: every operation the desktop shell and the WebKit-free
// HTTP transport both expose. Tauri-free by construction — this crate must
// never link the webview stack, so vallum-console still runs on machines
// whose WebKitGTK cannot even start (ADR-0058).

pub mod actions;
pub mod hostfacts;
pub mod reach;
pub mod serve;
pub mod snapshot;

// The serve transport speaks to the inner ring through this facade; the
// ring itself lives in hostfacts.
pub use hostfacts::{health, plan, write_gate};

use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use serde::Serialize;

use actions::{
    BundleOut, Done, InterfaceFields, InviteFields, JoinFields, PeerFields, ReachFields,
    ServerSetupFields,
};
use snapshot::Snapshot;

/// Where the daemon's configs live, the same default the TUI uses.
const CONFIG_DIR: &str = "/etc/vallum";

/// Cadence while the window has focus. One request a second is one connection a
/// second on a serial accept loop, which is the budget the ADR sets.
const FOCUSED: Duration = Duration::from_secs(1);

/// Cadence while the window is open but not focused. An idle console should not
/// keep a daemon busy just because it is on screen.
const UNFOCUSED: Duration = Duration::from_secs(10);

/// What the front-end receives on every poll.
#[derive(Clone, Debug, Serialize)]
pub struct Payload {
    pub ok: bool,
    pub error: Option<String>,
    pub data: Option<Snapshot>,
}

/// One offer of a control socket, by display name and path.
#[derive(Debug, Serialize)]
pub struct InterfaceEntry {
    name: String,
    path: String,
}

/// Installed service instances, including stopped tunnels without a socket.
/// The console needs this list before it can offer a meaningful Connect action.
#[derive(Debug, Serialize)]
pub struct ServiceTarget {
    pub name: String,
    pub path: String,
    pub active: bool,
}

#[derive(Debug)]
struct Inner {
    socket: Option<PathBuf>,
    /// Where the socket was last seen. Survives the daemon stopping.
    last_socket: Option<PathBuf>,
    focused: bool,
    visible: bool,
    /// Bumped on every state change so the poller can abandon a sleep early.
    generation: u64,
    /// Set when a newly selected socket should be read without waiting a tick.
    immediate: bool,
}

/// Shared poller state. One mutex, one condvar: the UI thread only ever needs to
/// say "the window changed", so nothing more elaborate is warranted.
#[derive(Debug)]
pub struct Console {
    inner: Mutex<Inner>,
    wake: Condvar,
    reach_sessions: reach::Registry,
}

impl Console {
    pub fn new() -> Self {
        let candidates = interfaces();
        let initial = (candidates.len() == 1).then(|| PathBuf::from(&candidates[0].path));
        Self {
            reach_sessions: reach::Registry::default(),
            inner: Mutex::new(Inner {
                socket: initial.clone(),
                last_socket: initial,
                // Assume focused until the front-end says otherwise; a window
                // that just opened is the case where a fresh snapshot is wanted.
                focused: true,
                visible: true,
                generation: 0,
                immediate: true,
            }),
            wake: Condvar::new(),
        }
    }
}

impl Default for Console {
    fn default() -> Self {
        Self::new()
    }
}

impl Console {
    pub fn current_socket(&self) -> Option<PathBuf> {
        let current = self.lock().socket.clone();
        if current.is_some() {
            return current;
        }
        let candidates = interfaces();
        let discovered = (candidates.len() == 1).then(|| PathBuf::from(&candidates[0].path));
        if let Some(ref path) = discovered {
            let mut inner = self.lock();
            inner.socket = Some(path.clone());
            inner.last_socket = Some(path.clone());
        }
        discovered
    }

    /// The socket this console is about, even when the daemon behind it has
    /// stopped and taken the socket file with it. Starting a stopped service is
    /// exactly the case where the file is gone, so lifecycle work must not
    /// depend on it existing.
    pub fn known_socket(&self) -> Option<PathBuf> {
        let remembered = {
            let inner = self.lock();
            inner.socket.clone().or_else(|| inner.last_socket.clone())
        };
        remembered.or_else(discover_socket)
    }

    /// The poller's wait: block until there is a socket worth reading — at
    /// once after a selection change, else after the cadence the window's
    /// focus and visibility set. `None` means state moved mid-sleep; the
    /// caller re-reads instead of trusting a stale socket. Visibility and
    /// focus pick the cadence, never whether to read at all: a webview that
    /// reports itself hidden (occluded, minimised, or a quirk of the
    /// toolkit) must not leave the console showing a dead zero state.
    pub fn socket_to_poll(&self) -> Option<PathBuf> {
        let mut inner = self.lock();
        while inner.socket.is_none() {
            inner = self
                .wake
                .wait(inner)
                .unwrap_or_else(PoisonError::into_inner);
        }
        if inner.immediate {
            inner.immediate = false;
            return inner.socket.clone();
        }
        let interval = if inner.focused && inner.visible {
            FOCUSED
        } else {
            UNFOCUSED
        };
        let generation = inner.generation;
        let deadline = Instant::now() + interval;
        let mut current = inner;
        loop {
            let now = Instant::now();
            if now >= deadline || current.generation != generation {
                break;
            }
            let remaining = deadline - now;
            let (guard, _) = self
                .wake
                .wait_timeout(current, remaining)
                .unwrap_or_else(PoisonError::into_inner);
            current = guard;
        }
        if current.generation != generation {
            None
        } else {
            current.socket.clone()
        }
    }

    /// The window reported a focus/visibility change; ignore duplicates.
    pub fn note_window_state(&self, focused: bool, visible: bool) {
        let unchanged = {
            let inner = self.lock();
            inner.focused == focused && inner.visible == visible
        };
        if unchanged {
            return;
        }
        self.changed(|inner| {
            inner.focused = focused;
            inner.visible = visible;
        });
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn changed(&self, mutate: impl FnOnce(&mut Inner)) {
        let mut inner = self.lock();
        mutate(&mut inner);
        inner.generation = inner.generation.wrapping_add(1);
        self.wake.notify_all();
    }
}

pub fn interfaces() -> Vec<InterfaceEntry> {
    let mut entries: Vec<InterfaceEntry> = Vec::new();
    // `VALLUM_RUNTIME_DIR` lets a daemon that cannot own /run/vallum publish
    // its socket where the console can read it — the lab and the test runs use
    // it; a normal install never sets it.
    let dir = std::env::var_os("VALLUM_RUNTIME_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| vallum_config::runtime_dir().to_path_buf());
    if let Ok(read) = std::fs::read_dir(&dir) {
        for entry in read.flatten() {
            let path = entry.path();
            if path.extension().and_then(|extension| extension.to_str()) != Some("sock") {
                continue;
            }
            let name = path
                .file_stem()
                .and_then(|stem| stem.to_str())
                .unwrap_or("vallum")
                .to_owned();
            entries.push(InterfaceEntry {
                name,
                path: path.display().to_string(),
            });
        }
    }
    entries.sort_by(|left, right| left.name.cmp(&right.name));
    entries
}

pub fn service_targets() -> Vec<ServiceTarget> {
    let dir = std::env::var_os("VALLUM_RUNTIME_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| vallum_config::runtime_dir().to_path_buf());
    let mut systemd_units: Vec<(String, bool)> = Vec::new();
    if let Some(output) = systemctl(&[
        "list-units",
        "vallum@*",
        "--all",
        "--plain",
        "--no-legend",
        "--no-pager",
    ]) {
        for line in output.lines() {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let fields = if fields.first() == Some(&"●") {
                &fields[1..]
            } else {
                &fields[..]
            };
            let Some(name) = fields
                .first()
                .and_then(|unit| unit.strip_prefix("vallum@"))
                .and_then(|unit| unit.strip_suffix(".service"))
            else {
                continue;
            };
            // An instance is used in a privileged operation; never turn
            // arbitrary systemctl output into an unchecked unit argument.
            if !valid_target_name(name) {
                continue;
            }
            systemd_units.push((name.to_owned(), fields.get(2) == Some(&"active")));
        }
    }
    // list-units omits stopped, disabled instances after a reboot. Ask the
    // narrow installer helper for *names only*; older installs fall back to
    // systemd discovery until the helper is updated.
    let installed_configs: Option<Vec<String>> = vallum::host::probes::bounded_output(
        std::process::Command::new("sudo").args(["-n", "/usr/local/sbin/vallum-ops", "list"]),
        std::time::Duration::from_secs(10),
    )
    .filter(|output| output.status.success())
    .map(|output| {
        String::from_utf8_lossy(&output.stdout)
            .lines()
            .map(|line| line.trim().to_owned())
            .filter(|line| !line.is_empty())
            .collect()
    });
    if let Some(configs) = &installed_configs {
        for name in configs {
            if valid_target_name(name) && !systemd_units.iter().any(|(unit, _)| unit == name) {
                let active = systemctl(&["is-active", &format!("vallum@{name}")]).as_deref()
                    == Some("active");
                systemd_units.push((name.clone(), active));
            }
        }
    }
    let live_sockets = interfaces();
    assemble_service_targets(
        &systemd_units,
        installed_configs.as_deref(),
        &live_sockets,
        &dir,
    )
}

/// Merge systemd units, `vallum-ops list` configs, and live sockets into
/// selectable console targets while filtering out non-VPN helper names and
/// dead post-purge ghost units.
fn assemble_service_targets(
    systemd_units: &[(String, bool)],
    installed_configs: Option<&[String]>,
    live_sockets: &[InterfaceEntry],
    runtime_dir: &std::path::Path,
) -> Vec<ServiceTarget> {
    let mut targets: Vec<ServiceTarget> = Vec::new();

    for (name, active) in systemd_units {
        if !valid_target_name(name) || name == "vallum-cleanup" {
            continue;
        }
        let has_config =
            installed_configs.is_none_or(|configs| configs.iter().any(|cfg| cfg == name));
        if *active || has_config {
            targets.push(ServiceTarget {
                name: name.clone(),
                path: runtime_dir
                    .join(format!("{name}.sock"))
                    .display()
                    .to_string(),
                active: *active,
            });
        }
    }

    if let Some(configs) = installed_configs {
        for name in configs {
            if !valid_target_name(name) || name == "vallum-cleanup" {
                continue;
            }
            if !targets.iter().any(|target| target.name == *name) {
                targets.push(ServiceTarget {
                    name: name.clone(),
                    path: runtime_dir
                        .join(format!("{name}.sock"))
                        .display()
                        .to_string(),
                    active: false,
                });
            }
        }
    }

    // A hand-run daemon may not have a systemd unit. It is still observable,
    // but lifecycle actions must not be offered for it in the UI.
    for entry in live_sockets {
        if !targets.iter().any(|target| target.path == entry.path) {
            targets.push(ServiceTarget {
                name: entry.name.clone(),
                path: entry.path.clone(),
                active: false,
            });
        }
    }

    targets.sort_by(|a, b| b.active.cmp(&a.active).then(a.name.cmp(&b.name)));
    targets
}

fn valid_target_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

pub fn select_path(console: &Console, path: String) {
    console.changed(|inner| {
        inner.socket = Some(PathBuf::from(path.clone()));
        inner.last_socket = Some(PathBuf::from(path));
        inner.immediate = true;
    });
}

/// The socket the console is pointed at.
pub fn selected(console: &Console) -> Result<PathBuf, String> {
    console
        .current_socket()
        .ok_or_else(|| "no interface selected".to_owned())
}

/// The config that owns the selected socket, when this process can read it.
fn config_of(socket: &std::path::Path) -> Option<PathBuf> {
    // The installed layout keeps configs in /etc/vallum. A lab or a hand-run
    // daemon keeps its config beside the socket it publishes, and the console
    // should find that too rather than reporting "no config" at the operator.
    actions::config_for(socket, std::path::Path::new(CONFIG_DIR)).or_else(|| {
        socket
            .parent()
            .and_then(|dir| actions::config_for(socket, dir))
    })
}

pub fn rotate_at(socket: &std::path::Path, name: &str, new_line: &str) -> Result<Done, String> {
    // Config edits pass here from both transports; the gate lives with the
    // write, not the route.
    crate::hostfacts::write_gate(socket)?;
    let config = config_of(socket).ok_or_else(|| {
        format!(
            "no readable config under {CONFIG_DIR} names this socket — run the console as root to rotate the stored identity"
        )
    })?;
    let suite = snapshot::fetch(socket)
        .ok()
        .map(|snapshot| snapshot.suite_id());
    actions::rotate(&config, name, new_line, suite)
}

pub fn finalize_at(socket: &std::path::Path, name: &str) -> Result<Done, String> {
    // Config edits pass here from both transports; the gate lives with the
    // write, not the route.
    crate::hostfacts::write_gate(socket)?;
    let config = config_of(socket).ok_or_else(|| {
        format!(
            "no readable config under {CONFIG_DIR} names this socket — run the console as root to finalise"
        )
    })?;
    actions::finalize(&config, name)
}

pub fn invite_at(socket: &std::path::Path, fields: &InviteFields) -> Result<Done, String> {
    // Both transports pass here; the gate lives with the write, not the route.
    crate::hostfacts::write_gate(socket)?;
    let interface = socket
        .file_stem()
        .and_then(|stem| stem.to_str())
        .unwrap_or("vallum0")
        .to_owned();
    let device = snapshot::fetch(socket).ok();
    let config = config_of(socket);
    let listen = device
        .as_ref()
        .and_then(|snapshot| snapshot.listen_port)
        .map(|port| format!("0.0.0.0:{port}"));
    let public_line = device
        .as_ref()
        .map_or_else(String::new, |snapshot| snapshot.public_line.clone());
    match actions::invite(
        &interface,
        config.as_deref(),
        listen.as_deref(),
        &public_line,
        fields,
    ) {
        Ok(done) => Ok(done),
        Err(error) => {
            // When running on a real host as an unprivileged user, `/etc/vallum/*.toml`
            // is 0600 root so `config` is None and `actions::invite` cannot read
            // `public_endpoint`. If `VALLUM_RUNTIME_DIR` is not overridden (i.e. not a
            // synthetic test harness), try `vallum-ops invite`.
            if config.is_none()
                && std::env::var_os("VALLUM_RUNTIME_DIR").is_none()
                && std::path::Path::new("/usr/local/sbin/vallum-ops").exists()
            {
                let name = actions::validate_peer_name(&fields.name)?;
                let ttl = if fields.ttl_minutes.trim().is_empty() {
                    "60"
                } else {
                    fields.ttl_minutes.trim()
                };
                let mut ops_args = vec!["invite", name, ttl, &interface];
                if !fields.pinned.trim().is_empty() {
                    ops_args.push(fields.pinned.trim());
                }
                if let Ok(out) = run_ops_with_stdin(&ops_args, None) {
                    if let Some(ticket) = out
                        .split_whitespace()
                        .find(|token| token.starts_with("vallum1-join:") && token.len() > 40)
                    {
                        return Ok(Done {
                            message: format!(
                                "invite minted for `{name}` (UDP 51821 responder active)"
                            ),
                            command: Some(format!("sudo vallum join {ticket}")),
                        });
                    }
                }
            }
            let has_remote_peer = device.as_ref().is_some_and(|snap| {
                snap.peers
                    .iter()
                    .any(|p| !p.endpoint.is_empty() && p.endpoint != "(none)")
            });
            if has_remote_peer && error.contains("public_endpoint") {
                Err(format!(
                    "{error}\n\nThis machine is a client connected to a remote server. Run `vallum peer invite <name>` on the server to mint an invite."
                ))
            } else {
                Err(error)
            }
        }
    }
}

pub fn join_network_at(console: &Arc<Console>, fields: &JoinFields) -> Result<Done, String> {
    let ticket = actions::extract_join_ticket(&fields.ticket)?;
    // A desk account token rides the same stdin channel as the ticket —
    // `vallum-ops join` reads it as a second line and exports it for
    // `vallum join` as VALLUM_ACCOUNT. Env cannot cross sudo/pkexec, and
    // argv would put the credential in ps.
    let account = fields.account.trim();
    let desk = fields.desk.trim();
    let stdin_payload = if account.is_empty() {
        ticket.to_owned()
    } else {
        if !vallum_config::valid_account_token(account) {
            return Err("the account number is 32 or 64 lowercase hex characters".to_owned());
        }
        // Line 3 is the desk origin — `vallum-ops join` re-validates the
        // charset before re-exporting it, so it is bounded here the same
        // way (`vallum-ops`: [A-Za-z0-9.:/\[\]_-], no leading dash).
        if !desk.is_empty()
            && (desk.starts_with('-')
                || !desk.chars().all(|c| {
                    c.is_ascii_alphanumeric()
                        || matches!(c, '.' | ':' | '/' | '[' | ']' | '_' | '-')
                }))
        {
            return Err("the desk endpoint has characters the ops dispatcher refuses".to_owned());
        }
        if desk.is_empty() {
            format!("{ticket}\n{account}")
        } else {
            format!("{ticket}\n{account}\n{desk}")
        }
    };
    let output = run_ops_with_stdin(&["join"], Some(&stdin_payload))?;
    if console.current_socket().is_none() {
        if let Some(found) = discover_socket() {
            select_path(console, found.display().to_string());
        }
    }
    let summary = output
        .lines()
        .find(|line| line.contains("enrolled ") || line.contains("handshake with the server"))
        .unwrap_or("joined network and started tunnel service")
        .trim();
    Ok(Done {
        message: summary.to_owned(),
        command: None,
    })
}

impl Console {
    /// The Reach pairing session registry (two-stage spark ceremony).
    pub fn reach_sessions(&self) -> &reach::Registry {
        &self.reach_sessions
    }
}

/// Begin a two-stage Reach pairing session: the privileged ops child is held
/// open while the human compares the spark in the GUI.
///
/// # Errors
///
/// A validation error, or a refusal while another ceremony is active.
pub fn reach_begin_at(
    console: &Arc<Console>,
    fields: &ReachFields,
) -> Result<reach::ReachBegin, String> {
    reach::begin(console.reach_sessions(), fields)
}

/// Poll a pairing session.
///
/// # Errors
///
/// `unknown or expired reach session`.
pub fn reach_status_at(
    console: &Arc<Console>,
    session: &str,
) -> Result<reach::ReachStatus, String> {
    reach::status(console.reach_sessions(), session)
}

/// Deliver the human's spark decision to the pairing child.
///
/// # Errors
///
/// `unknown or expired reach session`, or a pipe write failure surfaced as
/// the session's own failure detail.
pub fn reach_answer_at(
    console: &Arc<Console>,
    session: &str,
    confirmed: bool,
) -> Result<reach::ReachStatus, String> {
    reach::answer(console.reach_sessions(), session, confirmed)
}

/// Abort a pairing session.
///
/// # Errors
///
/// `unknown or expired reach session`.
pub fn reach_abort_at(console: &Arc<Console>, session: &str) -> Result<reach::ReachStatus, String> {
    reach::abort(console.reach_sessions(), session)
}

pub fn setup_server_at(console: &Arc<Console>, fields: &ServerSetupFields) -> Result<Done, String> {
    actions::validate_server_setup_fields(fields)?;
    let addr = fields.address.trim();
    let listen = fields.listen.trim();
    let endpoint = fields.public_endpoint.trim();
    let output = run_ops_with_stdin(&["setup-server", addr, listen, endpoint], None)?;
    if console.current_socket().is_none() {
        if let Some(found) = discover_socket() {
            select_path(console, found.display().to_string());
        }
    }
    let summary = output
        .lines()
        .find(|line| line.contains("server ready") || line.contains("vallum0"))
        .unwrap_or("server initialized and service started")
        .trim();
    Ok(Done {
        message: summary.to_owned(),
        command: None,
    })
}

pub fn close_enrollment_at(socket: Option<&std::path::Path>) -> Result<Done, String> {
    let iface = socket
        .and_then(|s| s.file_stem())
        .and_then(|s| s.to_str())
        .unwrap_or("vallum0");
    let _ = actions::validate_peer_name(iface)?;
    run_ops_with_stdin(&["enroll-off", iface], None)?;
    Ok(Done {
        message: format!("closed UDP 51821 enrollment responder for `{iface}`"),
        command: None,
    })
}

/// The stem `enable_units`/`disable_units` acts on: the caller's `iface`,
/// else the live socket's interface name.
pub fn units_stem(console: &Arc<Console>, iface: Option<String>) -> Option<String> {
    iface.or_else(|| {
        console
            .current_socket()
            .and_then(|socket| snapshot::fetch(&socket).ok())
            .map(|snap| snap.interface)
    })
}

/// A bundle export reads the snapshot and mints randomness; nothing is
/// written anywhere, so no gate and no privilege question — the downloaded
/// file is the key's only copy.
pub fn export_at(
    socket: &std::path::Path,
    fingerprint: &str,
    endpoint: &str,
) -> Result<BundleOut, String> {
    actions::export_bundle(socket, fingerprint, endpoint)
}

/// A bundle import writes a config and a key. The directory defaults to the
/// selected interface's config directory — the TUI's rule — so a client
/// bundle lands where the daemon reads, and the error names the CLI when the
/// console cannot write there.
pub fn import_at(
    socket: &std::path::Path,
    bundle_path: &str,
    out_dir: &str,
) -> Result<Done, String> {
    let dir = if out_dir.trim().is_empty() {
        config_of(socket)
            .and_then(|config| {
                config
                    .parent()
                    .map(|parent| parent.to_string_lossy().into_owned())
            })
            .unwrap_or_else(|| CONFIG_DIR.to_owned())
    } else {
        out_dir.to_owned()
    };
    actions::import_bundle(bundle_path, &dir)
}

/// The config that owns the selected socket, read for the editor. Missing or
/// unreadable is an answer, not a fallback: a blank editor that saves would
/// clobber a config the console simply could not see.
pub fn config_text_at(socket: &std::path::Path) -> Result<String, String> {
    let config = config_of(socket).ok_or_else(|| {
        format!(
            "no readable config under {CONFIG_DIR} names this socket — run the console as root to edit it"
        )
    })?;
    actions::read_config(&config)
}

pub fn config_write_at(socket: &std::path::Path, text: &str) -> Result<Done, String> {
    let config = config_of(socket).ok_or_else(|| {
        format!(
            "no readable config under {CONFIG_DIR} names this socket — run the console as root to edit it"
        )
    })?;
    actions::write_config(&config, text)
}

pub fn interface_fields_at(socket: &std::path::Path) -> Result<InterfaceFields, String> {
    let config = config_of(socket).ok_or_else(|| {
        format!(
            "no readable config under {CONFIG_DIR} names this socket — run the console as root to edit it"
        )
    })?;
    actions::read_interface_fields(&config)
}

pub fn apply_interface_at(
    socket: &std::path::Path,
    fields: &InterfaceFields,
) -> Result<Done, String> {
    let config = config_of(socket).ok_or_else(|| {
        format!(
            "no readable config under {CONFIG_DIR} names this socket — run the console as root to edit it"
        )
    })?;
    actions::apply_interface(&config, fields)
}

pub fn save_runtime_at(socket: &std::path::Path) -> Result<Done, String> {
    let config = config_of(socket).ok_or_else(|| {
        format!(
            "no readable config under {CONFIG_DIR} names this socket — run the console as root to save runtime config"
        )
    })?;
    actions::save_runtime(socket, &config)
}

/// The write surface over HTTP: the same functions the Tauri commands call,
/// dispatched from a JSON body. One implementation, two transports.
pub fn dispatch(
    console: &Arc<Console>,
    name: &str,
    body: serde_json::Value,
) -> Result<serde_json::Value, String> {
    // The Tauri commands take `fields: PeerFields` (a named argument, so the
    // IPC body is `{"fields": {...}}`); the HTTP body is the arguments object
    // itself. Unwrap once here so both transports feed the same functions.
    let body = match body.get("fields") {
        Some(inner) => inner.clone(),
        None => body,
    };
    let text = |key: &str| -> Result<String, String> {
        body.get(key)
            .and_then(|value| value.as_str())
            .map(str::to_owned)
            .ok_or_else(|| format!("missing `{key}`"))
    };
    let answer = |done: Done| serde_json::to_value(done).map_err(|error| error.to_string());

    // Onboarding commands must work on a fresh host before any tunnel socket exists.
    match name {
        "join_network" => {
            let fields: JoinFields = serde_json::from_value(body).map_err(|e| e.to_string())?;
            return answer(join_network_at(console, &fields)?);
        }
        "reach_begin" => {
            let fields: ReachFields = serde_json::from_value(body).map_err(|e| e.to_string())?;
            return serde_json::to_value(reach_begin_at(console, &fields)?)
                .map_err(|error| error.to_string());
        }
        "reach_status" => {
            return serde_json::to_value(reach_status_at(console, &text("session")?)?)
                .map_err(|error| error.to_string());
        }
        "reach_answer" => {
            let confirmed = body
                .get("confirmed")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            return serde_json::to_value(reach_answer_at(console, &text("session")?, confirmed)?)
                .map_err(|error| error.to_string());
        }
        "reach_abort" => {
            return serde_json::to_value(reach_abort_at(console, &text("session")?)?)
                .map_err(|error| error.to_string());
        }
        "setup_server" => {
            let fields: ServerSetupFields =
                serde_json::from_value(body).map_err(|e| e.to_string())?;
            return answer(setup_server_at(console, &fields)?);
        }
        "close_enrollment" => {
            let socket = console.current_socket();
            return answer(close_enrollment_at(socket.as_deref())?);
        }
        "qr_frame" => {
            let index = body
                .get("index")
                .and_then(serde_json::Value::as_u64)
                .ok_or_else(|| "missing `index`".to_owned())?;
            return serde_json::to_value(actions::qr_frame(&text("text")?, index as usize)?)
                .map_err(|error| error.to_string());
        }
        "import_bundle" => {
            // `outDir` is optional: a missing key means "the interface's
            // config directory", not a client error. `text` rejects absence,
            // so the key is read directly here.
            let out_dir = body
                .get("outDir")
                .and_then(|value| value.as_str())
                .unwrap_or("")
                .to_owned();
            let socket = console
                .current_socket()
                .unwrap_or_else(|| PathBuf::from("/run/vallum/vallum0.sock"));
            return answer(import_at(&socket, &text("bundlePath")?, &out_dir)?);
        }
        "generate_key" => {
            return serde_json::to_value(actions::generate_key(
                console.current_socket().as_deref(),
            )?)
            .map_err(|error| error.to_string());
        }
        // Guidance and host-state commands must also answer on a bare machine:
        // their whole job is telling the operator what the first step is.
        "suggestions" => {
            return Ok(actions::suggestions(console.current_socket().as_deref()));
        }
        "sync" => return answer(actions::sync_host()?),
        "sync_check" => return answer(actions::sync_check()?),
        "enable_units" | "disable_units" => {
            // The stem comes from the caller's `iface`, else the live
            // socket's interface name; a bare machine can pass `iface` in
            // the body so retirement still works without a daemon.
            let stem = units_stem(
                console,
                body.get("iface")
                    .and_then(|value| value.as_str())
                    .map(str::to_owned),
            );
            let enabled = name == "enable_units";
            return match stem {
                Some(stem) => answer(actions::units_enabled_set(&stem, enabled)?),
                None => Err("no interface to act on".to_owned()),
            };
        }
        _ => {}
    }

    let socket = console
        .current_socket()
        .ok_or_else(|| "no interface selected".to_owned())?;
    match name {
        "add_peer" => {
            let fields: PeerFields =
                serde_json::from_value(body.clone()).map_err(|e| e.to_string())?;
            let result = actions::add(&socket, &fields);
            if let Err(error) = &result {
                // A rejected write is the one case where the exact request
                // matters; log the shape (never the private key, which is not
                // in this body) so the operator can see what was sent.
                eprintln!(
                    "vallum-gui: add_peer rejected: {error} | name={:?} allowed={:?} keepalive={:?} endpoint={:?} line_len={}",
                    fields.name, fields.allowed_ips, fields.keepalive, fields.endpoint, fields.public_line.len()
                );
            }
            answer(result?)
        }
        "edit_peer" => {
            let fields: PeerFields = serde_json::from_value(body).map_err(|e| e.to_string())?;
            answer(actions::edit(&socket, &fields)?)
        }
        "remove_peer" => answer(actions::remove(&socket, &text("publicLine")?)?),
        "rotate_peer" => answer(rotate_at(&socket, &text("name")?, &text("newLine")?)?),
        "finalize_peer" => answer(finalize_at(&socket, &text("name")?)?),
        "invite_peer" => {
            let fields: InviteFields = serde_json::from_value(body).map_err(|e| e.to_string())?;
            answer(invite_at(&socket, &fields)?)
        }
        "read_config" => {
            serde_json::to_value(config_text_at(&socket)?).map_err(|error| error.to_string())
        }
        "write_config" => answer(config_write_at(&socket, &text("text")?)?),
        "read_interface_fields" => {
            serde_json::to_value(interface_fields_at(&socket)?).map_err(|error| error.to_string())
        }
        "apply_interface" => {
            let fields: InterfaceFields =
                serde_json::from_value(body).map_err(|e| e.to_string())?;
            answer(apply_interface_at(&socket, &fields)?)
        }
        "save_runtime" => answer(save_runtime_at(&socket)?),
        "tune_mtu" => {
            serde_json::to_value(actions::tune_mtu(&socket)?).map_err(|error| error.to_string())
        }
        "export_bundle" => serde_json::to_value(export_at(
            &socket,
            &text("fingerprint")?,
            &text("endpoint")?,
        )?)
        .map_err(|error| error.to_string()),
        "apply_device" => answer(actions::apply_device(
            &socket,
            &text("listenPort")?,
            &text("fwmark")?,
        )?),
        other => Err(format!("unknown command `{other}`")),
    }
}

/// Which tunnel is this console about when nothing is selected and no socket
/// exists? A stopped daemon leaves no socket, so ask systemd for the instances
/// it knows about and derive the socket path they would publish.
pub fn discover_socket() -> Option<PathBuf> {
    let targets = service_targets();
    // Starting a stopped instance must never be based on an alphabetical
    // guess. Even one active instance may coexist with another the operator
    // meant to start; only a single candidate is unambiguous.
    sole_target(&targets).map(|target| PathBuf::from(&target.path))
}

fn sole_target(targets: &[ServiceTarget]) -> Option<&ServiceTarget> {
    (targets.len() == 1).then(|| &targets[0])
}

/// The systemd unit that owns a socket: `vallum@<interface>` unless the
/// operator names one (a `vallum-quick@` deployment passes `VALLUM_UNIT`).
pub fn unit_for(socket: &std::path::Path) -> String {
    if let Ok(unit) = std::env::var("VALLUM_UNIT") {
        if !unit.is_empty() {
            return unit;
        }
    }
    let interface = socket
        .file_stem()
        .and_then(|stem| stem.to_str())
        .unwrap_or("vallum0");
    format!("vallum@{interface}")
}

/// Is a full-tunnel trial actually armed?
///
/// `scripts/trial.sh` arms a transient `vallum-trial-<interface>.timer` before
/// it changes anything and stands it down on success, so the timer is the
/// signal while the deadline is pending. Once it fires, the paired `.service`
/// is the revert actually running. Either one active is a trial in progress;
/// neither means the revert would not be undoing anything.
fn trial_armed(interface: &str) -> bool {
    ["timer", "service"].iter().any(|kind| {
        let unit = format!("vallum-trial-{interface}.{kind}");
        trial_is_armed(&systemctl(&["is-active", &unit]).unwrap_or_default())
    })
}

/// Whether a reported unit state means a trial is running.
///
/// Split out from the `systemctl` call so both answers are testable without a
/// real timer. `activating` counts because the timer is armed before the risk
/// is taken, not after.
pub fn trial_is_armed(state: &str) -> bool {
    matches!(state.trim(), "active" | "activating" | "reloading")
}

/// The refusal: nothing to cancel, and where the deliberate undo lives.
pub fn unarmed_cancel_error(interface: &str) -> String {
    format!(
        "no full-tunnel trial is armed on `{interface}`, so there is nothing to cancel. \
         The revert is not a no-op on a working tunnel — it restores the split config and \
         restarts the unit. Run `sudo vallum-ops revert` from a terminal if that is what \
         you want."
    )
}

/// Arm the full-tunnel trial. The operator has seen the plan and typed the
/// confirmation; this hands off to the root-owned dispatcher whose script
/// owns the ordering, the revert timer and the verdict. Its output IS the
/// result — returned verbatim, success or failure.
pub fn apply(confirm: &str) -> Result<String, String> {
    if confirm != "APPLY" {
        return Err("type APPLY in the confirmation field to arm this change".to_owned());
    }
    let mut attempts: Vec<(&str, Vec<&str>)> = vec![(
        "sudo",
        vec!["-n", "/usr/local/sbin/vallum-ops", "full-tunnel"],
    )];
    if effective_uid() != 0 {
        attempts.push(("pkexec", vec!["/usr/local/sbin/vallum-ops", "full-tunnel"]));
    }
    let mut last = String::from("cannot run vallum-ops (is the ops sudoers rule installed?)");
    for (program, args) in attempts {
        match std::process::Command::new(program).args(&args).output() {
            Ok(result) => {
                let text = format!(
                    "{}{}",
                    String::from_utf8_lossy(&result.stdout),
                    String::from_utf8_lossy(&result.stderr)
                );
                if program == "sudo"
                    && !result.status.success()
                    && sudo_may_succeed_via_pkexec(&text)
                {
                    last = text.trim().to_owned();
                    continue;
                }
                let verdict = if result.status.success() {
                    "ok"
                } else {
                    "failed"
                };
                return Ok(format!("[{}]\n{}", verdict, text));
            }
            Err(error) => last = format!("{program}: {error}"),
        }
    }
    Err(last)
}

/// Cancel a running full-tunnel trial: the documented undo, run immediately.
/// Panic first (guard off, routes back, DNS restored), then the split config
/// goes back and the unit is left running — the same end state a failed trial
/// reaches on its own, reached now instead of at the deadline.
///
/// Refused when no trial is armed. The revert restarts a working tunnel, so
/// an unarmed cancel stays refused: the deliberate path is the confirmed
/// [`revert`], where the operator types REVERT for exactly that outcome.
pub fn apply_cancel(socket: &std::path::Path) -> Result<String, String> {
    let interface = socket
        .file_stem()
        .and_then(|stem| stem.to_str())
        .unwrap_or("vallum0");
    if !trial_armed(interface) {
        return Err(unarmed_cancel_error(interface));
    }
    run_ops_revert()
}

/// Revert an applied full tunnel back to the split config, on purpose. The
/// same `vallum-ops revert` the mid-trial cancel runs, minus the armed gate:
/// the typed confirmation IS the deliberation the cancel refusal asks for.
/// The console offers this from the already-full panel; the terminal spelling
/// stays `sudo vallum-ops revert`.
pub fn revert(confirm: &str) -> Result<String, String> {
    if confirm != "REVERT" {
        return Err(
            "type REVERT in the confirmation field to revert to the split tunnel".to_owned(),
        );
    }
    run_ops_revert()
}

/// Run `vallum-ops revert`: guard off, split config back, unit left running.
/// Shared by the mid-trial cancel (gated on an armed trial) and the confirmed
/// revert (gated on the typed word). Never call this without one of those
/// gates: on a host nobody asked to change it restarts a working tunnel.
fn run_ops_revert() -> Result<String, String> {
    let mut attempts: Vec<(&str, Vec<&str>)> =
        vec![("sudo", vec!["-n", "/usr/local/sbin/vallum-ops", "revert"])];
    if effective_uid() != 0 {
        attempts.push(("pkexec", vec!["/usr/local/sbin/vallum-ops", "revert"]));
    }
    let mut last = String::from("cannot run vallum-ops (is the ops sudoers rule installed?)");
    for (program, args) in attempts {
        match std::process::Command::new(program).args(&args).output() {
            Ok(result) => {
                let text = format!(
                    "{}{}",
                    String::from_utf8_lossy(&result.stdout),
                    String::from_utf8_lossy(&result.stderr)
                );
                if program == "sudo"
                    && !result.status.success()
                    && sudo_may_succeed_via_pkexec(&text)
                {
                    last = text.trim().to_owned();
                    continue;
                }
                return if result.status.success() {
                    Ok(text.trim().to_owned())
                } else {
                    Err(text.trim().to_owned())
                };
            }
            Err(error) => last = format!("{program}: {error}"),
        }
    }
    Err(last)
}

pub fn systemctl(args: &[&str]) -> Option<String> {
    let output = std::process::Command::new("systemctl")
        .args(args)
        .output()
        .ok()?;
    Some(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

/// Service state as systemd reports it, unprivileged.
pub fn service_state(socket: &std::path::Path) -> serde_json::Value {
    let unit = unit_for(socket);
    serde_json::json!({
        "unit": unit,
        "active": systemctl(&["is-active", &unit]).unwrap_or_else(|| "unknown".to_owned()),
        "enabled": systemctl(&["is-enabled", &unit]).unwrap_or_else(|| "unknown".to_owned()),
    })
}

/// Start/stop/restart through polkit. `pkexec` shows the desktop's own
/// authentication dialog; nothing here ever prompts for a password in the UI.
pub fn service_action(socket: &std::path::Path, action: &str) -> Result<Done, String> {
    if !matches!(action, "start" | "stop" | "restart") {
        return Err(format!("unknown service action `{action}`"));
    }
    let unit = unit_for(socket);
    // The interface, not the unit: the dispatcher names the unit itself.
    let iface = unit.trim_start_matches("vallum@").to_owned();

    // The write gate is NOT applied here, and the difference matters. It
    // guards writes THROUGH the control socket - a socket wider than 0600
    // exposes the private key to `show --dump`. Starting a unit does not go
    // through the socket, and the daemon checks its own runtime directory
    // before it publishes anything.
    //
    // It used to be applied, and that made the console unable to do the one
    // thing it exists for: a stopped daemon has no socket, so START failed
    // with "control socket unreadable" and never reached systemctl. A tunnel
    // killed by the panic switch could not be started again from the console.
    //
    // The privileged path is `vallum-ops`, the ONE binary the sudoers rule
    // covers. A rule for `systemctl start|stop|restart vallum@*` would let its
    // holder pass any arguments to systemctl, which is a far wider grant than
    // the console needs.
    let attempts: Vec<(&str, Vec<&str>)> = if effective_uid() == 0 {
        vec![(
            "/usr/local/sbin/vallum-ops",
            vec!["service", action, &iface],
        )]
    } else {
        vec![
            (
                "sudo",
                vec![
                    "-n",
                    "/usr/local/sbin/vallum-ops",
                    "service",
                    action,
                    &iface,
                ],
            ),
            (
                "pkexec",
                vec!["/usr/local/sbin/vallum-ops", "service", action, &iface],
            ),
        ]
    };

    let mut last_error = String::from("no way to run systemctl");
    for (program, args) in attempts {
        match std::process::Command::new(program).args(&args).output() {
            Ok(output) if output.status.success() => {
                // Report the state that actually resulted, not the intent.
                let state = service_state(socket);
                let active = state
                    .get("active")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown");
                return Ok(Done {
                    message: format!("{unit}: {active}"),
                    command: None,
                });
            }
            Ok(output) => {
                let combined = format!(
                    "{}{}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                );
                last_error = combined.trim().to_owned();
                if last_error.is_empty() {
                    last_error = format!("{program} exited {}", output.status);
                }
                // Same rule as run_ops_with_stdin: pkexec is only worth it
                // when sudo never reached ops.
                if program != "sudo" || !sudo_may_succeed_via_pkexec(&combined) {
                    return Err(format!("cannot {action} {unit}: {last_error}"));
                }
            }
            Err(error) => last_error = format!("{program}: {error}"),
        }
    }
    Err(format!("cannot {action} {unit}: {last_error}"))
}

/// The unit's last log lines, as journald will give them to this user.
pub fn logs_tail(socket: &std::path::Path, lines: u32) -> serde_json::Value {
    let unit = unit_for(socket);
    let output = std::process::Command::new("journalctl")
        .args([
            "-u",
            &unit,
            "-n",
            &lines.to_string(),
            "--no-pager",
            "-o",
            "cat",
        ])
        .output();
    match output {
        Ok(output) if output.status.success() => serde_json::json!({
            "unit": unit,
            "lines": String::from_utf8_lossy(&output.stdout).trim_end(),
        }),
        Ok(output) => serde_json::json!({
            "unit": unit,
            "error": String::from_utf8_lossy(&output.stderr).trim(),
        }),
        Err(error) => serde_json::json!({ "unit": unit, "error": error.to_string() }),
    }
}

/// sudo's own *authorization* refusals — the only failures where the pkexec
/// fallback can still reach ops. Anything else is ops' own verdict (or a
/// missing binary pkexec cannot fix either), and re-running it under pkexec
/// fires the privileged command twice behind a desktop auth dialog.
fn sudo_may_succeed_via_pkexec(output: &str) -> bool {
    output.contains("password is required")
        || output.contains("terminal is required")
        || output.contains("not allowed to execute")
        || output.contains("not in the sudoers")
        || output.contains("sudoers sources")
}

/// Run a privileged `vallum-ops` subcommand (with optional stdin payload),
/// trying direct execution when root, `sudo -n`, and `pkexec`.
pub fn run_ops_with_stdin(ops_args: &[&str], stdin_data: Option<&str>) -> Result<String, String> {
    run_ops_inner(ops_args, stdin_data, None)
}

/// A read-only ops query with a hard deadline. Mutations wait as long as the
/// privilege helper waits — a false timeout on a write that completes behind
/// the operator's back is worse than the wait — but a *query* that cannot
/// answer is a wedge, not a result: the console above it degrades to "cannot
/// say", which is the honest answer on a sick host.
pub(crate) fn run_ops_read(ops_args: &[&str]) -> Result<String, String> {
    const OPS_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
    run_ops_inner(ops_args, None, Some(OPS_READ_TIMEOUT))
}

fn run_ops_inner(
    ops_args: &[&str],
    stdin_data: Option<&str>,
    timeout: Option<std::time::Duration>,
) -> Result<String, String> {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let mut attempts: Vec<(&str, Vec<&str>)> = Vec::new();
    if effective_uid() == 0 {
        attempts.push(("/usr/local/sbin/vallum-ops", ops_args.to_vec()));
    } else {
        let mut sudo_args = vec!["-n", "/usr/local/sbin/vallum-ops"];
        sudo_args.extend_from_slice(ops_args);
        attempts.push(("sudo", sudo_args));

        let mut pkexec_args = vec!["/usr/local/sbin/vallum-ops"];
        pkexec_args.extend_from_slice(ops_args);
        attempts.push(("pkexec", pkexec_args));
    }

    let mut last_error =
        String::from("cannot run /usr/local/sbin/vallum-ops (is the ops sudoers rule installed?)");
    for (program, args) in attempts {
        let mut cmd = Command::new(program);
        cmd.args(&args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let output = if let (Some(deadline), None) = (timeout, stdin_data) {
            // Bounded read-only path. stdin is null inside the helper: a
            // privilege helper must never inherit the console's input stream,
            // where it can block on a pipe that never closes.
            vallum::host::probes::bounded_output(&mut cmd, deadline)
        } else {
            if stdin_data.is_some() {
                cmd.stdin(Stdio::piped());
            } else {
                // No payload still means null stdin, never inheritance.
                cmd.stdin(Stdio::null());
            }
            let Ok(mut child) = cmd.spawn() else {
                continue;
            };
            if let Some(input) = stdin_data {
                if let Some(mut child_stdin) = child.stdin.take() {
                    let _ = writeln!(child_stdin, "{input}");
                }
            }
            child.wait_with_output().ok()
        };
        if let Some(output) = output {
            let combined = format!(
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            if output.status.success() {
                return Ok(combined);
            }
            let trimmed = combined.trim();
            if !trimmed.is_empty() {
                last_error = trimmed.to_owned();
            } else {
                last_error = format!("{program} exited {}", output.status);
            }
            // Only sudo's authorization refusals justify the pkexec retry —
            // it can still reach ops where the sudoers rule is missing. Any
            // other failure IS ops' answer (or a missing binary pkexec cannot
            // fix): returning it avoids a pointless dialog and a second run.
            if program != "sudo" || !sudo_may_succeed_via_pkexec(&combined) {
                return Err(last_error);
            }
        }
    }
    Err(last_error)
}

/// The effective uid, without pulling libc in for one number.
fn effective_uid() -> u32 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            if let Some(effective) = rest.split_whitespace().nth(1) {
                if let Ok(uid) = effective.parse() {
                    return uid;
                }
            }
        }
    }
    65534
}

pub fn panic() -> Result<Done, String> {
    // `sudo -n` when the installer's rule is present; otherwise polkit, so the
    // escape hatch works on a host where the rule is missing. The one control
    // that matters must not depend on a config file being right.
    let mut attempts: Vec<(&str, Vec<&str>)> =
        vec![("sudo", vec!["-n", "/usr/local/sbin/vallum-panic"])];
    if effective_uid() != 0 {
        attempts.push(("pkexec", vec!["/usr/local/sbin/vallum-panic"]));
    }
    let mut last = String::from("cannot run vallum-panic");
    let mut output = None;
    for (program, args) in attempts {
        match std::process::Command::new(program).args(&args).output() {
            Ok(result) if result.status.success() => {
                output = Some(result);
                break;
            }
            Ok(result) => {
                last = String::from_utf8_lossy(&result.stderr).trim().to_owned();
            }
            Err(error) => last = format!("{program}: {error}"),
        }
    }
    let Some(output) = output else {
        return Err(last);
    };
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    if output.status.success() {
        Ok(Done {
            message: text
                .trim()
                .lines()
                .last()
                .unwrap_or("internet restored")
                .to_owned(),
            command: None,
        })
    } else {
        Err(text.trim().to_owned())
    }
}

/// A `vallum://join` or `vallum://account` URI the desktop handed us on
/// launch (the .desktop file owns the scheme when the GUI is installed).
/// Held once: the UI takes it on first render, shows the confirm surface
/// or the refusal, and the store returns empty forever after. One URI per
/// launch — a second click opens a second instance, never overwrites the
/// parked intent.
static PENDING_URI: std::sync::Mutex<Option<Result<actions::UriIntent, String>>> =
    std::sync::Mutex::new(None);

/// The shared take: Tauri command and the HTTP transport's `/api/uri-intent`.
pub fn set_pending_uri(intent: Result<actions::UriIntent, String>) {
    *PENDING_URI.lock().unwrap_or_else(PoisonError::into_inner) = Some(intent);
}

pub fn take_pending_uri() -> serde_json::Value {
    match PENDING_URI
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take()
    {
        None => serde_json::Value::Null,
        Some(Ok(intent)) => serde_json::json!({ "intent": intent }),
        Some(Err(refusal)) => serde_json::json!({ "refusal": refusal }),
    }
}

#[cfg(test)]
mod ux_tests {
    use super::{
        assemble_service_targets, sole_target, valid_target_name, InterfaceEntry, ServiceTarget,
    };
    use std::path::Path;

    #[test]
    fn tunnel_names_cannot_be_unit_options_or_paths() {
        assert!(valid_target_name("laptop"));
        assert!(!valid_target_name("-help"));
        assert!(!valid_target_name("../other"));
        assert!(!valid_target_name("space name"));
        assert!(!valid_target_name("longer-than-fifteen"));
    }

    #[test]
    fn service_targets_filter_cleanup_and_ghost_units() {
        let systemd = vec![
            ("vallum-cleanup".to_owned(), false),
            ("vallum0".to_owned(), false),
            ("laptop".to_owned(), false),
            ("live0".to_owned(), true),
        ];
        let configs = vec!["laptop".to_owned(), "backup".to_owned()];
        let sockets = vec![InterfaceEntry {
            name: "handrun".to_owned(),
            path: "/run/vallum/handrun.sock".to_owned(),
        }];

        let targets =
            assemble_service_targets(&systemd, Some(&configs), &sockets, Path::new("/run/vallum"));
        let names: Vec<(&str, bool)> = targets
            .iter()
            .map(|t| (t.name.as_str(), t.active))
            .collect();
        // Active unit first, stopped configured units + live sockets present,
        // vallum-cleanup and unconfigured inactive ghost `vallum0` excluded.
        assert_eq!(
            names,
            vec![
                ("live0", true),
                ("backup", false),
                ("handrun", false),
                ("laptop", false),
            ]
        );
    }

    #[test]
    fn service_targets_keep_systemd_units_when_ops_list_unavailable() {
        let systemd = vec![
            ("vallum-cleanup".to_owned(), false),
            ("vallum0".to_owned(), false),
        ];
        let targets = assemble_service_targets(&systemd, None, &[], Path::new("/run/vallum"));
        let names: Vec<&str> = targets.iter().map(|t| t.name.as_str()).collect();
        assert_eq!(names, vec!["vallum0"]);
    }

    #[test]
    fn multiple_installed_tunnels_never_auto_select_a_lifecycle_target() {
        let laptop = ServiceTarget {
            name: "laptop".into(),
            path: "/run/vallum/laptop.sock".into(),
            active: true,
        };
        let old = ServiceTarget {
            name: "vallum0".into(),
            path: "/run/vallum/vallum0.sock".into(),
            active: false,
        };
        assert!(sole_target(&[]).is_none());
        assert_eq!(
            sole_target(&[laptop]).map(|t| t.name.as_str()),
            Some("laptop")
        );
        assert!(sole_target(&[
            ServiceTarget {
                name: "laptop".into(),
                path: "/run/vallum/laptop.sock".into(),
                active: true,
            },
            old
        ])
        .is_none());
    }
}
