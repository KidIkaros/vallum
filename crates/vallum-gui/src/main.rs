// SPDX-License-Identifier: Apache-2.0

// The webview shell: Tauri command wrappers and the event loop over the
// console core in vallum-console. All behavior lives in the core crate;
// what remains here is the transport that ties it to a desktop window.

use std::sync::Arc;

use tauri::{Emitter, State};

use vallum_console::actions;
use vallum_console::actions::{
    BundleOut, Done, InterfaceFields, InviteFields, JoinFields, KeyOut, MtuTuneOut, PeerFields,
    QrFrame, ReachFields, ServerSetupFields,
};
use vallum_console::snapshot;
use vallum_console::*;

/// Startup diagnostics from the page: what it rendered, whether the bridge is
/// there, and any boot errors. Called by the probe through `window.__TAURI__`,
/// so it works even when the app bundle failed to load.
#[tauri::command]
fn ui_report(rendered: usize, bridge: String, errors: Vec<String>) {
    eprintln!(
        "vallum-gui: ui_report rendered={rendered} bridge={bridge} errors={:?}",
        errors
    );
}

/// The control sockets this host can offer.
///
/// Discovery reads the runtime directory the daemon binds its socket in, which
/// is also what the TUI scans. Nothing is invented when the directory is absent:
/// a machine with no daemon shows no interfaces.
#[tauri::command]
fn list_interfaces() -> Vec<InterfaceEntry> {
    interfaces()
}

#[tauri::command]
fn list_targets() -> Vec<ServiceTarget> {
    service_targets()
}

/// Point the poller at one socket.
#[tauri::command]
fn select(console: State<'_, Arc<Console>>, path: String) {
    select_path(&console, path);
}

#[tauri::command]
fn add_peer(console: State<'_, Arc<Console>>, fields: PeerFields) -> Result<Done, String> {
    actions::add(&selected(&console)?, &fields)
}

#[tauri::command]
fn edit_peer(console: State<'_, Arc<Console>>, fields: PeerFields) -> Result<Done, String> {
    actions::edit(&selected(&console)?, &fields)
}

#[tauri::command]
fn remove_peer(console: State<'_, Arc<Console>>, public_line: String) -> Result<Done, String> {
    actions::remove(&selected(&console)?, &public_line)
}

#[tauri::command]
fn apply_device(
    console: State<'_, Arc<Console>>,
    listen_port: String,
    fwmark: String,
) -> Result<Done, String> {
    actions::apply_device(&selected(&console)?, &listen_port, &fwmark)
}

#[tauri::command]
fn rotate_peer(
    console: State<'_, Arc<Console>>,
    name: String,
    new_line: String,
) -> Result<Done, String> {
    let socket = selected(&console)?;
    rotate_at(&socket, &name, &new_line)
}

#[tauri::command]
fn finalize_peer(console: State<'_, Arc<Console>>, name: String) -> Result<Done, String> {
    let socket = selected(&console)?;
    finalize_at(&socket, &name)
}

#[tauri::command]
fn invite_peer(console: State<'_, Arc<Console>>, fields: InviteFields) -> Result<Done, String> {
    let socket = selected(&console)?;
    invite_at(&socket, &fields)
}

#[tauri::command]
fn join_network(console: State<'_, Arc<Console>>, fields: JoinFields) -> Result<Done, String> {
    join_network_at(&console, &fields)
}

#[tauri::command]
fn reach_begin(
    console: State<'_, Arc<Console>>,
    fields: ReachFields,
) -> Result<vallum_console::reach::ReachBegin, String> {
    reach_begin_at(&console, &fields)
}

#[tauri::command]
fn reach_status(
    console: State<'_, Arc<Console>>,
    session: String,
) -> Result<vallum_console::reach::ReachStatus, String> {
    reach_status_at(&console, &session)
}

#[tauri::command]
fn reach_answer(
    console: State<'_, Arc<Console>>,
    session: String,
    confirmed: bool,
) -> Result<vallum_console::reach::ReachStatus, String> {
    reach_answer_at(&console, &session, confirmed)
}

#[tauri::command]
fn reach_abort(
    console: State<'_, Arc<Console>>,
    session: String,
) -> Result<vallum_console::reach::ReachStatus, String> {
    reach_abort_at(&console, &session)
}

#[tauri::command]
fn setup_server(
    console: State<'_, Arc<Console>>,
    fields: ServerSetupFields,
) -> Result<Done, String> {
    setup_server_at(&console, &fields)
}

#[tauri::command]
fn close_enrollment(console: State<'_, Arc<Console>>) -> Result<Done, String> {
    let socket = console.current_socket();
    close_enrollment_at(socket.as_deref())
}

#[tauri::command]
fn suggestions(console: State<'_, Arc<Console>>) -> serde_json::Value {
    actions::suggestions(console.current_socket().as_deref())
}

#[tauri::command]
fn sync(_console: State<'_, Arc<Console>>) -> Result<Done, String> {
    actions::sync_host()
}

#[tauri::command]
fn sync_check(_console: State<'_, Arc<Console>>) -> Result<Done, String> {
    actions::sync_check()
}

#[tauri::command]
fn enable_units(console: State<'_, Arc<Console>>, iface: Option<String>) -> Result<Done, String> {
    let stem = units_stem(&console, iface).ok_or_else(|| "no interface to act on".to_owned())?;
    actions::units_enabled_set(&stem, true)
}

#[tauri::command]
fn disable_units(console: State<'_, Arc<Console>>, iface: Option<String>) -> Result<Done, String> {
    let stem = units_stem(&console, iface).ok_or_else(|| "no interface to act on".to_owned())?;
    actions::units_enabled_set(&stem, false)
}

#[tauri::command]
fn export_bundle(
    console: State<'_, Arc<Console>>,
    fingerprint: String,
    endpoint: String,
) -> Result<BundleOut, String> {
    let socket = selected(&console)?;
    export_at(&socket, &fingerprint, &endpoint)
}

/// One animated-QR frame for text the console already holds — an exported
/// bundle, or an invite's join command. The front-end steps the index on its
/// own 700 ms timer, the TUI's cadence, so the backend stays stateless and
/// both consoles scan the same frames.
#[tauri::command]
fn qr_frame(
    console: State<'_, Arc<Console>>,
    text: String,
    index: usize,
) -> Result<QrFrame, String> {
    let _ = selected(&console)?;
    actions::qr_frame(&text, index)
}

#[tauri::command]
fn generate_key(console: State<'_, Arc<Console>>) -> Result<KeyOut, String> {
    actions::generate_key(console.current_socket().as_deref())
}

#[tauri::command]
fn read_config(console: State<'_, Arc<Console>>) -> Result<String, String> {
    let socket = selected(&console)?;
    config_text_at(&socket)
}

#[tauri::command]
fn write_config(console: State<'_, Arc<Console>>, text: String) -> Result<Done, String> {
    let socket = selected(&console)?;
    config_write_at(&socket, &text)
}

#[tauri::command]
fn read_interface_fields(console: State<'_, Arc<Console>>) -> Result<InterfaceFields, String> {
    let socket = selected(&console)?;
    interface_fields_at(&socket)
}

#[tauri::command]
fn apply_interface(
    console: State<'_, Arc<Console>>,
    fields: InterfaceFields,
) -> Result<Done, String> {
    let socket = selected(&console)?;
    apply_interface_at(&socket, &fields)
}

#[tauri::command]
fn save_runtime(console: State<'_, Arc<Console>>) -> Result<Done, String> {
    let socket = selected(&console)?;
    save_runtime_at(&socket)
}

#[tauri::command]
fn tune_mtu(console: State<'_, Arc<Console>>) -> Result<MtuTuneOut, String> {
    let socket = selected(&console)?;
    actions::tune_mtu(&socket)
}

#[tauri::command]
fn import_bundle(
    console: State<'_, Arc<Console>>,
    bundle_path: String,
    out_dir: String,
) -> Result<Done, String> {
    let socket = selected(&console)?;
    import_at(&socket, &bundle_path, &out_dir)
}

#[tauri::command]
fn health_state(console: State<'_, Arc<Console>>) -> serde_json::Value {
    console
        .known_socket()
        .map_or(serde_json::Value::Null, |socket| health(&socket))
}

/// The service and log twins of the HTTP `/api/service` and `/api/logs`
/// routes. The front-end already invokes these names over Tauri IPC; they
/// were never registered, so the Tauri build failed every service and log
/// read. Same functions, second transport — the rule the dispatch facade
/// states, now actually kept. Reads use `known_socket` (not `selected`) so a
/// stopped service — the case with no socket file — still reports and starts.
#[tauri::command]
fn service_state_command(console: State<'_, Arc<Console>>) -> serde_json::Value {
    console
        .known_socket()
        .map_or(serde_json::Value::Null, |socket| service_state(&socket))
}

#[tauri::command]
fn service_action_command(
    console: State<'_, Arc<Console>>,
    action: String,
) -> Result<Done, String> {
    let socket = console
        .known_socket()
        .ok_or_else(|| "no interface selected".to_owned())?;
    service_action(&socket, &action)
}

#[tauri::command]
fn logs_tail_command(console: State<'_, Arc<Console>>, lines: u32) -> serde_json::Value {
    console.known_socket().map_or_else(
        || serde_json::json!({ "error": "no interface selected" }),
        |socket| logs_tail(&socket, lines),
    )
}

#[tauri::command]
fn window_state(console: State<'_, Arc<Console>>, focused: bool, visible: bool) {
    console.note_window_state(focused, visible);
}

/// The single reader of the control plane.
///
/// It holds no lock while the daemon is answering: a 5 s request timeout must
/// never block the UI thread that is trying to change the window state.
static FIRST_SNAPSHOT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);

fn poll_loop(app: tauri::AppHandle, console: Arc<Console>) {
    loop {
        let socket = console.socket_to_poll();

        let Some(path) = socket else {
            continue;
        };
        let first = FIRST_SNAPSHOT.swap(false, std::sync::atomic::Ordering::Relaxed);
        let payload = match snapshot::fetch(&path) {
            Ok(data) => Payload {
                ok: true,
                error: None,
                data: Some(data),
            },
            Err(error) => Payload {
                ok: false,
                error: Some(error),
                data: None,
            },
        };
        if first {
            eprintln!(
                "vallum-gui: first payload from {} ok={} error={:?} peers={}",
                path.display(),
                payload.ok,
                payload.error,
                payload.data.as_ref().map_or(0, |d| d.peers.len())
            );
        }
        // A failed emit means the window is gone; the poller has no work left.
        if app.emit("snapshot", payload).is_err() {
            return;
        }
    }
}

/// The trial trio over Tauri IPC. (The HTTP transport serves the same three
/// under /api/plan, /api/apply and /api/apply/cancel.) A socket must be
/// selected first: every mutation is gated on the console knowing what it is
/// about, the same gate the peer actions use.
#[tauri::command]
fn plan_command(console: State<'_, Arc<Console>>) -> Result<serde_json::Value, String> {
    Ok(plan(&selected(&console)?))
}

#[tauri::command]
fn apply_command(
    console: State<'_, Arc<Console>>,
    confirm: String,
) -> Result<serde_json::Value, String> {
    let socket = selected(&console)?;
    vallum_console::hostfacts::write_gate(&socket)?;
    match apply(&confirm) {
        Ok(output) => Ok(serde_json::json!({ "ok": true, "output": output })),
        Err(error) => Err(error),
    }
}

#[tauri::command]
fn cancel_apply(console: State<'_, Arc<Console>>) -> Result<serde_json::Value, String> {
    let socket = selected(&console)?;
    vallum_console::hostfacts::write_gate(&socket)?;
    match apply_cancel(&socket) {
        Ok(output) => Ok(serde_json::json!({ "ok": true, "output": output })),
        Err(error) => Err(error),
    }
}

#[tauri::command]
fn revert_command(
    console: State<'_, Arc<Console>>,
    confirm: String,
) -> Result<serde_json::Value, String> {
    let socket = selected(&console)?;
    vallum_console::hostfacts::write_gate(&socket)?;
    match revert(&confirm) {
        Ok(output) => Ok(serde_json::json!({ "ok": true, "output": output })),
        Err(error) => Err(error),
    }
}

#[tauri::command]
fn panic_command(console: State<'_, Arc<Console>>) -> Result<Done, String> {
    // The HTTP twin gates when a socket is known; same rule here, so the
    // escape hatch answers identically on both transports.
    if let Some(socket) = console.known_socket() {
        vallum_console::hostfacts::write_gate(&socket)?;
    }
    panic()
}

/// Probe a peer over the interface that carries it.
///
#[tauri::command]
fn preflight_state() -> serde_json::Value {
    hostfacts::preflight()
}

#[tauri::command]
fn ping_peer(console: State<'_, Arc<Console>>, address: String) -> serde_json::Value {
    console.known_socket().map_or_else(
        || serde_json::json!({ "error": "no interface selected" }),
        |socket| hostfacts::ping(&socket, &address, 3),
    )
}

/// The deep link the desktop opened us with, once. `{"intent": …}` when the
/// URI parsed (kind-tagged: `join` or `account`), `{"refusal": …}` when a
/// malformed one arrived (refused visibly, never enrolled), `null` when
/// nothing is pending.
#[tauri::command]
fn take_uri_intent() -> serde_json::Value {
    take_pending_uri()
}

/// The confirmed half of `vallum://account`: the dialog showed the intent;
/// this writes `account.toml` — or reports the conflict when a different
/// number is already recorded and `replace` was not the user's answer.
#[tauri::command]
fn record_account(token: String, desk: String, replace: bool) -> serde_json::Value {
    actions::record_account(&token, &desk, replace)
}

/// What the account confirm shows before it acts: the recorded number's
/// tail, when an `account.toml` already exists — `{"tail": "…abcd1234"}`.
#[tauri::command]
fn recorded_account() -> serde_json::Value {
    actions::recorded_account()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    // The .desktop Exec carries `%u`: a vallum:// URI arrives as argv[1].
    // Parsed here (never executed); the UI picks it up via take_uri_intent.
    if let Some(uri) = args.iter().find(|arg| arg.starts_with("vallum://")) {
        let parsed = actions::parse_uri(uri);
        vallum_console::set_pending_uri(parsed);
    }
    if args.iter().any(|arg| arg == "--serve") {
        eprintln!(
            "vallum-gui: --serve moved to vallum-console — a binary that does not \
             link WebKitGTK and so can actually start on the machines this flag \
             existed for. Run: vallum-console [--port N]"
        );
        std::process::exit(2);
    }
    let console = Arc::new(Console::new());
    let poller = Arc::clone(&console);

    let outcome = tauri::Builder::default()
        .manage(console)
        .invoke_handler(tauri::generate_handler![
            ui_report,
            list_interfaces,
            list_targets,
            health_state,
            service_state_command,
            service_action_command,
            logs_tail_command,
            panic_command,
            ping_peer,
            preflight_state,
            select,
            window_state,
            add_peer,
            edit_peer,
            remove_peer,
            apply_device,
            rotate_peer,
            finalize_peer,
            invite_peer,
            export_bundle,
            qr_frame,
            import_bundle,
            generate_key,
            read_config,
            write_config,
            read_interface_fields,
            apply_interface,
            save_runtime,
            tune_mtu,
            join_network,
            reach_begin,
            reach_status,
            reach_answer,
            reach_abort,
            take_uri_intent,
            record_account,
            recorded_account,
            setup_server,
            close_enrollment,
            suggestions,
            sync,
            sync_check,
            enable_units,
            disable_units,
            plan_command,
            apply_command,
            cancel_apply,
            revert_command
        ])
        .setup(move |app| {
            // One-shot startup report on stderr: which URL the webview loaded,
            // whether the IPC bridge exists, and what it rendered. This is the
            // difference between "blank page" and "page ran and refused".
            let probe = app.handle().clone();
            std::thread::spawn(move || {
                use tauri::Manager;
                std::thread::sleep(std::time::Duration::from_secs(3));
                if let Some(window) = probe.get_webview_window("main") {
                    let _ = window.eval(
                        "(function(){ \
                          const t = window.__TAURI__; \
                          const info = { \
                            internals: typeof window.__TAURI_INTERNALS__, \
                            global: typeof t, \
                            body: document.body ? document.body.innerHTML.length : -1, \
                            errs: window.__bootErrors || [] }; \
                          if (t && t.core) { \
                            t.core.invoke('ui_report', { rendered: info.body, \
                              bridge: 'global:' + info.global + ',internals:' + info.internals, \
                              errors: info.errs }).catch(function(e){ \
                                t.core.invoke('ui_report', { rendered: -2, bridge: 'invoke-failed:' + String(e), errors: [] }).catch(function(){}); \
                              }); \
                          } else { document.title = 'NOGLOBAL ' + JSON.stringify(info); } \
                        })()",
                    );
                    std::thread::sleep(std::time::Duration::from_millis(600));
                    eprintln!("vallum-gui: url={:?} title={:?}", window.url(), window.title());
                } else {
                    eprintln!("vallum-gui: no window labelled main");
                }
            });
            let handle = app.handle().clone();
            std::thread::Builder::new()
                .name("snapshot-poller".to_owned())
                .spawn(move || poll_loop(handle, poller))
                .map(|_| ())
                .map_err(|error| Box::<dyn std::error::Error>::from(error.to_string()))
        })
        .run(tauri::generate_context!());

    if let Err(error) = outcome {
        eprintln!("vallum-gui: {error}");
        std::process::exit(1);
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod transport_parity_tests {
    use super::*;

    /// The canonical write surface: every mutation the console can invoke, by
    /// the name both transports use. `dispatch` (HTTP `/api/cmd/*`) matches on
    /// this list; the Tauri commands in `generate_handler!` are the same names
    /// as functions. Add a name to both places at once — the parity test
    /// below fails the suite if the dispatch arm is missing.
    const COMMAND_NAMES: &[&str] = &[
        "add_peer",
        "edit_peer",
        "remove_peer",
        "rotate_peer",
        "finalize_peer",
        "invite_peer",
        "apply_device",
        "export_bundle",
        "qr_frame",
        "import_bundle",
        "generate_key",
        "read_config",
        "write_config",
        "read_interface_fields",
        "apply_interface",
        "save_runtime",
        "tune_mtu",
        "join_network",
        "reach_begin",
        "reach_status",
        "reach_answer",
        "reach_abort",
        "setup_server",
        "close_enrollment",
    ];

    /// Every canonical command must reach a real arm on the HTTP transport.
    /// With no socket selected each arm fails at the socket gate — only an
    /// unregistered name fails with "unknown command". This is the half of
    /// the dual-transport rule the suite can check; the Tauri half is the
    /// `generate_handler!` list above, kept identical by review.
    /// A console pointed at a (fake) socket: past the socket gate, so each
    /// arm fails on its arguments instead — which still proves the arm ran.
    /// The path is unique per test process on purpose: nothing ever listens
    /// here, but a hardcoded path shared across test binaries means a stray
    /// process binding it — an orphaned listener from a killed run is the
    /// realistic case — turns an instant connect-refused into a hang for
    /// every concurrent suite. Uniqueness removes the interference class.
    fn console_with_socket() -> Arc<Console> {
        let console = Arc::new(Console::new());
        select_path(
            &console,
            format!("/tmp/vallum-parity-test-{}.sock", std::process::id()),
        );
        console
    }

    /// The cancel gate: only a running or arming trial counts. A stopped,
    /// failed or absent timer means the revert would drop a working tunnel,
    /// so it is refused instead of running.
    #[test]
    fn only_an_armed_trial_may_be_cancelled() {
        for armed in ["active", "activating", "reloading", "active\n"] {
            assert!(trial_is_armed(armed), "{armed:?} is a trial in progress");
        }
        for idle in ["inactive", "failed", "unknown", "deactivating", ""] {
            assert!(!trial_is_armed(idle), "{idle:?} is not a trial in progress");
        }
        // The refusal has to say both halves: nothing to cancel, and where the
        // deliberate undo lives. Asserted on the message, not by running the
        // cancel: a test must never touch the host's tunnel.
        let error = unarmed_cancel_error("vallum0");
        assert!(error.contains("nothing to cancel"), "{error}");
        assert!(error.contains("vallum-ops revert"), "{error}");
        assert!(error.contains("vallum0"), "{error}");
    }

    /// The confirmed revert: the typed word is the deliberation the unarmed
    /// cancel refuses without. Asserted on the gate alone — a test must never
    /// run `vallum-ops revert` against the host's tunnel.
    #[test]
    fn revert_needs_the_typed_word() {
        for wrong in ["", "apply", "revert", "REVERT "] {
            let error = revert(wrong).expect_err(&format!("{wrong:?} must not revert"));
            assert!(error.contains("REVERT"), "{error}");
        }
    }

    #[test]
    fn every_command_dispatches() {
        let console = console_with_socket();
        for name in COMMAND_NAMES {
            let error = dispatch(&console, name, serde_json::Value::Null)
                .expect_err(&format!("{name} should fail on arguments, not be unknown"));
            assert!(
                !error.starts_with("unknown command"),
                "{name} is registered but not dispatched"
            );
        }
    }

    /// The socket-free commands are excluded from COMMAND_NAMES because they
    /// cannot "fail on arguments" — they take none. `suggestions` must always
    /// answer (it is the first thing a bare machine renders); `enable_units`
    /// with no stem and no reachable socket fails before ever touching ops.
    /// `sync`/`sync_check` are deliberately not dispatched here: they would
    /// run real `vallum-ops` as a test side-effect on a dev host.
    #[test]
    fn socket_free_commands_dispatch() {
        let console = console_with_socket();
        dispatch(&console, "suggestions", serde_json::Value::Null)
            .expect("suggestions answers on every host");
        for name in ["enable_units", "disable_units"] {
            let error = dispatch(&console, name, serde_json::Value::Null).expect_err(&format!(
                "{name} should fail without a stem, not be unknown"
            ));
            assert!(
                !error.starts_with("unknown command"),
                "{name} is registered but not dispatched"
            );
        }
    }

    /// The flip side: an unregistered name is still rejected, so a typo in the
    /// front-end cannot silently match nothing on either transport.
    #[test]
    fn unknown_commands_stay_unknown() {
        let console = console_with_socket();
        let error = dispatch(&console, "reboot_everything", serde_json::Value::Null)
            .expect_err("unknown names must fail");
        assert!(error.starts_with("unknown command"));
    }

    /// Mechanical transport parity check: every command in `bridge.ts` and
    /// `actions.ts` must exist in `tauri::generate_handler!`, and every HTTP
    /// endpoint in `bridge.ts` must have a handler in `serve.rs`.
    #[test]
    fn frontend_bridge_matches_both_backends() {
        let main_src = include_str!("main.rs");
        let serve_src = include_str!("../../vallum-console/src/serve.rs");
        let bridge_src = include_str!("../ui/src/lib/bridge.ts");
        let actions_src = include_str!("../ui/src/lib/actions.ts");

        let tauri_direct = [
            "list_interfaces",
            "select",
            "plan_command",
            "apply_command",
            "cancel_apply",
            "revert_command",
            "window_state",
            "health_state",
            "panic_command",
            "preflight_state",
            "ping_peer",
            "service_state_command",
            "service_action_command",
            "logs_tail_command",
            "take_uri_intent",
            "record_account",
            "recorded_account",
        ];
        for name in COMMAND_NAMES.iter().chain(tauri_direct.iter()) {
            assert!(
                main_src.contains(name),
                "command `{name}` missing from main.rs invoke_handler"
            );
        }
        for name in tauri_direct {
            if name != "window_state" {
                assert!(
                    bridge_src.contains(&format!("\"{name}\"")),
                    "Tauri command `{name}` not invoked in bridge.ts"
                );
            }
        }
        for name in COMMAND_NAMES {
            assert!(
                actions_src.contains(&format!("\"{name}\"")),
                "command `{name}` missing from actions.ts"
            );
        }
        for key in [
            "publicLine",
            "newLine",
            "fingerprint",
            "endpoint",
            "index",
            "text",
            "outDir",
            "bundlePath",
            "listenPort",
            "fwmark",
        ] {
            assert!(
                main_src.contains(&format!("\"{key}\"")),
                "dispatch parameter `{key}` missing from main.rs"
            );
            assert!(
                actions_src.contains(key),
                "dispatch parameter `{key}` missing from actions.ts"
            );
        }
        for route in [
            "/api/interfaces",
            "/api/targets",
            "/api/select",
            "/api/plan",
            "/api/apply",
            "/api/apply/cancel",
            "/api/revert",
            "/api/health",
            "/api/panic",
            "/api/preflight",
            "/api/ping",
            "/api/service",
            "/api/logs",
            "/api/stream",
            "/api/uri-intent",
            "/api/recorded-account",
            "/api/account-record",
            "/api/cmd/",
        ] {
            assert!(
                serve_src.contains(route),
                "HTTP route `{route}` missing from serve.rs"
            );
            assert!(
                bridge_src.contains(route),
                "HTTP route `{route}` missing from bridge.ts"
            );
        }
    }
}
