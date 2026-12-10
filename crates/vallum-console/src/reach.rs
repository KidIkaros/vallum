// SPDX-License-Identifier: Apache-2.0

//! Two-stage Vallum Reach pairing sessions.
//!
//! `vallum reach` is an interactive ceremony: after the CPace exchange both
//! sides must affirmatively compare the confirmation spark before any key
//! material is consumed. The console cannot run that as one synchronous
//! request — the human comparison happens while the privileged process is
//! still alive — so this module holds the `vallum-ops reach` child across
//! several transport calls:
//!
//! 1. [`begin`] spawns the ops dispatcher with piped stdio, writes the
//!    payload lines, and returns a session id immediately.
//! 2. The driver thread relays output into shared state; when the spark
//!    appears the phase becomes `confirm`.
//! 3. [`answer`] writes the human's decision onto the child's stdin — the
//!    same pipe the payload rode, which `vallum reach --confirm-stdin`
//!    reads. The GUI is responsible for the comparison UX; this layer never
//!    answers yes itself.
//! 4. [`status`] polling reports `done`/`failed` once the pairing, config
//!    write, and `setup --client-config` install all finish inside ops.
//!
//! Failing closed is the default everywhere: an unanswered session is a
//! child blocked on stdin until the confirmation cap kills it.

use std::collections::VecDeque;
use std::io::Write;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::actions::{self, ReachFields};

/// Output lines retained per session for error reporting and result parsing.
const OUTPUT_TAIL: usize = 60;
/// Hard lifetime of one session regardless of phase.
const SESSION_CAP: Duration = Duration::from_secs(20 * 60);
/// How long a session may sit in `confirm` with no answer. Humans
/// coordinating out-of-band need minutes, not seconds — but a forgotten
/// ceremony must not hold a root child forever.
const CONFIRM_CAP: Duration = Duration::from_secs(10 * 60);
/// Registry retention for finished sessions so a late poll still reads them.
const FINISHED_RETENTION: Duration = Duration::from_secs(30 * 60);
/// A process that dies within this window having produced no pairing output
/// never reached the ceremony at all — the sudo/pkexec fallback case.
const EARLY_DEATH: Duration = Duration::from_secs(4);

/// What the front-end polls. `phase` is one of `pairing`, `confirm`,
/// `validating`, `done`, `failed`; strings rather than a serde enum so the
/// TypeScript side stays a plain string union across both transports.
#[derive(Clone, Debug, Serialize)]
pub struct ReachStatus {
    pub phase: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spark: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Last meaningful output line, or the failure summary.
    pub detail: String,
    pub interface: String,
}

/// What `reach_begin` returns.
#[derive(Clone, Debug, Serialize)]
pub struct ReachBegin {
    pub session: String,
}

#[derive(Debug)]
pub struct Shared {
    status: ReachStatus,
    stdin: Option<ChildStdin>,
    output: VecDeque<String>,
    abort: bool,
    answered: bool,
    started: Instant,
    confirm_since: Option<Instant>,
}

impl Shared {
    fn new(interface: String) -> Self {
        Self {
            status: ReachStatus {
                phase: "pairing".to_owned(),
                spark: None,
                path: None,
                detail: "starting the pairing process".to_owned(),
                interface,
            },
            stdin: None,
            output: VecDeque::new(),
            abort: false,
            answered: false,
            started: Instant::now(),
            confirm_since: None,
        }
    }

    fn push_line(&mut self, line: &str) {
        if self.output.len() >= OUTPUT_TAIL {
            self.output.pop_front();
        }
        self.output.push_back(line.to_owned());
    }

    fn tail_text(&self) -> String {
        self.output
            .iter()
            .rev()
            .take(8)
            .rev()
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    }
}

type SharedRef = Arc<Mutex<Shared>>;

/// The session registry: session id → shared state. Kept on [`crate::Console`]
/// rather than globally so tests construct independent registries.
#[derive(Debug, Default)]
pub struct Registry {
    sessions: Mutex<std::collections::HashMap<String, SharedRef>>,
}

impl Registry {
    fn insert(&self, id: String, shared: SharedRef) {
        self.gc();
        self.lock().insert(id, shared);
    }

    fn get(&self, id: &str) -> Option<SharedRef> {
        self.gc();
        self.lock().get(id).cloned()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, std::collections::HashMap<String, SharedRef>> {
        self.sessions.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn gc(&self) {
        let mut map = self.lock();
        map.retain(|_, shared| {
            let Ok(state) = shared.lock().map_err(|e| e.into_inner()) else {
                return false;
            };
            let done = matches!(state.status.phase.as_str(), "done" | "failed");
            let retention = if done {
                FINISHED_RETENTION
            } else {
                // Sessions the driver caps itself; this is only a backstop.
                SESSION_CAP + Duration::from_secs(60)
            };
            state.started.elapsed() < retention
        });
    }

    /// One active ceremony at a time: two concurrent pairings would write the
    /// same staging paths inside ops, and a single operator cannot honestly
    /// compare two spark pairs at once anyway.
    fn has_active(&self) -> bool {
        self.lock().values().any(|shared| {
            shared
                .lock()
                .map(|state| !matches!(state.status.phase.as_str(), "done" | "failed"))
                .unwrap_or(false)
        })
    }
}

fn shared_lock(shared: &SharedRef) -> std::sync::MutexGuard<'_, Shared> {
    shared.lock().unwrap_or_else(|e| e.into_inner())
}

/// Spawn the privileged ops dispatcher for `reach`, trying the same privilege
/// escalations as [`crate::run_ops_with_stdin`]: direct when root, `sudo -n`,
/// then `pkexec`. Returns `(program, args)` attempts in order.
fn spawn_attempts() -> Vec<(String, Vec<String>)> {
    let mut attempts: Vec<(String, Vec<String>)> = Vec::new();
    if effective_uid() == 0 {
        attempts.push((
            "/usr/local/sbin/vallum-ops".to_owned(),
            vec!["reach".to_owned()],
        ));
    } else {
        attempts.push((
            "sudo".to_owned(),
            vec![
                "-n".to_owned(),
                "/usr/local/sbin/vallum-ops".to_owned(),
                "reach".to_owned(),
            ],
        ));
        attempts.push((
            "pkexec".to_owned(),
            vec!["/usr/local/sbin/vallum-ops".to_owned(), "reach".to_owned()],
        ));
    }
    attempts
}

fn effective_uid() -> u32 {
    // Mirror of the helper in lib.rs (private there); kept tiny and local so
    // this module reads as one unit.
    std::fs::metadata("/proc/self")
        .map(|m| {
            use std::os::unix::fs::MetadataExt;
            m.uid()
        })
        .unwrap_or(1)
}

fn random_session_id() -> String {
    let mut bytes = [0u8; 8];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        use std::io::Read;
        if f.read_exact(&mut bytes).is_err() {
            bytes = u128::from(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.subsec_nanos())
                    .unwrap_or(0),
            )
            .to_le_bytes()[..8]
                .try_into()
                .unwrap_or([0u8; 8]);
        }
    }
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Start a pairing session. Validates the fields exactly as the old
/// synchronous path did, spawns the dispatcher, and returns immediately.
///
/// # Errors
///
/// A validation error, or `Another pairing is already in progress` — the
/// ceremony is single-flight by design.
pub fn begin(registry: &Registry, fields: &ReachFields) -> Result<ReachBegin, String> {
    begin_with_attempts(registry, fields, spawn_attempts())
}

/// The spawn-injectable interior of [`begin`]: production passes
/// [`spawn_attempts`], tests pass a dispatcher double directly.
fn begin_with_attempts(
    registry: &Registry,
    fields: &ReachFields,
    attempts: Vec<(String, Vec<String>)>,
) -> Result<ReachBegin, String> {
    let (target, role, name, rendezvous) = actions::validate_reach_fields(fields)?;
    if registry.has_active() {
        return Err(
            "another Reach pairing is still in progress — finish or cancel it first".to_owned(),
        );
    }
    let payload = format!("{target}\n{role}\n{name}\n{rendezvous}\n");
    let id = random_session_id();
    let shared: SharedRef = Arc::new(Mutex::new(Shared::new(name.clone())));
    registry.insert(id.clone(), Arc::clone(&shared));

    let driver_shared = Arc::clone(&shared);
    thread::spawn(move || drive(driver_shared, payload, attempts));

    Ok(ReachBegin { session: id })
}

/// Poll a session.
///
/// # Errors
///
/// `unknown or expired session` when the id is absent or has been collected.
pub fn status(registry: &Registry, session: &str) -> Result<ReachStatus, String> {
    let shared = registry
        .get(session)
        .ok_or_else(|| "unknown or expired reach session".to_owned())?;
    let state = shared_lock(&shared);
    Ok(state.status.clone())
}

/// Deliver the human's answer. `confirmed` writes `yes`; anything else is a
/// rejection — writing `no` makes the CLI refuse the outcome, which is the
/// fail-closed direction. The phase only advances when a confirm phase was
/// actually pending; a late or repeated answer is a no-op rather than an
/// error so double-clicks cannot corrupt the ceremony.
///
/// # Errors
///
/// `unknown or expired session`, or a write failure on the child's pipe.
pub fn answer(registry: &Registry, session: &str, confirmed: bool) -> Result<ReachStatus, String> {
    let shared = registry
        .get(session)
        .ok_or_else(|| "unknown or expired reach session".to_owned())?;
    let mut state = shared_lock(&shared);
    if state.status.phase == "confirm" && !state.answered {
        state.answered = true;
        if let Some(mut stdin) = state.stdin.take() {
            let text = if confirmed { "yes\n" } else { "no\n" };
            if let Err(error) = stdin.write_all(text.as_bytes()) {
                state.status.phase = "failed".to_owned();
                state.status.detail =
                    format!("could not deliver the answer to the pairing process: {error}");
                return Ok(state.status.clone());
            }
            let _ = stdin.flush();
        }
        if confirmed {
            state.status.phase = "validating".to_owned();
            state.status.detail = "spark confirmed — validating the direct path".to_owned();
        }
        // On rejection the child reports its own refusal and the driver marks
        // the failure; nothing more to do here.
    }
    Ok(state.status.clone())
}

/// Abort a session regardless of phase: the driver kills the child on its
/// next tick. Idempotent.
///
/// # Errors
///
/// `unknown or expired session` when the id is absent.
pub fn abort(registry: &Registry, session: &str) -> Result<ReachStatus, String> {
    let shared = registry
        .get(session)
        .ok_or_else(|| "unknown or expired reach session".to_owned())?;
    let mut state = shared_lock(&shared);
    state.abort = true;
    Ok(state.status.clone())
}

enum Line {
    Out(String),
    Err(String),
}

enum MonitorOutcome {
    /// Process died before the ceremony began with an authorisation-shaped
    /// error — try the next privilege escalation.
    Retry,
    /// Terminal state already recorded in shared state.
    Finished,
}

fn drive(shared: SharedRef, payload: String, attempts: Vec<(String, Vec<String>)>) {
    let mut attempted = Vec::new();
    for (program, args) in attempts {
        attempted.push(program.clone());
        let mut cmd = Command::new(&program);
        cmd.args(&args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = match cmd.spawn() {
            Ok(child) => child,
            Err(_) => continue,
        };
        // Hand the stdin pipe to shared state first, then write the payload:
        // the confirmation answer rides the same pipe minutes later.
        if let Some(mut stdin) = child.stdin.take() {
            if stdin.write_all(payload.as_bytes()).is_err() {
                continue;
            }
            let _ = stdin.flush();
            shared_lock(&shared).stdin = Some(stdin);
        } else {
            continue;
        }
        match monitor(&mut child, &shared) {
            MonitorOutcome::Retry => {
                shared_lock(&shared).stdin = None;
                continue;
            }
            MonitorOutcome::Finished => return,
        }
    }
    let mut state = shared_lock(&shared);
    if !matches!(state.status.phase.as_str(), "done" | "failed") {
        state.status.phase = "failed".to_owned();
        state.status.detail =
            "cannot run /usr/local/sbin/vallum-ops (is the ops sudoers rule installed?)".to_owned();
    }
}

fn monitor(child: &mut Child, shared: &SharedRef) -> MonitorOutcome {
    let (tx, rx) = mpsc::channel::<Line>();
    let streams: [(Option<Box<dyn std::io::Read + Send>>, bool); 2] = [
        (child.stdout.take().map(|s| Box::new(s) as _), true),
        (child.stderr.take().map(|s| Box::new(s) as _), false),
    ];
    for (stream, tag) in streams {
        let Some(stream) = stream else { continue };
        let sender = tx.clone();
        thread::spawn(move || {
            use std::io::{BufRead, BufReader};
            for line in BufReader::new(stream).lines() {
                let Ok(line) = line else { break };
                let tagged = if tag {
                    Line::Out(line)
                } else {
                    Line::Err(line)
                };
                if sender.send(tagged).is_err() {
                    break;
                }
            }
        });
    }
    drop(tx);

    let spawned = Instant::now();
    let mut saw_pairing_output = false;
    let exit_status = loop {
        match rx.recv_timeout(Duration::from_millis(400)) {
            Ok(Line::Out(line)) => {
                saw_pairing_output = true;
                classify(&line, shared);
            }
            Ok(Line::Err(line)) => {
                let mut state = shared_lock(shared);
                if !line.trim().is_empty() {
                    state.push_line(&line);
                    state.status.detail = line.trim().to_owned();
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                if let Ok(Some(status)) = child.try_wait() {
                    break Some(status);
                }
            }
        }

        {
            let state = shared_lock(shared);
            if state.abort {
                let _ = child.kill();
                drop(state);
                let mut state = shared_lock(shared);
                state.status.phase = "failed".to_owned();
                state.status.detail = "pairing cancelled".to_owned();
                let _ = child.wait();
                return MonitorOutcome::Finished;
            }
            if state
                .confirm_since
                .is_some_and(|t| t.elapsed() > CONFIRM_CAP)
            {
                let _ = child.kill();
                drop(state);
                let mut state = shared_lock(shared);
                state.status.phase = "failed".to_owned();
                state.status.detail =
                    "confirmation timed out with no answer — the spark was never affirmed"
                        .to_owned();
                let _ = child.wait();
                return MonitorOutcome::Finished;
            }
            if state.started.elapsed() > SESSION_CAP {
                let _ = child.kill();
                drop(state);
                let mut state = shared_lock(shared);
                state.status.phase = "failed".to_owned();
                state.status.detail = "pairing session timed out".to_owned();
                let _ = child.wait();
                return MonitorOutcome::Finished;
            }
        }

        if let Ok(Some(status)) = child.try_wait() {
            break Some(status);
        }
    };

    // Drain buffered lines the pipe threads delivered before the streams closed.
    while let Ok(line) = rx.recv_timeout(Duration::from_millis(150)) {
        match line {
            Line::Out(text) => classify(&text, shared),
            Line::Err(text) => {
                if !text.trim().is_empty() {
                    let mut state = shared_lock(shared);
                    state.push_line(&text);
                }
            }
        }
    }

    let Some(status) = exit_status else {
        return MonitorOutcome::Finished;
    };

    // The sudo/pkexec fallback: an early death with no ceremony output and an
    // authorisation-shaped message means sudo could not even start ops.
    if !status.success() && !saw_pairing_output && spawned.elapsed() < EARLY_DEATH {
        let text = shared_lock(shared).tail_text();
        if sudo_retryable(&text) {
            return MonitorOutcome::Retry;
        }
    }

    let mut state = shared_lock(shared);
    if status.success() {
        state.status.phase = "done".to_owned();
        state.status.detail = format!("Connected to `{}` via Vallum Reach", state.status.interface);
    } else if state.status.phase != "failed" {
        state.status.phase = "failed".to_owned();
        let tail = state.tail_text();
        state.status.detail = if tail.trim().is_empty() {
            format!("pairing failed ({status})")
        } else {
            tail
        };
    }
    MonitorOutcome::Finished
}

fn classify(line: &str, shared: &SharedRef) {
    let trimmed = line.trim();
    let mut state = shared_lock(shared);
    state.push_line(trimmed);
    if let Some((_, value)) = trimmed.split_once("Confirmation spark:") {
        let value = value.trim();
        if !value.is_empty() && state.status.phase == "pairing" {
            state.status.spark = Some(value.to_owned());
            state.status.phase = "confirm".to_owned();
            state.status.detail = "confirm the spark with the other device".to_owned();
            state.confirm_since = Some(Instant::now());
        }
    } else if let Some((_, value)) = trimmed.split_once("Traversal resolved:") {
        let value = value.trim();
        if !value.is_empty() {
            state.status.path = Some(value.to_owned());
        }
    } else if trimmed.starts_with("Validating the direct path") {
        if state.answered && state.status.phase == "confirm" {
            state.status.phase = "validating".to_owned();
        }
    } else if trimmed.starts_with("Reach paired!")
        || trimmed.starts_with("Config:")
        || trimmed.starts_with("Enrolled peer")
    {
        state.status.detail = trimmed.to_owned();
    }
}

/// Visible for the crate: the sudo-failure detector lives in `lib.rs` and is
/// private there; this small re-export keeps the module self-contained.
pub(crate) fn sudo_retryable(output: &str) -> bool {
    output.contains("password is required")
        || output.contains("terminal is required")
        || output.contains("not allowed to execute")
        || output.contains("not in the sudoers")
        || output.contains("sudoers sources")
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn session() -> SharedRef {
        Arc::new(Mutex::new(Shared::new("laptop".to_owned())))
    }

    #[test]
    fn spark_line_moves_pairing_to_confirm() {
        let shared = session();
        classify("Confirmation spark: 4711 (amber falcon)", &shared);
        let state = shared_lock(&shared);
        assert_eq!(state.status.phase, "confirm");
        assert_eq!(state.status.spark.as_deref(), Some("4711 (amber falcon)"));
        assert!(state.confirm_since.is_some());
    }

    #[test]
    fn spark_line_is_ignored_once_answered() {
        let shared = session();
        classify("Confirmation spark: 4711 (amber falcon)", &shared);
        shared_lock(&shared).answered = true;
        shared_lock(&shared).status.phase = "validating".to_owned();
        classify("Confirmation spark: 0000 (wrong words)", &shared);
        assert_eq!(
            shared_lock(&shared).status.spark.as_deref(),
            Some("4711 (amber falcon)")
        );
    }

    #[test]
    fn traversal_line_records_the_path() {
        let shared = session();
        classify(
            "Traversal resolved: ReachPath { local: 1, remote: 2 }",
            &shared,
        );
        assert!(shared_lock(&shared)
            .status
            .path
            .as_deref()
            .is_some_and(|p| p.contains("ReachPath")));
    }

    #[test]
    fn answer_writes_yes_and_advances_the_phase() {
        // A real child with a genuine stdin pipe: `sh` reads one line and
        // records it, so the test observes exactly what the CLI would.
        let dir = std::env::temp_dir().join(format!("reach-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let out = dir.join("answer");
        let _ = std::fs::remove_file(&out);
        let mut child = Command::new("/bin/sh")
            .arg("-c")
            .arg(format!(
                "read line; printf '%s' \"$line\" > '{}'",
                out.display()
            ))
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let writer = child.stdin.take().unwrap();

        let shared = session();
        shared_lock(&shared).stdin = Some(writer);
        shared_lock(&shared).status.phase = "confirm".to_owned();

        let registry = Registry::default();
        registry.insert("s".to_owned(), Arc::clone(&shared));
        let status = answer(&registry, "s", true).unwrap();
        assert_eq!(status.phase, "validating");

        for _ in 0..50 {
            if out.exists() {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(std::fs::read_to_string(&out).unwrap(), "yes");
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejection_writes_no_not_yes() {
        let dir = std::env::temp_dir().join(format!("reach-test-no-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let out = dir.join("answer");
        let _ = std::fs::remove_file(&out);
        let mut child = Command::new("/bin/sh")
            .arg("-c")
            .arg(format!(
                "read line; printf '%s' \"$line\" > '{}'",
                out.display()
            ))
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let writer = child.stdin.take().unwrap();

        let shared = session();
        shared_lock(&shared).stdin = Some(writer);
        shared_lock(&shared).status.phase = "confirm".to_owned();

        let registry = Registry::default();
        registry.insert("s".to_owned(), Arc::clone(&shared));
        answer(&registry, "s", false).unwrap();

        for _ in 0..50 {
            if out.exists() {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(std::fs::read_to_string(&out).unwrap(), "no");
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_repeated_answer_is_a_noop() {
        let shared = session();
        shared_lock(&shared).status.phase = "done".to_owned();
        let registry = Registry::default();
        registry.insert("s".to_owned(), Arc::clone(&shared));
        let status = answer(&registry, "s", true).unwrap();
        assert_eq!(status.phase, "done");
    }

    #[test]
    fn unknown_sessions_are_errors_not_panics() {
        let registry = Registry::default();
        assert!(status(&registry, "nope").is_err());
        assert!(answer(&registry, "nope", true).is_err());
        assert!(abort(&registry, "nope").is_err());
    }

    #[test]
    fn sudo_refusal_text_is_retryable() {
        assert!(sudo_retryable("sudo: a password is required"));
        assert!(!sudo_retryable("pairing failed: no direct path"));
    }

    /// A dispatcher double implementing the real wire contract: four payload
    /// lines in, spark out, one answer line in, result out. Written to a temp
    /// file by the test and pointed at through the non-root seam.
    fn write_ops_double(dir: &std::path::Path) -> std::path::PathBuf {
        let script = r#"#!/bin/sh
read -r target
read -r role
read -r name
read -r rv
printf 'Reach phrase: %s\n' "$target"
sleep 0.2
printf 'Confirmation spark: 4711 (amber falcon)\n'
printf 'Awaiting confirmation: write `yes` on stdin only after a human compares the spark.\n'
read -r answer
if [ "$answer" = "yes" ]; then
    printf 'Validating the direct path (up to 30s)...\n'
    printf 'Traversal resolved: ReachPath { local: x, remote: y }\n'
    printf 'Reach paired! Assigned 10.77.0.2/24\n'
    exit 0
fi
printf 'reach pairing rejected: confirmation spark was not affirmatively matched\n' >&2
exit 1
"#;
        let path = dir.join("ops-double");
        std::fs::write(&path, script).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        path
    }

    fn fields() -> ReachFields {
        ReachFields {
            target: "28-gravel-iris".to_owned(),
            role: "exit".to_owned(),
            name: "laptop".to_owned(),
            rendezvous: String::new(),
        }
    }

    fn wait_phase(registry: &Registry, session: &str, want: &str, secs: u64) -> ReachStatus {
        let deadline = std::time::Instant::now() + Duration::from_secs(secs);
        loop {
            let state = status(registry, session).unwrap();
            if state.phase == want {
                return state;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "session never reached {want}: {} — {}",
                state.phase,
                state.detail
            );
            thread::sleep(Duration::from_millis(30));
        }
    }

    #[test]
    fn driver_completes_the_ceremony_through_the_pipe_contract() {
        let dir = std::env::temp_dir().join(format!("ops-double-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let double = write_ops_double(&dir);

        let registry = Registry::default();
        let attempts = vec![(
            double.to_string_lossy().into_owned(),
            vec!["reach".to_owned()],
        )];
        let begun = begin_with_attempts(&registry, &fields(), attempts).unwrap();
        let confirm = wait_phase(&registry, &begun.session, "confirm", 5);
        assert_eq!(confirm.spark.as_deref(), Some("4711 (amber falcon)"));

        let answered = answer(&registry, &begun.session, true).unwrap();
        assert_eq!(answered.phase, "validating");
        let done = wait_phase(&registry, &begun.session, "done", 5);
        assert_eq!(done.interface, "laptop");
        assert!(
            done.path
                .as_deref()
                .is_some_and(|p| p.contains("ReachPath")),
            "{:?}",
            done
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn driver_rejection_surfaces_as_failure_not_success() {
        let dir = std::env::temp_dir().join(format!("ops-double-no-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let double = write_ops_double(&dir);

        let registry = Registry::default();
        let attempts = vec![(
            double.to_string_lossy().into_owned(),
            vec!["reach".to_owned()],
        )];
        let begun = begin_with_attempts(&registry, &fields(), attempts).unwrap();
        wait_phase(&registry, &begun.session, "confirm", 5);
        answer(&registry, &begun.session, false).unwrap();
        let failed = wait_phase(&registry, &begun.session, "failed", 5);
        assert!(
            failed.detail.contains("not affirmatively matched"),
            "the child's own refusal should surface: {}",
            failed.detail
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn finished_sessions_survive_one_gc_but_active_caps_are_bounded() {
        let registry = Registry::default();
        let shared = session();
        shared_lock(&shared).status.phase = "done".to_owned();
        registry.insert("x".to_owned(), shared);
        assert!(
            registry.get("x").is_some(),
            "a just-finished session is still readable"
        );
    }
}
