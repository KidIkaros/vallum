// SPDX-License-Identifier: Apache-2.0

//! Persisted per-peer Reach migration state (product ADR-0064, D1).
//!
//! The path key a Reach pairing derives is what later lets the tunnel prove
//! an endpoint migration with an unpredictable challenge instead of trusting
//! first-packet traffic. Pairing used to drop that key when the exchange
//! closed; this file is where it now lives. It is a shared symmetric secret
//! for the pair — exactly the trust a pairing peer already has — so the file
//! is written `0600` beside the config and never travels in bundles.
//!
//! The format is machine-managed TOML: operators read it, nothing edit it by
//! hand. Lookup is by the peer's exact public line, the identity the daemon's
//! peer table already knows; the human fingerprint is deliberately not the
//! key, because six bytes are a comparison surface, not an index.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use vallum_protocol::reach::ReachRole;

use crate::Error;

/// Current schema version. Unknown newer schemas are refused, not parsed
/// halfway — a downgraded binary must never silently drop constraints a newer
/// format added.
pub const STATE_SCHEMA: u32 = 1;

/// One pairing's worth of migration state.
#[derive(Clone, Serialize, Deserialize)]
pub struct ReachPeerState {
    /// The peer's exact public line (`vallum1:…`) — the lookup key.
    pub line: String,
    /// This host's role in the pairing exchange, lower-case (`offerer`/`joiner`).
    pub role: String,
    /// The shared path key as 64 lower-case hex characters.
    pub path_key: String,
}

impl std::fmt::Debug for ReachPeerState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReachPeerState")
            .field("line", &self.line)
            .field("role", &self.role)
            .field("path_key", &"[REDACTED]")
            .finish()
    }
}

/// The whole state file.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct ReachStateFile {
    schema: u32,
    #[serde(default, rename = "peer")]
    peers: Vec<ReachPeerState>,
}

/// Where the state file for a config lives: the config path with its `.toml`
/// extension replaced by `.reach-state` (or appended when the config carries
/// no extension). The companion-file shape is what lets `setup
/// --client-config` carry it with exactly the rules it already uses for the
/// `.key` file.
pub fn path_for_config(config: &Path) -> PathBuf {
    let mut name = config.file_name().unwrap_or_default().to_owned();
    if let Some(stripped) = name.to_str().and_then(|s| s.strip_suffix(".toml")) {
        name = std::ffi::OsString::from(format!("{stripped}.reach-state"));
    } else {
        let mut n = name;
        n.push(".reach-state");
        name = n;
    }
    config.with_file_name(name)
}

fn role_name(role: ReachRole) -> &'static str {
    match role {
        ReachRole::Offerer => "offerer",
        ReachRole::Joiner => "joiner",
    }
}

fn parse_role(text: &str) -> Result<ReachRole, Error> {
    match text {
        "offerer" => Ok(ReachRole::Offerer),
        "joiner" => Ok(ReachRole::Joiner),
        other => Err(Error::Usage(format!(
            "reach state role `{other}` is neither offerer nor joiner"
        ))),
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn hex_decode(text: &str) -> Result<[u8; 32], Error> {
    let text = text.trim();
    if text.len() != 64 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Error::Usage(
            "reach state path key must be 64 hex characters".to_owned(),
        ));
    }
    let mut out = [0u8; 32];
    for (index, pair) in text.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let hi = (pair[0] as char).to_digit(16).unwrap_or(0);
        let lo = (pair[1] as char).to_digit(16).unwrap_or(0);
        out[index] = ((hi << 4) | lo) as u8;
    }
    Ok(out)
}

fn load_file_optional(path: &Path) -> Result<Option<ReachStateFile>, Error> {
    // Check existence with `statx` before calling `openat`: `openat` is
    // forbidden by the daemon's seccomp profile, so an absent companion file
    // must not issue an `openat` after startup.
    if !path.exists() {
        return Ok(None);
    }
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(Error::IoPath {
                action: "read",
                path: path.to_path_buf(),
                source,
            });
        }
    };
    let file: ReachStateFile = toml::from_str(&text)
        .map_err(|e| Error::Usage(format!("reach state {} is malformed: {e}", path.display())))?;
    if file.schema > STATE_SCHEMA {
        return Err(Error::Usage(format!(
            "reach state {} is schema {} — newer than this vallum understands ({STATE_SCHEMA})",
            path.display(),
            file.schema
        )));
    }
    Ok(Some(file))
}

fn load_file(path: &Path) -> Result<ReachStateFile, Error> {
    load_file_optional(path)?.ok_or_else(|| Error::IoPath {
        action: "read",
        path: path.to_path_buf(),
        source: std::io::Error::new(std::io::ErrorKind::NotFound, "reach state file not found"),
    })
}

/// Load the state entry for one peer, or `None` when the file or the entry
/// does not exist. A malformed or unreadable file is an error, not an absence:
/// silently treating corruption or `EPERM` as "no roaming for you" would hide
/// a real fault.
pub fn lookup(path: &Path, peer_line: &str) -> Result<Option<(ReachRole, [u8; 32])>, Error> {
    let Some(file) = load_file_optional(path)? else {
        return Ok(None);
    };
    for entry in &file.peers {
        if entry.line.trim() == peer_line.trim() {
            let role = parse_role(&entry.role)?;
            let key = hex_decode(&entry.path_key)?;
            return Ok(Some((role, key)));
        }
    }
    Ok(None)
}

/// Load every peer's migration state up front, or an empty map when the file
/// does not exist. The daemon calls this before dropping privileges and
/// installing the seccomp filter (which forbids `openat`), so reach-paired
/// roaming stays available once the sandbox closes the filesystem.
pub fn load_all(path: &Path) -> Result<HashMap<String, (ReachRole, [u8; 32])>, Error> {
    let Some(file) = load_file_optional(path)? else {
        return Ok(HashMap::new());
    };
    let mut out = HashMap::with_capacity(file.peers.len());
    for entry in &file.peers {
        let role = parse_role(&entry.role)?;
        let key = hex_decode(&entry.path_key)?;
        out.insert(entry.line.trim().to_owned(), (role, key));
    }
    Ok(out)
}

/// Insert or replace the entry for `peer_line`, preserving every other peer.
///
/// The write is the same shape as the key/config writes around it: `0600`,
/// truncated in place. A crash mid-write can tear the file; that is
/// accepted here exactly as it is for the `.key` companion, because the
/// pairing that produced it can simply be repeated.
pub fn upsert(
    path: &Path,
    peer_line: &str,
    role: ReachRole,
    path_key: &[u8; 32],
) -> Result<(), Error> {
    let mut file = if path.exists() {
        load_file(path)?
    } else {
        ReachStateFile {
            schema: STATE_SCHEMA,
            peers: Vec::new(),
        }
    };
    file.schema = STATE_SCHEMA;
    let entry = ReachPeerState {
        line: peer_line.trim().to_owned(),
        role: role_name(role).to_owned(),
        path_key: hex_encode(path_key),
    };
    if let Some(existing) = file
        .peers
        .iter_mut()
        .find(|candidate| candidate.line == entry.line)
    {
        *existing = entry;
    } else {
        file.peers.push(entry);
    }
    let text = toml::to_string_pretty(&file)
        .map_err(|e| Error::Usage(format!("reach state serialisation failed: {e}")))?;
    crate::keys::write_private(path, text.as_bytes())
}

/// Drop every trace of a peer — enrolment removal's counterpart. A missing
/// file is a no-op; a file that becomes empty is removed so pairing artefacts
/// do not linger as empty shells.
pub fn remove(path: &Path, peer_line: &str) -> Result<(), Error> {
    if !path.exists() {
        return Ok(());
    }
    let mut file = load_file(path)?;
    let before = file.peers.len();
    file.peers
        .retain(|entry| entry.line.trim() != peer_line.trim());
    if file.peers.len() == before {
        return Ok(());
    }
    if file.peers.is_empty() {
        std::fs::remove_file(path).map_err(|source| Error::IoPath {
            action: "remove",
            path: path.to_path_buf(),
            source,
        })?;
        return Ok(());
    }
    let text = toml::to_string_pretty(&file)
        .map_err(|e| Error::Usage(format!("reach state serialisation failed: {e}")))?;
    crate::keys::write_private(path, text.as_bytes())
}

/// What the daemon's composition layer needs beyond the key material: nothing.
///
/// The validator's active path is initialised from the tunnel's committed
/// endpoint at handshake-establishment time (product ADR-0064, D3), so no
/// tuple or epoch persists here — this marker exists so that the deliberate
/// absence is greppable rather than implicit.
pub const EPHEMERAL_RUNTIME_STATE: Option<SocketAddr> = None;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn tempdir() -> PathBuf {
        // Unique per test, not per process: cargo runs these tests in parallel
        // threads of one process, so a pid-only path would be shared state.
        static COUNTER: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "reach-state-test-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    const LINE_A: &str = "vallum1:x25519.example-a";
    const LINE_B: &str = "vallum1:x25519.example-b";

    #[test]
    fn the_companion_path_replaces_toml_and_appends_otherwise() {
        assert_eq!(
            path_for_config(Path::new("/etc/vallum/laptop.toml")),
            Path::new("/etc/vallum/laptop.reach-state")
        );
        assert_eq!(
            path_for_config(Path::new("/etc/vallum/laptop")),
            Path::new("/etc/vallum/laptop.reach-state")
        );
    }

    #[test]
    fn an_entry_roundtrips_through_the_file() {
        let dir = tempdir();
        let path = dir.join("x.reach-state");
        let key = [7u8; 32];
        upsert(&path, LINE_A, ReachRole::Offerer, &key).unwrap();
        let (role, loaded) = lookup(&path, LINE_A).unwrap().expect("entry present");
        assert_eq!(role, ReachRole::Offerer);
        assert_eq!(loaded, key);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_file_is_written_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir();
        let path = dir.join("x.reach-state");
        upsert(&path, LINE_A, ReachRole::Joiner, &[1u8; 32]).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "mode was {mode:o}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_second_peer_preserves_the_first_and_replacement_updates_in_place() {
        let dir = tempdir();
        let path = dir.join("x.reach-state");
        upsert(&path, LINE_A, ReachRole::Offerer, &[1u8; 32]).unwrap();
        upsert(&path, LINE_B, ReachRole::Joiner, &[2u8; 32]).unwrap();
        upsert(&path, LINE_A, ReachRole::Joiner, &[3u8; 32]).unwrap();
        let (role_a, key_a) = lookup(&path, LINE_A).unwrap().unwrap();
        assert_eq!(role_a, ReachRole::Joiner, "replacement wins");
        assert_eq!(key_a, [3u8; 32]);
        assert!(
            lookup(&path, LINE_B).unwrap().is_some(),
            "the other peer survives"
        );
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.matches(LINE_A).count(), 1, "no duplicate entry");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unknown_peers_and_missing_files_are_absence_not_error() {
        let dir = tempdir();
        let path = dir.join("x.reach-state");
        assert!(lookup(&path, LINE_A).unwrap().is_none());
        upsert(&path, LINE_A, ReachRole::Offerer, &[1u8; 32]).unwrap();
        assert!(lookup(&path, LINE_B).unwrap().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_newer_schema_is_refused_legibly() {
        let dir = tempdir();
        let path = dir.join("x.reach-state");
        std::fs::write(&path, "schema = 99\n").unwrap();
        let error = lookup(&path, LINE_A).unwrap_err().to_string();
        assert!(error.contains("schema 99"), "{error}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn removal_drops_the_peer_and_an_empty_file_disappears() {
        let dir = tempdir();
        let path = dir.join("x.reach-state");
        upsert(&path, LINE_A, ReachRole::Offerer, &[1u8; 32]).unwrap();
        upsert(&path, LINE_B, ReachRole::Joiner, &[2u8; 32]).unwrap();
        remove(&path, LINE_A).unwrap();
        assert!(lookup(&path, LINE_A).unwrap().is_none());
        assert!(lookup(&path, LINE_B).unwrap().is_some());
        remove(&path, LINE_B).unwrap();
        assert!(!path.exists(), "the empty shell is removed");
        remove(&path, LINE_A).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn debug_formatting_redacts_the_path_key() {
        let secret = "deadbeef".repeat(8);
        let entry = ReachPeerState {
            line: LINE_A.to_owned(),
            role: "offerer".to_owned(),
            path_key: secret.clone(),
        };
        let entry_dbg = format!("{entry:?}");
        assert!(entry_dbg.contains("[REDACTED]"), "{entry_dbg}");
        assert!(!entry_dbg.contains("deadbeef"), "{entry_dbg}");

        let file = ReachStateFile {
            schema: STATE_SCHEMA,
            peers: vec![entry],
        };
        let file_dbg = format!("{file:?}");
        assert!(file_dbg.contains("[REDACTED]"), "{file_dbg}");
        assert!(!file_dbg.contains(&secret), "{file_dbg}");
    }
}
