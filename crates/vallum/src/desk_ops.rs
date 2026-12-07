// SPDX-License-Identifier: Apache-2.0

//! Narrow privileged proxy for the unprivileged enrolment desk (`vallum-desk-ops`).
//!
//! `vallum-desk` runs as the unprivileged `vallum-desk` system user and only
//! crosses to root through this compiled helper via `sudo -n`. Only the closed
//! set of operations the desk actually needs is exposed here; every argument
//! is validated before `vallum` is exec'd without a shell, and `tenancy-apply`
//! reads, schema-checks, and re-serializes the map into a root-owned `0600`
//! temporary file so a compromised desk cannot exploit path traversal,
//! symlinks, or TOCTOU swaps.

use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{Read as _, Write as _};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Args, Parser, Subcommand};
use serde::{Deserialize, Serialize};

use crate::hostnet::HostRange;
use crate::keys;

const MAX_TENANCY_MAP_BYTES: u64 = 1_048_576;
const MAX_SEAL_AAD_BYTES: usize = 16_384;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Command-line interface for `/usr/local/sbin/vallum-desk-ops`.
#[derive(Debug, Parser)]
#[command(
    name = "vallum-desk-ops",
    about = "Narrow privileged helper for the unprivileged vallum-desk service"
)]
pub struct DeskOpsArgs {
    #[command(subcommand)]
    pub command: DeskOpsCommand,
}

#[derive(Debug, Subcommand)]
pub enum DeskOpsCommand {
    /// Mint an invite ticket (`vallum peer invite --json`).
    Mint(MintArgs),
    /// Remove a peer (`vallum peer remove`).
    Remove(PeerOpArgs),
    /// Rotate a peer's public key (`vallum peer rotate --json`).
    Rotate(RotateArgs),
    /// Finalize a peer rotation (`vallum peer finalize`).
    Finalize(PeerOpArgs),
    /// Inspect runtime daemon state (`vallum show --json`).
    Show(ConfigOnlyArgs),
    /// Inspect account tenancy topology (`vallum tenancy inspect`).
    TenancyInspect(ConfigOnlyArgs),
    /// Validate and apply an account tenancy map (`vallum tenancy apply --json`).
    TenancyApply(TenancyApplyArgs),
}

#[derive(Debug, Args)]
pub struct ConfigOnlyArgs {
    #[arg(long, value_name = "FILE")]
    pub config: PathBuf,
}

#[derive(Debug, Args)]
pub struct PeerOpArgs {
    #[arg(long, value_name = "FILE")]
    pub config: PathBuf,
    #[arg(long, value_name = "NAME")]
    pub peer: String,
}

#[derive(Debug, Args)]
pub struct MintArgs {
    #[arg(long, value_name = "FILE")]
    pub config: PathBuf,
    #[arg(long, value_name = "NAME")]
    pub peer: String,
    #[arg(long, value_name = "LINE")]
    pub public_key: Option<String>,
    #[arg(long, value_name = "AAD")]
    pub seal_aad: Option<String>,
    #[arg(long = "pool", value_name = "START-END")]
    pub pools: Vec<String>,
}

#[derive(Debug, Args)]
pub struct RotateArgs {
    #[arg(long, value_name = "FILE")]
    pub config: PathBuf,
    #[arg(long, value_name = "NAME")]
    pub peer: String,
    #[arg(long, value_name = "LINE")]
    pub public_key: String,
}

#[derive(Debug, Args)]
pub struct TenancyApplyArgs {
    #[arg(long, value_name = "FILE")]
    pub config: PathBuf,
    #[arg(long, value_name = "FILE")]
    pub map: PathBuf,
}

/// Trust boundary roots enforced by [`run`].
#[derive(Debug)]
pub struct Policy<'a> {
    pub vallum_bin: &'a Path,
    pub allowed_config_dir: &'a Path,
    pub allowed_map_dirs: &'a [&'a Path],
    pub temp_dir: &'a Path,
}

/// Production policy anchored under `/etc/vallum`, `/run/vallum/desk`, and `/var/lib/vallum/desk`.
#[must_use]
pub fn production_policy() -> Policy<'static> {
    static MAP_DIRS: OnceLock<[&'static Path; 2]> = OnceLock::new();
    let dirs = MAP_DIRS.get_or_init(|| {
        [
            Path::new("/run/vallum/desk"),
            Path::new("/var/lib/vallum/desk"),
        ]
    });
    Policy {
        vallum_bin: Path::new("/usr/bin/vallum"),
        allowed_config_dir: Path::new("/etc/vallum"),
        allowed_map_dirs: dirs,
        temp_dir: Path::new("/run/vallum"),
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ValidatedTenancyMap {
    version: u8,
    groups: Vec<ValidatedTenancyGroup>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ValidatedTenancyGroup {
    name: String,
    ranges: Vec<String>,
}

struct TempFileGuard {
    path: PathBuf,
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn valid_identifier(value: &str, max_len: usize) -> bool {
    let mut chars = value.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    !value.starts_with('-')
        && value.len() <= max_len
        && first.is_ascii_alphanumeric()
        && chars.all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'))
}

fn reject_control_or_traversal(path: &Path, label: &str) -> Result<(), String> {
    let text = path
        .to_str()
        .ok_or_else(|| format!("{label} path is not valid UTF-8"))?;
    if text.is_empty() || text.starts_with('-') {
        return Err(format!("{label} path must not be empty or start with `-`"));
    }
    if text.chars().any(char::is_control) {
        return Err(format!("{label} path must not contain control characters"));
    }
    if !path.is_absolute() {
        return Err(format!("{label} path `{text}` must be absolute"));
    }
    for component in path.components() {
        if matches!(component, Component::ParentDir | Component::CurDir) {
            return Err(format!(
                "{label} path `{text}` must not contain `.` or `..` segments"
            ));
        }
    }
    Ok(())
}

/// Validate `--config`: must be `<allowed_dir>/<stem>.toml` with no symlinks or traversal out.
pub fn validate_config_path(raw: &Path, allowed_dir: &Path) -> Result<PathBuf, String> {
    reject_control_or_traversal(raw, "config")?;
    let file_name = raw
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| "config path has no filename".to_owned())?;
    let stem = file_name
        .strip_suffix(".toml")
        .ok_or_else(|| format!("config `{file_name}` must end with `.toml`"))?;
    if !valid_identifier(stem, 15) {
        return Err(format!(
            "config stem `{stem}` must be 1..=15 safe identifier characters"
        ));
    }

    let canonical_dir = fs::canonicalize(allowed_dir).map_err(|error| {
        format!(
            "cannot resolve allowed config directory `{}`: {error}",
            allowed_dir.display()
        )
    })?;
    let parent = raw
        .parent()
        .ok_or_else(|| "config path has no parent directory".to_owned())?;
    let canonical_parent = fs::canonicalize(parent).map_err(|error| {
        format!(
            "cannot resolve config parent directory `{}`: {error}",
            parent.display()
        )
    })?;
    if canonical_parent != canonical_dir {
        return Err(format!(
            "config must live directly inside `{}`",
            allowed_dir.display()
        ));
    }

    let candidate = canonical_dir.join(file_name);
    let _probe = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&candidate)
        .map_err(|error| {
            format!(
                "cannot open config `{}` without following symlinks: {error}",
                candidate.display()
            )
        })?;
    let canonical = fs::canonicalize(&candidate).map_err(|error| {
        format!(
            "cannot resolve config path `{}`: {error}",
            candidate.display()
        )
    })?;
    if canonical.parent() != Some(canonical_dir.as_path()) || !canonical.is_file() {
        return Err(format!(
            "config must resolve to a regular file inside `{}`",
            allowed_dir.display()
        ));
    }
    Ok(canonical)
}

/// Validate a peer / interface name (`1..=15` ASCII `[A-Za-z0-9._-]`, starts alphanumeric).
pub fn validate_peer_name(name: &str) -> Result<&str, String> {
    if !valid_identifier(name, 15) {
        return Err(format!(
            "invalid peer name `{name}`: expected 1..=15 alphanumeric/`._-` chars starting with alphanumeric"
        ));
    }
    Ok(name)
}

/// Validate a Vallum public key line.
pub fn validate_public_key(line: &str) -> Result<&str, String> {
    if line.is_empty() || line.starts_with('-') {
        return Err("public key must not be empty or start with `-`".to_owned());
    }
    if line.chars().any(|ch| ch.is_whitespace() || ch.is_control()) {
        return Err("public key must not contain whitespace or control characters".to_owned());
    }
    keys::decode_public(line).map_err(|error| format!("invalid public key line: {error}"))?;
    Ok(line)
}

/// Validate `--seal-aad` carried on a sealed invite.
pub fn validate_seal_aad(aad: &str) -> Result<&str, String> {
    if aad.is_empty() || aad.len() > MAX_SEAL_AAD_BYTES {
        return Err(format!(
            "seal AAD length {} outside 1..={MAX_SEAL_AAD_BYTES}",
            aad.len()
        ));
    }
    if aad.starts_with('-') {
        return Err("seal AAD must not start with `-`".to_owned());
    }
    if !aad.chars().all(|ch| ch.is_ascii_graphic()) {
        return Err("seal AAD must contain only printable non-space ASCII".to_owned());
    }
    Ok(aad)
}

/// Validate `--pool` range argument (`START-END`).
pub fn validate_pool(pool: &str) -> Result<&str, String> {
    if pool.is_empty() || pool.starts_with('-') {
        return Err("pool range must not be empty or start with `-`".to_owned());
    }
    HostRange::parse(pool).map_err(|error| format!("invalid pool range: {error}"))?;
    Ok(pool)
}

/// Read, validate without following symlinks, schema-check, and re-serialize a tenancy map.
pub fn load_and_validate_tenancy_map(
    raw: &Path,
    allowed_dirs: &[&Path],
) -> Result<Vec<u8>, String> {
    reject_control_or_traversal(raw, "tenancy map")?;
    let file_name = raw
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| "tenancy map path has no filename".to_owned())?;
    let stem = file_name
        .strip_suffix(".tenancy.json")
        .ok_or_else(|| format!("tenancy map `{file_name}` must end with `.tenancy.json`"))?;
    if !valid_identifier(stem, 64) {
        return Err(format!(
            "tenancy map stem `{stem}` must be 1..=64 safe identifier characters"
        ));
    }

    let parent = raw
        .parent()
        .ok_or_else(|| "tenancy map path has no parent directory".to_owned())?;
    let canonical_parent = fs::canonicalize(parent).map_err(|error| {
        format!(
            "cannot resolve tenancy map parent `{}`: {error}",
            parent.display()
        )
    })?;

    let mut allowed_match = false;
    for dir in allowed_dirs {
        if let Ok(canonical_allowed) = fs::canonicalize(dir) {
            if canonical_parent.starts_with(&canonical_allowed) {
                allowed_match = true;
                break;
            }
        }
    }
    if !allowed_match {
        return Err(format!(
            "tenancy map parent `{}` is outside the permitted desk state directories",
            canonical_parent.display()
        ));
    }

    let checked_path = canonical_parent.join(file_name);
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&checked_path)
        .map_err(|error| {
            format!(
                "cannot open tenancy map `{}` without following symlinks: {error}",
                checked_path.display()
            )
        })?;
    let metadata = file
        .metadata()
        .map_err(|error| format!("cannot stat tenancy map: {error}"))?;
    if !metadata.is_file() {
        return Err("tenancy map must be a regular file".to_owned());
    }
    if metadata.len() > MAX_TENANCY_MAP_BYTES {
        return Err(format!(
            "tenancy map exceeds {MAX_TENANCY_MAP_BYTES} byte limit"
        ));
    }

    let mut buf = Vec::new();
    let mut reader = file.take(MAX_TENANCY_MAP_BYTES + 1);
    reader
        .read_to_end(&mut buf)
        .map_err(|error| format!("failed reading tenancy map: {error}"))?;
    if (buf.len() as u64) > MAX_TENANCY_MAP_BYTES {
        return Err(format!(
            "tenancy map exceeds {MAX_TENANCY_MAP_BYTES} byte limit"
        ));
    }

    let parsed: ValidatedTenancyMap = serde_json::from_slice(&buf)
        .map_err(|error| format!("tenancy map rejected by strict schema parser: {error}"))?;
    if parsed.version != 1 {
        return Err(format!(
            "unsupported tenancy map version {} (expected 1)",
            parsed.version
        ));
    }
    for group in &parsed.groups {
        if !valid_identifier(&group.name, 64) {
            return Err(format!(
                "invalid tenancy group name `{}`: expected 1..=64 safe identifier characters",
                group.name
            ));
        }
        for range in &group.ranges {
            HostRange::parse(range).map_err(|error| {
                format!(
                    "invalid tenancy range `{range}` in group `{}`: {error}",
                    group.name
                )
            })?;
        }
    }

    serde_json::to_vec(&parsed)
        .map_err(|error| format!("failed serializing validated tenancy map: {error}"))
}

fn write_validated_temp_map(dir: &Path, bytes: &[u8]) -> Result<TempFileGuard, String> {
    let canonical_dir = fs::canonicalize(dir).map_err(|error| {
        format!(
            "cannot resolve temporary map directory `{}`: {error}",
            dir.display()
        )
    })?;
    let now_nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id();

    for attempt in 0..32u32 {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = canonical_dir.join(format!(
            ".desk-tenancy-validated-{pid}-{now_nanos}-{seq}-{attempt}.tenancy.json"
        ));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&candidate)
        {
            Ok(mut file) => {
                file.write_all(bytes)
                    .and_then(|()| file.sync_all())
                    .map_err(|error| {
                        let _ = fs::remove_file(&candidate);
                        format!("failed writing validated tenancy map: {error}")
                    })?;
                let _ = fs::set_permissions(&candidate, fs::Permissions::from_mode(0o600));
                return Ok(TempFileGuard { path: candidate });
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(format!(
                    "cannot create validated temporary map in `{}`: {error}",
                    canonical_dir.display()
                ));
            }
        }
    }
    Err("exhausted unique filenames creating temporary validated tenancy map".to_owned())
}

/// Validate all inputs against `policy` and execute `/usr/bin/vallum` without a shell.
pub fn run(args: &DeskOpsArgs, policy: &Policy<'_>) -> Result<i32, String> {
    let mut argv: Vec<OsString> = Vec::new();
    let mut _temp_guard: Option<TempFileGuard> = None;

    match &args.command {
        DeskOpsCommand::Mint(mint) => {
            let cfg = validate_config_path(&mint.config, policy.allowed_config_dir)?;
            let peer = validate_peer_name(&mint.peer)?;
            if mint.seal_aad.is_some() && mint.public_key.is_none() {
                return Err("`mint --seal-aad` requires `--public-key`".to_owned());
            }
            argv.push(OsString::from("peer"));
            argv.push(OsString::from("invite"));
            argv.push(OsString::from(peer));
            argv.push(OsString::from("--json"));
            argv.push(OsString::from("--config"));
            argv.push(cfg.into_os_string());
            if let Some(pk) = &mint.public_key {
                let checked = validate_public_key(pk)?;
                argv.push(OsString::from("--public-key"));
                argv.push(OsString::from(checked));
            }
            if let Some(aad) = &mint.seal_aad {
                let checked = validate_seal_aad(aad)?;
                argv.push(OsString::from("--seal-aad"));
                argv.push(OsString::from(checked));
            }
            for pool in &mint.pools {
                let checked = validate_pool(pool)?;
                argv.push(OsString::from("--pool"));
                argv.push(OsString::from(checked));
            }
        }
        DeskOpsCommand::Remove(op) => {
            let cfg = validate_config_path(&op.config, policy.allowed_config_dir)?;
            let peer = validate_peer_name(&op.peer)?;
            argv.push(OsString::from("peer"));
            argv.push(OsString::from("remove"));
            argv.push(OsString::from(peer));
            argv.push(OsString::from("--config"));
            argv.push(cfg.into_os_string());
        }
        DeskOpsCommand::Rotate(rot) => {
            let cfg = validate_config_path(&rot.config, policy.allowed_config_dir)?;
            let peer = validate_peer_name(&rot.peer)?;
            let pk = validate_public_key(&rot.public_key)?;
            argv.push(OsString::from("peer"));
            argv.push(OsString::from("rotate"));
            argv.push(OsString::from(peer));
            argv.push(OsString::from("--public-key"));
            argv.push(OsString::from(pk));
            argv.push(OsString::from("--json"));
            argv.push(OsString::from("--config"));
            argv.push(cfg.into_os_string());
        }
        DeskOpsCommand::Finalize(op) => {
            let cfg = validate_config_path(&op.config, policy.allowed_config_dir)?;
            let peer = validate_peer_name(&op.peer)?;
            argv.push(OsString::from("peer"));
            argv.push(OsString::from("finalize"));
            argv.push(OsString::from(peer));
            argv.push(OsString::from("--config"));
            argv.push(cfg.into_os_string());
        }
        DeskOpsCommand::Show(only) => {
            let cfg = validate_config_path(&only.config, policy.allowed_config_dir)?;
            argv.push(OsString::from("show"));
            argv.push(OsString::from("--json"));
            argv.push(OsString::from("--config"));
            argv.push(cfg.into_os_string());
        }
        DeskOpsCommand::TenancyInspect(only) => {
            let cfg = validate_config_path(&only.config, policy.allowed_config_dir)?;
            argv.push(OsString::from("tenancy"));
            argv.push(OsString::from("inspect"));
            argv.push(OsString::from("--config"));
            argv.push(cfg.into_os_string());
        }
        DeskOpsCommand::TenancyApply(apply) => {
            let cfg = validate_config_path(&apply.config, policy.allowed_config_dir)?;
            let canonical_json =
                load_and_validate_tenancy_map(&apply.map, policy.allowed_map_dirs)?;
            let guard = write_validated_temp_map(policy.temp_dir, &canonical_json)?;
            argv.push(OsString::from("tenancy"));
            argv.push(OsString::from("apply"));
            argv.push(OsString::from("--map"));
            argv.push(guard.path.clone().into_os_string());
            argv.push(OsString::from("--json"));
            argv.push(OsString::from("--config"));
            argv.push(cfg.into_os_string());
            _temp_guard = Some(guard);
        }
    }

    let status = Command::new(policy.vallum_bin)
        .args(&argv)
        .status()
        .map_err(|error| format!("cannot execute `{}`: {error}", policy.vallum_bin.display()))?;
    drop(_temp_guard);
    Ok(status.code().unwrap_or(1))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::fs::File;
    use std::os::unix::fs::symlink;

    struct TestDirs {
        root: PathBuf,
        etc: PathBuf,
        desk_run: PathBuf,
        desk_lib: PathBuf,
        outside: PathBuf,
        cfg: PathBuf,
    }

    impl TestDirs {
        fn new(label: &str) -> Self {
            let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let root = std::env::temp_dir().join(format!(
                "vallum-desk-ops-{label}-{}-{seq}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&root);
            let etc = root.join("etc/vallum");
            let desk_run = root.join("run/vallum/desk");
            let desk_lib = root.join("var/lib/vallum/desk");
            let outside = root.join("outside");
            fs::create_dir_all(&etc).unwrap();
            fs::create_dir_all(&desk_run).unwrap();
            fs::create_dir_all(&desk_lib).unwrap();
            fs::create_dir_all(&outside).unwrap();
            let cfg = etc.join("vallum0.toml");
            fs::write(&cfg, "[interface]\nname = \"vallum0\"\n").unwrap();
            Self {
                root,
                etc,
                desk_run,
                desk_lib,
                outside,
                cfg,
            }
        }
    }

    impl Drop for TestDirs {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn config_path_validation_refuses_escapes_and_symlinks() {
        let d = TestDirs::new("cfg");
        let outside_toml = d.outside.join("vallum0.toml");
        fs::write(&outside_toml, "[interface]\n").unwrap();
        let sym = d.etc.join("sym.toml");
        symlink(&outside_toml, &sym).unwrap();
        let sneaky_link_back = d.etc.join("../vallum/vallum0.toml");

        assert!(validate_config_path(&d.cfg, &d.etc).is_ok());
        assert!(validate_config_path(&outside_toml, &d.etc).is_err());
        assert!(validate_config_path(&sym, &d.etc).is_err());
        assert!(validate_config_path(&sneaky_link_back, &d.etc).is_err());
        assert!(validate_config_path(&d.etc.join("-bad.toml"), &d.etc).is_err());
        assert!(validate_config_path(&d.etc.join("not-toml.json"), &d.etc).is_err());
        assert!(validate_config_path(Path::new("vallum0.toml"), &d.etc).is_err());
    }

    #[test]
    fn peer_key_aad_and_pool_validation_rejects_injections() {
        assert!(validate_peer_name("u0001-laptop").is_ok());
        assert!(validate_peer_name("-rf").is_err());
        assert!(validate_peer_name("../evil").is_err());
        assert!(validate_peer_name("too-long-peer-name").is_err());

        let secret = keys::new_secret(3, false, [7u8; 32]);
        let suite = vallum_crypto_sdk::SdkSuite::from_id(secret.suite).unwrap();
        let id = keys::identity(&suite, &secret).unwrap();
        let valid_pub = keys::encode_public(secret.suite, &id.to_peer());
        assert!(validate_public_key(&valid_pub).is_ok());
        assert!(validate_public_key("-flag").is_err());
        assert!(validate_public_key("not a key").is_err());

        let aad = format!("0123456789abcdef||{valid_pub}");
        assert!(validate_seal_aad(&aad).is_ok());
        assert!(validate_seal_aad("-bad").is_err());
        assert!(validate_seal_aad("has space").is_err());
        assert!(validate_seal_aad("line\nbreak").is_err());

        assert!(validate_pool("10.7.0.10-10.7.0.14").is_ok());
        assert!(validate_pool("-p").is_err());
        assert!(validate_pool("not-a-range").is_err());
    }

    #[test]
    fn tenancy_map_validation_refuses_symlinks_traversal_bad_json_and_oversized_files() {
        let d = TestDirs::new("map");
        let allowed = [d.desk_run.as_path(), d.desk_lib.as_path()];

        let good = d.desk_run.join("vallum0.tenancy.json");
        fs::write(
            &good,
            r#"{"version":1,"groups":[{"name":"1","ranges":["10.7.0.10-10.7.0.14"]}]}"#,
        )
        .unwrap();
        let serialized = load_and_validate_tenancy_map(&good, &allowed).unwrap();
        assert!(String::from_utf8_lossy(&serialized).contains("10.7.0.10-10.7.0.14"));

        // Outside allowed directory
        let bad_dir = d.outside.join("vallum0.tenancy.json");
        fs::write(&bad_dir, r#"{"version":1,"groups":[]}"#).unwrap();
        assert!(load_and_validate_tenancy_map(&bad_dir, &allowed).is_err());

        // Traversal attempt
        let traversal = d.desk_run.join("../desk/vallum0.tenancy.json");
        assert!(load_and_validate_tenancy_map(&traversal, &allowed).is_err());

        // Symlink inside allowed directory pointing out (O_NOFOLLOW)
        let sym = d.desk_run.join("evil.tenancy.json");
        symlink(&bad_dir, &sym).unwrap();
        assert!(load_and_validate_tenancy_map(&sym, &allowed).is_err());

        // Unknown field (deny_unknown_fields)
        let unknown_field = d.desk_lib.join("unk.tenancy.json");
        fs::write(&unknown_field, r#"{"version":1,"groups":[],"exec":"id"}"#).unwrap();
        assert!(load_and_validate_tenancy_map(&unknown_field, &allowed).is_err());

        // Wrong version
        let bad_ver = d.desk_lib.join("v2.tenancy.json");
        fs::write(&bad_ver, r#"{"version":2,"groups":[]}"#).unwrap();
        assert!(load_and_validate_tenancy_map(&bad_ver, &allowed).is_err());

        // Invalid range
        let bad_range = d.desk_lib.join("range.tenancy.json");
        fs::write(
            &bad_range,
            r#"{"version":1,"groups":[{"name":"1","ranges":["10.7.0.1;id"]}]}"#,
        )
        .unwrap();
        assert!(load_and_validate_tenancy_map(&bad_range, &allowed).is_err());

        // Oversized (> 1 MiB)
        let big = d.desk_run.join("big.tenancy.json");
        let f = File::create(&big).unwrap();
        f.set_len(MAX_TENANCY_MAP_BYTES + 10).unwrap();
        assert!(load_and_validate_tenancy_map(&big, &allowed).is_err());
    }

    #[test]
    fn run_dispatches_all_seven_verbs_without_shell_and_cleans_temp_map() {
        let d = TestDirs::new("run");
        let log_path = d.root.join("argv.log");
        let mock_bin = d.root.join("mock-vallum");
        let temp_dir = d.root.join("run/vallum");
        fs::create_dir_all(&temp_dir).unwrap();
        fs::write(
            &mock_bin,
            format!(
                "#!/bin/sh\nprintf '%s|' \"$@\" >> \"{}\"\nprintf '\\n' >> \"{}\"\n",
                log_path.display(),
                log_path.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&mock_bin, fs::Permissions::from_mode(0o755)).unwrap();

        let allowed_maps = [d.desk_run.as_path(), d.desk_lib.as_path()];
        let policy = Policy {
            vallum_bin: &mock_bin,
            allowed_config_dir: &d.etc,
            allowed_map_dirs: &allowed_maps,
            temp_dir: &temp_dir,
        };

        let secret = keys::new_secret(3, false, [8u8; 32]);
        let suite = vallum_crypto_sdk::SdkSuite::from_id(secret.suite).unwrap();
        let id = keys::identity(&suite, &secret).unwrap();
        let publine = keys::encode_public(secret.suite, &id.to_peer());

        let map_file = d.desk_run.join("vallum0.tenancy.json");
        fs::write(
            &map_file,
            r#"{"version":1,"groups":[{"name":"1","ranges":["10.7.0.10-10.7.0.14"]}]}"#,
        )
        .unwrap();

        // mint with seal_aad WITHOUT public_key must refuse before exec
        let bad_mint = DeskOpsArgs {
            command: DeskOpsCommand::Mint(MintArgs {
                config: d.cfg.clone(),
                peer: "u0001-a".to_owned(),
                public_key: None,
                seal_aad: Some("aad".to_owned()),
                pools: Vec::new(),
            }),
        };
        assert!(run(&bad_mint, &policy).is_err());

        let cases = vec![
            DeskOpsArgs {
                command: DeskOpsCommand::Mint(MintArgs {
                    config: d.cfg.clone(),
                    peer: "u0001-a".to_owned(),
                    public_key: Some(publine.clone()),
                    seal_aad: Some("acct1||key".to_owned()),
                    pools: vec!["10.7.0.10-10.7.0.14".to_owned()],
                }),
            },
            DeskOpsArgs {
                command: DeskOpsCommand::Remove(PeerOpArgs {
                    config: d.cfg.clone(),
                    peer: "u0001-a".to_owned(),
                }),
            },
            DeskOpsArgs {
                command: DeskOpsCommand::Rotate(RotateArgs {
                    config: d.cfg.clone(),
                    peer: "u0001-a".to_owned(),
                    public_key: publine,
                }),
            },
            DeskOpsArgs {
                command: DeskOpsCommand::Finalize(PeerOpArgs {
                    config: d.cfg.clone(),
                    peer: "u0001-a".to_owned(),
                }),
            },
            DeskOpsArgs {
                command: DeskOpsCommand::Show(ConfigOnlyArgs {
                    config: d.cfg.clone(),
                }),
            },
            DeskOpsArgs {
                command: DeskOpsCommand::TenancyInspect(ConfigOnlyArgs {
                    config: d.cfg.clone(),
                }),
            },
            DeskOpsArgs {
                command: DeskOpsCommand::TenancyApply(TenancyApplyArgs {
                    config: d.cfg.clone(),
                    map: map_file,
                }),
            },
        ];

        for case in cases {
            assert_eq!(run(&case, &policy).unwrap(), 0);
        }

        let log = fs::read_to_string(&log_path).unwrap();
        let lines: Vec<&str> = log.lines().collect();
        assert_eq!(lines.len(), 7, "{log}");
        assert!(lines[0].starts_with("peer|invite|u0001-a|--json|--config|"));
        assert!(lines[0].contains("|--seal-aad|acct1||key|--pool|10.7.0.10-10.7.0.14|"));
        assert!(lines[1].starts_with("peer|remove|u0001-a|--config|"));
        assert!(lines[2].starts_with("peer|rotate|u0001-a|--public-key|"));
        assert!(lines[3].starts_with("peer|finalize|u0001-a|--config|"));
        assert!(lines[4].starts_with("show|--json|--config|"));
        assert!(lines[5].starts_with("tenancy|inspect|--config|"));
        assert!(lines[6].starts_with("tenancy|apply|--map|"));
        assert!(lines[6].contains(".desk-tenancy-validated-"));

        // Temporary validated map file must be cleaned up by TempFileGuard.
        let leftovers: Vec<_> = fs::read_dir(&temp_dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with(".desk-tenancy-validated-")
            })
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
    }
}
