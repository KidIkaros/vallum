// SPDX-License-Identifier: Apache-2.0

//! Long-term keys on disk, and the text form an operator pastes.
//!
//! # The secret file
//!
//! One 32-byte master seed, and the suite it was expanded under:
//!
//! ```toml
//! version = 1
//! suite = 3
//! seed = "…64 hex characters…"
//! signing = false
//! ```
//!
//! The seed is the whole secret. Everything else — the KEM key pair, and the
//! signing key pair when `signing` is set — is derived from it by the suite, so a
//! key file is portable across implementations of the same suite and nothing
//! derived has to be stored or invalidated.
//!
//! **The file records the suite and the daemon refuses to run if the two
//! disagree.** A seed expanded under one suite is not a key under another, and
//! silently deriving a different key would turn a config typo into a mysteriously
//! unreachable peer.
//!
//! # The public line
//!
//! A peer's public identity is one line, so moving it between two hosts is one
//! paste and not a field-by-field ceremony:
//!
//! ```text
//! vallum1:0003:<kem public key, hex>:<signing public key, hex, or ->
//! ```
//!
//! `vallum1` is a format tag, so a future encoding is a different tag rather than
//! a guess. The suite is carried in the line *and* checked against the daemon's
//! own suite at load: a peer configured with the wrong suite is a config error,
//! not a handshake that fails at 3 a.m.
//!
//! ## The line is long, and that is allowed
//!
//! A tri-hybrid public key is about 4.7 KB of hex — several times a terminal
//! width — so `decode_public` ignores *all* whitespace inside a line. An operator
//! can therefore wrap it, in a TOML multi-line string or however their editor
//! does it, and it will still load:
//!
//! ```toml
//! public_key = """
//!   vallum1:0003:4f6e3c8d…
//!   …:-
//! """
//! ```
//!
//! Nothing is lost by being forgiving here: the payload of every field is hex, and
//! hex has no whitespace in it, so a space can only ever be a line break someone's
//! editor inserted.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use vallum_protocol::sans_io::core::identity::{PeerIdentity, StaticIdentity, PUBLIC_LINE_TAG};
use vallum_protocol::sans_io::crypto::{CryptoSuite, SharedSecret, SignPublicKey};

use crate::error::Error;

/// The key-file format this build writes and understands.
pub const KEY_FILE_VERSION: u32 = 1;

/// The tag on a public-key line.
pub const PUBLIC_TAG: &str = PUBLIC_LINE_TAG;

/// Default CLI suite name (`0x0006`, X25519 + sntrup761 + HQC-128 dual-KDF).
pub const DEFAULT_SUITE_NAME: &str = "post-lattice-dual";

/// Single-source metadata for each cryptographic suite supported by Vallum.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SuiteSpec {
    /// Numeric 16-bit suite identifier.
    pub id: u16,
    /// Canonical CLI name accepted by `--suite`.
    pub cli_name: &'static str,
    /// Accepted CLI aliases in addition to `cli_name`.
    pub aliases: &'static [&'static str],
    /// Concise cipher-leg description for generated configs and logs.
    pub description: &'static str,
    /// Display label rendered in TUI status views.
    pub tui_label: &'static str,
}

/// Authoritative suite registry consumed by keygen/CLI parsing, descriptions, and TUI formatting.
pub const SUITES: &[SuiteSpec] = &[
    SuiteSpec {
        id: 0x0001,
        cli_name: "x25519-sntrup761",
        aliases: &[],
        description: "x25519+sntrup761",
        tui_label: "0x0001 (sntrup761)",
    },
    SuiteSpec {
        id: 0x0002,
        cli_name: "x25519-mlkem768",
        aliases: &[],
        description: "x25519+ml-kem-768",
        tui_label: "0x0002 (ml-kem-768)",
    },
    SuiteSpec {
        id: 0x0003,
        cli_name: "tri-hybrid",
        aliases: &[],
        description: "x25519+sntrup761+ml-kem-768",
        tui_label: "0x0003 (tri-hybrid)",
    },
    SuiteSpec {
        id: 0x0004,
        cli_name: "post-lattice",
        aliases: &[],
        description: "x25519+sntrup761+hqc-128",
        tui_label: "0x0004 (post-lattice)",
    },
    SuiteSpec {
        id: 0x0006,
        cli_name: "post-lattice-dual",
        aliases: &["dual"],
        description: "x25519+sntrup761+hqc-128+dual-kdf",
        tui_label: "0x0006 (post-lattice dual)",
    },
    SuiteSpec {
        id: 0x0007,
        cli_name: "decaf448-dual",
        aliases: &["decaf448", "post-lattice-decaf448"],
        description: "decaf448+sntrup761+hqc-128+dual-kdf",
        tui_label: "0x0007 (decaf448 post-lattice dual)",
    },
];

/// Resolves a CLI suite name or alias (case-insensitive) to its 16-bit suite id.
#[must_use]
pub fn suite_by_name(name: &str) -> Option<u16> {
    let lower = name.trim().to_ascii_lowercase();
    SUITES
        .iter()
        .find(|spec| spec.cli_name == lower || spec.aliases.contains(&lower.as_str()))
        .map(|spec| spec.id)
}

/// Formats a `0xXXXX` suite string for TUI display, preserving unknown strings verbatim.
#[must_use]
pub fn tui_suite_label(suite_hex: &str) -> String {
    let trimmed = suite_hex.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        if let Ok(id) = u16::from_str_radix(hex, 16) {
            if let Some(spec) = SUITES.iter().find(|spec| spec.id == id) {
                return spec.tui_label.to_owned();
            }
        }
    }
    trimmed.to_owned()
}

/// A suite's operator-facing name, for generated comments and log lines.
#[must_use]
pub fn describe_suite(suite_id: u16) -> &'static str {
    SUITES
        .iter()
        .find(|spec| spec.id == suite_id)
        .map_or("unknown", |spec| spec.description)
}

/// The contents of a private-key file.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretFile {
    /// Format version. See [`KEY_FILE_VERSION`].
    pub version: u32,
    /// The suite id the seed is expanded under.
    pub suite: u16,
    /// The 32-byte master seed, hex-encoded.
    pub seed: String,
    /// Whether the identity also carries a hybrid signing key pair.
    #[serde(default)]
    pub signing: bool,
}

/// A private key that could not be read, parsed, or expanded.
fn key_error(what: impl Into<String>, why: impl Into<String>) -> Error {
    Error::Key {
        what: what.into(),
        why: why.into(),
    }
}

/// Hex-encode.
#[must_use]
pub fn hex_encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    out
}

/// Hex-decode. Rejects odd lengths and any non-hex character.
///
/// # Errors
///
/// A human-readable reason, for the config error or the CLI.
pub fn hex_decode(text: &str) -> Result<Vec<u8>, String> {
    let text = text.trim();
    if !text.len().is_multiple_of(2) {
        return Err(format!("hex string has odd length {}", text.len()));
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    let bytes = text.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        let hi = hex_digit(bytes[index])?;
        let lo = hex_digit(bytes[index + 1])?;
        out.push((hi << 4) | lo);
        index += 2;
    }
    Ok(out)
}

fn hex_digit(byte: u8) -> Result<u8, String> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        other => Err(format!("`{}` is not a hex digit", char::from(other))),
    }
}

/// Best-effort memory scrub the optimizer is unlikely to elide.
///
/// The same construction as `vallum-core`'s internal helper. It is best-effort
/// and this crate does not claim more: without a `zeroize` dependency a copy
/// anywhere in the allocator can survive, so the real defence is that the seed
/// lives in one file read once at startup.
pub(crate) fn scrub(buf: &mut [u8]) {
    for byte in buf.iter_mut() {
        *byte = 0;
    }
    std::hint::black_box(buf);
}

/// A freshly generated secret.
///
/// `seed` is what the caller drew from the operating system; this function never
/// invents one.
#[must_use]
pub fn new_secret(suite_id: u16, signing: bool, seed: [u8; 32]) -> SecretFile {
    SecretFile {
        version: KEY_FILE_VERSION,
        suite: suite_id,
        seed: hex_encode(&seed),
        signing,
    }
}

/// The largest a key file may be.
///
/// A key is a seed and its metadata: a few hundred bytes. The cap is
/// generous, and it exists so that a path which is not a file - a device, a
/// FIFO, a growing log - is refused rather than read.
pub const MAX_KEY_FILE_BYTES: u64 = 64 * 1024;

/// Read a private-key file.
///
/// # Errors
///
/// If it cannot be read or parsed, or if its format version is not
/// [`KEY_FILE_VERSION`].
pub fn load_secret(path: &Path) -> Result<SecretFile, Error> {
    // A key file is a few hundred bytes, and it is read with no bound: a
    // character device (/dev/zero) never reaches EOF, and a FIFO blocks in
    // open. Both are things an operator plausibly writes into a config, and
    // both leave the daemon - and `doctor`, the preflight tool - sitting
    // there instead of reporting the mistake. So the shape of the file is
    // checked before it is read.
    let metadata = fs::metadata(path).map_err(|source| Error::IoPath {
        action: "read key file",
        path: path.to_path_buf(),
        source,
    })?;
    if !metadata.is_file() {
        return Err(Error::Invalid {
            path: path.to_path_buf(),
            what: "a key file must be a regular file - not a device, a FIFO, or a directory"
                .to_owned(),
        });
    }
    if metadata.len() > MAX_KEY_FILE_BYTES {
        return Err(Error::Invalid {
            path: path.to_path_buf(),
            what: format!(
                "a key file is at most {MAX_KEY_FILE_BYTES} bytes; this one is {}",
                metadata.len()
            ),
        });
    }
    let text = fs::read_to_string(path).map_err(|source| Error::IoPath {
        action: "read key file",
        path: path.to_path_buf(),
        source,
    })?;
    let file: SecretFile = toml::from_str(&text).map_err(|source| Error::Toml {
        path: path.to_path_buf(),
        source,
    })?;
    if file.version != KEY_FILE_VERSION {
        return Err(Error::Invalid {
            path: path.to_path_buf(),
            what: format!(
                "key file version {} is not {KEY_FILE_VERSION}",
                file.version
            ),
        });
    }
    Ok(file)
}

/// Parse a 32-byte PSK from 64 hex characters.
///
/// # Errors
///
/// A human-readable reason if the text is not exactly 32 bytes of hex.
pub fn parse_psk(text: &str) -> Result<SharedSecret, String> {
    let bytes = hex_decode(text.trim())?;
    let len = bytes.len();
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| format!("preshared key is {len} bytes, not 32"))?;
    Ok(SharedSecret::new(bytes))
}

/// Load a PSK from a file, enforcing the private-key permission policy.
///
/// Returns the key and, when the override allowed a loose mode, the warning the
/// caller should log.
///
/// # Errors
///
/// [`Error::KeyPermissions`] for a group/world-readable file without the
/// override, or an I/O/parse failure naming the path.
pub fn load_psk(
    path: &Path,
    allow_insecure: bool,
) -> Result<(SharedSecret, Option<String>), Error> {
    let warning = check_permissions(path, allow_insecure)?;
    let text = fs::read_to_string(path).map_err(|source| Error::IoPath {
        action: "read PSK file",
        path: path.to_path_buf(),
        source,
    })?;
    let psk = parse_psk(&text).map_err(|why| Error::Invalid {
        path: path.to_path_buf(),
        what: format!("PSK file: {why}"),
    })?;
    Ok((psk, warning))
}

/// Write a private-key file, for its owner's eyes only.
///
/// Created with mode `0600` *at open time* rather than `chmod` afterwards, so
/// there is no window in which the seed is readable by anyone else. An existing
/// file is never overwritten.
///
/// # Errors
///
/// If the file already exists, or cannot be created or written.
pub fn save_secret(path: &Path, file: &SecretFile) -> Result<(), Error> {
    let body = render_secret(file);
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut handle = options.open(path).map_err(|source| {
        let action = if source.kind() == std::io::ErrorKind::AlreadyExists {
            "refusing to overwrite key file"
        } else {
            "create key file"
        };
        Error::IoPath {
            action,
            path: path.to_path_buf(),
            source,
        }
    })?;
    handle
        .write_all(body.as_bytes())
        .map_err(|source| Error::IoPath {
            action: "write key file",
            path: path.to_path_buf(),
            source,
        })?;
    Ok(())
}

/// The exact bytes a key file holds, with the comments a key file wants.
#[must_use]
pub fn render_secret(file: &SecretFile) -> String {
    format!(
        "# Vallum private key. Keep this file readable only by the daemon's user.\n\
         # The seed is the whole secret: the key pair is derived from it, and it\n\
         # must never be copied anywhere you would not put the key itself.\n\
         version = {}\n\
         suite = {}   # 0x{:04x} {}\n\
         seed = \"{}\"\n\
         signing = {}\n",
        file.version,
        file.suite,
        file.suite,
        describe_suite(file.suite),
        file.seed,
        file.signing,
    )
}

/// Expand a secret file into a usable static identity.
///
/// # Errors
///
/// If the file's suite is not `suite`'s, if the seed is not 32 bytes of hex, or
/// if key generation fails.
pub fn identity(suite: &dyn CryptoSuite, file: &SecretFile) -> Result<StaticIdentity, Error> {
    if file.suite != suite.suite_id() {
        return Err(key_error(
            "private key suite does not match the daemon's",
            format!(
                "key file says {} (0x{:04x}, {}), daemon speaks 0x{:04x} ({})",
                file.suite,
                file.suite,
                describe_suite(file.suite),
                suite.suite_id(),
                describe_suite(suite.suite_id()),
            ),
        ));
    }
    let mut seed_bytes =
        hex_decode(&file.seed).map_err(|why| key_error("private key seed is not hex", why))?;
    let seed: [u8; 32] = seed_bytes.as_slice().try_into().map_err(|_| {
        key_error(
            "private key seed is the wrong length",
            format!("expected 32 bytes, found {}", seed_bytes.len()),
        )
    })?;
    scrub(&mut seed_bytes);

    let identity = if file.signing {
        StaticIdentity::generate_with_signing(suite, &seed)
    } else {
        StaticIdentity::generate(suite, &seed)
    }
    .map_err(|e| key_error("the suite refused to expand the private key", e.to_string()))?;
    Ok(identity)
}

/// Refuse a private key file that a group or the world can read.
///
/// P6.5 accepted this as F7 ("warn, do not refuse"). That disposition is
/// reversed here: a warning in a log is not a control, and the file is the one
/// thing whose exposure makes every other security property moot. The override
/// exists because there are deliberate cases (a sealed volume, a test fixture),
/// and when it is used the exposure is still returned so it can be logged.
///
/// # Errors
///
/// [`Error::KeyPermissions`] when the mode is loose and `allow_insecure` is
/// false.
pub fn check_permissions(path: &Path, allow_insecure: bool) -> Result<Option<String>, Error> {
    let Some(detail) = permission_warning(path) else {
        return Ok(None);
    };
    if allow_insecure {
        Ok(Some(detail))
    } else {
        Err(Error::KeyPermissions {
            path: path.to_path_buf(),
            detail,
        })
    }
}

/// Describe why a key file is readable by anyone but its owner, if it is.
///
/// Returns the warning rather than logging it, so the caller decides where it
/// goes and a test can assert on it.
#[must_use]
pub fn permission_warning(path: &Path) -> Option<String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(path).ok()?.permissions().mode();
        if mode & 0o077 != 0 {
            return Some(format!(
                "{} is mode {:04o}; anyone in its group or the world can read \
                 the private key (chmod 600)",
                path.display(),
                mode & 0o7777
            ));
        }
    }
    None
}

// ── the public line ──────────────────────────────────────────────────

/// Encode a peer's public identity as one pasteable line.
#[must_use]
pub fn encode_public(suite_id: u16, identity: &PeerIdentity) -> String {
    identity.to_public_line(suite_id)
}

/// A public line, and the suite it names.
pub type DecodedPublic = (u16, PeerIdentity);

/// Decode a public line.
///
/// Whitespace anywhere in the line is ignored, so a wrapped key still loads. See
/// the module docs.
///
/// # Errors
///
/// If the tag, the field count, the suite, or either key is wrong.
pub fn decode_public(text: &str) -> Result<DecodedPublic, Error> {
    PeerIdentity::from_public_line(text)
        .map_err(|why| key_error("invalid public key line", why.to_string()))
}

/// Resolve the signing key an issuer reference names.
///
/// The natural artifact is the CA's `vallum1:` public line, which is what
/// `vallum keygen` prints; the bare hex of its signing key is also accepted.
/// The result is a `String` error — the "what" — so each caller can wrap it in
/// the error shape it reports with.
///
/// # Errors
///
/// If the line is KEM-only, names another suite, or the hex is the wrong size.
pub fn issuer_signing_key(
    suite_id: u16,
    sign_pk_max: usize,
    text: &str,
) -> Result<SignPublicKey, String> {
    let text = text.trim();
    if text.starts_with(PUBLIC_TAG) {
        let (line_suite, identity) = decode_public(text).map_err(|error| error.to_string())?;
        if line_suite != suite_id {
            return Err(format!(
                "the issuer's public line is for suite 0x{line_suite:04x}, but this interface \
                 uses 0x{suite_id:04x}"
            ));
        }
        return identity.signing().cloned().ok_or_else(|| {
            "the issuer's public line is KEM-only; a CA needs `vallum keygen --signing`".to_owned()
        });
    }
    let bytes = hex_decode(text).map_err(|why| format!("not hex: {why}"))?;
    if bytes.len() != sign_pk_max {
        return Err(format!(
            "{} bytes, but suite 0x{suite_id:04x} uses {sign_pk_max}",
            bytes.len()
        ));
    }
    Ok(SignPublicKey::new(bytes))
}

/// Where the daemon expects a key file when the config names none.
#[must_use]
pub fn default_secret_path(interface: &str) -> PathBuf {
    crate::host::paths::config_dir().join(format!("{interface}.key"))
}

/// A short, comparable fingerprint of a public line.
///
/// Six bytes: enough that a human can compare two of them across a room, short
/// enough to read aloud. Not a security boundary on its own — it is what makes
/// `setup --join --expect` possible, by giving the invite line a value the
/// client can check the answer against.
pub fn fingerprint(public_line: &str) -> String {
    // Any suite object would do — every suite hashes with SHA3-256 — but the
    // always-compiled, feature-gate-free one is the honest choice for a
    // fingerprint that must not depend on build flags.
    let suite = vallum_protocol::Suite::X25519Sntrup761;
    let hash = suite.hash(b"vallum/peer/fingerprint/v1", public_line.as_bytes());
    hex_encode(&hash[..6])
}

/// The fingerprint a human compares against `vallum peer show` — derived from
/// the public line so it is always the same 12 characters for the same key.
/// The daemon's uapi also sends an 8-byte peer *hint* (a different hash, 16
/// characters) meant for log/metric correlation; showing it under the label
/// "fingerprint" made one key read as two different identities. `hint` is the
/// fallback for the rare response that carries no public line.
pub fn display_fingerprint(public_line: &str, hint: &str) -> String {
    if public_line.is_empty() {
        hint.to_owned()
    } else {
        fingerprint(public_line)
    }
}

/// Write `bytes` to `path` with mode `0600` (owner-only).
///
/// Centralised here so neither the enrolment responder nor the identity
/// tooling has to reach into the CLI command modules for secret-file I/O.
pub fn write_private(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true).mode(0o600);
    let mut file = options.open(path).map_err(|source| Error::IoPath {
        action: "write",
        path: path.to_path_buf(),
        source,
    })?;
    file.write_all(bytes).map_err(|source| Error::IoPath {
        action: "write",
        path: path.to_path_buf(),
        source,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::*;
    use vallum_protocol::sans_io::crypto::KemPublicKey;

    #[test]
    fn hex_round_trips_and_rejects_junk() {
        assert_eq!(hex_encode(&[0x00, 0x0f, 0xff]), "000fff");
        assert_eq!(hex_decode("000fff").unwrap(), vec![0x00, 0x0f, 0xff]);
        assert!(hex_decode("abc").is_err());
        assert!(hex_decode("zz").is_err());
    }

    #[test]
    fn a_public_line_round_trips() {
        let identity = PeerIdentity::kem_only(KemPublicKey::new(vec![0xab; 1190]));
        let line = encode_public(0x0003, &identity);
        assert!(line.starts_with("vallum1:0003:abab"));
        assert!(line.ends_with(":-"));
        let (suite, decoded) = decode_public(&line).unwrap();
        assert_eq!(suite, 0x0003);
        assert_eq!(decoded, identity);
    }

    #[test]
    fn a_public_line_with_signing_round_trips() {
        let identity = PeerIdentity::with_signing(
            KemPublicKey::new(vec![0x01; 1216]),
            SignPublicKey::new(vec![0x02; 1793]),
        );
        let line = encode_public(0x0002, &identity);
        let (suite, decoded) = decode_public(&line).unwrap();
        assert_eq!(suite, 0x0002);
        assert_eq!(decoded, identity);
        assert!(decoded.signing().is_some());
    }

    #[test]
    fn a_wrapped_public_line_still_loads() {
        let identity = PeerIdentity::kem_only(KemPublicKey::new(vec![0xab; 1190]));
        let line = encode_public(0x0003, &identity);

        // The shape an editor leaves behind when it wraps a 4.7 KB line: breaks
        // in the middle of the hex, plus indentation.
        let (head, tail) = line.split_at(600);
        let wrapped = format!("  {head}\n  {tail}\n");

        let (suite, decoded) = decode_public(&wrapped).expect("a wrapped line must load");
        assert_eq!(suite, 0x0003);
        assert_eq!(decoded, identity);
    }

    #[test]
    fn a_malformed_public_line_is_refused() {
        for bad in [
            "",
            "vallum1:0003:abcd",
            "vallum0:0003:abcd:-",
            "vallum1:zzzz:abcd:-",
            "vallum1:0003:zz:-",
            "vallum1:0003::-",
            "vallum1:0003:abcd:-:extra",
        ] {
            assert!(decode_public(bad).is_err(), "accepted `{bad}`");
        }
    }

    #[test]
    fn rendering_a_secret_file_parses_back() {
        let file = new_secret(0x0003, true, [0x5a; 32]);
        let rendered = render_secret(&file);
        let parsed: SecretFile = toml::from_str(&rendered).unwrap();
        assert_eq!(parsed.version, file.version);
        assert_eq!(parsed.suite, file.suite);
        assert_eq!(parsed.seed, file.seed);
        assert!(parsed.signing);
    }
}
