// SPDX-License-Identifier: Apache-2.0

//! Phase 2: the writes.
//!
//! Every mutation leaves as a transaction rendered by
//! [`vallum::uapi::render_set`] and read by the daemon's own parser, so the
//! console sends the bytes the TUI sends. Field parsing is
//! [`vallum::form`]'s, shared with the TUI, for the same reason.
//!
//! Two kinds of write exist here, and they are not interchangeable:
//!
//! * Runtime state — add, edit, remove, listen port and fwmark — is a `set=1`
//!   transaction against the running daemon, which is exactly what the TUI's
//!   `apply` does.
//! * Identity rotation and finalise are *config* edits followed by `syncconf`,
//!   because a rotation applied only to the running daemon is undone by the
//!   next `syncconf` or restart. Losing a rotation quietly is worse than
//!   refusing it, so these write the file the daemon will start from, then ask
//!   it to adopt the change.
//!
//! Neither path makes a privileged decision for the operator: when the config
//! or the invite directory is not writable, the error names the command that
//! does the same thing.

use std::path::Path;

use serde::Deserialize;
use vallum::config::Config;
use vallum::config_edit::{ConfigFile, IdentityFields};
use vallum::enroll;
use vallum::form;
use vallum::keys;
use vallum::uapi::{self, Peer, Set};

use crate::hostfacts::write_gate;
use crate::snapshot;

/// The fields of the invite form, as typed.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct InviteFields {
    pub name: String,
    pub ttl_minutes: String,
    pub pinned: String,
}

/// The fields of the client network join form.
#[derive(Clone, Debug, Default, Deserialize, serde::Serialize)]
#[serde(default)]
pub struct JoinFields {
    pub ticket: String,
    /// A `vallum://join` deep link's desk account token — 32 or 64 lowercase hex
    /// (native account number or OIP-1 blind service hash, #50).
    /// Empty on a plain ticket join; carried to `vallum join` over the same
    /// stdin channel as the ticket (env dies at the pkexec boundary).
    pub account: String,
    /// The issuing desk's `https://` origin — stdin line 3 to `vallum-ops
    /// join`, recorded as the account's endpoint (ADR-0046).
    pub desk: String,
}

/// Fields for the zero-trust Vallum Reach pairing flow (`ADR-0061`).
#[derive(Clone, Debug, Default, Deserialize, serde::Serialize)]
#[serde(default)]
pub struct ReachFields {
    pub target: String,
    pub role: String,
    pub name: String,
    pub rendezvous: String,
}

/// Result returned when `reach_peer` pairs and installs a tunnel.
#[derive(Clone, Debug, serde::Serialize)]
pub struct ReachDone {
    pub message: String,
    pub spark: Option<String>,
    pub path: Option<String>,
    pub interface: String,
}

/// A parsed `vallum://join` deep link — what the desk's Connect button emits.
#[derive(Clone, Debug, serde::Serialize)]
pub struct JoinUriIntent {
    pub ticket: String,
    pub account: String,
    /// host:port from the ticket, for the confirm dialog's "where to" line.
    pub endpoint: String,
    /// The issuing desk's `https://` origin, when the URI carries `desk=`.
    pub desk: String,
}

/// Parse a `vallum://join?ticket=<t>&account=<token>` URI byte-strictly —
/// the same grammar `service/vallum-uri` enforces, so the GUI accepts
/// exactly what the baseline handler would (enroll.rs JoinTicket::parse).
pub fn parse_join_uri(uri: &str) -> Result<JoinUriIntent, String> {
    let rest = uri.strip_prefix("vallum://").ok_or("not a vallum:// URI")?;
    let (action, query) = rest
        .split_once('?')
        .ok_or("missing ?ticket=…&account=… query")?;
    if action != "join" {
        return Err("unknown action — only vallum://join is served".to_owned());
    }
    let mut ticket = "";
    let mut account = "";
    let mut desk = "";
    for pair in query.split('&') {
        let Some((key, value)) = pair.split_once('=') else {
            return Err("malformed query parameter".to_owned());
        };
        match key {
            "ticket" => ticket = value,
            "account" => account = value,
            "desk" => desk = value,
            _ => return Err(format!("unknown parameter `{key}`")),
        }
    }
    let ticket = url_decode(ticket);
    let account = url_decode(account);
    let desk = url_decode(desk);
    if !vallum_config::valid_account_token(&account) {
        return Err("the account number is 32 or 64 lowercase hex characters".to_owned());
    }
    // The desk's own grammar: `_desk_origin` emits `https://` + Host. The
    // charset bound is `vallum-ops`'s — the value crosses pkexec into a
    // root shell script, so it is validated here the same way.
    if !desk.is_empty()
        && (!desk.starts_with("https://")
            || !desk[8..].chars().all(|c| {
                c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '/' | '[' | ']' | '_' | '-')
            }))
    {
        return Err("the desk endpoint is not an https:// origin".to_owned());
    }
    // vallum1-join:<host>:<port>/<name>/<32-hex id>/<token>/<fp>
    // vallum2-join:<same>/<suite-bitmask> — the v2 mask is validated for shape
    // here and consumed by the join itself (ADR-0052).
    let body = ticket
        .strip_prefix("vallum1-join:")
        .or_else(|| ticket.strip_prefix("vallum2-join:"))
        .ok_or("the ticket is not a vallum1-join: or vallum2-join: ticket")?;
    let (endpoint, fields) = body
        .split_once('/')
        .ok_or("the ticket is not a vallum1-join: ticket")?;
    let (host, port) = endpoint
        .rsplit_once(':')
        .filter(|(h, _)| !h.is_empty())
        .ok_or("the ticket is not a vallum1-join: ticket")?;
    if host.is_empty() || port.parse::<u16>().is_err() {
        return Err("the ticket is not a vallum1-join: ticket".to_owned());
    }
    let fields: Vec<&str> = fields.split('/').collect();
    let (name, id, token, fp, mask) = match fields[..] {
        [name, id, token, fp] => (name, id, token, fp, None),
        [name, id, token, fp, mask] => (name, id, token, fp, Some(mask)),
        _ => return Err("the ticket is not a vallum1-join: or vallum2-join: ticket".to_owned()),
    };
    if let Some(mask) = mask {
        let mask_ok =
            mask.len() == 4 && mask.chars().all(|c| c.is_ascii_hexdigit()) && mask != "0000";
        if !mask_ok {
            return Err("the ticket's suite bitmask is not four nonzero hex characters".to_owned());
        }
    }
    let endpoint = endpoint.to_owned();
    let name_ok = !name.is_empty()
        && name.len() <= 32
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    let hex32 = |s: &str| s.len() == 32 && s.chars().all(|c| c.is_ascii_hexdigit());
    let token_ok = hex32(token)
        || (token.len() == 39
            && token
                .split('-')
                .all(|g| g.len() == 4 && g.chars().all(|c| c.is_ascii_hexdigit())));
    let fp_ok = fp.len() >= 8 && fp.len() % 2 == 0 && fp.chars().all(|c| c.is_ascii_hexdigit());
    if !(name_ok && hex32(id) && token_ok && fp_ok) {
        return Err("the ticket is not a vallum1-join: ticket".to_owned());
    }
    Ok(JoinUriIntent {
        ticket,
        account,
        endpoint,
        desk,
    })
}

/// A parsed `vallum://account` deep link — the desk's "open in client"
/// handoff (ADR-0047 Q4). No ticket: this records the account number
/// client-side so `vallum account` can manage it; enrolment is a
/// separate join.
#[derive(Clone, Debug, serde::Serialize)]
pub struct AccountUriIntent {
    pub token: String,
    /// The issuing desk's `https://` origin, when the URI carries `desk=`.
    pub desk: String,
}

/// What a `vallum://` URI asks the console to do. `kind` rides the JSON so
/// the UI picks the right confirm surface — enrolment and "record this
/// account" are different asks with different consequences.
#[derive(Clone, Debug, serde::Serialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum UriIntent {
    Join(JoinUriIntent),
    Account(AccountUriIntent),
}

/// The shared desk-origin check — the charset bound is `vallum-ops`'s
/// (the value crosses pkexec into a root shell script), and both deep-link
/// actions validate the same way `service/vallum-uri` does.
fn valid_desk_origin(desk: &str) -> bool {
    desk.starts_with("https://")
        && desk[8..].chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '/' | '[' | ']' | '_' | '-')
        })
}

/// Parse a `vallum://account?token=<32hex>[&desk=<origin>]` URI — byte-strict,
/// the same grammar `service/vallum-uri` enforces.
pub fn parse_account_uri(uri: &str) -> Result<AccountUriIntent, String> {
    let rest = uri.strip_prefix("vallum://").ok_or("not a vallum:// URI")?;
    let (action, query) = rest.split_once('?').ok_or("missing ?token=… query")?;
    if action != "account" {
        return Err("unknown action — only vallum://account is served".to_owned());
    }
    let mut token = "";
    let mut desk = "";
    for pair in query.split('&') {
        let Some((key, value)) = pair.split_once('=') else {
            return Err("malformed query parameter".to_owned());
        };
        match key {
            "token" => token = value,
            "desk" => desk = value,
            _ => return Err(format!("unknown parameter `{key}`")),
        }
    }
    let token = url_decode(token);
    let desk = url_decode(desk);
    if !vallum_config::valid_account_token(&token) {
        return Err("the account number is 32 or 64 lowercase hex characters".to_owned());
    }
    if !desk.is_empty() && !valid_desk_origin(&desk) {
        return Err("the desk endpoint is not an https:// origin".to_owned());
    }
    Ok(AccountUriIntent { token, desk })
}

/// Dispatch any `vallum://` URI to its strict parser. The action is the
/// authority segment before `?` — `vallum://join?…` or
/// `vallum://account?…`. Anything else is a visible refusal, never an
/// enrolment: a browser can fire this scheme with no intent behind it, so
/// the parse is all that is trusted.
pub fn parse_uri(uri: &str) -> Result<UriIntent, String> {
    let rest = uri.strip_prefix("vallum://").ok_or("not a vallum:// URI")?;
    match rest.split('?').next().unwrap_or_default() {
        "join" => parse_join_uri(uri).map(UriIntent::Join),
        "account" => parse_account_uri(uri).map(UriIntent::Account),
        other => Err(format!(
            "unknown action{} — vallum://join and vallum://account are served",
            if other.is_empty() {
                String::new()
            } else {
                format!(" `{other}`")
            }
        )),
    }
}

/// Where `vallum account` reads the recorded number — the same path
/// `service/vallum-uri` writes ($XDG_CONFIG_HOME/vallum/account.toml).
fn account_config_path() -> Option<std::path::PathBuf> {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(std::path::PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME").map(|home| std::path::PathBuf::from(home).join(".config"))
        })?;
    Some(base.join("vallum").join("account.toml"))
}

/// The token an existing account.toml records — the `token = "…"` line
/// inside `[account]`. Anything else (missing file, unreadable, no token)
/// is "nothing recorded" — a malformed file does not buy a conflict veto.
fn recorded_account_token(path: &std::path::Path) -> Option<String> {
    let text = std::fs::read_to_string(path).ok()?;
    let mut in_account = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_account = line == "[account]";
            continue;
        }
        if in_account {
            let Some(rest) = line.strip_prefix("token") else {
                continue;
            };
            let Some(value) = rest.trim_start().strip_prefix('=') else {
                continue;
            };
            let value = value.trim().trim_matches('"');
            if vallum_config::valid_account_token(value) {
                return Some(value.to_owned());
            }
            return None;
        }
    }
    None
}

/// The recorded account's tail for the confirm surface — `{"tail": "…abcd1234"}`
/// or empty when no account.toml exists. The tail only: the number itself
/// does not round-trip the UI more than the URI already carried it.
pub fn recorded_account() -> serde_json::Value {
    account_config_path()
        .as_deref()
        .and_then(recorded_account_token)
        .map(|token| serde_json::json!({ "tail": format!("…{}", &token[24..]) }))
        .unwrap_or_default()
}

/// The confirmed write behind `vallum://account`. The UI shows the intent
/// first — this is the second half of that confirm, so the token shape is
/// validated again here rather than trusting the dialog. A different
/// recorded number is a conflict, never a silent swap: `replace` is the
/// dialog's explicit "yes, replace it" step. `{"recorded": path}` or
/// `{"conflict": "…tail"}`.
pub fn record_account(token: &str, desk: &str, replace: bool) -> serde_json::Value {
    let Some(path) = account_config_path() else {
        return serde_json::json!({ "error": "no config directory — XDG_CONFIG_HOME or HOME unset" });
    };
    record_account_at(&path, token, desk, replace)
}

/// The path-parameterised half, so tests write under a tempdir instead of
/// sharing the process's HOME.
fn record_account_at(
    path: &std::path::Path,
    token: &str,
    desk: &str,
    replace: bool,
) -> serde_json::Value {
    if !vallum_config::valid_account_token(token) {
        return serde_json::json!({ "error": "the account number is 32 or 64 lowercase hex characters" });
    }
    if !desk.is_empty() && !valid_desk_origin(desk) {
        return serde_json::json!({ "error": "the desk endpoint is not an https:// origin" });
    }
    if let Some(existing) = recorded_account_token(path) {
        if existing != token && !replace {
            return serde_json::json!({ "conflict": format!("…{}", &existing[existing.len() - 8..]) });
        }
    }
    if let Some(dir) = path.parent() {
        if let Err(error) = std::fs::create_dir_all(dir) {
            return serde_json::json!({ "error": format!("cannot create {}: {error}", dir.display()) });
        }
    }
    // The same minimal config vallum-uri writes: [account] is what the read
    // uses; the [interface] stub satisfies the parser and is never run —
    // this handoff enrols no device.
    let mut text = String::from(
        "# Vallum account, recorded from the desk's open-in-client link.\n\
         # Account-only: no device is enrolled here; add one from the desk.\n\
         [interface]\n\
         private_key = \"account.key\"\n\
         \n\
         [account]\n",
    );
    text.push_str(&format!("token = \"{token}\"\n"));
    if !desk.is_empty() {
        text.push_str(&format!("endpoint = \"{desk}\"\n"));
    }
    use std::os::unix::fs::OpenOptionsExt;
    let result = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600) // bearer credential
        .open(path)
        .and_then(|mut file| std::io::Write::write_all(&mut file, text.as_bytes()));
    match result {
        Ok(()) => serde_json::json!({ "recorded": path.display().to_string() }),
        Err(error) => {
            serde_json::json!({ "error": format!("cannot write {}: {error}", path.display()) })
        }
    }
}

/// Percent-decode a URI query value (+ is NOT space inside this grammar —
/// tickets carry no spaces, so a literal + is passed through untouched).
fn url_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(byte) = u8::from_str_radix(&value[i + 1..i + 3], 16) {
                out.push(byte);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The fields of the server initialization wizard.
#[derive(Clone, Debug, Default, Deserialize, serde::Serialize)]
#[serde(default)]
pub struct ServerSetupFields {
    pub address: String,
    pub listen: String,
    pub public_endpoint: String,
}

/// The fields of the interface config form, as typed.
///
/// Mirrors the TUI's `FormKind::Interface`: `[interface]` (`listen`, `carrier`,
/// `mtu`, `fwmark`, `addresses`) and `[quick]` (`dns`, `table`, `policy`,
/// `content_blockers`).
#[derive(Clone, Debug, Default, serde::Deserialize, serde::Serialize)]
#[serde(default)]
pub struct InterfaceFields {
    pub listen: String,
    pub carrier: String,
    pub tcp_upgrade: String,
    pub ss_psk: String,
    pub tls_sni: String,
    pub mtu: String,
    pub fwmark: String,
    pub addresses: String,
    pub dns: String,
    pub table: String,
    pub policy: String,
    pub content_blockers: String,
    pub via: String,
}

/// The fields of the peer form, as typed.
///
/// `#[serde(default)]` throughout: an edit form sends the fields it has and
/// leaves the rest blank, which the parsers read as "not set".
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct PeerFields {
    pub public_line: String,
    pub name: String,
    pub endpoint: String,
    pub allowed_ips: String,
    pub keepalive: String,
    pub preshared_key: String,
}

/// What a write answers on success.
#[derive(Debug, serde::Serialize)]
pub struct Done {
    pub message: String,
    /// A command to run when the console could not finish the work itself.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
}

impl Done {
    fn message(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            command: None,
        }
    }
}

/// Validate a peer name before sending it to the daemon or minting an invite.
///
/// Linux network interface names (`vallum-<name>`) cap at 15 characters and
/// enrollment configs only permit `[A-Za-z0-9._-]` starting with an alphanumeric
/// character, so rejecting spaces, slashes, leading dots/hyphens, and
/// over-long names here catches bugs identically across Tauri and HTTP.
pub fn validate_peer_name(raw: &str) -> Result<&str, String> {
    let name = raw.trim();
    if name.is_empty() {
        return Err("peer name is required".to_owned());
    }
    if name.len() > 15 {
        return Err(format!(
            "peer name must be 15 characters or fewer (got {}) — Linux interface names cap at 15 chars",
            name.len()
        ));
    }
    let mut chars = name.chars();
    let valid_first = chars.next().is_some_and(|ch| ch.is_ascii_alphanumeric());
    let valid_rest = chars.all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'));
    if !valid_first || !valid_rest {
        return Err(
            "peer name may only contain letters, digits, '.', '_', or '-', and must start with a letter or digit"
                .to_owned(),
        );
    }
    Ok(name)
}

/// Extract and validate a `vallum1-join:`/`vallum2-join:` ticket from raw
/// user input (tolerating a pasted `sudo vallum join vallum2-join:...`
/// command). The join itself is the authoritative parser (enroll.rs
/// JoinTicket::parse); this pre-check only shapes the paste.
pub fn extract_join_ticket(raw: &str) -> Result<&str, String> {
    let ticket = raw
        .split_whitespace()
        .find(|token| token.starts_with("vallum1-join:") || token.starts_with("vallum2-join:"))
        .unwrap_or_else(|| raw.trim());
    if ticket.is_empty() {
        return Err("paste a `vallum1-join:`/`vallum2-join:` invite ticket".to_owned());
    }
    if !ticket.starts_with("vallum1-join:") && !ticket.starts_with("vallum2-join:") {
        return Err("ticket must start with `vallum1-join:` or `vallum2-join:`".to_owned());
    }
    if ticket
        .chars()
        .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err("ticket must not contain spaces or control characters".to_owned());
    }
    let body = ticket
        .strip_prefix("vallum1-join:")
        .or_else(|| ticket.strip_prefix("vallum2-join:"))
        .unwrap_or(ticket);
    if body.split('/').count() < 5 {
        return Err(
            "incomplete invite ticket — expected `vallum1-join:<host>:<port>/<name>/<id>/<token>/<fp>`"
                .to_owned(),
        );
    }
    Ok(ticket)
}

/// Validate `ServerSetupFields` before invoking `vallum setup --server`.
pub fn validate_server_setup_fields(fields: &ServerSetupFields) -> Result<(), String> {
    let addr = fields.address.trim();
    if addr.is_empty() {
        return Err("server tunnel CIDR is required (e.g. 10.7.0.1/20)".to_owned());
    }
    for part in addr.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if !part.contains('/') {
            return Err(format!(
                "address `{part}` must include a prefix length (e.g. 10.7.0.1/20)"
            ));
        }
        form::parse_prefixes(part).map_err(|error| format!("address: {error}"))?;
    }
    let listen = fields.listen.trim();
    if !listen.is_empty() {
        listen
            .parse::<std::net::SocketAddr>()
            .map_err(|_| "listen address must be IP:port (e.g. 0.0.0.0:51820)".to_owned())?;
    }
    let endpoint = fields.public_endpoint.trim();
    if !endpoint.is_empty() {
        let Some((host, port_str)) = endpoint.rsplit_once(':') else {
            return Err("public endpoint must be host:port (e.g. 203.0.113.5:51820)".to_owned());
        };
        if host.trim().is_empty() || port_str.parse::<u16>().is_err() {
            return Err("public endpoint must be host:port (e.g. 203.0.113.5:51820)".to_owned());
        }
    }
    Ok(())
}

/// Validate `ReachFields` before passing them to `vallum-ops reach`.
pub fn validate_reach_fields(
    fields: &ReachFields,
) -> Result<(String, String, String, String), String> {
    let target = fields.target.trim();
    if target.is_empty() {
        return Err("enter a 3-word phrase (e.g. 28-gravel-iris) or server hostname".to_owned());
    }
    if target.len() > 128
        || target.starts_with('-')
        || !target
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        return Err(
            "target must be a 3-word phrase or hostname (letters, digits, '.', '-', '_')"
                .to_owned(),
        );
    }
    let role = match fields.role.trim() {
        "" | "exit" => "exit",
        "mesh" => "mesh",
        other => return Err(format!("invalid role `{other}` — choose exit or mesh")),
    };
    let raw_name = fields.name.trim();
    let name = if raw_name.is_empty() {
        "laptop"
    } else {
        let checked = validate_peer_name(raw_name)?;
        if checked.len() > 15 || checked == "vallum-cleanup" {
            return Err("connection name must be 1–15 characters (not vallum-cleanup)".to_owned());
        }
        checked
    };
    let rendezvous = fields.rendezvous.trim();
    if !rendezvous.is_empty()
        && (rendezvous.len() > 128
            || rendezvous.starts_with('-')
            || !rendezvous
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '-' | '_')))
    {
        return Err(
            "rendezvous server must be host:port (letters, digits, '.', ':', '-', '_')".to_owned(),
        );
    }
    Ok((
        target.to_owned(),
        role.to_owned(),
        name.to_owned(),
        rendezvous.to_owned(),
    ))
}

/// Parse Confirmation Spark and traversal path from `vallum reach` output.
pub fn parse_reach_output(output: &str, name: &str) -> ReachDone {
    let mut spark = None;
    let mut path = None;
    for line in output.lines() {
        let trimmed = line.trim();
        if let Some((_, value)) = trimmed.split_once("Confirmation spark:") {
            let value = value.trim();
            if !value.is_empty() {
                spark = Some(value.to_owned());
            }
        } else if let Some((_, value)) = trimmed.split_once("Traversal resolved:") {
            let value = value.trim();
            if !value.is_empty() {
                path = Some(value.to_owned());
            }
        }
    }
    ReachDone {
        message: format!("Connected to `{name}` via Vallum Reach"),
        spark,
        path,
        interface: name.to_owned(),
    }
}

/// Add a peer to the running device.
///
/// # Errors
///
/// A form error naming the field, a suite mismatch, or the daemon's refusal.
pub fn add(path: &Path, fields: &PeerFields) -> Result<Done, String> {
    // Both transports pass here; the gate lives with the write, not the route.
    write_gate(path)?;
    let device = snapshot::fetch(path)?;
    let peer = build(fields, device.suite_id(), false)?;
    submit(
        path,
        &Set {
            peers: vec![peer],
            ..Set::default()
        },
    )?;
    Ok(Done::message(format!("added {}", label(fields))))
}

/// Update a peer that already exists.
///
/// # Errors
///
/// As [`add`], plus the daemon's `ENOENT` when the peer has gone.
pub fn edit(path: &Path, fields: &PeerFields) -> Result<Done, String> {
    // Both transports pass here; the gate lives with the write, not the route.
    write_gate(path)?;
    let device = snapshot::fetch(path)?;
    let peer = build(fields, device.suite_id(), true)?;
    submit(
        path,
        &Set {
            peers: vec![peer],
            ..Set::default()
        },
    )?;
    Ok(Done::message(format!("updated {}", label(fields))))
}

/// Remove a peer, addressed by its public line.
///
/// Nothing else identifies a peer in the runtime table, and using the key rather
/// than a row number means a snapshot that moved under the pointer cannot delete
/// the wrong peer.
///
/// # Errors
///
/// If the public line cannot be decoded or the daemon refuses.
pub fn remove(path: &Path, public_line: &str) -> Result<Done, String> {
    // Both transports pass here; the gate lives with the write, not the route.
    write_gate(path)?;
    let (_, identity) = keys::decode_public(public_line).map_err(|error| error.to_string())?;
    let peer = Peer {
        public_key: Some(identity.kem().as_bytes().to_vec()),
        remove: true,
        ..Peer::default()
    };
    submit(
        path,
        &Set {
            peers: vec![peer],
            ..Set::default()
        },
    )?;
    Ok(Done::message("peer removed"))
}

/// Set the runtime listen port and fwmark.
///
/// Empty fields are left alone rather than defaulted: a form saved with the
/// fwmark box clear must not reset the mark to zero.
///
/// # Errors
///
/// A parse error or the daemon's refusal.
pub fn apply_device(path: &Path, listen_port: &str, fwmark: &str) -> Result<Done, String> {
    // Both transports pass here; the gate lives with the write, not the route.
    write_gate(path)?;
    let listen_port = match listen_port.trim() {
        "" => None,
        text => Some(
            text.parse::<u16>()
                .map_err(|_| "listen port is not a number".to_owned())?,
        ),
    };
    let fwmark = match fwmark.trim() {
        "" => None,
        text if text.eq_ignore_ascii_case("off") => Some(0),
        text => {
            let parsed =
                if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
                    u32::from_str_radix(hex, 16)
                } else {
                    text.parse::<u32>()
                };
            Some(
                parsed.map_err(|_| {
                    "fwmark must be 'off', decimal, or hex (e.g. 0xca6c)".to_owned()
                })?,
            )
        }
    };
    if listen_port.is_none() && fwmark.is_none() {
        return Err("nothing to apply".to_owned());
    }
    submit(
        path,
        &Set {
            listen_port,
            fwmark,
            ..Set::default()
        },
    )?;
    Ok(Done::message("runtime device updated"))
}

/// Rotate a peer's identity: the new key takes over, the old one stays accepted.
///
/// # Errors
///
/// A suite mismatch, an unreadable or unwritable config (with the command that
/// does the same thing), or a validation failure.
pub fn rotate(
    config: &Path,
    name: &str,
    new_line: &str,
    device_suite: Option<u16>,
) -> Result<Done, String> {
    let (suite, identity) = keys::decode_public(new_line).map_err(|error| error.to_string())?;
    if let Some(device) = device_suite {
        if suite != device {
            return Err(format!(
                "suite 0x{suite:04x} does not match device 0x{device:04x}"
            ));
        }
    }
    let canonical = keys::encode_public(suite, &identity);
    let mut file = ConfigFile::load(config).map_err(|error| privileged(config, "rotate", error))?;
    file.rotate_peer(
        name,
        &IdentityFields {
            public_key: Some(canonical),
            identity: None,
            identity_file: None,
        },
    )
    .map_err(|error| error.to_string())?;
    file.validate().map_err(|error| error.to_string())?;
    file.save()
        .map_err(|error| privileged(config, "rotate", error))?;
    let outcome = vallum::commands::control::syncconf_running(config).map_err(|error| {
        format!("`{name}` saved, but applying it to the daemon failed: {error}")
    })?;
    Ok(Done::message(format!(
        "rotated `{name}` — the old key is accepted until you finalise; applied: {}",
        outcome.describe()
    )))
}

/// Retire a rotated peer's previous identity.
///
/// # Errors
///
/// An unreadable or unwritable config (with the command that does the same
/// thing), or a validation failure.
pub fn finalize(config: &Path, name: &str) -> Result<Done, String> {
    let mut file =
        ConfigFile::load(config).map_err(|error| privileged(config, "finalize", error))?;
    file.finalize_peer(name)
        .map_err(|error| error.to_string())?;
    file.validate().map_err(|error| error.to_string())?;
    file.save()
        .map_err(|error| privileged(config, "finalize", error))?;
    let outcome = vallum::commands::control::syncconf_running(config).map_err(|error| {
        format!("`{name}` saved, but applying it to the daemon failed: {error}")
    })?;
    Ok(Done::message(format!(
        "finalised `{name}` — previous key retired; applied: {}",
        outcome.describe()
    )))
}

/// Mint a one-time invite and hand back the command the new peer runs.
///
/// # Errors
///
/// A bad name or TTL, a pinned line that does not decode, or a runtime
/// directory the console cannot write (with the command that does the same
/// thing).
pub fn invite(
    interface: &str,
    config: Option<&Path>,
    listen: Option<&str>,
    public_line: &str,
    fields: &InviteFields,
) -> Result<Done, String> {
    let name = validate_peer_name(&fields.name)?;
    // A blank TTL is the common case — the operator wants "an invite, now".
    // The field says blank means the default, so blank must mean the default.
    const DEFAULT_TTL_MINUTES: u64 = 60;
    let minutes: u64 = if fields.ttl_minutes.trim().is_empty() {
        DEFAULT_TTL_MINUTES
    } else {
        fields
            .ttl_minutes
            .trim()
            .parse()
            .map_err(|_| "TTL must be a whole number of minutes".to_owned())?
    };
    if !(1..=10_080).contains(&minutes) {
        return Err("TTL must be between 1 and 10080 minutes (7 days)".to_owned());
    }
    let pinned = match fields.pinned.trim() {
        "" => None,
        text => {
            keys::decode_public(text).map_err(|error| format!("pinned public line: {error}"))?;
            Some(text.to_owned())
        }
    };
    let (token, id, path) = enroll::issue_invite(
        interface,
        name,
        minutes * 60,
        pinned,
        false,
        None,
        Vec::new(),
    )
    .map_err(invite_privileged)?;
    let loaded = config.and_then(|path| Config::load(path).ok());
    let target = enroll::join_target(loaded.as_ref(), listen);
    // A ticket that says `<server>` cannot be redeemed. Refusing here costs one
    // click; handing it over costs a support conversation on the other device.
    if target.starts_with("<server>") {
        return Err(
            "this config has no `[interface] public_endpoint`, so the ticket would \
             say `<server>`. Set it to the address peers dial (host:port) and mint again."
                .to_owned(),
        );
    }
    let ticket = enroll::JoinTicket {
        server: target,
        name: name.to_owned(),
        invite_id: id,
        token,
        fingerprint: keys::fingerprint(public_line),
        suites_hint: Some(enroll::server_ceremony_bitmask()),
    }
    .encode();
    Ok(Done {
        message: format!("invite minted for `{name}` — {}", path.display()),
        command: Some(format!("sudo vallum join {ticket}")),
    })
}

/// The config file that owns a control socket, if this process can read it.
///
/// Discovery mirrors the TUI: every `*.toml` in the config directory, resolved
/// the way the daemon resolves a relative `control` path. A file this process
/// cannot read is simply not a candidate — the caller then offers the command
/// instead of pretending the config is absent by choice.
#[must_use]
pub fn config_for(socket: &Path, config_dir: &Path) -> Option<std::path::PathBuf> {
    let entries = std::fs::read_dir(config_dir).ok()?;
    let wanted = socket.file_stem().and_then(|stem| stem.to_str());
    let mut by_name: Option<std::path::PathBuf> = None;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|extension| extension.to_str()) != Some("toml") {
            continue;
        }
        let Ok(config) = Config::load(&path) else {
            continue;
        };
        // Exact match first: the config names the socket this console is using.
        if let Some(declared) = config.interface.control.as_ref() {
            if vallum::config::resolve_key_path(&path, declared) == socket {
                return Some(path);
            }
        }
        // Then by interface name: a lab or a container sees the socket through a
        // different path than the config declares, and refusing to find the
        // config over that difference helps nobody.
        if by_name.is_none() && config.interface.name.as_deref() == wanted {
            by_name = Some(path);
        }
    }
    by_name
}

fn build(fields: &PeerFields, suite: u16, update_only: bool) -> Result<Peer, String> {
    let (peer_suite, identity) =
        keys::decode_public(&fields.public_line).map_err(|error| error.to_string())?;
    if peer_suite != suite {
        return Err(format!(
            "peer suite 0x{peer_suite:04x} does not match device 0x{suite:04x}"
        ));
    }
    let allowed_ips = form::parse_prefixes(&fields.allowed_ips)
        .map_err(|error| format!("allowed IPs: {error}"))?;
    if allowed_ips.is_empty() {
        return Err("allowed IPs is empty".to_owned());
    }
    let endpoint = form::parse_endpoint(&fields.endpoint)?;
    let keepalive = form::parse_keepalive(&fields.keepalive)?;
    let preshared_key = form::parse_psk(&fields.preshared_key)?;
    let name = if fields.name.trim().is_empty() {
        None
    } else {
        Some(validate_peer_name(&fields.name)?.to_owned())
    };
    Ok(Peer {
        public_key: Some(identity.kem().as_bytes().to_vec()),
        name,
        preshared_key: preshared_key.map(Some),
        endpoint: endpoint.map(Some),
        keepalive,
        allowed_ips,
        remove: false,
        update_only,
        replace_allowed_ips: true,
        previous_public_key: None,
    })
}

fn submit(path: &Path, set: &Set) -> Result<(), String> {
    let body = uapi::render_set(set);
    let reply = vallum::control::request(path, &body).map_err(|error| error.to_string())?;
    let errno = reply
        .lines()
        .find_map(|line| line.strip_prefix("errno="))
        .and_then(|value| value.trim().parse::<i32>().ok())
        .ok_or_else(|| format!("the daemon's reply carried no errno: {}", reply.trim()))?;
    if errno == 0 {
        Ok(())
    } else {
        Err(describe(errno))
    }
}

/// Say what the daemon refused, rather than a bare number.
fn describe(errno: i32) -> String {
    let reason = match errno {
        1 => "the daemon refused: not permitted",
        2 => "no such peer",
        7 => "the request is larger than the control socket accepts",
        17 => "a peer with that public key already exists",
        22 => "the daemon rejected a value — a duplicate public key, or an allowed IP that overlaps the interface",
        95 => "the running daemon does not support that",
        _ => "the daemon returned an error",
    };
    format!("{reason} (errno {errno})")
}

fn label(fields: &PeerFields) -> String {
    let name = fields.name.trim();
    if name.is_empty() {
        format!("`{}`", keys::fingerprint(&fields.public_line))
    } else {
        format!("`{name}`")
    }
}

/// The config could not be read or written: say which file, and how to finish
/// the same change as root. Naming the verb but not inventing its flags: the
/// man page owns those, and a wrong command in an error message is worse than a
/// short one.
fn privileged(config: &Path, verb: &str, error: impl std::fmt::Display) -> String {
    format!(
        "{error}\n\nThe config is {}, which this console could not change. Run the console as root, or run `sudo vallum peer {verb} --help` for the same change from a terminal.",
        config.display()
    )
}

/// What an export answers: the bundle as JSON text plus the file name the
/// front-end saves it under. The key is minted in memory and never written to
/// disk — the downloaded bundle file is its only copy, and the dialog says so.
#[derive(Debug, serde::Serialize)]
pub struct BundleOut {
    pub filename: String,
    pub json: String,
    pub message: String,
}

/// A minted key: text plus a suggested file name. In-memory only — the TUI
/// writes its key next to the config directory, the GUI hands the text to the
/// browser as a download. Same `new_secret` both sides, so the files match.
#[derive(Debug, serde::Serialize)]
pub struct KeyOut {
    pub filename: String,
    pub text: String,
    pub message: String,
}

/// Mint a fresh identity in the device's suite. Read-only against the daemon
/// plus local randomness: no write gate, no privilege question. With no daemon
/// to ask (a fresh client before first join), the key is minted in the shipping
/// suite `0x0003` — the only suite `vallum join` negotiates today.
///
/// # Errors
///
/// If the daemon cannot be read for its suite.
pub fn generate_key(path: Option<&Path>) -> Result<KeyOut, String> {
    let (suite_id, suite, interface) = match path {
        Some(path) => {
            let snap = snapshot::fetch(path)?;
            (snap.suite_id(), snap.suite.clone(), snap.interface.clone())
        }
        None => (
            0x0003,
            "x25519+sntrup761+ml-kem-768".to_owned(),
            "vallum0".to_owned(),
        ),
    };
    let secret = vallum::keys::new_secret(suite_id, false, vallum::entropy::seed());
    Ok(KeyOut {
        filename: format!("{interface}-client.key"),
        text: vallum::keys::render_secret(&secret),
        message: format!(
            "fresh {suite} key minted — it exists only in this download until it is added to a peer"
        ),
    })
}

/// Read the on-disk config behind a socket for the editor. Reading another
/// user's file fails honestly; the dialog then says so instead of showing a
/// blank form that would clobber on save.
///
/// # Errors
///
/// No readable config names this socket, or it cannot be read.
pub fn read_config(config: &Path) -> Result<String, String> {
    std::fs::read_to_string(config).map_err(|error| {
        if error.kind() == std::io::ErrorKind::PermissionDenied {
            format!(
                "permission denied reading {} (mode 0600 root) — edit from a root shell or run: sudo vallum tui",
                config.display()
            )
        } else {
            format!("read {}: {error}", config.display())
        }
    })
}

/// Write edited config text back, validated before it lands. The current file
/// is backed up first; text that does not parse restores the backup instead
/// of stranding the daemon on an invalid config — the one deliberate
/// difference from the TUI's `$EDITOR` flow, where the editor is still open
/// to fix the mistake and the backup path is reported.
///
/// # Errors
///
/// Unparseable text (backup restored), or an unwritable file with the
/// command that finishes the same edit as root.
pub fn write_config(config: &Path, text: &str) -> Result<Done, String> {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs());
    let backup = config.with_extension(format!("toml.bak.{stamp}"));
    std::fs::copy(config, &backup).map_err(|error| privileged(config, "edit", error))?;
    std::fs::write(config, text).map_err(|error| privileged(config, "edit", error))?;
    if let Err(error) = vallum_config::Config::load(config) {
        let _ = std::fs::copy(&backup, config);
        return Err(format!(
            "not saved: the edited config does not parse ({error}); previous file restored"
        ));
    }
    Ok(Done::message(format!(
        "config saved; backup {}",
        backup.display()
    )))
}

/// Mint a client bundle for the peer with this fingerprint: its allowed
/// address becomes the client's address, the server's public line becomes the
/// client's `server` peer, and a fresh key is minted in memory.
///
/// Read-only against the daemon plus local randomness: no write gate, no
/// privilege question. The endpoint is the address the client dials, so a
/// bundle that says `<server>` is refused the way a ticket is.
///
/// # Errors
///
/// No such peer, no allowed address on it, or a bad endpoint.
pub fn export_bundle(path: &Path, fingerprint: &str, endpoint: &str) -> Result<BundleOut, String> {
    let snap = snapshot::fetch(path)?;
    let peer = snap
        .peers
        .iter()
        .find(|peer| peer.fingerprint == fingerprint)
        .ok_or_else(|| {
            "select a peer first — the export carries that peer's allowed address".to_owned()
        })?;
    let address = peer.allowed_ips.first().ok_or_else(|| {
        format!(
            "`{}` has no allowed address to use as the client address",
            peer.name
        )
    })?;
    let secret = vallum::keys::new_secret(snap.suite_id(), false, vallum::entropy::seed());
    let key_name = format!("{}-client.key", snap.interface);
    let bundle = vallum::bundle::build(
        &snap.public_line,
        &snap.interface,
        address,
        &vallum::keys::render_secret(&secret),
        &key_name,
        endpoint,
    )?;
    let json = serde_json::to_string_pretty(&bundle).map_err(|error| error.to_string())?;
    Ok(BundleOut {
        filename: format!("{}.vallum-bundle", bundle.name),
        json,
        message: format!(
            "bundle minted for `{}` — the key exists only in this file; whoever holds it joins as this peer",
            peer.name
        ),
    })
}

/// One frame of an animated QR: its position in the set, the set's integrity
/// prefix, and the module grid the front-end draws — dark flags in row-major
/// order, no quiet zone (the canvas adds the plate, the way the TUI's
/// two-module plate does). The text is whatever the caller already has: an
/// exported bundle's JSON, or an invite's `vallum join` command. This never
/// mints, so the code carries exactly what the other view showed.
#[derive(Debug, serde::Serialize)]
pub struct QrFrame {
    pub index: usize,
    pub total: usize,
    pub hash: String,
    pub size: u32,
    pub modules: Vec<u8>,
}

/// Render frame `index` of the `VALLUM1` animation for `text`.
/// Read-only against the daemon plus the encoder: no gate, no privilege
/// question — but a bundle frame carries the private key and an invite frame
/// carries the one-time token, so the dialog clears it on close and never
/// logs it.
///
/// # Errors
///
/// Text that will not fit the bounded frame set, or an index past the last
/// frame.
pub fn qr_frame(text: &str, index: usize) -> Result<QrFrame, String> {
    let frames = vallum::qr_frames::encode(text)?;
    let total = frames.frames.len();
    let frame = frames.frames.get(index).ok_or_else(|| {
        format!("frame {index} is past the last of {total} — restart the animation")
    })?;
    let grid = vallum::qr_frames::grid(frame)?;
    Ok(QrFrame {
        index,
        total,
        hash: frames.hash,
        size: grid.size,
        modules: grid.modules,
    })
}

/// Import a `.vallum-bundle` file into a directory.
///
/// The directory default is the caller's decision (the selected interface's
/// config directory, else the daemon's). When the write fails the error names
/// the CLI that does the same thing, the way config writes do.
///
/// # Errors
///
/// An unreadable or invalid bundle, or a directory this console cannot write.
pub fn import_bundle(bundle_path: &str, out_dir: &str) -> Result<Done, String> {
    let bundle =
        vallum::bundle::read(Path::new(bundle_path.trim())).map_err(|error| error.to_string())?;
    // The operator explicitly invoked bundle import from the GUI (the one flow
    // where a `.vallum-bundle` carries a shipped client key); keep hooks refused.
    match vallum::bundle::import_with_policy(&bundle, Path::new(out_dir), false, false, false, true)
    {
        Ok(imported) => Ok(Done::message(format!(
            "imported `{}`: config {} (key {}) — note: this key travelled in the bundle",
            bundle.name,
            imported.config.display(),
            imported.key.display()
        ))),
        Err(error) => Err(format!(
            "{error}\n\nThis console could not write there. Run `sudo vallum import-bundle --allow-shipped-key \"{bundle_path}\"` from a terminal for the same import."
        )),
    }
}

fn invite_privileged(error: impl std::fmt::Display) -> String {
    format!(
        "{error}\n\nThe invite file lives in the daemon's runtime directory, which this console cannot write. Run the console as root, or run `sudo vallum peer invite --help` for the same change from a terminal."
    )
}

/// Read `[interface]` and `[quick]` fields from an interface config file for
/// the structured interface form (matching TUI `Action::InterfaceForm`).
///
/// # Errors
///
/// If the config cannot be read or does not parse as TOML.
pub fn read_interface_fields(config: &Path) -> Result<InterfaceFields, String> {
    let text = read_config(config)?;
    let doc: toml_edit::DocumentMut = text
        .parse()
        .map_err(|error| format!("parse {}: {error}", config.display()))?;
    let table_string = |table_name: &str, key: &str| {
        doc.get(table_name)
            .and_then(|item| item.get(key))
            .and_then(|item| item.as_str())
            .unwrap_or("")
            .to_owned()
    };
    let integer = |key: &str| {
        doc.get("interface")
            .and_then(|item| item.get(key))
            .and_then(|item| item.as_integer())
            .map_or_else(String::new, |value| value.to_string())
    };
    let list = |table_name: &str, key: &str| {
        doc.get(table_name)
            .and_then(|item| item.get(key))
            .and_then(|item| item.as_array())
            .map(|array| {
                array
                    .iter()
                    .filter_map(|value| value.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .unwrap_or_default()
    };
    Ok(InterfaceFields {
        listen: table_string("interface", "listen"),
        carrier: table_string("interface", "carrier"),
        tcp_upgrade: table_string("interface", "tcp_upgrade"),
        ss_psk: table_string("interface", "ss_psk"),
        tls_sni: table_string("interface", "tls_sni"),
        mtu: integer("mtu"),
        fwmark: integer("fwmark"),
        addresses: list("interface", "addresses"),
        dns: list("quick", "dns"),
        table: table_string("quick", "table"),
        policy: table_string("quick", "policy"),
        content_blockers: list("quick", "content_blockers"),
        via: table_string("quick", "via"),
    })
}

fn validate_interface_fields(fields: &InterfaceFields) -> Result<(), String> {
    let listen = fields.listen.trim();
    if !listen.is_empty() {
        listen.parse::<std::net::SocketAddr>().map_err(|_| {
            "listen must be an IP:port (e.g. 0.0.0.0:51820 or [::]:51820)".to_owned()
        })?;
    }
    let mtu = fields.mtu.trim();
    if !mtu.is_empty() {
        let parsed: u16 = mtu
            .parse()
            .map_err(|_| "mtu must be 576–65535 (or 0 for auto)".to_owned())?;
        if parsed != 0 && parsed < 576 {
            return Err("mtu must be 576–65535 (or 0 for auto)".to_owned());
        }
    }
    let fwmark = fields.fwmark.trim();
    if !fwmark.is_empty() {
        let valid = if let Some(hex) = fwmark
            .strip_prefix("0x")
            .or_else(|| fwmark.strip_prefix("0X"))
        {
            u32::from_str_radix(hex, 16).is_ok()
        } else {
            fwmark.parse::<u32>().is_ok()
        };
        if !valid {
            return Err("fwmark must be a decimal integer or 0x hex".to_owned());
        }
    }
    let addresses = fields.addresses.trim();
    if !addresses.is_empty() {
        for raw in addresses
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if !raw.contains('/') {
                return Err(format!(
                    "address `{raw}` must use CIDR notation (e.g. 10.7.0.1/24)"
                ));
            }
            form::parse_prefixes(raw).map_err(|error| format!("addresses: {error}"))?;
        }
    }
    let dns = fields.dns.trim();
    if !dns.is_empty() {
        for raw in dns.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            raw.parse::<std::net::IpAddr>()
                .map_err(|_| format!("DNS entry `{raw}` is not a valid IP address"))?;
        }
    }
    let table = fields.table.trim();
    if !table.is_empty() && !matches!(table, "auto" | "off") && table.parse::<u32>().is_err() {
        return Err("table must be `auto`, `off`, or a routing table number".to_owned());
    }
    let carrier = fields.carrier.trim();
    if !carrier.is_empty()
        && !matches!(
            carrier,
            "udp" | "lwo" | "auto" | "tcp" | "ss" | "tls" | "quic"
        )
    {
        return Err(
            "carrier must be `udp`, `lwo`, `auto`, `tcp`, `ss`, `tls`, or `quic`".to_owned(),
        );
    }
    let tcp_upgrade = fields.tcp_upgrade.trim();
    if !tcp_upgrade.is_empty() {
        vallum_config::validate_tcp_upgrade_host(tcp_upgrade)?;
    }
    let tls_sni = fields.tls_sni.trim();
    if !tls_sni.is_empty() {
        vallum_config::validate_tls_sni(tls_sni)?;
    }
    let policy = fields.policy.trim();
    if !policy.is_empty() && !matches!(policy, "off" | "auto" | "on" | "lockdown") {
        return Err("policy must be `auto`, `on`, `lockdown`, or `off`".to_owned());
    }
    let content_blockers = fields.content_blockers.trim();
    if !content_blockers.is_empty() {
        for raw in content_blockers
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if vallum_config::content_blocker_bit(raw).is_none() {
                return Err(format!(
                    "content blocker `{raw}` must be ads, trackers, malware, adult, gambling, or social"
                ));
            }
        }
    }
    Ok(())
}

/// Apply structured `[interface]` and `[quick]` settings to the config file
/// with backup + parser validation (matching TUI `apply_interface_form`).
///
/// # Errors
///
/// Validation error, unreadable/unwritable config, or invalid resulting TOML.
pub fn apply_interface(config: &Path, fields: &InterfaceFields) -> Result<Done, String> {
    validate_interface_fields(fields)?;
    let text = read_config(config)?;
    let mut doc: toml_edit::DocumentMut = text
        .parse()
        .map_err(|error| format!("parse {}: {error}", config.display()))?;
    if doc.get("interface").is_none() {
        doc["interface"] = toml_edit::Item::Table(toml_edit::Table::new());
    }
    let interface = doc["interface"]
        .as_table_mut()
        .ok_or_else(|| "config `[interface]` is not a TOML table".to_owned())?;

    let set_string = |table: &mut toml_edit::Table, key: &str, value: &str| {
        let trimmed = value.trim();
        if trimmed.is_empty() {
            table.remove(key);
        } else {
            table[key] = toml_edit::value(trimmed);
        }
    };
    set_string(interface, "listen", &fields.listen);
    set_string(interface, "carrier", &fields.carrier);
    set_string(interface, "tcp_upgrade", &fields.tcp_upgrade);
    set_string(interface, "ss_psk", &fields.ss_psk);
    set_string(interface, "tls_sni", &fields.tls_sni);

    let mtu = fields.mtu.trim();
    if mtu.is_empty() {
        interface.remove("mtu");
    } else {
        let parsed: i64 = mtu.parse().map_err(|_| "mtu is not a number".to_owned())?;
        interface["mtu"] = toml_edit::value(parsed);
    }

    let fwmark = fields.fwmark.trim();
    if fwmark.is_empty() {
        interface.remove("fwmark");
    } else {
        let parsed = if let Some(hex) = fwmark
            .strip_prefix("0x")
            .or_else(|| fwmark.strip_prefix("0X"))
        {
            u32::from_str_radix(hex, 16).map_err(|_| "fwmark is not valid hex".to_owned())?
        } else {
            fwmark
                .parse::<u32>()
                .map_err(|_| "fwmark is not a number".to_owned())?
        };
        interface["fwmark"] = toml_edit::value(i64::from(parsed));
    }

    for (table_name, key, raw) in [
        ("interface", "addresses", fields.addresses.as_str()),
        ("quick", "dns", fields.dns.as_str()),
        (
            "quick",
            "content_blockers",
            fields.content_blockers.as_str(),
        ),
    ] {
        let entries: Vec<&str> = raw
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if doc.get(table_name).is_none() {
            if entries.is_empty() {
                continue;
            }
            doc[table_name] = toml_edit::Item::Table(toml_edit::Table::new());
        }
        let table = doc[table_name]
            .as_table_mut()
            .ok_or_else(|| format!("config `[{table_name}]` is not a TOML table"))?;
        if entries.is_empty() {
            table.remove(key);
        } else {
            let mut array = toml_edit::Array::new();
            for entry in entries {
                array.push(entry);
            }
            table[key] = toml_edit::Item::Value(toml_edit::Value::Array(array));
        }
    }

    if !fields.table.trim().is_empty()
        || !fields.policy.trim().is_empty()
        || !fields.via.trim().is_empty()
        || doc.get("quick").is_some()
    {
        if doc.get("quick").is_none() {
            doc["quick"] = toml_edit::Item::Table(toml_edit::Table::new());
        }
        if let Some(table) = doc["quick"].as_table_mut() {
            set_string(table, "table", &fields.table);
            set_string(table, "policy", &fields.policy);
            set_string(table, "via", &fields.via);
        }
    }

    let done = write_config(config, &doc.to_string())?;
    Ok(Done::message(format!(
        "interface config updated — {}",
        done.message
    )))
}

/// Snapshot the running daemon's peer table and persist it back to the
/// interface's TOML config file (matching TUI `Action::SaveRuntime`).
///
/// # Errors
///
/// If the daemon socket cannot be read, or the config cannot be read/validated/written.
pub fn save_runtime(path: &Path, config: &Path) -> Result<Done, String> {
    let snap = snapshot::fetch(path)?;
    let text = read_config(config)?;
    let mut doc: toml_edit::DocumentMut = text
        .parse()
        .map_err(|error| format!("parse {}: {error}", config.display()))?;

    let mut peers_array = toml_edit::ArrayOfTables::new();
    for peer in &snap.peers {
        let mut table = toml_edit::Table::new();
        if !peer.name.is_empty() {
            table.insert(
                "name",
                toml_edit::Item::Value(toml_edit::Value::from(peer.name.as_str())),
            );
        }
        if !peer.public_line.is_empty() {
            table.insert(
                "public_key",
                toml_edit::Item::Value(toml_edit::Value::from(peer.public_line.as_str())),
            );
        }
        if !peer.endpoint.is_empty() && peer.endpoint != "(none)" {
            table.insert(
                "endpoint",
                toml_edit::Item::Value(toml_edit::Value::from(peer.endpoint.as_str())),
            );
        }
        if !peer.allowed_ips.is_empty() {
            let mut allowed_array = toml_edit::Array::new();
            for ip in &peer.allowed_ips {
                allowed_array.push(ip.as_str());
            }
            table.insert(
                "allowed_ips",
                toml_edit::Item::Value(toml_edit::Value::Array(allowed_array)),
            );
        }
        if let Some(keepalive) = peer.keepalive {
            if keepalive > 0 {
                table.insert(
                    "persistent_keepalive",
                    toml_edit::Item::Value(toml_edit::Value::from(i64::from(keepalive))),
                );
            }
        }
        peers_array.push(table);
    }
    doc["peer"] = toml_edit::Item::ArrayOfTables(peers_array);

    let done = write_config(config, &doc.to_string())?;
    Ok(Done::message(format!(
        "saved runtime configuration to {} ({} peers) — {}",
        config.display(),
        snap.peers.len(),
        done.message
    )))
}

/// Result of an active path MTU + live UAPI fragmentation sweep from the GUI.
#[derive(Debug, serde::Serialize)]
pub struct MtuTuneOut {
    pub host: String,
    pub ceiling_outer_mtu: u16,
    pub recommended_inner_mtu: u16,
    pub recommended_outer_mtu: u16,
    pub ipv4_tcp_mss: u16,
    pub ipv6_tcp_mss: u16,
    pub profile: String,
    pub rationale: String,
}

/// Run a live path MTU + fragmentation telemetry sweep against the first
/// configured peer endpoint on `socket`.
///
/// # Errors
///
/// If the socket cannot be read, no peer has an endpoint, or ICMP probes fail.
pub fn tune_mtu(socket: &Path) -> Result<MtuTuneOut, String> {
    let snap = snapshot::fetch(socket)?;
    let endpoint = snap
        .peers
        .iter()
        .map(|peer| peer.endpoint.trim())
        .find(|ep| !ep.is_empty() && *ep != "(none)")
        .ok_or_else(|| "no peer endpoint configured to probe".to_owned())?;
    let c = &snap.counters;
    let rec = vallum::net::tune_path_mtu_host_with_counters(
        endpoint,
        c.fragments_dropped,
        c.reassembled,
        c.packets_delivered,
    )
    .ok_or_else(|| {
        format!("path MTU probe to {endpoint} inconclusive (ICMP blocked or unreachable)")
    })?;
    Ok(MtuTuneOut {
        host: endpoint.to_owned(),
        ceiling_outer_mtu: rec.ceiling_outer_mtu,
        recommended_inner_mtu: rec.recommended_inner_mtu,
        recommended_outer_mtu: rec.recommended_outer_mtu,
        ipv4_tcp_mss: rec.ipv4_tcp_mss,
        ipv6_tcp_mss: rec.ipv6_tcp_mss,
        profile: rec.profile.as_str().to_owned(),
        rationale: rec.rationale,
    })
}

// ---------------------------------------------------------------------------
// Guidance: the machine says what it needs next
// ---------------------------------------------------------------------------

/// The machine's next steps per `vallum::guidance`, as this surface sees them.
///
/// `socket` is optional: on a bare machine there is no daemon to ask, and the
/// unenrolled suggestions are exactly what the console should show. Facts that
/// need systemd are read unprivileged; the one privileged probe (`sync
/// --check`) is cached for five minutes so a polling console does not meter
/// sudo calls.
pub fn suggestions(socket: Option<&Path>) -> serde_json::Value {
    use vallum::guidance::{self, Facts, PeerFact};

    let snap = socket.and_then(|path| snapshot::fetch(path).ok());
    let stem = snap.as_ref().map(|s| s.interface.clone());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());

    let peers: Vec<PeerFact> = snap
        .as_ref()
        .map(|s| {
            s.peers
                .iter()
                .map(|p| {
                    PeerFact::from_observation(
                        &p.name,
                        &p.fingerprint,
                        &p.endpoint,
                        (p.last_handshake_sec > 0)
                            .then(|| now.saturating_sub(p.last_handshake_sec)),
                        p.rotating,
                    )
                })
                .collect()
        })
        .unwrap_or_default();

    let facts = Facts {
        config_present: crate::hostfacts::any_config_present().unwrap_or_else(|| snap.is_some()),
        role: vallum::host::paths::config_path(stem.as_deref())
            .and_then(|p| guidance::role_from_config(&p))
            .unwrap_or_else(|| guidance::infer_role(&peers)),
        unit_active: vallum::host::probes::any_unit_active("vallum@*"),
        unit_enabled: stem.as_deref().and_then(vallum::host::probes::unit_enabled),
        daemon_reachable: Some(snap.is_some()),
        interface_present: Some(snap.is_some()),
        peers,
        enrolment_open: vallum::host::probes::any_unit_active("vallum-enroll@*"),
        trial_armed: vallum::host::probes::any_unit_active("vallum-guard@*"),
        unit_restarts: stem
            .as_deref()
            .and_then(vallum::host::probes::unit_restarts),
        sync_stale: sync_stale_cached(),
        ssh_hosts: vallum::host::probes::ssh_host_count(),
    };

    serde_json::json!({ "suggestions": guidance::suggest(&facts) })
}

/// `vallum-ops sync --check`, cached: the verdict changes only when the tree or
/// the install does, so polling it is a sudo call for nothing. A failed check
/// answers `None` — a host without a trusted tree simply has no sync story.
fn sync_stale_cached() -> Option<bool> {
    if let Ok(mut cache) = SYNC_CHECK_CACHE.lock() {
        if let Some((at, stale)) = *cache {
            if at.elapsed() < std::time::Duration::from_secs(300) {
                return Some(stale);
            }
        }
        let result = crate::run_ops_with_stdin(&["sync", "--check"], None)
            .ok()
            .map(|text| text.contains("stale files found"));
        if let Some(stale) = result {
            *cache = Some((std::time::Instant::now(), stale));
        }
        result
    } else {
        crate::run_ops_with_stdin(&["sync", "--check"], None)
            .ok()
            .map(|text| text.contains("stale files found"))
    }
}

/// The five-minute `sync --check` verdict, shared with `sync_host`.
static SYNC_CHECK_CACHE: std::sync::Mutex<Option<(std::time::Instant, bool)>> =
    std::sync::Mutex::new(None);

/// `vallum-ops sync`: make the host match the build under test.
pub fn sync_host() -> Result<Done, String> {
    let text = crate::run_ops_with_stdin(&["sync"], None)?;
    // A successful sync IS a check: the host now matches the tree.
    if let Ok(mut cache) = SYNC_CHECK_CACHE.lock() {
        *cache = Some((std::time::Instant::now(), false));
    }
    Ok(Done::message(vallum::host::probes::sync_verdict(&text)))
}

/// `vallum-ops sync --check` on demand — the "check for updates" button, not
/// the cached value the suggestion strip uses.
pub fn sync_check() -> Result<Done, String> {
    let text = crate::run_ops_with_stdin(&["sync", "--check"], None)?;
    Ok(Done::message(vallum::host::probes::sync_verdict(&text)))
}

/// `vallum-ops enable|disable <stem>` — boot persistence for the unit set.
pub fn units_enabled_set(stem: &str, enabled: bool) -> Result<Done, String> {
    let verb = if enabled { "enable" } else { "disable" };
    crate::run_ops_with_stdin(&[verb, stem], None)?;
    Ok(Done::message(if enabled {
        format!("`{stem}` starts at boot")
    } else {
        format!("units for `{stem}` disabled — the tunnel stays off after reboot")
    }))
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod config_tests {
    use super::*;

    fn config_file(dir: &std::path::Path, name: &str) -> std::path::PathBuf {
        let path = dir.join(name);
        std::fs::write(
            &path,
            "[interface]\nname = \"vallum0\"\nprivate_key = \"vallum0.key\"\naddresses = [\"10.7.0.1/32\"]\n",
        )
        .expect("fixture config");
        path
    }

    #[test]
    fn rotate_reports_whether_the_daemon_applied_it() {
        // #34 root cause: rotate saved the config then discarded the apply
        // outcome (`let _ = syncconf_running`), reporting success even when the
        // daemon never learned the new key — the config/session drift the alpha
        // server shipped. The message must carry the apply outcome, like the
        // CLI's `applied` line, so a skipped apply is visible, not silent.
        let dir = std::env::temp_dir().join(format!("vallum-gui-rotate-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("fixture dir");
        let path = dir.join("vallum0.toml");
        let old = vallum::keys::encode_public(
            0x0003,
            &vallum_protocol::sans_io::core::PeerIdentity::kem_only(
                vallum_protocol::sans_io::crypto::KemPublicKey::new(vec![0xab; 1190]),
            ),
        );
        let new = vallum::keys::encode_public(
            0x0003,
            &vallum_protocol::sans_io::core::PeerIdentity::kem_only(
                vallum_protocol::sans_io::crypto::KemPublicKey::new(vec![0xcd; 1190]),
            ),
        );
        // A peer and NO control socket: the apply cannot reach a daemon.
        std::fs::write(
            &path,
            format!(
                r#"[interface]
name = "vallum0"
private_key="***"
addresses = ["10.7.0.1/32"]

[[peer]]
name = "laptop"
public_key = "{old}"
"#
            ),
        )
        .expect("fixture");
        let done = rotate(&path, "laptop", &new, None).expect("rotate saves the config");
        assert!(
            done.message.contains("applied:"),
            "the message must report the apply outcome: {}",
            done.message
        );
        assert!(
            done.message.contains("no control socket")
                || done.message.contains("declares no control"),
            "with no control socket the daemon was not told: {}",
            done.message
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn finalize_reports_whether_the_daemon_applied_it() {
        let dir = std::env::temp_dir().join(format!("vallum-gui-finalize-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("fixture dir");
        let path = dir.join("vallum0.toml");
        let old = vallum::keys::encode_public(
            0x0003,
            &vallum_protocol::sans_io::core::PeerIdentity::kem_only(
                vallum_protocol::sans_io::crypto::KemPublicKey::new(vec![0xab; 1190]),
            ),
        );
        let new = vallum::keys::encode_public(
            0x0003,
            &vallum_protocol::sans_io::core::PeerIdentity::kem_only(
                vallum_protocol::sans_io::crypto::KemPublicKey::new(vec![0xcd; 1190]),
            ),
        );
        std::fs::write(
            &path,
            format!(
                r#"[interface]
name = "vallum0"
private_key="***"
addresses = ["10.7.0.1/32"]

[[peer]]
name = "laptop"
public_key = "{old}"
"#
            ),
        )
        .expect("fixture");
        rotate(&path, "laptop", &new, None).expect("rotate first");
        let done = finalize(&path, "laptop").expect("finalize saves the config");
        assert!(
            done.message.contains("applied:"),
            "the message must report the apply outcome: {}",
            done.message
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_valid_edit_saves_and_keeps_a_backup() {
        let dir = std::env::temp_dir().join(format!("vallum-gui-config-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("fixture dir");
        let path = config_file(&dir, "vallum0.toml");
        let edited =
            std::fs::read_to_string(&path).expect("fixture read") + "\n[log]\nlevel = \"debug\"\n";
        let done = write_config(&path, &edited).expect("valid edit saves");
        assert!(done.message.contains("backup"));
        assert!(std::fs::read_to_string(&path)
            .expect("read back")
            .contains("debug"));
        let backups = std::fs::read_dir(&dir)
            .expect("list dir")
            .flatten()
            .filter(|entry| {
                entry
                    .file_name()
                    .to_str()
                    .is_some_and(|name| name.contains(".bak."))
            })
            .count();
        assert_eq!(backups, 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_invalid_edit_restores_the_previous_file() {
        let dir =
            std::env::temp_dir().join(format!("vallum-gui-config-bad-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("fixture dir");
        let path = config_file(&dir, "vallum0.toml");
        let before = std::fs::read_to_string(&path).expect("fixture read");
        let error = write_config(&path, "[interface\nthis is not toml = =").expect_err("bad edit");
        assert!(error.contains("restored"));
        assert_eq!(std::fs::read_to_string(&path).expect("read back"), before);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The dialogs' animation walks the same `VALLUM1` set the TUI animates:
    /// frame 0 is the first of the total, the grid is square, and an index
    /// past the end is an error the dialog can show rather than a blank
    /// canvas.
    #[test]
    fn the_qr_steps_through_the_frames() {
        let json = "{\"name\":\"phone\",\"config\":\"x\"}";
        let frame = qr_frame(json, 0).expect("frame 0 renders");
        assert_eq!(frame.index, 0);
        assert_eq!(frame.total, 1);
        assert_eq!(frame.hash.len(), 16);
        assert_eq!(frame.modules.len(), (frame.size * frame.size) as usize);
        assert!(frame.modules.contains(&1));
        let past = qr_frame(json, 1).expect_err("past the last frame");
        assert!(past.contains("frame 1"), "{past}");
    }

    #[test]
    fn peer_name_validation_rejects_bad_names_and_allows_good_ones() {
        for good in ["laptop", "node-01.wg", "a", "a_b-c.1", "123456789012345"] {
            assert_eq!(validate_peer_name(good).unwrap(), good);
        }
        assert_eq!(validate_peer_name("  phone  ").unwrap(), "phone");
        for bad in [
            "",
            "   ",
            "-bad",
            ".bad",
            "../etc",
            "my laptop",
            "1234567890123456",
            "node/1",
        ] {
            assert!(
                validate_peer_name(bad).is_err(),
                "{bad:?} must be rejected as an invalid peer name"
            );
        }
    }

    #[test]
    fn invite_rejects_bad_peer_names_and_out_of_range_ttl() {
        let bad_name = InviteFields {
            name: "../bad name".to_owned(),
            ttl_minutes: "15".to_owned(),
            pinned: String::new(),
        };
        let err = invite("vallum0", None, None, "", &bad_name).expect_err("bad name rejected");
        assert!(err.contains("peer name"), "{err}");

        for bad_ttl in ["0", "10081", "abc"] {
            let bad = InviteFields {
                name: "phone".to_owned(),
                ttl_minutes: bad_ttl.to_owned(),
                pinned: String::new(),
            };
            assert!(
                invite("vallum0", None, None, "", &bad).is_err(),
                "ttl {bad_ttl:?} must be rejected"
            );
        }
    }

    #[test]
    fn join_and_server_setup_validation_rejects_bad_inputs() {
        assert!(extract_join_ticket("").is_err());
        assert!(extract_join_ticket("not-a-ticket").is_err());
        assert!(extract_join_ticket("vallum1-join:short/a").is_err());
        let valid_ticket = "vallum1-join:203.0.113.5:51821/alice/id123/tok456/fp789";
        assert_eq!(
            extract_join_ticket(&format!("sudo vallum join {valid_ticket}")).unwrap(),
            valid_ticket
        );

        // v2 tickets (VEN3, ADR-0052) paste the same way — the bitmask rides along.
        let valid_v2 = "vallum2-join:203.0.113.5:51821/alice/id123/tok456/fp789/002c";
        assert_eq!(
            extract_join_ticket(&format!("sudo vallum join {valid_v2}")).unwrap(),
            valid_v2
        );
        assert!(extract_join_ticket(
            "vallum3-join:203.0.113.5:51821/alice/id123/tok456/fp789/002c"
        )
        .is_err());

        // vallum:// deep links — the same grammar service/vallum-uri enforces.
        let ticket = "vallum1-join:vpn.example.com:51821/lap-top/0123456789abcdef0123456789abcdef\
                      /0123-4567-89ab-cdef-0123-4567-89ab-cdef/0123456789abcdef0123";
        let uri = format!(
            "vallum://join?ticket={}&account={}",
            ticket.replace(':', "%3A").replace('/', "%2F"),
            "f".repeat(32)
        );
        let intent = parse_join_uri(&uri).unwrap();
        assert_eq!(intent.ticket, ticket);
        assert_eq!(intent.account, "f".repeat(32));
        assert_eq!(intent.endpoint, "vpn.example.com:51821");
        assert_eq!(intent.desk, "");

        // The desk's production URIs append &desk=<https origin> — the param
        // must parse, round-trip, and be validated, not refused (ADR-0047 Q5).
        let uri_with_desk = format!("{uri}&desk=https%3A%2F%2Fdesk.example.com");
        let intent = parse_join_uri(&uri_with_desk).unwrap();
        assert_eq!(intent.desk, "https://desk.example.com");
        let uri_with_desk_port = format!("{uri}&desk=https%3A%2F%2Fdesk.example.com%3A8443");
        let intent = parse_join_uri(&uri_with_desk_port).unwrap();
        assert_eq!(intent.desk, "https://desk.example.com:8443");
        assert!(parse_join_uri(&format!("{uri}&desk=http%3A%2F%2Fdesk.example.com")).is_err());
        assert!(
            parse_join_uri(&format!("{uri}&desk=https%3A%2F%2Fdesk.example.com%3Fevil")).is_err()
        );
        assert!(parse_join_uri(&format!("{uri}&desk=notaurl")).is_err());

        assert!(parse_join_uri("https://join?x=1").is_err());
        assert!(parse_join_uri("vallum://enroll?ticket=x&account=x").is_err());
        assert!(parse_join_uri("vallum://join").is_err());
        assert!(parse_join_uri("vallum://join?ticket=x&account=x&evil=1").is_err());
        assert!(parse_join_uri(
            "vallum://join?ticket=vallum1-join%3Abad&account=0123456789abcdef0123456789abcdef"
        )
        .is_err());
        assert!(parse_join_uri(&format!(
            "vallum://join?ticket={}&account=nothex",
            ticket.replace(':', "%3A").replace('/', "%2F")
        ))
        .is_err());
        assert!(parse_join_uri(&format!(
            "vallum://join?ticket={}&account={}",
            "vallum1-join:vpn.example.com:51821/lap-top/0123456789abcdef0123456789abcdef\
             /0123456789abcdef0123456789abcdef/0123456789abcde"
                .replace(':', "%3A")
                .replace('/', "%2F"),
            "f".repeat(32)
        ))
        .is_err()); // odd-length fingerprint refused

        assert!(validate_server_setup_fields(&ServerSetupFields::default()).is_err());
        assert!(validate_server_setup_fields(&ServerSetupFields {
            address: "10.7.0.1".to_owned(),
            listen: String::new(),
            public_endpoint: String::new(),
        })
        .is_err());
        assert!(validate_server_setup_fields(&ServerSetupFields {
            address: "10.7.0.1/20".to_owned(),
            listen: "0.0.0.0:51820".to_owned(),
            public_endpoint: "vpn.example.com:51820".to_owned(),
        })
        .is_ok());
    }

    /// vallum://account — the desk's open-in-client handoff (ADR-0047 Q4).
    /// The strict grammar is the same one service/vallum-uri enforces.
    #[test]
    fn account_uri_parses_strictly() {
        let token = "a".repeat(32);
        let intent = parse_account_uri(&format!("vallum://account?token={token}")).unwrap();
        assert_eq!(intent.token, token);
        assert_eq!(intent.desk, "");

        let intent = parse_account_uri(&format!(
            "vallum://account?token={token}&desk=https%3A%2F%2Fdesk.example.com%3A8443"
        ))
        .unwrap();
        assert_eq!(intent.desk, "https://desk.example.com:8443");

        for bad in [
            "vallum://account",
            "vallum://account?token=nothex",
            "vallum://account?token=0123456789abcdef0123456789abcde",
            "vallum://account?token=fedcba9876543210fedcba9876543210&evil=1",
            "vallum://account?token=fedcba9876543210fedcba9876543210&desk=http%3A%2F%2Fd.e",
            "https://account?token=fedcba9876543210fedcba9876543210",
        ] {
            assert!(parse_account_uri(bad).is_err(), "{bad:?} must refuse");
        }

        // The dispatch surface: join routes to join, account to account,
        // anything else is a refusal — never an enrolment.
        assert!(matches!(
            parse_uri(&format!("vallum://account?token={token}")).unwrap(),
            UriIntent::Account(_)
        ));
        assert!(parse_uri("vallum://exec?x=1").is_err());
        assert!(parse_uri("notauri").is_err());
    }

    /// The clobber guard: a different recorded number is a conflict the
    /// dialog surfaces, never a silent swap; the same number re-records.
    #[test]
    fn record_account_refuses_to_clobber_a_different_account() {
        let dir = std::env::temp_dir().join(format!("vallum-gui-account-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("fixture dir");
        let path = dir.join("account.toml");
        let token = "a".repeat(32);
        let other = "f".repeat(32);

        // Fresh record: 0600, minimal config, endpoint when the URI carried it.
        let done = record_account_at(&path, &token, "https://desk.example.com", false);
        assert!(done.get("recorded").is_some(), "{done}");
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains(&format!("token = \"{token}\"")), "{text}");
        assert!(
            text.contains("endpoint = \"https://desk.example.com\""),
            "{text}"
        );
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        // A different number is a conflict, not a swap — and the file is
        // untouched until the dialog's explicit replace comes back.
        let conflict = record_account_at(&path, &other, "", false);
        // The tail shown is the *recorded* number's — what would be replaced.
        assert_eq!(
            conflict.get("conflict").and_then(|v| v.as_str()),
            Some("…aaaaaaaa"),
            "{conflict}"
        );
        assert!(std::fs::read_to_string(&path).unwrap().contains(&token));

        // The same number re-records idempotently (an endpoint update is
        // safe: it changes where `vallum account` asks, not whose).
        let again = record_account_at(&path, &token, "", false);
        assert!(again.get("recorded").is_some(), "{again}");

        // The dialog's "yes, replace" step is the only path that swaps.
        let replaced = record_account_at(&path, &other, "", true);
        assert!(replaced.get("recorded").is_some(), "{replaced}");
        assert!(std::fs::read_to_string(&path).unwrap().contains(&other));

        // Shape checks are enforced server-side too — the UI is a hint,
        // never the trust boundary.
        assert!(record_account_at(&path, "nothex", "", false)
            .get("error")
            .is_some());
        assert!(record_account_at(&path, &token, "http://desk.e", false)
            .get("error")
            .is_some());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn interface_fields_round_trip_and_validate() {
        let dir = std::env::temp_dir().join(format!("vallum-gui-iface-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("fixture dir");
        let path = config_file(&dir, "vallum0.toml");

        let fields = read_interface_fields(&path).expect("read initial fields");
        assert_eq!(fields.addresses, "10.7.0.1/32");
        assert_eq!(fields.listen, "");
        assert_eq!(fields.tcp_upgrade, "");

        let updated = InterfaceFields {
            listen: "0.0.0.0:51820".to_owned(),
            carrier: "auto".to_owned(),
            tcp_upgrade: "edge.wingman.gold:443".to_owned(),
            ss_psk: String::new(),
            tls_sni: "cdn.example.com".to_owned(),
            mtu: "1420".to_owned(),
            fwmark: "0xca6c".to_owned(),
            addresses: "10.7.0.1/24, fd00:7::1/64".to_owned(),
            dns: "1.1.1.1, 9.9.9.9".to_owned(),
            table: "auto".to_owned(),
            policy: "lockdown".to_owned(),
            content_blockers: "ads, trackers, malware".to_owned(),
            via: "entry.toml".to_owned(),
        };
        apply_interface(&path, &updated).expect("apply valid interface fields");

        let reread = read_interface_fields(&path).expect("re-read updated fields");
        assert_eq!(reread.listen, "0.0.0.0:51820");
        assert_eq!(reread.carrier, "auto");
        assert_eq!(reread.tcp_upgrade, "edge.wingman.gold:443");
        assert_eq!(reread.mtu, "1420");
        assert_eq!(reread.fwmark, "51820");
        assert_eq!(reread.addresses, "10.7.0.1/24, fd00:7::1/64");
        assert_eq!(reread.dns, "1.1.1.1, 9.9.9.9");
        assert_eq!(reread.table, "auto");
        assert_eq!(reread.policy, "lockdown");
        assert_eq!(reread.content_blockers, "ads, trackers, malware");

        let invalid = InterfaceFields {
            mtu: "100".to_owned(),
            ..updated.clone()
        };
        assert!(apply_interface(&path, &invalid).is_err());

        let invalid_carrier = InterfaceFields {
            carrier: "wireguard".to_owned(),
            ..updated.clone()
        };
        assert!(apply_interface(&path, &invalid_carrier).is_err());

        let invalid_tcp_upgrade = InterfaceFields {
            tcp_upgrade: "edge.wingman.gold\r\nX-Inject: 1".to_owned(),
            ..updated.clone()
        };
        assert!(apply_interface(&path, &invalid_tcp_upgrade).is_err());

        let invalid_policy = InterfaceFields {
            policy: "permissive".to_owned(),
            ..updated.clone()
        };
        assert!(apply_interface(&path, &invalid_policy).is_err());

        let invalid_blocker = InterfaceFields {
            content_blockers: "ads, nonexistent".to_owned(),
            ..updated
        };
        assert!(apply_interface(&path, &invalid_blocker).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn save_runtime_persists_live_peers_and_keeps_backup() {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixListener;

        let dir = std::env::temp_dir().join(format!("vallum-gui-save-rt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("fixture dir");
        let sock_path = dir.join("vallum0.sock");
        let cfg_path = config_file(&dir, "vallum0.toml");

        let listener = UnixListener::bind(&sock_path).expect("bind fake socket");
        let peer_line = "vallum1:0003:aabbccdd:-";

        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut buf = [0u8; 256];
            let _ = stream.read(&mut buf);
            let reply = format!(
                "vallum_interface=vallum0\nvallum_suite=0x0003\nerrno=0\n\n\
                 public_key=aabbccdd\nvallum_name=phone\nvallum_public_line={peer_line}\n\
                 endpoint=203.0.113.5:51820\nallowed_ip=10.7.0.2/32\npersistent_keepalive_interval=25\nerrno=0\n"
            );
            stream.write_all(reply.as_bytes()).expect("write reply");
        });

        let done = save_runtime(&sock_path, &cfg_path).expect("save runtime");
        server.join().expect("server thread");
        assert!(done.message.contains("1 peers"), "{}", done.message);
        let written = std::fs::read_to_string(&cfg_path).expect("read config");
        assert!(written.contains("name = \"phone\""), "{written}");
        assert!(written.contains("10.7.0.2/32"), "{written}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reach_fields_validate_and_apply_defaults() {
        let (target, role, name, rv) = validate_reach_fields(&ReachFields {
            target: " 28-gravel-iris ".to_owned(),
            role: "".to_owned(),
            name: "".to_owned(),
            rendezvous: "".to_owned(),
        })
        .unwrap();
        assert_eq!(target, "28-gravel-iris");
        assert_eq!(role, "exit");
        assert_eq!(name, "laptop");
        assert_eq!(rv, "");

        let (_, role_mesh, name_custom, rv_custom) = validate_reach_fields(&ReachFields {
            target: "wingman.gold".to_owned(),
            role: "mesh".to_owned(),
            name: "work".to_owned(),
            rendezvous: "107.175.238.82:51822".to_owned(),
        })
        .unwrap();
        assert_eq!(role_mesh, "mesh");
        assert_eq!(name_custom, "work");
        assert_eq!(rv_custom, "107.175.238.82:51822");

        for bad in [
            ReachFields::default(),
            ReachFields {
                target: "-flag".to_owned(),
                ..ReachFields::default()
            },
            ReachFields {
                target: "28-gravel-iris;rm".to_owned(),
                ..ReachFields::default()
            },
            ReachFields {
                target: "28-gravel-iris".to_owned(),
                role: "admin".to_owned(),
                ..ReachFields::default()
            },
            ReachFields {
                target: "28-gravel-iris".to_owned(),
                name: "too-long-interface".to_owned(),
                ..ReachFields::default()
            },
            ReachFields {
                target: "28-gravel-iris".to_owned(),
                rendezvous: "-evil".to_owned(),
                ..ReachFields::default()
            },
        ] {
            assert!(validate_reach_fields(&bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn parse_reach_output_extracts_spark_and_path() {
        let sample = "\
vallum: Confirmation spark: 2085 (magpie laurel)
vallum: Traversal resolved: ReachPath { local: 192.0.2.10:60053, remote: 107.175.238.82:51820 }
vallum: Wrote config
";
        let done = parse_reach_output(sample, "laptop");
        assert_eq!(done.interface, "laptop");
        assert_eq!(done.spark.as_deref(), Some("2085 (magpie laurel)"));
        assert_eq!(
            done.path.as_deref(),
            Some("ReachPath { local: 192.0.2.10:60053, remote: 107.175.238.82:51820 }")
        );
        assert!(done.message.contains("laptop"));
    }
}
