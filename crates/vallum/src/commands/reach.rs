// SPDX-License-Identifier: Apache-2.0

//! `vallum reach`: zero-trust peer discovery, 3-word pairing,
//! capability-scoped enrolment, self-certifying DNS, and rendezvous serving (`ADR-0061`).

use std::io::{BufRead, IsTerminal, Write};
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use clap::{Args, Subcommand, ValueEnum};
use ipnet::IpNet;
use vallum_protocol::reach::{
    compile_allowed_ips, derive_auto_slot, derive_phrase_slot, epoch_window, format_dns_txt,
    generate_phrase, parse_phrase, public_line_fingerprint, verify_public_line,
    CandidateEgressPolicy, JoinerPayload, OffererPayload, ReachCapability, ReachJoiner,
    ReachOfferer, ReachOutcome, ReachRole, UnconfirmedReachOutcome,
};
use vallum_protocol::sans_io::crypto::CryptoSuite;
use vallum_protocol::Suite;

use crate::commands::control::syncconf_running;
use crate::commands::keys::parse_suite;
use crate::commands::server::detected_endpoint;
use crate::config_edit::{next_host_addresses, ConfigFile, PeerRecord};
use crate::entropy::{self, OsRng};
use crate::keys;
use crate::reach::dns::resolve_vallum_txt;
use crate::reach::lan::{announce_m1, poll_lan_m1};
use crate::reach::punch::{establish_path, PunchConfig, ReachPath, DIRECT_PATH_TIMEOUT};
use crate::reach::rendezvous::{mailbox_get, mailbox_put, run_rendezvous_server, RendezvousConfig};
use crate::reach::stun::{collect_local_candidates, query_mapped_addr};
use crate::{say, Error};

/// Default blind rendezvous + STUN endpoint (`wingman-vps`).
pub const DEFAULT_RENDEZVOUS: &str = "107.175.238.82:51822";

/// Capability role offered or requested during Reach pairing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum RoleArg {
    /// Route all internet traffic (`0.0.0.0/0`, `::/0`) through peer.
    Exit,
    /// Scope access strictly to the overlay mesh subnet.
    Mesh,
    /// Scope access to overlay subnet plus specific service ports.
    Service,
}

/// Top-level `vallum reach` arguments (`vallum reach [TARGET]`).
#[derive(Debug, Args)]
pub struct ReachArgs {
    /// Subcommand (`rendezvous` or `dns-record`) when not running interactive reach.
    #[command(subcommand)]
    pub command: Option<ReachSubcommand>,

    /// Target to reach: a 3-word phrase (`42-amber-falcon`) or DNS hostname (`vpn.example.com`).
    /// Omit to start an offer and receive a 3-word phrase.
    #[arg(value_name = "PHRASE_OR_HOST")]
    pub target: Option<String>,

    /// Offer access to an existing Vallum server config (`--config`), allocating an overlay IP and live-syncing UAPI.
    #[arg(long)]
    pub server: bool,

    /// Server configuration file edited when `--server` is set.
    #[arg(long, value_name = "FILE", default_value = crate::host::paths::DEFAULT_CONFIG)]
    pub config: PathBuf,

    /// ZTNA capability role (`exit`, `mesh`, or `service`).
    #[arg(long, value_enum, default_value_t = RoleArg::Mesh)]
    pub role: RoleArg,

    /// Comma-separated destination ports when `--role service` is active.
    #[arg(long, value_delimiter = ',')]
    pub ports: Vec<u16>,

    /// Mesh CIDR subnet offered when `--role mesh` or P2P mode is active
    /// (defaults to the server interface network in `--server` mode, or `10.77.0.0/24` in P2P mode).
    #[arg(long, value_name = "CIDR")]
    pub subnet: Option<String>,

    /// Public `host:port` hint advertised by this host (e.g. `107.175.238.82:51820` on `--server`).
    #[arg(long, value_name = "HOST:PORT")]
    pub endpoint: Option<String>,

    /// Blind rendezvous / STUN server address (`VALLUM_REACH_RENDEZVOUS`).
    #[arg(long, value_name = "HOST:PORT")]
    pub rendezvous: Option<String>,

    /// Own-device Auto-Reach (`ADR-0055`): derive rotating blinded slot from a 32-byte key/vault file.
    #[arg(long)]
    pub auto: bool,

    /// Key or seed file used as root secret in `--auto` mode (when joining or offering without phrase).
    #[arg(long, value_name = "FILE")]
    pub vault_key: Option<PathBuf>,

    /// Peer/client name recorded in configs.
    #[arg(long, value_name = "NAME")]
    pub name: Option<String>,

    /// Output TOML configuration file written when pairing succeeds.
    #[arg(long, short = 'o', value_name = "FILE")]
    pub out: Option<PathBuf>,

    /// Output `0600` private key file path (defaults beside `--out`).
    #[arg(long, value_name = "FILE")]
    pub key_out: Option<PathBuf>,

    /// Existing private key file to reuse instead of minting a fresh identity.
    #[arg(long, value_name = "FILE")]
    pub key: Option<PathBuf>,

    /// Suite name or id (`post-lattice-dual`, `decaf448-dual`, etc.).
    #[arg(long, default_value = crate::keys::DEFAULT_SUITE_NAME)]
    pub suite: String,

    /// Peer's public line when verifying a Tier 3 DNS reach lookup (`vallum reach host.tld`).
    #[arg(long, value_name = "LINE")]
    pub public_key: Option<String>,

    /// Override DNS UDP resolver (`HOST:PORT`) for Tier 3 DNS reach lookups.
    #[arg(long, value_name = "HOST:PORT")]
    pub dns_resolver: Option<SocketAddr>,

    /// Disable Tier 1 LAN multicast beacons.
    #[arg(long)]
    pub no_lan: bool,

    /// Probe only plausibly global peer candidates, dropping private/CGNAT/
    /// link-local/ULA scopes from the peer's advertised set (ADR-0070). The
    /// internet-facing posture; LAN/mesh pairing should leave this off.
    #[arg(long)]
    pub strict_egress: bool,

    /// Accept the confirmation spark without prompting. This is an explicit
    /// automation escape hatch; human-driven phrase pairing should compare it.
    #[arg(long)]
    pub yes: bool,

    /// Read the confirmation answer from stdin even when stdin is not a
    /// terminal. This is the machine-driver protocol: the caller must present
    /// the spark in its own interface and write `yes` only after a human
    /// compares it. Blind automation belongs to `--yes`, not this flag.
    #[arg(long)]
    pub confirm_stdin: bool,

    /// Timeout in seconds waiting for peer handshake + traversal.
    #[arg(long, default_value_t = 90)]
    pub timeout: u64,
}

/// Subcommands under `vallum reach`.
#[derive(Debug, Subcommand)]
pub enum ReachSubcommand {
    /// Run the blind `VRM1` rendezvous mailbox + built-in STUN server.
    Rendezvous(RendezvousArgs),
    /// Print the `_vallum.<domain>` PQConnect DNS TXT record for a server config.
    DnsRecord(DnsRecordArgs),
}

/// Arguments for `vallum reach rendezvous`.
#[derive(Debug, Args)]
pub struct RendezvousArgs {
    /// UDP address to bind (`VRM1` mailbox + STUN).
    #[arg(long, default_value = "0.0.0.0:51822")]
    pub listen: SocketAddr,

    /// Mailbox slot TTL in seconds.
    #[arg(long, default_value_t = 300)]
    pub ttl: u64,
}

/// Arguments for `vallum reach dns-record`.
#[derive(Debug, Args)]
pub struct DnsRecordArgs {
    /// Server TOML config holding the `private_key` to fingerprint.
    #[arg(long, value_name = "FILE", default_value = crate::host::paths::DEFAULT_CONFIG)]
    pub config: PathBuf,

    /// Public `host:port` advertised in the `ep=` TXT field.
    #[arg(long, value_name = "HOST:PORT")]
    pub endpoint: String,
}

/// Dispatch `vallum reach`.
pub fn run(args: &ReachArgs, allow_insecure_key: bool) -> Result<(), Error> {
    match &args.command {
        Some(ReachSubcommand::Rendezvous(r)) => run_rendezvous_cmd(r),
        Some(ReachSubcommand::DnsRecord(d)) => run_dns_record_cmd(d, allow_insecure_key),
        None => run_reach(args, allow_insecure_key),
    }
}

fn run_rendezvous_cmd(args: &RendezvousArgs) -> Result<(), Error> {
    let cfg = RendezvousConfig {
        listen: args.listen,
        slot_ttl: Duration::from_secs(args.ttl),
    };
    let shutdown = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&shutdown);
    let _ = signal_hook::flag::register(signal_hook::consts::SIGINT, Arc::clone(&flag));
    let _ = signal_hook::flag::register(signal_hook::consts::SIGTERM, flag);
    say!(
        "vallum reach rendezvous listening on {} (TCP mailbox + UDP STUN; no data relay)",
        args.listen
    );
    run_rendezvous_server(cfg, shutdown)
}

fn run_dns_record_cmd(args: &DnsRecordArgs, allow_insecure_key: bool) -> Result<(), Error> {
    let (_suite_id, public_line) = load_server_public_line(&args.config, allow_insecure_key)?;
    let suite_id = parse_suite_from_line(&public_line)?;
    let suite = Suite::from_id(suite_id).map_err(|e| Error::Suite(e.to_string()))?;
    let fp = public_line_fingerprint(&suite, &public_line);
    say!("{}", format_dns_txt(&fp, &args.endpoint));
    Ok(())
}

fn run_reach(args: &ReachArgs, allow_insecure_key: bool) -> Result<(), Error> {
    if let Some(target) = args.target.as_deref() {
        if let Ok(phrase) = parse_phrase(target) {
            return run_joiner(args, Some(&phrase), allow_insecure_key);
        }
        return run_dns_reach(args, target);
    }

    if args.auto && args.server {
        // Explicit server Offerer can run Auto-Reach using its vault root secret.
        return run_offerer(args, allow_insecure_key);
    }
    if args.auto && !args.server && args.vault_key.is_some() {
        return run_joiner(args, None, allow_insecure_key);
    }
    run_offerer(args, allow_insecure_key)
}

/// Write the pairing's migration state beside the config that enrolment just
/// wrote (product ADR-0064, D1). Best-effort by design: pairing has already
/// succeeded at this point, and a missing state file degrades roaming to the
/// fail-closed default — inconvenient, never insecure — so a write failure is
/// a warning, not a pairing failure.
fn persist_reach_state(
    path: &std::path::Path,
    peer_line: &str,
    role: ReachRole,
    path_key: &[u8; 32],
) {
    match crate::reach::state::upsert(path, peer_line, role, path_key) {
        Ok(()) => {}
        Err(error) => say!(
            "warning: could not persist reach migration state to {}: {error} \
             — pairing is complete, but endpoint roaming will stay fail-closed for this peer",
            path.display()
        ),
    }
}

fn run_dns_reach(args: &ReachArgs, domain: &str) -> Result<(), Error> {
    // Tier-3 DNS reach is verification-only: it confirms a server you already
    // know against its `_vallum.` TXT fingerprint. There is no enrolment
    // payload behind it, so a caller asking for pairing artifacts (`--out`,
    // or a machine driver waiting for a confirmation that can never come)
    // has confused verification with pairing — refuse legibly instead of
    // exiting 0 and leaving the staging file unwritten.
    if args.out.is_some() || args.confirm_stdin || args.yes {
        return Err(Error::Usage(format!(
            "`vallum reach {domain}` is verification-only — a hostname cannot pair or enrol. \
             To join a network, pair with its 3-word phrase (e.g. `vallum reach 28-gravel-iris`); \
             to verify a server you already trust against DNS, re-run without `--out`."
        )));
    }
    let rec = resolve_vallum_txt(domain, args.dns_resolver)?;
    let suite_id = parse_suite(&args.suite)?;
    let suite = Suite::from_id(suite_id).map_err(|e| Error::Suite(e.to_string()))?;

    say!("Resolved _vallum.{domain}: endpoint={}", rec.endpoint);
    if let Some(pub_line) = args.public_key.as_deref() {
        verify_public_line(&suite, pub_line, &rec)
            .map_err(|e| Error::Usage(format!("DNS fingerprint check failed: {e}")))?;
        say!("Verified public_key against _vallum.{domain} fingerprint.");
    } else {
        say!(
            "Fingerprint matches DNS TXT record; supply --public-key <LINE> to pin full `vallum1:` identity."
        );
    }
    Ok(())
}

fn run_offerer(args: &ReachArgs, allow_insecure_key: bool) -> Result<(), Error> {
    let rendezvous = resolve_rendezvous(args.rendezvous.as_deref())?;
    let now_win = current_epoch_window();
    let mut rng = OsRng;

    let (suite_id, server_pub_line, server_cidr, server_endpoint_opt, server_config_opt) =
        if args.server {
            let (suite_id, line) = load_server_public_line(&args.config, allow_insecure_key)?;
            let cfg = vallum_config::Config::load(&args.config).map_err(Error::from)?;
            let cfile = ConfigFile::load(&args.config)?;
            let addrs = cfile.interface_addresses();
            let cidr = addrs.first().map(ToString::to_string).ok_or_else(|| {
                Error::Usage("server config has no [interface] address".to_owned())
            })?;
            let listen_port = cfg
                .interface
                .listen
                .as_deref()
                .and_then(|s| s.parse::<SocketAddr>().ok())
                .map_or(51820, |sa| sa.port());
            let ep = args
                .endpoint
                .clone()
                .or(cfg.interface.public_endpoint.clone())
                .or_else(|| detected_endpoint(listen_port));
            (suite_id, line, cidr, ep, Some((cfile, addrs)))
        } else {
            let suite_id = parse_suite(&args.suite)?;
            let suite = Suite::from_id(suite_id).map_err(|e| Error::Suite(e.to_string()))?;
            let (_key_path, _secret, id) =
                ensure_local_identity(args, &suite, suite_id, allow_insecure_key, "reach-host")?;
            let line = keys::encode_public(suite_id, &id.to_peer());
            let ep = args.endpoint.clone();
            let p2p_subnet = args
                .subnet
                .clone()
                .unwrap_or_else(|| "10.77.0.0/24".to_owned());
            (suite_id, line, p2p_subnet, ep, None)
        };

    let effective_subnet = args.subnet.clone().unwrap_or_else(|| {
        server_cidr
            .parse::<IpNet>()
            .map_or_else(|_| server_cidr.clone(), |n| n.trunc().to_string())
    });

    let suite = Suite::from_id(suite_id).map_err(|e| Error::Suite(e.to_string()))?;
    let slot = if args.auto {
        let vault_path = args.vault_key.as_deref().ok_or_else(|| {
            Error::Usage("--auto requires --vault-key <FILE> holding a 32-byte key/seed".to_owned())
        })?;
        let root = load_vault_root_secret(vault_path, allow_insecure_key)?;
        let slot = derive_auto_slot(&suite, &root, now_win)
            .map_err(|e| Error::Usage(format!("auto slot derivation failed: {e}")))?;
        say!("Auto-Reach active (slot window {now_win}); waiting for peer device...");
        slot
    } else {
        let phrase = generate_phrase(&mut rng);
        let slot = derive_phrase_slot(&suite, &phrase, now_win)
            .map_err(|e| Error::Usage(format!("slot derivation failed: {e}")))?;
        say!("Reach phrase: {phrase}");
        say!("Ask the joining device to run:  vallum reach {phrase}");
        slot
    };

    let (sock, discovered_candidates) =
        discover_candidates(rendezvous, server_endpoint_opt.as_deref(), &mut rng)?;
    let my_candidates = match server_config_opt.as_ref() {
        Some((_, overlay_networks)) => {
            filter_overlay_candidates(discovered_candidates, overlay_networks)
        }
        None => discovered_candidates,
    };

    let (offerer, m1) = ReachOfferer::start(&suite, &mut rng, &slot)
        .map_err(|e| Error::Usage(format!("reach offer start failed: {e}")))?;

    if !args.no_lan {
        announce_m1(&slot.slot_id, &m1);
    }
    let Some(rv_addr) = rendezvous else {
        return Err(Error::Usage(
            "no valid rendezvous server configured".to_owned(),
        ));
    };
    mailbox_put(rv_addr, &slot.slot_id, 1, m1)?;

    let timeout = Duration::from_secs(args.timeout);
    let m2 = mailbox_get(rv_addr, &slot.slot_id, 2, timeout)?;
    if let Some(error) = mixed_version_error(&m2, "M2 join answer") {
        return Err(error);
    }

    let capability = build_capability(args, &effective_subnet);
    let mut allocated_ip = String::from("10.77.0.2");
    let mut peer_name_final = args.name.clone().unwrap_or_else(|| "reach-peer".to_owned());

    let (unconfirmed, m3) = offerer
        .accept_join(&suite, &mut rng, &m2, |jp| {
            if args.name.is_none() && !jp.device_name.trim().is_empty() {
                peer_name_final = sanitize_name(&jp.device_name);
            }
            if let Some((ref cfile, ref nets)) = server_config_opt {
                let taken: Vec<IpNet> = cfile
                    .peers()
                    .iter()
                    .flat_map(|p| p.allowed_ips.iter())
                    .filter_map(|s| s.parse().ok())
                    .collect();
                let own = cfile.own_addresses();
                let next = next_host_addresses(nets, &taken, &own);
                if let Some(ipnet) = next.first() {
                    allocated_ip = ipnet.addr().to_string();
                }
            }
            let accepted_cap = if args.server {
                capability.clone()
            } else {
                jp.requested_capability.clone()
            };
            Ok(OffererPayload {
                public_line: server_pub_line.clone(),
                candidates: my_candidates.clone(),
                accepted_capability: accepted_cap,
                tunnel_cidr: server_cidr.clone(),
                peer_ip: allocated_ip.clone(),
                suite_id,
            })
        })
        .map_err(|e| Error::Usage(format!("reach join verification failed: {e}")))?;

    mailbox_put(rv_addr, &slot.slot_id, 3, m3)?;
    let outcome = confirm_reach_outcome(unconfirmed, args.auto, args.yes, args.confirm_stdin)?;

    let egress_filtered = filter_peer_egress(args.strict_egress, &outcome.peer_candidates);
    let peer_punch_candidates = match server_config_opt.as_ref() {
        Some((_, overlay_networks)) => filter_overlay_candidates(egress_filtered, overlay_networks),
        None => egress_filtered,
    };
    let direct_timeout = DIRECT_PATH_TIMEOUT.min(timeout);
    say!(
        "Validating the direct path (up to {}s)...",
        direct_timeout.as_secs()
    );
    let path = establish_path(
        &sock,
        &suite,
        &mut rng,
        &PunchConfig {
            path_key: &outcome.path_key,
            role: ReachRole::Offerer,
            local_candidates: &my_candidates,
            peer_candidates: &peer_punch_candidates,
            direct_timeout,
        },
    )?;
    say!("Traversal resolved: {path:?}");

    if let Some((mut cfile, _)) = server_config_opt {
        // In server mode the joining peer initiates; the server learns its
        // endpoint through the authenticated tunnel handshake rather than
        // pinning the temporary Reach tuple.
        let endpoint_for_peer = None;
        let peer_allowed = compile_reach_allowed(&outcome.capability, true, &allocated_ip)?;
        let record = PeerRecord {
            name: peer_name_final.clone(),
            public_key: outcome.peer_public_line.clone(),
            identity: None,
            identity_file: None,
            validity: None,
            allowed_ips: peer_allowed,
            endpoint: endpoint_for_peer,
            keepalive: Some(25),
            preshared_key_file: None,
            has_psk: false,
            pin_endpoint: false,
            rotating: false,
        };
        cfile.add_peer(&record)?;
        cfile.validate()?;
        let _ = cfile.save()?;
        persist_reach_state(
            &crate::reach::state::path_for_config(&args.config),
            &outcome.peer_public_line,
            ReachRole::Offerer,
            &outcome.path_key,
        );
        let apply = syncconf_running(&args.config)?;
        say!(
            "Enrolled peer `{peer_name_final}` ({allocated_ip}) — UAPI sync: {}",
            apply.describe()
        );
    } else if let Some(out_path) = args.out.as_deref() {
        let ep_str = path.remote.to_string();
        let key_ref = args
            .key
            .clone()
            .unwrap_or_else(|| default_key_path_for(out_path, "reach-host"));
        let p2p_addrs = std::slice::from_ref(&effective_subnet);
        let p2p_allowed = compile_reach_allowed(&outcome.capability, true, &allocated_ip)?;
        write_peer_config(&PeerConfigSpec {
            out_toml: out_path,
            key_path: &key_ref,
            iface_raw: "reach-host",
            addresses: p2p_addrs,
            peer_name: "peer",
            peer_line: &outcome.peer_public_line,
            endpoint: &ep_str,
            allowed_ips: &p2p_allowed,
        })?;
        persist_reach_state(
            &crate::reach::state::path_for_config(out_path),
            &outcome.peer_public_line,
            ReachRole::Offerer,
            &outcome.path_key,
        );
        say!("Wrote P2P host config to {}", out_path.display());
    }

    Ok(())
}

fn run_joiner(
    args: &ReachArgs,
    phrase_opt: Option<&vallum_protocol::reach::ReachPhrase>,
    allow_insecure_key: bool,
) -> Result<(), Error> {
    let rendezvous = resolve_rendezvous(args.rendezvous.as_deref())?;
    let now_win = current_epoch_window();
    let mut rng = OsRng;

    let suite_id = parse_suite(&args.suite)?;
    let suite = Suite::from_id(suite_id).map_err(|e| Error::Suite(e.to_string()))?;

    let (slot, prev_slot) = if let Some(phrase) = phrase_opt {
        let s0 = derive_phrase_slot(&suite, phrase, now_win)
            .map_err(|e| Error::Usage(format!("slot derivation failed: {e}")))?;
        let s1 = derive_phrase_slot(&suite, phrase, now_win.saturating_sub(1))
            .map_err(|e| Error::Usage(format!("prev slot derivation failed: {e}")))?;
        (s0, s1)
    } else {
        let vault_path = args.vault_key.as_deref().ok_or_else(|| {
            Error::Usage("Auto-Reach join requires --vault-key <FILE>".to_owned())
        })?;
        let root = load_vault_root_secret(vault_path, allow_insecure_key)?;
        let s0 = derive_auto_slot(&suite, &root, now_win)
            .map_err(|e| Error::Usage(format!("auto slot derivation failed: {e}")))?;
        let s1 = derive_auto_slot(&suite, &root, now_win.saturating_sub(1))
            .map_err(|e| Error::Usage(format!("auto prev slot derivation failed: {e}")))?;
        (s0, s1)
    };

    let dev_name = args.name.clone().unwrap_or_else(default_device_name);
    let out_path = args
        .out
        .clone()
        .unwrap_or_else(|| PathBuf::from(format!("/tmp/vallum-{dev_name}.toml")));
    let key_dest = args
        .key_out
        .clone()
        .unwrap_or_else(|| default_key_path_for(&out_path, &dev_name));

    let (actual_key_path, _sec, id) = if let Some(existing) = args.key.as_deref() {
        ensure_existing_identity(existing, &suite, allow_insecure_key)?
    } else {
        mint_identity_at(&key_dest, &suite, suite_id)?
    };
    let my_public_line = keys::encode_public(suite_id, &id.to_peer());

    let (sock, my_candidates) = discover_candidates(rendezvous, None, &mut rng)?;
    let join_subnet = args
        .subnet
        .clone()
        .unwrap_or_else(|| "10.77.0.0/24".to_owned());

    let timeout = Duration::from_secs(args.timeout);
    let rv_addr = rendezvous
        .ok_or_else(|| Error::Usage("no valid rendezvous server configured".to_owned()))?;

    let (matched_slot, m1) = await_offer_m1(&slot, &prev_slot, rv_addr, !args.no_lan, timeout)?;
    if let Some(error) = mixed_version_error(&m1, "M1 offer") {
        return Err(error);
    }

    let join_payload = JoinerPayload {
        public_line: my_public_line,
        candidates: my_candidates.clone(),
        requested_capability: build_capability(args, &join_subnet),
        device_name: dev_name.clone(),
    };
    let (joiner, m2) =
        ReachJoiner::accept_offer(&suite, &mut rng, &matched_slot, &m1, &join_payload)
            .map_err(|e| Error::Usage(format!("reach offer rejected: {e}")))?;

    mailbox_put(rv_addr, &matched_slot.slot_id, 2, m2)?;
    let m3 = mailbox_get(rv_addr, &matched_slot.slot_id, 3, timeout)?;
    if let Some(error) = mixed_version_error(&m3, "M3 confirmation") {
        return Err(error);
    }
    let unconfirmed = joiner
        .finish(&suite, &m3)
        .map_err(|e| Error::Usage(format!("reach confirmation failed: {e}")))?;
    let outcome = confirm_reach_outcome(unconfirmed, args.auto, args.yes, args.confirm_stdin)?;

    let direct_timeout = DIRECT_PATH_TIMEOUT.min(timeout);
    say!(
        "Validating the direct path (up to {}s)...",
        direct_timeout.as_secs()
    );
    let peer_punch_candidates = filter_peer_egress(args.strict_egress, &outcome.peer_candidates);
    let path = establish_path(
        &sock,
        &suite,
        &mut rng,
        &PunchConfig {
            path_key: &outcome.path_key,
            role: ReachRole::Joiner,
            local_candidates: &my_candidates,
            peer_candidates: &peer_punch_candidates,
            direct_timeout,
        },
    )?;
    say!("Traversal resolved: {path:?}");

    let final_endpoint = select_client_endpoint(path, &outcome);
    let prefix_len = outcome.tunnel_cidr.split_once('/').map_or("20", |(_, p)| p);
    let my_addr_cidr = format!("{}/{prefix_len}", outcome.assigned_ip);
    let allowed = compile_reach_allowed(&outcome.capability, false, &outcome.assigned_ip)?;

    let joiner_addrs = std::slice::from_ref(&my_addr_cidr);
    write_peer_config(&PeerConfigSpec {
        out_toml: &out_path,
        key_path: &actual_key_path,
        iface_raw: &dev_name,
        addresses: joiner_addrs,
        peer_name: "reach-peer",
        peer_line: &outcome.peer_public_line,
        endpoint: &final_endpoint,
        allowed_ips: &allowed,
    })?;
    persist_reach_state(
        &crate::reach::state::path_for_config(&out_path),
        &outcome.peer_public_line,
        ReachRole::Joiner,
        &outcome.path_key,
    );

    say!(
        "Reach paired! Assigned {my_addr_cidr}, endpoint={final_endpoint}, allowed_ips={allowed:?}"
    );
    if let Some(note) = coverage_notice(&outcome.capability, joiner_addrs) {
        say!("{note}");
    }
    say!(
        "Config: {} (key: {})",
        out_path.display(),
        actual_key_path.display()
    );
    say!(
        "Bring up tunnel: sudo vallum-quick up {}",
        out_path.display()
    );
    Ok(())
}

fn await_offer_m1(
    curr: &vallum_protocol::reach::SlotCredentials,
    prev: &vallum_protocol::reach::SlotCredentials,
    rv_addr: SocketAddr,
    try_lan: bool,
    timeout: Duration,
) -> Result<(vallum_protocol::reach::SlotCredentials, Vec<u8>), Error> {
    let deadline = Instant::now() + timeout;
    loop {
        if try_lan {
            if let Some(m1) = poll_lan_m1(&curr.slot_id, Duration::from_millis(180)) {
                return Ok((curr.clone(), m1));
            }
            if prev.slot_id != curr.slot_id {
                if let Some(m1) = poll_lan_m1(&prev.slot_id, Duration::from_millis(120)) {
                    return Ok((prev.clone(), m1));
                }
            }
        }
        if let Ok(m1) = mailbox_get(rv_addr, &curr.slot_id, 1, Duration::from_millis(400)) {
            return Ok((curr.clone(), m1));
        }
        if prev.slot_id != curr.slot_id {
            if let Ok(m1) = mailbox_get(rv_addr, &prev.slot_id, 1, Duration::from_millis(250)) {
                return Ok((prev.clone(), m1));
            }
        }
        if Instant::now() >= deadline {
            return Err(Error::Usage(
                "timed out waiting for peer Reach offer".to_owned(),
            ));
        }
    }
}

fn select_client_endpoint(path: ReachPath, outcome: &ReachOutcome) -> String {
    let punched = path.remote;
    if let Some(first) = outcome.peer_candidates.first() {
        // When `--server` advertised its daemon port (e.g. :51820) on the
        // same public IP that the Reach probe validated, prefer the durable
        // daemon endpoint over the temporary pairing tuple.
        if first.address.ip() == punched.ip() && first.address.port() != punched.port() {
            return first.address.to_string();
        }
    }
    punched.to_string()
}

/// Apply the product's confirmation policy and release the confirmed outcome.
///
/// Phrase Reach is a low-entropy human ceremony, so the spark is an affirmative
/// gate before enrolment/config writes. Auto-Reach derives a high-entropy slot
/// from the vault root and confirms immediately; `--yes` is the explicit
/// automation escape hatch and is logged as such. `--confirm-stdin` keeps the
/// blocking answer read but accepts it from a pipe: the machine driver
/// (console/GUI) is then responsible for the human comparison.
fn confirm_reach_outcome(
    outcome: UnconfirmedReachOutcome,
    auto_reach: bool,
    yes: bool,
    confirm_stdin: bool,
) -> Result<ReachOutcome, Error> {
    let spark = outcome.confirmation().to_string();
    say!("Confirmation spark: {spark}");
    if auto_reach {
        return Ok(outcome.confirm_match());
    }
    if yes {
        eprintln!(
            "vallum: warning: confirmation spark accepted without comparison by explicit --yes"
        );
        return Ok(outcome.confirm_match());
    }
    if !confirm_stdin && (!std::io::stdin().is_terminal() || !std::io::stdout().is_terminal()) {
        outcome.reject();
        return Err(Error::Usage(
            concat!(
                "reach phrase pairing requires interactive confirmation of the spark; ",
                "run in a terminal or pass --yes if verification happens out-of-band"
            )
            .to_owned(),
        ));
    }

    say!("Compare this spark with the other device over a trusted channel.");
    let confirmed = prompt_spark_confirmation(confirm_stdin)?;
    if confirmed {
        Ok(outcome.confirm_match())
    } else {
        outcome.reject();
        Err(Error::Usage(
            "reach pairing rejected: confirmation spark was not affirmatively matched".to_owned(),
        ))
    }
}

fn prompt_spark_confirmation(machine_driver: bool) -> Result<bool, Error> {
    let mut stdout = std::io::stdout();
    if machine_driver {
        // Line-oriented protocol: the driver parses whole lines, so the
        // instruction must end with a newline rather than inline-prompt.
        writeln!(
            stdout,
            "Awaiting confirmation: write `yes` on stdin only after a human compares the spark."
        )
        .map_err(Error::Io)?;
    } else {
        write!(
            stdout,
            "Type `yes` only if the other device shows exactly this spark: "
        )
        .map_err(Error::Io)?;
    }
    stdout.flush().map_err(Error::Io)?;
    let mut answer = String::new();
    std::io::stdin()
        .lock()
        .read_line(&mut answer)
        .map_err(|error| {
            Error::Usage(format!("could not read the confirmation answer: {error}"))
        })?;
    Ok(matches!(
        answer.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

/// Pre-scan an exchange frame's wire magic so a mixed-version pairing fails
/// with the operational truth — lockstep upgrade — rather than the protocol's
/// bare `invalid Mx header`. Returns `None` for current `VRC3` frames and for
/// frames too short to judge (the protocol parser errors on those anyway).
fn mixed_version_error(frame: &[u8], stage: &str) -> Option<Error> {
    if frame.len() < 4 || &frame[..4] == b"VRC3" {
        return None;
    }
    let seen = match &frame[..4] {
        b"VRC1" => "VRC1",
        b"VRC2" => "VRC2",
        _ => return None,
    };
    Some(Error::Usage(format!(
        "the peer's {stage} uses {seen} Reach frames, which predate the VRC3 boundary:          Reach versions do not interoperate across it. The other device runs an older          vallum release — upgrade both sides to the same release and retry."
    )))
}

fn compile_reach_allowed(
    capability: &ReachCapability,
    is_offerer: bool,
    peer_tunnel_ip: &str,
) -> Result<Vec<String>, Error> {
    compile_allowed_ips(capability, is_offerer, peer_tunnel_ip).map_err(|e| {
        Error::Usage(format!(
            "reach capability cannot compile to allowed_ips: {e}"
        ))
    })
}

fn build_capability(args: &ReachArgs, subnet: &str) -> ReachCapability {
    match args.role {
        RoleArg::Exit => ReachCapability::Exit,
        RoleArg::Mesh => ReachCapability::MeshOnly {
            subnet: subnet.to_owned(),
        },
        RoleArg::Service => ReachCapability::ServicePort {
            subnet: subnet.to_owned(),
            ports: args.ports.clone(),
        },
    }
}

fn load_server_public_line(
    config_path: &Path,
    allow_insecure_key: bool,
) -> Result<(u16, String), Error> {
    let cfg = vallum_config::Config::load(config_path).map_err(Error::from)?;
    let key_path = resolve_rel(config_path, &cfg.interface.private_key);
    if let Some(warn) = keys::check_permissions(&key_path, allow_insecure_key)? {
        eprintln!("vallum: warning: {warn}");
    }
    let secret = keys::load_secret(&key_path)?;
    let suite = Suite::from_id(secret.suite)
        .map_err(|e| Error::Suite(format!("unsupported suite: {e}")))?;
    let id = keys::identity(&suite, &secret)?;
    let line = keys::encode_public(secret.suite, &id.to_peer());
    Ok((secret.suite, line))
}

fn parse_suite_from_line(public_line: &str) -> Result<u16, Error> {
    let (suite, _) = keys::decode_public(public_line)?;
    Ok(suite)
}

fn discover_candidates(
    rendezvous: Option<SocketAddr>,
    hint_endpoint: Option<&str>,
    rng: &mut OsRng,
) -> Result<(UdpSocket, Vec<vallum_protocol::reach::ReachCandidate>), Error> {
    let bind_ip = crate::reach::lan::primary_ipv4().ok_or_else(|| {
        Error::Usage(
            "reach could not find a usable non-loopback IPv4 interface for exact path validation"
                .to_owned(),
        )
    })?;
    let sock = UdpSocket::bind((bind_ip, 0)).map_err(Error::Io)?;
    let local_bound = sock.local_addr().map_err(Error::Io)?;
    let mapped =
        rendezvous.and_then(|rv| query_mapped_addr(&sock, rv, rng, Duration::from_millis(800)));

    let mut out: Vec<vallum_protocol::reach::ReachCandidate> = Vec::new();
    if let Some(ep_str) = hint_endpoint {
        if let Ok(mut addrs) = ep_str.to_socket_addrs() {
            if let Some(ep) = addrs.next() {
                let configured = vallum_protocol::reach::ReachCandidate::configured(ep);
                if !out.iter().any(|candidate| candidate.address == ep) {
                    out.push(configured);
                }
            }
        }
    }
    for cand in collect_local_candidates(local_bound, mapped) {
        if !out
            .iter()
            .any(|candidate| candidate.address == cand.address)
        {
            out.push(cand);
        }
    }
    Ok((sock, out))
}

/// Pick the IPv4 address the kernel would use for an internet destination.
///
/// A UDP `connect` does not send a packet; it only asks the routing table for
/// a source selection. If there is no default route, fall back to the first
/// usable interface address so same-LAN pairing can still be attempted.
fn filter_overlay_candidates(
    candidates: Vec<vallum_protocol::reach::ReachCandidate>,
    overlay_networks: &[IpNet],
) -> Vec<vallum_protocol::reach::ReachCandidate> {
    candidates
        .into_iter()
        .filter(|candidate| {
            !overlay_networks
                .iter()
                .any(|network| network.contains(&candidate.address.ip()))
        })
        .collect()
}

/// Apply the ADR-0070 egress scope policy to the peer's advertised set.
///
/// The policy governs which peer candidates this host is willing to probe;
/// our own candidates are self-configured and never filtered, exactly as in
/// the upstream reference host. Default is `Allow` — Vallum is a LAN/mesh
/// tunnel first — and `--strict-egress` is the internet-facing posture.
/// Filtering to empty is honest: the checklist then finds no compatible pair
/// and the pairing fails explicitly rather than probing internal space.
fn filter_peer_egress(
    strict: bool,
    candidates: &[vallum_protocol::reach::ReachCandidate],
) -> Vec<vallum_protocol::reach::ReachCandidate> {
    if !strict {
        return candidates.to_vec();
    }
    let filtered = CandidateEgressPolicy::GlobalOnly.filter(candidates);
    let dropped = candidates.len() - filtered.len();
    if dropped > 0 {
        say!(
            "strict egress: dropped {dropped} non-global peer candidate(s); {} probeable",
            filtered.len()
        );
    }
    if filtered.is_empty() && !candidates.is_empty() {
        say!("strict egress dropped every peer candidate; no direct path is possible");
    }
    filtered
}

fn ensure_parent_dir(path: &Path, action: &'static str) -> Result<(), Error> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|source| Error::IoPath {
                action,
                path: parent.to_path_buf(),
                source,
            })?;
        }
    }
    Ok(())
}

fn resolve_rendezvous(cli: Option<&str>) -> Result<Option<SocketAddr>, Error> {
    let env_val = std::env::var("VALLUM_REACH_RENDEZVOUS").ok();
    let spec = cli
        .or(env_val.as_deref())
        .unwrap_or(DEFAULT_RENDEZVOUS)
        .trim();
    if spec.is_empty() || spec.eq_ignore_ascii_case("none") {
        return Ok(None);
    }
    let addr = spec
        .to_socket_addrs()
        .map_err(|e| Error::Usage(format!("cannot resolve rendezvous `{spec}`: {e}")))?
        .next()
        .ok_or_else(|| Error::Usage(format!("rendezvous `{spec}` resolved to zero addresses")))?;
    Ok(Some(addr))
}

fn current_epoch_window() -> u64 {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    epoch_window(secs)
}

fn ensure_local_identity(
    args: &ReachArgs,
    suite: &Suite,
    suite_id: u16,
    allow_insecure_key: bool,
    fallback_name: &str,
) -> Result<(PathBuf, keys::SecretFile, vallum_protocol::StaticIdentity), Error> {
    if let Some(existing) = args.key.as_deref() {
        return ensure_existing_identity(existing, suite, allow_insecure_key);
    }
    let key_dest = args.key_out.clone().unwrap_or_else(|| {
        args.out.as_deref().map_or_else(
            || PathBuf::from(format!("/tmp/vallum-{fallback_name}.key")),
            |o| default_key_path_for(o, fallback_name),
        )
    });
    mint_identity_at(&key_dest, suite, suite_id)
}

fn ensure_existing_identity(
    path: &Path,
    expected_suite: &Suite,
    allow_insecure: bool,
) -> Result<(PathBuf, keys::SecretFile, vallum_protocol::StaticIdentity), Error> {
    if let Some(warn) = keys::check_permissions(path, allow_insecure)? {
        eprintln!("vallum: warning: {warn}");
    }
    let secret = keys::load_secret(path)?;
    let suite = Suite::from_id(secret.suite)
        .map_err(|e| Error::Suite(format!("unsupported suite: {e}")))?;
    if suite.suite_id() != expected_suite.suite_id() {
        return Err(Error::Suite(
            "existing key suite does not match --suite".to_owned(),
        ));
    }
    let id = keys::identity(&suite, &secret)?;
    Ok((path.to_path_buf(), secret, id))
}

fn mint_identity_at(
    path: &Path,
    suite: &Suite,
    suite_id: u16,
) -> Result<(PathBuf, keys::SecretFile, vallum_protocol::StaticIdentity), Error> {
    ensure_parent_dir(path, "create key directory")?;
    let secret = keys::new_secret(suite_id, false, entropy::seed());
    keys::save_secret(path, &secret)?;
    let id = keys::identity(suite, &secret)?;
    Ok((path.to_path_buf(), secret, id))
}

fn load_vault_root_secret(path: &Path, allow_insecure: bool) -> Result<[u8; 32], Error> {
    if let Some(warn) = keys::check_permissions(path, allow_insecure)? {
        eprintln!("vallum: warning: {warn}");
    }
    if let Ok(sec) = keys::load_secret(path) {
        let raw = keys::hex_decode(&sec.seed)
            .map_err(|e| Error::Usage(format!("vault key decode: {e}")))?;
        return raw
            .try_into()
            .map_err(|_| Error::Usage("vault seed must be 32 bytes".to_owned()));
    }
    let text = std::fs::read_to_string(path).map_err(|source| Error::IoPath {
        action: "read vault key",
        path: path.to_path_buf(),
        source,
    })?;
    let raw = keys::hex_decode(text.trim())
        .map_err(|e| Error::Usage(format!("vault key must be key TOML or 64 hex chars: {e}")))?;
    raw.try_into()
        .map_err(|_| Error::Usage("vault key must be 32 bytes".to_owned()))
}

fn resolve_rel(base_config: &Path, rel: &Path) -> PathBuf {
    if rel.is_absolute() {
        rel.to_path_buf()
    } else {
        base_config
            .parent()
            .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
            .join(rel)
    }
}

fn default_key_path_for(out_toml: &Path, fallback_stem: &str) -> PathBuf {
    let stem = out_toml
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(fallback_stem);
    let parent = out_toml.parent().filter(|p| !p.as_os_str().is_empty());
    match parent {
        Some(dir) => dir.join(format!("{stem}.key")),
        None => PathBuf::from(format!("{stem}.key")),
    }
}

fn default_device_name() -> String {
    std::fs::read_to_string("/etc/hostname")
        .ok()
        .map(|s| sanitize_name(&s))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "reach-client".to_owned())
}

fn sanitize_name(raw: &str) -> String {
    let clean: String = raw
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(15)
        .collect();
    if clean.is_empty() {
        "reach-peer".to_owned()
    } else {
        clean
    }
}

struct PeerConfigSpec<'a> {
    out_toml: &'a Path,
    key_path: &'a Path,
    iface_raw: &'a str,
    addresses: &'a [String],
    peer_name: &'a str,
    peer_line: &'a str,
    endpoint: &'a str,
    allowed_ips: &'a [String],
}

/// The enrolment-time coverage notice, when pairing just wrote a full tunnel
/// that leaves an address family outside it.
///
/// `Exit` asks for both families — that is what "exit" means — but the reach
/// wire carries one assigned address, so the written tunnel covers only that
/// address's family and `write_peer_config` filters the other family's
/// default-route claim away. The joining operator is the one whose traffic
/// is outside, and enrolment is the moment the boundary is created: saying
/// nothing here is how the gap stayed invisible in production (#67). The
/// offerer side never needs the notice — its peer route is the narrow `/32`
/// or `/128` either way.
fn coverage_notice(capability: &ReachCapability, addresses: &[String]) -> Option<String> {
    if !matches!(capability, ReachCapability::Exit) {
        return None;
    }
    let has_v4 = addresses.iter().any(|a| !a.contains(':'));
    let has_v6 = addresses.iter().any(|a| a.contains(':'));
    let (carried, missing) = match (has_v4, has_v6) {
        (true, false) => ("IPv4", "IPv6"),
        (false, true) => ("IPv6", "IPv4"),
        _ => return None,
    };
    Some(format!(
        "note: this is an {carried}-only full tunnel.\n  \
         Pairing assigned only an {carried} tunnel address, so {missing} traffic does not\n  \
         transit the tunnel — it exits the physical network directly, unless an\n  \
         egress guard is installed to drop it. Reach pairing carries one address\n  \
         family today; `vallum peer add` on a server with {missing} in its overlay\n  \
         enrols both families."
    ))
}

fn write_peer_config(spec: &PeerConfigSpec<'_>) -> Result<(), Error> {
    ensure_parent_dir(spec.out_toml, "create config directory")?;
    let iface = sanitize_name(spec.iface_raw);
    let quoted_addrs = spec
        .addresses
        .iter()
        .map(|a| format!("\"{a}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let has_v4 = spec.addresses.iter().any(|a| !a.contains(':'));
    let has_v6 = spec.addresses.iter().any(|a| a.contains(':'));
    let family_filtered: Vec<&String> = spec
        .allowed_ips
        .iter()
        .filter(|ip| (!ip.contains(':') && has_v4) || (ip.contains(':') && has_v6))
        .collect();
    let effective_allowed: Vec<&str> = if family_filtered.is_empty() {
        spec.allowed_ips.iter().map(String::as_str).collect()
    } else {
        family_filtered.into_iter().map(String::as_str).collect()
    };
    let quoted_allowed = effective_allowed
        .iter()
        .map(|a| format!("\"{a}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let full_tunnel = effective_allowed
        .iter()
        .any(|a| *a == "0.0.0.0/0" || *a == "::/0");
    let fwmark_line = if full_tunnel { "fwmark = 51820\n" } else { "" };
    let dns_line = if full_tunnel {
        "dns = [\"1.1.1.1\", \"9.9.9.9\"]\n"
    } else {
        ""
    };

    let body = format!(
        "[interface]\nname = \"{iface}\"\nprivate_key = \"{}\"\naddresses = [{quoted_addrs}]\nlisten = \"0.0.0.0:0\"\ncontrol = \"{}/{iface}.sock\"\n{fwmark_line}\n[log]\nlevel = \"info\"\n\n[quick]\n{dns_line}table = \"auto\"\n\n[[peer]]\nname = \"{}\"\npublic_key = \"{}\"\nendpoint = \"{}\"\nallowed_ips = [{quoted_allowed}]\npersistent_keepalive = 25\n",
        spec.key_path.display(),
        vallum_config::RUNTIME_DIR,
        spec.peer_name,
        spec.peer_line,
        spec.endpoint,
    );
    toml::from_str::<vallum_config::Config>(&body)
        .map_err(|e| Error::Usage(format!("generated config failed validation: {e}")))?;
    keys::write_private(spec.out_toml, body.as_bytes())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    #![allow(clippy::expect_used)]

    use super::*;

    #[test]
    fn vrc1_and_vrc2_frames_produce_lockstep_upgrade_errors() {
        for magic in [b"VRC1", b"VRC2"] {
            let mut frame = magic.to_vec();
            frame.extend_from_slice(&[0u8; 32]);
            let error =
                mixed_version_error(&frame, "M1 offer").expect("a pre-VRC3 magic is explained");
            let text = error.to_string();
            assert!(text.contains(std::str::from_utf8(magic).unwrap()), "{text}");
            assert!(text.contains("do not interoperate"), "{text}");
            assert!(text.contains("upgrade"), "{text}");
        }
    }

    #[test]
    fn current_and_unknown_frames_are_not_rewritten() {
        let mut vrc3 = b"VRC3".to_vec();
        vrc3.extend_from_slice(&[0u8; 32]);
        assert!(mixed_version_error(&vrc3, "M1 offer").is_none());
        let mut garbage = b"XYZZ".to_vec();
        garbage.extend_from_slice(&[0u8; 32]);
        assert!(
            mixed_version_error(&garbage, "M1 offer").is_none(),
            "unrecognized garbage stays the protocol parser's error"
        );
        assert!(mixed_version_error(b"VR", "M1 offer").is_none());
    }

    fn temp_test_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("vallum-reach-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn mint_identity_uses_kem_only_compatible_with_uapi_syncconf() {
        let dir = temp_test_dir("mint");
        let key_path = dir.join("laptop.key");
        let suite = Suite::PostLatticeDual;
        let (_path, secret, _id) = mint_identity_at(&key_path, &suite, suite.suite_id()).unwrap();
        assert!(
            !secret.signing,
            "Reach must mint kem-only identities (signing = false) to match UAPI syncconf"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn server_candidates_exclude_the_overlay_being_provisioned() {
        let overlay: IpNet = "10.7.0.1/20".parse().unwrap();
        let public =
            vallum_protocol::reach::ReachCandidate::host("107.175.238.82:51820".parse().unwrap());
        let lan =
            vallum_protocol::reach::ReachCandidate::host("192.168.1.10:51820".parse().unwrap());
        let overlay_ep =
            vallum_protocol::reach::ReachCandidate::host("10.7.0.1:51820".parse().unwrap());
        let filtered = filter_overlay_candidates(
            vec![public, overlay_ep, lan],
            std::slice::from_ref(&overlay),
        );
        assert_eq!(filtered, vec![public, lan]);
    }

    #[test]
    fn strict_egress_drops_non_global_peer_candidates_and_allow_keeps_them() {
        use vallum_protocol::reach::ReachCandidate;
        let public = ReachCandidate::host("107.175.238.82:51820".parse().unwrap());
        let lan = ReachCandidate::host("192.168.1.10:51820".parse().unwrap());
        let cgnat = ReachCandidate::host("100.64.0.1:51820".parse().unwrap());
        let ula = ReachCandidate::host("[fd00::1]:51820".parse().unwrap());
        let advertised = vec![public, lan, cgnat, ula];

        // Default posture: the LAN/mesh case probes everything shape-valid.
        assert_eq!(filter_peer_egress(false, &advertised), advertised);

        // Internet-facing posture: only the plausibly global candidate stays
        // probeable — the peer keeps the rest of its advertisement, we simply
        // never steer probes at it.
        assert_eq!(filter_peer_egress(true, &advertised), vec![public]);

        // A purely private advertisement filters honestly to empty; the
        // checklist then reports no direct path instead of probing internal
        // address space.
        assert!(filter_peer_egress(true, &[lan, cgnat, ula]).is_empty());
    }

    #[test]
    fn write_peer_config_filters_ipv6_for_ipv4_only_full_tunnel_and_sets_dns() {
        let dir = temp_test_dir("full");
        let toml_path = dir.join("laptop.toml");
        let key_path = dir.join("laptop.key");
        let suite = Suite::PostLatticeDual;
        let (_kp, _sec, peer_id) = mint_identity_at(&key_path, &suite, suite.suite_id()).unwrap();
        let peer_line = keys::encode_public(suite.suite_id(), &peer_id.to_peer());
        let addrs = vec!["10.7.0.2/20".to_owned()];
        let allowed = vec!["0.0.0.0/0".to_owned(), "::/0".to_owned()];
        write_peer_config(&PeerConfigSpec {
            out_toml: &toml_path,
            key_path: &key_path,
            iface_raw: "laptop",
            addresses: &addrs,
            peer_name: "reach-peer",
            peer_line: &peer_line,
            endpoint: "107.175.238.82:51820",
            allowed_ips: &allowed,
        })
        .unwrap();

        let text = std::fs::read_to_string(&toml_path).unwrap();
        assert!(text.contains("allowed_ips = [\"0.0.0.0/0\"]"));
        assert!(!text.contains("::/0"));
        assert!(text.contains("fwmark = 51820"));
        assert!(text.contains("dns = [\"1.1.1.1\", \"9.9.9.9\"]"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_peer_config_mesh_omits_fwmark_and_dns() {
        let dir = temp_test_dir("mesh");
        let toml_path = dir.join("mesh.toml");
        let key_path = dir.join("mesh.key");
        let suite = Suite::PostLatticeDual;
        let (_kp, _sec, peer_id) = mint_identity_at(&key_path, &suite, suite.suite_id()).unwrap();
        let peer_line = keys::encode_public(suite.suite_id(), &peer_id.to_peer());
        let addrs = vec!["10.7.0.3/20".to_owned()];
        let allowed = vec!["10.7.0.0/20".to_owned()];
        write_peer_config(&PeerConfigSpec {
            out_toml: &toml_path,
            key_path: &key_path,
            iface_raw: "mesh",
            addresses: &addrs,
            peer_name: "reach-peer",
            peer_line: &peer_line,
            endpoint: "107.175.238.82:51820",
            allowed_ips: &allowed,
        })
        .unwrap();

        let text = std::fs::read_to_string(&toml_path).unwrap();
        assert!(text.contains("allowed_ips = [\"10.7.0.0/20\"]"));
        assert!(!text.contains("fwmark"));
        assert!(!text.contains("dns ="));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_exit_pairing_with_only_a_v4_address_produces_the_v6_notice() {
        // The production shape: the capability asked for full coverage and
        // the wire delivered one v4 address. The notice is the enrolment-time
        // half of making that boundary visible.
        let notice = coverage_notice(&ReachCapability::Exit, &["10.7.0.5/20".to_owned()])
            .expect("a one-sided exit tunnel is announced");
        assert!(notice.contains("IPv4-only"), "{notice}");
        assert!(notice.contains("IPv6 traffic does not"), "{notice}");
        assert!(notice.contains("peer add"), "{notice}");
    }

    #[test]
    fn mesh_and_service_pairings_have_no_coverage_notice() {
        // They never claimed the internet, so nothing is missing from them.
        let mesh = ReachCapability::MeshOnly {
            subnet: "10.7.0.0/20".to_owned(),
        };
        assert!(coverage_notice(&mesh, &["10.7.0.5/20".to_owned()]).is_none());
        let service = ReachCapability::ServicePort {
            subnet: "10.7.0.0/20".to_owned(),
            ports: vec![443],
        };
        assert!(coverage_notice(&service, &["10.7.0.5/20".to_owned()]).is_none());
    }

    #[test]
    fn a_dual_family_assignment_or_a_v6_only_one_notice_correctly() {
        // Both families present: nothing to say. Mirror image: the missing
        // family is IPv4, and the notice must not blame IPv6 for it.
        let dual = vec!["10.7.0.5/20".to_owned(), "fd00:7::5/64".to_owned()];
        assert!(coverage_notice(&ReachCapability::Exit, &dual).is_none());
        let v6_only = coverage_notice(&ReachCapability::Exit, &["fd00:7::5/64".to_owned()])
            .expect("a v6-only exit tunnel is announced too");
        assert!(v6_only.contains("IPv6-only"), "{v6_only}");
        assert!(v6_only.contains("IPv4 traffic does not"), "{v6_only}");
    }
}
