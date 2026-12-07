// SPDX-License-Identifier: Apache-2.0

//! `vallum forward`: rootless Layer-4 port forwarding and SOCKS5 conduit (`ADR-0042`).

use std::net::{SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use clap::{Args, Subcommand};
use vallum_protocol::sans_io::core::identity::{PeerIdentity, StaticIdentity};
use vallum_protocol::Suite;

use crate::conduit::{
    ConduitCarrierKind, ConduitClientConfig, ConduitServerConfig, RunningConduitClient,
    RunningConduitServer,
};
use crate::{keys, Error};

/// Rootless Layer-4 stream & SOCKS5 conduit over Suite `0x0007` / `0x0006` / `0x0004` / `0x0003` (`ADR-0042`).
#[derive(Debug, Args)]
pub struct ForwardArgs {
    #[command(subcommand)]
    command: ForwardCommand,
}

#[derive(Debug, Subcommand)]
enum ForwardCommand {
    /// Listen as an L4 conduit exit server relaying only `--allow-target` hosts.
    Serve {
        /// This server's private key file (`vallum keygen`).
        #[arg(long, short = 'k', value_name = "FILE")]
        key: PathBuf,
        /// Authorized peer `vallum1:...` public line or file path.
        #[arg(long, value_name = "PUBLIC_OR_FILE")]
        peer: String,
        /// Socket address to listen on (e.g. `0.0.0.0:8443`).
        #[arg(long, default_value = "127.0.0.1:8443")]
        listen: SocketAddr,
        /// Allowed destination `HOST:PORT` targets (repeatable; fail-closed).
        #[arg(long = "allow-target", required = true, value_name = "HOST:PORT")]
        allow_target: Vec<String>,
        /// Outer stream carrier: `tls` (default, TLS 1.3 mimicry) or `tcp`.
        #[arg(long, default_value = "tls")]
        carrier: String,
        /// Outer TLS SNI / self-signed SAN host name.
        #[arg(long, default_value = "localhost")]
        sni: String,
    },
    /// Connect to a `vallum forward serve` endpoint and expose local port forwards or SOCKS5.
    Connect {
        /// This client's private key file (`vallum keygen`).
        #[arg(long, short = 'k', value_name = "FILE")]
        key: PathBuf,
        /// Remote server `vallum1:...` public line or file path.
        #[arg(long, value_name = "PUBLIC_OR_FILE")]
        peer: String,
        /// Remote server `HOST:PORT` endpoint.
        #[arg(long, value_name = "HOST:PORT")]
        endpoint: String,
        /// Local TCP listener address for direct port forwarding (pairs with `--target`).
        #[arg(long, value_name = "ADDR")]
        listen: Option<SocketAddr>,
        /// Remote destination `HOST:PORT` forwarded from `--listen`.
        #[arg(long, value_name = "HOST:PORT")]
        target: Option<String>,
        /// Local RFC 1928 SOCKS5 proxy listen address (e.g. `127.0.0.1:1080`).
        #[arg(long, value_name = "ADDR")]
        socks5: Option<SocketAddr>,
        /// Outer stream carrier: `tls` (default) or `tcp`.
        #[arg(long, default_value = "tls")]
        carrier: String,
        /// Outer TLS SNI hostname.
        #[arg(long, default_value = "localhost")]
        sni: String,
    },
}

/// Dispatch `vallum forward`.
pub fn forward(args: &ForwardArgs, allow_insecure_key: bool) -> Result<(), Error> {
    match &args.command {
        ForwardCommand::Serve {
            key,
            peer,
            listen,
            allow_target,
            carrier,
            sni,
        } => serve(
            key,
            peer,
            *listen,
            allow_target,
            carrier,
            sni,
            allow_insecure_key,
        ),
        ForwardCommand::Connect {
            key,
            peer,
            endpoint,
            listen,
            target,
            socks5,
            carrier,
            sni,
        } => connect(
            key,
            peer,
            endpoint,
            *listen,
            target.as_deref(),
            *socks5,
            carrier,
            sni,
            allow_insecure_key,
        ),
    }
}

fn load_identity_and_peer(
    key_path: &Path,
    peer_arg: &str,
    allow_insecure_key: bool,
) -> Result<(u16, StaticIdentity, PeerIdentity), Error> {
    if let Some(warning) = keys::check_permissions(key_path, allow_insecure_key)? {
        eprintln!("vallum: warning: {warning} (allowed by --allow-insecure-key-permissions)");
    }
    let secret = keys::load_secret(key_path)?;
    let suite = Suite::from_id(secret.suite)
        .map_err(|e| Error::Suite(format!("key suite 0x{:04x}: {e}", secret.suite)))?;
    let identity = keys::identity(&suite, &secret)?;

    let peer_text = if Path::new(peer_arg).is_file() {
        std::fs::read_to_string(peer_arg).map_err(|source| Error::IoPath {
            action: "read peer public key",
            path: PathBuf::from(peer_arg),
            source,
        })?
    } else {
        peer_arg.to_owned()
    };
    let (peer_suite, peer_id) = keys::decode_public(&peer_text)?;
    if peer_suite != secret.suite {
        return Err(Error::Key {
            what: "peer public key suite mismatch".to_owned(),
            why: format!(
                "local key is 0x{:04x}, peer key is 0x{peer_suite:04x}",
                secret.suite
            ),
        });
    }
    Ok((secret.suite, identity, peer_id))
}

fn install_stop_flag() -> Result<Arc<AtomicBool>, Error> {
    let stop = Arc::new(AtomicBool::new(false));
    let _ = signal_hook::flag::register(signal_hook::consts::SIGINT, Arc::clone(&stop));
    let _ = signal_hook::flag::register(signal_hook::consts::SIGTERM, Arc::clone(&stop));
    Ok(stop)
}

fn serve(
    key_path: &Path,
    peer_arg: &str,
    listen: SocketAddr,
    allow_targets: &[String],
    carrier_str: &str,
    sni: &str,
    allow_insecure_key: bool,
) -> Result<(), Error> {
    let carrier = ConduitCarrierKind::parse(carrier_str)?;
    let (suite_id, identity, allowed_peer) =
        load_identity_and_peer(key_path, peer_arg, allow_insecure_key)?;
    let server = RunningConduitServer::start(ConduitServerConfig {
        listen,
        suite_id,
        identity: Arc::new(identity),
        allowed_peer,
        allowed_targets: allow_targets.to_vec(),
        carrier,
        sni: sni.to_owned(),
    })?;

    crate::say!(
        "vallum forward serve ready: listen={} carrier={} suite=0x{:04x} ({}) allow_targets={}",
        server.local_addr(),
        carrier.as_str(),
        suite_id,
        keys::describe_suite(suite_id),
        allow_targets.join(",")
    );

    let stop = install_stop_flag()?;
    while !stop.load(Ordering::Acquire) && server.is_running() {
        thread::sleep(Duration::from_millis(100));
    }
    server.shutdown();
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn connect(
    key_path: &Path,
    peer_arg: &str,
    endpoint_str: &str,
    listen: Option<SocketAddr>,
    target: Option<&str>,
    socks5: Option<SocketAddr>,
    carrier_str: &str,
    sni: &str,
    allow_insecure_key: bool,
) -> Result<(), Error> {
    let carrier = ConduitCarrierKind::parse(carrier_str)?;
    let port_forward = match (listen, target) {
        (Some(l), Some(t)) => Some((l, t.to_owned())),
        (None, None) => None,
        _ => {
            return Err(Error::Usage(
                "`--listen` and `--target` must be provided together".to_owned(),
            ));
        }
    };
    if port_forward.is_none() && socks5.is_none() {
        return Err(Error::Usage(
            "specify `--listen <ADDR> --target <HOST:PORT>` and/or `--socks5 <ADDR>`".to_owned(),
        ));
    }

    let endpoint = endpoint_str
        .to_socket_addrs()
        .map_err(Error::Io)?
        .next()
        .ok_or_else(|| Error::Usage(format!("cannot resolve endpoint `{endpoint_str}`")))?;
    let (suite_id, identity, server_peer) =
        load_identity_and_peer(key_path, peer_arg, allow_insecure_key)?;

    let client = RunningConduitClient::connect(ConduitClientConfig {
        endpoint,
        suite_id,
        identity: Arc::new(identity),
        server_peer,
        carrier,
        sni: sni.to_owned(),
        port_forward,
        socks5_listen: socks5,
    })?;

    crate::say!(
        "vallum forward connect ready: endpoint={} carrier={} suite=0x{:04x} forward={:?} socks5={:?}",
        endpoint,
        carrier.as_str(),
        suite_id,
        client.forward_addr(),
        client.socks5_addr()
    );

    let stop = install_stop_flag()?;
    while !stop.load(Ordering::Acquire) && client.is_running() {
        thread::sleep(Duration::from_millis(100));
    }
    client.shutdown();
    Ok(())
}
