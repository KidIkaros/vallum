// SPDX-License-Identifier: Apache-2.0

//! Per-account tenancy map inspection and host convergence.
//!
//! The desk owns account membership. This command is the narrow host surface it
//! uses to say so: a JSON map of account groups is validated against the
//! server config, then compiled into Vallum's own nftables table. The daemon
//! stays ignorant of accounts; it only enforces the peer `allowed_ips` it has
//! always enforced.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use clap::Args;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::config::Config;
use crate::error::Error;
use crate::hostnet::{self, HostRange};
use crate::say;

#[derive(Debug, Args)]
pub struct TenancyArgs {
    #[command(subcommand)]
    pub command: TenancyCommand,
}

#[derive(Debug, clap::Subcommand)]
pub enum TenancyCommand {
    /// Print the config's tenancy mode, interface networks, and peer addresses as JSON.
    Inspect(InspectArgs),
    /// Compile the tenancy map into the host forwarding rules.
    Apply(ApplyArgs),
}

#[derive(Debug, Args)]
pub struct InspectArgs {
    /// The server configuration file.
    #[arg(long, value_name = "FILE", default_value = crate::host::paths::DEFAULT_CONFIG)]
    pub config: PathBuf,
}

#[derive(Debug, Args)]
pub struct ApplyArgs {
    /// The server configuration file.
    #[arg(long, value_name = "FILE", default_value = crate::host::paths::DEFAULT_CONFIG)]
    pub config: PathBuf,

    /// The tenancy map. Defaults to `<config-stem>.tenancy.json` beside the config.
    #[arg(long, value_name = "FILE")]
    pub map: Option<PathBuf>,

    /// Print the host steps and change nothing.
    #[arg(long)]
    pub dry_run: bool,

    /// Emit JSON instead of a report.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantGroup {
    pub name: String,
    pub ranges: Vec<HostRange>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantMap {
    groups: Vec<TenantGroup>,
}

impl TenantMap {
    #[must_use]
    pub fn empty() -> Self {
        Self { groups: Vec::new() }
    }

    #[must_use]
    pub fn groups(&self) -> &[TenantGroup] {
        &self.groups
    }

    #[must_use]
    pub fn ranges(&self) -> Vec<Vec<HostRange>> {
        self.groups
            .iter()
            .map(|group| group.ranges.clone())
            .collect()
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireMap {
    version: u8,
    groups: Vec<WireGroup>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireGroup {
    name: String,
    ranges: Vec<String>,
}

/// The state file a config converges from. `srv.toml` uses the sibling
/// `srv.tenancy.json`, so several interfaces on one host do not share state.
#[must_use]
pub fn default_map_path(config: &Path) -> PathBuf {
    let mut path = config.to_path_buf();
    path.set_extension("tenancy.json");
    path
}

fn parse_map(text: &str, path: &Path) -> Result<TenantMap, Error> {
    let wire: WireMap = serde_json::from_str(text).map_err(|error| Error::Invalid {
        path: path.to_path_buf(),
        what: format!("tenancy map is not valid JSON for schema v1: {error}"),
    })?;
    if wire.version != 1 {
        return Err(Error::Invalid {
            path: path.to_path_buf(),
            what: format!(
                "tenancy map version {} is unsupported; this build understands version 1",
                wire.version
            ),
        });
    }
    let mut groups = Vec::new();
    for group in wire.groups {
        if group.name.trim().is_empty() {
            return Err(Error::Invalid {
                path: path.to_path_buf(),
                what: "tenancy map contains a group with an empty name".to_owned(),
            });
        }
        let ranges = group
            .ranges
            .iter()
            .map(|range| HostRange::parse(range))
            .collect::<Result<Vec<_>, _>>()?;
        groups.push(TenantGroup {
            name: group.name,
            ranges,
        });
    }
    Ok(TenantMap { groups })
}

fn interface_networks(config: &Config) -> Result<Vec<IpNet>, Error> {
    let mut texts = config.interface.addresses.clone();
    if let Some(address) = &config.interface.address {
        texts.push(address.clone());
    }
    let mut networks = Vec::new();
    for text in texts {
        let network = IpNet::from_str(&text)
            .map_err(|error| Error::Usage(format!("interface address `{text}`: {error}")))?;
        if !networks.contains(&network) {
            networks.push(network);
        }
    }
    Ok(networks)
}

fn validate_map(map: &TenantMap, networks: &[IpNet], path: &Path) -> Result<(), Error> {
    let own: Vec<IpAddr> = networks.iter().map(IpNet::addr).collect();
    let mut all: Vec<(&str, &HostRange)> = Vec::new();
    for group in map.groups() {
        for range in &group.ranges {
            if !networks.iter().any(|network| {
                network.addr().is_ipv4() == range.start().is_ipv4()
                    && network.contains(&range.start())
                    && network.contains(&range.end())
            }) {
                return Err(Error::Invalid {
                    path: path.to_path_buf(),
                    what: format!(
                        "tenancy range {}-{} in group `{}` is outside the interface networks",
                        range.start(),
                        range.end(),
                        group.name
                    ),
                });
            }
            if own.iter().any(|address| range.contains(*address)) {
                return Err(Error::Invalid {
                    path: path.to_path_buf(),
                    what: format!(
                        "tenancy range {}-{} in group `{}` contains the server's own tunnel address",
                        range.start(),
                        range.end(),
                        group.name
                    ),
                });
            }
            all.push((group.name.as_str(), range));
        }
    }
    for (index, (left_name, left)) in all.iter().enumerate() {
        for (right_name, right) in all.iter().skip(index + 1) {
            if left.overlaps(right) {
                return Err(Error::Invalid {
                    path: path.to_path_buf(),
                    what: format!(
                        "tenancy ranges overlap: `{}` {}-{} and `{}` {}-{}",
                        left_name,
                        left.start(),
                        left.end(),
                        right_name,
                        right.start(),
                        right.end()
                    ),
                });
            }
        }
    }
    Ok(())
}

/// Load and validate the tenancy map for `config`. An absent default map is an
/// empty map — a new account-mode server has no accounts yet. An explicitly
/// named map must exist, because the caller believed it had something to say.
pub fn load_map_for_config(
    config_path: &Path,
    explicit: Option<&Path>,
) -> Result<TenantMap, Error> {
    let map_path = explicit.map_or_else(|| default_map_path(config_path), Path::to_path_buf);
    let config = Config::load(config_path)?;
    let networks = interface_networks(&config)?;
    let text = match std::fs::read_to_string(&map_path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && explicit.is_none() => {
            return Ok(TenantMap::empty())
        }
        Err(error) => {
            return Err(Error::IoPath {
                action: "read tenancy map",
                path: map_path,
                source: error,
            })
        }
    };
    let map = parse_map(&text, &map_path)?;
    validate_map(&map, &networks, &map_path)?;
    Ok(map)
}

#[derive(Serialize)]
struct InspectReport {
    version: u8,
    account_tenancy: bool,
    client_isolation: bool,
    map_path: String,
    addresses: Vec<String>,
    peers: Vec<InspectPeer>,
}

#[derive(Serialize)]
struct InspectPeer {
    name: String,
    allowed_ips: Vec<String>,
}

pub fn inspect(args: &InspectArgs) -> Result<(), Error> {
    let config = Config::load(&args.config)?;
    let report = InspectReport {
        version: 1,
        account_tenancy: config.interface.account_tenancy.unwrap_or(false),
        client_isolation: config.interface.client_isolation.unwrap_or(false),
        map_path: default_map_path(&args.config).display().to_string(),
        addresses: interface_networks(&config)?
            .iter()
            .map(ToString::to_string)
            .collect(),
        peers: config
            .peers
            .iter()
            .map(|peer| InspectPeer {
                name: peer.name.clone(),
                allowed_ips: peer.allowed_ips.clone(),
            })
            .collect(),
    };
    say!(
        "{}",
        serde_json::to_string_pretty(&report).map_err(|error| Error::Usage(error.to_string()))?
    );
    Ok(())
}

#[derive(Serialize)]
struct ApplyReport {
    config: PathBuf,
    map: PathBuf,
    accounts: usize,
    ranges: usize,
    dry_run: bool,
    host_steps: Vec<String>,
}

pub fn apply(args: &ApplyArgs) -> Result<(), Error> {
    let config = Config::load(&args.config)?;
    if !config.interface.account_tenancy.unwrap_or(false) {
        return Err(Error::Precondition(format!(
            "{} does not enable account_tenancy; refusing to replace the forwarding table \
             with a tenancy policy the config does not ask for",
            args.config.display()
        )));
    }
    if config.interface.client_isolation.unwrap_or(false) {
        return Err(Error::Invalid {
            path: args.config.clone(),
            what: "client_isolation and account_tenancy are both true; choose one tenancy model"
                .to_owned(),
        });
    }
    let map_path = args
        .map
        .clone()
        .unwrap_or_else(|| default_map_path(&args.config));
    let map = load_map_for_config(&args.config, args.map.as_deref())?;
    let networks = interface_networks(&config)?;
    let v4: Vec<IpNet> = networks
        .iter()
        .copied()
        .filter(|network| network.addr().is_ipv4())
        .collect();
    let v6: Vec<IpNet> = networks
        .iter()
        .copied()
        .filter(|network| network.addr().is_ipv6())
        .collect();
    let interface = config
        .interface
        .name
        .clone()
        .unwrap_or_else(|| "vallum0".to_owned());
    let steps = hostnet::plan_nat_with_tenancy(
        &v4,
        &v6,
        Some((
            interface.as_str(),
            hostnet::ForwardingTenancy::Account(map.ranges()),
        )),
    );
    let host_steps = hostnet::apply(&steps, args.dry_run)?;
    let range_count = map.groups().iter().map(|group| group.ranges.len()).sum();
    if args.json {
        let report = ApplyReport {
            config: args.config.clone(),
            map: map_path,
            accounts: map.groups().len(),
            ranges: range_count,
            dry_run: args.dry_run,
            host_steps,
        };
        say!(
            "{}",
            serde_json::to_string_pretty(&report)
                .map_err(|error| Error::Usage(format!("json: {error}")))?
        );
    } else {
        say!(
            "tenancy: compiled {} account group(s), {} range(s) into the forwarding table{}",
            map.groups().len(),
            range_count,
            if args.dry_run { " (dry run)" } else { "" }
        );
    }
    Ok(())
}

pub fn tenancy(args: &TenancyArgs) -> Result<(), Error> {
    match &args.command {
        TenancyCommand::Inspect(args) => inspect(args),
        TenancyCommand::Apply(args) => apply(args),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn a_range_parses_and_orders_addresses() {
        let range = HostRange::parse("10.7.0.10-10.7.0.14").unwrap();
        assert!(range.contains("10.7.0.12".parse().unwrap()));
        assert!(!range.contains("10.7.0.15".parse().unwrap()));
        assert!(HostRange::parse("10.7.0.14-10.7.0.10").is_err());
        assert!(HostRange::parse("10.7.0.10-fd00::10").is_err());
    }

    #[test]
    fn a_map_rejects_overlapping_ranges() {
        let dir = std::env::temp_dir().join(format!("vallum-tenancy-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("tenancy.json");
        std::fs::write(
            &path,
            r#"{"version":1,"groups":[
              {"name":"a","ranges":["10.7.0.10-10.7.0.14"]},
              {"name":"b","ranges":["10.7.0.14-10.7.0.18"]}
            ]}"#,
        )
        .unwrap();
        let map = parse_map(&std::fs::read_to_string(&path).unwrap(), &path).unwrap();
        let network = IpNet::from_str("10.7.0.0/24").unwrap();
        let error = validate_map(&map, &[network], &path).unwrap_err();
        assert!(format!("{error:?}").contains("overlap"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
