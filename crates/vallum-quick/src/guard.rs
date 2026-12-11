// SPDX-License-Identifier: Apache-2.0

//! Egress enforcement: the netfilter guard the leak checker presumes.
//!
//! Policy routing alone cannot keep traffic inside the tunnel. A socket bound
//! to a physical interface (`SO_BINDTODEVICE` — what `ping -I` and
//! `curl --interface` do) fails its lookup against the tunnel table and falls
//! through to the unpremised main-table rule, escaping in the clear. Mullvad's
//! answer — the model the active leak checker (§9.8) is built to verify — is a
//! killswitch at the netfilter output hook. This module is that killswitch.
//!
//! The chain accepts, in order:
//!
//! 1. Traffic egressing `lo` or the tunnel interface itself.
//! 2. Any packet carrying a nonzero fwmark. The mark is the system's own
//!    exemption mechanism: the daemon marks its encrypted egress, other
//!    overlays (Tailscale's 0x80000) mark theirs, and setting a mark takes
//!    `CAP_NET_ADMIN` — an unprivileged process cannot spoof the exemption,
//!    and a privileged one could delete the table anyway. Privilege is the
//!    trust boundary either way, so the mark is the honest line to draw.
//! 3. Packets to destinations that cannot transit the public internet —
//!    RFC1918, link-local, multicast, broadcast, CGNAT, loopback. LAN traffic
//!    routes direct by design (`suppress_prefixlength`), and a packet to a
//!    private destination carries no internet-facing leak however it leaves.
//!
//! Everything else in a family the tunnel claims is dropped. Families the
//! tunnel does not claim are untouched: enforcing an unclaimed family would
//! blackhole traffic the operator never asked the tunnel to carry (the v6
//! coverage question is its own decision — issue #67).

use std::process::Command;

use vallum_config::Config;

use crate::leak_check::has_full_tunnel;

/// The nftables table the whole design lives in. One table, one chain, owned
/// wholesale: apply replaces it atomically and teardown deletes it, so no
/// other ruleset is ever touched.
pub(crate) const TABLE: &str = "vallum-quick-guard";

/// The rendered nftables script for `config`'s full-tunnel claims, or `None`
/// when the tunnel claims neither default route — a split tunnel has no
/// egress posture to enforce, and per-app mode never touches the host.
///
/// Pure: every byte of the enforcement surface is testable without a netlink
/// socket, which is the only way a guard this load-bearing should ship.
pub(crate) fn guard_script(config: &Config, interface: &str) -> Option<String> {
    if config.quick.app_class {
        return None;
    }
    // `table = "off"` is the operator taking host routing into their own
    // hands — enforcement is part of that posture, so it is theirs too.
    if config.quick.table.as_deref() == Some("off") {
        return None;
    }
    let (full_v4, full_v6) = has_full_tunnel(config);
    if !full_v4 && !full_v6 {
        return None;
    }

    let mut chain = String::new();
    chain.push_str(&format!(
        "    oifname \"lo\" accept\n    oifname \"{interface}\" accept\n    meta mark != 0 accept\n"
    ));
    if full_v4 {
        // Every range here shares one property: no public-internet path
        // exists to the destination, so the packet is junk or LAN traffic
        // rather than a leak, whichever interface it leaves by.
        chain.push_str(
            "    ip daddr { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 240.0.0.0/4 } accept\n",
        );
    }
    if full_v6 {
        chain.push_str("    ip6 daddr { ::1/128, fc00::/7, fe80::/10, ff00::/8 } accept\n");
    }
    if full_v4 {
        chain.push_str("    meta nfproto ipv4 drop\n");
    }
    if full_v6 {
        chain.push_str("    meta nfproto ipv6 drop\n");
    }

    Some(format!(
        "table inet {TABLE} {{\n\
         \x20 chain output {{\n\
         \x20   type filter hook output priority filter; policy accept;\n\
         {chain}\
         \x20 }}\n\
         }}\n"
    ))
}

/// Install or refresh the guard atomically.
///
/// `destroy` inside the same transaction is what makes this idempotent:
/// unlike `delete` it does not error when the table is absent, and the `-f`
/// script commits as one kernel transaction — there is no window where a
/// half-written chain enforces anything.
pub(crate) fn apply_guard(
    config: &Config,
    interface: &str,
    dry_run: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let Some(script) = guard_script(config, interface) else {
        return Ok(());
    };
    let transactional = format!("destroy table inet {TABLE}\n{script}");
    if dry_run {
        println!("nft -f - (table inet {TABLE} output guard)");
        return Ok(());
    }
    let mut child = Command::new("nft")
        .args(["-f", "-"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .spawn()
        .map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                "the egress guard needs nftables, and `nft` is not installed. \
                 Install nftables, or the full tunnel refuses to attach rather \
                 than attach unprotected."
                    .to_owned()
            } else {
                format!("spawning nft for the egress guard: {error}")
            }
        })?;
    {
        use std::io::Write;
        let Some(mut stdin) = child.stdin.take() else {
            return Err("nft stdin was not piped".into());
        };
        stdin.write_all(transactional.as_bytes())?;
    }
    let status = child.wait()?;
    if !status.success() {
        return Err(format!("nft egress guard install failed for `{interface}`").into());
    }
    Ok(())
}

/// Whether the guard table exists in the live ruleset — the drift question,
/// asked of the kernel rather than any bookkeeping, for the same reason the
/// route plan is verified against the kernel (issue #63).
pub(crate) fn guard_present() -> bool {
    Command::new("nft")
        .args(["list", "table", "inet", TABLE])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

/// Remove the guard entirely. Absent is success — teardown must converge,
/// not report.
pub(crate) fn remove_guard(dry_run: bool) {
    if dry_run {
        println!("nft delete table inet {TABLE} (if present)");
        return;
    }
    let _ = Command::new("nft")
        .args(["delete", "table", "inet", TABLE])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    fn config(allowed: &str) -> Config {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SERIAL: AtomicU64 = AtomicU64::new(0);
        let unique = format!(
            "vallum-quick-guard-{}-{}",
            std::process::id(),
            SERIAL.fetch_add(1, Ordering::Relaxed)
        );
        let dir = std::env::temp_dir().join(&unique);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("v.toml");
        std::fs::write(
            &path,
            format!(
                "[interface]\n\
                 private_key = \"k\"\n\
                 name = \"h\"\n\
                 addresses = [\"10.8.0.2/24\"]\n\
                 listen = \"0.0.0.0:0\"\n\
                 \n\
                 [[peer]]\n\
                 name = \"p\"\n\
                 endpoint = \"192.0.2.1:51820\"\n\
                 public_key = \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa=\"\n\
                 allowed_ips = [\"{allowed}\"]\n"
            ),
        )
        .unwrap();
        Config::load(&path).unwrap()
    }

    #[test]
    fn a_full_v4_tunnel_enforces_ipv4_and_leaves_ipv6_alone() {
        let script = guard_script(&config("0.0.0.0/0"), "laptop").expect("full tunnel guards");
        assert!(script.contains("meta nfproto ipv4 drop"));
        assert!(!script.contains("meta nfproto ipv6 drop"));
    }

    #[test]
    fn a_dual_stack_tunnel_enforces_both_families() {
        let script = guard_script(&config("::/0"), "laptop").expect("v6 full tunnel guards");
        assert!(script.contains("meta nfproto ipv6 drop"));
    }

    #[test]
    fn the_mark_exemption_is_the_trust_boundary() {
        let script = guard_script(&config("0.0.0.0/0"), "laptop").expect("full tunnel guards");
        assert!(script.contains("meta mark != 0 accept"));
        // And it precedes the drop — order is the semantics.
        assert!(script.find("meta mark").unwrap() < script.find("ipv4 drop").unwrap());
    }

    #[test]
    fn the_tunnel_interface_and_lan_are_exempt() {
        let script = guard_script(&config("0.0.0.0/0"), "laptop").expect("full tunnel guards");
        assert!(script.contains("oifname \"laptop\" accept"));
        assert!(script.contains("192.168.0.0/16"));
        // The exemption list must render as ONE nft line — a string escape
        // that leaks a literal backslash or newline into the output is a
        // script that either fails to parse or parses as something else.
        assert!(script.contains("127.0.0.0/8, 169.254.0.0/16"));
        assert!(!script.contains("\\"));
        // Broadcast and multicast cannot be tunnels either.
        assert!(script.contains("240.0.0.0/4"));
        assert!(script.contains("224.0.0.0/4"));
    }

    #[test]
    fn a_split_tunnel_installs_no_guard() {
        assert!(guard_script(&config("10.9.0.0/24"), "laptop").is_none());
    }

    #[test]
    fn a_manual_table_opts_out_of_enforcement() {
        // `table = "off"` means the operator owns host routing; the guard is
        // part of that posture and ships nothing.
        let mut c = config("0.0.0.0/0");
        c.quick.table = Some("off".to_owned());
        assert!(guard_script(&c, "laptop").is_none());
    }

    #[test]
    fn the_script_is_one_self_contained_table() {
        let script = guard_script(&config("0.0.0.0/0"), "laptop").expect("full tunnel guards");
        assert!(script.starts_with("table inet vallum-quick-guard {"));
        assert!(script.contains("type filter hook output priority filter; policy accept;"));
    }
}
