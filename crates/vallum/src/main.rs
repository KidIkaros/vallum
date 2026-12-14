// SPDX-License-Identifier: Apache-2.0

//! The `vallum` command: parse, dispatch, and exit.

use std::process::ExitCode;

use clap::{Args, CommandFactory, Parser, Subcommand};
use vallum::commands::account::AccountArgs;
use vallum::commands::bench::BenchArgs;
use vallum::commands::client::ClientArgs;
use vallum::commands::control::{SetconfArgs, ShowArgs, ShowconfArgs, StopArgs};
use vallum::commands::doctor::DoctorArgs;
use vallum::commands::forward::ForwardArgs;
use vallum::commands::identity::IdentityArgs;
use vallum::commands::import::ImportArgs;
use vallum::commands::keys::{KeygenArgs, OpenTicketArgs, PubkeyArgs};
use vallum::commands::metrics::MetricsArgs;
use vallum::commands::peer::PeerArgs;
use vallum::commands::policy::PolicyArgs;
use vallum::commands::reach::ReachArgs;
use vallum::commands::run::RunArgs;
use vallum::commands::sandbox::SandboxArgs;
use vallum::commands::server::ServerArgs;
use vallum::commands::setup::SetupArgs;
use vallum::commands::status::StatusArgs;
use vallum::commands::support_bundle::SupportBundleArgs;
use vallum::commands::tenancy::TenancyArgs;
#[cfg(feature = "tui")]
use vallum::commands::tui::TuiArgs;
use vallum::commands::uninstall::UninstallArgs;
use vallum::commands::{
    account, bench, client, control, doctor, forward, identity, import, keys, metrics, peer,
    policy, reach, run, sandbox, server, setup, status, support_bundle, tenancy, uninstall,
};
use vallum::Error;

#[derive(Parser)]
#[command(
    name = "vallum",
    version = concat!(env!("CARGO_PKG_VERSION"), " (linux-only, experimental-pq)"),
    about = "Vallum — hybrid post-quantum layer-3 tunnel",
    long_about = "A hybrid post-quantum VPN. `vallum reach` pairs two machines directly \
                  with a 3-word phrase and writes their configs — no server needed when \
                  they share a network. `vallum setup --server` prepares a reachable host \
                  as a server (key, config, forwarding, firewall, NAT, service), and \
                  `vallum join <ticket>` or `vallum setup --client-config` enrols a client.\n\n\
                  The daemon is Linux-only this release; see docs/deployment/server.md.\n\n\
                  Security Notice: Post-quantum primitives rely on origin-crypto-sdk \
                  (EXPERIMENTAL — NOT FOR PRODUCTION USE). Vallum employs a \
                  post-lattice-dual design (X25519 + sntrup761 + HQC-128 dual-KDF, \
                  suite 0x0006)."
)]
struct Cli {
    /// Absent means "tell me what this machine can be", not an error.
    #[command(subcommand)]
    command: Option<Command>,

    /// Use a private key file that its group or the world can read.
    ///
    /// Refused by default: a key that someone else can read is not private, and
    /// a warning in a log is not a control. Pass this only when the exposure is
    /// deliberate — a sealed volume, a test fixture — and note that the warning
    /// is still logged.
    #[arg(long, global = true)]
    allow_insecure_key_permissions: bool,
}

#[derive(Subcommand)]
enum Command {
    /// Set this machine up as a server, or as a client.
    Setup(SetupArgs),
    /// Zero-trust 3-word pairing, validated direct-path discovery, DNS, or rendezvous serving.
    Reach(ReachArgs),
    /// Run the tunnel described by a configuration file.
    Run(RunArgs),
    /// Rootless Layer-4 port forwarding and SOCKS5 conduit (`ADR-0042`).
    Forward(ForwardArgs),
    /// Generate a private key, and print the public line for a peer.
    Keygen(KeygenArgs),
    /// Print the public line for an existing private key.
    Pubkey(PubkeyArgs),
    /// Open a join ticket sealed to this device's key (device-pull, ADR-0049).
    OpenTicket(OpenTicketArgs),
    /// Generate a 32-byte preshared key as 64 hex characters.
    Genpsk,
    /// Show a running daemon's device and peers.
    Show(ShowArgs),
    /// Apply a configuration file, replacing every peer.
    Setconf(SetconfArgs),
    /// Add the peers from a configuration file.
    Addconf(SetconfArgs),
    /// Apply only the differences between a config and the running daemon.
    Syncconf(SetconfArgs),
    /// Export a running daemon as a config (secrets are not included).
    Showconf(ShowconfArgs),
    /// Ask a running daemon to stop, and wait for its acknowledgement.
    Stop(StopArgs),
    /// Emergency brake: drop the kill switch, withdraw tunnel routes, and restore normal internet.
    Panic,
    /// Measure the data plane's seal/open cost on this host.
    Bench(BenchArgs),
    /// Check the platform, config, control socket, and helper tools.
    Doctor(DoctorArgs),
    /// Block egress outside a tunnel, or report and remove the block.
    Policy(PolicyArgs),
    /// Report whether traffic is in the tunnel, blocked, or leaking.
    Status(StatusArgs),
    /// Read this config's desk account: plan, status, expiry, and usage.
    Account(AccountArgs),
    /// Prepare this host to be a tunnel server.
    Server(ServerArgs),
    /// Disconnect and remove a client tunnel installed by `vallum setup`.
    Client(ClientArgs),
    /// Enrol this machine with the one-time ticket `vallum peer invite` printed.
    Join(JoinArgs),
    /// Enrol, list, inspect, and remove peers.
    Peer(PeerArgs),
    /// Inspect or apply per-account tenancy forwarding policy.
    Tenancy(TenancyArgs),
    /// Print the daemon's state as Prometheus metrics.
    Metrics(MetricsArgs),
    /// Collect the files a support conversation would ask for.
    SupportBundle(SupportBundleArgs),
    /// Issue, sign, verify, and inspect identity documents.
    Identity(IdentityArgs),
    /// Import a client `.vallum-bundle` file.
    ImportBundle(ImportArgs),
    /// Answer token-gated enrolment requests (runs as its own service).
    EnrollServe(EnrollServeArgs),
    /// Answer tailnet name queries on this server's overlay address
    /// (ADR-0068 — runs as its own service, `vallum-names@<interface>`).
    Names(NamesArgs),
    /// Mesh commands: the coordination board and the client agent
    /// (ADR-0069 — run as their own services, `vallum-mesh@` /
    /// `vallum-mesh-agent@`).
    Mesh(MeshArgs),
    /// Operate a tunnel in a terminal dashboard.
    #[cfg(feature = "tui")]
    Tui(TuiArgs),
    /// Remove everything the installer and setup put on this host.
    Uninstall(UninstallArgs),
    /// Print the syscall allow-list the daemon installs after the privilege drop.
    Sandbox(SandboxArgs),
    /// Print a shell completion script.
    Completions(CompletionsArgs),
}

#[derive(Debug, Args)]
struct JoinArgs {
    /// The `vallum1-join:…` ticket `vallum peer invite` printed on the server.
    /// It carries the responder address, invite id, token, and server
    /// fingerprint in one string — there are no other flags to get right.
    ///
    /// Pass `-` to read the ticket from stdin instead: the single-use token
    /// inside it then stays out of `ps` and out of the shell's history. A
    /// pasted `vallum://join?ticket=…` URI — the desk's connect button —
    /// unwraps to the same ticket, on stdin or as the argument.
    #[arg(value_name = "TICKET")]
    ticket: String,

    /// The name this machine's config files take. Defaults to the name the
    /// invite was minted for.
    #[arg(long, value_name = "NAME")]
    name: Option<String>,

    /// Enrol with a key this device already generated (`vallum keygen`),
    /// instead of generating a fresh one. Required to redeem a **pinned**
    /// invite (`peer invite --public-key`, ADR-0047): the responder accepts
    /// only the key the invite was bound to. The private half never leaves
    /// this machine.
    #[arg(long, value_name = "FILE")]
    key: Option<std::path::PathBuf>,

    /// The suite a freshly generated key is minted under (id or name).
    /// Must match the server's key suite. Defaults to `post-lattice-dual`;
    /// use `decaf448-dual` for 0x0007, `post-lattice` for 0x0004, or `tri-hybrid` for 0x0003.
    #[arg(long, default_value = vallum::keys::DEFAULT_SUITE_NAME, value_name = "ID")]
    suite: String,

    /// Print every step and change nothing.
    #[arg(long)]
    dry_run: bool,
}

#[derive(Debug, Args)]
struct EnrollServeArgs {
    /// The configuration file whose `[enroll]` section governs the responder.
    #[arg(long, value_name = "FILE", default_value = vallum::host::paths::DEFAULT_CONFIG)]
    config: std::path::PathBuf,
}

#[derive(Debug, Args)]
struct NamesArgs {
    /// The server configuration whose `[[peer]]` entries are the zone data.
    #[arg(long, value_name = "FILE", default_value = vallum::host::paths::DEFAULT_CONFIG)]
    config: std::path::PathBuf,
}

#[derive(Debug, Args)]
struct MeshArgs {
    #[command(subcommand)]
    command: MeshCommand,
}

#[derive(Debug, clap::Subcommand)]
enum MeshCommand {
    /// Serve the coordination board on this server's overlay address —
    /// the membership distribution point, reachable only through the tunnel.
    Serve(MeshServeArgs),
    /// Publish presence and poll the peer set as a client — the agent that
    /// pins fingerprints and records machine-consumable mesh state.
    Agent(MeshAgentArgs),
}

#[derive(Debug, Args)]
struct MeshServeArgs {
    /// The server configuration whose `[[peer]]` entries are the membership.
    #[arg(long, value_name = "FILE", default_value = vallum::host::paths::DEFAULT_CONFIG)]
    config: std::path::PathBuf,
}

#[derive(Debug, Args)]
struct MeshAgentArgs {
    /// The client configuration carrying `[mesh] board` and this peer's key.
    #[arg(long, value_name = "FILE", default_value = vallum::host::paths::DEFAULT_CONFIG)]
    config: std::path::PathBuf,
    /// Publish/poll interval in seconds.
    #[arg(long, value_name = "SECS", default_value = "20")]
    interval: u64,
}

#[derive(Debug, Args)]
struct CompletionsArgs {
    /// The shell to generate for.
    #[arg(value_enum)]
    shell: clap_complete::Shell,
}

fn main() -> ExitCode {
    let raw_args: Vec<String> = std::env::args().collect();
    if let Some(signpost) = setup::removed_remote_signpost(&raw_args) {
        eprintln!("error: {signpost}");
        return ExitCode::from(2);
    }
    let cli = Cli::parse_from(raw_args);
    let Some(command) = cli.command else {
        // A wall of twenty subcommands is not an answer to "what now?".
        // A wall of twenty subcommands is not an answer to "what now?" - and
        // the answer must be the same one `vallum setup` gives, in the same
        // order, or a user gets two different instructions.
        println!("{}", setup::guidance_text());
        return ExitCode::SUCCESS;
    };
    let outcome = match command {
        Command::Setup(mut args) => {
            args.allow_insecure_key_permissions = cli.allow_insecure_key_permissions;
            setup::setup(&args)
        }
        Command::Reach(args) => reach::run(&args, cli.allow_insecure_key_permissions),
        Command::EnrollServe(args) => vallum::enroll::serve(&args.config),
        Command::Names(args) => vallum::names::serve(&args.config),
        Command::Mesh(args) => match &args.command {
            MeshCommand::Serve(serve) => vallum::mesh::serve::serve(&serve.config),
            MeshCommand::Agent(agent) => vallum::mesh::run_agent(
                &agent.config,
                std::time::Duration::from_secs(agent.interval),
            ),
        },
        Command::Run(args) => run::run(&args, cli.allow_insecure_key_permissions),
        Command::Forward(args) => forward::forward(&args, cli.allow_insecure_key_permissions),
        Command::Keygen(args) => keys::keygen(&args),
        Command::Pubkey(args) => keys::pubkey(&args, cli.allow_insecure_key_permissions),
        Command::OpenTicket(args) => keys::open_ticket(&args, cli.allow_insecure_key_permissions),
        Command::Genpsk => keys::genpsk(),
        Command::Show(args) => control::show(&args),
        Command::Setconf(args) => control::setconf(&args, true),
        Command::Addconf(args) => control::setconf(&args, false),
        Command::Syncconf(args) => control::syncconf(&args).map(|report| {
            if report.is_noop() {
                vallum::say!("configuration already in sync with running daemon");
            } else {
                vallum::say!(
                    "configuration synced: {} added, {} updated, {} removed{}",
                    report.added_peers,
                    report.updated_peers,
                    report.removed_peers,
                    if report.device_changed {
                        " (device settings updated)"
                    } else {
                        ""
                    }
                );
            }
        }),
        Command::Showconf(args) => control::showconf(&args),
        Command::Stop(args) => control::stop(&args),
        Command::Panic => control::panic(),
        Command::Bench(args) => bench::bench(&args),
        Command::Doctor(args) => doctor::doctor(&args, cli.allow_insecure_key_permissions),
        Command::Policy(args) => policy::policy(&args),
        Command::Status(args) => status::status(&args),
        Command::Account(args) => account::account(&args),
        Command::Server(args) => server::server(&args),
        Command::Client(args) => client::client(&args),
        Command::Join(args) => setup::setup(&SetupArgs {
            server: false,
            client: None,
            client_config: None,
            allow_shipped_key: false,
            no_service: false,
            expect_server: None,
            yes: false,
            endpoint: None,
            address: None,
            listen: "0.0.0.0:51820".to_owned(),
            name: args.name.clone(),
            join: Some(args.ticket.clone()),
            key: args.key.clone(),
            suite: args.suite.clone(),
            allow_insecure_key_permissions: cli.allow_insecure_key_permissions,
            token: None,
            invite_id: None,
            front_url: None,
            front_host: None,
            expect: None,
            enroll: false,
            dry_run: args.dry_run,
            via_join_command: true,
        }),
        Command::Peer(args) => peer::peer(&args),
        Command::Tenancy(args) => tenancy::tenancy(&args),
        Command::Metrics(args) => metrics::metrics(&args),
        Command::SupportBundle(args) => support_bundle::support_bundle(&args),
        Command::Sandbox(args) => sandbox::list(&args),
        Command::Identity(args) => identity::identity(&args),
        Command::ImportBundle(args) => import::import(&args),
        Command::Uninstall(args) => uninstall::uninstall(&args),
        #[cfg(feature = "tui")]
        Command::Tui(args) => vallum::commands::tui::run(&args),
        Command::Completions(args) => {
            clap_complete::generate(
                args.shell,
                &mut Cli::command(),
                "vallum",
                &mut std::io::stdout(),
            );
            Ok(())
        }
    };
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::BrokenPipe => {
            ExitCode::SUCCESS
        }
        // A precondition that was not met attempted nothing, and a partial run
        // names what is already in place. Automation distinguishes them.
        Err(Error::Precondition(message)) => {
            eprintln!("vallum: {message}");
            ExitCode::from(2)
        }
        Err(Error::Partial(message)) => {
            eprintln!("vallum: {message}");
            ExitCode::from(3)
        }
        Err(error) => {
            eprintln!("vallum: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::*;

    /// ADR-0047 §3: a pinned invite is redeemed with the key the device
    /// generated *before* enrolment, so `join` must accept that key file
    /// instead of always generating a fresh one.
    #[test]
    fn join_accepts_a_key_file_for_pinned_enrolment() {
        let cli = Cli::try_parse_from([
            "vallum",
            "join",
            "vallum1-join:203.0.113.9:51922/u0001-agent/id/token/fp",
            "--key",
            "/tmp/device.key",
        ])
        .expect("join --key must parse");
        match cli.command {
            Some(Command::Join(args)) => {
                assert_eq!(
                    args.key.as_deref(),
                    Some(std::path::Path::new("/tmp/device.key"))
                );
            }
            _ => panic!("expected a join command"),
        }
    }

    #[test]
    fn join_without_a_key_still_parses() {
        let cli = Cli::try_parse_from(["vallum", "join", "vallum1-join:h:1/n/i/t/f"])
            .expect("the unpinned path must keep working");
        match cli.command {
            Some(Command::Join(args)) => assert!(args.key.is_none()),
            _ => panic!("expected a join command"),
        }
    }

    /// The ticket is a bearer secret and `join -` keeps it out of argv, so a
    /// stranger must be able to discover the stdin path where they need it:
    /// in the command's own help.
    #[test]
    fn join_help_documents_the_stdin_path() {
        use clap::CommandFactory;
        let cli = Cli::command();
        let join = cli
            .find_subcommand("join")
            .expect("the join subcommand is registered");
        let mut help = Vec::new();
        join.clone().write_long_help(&mut help).unwrap();
        let help = String::from_utf8(help).unwrap();
        assert!(
            help.contains("stdin"),
            "`vallum join --help` must document the `-` stdin path, got:\n{help}"
        );
        assert!(
            help.contains("vallum://join"),
            "`vallum join --help` must document the desk URI paste, got:\n{help}"
        );
    }
}
