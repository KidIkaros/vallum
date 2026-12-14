// SPDX-License-Identifier: Apache-2.0

//! CLI-level confirmation-gate regression tests for Vallum Reach.
//!
//! The sans-I/O exchange tests prove that `UnconfirmedReachOutcome` withholds
//! key material. This test proves the product's actual terminal behaviour:
//! piped/non-interactive phrase pairing refuses before config write, while an
//! explicit `--yes` automation opt-in completes the same VRC3 pairing.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::io::{BufRead, BufReader, Read};
use std::net::{Ipv4Addr, TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_vallum"))
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "vallum-reach-cli-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn test_ipv4() -> Option<Ipv4Addr> {
    let probe = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    probe.connect((Ipv4Addr::new(192, 0, 2, 1), 9)).ok()?;
    match probe.local_addr().ok()?.ip() {
        std::net::IpAddr::V4(ip)
            if !ip.is_loopback() && !ip.is_unspecified() && !ip.is_link_local() =>
        {
            Some(ip)
        }
        _ => None,
    }
}

struct CapturedChild {
    child: Child,
    lines: Arc<Mutex<Vec<String>>>,
    stdin: Option<std::process::ChildStdin>,
}

impl CapturedChild {
    fn spawn(command: &mut Command) -> Self {
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = command.spawn().expect("spawn reach cli process");
        let lines = Arc::new(Mutex::new(Vec::new()));
        if let Some(stdout) = child.stdout.take() {
            capture_lines(stdout, Arc::clone(&lines));
        }
        if let Some(stderr) = child.stderr.take() {
            capture_lines(stderr, Arc::clone(&lines));
        }
        Self {
            child,
            lines,
            stdin: None,
        }
    }

    /// Spawn with a piped stdin the test keeps — the machine-driver contract
    /// of `--confirm-stdin` rather than an inherited non-terminal.
    fn spawn_driven(command: &mut Command) -> Self {
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command.spawn().expect("spawn reach cli process");
        let lines = Arc::new(Mutex::new(Vec::new()));
        if let Some(stdout) = child.stdout.take() {
            capture_lines(stdout, Arc::clone(&lines));
        }
        if let Some(stderr) = child.stderr.take() {
            capture_lines(stderr, Arc::clone(&lines));
        }
        let stdin = child.stdin.take();
        Self {
            child,
            lines,
            stdin,
        }
    }

    fn answer(&mut self, text: &str) {
        use std::io::Write;
        let stdin = self.stdin.as_mut().expect("driven child has stdin");
        stdin
            .write_all(text.as_bytes())
            .expect("write confirmation answer");
        stdin.flush().expect("flush confirmation answer");
    }

    fn output(&self) -> String {
        self.lines.lock().unwrap().join("\n")
    }

    fn wait_line(&self, needle: &str, timeout: Duration) -> Option<String> {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if let Some(line) = self
                .lines
                .lock()
                .unwrap()
                .iter()
                .find(|line| line.contains(needle))
                .cloned()
            {
                return Some(line);
            }
            thread::sleep(Duration::from_millis(25));
        }
        None
    }

    fn wait_status(&mut self, timeout: Duration) -> Option<ExitStatus> {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if let Ok(Some(status)) = self.child.try_wait() {
                return Some(status);
            }
            thread::sleep(Duration::from_millis(25));
        }
        None
    }
}

impl Drop for CapturedChild {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn capture_lines(pipe: impl Read + Send + 'static, lines: Arc<Mutex<Vec<String>>>) {
    thread::spawn(move || {
        for line in BufReader::new(pipe).lines() {
            match line {
                Ok(line) => lines.lock().unwrap().push(line),
                Err(_) => break,
            }
        }
    });
}

fn ephemeral_loopback_port() -> u16 {
    for _ in 0..32 {
        let Ok(udp) = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)) else {
            continue;
        };
        let port = udp.local_addr().unwrap().port();
        drop(udp);
        if let Ok(tcp) = TcpListener::bind((Ipv4Addr::LOCALHOST, port)) {
            drop(tcp);
            return port;
        }
    }
    panic!("no loopback port available for the test rendezvous")
}

fn wait_for_rendezvous(port: u16) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if TcpStream::connect_timeout(
            &std::net::SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
            Duration::from_millis(100),
        )
        .is_ok()
        {
            return;
        }
        thread::sleep(Duration::from_millis(50));
    }
    panic!("test rendezvous did not start on 127.0.0.1:{port}");
}

struct PairPaths {
    offer_out: PathBuf,
    offer_key: PathBuf,
    join_out: PathBuf,
    join_key: PathBuf,
}

fn spawn_pair(
    dir: &std::path::Path,
    port: u16,
    label: &str,
    yes: bool,
) -> (CapturedChild, CapturedChild, PairPaths, String) {
    spawn_pair_mode(dir, port, label, yes, false)
}

#[allow(clippy::too_many_lines)]
fn spawn_pair_mode(
    dir: &std::path::Path,
    port: u16,
    label: &str,
    yes: bool,
    driven: bool,
) -> (CapturedChild, CapturedChild, PairPaths, String) {
    let paths = PairPaths {
        offer_out: dir.join(format!("{label}-offer.toml")),
        offer_key: dir.join(format!("{label}-offer.key")),
        join_out: dir.join(format!("{label}-join.toml")),
        join_key: dir.join(format!("{label}-join.key")),
    };
    let mut offer_cmd = bin();
    offer_cmd.args([
        "reach",
        "--rendezvous",
        &format!("127.0.0.1:{port}"),
        "--suite",
        "tri-hybrid",
        "--name",
        &format!("{label}-offer"),
        "--out",
    ]);
    offer_cmd.arg(&paths.offer_out);
    offer_cmd.arg("--key-out");
    offer_cmd.arg(&paths.offer_key);
    offer_cmd.args(["--no-lan", "--timeout", "20"]);
    if yes {
        offer_cmd.arg("--yes");
    }
    if driven {
        offer_cmd.arg("--confirm-stdin");
    }
    let offerer = if driven {
        CapturedChild::spawn_driven(&mut offer_cmd)
    } else {
        CapturedChild::spawn(&mut offer_cmd)
    };

    let phrase_line = offerer
        .wait_line("Reach phrase:", Duration::from_secs(8))
        .unwrap_or_else(|| panic!("offerer did not print a phrase\n{}", offerer.output()));
    let phrase = phrase_line
        .split("Reach phrase:")
        .nth(1)
        .expect("phrase line has a value")
        .trim()
        .to_owned();

    let mut join_cmd = bin();
    join_cmd.arg("reach").arg(&phrase).args([
        "--rendezvous",
        &format!("127.0.0.1:{port}"),
        "--suite",
        "tri-hybrid",
        "--name",
        &format!("{label}-join"),
        "--out",
    ]);
    join_cmd.arg(&paths.join_out);
    join_cmd.arg("--key-out");
    join_cmd.arg(&paths.join_key);
    join_cmd.args(["--no-lan", "--timeout", "20"]);
    if yes {
        join_cmd.arg("--yes");
    }
    if driven {
        join_cmd.arg("--confirm-stdin");
    }
    let joiner = if driven {
        CapturedChild::spawn_driven(&mut join_cmd)
    } else {
        CapturedChild::spawn(&mut join_cmd)
    };
    (offerer, joiner, paths, phrase)
}

#[test]
fn reach_cli_refuses_noninteractive_phrase_pairing_but_explicit_yes_completes() {
    if test_ipv4().is_none() {
        eprintln!("skipping: no usable non-loopback IPv4 interface");
        return;
    }
    let dir = scratch("gate");
    let port = ephemeral_loopback_port();
    let mut rendezvous_cmd = bin();
    rendezvous_cmd.args([
        "reach",
        "rendezvous",
        "--listen",
        &format!("127.0.0.1:{port}"),
    ]);
    let rendezvous = CapturedChild::spawn(&mut rendezvous_cmd);
    wait_for_rendezvous(port);

    // First: stdin/stdout are pipes here, exactly like the GUI and shell-script
    // invocation paths. The security gate must refuse before either config is
    // written, even though the cryptographic exchange itself can complete.
    let (mut offerer, mut joiner, refused_paths, _) = spawn_pair(&dir, port, "refused", false);
    let offer_status = offerer
        .wait_status(Duration::from_secs(20))
        .expect("noninteractive offerer did not exit");
    let join_status = joiner
        .wait_status(Duration::from_secs(20))
        .expect("noninteractive joiner did not exit");
    assert!(!offer_status.success());
    assert!(!join_status.success());
    for (label, proc) in [("offerer", &offerer), ("joiner", &joiner)] {
        assert!(
            proc.output().contains("requires interactive confirmation"),
            "{label} did not explain the confirmation refusal\n{}",
            proc.output()
        );
    }
    assert!(
        !refused_paths.offer_out.exists() && !refused_paths.join_out.exists(),
        "a refused pairing wrote a config"
    );
    drop(offerer);
    drop(joiner);

    // Second: the explicit automation escape hatch is still available, and both
    // sides observe the same spark before the direct VRP2 path is selected.
    let (mut offerer, mut joiner, accepted_paths, _) = spawn_pair(&dir, port, "yes", true);
    let offer_status = offerer
        .wait_status(Duration::from_secs(25))
        .expect("--yes offerer did not exit");
    let join_status = joiner
        .wait_status(Duration::from_secs(25))
        .expect("--yes joiner did not exit");
    assert!(
        offer_status.success(),
        "offerer failed\n{}",
        offerer.output()
    );
    assert!(join_status.success(), "joiner failed\n{}", joiner.output());
    assert!(accepted_paths.offer_out.exists());
    assert!(accepted_paths.join_out.exists());

    // The migration composition's input artifact (product ADR-0064, D1): each
    // pairing writes its half of the path-key state beside the config it just
    // produced — mirrored roles on the two hosts. Without these, roaming
    // stays fail-closed for a reach-paired peer, which is the whole point of
    // having paired.
    for (config, expect_offerer) in [
        (&accepted_paths.offer_out, true),
        (&accepted_paths.join_out, false),
    ] {
        let state_path = vallum::reach::state::path_for_config(config);
        assert!(
            state_path.exists(),
            "pairing did not persist its reach state beside {}",
            config.display()
        );
        let text = std::fs::read_to_string(&state_path).expect("read reach state");
        assert!(text.contains("schema = 1"), "state schema missing");
        let role_line = text
            .lines()
            .find(|line| line.starts_with("role = "))
            .expect("state has a role");
        let want = if expect_offerer {
            "\"offerer\""
        } else {
            "\"joiner\""
        };
        assert!(
            role_line.contains(want),
            "wrong role in {}: {role_line}",
            state_path.display()
        );
    }

    let offer_output = offerer.output();
    let join_output = joiner.output();
    let offer_spark = offer_output
        .lines()
        .find_map(|line| line.strip_prefix("Confirmation spark:").map(str::trim))
        .expect("offerer spark")
        .to_owned();
    let join_spark = join_output
        .lines()
        .find_map(|line| line.strip_prefix("Confirmation spark:").map(str::trim))
        .expect("joiner spark")
        .to_owned();
    assert_eq!(offer_spark, join_spark);
    assert!(offerer.output().contains("Traversal resolved"));
    assert!(joiner.output().contains("Traversal resolved"));

    drop(offerer);
    drop(joiner);
    drop(rendezvous);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Extract the spark value from a `Confirmation spark:` line.
fn spark_of(output: &str) -> Option<String> {
    output
        .lines()
        .find_map(|line| line.strip_prefix("Confirmation spark:").map(str::trim))
        .map(str::to_owned)
}

#[test]
fn reach_cli_confirm_stdin_driver_completes_only_after_matching_sparks() {
    if test_ipv4().is_none() {
        eprintln!("skipping: no usable non-loopback IPv4 interface");
        return;
    }
    let dir = scratch("driven");
    let port = ephemeral_loopback_port();
    let mut rendezvous_cmd = bin();
    rendezvous_cmd.args([
        "reach",
        "rendezvous",
        "--listen",
        &format!("127.0.0.1:{port}"),
    ]);
    let rendezvous = CapturedChild::spawn(&mut rendezvous_cmd);
    wait_for_rendezvous(port);

    // The machine-driver ceremony: stdin is a pipe the test holds open, exactly
    // the shape the console uses. The driver must see both sparks, compare
    // them itself, and only then write the answer.
    let (mut offerer, mut joiner, paths, _) = spawn_pair_mode(&dir, port, "driven", false, true);

    let offer_spark_line = offerer
        .wait_line("Confirmation spark:", Duration::from_secs(20))
        .unwrap_or_else(|| panic!("offerer never reached confirmation\n{}", offerer.output()));
    let join_spark_line = joiner
        .wait_line("Confirmation spark:", Duration::from_secs(20))
        .unwrap_or_else(|| panic!("joiner never reached confirmation\n{}", joiner.output()));
    let offer_spark = spark_of(&offer_spark_line).expect("offerer spark value");
    let join_spark = spark_of(&join_spark_line).expect("joiner spark value");
    assert_eq!(
        offer_spark, join_spark,
        "the driver observed mismatched sparks before answering"
    );

    // Both sides get the affirmative answer only after the comparison.
    offerer.answer("yes\n");
    joiner.answer("yes\n");

    let offer_status = offerer
        .wait_status(Duration::from_secs(25))
        .expect("driven offerer did not exit");
    let join_status = joiner
        .wait_status(Duration::from_secs(25))
        .expect("driven joiner did not exit");
    assert!(
        offer_status.success(),
        "driven offerer failed\n{}",
        offerer.output()
    );
    assert!(
        join_status.success(),
        "driven joiner failed\n{}",
        joiner.output()
    );
    assert!(paths.offer_out.exists());
    assert!(paths.join_out.exists());
    drop(offerer);
    drop(joiner);

    // The negative half: a driver that answers `no` must fail the ceremony on
    // both sides with no config written — the GUI's "they don't match" path.
    let (mut offerer, mut joiner, refused, _) = spawn_pair_mode(&dir, port, "no", false, true);
    offerer
        .wait_line("Confirmation spark:", Duration::from_secs(20))
        .unwrap_or_else(|| panic!("offerer never reached confirmation\n{}", offerer.output()));
    joiner
        .wait_line("Confirmation spark:", Duration::from_secs(20))
        .unwrap_or_else(|| panic!("joiner never reached confirmation\n{}", joiner.output()));
    offerer.answer("no\n");
    joiner.answer("no\n");
    let offer_status = offerer
        .wait_status(Duration::from_secs(20))
        .expect("rejecting offerer did not exit");
    let join_status = joiner
        .wait_status(Duration::from_secs(20))
        .expect("rejecting joiner did not exit");
    assert!(!offer_status.success());
    assert!(!join_status.success());
    for (label, proc) in [("offerer", &offerer), ("joiner", &joiner)] {
        assert!(
            proc.output().contains("not affirmatively matched"),
            "{label} did not report the rejection\n{}",
            proc.output()
        );
    }
    assert!(
        !refused.offer_out.exists() && !refused.join_out.exists(),
        "a rejected pairing wrote a config"
    );

    drop(offerer);
    drop(joiner);
    drop(rendezvous);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The zero-infrastructure pairing: two workstations, one shared LAN, no
/// rendezvous anywhere. The offerer's beacon is the only introduction, the
/// mailbox is served by the offerer itself, and the written configs must be
/// the durable product artifact — real host overlay addresses, real listen
/// ports, endpoints that survive the pairing process exiting.
#[test]
fn reach_cli_lan_direct_pairs_with_zero_rendezvous_and_writes_durable_configs() {
    if test_ipv4().is_none() {
        eprintln!("skipping: no usable non-loopback IPv4 interface");
        return;
    }
    let dir = scratch("lan-direct");
    let paths = PairPaths {
        offer_out: dir.join("lan-offer.toml"),
        offer_key: dir.join("lan-offer.key"),
        join_out: dir.join("lan-join.toml"),
        join_key: dir.join("lan-join.key"),
    };

    // No `--rendezvous` flag at all here would resolve the default wingman-vps
    // — `none` is what makes the test hermetic and proves the zero-VPS shape:
    // everything the pairing needs is produced by the two workstations.
    let mut offer_cmd = bin();
    offer_cmd.args([
        "reach",
        "--rendezvous",
        "none",
        "--suite",
        "tri-hybrid",
        "--name",
        "lan-offer",
        "--out",
    ]);
    offer_cmd.arg(&paths.offer_out);
    offer_cmd.arg("--key-out");
    offer_cmd.arg(&paths.offer_key);
    offer_cmd.args(["--yes", "--timeout", "30"]);
    let mut offerer = CapturedChild::spawn(&mut offer_cmd);

    let phrase_line = offerer
        .wait_line("Reach phrase:", Duration::from_secs(8))
        .unwrap_or_else(|| panic!("offerer did not print a phrase\n{}", offerer.output()));
    let phrase = phrase_line
        .split("Reach phrase:")
        .nth(1)
        .expect("phrase line has a value")
        .trim()
        .to_owned();

    let mut join_cmd = bin();
    join_cmd.arg("reach").arg(&phrase).args([
        "--rendezvous",
        "none",
        "--suite",
        "tri-hybrid",
        "--name",
        "lan-join",
        "--out",
    ]);
    join_cmd.arg(&paths.join_out);
    join_cmd.arg("--key-out");
    join_cmd.arg(&paths.join_key);
    join_cmd.args(["--yes", "--timeout", "30"]);
    let mut joiner = CapturedChild::spawn(&mut join_cmd);

    let offer_status = offerer
        .wait_status(Duration::from_secs(40))
        .unwrap_or_else(|| panic!("LAN offerer did not exit\n{}", offerer.output()));
    let join_status = joiner
        .wait_status(Duration::from_secs(40))
        .unwrap_or_else(|| panic!("LAN joiner did not exit\n{}", joiner.output()));
    assert!(
        offer_status.success(),
        "offerer failed\n{}",
        offerer.output()
    );
    assert!(join_status.success(), "joiner failed\n{}", joiner.output());
    assert!(
        joiner.output().contains("pairing directly, no rendezvous"),
        "the joiner must report the zero-infrastructure path\n{}",
        joiner.output()
    );
    assert!(offerer.output().contains("Traversal resolved"));
    assert!(joiner.output().contains("Traversal resolved"));

    // The written artifacts are the product. Parse them rather than trusting
    // the console output.
    let offer_text = std::fs::read_to_string(&paths.offer_out).expect("read offerer config");
    let join_text = std::fs::read_to_string(&paths.join_out).expect("read joiner config");

    // Overlay allocation: offerer is the first host, joiner the second, and
    // the `.0` network address appears as neither one's interface.
    assert!(
        offer_text.contains("\"10.77.0.1/24\""),
        "offerer must hold the first overlay host address\n{offer_text}"
    );
    assert!(
        join_text.contains("\"10.77.0.2/24\""),
        "joiner must hold the second overlay host address\n{join_text}"
    );
    assert!(
        !offer_text.contains("addresses = [\"10.77.0.0/24\"]"),
        "the network address must never be the interface address\n{offer_text}"
    );

    // Durability: both daemons re-bind the port their pairing validated, so
    // the endpoint each writes for the other is still true after both
    // pairing processes exit.
    let listen_of = |text: &str| {
        text.lines()
            .find_map(|line| line.strip_prefix("listen = \"0.0.0.0:"))
            .and_then(|rest| rest.strip_suffix('\"'))
            .and_then(|port| port.parse::<u16>().ok())
            .expect("config carries a numeric listen port")
    };
    let offer_listen = listen_of(&offer_text);
    let join_listen = listen_of(&join_text);
    assert_ne!(offer_listen, 0, "ephemeral listen died with pairing");
    assert_ne!(join_listen, 0, "ephemeral listen died with pairing");
    assert_ne!(
        offer_listen, join_listen,
        "same-host pairings must not collide on one port"
    );

    let endpoint_of = |text: &str| {
        text.lines()
            .find_map(|line| line.strip_prefix("endpoint = \""))
            .and_then(|rest| rest.strip_suffix('\"'))
            .expect("config carries a peer endpoint")
            .to_owned()
    };
    let offer_peer_endpoint = endpoint_of(&offer_text);
    let join_peer_endpoint = endpoint_of(&join_text);
    let host_ip = test_ipv4().unwrap().to_string();
    assert_eq!(
        offer_peer_endpoint,
        format!("{host_ip}:{join_listen}"),
        "the offerer's config must point at the joiner's durable endpoint"
    );
    assert_eq!(
        join_peer_endpoint,
        format!("{host_ip}:{offer_listen}"),
        "the joiner's config must point at the offerer's durable endpoint"
    );

    drop(offerer);
    drop(joiner);
    let _ = std::fs::remove_dir_all(&dir);
}
