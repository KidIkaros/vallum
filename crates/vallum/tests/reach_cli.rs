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
        Self { child, lines }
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
    let offerer = CapturedChild::spawn(&mut offer_cmd);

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
    let joiner = CapturedChild::spawn(&mut join_cmd);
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
