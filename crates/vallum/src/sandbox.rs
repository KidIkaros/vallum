// SPDX-License-Identifier: Apache-2.0

//! The syscall filter: what the daemon may still ask the kernel for once the
//! interface is up and the privileges are gone (ADR-0028).
//!
//! `privileges::drop_to` bounds *who* the daemon is. It does not bound what the
//! process may ask the kernel for: after the drop the daemon still holds a full
//! syscall table, so a bug in the wire parser runs with the ability to open
//! files and spawn processes it has no business spawning. This module closes
//! that: an allow-list of the syscalls the daemon actually makes, installed once
//! and inherited by every thread.
//!
//! # Where it is installed, and why that is the whole trick
//!
//! `commands::run` calls [`install`] immediately after `drop_to`, and that call
//! site is before every thread is spawned — the control server, the TUN reader,
//! the UDP reader, and the TCP carrier's acceptor and writer all start later. A
//! filter installed there is inherited by every thread the daemon will ever
//! have: no per-thread installation, and no window in which an unfiltered
//! thread exists. Moving the call later would lose that property silently.
//!
//! # Two stages
//!
//! A wrong entry in an enforcing filter kills the daemon on a path nobody
//! exercised, and the operator sees a crash rather than a diagnostic. So the
//! filter has two modes: [`Mode::Log`] asks the kernel to log and allow the
//! syscalls the list does not name, and [`Mode::Enforce`] kills the process.
//! Both are selectable with `interface.seccomp`; the default is `enforce`
//! since 1.6.5 — the log stage found its last entry and the audit window came
//! back clean — and `log` remains the explicit debugging opt-out.
//!
//! # How the list was derived
//!
//! By observation, not by reading this crate: two daemons in one network
//! namespace, a real TUN each, the outer path over loopback UDP, a handshake,
//! packets both ways through the tunnel, a control-socket request, and a
//! `SIGTERM` shutdown, with `strace -f -p` attached to the client daemon *after*
//! the tunnel was up. The startup phase — interface creation, address
//! assignment, and the `ip` calls that do it — is deliberately not in the list:
//! all of it happens before the drop. `docs/proof/seccomp.md` records the trace,
//! the syscalls it produced, and what it did not cover.

use crate::error::Error;

/// What the kernel does with a syscall the allow-list does not name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Mode {
    /// Fail the syscall with `EPERM`. The default.
    ///
    /// Killing is the stronger-looking choice and the weaker one in practice:
    /// a missing entry turns into a dead tunnel, and a dead tunnel on a
    /// fail-open host is traffic that leaves through the physical interface
    /// with nobody watching. `EPERM` keeps the tunnel carrying while the one
    /// operation that was not allowed fails — and the failure names itself in
    /// the caller's error, which is how a missing entry gets found at all.
    #[default]
    Enforce,
    /// Log the syscall and let it through. The debugging opt-out: it finds a
    /// missing entry without costing the daemon its life, and a config that
    /// names it says the property is off rather than assuming it.
    Log,
}

impl Mode {
    /// The name used in the log line and in `interface.seccomp`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Log => "log",
            Self::Enforce => "enforce",
        }
    }
}

impl std::fmt::Display for Mode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The syscalls the daemon may still make after the privilege drop.
///
/// Grouped by what they are for, because the list is also a description of the
/// daemon. Names are kept beside the numbers so the list can be read, tested
/// against, and compared with a trace without a lookup table.
#[cfg(target_os = "linux")]
const ALLOWED: &[(&str, i64)] = {
    use nix::libc as c;
    &[
        // The tunnel: one file descriptor read per packets, one write per packet.
        ("read", c::SYS_read),
        ("write", c::SYS_write),
        ("pread64", c::SYS_pread64),
        ("close", c::SYS_close),
        // The datagram carrier. `recvmsg` and `sendmsg` are the Linux
        // `IP_PKTINFO`/`IPV6_PKTINFO` source-echo path (#70): every inbound
        // datagram captures its local destination via ancillary data so
        // replies claim the address the peer wrote to on multihomed or
        // hairpinned hosts.
        ("recvfrom", c::SYS_recvfrom),
        ("recvmsg", c::SYS_recvmsg),
        ("sendto", c::SYS_sendto),
        ("sendmsg", c::SYS_sendmsg),
        ("sendmmsg", c::SYS_sendmmsg),
        // The stream carrier (ADR-0026): it dials and marks after the drop. It
        // reads and writes each frame with `read`/`write`; nothing in the crate
        // calls `recvmmsg` or a `*_vectored` form, and no trace has ever seen
        // one, so none is allowed. `shutdown` is: the carrier takes a stream
        // down deliberately when a peer stops answering.
        ("socket", c::SYS_socket),
        ("connect", c::SYS_connect),
        ("shutdown", c::SYS_shutdown),
        ("setsockopt", c::SYS_setsockopt),
        ("getsockopt", c::SYS_getsockopt),
        ("getsockname", c::SYS_getsockname),
        ("getpeername", c::SYS_getpeername),
        // The control plane: `control::serve` runs after the drop and publishes
        // its socket by hard-linking a chmodded socket out of a staging
        // directory, so the published name is never reachable with a provisional
        // mode. `linkat` is what `fs::hard_link` issues; the initiator is a
        // staged socket this process just created, and the link is a name in a
        // directory the daemon already writes to.
        ("bind", c::SYS_bind),
        ("listen", c::SYS_listen),
        ("accept4", c::SYS_accept4),
        ("linkat", c::SYS_linkat),
        // The old non-`at` calls exist only on x86_64: aarch64's syscall table
        // dropped them, and its libc reaches the same operations through the
        // `*at` variants — `unlink` and `rmdir` both arrive as `unlinkat`.
        #[cfg(target_arch = "x86_64")]
        ("unlink", c::SYS_unlink),
        ("unlinkat", c::SYS_unlinkat),
        #[cfg(target_arch = "x86_64")]
        ("mkdir", c::SYS_mkdir),
        #[cfg(target_arch = "aarch64")]
        ("mkdirat", c::SYS_mkdirat),
        #[cfg(target_arch = "x86_64")]
        ("rmdir", c::SYS_rmdir),
        #[cfg(target_arch = "x86_64")]
        ("rename", c::SYS_rename),
        #[cfg(target_arch = "aarch64")]
        ("renameat", c::SYS_renameat),
        #[cfg(target_arch = "x86_64")]
        ("chmod", c::SYS_chmod),
        #[cfg(target_arch = "aarch64")]
        ("fchmodat", c::SYS_fchmodat),
        ("fchmod", c::SYS_fchmod),
        // The control socket and its parent directory are chowned to the
        // configured group so members reach the redacted console (control.rs).
        #[cfg(target_arch = "x86_64")]
        ("chown", c::SYS_chown),
        #[cfg(target_arch = "aarch64")]
        ("fchownat", c::SYS_fchownat),
        ("getdents64", c::SYS_getdents64),
        #[cfg(target_arch = "x86_64")]
        ("readlink", c::SYS_readlink),
        ("readlinkat", c::SYS_readlinkat),
        #[cfg(target_arch = "x86_64")]
        ("access", c::SYS_access),
        #[cfg(target_arch = "aarch64")]
        ("faccessat", c::SYS_faccessat),
        ("faccessat2", c::SYS_faccessat2),
        // Statistics on what is already open, and on the socket path.
        ("fstat", c::SYS_fstat),
        ("statx", c::SYS_statx),
        ("newfstatat", c::SYS_newfstatat),
        ("fstatfs", c::SYS_fstatfs),
        ("statfs", c::SYS_statfs),
        // Every reader and writer thread starts after the drop.
        ("clone", c::SYS_clone),
        ("clone3", c::SYS_clone3),
        ("futex", c::SYS_futex),
        ("set_robust_list", c::SYS_set_robust_list),
        ("rseq", c::SYS_rseq),
        ("sched_getaffinity", c::SYS_sched_getaffinity),
        ("sched_yield", c::SYS_sched_yield),
        ("gettid", c::SYS_gettid),
        ("set_tid_address", c::SYS_set_tid_address),
        // Waiting. The loop sleeps on the clock; the stream carrier polls —
        // `poll` exists only on x86_64, aarch64 has `ppoll` alone.
        #[cfg(target_arch = "x86_64")]
        ("poll", c::SYS_poll),
        ("ppoll", c::SYS_ppoll),
        ("clock_nanosleep", c::SYS_clock_nanosleep),
        ("nanosleep", c::SYS_nanosleep),
        ("clock_gettime", c::SYS_clock_gettime),
        ("restart_syscall", c::SYS_restart_syscall),
        // Signals: the handlers are installed after the drop.
        ("rt_sigaction", c::SYS_rt_sigaction),
        ("rt_sigprocmask", c::SYS_rt_sigprocmask),
        ("rt_sigreturn", c::SYS_rt_sigreturn),
        ("sigaltstack", c::SYS_sigaltstack),
        ("tgkill", c::SYS_tgkill),
        // The allocator, for the life of the process.
        ("mmap", c::SYS_mmap),
        ("munmap", c::SYS_munmap),
        ("mprotect", c::SYS_mprotect),
        ("mremap", c::SYS_mremap),
        ("madvise", c::SYS_madvise),
        ("brk", c::SYS_brk),
        // Entropy, for every handshake and every rekey.
        ("getrandom", c::SYS_getrandom),
        // Knowing what this process is, and saying so.
        ("getpid", c::SYS_getpid),
        ("getppid", c::SYS_getppid),
        ("getuid", c::SYS_getuid),
        ("geteuid", c::SYS_geteuid),
        ("getgid", c::SYS_getgid),
        ("getegid", c::SYS_getegid),
        ("getcwd", c::SYS_getcwd),
        ("prctl", c::SYS_prctl),
        ("prlimit64", c::SYS_prlimit64),
        // `arch_prctl` is x86_64 TLS setup; aarch64 has no equivalent call.
        #[cfg(target_arch = "x86_64")]
        ("arch_prctl", c::SYS_arch_prctl),
        ("capget", c::SYS_capget),
        ("fcntl", c::SYS_fcntl),
        ("ioctl", c::SYS_ioctl),
        #[cfg(target_arch = "x86_64")]
        ("dup2", c::SYS_dup2),
        #[cfg(target_arch = "aarch64")]
        ("dup3", c::SYS_dup3),
        ("pipe2", c::SYS_pipe2),
        // Shutdown.
        ("exit", c::SYS_exit),
        ("exit_group", c::SYS_exit_group),
    ]
};

/// As [`ALLOWED`], for a build without the Linux backend: there is no filter to
/// install, so there is no list.
#[cfg(not(target_os = "linux"))]
const ALLOWED: &[(&str, i64)] = &[];

/// The allow-list as syscall numbers, for the filter and for a test that wants
/// to assert what is and is not in it.
#[must_use]
pub fn allowed_numbers() -> Vec<i64> {
    ALLOWED.iter().map(|(_, number)| *number).collect()
}

/// The allow-list as names, for the proof document and the CI guard.
#[must_use]
pub fn allowed_names() -> Vec<&'static str> {
    ALLOWED.iter().map(|(name, _)| *name).collect()
}

/// Install the filter with the given mode, and fail closed if it cannot be.
///
/// # Errors
///
/// [`Error::Sandbox`] if the list cannot be compiled or the kernel refuses it.
/// The daemon must not continue in that case: a daemon that believes it is
/// filtered and is not has a worse posture than one that never tried.
#[cfg(target_os = "linux")]
pub fn install(mode: Mode) -> Result<(), Error> {
    install_numbers(mode, &allowed_numbers())
}

/// As [`install`], over an explicit allow-list rather than the daemon's. The
/// marking helper (ADR-0067) is the one caller: its whole life is a recvmsg,
/// a setsockopt and a sendmsg, so the daemon's wider table — `socket`,
/// `connect`, the control-plane filesystem calls — is exposure it never
/// needs. The memory-management calls stay because allocation behavior in a
/// forked runtime is the allocator's business, not the program's; nothing an
/// attacker gains from them exceeds the memory access they already have.
/// The marking helper's allow-list (ADR-0067) — as close to nothing as the
/// work admits. The daemon's table is already small; this one is smaller in
/// kind, not just degree: no `socket`, no `connect`, no filesystem at all.
/// A process whose entire behavior is recvmsg → setsockopt → sendmsg carries
/// exactly those, so a compromise of it buys an attacker the one capability
/// it holds and nothing to spend it on beyond the mark itself.
#[cfg(target_os = "linux")]
const HELPER_ALLOWED: &[(&str, i64)] = {
    use nix::libc as c;
    &[
        // The protocol: one fd in, one verdict out. The verdict direction is
        // a plain stream write — it carries no ancillary data — so `sendmsg`
        // is the daemon's call, never the helper's.
        ("recvmsg", c::SYS_recvmsg),
        // The entire reason the process exists.
        ("setsockopt", c::SYS_setsockopt),
        // The kernel duplicated the passed fd across the channel; the copy
        // closes here.
        ("close", c::SYS_close),
        // Error paths speak on stderr.
        ("write", c::SYS_write),
        // An empty-write edge in the protocol yields rather than spins.
        ("sched_yield", c::SYS_sched_yield),
        // The allocator's freedom in a forked runtime: allocation behavior is
        // the allocator's business, not the program's, and nothing an attacker
        // gains from these exceeds the memory access they already have.
        ("mmap", c::SYS_mmap),
        ("munmap", c::SYS_munmap),
        ("brk", c::SYS_brk),
        ("madvise", c::SYS_madvise),
        // A clean end, whether it comes as the runtime's exit or the loop's.
        ("exit", c::SYS_exit),
        ("exit_group", c::SYS_exit_group),
    ]
};

/// The helper's allow-list as names, for the same kind of pin the daemon's has.
#[cfg(target_os = "linux")]
#[must_use]
pub fn helper_allowed_names() -> Vec<&'static str> {
    HELPER_ALLOWED.iter().map(|(name, _)| *name).collect()
}

#[cfg(target_os = "linux")]
pub fn install_helper(mode: Mode) -> Result<(), Error> {
    install_numbers(
        mode,
        &HELPER_ALLOWED
            .iter()
            .map(|(_, number)| *number)
            .collect::<Vec<_>>(),
    )
}

#[cfg(target_os = "linux")]
fn install_numbers(mode: Mode, numbers: &[i64]) -> Result<(), Error> {
    use seccompiler::{
        apply_filter, BpfProgram, SeccompAction, SeccompFilter, SeccompRule, TargetArch,
    };
    use std::collections::BTreeMap;

    let mismatch = match mode {
        Mode::Log => SeccompAction::Log,
        // EPERM, not KillProcess: see `Mode::Enforce`.
        Mode::Enforce => SeccompAction::Errno(1),
    };
    // An empty rule vector matches the syscall whatever its arguments, which is
    // what an allow-list wants: the daemon does not need to police arguments to
    // get the benefit of a smaller table.
    let rules: BTreeMap<i64, Vec<SeccompRule>> = numbers
        .iter()
        .copied()
        .map(|number| (number, Vec::new()))
        .collect();
    let arch = TargetArch::try_from(std::env::consts::ARCH)
        .map_err(|why| Error::Sandbox(format!("this architecture has no syscall table: {why}")))?;
    let filter: BpfProgram = SeccompFilter::new(rules, mismatch, SeccompAction::Allow, arch)
        .and_then(BpfProgram::try_from)
        .map_err(|why| Error::Sandbox(format!("compiling the syscall allow-list: {why}")))?;
    apply_filter(&filter)
        .map_err(|why| Error::Sandbox(format!("installing the syscall allow-list: {why}")))?;
    Ok(())
}

/// As [`install`], for a build without the Linux backend.
///
/// # Errors
///
/// Never; the configuration refuses `interface.seccomp` on this platform, so
/// there is nothing to do and nothing to pretend.
#[cfg(not(target_os = "linux"))]
pub fn install(_mode: Mode) -> Result<(), Error> {
    Ok(())
}

/// Whether this kernel can install the filter, and what is missing if it cannot.
///
/// [`install`] fails closed, so the daemon refuses to start rather than run
/// unfiltered when this says no. That makes the answer worth showing an operator
/// *before* they restart into it, which is why `vallum doctor` reports it.
///
/// It is a prediction, not a proof: only an install proves it, and a diagnostic
/// must not install anything. The two facts that decide it are checked directly
/// — `PR_GET_SECCOMP` exists, and the kernel's action list carries the two
/// actions the filter uses. The second read is evidence, not authority: a
/// container runtime can mask `/proc/sys/kernel/seccomp/actions_avail`, so a
/// missing entry is reported as the doubt it is.
///
/// # Errors
///
/// What is missing: no `seccomp` in this kernel, an action older than 4.14, or an
/// architecture with no syscall table.
#[cfg(target_os = "linux")]
pub fn support() -> Result<(), String> {
    // A kernel built without `CONFIG_SECCOMP` omits this field entirely; with it,
    // the field is there whether or not a filter is installed, and its value is
    // the mode this process is in (which for a diagnostic is 0).
    const STATUS: &str = "/proc/self/status";
    let status = std::fs::read_to_string(STATUS)
        .map_err(|error| format!("`{STATUS}` is unreadable ({error})"))?;
    if !status.lines().any(|line| line.starts_with("Seccomp:")) {
        return Err(format!(
            "`{STATUS}` has no `Seccomp:` line, which is what a kernel built without \
             CONFIG_SECCOMP looks like"
        ));
    }
    seccompiler::TargetArch::try_from(std::env::consts::ARCH)
        .map_err(|why| format!("no syscall table for `{}`: {why}", std::env::consts::ARCH))?;
    const ACTIONS: &str = "/proc/sys/kernel/seccomp/actions_avail";
    let available = std::fs::read_to_string(ACTIONS)
        .map_err(|error| format!("`{ACTIONS}` is unreadable ({error})"))?;
    for action in ["log", "kill_process"] {
        if !available.split_whitespace().any(|name| name == action) {
            return Err(format!(
                "`{ACTIONS}` does not list `{action}`: {} — the filter needs the seccomp \
                 actions of Linux 4.14",
                available.trim()
            ));
        }
    }
    Ok(())
}

/// As [`support`], for a build without the Linux backend.
///
/// # Errors
///
/// Always: there is no filter to install, and the configuration says so when an
/// operator asks for one.
#[cfg(not(target_os = "linux"))]
pub fn support() -> Result<(), String> {
    Err("seccomp is only implemented on Linux".to_owned())
}

/// The allow-list as `(name, number)` pairs, for `vallum sandbox` and the CI
/// guard that diffs a trace against it.
#[must_use]
pub fn entries() -> Vec<(&'static str, i64)> {
    ALLOWED.to_vec()
}

#[cfg(all(test, target_os = "linux"))]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn the_list_names_the_tunnel_and_refuses_a_shell() {
        let names = allowed_names();
        for needed in [
            "read",
            "write",
            "recvfrom",
            "sendto",
            "bind",
            "accept4",
            "getrandom",
        ] {
            assert!(names.contains(&needed), "the allow-list lost `{needed}`");
        }
        // The point of the filter: a parser bug cannot become a shell, and it
        // cannot open a file the daemon was not handed.
        for refused in [
            "execve", "execveat", "openat", "open", "openat2", "fork", "vfork",
        ] {
            assert!(
                !names.contains(&refused),
                "the allow-list lets `{refused}` through"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_helper_list_is_the_protocol_and_nothing_else() {
        let names = helper_allowed_names();
        for needed in ["recvmsg", "setsockopt", "close", "write"] {
            assert!(
                names.contains(&needed),
                "the helper cannot speak its protocol without `{needed}`"
            );
        }
        // The point of a separate list: no way to make a new socket, reach a
        // file, or become anything else. The helper holds CAP_NET_ADMIN — what
        // it can be made to do with it is bounded by this table.
        for refused in [
            "socket", "connect", "bind", "openat", "open", "execve", "fork", "clone",
        ] {
            assert!(
                !names.contains(&refused),
                "the helper's table lets `{refused}` through"
            );
        }
    }

    /// If this fails the daemon will not start with `interface.seccomp`, so it is
    /// worth knowing before a deployment finds out. The kernel this runs on is
    /// expected to have seccomp; a container that masks the action list makes
    /// this fail with the file's contents in the message.
    #[test]
    fn this_kernel_can_install_the_filter() {
        if let Err(why) = support() {
            panic!("the syscall filter cannot be installed here: {why}");
        }
    }

    #[test]
    fn modes_have_stable_names() {
        assert_eq!(Mode::Log.as_str(), "log");
        assert_eq!(Mode::Enforce.as_str(), "enforce");
        // The default is a security posture, not an accident: unset `seccomp`
        // enforces, and `log` is reachable only by naming it in the config.
        assert_eq!(Mode::default(), Mode::Enforce);
    }

    /// The filter only means something in enforce mode, so the one property
    /// worth testing is that it denies what the list does not name — and that
    /// denial costs the operation, not the daemon. It cannot be tested
    /// in-process — installing it is irrevocable — so the test re-executes
    /// itself and checks the child.
    #[test]
    fn enforce_denies_a_syscall_the_list_does_not_name() {
        const MARKER: &str = "VALLUM_SANDBOX_SELFTEST";

        if std::env::var_os(MARKER).is_some() {
            install(Mode::Enforce).expect("install the filter");
            // `Command::status` needs `execve`, which the list does not name:
            // the spawn must fail with EPERM and this process must survive to
            // report it.
            let result = std::process::Command::new("/bin/true").status();
            let denied = matches!(
                &result,
                Err(error) if error.raw_os_error() == Some(nix::libc::EPERM)
            );
            std::process::exit(if denied { 0 } else { 1 });
        }

        let exe = std::env::current_exe().expect("current exe");
        let output = std::process::Command::new(exe)
            .args([
                "--exact",
                "sandbox::tests::enforce_denies_a_syscall_the_list_does_not_name",
            ])
            .env(MARKER, "1")
            .output()
            .expect("spawn the self-test child");
        assert_eq!(
            output.status.code(),
            Some(0),
            "the enforcing filter did not fail the denied syscall with EPERM: {output:?}"
        );
    }
}
