// SPDX-License-Identifier: Apache-2.0

//! The stream-carrier marking helper (ADR-0067).
//!
//! A stream carrier's need for `SO_MARK` never ends: outbound dials happen
//! per-peer per-connection at unpredictable times, deep inside the already
//! privilege-dropped daemon, and `setsockopt(SO_MARK)` wants `CAP_NET_ADMIN`.
//! Since the capability cannot return to the daemon, it stays with a tiny
//! forked helper that does nothing else: receive a socket fd over the
//! socketpair, apply the one mark it was forked with, ack, close. The helper
//! lands in the same unprivileged uid as the daemon through the keep-caps
//! dance — `PR_SET_KEEPCAPS` before the drop, `capset` to restore exactly
//! `CAP_NET_ADMIN` after — so the capability never lives in a root process
//! either.
//!
//! The protocol is deliberately data-less: the mark is fixed at fork time,
//! so the only thing crossing the wire at runtime is the fd itself, and the
//! only thing coming back is a 4-byte result errno. There is nothing to
//! parse, which is most of the attack-surface budget spent in advance.

use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

/// The daemon's end of the channel: pass a socket fd, wait for the verdict.
#[derive(Debug)]
pub struct MarkHelper {
    socket: OwnedFd,
}

/// How long a dial may wait for the helper before the dial fails instead of
/// hanging the carrier's writer thread.
const ACK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

impl MarkHelper {
    /// Pass `fd` to the helper for marking and wait for the result.
    ///
    /// # Errors
    ///
    /// If the fd cannot be sent, the ack does not arrive in time, or the
    /// helper reports the `setsockopt` itself failed.
    #[cfg(target_os = "linux")]
    pub fn mark(&self, fd: BorrowedFd<'_>) -> io::Result<()> {
        send_fd(self.socket.as_fd(), fd)?;
        wait_ack(self.socket.as_fd())
    }

    /// The file descriptor the transport's writer thread needs. Shared, not
    /// duplicated: the protocol is serialized by the caller's mutex, so one
    /// socket is the channel.
    #[must_use]
    pub fn as_fd(&self) -> BorrowedFd<'_> {
        self.socket.as_fd()
    }
}

/// The daemon's one helper, registered at startup. This is genuinely
/// process-global state — one daemon, one helper, one channel — and making
/// it global is what lets every transport construction, including rebind
/// adoptions deep in the control plane, reach the channel without threading
/// it through seven carrier constructors.
#[cfg(target_os = "linux")]
static HELPER: std::sync::OnceLock<std::sync::Mutex<MarkHelper>> = std::sync::OnceLock::new();

/// Register the helper for the process. Called exactly once, pre-drop, by
/// the daemon's startup sequence. A second registration would mean the
/// startup sequence reordered itself, so it panics rather than dropping a
/// live channel.
#[cfg(target_os = "linux")]
pub fn install(helper: MarkHelper) {
    if HELPER.set(std::sync::Mutex::new(helper)).is_err() {
        panic!("the marking helper was installed twice — a startup-order bug");
    }
}

/// The helper channel, if this daemon runs with one. The mutex serializes
/// the wire protocol: a request and its ack must not interleave with another
/// request, which two transports mid-rebind could otherwise do.
#[cfg(target_os = "linux")]
pub fn channel() -> Option<&'static std::sync::Mutex<MarkHelper>> {
    HELPER.get()
}

/// The result frame: errno as the kernel reports it, zero when the mark
/// landed. Four bytes, machine order — both ends are the same machine.
fn send_ack(socket: BorrowedFd<'_>, result: u32) -> io::Result<()> {
    // No ancillary data in this direction, so no sendmsg: four bytes of
    // stream, written with the same partial-write care as everywhere.
    let bytes = result.to_ne_bytes();
    let mut written = 0;
    while written < bytes.len() {
        match rustix::io::write(socket, &bytes[written..]) {
            Ok(0) => std::thread::yield_now(),
            Ok(count) => written += count,
            Err(rustix::io::Errno::INTR) => continue,
            Err(error) => return Err(io::Error::from_raw_os_error(error.raw_os_error())),
        }
    }
    Ok(())
}

/// Receive one fd and reply with the mark result. One round trip, factored
/// out of the loop so the tests can drive it exactly once.
#[cfg(target_os = "linux")]
fn serve_once(socket: BorrowedFd<'_>, fwmark: u32) -> io::Result<()> {
    use rustix::net::{recvmsg, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags};

    let mut byte = [0u8; 1];
    let mut iov = [std::io::IoSliceMut::new(&mut byte)];
    let mut control_space = [std::mem::MaybeUninit::uninit(); 256];
    let mut control = RecvAncillaryBuffer::new(&mut control_space);
    let message = loop {
        match recvmsg(socket, &mut iov, &mut control, RecvFlags::empty()) {
            Ok(message) => break message,
            Err(rustix::io::Errno::INTR) => continue,
            Err(error) => return Err(io::Error::from_raw_os_error(error.raw_os_error())),
        }
    };
    let _ = message;
    let mut fds = control.drain().filter_map(|item| match item {
        RecvAncillaryMessage::ScmRights(rights) => Some(rights),
        _ => None,
    });
    let fd = fds.next().and_then(|mut rights| rights.next());
    let result = match fd {
        Some(fd) => {
            let marked =
                nix::sys::socket::setsockopt(&fd, nix::sys::socket::sockopt::Mark, &fwmark);
            let errno = match marked {
                Ok(()) => 0,
                Err(error) => error as u32,
            };
            // The helper's copy closes here: the kernel duplicated it across
            // the socketpair, and the daemon's copy is the one that connects.
            errno
        }
        // A message without a fd is a protocol error, not a mark failure;
        // EBADMSG so the daemon can tell the difference in its logs.
        None => 74, // EBADMSG on Linux: "not a data message"
    };
    send_ack(socket, result)
}

/// The helper's whole life: serve one fd at a time until the channel closes.
///
/// Runs in the forked child in production and in a plain thread in the
/// tests — nothing in the loop itself needs privilege beyond the one
/// `setsockopt`, whose result is data to the protocol either way.
#[cfg(target_os = "linux")]
pub fn serve_marks(socket: OwnedFd, fwmark: u32) {
    loop {
        match serve_once(socket.as_fd(), fwmark) {
            Ok(()) => {}
            Err(_) => return,
        }
    }
}

/// Send one fd with an empty payload byte — `SCM_RIGHTS` must ride at least
/// one byte of real data.
#[cfg(target_os = "linux")]
fn send_fd(socket: BorrowedFd<'_>, fd: BorrowedFd<'_>) -> io::Result<()> {
    use rustix::net::{sendmsg, SendAncillaryBuffer, SendAncillaryMessage, SendFlags};
    use std::io::IoSlice;
    use std::mem::MaybeUninit;

    let byte = [0u8; 1];
    let iov = [IoSlice::new(&byte)];
    let mut control_space = [MaybeUninit::uninit(); 256];
    let mut control = SendAncillaryBuffer::new(&mut control_space);
    let rights = [fd];
    control.push(SendAncillaryMessage::ScmRights(&rights));
    loop {
        match sendmsg(socket, &iov, &mut control, SendFlags::empty()) {
            Ok(0) => std::thread::yield_now(),
            Ok(_) => return Ok(()),
            Err(rustix::io::Errno::INTR) => continue,
            Err(error) => return Err(io::Error::from_raw_os_error(error.raw_os_error())),
        }
    }
}

/// Wait for the 4-byte verdict with a deadline: a dead or wedged helper must
/// fail the dial, not hang the carrier's writer thread.
#[cfg(target_os = "linux")]
fn wait_ack(socket: BorrowedFd<'_>) -> io::Result<()> {
    use rustix::event::{poll, PollFd, PollFlags};

    let mut fds = [PollFd::new(&socket, PollFlags::IN)];
    let ready = poll(
        &mut fds,
        Some(&rustix::time::Timespec {
            tv_sec: ACK_TIMEOUT.as_secs() as i64,
            tv_nsec: 0,
        }),
    )
    .map_err(|error| io::Error::from_raw_os_error(error.raw_os_error()))?;
    if ready == 0 {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "the marking helper did not answer; the dial cannot be marked",
        ));
    }
    let mut bytes = [0u8; 4];
    let mut read = 0;
    while read < bytes.len() {
        match rustix::io::read(socket, &mut bytes[read..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "the marking helper closed the channel mid-ack",
                ));
            }
            Ok(count) => read += count,
            Err(rustix::io::Errno::INTR) => continue,
            Err(error) => return Err(io::Error::from_raw_os_error(error.raw_os_error())),
        }
    }
    let errno = u32::from_ne_bytes(bytes);
    if errno == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(errno as i32))
    }
}

/// Fork the marking helper and hand the daemon its end of the channel.
///
/// Must run before the privilege drop and before any thread exists — the
/// child inherits the process as it is, and a forked multithreaded process
/// is a minefield this design simply never enters. Returns `None` when the
/// deployment needs no helper: an unmarked daemon never sets `SO_MARK`, and
/// a daemon that keeps its privileges can mark for itself.
///
/// The child drops to the same ids the daemon will, keeping exactly
/// `CAP_NET_ADMIN` through the keep-caps dance, then serves until the
/// channel closes — which the daemon's exit guarantees, so the helper's
/// lifetime needs no signal machinery: the channel is the lifetime.
///
/// # Errors
///
/// If the socketpair, the fork, or the child's own drop cannot happen. A
/// daemon that cannot spawn its helper fails closed rather than running
/// with silently unmarked dials.
#[cfg(target_os = "linux")]
#[allow(unsafe_code)] // fork has no safe wrapper; the SAFETY note is at the call.
pub fn spawn(
    fwmark: u32,
    privileges: &crate::privileges::Privileges,
    mode: crate::sandbox::Mode,
) -> Result<Option<MarkHelper>, crate::error::Error> {
    use nix::sys::socket::{socketpair, AddressFamily, SockFlag, SockType};
    use nix::unistd::ForkResult;

    if fwmark == 0 {
        return Ok(None);
    }
    let (parent_end, child_end) = socketpair(
        AddressFamily::Unix,
        SockType::Stream,
        None,
        SockFlag::SOCK_CLOEXEC,
    )
    .map_err(|e| crate::error::Error::Privileges(format!("helper socketpair: {e}")))?;

    // Auto-reap: the daemon spawns no other children in its life, so clearing
    // zombie accumulation here costs nothing and saves a waitpid thread.
    set_no_child_zombies();

    // SAFETY: single-threaded at this point by the contract above — the run
    // sequence forks before it starts any thread. The child touches no
    // inherited locks: it drops its ids, installs its filter, and serves.
    match unsafe { nix::unistd::fork() }
        .map_err(|e| crate::error::Error::Privileges(format!("helper fork: {e}")))?
    {
        ForkResult::Parent { child: _ } => {
            drop(child_end);
            Ok(Some(MarkHelper { socket: parent_end }))
        }
        ForkResult::Child => {
            drop(parent_end);
            // From here the child must not return to the caller's stack:
            // every failure exits, because returning would hand the daemon
            // two copies of itself.
            let code = child_lifecycle(child_end, fwmark, privileges, mode);
            std::process::exit(code);
        }
    }
}

/// Children of this process reaps themselves: the daemon forks exactly one
/// helper and nothing else, so `SA_NOCLDWAIT` is a statement of fact.
#[cfg(target_os = "linux")]
#[allow(unsafe_code)] // no safe wrapper for signal disposition; see the note.
fn set_no_child_zombies() {
    // SAFETY: SIG_IGN is a constant disposition, not a function pointer, so
    // there is no code for the kernel to jump to. On Linux, ignoring SIGCHLD
    // makes children exit without zombifying — exactly the auto-reap needed.
    unsafe { libc::signal(libc::SIGCHLD, libc::SIG_IGN) };
}

/// The helper child's whole lifecycle, returning only to exit. Every step
/// fails closed: a helper that cannot constrain itself must not serve.
#[cfg(target_os = "linux")]
fn child_lifecycle(
    socket: OwnedFd,
    fwmark: u32,
    privileges: &crate::privileges::Privileges,
    mode: crate::sandbox::Mode,
) -> i32 {
    // The fork point is deliberately early — before the transport binds — but
    // whatever the daemon holds at that moment (the config it read, the log
    // it opened) is still more than a marker needs. Everything but the
    // channel closes here; the helper's whole world is one socket.
    close_everything_but(socket.as_fd());
    if let Err(error) = child_drop(privileges) {
        eprintln!("vallum-mark-helper: cannot constrain privileges: {error}");
        return 1;
    }
    // Not the daemon's filter but the smallest one the work admits — see
    // `sandbox::install_helper`: this process is the most constrained thing
    // the system runs, and its table should say so.
    if let Err(error) = crate::sandbox::install_helper(mode) {
        eprintln!("vallum-mark-helper: cannot install the syscall filter: {error}");
        return 1;
    }
    serve_marks(socket, fwmark);
    0
}

/// Close every descriptor but the channel and the standard streams. The
/// child speaks its errors on stderr, so 0–2 survive; anything the daemon
/// opened before the fork does not. A few hundred `close` calls, mostly
/// failing with EBADF, is the price of doing this without reading
/// `/proc/self/fd` — which the syscall filter would rather never see.
#[cfg(target_os = "linux")]
#[allow(unsafe_code)] // closing a raw fd number has no safe wrapper; see below.
fn close_everything_but(keep: std::os::fd::BorrowedFd<'_>) {
    use std::os::fd::AsRawFd as _;

    let keep = keep.as_raw_fd();
    for fd in 3..1024 {
        if fd != keep {
            // SAFETY: closing a fd that is not open is EBADF, not unsoundness;
            // the only live descriptor in this range is `keep`, skipped. The
            // cost is microseconds and the alternative is parsing /proc
            // inside the most constrained process the system runs.
            unsafe { rustix::io::close(fd) };
        }
    }
}

/// The keep-caps drop: become the daemon's own ids while retaining exactly
/// `CAP_NET_ADMIN`. The order is the mechanism, mirroring `drop_to` with the
/// capability brackets added:
///
/// 1. `PR_SET_KEEPCAPS` — permitted capabilities survive the uid change.
/// 2. groups, gid, uid — the same shed as the daemon.
/// 3. `capset` — raise `CAP_NET_ADMIN` in effective (cleared by setuid) and
///    drop every other capability from permitted.
/// 4. `no_new_privs` — nothing after us can climb.
#[cfg(target_os = "linux")]
fn child_drop(privileges: &crate::privileges::Privileges) -> Result<(), String> {
    use nix::unistd::{setgid, setgroups, setuid, Gid, Uid};

    nix::sys::prctl::set_keepcaps(true).map_err(|e| format!("PR_SET_KEEPCAPS: {e}"))?;
    if privileges.gid.is_some() {
        setgroups(&[]).map_err(|e| format!("setgroups([]): {e}"))?;
    }
    if let Some(gid) = privileges.gid {
        setgid(Gid::from_raw(gid)).map_err(|e| format!("setgid({gid}): {e}"))?;
    }
    if let Some(uid) = privileges.uid {
        setuid(Uid::from_raw(uid)).map_err(|e| format!("setuid({uid}): {e}"))?;
    }
    retain_net_admin()?;
    nix::sys::prctl::set_no_new_privs().map_err(|e| format!("PR_SET_NO_NEW_PRIVS: {e}"))?;
    Ok(())
}

/// `CAP_NET_ADMIN`'s bit in the capability bitmask (it is capability 12).
const CAP_NET_ADMIN_BIT: u32 = 1 << 12;

/// Reduce the capability sets to exactly `CAP_NET_ADMIN`: effective and
/// permitted so the `setsockopt` passes, inheritable empty so nothing
/// downstream can receive it. Runs after the uid change, relying on
/// `PR_SET_KEEPCAPS` having preserved the permitted set across it.
#[cfg(target_os = "linux")]
#[allow(unsafe_code)] // capset has no safe wrapper in nix; see the SAFETY note.
fn retain_net_admin() -> Result<(), String> {
    // _LINUX_CAPABILITY_VERSION_3: two data words cover the 64-bit capability
    // space; CAP_NET_ADMIN is bit 12, entirely inside the first.
    const VERSION_3: u32 = 0x2008_0522;
    #[repr(C)]
    struct CapHeader {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    struct CapData {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    let header = CapHeader {
        version: VERSION_3,
        pid: 0,
    };
    let data = [
        CapData {
            effective: CAP_NET_ADMIN_BIT,
            permitted: CAP_NET_ADMIN_BIT,
            inheritable: 0,
        },
        CapData {
            effective: 0,
            permitted: 0,
            inheritable: 0,
        },
    ];
    // SAFETY: both pointers reference properly-sized stack values that
    // outlive the call; capset writes nothing through them. libc does not
    // wrap capset on all targets, so the syscall is invoked by number.
    let result =
        unsafe { libc::syscall(libc::SYS_capset, &header as *const CapHeader, data.as_ptr()) };
    if result == 0 {
        Ok(())
    } else {
        Err(format!(
            "capset(CAP_NET_ADMIN only): {}",
            std::io::Error::last_os_error()
        ))
    }
}

#[cfg(all(test, target_os = "linux"))]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;

    fn socketpair() -> (OwnedFd, OwnedFd) {
        use nix::sys::socket::{socketpair as pair, AddressFamily, SockFlag, SockType};

        let (one, two) = pair(
            AddressFamily::Unix,
            SockType::Stream,
            None,
            SockFlag::empty(),
        )
        .expect("a unix socketpair");
        (one, two)
    }

    /// What can this test process itself do? The kernel requires CAP_NET_ADMIN
    /// for `SO_MARK` even when the value is zero, so the honest expectation
    /// mirrors the probe rather than assuming either outcome.
    fn probe_capability() -> u32 {
        let probe = socketpair().0;
        match nix::sys::socket::setsockopt(&probe, nix::sys::socket::sockopt::Mark, &0u32) {
            Ok(()) => 0,
            Err(error) => error as u32,
        }
    }

    #[test]
    fn the_round_trip_reports_exactly_what_the_kernel_would_tell_the_daemon() {
        let expected = probe_capability();
        let (client_end, server_end) = socketpair();
        let server = std::thread::spawn(move || serve_once(server_end.as_fd(), 0));

        let probe = socketpair().0;
        send_fd(client_end.as_fd(), probe.as_fd()).expect("the fd crosses");
        server.join().expect("served").expect("served ok");
        let mut bytes = [0u8; 4];
        rustix::io::read(client_end.as_fd(), &mut bytes).expect("the ack arrives");
        assert_eq!(
            u32::from_ne_bytes(bytes),
            expected,
            "the helper reports the kernel's verdict faithfully"
        );
        drop(client_end);
    }

    #[test]
    fn a_message_without_a_fd_is_a_protocol_error_not_a_mark_failure() {
        let (client_end, server_end) = socketpair();
        let server = std::thread::spawn(move || serve_marks(server_end, 0));

        // Plain byte, no ancillary data.
        rustix::io::write(client_end.as_fd(), &[0u8]).expect("write");
        let mut bytes = [0u8; 4];
        rustix::io::read(client_end.as_fd(), &mut bytes).expect("the ack arrives");
        assert_eq!(u32::from_ne_bytes(bytes), 74, "EBADMSG");
        drop(client_end);
        let _ = server.join();
    }

    #[test]
    fn the_channel_survives_serve_after_serve() {
        let (client_end, server_end) = socketpair();
        let server = std::thread::spawn(move || serve_marks(server_end, 0));

        // Two independent round trips over the one channel: the loop serves
        // repeatedly, and the verdict mirrors the process's own capability
        // either way.
        for _ in 0..2 {
            let probe = socketpair().0;
            send_fd(client_end.as_fd(), probe.as_fd()).expect("the fd crosses");
            let mut bytes = [0u8; 4];
            rustix::io::read(client_end.as_fd(), &mut bytes).expect("the ack arrives");
            assert_eq!(u32::from_ne_bytes(bytes), probe_capability());
        }
        drop(client_end);
        let _ = server.join();
    }

    #[test]
    fn ack_decode_turns_a_nonzero_result_back_into_an_error() {
        let (one, two) = socketpair();
        let writer = std::thread::spawn(move || send_ack(two.as_fd(), 1)); // EPERM
        writer.join().expect("written").expect("written ok");
        let error = wait_ack(one.as_fd()).expect_err("a nonzero errno is an error");
        assert_eq!(error.raw_os_error(), Some(1));
    }

    #[test]
    fn a_closed_channel_is_eof_not_a_hang() {
        let (one, two) = socketpair();
        drop(two);
        // The peer is gone: poll reports the hangup, the read comes back
        // empty, and the caller hears EOF rather than waiting forever.
        let error = wait_ack(one.as_fd()).expect_err("closed channel");
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn raw_fds_are_not_confused_across_the_pair() {
        // Regression pin for the shape of the thing: the fd number the
        // helper receives is not (and need not be) the number the daemon
        // sent — the kernel renumbers across the boundary — but it must be
        // a valid open socket. Probe with SO_TYPE.
        let (client_end, server_end) = socketpair();
        let probe = socketpair().0;
        let probe_raw = probe.as_raw_fd();
        send_fd(client_end.as_fd(), probe.as_fd()).expect("crosses");
        let mut byte = [0u8; 1];
        let mut iov = [std::io::IoSliceMut::new(&mut byte)];
        let mut control_space = [std::mem::MaybeUninit::uninit(); 256];
        let mut control = rustix::net::RecvAncillaryBuffer::new(&mut control_space);
        rustix::net::recvmsg(
            server_end.as_fd(),
            &mut iov,
            &mut control,
            rustix::net::RecvFlags::empty(),
        )
        .expect("a message");
        use rustix::net::RecvAncillaryMessage;
        let received = control
            .drain()
            .filter_map(|item| match item {
                RecvAncillaryMessage::ScmRights(rights) => Some(rights),
                _ => None,
            })
            .next()
            .and_then(|mut rights| rights.next())
            .expect("a fd arrived");
        use nix::sys::socket::{getsockopt, sockopt::SockType as TypeOpt};
        let kind = getsockopt(&received, TypeOpt).expect("a live socket");
        assert_eq!(kind, nix::sys::socket::SockType::Stream);
        let _ = probe_raw; // numbers may differ; validity is what is pinned
    }
}
