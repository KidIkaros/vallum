# ADR-0058: The console core is a crate, and its WebKit-free transport a binary

**Date**: 2026-12-05
**Status**: agent default — pending operator ratification
**Deciders**: agent (no operator decision in-session)

## Context

Issue #54: `vallum-gui --serve` existed for machines whose WebKitGTK cannot
render — yet it was a flag on the one binary that hard-links WebKitGTK. A
missing or broken `libwebkit2gtk-4.1` means the dynamic loader refuses the
binary before `main` runs: the fallback could not execute on exactly the
machines it existed for. The close-out audit had already made the serving
transport correct (embedded UI assets, so no source checkout is needed);
what it could not do was make it *reachable*.

The crate layout hid the fact that the coupling was already shallow: of the
console's implementation, only the Tauri command wrappers, the event loop
and `fn main` ever named `tauri`. The inner ring — the command workers,
`dispatch`, the serve transport, snapshot/hostfacts — was WebKit-free in
everything but where it physically lived.

## Decision

**The console splits at its real boundary.**

- `crates/vallum-console` is a new crate carrying the inner ring: the
  command surface (`*_at` workers, `dispatch`, `Console` state), the serve
  transport, and the embedded-UI table. It depends on nothing graphical.
  Its binary, **`vallum-console`**, serves the console over loopback HTTP
  (default port 7317) and is what ships as the fallback in release
  tarballs, install layouts, man pages and gates.
- `crates/vallum-gui` keeps only the webview shell: thin `#[tauri::command]`
  wrappers, the poll loop's emit edge, and the Tauri builder. All behavior
  is imported from `vallum-console`.
- `vallum-gui --serve` is gone as a serving path. The flag is still
  recognised, only to print a pointer to `vallum-console` — because the
  machines in question cannot exec the binary to see the message, the
  pointer exists for developers, and the install-time WebKit note now names
  the fallback as well.

Two consequences of the split shaped the core crate's design:

1. **The poller's cadence dance moved inside `Console`.** The shell's poll
   loop used to reach into the condvar/mutex internals; cross-crate that is
   impossible, and correctly so. `Console::socket_to_poll` is the wait,
   `Console::note_window_state` the window report — the cadence constants
   (the ADR's accept-loop budget) moved with them, because they are core
   policy, not shell preference.
2. **The transport-parity test reads across both crates.** It already
   asserted three surfaces in one place (Tauri handler list, HTTP dispatch
   arms, the TypeScript bridge); it now additionally proves the two crates
   cannot drift, reading `../../vallum-console/src/serve.rs` by relative
   path — fragile by design, in that a moved file fails the suite loudly.

The UI assets are still embedded twice across the two shipped binaries
(once by Tauri's codegen in `vallum-gui`, once raw in `vallum-console`).
That is now *per-transport* embedding rather than duplication in one
binary: each transport carries exactly the copy it serves.

## Consequences

- A machine without WebKitGTK gets the working console: `vallum-console`
  execs, serves the embedded UI, and dispatches the same command set — the
  parity suite enforces the sameness.
- Release tarballs, `install.sh`, the layout acceptance gate, the cancel
  gate and the smoke harness all carry or exercise `vallum-console`; the
  harnesses switch to it because the serving transport lives there now.
- The aarch64 cross-build does not ship `vallum-console` yet — nothing in
  it blocks a zigbuild (no webview sysroot needed), so extending the arm
  artifact is a follow-up rather than a redesign.
- `vallum-gui` shrinks: no serve transport, no embedded table, no socket
  workers. What remains is honestly a shell.
- The deb/rpm desktop bundles (`package-desktop.sh`, `cargo tauri build`)
  ship only the cockpit binary for now — extending them with
  `vallum-console` is a bundling follow-up, not part of this split. The
  canonical install path (the release tarball through `install.sh`)
  carries both.
