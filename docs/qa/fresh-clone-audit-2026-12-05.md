# Fresh-clone and README accuracy audit — 2026-12-05

Close-out evidence for GitHub issue #42. Two objects were audited separately:
the source tree at `f79bcc7` (then `HEAD`) and the public v1.13.0 release a
stranger actually receives through `--from-release`.

## Stranger-path evidence

- Fresh clone: `/tmp/vallum-closeout-2026-12-04/fresh-clone`.
- `scripts/verify.sh` in that fresh clone: **PASS** (exit 0), including the
  workspace tests, standalone source-build check, TUI snapshot, durable-state
  coverage, supply-chain check, netns e2e, isolation, agent enrolment, account
  tenancy, carrier matrix, seccomp oracle, release-signature round trip, GUI
  version parity, and release parity check.
- The release parity warning is intentional and accurate: `HEAD` is ahead of
  v1.13.0, so a stranger using `--from-release` receives v1.13.0 rather than
  the current source tree.
- The public installer was downloaded anonymously and run against a staged
  root. The release signature verified as `vallum-release`, the tarball
  checksum verified, and the staged install exited 0.
- Staged install checks: binaries mode 0755, the sudoers fragment mode 0440,
  systemd units mode 0644, and `x-scheme-handler/vallum` resolved to
  `vallum-gui.desktop`. `vallum-gui` runtime library resolution was complete
  on the audit host.
- README Method B key commands were executed exactly: `vallum keygen --output`
  and `vallum pubkey --private-key` both succeeded; the generated private key
  was mode 0600.

## Findings fixed in the close-out commit

1. **Installed web-console regression.** `vallum-gui --serve` in the v1.13.0
   release authenticated correctly but returned 404 outside a source checkout:
   the HTTP transport read relative `ui/dist` files that are not installed.
   The binary now embeds the same Vite artifacts Tauri embeds, while a
   filesystem `ui/dist` still wins in development. Regression evidence:
   forced missing UI directory produced token exchange `302`, `/` `200`, and
   the hashed JavaScript asset `200`.
2. **Origin CLI drift.** Vallum documentation, the signup page, error text,
   and config comments named `origin account --json`, which the installed
   Origin CLI does not implement. They now name the real invocation,
   `origin account --blind-only`.
3. **Roadmap/repository drift.** The README roadmap still listed shipped
   tls/quic/ss carriers as future work, and the repository-structure text
   pinned a stale ADR range. Both now describe the current state without a
   range that can drift again.
4. **Build prerequisite dispersion.** The quickstart now distinguishes the
   CLI-only source build from the optional cockpit build, and `docs/gui.md`
   now states runtime WebKitGTK requirements, `--serve` independence from
   WebKitGTK, and the Debian/Ubuntu development packages needed for the full
   workspace/verify build.
5. **Credential grammar/recovery residue.** `service/README.md` and the site
   now carry both account credential shapes (32-hex native and 64-hex OIP-1
   blind service hash) alongside the recovery-code nuance; the desk schema
   migration comment now scopes its 32-hex statement to the legacy v6 rows it
   actually migrates.
6. **Staged-install stray write.** A `--root DIR` install still ran the
   per-user `xdg-mime default …` command whenever `SUDO_USER` was present,
   violating the staged install's “touch nothing outside DIR” contract. The
   per-user bind now runs only for a real host install. Re-probe with
   `SUDO_USER` set: staged install exited 0, wrote the system default inside
   the staged tree, and the invoking user's host `~/.config/mimeapps.list`
   timestamp was unchanged.

## Follow-up issue filed

- **#54 — console fallback is not WebKit-independent.** `vallum-gui --serve`
  avoids creating a WebView, but the single `vallum-gui` ELF still has
  `NEEDED` entries for WebKitGTK/GTK/libsoup/JavaScriptCore. On a machine
  missing those runtime libraries the fallback cannot even exec. The audit
  corrected `docs/gui.md` to state the current limitation honestly and filed
  #54 for the real WebKit-free transport instead of hiding the constraint in
  this close-out.
- **#55 — stdin join is undiscoverable.** `vallum join -` already implements
  the secret-safe stdin path, but `vallum join --help` does not say so, and
  the argv-exposure warning names the setup command shape (`--join -`) rather
  than the dedicated command shape (`vallum join -`). The quickstart now
  models `sudo vallum join -`; #55 tracks the CLI help/warning fix.

## u0006-style stray-state probe

There is no literal `u0006` reference in the repository or in issue #42 beyond
the phrase itself. The audit therefore treated it as a probe for stale local
state left by installs/tests rather than as a named regression.

- `scripts/check-state-coverage.sh` passed inside the fresh-clone verify gate.
- `vallum uninstall --dry-run` exited 0 and enumerated the full removal surface:
  units, quick detach verbs, sysctl/tmpfiles, man pages, completions, desktop
  files, MIME registration, ops/sudoers files, service helpers, and binaries.
- On the operator host it also warned about three orphaned `.quick` bookkeeping
  files (`vallumtest0`, `owtest1`, `vallumrc0`) whose configs no longer exist.
  Read-only host probes found no matching links, no matching routes, no table
  51820 rules, and no stale ip-rule entries. This is therefore leftover
  bookkeeping on a development host, not live stranger-install state. The
  uninstaller's warning is deliberate because deleting the record would erase
  the information needed to clean rules by hand if they did exist.

## OIP-1 end-to-end proof

The extended `scripts/accept-tenancy.sh` gate passed with 14 assertions using
a real 64-hex blind service hash minted by `origin account --blind-only`.
The proof covered both token families in one run:

- alpha signup adopted the exact 64-hex OIP-1 hash;
- beta signup minted and used the native 32-hex account;
- both account shapes went through the same `vallum://join` enrolment path;
- alpha's sealed config retained the exact OIP-1 token and loopback desk
  endpoint;
- `vallum account --json` read the live desk answer for the OIP-1 account and
  saw the enrolled devices;
- `vallum://account` recorded the exact 64-hex token at mode 0600 without
  enrolling a device;
- the pre-existing tenancy invariants still held: intra-account forwarding,
  cross-account isolation, WAN preservation, empty-map fail-closed behaviour,
  and convergence after restoring the desk map.

## Final local verification

- `cargo fmt --check`: PASS
- `cargo clippy -p vallum-gui --bin vallum-gui --tests -- -D warnings`: PASS
- `cargo test --workspace`: PASS — 1078 passed, 0 failed, 2 ignored
- `python3 -m unittest service/test_vallum_uri.py service/test_vallum_desk.py`:
  348 tests, PASS
- `scripts/accept-tenancy.sh` with a real Origin-generated OIP-1 hash:
  PASS, 14 assertions
- `scripts/accept-install-layout.sh`: PASS, 5 assertions, including the new
  regression probe that a `--root` install makes no per-user `su`/`xdg-mime`
  crossing even when `SUDO_USER` is present
- `cargo build --release -p vallum-gui`: PASS; the stripped release binary
  served `/` and its hashed JavaScript asset with status 200 even when
  `--ui` named a nonexistent directory. No embedded UI source paths are
  present in the release binary. (Other unremapped cargo-registry paths are
  expected in a direct local build; `scripts/release.sh` applies the release
  path remapping.)
- `scripts/verify.sh` on the final working tree: PASS. The netns E2E legs are
  not re-run implicitly by that default invocation; their fresh-clone evidence
  is the full PASS above, and the changed OIP-1/tenancy leg was re-run
  explicitly with the real Origin hash.

## Addendum — clean-code review pass on the close-out diff

The close-out commits were run through a structured review before push
review, and eight findings were fixed in a follow-up commit: the
extension→MIME rule is extracted to one function shared by the filesystem
and embedded paths; the build script's dist walk now fails loudly on any
unreadable entry instead of silently embedding a partial table; the two
signup helpers share one post/assert spine; the desk URL is a single
`DESK_URL` definition instead of three hardcoded copies; the tenancy gate
joins with the desk's own minted connect URI (rewriting only the loopback
scheme, and failing closed for any non-loopback desk) rather than a
parallel construction that could drift from the grammar it tests; the
layout probe's marker moved outside the staged tree it measures; and two
over-long lines were rewrapped. Both gates were re-run green after the
refactor.
