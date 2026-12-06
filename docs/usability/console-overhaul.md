# Vallum console UX / DX overhaul

## Operator contract

The primary view must answer: is internet traffic protected, blocked, or using
the normal connection? If uncertain, say what is *not* known. The operator
chooses a connection once when several are installed; browsing is read-only.
The main action starts a stopped selected connection or previews a disconnect.
No "service active" badge is a substitute for measured routing and a recent
peer handshake.

Connected device details, packet telemetry and configuration remain in the
Devices, Monitoring and Settings sections. They do not compete with protection
status. The brandkit's obsidian/cyan/semantic palette and mono typography stay;
navigation and panel labels use readable sentence case.

## State ownership

- `crates/vallum-gui/ui/src/lib/protection.ts` is the pure projection from
  selected target + systemd + host routes/DNS/guard + daemon answer + handshake
  freshness to user-facing state and next step. Change behavior there first,
  add a matching case to `protection.test.mjs`, then update the renderer.
- `GuardView.tsx` handles only the status, selection, action and preview. It
  never infers protection from systemd alone or calls privileged commands on
  selection. Error toasts say whether an action actually changed anything.
- `vallum-console::service_targets` finds loaded service units and readable
  sockets. The installed `vallum-ops list` supplies names of stopped, disabled
  configurations even when `/etc/vallum` is unreadable to the console user.
  The helper prints names, not keys or config content. Install the updated
  helper before expecting this fallback on an existing host.
- `/api/targets` and `list_targets` expose the same contract over HTTP and
  Tauri. The UI only offers Connect for a selected, installed unit. A missing
  socket is not evidence of a missing configuration.

## Extending the console

1. Record the operator goal and observable evidence for a new state.
2. Add its precedence to `protectionState`; leak/guard/unknown must not be
   swallowed by a healthy-looking service indicator.
3. Add a pure-state test and a browser fixture; assert the user-visible
   headline, next action, and lack of silent service writes.
4. Render desktop and mobile; check focus, 44px default controls and no
   contradictory copy across surfaces. Do not move backend internals into
   the status headline.
5. Run `npm run build`, `npm run lint`, `node --test
   src/lib/protection.test.mjs`, `npm run test:ui` from `crates/vallum-gui/ui`,
   then `cargo test -p vallum-console --lib` from the repo root.

`npm run test:ui` starts a local Vite server and intercepts *all* `/api`
requests in Chromium. Tests cannot start or stop a real tunnel. To inspect the
advanced screens as pixels, set `VALLUM_UI_SCREENSHOTS=/tmp` for that run.
The Playwright browser must be installed once (`npx playwright install
chromium`).

## Design audit (Tidwell / Hix & Hartson)

| check | current evidence | next evaluation |
|-------|------------------|-----------------|
| Wayfinding | Four persistent sections, Setup and Diagnostics present even with no socket; overview is the escape hatch | Watch a new operator navigate without prompting |
| Hierarchy | One protection sentence and one primary action; advanced cockpit behind Details | 3-second unaided comprehension test |
| Actions | Selection is read-only; disconnect previews consequence; mutations report result | Test real Connect/Disconnect on an installed host |
| Input | Existing advanced forms retain validation and confirmation; not redesigned in this pass | Inspect errors and return paths form by form |
| Data | Throughput, peers, packet counters and raw config remain explorable in advanced sections | Validate density with operators who actually use those tools |
| Mobile | 390px browser fixture checks no horizontal overflow, focus movement and 44px Connect | Manual touch-device trial |

The browser fixtures measure correctness, **not** usability time or
satisfaction. The usability specification in `console-spec.md` needs an
unaided participant cycle to measure A1, A2 and A8. This is still a first
iteration, not a claim that a screenshot proved the app easy to use.
