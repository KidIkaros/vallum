# Console usability specification — vallum operations console

Process basis: Hix & Hartson, *Developing User Interfaces*. Usability is
specified measurably or not at all: attribute, measuring instrument, worst
acceptable level, planned target. "Intuitive" appears nowhere in this file.

## User classes (from contextual inquiry, 2026-12-05/06 session)

- **U1 — the operator** (primary, currently a population of one): technical,
  not a networking specialist. Owns a small personal network (laptop client,
  VPS server). Usage is intermittent — checks the console occasionally,
  expects protection to be a glanceable fact, and must be able to act after
  weeks of not thinking about the product. Observed failures this session:
  could not parse SERVICE vs TUNNEL states, could not find a connect action,
  could not interpret the empty main area, did not know which of three
  configs was real.
- **U2 — cohort beta user** (anticipated): invited operator of a small
  network, less context than U1 by definition. Not yet measurable; the spec
  is written so that meeting it for U1 makes U2 plausible.

## Tasks (observed and inferred, frequency-ordered)

| # | Task | Frequency | Criticality |
|---|------|-----------|-------------|
| T1 | Determine whether traffic is protected right now | every session | critical |
| T2 | Become protected when not (connect) | most sessions | critical |
| T3 | Determine whether something is wrong, and what | occasional | critical |
| T4 | Stop protection deliberately (disconnect) | rare | important |
| T5 | Understand what a failure means and what to do next | rare | critical |
| T6 | Inspect machinery detail (peers, throughput, crypto) | rare | secondary |

## Usability attributes, instruments, levels

| # | Attribute | Measuring instrument | Worst acceptable | Planned target |
|---|-----------|---------------------|------------------|----------------|
| A1 | Time to correct protection statement — participant says aloud, correctly, whether traffic is protected/blocked/leaking | think-aloud task, timer starts when the console window becomes visible, stops at correct verbal answer | 10 s | 3 s |
| A2 | Time to initiate connect — from cold console open to service-start issued | task timer, unaided | 60 s, hints allowed | 15 s, no hints, one obvious action |
| A3 | Implementation nouns required for T1/T2 — count of systemd/unit/interface/config-file terms the participant must understand to complete T1 and T2 | count on the primary surface in each state | 2 | 0 |
| A4 | Simultaneous contradictions — count of visibly co-present elements asserting incompatible states (the SERVICE:ACTIVE / TUNNEL:DISCONNECTED class) | audit per rendered state, all fixture states | 0 | 0 |
| A5 | Steady-state void time — milliseconds the main area renders content-free after all probes resolve, in any state | screenshot diff at probe-settle time, per state | 0 ms | 0 ms |
| A6 | Correct next action present in failure states — leaking/attention states offer the action that actually addresses the cause | fixture-injected states, audit against cause | every state | every state |
| A7 | Honesty — no element asserts a state the host evidence contradicts (the chip that said "tunnel is up" for a mere socket answer is the canonical violation) | audit of derivations against host truth | 0 violations | 0 violations |
| A8 | Post-absence recovery — after four weeks away, operator can still complete T1–T3 | think-aloud re-test after real elapsed absence | completes all three | completes all three unaided |

## Evaluation plan (formative, small samples, iterating)

- Participant pool: U1 (n=1 per cycle — the pool is what it is; cycles
  compensate). Method: think-aloud over real rendered states.
- State injection: fixture harness forcing secured / unsecured / leaking /
  attention / blind-console states, since waiting for real failures is not a
  research plan.
- Cycle cadence: each redesign pass → one evaluation pass → findings feed
  the next iteration. Findings are recorded here per attribute.
- Summative check: deferred to cohort; not this spec's concern yet.

## Evaluation log

| date | cycle | attribute findings | redesign decisions |
|------|-------|--------------------|--------------------|
| 2026-12-06 | baseline (pre-redesign) | A1/A2 not timed; operator reported being unable to find Connect; A3 failed (unit names required); A4 failed (service active beside tunnel disconnected); A5 failed in observed screenshot | Guard surface reconstruction approved; preserve the existing brandkit and detailed cockpit |
| 2026-12-06 | browser fixture cycle | A4 passed in five scripted states; A5 passed in screenshots at desktop and mobile widths; A6 passed for blocked, off, leak and unverified states; A1/A2/A8 require an unaided participant, not a screenshot | Single protection model, explicit connection choice and one primary action; four Playwright browser journeys added |

## Interaction contract

| Starting condition | User action | Feedback | Exit / recovery |
|--------------------|-------------|----------|-----------------|
| More than one tunnel installed | Choose a connection | State and host checks update for that selection only | Choose another; no service changes on selection |
| Tunnel stopped, internet normal | Connect | Button shows progress; service and route are re-read | Diagnostic message on refusal; no claim of protection until fresh peer + host checks agree |
| Tunnel stopped, guard blocking traffic | Connect | Guard remains visible until host checks change | Diagnostics if tunnel cannot start |
| Full tunnel, recent handshake, no observed bypass | Disconnect, then confirm | Consequence (normal connection may resume) shown before stop | Connect again |
| IPv6 or DNS bypass found | Inspect host checks or disconnect | Specific bypass named, not a green service badge | Diagnostics; disconnect previews its effect |
| Socket unreadable or daemon silent | Open Diagnostics | Host route may be known, but peer verification remains unknown | Fix access/daemon; retry is automatic on probe cadence |

The console does not start, stop, restart or auto-select an instance simply
because it was first in a directory. Service names remain diagnostic vocabulary
only; the primary screen speaks in connections and host outcomes.
