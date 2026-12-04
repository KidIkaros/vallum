# §8 — benchmarks

**Status:** discharges the benchmark item of the plan's §8. The correctness
gates came first, as the house rule requires; this is the first place the cost is
written down. Sections 2A/3A are the 2026-12-04 post-lattice addendum for the
`0x0006` default; the original rows are retained as the historical baseline.
**Depends on:** P1 (the handshake measured), P2/P5 (the data plane and the padded
seal), P6.8 (the wire the numbers describe).
**Code change:** none. Benches only.

---

## 1. Method

- Criterion 0.8.2, release profile, single-threaded.
- Handshake: sample size 20, warm-up 0.5 s, measurement 2 s per benchmark.
- Data plane: sample size 50, same windows.
- Machine: Intel Core i7-10750H @ 2.60 GHz, Linux 7.0.0-38-generic, rustc 1.97.1,
  `powersave` governor.
- Seeds and timestamp are fixed, so a rerun on the same machine is comparable and
  the messages are exactly the ones the frozen vectors describe.

The short windows are a deliberate trade: this is a recorded baseline, not a
tuning exercise. The intervals are printed by criterion and the medians below are
the point estimates; a wide interval (the tri-hybrid `responder_accept`) is
reported as measured, not smoothed.

```sh
cargo bench -p vallum-protocol-tests --bench handshake -- --warm-up-time 0.5 --measurement-time 2
cargo bench -p vallum-protocol-tests --bench dataplane -- --warm-up-time 0.5 --measurement-time 2
```

---

## 2. Handshake

Median time per stage. "Full" is one complete exchange: `InitHello` →
`RespHello` → `InitConf` → verify.

| Suite | initiator_hello | responder_identify | responder_accept | initiator_process_resp | full |
|---|---|---|---|---|---|
| 0x0001 X25519+sntrup761 | 17.94 ms | 9.40 ms | 6.85 ms | 18.74 ms | 52.72 ms |
| 0x0002 X25519+ML-KEM-768 | 358.6 µs | 251.6 µs | 504.6 µs | 581.1 µs | 1.81 ms |
| 0x0003 tri-hybrid | 18.47 ms | 9.51 ms | 7.23 ms | 19.06 ms | 54.27 ms |
| 0x0003 tri-hybrid, signed | 18.47 ms | 9.46 ms | 8.05 ms | 20.26 ms | 56.30 ms |

**The number that matters is the gap between rows 2 and 3.** The tri-hybrid is
dominated by sntrup761: the ML-KEM suite completes an exchange in 1.81 ms, the
sntrup761 suites take 53–55 ms. The custom NTRU Prime implementation costs
roughly 9.4 ms per decapsulation and 18 ms per keygen+encapsulation on this host —
two orders of magnitude above the reference sntrup761 figures (~0.1–0.2 ms). That
is a property of the SDK implementation, not of the protocol: the same wire, the
same schedule, with a different KEM leg is 20–30× cheaper. It is recorded here
because a default suite that costs ~54 ms per handshake is an operational fact,
and because it is the strongest argument for the code-based/alternative-suite
work in §10.

The signed row is not slower in the handshake stage because Falcon's cost is a
verification (~0.3 ms) against a ~9.5 ms decapsulation; the signature's real cost
is the wire (+1649 B per field) and the one-time keygen, both in
`hybrid-identity.md`.


---

## 2A. Post-lattice handshake measurement (2026-12-04)

Same reference host, now Linux `7.0.0-44-generic`, rustc `1.100.0`, Criterion
0.8.2, `powersave` governor. The benchmark matrix was extended to Suites
`0x0004` and `0x0006`; the wire and seeds remain fixed. These numbers are still
both sides in one process, single-threaded, with no network or daemon.

The first full sweep produced these stage medians:

| Suite | initiator_hello | responder_identify | responder_accept | initiator_process_resp | full in that sweep |
|---|---|---|---|---|---|
| 0x0004 post-lattice | 19.56 ms | 11.64 ms | 10.17 ms | 24.68 ms | 59.53 ms |
| 0x0006 post-lattice-dual | 20.66 ms | 10.54 ms | 8.91 ms | 23.63 ms | 72.75 ms |

The `0x0006` full-exchange result did **not** reproduce under repeated targeted
measurement. Running only `full_exchange` with 1 s warm-up and 4 s measurement,
alternating the two post-lattice suites, produced:

| Suite | repeated medians |
|---|---|
| 0x0004 post-lattice | 61.01 ms, then 58.18 ms |
| 0x0006 post-lattice-dual | 57.54 ms, then 57.34 ms |

The honest interpretation is therefore not "the dual combiner is faster" or
"the first sweep's 72.75 ms never happened". It is:

1. the handshake is dominated by sntrup761/HQC work, not by the small dual-KDF
   combiner difference;
2. run-to-run noise on this powersave laptop is material at the 10–20% scale;
3. `0x0006` belongs in the same sntrup761-class cost band as `0x0004`, with a
   repeated point estimate around **57.4 ms**;
4. capacity planning should treat the thin margin over 2,000 devices/core as
   unproven headroom, not as slack.

Using the repeated 57.4 ms point estimate gives **17.4 handshakes/s per core**
and **2,090 derived peers per core** at the 120 s rekey interval (`1 / 0.0574 ×
120`, rounded). This is a derived single-core number with nothing else running;
it is not a sustained daemon measurement.

---

## 2B. Combiner-primitive cost experiment (2026-12-04)

Operator question, answered with measurements: would a BLAKE3 funnel — at
256 bits or at a 512-bit XOF width — be meaningfully faster than the shipped
`0x0006` dual combiner, over the same X25519 + sntrup761 + HQC-128 legs?

**Method.** `crates/vallum-protocol-tests/benches/combiner_exp.rs` implements
the candidate constructions bench-locally: HMAC-BLAKE3 inside the RFC 5869
envelope, with the hash being plain BLAKE3-256 or BLAKE3's XOF squeezed to 64
bytes ("BLAKE3-512"). A wrapper type delegates every `CryptoSuite` method to
the production `0x0006` suite — legs, wire shapes, transcripts, and reported
suite id byte-identical — overriding **only** the combiner hook, so the
combiner primitive is the sole variable. Nothing here is wire-admitted: no
suite id was assigned, retired `0x0005` stayed dead, and no production path
was touched. Both handshake sides run the same experimental construction, so
mutual key confirmation completing proves the derivation path is genuinely
exercised.

**The combiner itself, at production-shaped inputs** (32-byte transcript-hash
salt, 96 bytes of concatenated leg secrets, 32-byte output):

| construction | median |
|---|---|
| production `0x0004` single HKDF-SHA3-256 | 6.64 µs |
| production `0x0006` dual SHA3-512 XOR BLAKE3-256 | 8.48 µs |
| experimental BLAKE3-256-only funnel | 1.23 µs |
| experimental BLAKE3-512-XOF-only funnel | 1.27 µs |

BLAKE3 really is 5–7× faster than the SHA3 constructions at this size, and
the 512-bit XOF width costs essentially nothing over 256 bits.

**The full handshake, same binary, same run, only the combiner varying:**

| variant | median full exchange |
|---|---|
| `0x0004` production | 89.96 ms |
| `0x0006` production | 85.24 ms |
| BLAKE3-256-only experimental | 79.21 ms |
| BLAKE3-512-only experimental | 80.09 ms |

**These millisecond differences are not the combiner, and the run itself
proves it.** The combiner is invoked once per side — two calls per exchange —
so replacing the dual with a BLAKE3-only funnel can save at most **~14.5 µs**,
which is 0.025% of the exchange. The observed gaps are ~400× larger than the
maximum possible combiner effect. The medians decrease monotonically in bench
execution order — the signature of frequency/thermal drift on this powersave
laptop — and the production `0x0006` median measured 57.3 ms in §2A against
85.2 ms in this run, a 28 ms environmental swing on identical wire semantics.

**Verdict.** Combiner primitive choice is worth at most ~14.5 µs per
handshake either way; it is unmeasurable end-to-end on this class of machine.
The 512-bit XOF width additionally buys nothing cryptographically — HKDF
output width is independent of internal PRF width, and BLAKE3's design
security level does not scale with squeeze length. There is therefore no
performance case for a single-funnel combiner at any width, and a BLAKE3-only
funnel remains what it was when the `0x0005` experiment rejected it: the
single-hash point of failure relocated, not removed. The dual combiner's
entire cost is ~1.9 µs per call over the legacy single funnel — about 4 µs
per handshake for the insurance that either hash family alone can carry the
composition.

---

## 3. Data plane (historical tri-hybrid baseline)

| Payload | seal | open | seal throughput | open throughput |
|---|---|---|---|---|
| 64 B | 941 ns | 780 ns | 64.9 MiB/s | 78.2 MiB/s |
| 512 B | 2.01 µs | 1.77 µs | 242.8 MiB/s | 276.0 MiB/s |
| 1380 B | 4.07 µs | 3.93 µs | 323.2 MiB/s | 334.6 MiB/s |
| padded to 1400 | 4.13 µs | — | 323.2 MiB/s | — |

At the default inner MTU a data packet costs ~4 µs in each direction, so the
crypto is not the bottleneck at any realistic packet rate; the padded seal costs
the same as an unpadded 1380-byte packet because the work is the AEAD, not the
payload's contents. Throughput here is per-operation on one core and does **not**
include the daemon's loop, sockets, or TUN — those are not measured (see §5).


---

## 3A. Post-lattice data plane (2026-12-04)

The data-plane benchmark now measures the same operation under the legacy
tri-hybrid, `0x0004`, and `0x0006` labels. The per-packet numbers are expected
to be close: the suite id changes key establishment and combiner semantics, not
the AEAD payload algorithm. That expectation is now measured rather than
assumed.

For default `0x0006`:

| Payload | seal | open | seal throughput | open throughput |
|---|---|---|---|---|
| 64 B | 902 ns | 715 ns | 67.6 MiB/s | 85.4 MiB/s |
| 512 B | 1.81 µs | 1.57 µs | 269.1 MiB/s | 311.5 MiB/s |
| 1380 B | 3.85 µs | 3.53 µs | 341.5 MiB/s | 372.9 MiB/s |
| padded to 1400 | 4.01 µs | — | 332.9 MiB/s | — |

`vallum bench` on the same host, release binary, default `0x0006`, 1380 B and
2,000 iterations reported median **4.4 µs seal** and **3.7 µs open** (298/341
MiB/s). The small difference from Criterion is the instrument, not a second
cryptographic result: the CLI batches operations and reports batch statistics.

---

## 4. Against PQ-WireGuard's reported numbers

The plan asked for this comparison, and the honest form is a table of what is and
is not comparable.

| Quantity | PQ-WireGuard (paper) | Vallum (measured/frozen) | Comparable? |
|---|---|---|---|
| Handshake messages | 3 | 3 | yes |
| Bytes on the wire | ≤ 1232 B per message; 2654 B total | 4609 + 4414 + 52 = **9075 B** | **no** — different design |
| Static key material on the wire | none (McEliece pk ~1 MB, configured out of band) | full hybrid ciphertext (1039/1088 B) in op A and op C | **no** |
| Handshake cost vs WireGuard | < 70 % slower client, ~50 % server | not measured against WireGuard | **no** — no implementation here |
| KEM family | McEliece (code-based) + Saber (lattice) | X25519 + sntrup761 + ML-KEM-768 | **no** — different diversity |

The size difference is the protocol's design, not an inefficiency: PQ-WireGuard
assumes a ~1 MB McEliece public key is provisioned out of band, which is
incompatible with a peer line a human pastes into a config. Vallum pays for
self-contained peer configuration with bytes. A real timing comparison would
require building PQ-WireGuard and running both on this host with the same message
pattern; that is not done here, and no claim rests on it.

---

## 5. What this does **not** claim

1. **No daemon throughput.** The loop, the socket, the TUN, and the segmentation
   envelope are not in these numbers.
2. **No head-to-head with PQ-WireGuard or WireGuard.** Different hardware, no
   implementation in the repo, different wire design.
3. **No tuning.** Short measurement windows, `powersave` governor, a laptop CPU.
   The numbers are a baseline for a regression, not a capability claim.
4. **No claim that the sntrup761 cost is inherent.** It is this implementation's
   cost; the reference figures are cited to show the gap, not to promise a fix.
5. **No multi-core or batched figures.** One operation at a time, one thread.
