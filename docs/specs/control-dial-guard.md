# Control-Dial Guard for the TCP Pre-Filter

Status: implemented (owner-approved «А» + control dial). Applies to the wave-1
TCP pre-filter in `internal/probe`.

## Background

Owner ruling «А» (2026-11-30) makes the cheap TCP pre-filter dial a real check:
a failed dial writes a `prefilter-dead` failed verdict for every node on that
endpoint, immediately and without a probe.

The 2026-12-15 start-refusal experiment (provenance:
`~/.opencode/plan/public_vpn/start-refusal-experiment/results/20261215-233249/REPORT.md`)
showed that the environment itself can refuse new TCP connections for tens of
seconds at a time. During the experiment 197 of 541 remote attempts refused
(36.5 %); 195 of 197 refusals fell inside the measured gateway Wi-Fi RST band
and 0 of 197 fell inside the laptop-local RST band. The refusal episodes
pre-existed a daemon restart, and a start-wave saw 54,039 pre-filter
refusals versus ~2,900 on a normal wave. Under plain «А» such an episode
would write node-failure verdicts for the whole candidate set even though the
nodes were never at fault.

The control-dial guard is the narrow, wave-independent fix: the daemon dials a
small set of known-good control endpoints on a fixed cadence. If a
**refused** pre-filter dial happens within one sampling interval of a
**LAN-band** control refusal (a refusal fast enough to have come from the
local network path, not the far end), the refusal is environment-degraded:
the node is carried over without a verdict instead of being written as failed.

## Measured latency bands

From the 2026-12-15 report (`summary.txt` / `analyze.txt`):

| Path | Latency | Notes |
| :-- | :-- | :-- |
| loopback RST (`127.0.0.1:1`) | p50 0.135 ms, p99 0.299 ms | band ceiling 0.676 ms; 0/197 refusals |
| gateway RST over Wi-Fi (`192.168.1.1:1`) | p50 1.708 ms, min 1.143 ms | 195/197 refusals in the gateway band |
| remote refusal (`1.1.1.1:443`, `8.8.8.8:443`, `9.9.9.9:443`) | p50 2.270–2.541 ms, min 1.753–1.936 ms | 1.33–1.49 × gateway RST |
| remote successful TCP connect (same addresses) | min 18.693–40.961 ms, p50 22.552–50.164 ms | 9.7–21.8 × slower than a refusal |

The default `[probe].tcp_control_lan_ceiling = "10ms"` sits above the observed
local/gateway RST band (≤ ~5.7 ms p99 on the gateway reference) and far below
the fastest successful remote connect (18.7 ms), so a control dial that is
refused at ≤ 10 ms is classified as a LAN-band refusal while an ordinary
remote refusal (2–3 ms could also happen upstream) is still caught by the
sampler's own dial — the guard only reacts to *control* refusals inside the
LAN band. The provenance path above is documentation only; nothing in the
build or runtime depends on it.

## Sampler (`internal/probe/control.go`)

`ControlSampler` is a daemon-lifetime, wave-independent dialer:

- Dials every configured endpoint once immediately at `Run` start, then once
  per `tcp_control_interval` (no busy loop; a ticker or an injected tick
  channel).
- Each dial is bounded by `tcp_control_timeout` and aborted by the parent
  context. A dial aborted by parent context cancellation is **not** recorded
  (shutdown is not a sample).
- Each completed dial is recorded as one `ControlSample`: endpoint,
  timestamp `At`, outcome, latency, and the derived `LANBand` flag.
- Outcome is a closed set:
  - `ok` — dial succeeded (nil error);
  - `refused` — `ECONNREFUSED` (dial class `refused`);
  - `timeout` — per-dial deadline exceeded (dial class `timeout`);
  - `other` — every other failure (DNS, unreachable, reset, …).
- `LANBand` is true iff `outcome == "refused"` and `latency <= ceiling`
  (inclusive). Timeouts and all other failures are never LAN-band, no matter
  how fast they fail.
- History is bounded (4096 samples), kept sorted by `(At, Endpoint)`; record
  and query are mutex-protected.
- `Run(ctx)` blocks until `ctx` is canceled and waits for all in-flight dials
  before returning, so no goroutine is left behind.

### Window and precedence

For a refused pre-filter dial completed at time `t`, the guard queries
`ControlRefusal(t)` and matches any LAN-band refused sample with
`At ∈ [t - interval, t + interval]` (inclusive edges).

One sampling interval each side is the smallest window that guarantees the
answer covers the neighboring control observation around the node's dial: each
endpoint is sampled at most once per interval, so a control refusal on either
side of `t` within one interval is the closest possible evidence.

Endpoint disagreement and ties:

- **Any** LAN-band refusal in the window wins over `ok`, `other`, or `timeout`
  samples from another endpoint. A confirmed LAN-band RST proves the
  environment refused a fresh TCP connection; another endpoint succeeding in
  the same window does not cancel that evidence.
- Among several qualifying LAN-band refusals, the sample **closest in time to
  `t`** wins. Ties break by endpoint name ascending, then earlier timestamp.
  The winning sample's `(Endpoint, At)` is the identity used for the wave
  summary's `M` count.

## Wave integration

In `runTCPPrefilter` the guard is consulted only for endpoints whose pre-filter
dial outcome is `refused` (never for `timeout`, `dns`, `unreachable`, `reset`,
or any `other` class). The query timestamp is that dial's completion instant.

- In-window refusal → the job is marked `degraded` (not `excluded`):
  - no store record is written (`prefilter-dead` is **not** emitted);
  - no `Settle` event is emitted;
  - the node is carried over without a verdict under the new carry class
    `control-degraded` (so it stays selectable and is re-tried next wave);
  - it is **not** counted in `PrefilterDropped` / `PrefilterReasons` and not
    counted as refusal-for-eviction.
- Out-of-window refusal, guard disabled, or no control refusal → behavior and
  output are byte-identical to plain ruling «А».

`WaveReport` gains two fields: `PrefilterDegraded` (N, nodes whose refused
pre-filter dial was degraded) and `ControlRefused` (M, distinct matched
control-sample identities; `N > 0` implies `M > 0`). Degraded nodes count in
`CarriedOver` and `CarryClasses["control-degraded"]`, preserving the row
invariant (`SkippedFresh + SkippedKnownAlive + PrefilterDropped + Probed +
CarriedOver == Candidates`).

Summary surfaces (all conditional, so zero-degraded output is unchanged):

- stage line: `probe pre-filter: … unchecked U, degraded N; drops …` — the
  `, degraded N` segment appears only when `N > 0`;
- carry line: `probe carry-over: … control-degraded N` — appended only when
  `N > 0`;
- wave completion line: `probe complete: … pre-filter-dropped D (…); pre-filter-degraded N (control refused M× — refusals not written as verdicts); carried over without a verdict C; …` — the segment appears only when `N > 0`.

Daemon lifecycle: `assay watch` starts the sampler before the READY handshake
and stops it (cancel + wait) on shutdown. One-shot CLI waves (`assay probe`,
`assay maintain`) pass a nil guard and keep plain «А» behavior.

## Configuration (`[probe]`)

| Knob | Default | Meaning |
| :-- | :-- | :-- |
| `tcp_control` | `["1.1.1.1:443", "8.8.8.8:443"]` | control endpoints (`host:port`); absent = default list; explicit `[]` **disables the guard entirely** (restores plain «А») |
| `tcp_control_interval` | `2s` | sampler cadence and degradation window half-width; `0` = default; negative invalid |
| `tcp_control_timeout` | `1s` | per-control-dial bound (DNS included); `0` = default; negative invalid |
| `tcp_control_lan_ceiling` | `10ms` | inclusive LAN-band ceiling for a refused control dial; `0` = default; negative invalid |

Validation: each `tcp_control` entry must parse as `host:port` with a
non-empty host and port 1–65535 (`net.SplitHostPort`); failures name
`probe.tcp_control[i]`. The disable path is deliberately an explicit empty
list (`tcp_control = []`), distinguished from an absent key by the TOML
decoder (absent `[]string` is `nil`, explicit `[]` is non-nil empty).

## Read-only diagnostic

`assay status --control` dials the configured control endpoints **once** and
prints one line per endpoint with its outcome, LAN-band classification and
latency, followed by the current LAN-band verdict (`LAN-BAND REFUSAL` if any
configured endpoint refused at or below the ceiling, otherwise `no LAN-band
refusal`). With `tcp_control = []` it prints the disabled state and dials
nothing. It writes no data files and never runs a wave. `--control` cannot be
combined with `--json` (the JSON schema is pinned).

## Tests

- `internal/config/control_test.go` — defaults, explicit values, explicit
  empty disable, negative durations, invalid endpoints.
- `internal/probe/control_internal_test.go` — classification and LAN ceiling
  edges (below/at/above), shutdown abort not a sample, window edges, endpoint
  disagreement/precedence/ties, bounded history, deterministic ticker run and
  clean shutdown with goroutine-leak assertion, race test with concurrent
  queries.
- `internal/probe/control_wave_internal_test.go` — in-window refusals produce
  zero verdicts and a `control-degraded` carry-over (M counts distinct matched
  samples), out-of-window byte-identical to ruling «А», non-refused drops never
  degraded.
- `internal/cli/probe_complete_internal_test.go` — summary line with N > 0 and
  N = 0.
- `internal/cli/status_control_internal_test.go` — diagnostics: once-dial,
  per-endpoint latency output, LAN-band verdict branches, disabled path,
  `--json` rejection, read-only check.
- `internal/cli/watch_control_internal_test.go` — daemon lifecycle
  (start before READY, stop on shutdown), disabled nil guard, production deps
  wiring.
