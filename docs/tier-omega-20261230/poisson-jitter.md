# Poisson jitter mail engine — design + test contract

ROUT / Delplanche. Draft-only; nothing here is wired into live mail.

## Problem

Transactional mail emitted immediately on a user action leaks timing:
an observer who can see outbound SMTP (or inbox arrival) correlates
trigger → emission, and a queued burst (post publish, digest) leaves as
a recognisable batch edge with a sharp start.

## Model

Inter-arrival delays `T ~ Exp(lambda)`, mean `1/lambda`, sampled by
inversion `T = -ln(1-U)/lambda`. A burst of N messages is scheduled at
cumulative offsets, so emission is a memoryless Poisson stream: the
gap distribution gives no information about how long the queue has
been draining or how much remains.

Per-class policies (starting points, owner-tunable, not yet approved
for live): auth mail mean 2 s / cap 15 s; notification mean 30 s /
cap 180 s; post/digest mean 120 s / cap 900 s.

## Honest tradeoffs, enforced in code

- **Truncation is counted, never resampled.** A hard cap is an SLA
  decision that measurably weakens the distribution (mean of the
  truncated stream is below the nominal mean: measured 9.506 s at
  mean 10 / cap 30, truncation 5.08% vs analytic `exp(-3)=4.98%`).
  `Scheduler.truncated/drawn` exposes the rate; alerting on it is a
  host responsibility.
- **Cap below mean is a config error** (>63% truncation is not jitter).
- **Seed = CSPRNG or worthless.** The in-crate SplitMix64 stream is
  deterministic for reproducible tests. Production host injects a
  CSPRNG seed per process and per recipient domain
  (`domain_seed = SHA-256(seed || lower(domain))[..8]`), so one
  recipient's delay is computationally independent of another's
  (measured |correlation| < 0.02 at n=50k).
- Jitter does **not** hide volume, recipient, or content metadata; it
  only decorrelates emission timing. It is not a mixnet.

## Test contract (`crates/rout-omega/tests/omega.rs`)

Mean/variance vs exponential at n=200k; memoryless tail ratio
`P(T>2m)/P(T>m) = e^-1`; truncation rate vs analytic; burst offsets
strictly increasing with no shared instant; invalid policies reject;
domain streams reproducible under case folding and decorrelated.
