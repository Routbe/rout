//! Poisson-process mail jitter: exponential inter-arrival delays so an
//! observer of outbound SMTP timing cannot correlate a trigger (signup,
//! magic-link request, post publish) with a single emission instant, and
//! a burst of N queued messages leaves as a memoryless stream instead of
//! a recognisable batch edge.
//!
//! Model: inter-arrival `T ~ Exp(lambda)`, mean `1/lambda`, sampled by
//! inversion `T = -ln(1-U)/lambda`. Two honest limits, enforced in code:
//! 1. A hard cap `max_delay` truncates the tail (usability/SLA). Truncation
//!    is *counted and reported*, never silently resampled — resampling
//!    would bias the distribution and hide the SLA/security tradeoff.
//! 2. The PRNG here is a deterministic SplitMix64/xoshiro-style stream for
//!    reproducible tests. Production MUST seed from the OS CSPRNG (host
//!    injects `seed`); a predictable seed makes jitter predictable and
//!    therefore worthless. Per-recipient streams are decorrelated by
//!    hashing (seed, recipient-domain) so one recipient's delay reveals
//!    nothing about another's.

use crate::hash::sha256;

/// Deterministic 64-bit stream (`SplitMix64`). Test/reproducibility only;
/// see module docs on production seeding.
#[derive(Clone, Debug)]
pub struct Stream {
    state: u64,
}

impl Stream {
    /// New stream from a seed. Production seed must be CSPRNG output.
    #[must_use]
    pub fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    /// Next 64-bit word.
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Uniform in [0, 1) with 53 bits of precision.
    pub fn next_unit(&mut self) -> f64 {
        // 2^-53 scaling of the top 53 bits: standard, no modulo bias.
        #[allow(clippy::cast_precision_loss)]
        let v = (self.next_u64() >> 11) as f64;
        v * (1.0 / 9_007_199_254_740_992.0)
    }

    /// One exponential sample with rate `lambda` (events/second),
    /// returned in seconds. `lambda` must be finite and > 0.
    pub fn exp_seconds(&mut self, lambda: f64) -> f64 {
        debug_assert!(lambda.is_finite() && lambda > 0.0);
        let u = self.next_unit(); // [0,1) so 1-u in (0,1], ln safe, T>=0
        -(1.0 - u).ln() / lambda
    }
}

/// Jitter policy for one mail class.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Policy {
    /// Mean delay in seconds (1/lambda). Auth mail: small; post: larger.
    pub mean_seconds: f64,
    /// Hard cap; samples above it are clamped and counted as truncated.
    pub max_seconds: f64,
}

impl Policy {
    /// Validate: finite, positive, cap at least the mean (a cap below the
    /// mean truncates >63% of samples and is a config error, not jitter).
    pub fn validate(&self) -> Result<(), String> {
        if !self.mean_seconds.is_finite() || self.mean_seconds <= 0.0 {
            return Err("mean_seconds must be finite and > 0".into());
        }
        if !self.max_seconds.is_finite() || self.max_seconds < self.mean_seconds {
            return Err("max_seconds must be finite and >= mean_seconds".into());
        }
        Ok(())
    }

    /// Analytic truncation probability P(T > max) = exp(-max/mean).
    #[must_use]
    pub fn truncation_probability(&self) -> f64 {
        (-self.max_seconds / self.mean_seconds).exp()
    }
}

/// One scheduled emission.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Scheduled {
    /// Delay after enqueue, seconds, in [0, `max_seconds`].
    pub delay_seconds: f64,
    /// True when the raw exponential sample exceeded the cap.
    pub truncated: bool,
}

/// Scheduler holding one stream per mail class.
#[derive(Clone, Debug)]
pub struct Scheduler {
    stream: Stream,
    policy: Policy,
    /// Total samples drawn.
    pub drawn: u64,
    /// Samples clamped by the cap (reported, never hidden).
    pub truncated: u64,
}

impl Scheduler {
    /// New scheduler; policy is validated, invalid policy is an error.
    pub fn new(seed: u64, policy: Policy) -> Result<Self, String> {
        policy.validate()?;
        Ok(Self {
            stream: Stream::new(seed),
            policy,
            drawn: 0,
            truncated: 0,
        })
    }

    /// Draw the next delay.
    pub fn next_delay(&mut self) -> Scheduled {
        let raw = self.stream.exp_seconds(1.0 / self.policy.mean_seconds);
        self.drawn += 1;
        if raw > self.policy.max_seconds {
            self.truncated += 1;
            Scheduled {
                delay_seconds: self.policy.max_seconds,
                truncated: true,
            }
        } else {
            Scheduled {
                delay_seconds: raw,
                truncated: false,
            }
        }
    }

    /// Schedule a burst of `n` queued messages as cumulative inter-arrival
    /// offsets (seconds from now), strictly non-decreasing. This is the
    /// Poisson emission stream: no batch edge, memoryless gaps.
    pub fn burst_offsets(&mut self, n: usize) -> Vec<f64> {
        let mut out = Vec::with_capacity(n);
        let mut t = 0.0;
        for _ in 0..n {
            t += self.next_delay().delay_seconds;
            out.push(t);
        }
        out
    }
}

/// Decorrelated per-recipient-domain seed: SHA-256(seed || domain),
/// first 8 bytes. Same domain = same stream family (rate shaping per
/// destination), different domains are computationally independent.
#[must_use]
pub fn domain_seed(master_seed: u64, domain: &str) -> u64 {
    let mut buf = Vec::with_capacity(8 + domain.len());
    buf.extend_from_slice(&master_seed.to_be_bytes());
    buf.extend_from_slice(domain.to_ascii_lowercase().as_bytes());
    let h = sha256(&buf);
    u64::from_be_bytes(h[..8].try_into().unwrap())
}

/// Sample statistics used by tests and the CLI self-check.
#[derive(Clone, Copy, Debug)]
pub struct Stats {
    /// Sample count.
    pub n: usize,
    /// Sample mean.
    pub mean: f64,
    /// Sample variance (population).
    pub variance: f64,
    /// Minimum sample.
    pub min: f64,
    /// Maximum sample.
    pub max: f64,
}

/// Compute [`Stats`] for a sample slice (empty slice yields zeros).
#[must_use]
pub fn stats(samples: &[f64]) -> Stats {
    if samples.is_empty() {
        return Stats {
            n: 0,
            mean: 0.0,
            variance: 0.0,
            min: 0.0,
            max: 0.0,
        };
    }
    #[allow(clippy::cast_precision_loss)]
    let n = samples.len() as f64;
    let mean = samples.iter().sum::<f64>() / n;
    let variance = samples.iter().map(|x| (x - mean) * (x - mean)).sum::<f64>() / n;
    Stats {
        n: samples.len(),
        mean,
        variance,
        min: samples.iter().copied().fold(f64::INFINITY, f64::min),
        max: samples.iter().copied().fold(f64::NEG_INFINITY, f64::max),
    }
}
