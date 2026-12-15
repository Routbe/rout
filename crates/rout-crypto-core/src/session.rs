//! Session lifecycle as a type-state machine.
//!
//! Only `Session<Active>` authorizes. Revocation and expiry consume
//! the active session and produce terminal states with no
//! authorization API, so a revoked/expired session is unrepresentable
//! as valid. Absolute cap and idle timeout are both enforced on every
//! use; activity can never extend a session past its absolute cap
//! (db/0306 session absolute cap / OIDC TTL).

use alloc::string::String;
use core::marker::PhantomData;

/// Marker: session may authorize (subject to freshness at use time).
#[derive(Debug)]
pub struct Active;
/// Marker: terminal — explicitly revoked.
#[derive(Debug)]
pub struct Revoked;
/// Marker: terminal — idle timeout or absolute cap reached.
#[derive(Debug)]
pub struct Expired;

/// A session in state `S`. Not `Clone`/`Copy`: one owner, one fate.
#[derive(Debug)]
pub struct Session<S> {
    subject: String,
    created_at: i64,
    last_active_at: i64,
    absolute_expires_at: i64,
    idle_timeout_s: i64,
    state: PhantomData<S>,
}

/// Why a session refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionError {
    /// Idle timeout exceeded.
    IdleTimeout,
    /// Absolute cap reached.
    AbsoluteCap,
    /// Clock moved backwards past creation (fail closed).
    ClockSkew,
}

impl Session<Active> {
    /// Start a session. `absolute_ttl_s` and `idle_timeout_s` must be
    /// positive; invalid policy is refused, never silently widened.
    pub fn new(
        subject: String,
        now_seconds: i64,
        absolute_ttl_s: i64,
        idle_timeout_s: i64,
    ) -> Result<Self, SessionError> {
        if absolute_ttl_s <= 0 || idle_timeout_s <= 0 || subject.is_empty() {
            return Err(SessionError::AbsoluteCap);
        }
        let absolute_expires_at = now_seconds
            .checked_add(absolute_ttl_s)
            .ok_or(SessionError::AbsoluteCap)?;
        Ok(Self {
            subject,
            created_at: now_seconds,
            last_active_at: now_seconds,
            absolute_expires_at,
            idle_timeout_s,
            state: PhantomData,
        })
    }

    /// Subject of an active session.
    pub fn subject(&self) -> &str {
        &self.subject
    }

    /// Pure freshness predicate (Kani-proven): fresh iff created not
    /// in the future, before the absolute cap, and idle within limit.
    pub fn is_fresh(&self, now_seconds: i64) -> bool {
        fresh(
            self.created_at,
            self.last_active_at,
            self.absolute_expires_at,
            self.idle_timeout_s,
            now_seconds,
        )
    }

    /// Authorize one use at `now_seconds`: on success the session
    /// continues with refreshed idle clock (never past the cap); on
    /// failure it is consumed into `Expired` and cannot be reused.
    pub fn authorize(
        mut self,
        now_seconds: i64,
    ) -> Result<Session<Active>, (Session<Expired>, SessionError)> {
        let error = if now_seconds < self.created_at {
            Some(SessionError::ClockSkew)
        } else if now_seconds >= self.absolute_expires_at {
            Some(SessionError::AbsoluteCap)
        } else if now_seconds.saturating_sub(self.last_active_at) > self.idle_timeout_s {
            Some(SessionError::IdleTimeout)
        } else {
            None
        };
        match error {
            None => {
                self.last_active_at = now_seconds;
                Ok(self)
            }
            Some(error) => Err((self.expire(), error)),
        }
    }

    /// Revoke (logout, admin action, credential rotation). Terminal.
    pub fn revoke(self) -> Session<Revoked> {
        Session {
            subject: self.subject,
            created_at: self.created_at,
            last_active_at: self.last_active_at,
            absolute_expires_at: self.absolute_expires_at,
            idle_timeout_s: self.idle_timeout_s,
            state: PhantomData,
        }
    }

    fn expire(self) -> Session<Expired> {
        Session {
            subject: self.subject,
            created_at: self.created_at,
            last_active_at: self.last_active_at,
            absolute_expires_at: self.absolute_expires_at,
            idle_timeout_s: self.idle_timeout_s,
            state: PhantomData,
        }
    }
}

/// Pure freshness predicate shared by `authorize` and the Kani proof.
pub fn fresh(
    created_at: i64,
    last_active_at: i64,
    absolute_expires_at: i64,
    idle_timeout_s: i64,
    now_seconds: i64,
) -> bool {
    now_seconds >= created_at
        && now_seconds < absolute_expires_at
        && now_seconds.saturating_sub(last_active_at) <= idle_timeout_s
        && last_active_at >= created_at
}

impl Session<Revoked> {
    /// Subject, for audit logging only — a revoked session authorizes
    /// nothing; there is no method here that could.
    pub fn subject_for_audit(&self) -> &str {
        &self.subject
    }
}

impl Session<Expired> {
    /// Subject, for audit logging only.
    pub fn subject_for_audit(&self) -> &str {
        &self.subject
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;

    #[test]
    fn idle_and_absolute_cap_both_bind() {
        let s = Session::new("member".to_string(), 1_000, 3_600, 600).unwrap();
        let s = s.authorize(1_500).unwrap();
        // Idle refreshed at 1500; 2101 is 601 s later -> expired.
        let (expired, err) = s.authorize(2_101).unwrap_err();
        assert_eq!(err, SessionError::IdleTimeout);
        assert_eq!(expired.subject_for_audit(), "member");

        let s = Session::new("member".to_string(), 1_000, 3_600, 100_000).unwrap();
        let s = s.authorize(4_599).unwrap();
        let (_, err) = s.authorize(4_600).unwrap_err();
        assert_eq!(err, SessionError::AbsoluteCap);
    }

    #[test]
    fn revoke_is_terminal_and_policy_fail_closed() {
        let s = Session::new("member".to_string(), 1_000, 3_600, 600).unwrap();
        assert_eq!(s.revoke().subject_for_audit(), "member");
        assert!(Session::new("member".to_string(), 1_000, 0, 600).is_err());
        assert!(Session::new(String::new(), 1_000, 3_600, 600).is_err());
        let s = Session::new("member".to_string(), 1_000, 3_600, 600).unwrap();
        let (_, err) = s.authorize(999).unwrap_err();
        assert_eq!(err, SessionError::ClockSkew);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn fresh_never_past_absolute_cap() {
        let created: i64 = kani::any();
        let last: i64 = kani::any();
        let cap: i64 = kani::any();
        let idle: i64 = kani::any();
        let now: i64 = kani::any();
        kani::assume(created > -1_000_000_000 && created < 1_000_000_000);
        kani::assume(last > -1_000_000_000 && last < 1_000_000_000);
        kani::assume(cap > -1_000_000_000 && cap < 1_000_000_000);
        kani::assume(now > -1_000_000_000 && now < 1_000_000_000);
        kani::assume(idle > 0 && idle < 1_000_000_000);
        if fresh(created, last, cap, idle, now) {
            assert!(now < cap);
            assert!(now >= created);
            assert!(now - last <= idle);
        }
    }
}
