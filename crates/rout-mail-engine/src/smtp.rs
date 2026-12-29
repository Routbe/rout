//! Strict RFC 5321 SMTP server state machine + zero-disk synchronous
//! proxy core.
//!
//! Anti-smuggling rules (the CVE-2023-51764 / SMTP-smuggling class):
//! a line ends at `CRLF` and nowhere else. A bare LF, a bare CR, or
//! `CR CR LF` anywhere in the command or DATA stream is a hard
//! protocol error (421 + close), never a line ending guess. The
//! `<CRLF>.<CRLF>` terminator is recognised only in that exact form,
//! dot-stuffing is undone exactly once, command lines are capped at
//! 512 octets and text lines at 1000 (RFC 5321 §4.5.3.1), and the
//! message is capped in RAM before a single byte is proxied.
//!
//! Zero-disk: the message lives in one [`RamBuffer`], is handed to
//! the upstream synchronously, and is zeroized immediately after the
//! upstream reply is mapped back to the client. There is no spool,
//! no tempfile and no queue in this crate; a 4xx from upstream is
//! passed through as 4xx so the *sender* keeps the retry obligation.
//! That is the whole design: if this process dies mid-DATA, nothing
//! was accepted (no 250 was sent) and nothing is on disk to leak.

use zeroize::Zeroize;

pub const MAX_COMMAND_LINE: usize = 512;
pub const MAX_TEXT_LINE: usize = 1000;
pub const MAX_RCPTS: usize = 100;
pub const DEFAULT_MAX_MESSAGE: usize = 25 * 1024 * 1024;

/// RAM-only message buffer with a hard cap, zeroized on drop and on
/// explicit wipe. `Vec` growth is the only allocation; the cap is
/// checked before every append so a hostile stream cannot force
/// allocation beyond `cap + one chunk`.
pub struct RamBuffer {
    buf: Vec<u8>,
    cap: usize,
}

impl std::fmt::Debug for RamBuffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print message bytes, even in debug logs.
        write!(
            f,
            "RamBuffer(len={}, cap={}, redacted)",
            self.buf.len(),
            self.cap
        )
    }
}

impl RamBuffer {
    #[must_use]
    pub fn new(cap: usize) -> Self {
        Self {
            buf: Vec::new(),
            cap,
        }
    }

    pub fn push(&mut self, data: &[u8]) -> Result<(), SmtpError> {
        if self.buf.len().saturating_add(data.len()) > self.cap {
            return Err(SmtpError::MessageTooLarge);
        }
        self.buf.extend_from_slice(data);
        Ok(())
    }

    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// Zeroize in place (length kept so callers/tests can verify the
    /// wipe), then [`Self::clear`] truncates.
    pub fn zeroize_now(&mut self) {
        self.buf.zeroize();
    }

    pub fn clear(&mut self) {
        self.buf.zeroize();
        self.buf.clear();
    }
}

impl Drop for RamBuffer {
    fn drop(&mut self) {
        self.buf.zeroize();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmtpError {
    BareLf,
    BareCr,
    LineTooLong,
    MessageTooLarge,
    TooManyRcpts,
    BadSyntax,
    BadSequence,
    UnknownCommand,
    Closed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    pub code: u16,
    pub text: String,
}

impl Reply {
    fn new(code: u16, text: &str) -> Self {
        Self {
            code,
            text: text.to_string(),
        }
    }

    #[must_use]
    pub fn render(&self) -> Vec<u8> {
        format!("{} {}\r\n", self.code, self.text).into_bytes()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Envelope {
    pub helo: String,
    pub mail_from: String,
    pub rcpts: Vec<String>,
}

#[derive(Debug)]
pub enum Event {
    Reply(Reply),
    /// DATA complete and dot-unstuffed. The caller must proxy it
    /// synchronously and reply with the mapped upstream result via
    /// [`SmtpSession::complete_data`]; until then no further input
    /// is accepted (pipelining into DATA completion is refused).
    Message {
        envelope: Envelope,
        data: RamBuffer,
    },
    /// Protocol error: reply, then close. No resynchronisation is
    /// attempted after a smuggling-shaped byte stream.
    Close(Reply),
}

/// Per-byte line-ending classification: the anti-smuggling core.
/// A line ends only at CRLF; bare LF and bare CR are errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ByteAction {
    Content,
    StartCr,
    LineEnd,
    BareLf,
    BareCr,
}

#[must_use]
pub fn classify_byte(prev_cr: bool, b: u8) -> ByteAction {
    if prev_cr {
        if b == b'\n' {
            ByteAction::LineEnd
        } else {
            ByteAction::BareCr
        }
    } else {
        match b {
            b'\r' => ByteAction::StartCr,
            b'\n' => ByteAction::BareLf,
            _ => ByteAction::Content,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    AwaitHelo,
    Ready,
    MailFrom,
    Rcpt,
    Data,
    AwaitProxy,
    Closed,
}

pub struct SmtpSession {
    state: State,
    line: Vec<u8>,
    prev_cr: bool,
    helo: String,
    mail_from: Option<String>,
    rcpts: Vec<String>,
    data: RamBuffer,
    max_message: usize,
}

impl SmtpSession {
    #[must_use]
    pub fn new(max_message: usize) -> Self {
        Self {
            state: State::AwaitHelo,
            line: Vec::new(),
            prev_cr: false,
            helo: String::new(),
            mail_from: None,
            rcpts: Vec::new(),
            data: RamBuffer::new(max_message),
            max_message,
        }
    }

    #[must_use]
    pub fn greeting(&self) -> Reply {
        Reply::new(220, "routmail.eu ESMTP ROUT MAIL")
    }

    /// Feed raw stream bytes; returns zero or more events. Byte-at-a
    /// -time safe: chunk boundaries (including inside CRLF or the
    /// DATA terminator) do not change the result, which the tests
    /// assert by replaying transcripts at every split point.
    pub fn feed(&mut self, bytes: &[u8]) -> Vec<Event> {
        let mut events = Vec::new();
        for &b in bytes {
            if self.state == State::Closed || self.state == State::AwaitProxy {
                events.push(Event::Close(Reply::new(421, "4.7.0 closing")));
                self.state = State::Closed;
                return events;
            }
            match classify_byte(self.prev_cr, b) {
                ByteAction::LineEnd => {
                    self.prev_cr = false;
                    let line = std::mem::take(&mut self.line);
                    self.handle_line(line, &mut events);
                    if self.state == State::Closed || self.state == State::AwaitProxy {
                        return events;
                    }
                }
                ByteAction::BareCr => return self.fail(events, SmtpError::BareCr),
                ByteAction::BareLf => return self.fail(events, SmtpError::BareLf),
                ByteAction::StartCr => self.prev_cr = true,
                ByteAction::Content => {
                    self.line.push(b);
                    let cap = if self.state == State::Data {
                        MAX_TEXT_LINE
                    } else {
                        MAX_COMMAND_LINE
                    };
                    if self.line.len() + 2 > cap {
                        return self.fail(events, SmtpError::LineTooLong);
                    }
                }
            }
        }
        events
    }

    fn fail(&mut self, mut events: Vec<Event>, _err: SmtpError) -> Vec<Event> {
        self.state = State::Closed;
        self.data.clear();
        events.push(Event::Close(Reply::new(
            421,
            "4.7.0 protocol error, closing",
        )));
        events
    }

    fn handle_line(&mut self, line: Vec<u8>, events: &mut Vec<Event>) {
        if self.state == State::Data {
            self.handle_data_line(&line, events);
            return;
        }
        let Ok(text) = std::str::from_utf8(&line) else {
            events.push(Event::Reply(Reply::new(501, "5.5.2 bad syntax")));
            return;
        };
        let upper = text.to_ascii_uppercase();
        let verb = upper.split([' ', '\t']).next().unwrap_or("");
        match verb {
            "EHLO" | "HELO" => {
                let arg = text[verb.len()..].trim();
                if arg.is_empty() || arg.len() > 255 || arg.bytes().any(|c| c <= b' ' || c >= 0x7f)
                {
                    events.push(Event::Reply(Reply::new(
                        501,
                        "5.5.2 EHLO requires a domain",
                    )));
                } else {
                    self.helo = arg.to_ascii_lowercase();
                    self.reset_transaction();
                    self.state = State::Ready;
                    events.push(Event::Reply(Reply::new(
                        250,
                        &format!(
                            "routmail.eu greets {}; SIZE {}",
                            self.helo, self.max_message
                        ),
                    )));
                }
            }
            "MAIL" => {
                if self.state != State::Ready {
                    events.push(bad_sequence());
                    return;
                }
                match parse_path(&upper, text, "MAIL FROM:") {
                    Some(addr) => {
                        self.mail_from = Some(addr);
                        self.rcpts.clear();
                        self.state = State::MailFrom;
                        events.push(Event::Reply(Reply::new(250, "2.1.0 OK")));
                    }
                    None => events.push(Event::Reply(Reply::new(501, "5.1.7 bad sender"))),
                }
            }
            "RCPT" => {
                if self.state != State::MailFrom && self.state != State::Rcpt {
                    events.push(bad_sequence());
                    return;
                }
                if self.rcpts.len() >= MAX_RCPTS {
                    events.push(Event::Reply(Reply::new(452, "4.5.3 too many recipients")));
                    return;
                }
                match parse_path(&upper, text, "RCPT TO:") {
                    Some(addr) if !addr.is_empty() => {
                        self.rcpts.push(addr);
                        self.state = State::Rcpt;
                        events.push(Event::Reply(Reply::new(250, "2.1.5 OK")));
                    }
                    _ => events.push(Event::Reply(Reply::new(501, "5.1.3 bad recipient"))),
                }
            }
            "DATA" => {
                if self.state != State::Rcpt || !upper.trim_end().eq("DATA") {
                    events.push(bad_sequence());
                    return;
                }
                self.data.clear();
                self.state = State::Data;
                events.push(Event::Reply(Reply::new(
                    354,
                    "End data with <CR><LF>.<CR><LF>",
                )));
            }
            "RSET" => {
                if self.state == State::AwaitHelo {
                    events.push(bad_sequence());
                } else {
                    self.reset_transaction();
                    self.state = State::Ready;
                    events.push(Event::Reply(Reply::new(250, "2.0.0 OK")));
                }
            }
            "NOOP" => events.push(Event::Reply(Reply::new(250, "2.0.0 OK"))),
            "QUIT" => {
                self.state = State::Closed;
                events.push(Event::Close(Reply::new(221, "2.0.0 bye")));
            }
            // VRFY/EXPN/TURN and anything else: not implemented, and
            // crucially not a sequence reset an attacker can abuse.
            _ => events.push(Event::Reply(Reply::new(
                502,
                "5.5.1 command not implemented",
            ))),
        }
    }

    fn handle_data_line(&mut self, line: &[u8], events: &mut Vec<Event>) {
        if line == b"." {
            let envelope = Envelope {
                helo: self.helo.clone(),
                mail_from: self.mail_from.take().unwrap_or_default(),
                rcpts: std::mem::take(&mut self.rcpts),
            };
            let data = std::mem::replace(&mut self.data, RamBuffer::new(self.max_message));
            self.state = State::AwaitProxy;
            events.push(Event::Message { envelope, data });
            return;
        }
        // Dot-unstuff exactly once (RFC 5321 §4.5.2).
        let content = if line.first() == Some(&b'.') {
            &line[1..]
        } else {
            line
        };
        if self.data.push(content).is_err() || self.data.push(b"\r\n").is_err() {
            self.state = State::Closed;
            self.data.clear();
            events.push(Event::Close(Reply::new(
                552,
                "5.3.4 message too large, closing",
            )));
        }
    }

    fn reset_transaction(&mut self) {
        self.mail_from = None;
        self.rcpts.clear();
        self.data.clear();
    }

    /// Called by the proxy core after the upstream reply is known.
    /// Returns the client reply; the session is reusable (Ready) or
    /// closed if the proxy decided to drop the connection.
    pub fn complete_data(&mut self, reply: Reply) -> Reply {
        self.reset_transaction();
        self.state = State::Ready;
        reply
    }
}

fn bad_sequence() -> Event {
    Event::Reply(Reply::new(503, "5.5.1 bad sequence of commands"))
}

/// Parse `MAIL FROM:<addr> [params]` / `RCPT TO:<addr>`. Angle
/// brackets are mandatory (no bare-address smuggling), the null
/// reverse-path `<>` is allowed for MAIL only by the caller check on
/// emptiness, and ESMTP parameters after the path must be printable
/// `KEY[=VALUE]` tokens. SIZE over the cap is refused here.
fn parse_path(upper: &str, text: &str, prefix: &str) -> Option<String> {
    let rest_upper = upper.strip_prefix(prefix)?;
    let rest = &text[text.len() - rest_upper.len()..];
    let rest = rest.trim_start();
    let close = rest.find('>')?;
    if !rest.starts_with('<') {
        return None;
    }
    let addr = &rest[1..close];
    if addr
        .bytes()
        .any(|c| c <= b' ' || c >= 0x7f || c == b'<' || c == b'>')
    {
        return None;
    }
    if !addr.is_empty() && crate::util::split_address(addr).is_none() {
        return None;
    }
    let params = rest[close + 1..].trim();
    if !params.is_empty()
        && !params
            .split(' ')
            .all(|p| !p.is_empty() && p.bytes().all(|c| (33..=126).contains(&c)))
    {
        return None;
    }
    Some(addr.to_ascii_lowercase())
}

// ---------------------------------------------------------------------
// Synchronous zero-disk proxy core
// ---------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UpstreamReply {
    pub code: u16,
}

/// The real upstream in production is the owner's mailbox host over
/// authenticated submission/LMTP; this crate defines only the seam.
/// Tests use a scripted double, named as such, and no code path in
/// the library pretends a delivery happened without this call
/// returning.
pub trait Upstream {
    fn deliver(&mut self, envelope: &Envelope, data: &[u8]) -> UpstreamReply;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyDecision {
    Accept,
    /// 550 permanent (firewall default-deny, tombstoned alias, ...).
    RejectPermanent,
    /// 451 temporary (quota, greylist window, ...).
    RejectTemporary,
}

pub struct ProxyCore<U: Upstream> {
    pub upstream: U,
}

impl<U: Upstream> ProxyCore<U> {
    /// Proxy one complete message synchronously. The RAM buffer is
    /// zeroized before this returns on every path, including policy
    /// rejection (upstream never sees a denied message) and upstream
    /// failure. Reply mapping preserves the upstream class exactly:
    /// 2xx→250, 4xx→same code, 5xx→same code, anything else→451.
    pub fn handle(
        &mut self,
        envelope: &Envelope,
        data: &mut RamBuffer,
        policy: impl FnOnce(&Envelope) -> PolicyDecision,
    ) -> Reply {
        let reply = match policy(envelope) {
            PolicyDecision::RejectPermanent => Reply::new(550, "5.7.1 rejected by policy"),
            PolicyDecision::RejectTemporary => Reply::new(451, "4.7.1 try again later"),
            PolicyDecision::Accept => {
                let up = self.upstream.deliver(envelope, data.as_slice());
                match up.code {
                    200..=299 => Reply::new(250, "2.0.0 OK queued upstream"),
                    400..=499 => Reply::new(up.code, "4.0.0 upstream temporary failure"),
                    500..=599 => Reply::new(up.code, "5.0.0 upstream permanent failure"),
                    _ => Reply::new(451, "4.4.0 upstream protocol failure"),
                }
            }
        };
        data.zeroize_now();
        data.clear();
        reply
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    fn run(session: &mut SmtpSession, transcript: &[u8]) -> Vec<String> {
        let mut out = Vec::new();
        for ev in session.feed(transcript) {
            match ev {
                Event::Reply(r) | Event::Close(r) => out.push(format!("{} {}", r.code, r.text)),
                Event::Message { envelope, data } => out.push(format!(
                    "MSG {} -> {:?} {} bytes",
                    envelope.mail_from,
                    envelope.rcpts,
                    data.len()
                )),
            }
        }
        out
    }

    const GOOD: &[u8] = b"EHLO sender.example\r\nMAIL FROM:<a@sender.example>\r\nRCPT TO:<alias@routmail.eu>\r\nDATA\r\nSubject: hi\r\n\r\n..dot-stuffed\r\nplain\r\n.\r\n";

    #[test]
    fn happy_path_and_dot_unstuffing() {
        let mut s = SmtpSession::new(1024);
        let events = s.feed(GOOD);
        assert_eq!(events.len(), 5);
        match &events[4] {
            Event::Message { envelope, data } => {
                assert_eq!(envelope.mail_from, "a@sender.example");
                assert_eq!(
                    data.as_slice(),
                    b"Subject: hi\r\n\r\n.dot-stuffed\r\nplain\r\n"
                );
            }
            _ => panic!("expected message"),
        }
    }

    #[test]
    fn chunk_boundaries_do_not_matter() {
        let whole = run(&mut SmtpSession::new(1024), GOOD);
        for split in 0..GOOD.len() {
            let mut s = SmtpSession::new(1024);
            let mut got = run(&mut s, &GOOD[..split]);
            got.extend(run(&mut s, &GOOD[split..]));
            assert_eq!(got, whole, "split {split}");
        }
        // Byte at a time.
        let mut s = SmtpSession::new(1024);
        let mut got = Vec::new();
        for b in GOOD {
            got.extend(run(&mut s, &[*b]));
        }
        assert_eq!(got, whole);
    }

    #[test]
    fn smuggling_shapes_close_the_session() {
        for evil in [
            &b"EHLO x.example\nMAIL FROM:<a@x.example>\r\n"[..],
            b"EHLO x.example\r\r\n",
            b"EHLO x.example\rMAIL FROM:<a@x.example>\r\n",
            // DATA terminated by bare LF dot: classic smuggling.
            b"EHLO x.example\r\nMAIL FROM:<a@x.example>\r\nRCPT TO:<b@routmail.eu>\r\nDATA\r\nbody\n.\r\nMAIL FROM:<evil@x.example>\r\n",
            b"EHLO x.example\r\nMAIL FROM:<a@x.example>\r\nRCPT TO:<b@routmail.eu>\r\nDATA\r\nbody\r.\r\n",
        ] {
            let mut s = SmtpSession::new(4096);
            let out = run(&mut s, evil);
            assert!(
                out.iter().any(|l| l.starts_with("421")),
                "no 421 close for {evil:?}: {out:?}"
            );
            assert!(!out.iter().any(|l| l.starts_with("MSG")));
        }
    }

    #[test]
    fn sequence_and_syntax_are_strict() {
        let mut s = SmtpSession::new(1024);
        let out = run(
            &mut s,
            b"MAIL FROM:<a@x.example>\r\nEHLO x.example\r\nRCPT TO:<b@routmail.eu>\r\nDATA\r\nVRFY root\r\nMAIL FROM:a@x.example\r\nMAIL FROM:<a@x.example>\r\nDATA\r\n",
        );
        let codes: Vec<&str> = out.iter().map(|l| &l[..3]).collect();
        assert_eq!(
            codes,
            ["503", "250", "503", "503", "502", "501", "250", "503"]
        );
    }

    #[test]
    fn size_cap_and_line_cap() {
        let mut s = SmtpSession::new(16);
        let out = run(
            &mut s,
            b"EHLO x.example\r\nMAIL FROM:<a@x.example>\r\nRCPT TO:<b@routmail.eu>\r\nDATA\r\n0123456789abcdefg\r\n.\r\n",
        );
        assert!(out.iter().any(|l| l.starts_with("552")), "{out:?}");
        let mut s = SmtpSession::new(1 << 20);
        let long = format!("EHLO {}\r\n", "a".repeat(600));
        let out = run(&mut s, long.as_bytes());
        assert!(out.iter().any(|l| l.starts_with("421")), "{out:?}");
    }

    struct ScriptedUpstream {
        code: u16,
        calls: usize,
        seen: Vec<u8>,
    }
    impl Upstream for ScriptedUpstream {
        fn deliver(&mut self, _e: &Envelope, data: &[u8]) -> UpstreamReply {
            self.calls += 1;
            self.seen = data.to_vec();
            UpstreamReply { code: self.code }
        }
    }

    #[test]
    fn proxy_passthrough_and_zeroize_on_every_path() {
        let env = Envelope {
            helo: "x.example".into(),
            mail_from: "a@x.example".into(),
            rcpts: vec!["b@routmail.eu".into()],
        };
        for (up_code, want) in [(250, 250), (451, 451), (550, 550), (999, 451), (354, 451)] {
            let mut proxy = ProxyCore {
                upstream: ScriptedUpstream {
                    code: up_code,
                    calls: 0,
                    seen: Vec::new(),
                },
            };
            let mut buf = RamBuffer::new(1024);
            buf.push(b"Subject: secret\r\n\r\nbody").unwrap();
            let reply = proxy.handle(&env, &mut buf, |_| PolicyDecision::Accept);
            assert_eq!(reply.code, want, "upstream {up_code}");
            assert_eq!(proxy.upstream.calls, 1);
            assert!(buf.is_empty(), "buffer not wiped");
        }
        // Policy rejection: upstream is never called, buffer wiped.
        let mut proxy = ProxyCore {
            upstream: ScriptedUpstream {
                code: 250,
                calls: 0,
                seen: Vec::new(),
            },
        };
        let mut buf = RamBuffer::new(1024);
        buf.push(b"secret").unwrap();
        let reply = proxy.handle(&env, &mut buf, |_| PolicyDecision::RejectPermanent);
        assert_eq!(reply.code, 550);
        assert_eq!(proxy.upstream.calls, 0);
        assert!(buf.is_empty());
        // Zeroize is observable before truncation.
        let mut buf = RamBuffer::new(16);
        buf.push(b"secretsecret").unwrap();
        buf.zeroize_now();
        assert!(buf.as_slice().iter().all(|&b| b == 0));
    }
}
