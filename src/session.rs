//! The server's side of one session: what a test puts at the far end, and
//! what a Location that hands mail to a POP3 client directly runs.
//!
//! One maildrop, in memory, one client at a time: the lock RFC 1939 puts on
//! a maildrop is this session existing. Deletes are marked and committed at
//! QUIT, as the protocol says, so a client that drops mid-session loses
//! nothing. `UIDL` names each message with a unique-id that every session
//! over the same messages gives it again, unless [`Session::without_uidl`].
//!
//! The login is checked: `PASS` is admitted only where the
//! [`net::login::Check`] the session was handed admits the user `USER`
//! named with it, and refused `-ERR [AUTH]` otherwise (RFC 3206), and no
//! command but the login's and `QUIT` is served until then. Until
//! 2026-11-25 the session took any login.

use std::collections::HashMap;
use std::io::{BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::ops::Deref;
use std::time::Duration;

use net::login::{Check, Offer, Offered};
use transport::error::{Result, classify};
use transport::socket;

use crate::maildrop::digest;
use transport::stuffed::{Framing, OCTETS, mail_size};

/// What a refused `PASS` is answered: the response code RFC 3206 gives a
/// login the server does not admit.
pub const REFUSED: &str = "[AUTH] the user or the password is not admitted";

/// One message the maildrop holds.
#[derive(Debug)]
struct Held {
    body: Vec<u8>,
    /// Its `UIDL` unique-id.
    id: String,
    /// Marked by `DELE`: deleted at `QUIT`.
    deleted: bool,
}

/// What a listing names each message by after its number.
#[derive(Clone, Copy, Debug)]
enum Listing {
    /// `LIST`: its size in octets.
    Sizes,
    /// `UIDL`: its unique-id.
    UniqueIds,
}

/// One client's session with the maildrop.
pub struct Session {
    reader: BufReader<TcpStream>,
    writer: TcpStream,
    /// The maildrop, in message-number order.
    held: Vec<Held>,
    /// Whether `UIDL`, an optional command, is answered.
    uidl: bool,
    /// What admits a login.
    check: Check,
    /// The user `USER` named, until `PASS` is answered.
    user: Option<String>,
    /// Whether a login was admitted: the TRANSACTION state.
    admitted: bool,
}

/// By hand: the check that admits a login is a closure, with no `Debug`.
impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("writer", &self.writer)
            .field("messages", &self.held.len())
            .field("uidl", &self.uidl)
            .field("user", &self.user)
            .field("admitted", &self.admitted)
            .finish_non_exhaustive()
    }
}

impl Session {
    /// Accept one client on `listener`, greet it, and serve `messages` to
    /// it once `check` admits its login.
    ///
    /// # Errors
    /// Where the connection could not be accepted.
    pub fn accept(
        listener: &TcpListener,
        messages: Vec<Vec<u8>>,
        check: Check,
        timeout: Option<Duration>,
    ) -> Result<Self> {
        let (stream, _) = socket::accept_tcp(listener, timeout)?;
        Self::over(stream, messages, check)
    }

    /// Greet a client over an already-open connection and serve `messages`
    /// to it once `check` admits its login — the loopback's maildrop, which
    /// connects to its collector.
    ///
    /// # Errors
    /// Where the connection could not be split or greeted.
    pub fn over(stream: TcpStream, messages: Vec<Vec<u8>>, check: Check) -> Result<Self> {
        let (reader, writer) = socket::split(stream)?;
        let held = unique_ids(&messages)
            .into_iter()
            .zip(messages)
            .map(|(id, body)| Held {
                body,
                id,
                deleted: false,
            })
            .collect();
        let mut session = Self {
            reader,
            writer,
            held,
            uidl: true,
            check,
            user: None,
            admitted: false,
        };
        session.ok("xmip ready")?;
        Ok(session)
    }

    /// `USER` and `PASS`, the login's two commands: `PASS` admitted where
    /// the check admits the user `USER` named with its password.
    fn logging_in(&mut self, verb: &str, argument: &str) -> Result<()> {
        match (verb, self.user.take()) {
            ("USER", _) => {
                self.user = Some(argument.to_string());
                self.ok("")
            }
            ("PASS", Some(user)) => {
                let offered = Offered {
                    user: &user,
                    secret: argument,
                };
                self.admitted = (self.check)(&Offer::Password(offered));
                if self.admitted {
                    self.ok("maildrop locked and ready")
                } else {
                    self.err(REFUSED)
                }
            }
            _ => self.err("USER first"),
        }
    }

    /// Answer `UIDL` with `-ERR`, as a server without it does.
    #[must_use]
    pub const fn without_uidl(mut self) -> Self {
        self.uidl = false;
        self
    }

    /// Serve the client until it quits or drops. Returns what the maildrop
    /// still holds: the messages the client did not delete.
    ///
    /// # Errors
    /// Where the connection broke mid-command.
    pub fn serve(mut self) -> Result<Vec<Vec<u8>>> {
        loop {
            let Some(line) = net::read::line(&mut self.reader)? else {
                // Dropped: nothing is committed.
                return Ok(self.held.into_iter().map(|held| held.body).collect());
            };
            let (verb, argument) = line.split_once(' ').unwrap_or((&line, ""));
            let verb = verb.to_ascii_uppercase();
            if !self.admitted && verb != "QUIT" {
                if verb == "USER" || verb == "PASS" {
                    self.logging_in(&verb, argument)?;
                } else {
                    self.err("log in first")?;
                }
                continue;
            }
            match verb.as_str() {
                "NOOP" => self.ok("")?,
                "CAPA" => {
                    self.ok("capabilities follow")?;
                    let uidl = if self.uidl { "UIDL\r\n" } else { "" };
                    self.write(format!("{uidl}{OCTETS}\r\n.\r\n").as_bytes())?;
                }
                "STAT" => {
                    let count = self.live().count();
                    let octets: usize = self.live().map(|(_, held)| mail_size(&held.body)).sum();
                    self.ok(&format!("{count} {octets}"))?;
                }
                "LIST" => self.list(Listing::Sizes)?,
                "UIDL" if self.uidl => self.list(Listing::UniqueIds)?,
                "UIDL" => self.err("no UIDL here")?,
                "RETR" | "XGET" => match named(&self.held, argument).map(|held| {
                    let framing = if verb == "XGET" {
                        Framing::Octets
                    } else {
                        Framing::Mail
                    };
                    framing.encode(&held.body)
                }) {
                    Some(body) => {
                        self.ok("message follows")?;
                        self.write(&body)?;
                    }
                    None => self.err("no such message")?,
                },
                "DELE" => match named(&mut self.held, argument) {
                    Some(held) => {
                        held.deleted = true;
                        self.ok("marked")?;
                    }
                    None => self.err("no such message")?,
                },
                "RSET" => {
                    self.held.iter_mut().for_each(|held| held.deleted = false);
                    self.ok("")?;
                }
                "QUIT" => {
                    self.ok("bye")?;
                    return Ok(self
                        .held
                        .into_iter()
                        .filter(|held| !held.deleted)
                        .map(|held| held.body)
                        .collect());
                }
                _ => self.err("unknown command")?,
            }
        }
    }

    /// Each message not marked deleted, with its number.
    fn live(&self) -> impl Iterator<Item = (usize, &Held)> {
        (1..).zip(&self.held).filter(|(_, held)| !held.deleted)
    }

    /// A multi-line listing of each message not marked deleted: its number,
    /// then what `listing` names it by.
    fn list(&mut self, listing: Listing) -> Result<()> {
        use std::fmt::Write as _;
        let mut lines = String::new();
        for (n, held) in self.live() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "writing to a String does not fail"
            )]
            let _ = match listing {
                Listing::Sizes => writeln!(lines, "{n} {}\r", mail_size(&held.body)),
                Listing::UniqueIds => writeln!(lines, "{n} {}\r", held.id),
            };
        }
        lines.push_str(".\r\n");
        self.ok(match listing {
            Listing::Sizes => "listing follows",
            Listing::UniqueIds => "unique-id listing follows",
        })?;
        self.write(lines.as_bytes())
    }

    fn ok(&mut self, text: &str) -> Result<()> {
        self.write(format!("+OK {text}\r\n").as_bytes())
    }

    fn err(&mut self, text: &str) -> Result<()> {
        self.write(format!("-ERR {text}\r\n").as_bytes())
    }

    fn write(&mut self, bytes: &[u8]) -> Result<()> {
        self.writer
            .write_all(bytes)
            .map_err(|e| classify("writing a response", &e))?;
        self.writer
            .flush()
            .map_err(|e| classify("flushing a response", &e))
    }
}

/// The message `argument` numbers, where one not marked deleted has the
/// number: borrowed to be read or changed, as `held` is.
fn named<H: Deref<Target = Held>>(held: impl IntoIterator<Item = H>, argument: &str) -> Option<H> {
    let number: usize = argument.trim().parse().ok()?;
    held.into_iter()
        .nth(number.checked_sub(1)?)
        .filter(|held| !held.deleted)
}

/// A unique-id for each of `messages` that every session over the same
/// messages gives it again: a hash of its bytes, and of how many before it
/// had the same bytes. The map is looked up, never iterated, so its order
/// says nothing.
fn unique_ids(messages: &[Vec<u8>]) -> Vec<String> {
    let mut seen = HashMap::new();
    messages
        .iter()
        .map(|message| {
            let before = seen.entry(message.as_slice()).or_insert(0_u32);
            let id = format!("{:016x}-{before}", digest(message));
            *before = before.saturating_add(1);
            id
        })
        .collect()
}
