# xmip-core-transport-pop3

Post Office Protocol version 3 (POP3, RFC 1939) transport: one collected message is one Stream, its number in the maildrop beside it. A Receive Location logs in, lists the maildrop, retrieves each message and deletes what its receive cycle accepted, the deletes committed at `QUIT`. It only receives: the send half of mail is the smtp technology. A technology of [xmip-core-transport](https://github.com/xmip-io/xmip-core-transport).

## Mail lines and exact Streams

Standard `RETR` keeps the final CRLF. The maildrop completes an unfinished
last line once, and includes that change in `LIST` and `STAT`. An empty
message has zero octets. The final dot line never counts towards the size.

After login the collector asks for `CAPA`. When the maildrop advertises
`X-XMIP-OCTETS`, the collector selects `XGET` with the message number.
This uses a separate framing CRLF and preserves the exact stored bytes.
Without this capability, including when `CAPA` is refused, it uses `RETR`.

## Collecting

A receive connects, logs in and quits every time, unlike the broker, SQL and file-share technologies, whose receives keep their session in the capability's pool. That is POP3's own: a session holds the maildrop as it was at login, sees nothing that arrives after, and commits its deletes only at `QUIT` (RFC 1939 sections 6 and 8), so a kept session would neither find new mail nor ever remove what it retrieved.

The maildrop lock is the protocol's own claim (ADR-0024 clause 4): while a session holds it, no other collector, Xmip node or not, can, and `Transport::claims` says so with `MaildropLock`.

## Acknowledgement

A message is consumed only after the runtime's whole receive cycle. A receive logs in, lists the maildrop and hands each message back unread, and its session stays open, holding the maildrop lock, until every message of the receive has its verdict. Each body retrieves its message (`RETR`) when the runtime first reads it; a POP3 response is read whole by this crate's wire, so a message is whole in memory, one at a time.

- **Accepted** marks it deleted (`DELE`) unless `delete_after_retrieve = false`.
- **Refused** marks nothing: a refusal is not a consumption, and a Stream refused at a transport gate was never written to the Ledger, so the message is the only copy and stays in the maildrop. The Location remembers it (`transport::Refused`) by the unique-id `UIDL` gives it, which names one message in every session and never changes (RFC 1939 section 7), and does not collect it again while it lies there; a server without `UIDL` has it remembered by its size and a hash of its bytes, retrieved again only for a listed message of a size that was refused. The memory is the node process's, so a node started again collects it once more.
- **Failed** marks nothing.

The last verdict (`transport::together`) sends `QUIT`, which commits the accepted deletes and leaves the refused and failed messages in the maildrop. `RSET` is never sent, since it would also undo the accepted deletes of the same session.

## Security

- **The wire.** On receive, in the clear. It takes no send side.
- **What it presents.** A login (`Configured::FRAMES`, `Login`): `USER` the Location's `user` setting and `PASS` the password of the Location's own `secret`, read at each login, the maildrop lock's check among them (ADR-0019, amendment 2026-11-25). The password crosses the wire in the clear. POP3 only receives, so a Party's identity is never presented. The far end `Session` is handed a `net::login::Check`, admits a `PASS` only where it admits the user `USER` named, answers any other `-ERR [AUTH]` (RFC 3206), and serves nothing but the login and `QUIT` before.
- **Not spoken yet.** TLS (Transport Layer Security), implicit or by `STLS` (RFC 2595), and the Simple Authentication and Security Layer (SASL) login, `AUTH` (RFC 5034) (open problem 278).

## The declaration

`src/declaration.rs` declares the settings and the scheme `pop3`, which `Configured` reads; the crate builds with its `declaration` feature alone, as the capability's guide says: [The declaration](https://github.com/xmip-io/xmip-core-transport/blob/main/doc/adding-a-transport.md#the-declaration). `delete_after_retrieve`'s default, `declaration::DELETE_AFTER_RETRIEVE`, is declared there too, and the code takes it from there.

| setting | side | default | what it sets |
| --- | --- | --- | --- |
| `user` | receive | required | the mailbox user logged in as |
| `delete_after_retrieve` | receive | `true` | whether an accepted message is deleted at `QUIT` |
| `timeout` | receive | optional | how long a server stopping mid-response is waited on |

## Verification

The included workflow is manual-only and calls the versioned shared workflow at
`xmip-io/.github@v1`.
