# IRC client, end-to-end integration, and independent-fix pass

- Implement the pydle-backed connection (`IrcClient`, the only module that
  imports pydle): whitelisted constructor mapping, explicit `tls_verify`,
  short-circuited 904/905, mechanism validation before registration,
  adapter-tracked read loop and per-message handlers, per-write echo
  correlation with a unique client-only `+medre` tag when negotiated, refusal of any body that
  still carries CR/LF/NUL, and one rejoin per kick with refusals left
  degraded.
- Accumulate a multi-line `CAP LS 302` listing before evaluating it:
  stock pydle ends negotiation on the first fragment with nothing to
  request, which on servers such as ergo (multi-line capability lists)
  registered with no `sasl` at all. Exactly one `CAP REQ` and one
  `CAP END` per listing, proven against four adversarial fragment
  layouts.
- Fix the seams the nine stacked commits could not see: the session's
  synchronous ingress hook is accepted by the client (no more per-line
  "Failed to process inbound IRC line" TypeErrors); SASL `AUTHENTICATE`
  and `PASS` payloads are redacted from pydle's wire logging; a TLS
  handshake in flight is released when `close()` arrives (bounded by any
  stop budget); the dead SASL-deadline machinery is removed in favour of
  the documented connect-timeout bound.
- A server-time tag that is missing, unparsable or naive never loses a
  line: the session clock is used and only present invalid tags increment
  `invalid_time_tag` in diagnostics (previously a naive tag failed admission and the message
  was silently dropped).
- The renderer flattens line breaks and NUL before the attribution and
  byte-budget arithmetic; the hard body ceiling drops from 450 to 440
  bytes. Correlation is omitted if its tag would exceed the conservative
  512-byte wire limit; such sends retain local handoff evidence only. A body the client
  must refuse surfaces as `AdapterPermanentError` end to end, never as a
  transient failure.
- Lines arriving during the stopping window are counted as dropped, the
  example route carries `sasl_username`, the credential-gate and
  stop-order tests now catch the leak and reorder mutations they
  previously survived, `account-tag` negotiation and the honest absence of
  `account` are pinned, and echo correlation is pinned per channel.
- End-to-end and route-level suites: the real adapter + session + client
  against the loopback fake network (start, echo-confirmed and
  unconfirmed delivery, own/action filtering, SASL and capability
  failures, bounded reconnect, bounded stop with QUIT-last and honest
  drop counts, multi-line flattening, TLS identity failure, credential
  hygiene, restart dedup, and the adversarial scenarios), plus
  bidirectional routing through `medre.runtime` with a released
  `medre-adapter-matrix` fake, including a restart against the same
  SQLite store that admits no duplicates.
