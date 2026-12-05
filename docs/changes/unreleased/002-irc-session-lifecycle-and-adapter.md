# IRC session lifecycle and adapter delivery

- Own one IRC connection at a time through an explicit session phase
  machine: start reaches registered-and-joined inside
  `connect_timeout_seconds`; connection loss replaces the connection at
  `min(reconnect_delay_seconds * 2**k, reconnect_max_delay_seconds)` and
  counts every replacement in `reconnects`; a permanent authentication or
  TLS-identity failure is terminal — no replacement, health `failed`, and
  start raises the operator-facing reason.
- Keep the wire free of admission backpressure: channel lines enter a
  bounded queue sized by `inbound_queue_size`; overflow drops with a
  warning and counts `dropped_inbound` instead of faking acceptance.
  Bridge echoes (`own=True`) and CTCP actions (`action=True`) are filtered
  before the queue and never consume admission capacity.
- Re-checked delivery budget: `deliver` refuses non-allowed channels and
  empty or oversize text permanently; the session re-checks the rendered
  byte budget before any write, waits at most `send_timeout_seconds` for a
  pace slot, and fails transiently without writing when no slot appears.
- Report honest send evidence: an observed server echo upgrades the handoff
  to `remote_service` with the echo `msgid`; a missing echo stays
  `local_transport` with the note that recipient delivery is unconfirmed,
  never an invented failure.
- Stop within a deadline, in a fixed order: validate the budget, cancel the
  reconnect runner and ingress worker, await `close()` exactly once, drain
  the queue counting unadmitted lines. Cleanup that cannot finish inside
  the deadline ends the session abandoned with health `failed` instead of
  pretending it retired; a later stop retries after the tasks settle.
- Refuse startup without the mechanism's credentials (PLAIN username and
  password, EXTERNAL client certificate) or without MEDRE durable ingress;
  startup failures surface through a secret-free operator reason with the
  causing context suppressed.
- Admit channel traffic with server-time preference, `msgid` or a
  deterministic synthetic identity so a replayed line cannot admit twice,
  `DuplicateEventError` swallowed, stale second-resolution timestamps
  admitted as recovered, and the configured channel spelling preserved.
