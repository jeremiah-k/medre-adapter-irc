# Real-server shutdown fix and capability truth

- close() absorbs every way a server can tear the connection down while
  it is closing: a QUIT write that fails with an OSError subclass, a
  disconnect on a socket already gone, and a read task that ends with an
  exception before or during close (real ergo 2.7.0 answered the
  bridge's QUIT with a TLS teardown that raised
  APPLICATION_DATA_AFTER_CLOSE_NOTIFY in the reader, re-raised out of
  close(), and made every runtime stop report ABANDONED). A socket that
  is gone in an ugly way IS a successful close: the session reaches
  STOPPED. Absorptions log one DEBUG record naming the exception class;
  cleanup that genuinely fails still ends ABANDONED with one WARNING
  carrying the cause (previously the failing exception was retrieved and
  silently discarded, so an operator could never read why a stop
  failed).
- pydle's disconnect narratives ("Unexpected disconnect. Giving up.",
  "Encountered error on socket.") are false under session-owned
  reconnection and are suppressed for this adapter; ergo's RPL_UMODEIS
  reply to pydle's own MODE query no longer logs an unknown-command
  WARNING on every registration.
- Documentation states the capability truth: the adapter asks for and
  uses eight capabilities; pydle's stock feature mixins request five
  more when advertised (ergo 2.7.0 ACKed all thirteen, and relaying does
  not depend on those five), pinned by test so the docs cannot drift.
  The relayed-line arithmetic is documented: the server prepends the
  sender's nick!user@host when relaying, so a ceiling-sized message may
  have its tail cut by an ircd enforcing 512 bytes on relayed lines with
  the longest legal names (measured on ergo 2.7.0).
