# Changelog

All notable changes to ed2kengine. Format loosely follows [Keep a Changelog](https://keepachangelog.com/).
Source-of-truth progress tracker: `docs/RELEASE-PLAN.md`.

## [2.12.1] — 2026-07-28

### Fixed

- **`SearchResultsEvent{final}` was not always emitted.** The background multi-server leg was only
  spawned when there actually was another server to ask, so a `server.met` holding just the connected
  server (or one whose other entries all have `port == 0`) produced no `final` at all. Hosts use that
  event to clear their "searching" state, so those users saw the UI spin until the host's own timeout
  fired — worse than not doing multi-server search in the first place. The contract is now stated in
  `session.hpp` and pinned by a regression: with `multi_server_search` on and `search()` returning
  successfully, exactly one `final` always arrives. The only two cases that skip it are "superseded by
  a later `search()`" (which emits its own) and "session shutting down" — neither leaves a host with
  anything to reset.

## [2.12.0] — 2026-07-28

### Added

- **Search now asks every server in `server.met`, not just the one you are logged into.** Each eD2k
  server keeps its own independent filename index, so searching a single server systematically
  returns a small slice of what is out there. Measured against a real 8-server `server.met` with the
  keyword `ubuntu`: the logged-in server (the fastest one to accept a login, always the race winner)
  returned 52 items, the other seven returned 41 / 89 / 132 / 153 / 153 / 153 / 153, and the
  deduplicated union was **724** — the old behaviour surfaced 7% of the available results. The loss
  was not a random slice either: login is a parallel race, so the winner is always the fastest server,
  while the slower lugdunum servers (5–10s behind) happen to carry the largest indexes.

  `search()` still returns the logged-in server's results on the same timing as before (first paint
  does not get slower); the remaining servers are logged into concurrently in the background and each
  searched once, with newly seen items (deduplicated by hash) delivered through the new
  `SearchResultsEvent`. Shape matches eMule's global search: one query to every server in the list,
  results merged into the same list as they arrive.

  Controlled by `SessionConfig::multi_server_search` (on by default) and
  `multi_server_search_fanout` (default 8; anything beyond the cap is logged, never silently dropped).

  TCP rather than UDP `GLOBSEARCHREQ`: the UDP path would be far cheaper, but all 8 servers in the
  test `server.met` answered it with silence, while `GLOBGETSOURCES2` on the same UDP port replied in
  265–363 ms — lugdunum builds generally have global UDP search disabled. Reproduce with
  `ed2k-tool search-udp`.

- `ed2k-tool session-search <keyword>` — runs a search through `Session` (the object hosts actually
  drive) and prints the first screen and each appended batch separately, with timings. This is what
  turns "how much does asking more servers actually buy" into a reproducible number.
- `ed2k-tool search-udp <server.met> <keyword>` — per-server UDP `GLOBSEARCHREQ2` with a union count,
  same shape as `sources-udp`. It wired up `UdpServerConnection::global_search`, which until now had
  **zero call sites** anywhere in the repo.

### Fixed

- **Windows CLI mangled non-ASCII keywords.** `main(int, char**)` receives argv in the ANSI code page
  (GBK on a Chinese install) while every string on the eD2k wire is UTF-8, so a Chinese keyword went
  out as mojibake and matched nothing — `search server.met 教程` returned 0 results where the same
  keyword sent as UTF-8 returns 19. argv is now rebuilt as UTF-8 from the wide command line, and the
  console output code page is set to UTF-8 to match. Library consumers were never affected (they pass
  `std::string` already in UTF-8), but the CLI doubles as the diagnostic tool, and carrying this
  defect into an investigation produces wrong conclusions.

- **A test-only hang that took the Linux CI down for three releases.** The mock server's `keep_alive`
  issued an `async_read` *after* a previous read had already returned EOF. Under Linux's
  edge-triggered epoll, the zero-byte read makes asio clear `try_speculative_[read]` for that socket,
  so the next `async_read` performs no speculative `read()` and instead waits for an EPOLLET edge that
  can never arrive — the FIN edge was consumed by the read that saw EOF. The `io_context` therefore
  never drains and `rt.run()` never returns. IOCP completes the same read immediately with EOF, which
  is why only Linux showed it, and it surfaced as the whole test binary timing out rather than as a
  failing assertion. `keep_alive` now probes with one non-blocking read first (after FIN, `recv`
  returns 0 forever; while the peer is alive it returns `would_block` — reliably distinguishable), and
  the implementation moved from eight per-file copies into `tests/mock_server.{hpp,cpp}`.

- `MockServer::serve` gained `max_connections` (default 1, unchanged behaviour). `connect_server`
  races every server in the list, so a mock that accepts exactly once has its single slot consumed by
  a losing race branch, and the connection the test actually cares about then finds nobody listening.

## [2.11.1] — 2026-07-28

### Fixed

- **A closed connection could spin the io_context forever.** Asio reports the same
  `operation_aborted` for two opposite situations: `cancel_after` firing (a real timeout — the
  connection is fine, the caller should retry) and `close()` cancelling a pending operation (the
  connection is gone — the caller must stop). `Connection::recv` mapped both to `timed_out`, so the
  idle server-push reader introduced in 2.11.0 kept retrying after the connection was closed — and on
  an already-closed socket `async_read` returns immediately without suspending, turning the loop into
  a zero-cost busy spin that never lets the io_context drain. The two cases are now told apart by
  `socket.is_open()` (plain and obfuscated paths alike), the idle loops carry their own
  `is_open()` guard, and a regression test pins the error code.

  Only Linux surfaced it — other platforms happen to report a different error code for reads on a
  closed socket and exited the loop by luck. It showed up as the whole test binary timing out rather
  than as a failing assertion.

## [2.11.0] — 2026-07-28

Wire-protocol alignment release. A 9-dimension audit against eMule/aMule produced 122 findings;
this release closes all 5 P0s and 20 of 29 P1s. A line-by-line reconciliation against the actual
code (not against commit messages) is in `docs/ALIGN_RECONCILE.md`.

### Fixed — P0 (these each broke a whole capability)

- **`OP_OFFERFILES` was missing the per-entry `client_id`(u32)+`port`(u16) fields**, so the server
  read our tag count as the client id and the first tag's bytes as the port. Every shared-file
  announcement was malformed: our files never entered the server index, and strict servers drop the
  connection over it — killing source lookups and search on the same link.
- **Files whose size is an exact multiple of `PART_SIZE` (9728000) could never complete.** The
  hashset request was gated on `size > PART_SIZE`, so such files skipped it and verified part 0
  against `file_hash` — but eMule appends an empty trailing part hash for exact multiples, so
  `file_hash != MD4(part0)`. Every attempt ended in `block_corrupt` + full-part re-download, forever.
- **Files ≤ 184320 bytes with an AICH root in the link always failed.** For a single-block file the
  hash tree is just the root (identifier 1), which the proof map deliberately excludes, so
  `verify_block` was structurally always false — every source got retired as corrupt while the data
  was fine.
- **Upload slots and queue entries leaked on nearly every teardown path.** Cleanup was attached only
  to the `connection_closed` branch of the receive loop, so the most common ending (peer resets while
  we are pumping `OP_SENDINGPART`) leaked a slot each time. After `max_upload_slots` occurrences the
  queue was wedged until restart.
- **Nobody consumed the upload slot grant when our turn came.** eMule drops the TCP connection of a
  queued downloader after ~40 s idle and **reconnects** to hand out the slot; that inbound connection
  was routed to the share upload sink (or dropped), so `OP_ACCEPTUPLOADREQ` went unread and the peer
  reclaimed the slot. Hours of queueing were discarded systematically.

### Fixed — protocol conformance

- Tag decoding now folds eMule's legacy one-byte tag names into the numeric id. eMule writes `.met`
  files this way and servers use it whenever the client does not advertise `NEWTAGS`, so without it
  `server.met` metadata (UDP flags, UDP key, obfuscation port), imported `.part.met` sizes and
  legacy search results were all silently lost. `Bool`/`BoolArray` tags no longer abort the whole tag list.
- Login now advertises `CT_SERVER_FLAGS` (ZLIB|AUXPORT|NEWTAGS|UNICODE|LARGEFILES) and
  `CT_EMULE_VERSION` instead of zero; search results parse `FT_FILESIZE_HI`.
- Capability advertisements are now truthful: SecureIdent (`ET_FEATURES`), SourceExchange v1 and
  extended-requests were all advertised without being implemented, which attracted traffic we could
  not answer and cost us credit standing.
- `OP_REQUESTPARTS` is refused without an upload slot; TCP no longer uses the eMule
  `OP_MULTIPACKETANSWER` byte as a "queue full" reply; `OP_REQFILENAMEANSWER` uses a `u16` length;
  `OP_QUEUERANK`(0x5C) and UDP `OP_FILENOTFOUND`(0x92) are understood.
- Credits use eMule's `GetScoreRatio` formula; the previous one rewarded peers we had fed and
  penalised the ones that had fed us. Queue order is now wait-time × credit ratio with hourly purge.

### Fixed — reliability and reachability

- `Connection::recv` and the obfuscated socket both keep partial-frame state across a timeout.
  Previously a timeout discarded the bytes already read, desynchronising the stream permanently —
  and on the obfuscated path it also desynchronised the RC4 keystream, so nothing decoded again.
- Kad: accumulate every `SEARCH_RES` fragment instead of stopping at the first (indexers split
  results into 50-entry packets, so we were discarding up to 5/6 of the sources); random per-node UDP
  key instead of a compile-time constant; routing table gained verification state, failure counts and
  replacement slots; `HELLO_RES_ACK`, `PING`/`PONG` and external-port learning; bootstrap probes in
  batches rather than broadcasting the whole `nodes.dat` twice.
- Kad indexing no longer trusts a publisher's self-reported `TAG_SOURCEIP` (that made us a reflector),
  has capacity limits and reports real load, and stops claiming buddy roles it cannot fulfil.
- Source lifecycle: quotas count live sources rather than every endpoint ever seen; workers no longer
  retire permanently when blocks are momentarily all in flight; `FILEREQANSNOFIL` expires instead of
  retiring a source forever; server/Kad source-request cadences match the ecosystem (800 s / 1 h).
- Partial (`.part`) files are now shared: real bitfield in `OP_FILESTATUS`, verified ranges only.
- MD4/AICH hashing streams from disk instead of loading the whole file into memory.

### Changed — public API

- `srvflag::UNICODE` → `srvflag::UTF8`, `udpflag::UNICODE` → `udpflag::UTF8`. The Windows SDK uses
  `UNICODE` as a build switch, so a public header declaring an identifier by that name forced every
  consumer to give up a standard macro. `UTF8` is also eMule's own name for the UDP-side bit
  (`SRV_UDPFLG_SUPPORTUTF8`).
- `ClientCredits::score()` → `score_ratio()` (now `double`); `MuleInfo::supports_obfuscation()` →
  `secure_ident_version()` (the old name read the wrong bits — obfuscation lives in misc-options2).
- `ReaskOutcome` gained a `ReaskFileNotFound` alternative.
- Added: `SessionConfig::from_preferences`, `Session::set_upload_limit_bps`,
  `MultiSourceDownload::Builder::client_credits`/`on_partial_share`.

### Build

- `/MP` on MSVC. 76 of the 140 translation units live in one target and MSVC compiles within a
  project serially, so a 32-core machine was using one core: full build went from ~12 min to ~30 s.
- `scripts/build-check.sh` — locked incremental build entry point for parallel work.
- `.gitattributes` pins `*.sh` to LF.

## [2.10.1] — 2026-07-27

Resume-grace release: pause/resume no longer sits out the full anti-ban interval.

### Fixed

- **Resuming a paused download could stall for up to 600 s at 0 connections** ("waiting to
  re-ask sources (anti-ban interval)") when every known source was inside its request-phase
  cooldown — the common case for rare files with a handful of sources. The hard gate was
  4x stricter than what peers actually enforce: aMule's `CheckForAggressive` adds +3 per
  early re-ask, subtracts 1 per polite one, and only bans at a score of 10 (i.e. it
  tolerates three consecutive early asks). The ledger now keeps a per-peer shadow of that
  exact score and `Session::resume` grants an immediate re-ask whenever the shadow score
  stays in the safe zone (<= 6, peak 9 < 10 — mathematically unable to trigger a ban).
  A single pause/resume reconnects instantly; hammering pause/resume falls back to the
  hard wait from the third round on, and polite asks redeem the score over time.
  `prune()` keeps scored entries so the guard cannot be bypassed by letting entries expire.
  Live-network check: pause at 32 % -> resume after 5 s -> instant reconnect -> 100 %
  MD4-verified inside a 240 s budget (the old behaviour needed > 640 s).

## [2.10.0] — 2026-07-27

Unified-inbound release: LowID callbacks and shared-files uploads now coexist on one
listening port with identity-based routing, fixing two P1 defects that silently killed
the whole LowID source class. Plus capability-aware UDP source queries so legacy servers
stop being invisible, and byte-truth on terminal task events.

### Fixed — inbound unification (P1)

- **LowID sources were permanently dropped once the first source batch happened to be
  HighID-only.** The listener-creation gate asked the wrong question ("does the first
  GETSOURCES batch contain a LowID source?") instead of the right one ("are *we* HighID,
  i.e. reachable for a callback?"). With no listener, every LowID source later discovered
  via reask/Kad/SX2 was skipped forever. Both the session and the CLI download paths now
  gate purely on our own HighID status.
- **Enabling shares made LowID callbacks structurally impossible.** The upload listener
  owned `tcp_port` exclusively, the download listener was never created while sharing was
  active, and a source dialing back after our CALLBACKREQUEST landed in the upload accept
  loop — both sides then waited on each other until timeout. Replaced the two mutually
  exclusive listeners with a single triage listener: one resident accept loop, one triage
  coroutine per connection (obfuscation, first-frame HELLO), then routing by the HELLO
  `client_id` (the exact id we used in CALLBACKREQUEST) → expected IP → upload sink →
  plain-FIFO fallback. The consumed HELLO is pushed back into the connection's pre-read
  buffer, so downstream protocol code is byte-for-byte unchanged.
- Obfuscated inbound uploads now work at all (previously the raw socket went straight to
  `UploadSession`, which cannot do the crypto handshake — encrypted peers were dropped).
- Cancelling a download stuck waiting for a LowID callback now aborts within a poll slice
  instead of holding the setup loop for the full per-source timeout.

### Fixed — capability-aware UDP source queries

- **Servers without `SRV_UDPFLG_EXT_GETSOURCES2` never answered our source queries** —
  they silently drop the 0x94 opcode. Queries are now split by the server's advertised
  UDP flags: ext2 servers get `GLOBGETSOURCES2` (hash + size), everyone else gets the
  legacy `GLOBGETSOURCES` (bare hash16) that every eD2k server understands. For >4 GiB
  files the gate follows eMule: only a server *known* to lack `LARGEFILES` is skipped;
  unknown capability (manual `add_server`, no UdpFlags tag in server.met) keeps the old
  behaviour rather than making a possibly-capable server invisible.

### Fixed — event truth & robustness

- `TaskStateEvent` now carries `bytes_done`/`total_size`. Terminal events previously had
  no byte information, so hosts displayed the last periodic sample — systematically high
  for failed tasks, low for completed ones.
- Review hardening: inbound IP filtering is wired into the triage config (it was silently
  dropped in the listener rewrite); `close()` wakes waiters via the network thread and
  later `accept_peer` calls fail fast; triage validates the HELLO protocol byte; concurrent
  triage is capped at 64; `login_race_attempt` finishes via RAII on all exit paths.
- Disk-fault test coverage: a test-only write fault hook exercises the real seekp/write/
  flush failure branches and the whole-task `abort_fatal` path (previously only "parent
  directory missing" was covered).

### Compatibility

- `InboundListener` is now created via `InboundListener::create()` (shared_ptr factory);
  `accept_peer` takes `(timeout, expected_client_id, expected_ip)` and returns a connection
  whose first frame (HELLO) is already buffered. `UdpSourceServersProvider` yields
  `UdpSourceServer{ip, port, udp_flags}` instead of `pair<IPv4, uint16_t>`.

## [2.9.0] — 2026-07-26

Progress-truth release: everything the UI derives from this engine (progress, speed, ETA,
stall detection, failure cause) is now backed by verified on-disk state instead of counters
that could drift from it. Plus two Linux-only hangs found via the CI freeze.

### Fixed — progress truth

- **`bytes_done` could permanently exceed what is actually on disk.** It was a monotone
  accumulator: when a whole part failed its MD4 check, `reset_part()` voided the landed bytes
  but nothing was ever subtracted, so each corrupt-part redownload counted the same bytes
  twice. One bad part inflated progress by up to 9,728,000 bytes for the rest of the run;
  near the end the figure crossed `total_size`, producing "0 s remaining" and a progress bar
  past 100 % while the download was still going. `bytes_done` is now derived on every report
  from `PartFile::done_bytes()` — the same block bitmap `.part.met` serialises — so it equals
  the acknowledged on-disk byte count at all times. **Progress can therefore fall** when a
  part is voided; consumers must render the new value as-is and must not clamp
  (`ProgressFn` contract in `download.hpp`). An idempotent-write double count and a
  worker-overlap double count disappear by construction as well.
- **The late verification pass now reports.** The fourth `reset_part()` path
  (`PartFile::complete()` -> `verify_unverified_parts()`, hit when a resumed `.part.met`
  claims parts that the data file cannot back) previously fired after the last progress
  report, so the rollback only became visible on the next restart.

### Fixed — disk faults

- **Disk-write failures were invisible and mislabelled.** No write path checked stream
  state (`open_for_write()` was never even called in production), so with a full disk,
  a read-only folder or a removed drive, writes were silent no-ops while `block_done` —
  and with it progress — kept rising at full wire speed: the UI showed a perfectly healthy
  fake download until the part-level MD4 failed, and that failure surfaced as `io_error`,
  a per-source verdict that discarded sources one by one. Users saw "every source is bad";
  the disk was at fault. Writes now verify `open`/`seekp`/`write`/`flush`, a failed write
  never marks the block done, and the new `errc::disk_error` (appended, value 26) aborts
  the whole task — `Session` reports `failed` with a cause that points at local storage.
  Retrying sources cannot fix a disk; the UI copy should not send users there.

### Fixed — download hangs forever (Linux)

- **A second write to a peer that had already reset the connection never completed, wedging the
  whole download.** `net::Connection::send` / `EncryptedStreamSocket::write_all` were the only I/O
  in the engine without a deadline, and Boost.Asio's epoll reactor is edge-triggered: once a
  `send()` returns `EPIPE`, `reactive_socket_send_op` reports `done_and_exhausted`, the reactor
  clears `try_speculative_[write_op]` for that descriptor, and every later `async_write` is queued
  for an `EPOLLOUT` edge that a reset socket will never produce. strace shows no further `sendto`
  on the fd at all. `peer_worker` therefore parked forever inside `start_upload`, `active_workers`
  never returned to zero, and `MultiSourceDownload::run()`'s teardown wait never converged — the
  task stayed "downloading" with zero throughput until the process was killed. IOCP (Windows) and
  kqueue (macOS) fail every write attempt instead, so the defect was invisible there; it hung the
  v2.8.0 Linux CI job for the full six-hour runner budget on
  `Download.TransientDropThenReconnectCompletes`.
  Writes now carry a `kSendTimeout` deadline and close the connection on any failure, so the next
  operation fails immediately and the source is reconnected the same way it always was elsewhere.

- **`peer_worker` could livelock at 100 % CPU when another worker held the anti-ban reservation.**
  `FileRequestLedger::wait()` deliberately ignores `reserved`, so `await_file_request_slot` returned
  immediately, `acquire_peer_connection` returned immediately, `try_reserve_file_request` failed, and
  the bare `continue` went round again — a loop with no suspension point on a single-threaded
  `io_context`. The reservation holder could then never be scheduled to release it. Measured on
  Linux: hundreds of retries inside one millisecond, and the resident queue keep-alive loop never ran
  again. The retry path now waits one `kCancellableWaitSlice` before looping.

### Fixed — CI

- The build workflow had no `timeout-minutes` and ran `ctest` with no `--timeout`. Because the
  project uses `enable_testing()` without `include(CTest)` there is no `DartConfiguration.tcl`, so
  ctest applied **no** per-test timeout at all and one hung case burned the full six-hour job.
  Jobs are now capped at 60 minutes and each test at 120 seconds.

### Fixed — reported speed

- **Download speed read 0 for most sampling windows while data was in fact arriving.** The only
  progress counter moved once per completed 184320-byte AICH block, and speed was a one-second
  difference of that counter. A peer slower than ~180 KiB/s therefore cannot finish a block
  inside one window, so the difference is exactly zero — and a real eD2k source usually runs at
  5-50 KiB/s, i.e. 4-37 seconds per block, i.e. 91-99 % of all samples read zero. The remaining
  non-zero samples read several times the true rate, so the derived ETA alternated between
  "unknown" and absurdly optimistic.
  Fixed by counting the bytes that actually arrive on the wire, at the ~10240-byte subframe
  granularity the peer already delivers them in (`C2CConnection::request_blocks`'s new optional
  `wire_meter` out-parameter, injected by `MultiSourceDownload::Builder::wire_meter`, sampled by
  `Session`). Resolution improves by a factor of 54 per block, so one-second windows now resolve
  down to about 10 KB/s.
  `bytes_done` is deliberately untouched: it remains the persisted, resume-checkable truth, and
  the wire meter (which may legitimately exceed it, since idle-timeout discards, AICH failures
  and whole-part MD4 resets all send bytes down the drain) never reaches the progress path or
  `.part.met`.

## [2.8.0] — 2026-07-26

Real-network interoperability release. Every item below was reproduced against live eD2k
servers and peers, and each fix landed with a test that was verified to fail before it.

### Fixed — source discovery

- **UDP global source queries went to the wrong port.** A server's UDP port is its TCP port
  **+ 4**; we were querying the TCP port, so the whole global-source leg had never returned a
  single source against a real server. Measured on one link: usable sources 6 -> 68.
- **Only one server was queried for sources.** `Session` now polls every known server for UDP
  global sources and re-polls periodically (1300 s per file x server), instead of asking the
  one server we happened to be logged in to.
- **The `GLOBGETSOURCES2` size field was 32-bit.** Files above 4 GiB advertised a truncated
  size, so servers answered for the wrong file. The UDP request now shares the TCP encoder.
- **Source exchange broadcast byte-reversed addresses.** `client_list` read a peer's IPv4 in
  host order where the wire wants network order, so every address we handed to other clients
  was mirrored (`127.0.0.1` went out as `1.0.0.127`).
- **Kad rejected plain sources.** Source type 0 was dropped instead of being treated as a
  direct-connect source; firewalled types are now classified rather than discarded.
- **Source exchange was gated per file and answered empty.** The gate is gone and we answer
  with the sources we actually know.
- **A dead source was retired forever.** `OUTOFPARTREQS` and setup failures now put a source
  on an expiring dead list instead of removing it permanently.

### Fixed — anti-ban and queue behaviour

- **Aggressive re-asks got us silently banned.** eMule's `CheckForAggressiveRequests` drops a
  client for two hours below `MIN_REQUESTTIME` (590 s). All three file-request sites now go
  through one `FileRequestLedger`; previously only two of them were gated.
- **The ledger is now Session-scoped**, so pausing and resuming a task, or running two tasks
  against the same peer, no longer resets the interval to zero.
- **Queue positions died with the TCP connection.** The re-ask keep-alive timer is now
  independent of the connection, so a queue slot survives a drop.
- **The connection slot was held during the LowID callback wait**, so a firewalled source
  could occupy a slot indefinitely while contributing nothing.

### Fixed — startup, teardown, concurrency

- **An unresponsive server stalled every download start.** Per-server UDP source polls are
  clamped to 2 s (measured: startup 23.7 s -> 4.2 s).
- **The setup phase probed sources one at a time.** Setup is now a race across sources
  (measured: 1515 ms -> 212 ms on a 15 s per-source budget).
- **The opening Kad lookup blocked the download.** It runs as a background leg and merges its
  results in (measured: first byte 4102 ms -> 12 ms).
- **Teardown waited on dead peers after completion.** Workers parked in peer RPCs are now
  cancelled promptly (measured tail: 25.7 s -> 0.3 s).
- **Peer concurrency was unbounded.** Concurrent peer connections are capped at 20; queued
  peers do not consume the budget.
- **Abandoned setup probes leaked their ledger reservation**, permanently marking those peers
  as not-due.

### Added

- `DownloadStats::request_gated` / `request_gate_remaining` and
  `TaskSnapshot::request_gated_sources` / `request_gate_remaining_ms`: how many workers are
  parked waiting out the anti-ban interval and how long the shortest wait has left. When a
  task has no connections and is only gated, `waiting_reason` becomes the new
  `errc::request_throttled` — a stalled-looking task can now explain itself.
- `TaskSnapshot` reports live `connected_peers` and `queued_sources` separately from the
  cumulative `sources` count.
- `ed2k/util/diag.hpp`: a levelled diagnostic event interface (`DiagSink`, `DiagLevel`,
  category tags) that costs nothing when disabled — messages are built lazily.
- CLI: `session-download` drives the real `Session` product path (with `--diag[:level]`,
  `--pause-at`, `--resume-after`, `--peer-reask-ms`), and `sources-udp` quantifies per-server
  source-index divergence.

### Known limitations

- `GLOBGETSOURCES2` is not gated on the server's `SRV_UDPFLG_EXT_GETSOURCES2` flag, so very
  old servers receive an opcode they do not understand and stay silent.
- No endgame duplicate-request strategy: the last outstanding block can hang on one slow peer.
- `Session` has no ip-filter, proxy, or rate-limit configuration.

## [2.4.0] — 2026-07-20

### Added — Session search paging, server stats, Kad search facade (GUI phase 2a)
- `server::SearchResultItem` carries `sources` and `complete_sources` extracted from search
  result tags, so search UIs can show source availability without a separate `sources` round
  trip.
- `ServerConnection::search_more` sends `OP_QUERYMORERESULTS` (0x21) to fetch the next page of
  results for the previous `search` on the same connection; `Session::search_more()` exposes it
  as a facade (`boost::asio::awaitable<tl::expected<std::vector<server::SearchResultItem>,
  std::error_code>>`). Must be called serially on the same connection after a successful
  `search()`; returns `errc::connect_failed` if not connected; an empty vector means the server
  has no more results.
- `ServerInfo` gained `users`, `files`, and `max_users`: the static fields are backfilled from
  `server.met`, the `users`/`files` of the currently connected row are overwritten with live
  connection-time values, and `max_users` remains the static `server.met` value only (no live
  push carries it).
- `Session::kad_search(keyword)` — a Kad(DHT) keyword-search facade
  (`boost::asio::awaitable<tl::expected<std::vector<kad::KadSearchEntry>, std::error_code>>`)
  that spins up a short-lived ephemeral `kad::KadNetwork` instance per call (so it never
  contends with the resident `kad_run` coroutine's single-reader socket), seeded from a
  snapshot of the main routing table's contacts. Returns `errc::connect_failed` if Kad is
  disabled or the routing table is empty; a timeout surfaces as `errc::timed_out`, not an empty
  result.
- `docs/API.md` / `docs/API.zh-CN.md` updated: `ServerInfo` struct and the two new `Session`
  facade signatures/semantics documented alongside the existing Session contract.

### Tests
- 2026-07-20 release acceptance: Windows Release `ed2k_tests.exe --gtest_filter="Smoke.*"`
  3/3 pass (`Smoke.VersionMatchesRelease` confirms `ed2k::version() == "2.4.0"`); full `ctest`
  565 total, 549 pass + 16 live-gated skip, 0 fail.

## [2.3.0] — 2026-07-19

### Added — Session facade (GUI embedding)
- New `ed2k::session::Session` facade (`include/ed2k/session/session.hpp`, pulled into the
  `ed2k/ed2k.hpp` umbrella header): a task registry with orchestration, concurrency scheduling,
  and 1s speed sampling (`add_download`/`pause`/`resume`/`cancel`/`query`/`query_all`); a single
  `SessionEvent` stream (`set_event_handler`); server connection management with `server.met`
  persistence (`connect_server`/`disconnect_server`/`server_list`/`add_server`/`remove_server`/
  `update_server_met`); server-side `search` with type/size/source-count filters; optional Kad
  (DHT) participation with `nodes.dat` persistence (`kad_status`); and sharing/upload
  (`set_shared_dirs`/`shared_files`/`upload_stats`). Full contract, state machine, and Phase 0
  known limitations are documented in `docs/API.md` / `docs/API.zh-CN.md`.
- `download::MultiSourceDownload::Builder::on_progress` progress hook and `::stop_flag`
  cooperative cancellation, plus `errc::cancelled`, backing `Session`'s pause/cancel semantics.
- Threading contract: every `Session` method must run on the network thread
  (`IoRuntime::executor()`); its event callback fires on that same thread, so GUI integrations
  must queue events to the UI thread rather than touching widgets directly from the callback.
- Known Phase 0 scope cuts (see docs for detail): server push status is not live-refreshed after
  the initial post-login window; `enable_kad` does not yet feed download source discovery;
  the download-side LowID listener and the share inbound-upload listener cannot both bind
  `cfg.tcp_port` at once (first bind wins, the other degrades gracefully); pause granularity is
  per-part.

### Fixed
- The managed aMule optional-mode upload live gate now passes. Two root causes were fixed:
  the harness derived the upload-source address from the first `hostname -I` field, which can
  resolve to the Windows-side vEthernet gateway that is unreachable from inside WSL (now derived
  deterministically from the WSL eth0 global address); and aMule 2.3.3 only asks download sources
  for a connection while `theApp->IsConnected()` is true (`PartFile.cpp`), so a fully isolated
  aMule registered the injected source but never connected. The harness now serves a minimal
  local eD2k login stub (`LiveServerStub.ServesAmuleLoginUntilTerminated`, LOGINREQUEST →
  HighID IDCHANGE), joins aMule to it via `amulecmd` before source injection, verifies the
  registered source count after `Add`, keeps aMule offline with `Ed2kServersUrl=disabled`
  (blocking the empty-server-list startup download of a public server.met), pins `amulecmd`
  to `LC_ALL=C`, and exits 0 explicitly on success.

### Changed
- The managed aMule upload harness now orders startup as daemon readiness, upload-listener
  readiness, then `amulecmd Add` source-link injection. Windows port preflight uses a local bind
  probe instead of the potentially blocking `Get-NetTCPConnection` cmdlet.
- The install tree now exposes a versioned CMake package with the `ed2k::core` target and
  dependency discovery for independent C++20 consumers; the push/pull-request Windows/Ubuntu
  Debug/Release CI matrix configures, builds, tests, installs, and configures/builds/runs that
  consumer. Live tests remain opt-in and non-blocking.
- `update-serverlist` now accepts HTTP and HTTPS, strictly verifies certificate chains and
  hostnames without an insecure bypass, follows at most five redirects under one overall
  deadline, rejects HTTPS-to-HTTP downgrade redirects, and atomically replaces the destination
  only after the complete `Content-Length`-declared 2xx response body is written and file data is
  flushed. Parent-directory crash durability is best-effort where directory fsync is unsupported.

### Tests
- 2026-07-19 release acceptance for the Session facade: Windows Debug ctest 557 total, 541 pass
  + 16 live-gated skip, 0 fail; install (`cmake --install`) and independent-consumer package
  smoke confirmed `session/session.hpp` and `ed2kConfig.cmake` present.
- 2026-07-15: managed aMule 2.3.3 optional mode fully green twice — 4/4 obfuscation assertions
  plus real upload evidence: aMule joined the local login stub, connected to the injected source,
  and downloaded the complete 19,456,000-byte fixture through the engine upload session in 54s
  (zero public-network access confirmed on the second run). Required mode re-verified 5/5 with
  exit 0. Windows ctest 535 total, 519 pass + 16 live skip, 0 fail; WSL Linux ctest 524 total,
  508 pass + 16 live skip, 0 fail.
- 2026-07-12 local cross-platform acceptance: Windows Debug/Release each 534 total, 519 pass +
  15 live skip, 0 fail; Linux Debug/Release each 523 total, 508 pass + 15 live skip, 0 fail.
  Install and independent consumer smokes passed in all four configurations.
- Managed aMule 2.3.3 required obfuscation passed 5/5 on 2026-07-12. Optional-mode upload
  evidence failed at that time (EC `Add` accepted, zero sources) — root-caused and fixed on
  2026-07-15, see Fixed. The bounded public-server probe found no reachable endpoint in five
  attempts; that result stands and is not represented as successful live evidence.

## [2.2.0] — 2026-07-06

### Added — aMule protocol-level feature parity
- Upload/share pipeline: known-file index, server publish, upload session/queue, rate limiting,
  client credits, SourceExchange v2, comments, and ratings.
- Kad support: routing table, bootstrap, Kad2 UDP, keyword/source/notes search and publish,
  firewalled/buddy/callback flows, and CLI Kad commands.
- Protocol obfuscation: built-in MD5/RC4, TCP encrypted stream handshake, UDP/server obfuscation,
  negotiation bits, and fallback paths.
- Client infrastructure: IPFilter, preferences, statistics, categories, friend/client lists,
  proxy support, HTTP server-list updates, collections, preview, scheduler, and chat relay.
- eD2k completeness: server UDP v2 source query/ident, server-list exchange, MuleInfo handshake,
  AICH sharing, compressed upload blocks, aMule-faithful `.part.met`, and large-file boundaries.

### Changed — code quality modernization
- Public async/network/download handles moved behind PIMPL-style implementations while preserving
  coroutine APIs.
- Server and UDP observer registration now returns RAII subscriptions.
- Core hash/codec/IP APIs gained targeted `[[nodiscard]]`, `constexpr`, and safe `noexcept`
  contracts; byte-range APIs use a `std::byte` contiguous range concept.
- `std::hash<MD4Hash>` was strengthened and selected formatting paths moved to C++20 `std::format`.
- C++23 migration remains deferred; the release stays on C++20.

### Tests
- Windows and WSL full suites: 453 total, 444 pass + 9 live-gated skip, 0 fail.
- Live validation includes real server paths, Kad bootstrap/search, SX2 upload, local aMule peer
  download, and bidirectional aMule `.part.met` handoff.

## [1.0.0] — 2026-07-04

### Fixed — live protocol fidelity vs aMule 2.3.3 (R0-1)
Discovered by byte-comparison against aMule source while validating
`LiveDownload.LocalPeerCompletes` against a local aMule peer (single-part 5.57MB +
multi-part 29MB, both MD4-verified):
- **`request_blocks` multi-subframe accumulation**: aMule `CreateStandardPackets` splits each
  requested range into ~10240B sub-frames (not one frame per range). Replaced the
  `while(blocks.size()<3)` loop with `accumulate_blocks` (per-range buffer, byte-offset stitching
  until each active range is continuously covered).
- **Single-part files skip `request_hashset`**: aMule silently drops the answer when
  `GetHashCount()==0`; `size <= PART_SIZE` now skips the request and `PartFile` synthesizes
  `{file_hash}`.
- **HELLO/HELLOANSWER asymmetry**: HELLO carries a leading `0x10` hashsize byte, HELLOANSWER
  does not. Split `encode_hello_packet` (adds 0x10) / `decode_hello` (validates & skips it).
- **HELLO body trailing server_ip/server_port**: `SendHelloTypePacket` always appends
  `server_ip:4 BE` + `server_port:2` (0/0 when not server-connected); was missing.
- **HASHSETANSWER leading file_hash**: `[file_hash:16][count:2][part_hashes]`; `ProcessHashsetAnswer`
  validates the prefix against the requested hash. `decode_hashset_answer` now takes `expected`.
- **ed2k file hash Red variant default**: aMule appends an empty trailing part `MD4("")` for files
  that are an exact multiple of PART_SIZE; `hash_bytes`/`hash_file` default switched Blue → Red.
- **FILESTATUS count=0 = complete file**: aMule sends `[hash:16][count=0]` (no bitset) for complete
  shared files (`!IsPartFile() → WriteUInt16(0)`), meaning all parts available — not "0 parts".
  Empty `fs->parts` now maps to "all parts servable" at both download sites.
- `PartFile::num_parts` now derives from `ceil(size/PART_SIZE)` (the Red empty trailing part holds
  no data and must not occupy a `part_done_`/`block_done_` slot); bounds-guarded hash lookups.
- Removed per-batch `OP_OUTOFPARTREQS` from 6 mock peers (aMule sends it only on upload-slot
  reclamation, not per batch). Added 4 unit tests (HELLO packet/decode, hashset hash-mismatch).

### Added — multi-source download & resume (P4c-3)
- **raccoon multi-source concurrent download**: `MultiSourceDownload` spawns N `peer_worker`
  coroutines sharing one `BlockAllocator`/`PartFile`; per-part bitmap block dispatch
  (`next_block_for_parts`); completion via `asio::experimental::channel` (no
  `condition_variable` — would deadlock the single-threaded `io_context`).
- **`peer::Block` u32 → u64**: removes the ~4GiB single-block limit; `decode_*_i64` no longer
  silently narrows >4GiB offsets.
- **`.part.met` resume**: `PartFile` ctor is met-first — valid `.part.met` restores part state
  from gaps without re-hashing; missing/corrupt/stale falls back to `rehash_all`. Part completion
  persists `.part.met`. (Internal round-trip format; aMule-faithful cross-client resume deferred.)
- **Async disk I/O**: `PartFile::write_block_async` offloads `f_.seekp/write` + part-MD4 readback
  to a separate disk thread (`IoRuntime::disk_executor()`); network thread changes state only.
  `set_disk_executor` injects the disk pool (default = network thread, sync-equivalent).
- **>4GiB boundary test** (`Beyond4GiBBoundaryRoundTrip`): verifies u64 offsets survive
  `BlockAllocator → encode_request_parts_i64 → PartFile.seekp/write/readback/MD4` end-to-end.

### Added — AICH two-level interop (P4c-2)
- Two-level Merkle tree (`aich_hash_bytes`) matching aMule `SHAHashSet` split rules.
- `AICHChecker` rebuilds the tree from proof hashes to bind a trusted master (two-step verify).
- Wire protocol corrected against aMule source: `AICHREQUEST/ANSWER`=0x9B/0x9C,
  `AICHFILEHASHREQ/ANS`=0x9E/0x9D, protocol layer `eMule`(0xC5); V2 recovery data decode.
- `peer_worker` master-hash negotiation (`OP_AICHFILEHASHREQ/ANS`); mismatch → graceful
  degradation to MD4-only.
- per-part block model (blocks never cross part boundary) — required for AICH leaf alignment.

### Added — server session & LowID callback (P4c-1)
- `ed2k-tool login` / `search` / `sources` / `download`.
- LowID callback framework: `InboundListener` + `OP_CALLBACKREQUEST` + `peer_worker` branch.

### Performance
- `c2c` socket `TCP_NODELAY` (AICH short frames avoid Nagle + delayed-ACK stalls):
  single-source 57s → 2.9s, corruption recovery 91s → 6.3s.

### Tests
- 229 pass, 5 skip (live-gated only). `LiveDownload.LocalPeerCompletes` green vs local aMule 2.3.3
  peer (single-part + multi-part 29MB, MD4 verified). Previously-skipped `RequestPartsI64RoundTrip`
  placeholder replaced by the real `Beyond4GiBBoundaryRoundTrip`.

## [0.1.0] — initial

- ed2k link parse, `server.met` parse, ed2k/AICH/RED hashing.
- Single-source download with per-part MD4 verification.
- `ed2k-tool hash` / `serverlist` / `parse`.
