# BMP input: listening or connecting

A `bmp-tcp-in` unit can accept router connections or actively connect to a BMP
exporter. Use exactly one of `listen` and `connect`. Each active unit maintains
one session; use multiple units for multiple exporters.

```toml
[units.feed-a]
type = "bmp-tcp-in"
connect = "exporter.example.net:11019"
forward_raw_updates = false

[units.feed-b]
type = "bmp-tcp-in"
connect = "[2001:db8::1]:11020"
tls = { ca_file = "/etc/netom/exporter-ca.pem", server_name = "exporter.example.net" }
forward_raw_updates = false

[units.rib]
type = "rib"
sources = ["feed-a", "feed-b"]
retain_withdrawn_attributes = false

[targets.null]
type = "null-out"
sources = ["rib"]
```

The existing `listen = "0.0.0.0:11019"` configuration remains supported.
`connect` accepts a DNS name, IPv4 address, or bracketed IPv6 address and a port.
The BMP collector only receives messages, regardless of which side opens TCP.

## TLS

Omit `tls` for plain TCP. `tls = {}` verifies the certificate and endpoint name
using bundled public CA roots. `ca_file` selects a PEM CA bundle instead;
`server_name` overrides certificate name verification and DNS SNI. A file is
read on each connection attempt, so replacing its contents takes effect at the
next reconnect.

For encryption-only compatibility with self-signed exporters, explicitly use
`tls = { insecure = true }`. This skips certificate trust/name checks and matches
bgpviewd's `bmps_endpoints` mode. It cannot be combined with `ca_file`.

## Reconnects and reloads

DNS resolution, TCP connection and TLS handshake share a 15-second deadline.
Failures and short-lived sessions retry after 1, 2, 4, … seconds, capped at 300.
A session lasting five minutes or a scheduled periodic renewal resets the
delay to one second. Short sessions that reach the peer-state limit or end
because of a peer anomaly still back off. TCP keepalive uses 60 seconds idle
and 15 seconds between probes. The operating system supplies the probe count.

Changing the endpoint or TLS settings on reload cancels the old attempt/session,
runs the usual peer invalidation and ingress cleanup, then starts the new one.
An unchanged endpoint/TLS configuration keeps its session. Shutdown cancels
connect, handshake, idle reads and retry delays. Downstream backpressure can
still delay cleanup; the daemon's shutdown/drain rules apply.

The existing filtering and tracing settings apply to active input as well.
`ignore_post_policy_routes`, `forward_raw_updates`, and `reconciliation` changes apply to the next
connection. Listening address changes preserve existing accepted connections.

## Automatic reconciliation and stale-peer retention

[Issue #11](https://github.com/FastNetMon/netom/issues/11) describes an
unnumbered peer that FRR announces with a link-local address and later
reports as `::` in Peer Down. The collector cannot match the withdrawal to
the old address. The peer and its routes still appear live, so garbage
collection cannot reclaim them.

For both `listen` and `connect`, Netom closes **only the affected speaker's
BMP connection** to obtain a fresh snapshot. It withdraws that connection's
peers, policy views and ADD-PATH children. If the exporter reconnects while
withdrawals are still in progress, the new connection uses separate ingress
IDs so the old withdrawals cannot erase the replayed routes.

[RFC 7854 section 3.2](https://www.rfc-editor.org/rfc/rfc7854.html#section-3.2)
describes restarting monitoring by dropping the TCP connection. On
reconnection the exporter sends Initiation, Peer Up for each established
monitored peer, and the current Adj-RIB-In
([section 3.3](https://www.rfc-editor.org/rfc/rfc7854.html#section-3.3) and
[section 5](https://www.rfc-editor.org/rfc/rfc7854.html#section-5)). End-of-RIB
markers apply to individual peers. BMP provides no global end marker or
collector request to refresh one peer.

### When the collector reconnects

| Observation | Default behavior |
| --- | --- |
| Unmatched Peer Down for IPv6 `::` with a live link-local peer sharing the ASN, BGP ID, peer type and distinguisher | Renew the snapshot after at least 60 seconds of connection lifetime. Repeated notifications do not postpone the deadline. |
| Peer Down matching any policy view of the logical peer | Withdraw all its views. A second notification for an already removed, normally addressed view leaves the connection open. |
| Other unmatched Peer Down, or a new link-local peer with the same BGP ID | Keep the connection open. Parallel sessions may share the same identifiers. |
| 65,536 peer states on one connection, including policy views | Close immediately, even during startup. |
| Silence or a partial frame | Wait for more data unless a renewal is already scheduled. |

A matching `::` peer takes precedence over any link-local candidate. An IPv4
`0.0.0.0` notification does not trigger this recovery. Roto-rejected messages
cannot schedule peer recovery. The capacity limit and any configured periodic
timer still apply.

The following settings show the defaults.

```toml
[units.bmp-in]
type = "bmp-tcp-in"
listen = "127.0.0.1:11019"

[units.bmp-in.reconciliation]
interval_secs = 0
min_session_secs = 60
detect_replacements = false
replay_grace_secs = 300
max_peer_states = 65536
```

- Set `detect_replacements = true` for exporters that omit Peer Down when a
  link-local address changes. After `replay_grace_secs`, a new link-local
  address sharing the four identity fields with a live link-local peer
  triggers a fresh snapshot. A slow replay or a legitimate new parallel
  session can also match. Leave this off if peers can arrive late, or allow
  enough time for the entire initial dump to avoid repeated reconnects.
- Set `interval_secs = 21600` for renewal every six hours plus 0–10% jitter.
  This handles silent disappearance even if no new address appears. A
  deadline also interrupts an idle read or incomplete frame. With the
  timer off, a missed withdrawal can persist until another trigger or a
  disconnect. Silence alone cannot distinguish a quiet peer from a lost one.

Changes apply to the next connection. The timing requirements are
`0 < min_session_secs <= replay_grace_secs < 604800` and, when periodic
renewal is enabled, `replay_grace_secs < interval_secs <= 604800`.
`max_peer_states` must be positive.

### Operational cost

Recovery leaves the router's BGP sessions running. Downstream consumers
can see withdrawals and reannouncements during the monitoring gap, and
a full replay costs CPU and bandwidth. A passive input relies on the
exporter reconnecting. An active input redials automatically. In either
case the exporter must replay its current state. An incremental-only feed
cannot restore missing routes.

Set the peer-state limit above the largest legitimate snapshot to avoid
repeated disconnects. The limit counts peer states per connection. Total
route count and memory use also depend on the feed, downstream processing
and RIB garbage collection. Each renewal logs the reason and speaker.

See the [reconciliation simulations](https://github.com/FastNetMon/netom/blob/main/TESTING.md#bmp-reconciliation-simulations)
for synthetic replay and cleanup checks.

## History and initial data

TCP and TLS use the same BMP parser, peer identities, ADD-PATH handling and
withdrawal logic as passive input. If the exporter sends a synthetic initial
full dump (including Netom's `bmp-tcp-out`), these announcements populate the RIB
and appear as observations in ClickHouse. No separate dump request is sent.
An exporter offering only subsequent updates cannot supply earlier routes.

Point a `clickhouse-out` target at the input unit names to record received
observations before RIB mutation. See [ClickHouse export](clickhouse.md).
Exporter-generated snapshots and EOR completeness tracking remain later work.

## Why a peer's session went down

When one of a monitored router's own BGP sessions goes down, the router sends
a Peer Down Notification (RFC 7854 §4.9). netom records the reason on that
peer and keeps it after the session comes back up, so you can still see why
it last dropped:

* `GET /api/v1/bgp/neighbors` gives the peer's row a `lastError` with a
  one-line summary and a `lastDownTime`.
* `GET /api/v1/ingresses` gives each view of the peer (pre-policy,
  post-policy) a structured `last_down`.

| Reason | `reason` | Carries |
|---|---|---|
| 1 | `localNotification` | the NOTIFICATION the router sent, e.g. `Cease(MaximumPrefixesReached)` |
| 2 | `localFsm` | the FSM event code that made the router close the session |
| 3 | `remoteNotification` | the NOTIFICATION the peer sent, e.g. `Cease(AdministrativeShutdown)` |
| 4 | `remoteNoData` | nothing: the peer closed the session without a NOTIFICATION |
| 5 | `peerDeconfigured` | nothing: the peer was removed from the router's configuration |
| 6 | `localTlv` | (RFC 9069) the router closed the session; TLV data follows |

For a Cease Administrative Shutdown or Administrative Reset NOTIFICATION, the
shutdown communication (RFC 8203, RFC 9003) is decoded too, so a summary reads
like `remote NOTIFICATION: Cease(AdministrativeShutdown) "maintenance"`. The
time is the Peer Down's per-peer header timestamp, or the time netom received
it when the router sends 0.

Each Peer Down Notification is also counted, per router and reason, in the
`bmp_state_num_peer_down_notifications` counter on `/metrics`, for example
`{router="edge1",reason="localNotification"}`. Every reason has a series, so
an alert on a rising `localNotification` rate catches a router tearing
sessions down, typically for exceeded prefix limits.

Two limits:

* A router only reports sessions that reached Established. It sends Peer
  Down only for a peer it sent Peer Up for, so a session that never comes up,
  for example an OPEN rejected for a bad peer AS, never appears here. Look on
  the router itself for those.
* The record lives on the peer's ingress. If a peer stays down until the rib's
  garbage collection reaps it, its record goes with it.

## Integration tests

The ClickHouse test driver can act as a BMP exporter:

```sh
python3 scripts/e2e-clickhouse.py --serve --bmp 127.0.0.1:11119
python3 scripts/e2e-clickhouse.py --serve --bmp 127.0.0.1:11120 \
  --tls-cert /tmp/bmp-test.crt --tls-key /tmp/bmp-test.key
```

Configure active inputs for these ports and include both in the history target's
sources. The driver checks identical observations, IPv4/IPv6, ADD-PATH IDs, raw
attributes, derived columns, and peer invalidations in ClickHouse. Its router
names isolate each test from live feeds. It accepts one connection and exits.
