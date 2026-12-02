# Passive network observations

Brakebear can independently collect selected container/interface identities,
effective Linux shaping settings, cumulative traffic counters, and queue gauges.
It emits `eth.infra.network_context` and `eth.infra.network_samples` as OTLP Logs
using the `brakebear.network/0.1` contract. It does not subscribe beacon nodes to
additional gossip topics or instrument individual packets.

This is distinct from client payload-copy traffic. Interface, IFB, parent class,
child qdisc and client byte counters often count the same traffic at different
boundaries: **do not sum them**, or label their difference protocol overhead.

## Configuration

```yaml
log_level: info
observation:
  enabled: true
  collect_only: true
  host_id: pq-observer-1
  network: pq-devnet-2
  instrumentation_revision: <immutable-build-commit>
  deployment_ref: <inventory-commit-or-versioned-manifest>
  self_container: brakebear
  # Requires host PID namespace, or change this to a host-proc bind mount.
  host_namespace: /proc/1/ns/net
  host_interfaces: [eth0] # Explicit deployment selection; not a global default.
  metrics_address: 127.0.0.1:9106
  services:
    - id: beacon
      node_id: <same-logical-node-id-as-client-events>
      role: beacon
      container_name: beacon # Exact name, never prefix matching.
      interfaces: [eth0]     # Associated IFBs are also inspected.
    - id: execution
      node_id: <same-logical-node-id-as-client-events>
      role: execution
      container_name: execution
      interfaces: [eth0]
  provider: digitalocean  # Optional deployment facts, not discovered cap claims.
  region: <region>
  instance_id: <provider-instance-id>
  instance_type: <instance-type>
  # context_output: /data/observation-context.json # Optional private diagnostic.
```

With `collect_only: true`, `docker_containers` shaping configuration is not
required and the shaping service is never constructed or started. Startup,
shutdown, reconnects and observation errors cannot delete qdiscs or IFBs. With
`collect_only: false`, normal shaping config remains required; observation
configuration/initialization failure is logged without stopping the shaper.
Malformed observation values are decoded independently of shaping configuration.
Invalid collect-only settings fail closed; invalid shaping settings still fail.
A panic in an observer worker stops the observer as a unit, exposes its failed
health state, and leaves shaping running. It does not resume potentially corrupt
observer state. Restart is required after a fatal observer failure. Observation is off
by default. Do not substitute empty shaping rates for collect-only mode.

Set `OTEL_EXPORTER_OTLP_LOGS_ENDPOINT` and optionally
`OTEL_EXPORTER_OTLP_LOGS_PROTOCOL=http/protobuf` (default) or `grpc`.
HTTP signal endpoints are exact URLs including `/v1/logs`. A generic
`OTEL_EXPORTER_OTLP_ENDPOINT` gets `/v1/logs` appended for HTTP. Both transports
support the corresponding `*_HEADERS`, `*_COMPRESSION=gzip`, `*_TIMEOUT`,
`*_CERTIFICATE`, `*_CLIENT_CERTIFICATE` and `*_CLIENT_KEY` variables, falling back
to generic `OTEL_EXPORTER_OTLP_*`. Explicit `http://` means plaintext; `https://`
requires certificate verification. Timeout is bounded to 1–5000 ms, default 1000 ms.
No trace exporter or ordinary-log forwarding is enabled. Authentication headers
are not included in context records or logged. HTTP redirects are not followed.

Metrics are available at `/metrics` on `metrics_address` (default
`127.0.0.1:9106`). Scrape them on the usual infrastructure cadence; no 10 Hz
Prometheus scrape is needed. Container deployment must make the private endpoint
reachable to its scraper. Do not expose credentials or public administrative
access merely to collect metrics.

## What is observed

Docker list/inspect/image APIs supply selected identities. Inspect the **running
container's image**, not the current registry tag. Repository digest kind is
`unknown` unless established independently. No Docker env, command, labels,
mounts or credentials are exported. Full IDs and exact names are supported;
ambiguous or unresolved services remain explicit. Namespace identity includes
inode/device and host boot ID. Shared namespaces are sampled once and attributed
to the service set, never arbitrarily divided into BN/EL bytes.

Persistent namespace-bound netlink sockets read link/class/qdisc counters. Raw
attribute parsing preserves unavailable statistics instead of turning absent
kernel fields into zeros. HTB rate/ceil/quantum, FIFO limits and supported netem
fields come from kernel readback. `burst_bytes` / `cburst_bytes` reconstruct the
effective HTB token allowance from rate and scheduler ticks using the Linux
`/proc/net/psched` scale, rounded down to bytes; they are not original CLI inputs.
They remain omitted if that scale is unavailable. Link `tx_queue_len_packets`
reads IFLA_TXQLEN and is distinct from a leaf qdisc's `queue_limit_packets` or
`queue_limit_bytes`. Implicit/unsupported qdisc limits are not invented from the
link setting. Unsupported configuration details remain partial. Recognized u32 prefix
and simple redirect classifiers are recorded; additional matching/action logic
is explicitly unsupported. Class handles alone never prove restricted/exempt
ownership. Mapping scope can therefore remain unknown.

A dedicated netlink change subscription invalidates generations on observed
changes or lost continuity. A periodic 30 s reconciliation checks Docker and configuration snapshots.
When metadata, descriptors, monitored identity and counters remain unchanged,
the existing readers and source generations are retained. Actual changes,
monitor gaps and counter decreases create a new snapshot. A transient read
failure records an unavailable read; three consecutive failures invalidate that
namespace and request reopening. Change requests are coalesced with a 1–30 s
backoff, so persistent churn cannot trigger a 10 Hz Docker rediscovery loop.
Invalidated sources never produce numeric samples while waiting to reconcile. Counter decreases invalidate that read rather than yielding
negative/wrapped deltas. Host/provider hidden queues and capacity are not
observable. Optional provider-cap facts must have units, scope and provenance;
unknown caps remain unknown.

## Timing, bounds and loss

Reads target process-monotonic 100 ms ticks, record actual start/end times, and
batch into nominal 1 s windows. Delayed ticks are skipped, never caught up with
fabricated observations. At most four namespace read workers execute concurrently;
each namespace has at most one read in progress. Sampled queue depth is a lower
bound on peaks between observations, not a continuously observed maximum.

Read deadlines are 100 ms per namespace. Contexts and windows preserve raw paired
wall/monotonic anchors. Clock steps are flagged; no NTP/collector timestamp
correction is substituted. Entire source result sets stay together when windows
are fragmented. Missing/zero, counter width, generation and failed polls remain
explicit. Lossless unsigned quantities are decimal strings in OTLP attributes.

The exporter has 128 pending records and 16 MiB serialized accounting, with at most
8 distinct referenced contexts and 4 MiB context accounting. It drops newest work
when full; no unbounded disk spool. Sampling continues during receiver outages
and export pressure instead of restarting discovery. Rate-limited warnings
report export/authentication failures and lost samples, alongside loss counters.
Source/interface bounds are also explicit in context `excluded_sources` and
`source_limit`, the `excluded_sources` health gauge and a rate-limited warning;
narrow the configured selections if any sources are excluded. Schema/size checks occur off the shaping path.
Each request carries one logical record. Contexts are sent separately before
samples and reannounced after export failures and at least every 60 seconds. Valid partial acknowledgements are terminal:
no guessed-subset retries. Rejected submissions and unique sample losses have
separate counters; a rejected retained context is not automatically counted as
permanently lost. When a context retires or the process stops, an unaccepted logical context is counted once as lost. Transport retries use the same IDs. Acceptance is not proof of
durable ClickHouse storage; downstream collector drops must also be monitored.

## Rollout and tests

1. Deploy [Xatu ingestion support](https://github.com/ethpandaops/xatu/pull/1019), migrations, server/writer/query support and pilot receivers for both infrastructure events
   **before enabling any sender**. This includes support for `tx_queue_len_packets`.
   Older servers can reject a mixed batch containing an unknown infrastructure event;
   local OTLP acceptance alone is not evidence that downstream storage is ready.
2. Configure stable host/service identities, selectors and the private OTLP/metrics
   endpoints. Reuse Brakebear's existing permissions; no new cloud credentials.
3. Enable a 2–4 host pilot. Verify context resolution, expected source coverage,
   counters, resets, clock mappings, queue/drop visibility and export health.
4. Measure enabled/disabled CPU/RSS and actual compressed export volume before
   expanding the cohort. Planning bandwidth figures are not benchmark results.

The implementation schema and examples live in `internal/observation/`.
Regenerate wire structs with `python3 tools/generate-observation.py`, then `gofmt`.
Run `go test -race ./...` on Linux. Set `BRAKEBEAR_LINUX_INTEGRATION=1` only in a
**disposable** Linux container with NET_ADMIN/SYS_ADMIN and iproute2. The integration
test creates its own temporary network namespace and synthetic HTB/FIFO rules,
asserts read-only observation, and removes that namespace on exit. It never needs
host networking, host PID access or the Docker socket. Optional
`BRAKEBEAR_CAPTURE_DIR` writes normalized events and actual OTLP protobuf requests
for receiver integration testing.

The separate `testdata/collect-only-smoke.sh` checks the complete daemon startup,
discovery-failure and shutdown path against pre-existing synthetic shaping. Run
it only in a disposable container with the built binary mounted at `/brakebear`.

A local Linux/ARM64 Docker microbenchmark measured about 0.151 ms per kernel
poll for a small disposable namespace (162 KB and 585 allocations per poll).
A synthetic 64-source sampler measured roughly 0.29–0.47 ms per poll, excluding
kernel discovery and export. These characterize code paths, not live-host
CPU/RSS, scheduling interference or worst-case cost. The pilot still needs the
measurements above. Existing shaping burst/queue defaults are unchanged; their
possible contribution to observed packet loss needs a separate controlled test.
