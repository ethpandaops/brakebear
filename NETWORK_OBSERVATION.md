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
initialization failure is logged without stopping the shaper. Observation is off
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
fields come from kernel readback; HTB scheduler ticks are not relabelled as byte
bursts. Unsupported configuration details remain partial. Recognized u32 prefix
and simple redirect classifiers are recorded; additional matching/action logic
is explicitly unsupported. Class handles alone never prove restricted/exempt
ownership. Mapping scope can therefore remain unknown.

A dedicated netlink change subscription invalidates generations on observed
changes or lost continuity. Reconciliation at most 30 s refreshes Docker and
configuration snapshots; replacing those readers conservatively starts new
source generations. Counter decreases invalidate that read rather than yielding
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
when full; no unbounded disk spool. Schema/size checks occur off the shaping path.
Each request carries one logical record. Contexts are sent separately before
samples and reannounced after export failures and at least every 60 seconds. Valid partial acknowledgements are terminal:
no guessed-subset retries. Rejected submissions and unique sample losses have
separate counters; a rejected retained context is not automatically counted as
permanently lost. When a context retires or the process stops, an unaccepted logical context is counted once as lost. Transport retries use the same IDs. Acceptance is not proof of
durable ClickHouse storage; downstream collector drops must also be monitored.

## Rollout and tests

1. Deploy [Xatu ingestion support](https://github.com/ethpandaops/xatu/pull/1008), migrations and queries for both infrastructure events.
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
