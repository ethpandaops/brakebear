# Passive network observations

Brakebear can independently collect selected container/interface identities,
effective Linux shaping settings, cumulative traffic counters and queue gauges.
It exports them as OpenTelemetry metrics over the standard OTLP metrics exporter.
It does not subscribe to application traffic or instrument individual packets.

Interface, IFB, parent class, child qdisc and application byte counters often
count the same traffic at different boundaries: **do not sum them**, or label
their difference protocol overhead.

## Configuration

```yaml
log_level: info
observation:
  enabled: true
  collect_only: true
  sample_interval: 100ms # Kernel read cadence (10ms to 1m), independent of export.
  self_container: brakebear
  # Requires host PID namespace, or change this to a host-proc bind mount.
  host_namespace: /proc/1/ns/net
  host_interfaces: [eth0] # Explicit deployment selection; not a global default.
  services:
    - id: beacon
      container_name: beacon # Exact name, never prefix matching.
      interfaces: [eth0]     # Associated IFBs are also inspected.
    - id: execution
      container_name: execution
      interfaces: [eth0]
  provider_caps: # Optional declared facts, never inferred.
    - direction: transmit
      bps: 1000000000
      meaning: advertised_maximum
      scope: instance
      source_ref: <provider-doc-url>
      verified_unix_ns: 1800000000000000000
```

Export is configured with the standard OpenTelemetry environment variables:

| Variable | Use |
| --- | --- |
| `OTEL_EXPORTER_OTLP_METRICS_ENDPOINT` (or `OTEL_EXPORTER_OTLP_ENDPOINT`) | Receiver, for example `http://127.0.0.1:4318/v1/metrics` or `http://127.0.0.1:4317` for gRPC |
| `OTEL_EXPORTER_OTLP_METRICS_PROTOCOL` | `http/protobuf` (default) or `grpc` |
| `OTEL_METRIC_EXPORT_INTERVAL` | Export interval in milliseconds (default 1000 here); every export carries the samples taken since the previous one |
| `OTEL_EXPORTER_OTLP_METRICS_HEADERS`, `_TIMEOUT`, `_COMPRESSION`, `_CERTIFICATE`, ... | As defined by the OTLP exporter specification |
| `OTEL_RESOURCE_ATTRIBUTES`, `OTEL_SERVICE_NAME` | Deployment identity, for example `host.id=...,cloud.provider=digitalocean,cloud.region=tor1,host.type=s-8vcpu-16gb` |

Brakebear sets `service.name=brakebear`, a random `service.instance.id` per
process, `service.version` from the build's VCS revision and `host.boot.id` from
`/proc/sys/kernel/random/boot_id`; `OTEL_RESOURCE_ATTRIBUTES` overrides them.
Domain identities such as an application node ID belong in
`OTEL_RESOURCE_ATTRIBUTES`, set by the deployment. Temporality is always
cumulative.

With `collect_only: true`, `docker_containers` shaping configuration is not
required and the shaping service is never constructed or started. Startup,
shutdown, reconnects and observation errors cannot delete qdiscs or IFBs. With
`collect_only: false`, normal shaping config remains required; observation
configuration or initialization failure is logged without stopping the shaper.
Invalid collect-only settings fail closed; invalid shaping settings still fail.
A panic in an observer worker stops the observer as a unit, counts
`brakebear.observer.failures` and leaves shaping running. Restart is required
after a fatal observer failure. Observation is off by default. Do not substitute
empty shaping rates for collect-only mode.

## Collection

A sampler reads every selected namespace once per `sample_interval` over
persistent namespace-bound netlink sockets, at most four namespaces concurrently
with a 100 ms deadline each. All points of one collection share its timestamp,
taken before the reads; `brakebear.observer.collection.read_span` is the time
from that timestamp to the end of the last read. Export runs separately: samples
wait in a bounded buffer (100,000 points, oldest dropped first and counted in
`brakebear.observer.collections.dropped`), each export takes at most 1,000
points, and OTLP retries back off from 250 ms to 2 s for at most 20 s. A slow or
unavailable receiver therefore delays delivery, never sampling. Only an export
the receiver rejected as a whole goes back to the buffer; the points a receiver
rejects in a partial success are not sent again. A sample that is
late because the previous one took longer than the interval is counted in
`brakebear.observer.collections.skipped`.

A namespace whose read fails, times out or is invalidated emits no points for that
collection; absence means "not observed", never zero. Kernel statistics that an
object does not expose are absent, not zero.

Every read compares each source with the previous read. A missing object, changed
qdisc/class identity or options (HTB's changing direct packet count excluded),
three consecutive read failures or a failed Docker inventory invalidate that
namespace until it is reconciled. A decrease of one counter, such as a 32-bit
queue statistic wrapping or a qdisc replaced under the same handle, restarts only
that counter's series and is counted in `brakebear.observer.counter_resets`.
Docker and kernel state are reconciled every 30 s and after notifications, resets
or invalidations, with a 1–30 s backoff so churn cannot cause a rediscovery loop.
Reconciliation never reads the kernel while holding the sampling lock.

`brakebear.observer.topology.generation` increases whenever reconciliation
verifies a change: a new or changed object, filter, interface, container or
service mapping, or any netlink change notification, counter reset or
invalidation since the previous generation. `brakebear.observer.topology.unverified`
is 1 from such an event until reconciliation finishes. Info and configuration
gauges carry `brakebear.topology.generation`; join metadata to samples of the
same generation. Counters that stay continuous keep their start time across
generations; a rescheduled container (new container ID or start time) restarts
its namespace's series even when the kernel reuses the namespace inode.

The wall clock and the monotonic clock are compared at every collection. A step
of more than 1 ms in either direction, or a wall clock that does not advance,
counts in `brakebear.observer.clock_steps` and ends the rate epoch: every series
restarts, and the new start time is the step's timestamp minus the number of
steps so far in nanoseconds, so it never follows its points and never repeats an
earlier storage key. Gauges carry the epoch start as their start time.
`brakebear.observer.monotonic_time` gives elapsed seconds since the observer
started for every collection.

## Query semantics

- A cumulative series is identified by its attributes **and** its start time.
  Deduplicate points by that identity plus timestamp.
- Take deltas only between consecutive points of the same series. The first point
  of a start time is a baseline (its start is its timestamp or just before), not
  an increment.
- Divide a delta by the time between its two points. Where spacing exceeds about
  1.5 sample intervals, or `skipped`/`dropped` increased, the delta still holds
  the total for the longer span but no rate, peak or backlog claim holds inside
  it.
- `network.io.direction` is logical, relative to the observed namespace: an IFB
  device, its classes and its classifiers carry `receive`, even though the IFB
  itself transmits that traffic.
- Sampled backlog bounds peaks between collections from below.

Docker list/inspect/image APIs supply selected identities. Inspect the **running
container's image**, not the current registry tag. No Docker env, command,
labels other than `org.opencontainers.image.revision`, mounts or credentials are
exported. Shared namespaces are sampled once and attributed to the service set,
never divided between services.

HTB rate/ceil/quantum, FIFO limits and netem fields come from kernel readback.
`brakebear.class.burst` / `cburst` reconstruct the effective HTB token allowance
from rate and scheduler ticks using `/proc/net/psched`, rounded down; they are
not original CLI inputs and are absent when that scale is unavailable.
`brakebear.link.tx_queue_len` is distinct from a leaf qdisc's limit. Recognized
u32 prefix, matchall and simple redirect classifiers are recorded; other matching
or action logic is `unsupported`. Class handles alone never prove ownership.
Host/provider hidden queues and capacity are not observable.

## Metrics

Kernel series carry `brakebear.netns.id`, `network.interface.name`,
`brakebear.interface.scope` (`host`, `container`, `ifb`) and, when one selected
container owns the namespace exclusively, `container.name`. Link counters add
`network.io.direction` (`receive`, `transmit`). Qdisc and class series add
`brakebear.tc.kind`, `brakebear.tc.handle`, `brakebear.tc.parent` and
`network.io.direction` (`receive` for IFB, ingress and clsact, otherwise
`transmit`).

Collected every sample:

| Metric | Type | Unit |
| --- | --- | --- |
| `brakebear.link.io`, `.packets`, `.errors`, `.dropped` | cumulative sum | By, {packet}, {error}, {packet} |
| `brakebear.qdisc.sent`, `brakebear.class.sent` | cumulative sum | By |
| `brakebear.{qdisc,class}.packets`, `.dropped` | cumulative sum | {packet} |
| `brakebear.{qdisc,class}.overlimits`, `.requeues` | cumulative sum | {event} |
| `brakebear.{qdisc,class}.backlog` | gauge | By |
| `brakebear.{qdisc,class}.qlen` | gauge | {packet} |
| `brakebear.observer.sources`, `.excluded_sources` | gauge | {source} |
| `brakebear.observer.topology.generation`, `.topology.unverified` | gauge | 1 |
| `brakebear.observer.monotonic_time`, `.collection.read_span` | gauge | s |

Configuration and identity, sent on a series' first collection and again after
every 30 s reconciliation:

| Metric | Type | Unit |
| --- | --- | --- |
| `brakebear.class.rate`, `.ceil` | gauge | bit/s |
| `brakebear.class.burst`, `.cburst`, `.quantum` | gauge | By |
| `brakebear.qdisc.limit`, `brakebear.qdisc.byte_limit` | gauge | {packet}, By |
| `brakebear.netem.delay`, `.jitter` | gauge | s |
| `brakebear.netem.loss` | gauge | 1 (probability) |
| `brakebear.link.tx_queue_len` | gauge | {packet} |
| `brakebear.provider.cap` | gauge | bit/s |
| `brakebear.service.info` | gauge, value 1 | service selection, resolution and attribution (`shared_namespace` for host and `container:` network modes or several selected services), `brakebear.service.interfaces` (`incomplete` when a configured interface is missing), `container.id`, `container.name`, `container.image.id`, `container.image.name`, image architecture/revision/repo digests, network mode, start time, namespace and attribution |
| `brakebear.interface.info` | gauge, value 1 | interface index, kind, scope and IFB `redirect_from` |
| `brakebear.classifier.info` | gauge, value 1 | one point per filter rule (index, priority, protocol, selector, CIDR, action, target) with the attach point, default class and readback status |
| `brakebear.observer.info` | gauge, value 1 | resource attributes, collection mode, the observer's own container and image, and discovery coverage |

`brakebear.observer.info` repeats the resource attributes so receivers that keep
only a few resource attributes still store host and provider facts.

Observer health, cumulative from process start:
`brakebear.observer.counter_resets` (`brakebear.counter`),
`brakebear.observer.collections.dropped`,
`brakebear.observer.read.failures` (`error.type`: `timeout`, `partial_dump`,
`read_error`), `brakebear.observer.invalidations`
(`brakebear.invalidation.reason`), `brakebear.observer.change_notifications`
(`brakebear.notification.result`: `change`, `monitor_error`),
`brakebear.observer.collections.skipped`
(collections later than one interval), `brakebear.observer.reconciliations`
(`brakebear.reconciliation.result`), `brakebear.observer.clock_steps`,
`brakebear.observer.export.failures`, `brakebear.observer.failures` and the
`brakebear.observer.read.duration` histogram.

Cardinality is bounded by at most 16 namespaces, 32 interfaces, 64 kernel
sources, 32 classifiers and 128 rules per classifier; excluded sources are
counted in `brakebear.observer.excluded_sources`, reported in
`brakebear.observer.info` and logged. Labels never carry peers, addresses of
traffic or packets.

## Rollout and tests

1. Allow the `brakebear.` prefix in the receiving Xatu sentry's
   `otlp.metricNamePrefixes`.
2. Set the OTLP environment variables and `OTEL_RESOURCE_ATTRIBUTES` for the
   host, plus stable service selectors. Reuse Brakebear's existing permissions.
3. Pilot on a few hosts. Check reconciliation results, read failures, skipped
   collections and that shaping is unchanged before expanding.

Run `go test -race ./...` on Linux. Set `BRAKEBEAR_LINUX_INTEGRATION=1` only in a
**disposable** Linux container with NET_ADMIN/SYS_ADMIN and iproute2. The
integration test creates its own temporary network namespace with HTB, netem,
FIFO and u32 rules, asserts read-only observation and the exported readback, and
removes that namespace on exit.

The separate `testdata/collect-only-smoke.sh` checks the complete daemon startup,
discovery-failure and shutdown path against pre-existing synthetic shaping. Run
it only in a disposable container with the built binary mounted at `/brakebear`.
