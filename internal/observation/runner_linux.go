//go:build linux

package observation

import (
	"context"
	"errors"
	"fmt"
	"os"
	"reflect"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/docker/docker/client"
	"github.com/google/uuid"
	"github.com/sirupsen/logrus"
	"github.com/vishvananda/netlink/nl"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetricgrpc"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp"
	"go.opentelemetry.io/otel/metric"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"go.opentelemetry.io/otel/sdk/resource"
	"golang.org/x/sys/unix"
)

const (
	scopeName          = "github.com/ethpandaops/brakebear/internal/observation"
	reconcileInterval  = 30 * time.Second
	readTimeout        = 100 * time.Millisecond
	clockStepTolerance = time.Millisecond
	maxPendingPoints   = 100_000
	maxExportPoints    = 1_000
)

type retryConfig struct {
	Enabled                                      bool
	InitialInterval, MaxInterval, MaxElapsedTime time.Duration
}

func exportRetry() retryConfig {
	return retryConfig{Enabled: true, InitialInterval: 250 * time.Millisecond, MaxInterval: time.Second, MaxElapsedTime: 5 * time.Second}
}

type health struct {
	readFailures, invalidations, notifications, counterResets, skipped, dropped metric.Int64Counter
	reconciliations, failures, clockSteps, exportFailures                       metric.Int64Counter
	readDuration                                                                metric.Float64Histogram
}

type Runner struct {
	cfg              Config
	log              logrus.FieldLogger
	docker           *client.Client
	provider         *sdkmetric.MeterProvider
	discoverSnapshot func(context.Context) (*snapshot, error)
	interval         time.Duration
	clock            func() clockReading
	health           health
	warnings         warningLimiter
	invalidate       chan struct{}
	cancel           context.CancelFunc
	loops            sync.WaitGroup

	mu         sync.Mutex
	current    *snapshot
	failed     bool
	generation int64
	unverified bool
	sampled    bool
	lastWall   time.Time
	lastMono   time.Duration
	lastSpan   time.Duration
	epoch      time.Time
	steps      int64

	pendingMu     sync.Mutex
	pending       []*batch
	pendingPoints int
	inflight      *batch
}

type retainingExporter struct {
	sdkmetric.Exporter

	runner *Runner
}

func (e retainingExporter) Export(ctx context.Context, rm *metricdata.ResourceMetrics) error {
	err := e.Exporter.Export(ctx, rm)
	e.runner.exported(ctx, !requestFailed(err))
	return err //nolint:wrapcheck // The SDK reports the exporter's own error.
}

func requestFailed(err error) bool {
	if err == nil {
		return false
	}
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		return slices.ContainsFunc(joined.Unwrap(), requestFailed)
	}
	if inner := errors.Unwrap(err); inner != nil {
		return requestFailed(inner)
	}
	// The OTLP exporters report a request the receiver partly admitted as their
	// internal PartialSuccess error type, which errors.As cannot name.
	t := reflect.TypeOf(err)
	return t.Name() != "PartialSuccess" || !strings.HasPrefix(t.PkgPath(), "go.opentelemetry.io/otel/exporters/otlp/")
}

func Start(ctx context.Context, cfg Config, log logrus.FieldLogger) (*Runner, error) {
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("Start: %w", err)
	}
	if !cfg.Enabled {
		return nil, nil //nolint:nilnil // Disabled observation creates no runner.
	}
	res, err := newResource(ctx)
	if err != nil {
		return nil, fmt.Errorf("Start: %w", err)
	}
	exporter, err := newExporter(ctx)
	if err != nil {
		return nil, fmt.Errorf("Start: %w", err)
	}
	cli, err := client.NewClientWithOpts(client.FromEnv, client.WithAPIVersionNegotiation())
	if err != nil {
		return nil, fmt.Errorf("Start: %w", err)
	}
	r := newRunner(cfg, log)
	r.docker = cli
	readerOptions := []sdkmetric.PeriodicReaderOption{sdkmetric.WithProducer(r)}
	if os.Getenv("OTEL_METRIC_EXPORT_INTERVAL") == "" {
		readerOptions = append(readerOptions, sdkmetric.WithInterval(time.Second))
	}
	r.provider = sdkmetric.NewMeterProvider(
		sdkmetric.WithResource(res),
		sdkmetric.WithReader(sdkmetric.NewPeriodicReader(retainingExporter{Exporter: exporter, runner: r}, readerOptions...)),
	)
	r.health = newHealth(ctx, r.provider.Meter(scopeName))
	otel.SetErrorHandler(otel.ErrorHandlerFunc(func(err error) {
		r.health.exportFailures.Add(ctx, 1)
		r.warnings.warn(log, "Observation export failed", err)
	}))
	observer := []attribute.KeyValue{}
	for _, kv := range res.Attributes() {
		if !strings.HasPrefix(string(kv.Key), "telemetry.sdk.") {
			observer = append(observer, kv)
		}
	}
	r.discoverSnapshot = func(c context.Context) (*snapshot, error) {
		return discover(c, cfg, cli, observer)
	}
	runCtx, cancel := context.WithCancel(ctx)
	r.cancel = cancel
	r.loops.Go(func() { r.guarded(runCtx, "discovery", func() { r.discoverLoop(runCtx) }) })
	r.loops.Go(func() { r.guarded(runCtx, "sampler", func() { r.sampleLoop(runCtx) }) })
	return r, nil
}

type clockReading struct {
	wall time.Time
	mono time.Duration
	span time.Duration
}

func systemClock() func() clockReading {
	origin := time.Now()
	return func() clockReading {
		before := time.Since(origin)
		wall := time.Now().Round(0)
		return clockReading{wall: wall, mono: before, span: time.Since(origin) - before}
	}
}

func newRunner(cfg Config, log logrus.FieldLogger) *Runner {
	return &Runner{
		cfg: cfg, log: log, interval: cfg.sampleInterval(), clock: systemClock(), invalidate: make(chan struct{}, 1),
		cancel: func() {},
	}
}

func newHealth(ctx context.Context, m metric.Meter) health {
	counter := func(name, unit string) metric.Int64Counter {
		c, _ := m.Int64Counter(name, metric.WithUnit(unit))
		return c
	}
	h := health{
		readFailures:    counter("brakebear.observer.read.failures", "{read}"),
		invalidations:   counter("brakebear.observer.invalidations", "{invalidation}"),
		notifications:   counter("brakebear.observer.change_notifications", "{notification}"),
		counterResets:   counter("brakebear.observer.counter_resets", "{reset}"),
		skipped:         counter("brakebear.observer.collections.skipped", "{collection}"),
		dropped:         counter("brakebear.observer.collections.dropped", "{collection}"),
		reconciliations: counter("brakebear.observer.reconciliations", "{reconciliation}"),
		failures:        counter("brakebear.observer.failures", "{failure}"),
		clockSteps:      counter("brakebear.observer.clock_steps", "{step}"),
		exportFailures:  counter("brakebear.observer.export.failures", "{export}"),
	}
	h.readDuration, _ = m.Float64Histogram("brakebear.observer.read.duration", metric.WithUnit("s"),
		metric.WithExplicitBucketBoundaries(0.0005, 0.001, 0.002, 0.005, 0.01, 0.025, 0.05, 0.1))
	for _, c := range []metric.Int64Counter{h.skipped, h.dropped, h.clockSteps, h.exportFailures} {
		c.Add(ctx, 0)
	}
	return h
}

// version is the source revision the binary was built from, set with
// -ldflags "-X github.com/ethpandaops/brakebear/internal/observation.version=<sha>".
var version string

const unknownVersion = "unknown"

func buildVersion() string {
	if version != "" {
		return version
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, s := range info.Settings {
			if s.Key == "vcs.revision" && s.Value != "" {
				return s.Value
			}
		}
	}
	return unknownVersion
}

func newResource(ctx context.Context) (*resource.Resource, error) {
	attrs := []attribute.KeyValue{
		attribute.String("service.name", "brakebear"),
		attribute.String("service.instance.id", uuid.NewString()),
		attribute.String("service.version", buildVersion()),
	}
	if id := bootID(); id != "" {
		attrs = append(attrs, attribute.String("host.boot.id", id))
	}
	res, err := resource.New(ctx, resource.WithAttributes(attrs...), resource.WithTelemetrySDK(), resource.WithFromEnv())
	if err != nil {
		return nil, fmt.Errorf("newResource: %w", err)
	}
	return res, nil
}

func newExporter(ctx context.Context) (sdkmetric.Exporter, error) {
	protocol := os.Getenv("OTEL_EXPORTER_OTLP_METRICS_PROTOCOL")
	if protocol == "" {
		protocol = os.Getenv("OTEL_EXPORTER_OTLP_PROTOCOL")
	}
	var (
		exporter sdkmetric.Exporter
		err      error
	)
	switch protocol {
	case "", "http/protobuf":
		exporter, err = otlpmetrichttp.New(ctx, otlpmetrichttp.WithTemporalitySelector(sdkmetric.DefaultTemporalitySelector),
			otlpmetrichttp.WithRetry(otlpmetrichttp.RetryConfig(exportRetry())))
	case "grpc":
		exporter, err = otlpmetricgrpc.New(ctx, otlpmetricgrpc.WithTemporalitySelector(sdkmetric.DefaultTemporalitySelector),
			otlpmetricgrpc.WithRetry(otlpmetricgrpc.RetryConfig(exportRetry())))
	default:
		return nil, fmt.Errorf("unsupported OTLP metrics protocol %q", protocol)
	}
	if err != nil {
		return nil, fmt.Errorf("newExporter: %w", err)
	}
	return exporter, nil
}

// Produce implements sdkmetric.Producer. It hands the exporter the collections
// sampled since the previous export, oldest first, so export latency never delays
// kernel reads.
func (r *Runner) Produce(context.Context) ([]metricdata.ScopeMetrics, error) {
	r.pendingMu.Lock()
	out := newBatch(time.Time{}, time.Time{})
	n := 0
	for n < len(r.pending) && (out.points == 0 || out.points+r.pending[n].points <= maxExportPoints) {
		out.merge(r.pending[n])
		n++
	}
	r.pending = r.pending[n:]
	r.pendingPoints -= out.points
	r.inflight = nil
	if out.points > 0 {
		r.inflight = out
	}
	r.pendingMu.Unlock()
	if out.points == 0 {
		return nil, nil
	}
	return []metricdata.ScopeMetrics{{Scope: scope(), Metrics: out.list()}}, nil
}

func panics(fn func()) bool {
	panicked := true
	func() {
		defer func() { _ = recover() }()
		fn()
		panicked = false
	}()
	return panicked
}

func (r *Runner) Stop() {
	if r == nil {
		return
	}
	r.cancel()
	r.loops.Wait()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = r.provider.Shutdown(ctx)
	r.mu.Lock()
	if r.current != nil {
		r.current.Close()
		r.current = nil
	}
	r.mu.Unlock()
	_ = r.docker.Close()
}

func (r *Runner) exported(ctx context.Context, ok bool) {
	r.pendingMu.Lock()
	defer r.pendingMu.Unlock()
	failed := r.inflight
	r.inflight = nil
	if ok || failed == nil {
		return
	}
	r.pending = append([]*batch{failed}, r.pending...)
	r.pendingPoints += failed.points
	r.trimPending(ctx)
}

func (r *Runner) sampleLoop(ctx context.Context) {
	ticker := time.NewTicker(r.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.sample(ctx)
		}
	}
}

func (r *Runner) sample(ctx context.Context) {
	r.mu.Lock()
	var b *batch
	if panics(func() { b = r.collectOnce(ctx) }) {
		r.log.WithField("component", "collector").Error("Observation panicked; observer stopped, shaping unaffected")
		r.fail(ctx, "collector")
		b = nil
	}
	r.mu.Unlock()
	if b != nil {
		r.enqueue(ctx, b)
	}
}

func (r *Runner) collectOnce(ctx context.Context) *batch {
	now := r.clock()
	wall, mono := now.wall, now.mono
	stepped := r.trackSchedule(ctx, now)
	if r.failed || r.current == nil {
		return nil
	}
	b := newBatch(wall, r.epoch)
	if stepped {
		b.fresh = r.epoch
	}
	if r.collect(ctx, r.current, b) {
		r.fail(ctx, "namespace reader")
		return nil
	}
	end := r.clock().mono
	r.identity(r.current, b, mono, end-mono)
	return b
}

func (r *Runner) enqueue(ctx context.Context, b *batch) {
	r.pendingMu.Lock()
	defer r.pendingMu.Unlock()
	r.pending = append(r.pending, b)
	r.pendingPoints += b.points
	r.trimPending(ctx)
}

func (r *Runner) trimPending(ctx context.Context) {
	for r.pendingPoints > maxPendingPoints && len(r.pending) > 1 {
		r.pendingPoints -= r.pending[0].points
		r.pending = r.pending[1:]
		r.health.dropped.Add(ctx, 1)
	}
}

func (r *Runner) discoverLoop(ctx context.Context) {
	backoff := time.Second
	for {
		last := time.Now()
		wait := reconcileInterval
		if err := r.refresh(ctx); err != nil {
			wait = backoff
			backoff = min(backoff*2, reconcileInterval)
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
			if wait == reconcileInterval {
				backoff = time.Second
			}
		case <-r.invalidate:
			timer.Stop()
			if !sleep(ctx, backoff-time.Since(last)) {
				return
			}
			backoff = min(backoff*2, reconcileInterval)
		}
	}
}

func sleep(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func (r *Runner) refresh(ctx context.Context) error {
	discoverCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	fresh, err := r.discoverSnapshot(discoverCtx)
	cancel()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.failed {
		if fresh != nil {
			fresh.Close()
		}
		return nil
	}
	if err != nil {
		r.discoveryFailed(ctx, err)
		return err
	}
	result := "ok"
	if fresh.partial() {
		result = statusPartial
	}
	r.health.reconciliations.Add(ctx, 1, resultAttr(result))
	if fresh.excluded > 0 {
		r.warnings.warn(r.log, "Observation selection truncated; narrow configured interfaces/services",
			fmt.Errorf("%d excluded sources", fresh.excluded))
	}
	notified := false
	if r.current != nil {
		var continuous map[string]bool
		continuous, notified = continuousReaders(r.current, fresh)
		if unchanged(r.current, fresh, continuous) {
			fresh.Close()
			r.verify(notified)
			r.current.infoDue = true
			for _, nr := range r.current.readers {
				for _, src := range nr.sources {
					src.configDue = true
				}
			}
			return nil
		}
		inheritStartTimes(r.current, fresh, continuous)
		r.current.Close()
	}
	r.current = fresh
	r.unverified = true
	r.verify(notified)
	return nil
}

func (r *Runner) discoveryFailed(ctx context.Context, err error) {
	r.health.reconciliations.Add(ctx, 1, resultAttr("error"))
	r.unverified = true
	if r.current != nil {
		for _, nr := range r.current.readers {
			r.invalidateReader(ctx, nr, "discovery_error")
		}
	}
	r.warnings.warn(r.log, "Observation discovery unavailable", err)
}

func (r *Runner) verify(notified bool) {
	if r.unverified {
		r.generation++
	}
	r.unverified = notified
	if notified {
		r.requestReconcile()
	}
}

func (s *snapshot) partial() bool {
	for _, p := range s.info {
		if p.name == metricObserverInfo {
			v, _ := p.attrs.Value("brakebear.discovery.namespaces")
			return v.AsString() != statusComplete
		}
	}
	return true
}

func (r *Runner) invalidateReader(ctx context.Context, nr *namespaceReader, reason string) {
	if nr.invalid {
		return
	}
	nr.invalid = true
	r.unverified = true
	r.health.invalidations.Add(ctx, 1, metric.WithAttributes(attribute.String("brakebear.invalidation.reason", reason)))
	r.requestReconcile()
}

func (r *Runner) requestReconcile() {
	select {
	case r.invalidate <- struct{}{}:
	default:
	}
}

func resultAttr(result string) metric.AddOption {
	return metric.WithAttributes(attribute.String("brakebear.reconciliation.result", result))
}

func componentAttr(component string) metric.AddOption {
	return metric.WithAttributes(attribute.String("brakebear.observer.component", component))
}

func (r *Runner) trackSchedule(ctx context.Context, now clockReading) bool {
	stepped := false
	if !r.sampled {
		r.epoch = now.wall
	} else {
		elapsed := now.mono - r.lastMono
		if missed := int64((elapsed+r.interval/2)/r.interval) - 1; missed > 0 {
			r.health.skipped.Add(ctx, missed)
		}
		tolerance := clockStepTolerance + now.span + r.lastSpan
		if drift := now.wall.Sub(r.lastWall) - elapsed; !now.wall.After(r.lastWall) || drift > tolerance || drift < -tolerance {
			r.health.clockSteps.Add(ctx, 1)
			r.steps++
			r.epoch = now.wall.Add(-time.Duration(r.steps))
			stepped = true
			if r.current != nil {
				r.current.restartSeries()
			}
		}
	}
	r.sampled, r.lastWall, r.lastMono, r.lastSpan = true, now.wall, now.mono, now.span
	return stepped
}

func (s *snapshot) restartSeries() {
	for _, nr := range s.readers {
		for _, src := range nr.sources {
			src.starts = nil
			src.configDue = true
		}
	}
	s.infoDue = true
}

type namespaceRead struct {
	objects    map[string]kernelObject
	resets     map[string][]string
	err        error
	reason     string
	notified   bool
	monitorErr error
	panicked   bool
}

func (r *Runner) read(ctx context.Context, nr *namespaceReader) namespaceRead {
	start := time.Now()
	defer func() { r.health.readDuration.Record(ctx, time.Since(start).Seconds()) }()
	var result namespaceRead
	if panics(func() { result = readNamespace(nr, start) }) {
		return namespaceRead{panicked: true}
	}
	return result
}

func readNamespace(nr *namespaceReader, start time.Time) namespaceRead {
	before, beforeErr := nr.reader.Changed()
	objects, err := nr.reader.Read(start.Add(readTimeout))
	after, afterErr := nr.reader.Changed()
	result := namespaceRead{notified: before || after, monitorErr: errors.Join(beforeErr, afterErr), err: err}
	if err != nil {
		return result
	}
	result.objects = map[string]kernelObject{}
	for _, o := range objects {
		result.objects[o.key] = o
	}
	for _, src := range nr.sources {
		current, ok := result.objects[src.key]
		previous := nr.objects[src.key]
		if !ok || !sameObject(previous, current) {
			result.reason = "object_changed"
			continue
		}
		if names := decreased(previous, current); len(names) > 0 {
			if result.resets == nil {
				result.resets = map[string][]string{}
			}
			result.resets[src.key] = names
		}
	}
	return result
}

func (r *Runner) noteChanges(ctx context.Context, read namespaceRead) {
	if !read.notified && read.monitorErr == nil {
		return
	}
	result := "change"
	if read.monitorErr != nil {
		result = "monitor_error"
		r.warnings.warn(r.log, "Observation change monitor lost notifications; reconciling", read.monitorErr)
	}
	r.health.notifications.Add(ctx, 1, metric.WithAttributes(attribute.String("brakebear.notification.result", result)))
	r.unverified = true
	r.requestReconcile()
}

func readError(err error) string {
	switch {
	case errors.Is(err, nl.ErrDumpInterrupted):
		return "partial_dump"
	case errors.Is(err, unix.EAGAIN):
		return "timeout"
	default:
		return "read_error"
	}
}

func (r *Runner) collect(ctx context.Context, s *snapshot, b *batch) bool {
	panicked := false
	reads := make([]namespaceRead, len(s.readers))
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	for i, nr := range s.readers {
		if nr.invalid {
			continue
		}
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			reads[i] = r.read(ctx, nr)
		})
	}
	wg.Wait()
	for i, nr := range s.readers {
		read := reads[i]
		if !nr.invalid && !read.panicked {
			r.noteChanges(ctx, read)
		}
		switch {
		case nr.invalid:
		case read.panicked:
			panicked = true
		case read.reason != "":
			r.invalidateReader(ctx, nr, read.reason)
		case read.err != nil:
			r.health.readFailures.Add(ctx, 1, metric.WithAttributes(attribute.String("error.type", readError(read.err))))
			nr.readFailures++
			if nr.readFailures >= 3 {
				r.invalidateReader(ctx, nr, "read_failures")
			}
		default:
			nr.readFailures = 0
			for _, src := range nr.sources {
				r.restartCounters(ctx, src, read.resets[src.key])
				b.source(src, read.objects[src.key])
				nr.objects[src.key] = read.objects[src.key]
			}
		}
	}
	return panicked
}

func (r *Runner) restartCounters(ctx context.Context, src *source, names []string) {
	for _, name := range names {
		delete(src.starts, name)
		r.health.counterResets.Add(ctx, 1, metric.WithAttributes(attribute.String("brakebear.counter", name)))
	}
	if len(names) > 0 {
		r.unverified = true
		r.requestReconcile()
	}
}

func (r *Runner) identity(s *snapshot, b *batch, start, span time.Duration) {
	empty := *attribute.EmptySet()
	b.gaugeInt("brakebear.observer.sources", "{source}", int64(s.sources), empty)
	b.gaugeInt("brakebear.observer.excluded_sources", "{source}", int64(s.excluded), empty)
	b.gaugeInt("brakebear.observer.topology.generation", "1", r.generation, empty)
	unverified := int64(0)
	if r.unverified {
		unverified = 1
	}
	b.gaugeInt("brakebear.observer.topology.unverified", "1", unverified, empty)
	b.gaugeFloat("brakebear.observer.monotonic_time", "s", start.Seconds(), empty)
	b.gaugeFloat("brakebear.observer.collection.read_span", "s", span.Seconds(), empty)
	if !s.infoDue {
		return
	}
	s.infoDue = false
	generation := attribute.Int64("brakebear.topology.generation", r.generation)
	for _, p := range s.info {
		b.gaugeInt(p.name, "1", 1, attribute.NewSet(append(p.attrs.ToSlice(), generation)...))
	}
	for _, c := range r.cfg.ProviderCaps {
		if bps, ok := pointValue(c.BPS); ok {
			b.gaugeInt("brakebear.provider.cap", "bit/s", bps, providerCapAttributes(c))
		}
	}
}

func providerCapAttributes(c ProviderCap) attribute.Set {
	attrs := []attribute.KeyValue{
		keyDirection.String(c.Direction),
		attribute.String("brakebear.provider.cap.meaning", c.Meaning),
		attribute.String("brakebear.provider.cap.scope", c.Scope),
		attribute.String("brakebear.provider.cap.source", c.SourceRef),
	}
	for key, ns := range map[string]int64{
		"brakebear.provider.cap.verified_unix_ns": c.VerifiedUnixNS, "brakebear.provider.cap.valid_from_unix_ns": c.ValidFromUnixNS,
		"brakebear.provider.cap.valid_until_unix_ns": c.ValidUntilUnixNS,
	} {
		if ns != 0 {
			attrs = append(attrs, attribute.Int64(key, ns))
		}
	}
	return attribute.NewSet(attrs...)
}

// LogStart surfaces integration errors without terminating or changing the shaper.
func LogStart(ctx context.Context, cfg Config, log logrus.FieldLogger) (*Runner, error) {
	runner, err := Start(ctx, cfg, log)
	if err != nil {
		return nil, fmt.Errorf("start network observations: %w", err)
	}
	return runner, nil
}
