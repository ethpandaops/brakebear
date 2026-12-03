//go:build linux

package observation

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime/debug"
	"strconv"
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
	scopeName         = "github.com/ethpandaops/brakebear/internal/observation"
	reconcileInterval = 30 * time.Second
	readTimeout       = 100 * time.Millisecond
)

type health struct {
	readFailures, invalidations, notifications, skipped, reconciliations, failures, clockSteps, exportFailures metric.Int64Counter
	readDuration                                                                                               metric.Float64Histogram
}

type Runner struct {
	cfg              Config
	log              logrus.FieldLogger
	docker           *client.Client
	provider         *sdkmetric.MeterProvider
	discoverSnapshot func(context.Context) (*snapshot, error)
	interval         time.Duration
	health           health
	warnings         warningLimiter
	invalidate       chan struct{}
	cancel           context.CancelFunc
	done             chan struct{}

	mu      sync.Mutex
	current *snapshot
	failed  bool
	last    time.Time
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
	r.provider = sdkmetric.NewMeterProvider(
		sdkmetric.WithResource(res),
		sdkmetric.WithReader(sdkmetric.NewPeriodicReader(exporter, sdkmetric.WithProducer(r))),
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
	go r.guarded(runCtx, "discovery", func() { r.discoverLoop(runCtx) })
	return r, nil
}

func newRunner(cfg Config, log logrus.FieldLogger) *Runner {
	return &Runner{
		cfg: cfg, log: log, interval: exportInterval(), invalidate: make(chan struct{}, 1), done: make(chan struct{}),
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
		skipped:         counter("brakebear.observer.collections.skipped", "{collection}"),
		reconciliations: counter("brakebear.observer.reconciliations", "{reconciliation}"),
		failures:        counter("brakebear.observer.failures", "{failure}"),
		clockSteps:      counter("brakebear.observer.clock_steps", "{step}"),
		exportFailures:  counter("brakebear.observer.export.failures", "{export}"),
	}
	h.readDuration, _ = m.Float64Histogram("brakebear.observer.read.duration", metric.WithUnit("s"),
		metric.WithExplicitBucketBoundaries(0.0005, 0.001, 0.002, 0.005, 0.01, 0.025, 0.05, 0.1))
	for _, c := range []metric.Int64Counter{h.skipped, h.clockSteps, h.exportFailures} {
		c.Add(ctx, 0)
	}
	return h
}

func buildVersion() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return ""
	}
	for _, s := range info.Settings {
		if s.Key == "vcs.revision" {
			return s.Value
		}
	}
	if info.Main.Version != "(devel)" {
		return info.Main.Version
	}
	return ""
}

func newResource(ctx context.Context) (*resource.Resource, error) {
	attrs := []attribute.KeyValue{
		attribute.String("service.name", "brakebear"),
		attribute.String("service.instance.id", uuid.NewString()),
	}
	if v := buildVersion(); v != "" {
		attrs = append(attrs, attribute.String("service.version", v))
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
		exporter, err = otlpmetrichttp.New(ctx, otlpmetrichttp.WithTemporalitySelector(sdkmetric.DefaultTemporalitySelector))
	case "grpc":
		exporter, err = otlpmetricgrpc.New(ctx, otlpmetricgrpc.WithTemporalitySelector(sdkmetric.DefaultTemporalitySelector))
	default:
		return nil, fmt.Errorf("unsupported OTLP metrics protocol %q", protocol)
	}
	if err != nil {
		return nil, fmt.Errorf("newExporter: %w", err)
	}
	return exporter, nil
}

func exportInterval() time.Duration {
	if ms, err := strconv.Atoi(os.Getenv("OTEL_METRIC_EXPORT_INTERVAL")); err == nil && ms > 0 {
		return time.Duration(ms) * time.Millisecond
	}
	return time.Minute
}

// Produce implements sdkmetric.Producer. Every collection reads the kernel
// once, and all of its points share that collection's timestamp.
func (r *Runner) Produce(ctx context.Context) ([]metricdata.ScopeMetrics, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var result []metricdata.ScopeMetrics
	if panics(func() { result = r.produce(ctx) }) {
		r.log.WithField("component", "collector").Error("Observation panicked; observer stopped, shaping unaffected")
		r.fail(ctx, "collector")
		return nil, nil
	}
	return result, nil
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
	<-r.done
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

func (r *Runner) produce(ctx context.Context) []metricdata.ScopeMetrics {
	now := time.Now()
	r.trackSchedule(ctx, now)
	if r.failed || r.current == nil {
		return nil
	}
	b := &batch{time: now, metrics: map[string]*metricdata.Metrics{}}
	if r.collect(ctx, r.current, b) {
		r.fail(ctx, "namespace reader")
		return nil
	}
	r.identity(r.current, b)
	return []metricdata.ScopeMetrics{{Scope: scope(), Metrics: b.list()}}
}

func (r *Runner) discoverLoop(ctx context.Context) {
	defer close(r.done)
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
		r.health.reconciliations.Add(ctx, 1, resultAttr("error"))
		if r.current != nil {
			for _, nr := range r.current.readers {
				r.invalidateReader(ctx, nr, "discovery_error")
			}
		}
		r.warnings.warn(r.log, "Observation discovery unavailable", err)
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
	if r.current != nil {
		continuous := continuousReaders(r.current, fresh)
		if unchanged(r.current, fresh, continuous) {
			fresh.Close()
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
	return nil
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

func (r *Runner) trackSchedule(ctx context.Context, now time.Time) {
	if !r.last.IsZero() {
		elapsed := now.Sub(r.last)
		if missed := int64((elapsed+r.interval/2)/r.interval) - 1; missed > 0 {
			r.health.skipped.Add(ctx, missed)
		}
		if step := now.UnixNano() - r.last.UnixNano() - elapsed.Nanoseconds(); step > int64(time.Millisecond) || step < -int64(time.Millisecond) {
			r.health.clockSteps.Add(ctx, 1)
		}
	}
	r.last = now
}

type namespaceRead struct {
	objects    map[string]kernelObject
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
		switch {
		case !ok || !sameObject(previous, current):
			result.reason = "object_changed"
		case decreased(previous, current):
			result.reason = "counter_decrease"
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
				b.source(src, read.objects[src.key])
				nr.objects[src.key] = read.objects[src.key]
			}
		}
	}
	return panicked
}

func (r *Runner) identity(s *snapshot, b *batch) {
	b.gaugeInt("brakebear.observer.sources", "{source}", int64(s.sources), *attribute.EmptySet())
	b.gaugeInt("brakebear.observer.excluded_sources", "{source}", int64(s.excluded), *attribute.EmptySet())
	if !s.infoDue {
		return
	}
	s.infoDue = false
	for _, p := range s.info {
		b.gaugeInt(p.name, "1", 1, p.attrs)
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
