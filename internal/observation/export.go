package observation

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/sirupsen/logrus"
	collectorpb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	logspb "go.opentelemetry.io/proto/otlp/logs/v1"
	resourcepb "go.opentelemetry.io/proto/otlp/resource/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	grpcgzip "google.golang.org/grpc/encoding/gzip"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

type Health struct {
	Failed                                                                *prometheus.CounterVec
	Running, Excluded                                                     prometheus.Gauge
	Registry                                                              *prometheus.Registry
	Generated, Dropped, Rejected, Poll, Missed, Reconcile, Breaks         *prometheus.CounterVec
	ExportErrors                                                          prometheus.Counter
	QueueRecords, QueueBytes, Active, Unavailable, LastReconcile, Enabled prometheus.Gauge
}

//nolint:funlen // Register the bounded health vocabulary together.
func NewHealth() *Health {
	h := &Health{Registry: prometheus.NewRegistry()}
	counter := func(name, help string, labels ...string) *prometheus.CounterVec {
		c := prometheus.NewCounterVec(prometheus.CounterOpts{Name: "brakebear_observation_" + name, Help: help}, labels)
		h.Registry.MustRegister(c)
		return c
	}
	gauge := func(name, help string) prometheus.Gauge {
		g := prometheus.NewGauge(prometheus.GaugeOpts{Name: "brakebear_observation_" + name, Help: help})
		h.Registry.MustRegister(g)
		return g
	}
	h.Failed = counter("fatal_failures_total", "Observer components stopped by panic.", "component")
	h.Running = gauge("running", "Observer sampler is running, zero after fatal failure or stop.")
	h.Excluded = gauge("excluded_sources", "Sources/interfaces excluded by configured bounds; coverage is incomplete.")
	h.Generated = counter("generated_total", "New logical records constructed.", "event")
	h.Dropped = counter("dropped_total", "Unique terminal logical losses, not retries.", "event", "reason")
	h.Rejected = counter("rejected_submissions_total", "Receiver rejections including context reannouncements.", "event")
	h.Poll = counter("poll_total", "Attempted per-source reads.", wireKind, "result")
	h.Missed = counter("missed_polls_total", "Eligible source ticks with no read.", "reason")
	h.Reconcile = counter("reconciliations_total", "Discovery reconciliations.", "result")
	h.Breaks = counter("continuity_breaks_total", "Counter continuity breaks.", "reason")
	h.ExportErrors = prometheus.NewCounter(
		prometheus.CounterOpts{Name: "brakebear_observation_export_errors_total", Help: "Failed observed export calls."},
	)
	h.Registry.MustRegister(h.ExportErrors)
	h.QueueRecords = gauge("queue_records", "Pending export records.")
	h.QueueBytes = gauge("queue_bytes", "Pending serialized request bytes.")
	h.Active = gauge("active_sources", "Selected active sources.")
	h.Unavailable = gauge("unavailable_sources", "Unavailable selected sources.")
	h.LastReconcile = gauge("last_successful_reconciliation_timestamp_seconds", "Last successful discovery.")
	h.Enabled = gauge("enabled", "Observation configured enabled.")
	for _, event := range []string{ContextEvent, SamplesEvent, wireUnknown} {
		h.Generated.WithLabelValues(event)
		h.Rejected.WithLabelValues(event)
		for _, reason := range []string{
			"queue_full", "record_invalid", "record_too_large", "retry_exhausted",
			"export_rejected", "export_failed", wireShutdown, wireOther,
		} {
			h.Dropped.WithLabelValues(event, reason)
		}
	}
	for _, kind := range []string{wireLink, wireClass, wireQdisc} {
		for _, result := range []string{"ok", "partial_dump", wireReadError, "timeout", wireSourceUnavailable} {
			h.Poll.WithLabelValues(kind, result)
		}
	}
	for _, reason := range []string{wireSamplerLate, wireSourceUnavailable, "context_unavailable", wireShutdown, wireOther} {
		h.Missed.WithLabelValues(reason)
	}
	for _, result := range []string{"ok", wirePartial, "error"} {
		h.Reconcile.WithLabelValues(result)
	}
	for _, reason := range []string{"replaced", "decreased", "monitor_gap", "config_changed", wireOther} {
		h.Breaks.WithLabelValues(reason)
	}
	h.Registry.MustRegister(collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	return h
}

func anyValue(value any) (*commonpb.AnyValue, error) {
	v := &commonpb.AnyValue{}
	switch x := value.(type) {
	case string:
		v.Value = &commonpb.AnyValue_StringValue{StringValue: x}
	case bool:
		v.Value = &commonpb.AnyValue_BoolValue{BoolValue: x}
	case nil: // Explicit null width uses OTLP empty AnyValue; other missingness is a KV object.
	case json.Number:
		n, err := x.Int64()
		if err != nil {
			return nil, fmt.Errorf("anyValue: %w", err)
		}
		v.Value = &commonpb.AnyValue_IntValue{IntValue: n}
	case []any:
		items := make([]*commonpb.AnyValue, 0, len(x))
		for _, item := range x {
			a, err := anyValue(item)
			if err != nil {
				return nil, fmt.Errorf("anyValue: %w", err)
			}
			items = append(items, a)
		}
		v.Value = &commonpb.AnyValue_ArrayValue{ArrayValue: &commonpb.ArrayValue{Values: items}}
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		items := make([]*commonpb.KeyValue, 0, len(x))
		for _, k := range keys {
			a, err := anyValue(x[k])
			if err != nil {
				return nil, fmt.Errorf("anyValue: %w", err)
			}
			items = append(items, &commonpb.KeyValue{Key: k, Value: a})
		}
		v.Value = &commonpb.AnyValue_KvlistValue{KvlistValue: &commonpb.KeyValueList{Values: items}}
	default:
		return nil, fmt.Errorf("unsupported OTLP value %T", value)
	}
	return v, nil
}

func kv(key, value string) *commonpb.KeyValue {
	return &commonpb.KeyValue{Key: key, Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: value}}}
}

func encodeEvent(e Event, raw []byte, host string) ([]byte, error) {
	var normalized map[string]any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(&normalized); err != nil {
		return nil, fmt.Errorf("encodeEvent: %w", err)
	}
	data, ok := normalized["data"].(map[string]any)
	if !ok {
		return nil, errors.New("missing data")
	}
	attrs := []*commonpb.KeyValue{
		kv("eth.telemetry.schema_version", e.SchemaVersion),
		kv("eth.telemetry.context_id", e.ContextID),
		kv("eth.telemetry.mode", e.Mode),
		{Key: "eth.telemetry.event_seq", Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_IntValue{IntValue: e.EventSeq}}},
	}
	keys := make([]string, 0, len(data))
	for key := range data {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		value, err := anyValue(data[key])
		if err != nil {
			return nil, fmt.Errorf("encodeEvent: %w", err)
		}
		attrs = append(attrs, &commonpb.KeyValue{Key: "eth.infra.network." + key, Value: value})
	}
	timestamp, err := strconv.ParseUint(e.TimestampUnixNS, 10, 64)
	if err != nil {
		return nil, fmt.Errorf("encodeEvent: %w", err)
	}
	req := &collectorpb.ExportLogsServiceRequest{
		ResourceLogs: []*logspb.ResourceLogs{
			{
				Resource: &resourcepb.Resource{
					Attributes: []*commonpb.KeyValue{
						kv("eth.node.id", e.NodeID),
						kv("host.id", host),
						kv("service.name", e.ServiceName),
						kv("service.instance.id", e.ProcessID),
					},
				},
				ScopeLogs: []*logspb.ScopeLogs{
					{
						Scope:      &commonpb.InstrumentationScope{Name: wireBrakebearObserver, Version: ContractVersion},
						LogRecords: []*logspb.LogRecord{{EventName: e.EventName, TimeUnixNano: timestamp, Attributes: attrs}},
					},
				},
			},
		},
	}
	wire, err := proto.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("marshal OTLP request: %w", err)
	}
	return wire, nil
}

type Transport interface {
	Send(ctx context.Context, payload []byte) (int64, bool, error)
	Close() error
}
type otlpTransport struct {
	client                *http.Client
	endpoint, compression string
	headers               map[string]string
	grpc                  *grpc.ClientConn
	logs                  collectorpb.LogsServiceClient
}

func envValue(specific, general, fallback string) string {
	if value, ok := os.LookupEnv(specific); ok {
		return value
	}
	if value, ok := os.LookupEnv(general); ok {
		return value
	}
	return fallback
}

//nolint:gocognit,gocyclo,cyclop,funlen // Keep the bounded wire/lifecycle transition and its failure paths together.
func NewTransport() (Transport, error) {
	protocol := envValue("OTEL_EXPORTER_OTLP_LOGS_PROTOCOL", "OTEL_EXPORTER_OTLP_PROTOCOL", "http/protobuf")
	endpoint := envValue("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", "OTEL_EXPORTER_OTLP_ENDPOINT", "")
	if endpoint == "" {
		return nil, errors.New("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT required")
	}
	if _, explicit := os.LookupEnv("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT"); !explicit && protocol == "http/protobuf" {
		endpoint = strings.TrimRight(endpoint, "/") + "/v1/logs"
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, errors.New("OTLP endpoint requires http:// or https://")
	}
	if u.User != nil {
		return nil, errors.New("put OTLP authentication in headers, not endpoint URL")
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if file := envValue("OTEL_EXPORTER_OTLP_LOGS_CERTIFICATE", "OTEL_EXPORTER_OTLP_CERTIFICATE", ""); file != "" {
		pem, e := os.ReadFile(file) //nolint:gosec // Operator-provided CA path; this is configuration, not peer input.
		if e != nil {
			return nil, fmt.Errorf("NewTransport: %w", e)
		}
		pool, e := x509.SystemCertPool()
		if e != nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("invalid OTLP CA certificate")
		}
		tlsCfg.RootCAs = pool
	}
	certFile := envValue("OTEL_EXPORTER_OTLP_LOGS_CLIENT_CERTIFICATE", "OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE", "")
	keyFile := envValue("OTEL_EXPORTER_OTLP_LOGS_CLIENT_KEY", "OTEL_EXPORTER_OTLP_CLIENT_KEY", "")
	if certFile != "" || keyFile != "" {
		cert, e := tls.LoadX509KeyPair(certFile, keyFile)
		if e != nil {
			return nil, fmt.Errorf("NewTransport: %w", e)
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	}
	t := &otlpTransport{
		endpoint:    endpoint,
		headers:     map[string]string{},
		compression: envValue("OTEL_EXPORTER_OTLP_LOGS_COMPRESSION", "OTEL_EXPORTER_OTLP_COMPRESSION", wireNone),
	}
	if t.compression != wireNone && t.compression != "" && t.compression != wireGzip {
		return nil, errors.New("unsupported OTLP compression")
	}
	for entry := range strings.SplitSeq(envValue("OTEL_EXPORTER_OTLP_LOGS_HEADERS", "OTEL_EXPORTER_OTLP_HEADERS", ""), ",") {
		if entry == "" {
			continue
		}
		parts := strings.SplitN(entry, "=", 2)
		if len(parts) != 2 {
			return nil, errors.New("invalid OTLP header")
		}
		value, e := url.PathUnescape(strings.TrimSpace(parts[1]))
		if e != nil {
			return nil, fmt.Errorf("NewTransport: %w", e)
		}
		t.headers[strings.TrimSpace(parts[0])] = value
	}
	if protocol == "http/protobuf" {
		t.client = &http.Client{
			Transport:     &http.Transport{TLSClientConfig: tlsCfg},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
		return t, nil
	}
	if protocol != "grpc" {
		return nil, errors.New("only http/protobuf and grpc OTLP supported")
	}
	cred := credentials.NewTLS(tlsCfg)
	if u.Scheme == "http" {
		cred = insecure.NewCredentials()
	}
	options := []grpc.DialOption{
		grpc.WithTransportCredentials(cred),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(1<<20), grpc.MaxCallSendMsgSize(1<<20)),
	}
	if t.compression == wireGzip {
		options = append(options, grpc.WithDefaultCallOptions(grpc.UseCompressor(grpcgzip.Name)))
	}
	t.grpc, err = grpc.NewClient(u.Host, options...)
	if err != nil {
		return nil, fmt.Errorf("NewTransport: %w", err)
	}
	t.logs = collectorpb.NewLogsServiceClient(t.grpc)
	return t, nil
}

func (t *otlpTransport) Close() error {
	if t.grpc != nil {
		if err := t.grpc.Close(); err != nil {
			return fmt.Errorf("close OTLP connection: %w", err)
		}
		return nil
	}
	if t.client != nil {
		t.client.CloseIdleConnections()
	}
	return nil
}

//nolint:gocyclo,cyclop // Keep the bounded wire/lifecycle transition and its failure paths together.
func (t *otlpTransport) Send(ctx context.Context, b []byte) (int64, bool, error) {
	response := &collectorpb.ExportLogsServiceResponse{}
	if t.logs != nil {
		var request collectorpb.ExportLogsServiceRequest
		if err := proto.Unmarshal(b, &request); err != nil {
			return 0, false, fmt.Errorf("Send: %w", err)
		}
		pairs := []string{}
		for key, value := range t.headers {
			pairs = append(pairs, key, value)
		}
		ctx = metadata.NewOutgoingContext(ctx, metadata.Pairs(pairs...))
		result, err := t.logs.Export(ctx, &request)
		if err != nil {
			code := status.Code(err)
			return 0, code == codes.Unavailable || code == codes.DeadlineExceeded || code == codes.ResourceExhausted ||
					code == codes.Aborted, fmt.Errorf(
					"Send: %w",
					err,
				)
		}
		response = result
	} else {
		body := b
		if t.compression == wireGzip {
			var compressed bytes.Buffer
			writer := gzip.NewWriter(&compressed)
			_, _ = writer.Write(b)
			_ = writer.Close()
			body = compressed.Bytes()
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.endpoint, bytes.NewReader(body))
		if err != nil {
			return 0, false, fmt.Errorf("Send: %w", err)
		}
		req.Header.Set("Content-Type", "application/x-protobuf")
		if t.compression == wireGzip {
			req.Header.Set("Content-Encoding", wireGzip)
		}
		for key, value := range t.headers {
			req.Header.Set(key, value)
		}
		result, err := t.client.Do(req)
		if err != nil {
			return 0, true, fmt.Errorf("Send: %w", err)
		}
		defer func() { _ = result.Body.Close() }()
		raw, err := io.ReadAll(io.LimitReader(result.Body, (1<<20)+1))
		if err != nil {
			return 0, true, fmt.Errorf("Send: %w", err)
		}
		if len(raw) > 1<<20 {
			return 0, false, errors.New("OTLP response too large")
		}
		if result.StatusCode != http.StatusOK {
			retry := result.StatusCode == http.StatusTooManyRequests || result.StatusCode == http.StatusBadGateway ||
				result.StatusCode == http.StatusServiceUnavailable || result.StatusCode == http.StatusGatewayTimeout
			return 0, retry, fmt.Errorf("OTLP status %d", result.StatusCode)
		}
		if err = proto.Unmarshal(raw, response); err != nil {
			return 0, false, fmt.Errorf("Send: %w", err)
		}
	}
	rejected := response.GetPartialSuccess().GetRejectedLogRecords()
	if rejected < 0 || rejected > 1 {
		return 0, false, errors.New("invalid rejected record count")
	}
	return rejected, false, nil
}

type queued struct {
	event       Event
	wire        []byte
	contextWire []byte
}
type contextDelivery struct {
	bytes     int
	refs      int
	accepted  bool
	generated bool
}

type Exporter struct {
	log           logrus.FieldLogger
	warnings      warningLimiter
	onFailure     func()
	failed        bool
	contexts      map[string]*contextDelivery
	activeContext string
	needsContext  bool
	inflight      *queued
	mu            sync.Mutex
	queue         []queued
	bytes         int
	wake          chan struct{}
	done          chan struct{}
	cancel        context.CancelFunc
	transport     Transport
	validator     *jsonschema.Schema
	health        *Health
	host          string
	timeout       time.Duration
}

func NewExporter(host string, t Transport, h *Health) (*Exporter, error) {
	schema, err := newValidator()
	if err != nil {
		return nil, fmt.Errorf("NewExporter: %w", err)
	}
	timeoutMS, err := strconv.Atoi(envValue("OTEL_EXPORTER_OTLP_LOGS_TIMEOUT", "OTEL_EXPORTER_OTLP_TIMEOUT", "1000"))
	if err != nil || timeoutMS < 1 || timeoutMS > 5000 {
		return nil, errors.New("OTLP timeout must be1..5000 milliseconds")
	}
	return &Exporter{
		contexts:  make(map[string]*contextDelivery),
		transport: t,
		validator: schema,
		health:    h,
		host:      host,
		log:       logrus.StandardLogger(),
		timeout:   time.Duration(timeoutMS) * time.Millisecond,
		wake:      make(chan struct{}, 1),
		done:      make(chan struct{}),
	}, nil
}

//nolint:funcorder // Helpers stay beside their state-machine phase.
func (e *Exporter) encode(event Event) ([]byte, error) {
	raw, err := validateRecord(e.validator, event)
	if err != nil {
		return nil, fmt.Errorf("encode: %w", err)
	}
	wire, err := encodeEvent(event, raw, e.host)
	if err == nil && len(wire) > 1<<20 {
		err = errors.New("OTLP request too large")
	}
	if err != nil {
		return nil, fmt.Errorf("encode: %w", err)
	}
	return wire, nil
}

//nolint:cyclop,funlen,gocyclo // Queue and retained-context bounds are admitted atomically.
func (e *Exporter) Enqueue(event Event, contextEvent Event) bool {
	e.health.Generated.WithLabelValues(event.EventName).Inc()
	wire, err := e.encode(event)
	if err != nil {
		e.health.Dropped.WithLabelValues(event.EventName, "record_invalid").Inc()
		e.warnings.warn(e.log, "Observation record validation failed", err)
		return false
	}
	var contextWire []byte
	if event.EventName == SamplesEvent {
		contextWire, err = e.encode(contextEvent)
		if err != nil {
			e.health.Dropped.WithLabelValues(event.EventName, "record_invalid").Inc()
			return false
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.failed {
		e.health.Dropped.WithLabelValues(event.EventName, "export_failed").Inc()
		return false
	}
	size := len(wire) + len(contextWire)
	// Owning the immutable context with each queued item guarantees no dangling
	// queued references. The byte bound includes those copies, not just samples.
	pending := len(e.queue)
	if e.inflight != nil {
		pending++
	}

	contextBytes := 0
	for _, state := range e.contexts {
		contextBytes += state.bytes
	}
	state, exists := e.contexts[event.ContextID]
	contextSize := len(contextWire)
	if event.EventName == ContextEvent {
		contextSize = len(wire)
	}
	if !exists && (len(e.contexts) >= 8 || contextBytes+contextSize > 4<<20) {
		e.health.Dropped.WithLabelValues(event.EventName, "queue_full").Inc()
		e.warnings.warn(e.log, "Observation export queue full; samples lost while sampling continues", nil)
		return false
	}
	if !exists {
		state = &contextDelivery{bytes: contextSize}
		e.contexts[event.ContextID] = state
	}
	if event.EventName == ContextEvent {
		state.generated = true
		e.activeContext = event.ContextID
		e.retireContexts(false)
	}
	if pending >= 128 || e.bytes+size > 16<<20 {
		// Retained contexts can still be delivered with subsequent samples; only
		// retirement makes them a terminal loss. Sample records are never retried.
		if event.EventName != ContextEvent {
			e.health.Dropped.WithLabelValues(event.EventName, "queue_full").Inc()
		}
		e.warnings.warn(e.log, "Observation export queue full; samples lost while sampling continues", nil)
		return false
	}
	state.refs++
	e.retireContexts(false)
	e.queue = append(e.queue, queued{event: event, wire: wire, contextWire: contextWire})
	e.bytes += size
	e.updateGauges()
	select {
	case e.wake <- struct{}{}:
	default:
	}
	return true
}

//nolint:funcorder // Helpers stay beside their state-machine phase.
func (e *Exporter) updateGauges() {
	pending := len(e.queue)
	if e.inflight != nil {
		pending++
	}
	e.health.QueueRecords.Set(float64(pending))
	e.health.QueueBytes.Set(float64(e.bytes))
}

// Start owns a separate bounded flush context so cancelled sampling does not
// discard the exporter queue before Stop gets its five-second flush budget.
func (e *Exporter) Start() {
	ctx, cancel := context.WithCancel(context.Background())
	e.cancel = cancel
	go e.run(ctx)
}

//nolint:funcorder,funlen // Keep bounded exporter lifecycle and failure paths together.
func (e *Exporter) run(ctx context.Context) {
	defer close(e.done)
	defer func() {
		if recover() != nil {
			e.mu.Lock()
			e.failed = true
			e.mu.Unlock()
			e.log.Error("Observation exporter panicked; observer stopped, shaping unaffected")
			if e.onFailure != nil {
				e.onFailure()
			}
		}
	}()
	lastContext := ""
	lastContextTime := time.Time{}
	for {
		e.mu.Lock()
		if len(e.queue) == 0 {
			e.mu.Unlock()
			select {
			case <-ctx.Done():
				return
			case <-e.wake:
				continue
			}
		}
		q := e.queue[0]
		e.queue = e.queue[1:]
		e.inflight = &q
		e.updateGauges()
		e.mu.Unlock()
		if q.event.EventName == SamplesEvent && (lastContext != q.event.ContextID || e.needsContext || time.Since(lastContextTime) >= 60*time.Second) {
			if !e.send(ctx, q.contextWire, ContextEvent, false) {
				e.health.Dropped.WithLabelValues(SamplesEvent, "export_failed").Inc()
				e.finish(q)
				continue
			}
			e.acceptContext(q.event.ContextID)
			e.needsContext = false
			lastContext = q.event.ContextID
			lastContextTime = time.Now()
		}
		accepted := e.send(ctx, q.wire, q.event.EventName, q.event.EventName == SamplesEvent)
		if q.event.EventName == ContextEvent && accepted {
			e.acceptContext(q.event.ContextID)
			e.needsContext = false
			lastContext = q.event.ContextID
			lastContextTime = time.Now()
		}
		e.finish(q)
		if ctx.Err() != nil {
			return
		}
	}
}

//nolint:funcorder // Helpers stay beside their state-machine phase.
func (e *Exporter) finish(q queued) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.inflight = nil
	e.bytes -= len(q.wire) + len(q.contextWire)
	e.contexts[q.event.ContextID].refs--
	e.retireContexts(false)
	e.updateGauges()
}

//nolint:funcorder // Helpers stay beside their state-machine phase.
func (e *Exporter) acceptContext(id string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if state := e.contexts[id]; state != nil {
		state.accepted = true
	}
}

// retireContexts is called with the queue mutex held. A retained context can be
// reannounced; only retirement makes a never-accepted logical record a loss.
//
//nolint:funcorder // Helpers stay beside their state-machine phase.
func (e *Exporter) retireContexts(shutdown bool) {
	for id, state := range e.contexts {
		if !shutdown && (state.refs != 0 || id == e.activeContext) {
			continue
		}
		if state.generated && !state.accepted {
			reason := "export_failed"
			if shutdown {
				reason = wireShutdown
			}
			e.health.Dropped.WithLabelValues(ContextEvent, reason).Inc()
		}
		delete(e.contexts, id)
	}
}

//nolint:funcorder // Helpers stay beside their state-machine phase.
func (e *Exporter) send(ctx context.Context, wire []byte, event string, terminal bool) bool {
	for attempt := range 3 {
		call, cancel := context.WithTimeout(ctx, e.timeout)
		rejected, retry, err := e.transport.Send(call, wire)
		cancel()
		if err == nil {
			if rejected > 0 {
				e.health.Rejected.WithLabelValues(event).Add(float64(rejected))
				if terminal {
					e.health.Dropped.WithLabelValues(event, "export_rejected").Add(float64(rejected))
				}
				return false
			}
			return true
		}
		e.health.ExportErrors.Inc()
		e.warnings.warn(e.log, "Observation export failed; check endpoint/authentication and loss counters", err)
		e.needsContext = true
		if !retry || attempt == 2 || ctx.Err() != nil {
			if terminal {
				e.health.Dropped.WithLabelValues(event, "export_failed").Inc()
			}
			return false
		}
		timer := time.NewTimer(time.Duration(attempt+1) * 100 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-timer.C:
		}
	}
	return false
}

func (e *Exporter) Stop() {
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
wait:
	for {
		e.mu.Lock()
		empty := (len(e.queue) == 0 && e.inflight == nil) || e.failed
		e.mu.Unlock()
		if empty {
			break
		}
		select {
		case <-deadline.C:
			break wait
		case <-tick.C:
		}
	}
	e.cancel()
	<-e.done
	e.mu.Lock()
	for _, q := range e.queue {
		if q.event.EventName == SamplesEvent {
			e.health.Dropped.WithLabelValues(SamplesEvent, wireShutdown).Inc()
		}
	}
	e.queue = nil
	if e.inflight != nil {
		if e.inflight.event.EventName == SamplesEvent {
			e.health.Dropped.WithLabelValues(SamplesEvent, wireShutdown).Inc()
		}
		e.inflight = nil
	}
	e.retireContexts(true)
	e.bytes = 0
	e.updateGauges()
	e.mu.Unlock()
	_ = e.transport.Close()
}
