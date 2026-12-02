//nolint:paralleltest // Tests include process environment and namespace lifecycle transitions.
package observation

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	collectorpb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	"google.golang.org/protobuf/proto"
)

func fixtureEvents(t *testing.T) []Event {
	t.Helper()
	b, err := os.ReadFile("testdata/examples.json")
	if err != nil {
		t.Fatal(err)
	}
	var events []Event
	if err = json.Unmarshal(b, &events); err != nil {
		t.Fatal(err)
	}
	return events
}

func TestSchemaExamplesAndOTLPRoundTrip(t *testing.T) {
	validator, err := newValidator()
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{"testdata/examples.json", "testdata/queue.examples.json"} {
		b, err := os.ReadFile(file) //nolint:gosec // Fixed test fixture paths.
		if err != nil {
			t.Fatal(err)
		}
		var events []Event
		if err = json.Unmarshal(b, &events); err != nil {
			t.Fatal(err)
		}
		for _, event := range events {
			raw, err := validateRecord(validator, event)
			if err != nil {
				t.Fatal(err)
			}
			wire, err := encodeEvent(event, raw, "fixture-host-1")
			if err != nil {
				t.Fatal(err)
			}
			var req collectorpb.ExportLogsServiceRequest
			if err = proto.Unmarshal(wire, &req); err != nil {
				t.Fatal(err)
			}
			log := req.GetResourceLogs()[0].GetScopeLogs()[0].GetLogRecords()[0]
			if log.GetEventName() != event.EventName || log.GetTimeUnixNano() == 0 {
				t.Fatal("identity lost")
			}
			if len(log.GetAttributes()) < 5 {
				t.Fatal("missing fields")
			}
		}
	}
}

type testTransport struct {
	mu       sync.Mutex
	count    int
	rejected int64
	fail     error
	wires    [][]byte
}

func (t *testTransport) Send(_ context.Context, b []byte) (int64, bool, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.count++
	t.wires = append(t.wires, append([]byte{}, b...))
	return t.rejected, false, t.fail
}
func (t *testTransport) Close() error { return nil }
func TestPartialSuccessNoRetryAndNoFabricatedContextLoss(t *testing.T) {
	transport := &testTransport{rejected: 1}
	health := NewHealth()
	e, err := NewExporter("fixture-host-1", transport, health)
	if err != nil {
		t.Fatal(err)
	}
	if e.send(context.Background(), []byte{}, SamplesEvent, true) {
		t.Fatal("partial ACK accepted")
	}
	if transport.count != 1 || testutil.ToFloat64(health.Dropped.WithLabelValues(SamplesEvent, "export_rejected")) != 1 {
		t.Fatal("wrong rejection accounting")
	}
	e.send(context.Background(), []byte{}, ContextEvent, false)
	if testutil.ToFloat64(health.Dropped.WithLabelValues(ContextEvent, "export_rejected")) != 0 {
		t.Fatal("retained context marked terminal")
	}
}

func TestHTTPPartialAndInvalidACK(t *testing.T) {
	for _, rejected := range []int64{0, 1, 2, -1} {
		t.Run(strconv.FormatInt(rejected, 10), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				b, _ := proto.Marshal(
					&collectorpb.ExportLogsServiceResponse{
						PartialSuccess: &collectorpb.ExportLogsPartialSuccess{RejectedLogRecords: rejected},
					},
				)
				_, _ = w.Write(b)
			}))
			defer server.Close()
			t.Setenv("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", server.URL)
			t.Setenv("OTEL_EXPORTER_OTLP_LOGS_PROTOCOL", "http/protobuf")
			transport, err := NewTransport()
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = transport.Close() }()
			value, retry, err := transport.Send(context.Background(), nil)
			if rejected < 0 || rejected > 1 {
				if err == nil {
					t.Fatal("invalid ACK accepted")
				}
			} else if err != nil || value != rejected || retry {
				t.Fatal("wrong ACK")
			}
		})
	}
}

func TestQueueBoundAndContextOwnership(t *testing.T) {
	health := NewHealth()
	e, err := NewExporter("fixture-host-1", &testTransport{}, health)
	if err != nil {
		t.Fatal(err)
	}
	events := fixtureEvents(t)
	sample := events[1]
	for i := range 128 {
		sample.EventSeq = int64(i + 1)
		if !e.Enqueue(sample, events[0]) {
			t.Fatalf("rejected at%d", i)
		}
	}
	if e.Enqueue(sample, events[0]) {
		t.Fatal("queue unbounded")
	}
	if len(e.queue) != 128 || e.bytes > 16<<20 {
		t.Fatal("bad bounds")
	}
	if testutil.ToFloat64(health.Dropped.WithLabelValues(SamplesEvent, "queue_full")) != 1 {
		t.Fatal("drop invisible")
	}
}

func TestContextLimit(t *testing.T) {
	e, _ := NewExporter("fixture-host-1", &testTransport{}, NewHealth())
	events := fixtureEvents(t)
	for i := range 9 {
		c, s := events[0], events[1]
		c.ContextID = string(rune('a' + i))
		s.ContextID = c.ContextID
		ok := e.Enqueue(s, c)
		if ok != (i < 8) {
			t.Fatal("context retention bound")
		}
	}
}

func TestClockStepDetection(t *testing.T) {
	a := Point{UnixNS: "1000000000", MonoNS: "0", PairSpanNS: "1"}
	b := Point{UnixNS: "1900000000", MonoNS: "1000000000", PairSpanNS: "1"}
	if continuity(a, b) != "discontinuity" {
		t.Fatal("step not flagged")
	}
}

func TestExportFailureTerminatesOnce(t *testing.T) {
	h := NewHealth()
	transport := &testTransport{fail: errors.New("failure")}
	e, _ := NewExporter("h", transport, h)
	e.send(context.Background(), nil, SamplesEvent, true)
	if testutil.ToFloat64(h.Dropped.WithLabelValues(SamplesEvent, "export_failed")) != 1 {
		t.Fatal("loss not counted")
	}
}

func TestUnavailableDescriptorRemainsMissing(t *testing.T) {
	o := kernelObject{kind: wireQdisc, values: map[string]kernelValue{}}
	for _, m := range sourceMetrics(o) {
		if m.WidthBits != nil || m.Availability != wireNotExposed {
			t.Fatal("invented available zero")
		}
	}
}

func TestStopBound(t *testing.T) {
	e, _ := NewExporter("h", &testTransport{}, NewHealth())
	e.Start()
	before := time.Now()
	e.Stop()
	if time.Since(before) > time.Second {
		t.Fatal("empty shutdown blocked")
	}
}

func TestRetainedContextTerminalAccounting(t *testing.T) {
	for _, accepted := range []bool{false, true} {
		t.Run(strconv.FormatBool(accepted), func(t *testing.T) {
			h := NewHealth()
			e, err := NewExporter("fixture-host-1", &testTransport{}, h)
			if err != nil {
				t.Fatal(err)
			}
			first := fixtureEvents(t)[0]
			if !e.Enqueue(first, first) {
				t.Fatal("enqueue first context")
			}
			q := e.queue[0]
			e.queue = nil
			if accepted {
				e.acceptContext(first.ContextID)
			}
			e.finish(q)
			if testutil.ToFloat64(h.Dropped.WithLabelValues(ContextEvent, "export_failed")) != 0 {
				t.Fatal("active context lost prematurely")
			}
			second := first
			second.ContextID = uuidString()
			second.EventSeq++
			if !e.Enqueue(second, second) {
				t.Fatal("enqueue new context")
			}
			want := float64(1)
			if accepted {
				want = 0
			}
			if got := testutil.ToFloat64(h.Dropped.WithLabelValues(ContextEvent, "export_failed")); got != want {
				t.Fatalf("retired logical loss got %v want %v", got, want)
			}
			e.retireContexts(true)
			e.retireContexts(true)
			if got := testutil.ToFloat64(h.Dropped.WithLabelValues(ContextEvent, wireShutdown)); got != 1 {
				t.Fatalf("shutdown logical loss %v", got)
			}
		})
	}
}
