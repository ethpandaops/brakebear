//go:build linux

//nolint:paralleltest // Runner scheduling and diagnostic buffers are controlled serially.
package observation

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/docker/docker/client"
	"github.com/sirupsen/logrus"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"golang.org/x/sys/unix"
)

const (
	testNamespace = "ns-a"
	testContainer = "beacon"
)

type fakeReader struct {
	objects   []kernelObject
	changed   bool
	err       error
	panicRead bool
	reads     int
}

func (f *fakeReader) Read(time.Time) ([]kernelObject, error) {
	f.reads++
	if f.panicRead {
		panic("injected")
	}
	return f.objects, f.err
}
func (f *fakeReader) Changed() (bool, error)                             { return f.changed, nil }
func (*fakeReader) Close()                                               {}
func (*fakeReader) dumpAt(int, int, uint32, time.Time) ([][]byte, error) { return nil, nil }

func sampleSnapshot(readers map[string]*fakeReader) *snapshot {
	s := &snapshot{infoDue: true}
	for id, reader := range readers {
		nr := &namespaceReader{id: id, reader: reader, objects: map[string]kernelObject{}}
		s.readers = append(s.readers, nr)
		s.addObjects(nr, reader.objects, nil, false, testContainer)
	}
	s.info = append(s.info, infoPoint{metricObserverInfo, attribute.NewSet(attribute.String("brakebear.discovery.namespaces", statusComplete))})
	s.fingerprint = s.identity()
	return s
}

func linkObject(count uint64) kernelObject {
	return kernelObject{
		key: "link/1", kind: kindLink, index: 1, name: "eth0", linkKind: "veth",
		values: map[string]uint64{valueRxBytes: count, valueTxBytes: 2 * count}, params: map[string]uint64{paramTxQueueLen: 1000},
	}
}

func classObject(sent uint64) kernelObject {
	return kernelObject{
		key: "class/1/10001/10000", kind: kindClass, index: 1, handle: 0x10001, parent: 0x10000, tcKind: kindHTB,
		values: map[string]uint64{valueBytes: sent, valueBacklog: 3000, valueQlen: 2}, params: map[string]uint64{paramRate: 10_000_000, paramBurst: 8000},
	}
}

type harness struct {
	runner *Runner
	reader *sdkmetric.ManualReader
}

func newHarness(t *testing.T, s *snapshot) *harness {
	t.Helper()
	r := newRunner(Config{}, logrus.New())
	r.interval = 100 * time.Millisecond
	reader := sdkmetric.NewManualReader(sdkmetric.WithProducer(r))
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { _ = provider.Shutdown(context.Background()) })
	r.health = newHealth(t.Context(), provider.Meter(scopeName))
	r.current = s
	return &harness{runner: r, reader: reader}
}

func (h *harness) collect(t *testing.T) map[string]metricdata.Metrics {
	t.Helper()
	var rm metricdata.ResourceMetrics
	if err := h.reader.Collect(t.Context(), &rm); err != nil {
		t.Fatal(err)
	}
	out := map[string]metricdata.Metrics{}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			out[m.Name] = m
		}
	}
	return out
}

func sumPoints(m metricdata.Metrics) []metricdata.DataPoint[int64] {
	s, _ := m.Data.(metricdata.Sum[int64])
	return s.DataPoints
}

func counterTotal(m metricdata.Metrics, key, value string) int64 {
	total := int64(0)
	for _, p := range sumPoints(m) {
		if v, ok := p.Attributes.Value(attribute.Key(key)); key == "" || ok && v.AsString() == value {
			total += p.Value
		}
	}
	return total
}

func pointFor(t *testing.T, m metricdata.Metrics, netns, direction string) metricdata.DataPoint[int64] {
	t.Helper()
	for _, p := range sumPoints(m) {
		ns, _ := p.Attributes.Value(keyNetns)
		dir, _ := p.Attributes.Value(keyDirection)
		if ns.AsString() == netns && dir.AsString() == direction {
			return p
		}
	}
	t.Fatalf("no %s %s %s point", m.Name, netns, direction)
	return metricdata.DataPoint[int64]{}
}

//nolint:gocyclo,cyclop // One scenario across two collections.
func TestCollectionReadsOnceWithSharedTimestamp(t *testing.T) {
	f := &fakeReader{objects: []kernelObject{linkObject(10), classObject(100)}}
	h := newHarness(t, sampleSnapshot(map[string]*fakeReader{testNamespace: f}))
	first := h.collect(t)
	if f.reads != 1 {
		t.Fatalf("reads=%d", f.reads)
	}
	rx := pointFor(t, first["brakebear.link.io"], testNamespace, directionReceive)
	tx := pointFor(t, first["brakebear.link.io"], testNamespace, directionTransmit)
	sent := sumPoints(first["brakebear.class.sent"])[0]
	if rx.Value != 10 || tx.Value != 20 || sent.Value != 100 || !rx.Time.Equal(sent.Time) || !rx.Time.Equal(tx.Time) || !rx.StartTime.Equal(rx.Time) {
		t.Fatalf("first collection: rx=%+v tx=%+v sent=%+v", rx, tx, sent)
	}
	if v, _ := rx.Attributes.Value("container.name"); v.AsString() != testContainer {
		t.Fatal("owner container missing")
	}
	if _, ok := first[metricClassRate]; !ok {
		t.Fatal("config gauge missing on first collection")
	}
	if _, ok := first[metricObserverInfo]; !ok {
		t.Fatal("info gauge missing on first collection")
	}
	f.objects = []kernelObject{linkObject(15), classObject(160)}
	second := h.collect(t)
	rx2 := pointFor(t, second["brakebear.link.io"], testNamespace, directionReceive)
	if rx2.Value != 15 || !rx2.StartTime.Equal(rx.StartTime) || !rx2.Time.After(rx.Time) {
		t.Fatalf("cumulative continuity lost: %+v", rx2)
	}
	if g, _ := second["brakebear.class.backlog"].Data.(metricdata.Gauge[int64]); len(g.DataPoints) != 1 || g.DataPoints[0].Value != 3000 {
		t.Fatal("backlog gauge must be sampled every collection")
	}
	for _, sparse := range []string{metricClassRate, metricObserverInfo, metricTxQueueLen} {
		if _, ok := second[sparse]; ok {
			t.Fatalf("%s repeated before refresh", sparse)
		}
	}
}

func TestResetsRestartOnlyAffectedSeries(t *testing.T) {
	a := &fakeReader{objects: []kernelObject{linkObject(10)}}
	b := &fakeReader{objects: []kernelObject{linkObject(50)}}
	h := newHarness(t, sampleSnapshot(map[string]*fakeReader{testNamespace: a, "ns-b": b}))
	first := h.collect(t)
	start := pointFor(t, first["brakebear.link.io"], testNamespace, directionReceive).StartTime
	a.objects = []kernelObject{linkObject(5)}
	b.objects = []kernelObject{linkObject(60)}
	time.Sleep(time.Millisecond)
	second := h.collect(t)
	for _, p := range sumPoints(second["brakebear.link.io"]) {
		if ns, _ := p.Attributes.Value(keyNetns); ns.AsString() == testNamespace {
			t.Fatal("decreased counter emitted a point")
		}
	}
	if counterTotal(h.collect(t)["brakebear.observer.invalidations"], "brakebear.invalidation.reason", "counter_decrease") != 1 {
		t.Fatal("reset not counted")
	}
	recreated := &fakeReader{objects: []kernelObject{linkObject(1)}}
	h.runner.discoverSnapshot = func(context.Context) (*snapshot, error) {
		return sampleSnapshot(map[string]*fakeReader{
			testNamespace: {objects: []kernelObject{linkObject(5)}}, "ns-b": {objects: []kernelObject{linkObject(60)}}, "ns-c": recreated,
		}), nil
	}
	if err := h.runner.refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Millisecond)
	third := h.collect(t)
	resetPoint := pointFor(t, third["brakebear.link.io"], testNamespace, directionReceive)
	stable := pointFor(t, third["brakebear.link.io"], "ns-b", directionReceive)
	created := pointFor(t, third["brakebear.link.io"], "ns-c", directionReceive)
	if resetPoint.Value != 5 || !resetPoint.StartTime.After(start) || !resetPoint.StartTime.Equal(resetPoint.Time) {
		t.Fatalf("reset series kept its start: %+v", resetPoint)
	}
	if !stable.StartTime.Equal(start) || stable.Value != 60 {
		t.Fatalf("continuous namespace lost its start: %+v", stable)
	}
	if !created.StartTime.Equal(created.Time) {
		t.Fatal("new namespace must start at its first observation")
	}
}

func TestRefreshUnderLoadKeepsStartTimes(t *testing.T) {
	f := &fakeReader{objects: []kernelObject{linkObject(10)}}
	h := newHarness(t, sampleSnapshot(map[string]*fakeReader{testNamespace: f}))
	start := pointFor(t, h.collect(t)["brakebear.link.io"], testNamespace, directionReceive).StartTime
	discovered := &fakeReader{objects: []kernelObject{linkObject(20)}}
	h.runner.discoverSnapshot = func(ctx context.Context) (*snapshot, error) {
		s := sampleSnapshot(map[string]*fakeReader{testNamespace: discovered, "ns-new": {objects: []kernelObject{linkObject(1)}}})
		f.objects = []kernelObject{linkObject(30)}
		if _, err := h.runner.Produce(ctx); err != nil {
			t.Fatal(err)
		}
		discovered.objects = []kernelObject{linkObject(40)}
		return s, nil
	}
	if err := h.runner.refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	p := pointFor(t, h.collect(t)["brakebear.link.io"], testNamespace, directionReceive)
	if p.Value != 40 || !p.StartTime.Equal(start) {
		t.Fatalf("counters read during discovery restarted a continuous series: %+v", p)
	}
}

func TestUnchangedRefreshKeepsSnapshotAndRepeatsSparseSeries(t *testing.T) {
	f := &fakeReader{objects: []kernelObject{linkObject(10)}}
	s := sampleSnapshot(map[string]*fakeReader{testNamespace: f})
	h := newHarness(t, s)
	h.collect(t)
	h.runner.discoverSnapshot = func(context.Context) (*snapshot, error) {
		return sampleSnapshot(map[string]*fakeReader{testNamespace: {objects: []kernelObject{linkObject(20)}}}), nil
	}
	if err := h.runner.refresh(context.Background()); err != nil || h.runner.current != s {
		t.Fatal("unchanged refresh replaced snapshot")
	}
	f.objects = []kernelObject{linkObject(20)}
	m := h.collect(t)
	for _, sparse := range []string{metricObserverInfo, metricTxQueueLen} {
		if _, ok := m[sparse]; !ok {
			t.Fatalf("%s not repeated after refresh", sparse)
		}
	}
	f.changed = true
	f.objects = []kernelObject{linkObject(25)}
	if p := pointFor(t, h.collect(t)["brakebear.link.io"], testNamespace, directionReceive); p.Value != 25 || s.readers[0].invalid {
		t.Fatal("a change notification with unchanged objects must keep sampling")
	}
	select {
	case <-h.runner.invalidate:
	default:
		t.Fatal("a change notification must request reconciliation")
	}
}

func TestReadFailuresInvalidateAfterThree(t *testing.T) {
	f := &fakeReader{objects: []kernelObject{linkObject(10)}, err: unix.EAGAIN}
	s := sampleSnapshot(map[string]*fakeReader{testNamespace: f})
	h := newHarness(t, s)
	for range 2 {
		if m := h.collect(t); len(sumPoints(m["brakebear.link.io"])) != 0 || s.readers[0].invalid {
			t.Fatal("failed read emitted points or invalidated early")
		}
	}
	h.collect(t)
	m := h.collect(t)
	if !s.readers[0].invalid || counterTotal(m["brakebear.observer.read.failures"], "error.type", "timeout") != 3 ||
		counterTotal(m["brakebear.observer.invalidations"], "brakebear.invalidation.reason", "read_failures") != 1 {
		t.Fatal("persistent failure must be counted and invalidate")
	}
}

func TestWorkerPanicStopsObserverNotParent(t *testing.T) {
	parent, stop := context.WithCancel(t.Context())
	defer stop()
	h := newHarness(t, sampleSnapshot(map[string]*fakeReader{testNamespace: {objects: []kernelObject{linkObject(10)}, panicRead: true}}))
	ctx, cancel := context.WithCancel(parent)
	h.runner.cancel = cancel
	h.collect(t)
	m := h.collect(t)
	if ctx.Err() == nil || parent.Err() != nil || !h.runner.failed {
		t.Fatal("panic containment cancelled wrong context")
	}
	if counterTotal(m["brakebear.observer.failures"], "brakebear.observer.component", "namespace reader") != 1 {
		t.Fatal("panic not visible")
	}
}

func TestSkippedCollections(t *testing.T) {
	h := newHarness(t, nil)
	now := time.Now()
	h.runner.trackSchedule(context.Background(), now)
	h.runner.trackSchedule(context.Background(), now.Add(100*time.Millisecond))
	h.runner.trackSchedule(context.Background(), now.Add(420*time.Millisecond))
	h.runner.trackSchedule(context.Background(), now.Add(time.Second).Round(0).Add(5*time.Millisecond))
	m := h.collect(t)
	if got := counterTotal(m["brakebear.observer.collections.skipped"], "", ""); got != 7 {
		t.Fatalf("skipped=%d", got)
	}
	if got := counterTotal(m["brakebear.observer.clock_steps"], "", ""); got != 0 {
		t.Fatalf("clock steps=%d", got)
	}
}

func TestExplicitSourceExclusion(t *testing.T) {
	objects := make([]kernelObject, 1, MaxSources+6)
	objects[0] = linkObject(1)
	for i := range MaxSources + 5 {
		objects = append(objects, kernelObject{key: fmt.Sprintf("qdisc/%d", i), kind: kindQdisc, index: 1, tcKind: kindPFIFO, values: map[string]uint64{}})
	}
	s := sampleSnapshot(map[string]*fakeReader{testNamespace: {objects: objects}})
	if s.sources != MaxSources || s.excluded != 6 {
		t.Fatal("truncation not explicitly represented")
	}
}

func TestQueueReadbackAndBurstConversion(t *testing.T) {
	header := make([]byte, 16, 24)
	binary.NativeEndian.PutUint32(header[4:], 1)
	v := make([]byte, 4)
	binary.NativeEndian.PutUint32(v, 32)
	header = append(header, rtAttr(unix.IFLA_TXQLEN, v)...)
	o, err := parseLink(header)
	if err != nil {
		t.Fatal(err)
	}
	if o.params[paramTxQueueLen] != 32 {
		t.Fatal(o.params)
	}
	for kind, name := range map[string]string{"pfifo": paramLimitPackets, "pfifo_head_drop": paramLimitPackets, "bfifo": paramLimitBytes} {
		if params := parseParameters(kind, v, false); len(params) != 1 || params[name] != 32 {
			t.Fatal(kind, params)
		}
	}
	if n, ok := burstBytes(1_000_000, 16000, 16); !ok || n != 1000 {
		t.Fatalf("burst %d %v", n, ok)
	}
	for _, scale := range []float64{0, math.NaN(), math.Inf(1)} {
		if _, ok := burstBytes(1, 1, scale); ok {
			t.Fatal("invalid scale accepted")
		}
	}
}

func TestWarningsBounded(t *testing.T) {
	var b bytes.Buffer
	log := logrus.New()
	log.SetOutput(&b)
	var l warningLimiter
	for range 50 {
		l.warn(log, "failed", errors.New("401"))
	}
	if bytes.Count(b.Bytes(), []byte("401")) != 1 {
		t.Fatal("unbounded outage logging")
	}
}

func TestDiscoveryChurnBacksOff(t *testing.T) {
	h := newHarness(t, nil)
	var discoveries atomic.Int32
	h.runner.discoverSnapshot = func(context.Context) (*snapshot, error) {
		discoveries.Add(1)
		reader := &fakeReader{objects: []kernelObject{linkObject(10)}, changed: true}
		return sampleSnapshot(map[string]*fakeReader{fmt.Sprintf("ns-%d", discoveries.Load()): reader}), nil
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2200*time.Millisecond)
	defer cancel()
	go h.runner.discoverLoop(ctx)
	for ctx.Err() == nil {
		h.collect(t)
		time.Sleep(100 * time.Millisecond)
	}
	<-h.runner.done
	if n := discoveries.Load(); n > 2 {
		t.Fatalf("rediscovery did not back off: %d", n)
	}
}

func TestIncompleteDockerInspectIsUnavailable(t *testing.T) {
	for _, body := range []string{`{}`, `{"Id":"abc","State":{"Pid":1},"Config":null,"HostConfig":null}`} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if strings.HasSuffix(r.URL.Path, "/containers/json") {
				_, _ = fmt.Fprint(w, `[{"Id":"abc","Names":["/beacon"]}]`)
				return
			}
			_, _ = fmt.Fprint(w, body)
		}))
		cli, err := client.NewClientWithOpts(client.WithHost(server.URL), client.WithVersion("1.51"))
		if err != nil {
			t.Fatal(err)
		}
		cfg := Config{SelfContainer: testContainer, Services: []ServiceConfig{{ID: "bn", ContainerName: testContainer}}}
		snap, err := discover(t.Context(), cfg, cli, nil)
		if err != nil {
			t.Fatal(err)
		}
		resolution := ""
		for _, p := range snap.info {
			if v, ok := p.attrs.Value("brakebear.service.resolution"); ok {
				resolution = v.AsString()
			}
		}
		if resolution != statusUnavailable || !snap.partial() {
			t.Fatal("incomplete inspect accepted")
		}
		snap.Close()
		_ = cli.Close()
		server.Close()
	}
}

func BenchmarkCollect64Sources(b *testing.B) {
	objects := []kernelObject{linkObject(1)}
	for i := 1; i < MaxSources; i++ {
		objects = append(objects, kernelObject{
			key: fmt.Sprintf("qdisc/%d", i), kind: kindQdisc, index: 1, tcKind: kindPFIFO, values: map[string]uint64{valueBytes: 1, valueBacklog: 1},
		})
	}
	s := sampleSnapshot(map[string]*fakeReader{testNamespace: {objects: objects}})
	r := newRunner(Config{}, logrus.New())
	r.health = newHealth(b.Context(), sdkmetric.NewMeterProvider().Meter(scopeName))
	r.current = s
	b.ReportAllocs()
	for b.Loop() {
		if _, err := r.Produce(b.Context()); err != nil {
			b.Fatal(err)
		}
	}
}
