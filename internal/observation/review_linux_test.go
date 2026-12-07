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
	delay     time.Duration
	reads     atomic.Int32
}

func (f *fakeReader) Read(time.Time) ([]kernelObject, error) {
	f.reads.Add(1)
	if f.panicRead {
		panic("injected")
	}
	time.Sleep(f.delay)
	return f.objects, f.err
}

type fakeClock struct {
	wall time.Time
	mono time.Duration
}

func (c *fakeClock) now() clockReading { return clockReading{wall: c.wall, mono: c.mono} }

func (c *fakeClock) advance(wall, mono time.Duration) {
	c.wall = c.wall.Add(wall)
	c.mono += mono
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
		values: map[string]uint64{valueBytes: sent, valueDrops: 0, valueBacklog: 3000, valueQlen: 2},
		params: map[string]uint64{paramRate: 10_000_000, paramBurst: 8000},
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
	h.runner.sample(t.Context())
	return h.export(t)
}

func (h *harness) export(t *testing.T) map[string]metricdata.Metrics {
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
	if f.reads.Load() != 1 {
		t.Fatalf("reads=%d", f.reads.Load())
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
	info, _ := first[metricObserverInfo].Data.(metricdata.Gauge[int64])
	if len(info.DataPoints) != 1 || !info.DataPoints[0].StartTime.Equal(rx.Time) {
		t.Fatal("info gauge missing on first collection")
	}
	if generation, ok := info.DataPoints[0].Attributes.Value("brakebear.topology.generation"); !ok || generation.AsInt64() != 0 {
		t.Fatal("info gauge must carry the topology generation")
	}
	dense := []string{
		"brakebear.observer.topology.generation", "brakebear.observer.topology.unverified",
		"brakebear.observer.monotonic_time", "brakebear.observer.collection.read_span",
	}
	for _, dense := range dense {
		if _, ok := first[dense]; !ok {
			t.Fatalf("%s missing", dense)
		}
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

func TestCounterResetRestartsOnlyThatSeries(t *testing.T) {
	a := &fakeReader{objects: []kernelObject{linkObject(10), classObject(100)}}
	h := newHarness(t, sampleSnapshot(map[string]*fakeReader{testNamespace: a}))
	first := h.collect(t)
	start := pointFor(t, first["brakebear.link.io"], testNamespace, directionReceive).StartTime
	link := linkObject(10)
	link.values[valueRxBytes] = 4
	link.values[valueTxBytes] = 30
	wrapped := classObject(160)
	wrapped.values[valueDrops] = 3
	a.objects = []kernelObject{link, wrapped}
	time.Sleep(time.Millisecond)
	second := h.collect(t)
	rx := pointFor(t, second["brakebear.link.io"], testNamespace, directionReceive)
	tx := pointFor(t, second["brakebear.link.io"], testNamespace, directionTransmit)
	sent := sumPoints(second["brakebear.class.sent"])[0]
	if rx.Value != 4 || !rx.StartTime.Equal(rx.Time) || tx.Value != 30 || !tx.StartTime.Equal(start) || !sent.StartTime.Equal(start) {
		t.Fatalf("only the decreased counter may restart: rx=%+v tx=%+v sent=%+v", rx, tx, sent)
	}
	if h.runner.current.readers[0].invalid || counterTotal(second["brakebear.observer.counter_resets"], "brakebear.counter", valueRxBytes) != 1 {
		t.Fatal("a counter reset must not invalidate the namespace and must be counted")
	}
	again := classObject(170)
	again.values[valueDrops] = 1
	a.objects = []kernelObject{linkObject(40), again}
	third := h.collect(t)
	if sent := sumPoints(third["brakebear.class.sent"])[0]; !sent.StartTime.Equal(start) {
		t.Fatal("a queue statistic wrap restarted the byte series")
	}
	if drops := sumPoints(third["brakebear.class.dropped"])[0]; drops.Value != 1 || !drops.StartTime.Equal(drops.Time) {
		t.Fatalf("wrapped statistic must restart: %+v", drops)
	}
}

func TestRefreshKeepsContinuousSeriesAndRestartsReplacedNamespaces(t *testing.T) {
	a := &fakeReader{objects: []kernelObject{linkObject(10)}}
	b := &fakeReader{objects: []kernelObject{linkObject(50)}}
	h := newHarness(t, sampleSnapshot(map[string]*fakeReader{testNamespace: a, "ns-b": b}))
	start := pointFor(t, h.collect(t)["brakebear.link.io"], "ns-b", directionReceive).StartTime
	b.objects = []kernelObject{linkObject(60)}
	h.collect(t)
	discovered := &fakeReader{objects: []kernelObject{linkObject(55)}}
	rescheduled := &fakeReader{objects: []kernelObject{linkObject(70)}}
	h.runner.discoverSnapshot = func(context.Context) (*snapshot, error) {
		fresh := sampleSnapshot(map[string]*fakeReader{testNamespace: rescheduled, "ns-b": discovered, "ns-c": {objects: []kernelObject{linkObject(1)}}})
		for _, nr := range fresh.readers {
			if nr.id == testNamespace {
				nr.instance = "recreated"
			}
		}
		return fresh, nil
	}
	if err := h.runner.refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	if discovered.reads.Load() != 0 || rescheduled.reads.Load() != 0 {
		t.Fatal("reconciliation must not read the kernel while holding the sampling lock")
	}
	discovered.objects = []kernelObject{linkObject(65)}
	time.Sleep(time.Millisecond)
	m := h.collect(t)
	stable := pointFor(t, m["brakebear.link.io"], "ns-b", directionReceive)
	moved := pointFor(t, m["brakebear.link.io"], testNamespace, directionReceive)
	created := pointFor(t, m["brakebear.link.io"], "ns-c", directionReceive)
	if stable.Value != 65 || !stable.StartTime.Equal(start) {
		t.Fatalf("continuous namespace lost its start or compared with stale discovery counters: %+v", stable)
	}
	if !moved.StartTime.Equal(moved.Time) || !created.StartTime.Equal(created.Time) {
		t.Fatal("a rescheduled or new namespace must start at its first observation")
	}
	if counterTotal(m["brakebear.observer.counter_resets"], "", "") != 0 {
		t.Fatal("discovery counters older than the last collection caused a reset")
	}
}

func TestTopologyGenerationMarksVerifiedChanges(t *testing.T) {
	f := &fakeReader{objects: []kernelObject{linkObject(10)}}
	h := newHarness(t, sampleSnapshot(map[string]*fakeReader{testNamespace: f}))
	h.runner.generation = 1
	start := pointFor(t, h.collect(t)["brakebear.link.io"], testNamespace, directionReceive).StartTime
	generation := func(m map[string]metricdata.Metrics) (int64, int64) {
		g, _ := m["brakebear.observer.topology.generation"].Data.(metricdata.Gauge[int64])
		u, _ := m["brakebear.observer.topology.unverified"].Data.(metricdata.Gauge[int64])
		return g.DataPoints[len(g.DataPoints)-1].Value, u.DataPoints[len(u.DataPoints)-1].Value
	}
	h.runner.discoverSnapshot = func(context.Context) (*snapshot, error) {
		fresh := sampleSnapshot(map[string]*fakeReader{testNamespace: {objects: []kernelObject{linkObject(10)}}})
		return fresh, nil
	}
	if err := h.runner.refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	if g, u := generation(h.collect(t)); g != 1 || u != 0 {
		t.Fatalf("an unchanged reconciliation changed the generation: %d %d", g, u)
	}
	f.changed = true
	if g, u := generation(h.collect(t)); g != 1 || u != 1 {
		t.Fatalf("a notification must mark the topology unverified: %d %d", g, u)
	}
	f.changed = false
	h.runner.discoverSnapshot = func(context.Context) (*snapshot, error) {
		fresh := sampleSnapshot(map[string]*fakeReader{testNamespace: {objects: []kernelObject{linkObject(10)}}})
		fresh.info = append(fresh.info, infoPoint{metricClassifierInfo, attribute.NewSet(attribute.String("brakebear.rule.cidr", "10.0.0.0/8"))})
		fresh.fingerprint = fresh.identity()
		return fresh, nil
	}
	if err := h.runner.refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	m := h.collect(t)
	if g, u := generation(m); g != 2 || u != 0 {
		t.Fatalf("a verified filter-only change must start a new generation: %d %d", g, u)
	}
	if p := pointFor(t, m["brakebear.link.io"], testNamespace, directionReceive); !p.StartTime.Equal(start) {
		t.Fatal("a filter-only change must keep good byte counts")
	}
	info, _ := m[metricClassifierInfo].Data.(metricdata.Gauge[int64])
	if len(info.DataPoints) != 1 {
		t.Fatal("metadata of the new generation must be sent")
	}
	if v, _ := info.DataPoints[0].Attributes.Value("brakebear.topology.generation"); v.AsInt64() != 2 {
		t.Fatal("metadata must carry its generation")
	}
}

func TestSameHandleReplacementRestartsItsCounters(t *testing.T) {
	f := &fakeReader{objects: []kernelObject{linkObject(10), classObject(5000)}}
	h := newHarness(t, sampleSnapshot(map[string]*fakeReader{testNamespace: f}))
	h.runner.generation = 1
	start := pointFor(t, h.collect(t)["brakebear.link.io"], testNamespace, directionReceive).StartTime
	f.changed = true
	f.objects = []kernelObject{linkObject(20), classObject(40)}
	time.Sleep(time.Millisecond)
	m := h.collect(t)
	sent := sumPoints(m["brakebear.class.sent"])[0]
	if sent.Value != 40 || !sent.StartTime.Equal(sent.Time) {
		t.Fatalf("replaced class must restart: %+v", sent)
	}
	if p := pointFor(t, m["brakebear.link.io"], testNamespace, directionReceive); !p.StartTime.Equal(start) {
		t.Fatal("replacing a class must not restart the link")
	}
	f.changed = false
	h.runner.discoverSnapshot = func(context.Context) (*snapshot, error) {
		return sampleSnapshot(map[string]*fakeReader{testNamespace: {objects: []kernelObject{linkObject(20), classObject(40)}}}), nil
	}
	if err := h.runner.refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	if h.runner.generation != 2 {
		t.Fatalf("a notified replacement must start a new generation: %d", h.runner.generation)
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
	clock := &fakeClock{wall: time.Unix(1_800_000_000, 0)}
	for _, step := range []time.Duration{0, 100 * time.Millisecond, 320 * time.Millisecond, 585 * time.Millisecond} {
		clock.advance(step, step)
		h.runner.trackSchedule(t.Context(), clock.now())
	}
	m := h.export(t)
	if got := counterTotal(m["brakebear.observer.collections.skipped"], "", ""); got != 7 {
		t.Fatalf("skipped=%d", got)
	}
	if got := counterTotal(m["brakebear.observer.clock_steps"], "", ""); got != 0 {
		t.Fatalf("clock steps=%d", got)
	}
}

func TestClockStepsEndRateEpochs(t *testing.T) {
	f := &fakeReader{objects: []kernelObject{linkObject(10)}}
	h := newHarness(t, sampleSnapshot(map[string]*fakeReader{testNamespace: f}))
	clock := &fakeClock{wall: time.Unix(1_800_000_000, 0)}
	h.runner.clock = clock.now
	type key struct{ time, start time.Time }
	seen := map[key]bool{}
	var previous metricdata.DataPoint[int64]
	collect := func(wall, mono time.Duration, rx uint64) (metricdata.DataPoint[int64], map[string]metricdata.Metrics) {
		clock.advance(wall, mono)
		f.objects = []kernelObject{linkObject(rx)}
		m := h.collect(t)
		p := pointFor(t, m["brakebear.link.io"], testNamespace, directionReceive)
		if p.StartTime.After(p.Time) || seen[key{p.Time, p.StartTime}] {
			t.Fatalf("point before its start or storage key collision: %+v", p)
		}
		seen[key{p.Time, p.StartTime}] = true
		return p, m
	}
	first, _ := collect(0, 0, 10)
	previous, _ = collect(100*time.Millisecond, 100*time.Millisecond, 20)
	if !previous.StartTime.Equal(first.StartTime) {
		t.Fatal("steady clock restarted the series")
	}
	forward, m := collect(5*time.Second, 100*time.Millisecond, 30)
	if !forward.StartTime.Equal(forward.Time.Add(-1)) {
		t.Fatal("a forward step must end the rate epoch")
	}
	gauge, _ := m["brakebear.observer.monotonic_time"].Data.(metricdata.Gauge[float64])
	if gauge.DataPoints[0].Value != 0.2 || !gauge.DataPoints[0].StartTime.Equal(forward.StartTime) {
		t.Fatalf("elapsed-time signal must be monotonic and gauges must start a new epoch: %+v", gauge.DataPoints[0])
	}
	steady, _ := collect(100*time.Millisecond, 100*time.Millisecond, 40)
	if !steady.StartTime.Equal(forward.StartTime) {
		t.Fatal("the new epoch must continue")
	}
	backward, m := collect(-time.Second, 100*time.Millisecond, 50)
	if !backward.StartTime.Equal(backward.Time.Add(-2)) || !backward.Time.Before(steady.Time) {
		t.Fatalf("a backward step must end the rate epoch: %+v", backward)
	}
	if got := counterTotal(m["brakebear.observer.clock_steps"], "", ""); got != 2 {
		t.Fatalf("clock steps=%d", got)
	}
	repeat, _ := collect(0, 100*time.Millisecond, 60)
	if !repeat.StartTime.Equal(repeat.Time.Add(-3)) {
		t.Fatal("a wall clock that stands still must end the rate epoch")
	}
}

func TestDelayedReadsAreBoundedAndCounted(t *testing.T) {
	f := &fakeReader{objects: []kernelObject{linkObject(10)}, delay: 150 * time.Millisecond}
	h := newHarness(t, sampleSnapshot(map[string]*fakeReader{testNamespace: f}))
	ctx, cancel := context.WithTimeout(t.Context(), 1100*time.Millisecond)
	defer cancel()
	h.runner.loops.Go(func() { h.runner.sampleLoop(ctx) })
	h.runner.loops.Wait()
	m := h.export(t)
	span, _ := m["brakebear.observer.collection.read_span"].Data.(metricdata.Gauge[float64])
	for _, p := range span.DataPoints {
		if p.Value < 0.15 {
			t.Fatalf("read span must cover the delayed read: %v", p.Value)
		}
	}
	if counterTotal(m["brakebear.observer.collections.skipped"], "", "") == 0 {
		t.Fatal("collections missed by slow reads must be counted")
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
	h.runner.loops.Go(func() { h.runner.discoverLoop(ctx) })
	for ctx.Err() == nil {
		h.collect(t)
		time.Sleep(100 * time.Millisecond)
	}
	h.runner.loops.Wait()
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
		r.sample(b.Context())
		if _, err := r.Produce(b.Context()); err != nil {
			b.Fatal(err)
		}
	}
}

func contextWithTimeout(t *testing.T, d time.Duration) (context.Context, context.CancelFunc) {
	t.Helper()
	return context.WithTimeout(t.Context(), d)
}

func TestSlowClockReadsAreNotSteps(t *testing.T) {
	h := newHarness(t, nil)
	base := time.Unix(1_800_000_000, 0)
	h.runner.trackSchedule(t.Context(), clockReading{wall: base, span: 2 * time.Millisecond})
	h.runner.trackSchedule(t.Context(), clockReading{wall: base.Add(103 * time.Millisecond), mono: 100 * time.Millisecond, span: 2 * time.Millisecond})
	if got := counterTotal(h.export(t)["brakebear.observer.clock_steps"], "", ""); got != 0 {
		t.Fatal("drift within the clock read uncertainty counted as a step")
	}
	h.runner.trackSchedule(t.Context(), clockReading{wall: base.Add(213 * time.Millisecond), mono: 200 * time.Millisecond})
	if got := counterTotal(h.export(t)["brakebear.observer.clock_steps"], "", ""); got != 1 {
		t.Fatalf("clock steps=%d", got)
	}
}

func TestHostTCLabelsReachClassSeriesOnlyOnHost(t *testing.T) {
	lane := []attribute.KeyValue{attribute.String("brakebear.uplink.client", "beacon")}
	labels := map[string]map[string][]attribute.KeyValue{"eth0": {"1:1": lane}}
	objects := []kernelObject{linkObject(1), classObject(5)}

	for _, host := range []bool{true, false} {
		s := &snapshot{infoDue: true, tcLabels: labels}
		nr := &namespaceReader{id: "ns", reader: &fakeReader{objects: objects}, objects: map[string]kernelObject{}}
		s.readers = append(s.readers, nr)
		s.addObjects(nr, objects, nil, host, "")
		m := newHarness(t, s).collect(t)
		points := sumPoints(m["brakebear.class.sent"])
		if len(points) != 1 {
			t.Fatalf("class sent points %+v", points)
		}
		client, ok := points[0].Attributes.Value("brakebear.uplink.client")
		if host != ok || (host && client.AsString() != "beacon") {
			t.Fatalf("host=%v: client label %q present=%v", host, client.AsString(), ok)
		}
	}
}
