//go:build linux

//nolint:paralleltest,lll // Namespace/runner scheduling and diagnostic buffers are controlled serially.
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
	"testing"
	"time"

	"github.com/docker/docker/client"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"
)

const fixtureName = "fixture"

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

func sampleSnapshot(clock *Clock, reader *fakeReader) *snapshot {
	d, _ := contextBase(Config{HostID: fixtureName, Network: fixtureName, Revision: fixtureName}, clock, "00000000-0000-4000-8000-000000000001")
	s := &snapshot{data: d, activeFrom: clock.Mono()}
	nr := &namespaceReader{id: "ns-test", reader: reader, objects: map[string]kernelObject{}, sourceKeys: map[string]string{}}
	s.readers = append(s.readers, nr)
	s.addObjects(nr, reader.objects, nil, false, clock.Point())
	return s
}

func linkObject(count uint64) kernelObject {
	return kernelObject{key: "link/1", kind: wireLink, index: 1, name: "eth0", linkKind: "veth", values: map[string]kernelValue{wireRXBytes: {count, 64}}, params: []Parameter{}}
}

func TestUnchangedRefreshPreservesSnapshot(t *testing.T) {
	c := NewClock()
	old := sampleSnapshot(c, &fakeReader{objects: []kernelObject{linkObject(10)}})
	fresh := sampleSnapshot(c, &fakeReader{objects: []kernelObject{linkObject(20)}})
	generation := old.data.Sources[0].Generation
	if !reconcileSnapshot(old, fresh) {
		t.Fatal("unchanged periodic refresh broke continuity")
	}
	if old.data.Sources[0].Generation != generation {
		t.Fatal("generation changed")
	}
	fresh.readers[0].objects["link/1"] = linkObject(5)
	if reconcileSnapshot(old, fresh) {
		t.Fatal("decreased counter retained continuity")
	}
	fresh.readers[0].objects["link/1"] = linkObject(20)
	oldReader, ok := old.readers[0].reader.(*fakeReader)
	if !ok {
		t.Fatal("unexpected reader")
	}
	oldReader.changed = true
	if reconcileSnapshot(old, fresh) {
		t.Fatal("monitor replacement ignored")
	}
}

func TestPollTimeoutDoesNotImmediatelyRediscover(t *testing.T) {
	c := NewClock()
	f := &fakeReader{objects: []kernelObject{linkObject(10)}, err: unix.EAGAIN}
	s := sampleSnapshot(c, f)
	r := &Runner{clock: c, health: NewHealth(), log: logrus.New()}
	for range 2 {
		_, changed := r.poll(t.Context(), s)
		if changed {
			t.Fatal("transient timeout triggered rediscovery")
		}
	}
	_, changed := r.poll(t.Context(), s)
	if !changed || !s.readers[0].invalid {
		t.Fatal("persistent failure must invalidate and reopen")
	}
}

func TestWorkerPanicStopsObserverNotParent(t *testing.T) {
	parent, stop := context.WithCancel(t.Context())
	defer stop()
	ctx, cancel := context.WithCancel(parent)
	c := NewClock()
	f := &fakeReader{objects: []kernelObject{linkObject(10)}, panicRead: true}
	r := &Runner{clock: c, health: NewHealth(), log: logrus.New(), cancel: cancel}
	r.poll(ctx, sampleSnapshot(c, f))
	if ctx.Err() == nil || parent.Err() != nil {
		t.Fatal("panic containment cancelled wrong context")
	}
	if testutil.ToFloat64(r.health.Failed.WithLabelValues("namespace reader")) != 1 {
		t.Fatal("panic not visible")
	}
}

func TestExplicitSourceExclusion(t *testing.T) {
	c := NewClock()
	objects := make([]kernelObject, 1, MaxSources+6)
	objects[0] = linkObject(1)
	for i := range MaxSources + 5 {
		objects = append(objects, kernelObject{key: fmt.Sprintf("qdisc/%d", i), kind: wireQdisc, index: 1, tcKind: wirePFIFO, values: map[string]kernelValue{}, params: []Parameter{}})
	}
	s := sampleSnapshot(c, &fakeReader{objects: objects})
	if len(s.data.Sources) != MaxSources || s.data.Coverage.ExcludedSources != 6 || s.data.Coverage.NamespaceDiscovery != wirePartial || s.data.Coverage.ExclusionReason != "source_limit" {
		t.Fatal("truncation not explicitly represented")
	}
}

func TestQueueReadbackAndBurstConversion(t *testing.T) {
	header := make([]byte, 16, 24)
	binary.NativeEndian.PutUint32(header[4:], 1)
	v := make([]byte, 4)
	binary.NativeEndian.PutUint32(v, 32)
	header = append(header, attribute(unix.IFLA_TXQLEN, v)...)
	o, err := parseLink(header)
	if err != nil {
		t.Fatal(err)
	}
	if len(o.params) != 1 || o.params[0].Name != "tx_queue_len_packets" || o.params[0].Value != "32" {
		t.Fatal(o.params)
	}
	for _, kind := range []string{wirePFIFO, "pfifo_head_drop", wireBFIFO} {
		params := parseParameters(kind, v, false)
		if len(params) != 1 || params[0].Value != "32" {
			t.Fatal(params)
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

func TestExportPressureDoesNotTriggerRediscoveryOrStopSampling(t *testing.T) {
	c := NewClock()
	h := NewHealth()
	e, err := NewExporter(fixtureName, &testTransport{}, h)
	if err != nil {
		t.Fatal(err)
	}
	e.bytes = 16 << 20
	ctx, cancel := context.WithTimeout(t.Context(), 1200*time.Millisecond)
	defer cancel()
	f := &fakeReader{objects: []kernelObject{linkObject(10)}}
	discoveries := 0
	r := &Runner{cfg: Config{HostID: fixtureName}, clock: c, process: "00000000-0000-4000-8000-000000000001", health: h, exporter: e, done: make(chan struct{}), log: logrus.New(), cancel: cancel}
	r.discoverSnapshot = func(context.Context) (*snapshot, error) { discoveries++; return sampleSnapshot(c, f), nil }
	r.run(ctx)
	if discoveries != 1 || f.reads < 5 {
		t.Fatalf("export pressure affected collection: discoveries=%d polls=%d", discoveries, f.reads)
	}
	if testutil.ToFloat64(h.Dropped.WithLabelValues(SamplesEvent, "queue_full")) == 0 {
		t.Fatal("sample losses not visible")
	}
}

func TestDiscoveryChurnBacksOff(t *testing.T) {
	c := NewClock()
	h := NewHealth()
	e, err := NewExporter(fixtureName, &testTransport{}, h)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2200*time.Millisecond)
	defer cancel()
	discoveries := 0
	r := &Runner{cfg: Config{HostID: fixtureName}, clock: c, process: "00000000-0000-4000-8000-000000000001", health: h, exporter: e, done: make(chan struct{}), log: logrus.New(), cancel: cancel}
	r.discoverSnapshot = func(context.Context) (*snapshot, error) {
		discoveries++
		return sampleSnapshot(c, &fakeReader{objects: []kernelObject{linkObject(10)}, changed: true}), nil
	}
	r.run(ctx)
	if discoveries > 2 {
		t.Fatalf("rediscovery did not back off: %d", discoveries)
	}
}

func BenchmarkPoll64Sources(b *testing.B) {
	c := NewClock()
	objects := []kernelObject{linkObject(1)}
	for i := 1; i < MaxSources; i++ {
		objects = append(objects, kernelObject{key: fmt.Sprintf("qdisc/%d", i), kind: wireQdisc, index: 1, tcKind: wirePFIFO, values: map[string]kernelValue{}, params: []Parameter{}})
	}
	s := sampleSnapshot(c, &fakeReader{objects: objects})
	r := &Runner{clock: c, health: NewHealth(), log: logrus.New()}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		r.poll(b.Context(), s)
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
		cfg := Config{HostID: fixtureName, Network: fixtureName, Revision: fixtureName, SelfContainer: "beacon", Services: []ServiceConfig{{ID: "bn", NodeID: "node", Role: wireBeacon, ContainerName: "beacon"}}}
		snap, err := discover(t.Context(), cfg, NewClock(), "00000000-0000-4000-8000-000000000001", cli)
		if err != nil {
			t.Fatal(err)
		}
		if len(snap.data.Services) != 1 || snap.data.Services[0].Resolution != wireUnavailable {
			t.Fatal("incomplete inspect accepted")
		}
		snap.Close()
		_ = cli.Close()
		server.Close()
	}
}
