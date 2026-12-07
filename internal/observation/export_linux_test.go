//go:build linux

//nolint:paralleltest // Runner scheduling is controlled serially.
package observation

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/vishvananda/netlink/nl"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetricgrpc"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	collectorpb "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
)

//nolint:gocognit,gocyclo,cyclop // One receiver outage scenario through the real exporter.
func TestSlowReceiverDoesNotStallSampling(t *testing.T) {
	const interval = 50 * time.Millisecond
	var (
		blocked atomic.Bool
		mu      sync.Mutex
		times   []uint64
		skipped int64
	)
	blocked.Store(true)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if blocked.Load() {
			time.Sleep(300 * time.Millisecond)
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		var req collectorpb.ExportMetricsServiceRequest
		if err := proto.Unmarshal(body, &req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		for _, rm := range req.GetResourceMetrics() {
			for _, sm := range rm.GetScopeMetrics() {
				for _, m := range sm.GetMetrics() {
					switch m.GetName() {
					case "brakebear.link.io":
						for _, p := range m.GetSum().GetDataPoints() {
							for _, kv := range p.GetAttributes() {
								if kv.GetKey() == string(keyDirection) && kv.GetValue().GetStringValue() == directionReceive {
									times = append(times, p.GetTimeUnixNano())
								}
							}
						}
					case "brakebear.observer.collections.skipped":
						for _, p := range m.GetSum().GetDataPoints() {
							skipped = max(skipped, p.GetAsInt())
						}
					}
				}
			}
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	exporter, err := otlpmetrichttp.New(t.Context(), otlpmetrichttp.WithEndpointURL(server.URL+"/v1/metrics"),
		otlpmetrichttp.WithRetry(otlpmetrichttp.RetryConfig{Enabled: false}), otlpmetrichttp.WithTemporalitySelector(sdkmetric.DefaultTemporalitySelector))
	if err != nil {
		t.Fatal(err)
	}
	r := newRunner(Config{SampleInterval: interval}, logrus.New())
	reader := sdkmetric.NewPeriodicReader(retainingExporter{Exporter: exporter, runner: r}, sdkmetric.WithProducer(r), sdkmetric.WithInterval(interval))
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	r.health = newHealth(t.Context(), provider.Meter(scopeName))
	r.current = sampleSnapshot(map[string]*fakeReader{testNamespace: {objects: []kernelObject{linkObject(10)}}})
	ctx, cancel := contextWithTimeout(t, 4*time.Second)
	defer cancel()
	time.AfterFunc(2*time.Second, func() { blocked.Store(false) })
	r.loops.Go(func() { r.sampleLoop(ctx) })
	r.loops.Wait()
	for range 20 {
		if err := provider.ForceFlush(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	_ = provider.Shutdown(t.Context())
	mu.Lock()
	defer mu.Unlock()
	slices.Sort(times)
	if len(times) < 70 {
		t.Fatalf("collections lost while the receiver was unavailable: %d points", len(times))
	}
	for i := 1; i < len(times); i++ {
		if gap := time.Duration(times[i] - times[i-1]); gap > 2*interval { //nolint:gosec // Nanosecond gaps between test samples fit in int64.
			t.Fatalf("sampling stalled for %v during the receiver outage", gap)
		}
	}
	if skipped != 0 {
		t.Fatalf("skipped=%d", skipped)
	}
}

type partialReceiver struct {
	collectorpb.UnimplementedMetricsServiceServer

	mu      sync.Mutex
	sources []int64
}

func (p *partialReceiver) Export(_ context.Context, req *collectorpb.ExportMetricsServiceRequest) (*collectorpb.ExportMetricsServiceResponse, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, rm := range req.GetResourceMetrics() {
		for _, sm := range rm.GetScopeMetrics() {
			for _, m := range sm.GetMetrics() {
				if m.GetName() == "brakebear.observer.sources" {
					for _, dp := range m.GetGauge().GetDataPoints() {
						p.sources = append(p.sources, dp.GetAsInt())
					}
				}
			}
		}
	}
	return &collectorpb.ExportMetricsServiceResponse{
		PartialSuccess: &collectorpb.ExportMetricsPartialSuccess{RejectedDataPoints: 1, ErrorMessage: "queue full"},
	}, nil
}

func TestPartialSuccessIsNotResent(t *testing.T) {
	lis, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	receiver := &partialReceiver{}
	server := grpc.NewServer()
	collectorpb.RegisterMetricsServiceServer(server, receiver)
	go func() { _ = server.Serve(lis) }()
	defer server.Stop()
	exporter, err := otlpmetricgrpc.New(t.Context(), otlpmetricgrpc.WithEndpoint(lis.Addr().String()), otlpmetricgrpc.WithInsecure(),
		otlpmetricgrpc.WithRetry(otlpmetricgrpc.RetryConfig{Enabled: false}), otlpmetricgrpc.WithTemporalitySelector(sdkmetric.DefaultTemporalitySelector))
	if err != nil {
		t.Fatal(err)
	}
	r := newRunner(Config{}, logrus.New())
	reader := sdkmetric.NewPeriodicReader(retainingExporter{Exporter: exporter, runner: r}, sdkmetric.WithProducer(r), sdkmetric.WithInterval(time.Hour))
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	defer func() { _ = provider.Shutdown(context.Background()) }()
	r.health = newHealth(t.Context(), provider.Meter(scopeName))
	b := newBatch(time.Unix(1, 0), time.Unix(0, 0))
	b.gaugeInt("brakebear.observer.sources", "{source}", 7, *attribute.EmptySet())
	b.points = 1
	r.enqueue(t.Context(), b)
	if err := provider.ForceFlush(t.Context()); err == nil {
		t.Fatal("the exporter did not report the partial success")
	}
	_ = provider.ForceFlush(t.Context())
	receiver.mu.Lock()
	defer receiver.mu.Unlock()
	if !slices.Equal(receiver.sources, []int64{7}) {
		t.Fatalf("receiver got %v, want the partly admitted collection exactly once", receiver.sources)
	}
}

func TestPendingCollectionsAreBounded(t *testing.T) {
	h := newHarness(t, nil)
	for i := range 3 {
		b := newBatch(time.Unix(int64(i), 0), time.Unix(0, 0))
		b.gaugeInt("brakebear.observer.sources", "{source}", int64(i), *attribute.EmptySet())
		b.points = maxPendingPoints/2 + 1
		h.runner.enqueue(t.Context(), b)
	}
	if len(h.runner.pending) != 1 || h.runner.pending[0].time.Unix() != 2 {
		t.Fatal("the oldest collections must be dropped first")
	}
	if got := counterTotal(h.export(t)["brakebear.observer.collections.dropped"], "", ""); got != 2 {
		t.Fatalf("dropped=%d", got)
	}
}

func htbQdisc(directPackets uint32) []byte {
	header := make([]byte, 20, 128)
	binary.NativeEndian.PutUint32(header[4:], 1)
	binary.NativeEndian.PutUint32(header[8:], 0x10000)
	binary.NativeEndian.PutUint32(header[12:], 0xffffffff)
	glob := make([]byte, 20)
	binary.NativeEndian.PutUint32(glob, 3)
	binary.NativeEndian.PutUint32(glob[8:], 1)
	binary.NativeEndian.PutUint32(glob[16:], directPackets)
	options := slices.Concat(rtAttr(nl.TCA_HTB_INIT, glob), rtAttr(nl.TCA_HTB_DIRECT_QLEN, []byte{0xe8, 3, 0, 0}))
	return slices.Concat(header, rtAttr(nl.TCA_KIND, []byte("htb\x00")), rtAttr(nl.TCA_OPTIONS, options))
}

func TestHTBDirectPacketsDoNotChangeIdentity(t *testing.T) {
	before, err := parseTC(htbQdisc(0), false)
	if err != nil {
		t.Fatal(err)
	}
	after, err := parseTC(htbQdisc(7), false)
	if err != nil {
		t.Fatal(err)
	}
	if !sameObject(before, after) {
		t.Fatal("the kernel's direct packet count changed the qdisc identity")
	}
	changed := htbQdisc(7)
	changed[len(changed)-20] = 2
	other, err := parseTC(changed, false)
	if err != nil {
		t.Fatal(err)
	}
	if sameObject(before, other) {
		t.Fatal("a changed default class kept the qdisc identity")
	}
}

func TestIFBDirectionIsLogical(t *testing.T) {
	none := map[string]uint64{}
	ifb := kernelObject{key: "link/2", kind: kindLink, index: 2, name: "ifb-eth0", linkKind: scopeIFB, values: none, params: none}
	root := kernelObject{key: "qdisc/2/10000/ffffffff", kind: kindQdisc, index: 2, handle: 0x10000, parent: 0xffffffff, tcKind: kindHTB, values: none}
	class := kernelObject{key: "class/2/10001/10000", kind: kindClass, index: 2, handle: 0x10001, parent: 0x10000, tcKind: kindHTB, values: none}
	s := sampleSnapshot(map[string]*fakeReader{testNamespace: {objects: []kernelObject{ifb, root, class}}})
	for _, p := range s.info {
		if p.name != metricClassifierInfo {
			continue
		}
		if v, _ := p.attrs.Value(keyDirection); v.AsString() != directionReceive {
			t.Fatalf("IFB classifier direction %q", v.AsString())
		}
	}
	for _, src := range s.readers[0].sources {
		if v, _ := src.attrs.Value(keyDirection); src.kind != kindLink && v.AsString() != directionReceive {
			t.Fatalf("IFB %s direction %q", src.kind, v.AsString())
		}
	}
}

func TestSharedNetworkModesAreShared(t *testing.T) {
	modes := map[string]string{"container:" + strings.Repeat("9", 64): attributionShared, scopeHost: attributionShared, modeBridge: attributionDedicated}
	for mode, want := range modes {
		cli := fakeDocker(t, fakeContainer{id: "abc", name: testContainer, mode: mode, pid: os.Getpid})
		snap, err := discover(t.Context(), Config{Services: []ServiceConfig{{ID: "bn", ContainerName: testContainer}}}, cli, nil)
		if err != nil {
			t.Fatal(err)
		}
		got := ""
		for _, p := range snap.info {
			if v, ok := p.attrs.Value("brakebear.service.attribution"); ok {
				got = v.AsString()
			}
		}
		if got != want {
			t.Fatalf("network mode %s: attribution %s, want %s", mode, got, want)
		}
		snap.Close()
	}
}
