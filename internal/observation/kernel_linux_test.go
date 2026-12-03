//go:build linux

//nolint:paralleltest // Tests include process environment and namespace lifecycle transitions.
package observation

import (
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	dockertypes "github.com/docker/docker/api/types/container"
	"github.com/docker/docker/client"
	"github.com/sirupsen/logrus"
	"github.com/vishvananda/netlink/nl"
	"github.com/vishvananda/netns"
	otelattr "go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"golang.org/x/sys/unix"
)

func rtAttr(kind int, b []byte) []byte { return nl.NewRtAttr(kind, b).Serialize() }

func TestRawStatsPresence(t *testing.T) {
	header := make([]byte, 20)
	binary.NativeEndian.PutUint32(header[4:], 1)
	basic := make([]byte, 12)
	binary.NativeEndian.PutUint64(basic, ^uint64(0))
	data := append(append([]byte{}, header...), rtAttr(nl.TCA_KIND, []byte("htb\x00"))...)
	data = append(data, rtAttr(nl.TCA_STATS2, rtAttr(nl.TCA_STATS_BASIC, basic))...)
	object, err := parseTC(data, true)
	if err != nil {
		t.Fatal(err)
	}
	if object.values[valueBytes] != ^uint64(0) {
		t.Fatal("precision lost")
	}
	if _, exists := object.values[valueDrops]; exists {
		t.Fatal("missing queue became zero")
	}
	queue := make([]byte, 20)
	data = append(append([]byte{}, header...), rtAttr(nl.TCA_STATS2, rtAttr(nl.TCA_STATS_QUEUE, queue))...)
	object, err = parseTC(data, false)
	if err != nil {
		t.Fatal(err)
	}
	if value, ok := object.values[valueDrops]; !ok || value != 0 {
		t.Fatal("observed zero lost")
	}
}

func TestExactContainerSelection(t *testing.T) {
	containers := []dockertypes.Summary{
		{ID: strings.Repeat("1", 64), Names: []string{"/beacon-extra"}},
		{ID: strings.Repeat("2", 64), Names: []string{"/" + testContainer}},
	}
	ids := exactCandidates(containers, testContainer, "")
	if len(ids) != 1 || ids[0] != strings.Repeat("2", 64) {
		t.Fatal("prefix accepted")
	}
	if len(exactCandidates(containers, "bea", "")) != 0 {
		t.Fatal("prefix accepted")
	}
}

func TestU32PrefixAndExtraChecks(t *testing.T) {
	b := make([]byte, 32)
	b[0] = 1
	b[2] = 1
	binary.BigEndian.PutUint32(b[16:], 0xff000000)
	binary.BigEndian.PutUint32(b[20:], 0x0a000000)
	binary.NativeEndian.PutUint32(b[24:], 16)
	if kind, field, cidr := decodeSelector(b, "ipv4"); kind != "prefix" || cidr != "10.0.0.0/8" || field != "destination" {
		t.Fatal(kind, field, cidr)
	}
	b[1] = 1
	if kind, _, _ := decodeSelector(b, "ipv4"); kind != unsupported {
		t.Fatal("extra offset ignored")
	}
}

//nolint:funlen,gocyclo,cyclop // One disposable namespace exercised end to end.
func TestKernelReadOnlyMetrics(t *testing.T) {
	if os.Getenv("BRAKEBEAR_LINUX_INTEGRATION") != "1" {
		t.Skip("requires disposable Linux container with NET_ADMIN,SYS_ADMIN and iproute2")
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	original, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = original.Close() }()
	isolated, err := netns.New()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = isolated.Close() }()
	defer func() {
		if err := netns.Set(original); err != nil {
			t.Fatal(err)
		}
	}()
	command := func(args ...string) string {
		t.Helper()
		b, e := exec.CommandContext(t.Context(), args[0], args[1:]...).CombinedOutput() //nolint:gosec // Fixed test commands in an isolated namespace.
		if e != nil {
			t.Fatalf("%v: %v %s", args, e, b)
		}
		return string(b)
	}
	command("ip", "link", "add", "bbtest", "type", "dummy")
	command("ip", "link", "set", "bbtest", "txqueuelen", "32", "up")
	command("tc", "qdisc", "add", "dev", "bbtest", "root", "handle", "1:", kindHTB, "default", "1")
	command("tc", "class", "add", "dev", "bbtest", "parent", "1:", "classid", "1:1", kindHTB,
		"rate", "10mbit", "ceil", "20mbit", "burst", "8000b", "cburst", "16000b")
	command("tc", "class", "add", "dev", "bbtest", "parent", "1:", "classid", "1:2", kindHTB, "rate", "100mbit")
	command("tc", "qdisc", "add", "dev", "bbtest", "parent", "1:1", "handle", "10:",
		"netem", "delay", "20ms", "5ms", "loss", "1%")
	command("tc", "qdisc", "add", "dev", "bbtest", "parent", "1:2", "handle", "20:", kindPFIFO, "limit", "20")
	command("tc", "filter", "add", "dev", "bbtest", "parent", "1:", "protocol", "ip", "prio", "1",
		"u32", "match", "ip", "dst", "10.0.0.0/8", "flowid", "1:2")
	path := "/proc/self/task/" + strconv.Itoa(unix.Gettid()) + "/ns/net"
	before := command("tc", "-j", "qdisc", "show", "dev", "bbtest") + command("tc", "-j", "class", "show", "dev", "bbtest")
	reader, err := openKernel(path)
	if err != nil {
		t.Fatal(err)
	}
	objects, err := reader.Read(time.Now().Add(100 * time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	id, err := namespaceID(path)
	if err != nil {
		t.Fatal(err)
	}
	s := &snapshot{infoDue: true}
	nr := &namespaceReader{id: id, reader: reader, objects: map[string]kernelObject{}}
	s.readers = append(s.readers, nr)
	s.addObjects(nr, objects, names([]string{"bbtest"}), true, "")
	h := newHarness(t, s)
	m := h.collect(t)
	for name, want := range map[string]int64{
		"brakebear.class.rate": 10_000_000, "brakebear.class.ceil": 20_000_000, "brakebear.class.burst": 8000,
		"brakebear.class.cburst": 16000, "brakebear.qdisc.limit": 1000, "brakebear.link.tx_queue_len": 32,
	} {
		g, _ := m[name].Data.(metricdata.Gauge[int64])
		found := false
		for _, p := range g.DataPoints {
			found = found || p.Value == want
		}
		if !found {
			t.Fatalf("%s readback %+v, want %d", name, g.DataPoints, want)
		}
	}
	delay, _ := m["brakebear.netem.delay"].Data.(metricdata.Gauge[float64])
	if len(delay.DataPoints) != 1 || delay.DataPoints[0].Value != 0.02 {
		t.Fatalf("netem delay %+v", delay.DataPoints)
	}
	rules := 0
	info, _ := m["brakebear.classifier.info"].Data.(metricdata.Gauge[int64])
	for _, p := range info.DataPoints {
		cidr, _ := p.Attributes.Value("brakebear.rule.cidr")
		target, _ := p.Attributes.Value("brakebear.rule.target")
		if cidr.AsString() == "10.0.0.0/8" && target.AsString() == "1:2" {
			rules++
		}
	}
	if rules != 1 {
		t.Fatalf("classifier rule missing: %+v", info.DataPoints)
	}
	if len(sumPoints(m["brakebear.qdisc.sent"])) < 3 || len(sumPoints(m["brakebear.link.io"])) != 2 {
		t.Fatal("counters missing")
	}
	if after := command("tc", "-j", "qdisc", "show", "dev", "bbtest") + command("tc", "-j", "class", "show", "dev", "bbtest"); after != before {
		t.Fatalf("read-only observation altered shaping: %s %s", before, after)
	}
	command("tc", "class", "change", "dev", "bbtest", "parent", "1:", "classid", "1:1", kindHTB, "rate", "11mbit")
	h.collect(t)
	if !nr.invalid {
		t.Fatal("configuration change not observed")
	}
}

//nolint:gocyclo,cyclop // Fake Docker API for one shared-namespace topology.
func TestDiscoverySharedNamespaceAndRuntimeImage(t *testing.T) {
	if os.Getenv("BRAKEBEAR_LINUX_INTEGRATION") != "1" {
		t.Skip("requires disposable namespace permissions")
	}
	imageID := "sha256:" + strings.Repeat("a", 64)
	first, second := strings.Repeat("1", 64), strings.Repeat("2", 64)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		var value any
		switch {
		case strings.HasSuffix(r.URL.Path, "/containers/json"):
			value = []map[string]any{{"Id": first, "Names": []string{"/" + testContainer}}, {"Id": second, "Names": []string{"/execution"}}}
		case strings.Contains(r.URL.Path, "/containers/"):
			id, name := first, "/"+testContainer
			if strings.Contains(r.URL.Path, second) {
				id, name = second, "/execution"
			}
			value = map[string]any{
				"Id":         id,
				"Name":       name,
				"Image":      imageID,
				"State":      map[string]any{"Pid": os.Getpid(), "StartedAt": "2026-12-01T00:00:00Z"},
				"Config":     map[string]any{"Image": "fixture:mutable", "Env": []string{"SECRET=do-not-export"}},
				"HostConfig": map[string]any{"NetworkMode": scopeHost},
			}
		case strings.Contains(r.URL.Path, "/images/"):
			value = map[string]any{
				"Id":           imageID,
				"Architecture": "arm64",
				"RepoDigests":  []string{"fixture@sha256:" + strings.Repeat("b", 64)},
				"Config": map[string]any{
					"Labels": map[string]any{"org.opencontainers.image.revision": "immutable-fixture-revision", "secret": "do-not-export"},
				},
			}
		default:
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		if err := json.NewEncoder(w).Encode(value); err != nil {
			t.Error(err)
		}
	}))
	defer server.Close()
	cli, err := client.NewClientWithOpts(client.WithHost("tcp://"+strings.TrimPrefix(server.URL, "http://")), client.WithVersion("1.47"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cli.Close() }()
	cfg := Config{
		Enabled:        true,
		CollectOnly:    true,
		SelfContainer:  testContainer,
		HostNamespace:  "/proc/1/ns/net",
		HostInterfaces: []string{"lo"},
		Services: []ServiceConfig{
			{ID: "bn", ContainerName: testContainer, Interfaces: []string{"lo"}},
			{ID: "el", ContainerName: "execution", Interfaces: []string{"lo"}},
		},
	}
	snap, err := discover(t.Context(), cfg, cli, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer snap.Close()
	if len(snap.readers) != 1 {
		t.Fatal("shared namespace not deduplicated")
	}
	services := 0
	var encodedInfo strings.Builder
	for _, p := range snap.info {
		encodedInfo.WriteString(p.attrs.Encoded(otelattr.DefaultEncoder()) + "\n")
		if p.name != "brakebear.service.info" {
			continue
		}
		services++
		attribution, _ := p.attrs.Value("brakebear.service.attribution")
		resolution, _ := p.attrs.Value("brakebear.service.resolution")
		image, _ := p.attrs.Value("container.image.id")
		revision, _ := p.attrs.Value("brakebear.image.revision")
		if attribution.AsString() != "shared_namespace" || resolution.AsString() != statusResolved || image.AsString() != imageID ||
			revision.AsString() != "immutable-fixture-revision" {
			t.Fatalf("service mapping lost: %s", p.attrs.Encoded(otelattr.DefaultEncoder()))
		}
	}
	encoded := encodedInfo.String()
	if services != 2 || !strings.Contains(encoded, "brakebear.image.repo_digests=fixture@sha256:") {
		t.Fatalf("service info incomplete: %s", encoded)
	}
	if strings.Contains(encoded, "do-not-export") {
		t.Fatal("inspect secrets leaked")
	}
}

func BenchmarkKernelCollect(b *testing.B) {
	if os.Getenv("BRAKEBEAR_LINUX_INTEGRATION") != "1" {
		b.Skip("disposable Linux namespace required")
	}
	reader, err := openKernel("/proc/self/ns/net")
	if err != nil {
		b.Fatal(err)
	}
	objects, err := reader.Read(time.Now().Add(time.Second))
	if err != nil {
		b.Fatal(err)
	}
	s := &snapshot{}
	nr := &namespaceReader{id: "ns-bench", reader: reader, objects: map[string]kernelObject{}}
	s.readers = append(s.readers, nr)
	s.addObjects(nr, objects, nil, false, "")
	r := newRunner(Config{}, logrus.New())
	r.health = newHealth(b.Context(), sdkmetric.NewMeterProvider().Meter(scopeName))
	r.current = s
	b.ReportAllocs()
	for b.Loop() {
		if _, err := r.Produce(b.Context()); err != nil || nr.invalid {
			b.Fatal("kernel collection lost continuity; benchmark invalid")
		}
	}
}
