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
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/docker/docker/client"

	dockertypes "github.com/docker/docker/api/types/container"
	"github.com/sirupsen/logrus"
	"github.com/vishvananda/netlink/nl"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

func attribute(kind int, b []byte) []byte { return nl.NewRtAttr(kind, b).Serialize() }

const (
	fixtureBeaconPath = "/beacon"
	fixtureInterface  = "eth0"
)

func TestRawStatsPresenceAndWidth(t *testing.T) {
	header := make([]byte, 20)
	binary.NativeEndian.PutUint32(header[4:], 1)
	basic := make([]byte, 12)
	binary.NativeEndian.PutUint64(basic, ^uint64(0))
	binary.NativeEndian.PutUint32(basic[8:], 0)
	data := append(append([]byte{}, header...), attribute(nl.TCA_KIND, []byte("htb\x00"))...)
	data = append(data, attribute(nl.TCA_STATS2, attribute(nl.TCA_STATS_BASIC, basic))...)
	object, err := parseTC(data, true)
	if err != nil {
		t.Fatal(err)
	}
	if object.values["bytes"].value != ^uint64(0) || object.values[wirePackets].width != 32 {
		t.Fatal("precision lost")
	}
	if _, exists := object.values[wireDrops]; exists {
		t.Fatal("missing queue became zero")
	}
	queue := make([]byte, 20)
	data = append(append([]byte{}, header...), attribute(nl.TCA_STATS2, attribute(nl.TCA_STATS_QUEUE, queue))...)
	object, err = parseTC(data, false)
	if err != nil {
		t.Fatal(err)
	}
	if value, ok := object.values[wireDrops]; !ok || value.value != 0 {
		t.Fatal("observed zero lost")
	}
}

func TestExactContainerSelection(t *testing.T) {
	containers := []dockertypes.Summary{
		{ID: strings.Repeat("1", 64), Names: []string{"/beacon-extra"}},
		{ID: strings.Repeat("2", 64), Names: []string{fixtureBeaconPath}},
	}
	ids := exactCandidates(containers, wireBeacon, "")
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
	sel, ok := decodeSelector(b, "ipv4").(map[string]any)
	if !ok {
		t.Fatal("missing selector")
	}
	if sel["cidr"] != "10.0.0.0/8" || sel["address_field"] != "destination" {
		t.Fatal(sel)
	}
	b[1] = 1
	if objectKind(decodeSelector(b, "ipv4")) != wireUnsupported {
		t.Fatal("extra offset ignored")
	}
}

//nolint:gocognit,gocyclo,cyclop,funlen,maintidx,lll // Keep the bounded wire/lifecycle transition and its failure paths together.
func TestKernelReadOnlyAndCapture(t *testing.T) {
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
	command("ip", wireLink, "add", "bbtest", "type", "dummy")
	command("ip", wireLink, "set", "bbtest", "txqueuelen", "32", "up")
	command("tc", wireQdisc, "add", "dev", "bbtest", "root", "handle", "1:", wireHtb, "default", "1")
	command("tc", wireClass, "add", "dev", "bbtest", "parent", "1:", "classid", "1:1", wireHtb, "rate", "10mbit", "ceil", "20mbit", "burst", "8000b", "cburst", "16000b")
	command("tc", wireClass, "add", "dev", "bbtest", "parent", "1:", "classid", "1:2", wireHtb, "rate", "100mbit")
	command("tc", wireQdisc, "add", "dev", "bbtest", "parent", "1:1", "handle", "10:", wirePFIFO, "limit", "20")
	command(
		"tc",
		"filter",
		"add",
		"dev",
		"bbtest",
		"parent",
		"1:",
		"protocol",
		"ip",
		"prio",
		"1",
		"u32",
		"match",
		"ip",
		"dst",
		"10.0.0.0/8",
		"flowid",
		"1:2",
	)
	path := "/proc/self/task/" + strconv.Itoa(unix.Gettid()) + "/ns/net"
	before := command("tc", "-j", wireQdisc, "show", "dev", "bbtest")
	reader, err := openKernel(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	objects, err := reader.Read(time.Now().Add(100 * time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, o := range objects {
		if o.kind == wireClass && o.handle == 0x10001 {
			for _, p := range o.params {
				if p.Name == "rate_bps" && p.Value == "10000000" {
					found = true
				}
			}
		}
	}
	if !found {
		t.Fatalf("missing exact rate: %+v", objects)
	}
	readback := map[string]string{}
	for _, o := range objects {
		if o.kind == wireClass && o.handle == 0x10001 || o.kind == wireLink || o.kind == wireQdisc && o.tcKind == wirePFIFO {
			for _, p := range o.params {
				readback[p.Name] = p.Value
			}
		}
	}
	for name, want := range map[string]string{"burst_bytes": "8000", "cburst_bytes": "16000", "queue_limit_packets": "20", "tx_queue_len_packets": "32"} {
		if readback[name] != want {
			t.Fatalf("%s readback=%s want=%s", name, readback[name], want)
		}
	}
	clock := NewClock()
	cfg := Config{
		Enabled:        true,
		CollectOnly:    true,
		HostID:         "integration-host",
		Network:        "integration",
		Revision:       "test",
		HostNamespace:  path,
		HostInterfaces: []string{"bbtest"},
	}
	process := uuidString()
	data, err := contextBase(cfg, clock, process)
	if err != nil {
		t.Fatal(err)
	}
	id, n, err := namespaceIdentity(path)
	if err != nil {
		t.Fatal(err)
	}
	n.IsHost = true
	data.Namespaces = append(data.Namespaces, n)
	nr := &namespaceReader{id: id, reader: reader, objects: map[string]kernelObject{}, sourceKeys: map[string]string{}}
	snap := &snapshot{data: data, readers: []*namespaceReader{nr}}
	snap.addObjects(nr, objects, names([]string{"bbtest"}), true, clock.Point())
	snap.data.ObservedAt = clock.Point()
	snap.activeFrom = parseNS(snap.data.ObservedAt.MonoNS)
	h := NewHealth()
	transport := &testTransport{}
	exporter, err := NewExporter(cfg.HostID, transport, h)
	if err != nil {
		t.Fatal(err)
	}
	r := &Runner{cfg: cfg, clock: clock, process: process, health: h, exporter: exporter, log: logrus.New()}
	ce := r.event(ContextEvent, uuidString(), snap.data, snap.data.ObservedAt)
	if !exporter.Enqueue(ce, ce) {
		t.Fatal("context schema rejected")
	}
	window := &windowBuffer{seq: 0, start: clock.Point(), observations: []Observation{}}
	for tick := int64(1); tick < 9; tick++ {
		time.Sleep(time.Duration(max(int64(0), tick*TickNS-clock.Mono())))
		observations, changed := r.poll(t.Context(), snap)
		if changed {
			t.Fatal("unexpected generation change")
		}
		window.observations = append(window.observations, observations...)
	}
	time.Sleep(time.Duration(max(int64(0), WindowNS-clock.Mono())))
	r.flush(window, snap, ce, WindowNS, clock.Point())
	if len(exporter.queue) < 2 {
		t.Fatal("no conformant sample event")
	}
	if dir := os.Getenv("BRAKEBEAR_CAPTURE_DIR"); dir != "" {
		if err = os.MkdirAll(dir, 0o700); err != nil { //nolint:gosec // Operator-selected capture path.
			t.Fatal(err)
		}
		events := make([]Event, 0, len(exporter.queue))
		for i, q := range exporter.queue {
			events = append(events, q.event)
			capture := filepath.Join(dir, "request-"+decimal(uint64(i))+".pb")
			if err = os.WriteFile(capture, q.wire, 0o600); err != nil { //nolint:gosec // Operator-selected capture path.
				t.Fatal(err)
			}
		}
		b, err := json.MarshalIndent(events, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(dir, "normalized.json"), b, 0o600); err != nil { //nolint:gosec // Operator-selected capture path.
			t.Fatal(err)
		}
	}
	if after := command("tc", "-j", wireQdisc, "show", "dev", "bbtest"); after != before {
		t.Fatalf("read-only observation altered shaping: %s %s", before, after)
	}
	command("tc", wireClass, "change", "dev", "bbtest", "parent", "1:", "classid", "1:1", wireHtb, "rate", "11mbit")
	changed, err := reader.Changed()
	if err != nil || !changed {
		t.Fatal("configuration change not observed", err)
	}
}

//nolint:gocyclo,cyclop,funlen // Keep the bounded wire/lifecycle transition and its failure paths together.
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
			value = []map[string]any{{"Id": first, "Names": []string{fixtureBeaconPath}}, {"Id": second, "Names": []string{"/execution"}}}
		case strings.Contains(r.URL.Path, "/containers/"):
			id, name := first, fixtureBeaconPath
			if strings.Contains(r.URL.Path, second) {
				id, name = second, "/execution"
			}
			value = map[string]any{
				"Id":         id,
				"Name":       name,
				"Image":      imageID,
				"State":      map[string]any{"Pid": os.Getpid(), "StartedAt": "2026-12-01T00:00:00Z"},
				"Config":     map[string]any{"Image": "fixture:mutable", "Env": []string{"SECRET=do-not-export"}},
				"HostConfig": map[string]any{"NetworkMode": wireHost},
			}
		case strings.Contains(r.URL.Path, "/images/"):
			value = map[string]any{
				"Id":           imageID,
				"Architecture": "arm64",
				"RepoDigests":  []string{},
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
		HostID:         "fixture-host",
		Network:        "fixture-net",
		Revision:       fixtureName,
		SelfContainer:  wireBeacon,
		HostNamespace:  "/proc/1/ns/net",
		HostInterfaces: []string{fixtureInterface},
		Services: []ServiceConfig{
			{ID: "bn", NodeID: "node1", Role: wireBeacon, ContainerName: wireBeacon, Interfaces: []string{fixtureInterface}},
			{ID: "el", NodeID: "node1", Role: wireExecution, ContainerName: wireExecution, Interfaces: []string{fixtureInterface}},
		},
	}
	clock := NewClock()
	process := uuidString()
	snap, err := discover(t.Context(), cfg, clock, process, cli)
	if err != nil {
		t.Fatal(err)
	}
	defer snap.Close()
	if len(snap.data.Namespaces) != 1 || len(snap.readers) != 1 || len(snap.data.Containers) != 2 {
		t.Fatal("shared namespace not deduplicated")
	}
	for _, service := range snap.data.Services {
		if service.Attribution != "shared_namespace" || service.Resolution != "resolved" {
			t.Fatal("false dedicated attribution")
		}
	}
	if snap.data.CollectorContainerID != first || snap.data.CollectorImage.ImageConfigDigest != imageID ||
		snap.data.CollectorImage.RepoDigestsStatus != wireObserved ||
		len(snap.data.CollectorImage.RepoDigests) != 0 {
		t.Fatal("runtime image identity lost")
	}
	raw, err := json.Marshal(snap.data)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "do-not-export") {
		t.Fatal("inspect secrets leaked")
	}
	validator, err := newValidator()
	if err != nil {
		t.Fatal(err)
	}
	event := Event{
		SchemaVersion:   "eth.telemetry/0.3",
		EventName:       ContextEvent,
		NodeID:          "infra/fixture-host",
		ServiceName:     wireBrakebearObserver,
		ProcessID:       process,
		EventSeq:        0,
		ContextID:       uuidString(),
		TimestampUnixNS: snap.data.ObservedAt.UnixNS,
		Mode:            "production",
		Data:            snap.data,
	}
	if _, err = validateRecord(validator, event); err != nil {
		t.Fatal(err)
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

func BenchmarkKernelPoll(b *testing.B) {
	if os.Getenv("BRAKEBEAR_LINUX_INTEGRATION") != "1" {
		b.Skip("disposable Linux namespace required")
	}
	reader, err := openKernel("/proc/self/ns/net")
	if err != nil {
		b.Fatal(err)
	}
	defer reader.Close()
	objects, err := reader.Read(time.Now().Add(time.Second))
	if err != nil {
		b.Fatal(err)
	}
	c := NewClock()
	s := sampleSnapshot(c, &fakeReader{objects: objects})
	s.readers[0].reader = reader
	r := &Runner{clock: c, health: NewHealth(), log: logrus.New()}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, changed := r.poll(b.Context(), s); changed {
			b.Fatal("kernel polling lost continuity; benchmark invalid")
		}
	}
}
