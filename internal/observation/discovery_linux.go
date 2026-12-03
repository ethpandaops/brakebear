//go:build linux

package observation

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"
	"syscall"
	"time"

	dockertypes "github.com/docker/docker/api/types/container"
	"github.com/docker/docker/client"
	"go.opentelemetry.io/otel/attribute"
)

const (
	statusUnavailable  = "unavailable"
	statusPartial      = "partial"
	statusComplete     = "complete"
	statusResolved     = "resolved"
	directionReceive   = "receive"
	directionTransmit  = "transmit"
	kindHTB            = "htb"
	kindIngress        = "ingress"
	kindPFIFO          = "pfifo"
	kindBFIFO          = "bfifo"
	scopeIFB           = "ifb"
	scopeHost          = "host"
	selectorAll        = "all"
	valueRxBytes       = "rx_bytes"
	valueRxPackets     = "rx_packets"
	valueRxErrors      = "rx_errors"
	valueRxDropped     = "rx_dropped"
	valueTxBytes       = "tx_bytes"
	valueTxPackets     = "tx_packets"
	valueTxErrors      = "tx_errors"
	valueTxDropped     = "tx_dropped"
	valueBytes         = "bytes"
	valuePackets       = "packets"
	valueDrops         = "drops"
	valueOverlimits    = "overlimits"
	valueRequeues      = "requeues"
	valueBacklog       = "backlog"
	valueQlen          = "qlen"
	metricObserverInfo = "brakebear.observer.info"
	metricClassRate    = "brakebear.class.rate"
	metricTxQueueLen   = "brakebear.link.tx_queue_len"

	kindLink  = "link"
	kindQdisc = "qdisc"
	kindClass = "class"

	paramTxQueueLen   = "tx_queue_len"
	paramRate         = "rate"
	paramCeil         = "ceil"
	paramQuantum      = "quantum"
	paramBurst        = "burst"
	paramCburst       = "cburst"
	paramLimitPackets = "limit_packets"
	paramLimitBytes   = "limit_bytes"
	paramLoss         = "loss"
	paramDelay        = "delay"
	paramJitter       = "jitter"

	netemLatency64 = 10
	netemJitter64  = 11

	MaxSources    = 64
	maxInterfaces = 32

	keyNetns     = attribute.Key("brakebear.netns.id")
	keyInterface = attribute.Key("network.interface.name")
	keyDirection = attribute.Key("network.io.direction")
)

type namespaceReader struct {
	id           string
	invalid      bool
	readFailures int
	reader       kernelReading
	objects      map[string]kernelObject
	sources      []*source
}

type source struct {
	key       string
	kind      string
	attrs     attribute.Set
	rx, tx    attribute.Set
	start     time.Time
	configDue bool
}

type infoPoint struct {
	name  string
	attrs attribute.Set
}

type snapshot struct {
	readers     []*namespaceReader
	info        []infoPoint
	fingerprint string
	interfaces  int
	sources     int
	excluded    int
	infoDue     bool
}

type iface struct {
	index        int
	name         string
	attrs        []attribute.KeyValue
	kind, scope  string
	redirectFrom string
}

func (s *snapshot) Close() {
	for _, r := range s.readers {
		r.reader.Close()
	}
}

func exactCandidates(containers []dockertypes.Summary, name, id string) []string {
	result := []string{}
	for _, c := range containers {
		match := id != "" && c.ID == id
		if name != "" {
			for _, n := range c.Names {
				if strings.TrimPrefix(n, "/") == strings.TrimPrefix(name, "/") {
					match = true
				}
			}
		}
		if match {
			result = append(result, c.ID)
		}
	}
	sort.Strings(result)
	return result
}

func networkMode(mode string) string {
	switch {
	case mode == scopeHost || mode == "none":
		return mode
	case mode == "bridge" || mode == "default":
		return "bridge"
	case strings.HasPrefix(mode, "container:"):
		return "shared_container"
	default:
		return "other"
	}
}

func containerAttributes(ctx context.Context, cli *client.Client, info dockertypes.InspectResponse) []attribute.KeyValue {
	attrs := []attribute.KeyValue{
		attribute.String("container.id", info.ID),
		attribute.String("container.name", strings.TrimPrefix(info.Name, "/")),
		attribute.String("brakebear.container.network_mode", networkMode(string(info.HostConfig.NetworkMode))),
	}
	if started, err := time.Parse(time.RFC3339Nano, info.State.StartedAt); err == nil {
		attrs = append(attrs, attribute.Int64("brakebear.container.started_unix_ns", started.UnixNano()))
	}
	optional := func(key, value string) {
		if value != "" {
			attrs = append(attrs, attribute.String(key, value))
		}
	}
	optional("container.image.id", info.Image)
	optional("container.image.name", info.Config.Image)
	image, err := cli.ImageInspect(ctx, info.Image)
	if err != nil {
		return attrs
	}
	optional("brakebear.image.architecture", image.Architecture)
	if image.Config != nil {
		optional("brakebear.image.revision", image.Config.Labels["org.opencontainers.image.revision"])
	}
	digests := image.RepoDigests
	if len(digests) > 8 {
		digests = digests[:8]
	}
	optional("brakebear.image.repo_digests", strings.Join(digests, ","))
	return attrs
}

func usableInspect(info dockertypes.InspectResponse) bool {
	return info.ContainerJSONBase != nil && info.State != nil && info.State.Pid > 0 && info.Config != nil && info.HostConfig != nil
}

type resolvedService struct {
	attrs     []attribute.KeyValue
	netns     string
	container string
}

//nolint:gocognit,gocyclo,cyclop,funlen // Reconcile one bounded topology snapshot.
func discover(ctx context.Context, cfg Config, cli *client.Client, observer []attribute.KeyValue) (*snapshot, error) {
	s := &snapshot{infoDue: true}
	success := false
	defer func() {
		if !success {
			s.Close()
		}
	}()
	namespaces, hostInterfaces, monitor := statusComplete, "not_configured", "available"
	containers, err := cli.ContainerList(ctx, dockertypes.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("discover: %w", err)
	}
	mode := "shape_and_collect"
	if cfg.CollectOnly {
		mode = "collect_only"
	}
	observer = append(slices.Clone(observer), attribute.String("brakebear.observer.mode", mode))
	if cfg.SelfContainer != "" {
		if ids := exactCandidates(containers, cfg.SelfContainer, ""); len(ids) == 1 {
			if info, e := cli.ContainerInspect(ctx, ids[0]); e == nil && usableInspect(info) {
				observer = append(observer, containerAttributes(ctx, cli, info)...)
			}
		}
	}
	paths := map[string]string{}
	selected := map[string]map[string]bool{}
	hostID := ""
	if cfg.HostNamespace != "" {
		id, e := namespaceID(cfg.HostNamespace)
		if e != nil {
			return nil, fmt.Errorf("host namespace: %w", e)
		}
		hostID = id
		paths[id] = cfg.HostNamespace
		selected[id] = names(cfg.HostInterfaces)
		observer = append(observer, attribute.String("brakebear.host.netns.id", id))
	}
	owners := map[string][]string{}
	services := make([]resolvedService, 0, len(cfg.Services))
	for _, selection := range cfg.Services {
		kind, reference := "exact_name", selection.ContainerName
		if selection.ContainerID != "" {
			kind, reference = "container_id", selection.ContainerID
		}
		svc := resolvedService{attrs: []attribute.KeyValue{
			attribute.String("brakebear.service.id", selection.ID),
			attribute.String("brakebear.service.selector.kind", kind),
			attribute.String("brakebear.service.selector", reference),
		}}
		resolution := "absent"
		ids := exactCandidates(containers, selection.ContainerName, selection.ContainerID)
		if len(ids) > 1 {
			resolution = "ambiguous"
		}
		if len(ids) == 1 {
			resolution = statusUnavailable
			info, e := cli.ContainerInspect(ctx, ids[0])
			if e == nil && usableInspect(info) {
				path := fmt.Sprintf("/proc/%d/ns/net", info.State.Pid)
				if id, e := namespaceID(path); e == nil {
					resolution = statusResolved
					svc.netns = id
					svc.container = strings.TrimPrefix(info.Name, "/")
					svc.attrs = append(svc.attrs, keyNetns.String(id))
					svc.attrs = append(svc.attrs, containerAttributes(ctx, cli, info)...)
					owners[id] = append(owners[id], svc.container)
					if _, exists := paths[id]; !exists {
						paths[id] = path
						selected[id] = names(selection.Interfaces)
					} else {
						for name := range names(selection.Interfaces) {
							selected[id][name] = true
						}
					}
				}
			}
		}
		if resolution != statusResolved {
			namespaces = statusPartial
		}
		svc.attrs = append(svc.attrs, attribute.String("brakebear.service.resolution", resolution))
		services = append(services, svc)
	}
	if len(paths) > 16 {
		return nil, errors.New("namespace bound exceeded")
	}
	for _, svc := range services {
		attribution := "unknown"
		if svc.netns != "" {
			attribution = "dedicated_namespace"
			if len(owners[svc.netns]) > 1 || svc.netns == hostID {
				attribution = "shared_namespace"
			}
		}
		attrs := append(slices.Clone(svc.attrs), attribute.String("brakebear.service.attribution", attribution))
		s.info = append(s.info, infoPoint{"brakebear.service.info", attribute.NewSet(attrs...)})
	}
	ids := make([]string, 0, len(paths))
	for id := range paths {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	found := map[string]bool{}
	for _, id := range ids {
		if id == hostID && len(selected[id]) == 0 {
			continue
		}
		reader, e := openKernel(paths[id])
		if e != nil {
			namespaces, monitor = statusPartial, statusUnavailable
			continue
		}
		nr := &namespaceReader{id: id, reader: reader, objects: map[string]kernelObject{}}
		s.readers = append(s.readers, nr)
		objects, e := reader.Read(time.Now().Add(100 * time.Millisecond))
		if e != nil {
			namespaces = statusPartial
			continue
		}
		owner := ""
		if id != hostID && len(owners[id]) == 1 {
			owner = owners[id][0]
		}
		for _, name := range s.addObjects(nr, objects, selected[id], id == hostID, owner) {
			if id == hostID {
				found[name] = true
			}
		}
	}
	if len(cfg.HostInterfaces) > 0 {
		hostInterfaces = statusComplete
		for _, name := range cfg.HostInterfaces {
			if !found[name] {
				hostInterfaces = statusPartial
			}
		}
	}
	if s.excluded > 0 {
		namespaces = statusPartial
	}
	observer = append(observer,
		attribute.String("brakebear.discovery.namespaces", namespaces),
		attribute.String("brakebear.discovery.host_interfaces", hostInterfaces),
		attribute.String("brakebear.discovery.change_monitor", monitor),
	)
	s.info = append(s.info, infoPoint{metricObserverInfo, attribute.NewSet(observer...)})
	s.fingerprint = s.identity()
	success = true
	return s, nil
}

func (s *snapshot) identity() string {
	parts := []string{}
	for _, p := range s.info {
		parts = append(parts, p.name+"{"+p.attrs.Encoded(attribute.DefaultEncoder())+"}")
	}
	for _, nr := range s.readers {
		for _, src := range nr.sources {
			parts = append(parts, src.key+"{"+src.attrs.Encoded(attribute.DefaultEncoder())+src.rx.Encoded(attribute.DefaultEncoder())+"}")
		}
	}
	sort.Strings(parts)
	return strings.Join(parts, "\n")
}

func namespaceID(path string) (string, error) {
	var stat syscall.Stat_t
	if err := syscall.Stat(path, &stat); err != nil {
		return "", fmt.Errorf("namespaceID: %w", err)
	}
	return fmt.Sprintf("ns-%x-%x", stat.Dev, stat.Ino), nil
}

func bootID() string {
	b, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func names(values []string) map[string]bool {
	out := map[string]bool{}
	for _, v := range values {
		out[v] = true
	}
	return out
}

func trafficDirection(scope, tcKind string) string {
	if scope == scopeIFB || tcKind == kindIngress || tcKind == "clsact" {
		return directionReceive
	}
	return directionTransmit
}

//nolint:gocyclo,cyclop,funlen // Build interface and source descriptors with explicit bounds in one pass.
func (s *snapshot) addObjects(nr *namespaceReader, objects []kernelObject, selected map[string]bool, host bool, owner string) []string {
	ifaces := map[int]*iface{}
	found := []string{}
	for _, o := range objects {
		if o.kind != kindLink || o.name == "lo" {
			continue
		}
		if len(selected) > 0 && !selected[o.name] && o.linkKind != scopeIFB {
			continue
		}
		if s.interfaces >= maxInterfaces {
			s.excluded++
			continue
		}
		scope := "container"
		if host {
			scope = scopeHost
		}
		if o.linkKind == scopeIFB {
			scope = scopeIFB
		}
		attrs := []attribute.KeyValue{keyNetns.String(nr.id), keyInterface.String(o.name), attribute.String("brakebear.interface.scope", scope)}
		if owner != "" {
			attrs = append(attrs, attribute.String("container.name", owner))
		}
		ifaces[o.index] = &iface{index: o.index, name: o.name, attrs: attrs, kind: o.linkKind, scope: scope}
		found = append(found, o.name)
		s.interfaces++
	}
	for _, o := range objects {
		ifc, ok := ifaces[o.index]
		if !ok {
			continue
		}
		if s.sources >= MaxSources {
			s.excluded++
			continue
		}
		src := &source{key: o.key, kind: o.kind, configDue: true}
		if o.kind == kindLink {
			src.attrs = attribute.NewSet(ifc.attrs...)
			src.rx = attribute.NewSet(append(slices.Clone(ifc.attrs), keyDirection.String(directionReceive))...)
			src.tx = attribute.NewSet(append(slices.Clone(ifc.attrs), keyDirection.String(directionTransmit))...)
		} else {
			src.attrs = attribute.NewSet(append(slices.Clone(ifc.attrs),
				attribute.String("brakebear.tc.kind", o.tcKind),
				attribute.String("brakebear.tc.handle", tcHandle(o.handle)),
				attribute.String("brakebear.tc.parent", tcParent(o.parent)),
				keyDirection.String(trafficDirection(ifc.scope, o.tcKind)),
			)...)
		}
		nr.objects[o.key] = o
		nr.sources = append(nr.sources, src)
		s.sources++
	}
	s.readClassifiers(nr, objects, ifaces)
	for _, ifc := range ifaces {
		attrs := append(slices.Clone(ifc.attrs),
			attribute.Int("brakebear.interface.index", ifc.index), attribute.String("brakebear.interface.kind", ifc.kind))
		if ifc.redirectFrom != "" {
			attrs = append(attrs, attribute.String("brakebear.interface.redirect_from", ifc.redirectFrom))
		}
		s.info = append(s.info, infoPoint{"brakebear.interface.info", attribute.NewSet(attrs...)})
	}
	return found
}
