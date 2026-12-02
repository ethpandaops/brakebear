//go:build linux

package observation

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	dockertypes "github.com/docker/docker/api/types/container"
	"github.com/docker/docker/client"
)

type namespaceReader struct {
	id           string
	invalid      bool
	readFailures int
	reader       kernelReading
	objects      map[string]kernelObject
	sourceKeys   map[string]string
}
type snapshot struct {
	data       ContextData
	readers    []*namespaceReader
	activeFrom int64
}

func (s *snapshot) Close() {
	for _, r := range s.readers {
		r.reader.Close()
	}
}

func emptyImage() Image {
	i := Image{
		RequestedRef:      missing(wireUnknown),
		ImageConfigDigest: missing(wireUnknown),
		RepoDigestsStatus: wireUnavailable,
		Architecture:      missing(wireUnknown),
		SourceRevision:    missing(wireUnknown),
	}
	i.RepoDigests = make([]ImageRepoDigestsItem, 0)
	return i
}

func inspectImage(ctx context.Context, cli *client.Client, imageID, requested string) Image {
	result := emptyImage()
	result.RequestedRef = unknown(requested)
	result.ImageConfigDigest = unknown(imageID)
	info, err := cli.ImageInspect(ctx, imageID)
	if err != nil {
		return result
	}
	result.Architecture = unknown(info.Architecture)
	result.RepoDigestsStatus = wireObserved
	if info.Config != nil {
		result.SourceRevision = unknown(info.Config.Labels["org.opencontainers.image.revision"])
	}
	for _, ref := range info.RepoDigests {
		parts := strings.SplitN(ref, "@", 2)
		if len(parts) != 2 || len(result.RepoDigests) >= 8 {
			continue
		}
		result.RepoDigests = append(result.RepoDigests, ImageRepoDigestsItem{Reference: ref, Digest: parts[1], Kind: wireUnknown})
	}
	return result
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

func contextBase(cfg Config, clock *Clock, process string) (ContextData, error) {
	d := ContextData{
		ContractVersion:         ContractVersion,
		DeploymentRef:           unknown(cfg.DeploymentRef),
		InstrumentationRevision: cfg.Revision,
		Mode:                    "shape_and_collect",
		CollectorContainerID:    missing(wireUnknown),
		CollectorImage:          emptyImage(),
		PreviousContextID:       missing(wireNotApplicable),
		Containers:              []Container{},
		Services:                []Service{},
		Namespaces:              []Namespace{},
		Interfaces:              []Interface{},
		Sources:                 []Source{},
		Classifiers:             []Classifier{},
	}
	if cfg.CollectOnly {
		d.Mode = "collect_only"
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return d, fmt.Errorf("contextBase: %w", err)
	}
	d.Network.Name = cfg.Network
	d.Network.GenesisValidatorsRoot = unknown(cfg.GenesisRoot)
	d.Host.ID = cfg.HostID
	d.Host.BootID = strings.TrimSpace(string(boot))
	d.Host.Provider = unknown(cfg.Provider)
	d.Host.Region = unknown(cfg.Region)
	d.Host.InstanceID = unknown(cfg.InstanceID)
	d.Host.InstanceType = unknown(cfg.InstanceType)
	d.Host.CapStatus = wireUnknown
	d.Host.ProviderCaps = cfg.ProviderCaps
	if d.Host.ProviderCaps == nil {
		d.Host.ProviderCaps = []ProviderCap{}
	}
	if len(d.Host.ProviderCaps) > 0 {
		d.Host.CapStatus = "declared"
	}
	d.Clock.SourceProcessID = process
	d.Clock.MonotonicOrigin = "process-start"
	var monoRes, wallRes unix.Timespec
	if err := unix.ClockGetres(unix.CLOCK_MONOTONIC, &monoRes); err != nil {
		return d, fmt.Errorf("contextBase: %w", err)
	}
	if err := unix.ClockGetres(unix.CLOCK_REALTIME, &wallRes); err != nil {
		return d, fmt.Errorf("contextBase: %w", err)
	}
	d.Clock.MonotonicResolutionNS = ns(monoRes.Nano())
	d.Clock.WallResolutionNS = ns(wallRes.Nano())
	d.Clock.StepToleranceNS = "1000000"
	d.Schedule.IntervalNS = ns(TickNS)
	d.Schedule.BatchIntervalNS = ns(WindowNS)
	d.Schedule.ReconcileIntervalNS = ns(30 * WindowNS)
	d.Coverage.NamespaceDiscovery = wireComplete
	d.Coverage.HostUplinkDiscovery = wireUnavailable
	d.Coverage.TCConfiguration = wirePartial
	d.Coverage.ChangeMonitor = wireAvailable
	d.Coverage.ExclusionReason = wireNone
	d.ObservedAt = clock.Point()
	return d, nil
}

//nolint:gocognit,gocyclo,cyclop,funlen,maintidx // Reconcile one bounded immutable topology snapshot.
func discover(ctx context.Context, cfg Config, clock *Clock, process string, cli *client.Client) (*snapshot, error) {
	data, err := contextBase(cfg, clock, process)
	if err != nil {
		return nil, fmt.Errorf("discover: %w", err)
	}
	s := &snapshot{data: data}
	success := false
	defer func() {
		if !success {
			s.Close()
		}
	}()
	containers, err := cli.ContainerList(ctx, dockertypes.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("discover: %w", err)
	}
	if cfg.SelfContainer != "" {
		ids := exactCandidates(containers, cfg.SelfContainer, "")
		if len(ids) == 1 {
			info, e := cli.ContainerInspect(ctx, ids[0])
			if e == nil && info.ContainerJSONBase != nil && info.Config != nil {
				s.data.CollectorContainerID = info.ID
				s.data.CollectorImage = inspectImage(ctx, cli, info.Image, info.Config.Image)
			}
		}
	}
	paths := map[string]string{}
	selected := map[string]map[string]bool{}
	hostID := ""
	if cfg.HostNamespace != "" {
		id, nsInfo, e := namespaceIdentity(cfg.HostNamespace)
		if e != nil {
			return nil, fmt.Errorf("host namespace: %w", e)
		}
		hostID = id
		nsInfo.IsHost = true
		s.data.Namespaces = append(s.data.Namespaces, nsInfo)
		paths[id] = cfg.HostNamespace
		selected[id] = names(cfg.HostInterfaces)
	}
	seenContainers := map[string]bool{}
	for _, selection := range cfg.Services {
		service := Service{
			ServiceID:    selection.ID,
			NodeID:       selection.NodeID,
			Role:         selection.Role,
			Resolution:   "absent",
			ContainerIDs: []string{},
			NamespaceIDs: []string{},
			Attribution:  wireUnknown,
		}
		service.Selection.Kind = "exact_name"
		service.Selection.Reference = selection.ContainerName
		if selection.ContainerID != "" {
			service.Selection.Kind = "container_id"
			service.Selection.Reference = selection.ContainerID
		}
		ids := exactCandidates(containers, selection.ContainerName, selection.ContainerID)
		if len(ids) == 0 {
			s.data.Coverage.NamespaceDiscovery = wirePartial
		}
		if len(ids) > 1 {
			service.Resolution = "ambiguous"
			s.data.Coverage.NamespaceDiscovery = wirePartial
		} else if len(ids) == 1 {
			info, e := cli.ContainerInspect(ctx, ids[0])
			if e != nil || info.ContainerJSONBase == nil || info.State == nil || info.State.Pid <= 0 || info.Config == nil || info.HostConfig == nil {
				service.Resolution = wireUnavailable
				s.data.Coverage.NamespaceDiscovery = wirePartial
			} else {
				path := fmt.Sprintf("/proc/%d/ns/net", info.State.Pid)
				id, n, e := namespaceIdentity(path)
				if e != nil {
					service.Resolution = wireUnavailable
					s.data.Coverage.NamespaceDiscovery = wirePartial
				} else {
					service.Resolution = "resolved"
					service.ContainerIDs = []string{info.ID}
					service.NamespaceIDs = []string{id}
					service.Attribution = "dedicated_namespace"
					mode := string(info.HostConfig.NetworkMode)
					wireMode := wireOther
					switch {
					case mode == wireHost:
						wireMode = wireHost
						service.Attribution = wireSharedNamespace
					case mode == "bridge" || mode == "default":
						wireMode = "bridge"
					case mode == wireNone:
						wireMode = wireNone
					case strings.HasPrefix(mode, "container:"):
						wireMode = "shared_container"
						service.Attribution = wireSharedNamespace
					}
					if id == hostID {
						service.Attribution = wireSharedNamespace
						n.IsHost = true
					}
					if _, exists := paths[id]; !exists {
						s.data.Namespaces = append(s.data.Namespaces, n)
						paths[id] = path
						selected[id] = names(selection.Interfaces)
					} else {
						for name := range names(selection.Interfaces) {
							selected[id][name] = true
						}
					}
					for i := range s.data.Namespaces {
						if s.data.Namespaces[i].ID == id {
							s.data.Namespaces[i].ServiceIDs = append(s.data.Namespaces[i].ServiceIDs, service.ServiceID)
						}
					}
					if !seenContainers[info.ID] {
						started, e := time.Parse(time.RFC3339Nano, info.State.StartedAt)
						if e != nil {
							return nil, fmt.Errorf("discover: %w", e)
						}
						s.data.Containers = append(s.data.Containers, Container{
							ID:            info.ID,
							Name:          strings.TrimPrefix(info.Name, "/"),
							StartedUnixNS: ns(started.UnixNano()),
							NetworkMode:   wireMode,
							NamespaceID:   id,
							Image:         inspectImage(ctx, cli, info.Image, info.Config.Image),
						})
						seenContainers[info.ID] = true
					}
				}
			}
		}
		s.data.Services = append(s.data.Services, service)
	}
	if len(paths) > 16 {
		return nil, errors.New("namespace bound exceeded")
	}
	for i := range s.data.Services {
		for _, n := range s.data.Namespaces {
			if len(n.ServiceIDs) > 1 || n.IsHost {
				for _, id := range s.data.Services[i].NamespaceIDs {
					if id == n.ID {
						s.data.Services[i].Attribution = wireSharedNamespace
					}
				}
			}
		}
	}
	ids := make([]string, 0, len(paths))
	for id := range paths {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		if id == hostID && len(cfg.HostInterfaces) == 0 && len(selected[id]) == 0 {
			continue
		}
		reader, e := openKernel(paths[id])
		if e != nil {
			s.data.Coverage.NamespaceDiscovery = wirePartial
			s.data.Coverage.ChangeMonitor = wireUnavailable
			continue
		}
		nr := &namespaceReader{id: id, reader: reader, objects: map[string]kernelObject{}, sourceKeys: map[string]string{}}
		s.readers = append(s.readers, nr)
		objects, e := reader.Read(time.Now().Add(100 * time.Millisecond))
		if e != nil {
			s.data.Coverage.NamespaceDiscovery = wirePartial
			continue
		}
		s.addObjects(nr, objects, selected[id], id == hostID, clock.Point())
	}
	if len(cfg.HostInterfaces) > 0 {
		s.data.Coverage.HostUplinkDiscovery = wirePartial
		found := 0
		for _, i := range s.data.Interfaces {
			if i.NamespaceID == hostID && selected[hostID][i.Name] {
				found++
			}
		}
		if found == len(cfg.HostInterfaces) {
			s.data.Coverage.HostUplinkDiscovery = wireComplete
		}
	}
	s.data.ObservedAt = clock.Point()
	s.activeFrom = parseNS(s.data.ObservedAt.MonoNS)
	success = true
	return s, nil
}

func namespaceIdentity(path string) (string, Namespace, error) {
	var stat syscall.Stat_t
	if err := syscall.Stat(path, &stat); err != nil {
		return "", Namespace{}, fmt.Errorf("namespaceIdentity: %w", err)
	}
	id := fmt.Sprintf("ns-%x-%x", stat.Dev, stat.Ino)
	return id, Namespace{ID: id, Inode: decimal(stat.Ino), Device: decimal(stat.Dev), ServiceIDs: []string{}}, nil
}

func names(values []string) map[string]bool {
	out := map[string]bool{}
	for _, v := range values {
		out[v] = true
	}
	return out
}

var (
	//nolint:gochecknoglobals // Immutable metric vocabulary.
	linkMetrics = []string{wireRXBytes, "tx_bytes", "rx_packets", "tx_packets", "rx_dropped", "tx_dropped", "rx_errors", "tx_errors"}
	//nolint:gochecknoglobals // Immutable metric vocabulary.
	tcMetrics = []string{"bytes", wirePackets, wireDrops, wireOverlimits, "requeues", wireBacklogBytes, wireQlenPackets}
)

func sourceMetrics(o kernelObject) []Metric {
	list := tcMetrics
	if o.kind == wireLink {
		list = linkMetrics
	}
	result := make([]Metric, 0, len(list))
	for _, name := range list {
		m := Metric{Name: name, Kind: wireCounter, Unit: wirePackets, Availability: wireNotExposed}
		if strings.Contains(name, "bytes") {
			m.Unit = "bytes"
		}
		if name == wireOverlimits {
			m.Unit = "events"
		}
		if name == wireBacklogBytes || name == wireQlenPackets {
			m.Kind = "gauge"
		}
		if v, ok := o.values[name]; ok {
			m.Availability = wireAvailable
			m.WidthBits = v.width
		}
		result = append(result, m)
	}
	return result
}

//nolint:gocyclo,cyclop,funlen // Build descriptors and explicit bounded coverage in one pass.
func (s *snapshot) addObjects(nr *namespaceReader, objects []kernelObject, selected map[string]bool, host bool, at Point) {
	ifaceIDs := map[int]string{}
	for _, o := range objects {
		if o.kind != wireLink || o.name == "lo" {
			continue
		}
		if len(selected) > 0 && !selected[o.name] && o.linkKind != wireIfb {
			continue
		}
		if len(s.data.Interfaces) >= 32 {
			s.exclude()
			continue
		}
		id := nr.id + "/if-" + strconv.Itoa(o.index)
		ifaceIDs[o.index] = id
		scope := "container"
		if host {
			scope = "host_uplink"
		}
		if o.linkKind == wireIfb {
			scope = wireIfb
		}
		s.data.Interfaces = append(
			s.data.Interfaces,
			Interface{
				ID:               id,
				NamespaceID:      nr.id,
				Ifindex:          int64(o.index),
				Name:             o.name,
				Kind:             o.linkKind,
				Scope:            scope,
				MasterID:         missing(wireUnknown),
				PeerID:           missing(wireUnknown),
				RedirectFromID:   missing(wireUnknown),
				DockerNetworkIDs: []string{},
				Discovery:        "configured",
			},
		)
	}
	for _, o := range objects {
		iface, ok := ifaceIDs[o.index]
		if !ok {
			continue
		}
		if len(s.data.Sources) >= MaxSources {
			s.exclude()
			continue
		}
		id := nr.id + "/" + o.key
		src := Source{
			ID:               id,
			Generation:       uuidString(),
			InterfaceID:      iface,
			Kind:             o.kind,
			TCHandle:         missing(wireNotApplicable),
			TCParent:         missing(wireNotApplicable),
			TCKind:           missing(wireNotApplicable),
			TrafficScope:     wireUnknown,
			ServiceDirection: wireUnknown,
			Metrics:          sourceMetrics(o),
			ContinuityReason: "first_observed",
		}
		src.Config.ObservedAt = at
		src.Config.Parameters = o.params
		src.Config.Status = wirePartial
		src.Config.DetailGap = "missing_attributes"
		if o.kind == wireLink {
			src.TrafficScope = wireAll
			src.ServiceDirection = "both"
			src.Config.Status = wireNotApplicable
			src.Config.DetailGap = wireNotApplicable
			if len(o.params) > 0 {
				src.Config.Status = wirePartial
				src.Config.DetailGap = "missing_attributes"
			}
		} else {
			src.TCHandle = tcHandle(o.handle)
			src.TCParent = tcParent(o.parent)
			src.TCKind = o.tcKind
			if len(o.params) == 0 {
				src.Config.DetailGap = "unsupported_kind"
			}
		}
		// Class numbers alone cannot prove exemption or ownership. Classifier readback
		// must establish that before downstream attribution calls a class restricted.
		s.data.Sources = append(s.data.Sources, src)
		nr.objects[o.key] = o
		nr.sourceKeys[id] = o.key
	}
	s.readClassifiers(nr, objects, at)
}

func (s *snapshot) exclude() {
	s.data.Coverage.ExcludedSources++
	s.data.Coverage.ExclusionReason = "source_limit"
	s.data.Coverage.NamespaceDiscovery = wirePartial
}
