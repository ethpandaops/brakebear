// Code generated from schema.json; DO NOT EDIT.
package observation

type Point struct {
	UnixNS     string `json:"unix_ns" mapstructure:"unix_ns"`
	MonoNS     string `json:"mono_ns" mapstructure:"mono_ns"`
	PairSpanNS string `json:"pair_span_ns" mapstructure:"pair_span_ns"`
}

type ImageRepoDigestsItem struct {
	Reference string `json:"reference" mapstructure:"reference"`
	Digest    string `json:"digest" mapstructure:"digest"`
	Kind      string `json:"kind" mapstructure:"kind"`
}

type Image struct {
	RequestedRef      any                    `json:"requested_ref" mapstructure:"requested_ref"`
	ImageConfigDigest any                    `json:"image_config_digest" mapstructure:"image_config_digest"`
	RepoDigests       []ImageRepoDigestsItem `json:"repo_digests" mapstructure:"repo_digests"`
	RepoDigestsStatus string                 `json:"repo_digests_status" mapstructure:"repo_digests_status"`
	Architecture      any                    `json:"architecture" mapstructure:"architecture"`
	SourceRevision    any                    `json:"source_revision" mapstructure:"source_revision"`
}

type Container struct {
	ID            string `json:"id" mapstructure:"id"`
	Name          string `json:"name" mapstructure:"name"`
	StartedUnixNS string `json:"started_unix_ns" mapstructure:"started_unix_ns"`
	NetworkMode   string `json:"network_mode" mapstructure:"network_mode"`
	NamespaceID   any    `json:"namespace_id" mapstructure:"namespace_id"`
	Image         Image  `json:"image" mapstructure:"image"`
}

type ServiceSelection struct {
	Kind      string `json:"kind" mapstructure:"kind"`
	Reference string `json:"reference" mapstructure:"reference"`
}

type Service struct {
	ServiceID    string           `json:"service_id" mapstructure:"service_id"`
	NodeID       string           `json:"node_id" mapstructure:"node_id"`
	Role         string           `json:"role" mapstructure:"role"`
	Selection    ServiceSelection `json:"selection" mapstructure:"selection"`
	Resolution   string           `json:"resolution" mapstructure:"resolution"`
	ContainerIDs []string         `json:"container_ids" mapstructure:"container_ids"`
	NamespaceIDs []string         `json:"namespace_ids" mapstructure:"namespace_ids"`
	Attribution  string           `json:"attribution" mapstructure:"attribution"`
}

type Namespace struct {
	ID         string   `json:"id" mapstructure:"id"`
	Inode      string   `json:"inode" mapstructure:"inode"`
	Device     string   `json:"device" mapstructure:"device"`
	IsHost     bool     `json:"is_host" mapstructure:"is_host"`
	ServiceIDs []string `json:"service_ids" mapstructure:"service_ids"`
}

type Interface struct {
	ID               string   `json:"id" mapstructure:"id"`
	NamespaceID      string   `json:"namespace_id" mapstructure:"namespace_id"`
	Ifindex          int64    `json:"ifindex" mapstructure:"ifindex"`
	Name             string   `json:"name" mapstructure:"name"`
	Kind             string   `json:"kind" mapstructure:"kind"`
	Scope            string   `json:"scope" mapstructure:"scope"`
	MasterID         any      `json:"master_id" mapstructure:"master_id"`
	PeerID           any      `json:"peer_id" mapstructure:"peer_id"`
	RedirectFromID   any      `json:"redirect_from_id" mapstructure:"redirect_from_id"`
	DockerNetworkIDs []string `json:"docker_network_ids" mapstructure:"docker_network_ids"`
	Discovery        string   `json:"discovery" mapstructure:"discovery"`
}

type Metric struct {
	Name         string `json:"name" mapstructure:"name"`
	Kind         string `json:"kind" mapstructure:"kind"`
	Unit         string `json:"unit" mapstructure:"unit"`
	WidthBits    any    `json:"width_bits" mapstructure:"width_bits"`
	Availability string `json:"availability" mapstructure:"availability"`
}

type Parameter struct {
	Name   string `json:"name" mapstructure:"name"`
	Value  string `json:"value" mapstructure:"value"`
	Source string `json:"source" mapstructure:"source"`
}

type SourceConfig struct {
	Status     string      `json:"status" mapstructure:"status"`
	ObservedAt Point       `json:"observed_at" mapstructure:"observed_at"`
	Parameters []Parameter `json:"parameters" mapstructure:"parameters"`
	DetailGap  string      `json:"detail_gap" mapstructure:"detail_gap"`
}

type Source struct {
	ID               string       `json:"id" mapstructure:"id"`
	Generation       string       `json:"generation" mapstructure:"generation"`
	InterfaceID      string       `json:"interface_id" mapstructure:"interface_id"`
	Kind             string       `json:"kind" mapstructure:"kind"`
	TCHandle         any          `json:"tc_handle" mapstructure:"tc_handle"`
	TCParent         any          `json:"tc_parent" mapstructure:"tc_parent"`
	TCKind           any          `json:"tc_kind" mapstructure:"tc_kind"`
	TrafficScope     string       `json:"traffic_scope" mapstructure:"traffic_scope"`
	ServiceDirection string       `json:"service_direction" mapstructure:"service_direction"`
	Metrics          []Metric     `json:"metrics" mapstructure:"metrics"`
	Config           SourceConfig `json:"config" mapstructure:"config"`
	ContinuityReason string       `json:"continuity_reason" mapstructure:"continuity_reason"`
}

type FilterRule struct {
	Priority int64  `json:"priority" mapstructure:"priority"`
	Protocol string `json:"protocol" mapstructure:"protocol"`
	Selector any    `json:"selector" mapstructure:"selector"`
	Action   any    `json:"action" mapstructure:"action"`
}

type Classifier struct {
	InterfaceID          string       `json:"interface_id" mapstructure:"interface_id"`
	Direction            string       `json:"direction" mapstructure:"direction"`
	ObservedAt           Point        `json:"observed_at" mapstructure:"observed_at"`
	Status               string       `json:"status" mapstructure:"status"`
	DefaultClassSourceID any          `json:"default_class_source_id" mapstructure:"default_class_source_id"`
	Rules                []FilterRule `json:"rules" mapstructure:"rules"`
}

type ProviderCap struct {
	Direction        string `json:"direction" mapstructure:"direction"`
	BPS              string `json:"bps" mapstructure:"bps"`
	Meaning          string `json:"meaning" mapstructure:"meaning"`
	Scope            string `json:"scope" mapstructure:"scope"`
	SourceRef        string `json:"source_ref" mapstructure:"source_ref"`
	VerifiedUnixNS   string `json:"verified_unix_ns" mapstructure:"verified_unix_ns"`
	ValidFromUnixNS  any    `json:"valid_from_unix_ns" mapstructure:"valid_from_unix_ns"`
	ValidUntilUnixNS any    `json:"valid_until_unix_ns" mapstructure:"valid_until_unix_ns"`
}

type Observation struct {
	SourceID        string  `json:"source_id" mapstructure:"source_id"`
	PollSeq         int64   `json:"poll_seq" mapstructure:"poll_seq"`
	ReadStartMonoNS string  `json:"read_start_mono_ns" mapstructure:"read_start_mono_ns"`
	ReadEndMonoNS   string  `json:"read_end_mono_ns" mapstructure:"read_end_mono_ns"`
	Status          string  `json:"status" mapstructure:"status"`
	Values          []Value `json:"values" mapstructure:"values"`
}

type ContextDataNetwork struct {
	Name                  string `json:"name" mapstructure:"name"`
	GenesisValidatorsRoot any    `json:"genesis_validators_root" mapstructure:"genesis_validators_root"`
}

type ContextDataHost struct {
	ID           string        `json:"id" mapstructure:"id"`
	BootID       string        `json:"boot_id" mapstructure:"boot_id"`
	Provider     any           `json:"provider" mapstructure:"provider"`
	Region       any           `json:"region" mapstructure:"region"`
	InstanceID   any           `json:"instance_id" mapstructure:"instance_id"`
	InstanceType any           `json:"instance_type" mapstructure:"instance_type"`
	CapStatus    string        `json:"cap_status" mapstructure:"cap_status"`
	ProviderCaps []ProviderCap `json:"provider_caps" mapstructure:"provider_caps"`
}

type ContextDataClock struct {
	SourceProcessID       string `json:"source_process_id" mapstructure:"source_process_id"`
	MonotonicOrigin       string `json:"monotonic_origin" mapstructure:"monotonic_origin"`
	MonotonicResolutionNS string `json:"monotonic_resolution_ns" mapstructure:"monotonic_resolution_ns"`
	WallResolutionNS      string `json:"wall_resolution_ns" mapstructure:"wall_resolution_ns"`
	StepToleranceNS       string `json:"step_tolerance_ns" mapstructure:"step_tolerance_ns"`
}

type ContextDataSchedule struct {
	IntervalNS          string `json:"interval_ns" mapstructure:"interval_ns"`
	BatchIntervalNS     string `json:"batch_interval_ns" mapstructure:"batch_interval_ns"`
	ReconcileIntervalNS string `json:"reconcile_interval_ns" mapstructure:"reconcile_interval_ns"`
}

type ContextDataCoverage struct {
	NamespaceDiscovery  string `json:"namespace_discovery" mapstructure:"namespace_discovery"`
	HostUplinkDiscovery string `json:"host_uplink_discovery" mapstructure:"host_uplink_discovery"`
	TCConfiguration     string `json:"tc_configuration" mapstructure:"tc_configuration"`
	ChangeMonitor       string `json:"change_monitor" mapstructure:"change_monitor"`
	ExcludedSources     int64  `json:"excluded_sources" mapstructure:"excluded_sources"`
	ExclusionReason     string `json:"exclusion_reason" mapstructure:"exclusion_reason"`
}

type ContextData struct {
	ContractVersion         string              `json:"contract_version" mapstructure:"contract_version"`
	Network                 ContextDataNetwork  `json:"network" mapstructure:"network"`
	Host                    ContextDataHost     `json:"host" mapstructure:"host"`
	DeploymentRef           any                 `json:"deployment_ref" mapstructure:"deployment_ref"`
	InstrumentationRevision string              `json:"instrumentation_revision" mapstructure:"instrumentation_revision"`
	Mode                    string              `json:"mode" mapstructure:"mode"`
	CollectorContainerID    any                 `json:"collector_container_id" mapstructure:"collector_container_id"`
	CollectorImage          Image               `json:"collector_image" mapstructure:"collector_image"`
	ObservedAt              Point               `json:"observed_at" mapstructure:"observed_at"`
	PreviousContextID       any                 `json:"previous_context_id" mapstructure:"previous_context_id"`
	Clock                   ContextDataClock    `json:"clock" mapstructure:"clock"`
	Schedule                ContextDataSchedule `json:"schedule" mapstructure:"schedule"`
	Coverage                ContextDataCoverage `json:"coverage" mapstructure:"coverage"`
	Containers              []Container         `json:"containers" mapstructure:"containers"`
	Services                []Service           `json:"services" mapstructure:"services"`
	Namespaces              []Namespace         `json:"namespaces" mapstructure:"namespaces"`
	Interfaces              []Interface         `json:"interfaces" mapstructure:"interfaces"`
	Sources                 []Source            `json:"sources" mapstructure:"sources"`
	Classifiers             []Classifier        `json:"classifiers" mapstructure:"classifiers"`
}

type SamplesDataSourceResultsItem struct {
	SourceID       string `json:"source_id" mapstructure:"source_id"`
	Status         string `json:"status" mapstructure:"status"`
	ExpectedPolls  int64  `json:"expected_polls" mapstructure:"expected_polls"`
	AttemptedPolls int64  `json:"attempted_polls" mapstructure:"attempted_polls"`
	MissedPolls    int64  `json:"missed_polls" mapstructure:"missed_polls"`
	Reason         string `json:"reason" mapstructure:"reason"`
}

type SamplesData struct {
	ContractVersion   string                         `json:"contract_version" mapstructure:"contract_version"`
	WindowSeq         int64                          `json:"window_seq" mapstructure:"window_seq"`
	WindowStartMonoNS string                         `json:"window_start_mono_ns" mapstructure:"window_start_mono_ns"`
	WindowEndMonoNS   string                         `json:"window_end_mono_ns" mapstructure:"window_end_mono_ns"`
	StartAnchor       Point                          `json:"start_anchor" mapstructure:"start_anchor"`
	Anchor            Point                          `json:"anchor" mapstructure:"anchor"`
	ClockContinuity   string                         `json:"clock_continuity" mapstructure:"clock_continuity"`
	FragmentIndex     int64                          `json:"fragment_index" mapstructure:"fragment_index"`
	FragmentCount     int64                          `json:"fragment_count" mapstructure:"fragment_count"`
	SourceResults     []SamplesDataSourceResultsItem `json:"source_results" mapstructure:"source_results"`
	Observations      []Observation                  `json:"observations" mapstructure:"observations"`
}
