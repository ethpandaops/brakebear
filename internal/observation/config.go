package observation

import (
	"errors"
	"strings"
	"time"

	"go.opentelemetry.io/otel/attribute"
)

const defaultSampleInterval = 100 * time.Millisecond

// Config is intentionally independent from shaping configuration. Merely setting
// empty shaping limits is NOT collect-only: it can delete existing qdiscs.
type Config struct {
	Enabled        bool            `mapstructure:"enabled"`
	CollectOnly    bool            `mapstructure:"collect_only"`
	SampleInterval time.Duration   `mapstructure:"sample_interval"`
	SelfContainer  string          `mapstructure:"self_container"`
	HostNamespace  string          `mapstructure:"host_namespace"`
	HostInterfaces []string        `mapstructure:"host_interfaces"`
	Services       []ServiceConfig `mapstructure:"services"`
	ProviderCaps   []ProviderCap   `mapstructure:"provider_caps"`
	// TCLabels adds attributes to the tc classes and qdiscs of host interfaces,
	// keyed by interface name and then tc handle.
	TCLabels map[string]map[string][]attribute.KeyValue `mapstructure:"-"`
}

type ServiceConfig struct {
	ID            string   `mapstructure:"id"`
	ContainerName string   `mapstructure:"container_name"`
	ContainerID   string   `mapstructure:"container_id"`
	Interfaces    []string `mapstructure:"interfaces"`
}

// ProviderCap is a declared provider bandwidth limit with its provenance. It is
// exported as configured; Brakebear never infers provider limits.
type ProviderCap struct {
	Direction        string `mapstructure:"direction"`
	BPS              uint64 `mapstructure:"bps"`
	Meaning          string `mapstructure:"meaning"`
	Scope            string `mapstructure:"scope"`
	SourceRef        string `mapstructure:"source_ref"`
	VerifiedUnixNS   int64  `mapstructure:"verified_unix_ns"`
	ValidFromUnixNS  int64  `mapstructure:"valid_from_unix_ns"`
	ValidUntilUnixNS int64  `mapstructure:"valid_until_unix_ns"`
}

func (c Config) Validate() error {
	if !c.Enabled {
		if c.CollectOnly {
			return errors.New("collect_only requires observation.enabled")
		}
		return nil
	}
	if err := c.validateBounds(); err != nil {
		return err
	}
	if len(c.Services) == 0 && len(c.HostInterfaces) == 0 {
		return errors.New("observation requires selected services or host interfaces")
	}
	if len(c.HostInterfaces) > 0 && c.HostNamespace == "" {
		return errors.New("host_interfaces require explicit host_namespace (for example /proc/1/ns/net with host PID namespace)")
	}
	seen := map[string]bool{}
	for _, s := range c.Services {
		if seen[s.ID] {
			return errors.New("duplicate observation service id")
		}
		seen[s.ID] = true
		if err := s.validate(); err != nil {
			return err
		}
	}
	for _, p := range c.ProviderCaps {
		if err := p.validate(); err != nil {
			return err
		}
	}
	return nil
}

func (s ServiceConfig) validate() error {
	if s.ID == "" || len(s.ID) > 128 {
		return errors.New("invalid observation service id")
	}
	if (s.ContainerName == "") == (s.ContainerID == "") {
		return errors.New("service needs exactly one exact container name or full ID")
	}
	if len(s.ContainerName) > 128 || strings.ContainsAny(s.ContainerName, "\n\r") {
		return errors.New("invalid container name")
	}
	if s.ContainerID != "" && len(s.ContainerID) != 64 {
		return errors.New("container_id must be full 64-character ID")
	}
	if len(s.Interfaces) > 16 {
		return errors.New("too many service interfaces")
	}
	return nil
}

func (p ProviderCap) validate() error {
	if p.Direction != "receive" && p.Direction != "transmit" {
		return errors.New("provider cap direction must be receive or transmit")
	}
	if p.BPS == 0 || p.Meaning == "" || p.Scope == "" || p.SourceRef == "" {
		return errors.New("provider cap needs bps, meaning, scope and source_ref")
	}
	return nil
}

func (c Config) sampleInterval() time.Duration {
	if c.SampleInterval == 0 {
		return defaultSampleInterval
	}
	return c.SampleInterval
}

func (c Config) validateBounds() error {
	if c.SampleInterval != 0 && (c.SampleInterval < 10*time.Millisecond || c.SampleInterval > time.Minute) {
		return errors.New("sample_interval must be between 10ms and 1m")
	}
	if len(c.Services) > 16 || len(c.HostInterfaces) > 16 || len(c.ProviderCaps) > 8 {
		return errors.New("observation selection exceeds bounds")
	}
	return nil
}
