package observation

import (
	"errors"
	"fmt"
	"strings"
)

// Config is intentionally independent from shaping configuration. Merely setting
// empty shaping limits is NOT collect-only: it can delete existing qdiscs.
type Config struct {
	Enabled        bool            `mapstructure:"enabled"`
	CollectOnly    bool            `mapstructure:"collect_only"`
	HostID         string          `mapstructure:"host_id"`
	Network        string          `mapstructure:"network"`
	GenesisRoot    string          `mapstructure:"genesis_validators_root"`
	DeploymentRef  string          `mapstructure:"deployment_ref"`
	Revision       string          `mapstructure:"instrumentation_revision"`
	SelfContainer  string          `mapstructure:"self_container"`
	HostNamespace  string          `mapstructure:"host_namespace"`
	HostInterfaces []string        `mapstructure:"host_interfaces"`
	Services       []ServiceConfig `mapstructure:"services"`
	Provider       string          `mapstructure:"provider"`
	Region         string          `mapstructure:"region"`
	InstanceID     string          `mapstructure:"instance_id"`
	InstanceType   string          `mapstructure:"instance_type"`
	ProviderCaps   []ProviderCap   `mapstructure:"provider_caps"`
	MetricsAddress string          `mapstructure:"metrics_address"`
	// JSON context diagnostic is explicitly requested; never dumped to normal logs.
	ContextOutput string `mapstructure:"context_output"`
}
type ServiceConfig struct {
	ID            string   `mapstructure:"id"`
	NodeID        string   `mapstructure:"node_id"`
	Role          string   `mapstructure:"role"`
	ContainerName string   `mapstructure:"container_name"`
	ContainerID   string   `mapstructure:"container_id"`
	Interfaces    []string `mapstructure:"interfaces"`
}

//nolint:gocyclo,cyclop // Keep the bounded wire/lifecycle transition and its failure paths together.
func (c Config) Validate() error {
	if !c.Enabled {
		if c.CollectOnly {
			return errors.New("collect_only requires observation.enabled")
		}
		return nil
	}
	if c.HostID == "" || len(c.HostID) > 250 || c.Network == "" || len(c.Network) > 128 || c.Revision == "" || len(c.Revision) > 128 {
		return errors.New("observation requires bounded host_id, network and instrumentation_revision")
	}
	if len(c.Services) > 16 || len(c.HostInterfaces) > 16 || len(c.ProviderCaps) > 8 {
		return errors.New("observation selection exceeds contract bounds")
	}
	if len(c.Services) == 0 && len(c.HostInterfaces) == 0 {
		return errors.New("observation requires selected services or host interfaces")
	}
	if len(c.HostInterfaces) > 0 && c.HostNamespace == "" {
		return errors.New("host_interfaces require explicit host_namespace (for example /proc/1/ns/net with host PID namespace)")
	}
	seen := map[string]bool{}
	for _, s := range c.Services {
		if s.ID == "" || len(s.ID) > 128 || s.NodeID == "" || len(s.NodeID) > 256 || seen[s.ID] {
			return errors.New("invalid or duplicate observation service identity")
		}
		seen[s.ID] = true
		if s.Role != wireBeacon && s.Role != wireExecution && s.Role != "validator" && s.Role != "observer" {
			return fmt.Errorf("invalid observation service role %q", s.Role)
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
	}
	return nil
}
