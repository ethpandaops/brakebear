//nolint:paralleltest,lll // Keep configuration fixtures and environment handling serial.
package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCollectOnlyConfigWithoutShapingTargets(t *testing.T) {
	// Exercise the complete file loader.
	path := filepath.Join(t.TempDir(), "brakebear.yaml")
	data := `log_level: info
observation:
  enabled: true
  collect_only: true
  host_id: fixture
  network: fixture-net
  instrumentation_revision: fixture-revision
  host_namespace: /proc/1/ns/net
  host_interfaces: [eth0]
  provider_caps:
    - direction: upload
      bps: "50000000"
      meaning: advertised_maximum
      scope: instance
      source_ref: fixture-provider-doc
      verified_unix_ns: "1800000000000000000"
      valid_from_unix_ns: {missing: unknown}
      valid_until_unix_ns: {missing: unknown}
`
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Observation.CollectOnly || len(cfg.DockerContainers) != 0 || len(cfg.Observation.ProviderCaps) != 1 {
		t.Fatal("observation config not decoded")
	}
	providerCap := cfg.Observation.ProviderCaps[0]
	if providerCap.SourceRef != "fixture-provider-doc" || providerCap.VerifiedUnixNS != "1800000000000000000" {
		t.Fatal("snake-case provider facts lost")
	}
}

func TestObservationPilotKeepsShaping(t *testing.T) {
	cfg, err := LoadConfig("testdata/observation-pilot.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Observation.Enabled || cfg.Observation.CollectOnly || len(cfg.DockerContainers) != 2 || len(cfg.Observation.Services) != 2 {
		t.Fatal("pilot must collect while retaining both shaping targets")
	}
	if cfg.Observation.Services[1].ContainerName != "execution" || cfg.Observation.HostInterfaces[0] != "ens3" {
		t.Fatal("exact runtime selectors changed")
	}
}

func TestObservationFailureDoesNotInvalidateShaping(t *testing.T) {
	for _, observation := range []string{
		"enabled: true\n  host_id: missing-other-fields",
		"enabled: true\n  services: wrong-type",
	} {
		path := filepath.Join(t.TempDir(), "config.yaml")
		if err := os.WriteFile(path, []byte("log_level: info\ndocker_containers:\n  - name: beacon\n    download_rate: 50Mbps\nobservation:\n  "+observation+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := LoadConfig(path)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.ObservationError == nil || len(cfg.DockerContainers) != 1 {
			t.Fatal("observer failure must be surfaced independently")
		}
	}
}

func TestInvalidCollectOnlyFailsClosed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("log_level: info\nobservation:\n  enabled: true\n  collect_only: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(path); err == nil {
		t.Fatal("invalid collect-only config must fail, never start shaping")
	}
}

func TestShapingValidationStillFails(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("log_level: info\ndocker_containers:\n  - name: beacon\n    download_rate: invalid\nobservation:\n  enabled: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(path); err == nil {
		t.Fatal("observer isolation hid invalid shaping")
	}
}
