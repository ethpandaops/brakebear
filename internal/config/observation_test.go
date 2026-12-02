//nolint:paralleltest // LoadConfig uses the existing package-global Viper instance.
package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCollectOnlyConfigWithoutShapingTargets(t *testing.T) {
	// Viper's existing global loader is deliberately tested serially.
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
