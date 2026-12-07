package config

import (
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func validContainer() ContainerConfig {
	return ContainerConfig{Name: "target", DownloadRate: "10mbps"}
}

func validateContainer(c ContainerConfig) error {
	cfg := Config{LogLevel: "info", DockerContainers: []ContainerConfig{c}}
	return cfg.Validate()
}

func TestValidateRejectsExclusionsThatNeedTooManyFilters(t *testing.T) {
	t.Parallel()
	c := validContainer()
	c.Exclusions = &ExclusionsConfig{Ports: &PortConfig{TCP: []string{"80", "443", "8000-9000"}}}
	if err := validateContainer(c); err != nil {
		t.Fatalf("README port example rejected: %v", err)
	}
	// Two filters per port: 1022 ports need 2044 and fit, 1023 need 2046 and do not.
	c.Exclusions = &ExclusionsConfig{Ports: &PortConfig{TCP: []string{"1-1022"}}}
	if err := validateContainer(c); err != nil {
		t.Fatalf("2044 exclusion filters rejected: %v", err)
	}
	for _, ports := range []string{"1-1023", "1-65535"} {
		c.Exclusions = &ExclusionsConfig{Ports: &PortConfig{TCP: []string{ports}}}
		if err := validateContainer(c); err == nil || !strings.Contains(err.Error(), "tc filters") {
			t.Fatalf("TCP ports %s excluded: got %v, want a filter count error", ports, err)
		}
	}
}

func TestLoadConfigKeepsLabelKeysAsWritten(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "brakebear.yaml")
	data := `log_level: info
docker_containers:
- name: other
  download_rate: 1Mbps
- labels:
    com.example.App: web
    com.example.app: api
    Version: 2
  download_rate: 1Mbps
`
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"com.example.App": "web", "com.example.app": "api", "Version": "2"}
	if got := cfg.DockerContainers[1].Labels; !maps.Equal(got, want) {
		t.Errorf("labels load as %v, want %v", got, want)
	}
	if cfg.DockerContainers[0].Labels != nil {
		t.Errorf("container without labels got %v", cfg.DockerContainers[0].Labels)
	}
}

func TestValidateRejectsJitterWithoutLatency(t *testing.T) {
	t.Parallel()
	c := validContainer()
	c.Jitter = "10ms"
	if err := validateContainer(c); err == nil || !strings.Contains(err.Error(), "jitter needs latency") {
		t.Fatalf("jitter without latency: got %v, want an error", err)
	}
	c.Latency = "50ms"
	if err := validateContainer(c); err != nil {
		t.Fatalf("jitter with latency rejected: %v", err)
	}
}

func TestValidateRejectsNonPositiveDNSCheckInterval(t *testing.T) {
	t.Parallel()
	for _, interval := range []string{"0s", "-1s"} {
		c := validContainer()
		c.Exclusions = &ExclusionsConfig{DNS: &DNSConfig{Names: []string{"localhost"}, CheckInterval: interval}}
		if err := validateContainer(c); err == nil || !strings.Contains(err.Error(), "must be positive") {
			t.Fatalf("check_interval %s: got %v, want a must be positive error", interval, err)
		}
	}
}
