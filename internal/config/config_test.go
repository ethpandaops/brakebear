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
	c.Exclusions = &ExclusionsConfig{Ports: &PortConfig{TCP: []string{"1-65535"}}}
	if err := validateContainer(c); err == nil || !strings.Contains(err.Error(), "tc filters") {
		t.Fatalf("every TCP port excluded: got %v, want a filter count error", err)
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
