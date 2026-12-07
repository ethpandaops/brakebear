package config

import (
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
