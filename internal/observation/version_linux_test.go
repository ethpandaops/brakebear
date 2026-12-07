//go:build linux

package observation

import (
	"context"
	"testing"
)

func TestResourceServiceVersion(t *testing.T) {
	serviceVersion := func(t *testing.T) string {
		t.Helper()
		res, err := newResource(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		v, ok := res.Set().Value("service.version")
		if !ok {
			t.Fatal("resource has no service.version")
		}
		return v.AsString()
	}
	t.Setenv("OTEL_RESOURCE_ATTRIBUTES", "")

	// go test binaries carry no VCS stamp, so the fallback is reached.
	if got := serviceVersion(t); got != unknownVersion {
		t.Fatalf("service.version = %q without a build version, want %q", got, unknownVersion)
	}

	version = "4f2c9a1e"
	t.Cleanup(func() { version = "" })
	if got := serviceVersion(t); got != version {
		t.Fatalf("service.version = %q, want build version %q", got, version)
	}

	t.Setenv("OTEL_RESOURCE_ATTRIBUTES", "service.version=pinned,deployment.environment=devnet")
	if got := serviceVersion(t); got != "pinned" {
		t.Fatalf("service.version = %q, want OTEL_RESOURCE_ATTRIBUTES override %q", got, "pinned")
	}
}
