package service

import (
	"context"
	"io"
	"reflect"
	"slices"
	"testing"

	"github.com/sirupsen/logrus"

	"github.com/ethpandaops/brakebear/internal/config"
	"github.com/ethpandaops/brakebear/internal/dns"
)

func TestDNSExclusionsKeepBeingResolved(t *testing.T) {
	t.Parallel()
	log := logrus.New()
	log.SetOutput(io.Discard)
	s := &service{dnsResolver: dns.NewResolver(log), log: log}
	if err := s.dnsResolver.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.dnsResolver.Stop() })

	c := config.ContainerConfig{
		Name:       "target",
		UploadRate: "10mbps",
		Exclusions: &config.ExclusionsConfig{DNS: &config.DNSConfig{Names: []string{"localhost"}, CheckInterval: "1m"}},
	}
	limits, err := c.ToNetworkLimits()
	if err != nil {
		t.Fatal(err)
	}
	// As processContainer does, in this order, with a context that ends with the call.
	ctx, cancel := context.WithCancel(t.Context())
	if err := s.resolveDNSExclusions(ctx, limits); err != nil {
		t.Fatal(err)
	}
	s.startDNSResolutionForContainer(ctx, limits)
	cancel()

	kept, resolved := false, false
	for _, exclude := range limits.ExcludeNetworks {
		kept = kept || exclude.DNSConfig != nil
		resolved = resolved || exclude.Type == cidrExclusion && slices.Contains(exclude.CIDRConfig.Ranges, "127.0.0.1/32")
	}
	if !kept || !resolved {
		t.Errorf("exclusions after resolving localhost: %+v, want the dns exclusion and a cidr exclusion with 127.0.0.1/32", limits.ExcludeNetworks)
	}
	if jobs := reflect.ValueOf(s.dnsResolver).Elem().FieldByName("resolutions").Len(); jobs != 1 {
		t.Errorf("%d periodic re-resolution jobs for dns.names [localhost], want 1", jobs)
	}
}
