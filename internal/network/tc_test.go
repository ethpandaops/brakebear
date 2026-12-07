package network

import (
	"io"
	"strconv"
	"testing"
	"time"

	"github.com/sirupsen/logrus"

	"github.com/ethpandaops/brakebear/internal/types"
)

const (
	cidrExclusion = "cidr"
	tcFilter      = "filter"
	netemKind     = "netem"
)

func newTestTCManager() *TCManager {
	log := logrus.New()
	log.SetOutput(io.Discard)
	return NewTCManager(log)
}

// shapingCommands returns the egress and ingress commands for limits.
func shapingCommands(t *testing.T, limits *types.NetworkLimits) [][]string {
	t.Helper()
	tc := newTestTCManager()
	var cmds [][]string
	if err := tc.applyEgressLimits("eth0", limits, &cmds); err != nil {
		t.Fatal(err)
	}
	if err := tc.applyIngressLimits("eth0", limits, &cmds); err != nil {
		t.Fatal(err)
	}
	return cmds
}

func TestExclusionFiltersComeBeforeTheCatchAll(t *testing.T) {
	t.Parallel()
	rate, err := types.ParseRate("10mbps")
	if err != nil {
		t.Fatal(err)
	}
	cmds := shapingCommands(t, &types.NetworkLimits{
		UploadRate:   rate,
		DownloadRate: rate,
		ExcludeNetworks: []types.ExcludeNetwork{
			{Type: "private-networks"},
			{Type: cidrExclusion, CIDRConfig: &types.CIDRConfig{Ranges: []string{"192.0.2.0/24", "2001:db8::/32"}}},
			// The README's example: 1003 ports, two filters each.
			{Type: portsExclusion, PortConfig: &types.PortConfig{TCP: []string{"80", "443", "8000-9000"}}},
		},
	})

	for _, dev := range []string{"eth0", "ifb-eth0"} {
		protoAt := map[int]string{}
		catchAll := map[string]int{}
		exclusions := 0
		for _, c := range cmds {
			if c[1] != tcFilter || c[4] != dev || c[6] != "1:" {
				continue
			}
			proto := c[8]
			prio, err := strconv.Atoi(c[10])
			if err != nil {
				t.Fatal(err)
			}
			if other, ok := protoAt[prio]; ok {
				t.Fatalf("%s: prio %d holds a %s filter and a %s filter: %v", dev, prio, other, proto, c)
			}
			protoAt[prio] = proto
			if c[len(c)-1] == limitedClass {
				catchAll[proto] = prio
				continue
			}
			exclusions++
			if last, ok := catchAll[proto]; ok {
				t.Fatalf("%s: exclusion %v comes after the %s catch-all at prio %d", dev, c, proto, last)
			}
		}
		if want := 5 + 2 + 2*1003; exclusions != want {
			t.Errorf("%s: %d exclusion filters, want %d", dev, exclusions, want)
		}
		if len(catchAll) != 2 {
			t.Errorf("%s: catch-all filters %v, want one per protocol", dev, catchAll)
		}
	}
}

func TestTooManyExclusionFiltersAreAnError(t *testing.T) {
	t.Parallel()
	limits := &types.NetworkLimits{
		ExcludeNetworks: []types.ExcludeNetwork{
			{Type: portsExclusion, PortConfig: &types.PortConfig{TCP: []string{"1-65535"}}},
		},
	}
	limits.Latency, _ = types.ParseDuration("10ms")
	var cmds [][]string
	if err := newTestTCManager().applyEgressLimits("eth0", limits, &cmds); err == nil {
		t.Fatal("131070 port exclusion filters were placed on one interface")
	}
}

// netemArgs returns the arguments after "netem" in each direction.
func netemArgs(t *testing.T, limits *types.NetworkLimits) [][]string {
	t.Helper()
	var netems [][]string
	for _, c := range shapingCommands(t, limits) {
		for i, w := range c {
			if w == netemKind {
				netems = append(netems, c[i+1:])
			}
		}
	}
	if len(netems) != 2 {
		t.Fatalf("want a netem per direction, got %v", netems)
	}
	return netems
}

func TestNetemSplitsTheRoundTripExactly(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ latency, jitter string }{{"1ms", "1ms"}, {"51ms", "11ms"}, {"500us", "100us"}, {"3us", "1us"}} {
		latency, err := types.ParseDuration(c.latency)
		if err != nil {
			t.Fatal(err)
		}
		jitter, err := types.ParseDuration(c.jitter)
		if err != nil {
			t.Fatal(err)
		}
		var delaySum, jitterSum time.Duration
		netems := netemArgs(t, &types.NetworkLimits{Latency: latency, Jitter: jitter})
		for _, args := range netems {
			d, err := time.ParseDuration(args[1])
			if err != nil {
				t.Fatal(err)
			}
			j, err := time.ParseDuration(args[2])
			if err != nil {
				t.Fatal(err)
			}
			delaySum, jitterSum = delaySum+d, jitterSum+j
		}
		//nolint:gosec // Test durations are a few milliseconds.
		if delaySum != time.Duration(latency.ToNanoseconds()) || jitterSum != time.Duration(jitter.ToNanoseconds()) {
			t.Errorf("latency %s jitter %s: egress + ingress is delay %v jitter %v (netem %v)", c.latency, c.jitter, delaySum, jitterSum, netems)
		}
	}
}

func TestNetemKeepsTheLossAsConfigured(t *testing.T) {
	t.Parallel()
	for _, s := range []string{"0.001%", "0.125%", "5%"} {
		loss, err := types.ParseLoss(s)
		if err != nil {
			t.Fatal(err)
		}
		for _, args := range netemArgs(t, &types.NetworkLimits{Loss: loss}) {
			if args[1] != s {
				t.Errorf("loss %s becomes netem loss %s", s, args[1])
			}
		}
	}
}
