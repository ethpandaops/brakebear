package uplink

import (
	"strings"
	"testing"

	"github.com/ethpandaops/brakebear/internal/types"
)

func TestRestoreInputMarksOnlyUplinkPathsPerClient(t *testing.T) {
	addrs := []clientAddrs{{IPv4: "172.18.0.2", IPv6: "2604:a880::b"}, {}, {IPv4: "172.18.0.4"}}
	devs := Devices{Uplink: "eth0", Bridge: "br-abc"}

	v4 := restoreInput(markRules(devs, addrs, false))
	for _, want := range []string{
		"-A BRAKEBEAR_UPLINK -s 172.18.0.2/32 -i br-abc -o eth0 -j MARK --set-xmark 0x1000000/0xf000000",
		"-A BRAKEBEAR_UPLINK -d 172.18.0.2/32 -i eth0 -o br-abc -j MARK --set-xmark 0x1000000/0xf000000",
		"-A BRAKEBEAR_UPLINK -s 172.18.0.4/32 -i br-abc -o eth0 -j MARK --set-xmark 0x3000000/0xf000000",
	} {
		if !strings.Contains(v4, want) {
			t.Fatalf("missing %q in\n%s", want, v4)
		}
	}
	if strings.Contains(v4, "0x2000000") {
		t.Fatalf("client without an address got a rule:\n%s", v4)
	}

	v6 := restoreInput(markRules(devs, addrs, true))
	if !strings.Contains(v6, "-d 2604:a880::b/128 -i eth0 -o br-abc -j MARK --set-xmark 0x1000000/0xf000000") || strings.Contains(v6, "172.18") {
		t.Fatalf("unexpected ip6tables input:\n%s", v6)
	}
}

func TestHTBBurstCoversGSOAndScalesWithRate(t *testing.T) {
	for bits, want := range map[uint64]string{20_000_000: "131072", 1_000_000_000: "131072", 10_000_000_000: "1250000"} {
		if got := htbBurst(bits); got != want {
			t.Fatalf("htbBurst(%d) = %s, want %s", bits, got, want)
		}
	}
}

func TestTreeSplitsGbitRateWithoutOvercommitting(t *testing.T) {
	limit, err := types.ParseRate("1Gbps")
	if err != nil {
		t.Fatal(err)
	}
	all := ""
	for _, c := range treeCommands("eth0", limit, 2, nil) {
		all += strings.Join(c, " ") + "\n"
	}
	if !strings.Contains(all, "classid b0:10 htb rate 500000000bit ceil 1000000000bit") {
		t.Fatalf("client lanes must split 1Gbps into two 500Mbit guarantees:\n%s", all)
	}
}

func TestValidateRejectsTruncatedAndStarvedRates(t *testing.T) {
	base := Config{Enabled: true, Network: "shared", UploadRate: "50Mbps", DownloadRate: "100Mbps", Clients: []Client{{Name: "beacon"}, {Name: "execution"}}}
	if err := base.Validate(); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	for _, rate := range []string{"1.5Gbps", "0.5Gbps", "10bps"} {
		c := base
		c.UploadRate = rate
		if err := c.Validate(); err == nil {
			t.Fatalf("upload_rate %s accepted", rate)
		}
	}
}

func TestDefaultRootDetection(t *testing.T) {
	for show, want := range map[string]bool{
		"qdisc fq_codel 0: root refcnt 2 limit 10240p flows 1024\n": true,
		"qdisc noqueue 0: root refcnt 2\n":                          true,
		"qdisc mq 0: root\n":                                        true,
		"qdisc htb 1: root refcnt 2 r2q 10 default 0x10\n":          false,
		"qdisc cake 8001: root refcnt 2 bandwidth 50Mbit\n":         false,
	} {
		if got := isDefaultRoot(show); got != want {
			t.Fatalf("isDefaultRoot(%q) = %v, want %v", show, got, want)
		}
	}
}

func TestTreeCommandsShareOneParentLimit(t *testing.T) {
	limit, err := types.ParseRate("50Mbps")
	if err != nil {
		t.Fatal(err)
	}
	cmds := treeCommands("eth0", limit, 2, nil)
	var joined []string
	for _, c := range cmds {
		joined = append(joined, strings.Join(c, " "))
	}
	all := strings.Join(joined, "\n")
	for _, want := range []string{
		"tc class add dev eth0 parent b0: classid b0:1 htb rate 50000000bit ceil 50000000bit burst 131072 cburst 131072",
		"tc class add dev eth0 parent b0:1 classid b0:10 htb rate 25000000bit ceil 50000000bit burst 131072 cburst 131072",
		"tc class add dev eth0 parent b0:1 classid b0:11 htb rate 25000000bit ceil 50000000bit burst 131072 cburst 131072",
		"tc filter add dev eth0 parent b0: protocol all prio 10 handle 0x2000000/0xf000000 fw classid b0:11",
		"tc class add dev eth0 parent b0: classid b0:ff htb rate 100gbit ceil 100gbit burst 131072 cburst 131072",
	} {
		if !strings.Contains(all, want) {
			t.Fatalf("missing %q in\n%s", want, all)
		}
	}
}

func TestTCLabelsNameLanesPerDirection(t *testing.T) {
	cfg := Config{Clients: []Client{{Name: "beacon"}, {Name: "execution"}}}
	labels := TCLabels(cfg, Devices{Uplink: "eth0", Bridge: "br-abc"})
	get := func(dev, handle, key string) string {
		for _, kv := range labels[dev][handle] {
			if string(kv.Key) == key {
				return kv.Value.AsString()
			}
		}
		return ""
	}
	for _, c := range []struct{ dev, handle, key, want string }{
		{"eth0", "b0:11", "brakebear.uplink.client", "execution"},
		{"eth0", "b2:", "brakebear.uplink.client", "execution"},
		{"eth0", "b0:10", "brakebear.uplink.direction", "upload"},
		{"br-abc", "b0:10", "brakebear.uplink.direction", "download"},
		{"br-abc", "b1:", "brakebear.uplink.client", "beacon"},
		{"br-abc", "b0:1", "brakebear.uplink.lane", "shared"},
		{"br-abc", "af:", "brakebear.uplink.lane", "other"},
		{"br-abc", "b0:ff", "brakebear.uplink.client", ""},
	} {
		if got := get(c.dev, c.handle, c.key); got != c.want {
			t.Fatalf("%s %s %s = %q, want %q", c.dev, c.handle, c.key, got, c.want)
		}
	}
}

func TestEmulationSplitsRoundTripAndSizesNetemQueue(t *testing.T) {
	cfg := Config{Enabled: true, Network: "shared", UploadRate: "50Mbps", DownloadRate: "100Mbps",
		Clients: []Client{{Name: "beacon"}, {Name: "execution"}}, Latency: "100ms", Jitter: "10ms", Loss: "0.5%"}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	emu, err := cfg.emulation()
	if err != nil {
		t.Fatal(err)
	}
	limit, _ := types.ParseRate("1Gbps")
	all := ""
	for _, c := range treeCommands("eth0", limit, 2, emu) {
		all += strings.Join(c, " ") + "\n"
	}
	for _, want := range []string{
		"parent b0:10 handle b1: netem limit 9166 delay 50000us 5000us loss 0.5%",
		"parent b0:11 handle b2: netem limit 9166 delay 50000us 5000us loss 0.5%",
		"parent b0:ff handle af: fq_codel",
	} {
		if !strings.Contains(all, want) {
			t.Fatalf("missing %q in\n%s", want, all)
		}
	}
	none, _ := (&Config{}).emulation()
	if got := strings.Join(leafQdisc(1_000_000_000, none), " "); got != "fq_codel" {
		t.Fatalf("leaf without emulation = %q", got)
	}
	for _, bad := range []Config{{Jitter: "5ms"}, {Latency: "10ms", Jitter: "20ms"}, {Loss: "150%"}} {
		if _, err := bad.emulation(); err == nil {
			t.Fatalf("accepted %+v", bad)
		}
	}
}
