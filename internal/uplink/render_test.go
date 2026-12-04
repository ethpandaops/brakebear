package uplink

import (
	"strings"
	"testing"

	"github.com/ethpandaops/brakebear/internal/types"
)

func TestRestoreInputMarksOnlyUplinkPathsPerClient(t *testing.T) {
	addrs := []clientAddrs{{IPv4: "172.18.0.2", IPv6: "2604:a880::b"}, {}, {IPv4: "172.18.0.4"}}

	v4 := restoreInput(markRules("eth0", addrs, false))
	for _, want := range []string{
		"-A BRAKEBEAR_UPLINK -o eth0 -s 172.18.0.2/32 -j MARK --set-xmark 0x1000000/0xf000000",
		"-A BRAKEBEAR_UPLINK -i eth0 -d 172.18.0.2/32 -j MARK --set-xmark 0x1000000/0xf000000",
		"-A BRAKEBEAR_UPLINK -o eth0 -s 172.18.0.4/32 -j MARK --set-xmark 0x3000000/0xf000000",
	} {
		if !strings.Contains(v4, want) {
			t.Fatalf("missing %q in\n%s", want, v4)
		}
	}
	if strings.Contains(v4, "0x2000000") {
		t.Fatalf("client without an address got a rule:\n%s", v4)
	}

	v6 := restoreInput(markRules("eth0", addrs, true))
	if !strings.Contains(v6, "-i eth0 -d 2604:a880::b/128 -j MARK --set-xmark 0x1000000/0xf000000") || strings.Contains(v6, "172.18") {
		t.Fatalf("unexpected ip6tables input:\n%s", v6)
	}
}

func TestHTBBurstCoversGSOAndScalesWithRate(t *testing.T) {
	for rate, want := range map[string]string{"20Mbps": "131072", "1Gbps": "131072", "10Gbps": "1250000"} {
		r, err := types.ParseRate(rate)
		if err != nil {
			t.Fatal(err)
		}
		if got := htbBurst(r); got != want {
			t.Fatalf("htbBurst(%s) = %s, want %s", rate, got, want)
		}
	}
}

func TestTreeCommandsShareOneParentLimit(t *testing.T) {
	limit, err := types.ParseRate("50Mbps")
	if err != nil {
		t.Fatal(err)
	}
	cmds := treeCommands("eth0", limit, 2)
	var joined []string
	for _, c := range cmds {
		joined = append(joined, strings.Join(c, " "))
	}
	all := strings.Join(joined, "\n")
	for _, want := range []string{
		"tc class add dev eth0 parent b0: classid b0:1 htb rate 50mbit ceil 50mbit burst 131072 cburst 131072",
		"tc class add dev eth0 parent b0:1 classid b0:10 htb rate 25mbit ceil 50mbit burst 131072 cburst 131072",
		"tc class add dev eth0 parent b0:1 classid b0:11 htb rate 25mbit ceil 50mbit burst 131072 cburst 131072",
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
