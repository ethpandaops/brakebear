package uplink

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"go.opentelemetry.io/otel/attribute"

	"github.com/ethpandaops/brakebear/internal/types"
)

const (
	chainName   = "BRAKEBEAR_UPLINK"
	markMask    = 0x0f000000
	markShift   = 24
	rootHandle  = "b0:"
	parentClass = "b0:1"
	otherClass  = "b0:ff"
	otherLeaf   = "af:"
	otherRate   = "100gbit"
	otherBurst  = "131072"
)

type clientAddrs struct {
	IPv4 string
	IPv6 string
}

func clientMark(i int) uint32 {
	return uint32(i+1) << markShift
}

func clientClass(i int) string {
	return fmt.Sprintf("b0:%x", 0x10+i)
}

func clientLeaf(i int) string {
	return fmt.Sprintf("%x:", 0xb1+i)
}

func tcRate(bits uint64) string {
	return fmt.Sprintf("%dbit", bits)
}

func expectedClasses(clients int) []string {
	out := []string{parentClass, otherClass}
	for i := range clients {
		out = append(out, clientClass(i))
	}
	return out
}

// htbBurst lets a class send two full 64 KiB GSO/TSO packets back to back, or
// one millisecond at its rate when that is larger. tc's default is one MTU, so
// every offloaded packet would otherwise exceed the bucket.
func htbBurst(bits uint64) string {
	const gsoPackets = 2 * 65536
	return strconv.FormatUint(max(gsoPackets, bits/8/1000), 10)
}

func treeCommands(dev string, limit *types.Rate, clients int, emu *emulation) [][]string {
	total := limit.ToBytes() * 8
	share := total / uint64(clients)
	cmds := [][]string{
		{"tc", "qdisc", "replace", "dev", dev, "root", "handle", rootHandle, "htb", "default", "ff"},
		{"tc", "class", "add", "dev", dev, "parent", rootHandle, "classid", parentClass, "htb", "rate", tcRate(total), "ceil", tcRate(total), "burst", htbBurst(total), "cburst", htbBurst(total)},
		{"tc", "class", "add", "dev", dev, "parent", rootHandle, "classid", otherClass, "htb", "rate", otherRate, "ceil", otherRate, "burst", otherBurst, "cburst", otherBurst, "quantum", "60000"},
		{"tc", "qdisc", "add", "dev", dev, "parent", otherClass, "handle", otherLeaf, "fq_codel"},
	}
	for i := range clients {
		cmds = append(cmds,
			[]string{"tc", "class", "add", "dev", dev, "parent", parentClass, "classid", clientClass(i), "htb", "rate", tcRate(share), "ceil", tcRate(total), "burst", htbBurst(share), "cburst", htbBurst(total)},
			append([]string{"tc", "qdisc", "add", "dev", dev, "parent", clientClass(i), "handle", clientLeaf(i)}, leafQdisc(total, emu)...),
			[]string{"tc", "filter", "add", "dev", dev, "parent", rootHandle, "protocol", "all", "prio", "10",
				"handle", fmt.Sprintf("0x%x/0x%x", clientMark(i), markMask), "fw", "classid", clientClass(i)},
		)
	}
	return cmds
}

// leafQdisc is the queue at the end of a client lane: fq_codel, or netem when
// latency, jitter or loss is configured. netem holds every delayed packet, so
// its limit covers twice the lane's ceiling over the delay, in 1500 B packets.
func leafQdisc(ceilBits uint64, emu *emulation) []string {
	if emu == nil {
		return []string{"fq_codel"}
	}
	inFlight := ceilBits / 8 * uint64(emu.delay+emu.jitter) / uint64(time.Second) / 1500
	args := []string{"netem", "limit", strconv.FormatUint(max(1000, 2*inFlight), 10)}
	if emu.delay > 0 {
		args = append(args, "delay", fmt.Sprintf("%dus", emu.delay.Microseconds()))
		if emu.jitter > 0 {
			args = append(args, fmt.Sprintf("%dus", emu.jitter.Microseconds()))
		}
	}
	if emu.loss > 0 {
		args = append(args, "loss", strconv.FormatFloat(emu.loss, 'f', -1, 64)+"%")
	}
	return args
}

func leafKind(emu *emulation) string {
	if emu == nil {
		return "fq_codel"
	}
	return "netem"
}

func markRules(devs Devices, addrs []clientAddrs, ipv6 bool) [][]string {
	var rules [][]string
	for i, a := range addrs {
		ip, prefix := a.IPv4, "/32"
		if ipv6 {
			ip, prefix = a.IPv6, "/128"
		}
		if ip == "" {
			continue
		}
		mark := fmt.Sprintf("0x%x/0x%x", clientMark(i), markMask)
		rules = append(rules,
			[]string{"-s", ip + prefix, "-i", devs.Bridge, "-o", devs.Uplink, "-j", "MARK", "--set-xmark", mark},
			[]string{"-d", ip + prefix, "-i", devs.Uplink, "-o", devs.Bridge, "-j", "MARK", "--set-xmark", mark},
		)
	}
	return rules
}

func restoreInput(rules [][]string) string {
	var b strings.Builder
	b.WriteString("*mangle\n")
	fmt.Fprintf(&b, ":%s - [0:0]\n", chainName)
	fmt.Fprintf(&b, "-F %s\n", chainName)
	for _, r := range rules {
		fmt.Fprintf(&b, "-A %s %s\n", chainName, strings.Join(r, " "))
	}
	b.WriteString("COMMIT\n")
	return b.String()
}

// TCLabels names the classes and leaf qdiscs of both uplink trees, so exported
// tc series carry the direction, lane and client container they belong to.
func TCLabels(cfg Config, devs Devices) map[string]map[string][]attribute.KeyValue {
	out := map[string]map[string][]attribute.KeyValue{}
	for dev, direction := range map[string]string{devs.Uplink: "upload", devs.Bridge: "download"} {
		dir := attribute.String("brakebear.uplink.direction", direction)
		labels := map[string][]attribute.KeyValue{
			rootHandle:  {dir, attribute.String("brakebear.uplink.lane", "root")},
			parentClass: {dir, attribute.String("brakebear.uplink.lane", "shared")},
			otherClass:  {dir, attribute.String("brakebear.uplink.lane", "other")},
			otherLeaf:   {dir, attribute.String("brakebear.uplink.lane", "other")},
		}
		for i, cl := range cfg.Clients {
			lane := []attribute.KeyValue{dir, attribute.String("brakebear.uplink.lane", "client"), attribute.String("brakebear.uplink.client", cl.Name)}
			labels[clientClass(i)] = lane
			labels[clientLeaf(i)] = lane
		}
		out[dev] = labels
	}
	return out
}
