package uplink

import (
	"fmt"
	"math"
	"strconv"
	"strings"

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
	kindFQCodel = "fq_codel"
	tcAdd       = "add"
	tcQdisc     = "qdisc"
	argDev      = "dev"
	argBurst    = "burst"
	argParent   = "parent"
	argHandle   = "handle"
	argCburst   = "cburst"
	dirUpload   = "upload"
	dirDownload = "download"
)

type clientAddrs struct {
	IPv4 string
	IPv6 string
}

func clientMark(i int) uint32 {
	return uint32(i+1) << markShift //nolint:gosec // i is below maxClients.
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

// htbBurst lets a class send two full 64 KiB GSO/TSO packets back to back, or
// one millisecond at its rate when that is larger. tc's default is one MTU, so
// every offloaded packet would otherwise exceed the bucket.
func htbBurst(bits uint64) string {
	const gsoPackets = 2 * 65536
	return strconv.FormatUint(max(gsoPackets, bits/8/1000), 10)
}

func treeCommands(dev string, limit *types.Rate, clients int, emu *emulation) [][]string {
	total := limit.ToBytes() * 8
	share := total / uint64(clients) //nolint:gosec // clients is between 1 and maxClients.
	cmds := make([][]string, 0, 4+3*clients)
	cmds = append(cmds,
		[]string{"tc", tcQdisc, tcAdd, argDev, dev, "root", argHandle, rootHandle, "htb", "default", "ff"},
		htbClass(dev, rootHandle, parentClass, tcRate(total), tcRate(total), htbBurst(total), htbBurst(total)),
		append(htbClass(dev, rootHandle, otherClass, otherRate, otherRate, otherBurst, otherBurst), "quantum", "60000"),
		[]string{"tc", tcQdisc, tcAdd, argDev, dev, argParent, otherClass, argHandle, otherLeaf, kindFQCodel},
	)
	for i := range clients {
		cmds = append(cmds,
			htbClass(dev, parentClass, clientClass(i), tcRate(share), tcRate(total), htbBurst(share), htbBurst(total)),
			append([]string{"tc", tcQdisc, tcAdd, argDev, dev, argParent, clientClass(i), argHandle, clientLeaf(i)}, leafQdisc(total, emu)...),
			[]string{
				"tc", "filter", tcAdd, argDev, dev, argParent, rootHandle, "protocol", "all", "prio", "10",
				argHandle, fmt.Sprintf("0x%x/0x%x", clientMark(i), markMask), "fw", "classid", clientClass(i),
			},
		)
	}
	return cmds
}

func htbClass(dev, parent, class, rate, ceil, burst, cburst string) []string {
	return []string{
		"tc", "class", tcAdd, argDev, dev, argParent, parent, "classid", class,
		"htb", "rate", rate, "ceil", ceil, argBurst, burst, argCburst, cburst,
	}
}

// leafQdisc is the queue at the end of a client lane: fq_codel, or netem when
// latency, jitter or loss is configured.
func leafQdisc(ceilBits uint64, emu *emulation) []string {
	if emu == nil {
		return []string{kindFQCodel}
	}
	args := []string{"netem", "limit", strconv.FormatUint(uint64(netemLimit(ceilBits, emu)), 10)}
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

// netemLimit is netem's queue length in packets. netem holds every delayed
// packet, so it covers twice the lane's ceiling over the delay in 1500 B
// packets, and never fewer than netem's own default of 1000.
func netemLimit(ceilBits uint64, emu *emulation) uint32 {
	inFlight := float64(ceilBits) / 8 * (emu.delay + emu.jitter).Seconds() / 1500
	return uint32(math.Min(math.Max(1000, 2*inFlight), math.MaxUint32))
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
	for dev, direction := range map[string]string{devs.Uplink: dirUpload, devs.Bridge: dirDownload} {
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
