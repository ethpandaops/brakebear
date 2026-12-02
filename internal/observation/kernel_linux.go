//go:build linux

package observation

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

type kernelValue struct {
	value uint64
	width int
}
type kernelObject struct {
	key      string
	kind     string
	index    int
	name     string
	linkKind string
	master   int
	peer     int
	handle   uint32
	parent   uint32
	tcKind   string
	values   map[string]kernelValue
	params   []Parameter
	options  string // raw options identity; never exported
}

type kernelReader struct {
	socket  *nl.NetlinkSocket
	monitor *nl.NetlinkSocket
	seq     uint32
}

func openKernel(path string) (*kernelReader, error) {
	namespace, err := netns.GetFromPath(path)
	if err != nil {
		return nil, fmt.Errorf("openKernel: %w", err)
	}
	defer func() { _ = namespace.Close() }()
	socket, err := nl.GetNetlinkSocketAt(namespace, netns.None(), unix.NETLINK_ROUTE)
	if err != nil {
		return nil, fmt.Errorf("openKernel: %w", err)
	}
	monitor, err := nl.SubscribeAt(namespace, netns.None(), unix.NETLINK_ROUTE, unix.RTNLGRP_LINK, unix.RTNLGRP_TC)
	if err != nil {
		socket.Close()
		return nil, fmt.Errorf("change subscription required: %w", err)
	}
	_ = monitor.SetReceiveBufferSize(1<<20, false)
	return &kernelReader{socket: socket, monitor: monitor}, nil
}
func (r *kernelReader) Close() { r.socket.Close(); r.monitor.Close() }

// Changed drains a bounded notification stream. A gap/error forces rediscovery
// and fresh generations; notification messages are never interpreted as counters.
func (r *kernelReader) Changed() (bool, error) {
	fd := r.monitor.GetFd()
	if fd < 0 || fd > math.MaxInt32 {
		return true, errors.New("invalid netlink descriptor")
	}
	changed := false
	for range 64 {
		fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		n, err := unix.Poll(fds, 0)
		if err != nil {
			return true, fmt.Errorf("Changed: %w", err)
		}
		if n == 0 {
			return changed, nil
		}
		_ = r.monitor.SetReceiveTimeout(&unix.Timeval{Usec: 1000})
		messages, _, err := r.monitor.Receive()
		if err != nil {
			return true, fmt.Errorf("Changed: %w", err)
		}
		for _, m := range messages {
			if m.Header.Type == unix.NLMSG_OVERRUN {
				return true, errors.New("netlink monitor overrun")
			}
			changed = true
		}
	}
	return true, errors.New("netlink change drain budget exceeded")
}

//nolint:funcorder // Helpers stay beside their state-machine phase.
func (r *kernelReader) dump(kind int, deadline time.Time) ([][]byte, error) {
	return r.dumpAt(kind, 0, 0, deadline)
}

//nolint:funcorder,gocognit,gocyclo,cyclop,funlen // Bounded wire transition; helpers are kept beside their phase.
func (r *kernelReader) dumpAt(kind, index int, parent uint32, deadline time.Time) ([][]byte, error) {
	if index < 0 || index > math.MaxInt32 {
		return nil, errors.New("invalid interface index")
	}
	request := nl.NewNetlinkRequest(kind, unix.NLM_F_DUMP|unix.NLM_F_REQUEST)
	if kind == unix.RTM_GETLINK {
		request.AddData(nl.NewIfInfomsg(unix.AF_UNSPEC))
	} else {
		request.AddData(&nl.TcMsg{Family: unix.AF_UNSPEC, Ifindex: int32(index), Parent: parent})
	}
	r.seq++
	request.Seq = r.seq
	remaining := time.Until(deadline)
	if remaining <= 0 {
		return nil, unix.EAGAIN
	}
	tv := unix.NsecToTimeval(remaining.Nanoseconds())
	_ = r.socket.SetSendTimeout(&tv)
	if err := r.socket.Send(request); err != nil {
		return nil, fmt.Errorf("dumpAt: %w", err)
	}
	result := [][]byte{}
	size := 0
	for {
		remaining = time.Until(deadline)
		if remaining <= 0 {
			return nil, unix.EAGAIN
		}
		tv = unix.NsecToTimeval(remaining.Nanoseconds())
		_ = r.socket.SetReceiveTimeout(&tv)
		messages, from, err := r.socket.Receive()
		if err != nil {
			return nil, fmt.Errorf("dumpAt: %w", err)
		}
		if from.Pid != 0 {
			return nil, errors.New("non-kernel netlink response")
		}
		for _, m := range messages {
			if m.Header.Seq != r.seq {
				continue
			}
			if m.Header.Flags&unix.NLM_F_DUMP_INTR != 0 {
				return nil, nl.ErrDumpInterrupted
			}
			switch m.Header.Type {
			case unix.NLMSG_DONE:
				if len(m.Data) >= 4 && binary.NativeEndian.Uint32(m.Data) > math.MaxInt32 {
					return nil, errors.New("netlink dump failed")
				}
				return result, nil
			case unix.NLMSG_ERROR:
				if len(m.Data) < 4 {
					return nil, errors.New("short netlink error")
				}
				code := int64(binary.NativeEndian.Uint32(m.Data))
				if code > math.MaxInt32 {
					code -= 1 << 32
				}
				if code > 0 {
					return nil, errors.New("invalid positive netlink errno")
				}
				if code < 0 {
					return nil, fmt.Errorf("netlink kernel error: %w", syscall.Errno(uint32(-code))) //nolint:gosec // Negative int32 errno fits uint32.
				}
			default:
				size += len(m.Data)
				if size > 2<<20 || len(result) >= 4096 {
					return nil, errors.New("netlink dump bound exceeded")
				}
				result = append(result, m.Data)
			}
		}
	}
}

//nolint:gocyclo,cyclop // Keep the bounded wire/lifecycle transition and its failure paths together.
func (r *kernelReader) Read(deadline time.Time) ([]kernelObject, error) {
	objects := []kernelObject{}
	for _, kind := range []int{unix.RTM_GETLINK, unix.RTM_GETQDISC} {
		raw, err := r.dump(kind, deadline)
		if err != nil {
			return nil, fmt.Errorf("Read: %w", err)
		}
		for _, data := range raw {
			var o kernelObject
			if kind == unix.RTM_GETLINK {
				o, err = parseLink(data)
			} else {
				o, err = parseTC(data, kind == unix.RTM_GETTCLASS)
			}
			if err != nil {
				return nil, fmt.Errorf("Read: %w", err)
			}
			objects = append(objects, o)
		}
	}
	// Linux class dumps require a concrete interface index; ifindex=0 silently
	// returns no classes. Query each interface that has a classful qdisc.
	indices := map[int]bool{}
	for _, o := range objects {
		if o.kind == wireQdisc && (o.tcKind == wireHtb || o.tcKind == "hfsc" || o.tcKind == "prio" || o.tcKind == "drr") {
			indices[o.index] = true
		}
	}
	if len(indices) > 32 {
		return nil, errors.New("class dump interface bound exceeded")
	}
	for index := range indices {
		raw, err := r.dumpAt(unix.RTM_GETTCLASS, index, 0, deadline)
		if err != nil {
			return nil, fmt.Errorf("Read: %w", err)
		}
		for _, b := range raw {
			o, err := parseTC(b, true)
			if err != nil {
				return nil, fmt.Errorf("Read: %w", err)
			}
			objects = append(objects, o)
		}
	}
	return objects, nil
}

func attributes(b []byte) (map[uint16][]byte, error) {
	result := map[uint16][]byte{}
	attrs, err := nl.ParseRouteAttr(b)
	if err != nil {
		return nil, fmt.Errorf("attributes: %w", err)
	}
	for _, a := range attrs {
		result[a.Attr.Type&0x3fff] = a.Value
	}
	return result, nil
}
func cstring(b []byte) string { return strings.TrimRight(string(b), "\x00") }
func parseLink(b []byte) (kernelObject, error) {
	o := kernelObject{kind: wireLink, values: map[string]kernelValue{}, params: []Parameter{}}
	if len(b) < 16 {
		return o, errors.New("short ifinfomsg")
	}
	o.index = int(binary.NativeEndian.Uint32(b[4:8]))
	o.key = "link/" + strconv.Itoa(o.index)
	attrs, err := attributes(b[16:])
	if err != nil {
		return o, fmt.Errorf("parseLink: %w", err)
	}
	o.name = cstring(attrs[unix.IFLA_IFNAME])
	o.linkKind = "device"
	if v := attrs[unix.IFLA_LINKINFO]; len(v) > 0 {
		info, e := attributes(v)
		if e != nil {
			return o, fmt.Errorf("parseLink: %w", e)
		}
		if k := cstring(info[unix.IFLA_INFO_KIND]); k != "" {
			o.linkKind = k
		}
	}
	if v := attrs[unix.IFLA_MASTER]; len(v) >= 4 {
		o.master = int(binary.NativeEndian.Uint32(v))
	}
	if v := attrs[unix.IFLA_LINK]; len(v) >= 4 {
		o.peer = int(binary.NativeEndian.Uint32(v))
	}
	if v := attrs[unix.IFLA_TXQLEN]; len(v) >= 4 {
		o.params = append(o.params, parameter("tx_queue_len_packets", uint64(binary.NativeEndian.Uint32(v))))
	}
	// Presence and width come from the actual attributes, never zero-filled wrappers.
	stat, width := attrs[unix.IFLA_STATS64], 8
	if len(stat) < 8*8 {
		stat, width = attrs[unix.IFLA_STATS], 4
	}
	names := []string{"rx_packets", "tx_packets", wireRXBytes, "tx_bytes", "rx_errors", "tx_errors", "rx_dropped", "tx_dropped"}
	for i, name := range names {
		offset := i * width
		if len(stat) < offset+width {
			continue
		}
		var n uint64
		if width == 8 {
			n = binary.NativeEndian.Uint64(stat[offset:])
		} else {
			n = uint64(binary.NativeEndian.Uint32(stat[offset:]))
		}
		o.values[name] = kernelValue{n, width * 8}
	}
	return o, nil
}

func parseTC(b []byte, class bool) (kernelObject, error) {
	o := kernelObject{kind: wireQdisc, values: map[string]kernelValue{}, params: []Parameter{}}
	if class {
		o.kind = wireClass
	}
	if len(b) < 20 {
		return o, errors.New("short tcmsg")
	}
	o.index = int(binary.NativeEndian.Uint32(b[4:8]))
	o.handle = binary.NativeEndian.Uint32(b[8:12])
	o.parent = binary.NativeEndian.Uint32(b[12:16])
	o.key = fmt.Sprintf("%s/%d/%x/%x", o.kind, o.index, o.handle, o.parent)
	attrs, err := attributes(b[20:])
	if err != nil {
		return o, fmt.Errorf("parseTC: %w", err)
	}
	o.tcKind = cstring(attrs[nl.TCA_KIND])
	o.options = string(attrs[nl.TCA_OPTIONS])
	if v := attrs[nl.TCA_STATS]; len(v) >= 32 {
		o.values["bytes"] = kernelValue{binary.NativeEndian.Uint64(v), 64}
		for i, name := range []string{wirePackets, wireDrops, wireOverlimits} {
			o.values[name] = kernelValue{uint64(binary.NativeEndian.Uint32(v[8+i*4:])), 32}
		}
		o.values[wireQlenPackets] = kernelValue{uint64(binary.NativeEndian.Uint32(v[28:])), 32}
		if len(v) >= 36 {
			o.values[wireBacklogBytes] = kernelValue{uint64(binary.NativeEndian.Uint32(v[32:])), 32}
		}
	}
	if v := attrs[nl.TCA_STATS2]; len(v) > 0 {
		stats, e := attributes(v)
		if e != nil {
			return o, fmt.Errorf("parseTC: %w", e)
		}
		if a := stats[nl.TCA_STATS_BASIC]; len(a) >= 12 {
			o.values["bytes"] = kernelValue{binary.NativeEndian.Uint64(a), 64}
			o.values[wirePackets] = kernelValue{uint64(binary.NativeEndian.Uint32(a[8:])), 32}
		}
		if a := stats[nl.TCA_STATS_PKT64]; len(a) >= 8 {
			o.values[wirePackets] = kernelValue{binary.NativeEndian.Uint64(a), 64}
		}
		if a := stats[nl.TCA_STATS_QUEUE]; len(a) >= 20 {
			for i, name := range []string{wireQlenPackets, wireBacklogBytes, wireDrops, "requeues", wireOverlimits} {
				o.values[name] = kernelValue{uint64(binary.NativeEndian.Uint32(a[i*4:])), 32}
			}
		}
	}
	o.params = parseParameters(o.tcKind, attrs[nl.TCA_OPTIONS], class)
	return o, nil
}

func parameter(name string, n uint64) Parameter {
	return Parameter{Name: name, Value: decimal(n), Source: "kernel_netlink"}
}

//nolint:gocognit,gocyclo,cyclop // Keep the bounded wire/lifecycle transition and its failure paths together.
func parseParameters(kind string, options []byte, class bool) []Parameter {
	result := []Parameter{}
	if kind == wireHtb && class {
		attrs, err := attributes(options)
		if err != nil {
			return result
		}
		if v := attrs[nl.TCA_HTB_PARMS]; len(v) >= nl.SizeofTcHtbCopt {
			opt := nl.DeserializeTcHtbCopt(v)
			rate, ceil := uint64(opt.Rate.Rate), uint64(opt.Ceil.Rate)
			if b := attrs[nl.TCA_HTB_RATE64]; len(b) >= 8 {
				rate = binary.NativeEndian.Uint64(b)
			}
			if b := attrs[nl.TCA_HTB_CEIL64]; len(b) >= 8 {
				ceil = binary.NativeEndian.Uint64(b)
			}
			if rate <= ^uint64(0)/8 {
				result = append(result, parameter("rate_bps", rate*8))
			}
			if ceil <= ^uint64(0)/8 {
				result = append(result, parameter("ceil_bps", ceil*8))
			}
			result = append(result, parameter("quantum_bytes", uint64(opt.Quantum)))
			// Buffer/cbuffer are scheduler ticks, not bytes. Convert using the
			// kernel psched scale as tc does; omit when that scale is unavailable.
			if n, ok := burstBytes(rate, opt.Buffer, netlink.TickInUsec()); ok {
				result = append(result, parameter("burst_bytes", n))
			}
			if n, ok := burstBytes(ceil, opt.Cbuffer, netlink.TickInUsec()); ok {
				result = append(result, parameter("cburst_bytes", n))
			}
		}
	}
	if kind == "netem" && len(options) >= 24 {
		result = append(result, parameter("queue_limit_packets", uint64(binary.NativeEndian.Uint32(options[4:]))))
		result = append(result, parameter("netem_loss_ppm", uint64(binary.NativeEndian.Uint32(options[8:]))*1_000_000/0xffffffff))
		if attrs, err := attributes(options[24:]); err == nil {
			// Modern netem latency/jitter attributes carry exact nanoseconds.
			for typ, name := range map[uint16]string{10: "netem_delay_ns", 11: "netem_jitter_ns"} {
				if v := attrs[typ]; len(v) >= 8 {
					result = append(result, parameter(name, binary.NativeEndian.Uint64(v)))
				}
			}
		}
	}
	if (kind == wirePFIFO || kind == wireBFIFO || kind == "pfifo_head_drop") && len(options) >= 4 {
		name := "queue_limit_packets"
		if kind == wireBFIFO {
			name = "queue_limit_bytes"
		}
		result = append(result, parameter(name, uint64(binary.NativeEndian.Uint32(options))))
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Name < result[j].Name })
	return result
}

// burstBytes reports the effective byte allowance reconstructed from the
// kernel token-time budget (rounded down), not an original CLI argument.
func burstBytes(rate uint64, ticks uint32, ticksPerUsec float64) (uint64, bool) {
	if ticksPerUsec <= 0 || math.IsInf(ticksPerUsec, 0) || math.IsNaN(ticksPerUsec) {
		return 0, false
	}
	value := float64(rate) * float64(ticks) / ticksPerUsec / 1_000_000
	if value < 0 || value >= math.Exp2(64) || math.IsNaN(value) {
		return 0, false
	}
	return uint64(value), true
}
func tcHandle(n uint32) string { return fmt.Sprintf("%x:%x", n>>16, n&0xffff) }
func tcParent(n uint32) string {
	if n == 0xffffffff {
		return "root"
	}
	if n == 0xfffffff1 {
		return wireIngress
	}
	return tcHandle(n)
}
