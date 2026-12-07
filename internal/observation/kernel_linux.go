//go:build linux

package observation

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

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
	values   map[string]uint64
	params   map[string]uint64
	options  string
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

func (r *kernelReader) Changed() (bool, error) {
	fd := r.monitor.GetFd()
	if fd < 0 || fd > math.MaxInt32 {
		return true, errors.New("invalid netlink descriptor")
	}
	changed := false
	for range 64 {
		fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		n, err := unix.Poll(fds, 0)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return true, fmt.Errorf("Changed: poll: %w", err)
		}
		if n == 0 {
			return changed, nil
		}
		if fds[0].Revents&unix.POLLIN == 0 {
			return true, fmt.Errorf("Changed: poll revents %#x", fds[0].Revents)
		}
		_ = r.monitor.SetReceiveTimeout(&unix.Timeval{Usec: 1000})
		messages, _, err := r.monitor.Receive()
		if errors.Is(err, unix.EINTR) || errors.Is(err, unix.EAGAIN) {
			continue
		}
		if err != nil {
			return true, fmt.Errorf("Changed: receive: %w", err)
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

//nolint:funcorder,gocognit,gocyclo,cyclop,funlen // One bounded netlink dump with its failure paths.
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
		if errors.Is(err, unix.EINTR) {
			continue
		}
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

//nolint:gocyclo,cyclop // One bounded read of links, qdiscs and classes.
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
		if o.kind == kindQdisc && (o.tcKind == kindHTB || o.tcKind == "hfsc" || o.tcKind == "prio" || o.tcKind == "drr") {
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
			if flowQueueClass[o.tcKind] {
				continue
			}
			objects = append(objects, o)
		}
	}
	return objects, nil
}

// Flow-queueing qdiscs dump each active flow as a pseudo-class that appears and
// disappears with traffic; tracking them would invalidate the reader constantly.
//
//nolint:gochecknoglobals // Immutable kernel vocabulary.
var flowQueueClass = map[string]bool{"fq_codel": true, "fq_pie": true, "fq": true, "cake": true, "sfq": true}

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
	o := kernelObject{kind: kindLink, values: map[string]uint64{}, params: map[string]uint64{}}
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
		o.params[paramTxQueueLen] = uint64(binary.NativeEndian.Uint32(v))
	}
	stat, width := attrs[unix.IFLA_STATS64], 8
	if len(stat) < 8*8 {
		stat, width = attrs[unix.IFLA_STATS], 4
	}
	names := []string{valueRxPackets, valueTxPackets, valueRxBytes, valueTxBytes, valueRxErrors, valueTxErrors, valueRxDropped, valueTxDropped}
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
		o.values[name] = n
	}
	return o, nil
}

func parseTC(b []byte, class bool) (kernelObject, error) {
	o := kernelObject{kind: kindQdisc, values: map[string]uint64{}}
	if class {
		o.kind = kindClass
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
	o.options = stableOptions(o.tcKind, class, attrs[nl.TCA_OPTIONS])
	if v := attrs[nl.TCA_STATS]; len(v) >= 32 {
		o.values[valueBytes] = binary.NativeEndian.Uint64(v)
		for i, name := range []string{valuePackets, valueDrops, valueOverlimits} {
			o.values[name] = uint64(binary.NativeEndian.Uint32(v[8+i*4:]))
		}
		o.values[valueQlen] = uint64(binary.NativeEndian.Uint32(v[28:]))
		if len(v) >= 36 {
			o.values[valueBacklog] = uint64(binary.NativeEndian.Uint32(v[32:]))
		}
	}
	if v := attrs[nl.TCA_STATS2]; len(v) > 0 {
		stats, e := attributes(v)
		if e != nil {
			return o, fmt.Errorf("parseTC: %w", e)
		}
		if a := stats[nl.TCA_STATS_BASIC]; len(a) >= 12 {
			o.values[valueBytes] = binary.NativeEndian.Uint64(a)
			o.values[valuePackets] = uint64(binary.NativeEndian.Uint32(a[8:]))
		}
		if a := stats[nl.TCA_STATS_PKT64]; len(a) >= 8 {
			o.values[valuePackets] = binary.NativeEndian.Uint64(a)
		}
		if a := stats[nl.TCA_STATS_QUEUE]; len(a) >= 20 {
			for i, name := range []string{valueQlen, valueBacklog, valueDrops, valueRequeues, valueOverlimits} {
				o.values[name] = uint64(binary.NativeEndian.Uint32(a[i*4:]))
			}
		}
	}
	o.params = parseParameters(o.tcKind, attrs[nl.TCA_OPTIONS], class)
	return o, nil
}

//nolint:gocognit,gocyclo,cyclop // One readback per supported qdisc kind.
func parseParameters(kind string, options []byte, class bool) map[string]uint64 {
	result := map[string]uint64{}
	if kind == kindHTB && class {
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
				result[paramRate] = rate * 8
			}
			if ceil <= ^uint64(0)/8 {
				result[paramCeil] = ceil * 8
			}
			result[paramQuantum] = uint64(opt.Quantum)
			if n, ok := burstBytes(rate, opt.Buffer, netlink.TickInUsec()); ok {
				result[paramBurst] = n
			}
			if n, ok := burstBytes(ceil, opt.Cbuffer, netlink.TickInUsec()); ok {
				result[paramCburst] = n
			}
		}
	}
	if kind == "netem" && len(options) >= 24 {
		result[paramLimitPackets] = uint64(binary.NativeEndian.Uint32(options[4:]))
		result[paramLoss] = uint64(binary.NativeEndian.Uint32(options[8:]))
		if attrs, err := attributes(options[24:]); err == nil {
			for typ, name := range map[uint16]string{netemLatency64: paramDelay, netemJitter64: paramJitter} {
				if v := attrs[typ]; len(v) >= 8 {
					result[name] = binary.NativeEndian.Uint64(v)
				}
			}
		}
	}
	if (kind == kindPFIFO || kind == kindBFIFO || kind == "pfifo_head_drop") && len(options) >= 4 {
		name := paramLimitPackets
		if kind == kindBFIFO {
			name = paramLimitBytes
		}
		result[name] = uint64(binary.NativeEndian.Uint32(options))
	}
	return result
}

func stableOptions(kind string, class bool, options []byte) string {
	if kind != kindHTB || class {
		return string(options)
	}
	stable := slices.Clone(options)
	attrs, err := nl.ParseRouteAttr(stable)
	if err != nil {
		return string(stable)
	}
	for _, a := range attrs {
		// tc_htb_glob: version, rate2quantum, defcls, debug, direct_pkts (u32 each); direct_pkts counts traffic.
		if a.Attr.Type&0x3fff == nl.TCA_HTB_INIT && len(a.Value) >= 20 {
			clear(a.Value[16:20])
		}
	}
	return string(stable)
}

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

func tcHandle(n uint32) string {
	if n&0xffff == 0 {
		return fmt.Sprintf("%x:", n>>16)
	}
	return fmt.Sprintf("%x:%x", n>>16, n&0xffff)
}

func tcParent(n uint32) string {
	if n == 0xffffffff {
		return "root"
	}
	if n == 0xfffffff1 {
		return kindIngress
	}
	return tcHandle(n)
}
