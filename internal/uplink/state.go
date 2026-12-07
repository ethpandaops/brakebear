package uplink

import (
	"fmt"
	"math"
	"sort"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

var (
	rootHandleID  = netlink.MakeHandle(0xb0, 0)
	parentClassID = netlink.MakeHandle(0xb0, 1)
	otherClassID  = netlink.MakeHandle(0xb0, 0xff)
	otherLeafID   = netlink.MakeHandle(0xaf, 0)
	otherRateBits = uint64(100_000_000_000)
)

func clientClassID(i int) uint32 { return netlink.MakeHandle(0xb0, uint16(0x10+i)) }
func clientLeafID(i int) uint32  { return netlink.MakeHandle(uint16(0xb1+i), 0) }

// tcState is what the kernel reports for one device.
type tcState struct {
	qdiscs  []netlink.Qdisc
	classes []netlink.Class
	filters []netlink.Filter
}

func readState(dev string) (tcState, error) {
	link, err := netlink.LinkByName(dev)
	if err != nil {
		return tcState{}, fmt.Errorf("find %s: %w", dev, err)
	}
	var st tcState
	if st.qdiscs, err = netlink.QdiscList(link); err != nil {
		return tcState{}, fmt.Errorf("list qdiscs on %s: %w", dev, err)
	}
	if st.classes, err = netlink.ClassList(link, 0); err != nil {
		return tcState{}, fmt.Errorf("list classes on %s: %w", dev, err)
	}
	if st.filters, err = netlink.FilterList(link, rootHandleID); err != nil {
		return tcState{}, fmt.Errorf("list filters on %s: %w", dev, err)
	}
	return st, nil
}

type rootOwner int

const (
	rootDefault rootOwner = iota
	rootOurs
	rootForeign
)

func ingressQdisc(q netlink.Qdisc) bool {
	return q.Attrs().Parent == netlink.HANDLE_INGRESS || q.Type() == "ingress" || q.Type() == "clsact"
}

// owner classifies the egress qdiscs: the kernel's defaults (every handle has
// major 0, including the children of a default mq), a brakebear tree (an HTB
// root b0: whose default class is ff), or anything else.
func (st tcState) owner() (rootOwner, string) {
	foreign := ""
	ours := false
	for _, q := range st.qdiscs {
		a := q.Attrs()
		if ingressQdisc(q) {
			continue
		}
		if a.Parent == netlink.HANDLE_ROOT {
			if htb, ok := q.(*netlink.Htb); ok && a.Handle == rootHandleID && htb.Defcls == 0xff {
				ours = true
				continue
			}
		}
		if a.Handle>>16 != 0 && foreign == "" {
			foreign = fmt.Sprintf("%s %s parent %s", q.Type(), netlink.HandleStr(a.Handle), netlink.HandleStr(a.Parent))
		}
	}
	switch {
	case ours:
		return rootOurs, ""
	case foreign != "":
		return rootForeign, foreign
	default:
		return rootDefault, ""
	}
}

// wantClass is one HTB class as the kernel dumps it; classes directly under
// the qdisc report TC_H_ROOT as their parent, not the qdisc handle.
type wantClass struct{ parent, rate, ceil uint64 }

// problems lists every way the device's tree differs from the one treeCommands
// installs. An empty list means the tree is complete and has the configured
// rates, leaves and filters.
func (st tcState) problems(limit uint64, clients int, emu *emulation) []string {
	var out []string
	total := limit / 8
	share := limit / uint64(clients) / 8
	wantClasses := map[uint32]wantClass{
		parentClassID: {uint64(netlink.HANDLE_ROOT), total, total},
		otherClassID:  {uint64(netlink.HANDLE_ROOT), otherRateBits / 8, otherRateBits / 8},
	}
	wantQdiscs := map[uint32]uint32{rootHandleID: netlink.HANDLE_ROOT, otherLeafID: otherClassID}
	for i := range clients {
		wantClasses[clientClassID(i)] = wantClass{uint64(parentClassID), share, total}
		wantQdiscs[clientLeafID(i)] = clientClassID(i)
	}

	seen := map[uint32]bool{}
	for _, c := range st.classes {
		htb, ok := c.(*netlink.HtbClass)
		if !ok {
			continue
		}
		h := htb.Handle
		want, ok := wantClasses[h]
		switch {
		case !ok:
			out = append(out, "unexpected class "+netlink.HandleStr(h))
		case uint64(htb.Parent) != want.parent || htb.Rate != want.rate || htb.Ceil != want.ceil:
			out = append(out, fmt.Sprintf("class %s has parent %s rate %d ceil %d bytes/s", netlink.HandleStr(h), netlink.HandleStr(htb.Parent), htb.Rate, htb.Ceil))
		}
		seen[h] = true
	}
	for h := range wantClasses {
		if !seen[h] {
			out = append(out, "missing class "+netlink.HandleStr(h))
		}
	}

	found := map[uint32]bool{}
	for _, q := range st.qdiscs {
		a := q.Attrs()
		if ingressQdisc(q) {
			continue
		}
		parent, ok := wantQdiscs[a.Handle]
		if !ok || a.Parent != parent {
			out = append(out, fmt.Sprintf("unexpected qdisc %s %s parent %s", q.Type(), netlink.HandleStr(a.Handle), netlink.HandleStr(a.Parent)))
			continue
		}
		found[a.Handle] = true
		switch {
		case a.Handle == rootHandleID:
			if htb, ok := q.(*netlink.Htb); !ok || htb.Defcls != 0xff {
				out = append(out, "root is not htb b0: with default ff")
			}
		case a.Handle == otherLeafID:
			if q.Type() != "fq_codel" {
				out = append(out, "unrelated-traffic leaf is "+q.Type())
			}
		default:
			if problem := leafProblem(q, limit, emu); problem != "" {
				out = append(out, fmt.Sprintf("leaf %s %s", netlink.HandleStr(a.Handle), problem))
			}
		}
	}
	for h := range wantQdiscs {
		if !found[h] {
			out = append(out, "missing qdisc "+netlink.HandleStr(h))
		}
	}

	matched := map[uint32]bool{}
	for _, f := range st.filters {
		fw, ok := f.(*netlink.FwFilter)
		if ok && fw.Handle == 0 && fw.ClassId == 0 {
			continue
		}
		lane := -1
		for i := range clients {
			if ok && fw.ClassId == clientClassID(i) {
				lane = i
			}
		}
		a := f.Attrs()
		if lane < 0 || a.Handle != clientMark(lane) || fw.Mask != markMask || a.Priority != 10 || a.Protocol != unix.ETH_P_ALL || matched[fw.ClassId] {
			out = append(out, fmt.Sprintf("unexpected filter %s handle 0x%x prio %d protocol 0x%x", f.Type(), a.Handle, a.Priority, a.Protocol))
			continue
		}
		matched[fw.ClassId] = true
	}
	for i := range clients {
		if !matched[clientClassID(i)] {
			out = append(out, "missing filter for "+netlink.HandleStr(clientClassID(i)))
		}
	}
	sort.Strings(out)
	return out
}

func leafProblem(q netlink.Qdisc, limit uint64, emu *emulation) string {
	if emu == nil {
		if q.Type() != "fq_codel" {
			return "is " + q.Type() + ", want fq_codel"
		}
		return ""
	}
	netem, ok := q.(*netlink.Netem)
	if !ok {
		return "is " + q.Type() + ", want netem"
	}
	ticks := netlink.TickInUsec()
	switch {
	case netem.Limit != netemLimit(limit, emu):
		return fmt.Sprintf("netem limit %d", netem.Limit)
	case !near(float64(netem.Latency)/ticks, float64(emu.delay.Microseconds()), 1):
		return fmt.Sprintf("netem latency %.0fus", float64(netem.Latency)/ticks)
	case !near(float64(netem.Jitter)/ticks, float64(emu.jitter.Microseconds()), 1):
		return fmt.Sprintf("netem jitter %.0fus", float64(netem.Jitter)/ticks)
	case !near(float64(netem.Loss)/math.MaxUint32*100, emu.loss, 0.0001):
		return fmt.Sprintf("netem loss %.4f%%", float64(netem.Loss)/math.MaxUint32*100)
	}
	return ""
}

func near(got, want, slack float64) bool {
	return math.Abs(got-want) <= math.Max(slack, want*0.001)
}
