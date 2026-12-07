package uplink

import (
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func qd(q netlink.Qdisc, handle, parent uint32) netlink.Qdisc {
	q.Attrs().Handle, q.Attrs().Parent = handle, parent
	return q
}

func class(handle, parent uint32, rate, ceil uint64) netlink.Class {
	return &netlink.HtbClass{ClassAttrs: netlink.ClassAttrs{Handle: handle, Parent: parent}, Rate: rate, Ceil: ceil}
}

func fw(i int) netlink.Filter {
	return &netlink.FwFilter{
		FilterAttrs: netlink.FilterAttrs{Handle: clientMark(i), Parent: rootHandleID, Priority: 10, Protocol: unix.ETH_P_ALL},
		ClassId:     clientClassID(i), Mask: markMask,
	}
}

// healthyTree is what treeCommands installs for two clients at 1 Gbit, in the
// shape the kernel reports it.
func healthyTree(leaf func(i int) netlink.Qdisc) tcState {
	return tcState{
		qdiscs: []netlink.Qdisc{
			qd(&netlink.Htb{Defcls: 0xff}, rootHandleID, netlink.HANDLE_ROOT),
			qd(&netlink.FqCodel{}, otherLeafID, otherClassID),
			qd(leaf(0), clientLeafID(0), clientClassID(0)),
			qd(leaf(1), clientLeafID(1), clientClassID(1)),
			qd(&netlink.Ingress{}, netlink.MakeHandle(0xffff, 0), netlink.HANDLE_INGRESS),
		},
		classes: []netlink.Class{
			class(parentClassID, netlink.HANDLE_ROOT, 125_000_000, 125_000_000),
			class(otherClassID, netlink.HANDLE_ROOT, 12_500_000_000, 12_500_000_000),
			class(clientClassID(0), parentClassID, 62_500_000, 125_000_000),
			class(clientClassID(1), parentClassID, 62_500_000, 125_000_000),
			&netlink.GenericClass{ClassAttrs: netlink.ClassAttrs{Handle: netlink.MakeHandle(0xb1, 0x10b)}, ClassType: "fq_codel"},
		},
		filters: []netlink.Filter{fw(0), fw(1)},
	}
}

func fqLeaf(int) netlink.Qdisc { return &netlink.FqCodel{} }

func TestOwnerTellsDefaultOursAndForeignApart(t *testing.T) {
	t.Parallel()
	defaultMQ := tcState{qdiscs: []netlink.Qdisc{
		qd(&netlink.GenericQdisc{QdiscType: "mq"}, 0, netlink.HANDLE_ROOT),
		qd(&netlink.FqCodel{}, 0, netlink.MakeHandle(0, 1)),
	}}
	customChild := tcState{qdiscs: []netlink.Qdisc{
		qd(&netlink.GenericQdisc{QdiscType: "mq"}, 0, netlink.HANDLE_ROOT),
		qd(&netlink.GenericQdisc{QdiscType: "cake"}, netlink.MakeHandle(0x8001, 0), netlink.MakeHandle(0, 1)),
	}}
	otherHTB := tcState{qdiscs: []netlink.Qdisc{qd(&netlink.Htb{Defcls: 0x10}, rootHandleID, netlink.HANDLE_ROOT)}}
	for name, c := range map[string]struct {
		st   tcState
		want rootOwner
	}{
		"default mq":            {defaultMQ, rootDefault},
		"no qdiscs":             {tcState{}, rootDefault},
		"custom child under mq": {customChild, rootForeign},
		"htb b0: other default": {otherHTB, rootForeign},
		"brakebear tree":        {healthyTree(fqLeaf), rootOurs},
	} {
		if got, desc := c.st.owner(); got != c.want {
			t.Fatalf("%s: owner %d (%s), want %d", name, got, desc, c.want)
		}
	}
}

func TestProblemsAcceptHealthyTreeAndCatchBehaviourDrift(t *testing.T) {
	t.Parallel()
	const gbit = 1_000_000_000
	if p := healthyTree(fqLeaf).problems(gbit, 2, nil); len(p) != 0 {
		t.Fatalf("healthy tree reported %v", p)
	}
	emu := &emulation{delay: 25 * time.Millisecond, jitter: 2500 * time.Microsecond, loss: 1}
	ticks := netlink.TickInUsec()
	netem := func(delay, jitter float64, loss float32) func(int) netlink.Qdisc {
		return func(int) netlink.Qdisc {
			return &netlink.Netem{
				Latency: uint32(delay * ticks), Jitter: uint32(jitter * ticks),
				Loss: netlink.Percentage2u32(loss), Limit: netemLimit(gbit, emu),
			}
		}
	}
	if p := healthyTree(netem(25000, 2500, 1)).problems(gbit, 2, emu); len(p) != 0 {
		t.Fatalf("healthy netem tree reported %v", p)
	}

	mutate := map[string]func(*tcState){
		"shared class reparented": func(st *tcState) { st.classes[0] = class(parentClassID, rootHandleID, 125_000_000, 125_000_000) },
		"lane rate":               func(st *tcState) { st.classes[2] = class(clientClassID(0), parentClassID, 1_000, 125_000_000) },
		"shared ceil":             func(st *tcState) { st.classes[0] = class(parentClassID, netlink.HANDLE_ROOT, 125_000_000, 250_000_000) },
		"default class":           func(st *tcState) { st.qdiscs[0] = qd(&netlink.Htb{Defcls: 0x10}, rootHandleID, netlink.HANDLE_ROOT) },
		"missing filter":          func(st *tcState) { st.filters = st.filters[:1] },
		"ipv4-only filter":        func(st *tcState) { st.filters[1].Attrs().Protocol = unix.ETH_P_IP },
		"filter prio":             func(st *tcState) { st.filters[0].Attrs().Priority = 1 },
		"missing other leaf":      func(st *tcState) { st.qdiscs = append(st.qdiscs[:1], st.qdiscs[2:]...) },
		"extra qdisc": func(st *tcState) {
			st.qdiscs = append(st.qdiscs, qd(&netlink.FqCodel{}, netlink.MakeHandle(0xc0, 0), otherClassID))
		},
		"leaf kind": func(st *tcState) {
			st.qdiscs[2] = qd(&netlink.GenericQdisc{QdiscType: "pfifo"}, clientLeafID(0), clientClassID(0))
		},
	}
	for name, m := range mutate {
		st := healthyTree(fqLeaf)
		m(&st)
		if p := st.problems(gbit, 2, nil); len(p) == 0 {
			t.Fatalf("%s: drift not detected", name)
		}
	}
	for name, leaf := range map[string]func(int) netlink.Qdisc{
		"delay":  netem(30000, 2500, 1),
		"jitter": netem(25000, 0, 1),
		"loss":   netem(25000, 2500, 2),
		"kind":   fqLeaf,
	} {
		if p := healthyTree(leaf).problems(gbit, 2, emu); len(p) == 0 || !strings.Contains(strings.Join(p, " "), "leaf") {
			t.Fatalf("netem %s drift not detected: %v", name, p)
		}
	}
}

func TestEmulationRejectsFractionalTimesAndCapsQueue(t *testing.T) {
	t.Parallel()
	for _, c := range []Config{{Latency: "0.5ms"}, {Latency: test10ms, Jitter: "1.5ms"}} {
		if _, err := c.emulation(); err == nil {
			t.Fatalf("accepted %+v", c)
		}
	}
	huge := &emulation{delay: time.Hour}
	if got := netemLimit(1<<62, huge); got != ^uint32(0) {
		t.Fatalf("netem limit overflowed: %d", got)
	}
}
