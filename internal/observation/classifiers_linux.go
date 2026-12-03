//go:build linux

package observation

import (
	"encoding/binary"
	"fmt"
	"net"
	"slices"
	"sort"
	"time"

	"github.com/vishvananda/netlink/nl"
	"go.opentelemetry.io/otel/attribute"
	"golang.org/x/sys/unix"
)

const (
	unsupported = "unsupported"
	maxRules    = 128
)

type rule struct {
	priority                        int64
	protocol, selector, field, cidr string
	action, target                  string
}

//nolint:gocognit,gocyclo,cyclop,funlen // Read every attach point of the selected interfaces with explicit bounds.
func (s *snapshot) readClassifiers(nr *namespaceReader, objects []kernelObject, ifaces map[int]*iface) {
	indices := make([]int, 0, len(ifaces))
	for index := range ifaces {
		indices = append(indices, index)
	}
	sort.Ints(indices)
	classifiers := 0
	for _, index := range indices {
		ifc := ifaces[index]
		for _, root := range objects {
			if root.kind != kindQdisc || root.index != index || (root.parent != 0xffffffff && root.tcKind != kindIngress) {
				continue
			}
			if classifiers >= 32 {
				s.excluded++
				continue
			}
			classifiers++
			direction := directionTransmit
			if root.handle>>16 == 0xffff {
				direction = directionReceive
			}
			status := statusComplete
			attrs := append(slices.Clone(ifc.attrs),
				attribute.String("brakebear.classifier.parent", tcHandle(root.handle)),
				keyDirection.String(direction),
			)
			if root.tcKind == kindHTB {
				if a, e := attributes([]byte(root.options)); e == nil && len(a[nl.TCA_HTB_INIT]) >= 12 {
					class := root.handle | binary.NativeEndian.Uint32(a[nl.TCA_HTB_INIT][8:12])
					if hasClass(objects, index, class) {
						attrs = append(attrs, attribute.String("brakebear.classifier.default_class", tcHandle(class)))
					} else {
						status = statusPartial
					}
				}
			}
			rules := []rule{}
			raw, err := nr.reader.dumpAt(unix.RTM_GETTFILTER, index, root.handle, time.Now().Add(100*time.Millisecond))
			if err != nil {
				status = statusUnavailable
			}
			for _, b := range raw {
				r, skip := filterRule(objects, ifaces, ifc, b)
				if skip {
					continue
				}
				if len(rules) >= maxRules {
					status = statusPartial
					s.excluded++
					break
				}
				if r.selector == unsupported || r.action == unsupported {
					status = statusPartial
				}
				rules = append(rules, r)
			}
			attrs = append(attrs, attribute.String("brakebear.classifier.status", status))
			if len(rules) == 0 {
				s.info = append(s.info, infoPoint{"brakebear.classifier.info", attribute.NewSet(attrs...)})
			}
			for i, r := range rules {
				point := append(slices.Clone(attrs),
					attribute.Int("brakebear.rule.index", i),
					attribute.Int64("brakebear.rule.priority", r.priority),
					attribute.String("brakebear.rule.protocol", r.protocol),
					attribute.String("brakebear.rule.selector", r.selector),
					attribute.String("brakebear.rule.action", r.action),
				)
				optional := map[string]string{"brakebear.rule.address_field": r.field, "brakebear.rule.cidr": r.cidr, "brakebear.rule.target": r.target}
				for key, value := range optional {
					if value != "" {
						point = append(point, attribute.String(key, value))
					}
				}
				s.info = append(s.info, infoPoint{"brakebear.classifier.info", attribute.NewSet(point...)})
			}
		}
	}
}

func hasClass(objects []kernelObject, index int, handle uint32) bool {
	for _, o := range objects {
		if o.kind == kindClass && o.index == index && o.handle == handle {
			return true
		}
	}
	return false
}

//nolint:gocyclo,cyclop,funlen // Decode the supported u32/matchall classifier forms.
func filterRule(objects []kernelObject, ifaces map[int]*iface, from *iface, b []byte) (rule, bool) {
	r := rule{protocol: "other", selector: unsupported, action: unsupported}
	if len(b) < 20 {
		return r, false
	}
	info := binary.NativeEndian.Uint32(b[16:20])
	r.priority = int64(info >> 16)
	protocol := uint16(info & 0xffff)
	protocol = protocol>>8 | protocol<<8
	switch protocol {
	case unix.ETH_P_IP:
		r.protocol = "ipv4"
	case unix.ETH_P_IPV6:
		r.protocol = "ipv6"
	case unix.ETH_P_ALL:
		r.protocol = selectorAll
	}
	attrs, err := attributes(b[20:])
	if err != nil {
		return r, false
	}
	kind := cstring(attrs[nl.TCA_KIND])
	opts, err := attributes(attrs[nl.TCA_OPTIONS])
	if err != nil {
		return r, false
	}
	var actionBytes, classID []byte
	switch kind {
	case "u32":
		selector := opts[nl.TCA_U32_SEL]
		if len(selector) == 0 && len(opts[nl.TCA_U32_DIVISOR]) > 0 {
			return r, true
		}
		r.selector, r.field, r.cidr = decodeSelector(selector, r.protocol)
		if len(opts[nl.TCA_U32_POLICE]) > 0 || len(opts[nl.TCA_U32_MARK]) > 0 || len(opts[nl.TCA_U32_INDEV]) > 0 ||
			len(opts[nl.TCA_U32_LINK]) > 0 {
			r.selector, r.field, r.cidr = unsupported, "", ""
		}
		classID = opts[nl.TCA_U32_CLASSID]
		actionBytes = opts[nl.TCA_U32_ACT]
	case "matchall":
		r.selector = selectorAll
		classID = opts[nl.TCA_MATCHALL_CLASSID]
		actionBytes = opts[nl.TCA_MATCHALL_ACT]
	default:
		return r, false
	}
	if len(actionBytes) > 0 {
		actions, e := nl.ParseRouteAttr(actionBytes)
		if e != nil || len(actions) != 1 {
			return r, false
		}
		a, e := attributes(actions[0].Value)
		if e != nil || cstring(a[nl.TCA_ACT_KIND]) != "mirred" {
			return r, false
		}
		options, e := attributes(a[nl.TCA_ACT_OPTIONS])
		if e != nil {
			return r, false
		}
		p := options[nl.TCA_MIRRED_PARMS]
		// tc_mirred: tc_gen (20 bytes), eaction (4), ifindex (4); eaction 1 is egress redirect.
		if len(p) < 28 || binary.NativeEndian.Uint32(p[20:24]) != 1 {
			return r, false
		}
		if target, ok := ifaces[int(binary.NativeEndian.Uint32(p[24:28]))]; ok {
			r.action, r.target = "redirect", target.name
			target.redirectFrom = from.name
		}
	} else if len(classID) >= 4 {
		if handle := binary.NativeEndian.Uint32(classID); hasClass(objects, from.index, handle) {
			r.action, r.target = kindClass, tcHandle(handle)
		}
	}
	return r, false
}

//nolint:gocyclo,cyclop,funlen // Accept only a single contiguous address prefix.
func decodeSelector(b []byte, protocol string) (string, string, string) {
	if len(b) < 16 {
		return unsupported, "", ""
	}
	count := int(b[2])
	if len(b) < 16+16*count || b[0]&^byte(1) != 0 || b[1] != 0 {
		return unsupported, "", ""
	}
	for _, x := range b[4:16] {
		if x != 0 {
			return unsupported, "", ""
		}
	}
	if count == 0 {
		return selectorAll, "", ""
	}
	length, sourceOffset, destOffset := 4, 12, 16
	if protocol == "ipv6" {
		length, sourceOffset, destOffset = 16, 8, 24
	} else if protocol != "ipv4" && protocol != selectorAll {
		return unsupported, "", ""
	}
	address := make(net.IP, length)
	mask := make(net.IPMask, length)
	field := ""
	all := true
	for i := range count {
		key := b[16+i*16:]
		m := binary.BigEndian.Uint32(key)
		v := binary.BigEndian.Uint32(key[4:])
		off := int(binary.NativeEndian.Uint32(key[8:]))
		if binary.NativeEndian.Uint32(key[12:]) != 0 {
			return unsupported, "", ""
		}
		if m == 0 {
			continue
		}
		all = false
		base := destOffset
		nextField := "destination"
		if off >= sourceOffset && off < sourceOffset+length {
			base = sourceOffset
			nextField = "source"
		} else if off < destOffset || off >= destOffset+length {
			return unsupported, "", ""
		}
		if field != "" && field != nextField {
			return unsupported, "", ""
		}
		field = nextField
		offset := off - base
		if offset%4 != 0 || offset+4 > length {
			return unsupported, "", ""
		}
		if binary.BigEndian.Uint32(mask[offset:]) != 0 {
			return unsupported, "", ""
		}
		binary.BigEndian.PutUint32(mask[offset:], m)
		binary.BigEndian.PutUint32(address[offset:], v&m)
	}
	if all {
		return selectorAll, "", ""
	}
	ones, bits := mask.Size()
	if bits == 0 {
		return unsupported, "", ""
	}
	return "prefix", field, fmt.Sprintf("%s/%d", address.String(), ones)
}
