//go:build linux

package observation

import (
	"encoding/binary"
	"fmt"
	"net"
	"time"

	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

//nolint:gocognit,gocyclo,cyclop,funlen // Keep the bounded wire/lifecycle transition and its failure paths together.
func (s *snapshot) readClassifiers(nr *namespaceReader, objects []kernelObject, at Point) {
	byInterface := map[int]Interface{}
	for _, iface := range s.data.Interfaces {
		if iface.NamespaceID == nr.id {
			byInterface[int(iface.Ifindex)] = iface
		}
	}
	for index, iface := range byInterface {
		parents := []uint32{}
		for _, o := range objects {
			if o.kind == wireQdisc && o.index == index && (o.parent == 0xffffffff || o.tcKind == wireIngress) {
				parents = append(parents, o.handle)
			}
		}
		for _, parent := range parents {
			if len(s.data.Classifiers) >= 32 {
				s.exclude()
				continue
			}
			direction := "egress"
			if parent>>16 == 0xffff {
				direction = wireIngress
			}
			c := Classifier{
				InterfaceID:          iface.ID,
				Direction:            direction,
				ObservedAt:           at,
				Status:               wireComplete,
				DefaultClassSourceID: missing(wireNotApplicable),
				Rules:                []FilterRule{},
			}
			for _, o := range objects {
				if o.kind == wireQdisc && o.index == index && o.handle == parent && o.tcKind == wireHtb {
					c.DefaultClassSourceID = missing(wireUnknown)
					attrs, e := attributes([]byte(o.options))
					if e == nil {
						if v := attrs[nl.TCA_HTB_INIT]; len(v) >= 12 {
							id := s.classSource(nr, index, parent|binary.NativeEndian.Uint32(v[8:12]))
							if id != "" {
								c.DefaultClassSourceID = id
							} else {
								c.Status = wirePartial
							}
						}
					}
				}
			}
			raw, err := nr.reader.dumpAt(unix.RTM_GETTFILTER, index, parent, time.Now().Add(100*time.Millisecond))
			if err != nil {
				c.Status = wireUnavailable
			} else {
				for _, b := range raw {
					rule, skip := s.filterRule(nr, iface, b)
					if skip {
						continue
					}
					if len(c.Rules) >= 128 {
						c.Status = wirePartial
						s.exclude()
						break
					}
					if objectKind(rule.Selector) == wireUnsupported || objectKind(rule.Action) == wireUnsupported {
						c.Status = wirePartial
					}
					c.Rules = append(c.Rules, rule)
				}
			}
			s.data.Classifiers = append(s.data.Classifiers, c)
		}
	}
	// Mark direction only when the interface/redirect makes the direction explicit.
	for i := range s.data.Sources {
		src := &s.data.Sources[i]
		for _, iface := range byInterface {
			if src.InterfaceID != iface.ID {
				continue
			}
			switch {
			case iface.Scope == wireIfb:
				src.ServiceDirection = "download"
			case src.TCKind == wireIngress || src.TCKind == "clsact":
				src.ServiceDirection = "download"
			case src.Kind != wireLink:
				src.ServiceDirection = "upload"
			}
		}
	}
}

func (s *snapshot) classSource(nr *namespaceReader, index int, handle uint32) string {
	for id, key := range nr.sourceKeys {
		o := nr.objects[key]
		if o.kind == wireClass && o.index == index && o.handle == handle {
			return id
		}
	}
	return ""
}

//nolint:gocognit,gocyclo,cyclop,funlen // Keep the bounded wire/lifecycle transition and its failure paths together.
func (s *snapshot) filterRule(nr *namespaceReader, iface Interface, b []byte) (FilterRule, bool) {
	unsupported := map[string]any{wireKind: wireUnsupported}
	r := FilterRule{Protocol: wireOther, Selector: unsupported, Action: unsupported}
	if len(b) < 20 {
		return r, false
	}
	info := binary.NativeEndian.Uint32(b[16:20])
	r.Priority = int64(info >> 16)
	protocol := uint16(info & 0xffff)
	protocol = protocol>>8 | protocol<<8
	switch protocol {
	case unix.ETH_P_IP:
		r.Protocol = "ipv4"
	case unix.ETH_P_IPV6:
		r.Protocol = "ipv6"
	case unix.ETH_P_ALL:
		r.Protocol = wireAll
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
	var actionBytes []byte
	var classID []byte
	switch kind {
	case "u32":
		selector := opts[nl.TCA_U32_SEL]
		if len(selector) == 0 && len(opts[nl.TCA_U32_DIVISOR]) > 0 {
			return r, true
		} // Hash-table definition, not a matching rule.
		r.Selector = decodeSelector(selector, r.Protocol)
		if len(opts[nl.TCA_U32_POLICE]) > 0 || len(opts[nl.TCA_U32_MARK]) > 0 || len(opts[nl.TCA_U32_INDEV]) > 0 ||
			len(opts[nl.TCA_U32_LINK]) > 0 {
			r.Selector = unsupported
		}
		classID = opts[nl.TCA_U32_CLASSID]
		actionBytes = opts[nl.TCA_U32_ACT]
	case "matchall":
		r.Selector = map[string]any{wireKind: wireAll}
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
		// tc_mirred: tc_gen(20), eaction(4), ifindex(4). Only redirect,
		// not mirroring or chained actions, has this contract's action semantics.
		if len(p) < 28 || binary.NativeEndian.Uint32(p[20:24]) != 1 {
			return r, false
		}
		target := int64(binary.NativeEndian.Uint32(p[24:28]))
		for i := range s.data.Interfaces {
			candidate := &s.data.Interfaces[i]
			if candidate.NamespaceID == nr.id && candidate.Ifindex == target {
				r.Action = map[string]any{wireKind: "redirect", "interface_id": candidate.ID}
				candidate.RedirectFromID = iface.ID
			}
		}
	} else if len(classID) >= 4 {
		if id := s.classSource(nr, int(iface.Ifindex), binary.NativeEndian.Uint32(classID)); id != "" {
			r.Action = map[string]any{wireKind: wireClass, "source_id": id}
		}
	}
	return r, false
}

//nolint:gocyclo,cyclop,funlen // Keep the bounded wire/lifecycle transition and its failure paths together.
func decodeSelector(b []byte, protocol string) any {
	bad := map[string]any{wireKind: wireUnsupported}
	if len(b) < 16 {
		return bad
	}
	count := int(b[2])
	if len(b) < 16+16*count || b[0]&^byte(1) != 0 || b[1] != 0 {
		return bad
	}
	for _, x := range b[4:16] {
		if x != 0 {
			return bad
		}
	}
	if count == 0 {
		return map[string]any{wireKind: wireAll}
	}
	length, sourceOffset, destOffset := 4, 12, 16
	if protocol == "ipv6" {
		length, sourceOffset, destOffset = 16, 8, 24
	} else if protocol != "ipv4" && protocol != wireAll {
		return bad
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
			return bad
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
			return bad
		}
		if field != "" && field != nextField {
			return bad
		}
		field = nextField
		offset := off - base
		if offset%4 != 0 || offset+4 > length {
			return bad
		}
		if binary.BigEndian.Uint32(mask[offset:]) != 0 {
			return bad
		}
		binary.BigEndian.PutUint32(mask[offset:], m)
		binary.BigEndian.PutUint32(address[offset:], v&m)
	}
	if all {
		return map[string]any{wireKind: wireAll}
	}
	ones, bits := mask.Size()
	if bits == 0 {
		return bad
	}
	return map[string]any{wireKind: "prefix", "address_field": field, "cidr": fmt.Sprintf("%s/%d", address.String(), ones)}
}

func objectKind(v any) string {
	m, ok := v.(map[string]any)
	if !ok {
		return wireUnsupported
	}
	kind, ok := m[wireKind].(string)
	if !ok {
		return wireUnsupported
	}
	return kind
}
