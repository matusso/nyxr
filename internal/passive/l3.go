package passive

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
)

type ipInfo struct {
	Version uint8
	Src     netip.Addr
	Dst     netip.Addr
	TTL     uint8
	TOS     uint8 // DSCP<<2 | ECN (RFC 2474, RFC 3168)
	DF      bool
	ID      uint16
	Options bool // IPv4 header options present (RFC 791)
}

// ipv4 walks an RFC 791 header. Non-first fragments carry no transport
// header and are skipped.
func (c *ctx) ipv4(p []byte) {
	if len(p) < 20 || p[0]>>4 != 4 {
		return
	}
	ihl, total := int(p[0]&0x0f)*4, int(binary.BigEndian.Uint16(p[2:4]))
	if ihl < 20 || total < ihl || len(p) < ihl {
		return
	}
	if total < len(p) {
		p = p[:total]
	}
	if binary.BigEndian.Uint16(p[6:8])&0x1fff != 0 {
		return
	}
	src, _ := netip.AddrFromSlice(p[12:16])
	dst, _ := netip.AddrFromSlice(p[16:20])
	c.transport(ipInfo{Version: 4, Src: src, Dst: dst, TTL: p[8], TOS: p[1], DF: p[6]&0x40 != 0,
		ID: binary.BigEndian.Uint16(p[4:6]), Options: ihl > 20}, p[9], p[ihl:])
}

// ipv6 walks an RFC 8200 header chain to the upper-layer protocol.
func (c *ctx) ipv6(p []byte) {
	if len(p) < 40 || p[0]>>4 != 6 {
		return
	}
	if size := int(binary.BigEndian.Uint16(p[4:6])); size+40 < len(p) {
		p = p[:size+40]
	}
	src, _ := netip.AddrFromSlice(p[8:24])
	dst, _ := netip.AddrFromSlice(p[24:40])
	ip := ipInfo{Version: 6, Src: src, Dst: dst, TTL: p[7], TOS: uint8(binary.BigEndian.Uint16(p[0:2]) >> 4)}
	next, body := p[6], p[40:]
	for i := 0; i < 8; i++ {
		switch next {
		case 0, 43, 60:
			if len(body) < 8 || len(body) < (int(body[1])+1)*8 {
				return
			}
			next, body = body[0], body[(int(body[1])+1)*8:]
		case 44:
			if len(body) < 8 || binary.BigEndian.Uint16(body[2:4])&0xfff8 != 0 {
				return
			}
			next, body = body[0], body[8:]
		case 51:
			if len(body) < 8 || len(body) < (int(body[1])+2)*4 {
				return
			}
			next, body = body[0], body[(int(body[1])+2)*4:]
		default:
			c.transport(ip, next, body)
			return
		}
	}
}

func (c *ctx) transport(ip ipInfo, proto uint8, p []byte) {
	if ip.TOS>>2 == 46 && usable(ip.Src) {
		c.fact(Fact{Protocol: "qos", Addr: ip.Src, FromSource: true, Confidence: 40,
			Reason: "sends DSCP EF (expedited forwarding) traffic, typical of voice endpoints",
			Fields: map[string]string{"qos.dscp": "46", "qos.hint": "voice"}})
	}
	switch proto {
	case 2:
		c.igmp(ip, p)
	case 6:
		c.tcp(ip, p)
	case 17:
		c.udp(ip, p)
	case 58:
		c.icmpv6(ip, p)
	case 88:
		c.eigrp(ip, p)
	case 89:
		c.ospf(ip, p)
	case 103:
		if len(p) >= 4 && p[0]&0x0f == 0 {
			c.role(ip, "pim", "PIM hello: multicast router", map[string]string{"pim.version": fmt.Sprint(p[0] >> 4)})
		}
	case 112:
		c.vrrp(ip, p)
	case 4, 41, 47, 50:
		kind := map[uint8]string{4: "ipip", 41: "6in4", 47: "gre", 50: "ipsec-esp"}[proto]
		fields := map[string]string{"tunnel.type": kind, "tunnel.peer": ip.Dst.String()}
		if proto == 47 && len(p) >= 4 {
			switch binary.BigEndian.Uint16(p[2:4]) {
			case 0x88be, 0x22eb:
				fields["tunnel.type"] = "erspan"
			case 0x6558:
				fields["tunnel.type"] = "gre-ethernet"
			case 0x880b:
				fields["tunnel.type"] = "pptp-gre"
			}
		}
		if usable(ip.Src) {
			c.fact(Fact{Protocol: "tunnel", Addr: ip.Src, FromSource: true, Reason: "tunnel endpoint", Fields: fields})
		}
	}
}

// role records that ip.Src speaks a control-plane protocol.
func (c *ctx) role(ip ipInfo, protocol, reason string, fields map[string]string) {
	if !usable(ip.Src) {
		return
	}
	if fields == nil {
		fields = map[string]string{}
	}
	c.fact(Fact{Protocol: protocol, Addr: ip.Src, FromSource: true, Confidence: 75, Reason: reason, Fields: fields})
}

// igmp records querier routers and the multicast groups a host joins
// (RFC 2236, RFC 3376); joined groups hint at the services it runs.
func (c *ctx) igmp(ip ipInfo, p []byte) {
	if len(p) < 8 {
		return
	}
	var groups []string
	switch p[0] {
	case 0x11:
		c.role(ip, "igmp", "IGMP querier", map[string]string{"igmp.role": "querier"})
		return
	case 0x12, 0x16:
		groups = append(groups, net.IP(p[4:8]).String())
	case 0x22:
		count, at := int(binary.BigEndian.Uint16(p[6:8])), 8
		for i := 0; i < count && i < 64 && at+8 <= len(p); i++ {
			groups = append(groups, net.IP(p[at+4:at+8]).String())
			at += 8 + int(binary.BigEndian.Uint16(p[at+2:at+4]))*4 + int(p[at+1])*4
		}
	default:
		return
	}
	if len(groups) > 0 {
		c.role(ip, "igmp", "IGMP membership report", map[string]string{"igmp.groups": join(groups, 16)})
	}
}

// icmpv6 decodes Neighbor Discovery (RFC 4861) and MLDv2 (RFC 3810).
func (c *ctx) icmpv6(ip ipInfo, p []byte) {
	if len(p) < 4 {
		return
	}
	switch p[0] {
	case 130:
		c.role(ip, "mld", "MLD querier", map[string]string{"mld.role": "querier"})
	case 134:
		if len(p) < 16 {
			return
		}
		fields := map[string]string{"ra.router_lifetime": fmt.Sprint(binary.BigEndian.Uint16(p[6:8]))}
		if p[5]&0x80 != 0 {
			fields["ra.managed"] = "true"
		}
		if p[5]&0x40 != 0 {
			fields["ra.other"] = "true"
		}
		var prefixes, dns []string
		ndpOptions(p[16:], func(kind byte, v []byte) {
			switch {
			case kind == 1 && len(v) >= 6:
				fields["ndp.mac"] = net.HardwareAddr(v[:6]).String()
			case kind == 3 && len(v) >= 30:
				if a, ok := netip.AddrFromSlice(v[14:30]); ok {
					prefixes = append(prefixes, netip.PrefixFrom(a, int(v[0])).String())
				}
			case kind == 5 && len(v) >= 6:
				fields["ra.mtu"] = fmt.Sprint(binary.BigEndian.Uint32(v[2:6]))
			case kind == 25 && len(v) >= 22:
				for at := 6; at+16 <= len(v); at += 16 {
					a, _ := netip.AddrFromSlice(v[at : at+16])
					dns = append(dns, a.String())
				}
			}
		})
		set(fields, "ra.prefixes", join(prefixes, 16))
		set(fields, "ra.dns", join(dns, 8))
		c.role(ip, "ndp", "IPv6 router advertisement", fields)
	case 135:
		if len(p) >= 24 && ip.Src.IsUnspecified() {
			if target, ok := netip.AddrFromSlice(p[8:24]); ok && usable(target) {
				c.fact(Fact{Protocol: "ndp", Addr: target, Confidence: 50, Reason: "duplicate address detection probe",
					Fields: map[string]string{"ndp.dad": "true"}})
			}
		}
	case 136:
		if len(p) < 24 {
			return
		}
		target, ok := netip.AddrFromSlice(p[8:24])
		if !ok || !usable(target) {
			return
		}
		fields := map[string]string{}
		if p[4]&0x80 != 0 {
			fields["ndp.router"] = "true"
		}
		ndpOptions(p[24:], func(kind byte, v []byte) {
			if kind == 2 && len(v) >= 6 {
				fields["ndp.mac"] = net.HardwareAddr(v[:6]).String()
			}
		})
		c.fact(Fact{Protocol: "ndp", Addr: target, FromSource: target == ip.Src, Confidence: 80,
			Reason: "neighbor advertisement binding", Fields: fields})
	case 143:
		if len(p) < 8 {
			return
		}
		var groups []string
		count, at := int(binary.BigEndian.Uint16(p[6:8])), 8
		for i := 0; i < count && i < 64 && at+20 <= len(p); i++ {
			a, _ := netip.AddrFromSlice(p[at+4 : at+20])
			groups = append(groups, a.String())
			at += 20 + int(binary.BigEndian.Uint16(p[at+2:at+4]))*16 + int(p[at+1])*4
		}
		if len(groups) > 0 {
			c.role(ip, "mld", "MLDv2 membership report", map[string]string{"mld.groups": join(groups, 16)})
		}
	}
}

func ndpOptions(p []byte, fn func(kind byte, value []byte)) {
	for len(p) >= 8 {
		size := int(p[1]) * 8
		if size == 0 || size > len(p) {
			return
		}
		fn(p[0], p[2:size])
		p = p[size:]
	}
}

// ospf decodes OSPFv2 (RFC 2328) and OSPFv3 (RFC 5340) headers and
// OSPFv2 hello details. A cleartext password is reported, never copied.
func (c *ctx) ospf(ip ipInfo, p []byte) {
	if len(p) < 16 || (p[0] != 2 && p[0] != 3) {
		return
	}
	fields := map[string]string{"ospf.version": fmt.Sprint(p[0]),
		"ospf.router_id": net.IP(p[4:8]).String(), "ospf.area": net.IP(p[8:12]).String()}
	if p[0] == 2 && len(p) >= 24 {
		fields["ospf.auth"] = map[uint16]string{0: "none", 1: "cleartext", 2: "md5"}[binary.BigEndian.Uint16(p[14:16])]
		if p[1] == 1 && len(p) >= 44 {
			fields["ospf.priority"] = fmt.Sprint(p[31])
			fields["ospf.dr"] = net.IP(p[36:40]).String()
			fields["ospf.bdr"] = net.IP(p[40:44]).String()
		}
	}
	c.role(ip, "ospf", "OSPF router", fields)
}

// eigrp decodes the EIGRP header (RFC 7868).
func (c *ctx) eigrp(ip ipInfo, p []byte) {
	if len(p) < 20 {
		return
	}
	c.role(ip, "eigrp", "EIGRP router", map[string]string{"eigrp.as": fmt.Sprint(binary.BigEndian.Uint16(p[18:20])),
		"eigrp.opcode": fmt.Sprint(p[1])})
}

// vrrp decodes VRRPv2 (RFC 3768) and VRRPv3 (RFC 5798) advertisements.
func (c *ctx) vrrp(ip ipInfo, p []byte) {
	if len(p) < 8 || p[0]&0x0f != 1 {
		return
	}
	size := 4
	if ip.Version == 6 {
		size = 16
	}
	var virtual []string
	for i, at := 0, 8; i < int(p[3]) && i < 16 && at+size <= len(p); i, at = i+1, at+size {
		a, _ := netip.AddrFromSlice(p[at : at+size])
		virtual = append(virtual, a.String())
	}
	fields := map[string]string{"vrrp.version": fmt.Sprint(p[0] >> 4), "vrrp.vrid": fmt.Sprint(p[1]),
		"vrrp.priority": fmt.Sprint(p[2]), "vrrp.virtual": join(virtual, 16)}
	if p[0]>>4 == 2 {
		fields["vrrp.auth"] = map[byte]string{0: "none", 1: "cleartext", 2: "ah"}[p[4]]
	}
	c.role(ip, "vrrp", "VRRP first-hop redundancy router", fields)
}
