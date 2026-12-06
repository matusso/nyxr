package passive

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"strings"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

func (c *ctx) udp(ip ipInfo, p []byte) {
	if len(p) < 8 {
		return
	}
	sport, dport := binary.BigEndian.Uint16(p[0:2]), binary.BigEndian.Uint16(p[2:4])
	p = p[8:]
	port := func(n uint16) bool { return sport == n || dport == n }
	switch {
	case port(67) || port(68):
		c.dhcp(ip, p)
	case port(546) || port(547):
		c.dhcp6(ip, p)
	case sport == 53:
		c.dns(ip, "dns", p)
	case port(5353):
		c.dns(ip, "mdns", p)
	case port(5355):
		c.dns(ip, "llmnr", p)
	case port(137):
		c.nbns(ip, p)
	case port(1900):
		c.ssdp(ip, sport, p)
	case port(1985):
		c.hsrp(ip, p)
	case port(3222) && len(p) >= 12:
		c.role(ip, "glbp", "GLBP gateway load-balancing router", map[string]string{
			"glbp.group": fmt.Sprint(binary.BigEndian.Uint16(p[2:4])), "glbp.owner": net.HardwareAddr(p[6:12]).String()})
	case port(520) && len(p) >= 4 && p[0] == 2:
		c.role(ip, "rip", "RIP router", map[string]string{"rip.version": fmt.Sprint(p[1])})
	case port(123):
		c.ntp(ip, sport, p)
	case sport == 161 || dport == 162:
		c.snmp(ip, sport, dport, p)
	case dport == 514:
		c.syslog(ip, p)
	case port(3702):
		c.wsd(ip, p)
	case port(5060):
		c.sip(ip, sport, p)
	case port(5678):
		c.mndp(ip, p)
	case port(10001):
		c.ubnt(ip, p)
	case dport == 4789 && len(p) >= 16 && p[0]&0x08 != 0:
		vni := fmt.Sprint(uint32(p[4])<<16 | uint32(p[5])<<8 | uint32(p[6]))
		c.role(ip, "vxlan", "VXLAN tunnel endpoint", map[string]string{"vxlan.vni": vni})
		c.a.ethernet(p[8:], c.at, c.frame, c.depth+1, vni)
	case dport == 2055 || dport == 9995 || dport == 9996 || dport == 4739 || dport == 6343:
		kind := map[uint16]string{4739: "ipfix", 6343: "sflow"}[dport]
		if kind == "" && len(p) >= 2 {
			kind = fmt.Sprintf("netflow-v%d", binary.BigEndian.Uint16(p[:2]))
		}
		c.role(ip, "flow", "flow telemetry exporter", map[string]string{"flow.protocol": kind, "flow.collector": ip.Dst.String()})
	case (dport == 1812 || dport == 1645) && len(p) >= 20 && p[0] == 1:
		c.role(ip, "radius", "RADIUS client (NAS)", map[string]string{"radius.role": "nas", "radius.server": ip.Dst.String()})
	case (sport == 1812 || sport == 1645) && len(p) >= 20 && (p[0] == 2 || p[0] == 3 || p[0] == 11) && usable(ip.Src):
		c.fact(Fact{Protocol: "radius", Addr: ip.Src, FromSource: true, Transport: "udp", Port: sport, Service: "radius",
			Confidence: 85, Reason: "RADIUS server response"})
	case sport == 443 && len(p) >= 5 && p[0]&0xc0 == 0xc0 && usable(ip.Src):
		c.fact(Fact{Protocol: "quic", Addr: ip.Src, FromSource: true, Transport: "udp", Port: 443, Service: "quic",
			Confidence: 80, Reason: "QUIC long-header packet from server",
			Fields: map[string]string{"quic.version": fmt.Sprintf("0x%08x", binary.BigEndian.Uint32(p[1:5]))}})
	}
}

var dhcpTypes = map[byte]string{1: "discover", 2: "offer", 3: "request", 4: "decline", 5: "ack", 6: "nak", 7: "release", 8: "inform"}

// dhcp decodes RFC 2131/2132 with options 81 (RFC 4702) and 82 (RFC 3046).
// Option 55's order is the client fingerprint Fingerbank-style databases
// key on; option 82 names the relay switch port.
func (c *ctx) dhcp(ip ipInfo, p []byte) {
	if len(p) < 240 || binary.BigEndian.Uint32(p[236:240]) != 0x63825363 || p[1] != 1 || p[2] != 6 {
		return
	}
	options := map[byte][]byte{}
	for o := p[240:]; len(o) > 0 && o[0] != 255; {
		if o[0] == 0 {
			o = o[1:]
			continue
		}
		if len(o) < 2 || len(o) < 2+int(o[1]) {
			break
		}
		if _, dup := options[o[0]]; !dup {
			options[o[0]] = o[2 : 2+int(o[1])]
		}
		o = o[2+int(o[1]):]
	}
	mac := net.HardwareAddr(p[28:34]).String()
	ciaddr, _ := netip.AddrFromSlice(p[12:16])
	yiaddr, _ := netip.AddrFromSlice(p[16:20])
	kind := byte(0)
	if v := options[53]; len(v) == 1 {
		kind = v[0]
	}
	if p[0] == 1 {
		addr := ciaddr
		if v := options[50]; !usable(addr) && len(v) == 4 {
			addr = netip.AddrFrom4([4]byte(v))
		}
		if !usable(addr) {
			return
		}
		fields := map[string]string{"dhcp.mac": mac, "dhcp.message": dhcpTypes[kind]}
		set(fields, "dhcp.hostname", text(options[12], 64))
		set(fields, "host.name", text(options[12], 64))
		set(fields, "dhcp.vendor_class", text(options[60], 128))
		set(fields, "dhcp.user_class", text(options[77], 64))
		if v := options[81]; len(v) > 3 {
			if v[0]&0x04 != 0 {
				set(fields, "dhcp.fqdn", wireName(v[3:]))
			} else {
				set(fields, "dhcp.fqdn", text(v[3:], 255))
			}
		}
		if v := options[55]; len(v) > 0 {
			list := make([]string, len(v))
			for i, b := range v {
				list[i] = fmt.Sprint(b)
			}
			fields["dhcp.fingerprint"] = strings.Join(list, ",")
		}
		for sub := options[82]; len(sub) >= 2 && len(sub) >= 2+int(sub[1]); sub = sub[2+int(sub[1]):] {
			if name := map[byte]string{1: "dhcp.relay_circuit_id", 2: "dhcp.relay_remote_id"}[sub[0]]; name != "" {
				fields[name] = printableOrHex(sub[2 : 2+int(sub[1])])
			}
		}
		from := ip.Src.IsUnspecified() || ip.Src == addr
		c.fact(Fact{Protocol: "dhcp", Addr: addr, FromSource: from, Confidence: 75, Reason: "DHCP client request", Fields: fields})
		return
	}
	server := ip.Src
	if v := options[54]; len(v) == 4 {
		server = netip.AddrFrom4([4]byte(v))
	}
	if kind == 5 && usable(yiaddr) {
		lease := map[string]string{"dhcp.mac": mac}
		if v := options[51]; len(v) == 4 {
			lease["dhcp.lease_seconds"] = fmt.Sprint(binary.BigEndian.Uint32(v))
		}
		c.fact(Fact{Protocol: "dhcp", Addr: yiaddr, Confidence: 85, Reason: "DHCP ACK lease binding", Fields: lease})
	}
	if !usable(server) {
		return
	}
	if _, ok := c.a.dhcpServer[server]; !ok && len(c.a.dhcpServer) < maxState {
		c.a.dhcpServer[server] = struct{}{}
	}
	role := map[string]string{"dhcp.role": "server"}
	set(role, "dhcp.router", addrList(options[3]))
	set(role, "dhcp.dns", addrList(options[6]))
	set(role, "dhcp.ntp", addrList(options[42]))
	set(role, "dhcp.domain", text(options[15], 255))
	set(role, "dhcp.tftp_server", text(options[66], 255))
	set(role, "dhcp.bootfile", text(options[67], 255))
	set(role, "dhcp.wpad", text(options[252], 255))
	if n := len(c.a.dhcpServer); n > 1 {
		role["dhcp.servers_seen"] = fmt.Sprint(n)
	}
	c.fact(Fact{Protocol: "dhcp", Addr: server, FromSource: server == ip.Src, Transport: "udp", Port: 67, Service: "dhcp",
		Confidence: 85, Reason: "DHCP server reply", Fields: role})
}

func addrList(v []byte) string {
	var out []string
	for i := 0; i+4 <= len(v) && len(out) < 8; i += 4 {
		out = append(out, netip.AddrFrom4([4]byte(v[i:i+4])).String())
	}
	return strings.Join(out, ",")
}

func printableOrHex(v []byte) string {
	if s := text(v, 128); len(s) == len(v) && len(v) > 0 {
		return s
	}
	return hex.EncodeToString(v)
}

// wireName decodes an uncompressed RFC 1035 name.
func wireName(b []byte) string {
	var labels []string
	for len(b) > 0 && b[0] != 0 && b[0] < 64 && len(labels) < 32 {
		n := int(b[0])
		if 1+n > len(b) {
			break
		}
		labels = append(labels, text(b[1:1+n], 63))
		b = b[1+n:]
	}
	return strings.Join(labels, ".")
}

// dhcp6 decodes RFC 8415 client messages and replies.
func (c *ctx) dhcp6(ip ipInfo, p []byte) {
	if len(p) < 4 || p[0] == 12 || p[0] == 13 {
		return
	}
	fields := map[string]string{"dhcp6.message": fmt.Sprint(p[0])}
	var assigned []netip.Addr
	var walk func(o []byte, depth int)
	walk = func(o []byte, depth int) {
		for len(o) >= 4 && depth < 3 {
			code, n := binary.BigEndian.Uint16(o[:2]), int(binary.BigEndian.Uint16(o[2:4]))
			if 4+n > len(o) {
				return
			}
			v := o[4 : 4+n]
			o = o[4+n:]
			switch code {
			case 1:
				fields["dhcp6.duid"] = hex.EncodeToString(v)
				if len(v) >= 14 && binary.BigEndian.Uint16(v[:2]) == 1 && binary.BigEndian.Uint16(v[2:4]) == 1 {
					fields["dhcp6.mac"] = net.HardwareAddr(v[8:14]).String()
				} else if len(v) >= 10 && binary.BigEndian.Uint16(v[:2]) == 3 && binary.BigEndian.Uint16(v[2:4]) == 1 {
					fields["dhcp6.mac"] = net.HardwareAddr(v[4:10]).String()
				}
			case 3:
				if len(v) >= 12 {
					walk(v[12:], depth+1)
				}
			case 5:
				if a, ok := netip.AddrFromSlice(v[:min(len(v), 16)]); ok && len(v) >= 16 && usable(a) && len(assigned) < 8 {
					assigned = append(assigned, a)
				}
			case 6:
				var oro []string
				for i := 0; i+1 < len(v) && len(oro) < 64; i += 2 {
					oro = append(oro, fmt.Sprint(binary.BigEndian.Uint16(v[i:])))
				}
				fields["dhcp6.fingerprint"] = strings.Join(oro, ",")
			case 16:
				if len(v) >= 6 {
					fields["dhcp6.vendor_enterprise"] = fmt.Sprint(binary.BigEndian.Uint32(v[:4]))
					set(fields, "dhcp6.vendor_class", text(v[6:], 128))
				}
			case 39:
				if len(v) > 1 {
					set(fields, "dhcp6.fqdn", wireName(v[1:]))
					set(fields, "host.name", fields["dhcp6.fqdn"])
				}
			}
		}
	}
	walk(p[4:], 0)
	switch p[0] {
	case 1, 3, 5, 6, 8, 11:
		if usable(ip.Src) {
			c.fact(Fact{Protocol: "dhcp6", Addr: ip.Src, FromSource: true, Confidence: 75, Reason: "DHCPv6 client message", Fields: fields})
		}
	case 2, 7:
		for _, a := range assigned {
			binding := map[string]string{}
			set(binding, "dhcp6.mac", fields["dhcp6.mac"])
			set(binding, "dhcp6.duid", fields["dhcp6.duid"])
			c.fact(Fact{Protocol: "dhcp6", Addr: a, Confidence: 80, Reason: "DHCPv6 address assignment", Fields: binding})
		}
		c.role(ip, "dhcp6", "DHCPv6 server", map[string]string{"dhcp6.role": "server"})
	}
}

var mdnsTXT = map[string]string{"md": "mdns.model", "model": "mdns.model", "am": "mdns.model", "ty": "mdns.model",
	"usb_MDL": "mdns.model", "fn": "mdns.friendly_name", "manufacturer": "mdns.manufacturer", "usb_MFG": "mdns.manufacturer",
	"osxvers": "mdns.os_version", "srcvers": "mdns.software_version", "fv": "mdns.firmware"}

// dns decodes DNS (RFC 1035), mDNS/DNS-SD (RFC 6762/6763) and LLMNR
// (RFC 4795). Responders name themselves; unicast answers name third parties.
func (c *ctx) dns(ip ipInfo, protocol string, p []byte) {
	var d layers.DNS
	if d.DecodeFromBytes(p, gopacket.NilDecodeFeedback) != nil {
		return
	}
	if !d.QR {
		if protocol == "llmnr" && usable(ip.Src) {
			c.fact(Fact{Protocol: "llmnr", Addr: ip.Src, FromSource: true, Confidence: 70,
				Reason: "resolves names with LLMNR (spoofable multicast resolution)", Fields: map[string]string{"llmnr.client": "true"}})
		}
		return
	}
	records := append(append(d.Answers, d.Additionals...), d.Authorities...)
	if len(records) > 64 {
		records = records[:64]
	}
	self := map[string]string{}
	var services []string
	for _, r := range records {
		name := text(r.Name, 255)
		switch r.Type {
		case layers.DNSTypeA, layers.DNSTypeAAAA:
			a, ok := netip.AddrFromSlice(r.IP)
			if !ok || !usable(a.Unmap()) {
				continue
			}
			a = a.Unmap()
			short := strings.TrimSuffix(strings.TrimSuffix(name, "."), ".local")
			if protocol != "dns" && a == ip.Src {
				self["host.name"] = short
				continue
			}
			fields := map[string]string{protocol + ".name": name}
			if protocol != "dns" {
				fields["host.name"] = short
			}
			c.fact(Fact{Protocol: protocol, Addr: a, Confidence: 60, Reason: protocol + " address record", Fields: fields})
		case layers.DNSTypePTR:
			if protocol == "mdns" && (strings.Contains(name, "._tcp") || strings.Contains(name, "._udp")) {
				services = append(services, strings.TrimSuffix(name, ".local"))
			}
		case layers.DNSTypeSRV:
			if protocol == "mdns" {
				services = append(services, fmt.Sprintf("%s:%d", strings.TrimSuffix(name, ".local"), r.SRV.Port))
			}
		case layers.DNSTypeTXT:
			for _, txt := range r.TXTs {
				k, v, ok := strings.Cut(string(txt), "=")
				if key := mdnsTXT[k]; ok && key != "" && protocol == "mdns" {
					set(self, key, text([]byte(v), 128))
				}
			}
		}
	}
	set(self, "mdns.services", join(dedupe(services), 16))
	if len(self) > 0 && usable(ip.Src) {
		c.fact(Fact{Protocol: protocol, Addr: ip.Src, FromSource: true, Confidence: 80, Reason: protocol + " responder", Fields: self})
	}
	if protocol == "dns" && usable(ip.Src) {
		c.fact(Fact{Protocol: "dns", Addr: ip.Src, FromSource: true, Transport: "udp", Port: 53, Service: "domain",
			Confidence: 85, Reason: "answers DNS queries"})
	}
}

func dedupe(values []string) []string {
	seen := map[string]bool{}
	out := values[:0]
	for _, v := range values {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

// nbns decodes NetBIOS name service (RFC 1001/1002) registrations and
// positive responses, and flags hosts that still resolve names over NBNS.
func (c *ctx) nbns(ip ipInfo, p []byte) {
	if len(p) < 50 || p[12] != 0x20 {
		return
	}
	flags := binary.BigEndian.Uint16(p[2:4])
	opcode, response := flags>>11&0xf, flags&0x8000 != 0
	name, suffix, ok := netbiosName(p[13:45])
	if !ok {
		return
	}
	switch {
	case !response && opcode == 0:
		if usable(ip.Src) {
			c.fact(Fact{Protocol: "nbns", Addr: ip.Src, FromSource: true, Confidence: 70,
				Reason: "resolves names with NBNS (spoofable broadcast resolution)", Fields: map[string]string{"nbns.client": "true"}})
		}
	case !response && (opcode == 5 || opcode == 8 || opcode == 9):
		if len(p) < 68 || p[50] != 0xc0 {
			return
		}
		group := binary.BigEndian.Uint16(p[62:64])&0x8000 != 0
		addr, _ := netip.AddrFromSlice(p[64:68])
		if !usable(addr) {
			addr = ip.Src
		}
		if usable(addr) {
			c.fact(Fact{Protocol: "nbns", Addr: addr, FromSource: addr == ip.Src, Confidence: 80, Reason: "NetBIOS name registration",
				Fields: netbiosFields(name, suffix, group)})
		}
	case response && opcode == 0 && len(p) >= 63:
		addr, _ := netip.AddrFromSlice(p[59:63])
		if usable(addr) {
			group := binary.BigEndian.Uint16(p[57:59])&0x8000 != 0
			c.fact(Fact{Protocol: "nbns", Addr: addr, FromSource: addr == ip.Src, Confidence: 75, Reason: "NetBIOS name response",
				Fields: netbiosFields(name, suffix, group)})
		}
	}
}

func netbiosName(enc []byte) (string, byte, bool) {
	if len(enc) != 32 {
		return "", 0, false
	}
	raw := make([]byte, 16)
	for i := range raw {
		hi, lo := enc[2*i]-'A', enc[2*i+1]-'A'
		if hi > 15 || lo > 15 {
			return "", 0, false
		}
		raw[i] = hi<<4 | lo
	}
	return text(bytes.TrimRight(raw[:15], " "), 15), raw[15], true
}

func netbiosFields(name string, suffix byte, group bool) map[string]string {
	fields := map[string]string{"netbios.suffix": fmt.Sprintf("0x%02x", suffix)}
	switch {
	case group && (suffix == 0x00 || suffix == 0x1e):
		fields["netbios.domain"] = name
	case suffix == 0x1c:
		fields["netbios.domain"] = name
		fields["netbios.role"] = "domain-controller"
	case suffix == 0x1b:
		fields["netbios.domain"] = name
		fields["netbios.role"] = "domain-master-browser"
	case !group && (suffix == 0x00 || suffix == 0x20):
		fields["netbios.name"] = name
		fields["host.name"] = name
		if suffix == 0x20 {
			fields["netbios.role"] = "file-server"
		}
	default:
		fields["netbios.name"] = name
	}
	return fields
}

// ssdp decodes UPnP SSDP NOTIFY and M-SEARCH responses.
func (c *ctx) ssdp(ip ipInfo, sport uint16, p []byte) {
	if !hasAnyPrefix(p, []string{"NOTIFY ", "HTTP/1.1 200"}) || !usable(ip.Src) {
		return
	}
	head := httpHead(p)
	fields := map[string]string{}
	set(fields, "ssdp.server", head["server"])
	set(fields, "ssdp.location", head["location"])
	set(fields, "ssdp.type", head["nt"]+head["st"])
	if usn := strings.ToLower(head["usn"]); strings.HasPrefix(usn, "uuid:") {
		uuid, _, _ := strings.Cut(usn[5:], "::")
		fields["ssdp.uuid"] = uuid
	}
	f := Fact{Protocol: "ssdp", Addr: ip.Src, FromSource: true, Confidence: 80, Reason: "SSDP advertisement",
		Product: head["server"], Fields: fields}
	if sport == 1900 {
		f.Transport, f.Port, f.Service = "udp", 1900, "ssdp"
	}
	c.fact(f)
}

// hsrp decodes Cisco HSRP v1 and v2 hellos. Authentication data is
// classified, never copied.
func (c *ctx) hsrp(ip ipInfo, p []byte) {
	states := map[byte]string{0: "initial", 1: "learn", 2: "listen", 4: "speak", 8: "standby", 16: "active"}
	if len(p) >= 20 && p[0] == 0 {
		auth := "set"
		if bytes.Equal(p[8:16], []byte("cisco\x00\x00\x00")) {
			auth = "default"
		}
		c.role(ip, "hsrp", "HSRP first-hop redundancy router", map[string]string{"hsrp.version": "1",
			"hsrp.state": states[p[2]], "hsrp.priority": fmt.Sprint(p[5]), "hsrp.group": fmt.Sprint(p[6]),
			"hsrp.virtual": netip.AddrFrom4([4]byte(p[16:20])).String(), "hsrp.auth": auth})
		return
	}
	for o := p; len(o) >= 2 && len(o) >= 2+int(o[1]); o = o[2+int(o[1]):] {
		if o[0] == 1 && o[1] >= 40 {
			v := o[2:42]
			vip := netip.AddrFrom16([16]byte(v[24:40]))
			if v[3] == 4 {
				vip = netip.AddrFrom4([4]byte(v[24:28]))
			}
			c.role(ip, "hsrp", "HSRP first-hop redundancy router", map[string]string{"hsrp.version": "2",
				"hsrp.state": states[v[2]], "hsrp.group": fmt.Sprint(binary.BigEndian.Uint16(v[4:6])),
				"hsrp.priority": fmt.Sprint(binary.BigEndian.Uint32(v[12:16])), "hsrp.virtual": vip.String()})
			return
		}
		if o[1] == 0 {
			return
		}
	}
}

func (c *ctx) ntp(ip ipInfo, sport uint16, p []byte) {
	if len(p) < 4 || !usable(ip.Src) {
		return
	}
	mode := p[0] & 7
	if (mode == 6 && p[1]&0x80 != 0) || (mode == 7 && p[0]&0x80 != 0) {
		c.fact(Fact{Protocol: "ntp", Addr: ip.Src, FromSource: true, Transport: "udp", Port: sport, Service: "ntp",
			Confidence: 85, Reason: "answers NTP control/private queries (mode 6/7)", Fields: map[string]string{"ntp.control": fmt.Sprint(mode)}})
		return
	}
	if (mode != 4 && mode != 5) || len(p) < 48 {
		return
	}
	refid := netip.AddrFrom4([4]byte(p[12:16])).String()
	if p[1] <= 1 {
		refid = text(p[12:16], 4)
	}
	c.fact(Fact{Protocol: "ntp", Addr: ip.Src, FromSource: true, Transport: "udp", Port: sport, Service: "ntp",
		Confidence: 85, Reason: "NTP server", Fields: map[string]string{"ntp.version": fmt.Sprint(p[0] >> 3 & 7),
			"ntp.stratum": fmt.Sprint(p[1]), "ntp.refid": refid}})
}

// ber returns the next BER element; long-form lengths up to 4 bytes.
func ber(b []byte) (tag byte, value, rest []byte, ok bool) {
	if len(b) < 2 {
		return 0, nil, nil, false
	}
	tag, n, at := b[0], int(b[1]), 2
	if n&0x80 != 0 {
		k := n & 0x7f
		if k == 0 || k > 4 || len(b) < 2+k {
			return 0, nil, nil, false
		}
		n = 0
		for _, x := range b[2 : 2+k] {
			n = n<<8 | int(x)
		}
		at += k
	}
	if n < 0 || at+n > len(b) {
		return 0, nil, nil, false
	}
	return tag, b[at : at+n], b[at+n:], true
}

func berInt(v []byte) int {
	n := 0
	for _, x := range v[:min(len(v), 8)] {
		n = n<<8 | int(x)
	}
	return n
}

// snmp records agents, trap senders and the SNMPv3 engine ID, boots and
// time (RFC 3414). v1/v2c community strings are flagged, never copied.
func (c *ctx) snmp(ip ipInfo, sport, dport uint16, p []byte) {
	tag, msg, _, ok := ber(p)
	if !ok || tag != 0x30 || !usable(ip.Src) {
		return
	}
	tag, version, msg, ok := ber(msg)
	if !ok || tag != 0x02 {
		return
	}
	v := berInt(version)
	fields := map[string]string{"snmp.version": map[int]string{0: "1", 1: "2c", 3: "3"}[v]}
	if v < 3 {
		fields["snmp.community_cleartext"] = "true"
	} else if _, _, msg, ok = ber(msg); ok { // skip msgGlobalData
		if tag, sec, _, ok := ber(msg); ok && tag == 0x04 {
			if tag, usm, _, ok := ber(sec); ok && tag == 0x30 {
				if _, engine, usm, ok := ber(usm); ok && len(engine) > 0 && len(engine) <= 32 {
					fields["snmp.engine_id"] = hex.EncodeToString(engine)
					if _, boots, usm, ok := ber(usm); ok {
						fields["snmp.engine_boots"] = fmt.Sprint(berInt(boots))
						if _, uptime, _, ok := ber(usm); ok {
							fields["snmp.engine_time_seconds"] = fmt.Sprint(berInt(uptime))
						}
					}
				}
			}
		}
	}
	if sport == 161 {
		c.fact(Fact{Protocol: "snmp", Addr: ip.Src, FromSource: true, Transport: "udp", Port: 161, Service: "snmp",
			Confidence: 85, Reason: "SNMP agent response", Fields: fields})
		return
	}
	if dport == 162 {
		fields["snmp.trap_receiver"] = ip.Dst.String()
		c.fact(Fact{Protocol: "snmp", Addr: ip.Src, FromSource: true, Confidence: 80, Reason: "sends SNMP traps", Fields: fields})
	}
}

// syslog reads only the HOSTNAME of an RFC 5424 or RFC 3164 header.
func (c *ctx) syslog(ip ipInfo, p []byte) {
	if len(p) < 4 || p[0] != '<' || !usable(ip.Src) {
		return
	}
	end := bytes.IndexByte(p[:min(len(p), 6)], '>')
	if end < 0 {
		return
	}
	line, _ := firstLine(p[end+1:], 255)
	parts := strings.Fields(line)
	host := ""
	switch {
	case len(parts) >= 3 && len(parts[0]) == 1 && parts[0][0] >= '1' && parts[0][0] <= '9':
		host = parts[2]
	case len(parts) >= 4 && len(parts[0]) == 3:
		host = parts[3]
	}
	fields := map[string]string{"syslog.collector": ip.Dst.String()}
	if host != "-" && host != "" && !strings.ContainsAny(host, ":[]") {
		fields["host.name"] = host
	}
	c.fact(Fact{Protocol: "syslog", Addr: ip.Src, FromSource: true, Confidence: 60, Reason: "sends syslog", Fields: fields})
}

// wsd decodes WS-Discovery Hello/ProbeMatch (printers, ONVIF cameras).
func (c *ctx) wsd(ip ipInfo, p []byte) {
	if !usable(ip.Src) {
		return
	}
	fields := map[string]string{}
	set(fields, "wsd.types", xmlText(p, "Types"))
	set(fields, "wsd.xaddrs", xmlText(p, "XAddrs"))
	set(fields, "wsd.scopes", xmlText(p, "Scopes"))
	if len(fields) > 0 {
		c.fact(Fact{Protocol: "wsd", Addr: ip.Src, FromSource: true, Confidence: 75, Reason: "WS-Discovery announcement", Fields: fields})
	}
}

// xmlText returns the text of the first element with this local name.
func xmlText(p []byte, local string) string {
	s := string(p[:min(len(p), 16384)])
	for at := 0; ; {
		i := strings.Index(s[at:], local+">")
		if i < 0 {
			return ""
		}
		i += at
		at = i + len(local) + 1
		if i == 0 || (s[i-1] != ':' && s[i-1] != '<') {
			continue
		}
		end := strings.Index(s[at:], "</")
		if end < 0 {
			return ""
		}
		return text([]byte(s[at:at+end]), 512)
	}
}

// sip records SIP User-Agent and Server software only; addresses of
// record, caller IDs and phone numbers are never read.
func (c *ctx) sip(ip ipInfo, sport uint16, p []byte) {
	if !usable(ip.Src) || !bytes.Contains(p[:min(len(p), 128)], []byte("SIP/2.0")) {
		return
	}
	head := httpHead(p)
	if ua := head["user-agent"]; ua != "" {
		c.fact(Fact{Protocol: "sip", Addr: ip.Src, FromSource: true, Confidence: 75, Reason: "SIP User-Agent",
			Product: ua, Fields: map[string]string{"sip.user_agent": ua}})
	}
	if server := head["server"]; server != "" {
		c.fact(Fact{Protocol: "sip", Addr: ip.Src, FromSource: true, Transport: "udp", Port: sport, Service: "sip",
			Product: server, Confidence: 80, Reason: "SIP Server header", Fields: map[string]string{"sip.server": server}})
	}
}

// mndp decodes MikroTik Neighbor Discovery.
func (c *ctx) mndp(ip ipInfo, p []byte) {
	if len(p) < 8 {
		return
	}
	n := Neighbor{Protocol: "mndp", Attributes: map[string]string{}}
	for o := p[4:]; len(o) >= 4; {
		kind, size := binary.BigEndian.Uint16(o[:2]), int(binary.BigEndian.Uint16(o[2:4]))
		if 4+size > len(o) {
			break
		}
		v := o[4 : 4+size]
		o = o[4+size:]
		switch kind {
		case 1:
			if len(v) == 6 {
				n.ChassisID = net.HardwareAddr(v).String()
			}
		case 5:
			set(n.Attributes, "system_name", text(v, 255))
		case 7:
			set(n.Attributes, "software", text(v, 128))
		case 8:
			set(n.Attributes, "platform", text(v, 64))
		case 10:
			if len(v) == 4 {
				n.Attributes["uptime_seconds"] = fmt.Sprint(binary.LittleEndian.Uint32(v))
			}
		case 12:
			set(n.Attributes, "board", text(v, 64))
		case 16:
			n.PortID = text(v, 64)
		case 17:
			if a, ok := netip.AddrFromSlice(v); ok && usable(a) {
				n.Management = a
			}
		}
	}
	if !n.Management.IsValid() && usable(ip.Src) {
		n.Management = ip.Src
	}
	if n.ChassisID != "" {
		c.neighbor(n)
	}
}

// ubnt decodes Ubiquiti discovery protocol (UDP 10001) replies.
func (c *ctx) ubnt(ip ipInfo, p []byte) {
	if len(p) < 8 || p[0] != 1 || p[1] != 0 {
		return
	}
	n := Neighbor{Protocol: "ubnt", Attributes: map[string]string{}}
	for o := p[4:]; len(o) >= 3; {
		kind, size := o[0], int(binary.BigEndian.Uint16(o[1:3]))
		if 3+size > len(o) {
			break
		}
		v := o[3 : 3+size]
		o = o[3+size:]
		switch kind {
		case 0x01, 0x02:
			if len(v) >= 6 && n.ChassisID == "" {
				n.ChassisID = net.HardwareAddr(v[:6]).String()
			}
			if len(v) == 10 {
				if a := netip.AddrFrom4([4]byte(v[6:10])); usable(a) {
					n.Management = a
				}
			}
		case 0x03:
			set(n.Attributes, "software", text(v, 128))
		case 0x0a:
			if len(v) == 4 {
				n.Attributes["uptime_seconds"] = fmt.Sprint(binary.BigEndian.Uint32(v))
			}
		case 0x0b:
			set(n.Attributes, "system_name", text(v, 255))
		case 0x0c, 0x14:
			set(n.Attributes, "platform", text(v, 64))
		case 0x0d:
			set(n.Attributes, "essid", text(v, 32))
		}
	}
	if !n.Management.IsValid() && usable(ip.Src) {
		n.Management = ip.Src
	}
	if n.ChassisID != "" {
		c.neighbor(n)
	}
}
