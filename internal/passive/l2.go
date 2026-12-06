package passive

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"strings"
)

var lldpCapabilities = []string{"other", "repeater", "bridge", "wlan-ap", "router", "telephone", "docsis", "station", "c-vlan", "s-vlan", "tpmr"}
var cdpCapabilities = []string{"router", "tb-bridge", "sr-bridge", "switch", "host", "igmp", "repeater", "phone", "remote", "cvta", "mac-relay"}
var medPolicyApps = map[byte]string{1: "voice", 2: "voice-signaling", 3: "guest-voice", 4: "guest-voice-signaling",
	5: "softphone-voice", 6: "video-conferencing", 7: "streaming-video", 8: "video-signaling"}
var medInventory = map[byte]string{5: "med.hardware_revision", 6: "med.firmware_revision", 7: "med.software_revision",
	8: "med.serial_number", 9: "med.manufacturer", 10: "med.model", 11: "med.asset_id"}

// lldp decodes IEEE 802.1AB with the 802.1, 802.3 and ANSI/TIA-1057
// (LLDP-MED) organizational TLVs. Chassis and port IDs keep the stored
// "subtype:hex" form; readable forms go to attributes.
func (c *ctx) lldp(p []byte) {
	n := Neighbor{Protocol: "lldp", Attributes: map[string]string{}}
	var vlans []string
	for len(p) >= 2 {
		header := binary.BigEndian.Uint16(p[:2])
		kind, size := header>>9, int(header&0x1ff)
		p = p[2:]
		if len(p) < size {
			return
		}
		v := p[:size]
		p = p[size:]
		if kind == 0 {
			break
		}
		switch kind {
		case 1, 2:
			if len(v) < 2 || len(v) > 256 {
				continue
			}
			id := fmt.Sprintf("%d:%s", v[0], hex.EncodeToString(v[1:]))
			readable := lldpID(v[0], v[1:], kind == 1)
			if kind == 1 {
				n.ChassisID = id
				set(n.Attributes, "chassis", readable)
			} else {
				n.PortID = id
				set(n.Attributes, "port", readable)
			}
		case 3:
			if len(v) == 2 {
				n.TTL = binary.BigEndian.Uint16(v)
			}
		case 4:
			set(n.Attributes, "port_description", text(v, 255))
		case 5:
			set(n.Attributes, "system_name", text(v, 255))
		case 6:
			set(n.Attributes, "system_description", text(v, 255))
		case 7:
			if len(v) == 4 {
				set(n.Attributes, "capabilities", bits(uint32(binary.BigEndian.Uint16(v[:2])), lldpCapabilities))
				set(n.Attributes, "capabilities_enabled", bits(uint32(binary.BigEndian.Uint16(v[2:])), lldpCapabilities))
			}
		case 8:
			if len(v) < 2 {
				continue
			}
			length := int(v[0])
			if length < 2 || length+1 > len(v) {
				continue
			}
			address, ok := netip.AddrFromSlice(v[2 : 1+length])
			if ok && ((v[1] == 1 && address.Is4()) || (v[1] == 2 && address.Is6())) && usable(address) {
				n.Management = address
			}
		case 127:
			if len(v) < 4 {
				continue
			}
			oui, sub, info := uint32(v[0])<<16|uint32(v[1])<<8|uint32(v[2]), v[3], v[4:]
			switch {
			case oui == 0x0080c2 && sub == 1 && len(info) == 2:
				n.Attributes["port_vlan"] = fmt.Sprint(binary.BigEndian.Uint16(info))
			case oui == 0x0080c2 && sub == 3 && len(info) >= 3 && int(info[2])+3 <= len(info):
				vlans = append(vlans, fmt.Sprintf("%d=%s", binary.BigEndian.Uint16(info), text(info[3:3+int(info[2])], 32)))
			case oui == 0x00120f && sub == 3 && len(info) == 5 && info[0]&2 != 0:
				n.Attributes["aggregation_port"] = fmt.Sprint(binary.BigEndian.Uint32(info[1:]))
			case oui == 0x00120f && sub == 4 && len(info) == 2:
				n.Attributes["max_frame_size"] = fmt.Sprint(binary.BigEndian.Uint16(info))
			case oui == 0x0012bb && sub == 1 && len(info) == 3:
				n.Attributes["med.device_class"] = map[byte]string{1: "endpoint-class-i", 2: "endpoint-class-ii",
					3: "endpoint-class-iii", 4: "network-connectivity"}[info[2]]
			case oui == 0x0012bb && sub == 2 && len(info) == 4:
				vlan := uint16(info[1]&0x1f)<<7 | uint16(info[2]>>1)
				prio, dscp := (info[2]&1)<<2|info[3]>>6, info[3]&0x3f
				app := medPolicyApps[info[0]]
				if app == "" {
					app = fmt.Sprint(info[0])
				}
				policy := fmt.Sprintf("vlan=%d,priority=%d,dscp=%d", vlan, prio, dscp)
				if info[1]&0x80 != 0 {
					policy = "unknown"
				} else if info[1]&0x40 != 0 {
					policy += ",tagged"
				}
				n.Attributes["med.policy."+app] = policy
			case oui == 0x0012bb && medInventory[sub] != "":
				set(n.Attributes, medInventory[sub], text(info, 64))
			}
		}
	}
	set(n.Attributes, "vlans", join(vlans, 64))
	if n.ChassisID != "" && n.PortID != "" {
		c.neighbor(n)
	}
}

func lldpID(subtype byte, v []byte, chassis bool) string {
	switch {
	case (chassis && subtype == 4) || (!chassis && subtype == 3):
		if len(v) == 6 {
			return net.HardwareAddr(v).String()
		}
	case (chassis && subtype == 5) || (!chassis && subtype == 4):
		if len(v) > 1 {
			if a, ok := netip.AddrFromSlice(v[1:]); ok {
				return a.String()
			}
		}
	default:
		return text(v, 255)
	}
	return ""
}

// cdpLike decodes Cisco CDP and Foundry/Brocade FDP, which share framing:
// version, holdtime, checksum, then type/length/value records.
func (c *ctx) cdpLike(protocol string, p []byte) {
	if len(p) < 4 {
		return
	}
	n := Neighbor{Protocol: protocol, TTL: uint16(p[1]), Attributes: map[string]string{"version": fmt.Sprint(p[0])}}
	for p = p[4:]; len(p) >= 4; {
		kind, size := binary.BigEndian.Uint16(p[:2]), int(binary.BigEndian.Uint16(p[2:4]))
		if size < 4 || size > len(p) {
			return
		}
		v := p[4:size]
		p = p[size:]
		switch kind {
		case 0x0001:
			n.ChassisID = text(v, 255)
		case 0x0002, 0x0016:
			if a := cdpAddress(v); usable(a) && !n.Management.IsValid() {
				n.Management = a
			}
		case 0x0003:
			n.PortID = text(v, 255)
		case 0x0004:
			if len(v) == 4 {
				set(n.Attributes, "capabilities", bits(binary.BigEndian.Uint32(v), cdpCapabilities))
			} else {
				set(n.Attributes, "capabilities", text(v, 64))
			}
		case 0x0005:
			set(n.Attributes, "software", text(v, 512))
		case 0x0006:
			set(n.Attributes, "platform", text(v, 128))
		case 0x0009:
			set(n.Attributes, "vtp_domain", text(v, 32))
		case 0x000a:
			if len(v) == 2 {
				n.Attributes["native_vlan"] = fmt.Sprint(binary.BigEndian.Uint16(v))
			}
		case 0x000b:
			if len(v) == 1 {
				n.Attributes["duplex"] = map[byte]string{0: "half", 1: "full"}[v[0]]
			}
		case 0x000e:
			if len(v) >= 3 {
				n.Attributes["voice_vlan"] = fmt.Sprint(binary.BigEndian.Uint16(v[1:3]))
			}
		case 0x0010:
			if len(v) == 2 {
				n.Attributes["power_mw"] = fmt.Sprint(binary.BigEndian.Uint16(v))
			}
		case 0x0011:
			if len(v) == 4 {
				n.Attributes["mtu"] = fmt.Sprint(binary.BigEndian.Uint32(v))
			}
		case 0x0014:
			set(n.Attributes, "system_name", text(v, 255))
		case 0x0017:
			set(n.Attributes, "location", text(v, 255))
		}
	}
	if n.ChassisID != "" {
		c.neighbor(n)
	}
}

// cdpAddress returns the first IPv4 or IPv6 address of a CDP address list.
func cdpAddress(v []byte) netip.Addr {
	if len(v) < 4 {
		return netip.Addr{}
	}
	count := binary.BigEndian.Uint32(v[:4])
	v = v[4:]
	for i := uint32(0); i < count && i < 16 && len(v) >= 2; i++ {
		plen := int(v[1])
		if len(v) < 2+plen+2 {
			break
		}
		alen := int(binary.BigEndian.Uint16(v[2+plen : 4+plen]))
		if len(v) < 4+plen+alen {
			break
		}
		if a, ok := netip.AddrFromSlice(v[4+plen : 4+plen+alen]); ok && usable(a) {
			return a
		}
		v = v[4+plen+alen:]
	}
	return netip.Addr{}
}

// edp decodes the Extreme Discovery Protocol.
func (c *ctx) edp(p []byte) {
	if len(p) < 16 {
		return
	}
	n := Neighbor{Protocol: "edp", ChassisID: net.HardwareAddr(p[10:16]).String(), Attributes: map[string]string{}}
	var vlans []string
	for p = p[16:]; len(p) >= 4 && p[0] == 0x99; {
		kind, size := p[1], int(binary.BigEndian.Uint16(p[2:4]))
		if size < 4 || size > len(p) {
			break
		}
		v := p[4:size]
		p = p[size:]
		switch kind {
		case 0:
			p = nil
		case 1:
			set(n.Attributes, "system_name", text(v, 255))
		case 2:
			if len(v) >= 16 {
				n.PortID = fmt.Sprintf("%d:%d", binary.BigEndian.Uint16(v[0:2])+1, binary.BigEndian.Uint16(v[2:4])+1)
				n.Attributes["software"] = fmt.Sprintf("%d.%d.%d.%d", v[12], v[13], v[14], v[15])
			}
		case 5:
			if len(v) >= 12 {
				vlans = append(vlans, fmt.Sprintf("%d=%s", binary.BigEndian.Uint16(v[2:4]), text(v[12:], 32)))
				if a, ok := netip.AddrFromSlice(v[8:12]); ok && usable(a) && !n.Management.IsValid() {
					n.Management = a
				}
			}
		}
	}
	set(n.Attributes, "vlans", join(vlans, 64))
	c.neighbor(n)
}

// sonmp decodes Nortel/Avaya SynOptics Network Management Protocol hellos.
func (c *ctx) sonmp(p []byte) {
	if len(p) < 11 {
		return
	}
	a, _ := netip.AddrFromSlice(p[0:4])
	n := Neighbor{Protocol: "sonmp", ChassisID: c.frame.SourceMAC, PortID: hex.EncodeToString(p[4:7]),
		Attributes: map[string]string{"chassis_type": fmt.Sprint(p[7]), "backplane": fmt.Sprint(p[8])}}
	if usable(a) {
		n.Management = a
	}
	c.neighbor(n)
}

// bpdu decodes 802.1D STP, 802.1w RSTP, 802.1s MSTP and Cisco PVST+.
func (c *ctx) bpdu(p []byte, vlan uint16) {
	if len(p) < 4 || p[0] != 0 || p[1] != 0 {
		return
	}
	version := map[byte]string{0: "stp", 2: "rstp", 3: "mstp"}[p[2]]
	if version == "" {
		version = fmt.Sprint(p[2])
	}
	attrs := map[string]string{"version": version}
	if vlan != 0 {
		attrs["pvst_vlan"] = fmt.Sprint(vlan)
	}
	if p[3] == 0x80 {
		attrs["topology_change_notification"] = "true"
		c.segment("stp", "spanning-tree topology change notification", attrs)
		return
	}
	if len(p) < 35 {
		return
	}
	flags := p[4]
	attrs["root_bridge"] = bridgeID(p[5:13])
	attrs["root_path_cost"] = fmt.Sprint(binary.BigEndian.Uint32(p[13:17]))
	if flags&1 != 0 {
		attrs["topology_change"] = "true"
	}
	if p[2] >= 2 {
		attrs["port_role"] = []string{"unknown", "alternate-or-backup", "root", "designated"}[flags>>2&3]
		attrs["port_state"] = map[byte]string{0: "discarding", 1: "learning", 2: "discarding", 3: "forwarding"}[flags>>4&3]
	}
	if p[2] == 3 && len(p) >= 73 {
		set(attrs, "mst_region", text(p[39:71], 32))
		attrs["mst_revision"] = fmt.Sprint(binary.BigEndian.Uint16(p[71:73]))
	}
	port := binary.BigEndian.Uint16(p[25:27])
	c.neighbor(Neighbor{Protocol: "stp", ChassisID: bridgeID(p[17:25]),
		PortID: fmt.Sprintf("%d.%d", port>>12*16, port&0x0fff), Attributes: attrs})
}

func bridgeID(b []byte) string {
	return fmt.Sprintf("%d.%s", binary.BigEndian.Uint16(b[:2]), net.HardwareAddr(b[2:8]))
}

// pvstVLAN reads the originating-VLAN TLV that ends a PVST+ BPDU.
func pvstVLAN(p []byte) uint16 {
	if len(p) < 41 {
		return 0
	}
	t := p[len(p)-6:]
	if t[0] == 0 && t[1] == 0 && t[2] == 0 && t[3] == 2 {
		return binary.BigEndian.Uint16(t[4:6])
	}
	return 0
}

// vtp decodes Cisco VLAN Trunking Protocol advertisements.
func (c *ctx) vtp(p []byte) {
	if len(p) < 36 {
		return
	}
	attrs := map[string]string{"version": fmt.Sprint(p[0]), "message": map[byte]string{1: "summary",
		2: "subset", 3: "request", 4: "join"}[p[1]]}
	if size := int(p[3]); size <= 32 {
		set(attrs, "domain", text(p[4:4+size], 32))
	}
	if p[1] == 1 && len(p) >= 44 {
		attrs["config_revision"] = fmt.Sprint(binary.BigEndian.Uint32(p[36:40]))
		if a, ok := netip.AddrFromSlice(p[40:44]); ok && usable(a) {
			attrs["updater"] = a.String()
		}
	}
	c.segment("vtp", "VTP advertisements on this segment", attrs)
}

// dtp decodes Cisco Dynamic Trunking Protocol: a port that negotiates
// trunking is exposed to switch-spoofing VLAN hopping.
func (c *ctx) dtp(p []byte) {
	if len(p) < 1 {
		return
	}
	attrs := map[string]string{"version": fmt.Sprint(p[0])}
	for p = p[1:]; len(p) >= 4; {
		kind, size := binary.BigEndian.Uint16(p[:2]), int(binary.BigEndian.Uint16(p[2:4]))
		if size < 4 || size > len(p) {
			break
		}
		v := p[4:size]
		p = p[size:]
		switch {
		case kind == 1:
			set(attrs, "domain", text(v, 32))
		case kind == 2 && len(v) == 1:
			attrs["status"] = fmt.Sprintf("0x%02x", v[0])
		case kind == 3 && len(v) == 1:
			attrs["trunk_type"] = fmt.Sprintf("0x%02x", v[0])
		case kind == 4 && len(v) == 6:
			attrs["neighbor"] = net.HardwareAddr(v).String()
		}
	}
	c.segment("dtp", "DTP trunk negotiation is enabled on this port", attrs)
}

var lacpState = []string{"active", "short-timeout", "aggregatable", "in-sync", "collecting", "distributing", "defaulted", "expired"}

// slowProtocol decodes IEEE 802.3 slow protocols: LACP and EFM OAM.
func (c *ctx) slowProtocol(p []byte) {
	if len(p) < 2 {
		return
	}
	switch p[0] {
	case 1:
		if len(p) < 42 || p[2] != 1 || p[3] != 20 {
			return
		}
		actor, partner := p[4:22], p[24:42]
		attrs := map[string]string{"actor_state": bits(uint32(actor[14]), lacpState)}
		if p[22] == 2 && !allZero(partner[2:8]) {
			attrs["partner_system"] = fmt.Sprintf("%d.%s", binary.BigEndian.Uint16(partner[0:2]), net.HardwareAddr(partner[2:8]))
			attrs["partner_key"] = fmt.Sprint(binary.BigEndian.Uint16(partner[8:10]))
			attrs["partner_port"] = fmt.Sprint(binary.BigEndian.Uint16(partner[12:14]))
		}
		c.neighbor(Neighbor{Protocol: "lacp",
			ChassisID:  fmt.Sprintf("%d.%s", binary.BigEndian.Uint16(actor[0:2]), net.HardwareAddr(actor[2:8])),
			PortID:     fmt.Sprintf("%d/%d", binary.BigEndian.Uint16(actor[8:10]), binary.BigEndian.Uint16(actor[12:14])),
			Attributes: attrs})
	case 3:
		c.segment("efm-oam", "IEEE 802.3ah link OAM on this port", nil)
	}
}

var eapMethods = map[byte]string{1: "identity", 4: "md5", 6: "gtc", 13: "tls", 17: "leap", 21: "ttls", 25: "peap", 26: "mschapv2", 43: "fast", 55: "teap"}

// eapol records that 802.1X runs on the port and which EAP method, never
// the identity a supplicant sends.
func (c *ctx) eapol(p []byte) {
	if len(p) < 4 {
		return
	}
	attrs := map[string]string{"eapol_type": map[byte]string{0: "eap", 1: "start", 2: "logoff", 3: "key", 5: "mka"}[p[1]]}
	if p[1] == 0 && len(p) >= 9 {
		attrs["role"] = map[byte]string{1: "authenticator", 2: "supplicant", 3: "authenticator", 4: "authenticator"}[p[4]]
		if p[4] <= 2 {
			set(attrs, "eap_method", eapMethods[p[8]])
		}
	}
	c.segment("dot1x", "802.1X port authentication on this segment", attrs)
}

// arp records IPv4-to-MAC bindings and flags an address claimed by a new
// MAC (RFC 5227 conflict, failover or spoofing).
func (c *ctx) arp(p []byte) {
	if len(p) < 28 || binary.BigEndian.Uint16(p[0:2]) != 1 || binary.BigEndian.Uint16(p[2:4]) != 0x0800 || p[4] != 6 || p[5] != 4 {
		return
	}
	mac := net.HardwareAddr(p[8:14]).String()
	spa, _ := netip.AddrFromSlice(p[14:18])
	tpa, _ := netip.AddrFromSlice(p[24:28])
	if !usable(spa) || allZero(p[8:14]) {
		return
	}
	fields := map[string]string{"arp.mac": mac}
	if spa == tpa {
		fields["arp.gratuitous"] = "true"
	}
	switch {
	case strings.HasPrefix(mac, "00:00:5e:00:01:"):
		fields["arp.virtual"] = "vrrp"
	case strings.HasPrefix(mac, "00:00:0c:07:ac:"), strings.HasPrefix(mac, "00:00:0c:9f:f"):
		fields["arp.virtual"] = "hsrp"
	case strings.HasPrefix(mac, "00:07:b4:00:01:"):
		fields["arp.virtual"] = "glbp"
	}
	if old, ok := c.a.arp[spa]; ok && old != mac {
		fields["arp.conflict"] = "true"
		fields["arp.previous_mac"] = old
	}
	if _, ok := c.a.arp[spa]; ok || len(c.a.arp) < maxState {
		c.a.arp[spa] = mac
	}
	c.fact(Fact{Protocol: "arp", Addr: spa, FromSource: true, Confidence: 80, Reason: "ARP sender binding", Fields: fields})
}

func allZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}
