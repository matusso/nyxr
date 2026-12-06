// Package passive turns captured frames into conservative facts about the
// hosts, services and network devices on a segment. It never transmits and
// keeps no reference to the frame it was given.
//
// Privacy: credentials, community strings, cookies, EAP identities and NTLM
// user names are never extracted, only the fact that a protocol carried them.
package passive

import (
	"encoding/binary"
	"hash/fnv"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Fact is one claim about an address. FromSource means Addr sent this frame,
// so the frame's source MAC and VLAN describe Addr; DNS answers and similar
// claims about third parties leave it false.
type Fact struct {
	Protocol   string
	Addr       netip.Addr
	FromSource bool
	Transport  string // tcp or udp when Port is set
	Port       uint16
	Service    string
	Product    string
	Version    string
	Confidence int
	Reason     string
	Fields     map[string]string
}

// Neighbor is a link-layer control-plane speaker seen on the segment: an
// LLDP/CDP/EDP/FDP/MNDP peer, a spanning-tree bridge, a LACP partner, or a
// segment property such as 802.1X, keyed by the sending MAC.
type Neighbor struct {
	Protocol   string
	ChassisID  string
	PortID     string
	Management netip.Addr
	TTL        uint16
	Attributes map[string]string
}

// Frame is what one captured frame said.
type Frame struct {
	SourceMAC string
	VLAN      uint16 // innermost 802.1Q/802.1ad tag, 0 when untagged
	OuterVLAN uint16 // outer tag of a QinQ frame
	Priority  uint8  // 802.1p PCP of the innermost tag
	Facts     []Fact
	Neighbors []Neighbor
}

const maxState = 1 << 16 // entries per state map; a full map stops learning, never grows

// Analyzer keeps the bounded cross-frame state that dedupe, conflict, NAT
// and clock checks need. It is not safe for concurrent use.
type Analyzer struct {
	seen       map[uint64]struct{}
	neighbors  map[uint64]time.Time
	arp        map[netip.Addr]string
	dhcpServer map[netip.Addr]struct{}
	synSigs    map[netip.Addr]map[string]struct{}
	clocks     map[flowKey]clockSample
}

func NewAnalyzer() *Analyzer {
	return &Analyzer{seen: map[uint64]struct{}{}, neighbors: map[uint64]time.Time{},
		arp: map[netip.Addr]string{}, dhcpServer: map[netip.Addr]struct{}{},
		synSigs: map[netip.Addr]map[string]struct{}{}, clocks: map[flowKey]clockSample{}}
}

type ctx struct {
	a     *Analyzer
	at    time.Time
	frame *Frame
	dst   net.HardwareAddr
	depth int
	vxlan string // VNI when this frame was carried in VXLAN
}

// Analyze decodes one Ethernet frame. Facts already reported by this
// analyzer are dropped, so long captures stay proportional to what changed.
func (a *Analyzer) Analyze(data []byte, at time.Time) Frame {
	var f Frame
	a.ethernet(data, at, &f, 0, "")
	facts := f.Facts[:0]
	for _, fact := range f.Facts {
		if a.firstTime(fact) {
			facts = append(facts, fact)
		}
	}
	f.Facts = facts
	neighbors := f.Neighbors[:0]
	for _, n := range f.Neighbors {
		if a.neighborDue(n, at) {
			neighbors = append(neighbors, n)
		}
	}
	f.Neighbors = neighbors
	return f
}

func (a *Analyzer) ethernet(data []byte, at time.Time, f *Frame, depth int, vni string) {
	if len(data) < 14 || depth > 1 {
		return
	}
	c := &ctx{a: a, at: at, frame: f, dst: net.HardwareAddr(data[0:6]), depth: depth, vxlan: vni}
	if depth == 0 {
		f.SourceMAC = net.HardwareAddr(data[6:12]).String()
	}
	kind := binary.BigEndian.Uint16(data[12:14])
	off := 14
	for i := 0; i < 2 && (kind == 0x8100 || kind == 0x88a8 || kind == 0x9100); i++ {
		if len(data) < off+4 {
			return
		}
		tci := binary.BigEndian.Uint16(data[off : off+2])
		if depth == 0 {
			if i == 1 {
				f.OuterVLAN = f.VLAN
			}
			f.VLAN, f.Priority = tci&0x0fff, uint8(tci>>13)
		}
		kind = binary.BigEndian.Uint16(data[off+2 : off+4])
		off += 4
	}
	payload := data[off:]
	switch {
	case kind <= 1500:
		if int(kind) < len(payload) {
			payload = payload[:kind]
		}
		c.llc(payload)
	case kind == 0x88cc:
		c.lldp(payload)
	case kind == 0x0806:
		c.arp(payload)
	case kind == 0x8809:
		c.slowProtocol(payload)
	case kind == 0x888e:
		c.eapol(payload)
	case kind == 0x0800:
		c.ipv4(payload)
	case kind == 0x86dd:
		c.ipv6(payload)
	case kind == 0x8892:
		c.segment("profinet", "PROFINET real-time frames on this segment", nil)
	case kind == 0x88e5:
		c.segment("macsec", "802.1AE MACsec protected frames on this segment", nil)
	case kind == 0x88f7:
		c.segment("ptp", "IEEE 1588 PTP frames on this segment", nil)
	}
}

// llc dispatches 802.3 frames: STP BPDUs and SNAP-encapsulated vendor
// discovery protocols.
func (c *ctx) llc(p []byte) {
	if len(p) < 3 {
		return
	}
	if p[0] == 0x42 && p[1] == 0x42 {
		c.bpdu(p[3:], 0)
		return
	}
	if p[0] != 0xaa || p[1] != 0xaa || len(p) < 8 {
		return
	}
	oui, pid, body := uint32(p[3])<<16|uint32(p[4])<<8|uint32(p[5]), binary.BigEndian.Uint16(p[6:8]), p[8:]
	switch {
	case oui == 0x00000c && pid == 0x2000:
		c.cdpLike("cdp", body)
	case oui == 0x00000c && pid == 0x2003:
		c.vtp(body)
	case oui == 0x00000c && pid == 0x2004:
		c.dtp(body)
	case oui == 0x00000c && pid == 0x010b:
		c.bpdu(body, pvstVLAN(body))
	case oui == 0x00e052 && pid == 0x2000:
		c.cdpLike("fdp", body)
	case oui == 0x00e02b && pid == 0x00bb:
		c.edp(body)
	case oui == 0x000081 && pid == 0x01a2:
		c.sonmp(body)
	}
}

func (c *ctx) fact(f Fact) {
	if f.Fields == nil {
		f.Fields = map[string]string{}
	}
	if f.Confidence == 0 {
		f.Confidence = 60
	}
	if c.vxlan != "" {
		f.Fields["vxlan.vni"] = c.vxlan
		f.FromSource = false // the outer frame's MAC/VLAN describe the VTEP, not Addr
	}
	c.frame.Facts = append(c.frame.Facts, f)
}

func (c *ctx) neighbor(n Neighbor) {
	if n.Attributes == nil {
		n.Attributes = map[string]string{}
	}
	if c.vxlan != "" {
		n.Attributes["vxlan.vni"] = c.vxlan
	}
	c.frame.Neighbors = append(c.frame.Neighbors, n)
}

// segment records a property of the capture segment that belongs to no
// address, as a neighbor keyed by the sending MAC.
func (c *ctx) segment(protocol, reason string, attrs map[string]string) {
	if attrs == nil {
		attrs = map[string]string{}
	}
	attrs["reason"] = reason
	c.neighbor(Neighbor{Protocol: protocol, ChassisID: c.frame.SourceMAC, Attributes: attrs})
}

func (a *Analyzer) firstTime(f Fact) bool {
	h := fnv.New64a()
	for _, s := range []string{f.Protocol, f.Addr.String(), f.Transport, strconv.Itoa(int(f.Port)), f.Product, f.Version} {
		h.Write([]byte(s + "\x00"))
	}
	writeMap(h, f.Fields)
	return remember(a.seen, h.Sum64())
}

// neighborDue keeps every LLDP frame as before (each renews an advertised
// TTL) and reports other protocols' periodic hellos at most twice a minute.
func (a *Analyzer) neighborDue(n Neighbor, at time.Time) bool {
	if n.Protocol == "lldp" {
		return true
	}
	h := fnv.New64a()
	h.Write([]byte(n.Protocol + "\x00" + n.ChassisID + "\x00" + n.PortID + "\x00" + n.Management.String() + "\x00"))
	writeMap(h, n.Attributes)
	key := h.Sum64()
	last, ok := a.neighbors[key]
	if ok && at.Sub(last) >= 0 && at.Sub(last) < 30*time.Second {
		return false
	}
	if ok || len(a.neighbors) < maxState {
		a.neighbors[key] = at
	}
	return true
}

func writeMap(h interface{ Write([]byte) (int, error) }, m map[string]string) {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		h.Write([]byte(k + "=" + m[k] + "\x00"))
	}
}

func remember(m map[uint64]struct{}, key uint64) bool {
	if _, ok := m[key]; ok {
		return false
	}
	if len(m) < maxState {
		m[key] = struct{}{}
	}
	return true
}

// text returns printable ASCII from untrusted bytes, bounded in length and
// cut at the first NUL.
func text(b []byte, max int) string {
	if len(b) > max {
		b = b[:max]
	}
	var s strings.Builder
	for _, c := range b {
		switch {
		case c == 0:
			return strings.TrimSpace(s.String())
		case c >= 0x20 && c < 0x7f:
			s.WriteByte(c)
		case c == '\t' || c == '\n' || c == '\r':
			s.WriteByte(' ')
		}
	}
	return strings.TrimSpace(s.String())
}

func join(values []string, max int) string {
	if len(values) > max {
		values = values[:max]
	}
	return strings.Join(values, ",")
}

func set(m map[string]string, key, value string) {
	if value != "" {
		m[key] = value
	}
}

func usable(a netip.Addr) bool {
	return a.IsValid() && !a.IsUnspecified() && !a.IsMulticast() && !a.IsLoopback() &&
		!(a.Is4() && a.As4() == [4]byte{255, 255, 255, 255})
}

func bits(mask uint32, names []string) string {
	var out []string
	for i, name := range names {
		if mask&(1<<i) != 0 {
			out = append(out, name)
		}
	}
	return strings.Join(out, ",")
}
