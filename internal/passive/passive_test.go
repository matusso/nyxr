package passive

import (
	"crypto/tls"
	"encoding/binary"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

var t0 = time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
var srcMAC = []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}

func eth(kind uint16, payload []byte, tags ...uint16) []byte {
	f := append([]byte{0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcc}, srcMAC...)
	for i, tag := range tags {
		tpid := uint16(0x8100)
		if i == 0 && len(tags) == 2 {
			tpid = 0x88a8
		}
		f = binary.BigEndian.AppendUint16(f, tpid)
		f = binary.BigEndian.AppendUint16(f, 5<<13|tag)
	}
	f = binary.BigEndian.AppendUint16(f, kind)
	return append(f, payload...)
}

func llc(payload []byte, tags ...uint16) []byte { return eth(uint16(len(payload)), payload, tags...) }

func snapBody(oui uint32, pid uint16, body []byte) []byte {
	p := []byte{0xaa, 0xaa, 0x03, byte(oui >> 16), byte(oui >> 8), byte(oui)}
	p = binary.BigEndian.AppendUint16(p, pid)
	return append(p, body...)
}

func ipv4(src, dst string, proto byte, ttl byte, payload []byte) []byte {
	h := make([]byte, 20)
	h[0], h[6], h[8], h[9] = 0x45, 0x40, ttl, proto
	binary.BigEndian.PutUint16(h[2:], uint16(20+len(payload)))
	binary.BigEndian.PutUint16(h[4:], 0x1234)
	copy(h[12:], netip.MustParseAddr(src).AsSlice())
	copy(h[16:], netip.MustParseAddr(dst).AsSlice())
	return eth(0x0800, append(h, payload...))
}

func udp(src, dst string, sport, dport uint16, payload []byte) []byte {
	h := binary.BigEndian.AppendUint16(nil, sport)
	h = binary.BigEndian.AppendUint16(h, dport)
	h = binary.BigEndian.AppendUint16(h, uint16(8+len(payload)))
	h = append(h, 0, 0)
	return ipv4(src, dst, 17, 64, append(h, payload...))
}

func tcp(src, dst string, ttl byte, sport, dport uint16, flags byte, window uint16, opts, payload []byte) []byte {
	h := binary.BigEndian.AppendUint16(nil, sport)
	h = binary.BigEndian.AppendUint16(h, dport)
	h = append(h, 0, 0, 0, 1, 0, 0, 0, 0, byte((20+len(opts))/4)<<4, flags)
	h = binary.BigEndian.AppendUint16(h, window)
	h = append(h, 0, 0, 0, 0)
	h = append(h, opts...)
	return ipv4(src, dst, 6, ttl, append(h, payload...))
}

func tlv16(kind uint16, value []byte) []byte {
	b := binary.BigEndian.AppendUint16(nil, kind)
	b = binary.BigEndian.AppendUint16(b, uint16(4+len(value)))
	return append(b, value...)
}

func analyze(t *testing.T, frames ...[]byte) ([]Fact, []Neighbor, Frame) {
	t.Helper()
	a := NewAnalyzer()
	var facts []Fact
	var neighbors []Neighbor
	var last Frame
	for i, f := range frames {
		last = a.Analyze(f, t0.Add(time.Duration(i)*3*time.Second))
		facts = append(facts, last.Facts...)
		neighbors = append(neighbors, last.Neighbors...)
	}
	return facts, neighbors, last
}

func field(t *testing.T, facts []Fact, key string) string {
	t.Helper()
	for _, f := range facts {
		if v, ok := f.Fields[key]; ok {
			return v
		}
	}
	t.Fatalf("no fact field %q in %+v", key, facts)
	return ""
}

func TestCDPOverQinQ(t *testing.T) {
	addr := []byte{0, 0, 0, 1, 1, 1, 0xcc, 0, 4, 10, 0, 0, 1}
	body := append([]byte{2, 180, 0, 0}, tlv16(1, []byte("core-sw1.example"))...)
	body = append(body, tlv16(2, addr)...)
	body = append(body, tlv16(3, []byte("GigabitEthernet1/0/24"))...)
	body = append(body, tlv16(4, []byte{0, 0, 0, 0x29})...)
	body = append(body, tlv16(5, []byte("Cisco IOS Software, Version 15.2(4)E10"))...)
	body = append(body, tlv16(6, []byte("cisco WS-C3850-48P"))...)
	body = append(body, tlv16(9, []byte("CORP"))...)
	body = append(body, tlv16(10, []byte{0, 20})...)
	body = append(body, tlv16(0x0e, []byte{1, 0, 110})...)
	_, neighbors, f := analyze(t, llc(snapBody(0x00000c, 0x2000, body), 300, 20))
	if f.VLAN != 20 || f.OuterVLAN != 300 || f.Priority != 5 {
		t.Fatalf("vlan: %+v", f)
	}
	if len(neighbors) != 1 {
		t.Fatalf("neighbors: %+v", neighbors)
	}
	n := neighbors[0]
	if n.Protocol != "cdp" || n.ChassisID != "core-sw1.example" || n.PortID != "GigabitEthernet1/0/24" || n.TTL != 180 ||
		n.Management != netip.MustParseAddr("10.0.0.1") || n.Attributes["native_vlan"] != "20" ||
		n.Attributes["voice_vlan"] != "110" || n.Attributes["capabilities"] != "router,switch,igmp" ||
		n.Attributes["vtp_domain"] != "CORP" || !strings.HasPrefix(n.Attributes["platform"], "cisco WS-C3850") {
		t.Fatalf("cdp: %+v", n)
	}
}

func TestLLDPMedAndDot1(t *testing.T) {
	var p []byte
	add := func(kind uint16, v []byte) {
		p = binary.BigEndian.AppendUint16(p, kind<<9|uint16(len(v)))
		p = append(p, v...)
	}
	add(1, append([]byte{4}, srcMAC...))
	add(2, append([]byte{5}, "ge-0/0/1"...))
	add(3, []byte{0, 120})
	add(5, []byte("access-ex4300"))
	add(7, []byte{0, 0x14, 0, 0x04})
	add(127, []byte{0x00, 0x80, 0xc2, 1, 0, 100})
	add(127, append([]byte{0x00, 0x80, 0xc2, 3, 0, 100, 5}, "users"...))
	add(127, []byte{0x00, 0x12, 0xbb, 2, 1, 0x40 | byte(110>>7), byte(110<<1) | 1, 0x40 | 46})
	add(127, append([]byte{0x00, 0x12, 0xbb, 10}, "IP Phone 8841"...))
	add(0, nil)
	_, neighbors, _ := analyze(t, eth(0x88cc, p))
	n := neighbors[0]
	if n.ChassisID != "4:001122334455" || n.Attributes["chassis"] != "00:11:22:33:44:55" || n.Attributes["port"] != "ge-0/0/1" ||
		n.Attributes["system_name"] != "access-ex4300" || n.Attributes["capabilities"] != "bridge,router" ||
		n.Attributes["capabilities_enabled"] != "bridge" || n.Attributes["port_vlan"] != "100" || n.Attributes["vlans"] != "100=users" ||
		n.Attributes["med.policy.voice"] != "vlan=110,priority=5,dscp=46,tagged" || n.Attributes["med.model"] != "IP Phone 8841" {
		t.Fatalf("lldp: %+v", n.Attributes)
	}
}

func TestSpanningTreeLACPAndDTP(t *testing.T) {
	bpdu := make([]byte, 36)
	bpdu[2], bpdu[3], bpdu[4] = 2, 2, 0x3c // RSTP, designated, forwarding
	binary.BigEndian.PutUint16(bpdu[5:], 4096)
	copy(bpdu[7:], srcMAC)
	binary.BigEndian.PutUint16(bpdu[17:], 32768+20)
	copy(bpdu[19:], srcMAC)
	binary.BigEndian.PutUint16(bpdu[25:], 0x8018)
	pvst := append(append([]byte{}, bpdu...), 0, 0, 0, 2, 0, 20)
	lacp := make([]byte, 42)
	lacp[0], lacp[1], lacp[2], lacp[3] = 1, 1, 1, 20
	binary.BigEndian.PutUint16(lacp[4:], 32768)
	copy(lacp[6:], srcMAC)
	binary.BigEndian.PutUint16(lacp[12:], 13)
	binary.BigEndian.PutUint16(lacp[16:], 7)
	lacp[18] = 0x3d
	dtp := append([]byte{1}, tlv16(1, []byte("CORP"))...)
	dtp = append(dtp, tlv16(2, []byte{0x03})...)
	_, neighbors, _ := analyze(t, llc(append([]byte{0x42, 0x42, 0x03}, bpdu...)), llc(snapBody(0x00000c, 0x010b, pvst)),
		eth(0x8809, lacp), llc(snapBody(0x00000c, 0x2004, dtp)))
	if len(neighbors) != 4 {
		t.Fatalf("neighbors: %+v", neighbors)
	}
	stp, pv, lag, trunk := neighbors[0], neighbors[1], neighbors[2], neighbors[3]
	if stp.ChassisID != "32788.00:11:22:33:44:55" || stp.PortID != "128.24" || stp.Attributes["root_bridge"] != "4096.00:11:22:33:44:55" ||
		stp.Attributes["port_role"] != "designated" || stp.Attributes["port_state"] != "forwarding" {
		t.Fatalf("stp: %+v", stp)
	}
	if pv.Attributes["pvst_vlan"] != "20" {
		t.Fatalf("pvst: %+v", pv)
	}
	if lag.Protocol != "lacp" || lag.PortID != "13/7" || lag.Attributes["actor_state"] != "active,aggregatable,in-sync,collecting,distributing" {
		t.Fatalf("lacp: %+v", lag)
	}
	if trunk.Protocol != "dtp" || trunk.Attributes["domain"] != "CORP" || trunk.Attributes["status"] != "0x03" {
		t.Fatalf("dtp: %+v", trunk)
	}
}

func TestNeighborHellosAreRateLimited(t *testing.T) {
	dtp := llc(snapBody(0x00000c, 0x2004, append([]byte{1}, tlv16(2, []byte{0x03})...)))
	a := NewAnalyzer()
	got := len(a.Analyze(dtp, t0).Neighbors) + len(a.Analyze(dtp, t0.Add(10*time.Second)).Neighbors) +
		len(a.Analyze(dtp, t0.Add(40*time.Second)).Neighbors)
	if got != 2 {
		t.Fatalf("hellos reported %d times, want 2", got)
	}
}

func TestARPConflictAndDedupe(t *testing.T) {
	arp := func(mac []byte) []byte {
		p := []byte{0, 1, 8, 0, 6, 4, 0, 2}
		p = append(p, mac...)
		p = append(p, 192, 168, 1, 10)
		p = append(p, make([]byte, 6)...)
		return eth(0x0806, append(p, 192, 168, 1, 1))
	}
	facts, _, _ := analyze(t, arp(srcMAC), arp(srcMAC), arp([]byte{0x02, 0, 0, 0, 0, 9}))
	if len(facts) != 2 || facts[1].Fields["arp.conflict"] != "true" || facts[1].Fields["arp.previous_mac"] != "00:11:22:33:44:55" {
		t.Fatalf("arp: %+v", facts)
	}
}

func TestDHCPClientFingerprintAndRelay(t *testing.T) {
	p := make([]byte, 240)
	p[0], p[1], p[2] = 1, 1, 6
	copy(p[28:], srcMAC)
	binary.BigEndian.PutUint32(p[236:], 0x63825363)
	p = append(p, 53, 1, 3, 50, 4, 10, 1, 2, 3, 12, 6, 'l', 'a', 'p', 't', 'o', 'p')
	p = append(p, 55, 4, 1, 3, 6, 15, 60, 8, 'M', 'S', 'F', 'T', ' ', '5', '.', '0')
	p = append(p, 82, 9, 1, 7, 'G', 'i', '1', '/', '0', '/', '7', 255)
	facts, _, _ := analyze(t, udp("0.0.0.0", "255.255.255.255", 68, 67, p))
	if len(facts) != 1 || facts[0].Addr != netip.MustParseAddr("10.1.2.3") || !facts[0].FromSource ||
		facts[0].Fields["host.name"] != "laptop" || facts[0].Fields["dhcp.fingerprint"] != "1,3,6,15" ||
		facts[0].Fields["dhcp.vendor_class"] != "MSFT 5.0" || facts[0].Fields["dhcp.relay_circuit_id"] != "Gi1/0/7" {
		t.Fatalf("dhcp: %+v", facts)
	}
}

func TestMDNSResponderNamesItself(t *testing.T) {
	d := &layers.DNS{QR: true, AA: true, Answers: []layers.DNSResourceRecord{
		{Name: []byte("printer.local"), Type: layers.DNSTypeA, Class: layers.DNSClassIN, IP: net.ParseIP("192.168.1.50").To4()},
		{Name: []byte("_ipp._tcp.local"), Type: layers.DNSTypePTR, Class: layers.DNSClassIN, PTR: []byte("Office._ipp._tcp.local")},
		{Name: []byte("Office._ipp._tcp.local"), Type: layers.DNSTypeTXT, Class: layers.DNSClassIN, TXTs: [][]byte{[]byte("ty=HP LaserJet M404")}},
	}}
	buf := gopacket.NewSerializeBuffer()
	if err := d.SerializeTo(buf, gopacket.SerializeOptions{FixLengths: true}); err != nil {
		t.Fatal(err)
	}
	facts, _, _ := analyze(t, udp("192.168.1.50", "224.0.0.251", 5353, 5353, buf.Bytes()))
	if field(t, facts, "host.name") != "printer" || field(t, facts, "mdns.model") != "HP LaserJet M404" ||
		field(t, facts, "mdns.services") != "_ipp._tcp" {
		t.Fatalf("mdns: %+v", facts)
	}
}

func TestNBNSRegistrationAndSSDP(t *testing.T) {
	enc := func(name string, suffix byte) []byte {
		raw := []byte(name + strings.Repeat(" ", 15-len(name)) + string(rune(suffix)))
		out := []byte{0x20}
		for _, b := range raw {
			out = append(out, 'A'+b>>4, 'A'+b&0x0f)
		}
		return append(out, 0)
	}
	p := []byte{0, 1, 0x28, 0x10, 0, 1, 0, 0, 0, 0, 0, 1}
	p = append(p, enc("WS042", 0)...)
	p = append(p, 0, 0x20, 0, 1, 0xc0, 0x0c, 0, 0x20, 0, 1, 0, 0, 0, 0, 0, 6, 0, 0, 10, 0, 0, 42)
	ssdp := "NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nSERVER: Linux/4.9 UPnP/1.0 Sonos/70.3\r\n" +
		"USN: uuid:RINCON-0000-1111-2222-333344445555::urn:schemas-upnp-org:device:ZonePlayer:1\r\n\r\n"
	facts, _, _ := analyze(t, udp("10.0.0.42", "10.0.0.255", 137, 137, p), udp("10.0.0.43", "239.255.255.250", 1900, 1900, []byte(ssdp)))
	if field(t, facts, "netbios.name") != "WS042" || facts[0].Addr != netip.MustParseAddr("10.0.0.42") ||
		field(t, facts, "ssdp.uuid") != "rincon-0000-1111-2222-333344445555" || field(t, facts, "ssdp.server") != "Linux/4.9 UPnP/1.0 Sonos/70.3" {
		t.Fatalf("names: %+v", facts)
	}
}

func TestTCPSignaturesAndPassivePort(t *testing.T) {
	winOpts := []byte{2, 4, 0x05, 0xb4, 1, 3, 3, 8, 1, 1, 4, 2}
	facts, _, _ := analyze(t,
		tcp("10.0.0.5", "10.0.0.9", 126, 50000, 445, 0x02, 64240, winOpts, nil),
		tcp("10.0.0.9", "10.0.0.5", 64, 445, 50000, 0x12, 65160, []byte{2, 4, 0x05, 0xb4, 4, 2, 1, 1}, nil))
	if facts[0].Fields["os.hint"] != "windows" || facts[0].Fields["ip.hops"] != "2" ||
		facts[0].Fields["tcp.syn_signature"] != "4:128:0:1460:mss*44,8:mss,nop,ws,nop,nop,sok:df,id+" {
		t.Fatalf("syn: %+v", facts[0])
	}
	if facts[1].Port != 445 || facts[1].Transport != "tcp" || facts[1].Confidence != 85 || facts[1].Addr != netip.MustParseAddr("10.0.0.9") {
		t.Fatalf("syn-ack: %+v", facts[1])
	}
}

func TestNATSuspectedFromTwoStacks(t *testing.T) {
	facts, _, _ := analyze(t,
		tcp("10.0.0.5", "10.0.0.9", 128, 50000, 80, 0x02, 64240, []byte{2, 4, 5, 0xb4, 1, 3, 3, 8, 1, 1, 4, 2}, nil),
		tcp("10.0.0.5", "10.0.0.9", 64, 50001, 80, 0x02, 64240, []byte{2, 4, 5, 0xb4, 4, 2, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0, 1, 3, 3, 7}, nil))
	if facts[1].Fields["nat.suspected"] != "true" || facts[1].Fields["os.hint"] != "linux" {
		t.Fatalf("nat: %+v", facts)
	}
}

func TestApplicationBannersWithoutSecrets(t *testing.T) {
	ntlm := make([]byte, 56)
	copy(ntlm, "NTLMSSP\x00")
	ntlm[8] = 2
	binary.LittleEndian.PutUint32(ntlm[20:], 0x02000000)
	ntlm[48], ntlm[49] = 10, 0
	binary.LittleEndian.PutUint16(ntlm[50:], 20348)
	info := func(id uint16, s string) []byte {
		b := binary.LittleEndian.AppendUint16(nil, id)
		b = binary.LittleEndian.AppendUint16(b, uint16(2*len(s)))
		for _, r := range s {
			b = binary.LittleEndian.AppendUint16(b, uint16(r))
		}
		return b
	}
	ti := append(append(info(2, "CORP"), info(3, "dc01.corp.example")...), 0, 0, 0, 0)
	binary.LittleEndian.PutUint16(ntlm[40:], uint16(len(ti)))
	binary.LittleEndian.PutUint32(ntlm[44:], 56)
	ntlm = append(ntlm, ti...)
	facts, _, _ := analyze(t,
		tcp("10.0.0.9", "10.0.0.5", 64, 22, 50000, 0x18, 500, nil, []byte("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n")),
		tcp("10.0.0.5", "10.0.0.9", 128, 50001, 80, 0x18, 500, nil, []byte("GET / HTTP/1.1\r\nHost: intranet.corp\r\nUser-Agent: curl/8.5\r\nCookie: secret\r\nAuthorization: Basic c2VjcmV0\r\n\r\n")),
		tcp("10.0.0.10", "10.0.0.5", 128, 445, 50002, 0x18, 500, nil, ntlm))
	if facts[0].Product != "OpenSSH" || facts[0].Version != "9.6p1" || facts[0].Port != 22 {
		t.Fatalf("ssh: %+v", facts[0])
	}
	if field(t, facts, "http.user_agent") != "curl/8.5" || field(t, facts, "http.host") != "intranet.corp" {
		t.Fatalf("http: %+v", facts)
	}
	for _, f := range facts {
		for k, v := range f.Fields {
			if strings.Contains(v, "secret") || strings.Contains(v, "c2VjcmV0") {
				t.Fatalf("credential leaked into %s", k)
			}
		}
	}
	if field(t, facts, "ntlm.dns_computer") != "dc01.corp.example" || field(t, facts, "ntlm.netbios_domain") != "CORP" ||
		field(t, facts, "ntlm.os_build") != "10.0.20348" || field(t, facts, "host.name") != "dc01.corp.example" {
		t.Fatalf("ntlm: %+v", facts)
	}
}

// clientHelloBytes captures a real Go crypto/tls ClientHello record.
func clientHelloBytes(t *testing.T) []byte {
	t.Helper()
	client, server := net.Pipe()
	go func() {
		_ = tls.Client(client, &tls.Config{ServerName: "intranet.corp", NextProtos: []string{"h2", "http/1.1"}}).Handshake()
	}()
	buf := make([]byte, 4096)
	n, err := server.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	client.Close()
	server.Close()
	return buf[:n]
}

func TestTLSClientHelloJA3JA4(t *testing.T) {
	facts, _, _ := analyze(t, tcp("10.0.0.5", "10.0.0.20", 64, 50000, 443, 0x18, 500, nil, clientHelloBytes(t)))
	ja4 := field(t, facts, "tls.ja4")
	parts := strings.Split(ja4, "_")
	if len(parts) != 3 || !strings.HasPrefix(parts[0], "t13d") || !strings.HasSuffix(parts[0], "h2") || len(parts[1]) != 12 || len(parts[2]) != 12 {
		t.Fatalf("ja4 %q", ja4)
	}
	if len(field(t, facts, "tls.ja3")) != 32 {
		t.Fatal("ja3")
	}
	for _, f := range facts {
		if f.Addr == netip.MustParseAddr("10.0.0.5") && f.Fields["tls.sni"] != "" {
			t.Fatal("a client fact must not pair the client with the server it visits")
		}
	}
	if facts[1].Addr != netip.MustParseAddr("10.0.0.20") || facts[1].Fields["tls.sni"] != "intranet.corp" {
		t.Fatalf("server: %+v", facts)
	}
}

// TestJA4Reference checks the JA4 algorithm against the worked example in
// the FoxIO specification (Chrome-like hello, ciphers/extensions as listed).
func TestJA4Reference(t *testing.T) {
	h := clientHello{version: 0x0303, versions: []uint16{0x0304, 0x0303}, sni: "x", alpn: []string{"h2"},
		ciphers:    []uint16{0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035},
		extensions: []uint16{0x001b, 0x0000, 0x0033, 0x0010, 0x4469, 0x0017, 0x002d, 0x000d, 0x0005, 0x0023, 0x0012, 0x002b, 0xff01, 0x000b, 0x000a, 0x0015},
		sigAlgs:    []uint16{0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601}}
	if got := h.ja4(); got != "t13d1516h2_8daaf6152771_e5627efa2ab1" {
		t.Fatalf("ja4 = %s", got)
	}
}

func TestControlPlaneAndVXLAN(t *testing.T) {
	hsrp := make([]byte, 20)
	hsrp[2], hsrp[5], hsrp[6] = 16, 110, 1
	copy(hsrp[8:], "cisco")
	copy(hsrp[16:], []byte{10, 0, 0, 254})
	ospf := make([]byte, 44)
	ospf[0], ospf[1] = 2, 1
	copy(ospf[4:], []byte{1, 1, 1, 1})
	inner := udp("172.16.0.5", "172.16.0.9", 1900, 1900, []byte("NOTIFY * HTTP/1.1\r\nSERVER: vx\r\n\r\n"))
	vx := append([]byte{0x08, 0, 0, 0, 0, 0x13, 0x88, 0}, inner...)
	snmp := []byte{0x30, 0x1c, 0x02, 0x01, 0x03, 0x30, 0x00, 0x04, 0x15, 0x30, 0x13,
		0x04, 0x05, 0x80, 0x00, 0x00, 0x09, 0x03, 0x02, 0x01, 0x07, 0x02, 0x03, 0x01, 0x51, 0x80, 0x04, 0x00, 0x04, 0x00}
	facts, _, _ := analyze(t,
		udp("10.0.0.2", "224.0.0.2", 1985, 1985, hsrp),
		ipv4("10.0.0.2", "224.0.0.5", 89, 1, ospf),
		udp("10.9.0.1", "10.9.0.2", 40000, 4789, vx),
		udp("10.0.0.3", "10.0.0.5", 161, 40000, snmp))
	if field(t, facts, "hsrp.virtual") != "10.0.0.254" || field(t, facts, "hsrp.auth") != "default" ||
		field(t, facts, "ospf.router_id") != "1.1.1.1" || field(t, facts, "ssdp.server") != "vx" ||
		field(t, facts, "snmp.engine_boots") != "7" || field(t, facts, "snmp.engine_time_seconds") != "86400" {
		t.Fatalf("control plane: %+v", facts)
	}
	for _, f := range facts {
		if f.Fields["ssdp.server"] == "vx" && (f.Fields["vxlan.vni"] != "5000" || f.FromSource) {
			t.Fatalf("inner VXLAN fact must carry its VNI and not the outer MAC: %+v", f)
		}
	}
}

func FuzzAnalyze(f *testing.F) {
	f.Add(llc(snapBody(0x00000c, 0x2000, []byte{2, 180, 0, 0, 0, 1, 0, 5, 'x'})))
	f.Add(udp("10.0.0.1", "10.0.0.2", 68, 67, make([]byte, 300)))
	f.Add(udp("10.0.0.1", "10.0.0.2", 5353, 5353, []byte{0, 0, 0x84, 0, 0, 0, 0, 1}))
	f.Add(udp("10.0.0.1", "10.0.0.2", 40000, 4789, []byte{0x08, 0, 0, 0, 0, 0, 1, 0}))
	f.Add(udp("10.0.0.1", "10.0.0.2", 161, 40000, []byte{0x30, 0x84, 0xff, 0xff, 0xff, 0xff}))
	f.Add(tcp("10.0.0.1", "10.0.0.2", 64, 443, 5000, 0x18, 1, nil, []byte{0x16, 3, 1, 0, 4, 1, 0, 0, 0}))
	f.Add(eth(0x88cc, []byte{2, 7, 4}))
	f.Fuzz(func(t *testing.T, data []byte) {
		a := NewAnalyzer()
		a.Analyze(data, t0)
		a.Analyze(data, t0.Add(3*time.Second))
	})
}
