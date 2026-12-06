package passive

import (
	"bytes"
	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math"
	"net/netip"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/matusso/nyxr/internal/dissect"
)

type flowKey struct {
	src, dst         netip.Addr
	srcPort, dstPort uint16
}

type clockSample struct {
	value uint32
	at    time.Time
}

func initialTTL(ttl uint8) uint8 {
	for _, v := range []uint8{32, 64, 128} {
		if ttl <= v {
			return v
		}
	}
	return 255
}

var tcpOptionNames = map[byte]string{0: "eol", 1: "nop", 2: "mss", 3: "ws", 4: "sok", 5: "sack", 8: "ts", 30: "mptcp", 34: "tfo"}

// tcpSignature renders an RFC 9293/7323 SYN or SYN-ACK in a p0f-like form:
// version:initial-ttl:ip-options:mss:window,scale:option-layout:quirks.
// It also returns the option layout and the timestamp value when present.
func tcpSignature(ip ipInfo, flags uint8, window uint16, options []byte, urgent uint16) (sig, layout string, mss uint16, ts *uint32) {
	var names []string
	scale := "*"
	quirks := []string{}
	for at := 0; at < len(options); {
		kind := options[at]
		name := tcpOptionNames[kind]
		if name == "" {
			name = fmt.Sprintf("?%d", kind)
		}
		names = append(names, name)
		if kind == 0 {
			break
		}
		if kind == 1 {
			at++
			continue
		}
		if at+2 > len(options) || options[at+1] < 2 || at+int(options[at+1]) > len(options) {
			quirks = append(quirks, "bad")
			break
		}
		v := options[at+2 : at+int(options[at+1])]
		switch {
		case kind == 2 && len(v) == 2:
			mss = binary.BigEndian.Uint16(v)
		case kind == 3 && len(v) == 1:
			scale = fmt.Sprint(v[0])
			if v[0] > 14 {
				quirks = append(quirks, "exws")
			}
		case kind == 8 && len(v) == 8:
			value := binary.BigEndian.Uint32(v[:4])
			ts = &value
			if value == 0 {
				quirks = append(quirks, "ts1-")
			}
			if flags&0x10 == 0 && binary.BigEndian.Uint32(v[4:]) != 0 {
				quirks = append(quirks, "ts2+")
			}
		}
		at += int(options[at+1])
	}
	if ip.Version == 4 {
		if ip.DF {
			quirks = append(quirks, "df")
			if ip.ID != 0 {
				quirks = append(quirks, "id+")
			}
		} else if ip.ID == 0 {
			quirks = append(quirks, "id-")
		}
	}
	if flags&0xc0 != 0 || ip.TOS&3 != 0 {
		quirks = append(quirks, "ecn")
	}
	if flags&0x20 == 0 && urgent != 0 {
		quirks = append(quirks, "uptr")
	}
	win := fmt.Sprint(window)
	if mss > 0 && window%mss == 0 && window/mss > 0 {
		win = fmt.Sprintf("mss*%d", window/mss)
	}
	ipOpts := 0
	if ip.Options {
		ipOpts = 1
	}
	layout = strings.Join(names, ",")
	sig = fmt.Sprintf("%d:%d:%d:%d:%s,%s:%s:%s", ip.Version, initialTTL(ip.TTL), ipOpts, mss, win, scale, layout, strings.Join(quirks, ","))
	return sig, layout, mss, ts
}

// osGuess is a deliberately small set of widely documented SYN layouts. It
// is a hint (confidence 40), not a classification.
func osGuess(ittl uint8, layout string) string {
	switch {
	case ittl == 128 && strings.HasPrefix(layout, "mss,nop,ws,nop,nop,sok"):
		return "windows"
	case ittl == 64 && strings.HasPrefix(layout, "mss,sok,ts,nop,ws"):
		return "linux"
	case ittl == 64 && strings.HasPrefix(layout, "mss,nop,ws,nop,nop,ts,sok,eol"):
		return "apple"
	case ittl == 64 && strings.HasPrefix(layout, "mss,nop,ws,sok,ts"):
		return "freebsd"
	case ittl == 255:
		return "network-device"
	}
	return ""
}

func (c *ctx) tcp(ip ipInfo, p []byte) {
	if len(p) < 20 {
		return
	}
	off := int(p[12]>>4) * 4
	if off < 20 || off > len(p) {
		return
	}
	sport, dport := binary.BigEndian.Uint16(p[0:2]), binary.BigEndian.Uint16(p[2:4])
	flags, window := p[13], binary.BigEndian.Uint16(p[14:16])
	options, payload := p[20:off], p[off:]
	if !usable(ip.Src) {
		return
	}
	sig, layout, mss, ts := tcpSignature(ip, flags, window, options, binary.BigEndian.Uint16(p[18:20]))
	ittl := initialTTL(ip.TTL)
	hops := fmt.Sprint(int(ittl) - int(ip.TTL))
	switch flags & 0x17 {
	case 0x02:
		fields := map[string]string{"tcp.syn_signature": sig, "ip.initial_ttl": fmt.Sprint(ittl), "ip.hops": hops}
		if mss > 0 {
			fields["tcp.mss"] = fmt.Sprint(mss)
		}
		guess := osGuess(ittl, layout)
		set(fields, "os.hint", guess)
		stacks := c.a.synSigs[ip.Src]
		if stacks == nil && len(c.a.synSigs) < maxState {
			stacks = map[string]struct{}{}
			c.a.synSigs[ip.Src] = stacks
		}
		if stacks != nil && len(stacks) < 16 {
			stacks[fmt.Sprintf("%d/%s", ittl, layout)] = struct{}{}
		}
		if len(stacks) > 1 {
			fields["nat.suspected"] = "true"
			fields["nat.stacks"] = fmt.Sprint(len(stacks))
		}
		c.fact(Fact{Protocol: "tcp", Addr: ip.Src, FromSource: true, Confidence: 40,
			Reason: "client SYN stack signature", Fields: fields})
	case 0x12:
		c.fact(Fact{Protocol: "tcp", Addr: ip.Src, FromSource: true, Transport: "tcp", Port: sport,
			Service: dissect.ServiceName("tcp", sport), Confidence: 85, Reason: "SYN-ACK: port accepts connections",
			Fields: map[string]string{"tcp.synack_signature": sig, "ip.initial_ttl": fmt.Sprint(ittl), "ip.hops": hops}})
	}
	if ts != nil {
		c.clock(ip, sport, dport, *ts)
	}
	if len(payload) > 0 {
		c.stream(ip, sport, dport, payload)
	}
}

// clock estimates the TCP timestamp clock rate (RFC 7323) from two samples
// of one connection at least two seconds apart; rates differ by stack.
func (c *ctx) clock(ip ipInfo, sport, dport uint16, value uint32) {
	key := flowKey{ip.Src, ip.Dst, sport, dport}
	first, ok := c.a.clocks[key]
	if !ok {
		if len(c.a.clocks) < maxState && !c.at.IsZero() {
			c.a.clocks[key] = clockSample{value, c.at}
		}
		return
	}
	elapsed := c.at.Sub(first.at).Seconds()
	if elapsed < 2 || value <= first.value {
		return
	}
	delete(c.a.clocks, key)
	hz := float64(value-first.value) / elapsed
	for _, known := range []float64{2, 10, 100, 128, 250, 1000} {
		if math.Abs(hz-known) <= known*0.1 {
			hz = known
		}
	}
	c.fact(Fact{Protocol: "tcp", Addr: ip.Src, FromSource: true, Confidence: 50, Reason: "TCP timestamp clock rate",
		Fields: map[string]string{"tcp.timestamp_hz": fmt.Sprint(math.Round(hz))}})
}

var httpMethods = []string{"GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT "}

// stream inspects the first bytes of one TCP segment. There is no
// reassembly: shortcut: a message split across segments is missed; add
// bounded per-flow reassembly when missed TLS/HTTP heads matter.
func (c *ctx) stream(ip ipInfo, sport, dport uint16, p []byte) {
	server := sport < dport // shortcut: well-known ports are lower; ephemeral-to-ephemeral flows guess
	switch {
	case bytes.HasPrefix(p, []byte("SSH-")):
		line, rest := firstLine(p, 255)
		if server {
			product, version := sshSoftware(line)
			c.fact(Fact{Protocol: "ssh", Addr: ip.Src, FromSource: true, Transport: "tcp", Port: sport, Service: "ssh",
				Product: product, Version: version, Confidence: 90, Reason: "SSH server banner",
				Fields: map[string]string{"ssh.banner": line}})
		} else {
			c.fact(Fact{Protocol: "ssh", Addr: ip.Src, FromSource: true, Confidence: 80, Reason: "SSH client banner",
				Fields: map[string]string{"ssh.client_banner": line}})
		}
		c.sshKexinit(ip, sport, server, rest)
	case (sport == 22 || dport == 22) && len(p) > 6 && p[5] == 20 && binary.BigEndian.Uint32(p[0:4]) < 35000:
		c.sshKexinit(ip, sport, server, p)
	case hasAnyPrefix(p, httpMethods):
		head := httpHead(p)
		if ua := head["user-agent"]; ua != "" {
			c.fact(Fact{Protocol: "http", Addr: ip.Src, FromSource: true, Confidence: 70, Reason: "HTTP client User-Agent",
				Fields: map[string]string{"http.user_agent": ua}})
		}
		if host := head["host"]; host != "" && usable(ip.Dst) {
			c.fact(Fact{Protocol: "http", Addr: ip.Dst, Transport: "tcp", Port: dport, Service: "http", Confidence: 70,
				Reason: "HTTP request Host", Fields: map[string]string{"http.host": host}})
		}
	case bytes.HasPrefix(p, []byte("HTTP/1.")):
		head := httpHead(p)
		fields := map[string]string{}
		set(fields, "http.server", head["server"])
		set(fields, "http.powered_by", head["x-powered-by"])
		if len(fields) > 0 {
			c.fact(Fact{Protocol: "http", Addr: ip.Src, FromSource: true, Transport: "tcp", Port: sport, Service: "http",
				Product: head["server"], Confidence: 80, Reason: "HTTP response headers", Fields: fields})
		}
	case len(p) > 5 && p[0] == 0x16 && p[1] == 3:
		c.tls(ip, sport, dport, p)
	case (sport == 179 || dport == 179) && len(p) >= 29 && p[18] == 1 && bytes.Equal(p[:16], bytes.Repeat([]byte{0xff}, 16)):
		c.role(ip, "bgp", "BGP OPEN", map[string]string{"bgp.version": fmt.Sprint(p[19]),
			"bgp.asn": fmt.Sprint(binary.BigEndian.Uint16(p[20:22])), "bgp.router_id": netip.AddrFrom4([4]byte(p[24:28])).String()})
	case len(p) > 10 && p[3] == 0 && p[4] == 10 && int(p[0])|int(p[1])<<8|int(p[2])<<16 == len(p)-4:
		if v := text(p[5:], 64); v != "" {
			c.fact(Fact{Protocol: "mysql", Addr: ip.Src, FromSource: true, Transport: "tcp", Port: sport, Service: "mysql",
				Product: "MySQL", Version: v, Confidence: 85, Reason: "MySQL server greeting"})
		}
	case server && sport < 1024 && hasAnyPrefix(p, []string{"220 ", "220-", "+OK", "* OK"}):
		line, _ := firstLine(p, 160)
		c.fact(Fact{Protocol: "banner", Addr: ip.Src, FromSource: true, Transport: "tcp", Port: sport,
			Service: dissect.ServiceName("tcp", sport), Confidence: 80, Reason: "server greeting",
			Fields: map[string]string{"banner": line}})
	}
	if i := bytes.Index(p, []byte("NTLMSSP\x00")); i >= 0 {
		c.ntlm(ip, sport, p[i:])
	}
}

func hasAnyPrefix(p []byte, prefixes []string) bool {
	for _, prefix := range prefixes {
		if bytes.HasPrefix(p, []byte(prefix)) {
			return true
		}
	}
	return false
}

func firstLine(p []byte, max int) (string, []byte) {
	end := bytes.IndexByte(p, '\n')
	if end < 0 {
		return text(p, max), nil
	}
	return text(p[:end], max), p[end+1:]
}

// httpHead returns lower-cased header names from an HTTP/1 head, bounded.
func httpHead(p []byte) map[string]string {
	if len(p) > 8192 {
		p = p[:8192]
	}
	out := map[string]string{}
	lines := strings.Split(string(p), "\n")
	for _, line := range lines[1:] {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			break
		}
		name, value, ok := strings.Cut(line, ":")
		if ok && len(out) < 64 {
			out[strings.ToLower(strings.TrimSpace(name))] = text([]byte(strings.TrimSpace(value)), 255)
		}
	}
	return out
}

func sshSoftware(banner string) (string, string) {
	parts := strings.SplitN(banner, "-", 3)
	if len(parts) < 3 {
		return "", ""
	}
	software, _, _ := strings.Cut(parts[2], " ")
	product, version, _ := strings.Cut(software, "_")
	return product, version
}

// sshKexinit computes HASSH / HASSHServer (Salesforce, BSD-3) from an
// RFC 4253 SSH_MSG_KEXINIT.
func (c *ctx) sshKexinit(ip ipInfo, sport uint16, server bool, p []byte) {
	if len(p) < 22 || p[5] != 20 {
		return
	}
	p = p[22:]
	var lists []string
	for i := 0; i < 10 && len(p) >= 4; i++ {
		n := int(binary.BigEndian.Uint32(p[:4]))
		if n > len(p)-4 || n > 4096 {
			return
		}
		lists = append(lists, string(p[4:4+n]))
		p = p[4+n:]
	}
	if len(lists) < 8 {
		return
	}
	if server {
		sum := md5.Sum([]byte(strings.Join([]string{lists[0], lists[3], lists[5], lists[7]}, ";")))
		c.fact(Fact{Protocol: "ssh", Addr: ip.Src, FromSource: true, Transport: "tcp", Port: sport, Service: "ssh",
			Confidence: 80, Reason: "SSH server KEXINIT", Fields: map[string]string{"ssh.hassh_server": hex.EncodeToString(sum[:])}})
		return
	}
	sum := md5.Sum([]byte(strings.Join([]string{lists[0], lists[2], lists[4], lists[6]}, ";")))
	c.fact(Fact{Protocol: "ssh", Addr: ip.Src, FromSource: true, Confidence: 80, Reason: "SSH client KEXINIT",
		Fields: map[string]string{"ssh.hassh": hex.EncodeToString(sum[:])}})
}

// ntlm reads an NTLM CHALLENGE (MS-NLMP 2.2.1.2): the server names itself
// and its domain and reports its OS build. AUTHENTICATE messages, which
// carry user names, are ignored.
func (c *ctx) ntlm(ip ipInfo, sport uint16, p []byte) {
	if len(p) < 48 || binary.LittleEndian.Uint32(p[8:12]) != 2 {
		return
	}
	fields := map[string]string{}
	size, at := int(binary.LittleEndian.Uint16(p[40:42])), int(binary.LittleEndian.Uint32(p[44:48]))
	if at >= 48 && at+size <= len(p) {
		info := p[at : at+size]
		names := map[uint16]string{1: "ntlm.netbios_computer", 2: "ntlm.netbios_domain", 3: "ntlm.dns_computer",
			4: "ntlm.dns_domain", 5: "ntlm.dns_tree"}
		for len(info) >= 4 {
			id, n := binary.LittleEndian.Uint16(info[:2]), int(binary.LittleEndian.Uint16(info[2:4]))
			if id == 0 || 4+n > len(info) {
				break
			}
			if key := names[id]; key != "" {
				set(fields, key, utf16Text(info[4:4+n]))
			}
			info = info[4+n:]
		}
	}
	if binary.LittleEndian.Uint32(p[20:24])&0x02000000 != 0 && len(p) >= 56 {
		fields["ntlm.os_build"] = fmt.Sprintf("%d.%d.%d", p[48], p[49], binary.LittleEndian.Uint16(p[50:52]))
	}
	set(fields, "host.name", fields["ntlm.dns_computer"])
	if len(fields) > 0 {
		c.fact(Fact{Protocol: "ntlm", Addr: ip.Src, FromSource: true, Transport: "tcp", Port: sport,
			Service: dissect.ServiceName("tcp", sport), Confidence: 85, Reason: "NTLM challenge", Fields: fields})
	}
}

func utf16Text(b []byte) string {
	units := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b) && len(units) < 255; i += 2 {
		units = append(units, binary.LittleEndian.Uint16(b[i:]))
	}
	return text([]byte(string(utf16.Decode(units))), 255)
}
