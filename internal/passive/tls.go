package passive

import (
	"crypto/md5"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/matusso/nyxr/internal/tlsrecord"
)

type clientHello struct {
	version    uint16
	ciphers    []uint16
	extensions []uint16
	groups     []uint16
	points     []uint16
	sigAlgs    []uint16
	versions   []uint16
	sni        string
	alpn       []string
}

func grease(v uint16) bool { return v&0x0f0f == 0x0a0a && v>>8 == v&0xff }

// tls reads handshake messages complete within one segment: ClientHello
// (JA3, JA4, SNI, ALPN), ServerHello (JA3S, version) and a TLS 1.2 leaf
// certificate. TLS 1.3 certificates are encrypted and stay unavailable.
func (c *ctx) tls(ip ipInfo, sport, dport uint16, p []byte) {
	if len(p) >= 11 && p[5] == 2 {
		if h, ok := tlsrecord.ParseServerHello(p); ok && !h.HelloRetry {
			legacy := binary.BigEndian.Uint16(p[9:11])
			sum := md5.Sum([]byte(fmt.Sprintf("%d,%d,%s", legacy, h.CipherSuite, dashed(h.Extensions))))
			c.fact(Fact{Protocol: "tls", Addr: ip.Src, FromSource: true, Transport: "tcp", Port: sport, Service: "tls",
				Confidence: 85, Reason: "TLS ServerHello", Fields: map[string]string{"tls.ja3s": hex.EncodeToString(sum[:]),
					"tls.version": fmt.Sprintf("0x%04x", h.Version), "tls.cipher": fmt.Sprintf("0x%04x", h.CipherSuite)}})
		}
	}
	for records := 0; len(p) >= 5 && p[0] == 0x16 && records < 8; records++ {
		size := min(int(binary.BigEndian.Uint16(p[3:5])), len(p)-5)
		msgs := p[5 : 5+size]
		p = p[5+size:]
		for len(msgs) >= 4 {
			kind, n := msgs[0], int(msgs[1])<<16|int(msgs[2])<<8|int(msgs[3])
			if 4+n > len(msgs) {
				break
			}
			body := msgs[4 : 4+n]
			msgs = msgs[4+n:]
			switch kind {
			case 1:
				c.clientHello(ip, dport, body)
			case 11:
				c.certificate(ip, sport, body)
			}
		}
	}
}

func parseClientHello(b []byte) (clientHello, bool) {
	var h clientHello
	if len(b) < 35 {
		return h, false
	}
	h.version = binary.BigEndian.Uint16(b[0:2])
	b = b[34:]
	if len(b) < 1+int(b[0])+2 {
		return h, false
	}
	b = b[1+int(b[0]):]
	n := int(binary.BigEndian.Uint16(b[:2]))
	if len(b) < 2+n+1 || n%2 != 0 {
		return h, false
	}
	h.ciphers = u16list(b, 2)
	b = b[2+n:]
	if len(b) < 1+int(b[0]) {
		return h, false
	}
	b = b[1+int(b[0]):]
	if len(b) < 2 {
		return h, true
	}
	for b = b[2:]; len(b) >= 4 && len(h.extensions) < 64; {
		kind, size := binary.BigEndian.Uint16(b[:2]), int(binary.BigEndian.Uint16(b[2:4]))
		if 4+size > len(b) {
			return h, false
		}
		v := b[4 : 4+size]
		b = b[4+size:]
		h.extensions = append(h.extensions, kind)
		switch kind {
		case 0:
			if len(v) >= 5 && v[2] == 0 {
				if l := int(binary.BigEndian.Uint16(v[3:5])); 5+l <= len(v) {
					h.sni = text(v[5:5+l], 255)
				}
			}
		case 10:
			h.groups = u16list(v, 2)
		case 11:
			if len(v) >= 1 && 1+int(v[0]) <= len(v) {
				for _, p := range v[1 : 1+int(v[0])] {
					h.points = append(h.points, uint16(p))
				}
			}
		case 13:
			h.sigAlgs = u16list(v, 2)
		case 16:
			if len(v) >= 2 {
				for rest := v[2:]; len(rest) >= 1 && 1+int(rest[0]) <= len(rest) && len(h.alpn) < 16; rest = rest[1+int(rest[0]):] {
					h.alpn = append(h.alpn, string(rest[1:1+int(rest[0])]))
				}
			}
		case 43:
			h.versions = u16list(v, 1)
		}
	}
	return h, true
}

// u16list reads a big-endian uint16 vector preceded by a 1- or 2-byte length.
func u16list(v []byte, prefix int) []uint16 {
	if len(v) < prefix {
		return nil
	}
	n := int(v[0])
	if prefix == 2 {
		n = int(binary.BigEndian.Uint16(v[:2]))
	}
	if prefix+n > len(v) {
		return nil
	}
	var out []uint16
	for i := prefix; i+1 < prefix+n && len(out) < 256; i += 2 {
		out = append(out, binary.BigEndian.Uint16(v[i:]))
	}
	return out
}

func dashed(values []uint16) string {
	var parts []string
	for _, v := range values {
		if !grease(v) {
			parts = append(parts, fmt.Sprint(v))
		}
	}
	return strings.Join(parts, "-")
}

// ja3 is Salesforce JA3 (BSD-3).
func (h clientHello) ja3() string {
	s := strings.Join([]string{fmt.Sprint(h.version), dashed(h.ciphers), dashed(h.extensions), dashed(h.groups), dashed(h.points)}, ",")
	sum := md5.Sum([]byte(s))
	return hex.EncodeToString(sum[:])
}

// ja4 is FoxIO JA4 for TLS over TCP (BSD-3). The other JA4+ methods carry
// a different licence and are deliberately not implemented.
func (h clientHello) ja4() string {
	version := h.version
	for _, v := range h.versions {
		if !grease(v) && v > version {
			version = v
		}
	}
	ver := map[uint16]string{0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10", 0x0300: "s3", 0x0002: "s2"}[version]
	if ver == "" {
		ver = "00"
	}
	sni := "i"
	if h.sni != "" {
		sni = "d"
	}
	var ciphers, exts, sigs []string
	for _, v := range h.ciphers {
		if !grease(v) {
			ciphers = append(ciphers, fmt.Sprintf("%04x", v))
		}
	}
	extCount := 0
	for _, v := range h.extensions {
		if grease(v) {
			continue
		}
		extCount++
		if v != 0 && v != 16 {
			exts = append(exts, fmt.Sprintf("%04x", v))
		}
	}
	for _, v := range h.sigAlgs {
		if !grease(v) {
			sigs = append(sigs, fmt.Sprintf("%04x", v))
		}
	}
	alpn := "00"
	if len(h.alpn) > 0 && h.alpn[0] != "" {
		first := h.alpn[0]
		a, z := first[0], first[len(first)-1]
		if alnum(a) && alnum(z) {
			alpn = string([]byte{a, z})
		} else {
			alpn = hex.EncodeToString([]byte{a})[:1] + hex.EncodeToString([]byte{z})[1:]
		}
	}
	head := fmt.Sprintf("t%s%s%02d%02d%s", ver, sni, min(len(ciphers), 99), min(extCount, 99), alpn)
	sort.Strings(ciphers)
	sort.Strings(exts)
	tail := strings.Join(exts, ",")
	if len(sigs) > 0 {
		tail += "_" + strings.Join(sigs, ",")
	}
	return head + "_" + hash12(strings.Join(ciphers, ","), len(ciphers) == 0) + "_" + hash12(tail, len(exts) == 0)
}

func hash12(s string, empty bool) string {
	if empty {
		return "000000000000"
	}
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])[:12]
}

func alnum(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func (c *ctx) clientHello(ip ipInfo, dport uint16, body []byte) {
	h, ok := parseClientHello(body)
	if !ok {
		return
	}
	// The client fact names the client software only; the SNI goes on the
	// server, so no claim pairs a client with the site it visits.
	fields := map[string]string{"tls.ja3": h.ja3(), "tls.ja4": h.ja4()}
	c.fact(Fact{Protocol: "tls", Addr: ip.Src, FromSource: true, Confidence: 75, Reason: "TLS ClientHello", Fields: fields})
	server := map[string]string{}
	set(server, "tls.sni", h.sni)
	set(server, "tls.alpn_offered", join(h.alpn, 8))
	if len(server) > 0 && usable(ip.Dst) {
		c.fact(Fact{Protocol: "tls", Addr: ip.Dst, Transport: "tcp", Port: dport, Service: "tls", Confidence: 70,
			Reason: "TLS ClientHello names this server", Fields: server})
	}
}

func (c *ctx) certificate(ip ipInfo, sport uint16, b []byte) {
	if len(b) < 6 {
		return
	}
	n := int(b[3])<<16 | int(b[4])<<8 | int(b[5])
	if 6+n > len(b) {
		return
	}
	cert, err := x509.ParseCertificate(b[6 : 6+n])
	if err != nil {
		return
	}
	sum := sha256.Sum256(cert.Raw)
	fields := map[string]string{"tls.cert_sha256": hex.EncodeToString(sum[:]),
		"tls.cert_not_after": cert.NotAfter.UTC().Format(time.RFC3339)}
	set(fields, "tls.cert_subject", text([]byte(cert.Subject.CommonName), 255))
	set(fields, "tls.cert_issuer", text([]byte(cert.Issuer.CommonName), 255))
	set(fields, "tls.cert_dns_names", join(cert.DNSNames, 16))
	if cert.Subject.String() == cert.Issuer.String() {
		fields["tls.cert_self_signed"] = "true"
	}
	c.fact(Fact{Protocol: "tls", Addr: ip.Src, FromSource: true, Transport: "tcp", Port: sport, Service: "tls",
		Confidence: 85, Reason: "TLS 1.2 server certificate", Fields: fields})
}
