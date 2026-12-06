package service

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"
)

func TestLOGOGetProfileDisclosure(t *testing.T) {
	secret := bytes.Repeat([]byte{0xA5}, logoProfileReply-16)
	reply := append(append([]byte{0x4b}, make([]byte, 15)...), secret...)
	for _, tc := range []struct {
		name  string
		reply []byte
		match bool
	}{
		{"vulnerable", reply, true},
		{"short", reply[:64], false},
		{"other protocol", append([]byte{0x03}, reply[1:]...), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target := serve(t, func(c net.Conn) {
				req := make([]byte, len(logoGetProfile))
				if _, err := io.ReadFull(c, req); err != nil || !bytes.Equal(req, logoGetProfile) {
					return
				}
				_, _ = c.Write(tc.reply)
			})
			o := testEngine(t, ProbeLOGO).Interrogate(context.Background(), target)
			if got := o.Service == ProbeLOGO; got != tc.match {
				t.Fatalf("match=%v, want %v: %+v", got, tc.match, o)
			}
			if tc.match && (o.Product != "Siemens LOGO! 8" || o.Attributes["logo.vulnerability"] != "CVE-2019-10919") {
				t.Fatalf("missing LOGO! finding: %+v", o)
			}
			// The encrypted credential table must never be kept as evidence.
			for _, ev := range o.Evidence {
				if bytes.Contains(ev.Response, secret[:8]) {
					t.Fatalf("credential table leaked into evidence: %+v", ev)
				}
			}
		})
	}
}
