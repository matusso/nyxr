package service

import (
	"context"
	"fmt"
	"time"

	"github.com/matusso/nyxr/internal/observe"
)

// LOGO! 8 base modules answer LOGO!Soft Comfort on TCP/10005. The probe sends
// one GetProfile query, the same frame SySS's slig.nse uses: a module before
// firmware V8.3 returns its user/password table to anyone (CVE-2019-10919).
// That table is 3DES-encrypted with a key hard-coded in LOGO!Soft
// (CVE-2019-10920). nyxr never decrypts it and keeps only the 16-byte frame
// header as evidence, so no credential material reaches scan output.
var logoGetProfile = []byte{
	0x4b, 0xc0, 0x01, 0xe0, 0, 0, 0, 0, 0, 0, 0, 0,
	'G', 'e', 't', 'P', 'r', 'o', 'f', 'i', 'l', 'e', 0, 0,
	0x10, 0x27, 0, 0,
}

// logoProfileReply is the size slig.nse expects: a 16-byte header and a
// 128-byte encrypted table of four 30-byte user entries.
const logoProfileReply = 144

func (e *Engine) probeLOGO(ctx context.Context, t Target, o *observe.Observation) bool {
	ev := observe.Evidence{Probe: ProbeLOGO, Layer: "tcp", Started: time.Now().UTC(), Request: logoGetProfile}
	defer func() {
		ev.Duration = time.Since(ev.Started)
		o.Evidence = append(o.Evidence, ev)
	}()
	timeout := e.timeout(ProbeLOGO)
	conn, err := e.dial(ctx, t, timeout)
	if err != nil {
		ev.Error = errorText(err)
		return false
	}
	defer conn.Close()
	stop := deadline(ctx, conn, timeout)
	defer stop()
	if _, err := conn.Write(logoGetProfile); err != nil {
		ev.Error = errorText(err)
		return false
	}
	reply, err := readSome(conn, 512, 300*time.Millisecond)
	ev.Response, ev.Truncated = reply[:min(len(reply), 16)], len(reply) > 16
	if len(reply) != logoProfileReply || reply[0] != 0x4b {
		if len(reply) > 0 || err == nil {
			err = fmt.Errorf("not a LOGO!Soft GetProfile reply (%d bytes)", len(reply))
		}
		ev.Error = errorText(err)
		return false
	}
	ev.Matched = ProbeLOGO
	o.Service, o.Probe, o.Product, o.Version, o.Confidence = ProbeLOGO, ProbeLOGO, "Siemens LOGO! 8", "", 100
	o.Attributes = map[string]string{
		"logo.vulnerability": "CVE-2019-10919",
		"logo.disclosure":    "unauthenticated GetProfile returned the encrypted user/password table (not decrypted; table bytes not retained)",
		"logo.advisory":      "SSA-542701: update to firmware V8.3 or later and block TCP/10005 from untrusted networks",
	}
	o.Reason = "LOGO!Soft GetProfile answered without authentication"
	return true
}
