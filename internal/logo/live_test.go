package logo

import (
	"net"
	"os"
	"testing"
	"time"
)

// TestLiveEnrichment exercises the read-only identification commands against a
// real LOGO! 8. It is skipped unless NYXR_LOGO_HOST names a reachable device,
// so ordinary test runs never touch hardware.
func TestLiveEnrichment(t *testing.T) {
	host := os.Getenv("NYXR_LOGO_HOST")
	if host == "" {
		t.Skip("set NYXR_LOGO_HOST=ip to run against a device")
	}
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, "10005"), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for _, cmd := range []string{"GetFW", "GetHWId", "CheckState"} {
		res, p, err := Exchange(conn, cmd, nil, 5*time.Second)
		if err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
		t.Logf("%s result=%d bytes=% x ascii=%q", cmd, res, p, printable(p))
	}
}
