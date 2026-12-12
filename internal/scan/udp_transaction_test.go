package scan

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/matusso/nyxr/internal/config"
	"github.com/matusso/nyxr/internal/probe"
	"github.com/matusso/nyxr/tests/lab"
)

var loopback = netip.MustParseAddr("127.0.0.1")

func dnsProbe(retries int) probe.Probe {
	return probe.Probe{Name: "dns", Payload: make([]byte, 12), Matcher: "dns", Retries: retries}
}

// fakeUDP answers each request with reply(request); a nil reply stays silent.
func fakeUDP(t *testing.T, reply func(n int, request []byte) [][]byte) uint16 {
	t.Helper()
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Skipf("loopback unavailable: %v", err)
	}
	t.Cleanup(func() { server.Close() })
	go func() {
		var buf [2048]byte
		for n := 1; ; n++ {
			size, peer, err := server.ReadFromUDP(buf[:])
			if err != nil {
				return
			}
			for _, d := range reply(n, append([]byte(nil), buf[:size]...)) {
				_, _ = server.WriteToUDP(d, peer)
			}
		}
	}()
	return uint16(server.LocalAddr().(*net.UDPAddr).Port)
}

func TestUDPTransactionDuplicatesLateAndAttempt(t *testing.T) {
	for _, tc := range []struct {
		name                      string
		behavior                  lab.Behavior
		retries                   int
		attempt, duplicates, late int
	}{
		{"duplicates", lab.Behavior{Duplicates: 2}, 0, 1, 2, 0},
		{"first-lost", lab.Behavior{DropFirst: 1}, 1, 2, 0, 0},
		// The reply to send 1 arrives after send 2: validated, but late.
		{"late", lab.Behavior{Latency: 30 * time.Millisecond}, 1, 1, 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server, err := lab.NewUDPResponder(tc.behavior)
			if err != nil {
				t.Skipf("loopback unavailable: %v", err)
			}
			defer server.Close()
			got := probeUDPCampaign(context.Background(), task{target: loopback, port: server.Port(), transport: "udp"},
				20*time.Millisecond, []probe.Probe{dnsProbe(tc.retries)}, 0, []byte("lab-secret"), newProbeLimiter(0))
			tx := got.UDP
			if got.State != "open" || got.Confidence != 100 || tx == nil {
				t.Fatalf("observation %+v", got)
			}
			if tx.Schema != "nyxr-udp-transaction/v1" || tx.Attempt != tc.attempt || tx.Duplicates != tc.duplicates || tx.Late != tc.late ||
				len(tx.Token) != 16 || tx.PeerPort != server.Port() || len(tx.SourcePorts) != 1 || tx.SourcePorts[0] == 0 {
				t.Fatalf("transaction %+v", tx)
			}
			if tx.Datagrams != got.PacketsRX || tx.Bytes != 12*tx.Datagrams {
				t.Fatalf("aggregate %+v rx=%d", tx, got.PacketsRX)
			}
		})
	}
}

func memcachedFrame(request []byte, seq, total byte, body string) []byte {
	return append([]byte{request[0], request[1], 0, seq, 0, total, 0, 0}, body...)
}

func TestUDPTransactionSegmentedMemcached(t *testing.T) {
	all, err := probe.Builtins()
	if err != nil {
		t.Fatal(err)
	}
	memcached := probe.ForPort(all, 11211)[:1]
	for _, tc := range []struct {
		name                string
		frames              func(r []byte) [][]byte
		complete            bool
		received, malformed int
	}{
		{"complete", func(r []byte) [][]byte {
			return [][]byte{memcachedFrame(r, 0, 3, "VERSION 1."), memcachedFrame(r, 2, 3, "\r\n"), memcachedFrame(r, 1, 3, "6.21")}
		}, true, 3, 0},
		{"missing-and-malformed", func(r []byte) [][]byte {
			return [][]byte{memcachedFrame(r, 0, 2, "VERSION 1."), memcachedFrame(r, 7, 2, "x")}
		}, false, 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			port := fakeUDP(t, func(_ int, r []byte) [][]byte { return tc.frames(r) })
			got := probeUDPCampaign(context.Background(), task{target: loopback, port: port, transport: "udp"},
				80*time.Millisecond, memcached, 0, []byte("secret"), newProbeLimiter(0))
			s := got.UDP.Segments
			if got.State != "open" || got.Confidence != 100 || s == nil {
				t.Fatalf("observation %+v", got)
			}
			if s.Protocol != "memcached" || s.Complete != tc.complete || s.Received != tc.received || s.Malformed != tc.malformed {
				t.Fatalf("segments %+v", s)
			}
			if !tc.complete && !strings.Contains(got.Reason, "incomplete") {
				t.Fatalf("incomplete reassembly not stated: %q", got.Reason)
			}
			if len(got.Evidence) != tc.received+tc.malformed {
				t.Fatalf("evidence %d: %+v", len(got.Evidence), got.Evidence)
			}
		})
	}
}

func TestUDPTransactionDNSTruncatedAndCapped(t *testing.T) {
	port := fakeUDP(t, func(_ int, r []byte) [][]byte {
		reply := append([]byte(nil), r...)
		reply[2] |= 0x80 | 0x02 // response, TC
		out := [][]byte{reply}
		for i := 0; i < maxUDPDatagrams+20; i++ {
			out = append(out, reply)
		}
		return out
	})
	got := probeUDPCampaign(context.Background(), task{target: loopback, port: port, transport: "udp"},
		200*time.Millisecond, []probe.Probe{dnsProbe(0)}, 0, []byte("secret"), newProbeLimiter(0))
	tx := got.UDP
	if got.State != "open" || !tx.ProtocolTruncated {
		t.Fatalf("observation %+v", got)
	}
	// Loopback may drop part of the burst; every datagram read is bounded.
	if tx.Datagrams > maxUDPDatagrams || tx.Duplicates != tx.Datagrams-1 || tx.Datagrams == maxUDPDatagrams && !tx.Capped {
		t.Fatalf("transaction %+v", tx)
	}
}

func TestUDPRetryDelayFromFeedbackCountsEverySend(t *testing.T) {
	port := fakeUDP(t, func(int, []byte) [][]byte { return nil })
	f := newUDPFeedback()
	f.record(Observation{Target: loopback, State: "open", RTT: 5 * time.Millisecond, PacketsTX: 2, PacketsRX: 1})
	// 2*srtt = 10ms, loss ratio 1/1 doubles it, then exponential backoff.
	if d1, d2 := f.retryDelay(loopback, 1), f.retryDelay(loopback, 2); d1 != 20*time.Millisecond || d2 != 40*time.Millisecond {
		t.Fatalf("delays %v %v", d1, d2)
	}
	limiter := newScopedProbeLimiter(config.Config{HostRate: 50}) // one send per 20ms
	start := time.Now()
	got := probeUDPCampaignWithICMPMode(context.Background(), task{target: loopback, port: port, transport: "udp"},
		5*time.Millisecond, []probe.Probe{dnsProbe(2)}, 0, []byte("secret"), limiter, nil, config.UDPFull, f)
	if got.State != "open|filtered" || got.PacketsTX != 3 {
		t.Fatalf("observation %+v", got)
	}
	if d := got.UDP.RetryDelays; len(d) != 2 || d[0] != 20*time.Millisecond || d[1] != 40*time.Millisecond {
		t.Fatalf("retry delays %v", d)
	}
	if elapsed := time.Since(start); elapsed < 60*time.Millisecond {
		t.Fatalf("retries were not paced: %v", elapsed)
	}
}

func TestUDPRetryDelayICMPLimitedAndBounded(t *testing.T) {
	f := newUDPFeedback()
	if f.retryDelay(loopback, 1) != 0 || (*udpFeedback)(nil).retryDelay(loopback, 1) != 0 {
		t.Fatal("unmeasured host delayed")
	}
	f.record(Observation{Target: loopback, State: "closed", Reason: "ICMP port unreachable", PacketsRX: 1, RTT: time.Millisecond})
	f.record(Observation{Target: loopback, State: "open|filtered"})
	if d := f.retryDelay(loopback, 1); d != icmpRefill {
		t.Fatalf("ICMP-limited delay %v", d)
	}
	f.record(Observation{Target: loopback, State: "open", RTT: 400 * time.Millisecond, PacketsTX: 2, PacketsRX: 1})
	if d := f.retryDelay(loopback, 5); d != maxRetryDelay {
		t.Fatalf("delay not capped: %v", d)
	}
}
