package scan

import (
	"net/netip"
	"strings"
	"sync"
	"time"
)

// UDP feedback is scoped to one scan. A retry that succeeds is evidence of
// loss or delay; an ICMP error followed by silence may indicate ICMP limiting.
// Either observation grants one extra attempt to later probes on that host
// and paces retries (retryDelay). Every retry still passes the probe limiter.
type udpFeedback struct {
	mu    sync.Mutex
	hosts map[netip.Addr]udpHostFeedback
}

type udpHostFeedback struct {
	delayed, answered, icmp, silent int
	srtt                            time.Duration
}

// icmpRefill is the default Linux per-peer ICMP error refill interval
// (net.ipv4.icmp_ratelimit and net.ipv6.icmp.ratelimit, 1000 ms). A retry
// spaced by it can draw a fresh error after the burst is spent.
const icmpRefill = time.Second

const maxRetryDelay = time.Second

func newUDPFeedback() *udpFeedback { return &udpFeedback{hosts: make(map[netip.Addr]udpHostFeedback)} }

func (h udpHostFeedback) icmpLimited() bool { return h.icmp > 0 && h.silent > 0 }

func (f *udpFeedback) retryBonus(target netip.Addr) int {
	if f == nil {
		return 0
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	h := f.hosts[target]
	if h.delayed > 0 || h.icmpLimited() {
		return 1
	}
	return 0
}

// retryDelay is the wait before retry n (1-based) to target. With no loss or
// ICMP-limit evidence the probe timeout alone spaces attempts. Measured loss
// backs off exponentially from twice the smoothed RTT, scaled up by the loss
// ratio; suspected ICMP limiting waits one refill interval.
func (f *udpFeedback) retryDelay(target netip.Addr, retry int) time.Duration {
	if f == nil || retry < 1 {
		return 0
	}
	f.mu.Lock()
	h := f.hosts[target]
	f.mu.Unlock()
	var d time.Duration
	if h.delayed > 0 && h.answered > 0 {
		base := max(2*h.srtt, 10*time.Millisecond)
		base += base * time.Duration(h.delayed) / time.Duration(h.answered)
		d = base << min(retry-1, 6)
	}
	if h.icmpLimited() {
		d = max(d, icmpRefill)
	}
	return min(d, maxRetryDelay)
}

func (f *udpFeedback) record(o Observation) {
	if f == nil {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	h := f.hosts[o.Target]
	if o.PacketsRX > 0 && (o.State == "open" || o.State == "closed") {
		h.answered++
		if o.RTT > 0 {
			if h.srtt == 0 {
				h.srtt = o.RTT
			} else {
				h.srtt += (o.RTT - h.srtt) / 8 // RFC 6298 alpha
			}
		}
		// The reply answered a later send of its probe: earlier sends were lost.
		if o.UDP != nil && o.UDP.Attempt > 1 || o.UDP == nil && o.State == "open" && o.PacketsTX > 1 {
			h.delayed++
		}
	}
	if strings.Contains(o.Reason, "ICMP") && (o.State == "closed" || o.State == "filtered") {
		h.icmp++
	}
	if o.State == "open|filtered" {
		h.silent++
	}
	f.hosts[o.Target] = h
}
