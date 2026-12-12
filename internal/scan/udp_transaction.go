package scan

import (
	"bytes"
	"hash/fnv"
	"net"
	"time"

	"github.com/matusso/nyxr/internal/observe"
	"github.com/matusso/nyxr/internal/probe"
)

// Aggregate bounds for one port's UDP conversation, across every probe,
// retry and lingering read. Reaching either stops reading and sets Capped.
const (
	maxUDPDatagrams = 256
	maxUDPBytes     = 1 << 20
)

// udpSeen recognizes byte-identical datagrams. It remembers at most 64; later
// distinct datagrams are still processed, only duplicate detection stops.
type udpSeen map[uint64]struct{}

func (s *udpSeen) add(b []byte) bool {
	h := fnv.New64a()
	_, _ = h.Write(b)
	sum := h.Sum64()
	if _, dup := (*s)[sum]; dup {
		return false
	}
	if *s == nil {
		*s = make(udpSeen)
	}
	if len(*s) < 64 {
		(*s)[sum] = struct{}{}
	}
	return true
}

// lingerUDP keeps reading a validated transaction's socket for wait, so that
// duplicates, late replies, extra datagrams and protocol segments are
// observed instead of being left in the kernel buffer. It never changes the
// validated state. It returns the reassembled reply when a segmented reply
// completed; otherwise nil, leaving Segments.Complete false. Frames that
// arrived before the first segment were read as unknown evidence, so
// reassembly then stays incomplete.
func lingerUDP(conn *net.UDPConn, unconnected bool, addr *net.UDPAddr, matched sentProbe, first []byte,
	recent []sentProbe, wait time.Duration, seen *udpSeen, o *Observation) []byte {
	tx := o.UDP
	var frames [][]byte
	if seq, total, ok := probe.Segment(matched.probe, matched.request, first); ok && total > 1 {
		frames = make([][]byte, total)
		frames[seq] = append([]byte(nil), first...)
		tx.Segments = &observe.UDPSegments{Protocol: matched.probe.Matcher, Expected: total, Received: 1}
	}
	var buf [65507]byte
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) && (frames == nil || tx.Segments.Received < tx.Segments.Expected) {
		if tx.Datagrams >= maxUDPDatagrams || tx.Bytes >= maxUDPBytes {
			tx.Capped = true
			break
		}
		if conn.SetReadDeadline(deadline) != nil {
			break
		}
		var n int
		var peer *net.UDPAddr
		var err error
		if unconnected {
			n, peer, err = conn.ReadFromUDP(buf[:])
		} else {
			n, err = conn.Read(buf[:])
		}
		if err != nil {
			break // deadline, cancellation or a late ICMP error: the transaction is over
		}
		if unconnected && (peer == nil || !peer.IP.Equal(addr.IP) || peer.Port != int(tx.PeerPort)) {
			continue
		}
		d := buf[:n]
		o.PacketsRX++
		tx.Datagrams++
		tx.Bytes += n
		if !seen.add(d) {
			tx.Duplicates++
			continue
		}
		if frames != nil {
			if seq, total, ok := probe.Segment(matched.probe, matched.request, d); ok && total == len(frames) && frames[seq] == nil {
				frames[seq] = append([]byte(nil), d...)
				tx.Segments.Received++
				retainUDPExchange(o, matched, d, matched.probe.Matcher)
				continue
			}
			if len(d) >= 2 && bytes.Equal(d[:2], matched.request[:2]) {
				// Echoes the request ID but breaks the frame rules: keep it as evidence only.
				tx.Segments.Malformed++
				retainUDPExchange(o, matched, d, "")
				continue
			}
		}
		if m, ok := matchRecent(recent, d); ok && m.probe.Matcher != "any" {
			if !m.sent.Equal(recent[len(recent)-1].sent) {
				tx.Late++
			}
			retainUDPExchange(o, m, d, m.probe.Matcher)
			continue
		}
		retainUDPExchange(o, matched, d, "")
	}
	if frames == nil {
		return nil
	}
	tx.Segments.Complete = tx.Segments.Received == tx.Segments.Expected
	if !tx.Segments.Complete {
		o.Reason += "; segmented reply incomplete"
		return nil
	}
	whole := append([]byte(nil), frames[0]...)
	for _, f := range frames[1:] {
		whole = append(whole, probe.SegmentBody(f)...)
	}
	return whole
}
