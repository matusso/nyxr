package observe

import "time"

// UDPTransactionSchema versions UDPTransaction.
const UDPTransactionSchema = "nyxr-udp-transaction/v1"

// UDPTransaction summarizes one UDP discovery conversation on a port. Counts
// are observed on the probe sockets; nothing here is inferred from silence.
type UDPTransaction struct {
	Schema string `json:"schema"`
	// SourcePorts lists the local ports in use order. A probe that needs its
	// own source port (IKE 500/4500) opens a new socket; replies to the
	// previous socket are no longer read.
	SourcePorts []uint16 `json:"source_ports"`
	// PeerPort is the source port of the validated reply. It differs from
	// the target port for TFTP transfer IDs.
	PeerPort uint16 `json:"peer_port,omitempty"`
	// Token is the scanner-side transaction token the validated reply had to
	// echo (DNS ID, SNMP request ID, ...); empty for untokened protocols.
	Token string `json:"token,omitempty"`
	// Attempt is the 1-based send of the matched probe that the reply answered.
	Attempt    int `json:"attempt,omitempty"`
	Datagrams  int `json:"datagrams"`
	Bytes      int `json:"bytes"`
	Duplicates int `json:"duplicates,omitempty"`
	// Late counts validated replies to an earlier attempt or probe.
	Late int `json:"late,omitempty"`
	// Capped means the aggregate byte or datagram bound stopped reading.
	Capped bool `json:"capped,omitempty"`
	// ProtocolTruncated means the peer marked its reply truncated (DNS TC).
	ProtocolTruncated bool         `json:"protocol_truncated,omitempty"`
	Segments          *UDPSegments `json:"segments,omitempty"`
	// RetryDelays are the adaptive waits inserted before retries.
	RetryDelays []time.Duration `json:"retry_delays_ns,omitempty"`
}

// UDPSegments describes a reply the protocol itself split across datagrams.
// Complete is false when frames are missing: the reply stays ambiguous and
// only the received frames are kept.
type UDPSegments struct {
	Protocol  string `json:"protocol"`
	Expected  int    `json:"expected"`
	Received  int    `json:"received"`
	Malformed int    `json:"malformed,omitempty"`
	Complete  bool   `json:"complete"`
}
