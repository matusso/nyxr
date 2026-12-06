package storage

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/matusso/nyxr/internal/capture"
)

func TestPassiveCaptureImportsLLDPTopologyWithoutAutomaticMerge(t *testing.T) {
	frame := []byte{1, 0x80, 0xc2, 0, 0, 0x0e, 2, 1, 2, 3, 4, 5, 0x81, 0x00, 0, 100, 0x88, 0xcc}
	appendTLV := func(kind uint16, value []byte) {
		var header [2]byte
		binary.BigEndian.PutUint16(header[:], kind<<9|uint16(len(value)))
		frame = append(frame, header[:]...)
		frame = append(frame, value...)
	}
	appendTLV(1, []byte{4, 2, 1, 2, 3, 4, 5})
	appendTLV(2, []byte{5, 'p', 'o', 'r', 't'})
	appendTLV(3, []byte{0, 120})
	appendTLV(8, []byte{5, 1, 192, 0, 2, 5, 2, 0, 0, 0, 1, 0})
	appendTLV(0, nil)
	var file bytes.Buffer
	writer, err := capture.NewPCAPNGWriter(&file, "en0", 65535, "test")
	if err != nil {
		t.Fatal(err)
	}
	if err := writer.WritePacket(t0, frame, len(frame), capture.DirectionRX, 1, ""); err != nil {
		t.Fatal(err)
	}
	if err := writer.Flush(); err != nil {
		t.Fatal(err)
	}
	s, _ := openTest(t)
	scan, err := s.ImportPassiveCapture(ctx, &file, "en0")
	if err != nil || scan.Observations != 1 || scan.Status != "completed" {
		t.Fatalf("import: %+v, %v", scan, err)
	}
	graph, err := s.IdentityGraph(ctx)
	if err != nil || len(graph) != 1 || graph[0].LinkConfidence != 0 || len(graph[0].Clues) != 4 ||
		len(graph[0].Topology) != 1 || graph[0].Topology[0].PortID != "5:706f7274" {
		t.Fatalf("passive identity: %+v, %v", graph, err)
	}
	links, err := s.PassiveLinks(ctx)
	if err != nil || len(links) != 1 || links[0].VLANID != 100 || links[0].LocalInterface != "en0" ||
		links[0].ManagementAddress != "192.0.2.5" || links[0].IdentityID != graph[0].ID {
		t.Fatalf("LLDP links: %+v, %v", links, err)
	}
}

func TestPassiveCaptureStoresCDPNeighborAndDHCPHostname(t *testing.T) {
	tlv := func(kind uint16, v []byte) []byte {
		b := binary.BigEndian.AppendUint16(nil, kind)
		b = binary.BigEndian.AppendUint16(b, uint16(4+len(v)))
		return append(b, v...)
	}
	cdp := []byte{0xaa, 0xaa, 0x03, 0, 0, 0x0c, 0x20, 0, 2, 180, 0, 0}
	cdp = append(cdp, tlv(1, []byte("sw1"))...)
	cdp = append(cdp, tlv(2, []byte{0, 0, 0, 1, 1, 1, 0xcc, 0, 4, 192, 0, 2, 9})...)
	cdp = append(cdp, tlv(3, []byte("Gi1/0/1"))...)
	cdp = append(cdp, tlv(6, []byte("cisco C9300"))...)
	cdpFrame := append([]byte{1, 0, 0x0c, 0xcc, 0xcc, 0xcc, 2, 1, 2, 3, 4, 5}, byte(len(cdp)>>8), byte(len(cdp)))
	cdpFrame = append(cdpFrame, cdp...)

	dhcp := make([]byte, 240)
	dhcp[0], dhcp[1], dhcp[2] = 1, 1, 6
	copy(dhcp[28:], []byte{2, 9, 9, 9, 9, 9})
	binary.BigEndian.PutUint32(dhcp[236:], 0x63825363)
	dhcp = append(dhcp, 53, 1, 3, 50, 4, 192, 0, 2, 77, 12, 5, 'w', 's', '0', '0', '7', 255)
	udp := append([]byte{0, 68, 0, 67}, byte((8+len(dhcp))>>8), byte(8+len(dhcp)), 0, 0)
	ip := []byte{0x45, 0, 0, 0, 0, 0, 0, 0, 64, 17, 0, 0, 0, 0, 0, 0, 255, 255, 255, 255}
	binary.BigEndian.PutUint16(ip[2:], uint16(20+len(udp)+len(dhcp)))
	dhcpFrame := append([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 2, 9, 9, 9, 9, 9, 0x08, 0x00}, ip...)
	dhcpFrame = append(append(dhcpFrame, udp...), dhcp...)

	var file bytes.Buffer
	writer, err := capture.NewPCAPNGWriter(&file, "en0", 65535, "test")
	if err != nil {
		t.Fatal(err)
	}
	for _, frame := range [][]byte{cdpFrame, dhcpFrame} {
		if err := writer.WritePacket(t0, frame, len(frame), capture.DirectionRX, 1, ""); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Flush(); err != nil {
		t.Fatal(err)
	}
	s, _ := openTest(t)
	if _, err := s.ImportPassiveCapture(ctx, &file, "en0"); err != nil {
		t.Fatal(err)
	}
	links, err := s.PassiveLinks(ctx)
	if err != nil || len(links) != 1 || links[0].Protocol != "cdp" || links[0].ChassisID != "sw1" ||
		links[0].PortID != "Gi1/0/1" || links[0].ManagementAddress != "192.0.2.9" ||
		links[0].Attributes["platform"] != "cisco C9300" || links[0].EvidenceStatus != "retained" {
		t.Fatalf("CDP link: %+v, %v", links, err)
	}
	graph, err := s.IdentityGraph(ctx)
	if err != nil {
		t.Fatal(err)
	}
	clues := map[string]string{}
	for _, identity := range graph {
		for _, clue := range identity.Clues {
			clues[clue.Kind] = clue.Value
		}
	}
	if clues["hostname"] != "ws007" || clues["cdp_chassis_id"] != "sw1" {
		t.Fatalf("clues: %+v", clues)
	}
}
