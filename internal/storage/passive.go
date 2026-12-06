package storage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"time"

	"github.com/matusso/nyxr/internal/capture"
	"github.com/matusso/nyxr/internal/observe"
	"github.com/matusso/nyxr/internal/packet"
	"github.com/matusso/nyxr/internal/passive"
)

const lldpFrameSchema = "nyxr/lldp-frame/v1"
const neighborFrameSchema = "nyxr/neighbor-frame/v1"
const maxRetainedLLDPFrame = 2048
const maxRetainedLLDPBytesPerImport = 16 << 20

// MaxPassiveFrames bounds one passive import or live session.
const MaxPassiveFrames = 1_000_000

// PassiveLink is a link-layer neighbor seen on a capture: an LLDP, CDP, EDP,
// FDP, SONMP, MNDP or Ubiquiti peer, a spanning-tree bridge, a LACP partner,
// or a segment property (802.1X, DTP, VTP) keyed by the sending MAC.
// ManagementAddress and IdentityID may be empty; not every protocol has one.
type PassiveLink struct {
	ID                int64              `json:"id"`
	ScanID            string             `json:"scan_id"`
	Protocol          string             `json:"protocol"`
	ObservedAt        time.Time          `json:"observed_at"`
	ValidUntil        time.Time          `json:"valid_until"`
	Validity          string             `json:"validity"`
	LocalInterface    string             `json:"local_interface,omitempty"`
	VLANID            uint16             `json:"vlan_id,omitempty"`
	SourceMAC         string             `json:"source_mac"`
	ChassisID         string             `json:"chassis_id"`
	PortID            string             `json:"port_id"`
	TTLSeconds        uint16             `json:"ttl_seconds,omitempty"`
	FrameIndex        int                `json:"frame_index,omitempty"`
	FrameHash         string             `json:"frame_hash,omitempty"`
	Source            *observe.SourceRef `json:"source,omitempty"`
	EvidenceStatus    string             `json:"evidence_status"`
	Conflict          bool               `json:"conflict,omitempty"`
	ManagementAddress string             `json:"management_address,omitempty"`
	IdentityID        string             `json:"identity_id,omitempty"`
	Attributes        map[string]string  `json:"attributes,omitempty"`
}

// ImportPassiveCapture stores what a pcap/pcapng file says about the
// network; see ImportPassiveFrames.
func (s *Store) ImportPassiveCapture(ctx context.Context, input io.Reader, localInterface string) (observe.Scan, error) {
	reader, err := capture.NewReader(input)
	if err != nil {
		return observe.Scan{}, err
	}
	return s.ImportPassiveFrames(ctx, reader.NextRecord, localInterface, "passive-import")
}

// ImportPassiveFrames runs the passive analyzer over frames until next
// returns io.EOF, so a file import and a live session store the same
// claims. Source-address sightings, analyzer facts and link-layer neighbors
// become observations and passive links. Passive source MACs never become
// automatic merge keys. Batches are bounded independently of input.
func (s *Store) ImportPassiveFrames(ctx context.Context, next func() (capture.Record, error), localInterface, profile string) (observe.Scan, error) {
	now := time.Now().UTC()
	scan := observe.Scan{ID: observe.NewScanID(now), Profile: profile, Started: now, Status: "running"}
	if err := s.BeginScan(ctx, scan); err != nil {
		return scan, err
	}
	decoder := packet.NewDecoder()
	analyzer := passive.NewAnalyzer()
	batch := make([]observe.Observation, 0, 256)
	addresses := map[netip.Addr]bool{}
	type sighting struct {
		addr   netip.Addr
		mac    string
		vlan   uint16
		minute int64
	}
	sightings := map[sighting]bool{}
	retainedLLDPBytes := 0
	add := func(o observe.Observation) {
		o.Stamp(scan.ID)
		batch = append(batch, o)
		if len(addresses) < passiveMaxAddresses {
			addresses[o.Target] = true
		}
		scan.Observations++
	}
	finish := func(importErr error) (observe.Scan, error) {
		if len(batch) > 0 && importErr == nil {
			if err := s.AddObservations(ctx, batch); err != nil && importErr == nil {
				importErr = err
			}
		}
		scan.Finished = time.Now().UTC()
		scan.Targets = len(addresses)
		scan.Status = "completed"
		if importErr != nil {
			scan.Status, scan.Error = "failed", importErr.Error()
		}
		if err := s.FinishScan(ctx, scan); err != nil && importErr == nil {
			importErr = err
		}
		return scan, importErr
	}
	for frames := 0; frames < MaxPassiveFrames; frames++ {
		record, err := next()
		if errors.Is(err, io.EOF) {
			return finish(nil)
		}
		if err != nil {
			return finish(err)
		}
		if len(record.Data) > 65535 {
			continue
		}
		at := record.Timestamp
		if at.IsZero() {
			at = time.Now().UTC()
		}
		frame := analyzer.Analyze(record.Data, at)
		if frame.SourceMAC == "" {
			continue
		}
		captureFields := func() map[string]string {
			fields := map[string]string{"capture.source_mac": frame.SourceMAC}
			if localInterface != "" {
				fields["capture.interface"] = localInterface
			}
			if frame.VLAN != 0 {
				fields["vlan.id"] = fmt.Sprint(frame.VLAN)
				fields["vlan.priority"] = fmt.Sprint(frame.Priority)
			}
			if frame.OuterVLAN != 0 {
				fields["vlan.outer_id"] = fmt.Sprint(frame.OuterVLAN)
			}
			return fields
		}
		if decoded, valid := decoder.Decode(record.Data); valid && decoded.Source.IsValid() &&
			!decoded.Source.IsMulticast() && !decoded.Source.IsUnspecified() {
			// One sighting per address, MAC and VLAN per capture minute keeps
			// long and live captures proportional to the hosts seen.
			key := sighting{decoded.Source, frame.SourceMAC, frame.VLAN, at.Unix() / 60}
			if !sightings[key] {
				if len(sightings) >= passiveMaxAddresses {
					clear(sightings)
				}
				sightings[key] = true
				add(observe.Observation{Kind: observe.KindHost, Timestamp: at, Target: decoded.Source,
					Transport: "passive", State: "observed", Confidence: 60, Reason: "source packet in capture",
					Probe: "pcap-passive", MAC: frame.SourceMAC, Fields: captureFields()})
			}
		}
		for _, fact := range frame.Facts {
			o := observe.Observation{Kind: observe.KindHost, Timestamp: at, Target: fact.Addr, Transport: "passive",
				State: "observed", Confidence: fact.Confidence, Reason: fact.Reason, Probe: fact.Protocol + "-passive",
				Service: fact.Service, Product: fact.Product, Version: fact.Version, Fields: fact.Fields}
			if fact.Port != 0 {
				o.Kind, o.Transport, o.Port = observe.KindService, fact.Transport, fact.Port
			}
			if fact.FromSource {
				o.MAC = frame.SourceMAC
				for k, v := range captureFields() {
					o.Fields[k] = v
				}
			}
			add(o)
		}
		for _, n := range frame.Neighbors {
			link := PassiveLink{ScanID: scan.ID, Protocol: n.Protocol, ObservedAt: at, LocalInterface: localInterface,
				VLANID: frame.VLAN, SourceMAC: frame.SourceMAC, ChassisID: n.ChassisID, PortID: n.PortID,
				TTLSeconds: n.TTL, FrameIndex: frames, FrameHash: observe.ArtifactID(record.Data),
				ValidUntil: at.Add(time.Duration(n.TTL) * time.Second), Attributes: n.Attributes}
			if n.Management.IsValid() {
				link.ManagementAddress = n.Management.String()
			}
			var source []byte
			if len(record.Data) <= maxRetainedLLDPFrame &&
				retainedLLDPBytes+len(record.Data) <= maxRetainedLLDPBytesPerImport {
				schema := neighborFrameSchema
				if n.Protocol == "lldp" {
					schema = lldpFrameSchema
				}
				source, err = json.Marshal(struct {
					Schema     string `json:"schema"`
					ScanID     string `json:"scan_id"`
					FrameIndex int    `json:"frame_index"`
					Frame      []byte `json:"frame"`
				}{schema, scan.ID, frames, record.Data})
				if err != nil {
					return finish(err)
				}
				link.Source = &observe.SourceRef{Owner: "next-gen", SourceSchema: schema,
					ArtifactID: observe.ArtifactID(source), RunID: scan.ID}
				retainedLLDPBytes += len(record.Data)
			}
			if err := s.addPassiveLink(ctx, link, source); err != nil {
				return finish(err)
			}
			if n.Management.IsValid() {
				fields := captureFields()
				fields[n.Protocol+".chassis_id"] = n.ChassisID
				fields[n.Protocol+".port_id"] = n.PortID
				for k, v := range n.Attributes {
					fields[n.Protocol+"."+k] = v
				}
				if name := n.Attributes["system_name"]; name != "" {
					fields["host.name"] = name
				}
				add(observe.Observation{Kind: observe.KindHost, Timestamp: at, Target: n.Management,
					Transport: "passive", State: "observed", Confidence: 70, Reason: n.Protocol + " management address",
					Probe: n.Protocol + "-passive", MAC: frame.SourceMAC, Product: n.Attributes["platform"],
					Version: n.Attributes["software"], Fields: fields})
			}
		}
		if len(batch) >= 256 {
			if err := s.AddObservations(ctx, batch); err != nil {
				batch = nil
				return finish(err)
			}
			batch = batch[:0]
		}
	}
	return finish(fmt.Errorf("capture exceeds %d frames", MaxPassiveFrames))
}

const passiveMaxAddresses = 1 << 20

func (s *Store) addPassiveLink(ctx context.Context, link PassiveLink, source []byte) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	artifact := ""
	if link.Source != nil {
		artifact = link.Source.ArtifactID
	}
	attributes := ""
	if len(link.Attributes) > 0 {
		raw, err := json.Marshal(link.Attributes)
		if err != nil {
			return err
		}
		attributes = string(raw)
	}
	protocol := link.Protocol
	if protocol == "" {
		protocol = "lldp"
	}
	var id int64
	err = tx.QueryRowContext(ctx, `INSERT INTO passive_links(scan_id, observed_at, local_interface, vlan_id,
		source_mac, chassis_id, port_id, management_address, ttl_seconds, frame_index, frame_hash, valid_until,
		source_artifact_id, protocol, attributes)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING id`,
		link.ScanID, ts(link.ObservedAt), link.LocalInterface, link.VLANID, link.SourceMAC,
		link.ChassisID, link.PortID, link.ManagementAddress, link.TTLSeconds, link.FrameIndex, link.FrameHash,
		ts(link.ValidUntil), artifact, protocol, attributes).Scan(&id)
	if err != nil {
		return err
	}
	if len(source) > 0 {
		if _, err := tx.ExecContext(ctx, `INSERT INTO passive_link_sources(link_id, artifact_id, source) VALUES (?, ?, ?)`,
			id, artifact, source); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) PassiveLinks(ctx context.Context) ([]PassiveLink, error) {
	links, _, err := s.passiveLinks(ctx, 0, time.Time{})
	return links, err
}

func (s *Store) passiveLinks(ctx context.Context, limit int, at time.Time) ([]PassiveLink, bool, error) {
	query := `SELECT p.id, p.scan_id, p.observed_at, p.valid_until, p.local_interface, p.vlan_id,
		p.source_mac, p.chassis_id, p.port_id, p.management_address, p.ttl_seconds, p.frame_index, p.frame_hash,
		p.source_artifact_id, p.protocol, p.attributes,
		COALESCE((SELECT e.to_identity FROM identity_membership_events e
			WHERE e.address = p.management_address AND e.observed_at <= p.observed_at
			ORDER BY e.observed_at DESC, e.id DESC LIMIT 1), '')
		FROM passive_links p`
	args := []any{}
	if !at.IsZero() {
		query += ` WHERE (p.ttl_seconds > 0 AND p.observed_at <= ? AND p.valid_until > ?)
			OR (p.ttl_seconds = 0 AND p.observed_at = ?)`
		args = append(args, ts(at), ts(at), ts(at))
	}
	query += ` ORDER BY p.observed_at DESC, p.id DESC`
	if limit > 0 {
		query += ` LIMIT ?`
		args = append(args, limit+1)
	}
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, false, err
	}
	out := []PassiveLink{}
	truncated := false
	for rows.Next() {
		var link PassiveLink
		var observed, until, artifact, attributes string
		if err := rows.Scan(&link.ID, &link.ScanID, &observed, &until, &link.LocalInterface, &link.VLANID, &link.SourceMAC,
			&link.ChassisID, &link.PortID, &link.ManagementAddress, &link.TTLSeconds, &link.FrameIndex, &link.FrameHash,
			&artifact, &link.Protocol, &attributes, &link.IdentityID); err != nil {
			rows.Close()
			return nil, false, err
		}
		if limit > 0 && len(out) == limit {
			truncated = true
			break
		}
		if attributes != "" {
			if err := json.Unmarshal([]byte(attributes), &link.Attributes); err != nil {
				rows.Close()
				return nil, false, fmt.Errorf("passive link %d attributes: %w", link.ID, err)
			}
		}
		link.ObservedAt, link.ValidUntil = parseTS(observed), parseTS(until)
		link.Validity = "point_unknown_ttl"
		if link.FrameHash != "" && link.TTLSeconds > 0 {
			link.Validity = "advertised_ttl"
		}
		link.EvidenceStatus = "legacy_unavailable"
		if link.FrameHash != "" {
			link.EvidenceStatus = "hash_only"
		}
		if artifact != "" {
			schema := neighborFrameSchema
			if link.Protocol == "lldp" {
				schema = lldpFrameSchema
			}
			link.Source = &observe.SourceRef{Owner: "next-gen", SourceSchema: schema,
				ArtifactID: artifact, RunID: link.ScanID}
			link.EvidenceStatus = "retained"
		}
		out = append(out, link)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, false, err
	}
	return out, truncated, nil
}
