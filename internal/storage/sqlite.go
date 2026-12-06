// Package storage keeps scans, observations, evidence and packet references
// in a standalone SQLite database. It uses a cgo-free driver so every release
// target can open the same file. Writes happen on the pipeline's consumer,
// never on a packet receive worker.
package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/matusso/nyxr/internal/config"
	"github.com/matusso/nyxr/internal/observe"
	"github.com/matusso/nyxr/internal/tlsrecord"
	_ "modernc.org/sqlite" // registers the "sqlite" driver
)

// timeFormat is fixed-width so text comparison orders timestamps.
const timeFormat = "2006-01-02T15:04:05.000000000Z"

func ts(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(timeFormat)
}

func parseTS(s string) time.Time {
	t, _ := time.Parse(timeFormat, s)
	return t
}

// migrations are applied in order, each in its own transaction. Never edit a
// released entry; append a new one.
var migrations = []string{
	`CREATE TABLE scans (
		id           TEXT PRIMARY KEY,
		schema       TEXT NOT NULL,
		profile      TEXT NOT NULL,
		started_at   TEXT NOT NULL,
		finished_at  TEXT NOT NULL DEFAULT '',
		status       TEXT NOT NULL,
		error        TEXT NOT NULL DEFAULT '',
		targets      INTEGER NOT NULL DEFAULT 0,
		observations INTEGER NOT NULL DEFAULT 0,
		services     INTEGER NOT NULL DEFAULT 0,
		capture      TEXT NOT NULL DEFAULT ''
	);
	CREATE INDEX scans_started ON scans(started_at);
	CREATE TABLE assets (
		id         INTEGER PRIMARY KEY,
		address    TEXT NOT NULL UNIQUE,
		first_seen TEXT NOT NULL,
		last_seen  TEXT NOT NULL
	);
	CREATE TABLE observations (
		id          INTEGER PRIMARY KEY,
		scan_id     TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
		asset_id    INTEGER NOT NULL REFERENCES assets(id),
		kind        TEXT NOT NULL,
		observed_at TEXT NOT NULL,
		transport   TEXT NOT NULL,
		port        INTEGER NOT NULL,
		state       TEXT NOT NULL,
		confidence  INTEGER NOT NULL,
		reason      TEXT NOT NULL,
		probe       TEXT NOT NULL,
		service     TEXT NOT NULL,
		product     TEXT NOT NULL,
		version     TEXT NOT NULL,
		fingerprint TEXT NOT NULL,
		record      TEXT NOT NULL
	);
	CREATE INDEX observations_scan ON observations(scan_id);
	CREATE INDEX observations_asset_port ON observations(asset_id, transport, port, observed_at);
	CREATE TABLE evidence (
		id             INTEGER PRIMARY KEY,
		observation_id INTEGER NOT NULL REFERENCES observations(id) ON DELETE CASCADE,
		seq            INTEGER NOT NULL,
		probe          TEXT NOT NULL,
		layer          TEXT NOT NULL,
		started_at     TEXT NOT NULL,
		duration_ns    INTEGER NOT NULL,
		request        BLOB,
		response       BLOB,
		truncated      INTEGER NOT NULL,
		matched        TEXT NOT NULL,
		error          TEXT NOT NULL
	);
	CREATE INDEX evidence_observation ON evidence(observation_id, seq);
	CREATE INDEX evidence_unmatched ON evidence(matched) WHERE matched = '';
	CREATE TABLE packet_flows (
		id        INTEGER PRIMARY KEY,
		scan_id   TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
		asset_id  INTEGER NOT NULL REFERENCES assets(id),
		transport TEXT NOT NULL,
		port      INTEGER NOT NULL,
		capture   TEXT NOT NULL,
		truncated INTEGER NOT NULL,
		UNIQUE (scan_id, asset_id, transport, port)
	);
	CREATE TABLE packets (
		flow_id     INTEGER NOT NULL REFERENCES packet_flows(id) ON DELETE CASCADE,
		packet_id   INTEGER NOT NULL,
		captured_at TEXT NOT NULL,
		direction   TEXT NOT NULL,
		length      INTEGER NOT NULL,
		summary     TEXT NOT NULL,
		PRIMARY KEY (flow_id, packet_id)
	);`,
	`CREATE TABLE identity_assets (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		first_seen TEXT NOT NULL
	);
	CREATE TABLE identity_members (
		asset_id INTEGER PRIMARY KEY REFERENCES assets(id) ON DELETE CASCADE,
		identity_id INTEGER NOT NULL REFERENCES identity_assets(id)
	);
	CREATE INDEX identity_members_identity ON identity_members(identity_id);
	CREATE TABLE identity_signals (
		observation_id INTEGER NOT NULL REFERENCES observations(id) ON DELETE CASCADE,
		asset_id INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
		kind TEXT NOT NULL,
		value TEXT NOT NULL,
		observed_at TEXT NOT NULL,
		active INTEGER NOT NULL DEFAULT 1,
		PRIMARY KEY(observation_id, kind, value)
	);
	CREATE INDEX identity_signals_lookup ON identity_signals(kind, value);
	CREATE INDEX identity_signals_asset ON identity_signals(asset_id);
	INSERT INTO identity_assets(id, first_seen) SELECT id, first_seen FROM assets;
	INSERT INTO identity_members(asset_id, identity_id) SELECT id, id FROM assets;`,
	`CREATE TABLE identity_membership_events (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		address TEXT NOT NULL,
		from_identity TEXT NOT NULL DEFAULT '',
		to_identity TEXT NOT NULL DEFAULT '',
		cause TEXT NOT NULL,
		observed_at TEXT NOT NULL,
		recorded_at TEXT NOT NULL,
		scan_id TEXT NOT NULL DEFAULT ''
	);
	CREATE INDEX identity_membership_events_address ON identity_membership_events(address, id);
	INSERT INTO identity_membership_events(address, to_identity, cause, observed_at, recorded_at)
		SELECT a.address, printf('NYXR-%012X', m.identity_id), 'migration_baseline', a.last_seen,
			strftime('%Y-%m-%dT%H:%M:%f', 'now') || '000000Z'
		FROM identity_members m JOIN assets a ON a.id = m.asset_id;`,
	`CREATE TABLE identity_namespace (id INTEGER PRIMARY KEY CHECK(id = 1), value TEXT NOT NULL);
	INSERT INTO identity_namespace(id, value) VALUES (1, lower(hex(randomblob(16))));
	CREATE TABLE identity_clues (
		observation_id INTEGER NOT NULL REFERENCES observations(id) ON DELETE CASCADE,
		asset_id INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
		kind TEXT NOT NULL,
		value TEXT NOT NULL,
		observed_at TEXT NOT NULL,
		PRIMARY KEY(observation_id, kind, value)
	);
	CREATE INDEX identity_clues_lookup ON identity_clues(kind, value);`,
	`CREATE TABLE identity_reviews (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		address_a TEXT NOT NULL,
		address_b TEXT NOT NULL,
		decision TEXT NOT NULL CHECK(decision IN ('join', 'separate', 'clear')),
		note TEXT NOT NULL,
		decided_at TEXT NOT NULL,
		CHECK(address_a < address_b)
	);
	CREATE INDEX identity_reviews_pair ON identity_reviews(address_a, address_b, id);`,
	`CREATE TABLE passive_links (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
		observed_at TEXT NOT NULL,
		local_interface TEXT NOT NULL DEFAULT '',
		vlan_id INTEGER NOT NULL DEFAULT 0,
		source_mac TEXT NOT NULL,
		chassis_id TEXT NOT NULL,
		port_id TEXT NOT NULL,
		management_address TEXT NOT NULL DEFAULT ''
	);
	CREATE INDEX passive_links_chassis ON passive_links(chassis_id, observed_at);`,
	`CREATE TABLE observation_sources (
		observation_id INTEGER PRIMARY KEY REFERENCES observations(id) ON DELETE CASCADE,
		artifact_id TEXT NOT NULL,
		source BLOB NOT NULL
	);
	CREATE INDEX observation_sources_artifact ON observation_sources(artifact_id);
	ALTER TABLE packet_flows ADD COLUMN capture_artifact_id TEXT NOT NULL DEFAULT '';`,
	`CREATE TABLE topology_claims (
		observation_id INTEGER PRIMARY KEY REFERENCES observations(id) ON DELETE CASCADE,
		scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
		observed_at TEXT NOT NULL,
		interface_id TEXT NOT NULL,
		address TEXT NOT NULL,
		vlan_id INTEGER NOT NULL DEFAULT 0,
		source_artifact_id TEXT NOT NULL,
		source_kind TEXT NOT NULL
	);
	CREATE INDEX topology_claims_time ON topology_claims(observed_at, observation_id);
	CREATE INDEX topology_claims_address ON topology_claims(address, observed_at);
	CREATE INDEX topology_claims_interface ON topology_claims(interface_id);
	CREATE INDEX IF NOT EXISTS identity_membership_events_valid_time ON identity_membership_events(address, observed_at, id);
	ALTER TABLE passive_links ADD COLUMN ttl_seconds INTEGER NOT NULL DEFAULT 0;
	ALTER TABLE passive_links ADD COLUMN frame_index INTEGER NOT NULL DEFAULT 0;
	ALTER TABLE passive_links ADD COLUMN frame_hash TEXT NOT NULL DEFAULT '';
	ALTER TABLE passive_links ADD COLUMN valid_until TEXT NOT NULL DEFAULT '';
	ALTER TABLE passive_links ADD COLUMN source_artifact_id TEXT NOT NULL DEFAULT '';
	UPDATE passive_links SET valid_until = observed_at;
	CREATE TABLE passive_link_sources (
		link_id INTEGER PRIMARY KEY REFERENCES passive_links(id) ON DELETE CASCADE,
		artifact_id TEXT NOT NULL,
		source BLOB NOT NULL
	);
	CREATE INDEX passive_link_sources_artifact ON passive_link_sources(artifact_id);`,
	`CREATE TABLE topology_reviews (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		address TEXT NOT NULL,
		interface_id TEXT NOT NULL,
		vlan_id INTEGER NOT NULL DEFAULT 0,
		decision TEXT NOT NULL CHECK(decision IN ('join', 'separate')),
		valid_from TEXT NOT NULL,
		valid_until TEXT NOT NULL,
		note TEXT NOT NULL,
		decided_at TEXT NOT NULL,
		source_artifact_id TEXT NOT NULL,
		source BLOB NOT NULL,
		CHECK(valid_from < valid_until)
	);
	CREATE INDEX topology_reviews_time ON topology_reviews(valid_from, valid_until, id);
	CREATE INDEX topology_reviews_address ON topology_reviews(address, valid_from);`,
	// Replays never change the exchange they came from. source_scan_id is
	// provenance, not a foreign key, so a live run outlives a pruned original.
	`CREATE TABLE probe_runs (
		id                 TEXT PRIMARY KEY,
		mode               TEXT NOT NULL CHECK(mode IN ('offline', 'live')),
		created_at         TEXT NOT NULL,
		source_artifact_id TEXT NOT NULL,
		source_pointer     TEXT NOT NULL,
		source_scan_id     TEXT NOT NULL,
		definition_sha256  TEXT NOT NULL,
		definition         BLOB NOT NULL,
		status             TEXT NOT NULL,
		scan_id            TEXT REFERENCES scans(id) ON DELETE CASCADE,
		record             BLOB NOT NULL
	);
	CREATE INDEX probe_runs_source ON probe_runs(source_artifact_id, created_at);`,
	// latest_observations keeps the newest port and service observation for
	// each (asset, kind, transport, port), so inventory reads no longer rank
	// every stored observation. Triggers keep it exact on insert and on
	// delete (scan pruning cascades); the migration backfills it once.
	`CREATE TABLE latest_observations (
		asset_id       INTEGER NOT NULL,
		kind           TEXT NOT NULL,
		transport      TEXT NOT NULL,
		port           INTEGER NOT NULL,
		observation_id INTEGER NOT NULL,
		observed_at    TEXT NOT NULL,
		state          TEXT NOT NULL,
		PRIMARY KEY (asset_id, kind, transport, port)
	) WITHOUT ROWID;
	CREATE INDEX latest_observations_state ON latest_observations(kind, state, asset_id);
	INSERT INTO latest_observations(asset_id, kind, transport, port, observation_id, observed_at, state)
		SELECT asset_id, kind, transport, port, id, observed_at, state FROM (
			SELECT o.*, ROW_NUMBER() OVER (PARTITION BY o.asset_id, o.kind, o.transport, o.port ORDER BY o.observed_at DESC, o.id DESC) AS rn
			FROM observations o WHERE o.kind IN ('port', 'service'))
		WHERE rn = 1;
	CREATE TRIGGER observations_latest_insert AFTER INSERT ON observations WHEN NEW.kind IN ('port', 'service') BEGIN
		INSERT INTO latest_observations(asset_id, kind, transport, port, observation_id, observed_at, state)
			VALUES (NEW.asset_id, NEW.kind, NEW.transport, NEW.port, NEW.id, NEW.observed_at, NEW.state)
			ON CONFLICT(asset_id, kind, transport, port) DO UPDATE SET
				observation_id = excluded.observation_id, observed_at = excluded.observed_at, state = excluded.state
			WHERE excluded.observed_at > latest_observations.observed_at
				OR (excluded.observed_at = latest_observations.observed_at AND excluded.observation_id > latest_observations.observation_id);
	END;
	CREATE TRIGGER observations_latest_delete AFTER DELETE ON observations WHEN OLD.kind IN ('port', 'service') BEGIN
		DELETE FROM latest_observations WHERE asset_id = OLD.asset_id AND kind = OLD.kind
			AND transport = OLD.transport AND port = OLD.port AND observation_id = OLD.id;
		INSERT OR IGNORE INTO latest_observations(asset_id, kind, transport, port, observation_id, observed_at, state)
			SELECT asset_id, kind, transport, port, id, observed_at, state FROM observations
			WHERE asset_id = OLD.asset_id AND kind = OLD.kind AND transport = OLD.transport AND port = OLD.port
			ORDER BY observed_at DESC, id DESC LIMIT 1;
	END;`,
	fleetMigration,
	// Lineage export joins every observation to the attempt that delivered it.
	`CREATE INDEX fleet_attempts_scan ON fleet_attempts(scan_id) WHERE scan_id <> '';`,
	// name labels a scan (address ranges repeat across networks); scope is
	// the planned coverage as JSON, empty for imports and older scans.
	`ALTER TABLE scans ADD COLUMN name TEXT NOT NULL DEFAULT '';
	ALTER TABLE scans ADD COLUMN scope TEXT NOT NULL DEFAULT '';`,
	networksMigration,
	// Passive links carry every link-layer discovery protocol, not only LLDP.
	`ALTER TABLE passive_links ADD COLUMN protocol TEXT NOT NULL DEFAULT 'lldp';
	ALTER TABLE passive_links ADD COLUMN attributes TEXT NOT NULL DEFAULT '';
	CREATE INDEX passive_links_protocol ON passive_links(protocol, observed_at);`,
}

// Store is safe for concurrent use.
type Store struct{ db *sql.DB }

// Open creates or upgrades the database at path.
func Open(ctx context.Context, path string) (*Store, error) {
	return OpenNotify(ctx, path, nil)
}

// OpenNotify is Open with a callback invoked before an existing database is
// upgraded. Upgrades backfill every stored observation, which can take
// minutes on a large database.
func OpenNotify(ctx context.Context, path string, upgrading func(from, to int)) (*Store, error) {
	if path == "" || strings.ContainsAny(path, "?#") {
		return nil, errors.New("database path is required and must not contain '?' or '#'")
	}
	q := url.Values{}
	for _, p := range []string{"foreign_keys(1)", "busy_timeout(5000)", "journal_mode(WAL)", "synchronous(NORMAL)"} {
		q.Add("_pragma", p)
	}
	db, err := sql.Open("sqlite", "file:"+path+"?"+q.Encode())
	if err != nil {
		return nil, err
	}
	s := &Store{db: db}
	if err := s.migrate(ctx, upgrading); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error { return s.db.Close() }

// SchemaVersion is the number of applied migrations.
func (s *Store) SchemaVersion(ctx context.Context) (int, error) {
	var v int
	err := s.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&v)
	return v, err
}

func (s *Store) migrate(ctx context.Context, upgrading func(from, to int)) error {
	if _, err := s.db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)`); err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	current, err := s.SchemaVersion(ctx)
	if err != nil {
		return err
	}
	if current > len(migrations) {
		return fmt.Errorf("database schema version %d is newer than this nyxr (%d)", current, len(migrations))
	}
	if upgrading != nil && current > 0 && current < len(migrations) {
		upgrading(current, len(migrations))
	}
	for v := current + 1; v <= len(migrations); v++ {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, migrations[v-1]); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("migration %d: %w", v, err)
		}
		// Replay older observations only after all identity tables are present.
		if v == 5 && current < 2 {
			if err := backfillIdentity(ctx, tx); err != nil {
				_ = tx.Rollback()
				return fmt.Errorf("migration %d identity backfill: %w", v, err)
			}
		}
		if v == 4 {
			if err := backfillIdentityClues(ctx, tx); err != nil {
				_ = tx.Rollback()
				return fmt.Errorf("migration %d clue backfill: %w", v, err)
			}
		}
		if v == 7 {
			if err := backfillSources(ctx, tx); err != nil {
				_ = tx.Rollback()
				return fmt.Errorf("migration %d sources: %w", v, err)
			}
		}
		if v == 8 {
			if err := backfillTopologyClaims(ctx, tx); err != nil {
				_ = tx.Rollback()
				return fmt.Errorf("migration %d topology backfill: %w", v, err)
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations(version, applied_at) VALUES (?, ?)`, v, ts(time.Now())); err != nil {
			_ = tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

// BeginScan records a running scan.
func (s *Store) BeginScan(ctx context.Context, scan observe.Scan) error {
	return beginScan(ctx, s.db, scan)
}

// execer is satisfied by *sql.DB and *sql.Tx.
type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func beginScan(ctx context.Context, db execer, scan observe.Scan) error {
	if scan.Name == "" { // imports and replays are named too
		scan.Name = observe.NewScanName()
	}
	var scope string
	if scan.Scope != nil {
		b, err := json.Marshal(scan.Scope)
		if err != nil {
			return err
		}
		scope = string(b)
	}
	_, err := db.ExecContext(ctx, `INSERT INTO scans(id, schema, profile, started_at, status, targets, name, scope) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		scan.ID, observe.SchemaVersion, scan.Profile, ts(scan.Started), scan.Status, scan.Targets, scan.Name, scope)
	return err
}

// FinishScan stores the final summary.
func (s *Store) FinishScan(ctx context.Context, scan observe.Scan) error {
	return finishScan(ctx, s.db, scan)
}

func finishScan(ctx context.Context, db execer, scan observe.Scan) error {
	var capture string
	if scan.Capture != nil {
		b, err := json.Marshal(scan.Capture)
		if err != nil {
			return err
		}
		capture = string(b)
	}
	res, err := db.ExecContext(ctx, `UPDATE scans SET finished_at = ?, status = ?, error = ?, observations = ?, services = ?, capture = ? WHERE id = ?`,
		ts(scan.Finished), scan.Status, scan.Error, scan.Observations, scan.Services, capture, scan.ID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return fmt.Errorf("scan %s not found", scan.ID)
	}
	return nil
}

// AddObservations stores a batch in one transaction. Evidence goes to its own
// table so unmatched responses can be queried for signature work.
func (s *Store) AddObservations(ctx context.Context, batch []observe.Observation) error {
	if len(batch) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := addObservationsTx(ctx, tx, batch); err != nil {
		return err
	}
	return tx.Commit()
}

func addObservationsTx(ctx context.Context, tx *sql.Tx, batch []observe.Observation) error {
	obsStmt, err := tx.PrepareContext(ctx, `INSERT INTO observations(scan_id, asset_id, kind, observed_at, transport, port, state, confidence, reason, probe, service, product, version, fingerprint, record)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer obsStmt.Close()
	evStmt, err := tx.PrepareContext(ctx, `INSERT INTO evidence(observation_id, seq, probe, layer, started_at, duration_ns, request, response, truncated, matched, error)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer evStmt.Close()
	for _, o := range batch {
		if o.ScanID == "" {
			return errors.New("observation has no scan ID")
		}
		o.Stamp(o.ScanID)
		assetID, err := upsertAsset(ctx, tx, o.Target, o.Timestamp)
		if err != nil {
			return err
		}
		record := o
		record.Evidence = nil
		body, err := json.Marshal(record)
		if err != nil {
			return err
		}
		res, err := obsStmt.ExecContext(ctx, o.ScanID, assetID, o.Kind, ts(o.Timestamp), o.Transport, o.Port, o.State, o.Confidence,
			o.Reason, o.Probe, o.Service, o.Product, o.Version, o.Fingerprint, string(body))
		if err != nil {
			return err
		}
		id, err := res.LastInsertId()
		if err != nil {
			return err
		}
		if o.ID == "" {
			if err := setStoredObservationID(ctx, tx, id, &o); err != nil {
				return err
			}
		}
		source, err := o.Seal()
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO observation_sources(observation_id, artifact_id, source) VALUES (?, ?, ?)`, id, o.Source.ArtifactID, source); err != nil {
			return err
		}
		if err := resolveIdentity(ctx, tx, id, assetID, o); err != nil {
			return err
		}
		if err := storeIdentityClues(ctx, tx, id, assetID, o); err != nil {
			return err
		}
		if err := storeTopologyClaim(ctx, tx, id, o); err != nil {
			return err
		}
		for i, ev := range o.Evidence {
			if _, err := evStmt.ExecContext(ctx, id, i, ev.Probe, ev.Layer, ts(ev.Started), int64(ev.Duration), ev.Request, ev.Response,
				ev.Truncated, ev.Matched, ev.Error); err != nil {
				return err
			}
		}
	}
	return nil
}

func upsertAsset(ctx context.Context, tx *sql.Tx, addr netip.Addr, seen time.Time) (int64, error) {
	var id int64
	err := tx.QueryRowContext(ctx, `INSERT INTO assets(address, first_seen, last_seen) VALUES (?, ?, ?)
		ON CONFLICT(address) DO UPDATE SET
			first_seen = min(first_seen, excluded.first_seen),
			last_seen = max(last_seen, excluded.last_seen)
		RETURNING id`, addr.String(), ts(seen), ts(seen)).Scan(&id)
	if err != nil {
		return 0, err
	}
	var identityID int64
	err = tx.QueryRowContext(ctx, `SELECT identity_id FROM identity_members WHERE asset_id = ?`, id).Scan(&identityID)
	if errors.Is(err, sql.ErrNoRows) {
		var res sql.Result
		res, err = tx.ExecContext(ctx, `INSERT INTO identity_assets(first_seen) VALUES (?)`, ts(seen))
		if err != nil {
			return 0, err
		}
		identityID, err = res.LastInsertId()
		if err != nil {
			return 0, err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO identity_members(asset_id, identity_id) VALUES (?, ?)`, id, identityID)
		if err == nil {
			err = recordIdentityEvent(ctx, tx, id, 0, identityID, "first_observed", seen, "")
		}
	}
	return id, err
}

// AddPacketEvidence stores the capture index for a scan.
func (s *Store) AddPacketEvidence(ctx context.Context, batch []observe.PacketEvidence) error {
	if len(batch) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := addPacketEvidenceTx(ctx, tx, batch); err != nil {
		return err
	}
	return tx.Commit()
}

func addPacketEvidenceTx(ctx context.Context, tx *sql.Tx, batch []observe.PacketEvidence) error {
	for _, pe := range batch {
		seen := time.Now()
		if len(pe.Packets) > 0 {
			seen = pe.Packets[0].Timestamp
		}
		assetID, err := upsertAsset(ctx, tx, pe.Target, seen)
		if err != nil {
			return err
		}
		var flowID int64
		if err := tx.QueryRowContext(ctx, `INSERT INTO packet_flows(scan_id, asset_id, transport, port, capture, truncated, capture_artifact_id) VALUES (?, ?, ?, ?, ?, ?, ?) RETURNING id`,
			pe.ScanID, assetID, pe.Transport, pe.Port, pe.Capture, pe.Truncated, pe.CaptureArtifactID).Scan(&flowID); err != nil {
			return err
		}
		for _, p := range pe.Packets {
			if _, err := tx.ExecContext(ctx, `INSERT INTO packets(flow_id, packet_id, captured_at, direction, length, summary) VALUES (?, ?, ?, ?, ?, ?)`,
				flowID, p.ID, ts(p.Timestamp), p.Direction, p.Length, p.Summary); err != nil {
				return err
			}
		}
	}
	return nil
}

const scanColumns = `id, schema, profile, started_at, finished_at, status, error, targets, observations, services, capture, name, scope`

// ScanCount returns the full history size without loading scan records.
func (s *Store) ScanCount(ctx context.Context) (int, error) {
	var count int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM scans`).Scan(&count)
	return count, err
}

// Scans lists the newest scans first.
func (s *Store) Scans(ctx context.Context, limit int) ([]observe.Scan, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+scanColumns+` FROM scans ORDER BY started_at DESC, id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []observe.Scan
	for rows.Next() {
		sc, err := scanRow(rows)
		if err != nil {
			return nil, err
		}
		sc.Scope = nil // a port list per row would bloat listings; Scan returns it
		out = append(out, sc)
	}
	return out, rows.Err()
}

// Scan returns one scan summary; ok is false when id is unknown.
func (s *Store) Scan(ctx context.Context, id string) (sc observe.Scan, ok bool, err error) {
	sc, err = scanRow(s.db.QueryRowContext(ctx, `SELECT `+scanColumns+` FROM scans WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return observe.Scan{}, false, nil
	}
	return sc, err == nil, err
}

func scanRow(row interface{ Scan(...any) error }) (observe.Scan, error) {
	var sc observe.Scan
	var started, finished, capture, scope string
	if err := row.Scan(&sc.ID, &sc.Schema, &sc.Profile, &started, &finished, &sc.Status, &sc.Error, &sc.Targets, &sc.Observations, &sc.Services, &capture, &sc.Name, &scope); err != nil {
		return sc, err
	}
	if scope != "" {
		sc.Scope = new(observe.ScanScope)
		if err := json.Unmarshal([]byte(scope), sc.Scope); err != nil {
			return sc, err
		}
	}
	sc.Kind, sc.Started, sc.Finished = observe.KindScan, parseTS(started), parseTS(finished)
	if capture != "" {
		sc.Capture = new(observe.CaptureStats)
		if err := json.Unmarshal([]byte(capture), sc.Capture); err != nil {
			return sc, err
		}
	}
	return sc, nil
}

// Filter selects observations. Zero fields match everything.
type Filter struct {
	// ObservationID is the row number of a store:<namespace>/<n> ID.
	ObservationID int64
	ScanID        string
	Address       netip.Addr
	Kind          string
	Transport     string
	Port          uint16
	Service       string
	// Unknown selects observations with an unknown fingerprint.
	Unknown bool
	Limit   int
}

// Observations returns matching records, oldest first, with evidence.
func (s *Store) Observations(ctx context.Context, f Filter) ([]observe.Observation, error) {
	var where []string
	var args []any
	add := func(clause string, v any) { where = append(where, clause); args = append(args, v) }
	if f.ObservationID != 0 {
		add("o.id = ?", f.ObservationID)
	}
	if f.ScanID != "" {
		add("o.scan_id = ?", f.ScanID)
	}
	if f.Address.IsValid() {
		add("a.address = ?", f.Address.String())
	}
	if f.Kind != "" {
		add("o.kind = ?", f.Kind)
	}
	if f.Transport != "" {
		add("o.transport = ?", f.Transport)
	}
	if f.Port != 0 {
		add("o.port = ?", f.Port)
	}
	if f.Service != "" {
		add("o.service = ?", f.Service)
	}
	if f.Unknown {
		add("o.fingerprint = ?", observe.FingerprintUnknown)
	}
	query := `SELECT o.id, COALESCE(src.source, o.record), COALESCE(src.artifact_id, '') FROM observations o JOIN assets a ON a.id = o.asset_id
		LEFT JOIN observation_sources src ON src.observation_id = o.id`
	if len(where) > 0 {
		query += " WHERE " + strings.Join(where, " AND ")
	}
	limit := f.Limit
	if limit <= 0 {
		limit = 10000
	}
	query += " ORDER BY o.observed_at, o.id LIMIT ?"
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	var ids []int64
	var sourced []bool
	var out []observe.Observation
	for rows.Next() {
		var id int64
		var body, artifactID string
		if err := rows.Scan(&id, &body, &artifactID); err != nil {
			rows.Close()
			return nil, err
		}
		var o observe.Observation
		if artifactID != "" {
			o, err = observe.ReadSource([]byte(body), artifactID)
		} else {
			err = json.Unmarshal([]byte(body), &o)
		}
		if err != nil {
			rows.Close()
			return nil, fmt.Errorf("observation %d: %w", id, err)
		}
		sourced = append(sourced, artifactID != "")
		ids = append(ids, id)
		out = append(out, o)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i, id := range ids {
		if sourced[i] {
			continue
		}
		ev, err := s.evidence(ctx, id)
		if err != nil {
			return nil, err
		}
		out[i].Evidence = ev
	}
	return out, nil
}

func (s *Store) evidence(ctx context.Context, observationID int64) ([]observe.Evidence, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT probe, layer, started_at, duration_ns, request, response, truncated, matched, error
		FROM evidence WHERE observation_id = ? ORDER BY seq`, observationID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []observe.Evidence
	for rows.Next() {
		var ev observe.Evidence
		var started string
		var duration int64
		if err := rows.Scan(&ev.Probe, &ev.Layer, &started, &duration, &ev.Request, &ev.Response, &ev.Truncated, &ev.Matched, &ev.Error); err != nil {
			return nil, err
		}
		ev.Started, ev.Duration = parseTS(started), time.Duration(duration)
		ev.Decoded = tlsrecord.Decode(ev.Response) // derived, so not stored
		out = append(out, ev)
	}
	return out, rows.Err()
}

// PacketEvidence returns the capture index for one scan, optionally narrowed
// to one address.
func (s *Store) PacketEvidence(ctx context.Context, scanID string, addr netip.Addr) ([]observe.PacketEvidence, error) {
	query := `SELECT f.id, a.address, f.transport, f.port, f.capture, f.truncated, f.capture_artifact_id FROM packet_flows f JOIN assets a ON a.id = f.asset_id WHERE f.scan_id = ?`
	args := []any{scanID}
	if addr.IsValid() {
		query += " AND a.address = ?"
		args = append(args, addr.String())
	}
	query += " ORDER BY f.id"
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	var flows []int64
	var out []observe.PacketEvidence
	for rows.Next() {
		var id int64
		var address string
		pe := observe.PacketEvidence{Schema: observe.SchemaVersion, Kind: observe.KindPacketEvidence, ScanID: scanID}
		if err := rows.Scan(&id, &address, &pe.Transport, &pe.Port, &pe.Capture, &pe.Truncated, &pe.CaptureArtifactID); err != nil {
			rows.Close()
			return nil, err
		}
		pe.Target, _ = netip.ParseAddr(address)
		flows = append(flows, id)
		out = append(out, pe)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i, id := range flows {
		prow, err := s.db.QueryContext(ctx, `SELECT packet_id, captured_at, direction, length, summary FROM packets WHERE flow_id = ? ORDER BY packet_id`, id)
		if err != nil {
			return nil, err
		}
		for prow.Next() {
			var p observe.Packet
			var at string
			if err := prow.Scan(&p.ID, &at, &p.Direction, &p.Length, &p.Summary); err != nil {
				prow.Close()
				return nil, err
			}
			p.Timestamp = parseTS(at)
			out[i].Packets = append(out[i].Packets, p)
		}
		prow.Close()
		if err := prow.Err(); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// PortSummary is the latest known state of one port of an asset.
type PortSummary struct {
	Transport  string    `json:"transport"`
	Port       uint16    `json:"port"`
	State      string    `json:"state"`
	Service    string    `json:"service,omitempty"`
	Product    string    `json:"product,omitempty"`
	Version    string    `json:"version,omitempty"`
	ScanID     string    `json:"scan_id"`
	ObservedAt time.Time `json:"observed_at"`
}

// Asset is the durable view of one address across scans.
type Asset struct {
	IdentityID string        `json:"identity_id"`
	Address    netip.Addr    `json:"address"`
	FirstSeen  time.Time     `json:"first_seen"`
	LastSeen   time.Time     `json:"last_seen"`
	Ports      []PortSummary `json:"ports,omitempty"`
}

// PortFilter selects which ports an inventory read attaches to each address.
type PortFilter int

const (
	AllPorts  PortFilter = iota // every port with its latest state
	OpenPorts                   // only ports whose latest state is open
	NoPorts                     // addresses only
)

// Assets returns every address with the latest discovery state of each port,
// merged with the latest service identity for that port.
func (s *Store) Assets(ctx context.Context) ([]Asset, error) {
	return s.AssetsWith(ctx, AllPorts, false)
}

// AssetsWith reads the inventory from latest_observations. With openOnly,
// addresses without an open port are left out (as OpenOnly does).
func (s *Store) AssetsWith(ctx context.Context, ports PortFilter, openOnly bool) ([]Asset, error) {
	var q string
	switch {
	case ports == NoPorts:
		q = `SELECT m.identity_id, a.address, a.first_seen, a.last_seen, NULL, NULL, NULL, NULL, NULL, '', '', ''
			FROM assets a JOIN identity_members m ON m.asset_id = a.id`
		if openOnly {
			q += ` WHERE EXISTS (SELECT 1 FROM latest_observations l WHERE l.asset_id = a.id AND l.kind = 'port' AND l.state = 'open')`
		}
		q += ` ORDER BY a.address`
	default:
		join, where := `LEFT JOIN`, ``
		if ports == OpenPorts || openOnly {
			where = ` AND lp.state = 'open'`
		}
		if openOnly {
			join = `JOIN` // drop addresses without an open port
		}
		q = `SELECT m.identity_id, a.address, a.first_seen, a.last_seen, lp.transport, lp.port, lp.state, p.scan_id, lp.observed_at,
				COALESCE(sv.service, ''), COALESCE(sv.product, ''), COALESCE(sv.version, '')
			FROM assets a JOIN identity_members m ON m.asset_id = a.id
			` + join + ` latest_observations lp ON lp.asset_id = a.id AND lp.kind = 'port'` + where + `
			LEFT JOIN observations p ON p.id = lp.observation_id
			LEFT JOIN latest_observations ls ON ls.asset_id = a.id AND ls.kind = 'service' AND ls.transport = lp.transport
				AND ls.port = lp.port AND ls.observed_at >= lp.observed_at
			LEFT JOIN observations sv ON sv.id = ls.observation_id
			ORDER BY a.address, lp.transport, lp.port`
	}
	rows, err := s.db.QueryContext(ctx, q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Asset
	for rows.Next() {
		var identityID int64
		var address, first, last string
		var transport, state, scanID, observed sql.NullString
		var port sql.NullInt64
		var ps PortSummary
		if err := rows.Scan(&identityID, &address, &first, &last, &transport, &port, &state, &scanID, &observed, &ps.Service, &ps.Product, &ps.Version); err != nil {
			return nil, err
		}
		addr, _ := netip.ParseAddr(address)
		if len(out) == 0 || out[len(out)-1].Address != addr {
			out = append(out, Asset{IdentityID: identityName(identityID), Address: addr, FirstSeen: parseTS(first), LastSeen: parseTS(last)})
		}
		if transport.Valid {
			ps.Transport, ps.Port, ps.State, ps.ScanID, ps.ObservedAt = transport.String, uint16(port.Int64), state.String, scanID.String, parseTS(observed.String)
			out[len(out)-1].Ports = append(out[len(out)-1].Ports, ps)
		}
	}
	return out, rows.Err()
}

// Inventory counts stored hosts, ports whose latest state is open, and those
// open ports with an identified service, without materializing assets.
func (s *Store) Inventory(ctx context.Context) (hosts, open, services int, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT
		(SELECT COUNT(*) FROM assets a JOIN identity_members m ON m.asset_id = a.id),
		(SELECT COUNT(*) FROM latest_observations lp JOIN identity_members m ON m.asset_id = lp.asset_id
			WHERE lp.kind = 'port' AND lp.state = 'open'),
		(SELECT COUNT(*) FROM latest_observations lp JOIN identity_members m ON m.asset_id = lp.asset_id
			JOIN latest_observations ls ON ls.asset_id = lp.asset_id AND ls.kind = 'service' AND ls.transport = lp.transport
				AND ls.port = lp.port AND ls.observed_at >= lp.observed_at
			JOIN observations sv ON sv.id = ls.observation_id
			WHERE lp.kind = 'port' AND lp.state = 'open' AND sv.service != '')`).Scan(&hosts, &open, &services)
	return
}

// Retention selects scans to delete. Zero fields keep everything.
type Retention struct {
	OlderThan time.Duration // delete scans started before now minus this
	KeepLast  int           // always keep at most this many newest scans
}

// Prune deletes scans (and, by cascade, their observations, evidence and
// packet index) according to r, then removes assets nothing refers to. The
// pcapng files themselves are left on disk for the operator to manage.
func (s *Store) Prune(ctx context.Context, r Retention, now time.Time) (int, error) {
	if r.OlderThan < 0 || r.KeepLast < 0 {
		return 0, errors.New("retention values must be nonnegative")
	}
	if r.OlderThan == 0 && r.KeepLast == 0 {
		return 0, nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	deleted := 0
	if r.OlderThan > 0 {
		res, err := tx.ExecContext(ctx, `DELETE FROM scans WHERE started_at < ?`, ts(now.Add(-r.OlderThan)))
		if err != nil {
			return 0, err
		}
		n, _ := res.RowsAffected()
		deleted += int(n)
	}
	if r.KeepLast > 0 {
		res, err := tx.ExecContext(ctx, `DELETE FROM scans WHERE id NOT IN (SELECT id FROM scans ORDER BY started_at DESC, id DESC LIMIT ?)`, r.KeepLast)
		if err != nil {
			return 0, err
		}
		n, _ := res.RowsAffected()
		deleted += int(n)
	}
	// Live runs cascade with their own scan. An offline run only describes
	// retained evidence, so it goes when its source scan goes.
	if r.OlderThan > 0 {
		if _, err := tx.ExecContext(ctx, `DELETE FROM probe_runs WHERE created_at < ?`, ts(now.Add(-r.OlderThan))); err != nil {
			return 0, err
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM probe_runs WHERE scan_id IS NULL AND source_scan_id NOT IN (SELECT id FROM scans)`); err != nil {
		return 0, err
	}
	removed, err := tx.QueryContext(ctx, `SELECT m.asset_id, m.identity_id FROM identity_members m
		WHERE m.asset_id NOT IN (SELECT asset_id FROM observations)
		AND m.asset_id NOT IN (SELECT asset_id FROM packet_flows)`)
	if err != nil {
		return 0, err
	}
	type removal struct{ assetID, identityID int64 }
	var removals []removal
	for removed.Next() {
		var item removal
		if err := removed.Scan(&item.assetID, &item.identityID); err != nil {
			removed.Close()
			return 0, err
		}
		removals = append(removals, item)
	}
	err = removed.Err()
	removed.Close()
	if err != nil {
		return 0, err
	}
	for _, item := range removals {
		if err := recordIdentityEvent(ctx, tx, item.assetID, item.identityID, 0, "retention_removed", now, ""); err != nil {
			return 0, err
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM assets WHERE id NOT IN (SELECT asset_id FROM observations) AND id NOT IN (SELECT asset_id FROM packet_flows)`); err != nil {
		return 0, err
	}
	if err := splitPrunedIdentities(ctx, tx, now); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM identity_assets WHERE id NOT IN (SELECT identity_id FROM identity_members)`); err != nil {
		return 0, err
	}
	return deleted, tx.Commit()
}

// OpenOnly returns a copy of assets keeping only open ports, and only the
// addresses that still have one. Ports a scan tested and found closed or
// filtered are dropped.
func OpenOnly(assets []Asset) []Asset {
	out := make([]Asset, 0, len(assets))
	for _, a := range assets {
		var ports []PortSummary
		for _, p := range a.Ports {
			if p.State == "open" {
				ports = append(ports, p)
			}
		}
		if len(ports) > 0 {
			a.Ports = ports
			out = append(out, a)
		}
	}
	return out
}

// KnownOpen lists every port whose latest stored state is open, for a
// known-open rescan.
func (s *Store) KnownOpen(ctx context.Context) ([]config.KnownPort, error) {
	assets, err := s.AssetsWith(ctx, OpenPorts, true)
	if err != nil {
		return nil, err
	}
	var out []config.KnownPort
	for _, a := range assets {
		for _, p := range a.Ports {
			out = append(out, config.KnownPort{Address: a.Address, Transport: p.Transport, Port: p.Port})
		}
	}
	return out, nil
}
