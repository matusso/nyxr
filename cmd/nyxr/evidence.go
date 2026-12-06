package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"time"

	"github.com/matusso/nyxr/internal/config"
	"github.com/matusso/nyxr/internal/inventory"
	"github.com/matusso/nyxr/internal/nmapdb"
	"github.com/matusso/nyxr/internal/observe"
	"github.com/matusso/nyxr/internal/packetio"
	"github.com/matusso/nyxr/internal/pipeline"
	"github.com/matusso/nyxr/internal/storage"
	"github.com/matusso/nyxr/internal/ui"
)

// optionalBool distinguishes an absent flag from an explicit false.
type optionalBool struct{ value *bool }

func (b *optionalBool) String() string {
	if b == nil || b.value == nil {
		return ""
	}
	return strconv.FormatBool(*b.value)
}

func (b *optionalBool) Set(s string) error {
	v, err := strconv.ParseBool(s)
	if err != nil {
		return err
	}
	b.value = &v
	return nil
}

func (b *optionalBool) IsBoolFlag() bool { return true }

// stageFlags are the scan flags for Phase 3 stages: deep service probes,
// packet evidence and storage.
type stageFlags struct {
	service             optionalBool
	serviceProbes       *string
	serviceFallback     *string
	serviceTimeout      *time.Duration
	serviceWorkers      *int
	serviceRate         *int
	nmapProbes          *string
	protocolDefinitions *string
	tlsProfiles         *string
	nseScripts          *string
	nseTimeout          *time.Duration
	pcapng              *string
	pcapngMaxMB         *int
	db                  dbFlags
	fingerprint         *bool
}

func addStageFlags(fs *flag.FlagSet) *stageFlags {
	s := &stageFlags{}
	fs.Var(&s.service, "service", "run deep service probes on open TCP ports")
	s.serviceProbes = fs.String("service-probes", "", "comma list of banner, ssh, tls, http, dns, socks, modbus, ethernetip, s7, opcua, database")
	s.serviceFallback = fs.String("service-fallback", "", "probes for unhinted silent ports, or none")
	s.serviceTimeout = fs.Duration("service-timeout", 0, "upper bound for each service probe")
	s.serviceWorkers = fs.Int("service-workers", -1, "concurrent service probe workers")
	s.serviceRate = fs.Int("service-rate", -1, "new service connections per second (0 unlimited)")
	s.nmapProbes = fs.String("nmap-service-probes", "", "import this nmap-service-probes file for banner matching")
	s.protocolDefinitions = fs.String("protocol-definitions", "", "comma-separated local Nyxr Protocol DSL files")
	s.tlsProfiles = fs.String("service-tls-profiles", "", "alternative TLS ClientHello profiles: tls13, tls12, legacy, no-sni, vhosts, all or none")
	s.nseScripts = fs.String("nse-scripts", "", "comma list of installed safe Nmap NSE scripts")
	s.nseTimeout = fs.Duration("nse-timeout", 0, "maximum Nmap NSE execution time per host (default 30s)")
	s.pcapng = fs.String("pcapng", "", "write packet evidence to this pcapng file")
	s.pcapngMaxMB = fs.Int("pcapng-max-mb", -1, "pcapng size budget in MiB (default 1024)")
	s.db = dbFlags{
		path: fs.String("db", "", "store results in this SQLite database (default ~/.nyxr/nyxr.db)"),
		off:  fs.Bool("no-db", false, "do not store results"),
	}
	s.fingerprint = fs.Bool("fingerprint", false, "classify devices from independent observations")
	return s
}

// overlay applies explicitly set stage flags to the request.
func (s *stageFlags) overlay(r *config.Request) error {
	if *s.serviceWorkers < -1 || *s.serviceRate < -1 || *s.serviceTimeout < 0 || *s.nseTimeout < 0 || *s.pcapngMaxMB < -1 {
		return errors.New("service workers, rate, timeout and pcapng size must be nonnegative")
	}
	if s.service.value != nil {
		r.Service = s.service.value
	}
	r.ServiceProbes = first(*s.serviceProbes, r.ServiceProbes)
	r.ServiceFallback = first(*s.serviceFallback, r.ServiceFallback)
	r.ServiceTimeout = first(timeoutText(*s.serviceTimeout), r.ServiceTimeout)
	r.ServiceWorkers = mergeInt(*s.serviceWorkers, r.ServiceWorkers)
	r.ServiceRate = mergeInt(*s.serviceRate, r.ServiceRate)
	r.NmapServiceProbes = first(*s.nmapProbes, r.NmapServiceProbes)
	r.ProtocolDefinitions = first(*s.protocolDefinitions, r.ProtocolDefinitions)
	r.ServiceTLSProfiles = first(*s.tlsProfiles, r.ServiceTLSProfiles)
	r.NSEScripts = first(*s.nseScripts, r.NSEScripts)
	r.NSETimeout = first(timeoutText(*s.nseTimeout), r.NSETimeout)
	r.PCAPNG = first(*s.pcapng, r.PCAPNG)
	r.PCAPNGMaxMB = mergeInt(*s.pcapngMaxMB, r.PCAPNGMaxMB)
	r.Fingerprint = r.Fingerprint || *s.fingerprint
	return nil
}

func emitStagePlan(out io.Writer, r config.Resolved, db string, asJSON bool, style *ui.Styler) error {
	plan := r.Plan()
	plan.DB = db
	if asJSON {
		return json.NewEncoder(out).Encode(plan)
	}
	if err := emitPlan(out, plan.Plan, false, style); err != nil {
		return err
	}
	key := func(k string) string { return style.Key(fmt.Sprintf("%-11s", k)) + " " }
	if p := plan.Service; p != nil {
		fallback := "none"
		if len(p.Fallback) > 0 {
			fallback = strings.Join(p.Fallback, ", ")
		}
		fmt.Fprintf(out, "%s%s %s\n", key("service"), strings.Join(p.Probes, ", "), style.Dim("(fallback "+fallback+")"))
		fmt.Fprintf(out, "%s%s\n", key("svc-timeout"), style.Dim(fmt.Sprintf("%s, %d workers, %s", p.Timeout, p.Workers, rateText(p.Rate))))
		if p.NmapProbes != "" {
			fmt.Fprintf(out, "%s%s\n", key("nmap-probes"), p.NmapProbes)
		}
		if len(p.ProtocolDefinitions) > 0 {
			fmt.Fprintf(out, "%s%s\n", key("protocol DSL"), strings.Join(p.ProtocolDefinitions, ", "))
		}
		if len(p.TLSProfiles) > 0 {
			fmt.Fprintf(out, "%s%s\n", key("tls-profiles"), strings.Join(p.TLSProfiles, ", "))
		}
	}
	if p := plan.NSE; p != nil {
		fmt.Fprintf(out, "%s%s %s\n", key("nse"), strings.Join(p.Scripts, ", "), style.Dim("(safe; "+p.Timeout+" per host)"))
	}
	if plan.PCAPNG != "" {
		fmt.Fprintf(out, "%s%s %s\n", key("pcapng"), plan.PCAPNG, style.Dim(fmt.Sprintf("(max %d MiB)", plan.PCAPNGMaxMB)))
	}
	if db != "" {
		fmt.Fprintf(out, "%s%s\n", key("db"), db)
	}
	if plan.Fingerprint {
		fmt.Fprintf(out, "%s%s\n", key("fingerprint"), style.Green("enabled"))
	}
	if plan.KnownOpen {
		fmt.Fprintf(out, "%s%s\n", key("known-open"), style.Dim("only ports the database last saw open"))
	}
	return nil
}

// runPipeline uses pipeline.FromResolved, the mapping the API also uses.
func runPipeline(out io.Writer, r config.Resolved, db string, open packetio.Opener, asJSON, openOnly bool, style *ui.Styler, tally *scanTally) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	opts := pipeline.FromResolved(r)
	opts.OpenLive = open
	opts.Sinks = append(opts.Sinks, progressSink{tally})
	if f := r.Service.NmapProbesFile; f != "" {
		nm, err := nmapdb.LoadFile(f)
		if err != nil {
			return fmt.Errorf("nmap-service-probes: %w", err)
		}
		opts.Nmap = nm
	}
	var display pipeline.Sink = pipeline.NewTextSink(out).WithStyle(style)
	if asJSON {
		display = pipeline.NewJSONSink(out)
	}
	if openOnly {
		display = pipeline.NewOpenOnlySink(display)
	}
	opts.Sinks = append(opts.Sinks, display)
	if db != "" {
		store, err := openStore(ctx, db)
		if err != nil {
			return err
		}
		defer store.Close()
		opts.Sinks = append(opts.Sinks, pipeline.NewStoreSink(ctx, store))
	}
	_, err := pipeline.Run(ctx, r.Config, opts)
	return err
}

// printDiff writes one line per change: + added, - removed, ~ changed,
// ? not observed. Unverified changes say why they prove nothing.
func printDiff(out io.Writer, diff storage.ScanDiff) error {
	side := func(s observe.Scan) string {
		return fmt.Sprintf("%s (%s)", s.ID, strings.Join(strings.Fields(s.Name+" "+s.Profile+" "+s.Status), ", "))
	}
	fmt.Fprintf(out, "%s  %s -> %s\n", diff.Version, side(diff.Before), side(diff.After))
	marks := map[string]string{"added": "+", "removed": "-", "changed": "~", "not_observed": "?"}
	for _, c := range diff.Changes {
		where := c.Address.String()
		if c.Port != 0 {
			where += fmt.Sprintf(" %s/%d", c.Transport, c.Port)
		}
		line := fmt.Sprintf("%s %-22s %-20s %s", marks[c.Change], where, c.Kind, c.Change)
		if c.Before != "" || c.After != "" {
			line += fmt.Sprintf("  %q -> %q", c.Before, c.After)
		}
		if c.Status == storage.DiffUnverified {
			line += "  [unverified: " + c.Reason + "]"
		} else if c.Reason != "" {
			line += "  [" + c.Reason + "]"
		}
		fmt.Fprintln(out, line)
	}
	if len(diff.Changes) == 0 {
		fmt.Fprintln(out, "no changes")
	}
	for _, l := range diff.Limitations {
		fmt.Fprintln(out, "limitation:", l)
	}
	return nil
}

func historyUsage(out io.Writer) {
	fmt.Fprint(out, `Usage: nyxr history [--db file] [flags]

Without a selector, list stored scans (newest first).

Flags:
  --db file            SQLite database written by nyxr scan (default ~/.nyxr/nyxr.db)
  --scan id            print the observations and packet evidence of one scan
  --assets             print every address with the latest state of each port
  --identities         group addresses by strong device identity signals
  --identity-events    show the durable address membership audit
  --topology           show LLDP neighbors from imported captures
  --topology-timeline  show observed interface/address/VLAN and LLDP valid time
  --at RFC3339         with --topology-timeline, claims valid at this instant
  --topology-review file  record one reviewed interface assignment (JSON)
  --import-pcap file   import passive sightings from pcap or pcapng
  --import-identifiers file  import scoped Kubernetes/cloud inventory IDs (JSON)
  --kube-api url       collect node UIDs and addresses from a Kubernetes API
  --kube-token-file file  bearer token with permission to list nodes
  --kube-ca-file file  optional PEM CA certificate for the API
  --kube-cluster-scope id  stable identifier for this cluster
  --cloud-provider p   collect read-only VM inventory from aws, azure or gcp
  --cloud-scope id     AWS account ID, Azure subscription ID or GCP project ID
  --cloud-region r     AWS region (required for aws)
  --cloud-credentials-file file  AWS credential-process JSON or Azure/GCP access token
  --cloud-ca-file file optional PEM CA certificate (TLS-inspecting proxy)
  --cloud-allow-partial  import a snapshot even if pages or locations failed
  --capture-interface  name of the interface where the capture was taken
  --open               with --assets or --identities, keep identities with open ports
  --scope list         with --assets or --identities, select matching addresses
  --unknown            print service observations with an unknown fingerprint
  --address ip         restrict --scan or --unknown to one address
  --networks           list named networks, their database files and whether a file changed since its last scan
  --network name       read the database of this named network instead of the default
  --diff name          explain what changed on a network: its last two scans with this name
  --diff before,after  explain what changed between two scan IDs
  --limit int          maximum scans or observations (default 50)
  --prune-older-than   delete scans older than this duration (e.g. 720h)
  --keep int           delete all but the newest N scans
  --json               JSON output
`)
}

func runHistory(args []string, out io.Writer, style *ui.Styler) error {
	fs := flag.NewFlagSet("history", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() { historyUsage(out) }
	dbFlag := dbFlags{path: fs.String("db", "", "SQLite database")}
	scanFlag := fs.String("scan", "", "scan ID")
	diffFlag := fs.String("diff", "", "scan name, or two scan IDs: before,after")
	networkFlag := fs.String("network", "", "read the database of this named network")
	networksFlag := fs.Bool("networks", false, "list named networks and their databases")
	assetsFlag := fs.Bool("assets", false, "list assets")
	identitiesFlag := fs.Bool("identities", false, "list correlated asset identities")
	eventsFlag := fs.Bool("identity-events", false, "list identity membership events")
	topologyFlag := fs.Bool("topology", false, "list passive LLDP neighbors")
	timelineFlag := fs.Bool("topology-timeline", false, "list temporal topology evidence")
	atFlag := fs.String("at", "", "topology valid-time instant (RFC3339)")
	topologyReviewFlag := fs.String("topology-review", "", "record reviewed interface assignment JSON")
	importFlag := fs.String("import-pcap", "", "import passive pcap or pcapng")
	identifiersFlag := fs.String("import-identifiers", "", "import scoped inventory identifiers")
	kubeAPIFlag := fs.String("kube-api", "", "Kubernetes API HTTPS origin")
	kubeTokenFlag := fs.String("kube-token-file", "", "Kubernetes bearer token file")
	kubeCAFlag := fs.String("kube-ca-file", "", "Kubernetes CA PEM file")
	kubeScopeFlag := fs.String("kube-cluster-scope", "", "stable Kubernetes cluster scope")
	var cloud cloudOptions
	fs.StringVar(&cloud.provider, "cloud-provider", "", "cloud inventory provider")
	fs.StringVar(&cloud.scope, "cloud-scope", "", "cloud account, subscription or project")
	fs.StringVar(&cloud.region, "cloud-region", "", "AWS region")
	fs.StringVar(&cloud.credentialsFile, "cloud-credentials-file", "", "cloud credentials file")
	fs.StringVar(&cloud.caFile, "cloud-ca-file", "", "cloud API CA PEM file")
	fs.BoolVar(&cloud.allowPartial, "cloud-allow-partial", false, "import partial cloud inventory")
	interfaceFlag := fs.String("capture-interface", "", "source interface for passive capture")
	openFlag := fs.Bool("open", false, "only open ports")
	scopeFlag := fs.String("scope", "", "IPs, CIDRs or ranges")
	unknownFlag := fs.Bool("unknown", false, "list unknown fingerprints")
	addressFlag := fs.String("address", "", "restrict to one address")
	limitFlag := fs.Int("limit", 50, "maximum rows")
	olderFlag := fs.Duration("prune-older-than", 0, "delete scans older than this")
	keepFlag := fs.Int("keep", 0, "keep only the newest N scans")
	jsonFlag := fs.Bool("json", false, "JSON output")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			historyUsage(out)
		}
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("history takes no positional arguments")
	}
	if *atFlag != "" && !*timelineFlag {
		return errors.New("--at requires --topology-timeline")
	}
	sources := 0
	for _, set := range []bool{*importFlag != "", *identifiersFlag != "", *kubeAPIFlag != "", cloud.provider != ""} {
		if set {
			sources++
		}
	}
	if sources > 1 {
		return errors.New("choose one import source")
	}
	if cloud.provider == "" && (cloud.scope != "" || cloud.region != "" || cloud.credentialsFile != "" || cloud.caFile != "" || cloud.allowPartial) {
		return errors.New("cloud flags require --cloud-provider")
	}
	if *kubeAPIFlag == "" && (*kubeTokenFlag != "" || *kubeCAFlag != "" || *kubeScopeFlag != "") {
		return errors.New("Kubernetes connection flags require --kube-api")
	}
	dbPath, err := dbFlag.resolve()
	if err != nil {
		return err
	}
	ctx := context.Background()
	if *networkFlag != "" && *dbFlag.path != "" {
		return errors.New("--network and --db are mutually exclusive")
	}
	// --diff NAME reads that network's own database when it has one.
	network, required := *networkFlag, true
	if network == "" && *diffFlag != "" && !strings.Contains(*diffFlag, ",") {
		network, required = *diffFlag, false
	}
	if network != "" && *dbFlag.path == "" {
		path, ok, err := networkPath(ctx, dbPath, network)
		if err != nil {
			return err
		}
		if ok {
			dbPath = path
		} else if required {
			return fmt.Errorf("no network named %q; see nyxr history --networks", network)
		}
	}
	var addr netip.Addr
	if *addressFlag != "" {
		var err error
		if addr, err = netip.ParseAddr(*addressFlag); err != nil {
			return fmt.Errorf("address: %w", err)
		}
	}
	store, err := openStore(ctx, dbPath)
	if err != nil {
		return err
	}
	defer store.Close()
	enc := json.NewEncoder(out)

	switch {
	case *networksFlag:
		networks, err := store.Networks(ctx)
		if err != nil {
			return err
		}
		rows := [][]string{header(style, "NETWORK", "SCANS", "LAST SCAN", "FILE", "DATABASE")}
		for i := range networks {
			n := &networks[i]
			// The digest was taken after the last scan; any later write shows as changed.
			switch sum, err := fileSHA256(n.Path); {
			case err != nil:
				n.Integrity = "missing"
			case sum == n.SHA256:
				n.Integrity = "unchanged"
			default:
				n.Integrity = "changed"
			}
			if *jsonFlag {
				if err := enc.Encode(n); err != nil {
					return err
				}
			}
			rows = append(rows, []string{style.Bold(n.Name), fmt.Sprint(n.Scans), style.Dim(n.LastScan.Format(time.RFC3339)), n.Integrity, n.Path})
		}
		if *jsonFlag {
			return nil
		}
		return style.Table(out, rows)
	case *diffFlag != "":
		// One value is a scan name: the last two scans of that network.
		diff, found, err := store.DiffNetwork(ctx, *diffFlag)
		if before, after, ok := strings.Cut(*diffFlag, ","); ok {
			diff, found, err = store.DiffScans(ctx, strings.TrimSpace(before), strings.TrimSpace(after))
		}
		if err != nil {
			return err
		}
		if !found {
			return errors.New("no such scan or scan name")
		}
		if *jsonFlag {
			return enc.Encode(diff)
		}
		return printDiff(out, diff)
	case *topologyReviewFlag != "":
		file, err := os.Open(*topologyReviewFlag)
		if err != nil {
			return err
		}
		defer file.Close()
		decoder := json.NewDecoder(io.LimitReader(file, 4096))
		decoder.DisallowUnknownFields()
		var input storage.TopologyReviewInput
		if err := decoder.Decode(&input); err != nil {
			return fmt.Errorf("topology review file: %w", err)
		}
		var trailing any
		if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
			return errors.New("topology review file must contain one JSON object")
		}
		review, err := store.ReviewTopology(ctx, input)
		if err != nil {
			return err
		}
		if *jsonFlag {
			return enc.Encode(review)
		}
		_, err = fmt.Fprintf(out, "recorded topology review %d\n", review.ID)
		return err
	case cloud.provider != "":
		client, err := inventory.NewHTTPClient(cloud.caFile)
		if err != nil {
			return err
		}
		defer client.CloseIdleConnections()
		connector, err := newCloudConnector(cloud, client)
		if err != nil {
			return err
		}
		result, err := collectCloudInventory(ctx, store, connector, cloud.allowPartial)
		if err != nil {
			return err
		}
		if *jsonFlag {
			return enc.Encode(result)
		}
		state := "complete"
		if !result.Inventory.Complete {
			state = "partial"
		}
		_, err = fmt.Fprintf(out, "collected %d %s addresses (%s, %d conflicts withheld, %d changes vs previous) as scan %s\n",
			result.Inventory.Records, result.Inventory.Provider, state, len(result.Inventory.Conflicts),
			len(result.Reconciliation.Changes), result.Scan.ID)
		return err
	case *kubeAPIFlag != "":
		identifiers, err := collectKubernetesNodes(ctx, *kubeAPIFlag, *kubeTokenFlag, *kubeCAFlag, *kubeScopeFlag)
		if err != nil {
			return err
		}
		scan, err := store.ImportKubernetesNodes(ctx, identifiers)
		if err != nil {
			return err
		}
		if *jsonFlag {
			return enc.Encode(scan)
		}
		_, err = fmt.Fprintf(out, "collected %d Kubernetes node identifiers as scan %s\n", scan.Observations, scan.ID)
		return err
	case *identifiersFlag != "":
		file, err := os.Open(*identifiersFlag)
		if err != nil {
			return err
		}
		defer file.Close()
		decoder := json.NewDecoder(io.LimitReader(file, 4<<20))
		decoder.DisallowUnknownFields()
		var identifiers []storage.ExternalIdentifier
		if err := decoder.Decode(&identifiers); err != nil {
			return fmt.Errorf("identifier file: %w", err)
		}
		var trailing any
		if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
			return errors.New("identifier file must contain one JSON array")
		}
		scan, err := store.ImportExternalIdentifiers(ctx, identifiers)
		if err != nil {
			return err
		}
		if *jsonFlag {
			return enc.Encode(scan)
		}
		_, err = fmt.Fprintf(out, "imported %d scoped identifiers as scan %s\n", scan.Observations, scan.ID)
		return err
	case *importFlag != "":
		file, err := os.Open(*importFlag)
		if err != nil {
			return err
		}
		defer file.Close()
		scan, err := store.ImportPassiveCapture(ctx, file, *interfaceFlag)
		if err != nil {
			return err
		}
		if *jsonFlag {
			return enc.Encode(scan)
		}
		_, err = fmt.Fprintf(out, "imported %d passive observations as scan %s\n", scan.Observations, scan.ID)
		return err
	case *eventsFlag:
		events, err := store.IdentityHistory(ctx, addr)
		if err != nil {
			return err
		}
		if *jsonFlag {
			return enc.Encode(events)
		}
		rows := [][]string{header(style, "ADDRESS", "FROM", "TO", "CAUSE", "RECORDED")}
		for _, event := range events {
			rows = append(rows, []string{event.Address.String(), event.FromIdentity, event.ToIdentity, event.Cause, event.RecordedAt.Format(time.RFC3339)})
		}
		return style.Table(out, rows)
	case *topologyFlag:
		links, err := store.PassiveLinks(ctx)
		if err != nil {
			return err
		}
		if *jsonFlag {
			return enc.Encode(links)
		}
		rows := [][]string{header(style, "PROTOCOL", "INTERFACE", "VLAN", "CHASSIS", "PORT", "NAME", "ADDRESS", "IDENTITY")}
		for _, link := range links {
			rows = append(rows, []string{link.Protocol, link.LocalInterface, fmt.Sprint(link.VLANID), link.ChassisID, link.PortID,
				link.Attributes["system_name"], link.ManagementAddress, link.IdentityID})
		}
		return style.Table(out, rows)
	case *timelineFlag:
		if *limitFlag < 1 || *limitFlag > 1000 {
			return errors.New("topology timeline limit must be 1..1000")
		}
		var at time.Time
		if *atFlag != "" {
			at, err = time.Parse(time.RFC3339Nano, *atFlag)
			if err != nil {
				return fmt.Errorf("at must be RFC3339 time: %w", err)
			}
		}
		timeline, err := store.TopologyTimeline(ctx, *limitFlag, at)
		if err != nil {
			return err
		}
		if *jsonFlag {
			return enc.Encode(timeline)
		}
		rows := [][]string{header(style, "TIME", "KIND", "INTERFACE", "ADDRESS/CHASSIS", "VLAN", "IDENTITY", "VALID UNTIL")}
		for _, claim := range timeline.Claims {
			label := "address"
			if claim.Conflict {
				label = "conflict"
			}
			rows = append(rows, []string{claim.ValidFrom.Format(time.RFC3339), label, claim.InterfaceID,
				claim.Address, fmt.Sprint(claim.VLANID), claim.IdentityID, claim.ValidUntil.Format(time.RFC3339)})
		}
		for _, link := range timeline.Adjacencies {
			rows = append(rows, []string{link.ObservedAt.Format(time.RFC3339), "LLDP", link.LocalInterface,
				link.ChassisID + "/" + link.PortID, fmt.Sprint(link.VLANID), link.IdentityID,
				link.ValidUntil.Format(time.RFC3339)})
		}
		for _, review := range timeline.Reviews {
			rows = append(rows, []string{review.ValidFrom.Format(time.RFC3339), "manual " + review.Decision,
				review.InterfaceID, review.Address, fmt.Sprint(review.VLANID), "-",
				review.ValidUntil.Format(time.RFC3339)})
		}
		return style.Table(out, rows)
	case *olderFlag != 0 || *keepFlag != 0:
		n, err := store.Prune(ctx, storage.Retention{OlderThan: *olderFlag, KeepLast: *keepFlag}, time.Now())
		if err != nil {
			return err
		}
		if *jsonFlag {
			return enc.Encode(map[string]int{"deleted_scans": n})
		}
		_, err = fmt.Fprintf(out, "deleted %s scans\n", style.Bold(fmt.Sprintf("%d", n)))
		return err
	case *identitiesFlag:
		scope, err := config.ParseScope([]string{*scopeFlag})
		if err != nil {
			return err
		}
		graph, err := store.IdentityGraph(ctx)
		if err != nil {
			return err
		}
		rows := [][]string{header(style, "ASSET ID", "ADDRESSES", "SIGNALS", "LAST SEEN")}
		for _, asset := range graph {
			var addresses []string
			for _, a := range asset.Addresses {
				if !scope.Contains(a.Address) || (*openFlag && len(storage.OpenOnly([]storage.Asset{a})) == 0) {
					continue
				}
				addresses = append(addresses, a.Address.String())
			}
			if len(addresses) == 0 {
				continue
			}
			if *jsonFlag {
				if err := enc.Encode(asset); err != nil {
					return err
				}
				continue
			}
			rows = append(rows, []string{style.Bold(asset.ID), strings.Join(addresses, ", "),
				fmt.Sprint(len(asset.Signals)), style.Dim(asset.LastSeen.Format(time.RFC3339))})
		}
		if *jsonFlag {
			return nil
		}
		return style.Table(out, rows)
	case *assetsFlag:
		scope, err := config.ParseScope([]string{*scopeFlag})
		if err != nil {
			return err
		}
		assets, err := store.Assets(ctx)
		if err != nil {
			return err
		}
		if *openFlag {
			assets = storage.OpenOnly(assets)
		}
		kept := assets[:0]
		for _, a := range assets {
			if scope.Contains(a.Address) {
				kept = append(kept, a)
			}
		}
		assets = kept
		if *jsonFlag {
			for _, a := range assets {
				if err := enc.Encode(a); err != nil {
					return err
				}
			}
			return nil
		}
		rows := [][]string{header(style, "ADDRESS", "PORT", "STATE", "SERVICE", "PRODUCT", "LAST SEEN")}
		for _, a := range assets {
			seen := style.Dim(a.LastSeen.Format(time.RFC3339))
			if len(a.Ports) == 0 {
				rows = append(rows, []string{style.Bold(a.Address.String()), "-", "-", "-", "-", seen})
			}
			for _, p := range a.Ports {
				rows = append(rows, []string{
					style.Bold(a.Address.String()),
					style.Cyan(fmt.Sprintf("%d/%s", p.Port, p.Transport)),
					style.StateText(p.State),
					dash(p.Service),
					dash(strings.TrimSpace(p.Product + " " + p.Version)),
					style.Dim(p.ObservedAt.Format(time.RFC3339)),
				})
			}
		}
		return style.Table(out, rows)
	case *scanFlag != "" || *unknownFlag:
		filter := storage.Filter{ScanID: *scanFlag, Address: addr, Unknown: *unknownFlag, Limit: *limitFlag}
		if *unknownFlag {
			filter.Kind = observe.KindService
		}
		observations, err := store.Observations(ctx, filter)
		if err != nil {
			return err
		}
		var sink pipeline.Sink = pipeline.NewTextSink(out).WithStyle(style)
		if *jsonFlag {
			sink = pipeline.NewJSONSink(out)
		}
		for _, o := range observations {
			if err := sink.Observation(o); err != nil {
				return err
			}
		}
		if *scanFlag == "" {
			return nil
		}
		evidence, err := store.PacketEvidence(ctx, *scanFlag, addr)
		if err != nil {
			return err
		}
		for _, pe := range evidence {
			if err := sink.PacketEvidence(pe); err != nil {
				return err
			}
		}
		return nil
	default:
		scans, err := store.Scans(ctx, *limitFlag)
		if err != nil {
			return err
		}
		if *jsonFlag {
			for _, s := range scans {
				if err := enc.Encode(s); err != nil {
					return err
				}
			}
			return nil
		}
		rows := [][]string{header(style, "SCAN", "NAME", "PROFILE", "STARTED", "STATUS", "TARGETS", "OBSERVATIONS", "SERVICES")}
		for _, s := range scans {
			rows = append(rows, []string{
				style.Bold(s.ID),
				s.Name,
				s.Profile,
				style.Dim(s.Started.Format(time.RFC3339)),
				statusText(style, s.Status),
				fmt.Sprintf("%d", s.Targets),
				fmt.Sprintf("%d", s.Observations),
				fmt.Sprintf("%d", s.Services),
			})
		}
		return style.Table(out, rows)
	}
}

// header styles a table header row.
func header(style *ui.Styler, cells ...string) []string {
	out := make([]string, len(cells))
	for i, c := range cells {
		out[i] = style.Header(c)
	}
	return out
}

// statusText colors a stored scan's status: green completed, red failed,
// yellow running.
func statusText(style *ui.Styler, status string) string {
	switch status {
	case "completed":
		return style.Green(status)
	case "failed":
		return style.Red(status)
	case "running":
		return style.Yellow(status)
	default:
		return status
	}
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// progressSink counts one task per discovery result; service and device
// records are follow-up work on results already counted.
type progressSink struct{ tally *scanTally }

func (s progressSink) Begin(observe.Scan) error                    { return nil }
func (s progressSink) PacketEvidence(observe.PacketEvidence) error { return nil }
func (s progressSink) Finish(observe.Scan) error                   { return nil }

func (s progressSink) Observation(o observe.Observation) error {
	if o.Kind == observe.KindHost || o.Kind == observe.KindPort {
		s.tally.Step(o.State == "open" || o.State == "responsive")
	}
	return nil
}
