# CLI reference

```text
nyxr scan [flags] target [target...]   run a scan
nyxr profiles [--json]                 list scan profiles
nyxr decode [--tui] capture.pcap[ng]   summarize hosts and open ports, or browse packets
nyxr decode [--tui] --last             decode the last scan's capture (~/.nyxr/last.pcapng)
nyxr sniff --interface eth0 [flags]    capture and decode live frames
nyxr listen --interface eth0 [flags]   passively learn hosts, services and network devices (sends nothing)
nyxr history [--db file] [flags]       list or query stored scans, assets and evidence
nyxr probe import file [--json]        import and summarize an nmap-service-probes file
nyxr probe validate file [--json]      validate a Nyxr Protocol DSL file
nyxr probe clone|replay [flags] id     clone a retained exchange into a definition and replay it
nyxr evidence show [flags] id          navigate a claim to its exchanges and capture packets
nyxr horizon resolve|replay|explain|references|verify-capture|environment|calibrate|cross-port|graph|adapt|profile    bounded HORIZON experiments and offline evidence
nyxr calibration evaluate --dataset FILE   evaluate labeled ordinary claims offline
nyxr serve [--db file] [flags]         serve the REST API and web UI (unprivileged)
nyxr agent --controller addr --allow-targets CIDRs   run a fleet agent for a controller
nyxr central <command> [flags]         consolidate databases, artifacts and identities centrally
nyxr completion <shell>                print a bash, zsh, fish or powershell completion script
nyxr version                           print the version
nyxr help                              show this help
```

**Global flag.** `--no-color` disables ANSI color for every subcommand. The
`NO_COLOR` environment variable does the same, and color is off automatically
when output is not a terminal.

Run `nyxr <command> -h` for the built-in help of any command.

## nyxr calibration

`evaluate --dataset FILE` reads a bounded, versioned labeled dataset and
prints JSON diagnostics by split, claim kind and rule version. The report
includes exact dataset SHA-256, false and missed matches, unknowns, packet and
time cost, ten-bin calibration error and Brier score when numeric scores are
available. These diagnostics do not convert heuristic scores into validated
probabilities. Reports also include distinct fixture-group counts and conditional
95% Wilson intervals for rates, separately by environment stratum. Measured v2
datasets require a frozen case registration, separate truth references and
packet/time provenance; incomplete plans are rejected. V1 diagnostic fixtures
remain supported. See the [shared fixture guide](../../lab/horizon/calibration/README.md)
for formats, collection steps and the limitations of conditional intervals.

## nyxr horizon

`resolve --experiment FILE --allow-targets LIST --allow-ports LIST` compiles
and executes one scoped HZ-001 experiment. `--dry-run` prints the plan without
opening packet I/O; `--simulate sack|stable|loss|noise` selects a synthetic
transport. `--output FILE` writes private evidence and refuses overwrites.
Live mode requires `--interface`, `--source-ip`, `--next-hop-mac` and existing
raw privileges or `--packetd SOCKET`. Unmapped adapters also need `--source-mac`.
Optional `--target`/`--ports` assert the file's scope.

`replay REPORT` checks integrity, validates raw evidence and recomputes the
JSON report. `explain REPORT` shows the comparison and limitations.
`references REPORT` validates the original sealed envelope and emits versioned
experiment/trial/evidence references without copying raw frames into inventory.
`environment REPORT` replays a report and prints its Phase 3 environment
assessment (throttling, carryover, reference loss, clock, drift and RTT
intervals), assessing older reports offline. `calibrate --protocol FILE` runs a
pre-registered synthetic decision-rule calibration without network traffic and
exits nonzero when a registered gate fails. See
[environmental controls](../horizon/environment-controls.md).
`cross-port --main R [--same-port R] [--reverse R] [--time-separated R] [--null R]`
replays HZ-003/HZ-004 precondition reports and classifies the study; see
[cross-port studies](../horizon/cross-port.md). `graph --report R --study role=R,...
[--change TIME@host:IP] [--ttl D] [--now T] [--output F]` builds the versioned
evidence graph, and `explain --graph F --hypothesis ID` traces one hypothesis;
see [evidence graph](../horizon/evidence-graph.md). `--simulate` also accepts
`shared-limit` and `port-limit`.
`adapt --main F [--same-port F ...] [--budget-packets N] [--budget-ms N]
[--refine direction,cooldown] [--require ROLES] [--lambda X] [--curtail]
[--full-coverage] [--profile P] [--evidence-dir D]` runs only the study roles
that can still change the answer and records why it stopped; it takes
`resolve`'s scope, policy and link options. `adapt --replay role=R,...
[--retro-curtail]` evaluates recorded studies without traffic.
`profile build --study role=R,... --class L [--ttl D]` and
`profile check --profile P --study role=R,... [--change ...] [--now T]` create
and check expiring behavior profiles; check exits nonzero when invalid. See
[adaptive planning and profiles](../horizon/adaptive-profiles.md).
`audit-verify FILE` checks a HORIZON audit trail's hash chain. The `serve`
HORIZON API (`--horizon-simulate`, `--horizon-modes`, `--horizon-audit`,
`--horizon-max-runs`, `--horizon-retention`) requires a token and an audit
file; see [HORIZON operations](../horizon/operations.md).
`--pcapng FILE`, `--pcapng-max-bytes N` and `--pcapng-minimize` export bounded private packet evidence. `verify-capture REPORT PCAPNG` checks the actual capture against the report and packet references. See [Phase 2 correlation and evidence](../horizon/correlation-evidence.md) and the [HORIZON operator guide](../horizon/README.md) for examples and bounds.

## nyxr scan

Run a scan. Explicit flags override profile defaults and configuration-file
fields. Guide: [Scanning](../guide/scanning.md).

### Scope, pacing and output

| Flag | Meaning |
| --- | --- |
| `--name TEXT` | Network this scan belongs to (`office-lan`); at most 64 bytes. Each name has its own database file next to the default one, see [Networks](../guide/storage-and-history.md#networks). When omitted, a two-word label such as `quiet-heron` is generated and the default database is used |
| `--profile NAME` | Scan profile (default `tcp-basic`); see `nyxr profiles` |
| `--ports LIST` | Ports, ranges (`80,443,8000-8100`) or a set: `all`, `top100`, `top1000`, `top2000`, `top5000`, `top8387`, `database` |
| `--protocols LIST` | `tcp`, `udp`, `icmp`, `arp`, `ndp`; `research` also accepts `sctp`, `ip` |
| `--timeout DURATION` | Per-probe timeout, for example `1s` or `750ms` |
| `--rate N` | Max probes per second (`0` = unlimited) |
| `--host-rate N` | Max probes per second per address |
| `--subnet-rate N` | Max probes per second per IPv4 /24 or IPv6 /64 |
| `--interface-rate N` | Max probes per second on the selected raw interface |
| `--workers N` | Concurrent probe workers |
| `--allow-targets LIST` | Approved IP/CIDR targets (required for `ot-safe` and `research`) |
| `--known-open` | Rescan only ports the database last saw open; targets, if given, narrow it |
| `--config FILE` | YAML scan configuration |
| `--json` | Newline-delimited JSON output |
| `--dry-run` | Resolve and print the plan without sending packets |
| `--open` | Show only open ports and responsive hosts (the database still stores everything) |
| `--no-progress` | Hide the progress bar |
| `--no-summary` | Hide the closing statistics on stderr |

### UDP

| Flag | Meaning |
| --- | --- |
| `--udp-retries N` | Extra retries per UDP probe |
| `--payload FILE` | Native YAML UDP probe definition |
| `--send-hex HEX` | Custom UDP payload as hex |
| `--send-base64 B64` | Custom UDP payload as base64 |
| `--payload-file FILE` | Custom raw UDP payload file |
| `--nmap-udp-probes FILE` | Add UDP payloads from a local Nmap probe file |

Guide: [UDP scanning](../guide/udp.md).

### Raw packets

| Flag | Meaning |
| --- | --- |
| `--tcp-mode MODE` | `connect` (default) or raw Ethernet `syn` |
| `--interface NAME` | Ethernet interface for raw modes and capture; a link-local target's `%zone` selects it for SYN |
| `--source-ip IP` | Interface IPv4 or IPv6 address for SYN mode (IPv4 automatic if unique; IPv6 chosen per target scope) |
| `--source-mac MAC` | Source Ethernet MAC (for Npcap adapter names) |
| `--next-hop-mac MAC` | Destination or gateway MAC; overrides automatic resolution |
| `--packetd SOCKET` | Use nyxr-packetd for raw I/O instead of local privilege |

Guide: [Raw packet scanning](../guide/raw-packets.md).

### Research profile

| Flag | Meaning |
| --- | --- |
| `--research-kind NAME` | `tcp`, `udp`, `icmp`, `sctp` or `ip` |
| `--ip-protocol N` | IP protocol number for research IP scans |
| `--tcp-flags LIST` | TCP flags (`syn`, `ack`, `fin`, `null`, `xmas` or a numeric mask) |
| `--fragment-size N` | IP payload bytes per fragment, a multiple of eight |
| `--bad-checksum` | Deliberately corrupt the transport checksum |
| `--ip-length N` | Override the IP payload or total length field |
| `--forge-payload-hex HEX` | Raw research payload bytes |

Guide: [Research packets](../guide/research-packets.md).

### Service identification, evidence and storage

| Flag | Meaning |
| --- | --- |
| `--service` | Deep probes on open TCP ports, or UDP ports with QUIC, DTLS, IKE or Protocol DSL definitions (on for `tcp-common`, `tcp-full`, `udp-common`, `udp-full`, `deep-scan`, `windows`, `filesystem`, `web`, `database`, `iot`, `ot-safe`) |
| `--service-probes LIST` | `banner`, `ssh`, `tls`, `http`, `dns`, `socks`, `modbus`, `ethernetip`, `s7`, `opcua`, `nmap`, `database`, `smb`, `rdp`, `msrpc`, `ldap`, `kerberos`, `nfs`, `quic`, `dtls`, `ike` |
| `--service-fallback LIST` | Probes for silent ports without a port hint, or `none` |
| `--service-tls-profiles LIST` | Alternative TLS ClientHello profiles after the default handshake: `tls13`, `tls12`, `legacy`, `no-sni`, `vhosts`, `all` or `none` (default) |
| `--service-timeout DURATION` | Upper bound for each service probe |
| `--service-workers N` | Concurrent service probe workers |
| `--service-rate N` | New service connections per second (`0` = unlimited) |
| `--nmap-service-probes FILE` | Match banners against a local `nmap-service-probes` file |
| `--protocol-definitions FILES` | Load comma-separated local `nyxr/protocol/v1` or `v2` YAML definitions and modules for TCP or UDP service identification |
| `--nse-scripts LIST` | Run selected installed NSE scripts in Nmap's `safe` category on open ports |
| `--nse-timeout DURATION` | Maximum Nmap time per host (default `30s`) |
| `--fingerprint` | Classify devices; collect native TCP/IP stack evidence in raw SYN mode |
| `--pcapng FILE` | Capture scan traffic on `--interface` as pcapng evidence |
| `--pcapng-max-mb N` | pcapng size budget (default 1024) |
| `--no-last-pcapng` | Do not keep this scan's traffic in `~/.nyxr/last.pcapng` (see `decode --last`) |
| `--db FILE` | SQLite database (default `~/.nyxr/nyxr.db`) |
| `--no-db` | Do not store the scan |

Guides: [Service identification](../guide/service-identification.md), [Protocol DSL](../guide/protocol-dsl.md),
[OT and IoT](../guide/ot-and-iot.md),
[Packet capture](../guide/packet-capture.md).

## nyxr profiles

List the profile catalog. `--json` prints it as JSON.
Guide: [Scan profiles](../guide/profiles.md).

## nyxr decode

Summarize a pcap or pcapng capture (Ethernet link type).

| Flag | Meaning |
| --- | --- |
| `--last` | Decode `~/.nyxr/last.pcapng`, the traffic of the last scan, instead of a file |
| `--all` | Also list closed and filtered ports |
| `--packets` | List every decoded packet |
| `--json` | One JSON object per decoded packet |
| `--tui` | Browse and inspect packets interactively |

Guide: [Packet capture and analysis](../guide/packet-capture.md).

## nyxr sniff

Capture and decode live frames. Needs raw packet privileges.

| Flag | Default | Meaning |
| --- | --- | --- |
| `--interface NAME` | | Network interface |
| `--count N` | 100 | Number of decoded packets |
| `--timeout DURATION` | 10s | Capture duration |

## nyxr listen

Passively learn hosts, services, VLANs and network devices from live traffic
and store them in the database. Transmits nothing. Needs raw packet privileges.

| Flag | Default | Meaning |
| --- | --- | --- |
| `--interface NAME` | | Network interface |
| `--timeout DURATION` | 5m | Listening duration; Ctrl-C stops early and keeps what was learned |
| `--db FILE` | `~/.nyxr/nyxr.db` | SQLite database |
| `--json` | | Print the stored passive scan as JSON |

Guide: [Passive discovery](../guide/passive-discovery.md).

## nyxr history

Query and maintain the scan database.

| Flag | Meaning |
| --- | --- |
| `--db FILE` | SQLite database |
| `--scan ID` | Observations and packet evidence of one scan |
| `--assets` | Asset inventory: latest state and service per port |
| `--identities` | Correlated asset IDs, addresses and identity evidence |
| `--identity-events` | Durable membership changes; accepts `--address IP` |
| `--networks` | Named networks, their database files and file state (`unchanged`, `changed`, `missing`) |
| `--network NAME` | Read the database of this named network; not with `--db` |
| `--diff NAME` | Coverage-aware changes between the last two finished scans named `NAME` |
| `--diff BEFORE,AFTER` | Coverage-aware changes between two scan IDs, older first; see [Compare two scans](../guide/storage-and-history.md#compare-two-scans) |
| `--topology` | Link-layer neighbors (LLDP, CDP, EDP, FDP, SONMP, MNDP, STP, LACP, …) from captures and `nyxr listen` |
| `--topology-timeline` | Versioned address/interface/VLAN sightings and TTL-bounded LLDP adjacency; `--limit` bounds results |
| `--topology-review FILE` | Record one reviewed interface assignment or separation from JSON |
| `--at RFC3339` | With `--topology-timeline`, show claims valid at one instant |
| `--import-pcap FILE` | Import passive sightings from pcap or pcapng |
| `--capture-interface NAME` | Label the interface for `--import-pcap` |
| `--import-identifiers FILE` | Import scoped Kubernetes/cloud identifiers from a JSON array |
| `--kube-api URL` | Collect Kubernetes node UIDs and IP addresses from an HTTPS API |
| `--kube-token-file FILE` | Bearer token file with permission to list nodes |
| `--kube-ca-file FILE` | Optional PEM CA for the Kubernetes API |
| `--kube-cluster-scope ID` | Stable, unique cluster scope for node UIDs |
| `--cloud-provider aws\|azure\|gcp` | Collect read-only VM inventory from a cloud provider API |
| `--cloud-scope ID` | AWS account ID, Azure subscription ID, or GCP project ID; AWS credentials must belong to it |
| `--cloud-region REGION` | AWS region to collect (AWS only, required) |
| `--cloud-credentials-file FILE` | AWS credential-process JSON, or an Azure/GCP access token |
| `--cloud-ca-file FILE` | Optional extra PEM CA, for a TLS-inspecting proxy |
| `--cloud-allow-partial` | Import a snapshot even when pages or locations failed; it is never used to infer absence |
| `--open` | Only open ports |
| `--scope LIST` | Restrict addresses with `--assets`, or select identities by address with `--identities` |
| `--unknown` | Unknown fingerprints |
| `--address IP` | Restrict `--scan`, `--unknown`, or `--identity-events` to one address |
| `--limit N` | Maximum rows (default 50) |
| `--prune-older-than DURATION` | Delete scans older than this |
| `--keep N` | Keep only the newest N scans |
| `--json` | JSON output |

Guide: [Storage and history](../guide/storage-and-history.md).

## nyxr probe import

Import an `nmap-service-probes` file and print what can be used from it. The
file is read at runtime and never bundled. `--json` prints a machine-readable
summary.

## nyxr probe validate

Validate one or more local `nyxr/protocol/v1` or `v2` YAML files together, resolving named modules and inheritance. `--json` prints a machine-readable summary. See the [Protocol DSL guide](../guide/protocol-dsl.md).

## nyxr probe fixtures

Run an offline YAML fixture corpus against the listed protocol files: `nyxr probe fixtures [--json] cases.yaml definition.yaml [more definitions...]`. The runner checks service, fields, confidence bounds, and evidence errors for positive, negative, truncated, and noisy cases.

## nyxr probe clone

`nyxr probe clone [--db file] [--exchange N] [-o new.yaml] observation-id` drafts an editable `nyxr/protocol/v2` definition from retained exchange `N` (0-based, default 0) of a stored observation. Without `-o` it prints the draft; `-o` never overwrites an existing file.

## nyxr probe replay

`nyxr probe replay [--db file] [--exchange N] --definition file [--dry-run] [--live --target IP] [--json] observation-id` runs an edited, self-contained definition against that exchange.

| Flag | Meaning |
| --- | --- |
| `--definition file` | Edited Protocol DSL file (required) |
| `--exchange N` | Retained exchange index, 0-based |
| `--dry-run` | Validate and print the exact target, transport, connection count, timeout and byte bounds; nothing runs |
| `--live` | Resend to the original target instead of replaying offline; requires `--target` |
| `--target IP` | The original target address, as confirmation for `--live` |
| `--json` | Print the plan or the `nyxr/probe-run/v1` record |

By default the replay is offline: the retained response feeds the parser and nothing is sent. Every run is stored as a new record; a live run is also stored as its own `probe-replay` scan. Live resends are refused for `ot-safe` scans. Guide: [Evidence navigation and probe replay](../guide/evidence-and-replay.md).

## nyxr evidence show

`nyxr evidence show [--db file] [--frames] [--json] observation-id` prints the claim, its planner decisions, its retained exchanges with their source references, the indexed pcapng packets of its flow, and recorded replays. The packet status is `available`, `partial` or `unavailable`, with reasons such as a truncated index, capture drops or a missing capture. `--frames` prints each indexed frame as hex after checking that the capture is still the recorded artifact. `--json` prints the `nyxr/evidence-trace/v1` record.

## nyxr serve

Serve the REST API, live scan events and the web UI, unprivileged.

| Flag | Default | Meaning |
| --- | --- | --- |
| `--listen ADDR` | `127.0.0.1:8484` | Listen address; non-loopback requires a token |
| `--db FILE` | `~/.nyxr/nyxr.db` | SQLite database |
| `--network NAME` | | Open the web UI on this named network; other networks stay selectable. Not with `--db` |
| `--packetd SOCKET` | | nyxr-packetd socket for raw packet I/O |
| `--evidence-dir DIR` | | Directory for pcapng captures requested through the API |
| `--protocol-registry FILES` | | Comma-separated operator-owned protocol files, atomically reloadable through the API |
| `--token-file FILE` | | Require this bearer token (or set `NYXR_API_TOKEN`) |
| `--max-scans N` | 1 | Concurrent scans |
| `--allow-packet-send` | off | Enable single-frame send and resend from the web UI (requires `--packetd`) |
| `--allow-privileged` | off | Run even with root or raw-socket capabilities |
| `--fleet-listen ADDR` | | Serve the gRPC fleet controller for remote agents (requires an API token) |
| `--fleet-tls-cert FILE`, `--fleet-tls-key FILE` | | Controller TLS certificate and key (PEM) |
| `--fleet-client-ca FILE` | | Require agent client certificates signed by this CA |
| `--fleet-enroll-token-file FILE` | | Token new agents enroll with; omit to disable enrollment |
| `--fleet-lease-ttl DUR` | 30s | Lease lifetime without a heartbeat (3s..1h) |
| `--fleet-insecure` | off | Plaintext gRPC; loopback `--fleet-listen` only |
| `--central DSN` | | Push this database to a central store (`postgres://…` or a SQLite path) |
| `--central-dsn-file FILE` | | Read the central DSN from a file (or set `NYXR_CENTRAL_DSN`) |
| `--central-objects LOC` | | Object storage for captures: a directory or `s3://bucket/prefix?endpoint=…&region=…` |
| `--central-objects-credentials-file FILE` | | S3 credential-process JSON (default `AWS_*` variables) |
| `--central-sync DUR` | 1m | Push interval (at least 5s) |
| `--central-capture-retention DUR` | keep | Retention of pushed captures |

Guide: [Web UI and REST API](../guide/web-ui-and-api.md), [Fleet](../guide/fleet.md), [Central storage](../guide/central.md).

## nyxr agent

Run a fleet agent. It dials the controller, advertises its capabilities and
authorized scope, and runs leased scan units through the normal pipeline.

| Flag | Default | Meaning |
| --- | --- | --- |
| `--controller ADDR` | | Controller gRPC address (required) |
| `--allow-targets CIDRS` | | Scope this agent may scan (required); every lease is re-checked against it |
| `--name NAME` | hostname | Name shown on the controller |
| `--identity FILE` | `~/.nyxr/agent.json` | Enrolled credential (mode 0600) |
| `--enroll-token-file FILE` | | Enrollment token, used once when `--identity` does not exist |
| `--ca FILE` | system roots | CA bundle for the controller certificate |
| `--server-name NAME` | | Expected controller certificate name |
| `--tls-cert FILE`, `--tls-key FILE` | | Client certificate for mutual TLS |
| `--insecure` | off | Plaintext gRPC; loopback controller only |
| `--packetd SOCKET` | | nyxr-packetd socket for raw SYN, ARP/NDP and capture |
| `--interface NAME` | route to first target | Raw interface |
| `--xdp-pin-dir DIR` | | Linux AF_XDP pinned maps for SYN |
| `--evidence-dir DIR` | | Directory for pcapng captures leased to this agent |
| `--max-leases N` | 1 | Concurrent leases (1..64) |
| `--max-rate N`, `--max-service-rate N` | 0 | Total agent budgets, divided across leases (0 = controller share) |
| `--allow-ot` | off | Permit the `ot-safe` profile |
| `--allow-privileged` | off | Run with root or raw-socket capabilities (local raw I/O and ICMP) |

Guide: [Fleet](../guide/fleet.md).

## nyxr central

Consolidate scanner and controller databases (lineages) into one SQLite or
PostgreSQL store, keep large artifacts in object storage, and reconcile
identities across lineages.

| Command | Meaning |
| --- | --- |
| `push [--db FILE] [--kind standalone\|controller] [--label TEXT] [--capture-retention DUR]` | Ingest a database from its lineage cursor and upload its local captures |
| `upload-dir --dir DIR [--max-files N]` | Upload files whose hash the central store references (fleet agent hosts) |
| `put [--kind K] [--access internal\|restricted] [--retain DUR] [--scan ID] FILE` | Store an artifact by content hash |
| `get [--allow-restricted] [--out FILE] ARTIFACT` | Write verified artifact bytes |
| `artifacts [--state S]`, `prune` | List artifacts; delete bytes whose retention ended |
| `lineages`, `entities`, `relations`, `conflicts` | Inspect lineages, reconciled entities, shared clues and refused joins |
| `review --join\|--separate --node-a N --node-b N --note TEXT [--expect E@REV]` | Record a manual decision |
| `revert --decision ID --note TEXT` | Undo a decision |
| `decisions`, `history [--node N]` | Decisions and the membership audit |
| `export [--out FILE]`, `restore [--in FILE]` | JSONL export, and restore into an empty store |
| `migrate` | Create or upgrade the schema and print its version |

Every command takes `--central DSN` or `--central-dsn-file FILE` (or
`NYXR_CENTRAL_DSN`), `--objects LOC` (or `NYXR_CENTRAL_OBJECTS`),
`--objects-credentials-file FILE` and `--json`.

Guide: [Central storage](../guide/central.md).

## nyxr completion

Print a completion script for `bash`, `zsh`, `fish` or `powershell`. See
[Getting started](../getting-started.md#shell-completion).

## nyxr-packetd

```text
nyxr-packetd --socket path --interface eth0[,eth1] [flags]
```

Relay raw Ethernet frames for the listed interfaces to unprivileged nyxr
processes over a Unix socket.

| Flag | Default | Meaning |
| --- | --- | --- |
| `--socket PATH` | | Unix socket to create (required) |
| `--interface LIST` | | Interfaces clients may open (required) |
| `--socket-mode OCTAL` | `0660` | Socket file permissions; world access is refused |
| `--max-clients N` | 4 | Concurrent sessions |
| `--max-pps N` | unlimited | Transmit frames per second per session |
| `--version` | | Print the version |

Guide: [Deployment](../guide/deployment.md#privilege-separation-with-nyxr-packetd).

## Environment

| Variable | Effect |
| --- | --- |
| `NO_COLOR` | Disable color output |
| `NYXR_API_TOKEN` | Bearer token for `nyxr serve` |
| `NYXR_CENTRAL_DSN` | Central store DSN for `nyxr central` and `nyxr serve` |
| `NYXR_CENTRAL_OBJECTS` | Central object storage location |
| `NYXR_TEST_POSTGRES_DSN` | Also run the central store tests against this PostgreSQL |

### HORIZON sequence policies

`horizon resolve` accepts `--policy lab|enterprise|fragile|ot-restricted` and
`--permit cross-port`. v1alpha2 requires a policy; multiple declared ports require
independent permission. See [bounded sequence DSL](../horizon/general-dsl.md) for
syntax, exact dry-run fields, resource ceilings and API/CLI kill switches.
