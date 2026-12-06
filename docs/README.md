# nyxr documentation

nyxr is a cross-platform network scanner that pairs fast discovery with deep,
evidence-backed service identification, first-class UDP, OT-safe scanning and a
built-in web UI.

New to nyxr? Start with **[Getting started](getting-started.md)**.

## User guide

| Guide | What it covers |
| --- | --- |
| [Getting started](getting-started.md) | Install, first scan, web UI, shell completion, privileges |
| [Scanning](guide/scanning.md) | Targets, ports, dry runs, output, rate limits, configuration files |
| [Scan profiles](guide/profiles.md) | The profile catalog and how to choose one; the database profile |
| [UDP scanning](guide/udp.md) | Result classification, probe strategies, built-in catalog, custom probes |
| [Service identification](guide/service-identification.md) | Banner, SSH, TLS, HTTP, SOCKS and database probes; evidence; Nmap interoperability |
| [OT and IoT](guide/ot-and-iot.md) | The `ot-safe` profile, Modbus, EtherNet/IP, S7, OPC UA, BACnet, device fingerprinting |
| [TCP/IP stack fingerprinting](guide/tcp-stack-fingerprinting.md) | Native SYN/ACK/reset evidence, OS-family hypotheses, confidence and limits |
| [Raw packet scanning](guide/raw-packets.md) | Raw SYN, ARP/NDP, ICMP, platform requirements |
| [Research packets](guide/research-packets.md) | Crafted TCP flags, SCTP, raw IP protocols, fragmentation |
| [HORIZON PoC](horizon/README.md) | Scoped paired TCP-option trials, synthetic lab and evidence replay |
| [Packet capture and analysis](guide/packet-capture.md) | pcapng evidence, `decode`, the terminal packet browser, `sniff` |
| [Protocol DSL](guide/protocol-dsl.md) | Stateful YAML service definitions, v2 modules, fixtures and the server registry |
| [Evidence navigation and probe replay](guide/evidence-and-replay.md) | Claim → exchange → packet traces, probe cloning, offline replay and explicit live resend |
| [Storage and history](guide/storage-and-history.md) | The SQLite database, `nyxr history`, retention |
| [Passive discovery](guide/passive-discovery.md) | `nyxr listen` and pcap import: VLANs, CDP/LLDP/EDP/FDP/MNDP, STP, DHCP, mDNS, TLS JA3/JA4 and more, without sending a packet |
| [Asset identity graph](guide/asset-identity.md) | Correlation, confidence, reviews, membership history, passive topology and limits |
| [Web UI and REST API](guide/web-ui-and-api.md) | `nyxr serve`, UI tour, API endpoints, live events, security model |
| [Deployment](guide/deployment.md) | `nyxr-packetd` privilege separation, exposing the server, containers |
| [Fleet: distributed scans](guide/fleet.md) | `nyxr agent`, the gRPC controller, partitioning, budgets, leases, recovery and security |
| [Central storage](guide/central.md) | `nyxr central`, PostgreSQL/SQLite controller storage, object storage, cross-lineage reconciliation, export and restore |

## Reference

| Reference | Content |
| --- | --- |
| [CLI](reference/cli.md) | Every command and flag |
| [Configuration](reference/configuration.md) | The scan request document shared by YAML files and the API |
| [Output records](reference/output-records.md) | The `nyxr/v1` JSON record schema |

## Architecture and project

| Document | Content |
| --- | --- |
| [Architecture overview](architecture/overview.md) | How nyxr is built today: process model, packages, hot path |
| [NEXT GEN / HORIZON contracts](architecture/next-gen-horizon-contracts.md) | Roadmap ownership, versioned adapters, compatibility and research gates |
| [Design brief](architecture/design.md) | The long-term product and architecture target |
| [Roadmap](roadmap.md) | Single status tracker: baseline, open issues in delivery order, delivered work |
| [NEXT GEN roadmap](NEXT_GEN_ROADMAP.md) | Feature vision; status lives in the Roadmap |
| [HORIZON roadmap](HORIZON_ROADMAP.md) | Research plan; status lives in the Roadmap |
| [Security policy](SECURITY.md) | Supported versions and how to report a vulnerability |

## Development

| Document | Content |
| --- | --- |
| [Building and releasing](development/building-and-releasing.md) | Make targets, platforms, container image, CI and releases |
| [Testing](development/testing.md) | Unit tests, packet fixtures, fuzzing |
| [Runtime gates](development/runtime-gates.md) | Privileged Linux lab and manual macOS/Windows gates |
| [Performance](development/performance.md) | Benchmark harness and recorded baseline |
