# Service identification

Discovery tells you a port is open. The service stage tells you what is
listening, and keeps probe evidence so the claim can be checked.

- [Enable the service stage](#enable-the-service-stage)
- [How a port is identified](#how-a-port-is-identified)
- [TLS](#tls)
- [TLS and SSH fingerprints](#tls-and-ssh-fingerprints)
- [HTTP](#http)
- [SOCKS](#socks)
- [Evidence](#evidence)
- [Tuning](#tuning)
- [Nmap service-probe interoperability](#nmap-service-probe-interoperability)
- [Nmap NSE scripts](#nmap-nse-scripts)

## Enable the service stage

The `tcp-common`, `tcp-full`, `udp-common`, `udp-full`, `deep-scan`, `windows`,
`web`, `database`, `iot` and `ot-safe` profiles run it automatically. Add
`--service` to run it with another profile:

```sh
nyxr scan --profile tcp-common 192.0.2.0/28
nyxr scan --profile tcp-full 192.0.2.10
nyxr scan --profile tcp-basic --ports 1-1024 --service 192.0.2.10
nyxr scan --profile udp-common --ports 443,5684 --json 192.0.2.10
```

The stage consumes discovery results, not packets. Every open TCP port and
eligible UDP port goes into a bounded queue served by a fixed worker pool.
UDP ports reported `open|filtered` remain eligible for QUIC, DTLS and defined
UDP protocols because a handshake can settle an otherwise silent result.
When the queue is full it slows the discovery consumer, never the packet
receive path.

## How a port is identified

For each open port, nyxr first listens for a banner. It then keeps a
probability distribution over protocol families and chooses each active probe
from the current evidence:

1. **Banner.** Connect and wait for the server to speak first. An
   [RFC 4253](https://www.rfc-editor.org/rfc/rfc4253) identification string is
   reported as `ssh` with product and version (for example `OpenSSH 9.6p1`).
   SMTP greetings containing `SMTP` or `ESMTP`, POP3 greetings identifying
   Dovecot or POP3, IMAP greetings with `IMAP4rev1` or `IMAP4rev2` capabilities,
   complete ManageSieve capability greetings, FTP greetings with an explicit
   `FTP` token, rsync daemon greetings beginning `@RSYNCD:`, and Telnet
   greetings that open with well-formed RFC 854 option negotiation are also
   recognized. Telnet results list the negotiated options (for example
   `DO NAWS`) and any login prompt that followed them. A bare `220` or `+OK` stays unknown because other protocols
   use those codes. Unrecognized banners remain in the final evidence.
2. **Port hints** raise the initial probability of familiar protocols and
   make their probes eligible. They do not assert an identity:

   | Port | Candidate probes |
   | --- | --- |
   | TCP/53 | `dns` (CHAOS `version.bind`) |
   | TCP/1080 | `socks` |
   | TCP/502, TCP/44818 | `modbus`, `ethernetip` |
   | TCP/102, TCP/4840 | `s7`, `opcua` |
   | TLS ports such as 443, 8443, 993 | `tls`, `http` |
   | HTTP ports such as 80, 8080 | `http`, `tls` |

3. **Fallback probes** on every port the banner leaves unidentified, set by
   `--service-fallback`: `tls,http,database` for `tcp-full` and `deep-scan`;
   `database` for `database`; `tls,http` for `tcp-common`, `windows`,
   `filesystem` and `web`; or `none`.

   The `database` probe finds a client-first database on any port. A port
   number supplies a prior (a PostgreSQL SSLRequest on 5432, a TDS PRELOGIN on
   1433). A nested planner selects each exchange from its current hypotheses,
   each on its own connection: Redis PING, PostgreSQL SSLRequest, TDS PRELOGIN,
   MongoDB hello, Bolt, CQL, Memcached `version`, ZooKeeper `srvr`, and an HTTP
   `GET /` when the `http` probe is off. Database HTTP exchanges are omitted
   when the outer HTTP probe already parses the same identities. It stops at the first match, when a
   connection fails, when the Redis or Memcached text request is ignored, or
   at the second request that is ignored. With `database` enabled, a MySQL or
   MariaDB greeting is recognized from the banner on any port.

After each active response, Nyxr updates `P(protocol family | evidence)` using
the probe's match likelihood. It estimates each untried probe's expected
reduction in Shannon entropy and divides that gain by the probe's relative
cost. The highest scoring eligible probe runs next. The likelihoods and costs
are explicit estimates in the planner, so these probabilities are planning
signals, not empirically calibrated product or version confidence. A validated
response still supplies the service identity and its separate confidence.
Silence, connection failure and cancellation leave the hypotheses unchanged;
another protocol does not become confirmed merely because probes time out.
Recognizable server-first greetings on active connections are reused too.

The native and declarative conversations use the same execution boundary.
Each target has independent planner state, and each probe is attempted at most
once at its planning level. Work ends on identification, exhausted candidates,
cancellation, a probe budget, or expected gain below 0.0001 bits. The default
engine budget is 32 planned active steps, including database exchanges, TLS
application probes and product validation. The composite database selection
does not consume a step; protocol-specific handshake steps have their own
bounds. These limits supplement the existing connection rate, worker queue,
per-exchange deadline and evidence byte limits.

Response shape can add a safe follow-up that was not in the initial candidate
set. A RESP error to an HTTP request makes a Redis PING eligible, including on
an unusual port. A TLS listener's “HTTP request to an HTTPS server” error
causes a TLS handshake instead of a false plain-HTTP match. Each probe runs at
most once. The target's enabled probes and fallback setting still bound the
active work.

When an HTTP response itself contains a recognizable database identity (for
example an Elasticsearch product header), Nyxr extracts it from that exchange
without sending a second GET, including when HTTP is carried inside TLS.

A service is claimed only from a matched response, never from the port number.
Unrecognized or absent responses produce `fingerprint: "unknown"` with the raw
bytes retained, so they can seed future signatures.

All probes are unauthenticated, read-only handshakes. `ot-safe` permits only
the Modbus, EtherNet/IP, S7, OPC UA and LOGO!Soft (`logo`, TCP/10005) reads; see
[OT and IoT](ot-and-iot.md#industrial-identity-probes).

Available probes for `--service-probes`: `banner`, `ssh`, `tls`, `http`, `dns`,
`socks`, `modbus`, `ethernetip`, `s7`, `opcua`, `logo`, `database`, `nmap`, `smb`,
`rdp`, `msrpc`, `ldap`, `kerberos`, `nfs`.

The `smb`, `rdp`, `msrpc`, `ldap` and `kerberos` probes identify the services
Windows and Active Directory hosts propagate; see
[Profiles](profiles.md#windows-profile). The `nfs` probe, the SMB probe and the
HTTP and banner probes together identify network file systems and object
storage; see [the filesystem profile](profiles.md#filesystem-profile).

## TLS

TLS is one shared subsystem. For every handshake it records:

- Protocol version, cipher suite, ALPN, OCSP stapling and SCT count.
- The presented certificate chain: subject, issuer, serial, SANs, validity,
  key algorithm and size, signature algorithm, self-signed flag and SHA-256.

Trust is not verified; the chain is recorded as presented. nyxr then identifies
the service inside TLS: HTTP (reported as `https`, using native HTTP/2 on the
same connection when ALPN selected h2) or a server-first banner such as IMAPS. On ports not known
to be server-first, a greeting that arrives ahead of the HTTP reply is matched
with the same banner rules, so IMAPS or SMTPS on an unusual port is still
named. A PostgreSQL 17+ listener that refuses the HTTP ALPN offer is retried
with ALPN `postgresql` (direct SSL).

### Hostnames and SNI

A target given as a DNS name is resolved once, when the scan is planned. Every
resolved address must pass `--allow-targets` like a literal address; the name
authorizes nothing. nyxr keeps up to four names per address, in the order
given, lower case. The first name is sent as SNI in the default handshake, and
`tls.server_name` records the SNI that was actually sent (empty for an
address-only target). `tls.profile` names the ClientHello that produced the
record (`default`).

### Alternative ClientHello profiles

`--service-tls-profiles` (request field `service_tls_profiles`) adds a bounded
set of extra handshakes after the default handshake has identified TLS. Each
one is a separate connection with the TLS probe's own deadline and the
service rate limit, and nothing is sent after it completes:

| Profile | ClientHello |
| --- | --- |
| `tls13` | TLS 1.3 only |
| `tls12` | TLS 1.2 only, Go's secure cipher suites |
| `legacy` | TLS 1.0–1.1, every suite Go implements |
| `no-sni` | The default offer without SNI; only for hostname targets |
| `vhosts` | The default offer once for each additional name (at most three) |

Use a comma list, `all`, or `none` (the default). Each result in
`tls.profiles` has an `outcome`: `negotiated` (with version, suite, ALPN and
leaf SHA-256), `alert` (with the alert name, for example `protocol_version`
or `unrecognized_name`), `plaintext` (a non-TLS answer such as an HTTP 400),
`no-response` or `error`. `ot-safe` refuses alternative profiles.

When handshakes that sent the same SNI present different leaf certificates,
both values are kept in `fingerprint_conflicts` with the evidence of each
side. This can mean several backends behind one address or an intercepting
middlebox; nyxr does not decide which.

## TLS and SSH fingerprints

nyxr derives versioned, normalized fingerprints from bytes it already
retained, so they cost no extra traffic:

- `nyxr-tls-server/v1`: the negotiated version, cipher suite and ServerHello
  extension order, from each handshake whose ServerHello was fully retained.
  The value depends on the client offer, so compare values only within the
  same `profile`.
- `nyxr-ssh-kexinit/v1`: the server's KEXINIT kex, host-key and
  server-to-client cipher, MAC and compression lists, in wire order.

Each `app_fingerprints` entry has the `method`, the normalized string, its
SHA-256 `value`, the `profile` and `server_name` where relevant, and the index
of its source `evidence`. A value computed from a cut-off exchange is not
guessed; if the message is incomplete there is no entry.

For SSH, the host-key exchange also fills `ssh`: the server's algorithm lists
(observed) and `negotiated`, the algorithms both offers would select under the
RFC 4253 rule. `negotiated` is labeled `inferred` because the server never
states it. When the two sides share no algorithm, the server's offer is still
recorded and `negotiation_error` explains why no host key was verified.

These fingerprints describe software configuration. Many unrelated hosts share
them, so they never join assets (only a signature-verified SSH host key does),
and they never confirm an operating system, device class or intermediary
role.

## HTTP

The HTTP probe sends `GET /` and reports the status, the `Server` header parsed
into product and version, the page title, content type, `Location` and
authentication headers.

When ALPN selects `h2`, Nyxr sends one HTTP/2 `GET /` stream and retains the
binary preface, frames and response as evidence. Frame size/count, total wire
input, decoded header size, body size and timeout are bounded. The result
includes `http.version: "HTTP/2"`; the same identity parsers extract the Server
header, title and HTTP database metadata.

An `envoy` Server token makes a single product validator eligible. It requests
the documented [Envoy GET /server_info](https://www.envoyproxy.io/docs/envoy/latest/operations/admin#get--server_info)
over the observed HTTP transport and checks the build-version format, lifecycle
state, command-line-options object and uptime. A validated response reports
`Envoy Proxy`, extracts its version, and records `envoy.validation` and
`envoy.confidence` derived from the product hypothesis update. The product
score also carries `envoy.confidence_method: heuristic` and
`envoy.confidence_model: nyxr-planner/v1`; it is not a measured probability.
Generic JSON,
an HTTP error, a timeout or a missing admin endpoint cannot strengthen the
header claim. This follow-up requires the HTTP probe to be enabled and fits
within the same target budget.

## SOCKS

The `socks` probe identifies SOCKS4 and SOCKS5. For SOCKS5 servers that accept
no-authentication negotiation, it requests a UDP association and records the
relay address and port the server returns. That relay exists only for the TCP
session and is reported as a transient allocated endpoint; nyxr does not infer
that an unrelated static UDP port is open.

TCP/1080 is in `top100`. Use `--service-fallback socks` to try it on other
proxy ports.

## Evidence

Every exchange is kept with the observation:

| Field | Content |
| --- | --- |
| Probe and layer | Which probe ran, over `tcp` or `tls` |
| Timing | Start time and duration |
| Bytes | Request and response, up to 4 KiB per direction, flagged when truncated |
| Result | The matcher that recognized the response, or the error |

Service records also include `service_hypotheses` (the final family
probabilities) and `probe_decisions` (the selected probe, expected information
gain in bits, cost-adjusted score, and probabilities at selection time). These
make the adaptive path inspectable in JSON and stored history. `probe_updates`
records matched, unmatched or inconclusive outcomes, recognized response
signals, before/after hypotheses, and zero-based evidence ranges (start
inclusive, end exclusive). Nested conversations have their own hypothesis
distributions; parent updates summarize the completed machine rather than
representing additional independent evidence. `probe_stop_reason` explains why
the target stopped. The web UI's **Detection path** shows these updates and
their exchange numbers in the retained evidence list.

The web UI shows these exchanges under each service observation, and
`nyxr history --scan <id> --json` returns them from the database. `nyxr history
--unknown --json` lists every unrecognized response for signature work.
In terminal output, an unknown service shows the first received response on
the service line: its captured byte count and up to 16 space-separated hex
bytes. Sent bytes and later responses stay in stored evidence but are not
printed. Identified services do not print banner bytes.

With a service stage active, output uses the versioned `nyxr/v1` record stream
described in [Output records](../reference/output-records.md).

## Tuning

| Flag | Default comes from | Effect |
| --- | --- | --- |
| `--service-probes` | Profile | Comma list of probes to allow |
| `--service-fallback` | Profile | Probes for silent ports without a port hint, or `none` |
| `--service-timeout` | Profile | Upper bound for each probe |
| `--service-workers` | Profile | Concurrent service workers |
| `--service-rate` | Profile | New service connections per second (`0` = unlimited) |

## Nmap service-probe interoperability

nyxr can load a user-supplied
[`nmap-service-probes`](https://nmap.org/book/vscan-fileformat.html) file at
runtime. The file belongs to the Nmap Project and is licensed under the Nmap
Public Source License. **nyxr never bundles or redistributes it.** You point
nyxr at a copy you already have, and its path and SHA-256 are recorded as
provenance.

```sh
# Summarize what can be used from a database
nyxr probe import /usr/share/nmap/nmap-service-probes
nyxr probe import /usr/share/nmap/nmap-service-probes --json

# Match banners against it during a service scan
nyxr scan --service --nmap-service-probes /usr/share/nmap/nmap-service-probes \
  --ports 21,25,80,110,143 192.0.2.10
```

`probe import` reports how many probes and match rules were read, how many
patterns compiled and how many were skipped. Patterns are compiled with Go's
RE2 engine. Patterns that need PCRE features RE2 lacks (backreferences,
lookaround, possessive quantifiers) are skipped and counted, so a database
always loads as far as it safely can.

At scan time, the `nmap` probe, enabled automatically by
`--nmap-service-probes`, matches the passively read banner against the
database's `NULL` probe rules:

- A hard match is reported at 90% confidence, a softmatch at 75%.
- The matching probe and rule line are kept in the observation's `nmap.*`
  attributes, and the banner is kept as evidence.
- No traffic is sent beyond the banner read that already happens.
- The built-in SSH, TLS, HTTP and DNS matchers take precedence.

Imported *active* TCP probes are not sent yet. For UDP payloads from the same
file, see [Using Nmap UDP probes](udp.md#using-nmap-udp-probes). Remote API
requests may not name a server-side probes file.

## Nmap NSE scripts

With Nmap installed locally, the CLI can run selected NSE scripts after nyxr
discovers open TCP or UDP ports:

```sh
nyxr scan --profile tcp-basic --ports 80,443 --nse-scripts http-title,ssl-cert \
  --nse-timeout 30s --json 192.0.2.10
```

Use individual script names from the local Nmap installation. nyxr verifies
that every named script belongs to Nmap's `safe` category and excludes scripts
also tagged `intrusive`, `exploit`, `dos`, `external`, `fuzzer` or `brute`.
Category names, wildcards, paths, script expressions and script arguments are
not accepted. Scripts in other categories cannot run through this bridge.

Nmap rechecks nyxr's discovered open ports before applying each script's
portrule. It runs one Nmap process per host, with at most four processes at
once and a per-host timeout. The bridge accepts at most 16 named scripts and
1024 discovered open ports per scan. Nmap's scan is subject to the configured
overall or per-host rate when either is set. UDP NSE scans require the local
privileges Nmap normally requires for `-sU`.

Each result is a `script` observation in text, JSON and stored history. Its
`nse` object keeps Nmap's readable output and nested XML fields. Host script
results have `transport: "host"`. This bridge is available to local CLI scans;
the API does not execute local Nmap scripts.
