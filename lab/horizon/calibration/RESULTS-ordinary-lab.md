# Ordinary confidence calibration: measured lab results (#78)

These results come from two registered studies of operator-owned lab
machines. They support lab-scoped conclusions only. **Every numeric
confidence stays `heuristic`.** No score is described as calibrated (see
"Decision" below).

| Study | Registered | Scanner revision | Cases | Dataset SHA-256 | Registration SHA-256 |
|---|---|---|---|---|---|
| [ordinary-lab-a](ordinary-lab-a/PLAN.md) | 2026-12-11T20:27:39Z, commit `633c41d` | `2ac16bb` (baseline rules) | 143 | `7136087ad47c8f02…` | `5b41349fade26bbe…` |
| [ordinary-lab-b](ordinary-lab-b/PLAN.md) | 2026-12-12T12:06:29Z, commit `7bc3b55` | `b13a8bc` (frozen after A's tuning) | 138 | `aa11a6177d5c6748…` | `c71efeac4554364e…` |

Full hashes, per-row Wilson intervals, ECE and Brier diagnostics, and costs
are in `ordinary-lab-*/run-*/report.json`. Every case, with its truth,
prediction, score and evidence hash, is in `dataset.json`. Raw scans, pcaps
and native truth are kept next to them.

To reproduce:

```sh
nyxr calibration evaluate --dataset lab/horizon/calibration/ordinary-lab-b/run-b/dataset.json
```

## Population and method

The lab has eight machines in study A and eight in study B:

- Debian 11, 12 and 13 LXCs on Proxmox (LAN). They share one kernel, so all
  their OS cases form one group.
- FreeBSD 15.1 and Windows 11 build 26200 VMs (study A), and a Kali arm64 VM
  (study B), on a VMware Fusion host-only segment.
- The scanner is macOS on Apple silicon, running a connect scan with
  `--service` plus a raw-SYN `--fingerprint` scan.

Truth comes from each target's native state (`ss`/`sockstat`/
`Get-NetTCPConnection`, nft rules, kernel, keys), never from scanner output.
Costs come from an independent tcpdump capture.

Tuning used study A's tuning rows only. Two defects were fixed and the
revision frozen. Study A's holdout was then read, giving the baseline
held-out result. Study B re-scanned the tuning machines and four fresh
holdout machines with the frozen revision, giving the held-out result for
the tuned revision.

## Held-out results

Format: correct/n, and false matches and unknowns with conditional 95%
Wilson intervals. g = distinct groups. Intervals assume IID cases; they are
not cluster-adjusted.

| Claim | Stratum | A (baseline) | B (frozen) |
|---|---|---|---|
| port state | LAN | 22/22, g=3; false 0 [0–15%] | 21/21, g=3; false 0 [0–15%] |
| port state | host-only | 4/5, g=1; 1 false (closed→filtered) | 5/5, g=1 (fresh Kali) |
| protocol | LAN | 11/16; false 0 [0–19%]; unknown 5 [14–56%] | 10/15; false 0 [0–20%]; unknown 5 [15–58%] |
| protocol | host-only | 1/4; unknown 3 (Windows msrpc/smb) | 2/3; unknown 1 (ftp) |
| product | LAN | 10/16; false 0 [0–19%]; unknown 6 | 9/15; false 0 [0–20%]; unknown 6 |
| product | host-only | 1/4; unknown 3 | 2/3; unknown 1 |
| OS | host-only | 0/1 (Windows: no matching rule) | 1/1 (Kali Linux) |
| asset link | LAN | 2/4; **1 false `same` at 0.95**; 1 unknown | 2/4; **1 false `same` at 0.95**; 1 unknown |

Costs are per claim and shared by claims on the same port. For example,
study B's LAN port-state holdout used 225 scanner packets over a 30.4 s total
span. See the reports for every row.

## Findings

1. **macOS connect scans misread closed ports (fixed in `b13a8bc`).** macOS
   ignores a RST that answers its ECN-setup SYN, then retries without ECN
   1 s later. With the default 1 s timeout, closed ports read `filtered` at
   65 confidence. This was seen on host-only FreeBSD (tuning) and Windows
   (A holdout). Connect probes on darwin now get one extra second. Fresh
   host-only holdout in study B: 5/5 correct.
2. **FreeBSD 15 stacks were unmatched (fixed, `nyxr-tcp-stack/v2`).** Its
   SYN/ACK option order is MSS, NOP, WS, SACK, TS. This was checked on
   tuning only; no BSD holdout was available.
3. **Windows 11 build 26200 sends the same option order as FreeBSD 15**, at
   TTL 128. The TTL gate keeps it `unknown` rather than wrongly `BSD/macOS`.
   No Windows rule was added, because the evidence is held out and a fresh
   Windows machine was not available.
4. **Cloned SSH host keys merge distinct assets.** In both holdouts, two
   containers with copied host keys came out `same` at 0.95. This is a real,
   overconfident false asset link. Distinct containers sharing only a TLS
   certificate were correctly kept `separate` (blocked hypothesis). The
   identity rules were not changed, because the evidence is held out. It
   needs its own follow-up.
5. **Named protocol and product claims were never wrong** (0 false matches
   in 69 held-out cases across both studies). Coverage is the gap: ftp
   (vsftpd and proftpd banners), redis, mysql/mariadb, postgresql, memcached,
   lpd and Windows msrpc/smb stay `unknown` under default `--service`
   probes. Unknown rates were 31–40% on LAN.
6. **Asset links never claim `separate` for unrelated machines.** Without
   a blocking signal the result is `unknown`. That is by design, and it is
   counted as a miss.

## Collection failures (retained)

In study B's tuning re-scan, two targets got no packets at all. The first
was t-mail, so all 6 ports read `filtered` and its OS read `unknown`. The
second was t-web's second address, so that `same` pair read `unknown`. Their
captures contain no frames, not even ARP. The scanner's network had just
come off a full-tunnel VPN. These cases stay in the dataset as recorded
errors. They affect tuning rows only.

## Decision

No numeric score in nyxr-rules/v1, nyxr-planner/v1, nyxr-tcp-stack/v2 or
nyxr-identity/v2 is described as calibrated:

- Held-out groups per stratum are 1–4.
- Device class, UDP, IPv6, routed paths and intermediaries are unavailable.
- The asset-link score is demonstrably overconfident on cloned keys.
- Scores of 1.0 or 0.95 on named protocol and product claims matched
  observed accuracy in this lab. Three to six groups cannot support a
  population claim.

Output keeps `confidence_method: heuristic`. A future study should add real
embedded and OT devices, UDP, routed paths, and more independent kernels per
split before revisiting this.
