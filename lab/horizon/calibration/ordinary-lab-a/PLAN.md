# ordinary-lab-a: registered collection plan (#78)

Frozen before any study traffic. `registration.json` lists every case. Together
with `manifest.json` (population, truth vocabulary, product aliases, scanner
argv) and `harness.py` (truth, prediction and cost extraction), it is the
dated record cited by `record_ref`. The commit that first adds these files is
the registration record. None of them is edited after collection starts.
Corrections go in a new study.

## Population

These are the eight lab machines in `manifest.json`, all built for this study
and owned by the operator. Six are throwaway Debian 11, 12 and 13 unprivileged
LXCs on Proxmox node pve2 (LAN, DHCP). The other two are VMware Fusion guests:
FreeBSD 15.1 arm64 and Windows 11 arm64 build 26200, on a host-only network.
The scanner runs on macOS on Apple silicon. The study covers TCP over IPv4
only.

Unavailable strata: UDP, IPv6, routed/WAN paths, intermediaries and proxies,
device class (no embedded or industrial equipment), and OS versions. Holdout OS
covers only Windows: the LXCs share one pve2 kernel, so all their OS cases form
a single group in the tuning split. The Windows firewall is disabled and RDP is
off, so Windows has no filtered case. FreeBSD has no filtered case either.

## Truth (independent of the scanner)

`harness.py inventory` reads each machine's native state:

- **LXCs:** `pct exec` on pve2 gives `ss -ltnp`, `nft list ruleset`, package
  versions, SSH host-key and TLS fingerprints.
- **FreeBSD:** SSH gives `sockstat`.
- **Windows:** WinRM network logon is refused by local policy, so the operator
  pastes a read-only PowerShell line at the console. It POSTs
  `Get-NetTCPConnection -State Listen` with owning processes, firewall profile
  state and the RDP flag to the scanner host.

Truth for each case:

- **Port state:** `open` when a planned listener is bound to the wildcard or
  the target address, and the owning process matches the manifest product.
  `filtered` when an nft drop rule covers the port. `closed` otherwise.
- **Protocol and product:** the manifest label for that port, valid only when
  the owning process matches. A mismatch aborts.
- **OS:** platform family at the granularity nyxr-tcp-stack/v1 can express:
  `Linux`, `BSD/macOS`, `Windows`.
- **Asset link:** built in. Two addresses of one container are `same`. Distinct
  containers sharing a TLS key and certificate, sharing copied SSH host keys,
  or simply unrelated are `separate`.

## Predictions

The scanner is the nyxr binary built from the registration commit, with the
argv given in `manifest.json`. Each machine gets one connect `--service` scan
into a shared study database, plus one raw-SYN `--fingerprint` scan. Each
second address gets a connect scan only.

- **Port state:** the `tcp-connect` observation's state. Score =
  confidence/100.
- **Protocol:** the service observation's `service`, or `unknown`. Score = the
  probability of the matching planner hypothesis, when one exists.
- **Product:** the lowercased product with a trailing `-compatible` removed. It
  is correct only when it is in the truth product's alias list in the manifest.
  An empty product means `unknown`. Score = observation confidence/100.
- **OS:** the single TCP-stack family across ports. Conflicting families or
  none give `unknown`. Score = confidence/100.
- **Asset link:** both addresses in one identity give `same`, scored by
  `link_confidence`. A blocked hypothesis gives `separate`. An unblocked one
  gives `same`, scored by its confidence. Otherwise `unknown`.

## Costs

Costs come from tcpdump on the scanner host, not from nyxr counters:

- **Port, protocol and product claims:** scanner-to-target packets for that
  port, and the span of that port's packet timestamps. Service claims share
  the port's cost.
- **OS claims:** the fingerprint run's packets and span.
- **Same-asset links:** the cost of scanning the second address.
- **Other links:** 0, because they are derived from scans already counted.

Whole-run monotonic durations are kept in each `meta.json`.

## Analysis and tuning protocol

1. Collect all registered cases in one pass and keep every failure.
2. Evaluate with `nyxr calibration evaluate`. Inspect only the tuning-split
   rows (filtered with jq) while choosing changes to scoring or decision
   rules.
3. Freeze the candidate revision, with a new model version for each changed
   rule family. Only then read the holdout rows of this study. They are the
   held-out result for the registered baseline rules.
4. If any rule changed, register `ordinary-lab-b` before its traffic: re-scan
   the tuning machines with the frozen revision and add fresh holdout machines
   never scanned before. Its holdout rows are the held-out result for the
   tuned rules.
5. Publish every row: errors, unknowns, group counts, costs and conditional
   Wilson intervals, including negative results. Conclusions apply to this lab
   only. A numeric score is described as calibrated only if held-out evidence
   supports it within this scope. Otherwise it stays `heuristic`.

## Known before registration

A harness pilot on a separate, since-destroyed LXC (outside the population)
showed one effect. macOS connect scans send ECN-setup SYNs and ignore the RST
answering them, then retry without ECN about 1 s later. With the default 1 s
timeout, closed ports can therefore read as `filtered`. This was recorded here
before collection. No rule was changed because of it.
