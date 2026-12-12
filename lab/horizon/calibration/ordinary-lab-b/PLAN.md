# ordinary-lab-b: registered collection plan (#78)

This plan follows `../ordinary-lab-a/PLAN.md` step 4. Truth, prediction,
cost and analysis rules are unchanged from that plan, and this directory's
`harness.py` is a copy of study A's harness. The only harness changes:
the Windows path is removed, root SSH to the Kali guest is added (the same
native commands as for the LXCs), and the two fixes in
`../ordinary-lab-a/ERRATA.md` are already applied. The commit that first adds
these files is the registration record. None of them is edited after
collection starts.

## What is evaluated

The scanner is the frozen candidate revision `b13a8bc`. It was chosen using
only study A's tuning cases:

- Connect probes on macOS get one extra second, so a RST to the non-ECN SYN
  retry is honoured. Before this, closed ports could read `filtered`.
- FreeBSD 15 SYN/ACK option order maps to `BSD/macOS`, which makes the stack
  rule family `nyxr-tcp-stack/v2`.

No other scoring or decision rule changed. In particular, the asset-link
false match and the Windows stack signature seen in study A's holdout were
not used.

## Population

- **Tuning:** study A's tuning machines t-web, t-mail, t-db (LXCs) and t-bsd
  (FreeBSD VM), scanned again.
- **Holdout:** fresh machines never scanned before. These are hb-web,
  hb-mail and hb-db (Debian 12, 13 and 11 LXCs on pve2), plus hb-kali (Kali
  Linux arm64, kernel 7.2, on the Fusion host-only segment). hb-kali gives
  the only fresh-kernel OS case and the only fresh host-only port cases.
- **Holdout pairs:** two addresses of one container, distinct containers
  sharing a TLS certificate, distinct containers sharing copied SSH host
  keys, and unrelated machines.

## Unavailable

Unavailable strata: Windows (its study A holdout results were viewed, so it
is not fresh), BSD holdout (the FreeBSD 15 rule is checked on tuning only),
UDP, IPv6, routed paths, intermediaries and device class.

## Conditions

pve2 rebooted between the two studies, and the tuning LXCs were started again
with the same addresses. The scanner was off the corporate VPN in both
studies.
