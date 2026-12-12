# Harness errata after registration

Each item below was fixed after collection started. None changes truth
labels, prediction rules, case membership or the scanner. Each one made the
harness crash or ignore records that PLAN.md already names as inputs.

1. `packets()` passed `stderr=` together with `capture_output=True`, so
   Python raised before reading any capture. The `stderr` argument is gone.
2. `observations()` kept only `kind: "port"` records. PLAN.md takes protocol
   and product from the *service* observation, which nyxr emits as
   `kind: "service"`. Both kinds are now kept. Before the fix, every protocol
   and product case read `unknown`.

The post-scan truth check accepted postfix's `smtpd` child as the owner of
:25. That check runs outside the harness, and `build` uses the pre-scan
inventory, where the owner is `master`.
