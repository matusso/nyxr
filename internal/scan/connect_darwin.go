package scan

import "time"

// ecnFallback extends connect probes on macOS: it ignores a RST answering an
// ECN-setup SYN and retries without ECN one second later, so with a short
// deadline a closed port times out and reads as filtered. Turning ECN off per
// socket needs a private option that unprivileged processes cannot set.
const ecnFallback = time.Second
