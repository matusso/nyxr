#!/usr/bin/env bash
# Privileged AF_PACKET classification and NIC-counter gate, isolated in two namespaces.
set -euo pipefail
for tool in ip python3 go; do command -v "$tool" >/dev/null || { echo "missing $tool" >&2; exit 2; }; done
if [[ $(id -u) -ne 0 ]]; then echo "run as root (CAP_NET_ADMIN and CAP_NET_RAW are required)" >&2; exit 2; fi
cd "$(dirname "$0")/../.."
out=${1:-tests/performance/latest-linux}
mkdir -p "$out"
out=$(cd "$out" && pwd)
{
  date -u '+UTC %Y-%m-%dT%H:%M:%SZ'
  go version
  go env GOOS GOARCH GOMAXPROCS CGO_ENABLED
  uname -a
  sed -n '/model name/{p;q;}' /proc/cpuinfo
  ip -Version
} >"$out/environment.txt"
printf 'sudo bash tests/lab/linux-netns.sh %q\n' "$out" >"$out/command.txt"
tmp=$(mktemp -d)
src="nyxr-src-$$"
dst="nyxr-dst-$$"
cleanup() {
  [[ -n ${server_pid:-} ]] && kill "$server_pid" 2>/dev/null || true
  [[ -n ${udp_pid:-} ]] && kill "$udp_pid" 2>/dev/null || true
  [[ -n ${icmp_dump_pid:-} ]] && kill "$icmp_dump_pid" 2>/dev/null || true
  if [[ -n ${xdp_pin_dir:-} ]]; then
    ip -n "$src" link set dev nxsrc xdp off 2>/dev/null || true
    rm -f "$xdp_pin_dir/program" "$xdp_pin_dir/xsks" "$xdp_pin_dir/filter" 2>/dev/null || true
    rmdir "$xdp_pin_dir" 2>/dev/null || true
  fi
  ip netns del "$src" 2>/dev/null || true
  ip netns del "$dst" 2>/dev/null || true
  rm -rf "$tmp"
}
trap cleanup EXIT
CGO_ENABLED=0 go build -o "$tmp/nyxr" ./cmd/nyxr
ip netns add "$src"
ip netns add "$dst"
ip link add nxsrc type veth peer name nxdst
ip link set nxsrc netns "$src"
ip link set nxdst netns "$dst"
ip -n "$src" link set lo up
ip -n "$dst" link set lo up
ip -n "$src" link set nxsrc address 02:00:00:00:00:01
ip -n "$dst" link set nxdst address 02:00:00:00:00:02
ip -n "$src" addr add 10.77.0.1/24 dev nxsrc
ip -n "$dst" addr add 10.77.0.2/24 dev nxdst
# Skip duplicate address detection so ULA and link-local addresses are usable
# as soon as the links are up.
ip netns exec "$src" sysctl -qw net.ipv6.conf.nxsrc.accept_dad=0
ip netns exec "$dst" sysctl -qw net.ipv6.conf.nxdst.accept_dad=0
ip -n "$src" -6 addr add fd77::1/64 dev nxsrc nodad
ip -n "$dst" -6 addr add fd77::2/64 dev nxdst nodad
ip -n "$src" link set nxsrc up
ip -n "$dst" link set nxdst up
ip netns exec "$dst" python3 -u -c 'import socket
s=socket.socket(socket.AF_INET,socket.SOCK_STREAM); s.bind(("10.77.0.2",8080)); s.listen(128)
while True:
 conn,peer=s.accept(); conn.close()' >"$tmp/server.log" 2>&1 &
server_pid=$!
# One IPv6 listener serves both fd77::2 and the EUI-64 link-local address.
ip netns exec "$dst" python3 -u -c 'import socket
s=socket.socket(socket.AF_INET6,socket.SOCK_STREAM); s.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_V6ONLY,1); s.bind(("::",8080)); s.listen(128)
while True:
 conn,peer=s.accept(); conn.close()' >"$tmp/server6.log" 2>&1 &
server6_pid=$!
# UDP echo on 53001 and 53005 for both families; the lossy-path gate drops
# every second datagram to 53005.
ip netns exec "$dst" python3 -u -c 'import selectors, socket
sel=selectors.DefaultSelector()
for fam,host in ((socket.AF_INET,"10.77.0.2"),(socket.AF_INET6,"fd77::2")):
 for port in (53001,53005):
  s=socket.socket(fam,socket.SOCK_DGRAM); s.bind((host,port)); sel.register(s,selectors.EVENT_READ)
while True:
 for key,_ in sel.select():
  data,peer=key.fileobj.recvfrom(4096); key.fileobj.sendto(data,peer)' >"$tmp/udp.log" 2>&1 &
udp_pid=$!
ready=0
for _ in {1..50}; do
  if ip netns exec "$dst" python3 -c 'import socket; s=socket.create_connection(("10.77.0.2",8080),.05); s.close()' 2>/dev/null; then ready=1; break; fi
  sleep .02
done
if [[ $ready != 1 ]] || ! kill -0 "$server_pid" 2>/dev/null; then cat "$tmp/server.log" >&2; exit 1; fi
if ! kill -0 "$server6_pid" 2>/dev/null; then cat "$tmp/server6.log" >&2; exit 1; fi
if ! kill -0 "$udp_pid" 2>/dev/null; then cat "$tmp/udp.log" >&2; exit 1; fi
ports=8080,8081
if command -v iptables >/dev/null; then
  ip netns exec "$dst" iptables -A INPUT -p tcp --dport 8082 -j DROP
  ports+=,8082
else
  echo "iptables unavailable: filtered-port gate skipped" >&2
fi
ports6=8080,8081
if command -v ip6tables >/dev/null && ip netns exec "$dst" ip6tables -A INPUT -p tcp --dport 8082 -j DROP 2>/dev/null; then
  ports6+=,8082
else
  echo "ip6tables unavailable: IPv6 filtered-port gate skipped" >&2
fi
# UDP transactions over both families: open (echo), closed (ICMP port
# unreachable), silent firewall drop, administrative REJECT, and a path that
# loses every second datagram. Raw ICMP is available as root, so errors are
# correlated by their quoted probe. The ICMP frames are kept as a fixture.
icmp_pcap="$out/udp-icmp.pcap"
if command -v tcpdump >/dev/null; then
  ip netns exec "$src" tcpdump -i nxsrc -U -n -w "$icmp_pcap" 'icmp[0] = 3 or (icmp6 and ip6[40] = 1)' 2>"$tmp/tcpdump.log" &
  icmp_dump_pid=$!
  sleep 1
fi
udp_ports=53001,53002
for fw in iptables ip6tables; do
  command -v "$fw" >/dev/null || { echo "$fw unavailable: UDP firewall/loss gates need it" >&2; exit 2; }
  reject=icmp-admin-prohibited; [[ $fw == ip6tables ]] && reject=adm-prohibited
  ip netns exec "$dst" "$fw" -A INPUT -p udp --dport 53003 -j DROP
  ip netns exec "$dst" "$fw" -A INPUT -p udp --dport 53004 -j REJECT --reject-with "$reject"
  ip netns exec "$dst" "$fw" -A INPUT -p udp --dport 53005 -m statistic --mode nth --every 2 --packet 0 -j DROP
done
udp_ports+=,53003,53004,53005
for target in 10.77.0.2 fd77::2; do
  ip netns exec "$src" "$tmp/nyxr" scan --no-db --no-last-pcapng --profile custom --protocols udp --ports "$udp_ports" --send-hex 010203 --udp-retries 1 --workers 1 --timeout 300ms --json "$target" >>"$tmp/udp-results.jsonl"
done
cp "$tmp/udp-results.jsonl" "$out/udp-results.jsonl"
python3 - "$tmp/udp-results.jsonl" <<'PY' | tee "$out/udp-summary.txt"
import json, sys
rows = [r for r in map(json.loads, open(sys.argv[1])) if r.get('kind') != 'scan']
expected = {53001: 'open', 53002: 'closed', 53003: 'open|filtered', 53004: 'filtered', 53005: 'open'}
for target in ('10.77.0.2', 'fd77::2'):
    mine = {int(r['port']): r for r in rows if r['target'] == target}
    got = {p: r['state'] for p, r in mine.items()}
    assert got == expected, (target, got, rows)
    assert all('raw ICMP unavailable' not in r['reason'] for r in mine.values()), mine
    for r in mine.values():
        tx = r['udp_transaction']
        assert tx['schema'] == 'nyxr-udp-transaction/v1' and len(tx['source_ports']) == 1, r
    # Silence is never upgraded: the dropped port sent both attempts and stays open|filtered.
    assert mine[53003]['packets_tx'] == 2 and mine[53003]['packets_rx'] == 0, mine[53003]
    lossy = mine[53005]['udp_transaction']
    assert mine[53005]['packets_tx'] == 2 and lossy['attempt'] == 2 and lossy['datagrams'] == 1, mine[53005]
    for port in (53002, 53004):
        assert mine[port]['udp_transaction']['attempt'] == 1, mine[port]
    print('UDP classification', target + ':', got, '| lossy path answered attempt', lossy['attempt'])
PY
# Unconnected sockets (TFTP, BACnet, DHCP) get no socket error, so only the
# raw ICMPv4/ICMPv6 listener can attribute the error, by its quoted probe.
cat >"$tmp/unconnected.yaml" <<'YAML'
schema: nyxr/udp/v1
name: lab-unconnected
transport: udp
ports: [53002, 53004]
safety: safe
payload:
  encoding: hex
  data: "00016e7978722d6c6162006f6374657400"
match:
  - type: tftp
YAML
for target in 10.77.0.2 fd77::2; do
  ip netns exec "$src" "$tmp/nyxr" scan --no-db --no-last-pcapng --profile custom --protocols udp --ports 53002,53004 --payload "$tmp/unconnected.yaml" --workers 1 --timeout 300ms --json "$target" >>"$tmp/udp-quoted.jsonl"
done
cp "$tmp/udp-quoted.jsonl" "$out/udp-quoted.jsonl"
python3 - "$tmp/udp-quoted.jsonl" <<'PY' | tee -a "$out/udp-summary.txt"
import json, sys
rows = [r for r in map(json.loads, open(sys.argv[1])) if r.get('kind') != 'scan']
for target, family in (('10.77.0.2', 'ICMPv4'), ('fd77::2', 'ICMPv6')):
    mine = {int(r['port']): r for r in rows if r['target'] == target}
    # veth leaves the UDP checksum offloaded, so the quote cannot name the attempt.
    assert mine[53002]['state'] == 'closed' and mine[53002]['reason'].startswith(family + ' port unreachable (quoted UDP probe)'), mine
    assert mine[53004]['state'] == 'filtered' and mine[53004]['reason'].startswith(family + ' destination unreachable (quoted UDP probe)'), mine
    print(f'Raw {family} correlation {target}:', {p: (r['state'], r['reason']) for p, r in mine.items()})
PY
# ICMP rate limiting: the target's per-peer limiter (pinned to the 1000 ms
# Linux default; a short burst, then one error per second) runs dry during a
# closed-port sweep. Silence must never turn into open, and the adaptive
# retry delay must recover later errors.
ip netns exec "$dst" sysctl -qw net.ipv4.icmp_ratelimit=1000 net.ipv6.icmp.ratelimit=1000
for target in 10.77.0.2 fd77::2; do
  ip netns exec "$src" "$tmp/nyxr" scan --no-db --no-last-pcapng --profile custom --protocols udp --ports 54000-54019 --send-hex 010203 --workers 1 --timeout 150ms --json "$target" >>"$tmp/udp-ratelimit.jsonl"
done
cp "$tmp/udp-ratelimit.jsonl" "$out/udp-ratelimit.jsonl"
python3 - "$tmp/udp-ratelimit.jsonl" <<'PY' | tee -a "$out/udp-summary.txt"
import json, sys
rows = [r for r in map(json.loads, open(sys.argv[1])) if r.get('kind') != 'scan']
for target in ('10.77.0.2', 'fd77::2'):
    mine = [r for r in rows if r['target'] == target]
    states = [r['state'] for r in mine]
    assert len(mine) == 20 and set(states) <= {'closed', 'open|filtered'}, (target, states)
    assert 'open|filtered' in states, ('ICMP rate limit never engaged', target, states)
    paced = [r for r in mine if 1_000_000_000 in (r['udp_transaction'].get('retry_delays_ns') or [])]
    assert any(r['state'] == 'closed' for r in paced), ('no paced retry recovered an ICMP error', target, mine)
    print(f"ICMP rate limit {target}: closed {states.count('closed')}, open|filtered {states.count('open|filtered')}, "
          f"paced retries {len(paced)} ({sum(r['state'] == 'closed' for r in paced)} recovered)")
PY
if [[ -n ${icmp_dump_pid:-} ]]; then kill "$icmp_dump_pid"; wait "$icmp_dump_pid" 2>/dev/null || true; icmp_dump_pid=; fi
ip netns exec "$src" "$tmp/nyxr" scan --no-db --no-last-pcapng --tcp-mode syn --interface nxsrc --protocols tcp --ports "$ports" --workers 1 --timeout 250ms --json 10.77.0.2 >"$tmp/results.jsonl"
python3 - "$tmp/results.jsonl" "$ports" <<'PY'
import json, sys
rows = [r for r in map(json.loads, open(sys.argv[1])) if r.get('kind') != 'scan']
got = {int(row['port']): row['state'] for row in rows}
expected = {8080: 'open', 8081: 'closed'}
if '8082' in sys.argv[2]: expected[8082] = 'filtered'
assert got == expected, (got, expected, rows)
assert all(row['packets_tx'] == 1 for row in rows), rows
print('AF_PACKET classification:', got)
PY
ip netns exec "$src" "$tmp/nyxr" scan --no-db --no-last-pcapng --profile custom --protocols arp --interface nxsrc --timeout 300ms --json 10.77.0.2 >"$tmp/arp.jsonl"
if [[ ${NYXR_LAB_SKIP_NDP:-0} != 1 ]]; then
  ip netns exec "$src" "$tmp/nyxr" scan --no-db --no-last-pcapng --profile custom --protocols ndp --interface nxsrc --timeout 300ms --json fd77::2 >"$tmp/ndp.jsonl"
fi
python3 - "$tmp/arp.jsonl" "$tmp/ndp.jsonl" "${NYXR_LAB_SKIP_NDP:-0}" <<'PY'
import json, sys
paths = sys.argv[1:2] if sys.argv[3] == '1' else sys.argv[1:3]
for path, proto in zip(paths, ('arp', 'ndp')):
    rows = [r for r in map(json.loads, open(path)) if r.get('kind') != 'scan']
    assert len(rows) == 1 and rows[0]['transport'] == proto and rows[0]['state'] == 'responsive' and rows[0]['mac'] == '02:00:00:00:00:02', rows
    print(proto.upper(), 'discovery:', rows[0]['mac'])
PY
# IPv6 raw SYN: no --next-hop-mac, so the ULA target resolves through the
# route table and NDP, and the zoned link-local target stays scoped.
if [[ ${NYXR_LAB_SKIP_NDP:-0} != 1 ]]; then
  ip netns exec "$src" "$tmp/nyxr" scan --no-db --no-last-pcapng --tcp-mode syn --interface nxsrc --protocols tcp --ports "$ports6" --workers 1 --timeout 250ms --fingerprint --json fd77::2 fe80::ff:fe00:2%nxsrc >"$tmp/syn6.jsonl"
  python3 - "$tmp/syn6.jsonl" "$ports6" <<'PY'
import json, sys
rows = [r for r in map(json.loads, open(sys.argv[1])) if r.get('kind') != 'scan']
ports = [r for r in rows if r.get('kind') == 'port']
for target in ('fd77::2', 'fe80::ff:fe00:2%nxsrc'):
    got = {int(r['port']): r['state'] for r in ports if r['target'] == target}
    expected = {8080: 'open', 8081: 'closed'}
    if '8082' in sys.argv[2]: expected[8082] = 'filtered'
    assert got == expected, (target, got, expected, rows)
    for r in ports:
        if r['target'] != target or r['state'] not in ('open', 'closed'):
            continue
        assert r['packets_tx'] == 1, r
        stack = r['tcp_stack']
        assert stack['probe_profile'] == 'nyxr-syn6-v1' and stack['signature'].startswith('nx_tcp6_v1_'), stack
        assert stack['ip_id_behavior'] == 'not-applicable', stack
        assert all(s['ip_version'] == 6 and 'df' not in s and 'ip_id' not in s for s in stack['samples']), stack
    print('IPv6 SYN classification', target + ':', got)
PY
fi
ip -n "$src" -j -s link show nxsrc >"$out/nic-before.json"
start_ns=$(python3 -c 'import time; print(time.monotonic_ns())')
ip netns exec "$src" "$tmp/nyxr" scan --no-db --no-last-pcapng --tcp-mode syn --interface nxsrc --next-hop-mac 02:00:00:00:00:02 --protocols tcp --ports 21000-21099 --workers 4 --timeout 100ms --json 10.77.0.2 >"$tmp/load.jsonl"
end_ns=$(python3 -c 'import time; print(time.monotonic_ns())')
ip -n "$src" -j -s link show nxsrc >"$out/nic-after.json"
cp "$tmp/load.jsonl" "$out/load.jsonl"
python3 - "$out/load.jsonl" "$out/nic-before.json" "$out/nic-after.json" "$start_ns" "$end_ns" <<'PY' | tee "$out/summary.txt"
import json, sys
rows = [r for r in map(json.loads, open(sys.argv[1])) if r.get('kind') != 'scan']
assert len(rows) == 100 and all(row['state'] == 'closed' and row['packets_tx'] == 1 for row in rows), rows
before, after = [json.load(open(path))[0] for path in sys.argv[2:4]]
def counts(x, direction):
    stats = x.get('stats64', x.get('stats'))
    return stats[direction]['packets'], stats[direction]['dropped']
rx0, rxd0 = counts(before, 'rx'); tx0, txd0 = counts(before, 'tx')
rx1, rxd1 = counts(after, 'rx'); tx1, txd1 = counts(after, 'tx')
seconds = (int(sys.argv[5]) - int(sys.argv[4])) / 1e9
print(f'Fixed workload: 100 closed-port SYN probes, 4 workers, 100 ms timeout, one packet per probe')
print(f'Elapsed: {seconds:.3f}s; throughput: {100/seconds:.0f} probes/s; observed reply loss: 0/100 (0%)')
print(f'veth nxsrc counters: TX {tx1-tx0}, RX {rx1-rx0}, TX drops {txd1-txd0}, RX drops {rxd1-rxd0}')
PY
echo "Saved Linux lab environment, workload, results, and veth counters in $out"

if [[ ${NYXR_LAB_XDP:-0} == 1 ]]; then
  for tool in clang bpftool gcc; do command -v "$tool" >/dev/null || { echo "missing $tool for AF_XDP gate" >&2; exit 2; }; done
  xdp_pin_dir="${NYXR_LAB_BPFFS:-/sys/fs/bpf}/nyxr-lab-$$"
  ip netns exec "$src" bash tools/xdp/setup.sh nxsrc "$xdp_pin_dir"
  ip netns exec "$src" bpftool map show pinned "$xdp_pin_dir/xsks" >"$out/xdp-map.txt"
  ip netns exec "$src" "$tmp/nyxr" scan --no-db --no-last-pcapng --tcp-mode syn --interface nxsrc --xdp-pin-dir "$xdp_pin_dir" --protocols tcp --ports "$ports" --workers 1 --timeout 250ms --json 10.77.0.2 >"$out/xdp-results.jsonl"
  python3 - "$out/xdp-results.jsonl" "$ports" <<'PY'
import json, sys
rows = [r for r in map(json.loads, open(sys.argv[1])) if r.get('kind') != 'scan']
got = {int(row['port']): row['state'] for row in rows}
expected = {8080: 'open', 8081: 'closed'}
if '8082' in sys.argv[2]: expected[8082] = 'filtered'
assert got == expected, (got, expected, rows)
assert all(row['packets_tx'] == 1 for row in rows), rows
print('AF_XDP classification:', got)
PY
  ip -n "$src" -j -s link show nxsrc >"$out/xdp-nic-before.json"
  start_ns=$(python3 -c 'import time; print(time.monotonic_ns())')
  ip netns exec "$src" "$tmp/nyxr" scan --no-db --no-last-pcapng --tcp-mode syn --interface nxsrc --xdp-pin-dir "$xdp_pin_dir" --next-hop-mac 02:00:00:00:00:02 --protocols tcp --ports 21000-21099 --workers 4 --timeout 100ms --json 10.77.0.2 >"$out/xdp-load.jsonl"
  end_ns=$(python3 -c 'import time; print(time.monotonic_ns())')
  ip -n "$src" -j -s link show nxsrc >"$out/xdp-nic-after.json"
  python3 - "$out/xdp-load.jsonl" "$out/xdp-nic-before.json" "$out/xdp-nic-after.json" "$start_ns" "$end_ns" <<'PY' | tee "$out/xdp-summary.txt"
import json, sys
rows = [r for r in map(json.loads, open(sys.argv[1])) if r.get('kind') != 'scan']
assert len(rows) == 100 and all(row['state'] == 'closed' and row['packets_tx'] == 1 for row in rows), rows
before, after = [json.load(open(path))[0] for path in sys.argv[2:4]]
def counts(x, direction):
    stats = x.get('stats64', x.get('stats'))
    return stats[direction]['packets'], stats[direction]['dropped']
rx0, rxd0 = counts(before, 'rx'); tx0, txd0 = counts(before, 'tx')
rx1, rxd1 = counts(after, 'rx'); tx1, txd1 = counts(after, 'tx')
seconds = (int(sys.argv[5]) - int(sys.argv[4])) / 1e9
print(f'AF_XDP fixed workload: 100 closed-port SYN probes, 4 workers, 100 ms timeout')
print(f'Elapsed: {seconds:.3f}s; throughput: {100/seconds:.0f} probes/s; observed reply loss: 0/100 (0%)')
print(f'veth nxsrc counters: TX {tx1-tx0}, RX {rx1-rx0}, TX drops {txd1-txd0}, RX drops {rxd1-rxd0}')
PY
fi
