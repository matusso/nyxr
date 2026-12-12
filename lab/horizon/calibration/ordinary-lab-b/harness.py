"""#78 ordinary confidence study B (copy of ordinary-lab-a/harness.py; Windows path removed, Kali added).

Truth comes from the targets' native state (listening sockets, owning
processes, firewall rules, uname) read over pct exec, SSH or WinRM, never
from scanner output. Costs come from an independent tcpdump capture.

  python3 harness.py provision            # build lab machines (pve2 LXCs, FreeBSD services)
  python3 harness.py inventory <dir>      # native truth snapshot of every machine
  python3 harness.py register             # registration.json from manifest (before traffic)
  python3 harness.py scan <dir>           # run nyxr against every machine, capture traffic
  python3 harness.py build <dir>          # nyxr/calibration/v2 dataset from artifacts + truth
"""
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
M = json.loads((HERE / "manifest.json").read_text())
PVE = "root@pve2.burso.eu"
KALI = ["ssh", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-i", str(Path.home() / ".ssh/id_ecdsa"), "root@192.168.254.133", "bash -s"]
BSD = ["ssh", "-o", "BatchMode=yes", "-i", str(Path.home() / ".ssh/id_ecdsa"), "root@192.168.254.131"]
NYXR = os.environ.get("NYXR", "nyxr")  # the binary built at the registered source revision
TEMPLATES = {"debian-11": "storage_04:vztmpl/debian-11-standard_11.7-1_amd64.tar.zst",
             "debian-12": "storage_04:vztmpl/debian-12-standard_12.7-1_amd64.tar.zst",
             "debian-13": "storage_04:vztmpl/debian-13-standard_13.1-2_amd64.tar.zst"}
# Listener process names that make a manifest port's truth valid.
PROCESS = {"openssh": {"sshd", "systemd"}, "nginx": {"nginx"}, "apache": {"apache2"}, "lighttpd": {"lighttpd"},
           "postfix": {"master"}, "exim": {"exim4"}, "dovecot": {"dovecot"}, "vsftpd": {"vsftpd"}, "proftpd": {"proftpd"},
           "mariadb": {"mariadbd"}, "postgresql": {"postgres"}, "redis": {"redis-server"}, "memcached": {"memcached"},
           "unbound": {"local-unbound", "local-unbo", "unbound"}, "lpd": {"lpd"},
           "microsoft windows": {"svchost", "System"}, "microsoft httpapi": {"System"}}


def run(cmd, **kw):
    p = subprocess.run(cmd, capture_output=True, text=True, **kw)
    if p.returncode != 0:
        raise RuntimeError(f"{cmd[:4]}... rc={p.returncode}: {p.stderr.strip()[-800:]}")
    return p.stdout


def pve(script):
    return run(["ssh", "-o", "BatchMode=yes", PVE, "bash -s"], input=script)


def lxc(vmid, script):
    return run(["ssh", "-o", "BatchMode=yes", PVE, f"pct exec {vmid} -- bash -s"], input="export DEBIAN_FRONTEND=noninteractive LC_ALL=C\n" + script)


def shell(m, script):
    if m["platform"] == "lxc":
        return lxc(m["vmid"], script)
    return run(KALI, input="export DEBIAN_FRONTEND=noninteractive LC_ALL=C\n" + script)


def machine(name):
    return next(m for m in M["machines"] if m["name"] == name.split("#")[0])


# ---------------------------------------------------------------- provision

SERVICE_SETUP = {
    "redis": ("redis-server", "sed -i 's/^bind .*/bind 0.0.0.0/; s/^protected-mode .*/protected-mode no/' /etc/redis/redis.conf; systemctl restart redis-server"),
    "vsftpd": ("vsftpd", "systemctl restart vsftpd"),
    "proftpd": ("proftpd-basic", "systemctl restart proftpd"),
    "postfix": ("postfix", "postconf -e inet_interfaces=all; systemctl restart postfix"),
    "exim": ("exim4-daemon-light", "sed -i \"s/^dc_local_interfaces=.*/dc_local_interfaces=''/\" /etc/exim4/update-exim4.conf.conf; update-exim4.conf; systemctl restart exim4"),
    "dovecot": ("dovecot-imapd dovecot-pop3d", "systemctl restart dovecot"),
    "mariadb": ("mariadb-server", "sed -i 's/^bind-address.*/bind-address = 0.0.0.0/' /etc/mysql/mariadb.conf.d/50-server.cnf; systemctl restart mariadb"),
    "postgresql": ("postgresql", "for f in /etc/postgresql/*/main/postgresql.conf; do echo \"listen_addresses = '*'\" >> $f; done; systemctl restart postgresql"),
    "memcached": ("memcached", "sed -i 's/^-l .*/-l 0.0.0.0/' /etc/memcached.conf; systemctl restart memcached"),
    "lighttpd": ("lighttpd", "systemctl restart lighttpd"),
    "apache": ("apache2", "systemctl enable apache2 >/dev/null 2>&1; systemctl restart apache2"),
}


def tls_cert(name):
    d = HERE / ".certs"
    d.mkdir(exist_ok=True)
    key, crt = d / f"{name}.key", d / f"{name}.crt"
    if not crt.exists():
        run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "30", "-subj", f"/CN={name}.lab.invalid",
             "-keyout", str(key), "-out", str(crt)])
    return key.read_text(), crt.read_text()


def provision_lxc(m):
    vmid = m.get("vmid")
    exists = m["platform"] != "lxc" or pve(f"pct status {vmid} >/dev/null 2>&1 && echo yes || echo no").strip() == "yes"
    if not exists:
        net1 = f"--net1 name=eth1,bridge=vmbr0,ip=dhcp " if m.get("second_address") else ""
        pve(f"pct create {vmid} {TEMPLATES[m['template']]} --hostname nyxr78-{m['name']} --memory 1024 --cores 2 "
            f"--rootfs local-lvm:6 --net0 name=eth0,bridge=vmbr0,ip=dhcp {net1}--unprivileged 1 --features nesting=1 "
            f"--ssh-public-keys /root/nyxr78.pub --tags nyxr-lab78 --start 1")
        for _ in range(60):
            if "inet " in pve(f"pct exec {vmid} -- ip -4 -o addr show eth0 || true"):
                break
            time.sleep(2)
    packages, after = ["nftables", "openssl"], []
    for s in m["services"]:
        kind, _, arg = s.partition(":")
        if kind in ("nginx-tls", "apache-tls"):
            key, crt = tls_cert(arg)
            packages.append("nginx" if kind == "nginx-tls" else "apache2")
            install = f"mkdir -p /etc/lab && cat > /etc/lab/tls.key <<'EOF'\n{key}EOF\ncat > /etc/lab/tls.crt <<'EOF'\n{crt}EOF\n"
            if kind == "nginx-tls":
                after.append(install + "sed -i 's|# listen 443 ssl default_server;|listen 443 ssl default_server; ssl_certificate /etc/lab/tls.crt; ssl_certificate_key /etc/lab/tls.key;|' /etc/nginx/sites-available/default; systemctl restart nginx")
            else:
                after.append(install + "a2enmod ssl >/dev/null; sed -i 's|/etc/ssl/certs/ssl-cert-snakeoil.pem|/etc/lab/tls.crt|; s|/etc/ssl/private/ssl-cert-snakeoil.key|/etc/lab/tls.key|' /etc/apache2/sites-available/default-ssl.conf; a2ensite default-ssl >/dev/null; systemctl restart apache2")
        elif kind == "ssh-hostkeys-from":
            keys = lxc(machine(arg)["vmid"], "tar -C /etc/ssh -cz ssh_host_ed25519_key ssh_host_ed25519_key.pub ssh_host_ecdsa_key ssh_host_ecdsa_key.pub ssh_host_rsa_key ssh_host_rsa_key.pub | base64 -w0")
            after.append(f"echo {keys} | base64 -d | tar -C /etc/ssh -xz; systemctl restart ssh")
        else:
            pkg, cmd = SERVICE_SETUP[kind]
            packages.append(pkg)
            after.append(cmd)
    # Bullseye is end-of-life: its packages are only on archive.debian.org.
    archive = "printf 'deb http://archive.debian.org/debian bullseye main\\ndeb http://archive.debian.org/debian-security bullseye-security main\\n' > /etc/apt/sources.list\n"
    print(shell(m, "set -e\n" + (archive if m.get("template") == "debian-11" else "") + f"apt-get -qq update && apt-get -qq install -y {' '.join(packages)} >/dev/null\n" + "\n".join(after) + f"""
cat > /etc/nftables.conf <<'EOF'
table inet lab {{
  chain input {{
    type filter hook input priority 0;
    tcp dport {M['filtered_port']} drop
  }}
}}
EOF
systemctl enable --now nftables >/dev/null 2>&1; nft -f /etc/nftables.conf
""")[-400:])


def provision():
    """Build only the fresh holdout machines; tuning machines are reused from ordinary-lab-a."""
    pve("test -f /root/nyxr78.pub")
    for m in M["machines"]:
        if m["split"] == "holdout":
            print("provision", m["name"])
            provision_lxc(m)


# ---------------------------------------------------------------- inventory

def addresses():
    out = {}
    for m in M["machines"]:
        if m["platform"] == "lxc":
            ips = pve(f"pct exec {m['vmid']} -- ip -4 -o addr show scope global")
            found = dict(re.findall(r"\d+: (eth\d)\s+inet ([\d.]+)/", ips))
            out[m["name"]] = found["eth0"]
            if m.get("second_address"):
                out[m["name"] + "#2"] = found["eth1"]
        else:
            out[m["name"]] = m["address"]
    return out


def inventory(dest):
    """Native truth: sockets with owning process, firewall, kernel, keys."""
    dest = Path(dest) / "truth"
    dest.mkdir(parents=True, exist_ok=True)
    for m in M["machines"]:
        if m["platform"] in ("lxc", "fusion-linux"):
            text = shell(m, "set -x; date -u +%FT%TZ; uname -sr; cat /etc/debian_version; ip -4 -o addr show scope global; "
                       "ss -ltnpH; nft list ruleset; dpkg-query -W openssh-server nginx apache2 lighttpd postfix exim4-daemon-light "
                       "dovecot-core vsftpd proftpd-basic mariadb-server postgresql redis-server memcached 2>/dev/null; "
                       "for k in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -lf $k; done; "
                       "test -f /etc/lab/tls.crt && openssl x509 -noout -fingerprint -sha256 -subject -in /etc/lab/tls.crt; true 2>&1")
        elif m["platform"] == "fusion-freebsd":
            text = run(BSD + ["date -u +%FT%TZ; uname -sr; sockstat -4l -P tcp; pfctl -s rules 2>&1; for k in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -lf $k; done"])
        (dest / f"{m['name']}.txt").write_text(text)
        print(m["name"], "listening:", sorted(listeners(m, text)))
    (dest / "addresses.json").write_text(json.dumps(addresses(), indent=2) + "\n")


def listeners(m, text):
    """{port: process} for IPv4 listeners on all addresses or the target address."""
    out = {}
    if m["platform"] in ("lxc", "fusion-linux"):
        for local, proc in re.findall(r"^LISTEN\s+\d+\s+\d+\s+(\S+)\s+\S+\s+users:\(\(\"([^\"]+)\"", text, re.M):
            host, _, port = local.rpartition(":")
            if host in ("0.0.0.0", "*", "[::]"):
                out[int(port)] = proc
    elif m["platform"] == "fusion-freebsd":
        for proc, local in re.findall(r"^\S+\s+(\S+)\s+\d+\s+\d+\s+tcp4\s+(\S+)", text, re.M):
            host, _, port = local.rpartition(":")
            if host in ("*", m["address"]):
                out[int(port)] = proc
    else:
        for local, proc in re.findall(r"^(\S+) (\S+)$", text, re.M):
            host, _, port = local.rpartition(":")
            if host in ("0.0.0.0", "::", m["address"]) and port.isdigit():
                out[int(port)] = proc
    return out


def truth_states(m, text):
    """Truth port state for every planned port, checked against the manifest."""
    live = listeners(m, text)
    planned = {int(p): v for p, v in m["ports"].items()}
    states = {}
    for port, (proto, product) in planned.items():
        if live.get(port) not in PROCESS[product]:
            raise SystemExit(f"{m['name']}: port {port} expected {product}, native listener is {live.get(port)}")
        states[port] = "open"
    if M["closed_port"] in live:
        raise SystemExit(f"{m['name']}: closed port {M['closed_port']} has a listener")
    states[M["closed_port"]] = "closed"
    if not m.get("no_filtered"):
        port = M["filtered_port"]
        if port in live:
            raise SystemExit(f"{m['name']}: filtered port has a listener")
        if m["platform"] in ("lxc", "fusion-linux") and f"tcp dport {port} drop" not in text:
            raise SystemExit(f"{m['name']}: no nft drop rule for {port}")
        states[port] = "filtered"
    return states


# ---------------------------------------------------------------- register

def planned_cases():
    cases, md = [], M["models"]
    for m in M["machines"]:
        g, s, st = m["name"], m["split"], m["stratum"]
        ports = sorted([int(p) for p in m["ports"]] + [M["closed_port"]] + ([] if m.get("no_filtered") else [M["filtered_port"]]))
        for p in ports:
            cases.append({"id": f"{g}:port_state:{p}", "group": g, "split": s, "kind": "port_state", "model": md["port_state"], "stratum": st})
        for p in sorted(int(p) for p in m["ports"]):
            for kind in ("protocol", "product"):
                cases.append({"id": f"{g}:{kind}:{p}", "group": g, "split": s, "kind": kind, "model": md[kind], "stratum": st})
        og = M["os_groups"][m["platform"]]
        # One shared pve2 kernel: every LXC OS case is one group, kept in the tuning split.
        cases.append({"id": f"{g}:os", "group": og, "split": "tuning" if m["platform"] == "lxc" else s, "kind": "os", "model": md["os"], "stratum": st})
    for pr in M["pairs"]:
        cases.append({"id": f"{pr['id']}:asset_link", "group": f"pair:{pr['id']}", "split": pr["split"], "kind": "asset_link",
                      "model": md["asset_link"], "stratum": machine(pr["a"])["stratum"]})
    return cases


def register():
    out = HERE / "registration.json"
    if out.exists():
        raise SystemExit("registration.json exists; a registered plan is never rewritten")
    reg = {"id": M["study"], "registered_at": datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
           "record_ref": "git: lab/horizon/calibration/ordinary-lab-b/{registration.json,manifest.json,harness.py,PLAN.md} as first committed on branch issue-78-measured-corpus",
           "population": M["population"],
           "model_ref": "nyxr source b13a8bc (frozen after ordinary-lab-a tuning: darwin connect ECN grace, FreeBSD 15 stack rule) at the registration commit; scoring rules nyxr-rules/v1, nyxr-planner/v1, nyxr-tcp-stack/v2, nyxr-identity/v2; scanner argv in manifest.json",
           "cases": planned_cases()}
    out.write_text(json.dumps(reg, indent=1) + "\n")
    print(len(reg["cases"]), "cases registered at", reg["registered_at"])


# ---------------------------------------------------------------- scan

def iface(addr):
    return "bridge101" if addr.startswith("192.168.254.") else "en0"


def scan(dest):
    dest = Path(dest)
    addrs = json.loads((dest / "truth" / "addresses.json").read_text())
    db = dest / "study.db"
    for name, addr in addrs.items():
        m = machine(name)
        out = dest / "artifacts" / name.replace("#", "-addr")
        out.mkdir(parents=True, exist_ok=True)
        ports = sorted({int(p) for p in m["ports"]} | {M["closed_port"], M["filtered_port"]})
        portlist = ",".join(map(str, ports))
        runs = [("connect", M["scanner"]["connect"] + ["--db", str(db), "--ports", portlist, addr])]
        if "#" not in name:
            runs.append(("fingerprint", M["scanner"]["fingerprint"] + ["--interface", iface(addr), "--ports", portlist, addr]))
        meta = {}
        for label, argv in runs:
            cap = subprocess.Popen(["tcpdump", "-i", iface(addr), "-nn", "-U", "-w", str(out / f"{label}.pcap"), f"host {addr}"],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            time.sleep(1.0)
            started = datetime.datetime.now(datetime.UTC).isoformat()
            t0 = time.monotonic_ns()
            p = subprocess.run([NYXR, *argv], capture_output=True, text=True)
            elapsed = time.monotonic_ns() - t0
            time.sleep(1.0)
            cap.terminate()
            cap.wait()
            (out / f"{label}.jsonl").write_text(p.stdout)
            (out / f"{label}.stderr").write_text(p.stderr)
            meta[label] = {"argv": argv, "started_at": started, "monotonic_elapsed_ns": elapsed, "rc": p.returncode}
            print(name, label, "rc", p.returncode, f"{elapsed / 1e9:.1f}s")
        (out / "meta.json").write_text(json.dumps(meta, indent=1) + "\n")
    ident = run([NYXR, "history", "--db", str(db), "--identities", "--json"])
    (dest / "artifacts" / "identities.jsonl").write_text(ident)


# ---------------------------------------------------------------- build

def sha(path):
    return "sha256:" + hashlib.sha256(Path(path).read_bytes()).hexdigest()


def packets(pcap, target, port=None):
    """(scanner-to-target packets, ns span of packets) from the tcpdump capture."""
    lines = run(["tcpdump", "-nn", "-tt", "-r", str(pcap)]).splitlines()
    tx, stamps = 0, []
    for line in lines:
        mm = re.match(r"([\d.]+) IP ([\d.]+?)\.(\d+) > ([\d.]+?)\.(\d+):", line)
        if not mm:
            continue
        ts, src, sport, dst, dport = mm.groups()
        if port is not None and not ((dst == target and int(dport) == port) or (src == target and int(sport) == port)):
            continue
        stamps.append(int(round(float(ts) * 1e9)))
        tx += dst == target
    return tx, (max(stamps) - min(stamps) if stamps else 0)


def observations(path):
    out = {}
    for line in Path(path).read_text().splitlines():
        o = json.loads(line)
        if o.get("kind") in ("port", "service") and o.get("port"):
            out.setdefault(o["port"], []).append(o)
    return out


def predict_port(obs):
    connect = next((o for o in obs if o.get("probe") == "tcp-connect"), obs[0] if obs else None)
    if not connect:
        return "unknown", None, None
    service = next((o for o in reversed(obs) if o.get("service") or o.get("service_hypotheses")), None)
    return connect["state"], connect.get("confidence", 0) / 100, service


def build(dest):
    dest = Path(dest)
    reg = json.loads((HERE / "registration.json").read_text())
    addrs = json.loads((dest / "truth" / "addresses.json").read_text())
    ident = [json.loads(l) for l in (dest / "artifacts" / "identities.jsonl").read_text().splitlines() if l.strip()]
    owner = {a["address"]: i for i in ident for a in i["addresses"]}
    aliases = M["product_aliases"]
    cases = {}
    common = {"counter_source": "tcpdump on the scanner host of scanner-to-target packets for the claim's port (service claims share the port's cost); independent of nyxr counters",
              "clock_source": "span of the claim's captured packet timestamps (host clock); whole-run monotonic elapsed kept in meta.json"}
    for m in M["machines"]:
        name, addr = m["name"], addrs[m["name"]]
        tpath = dest / "truth" / f"{name}.txt"
        states = truth_states(m, tpath.read_text())
        art = dest / "artifacts" / name
        meta = json.loads((art / "meta.json").read_text())
        conn, finger = observations(art / "connect.jsonl"), observations(art / "fingerprint.jsonl")
        label = f"native: truth/{name}.txt ({sha(tpath)})"
        for port, truth in states.items():
            state, score, svc = predict_port(conn.get(port, []))
            tx, span = packets(art / "connect.pcap", addr, port)
            base = {"group": name, "split": m["split"], "model": None, "label_source": label, "stratum": m["stratum"],
                    "evidence_ref": f"artifacts/{name}/connect.jsonl", "packets_tx": tx, "duration_ns": span,
                    "measurement": {"observed_at": meta["connect"]["started_at"], "truth_ref": f"truth/{name}.txt",
                                    "evidence_sha256": sha(art / "connect.jsonl"), **common}}
            cases[f"{name}:port_state:{port}"] = {**base, "kind": "port_state", "truth": truth, "prediction": state, "score": score}
            if str(port) not in m["ports"]:
                continue
            proto_truth, product_truth = m["ports"][str(port)]
            pred, pscore = "unknown", None
            if svc and svc.get("service"):
                pred = svc["service"]
                pscore = next((h["probability"] for h in svc.get("service_hypotheses") or [] if h["family"] == pred), None)
            cases[f"{name}:protocol:{port}"] = {**base, "kind": "protocol", "truth": proto_truth, "prediction": pred, "score": pscore}
            raw = ((svc or {}).get("product") or "").strip().lower().removesuffix("-compatible")
            prod = "unknown" if not raw else (product_truth if raw in aliases[product_truth] else raw)
            cases[f"{name}:product:{port}"] = {**base, "kind": "product", "truth": product_truth, "prediction": prod,
                                               "score": (svc["confidence"] / 100 if raw and svc.get("confidence") else None)}
        families = {}
        for obs in finger.values():
            for o in obs:
                for c in ((o.get("tcp_stack") or {}).get("candidates") or []):
                    families[c["family"]] = max(families.get(c["family"], 0), c["confidence"])
        tx, span = packets(art / "fingerprint.pcap", addr)
        os_pred = next(iter(families)) if len(families) == 1 else "unknown"
        cases[f"{name}:os"] = {"group": None, "split": None, "kind": "os", "model": None, "label_source": label, "stratum": m["stratum"],
                               "evidence_ref": f"artifacts/{name}/fingerprint.jsonl", "truth": M["os_truth"][m["platform"]],
                               "prediction": os_pred, "score": families[os_pred] / 100 if os_pred != "unknown" else None,
                               "packets_tx": tx, "duration_ns": span,
                               "measurement": {"observed_at": meta["fingerprint"]["started_at"], "truth_ref": f"truth/{name}.txt",
                                               "evidence_sha256": sha(art / "fingerprint.jsonl"), **common}}
    ipath = dest / "artifacts" / "identities.jsonl"
    for pr in M["pairs"]:
        a, b = owner.get(addrs[pr["a"]]), owner.get(addrs[pr["b"]])
        pred, score = "unknown", None
        if a and b and a["id"] == b["id"]:
            pred, score = "same", (a["link_confidence"] / 100 if a["link_confidence"] else None)
        elif a and b:
            h = next((h for h in a["hypotheses"] if h["other_id"] == b["id"]), None)
            if h:
                pred, score = ("separate", None) if h["blocked"] else ("same", h["confidence"] / 100)
        tx, span = 0, 0
        if "#" in pr["b"]:
            art2 = dest / "artifacts" / pr["b"].replace("#", "-addr")
            tx, span = packets(art2 / "connect.pcap", addrs[pr["b"]])
        cases[f"{pr['id']}:asset_link"] = {"group": None, "split": None, "kind": "asset_link", "model": None,
                                           "label_source": f"native: manifest.json pair {pr['id']} ({pr['why']}) checked by truth/*.txt keys and addresses",
                                           "evidence_ref": "artifacts/identities.jsonl", "truth": pr["truth"], "prediction": pred, "score": score,
                                           "packets_tx": tx, "duration_ns": span, "stratum": None,
                                           "measurement": {"observed_at": json.loads((dest / "artifacts" / pr["a"] / "meta.json").read_text())["connect"]["started_at"],
                                                           "truth_ref": "manifest.json pairs + truth/*.txt", "evidence_sha256": sha(ipath),
                                                           **common, "counter_source": "tcpdump of the scan of the second address for same-asset pairs; 0 for pairs derived from already-counted scans"}}
    out = []
    for p in reg["cases"]:
        c = cases.pop(p["id"])
        c.update({"id": p["id"], "group": p["group"], "split": p["split"], "model": p["model"], "stratum": p["stratum"]})
        if c["score"] is None:
            del c["score"]
        out.append(c)
    if cases:
        raise SystemExit(f"unregistered cases: {sorted(cases)}")
    (dest / "dataset.json").write_text(json.dumps({"schema": "nyxr/calibration/v2", "id": reg["id"], "registration": reg, "cases": out}, indent=1) + "\n")
    print(len(out), "cases ->", dest / "dataset.json")


if __name__ == "__main__":
    cmd, *rest = sys.argv[1:]
    {"provision": provision, "inventory": inventory, "register": register, "scan": scan, "build": build}[cmd](*rest)
