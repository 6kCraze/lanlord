#!/usr/bin/python3
"""Lanlord test lab: known devices on an isolated Docker network.

  lab.py up         build everything and start the devices
  lab.py accuracy   compare results with the known services, and with Nmap
  lab.py speed      time a /24 with up to 200 devices
  lab.py changes    make known changes and check that they are reported
  lab.py down       remove the lab

Expected services are written down here, then confirmed against each
container's own kernel socket table, so neither scanner grades itself.
"""
import json, os, re, statistics, subprocess, sys, time
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
DATA = os.path.join(ROOT, "docs", "data")
NET, CIDR = "lanlord-lab", "10.77.0.0/24"
LAB = "lanlord-lab"

# name: (last octet, image, args, {port: service})
DEVICES = {
    "gateway":  (2,  LAB, ["gateway"], {80: "http"}),
    "nas":      (10, LAB, ["nas"], {21: "ftp", 22: "ssh", 443: "https"}),
    "legacy":   (11, LAB, ["legacy"], {23: "telnet", 2222: "ssh"}),
    "redis":    (20, "redis:7-alpine", [], {6379: "redis"}),
    "postgres": (21, "postgres:16-alpine", [], {5432: "postgresql"}),
    "mariadb":  (22, "mariadb:11", [], {3306: "mysql"}),
    "mongo":    (23, "mongo:7", [], {27017: "mongodb"}),
    "memcache": (24, "memcached:1-alpine", [], {11211: "memcached"}),
    "registry": (25, "registry:2", [], {5000: "http"}),
    "mqtt":     (26, "eclipse-mosquitto:2", ["mosquitto", "-c", "/mosquitto-no-auth.conf"], {1883: "mqtt", 9883: "http"}),
    "quiet":    (30, LAB, ["quiet"], {}),
    "stealth":  (31, LAB, ["stealth"], {}),
    "oddities": (40, LAB, ["oddities"], {21: "ftp", 23: None, 25: None, 80: "ssh", 443: None, 3306: None, 8080: "http"}),
}
ENV = ["-e", "POSTGRES_PASSWORD=lab-only", "-e", "MARIADB_ROOT_PASSWORD=lab-only"]


def ip(octet): return f"10.77.0.{octet}"

def sh(*cmd, check=True):
    r = subprocess.run(cmd, capture_output=True, text=True)
    if check and r.returncode:
        sys.exit(f"{' '.join(cmd)}\n{r.stderr}")
    return r.stdout

def run(name, octet, image, args):
    sh("docker", "run", "-d", "--name", f"ll-{name}", "--hostname", name, "--label", "lanlord-lab",
       "--network", NET, "--ip", ip(octet), "--cap-add", "NET_ADMIN", *ENV, image, *args)

def scanner(*cmd): return sh("docker", "exec", "ll-scanner", *cmd)

def build():
    """Compile Lanlord and the misbehaving device for Linux, then the lab image."""
    arch = {"aarch64": "arm64", "x86_64": "amd64"}[sh("docker", "info", "--format", "{{.Architecture}}").strip()]
    env = dict(os.environ, CGO_ENABLED="0", GOOS="linux", GOARCH=arch)
    for out, pkg in (("bin/lanlord-linux", "./cmd/lanlord"), ("test/lab/oddities/oddities", "./test/lab/oddities")):
        subprocess.run(["go", "build", "-trimpath", "-o", out, pkg], cwd=ROOT, env=env, check=True)
    sh("docker", "build", "-q", "-t", LAB, HERE)

def up():
    down()
    build()
    sh("docker", "network", "create", "--internal", "--subnet", CIDR, NET)
    with ThreadPoolExecutor(6) as ex:
        list(ex.map(lambda kv: run(kv[0], *kv[1][:3]), DEVICES.items()))
        ex.submit(run, "scanner", 250, LAB, ["shell"]).result()
    sh("docker", "cp", os.path.join(ROOT, "bin", "lanlord-linux"), "ll-scanner:/usr/local/bin/lanlord")
    scanner("ip", "route", "add", "default", "via", ip(2))
    deadline = time.time() + 50
    while (bad := {n: (sorted(truth(n)), sorted(d[3])) for n, d in DEVICES.items() if truth(n) != set(d[3])}):
        if time.time() > deadline:
            sys.exit(f"lab services not as documented (actual, expected): {bad}")
        time.sleep(1)
    print("lab is up; socket tables match the documented services")

def down():
    ids = sh("docker", "ps", "-aq", "--filter", "label=lanlord-lab").split()
    if ids: sh("docker", "rm", "-f", *ids)
    sh("docker", "network", "rm", NET, check=False)

def truth(name):
    """Ports listening on a non-loopback address, from /proc inside the container."""
    ports = set()
    for line in sh("docker", "exec", f"ll-{name}", "cat", "/proc/net/tcp", "/proc/net/tcp6", check=False).splitlines():
        f = line.split()
        if len(f) > 3 and f[3] == "0A":
            addr, port = f[1].split(":")
            # Docker's embedded DNS and other loopback listeners are not reachable.
            if not (len(addr) == 8 and addr.endswith("7F")) and addr != "00000000000000000000000001000000":
                ports.add(int(port, 16))
    return ports

def lanlord(*extra, target=CIDR):
    t = time.time()
    out = json.loads(scanner("lanlord", "scan", target, "--json", "--no-save", *extra))
    return out, time.time() - t

def nmap(ports, *extra, target=CIDR):
    t = time.time()
    x = ET.fromstring(scanner("nmap", "-n", "-T4", "-p", ",".join(map(str, ports)), "-oX", "-", *extra, target))
    took, hosts = time.time() - t, {}
    for h in x.findall("host"):
        if h.find("status").get("state") != "up": continue
        a = next(a.get("addr") for a in h.findall("address") if a.get("addrtype") == "ipv4")
        hosts[a] = {int(p.get("portid")): dict(p.find("service").attrib) if p.find("service") is not None else {}
                    for p in h.iter("port") if p.find("state").get("state") == "open"}
    return hosts, took

def score(found):
    want_hosts = {ip(d[0]) for d in DEVICES.values()}
    want = {(ip(d[0]), p) for d in DEVICES.values() for p in d[3]}
    got = {(h, p) for h, ports in found.items() if h in want_hosts for p in ports}
    extra_hosts = set(found) - want_hosts - {ip(1), ip(250)}  # the Docker bridge and the scanner itself
    return {"hosts_expected": len(want_hosts), "hosts_found": len(want_hosts & set(found)),
            "phantom_hosts": sorted(extra_hosts), "ports_expected": len(want), "ports_found": len(want & got),
            "missed": sorted(want - got), "false_ports": sorted(got - want)}

def save(name, data):
    os.makedirs(DATA, exist_ok=True)
    with open(os.path.join(DATA, name), "w") as f: json.dump(data, f, indent=2)
    print(json.dumps(data, indent=2))

def accuracy():
    runs = [lanlord() for _ in range(5)]
    scan = runs[0][0]["scan"]
    found = [{h["ip"]: {s["port"]: s for s in h["services"]} for h in r[0]["scan"]["hosts"]} for r in runs]
    ports = scan["ports"]
    plain, tp = nmap(ports)
    # Nmap's version detection never finishes on three oddities ports (see
    # hostile.sh), so those are left out of its run instead of failing it.
    full, tv = nmap(ports, "-sV", "--exclude", ip(40))
    odd, to = nmap([21, 80, 3306, 8080], "-sV", target=ip(40))
    full.update(odd)
    names = []
    for n, d in DEVICES.items():
        for p, want in d[3].items():
            s, m = found[0].get(ip(d[0]), {}).get(p, {}), full.get(ip(d[0]), {}).get(p, {})
            names.append({"device": n, "port": p, "actual": want or "none (misbehaving)",
                          "lanlord": s.get("name"), "lanlord_guessed": s.get("guessed"), "lanlord_product": s.get("product"),
                          "lanlord_version": s.get("version"), "nmap": m.get("name"), "nmap_method": m.get("method"),
                          "nmap_product": m.get("product"), "nmap_version": m.get("version")})
    save("accuracy.json", {
        "ports_probed": len(ports),
        "lanlord": [dict(score(f), seconds=round(r[1], 2)) for f, r in zip(found, runs)],
        "nmap_connect": dict(score(plain), seconds=round(tp, 2)),
        "nmap_sV": {"seconds": round(tv + to, 2), "note": "oddities ports 23, 25 and 443 excluded"},
        "identification": names, "grade": runs[0][0].get("grade")})
    save("lab-scan.json", scan)

def speed():
    """Time a /24 with a growing number of live devices that refuse every port."""
    rows, made = [], 0
    ports = lanlord(target=ip(30))[0]["scan"]["ports"]
    base = len(lanlord()[0]["scan"]["hosts"])
    for extra in (0, 35, 85, 185):
        with ThreadPoolExecutor(8) as ex:
            list(ex.map(lambda i: run(f"fill{i}", 50 + i, LAB, ["quiet"]), range(made, extra)))
        made = extra
        for rate in ("500", "2000"):
            scan, took = lanlord("--rate", rate)
            rows.append({"tool": "lanlord", "rate_per_sec": int(rate), "devices": base + extra,
                         "found": len(scan["scan"]["hosts"]), "seconds": round(took, 1)})
        found, took = nmap(ports)
        rows.append({"tool": "nmap", "devices": base + extra, "found": len(found), "seconds": round(took, 1)})
        print(rows[-3:], file=sys.stderr)
    sh("docker", "rm", "-f", *[f"ll-fill{i}" for i in range(made)])
    save("speed.json", rows)

def changes():
    """Make known changes and check that exactly those are reported."""
    db, results = f"/tmp/changes-{int(time.time())}.db", []
    mac = "02:42:0a:4d:00:3c"
    def step(what, expected, act=lambda: None):
        act()
        out = json.loads(scanner("lanlord", "scan", CIDR, "--json", "--db", db, "--rate", "2000"))
        got = sorted((c["kind"], c["ip"], c.get("port", 0)) for c in out["changes"] or [])
        results.append({"action": what, "expected": sorted(expected), "reported": got, "correct": got == sorted(expected)})
        print(results[-1], file=sys.stderr)
    def device(octet):
        sh("docker", "run", "-d", "--name", "ll-visitor", "--label", "lanlord-lab", "--network", NET, "--ip", ip(octet),
           "--mac-address", mac, LAB, "quiet")
    def bg(name, *cmd): sh("docker", "exec", "-d", f"ll-{name}", *cmd)
    # A visitor left over from an interrupted run would still be in the
    # neighbor table for up to a minute, and spoil the baseline.
    sh("docker", "rm", "-f", "ll-visitor", check=False)
    while any("REACHABLE" in scanner("ip", "neigh", "show", ip(o)) for o in (60, 61, 62)):
        time.sleep(2)
    step("first scan (baseline)", [])
    for i in range(5): step(f"nothing changed, repeat {i + 1}", [])
    step("new device joins", [("device_joined", ip(60), 0)], lambda: device(60))
    step("port 8080 opens on quiet", [("port_opened", ip(30), 8080)], lambda: bg("quiet", "nc", "-lk", "-p", "8080", "-e", "true"))
    step("port 8080 closes on quiet", [("port_closed", ip(30), 8080)], lambda: sh("docker", "exec", "ll-quiet", "pkill", "nc"))
    def leave():
        sh("docker", "rm", "-f", "ll-visitor")
        time.sleep(50)  # Linux trusts its last contact with a device for up to 45 seconds
    step("device leaves", [("device_left", ip(60), 0)], leave)
    step("same device returns at a new address", [("device_returned", ip(61), 0)], lambda: device(61))
    def move(): sh("docker", "rm", "-f", "ll-visitor"); device(62)
    step("device changes address between scans", [("ip_changed", ip(62), 0)], move)
    sh("docker", "rm", "-f", "ll-visitor")
    save("changes.json", results)

if __name__ == "__main__":
    {"up": up, "down": down, "accuracy": accuracy, "speed": speed, "changes": changes}[sys.argv[1]]()
