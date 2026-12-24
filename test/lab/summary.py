#!/usr/bin/python3
"""Print a readable summary of docs/data/accuracy.json."""
import json, os
d = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../docs/data/accuracy.json")))
print("ports probed", d["ports_probed"])


for r in d["lanlord"]: print("lanlord", r)
for k in ("nmap_connect", "nmap_sV"): print(k, d[k])
for n in d["identification"]:
    print(f"{n['device']:9}{n['port']:<6} actual={n['actual']:<20} lanlord={n['lanlord']}{'?' if n['lanlord_guessed'] else ''} {n['lanlord_product']} {n['lanlord_version']} | nmap={n['nmap']} ({n['nmap_method']}) {n['nmap_product']} {n['nmap_version']}")
g = d["grade"]
print("grade", g["letter"], g["score"])
for f in g["findings"]: print(" ", f["rule_id"], f["severity"], f["ip"], f["title"], "|", f["evidence"])
