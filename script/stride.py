"""STRIDE - enumerate threats per DFD element and keep only those that are feasible in this network.

Feasibility gate: a threat is emitted only if it has a *basis* in the data: a CVE that the attack graph can
actually reach, a misconfiguration, an inbound trust relation, a cleartext protocol on a boundary-crossing flow,
or a permitted-but-undeclared firewall path. Elements with no basis (e.g. the fully patched HR database) get no row.
Usage: python script/stride.py data/network.json --out output
"""
import argparse, csv, json, os, sys
from collections import Counter, defaultdict
sys.path.insert(0, os.path.dirname(__file__))
from loader import load_network, build_reachability, ModelError
import ag

PROP = {"S": "Authenticity", "T": "Integrity", "R": "Non-repudiation", "I": "Confidentiality",
        "D": "Availability", "E": "Authorization"}
CLEARTEXT = {"HTTP", "FTP", "MySQL", "PostgreSQL"}
INTERNET_FACING = {"H01", "H02", "H03", "H04", "H05", "H06"}


def feasible_context(d, catalog, reach):
    edges = ag.build_edges(d, catalog, reach)
    goals = ag.goal_nodes(d)
    reached = set()
    for s in d["attacker_scenarios"]:
        _, best = ag.solve(edges, ag.scenario_start(s), goals)
        reached |= set(best)
    return edges, reached


def vuln_feasible(h, v, cat, reach, reached):
    m = ag.parse_vector(cat[v["cve"]]["vector"])
    port = next(s["port"] for s in h["services"] if s["name"] == v["service"])
    hid = h["id"]
    if m["AV"] == "L":
        return (hid, "user") in reached or (hid, "root") in reached
    srcs = {a for (a, p) in reached} | {"INTERNET"}
    if m["PR"] != "N":
        srcs.discard("INTERNET")
    return any(a != hid and reach.get((a, hid), {}).get(port) for a in srcs)


def generate(d, catalog):
    net = d["network"]
    hosts = {h["id"]: h for h in net["hosts"]}
    reach = build_reachability(d)
    edges, reached = feasible_context(d, catalog, reach)
    comp = {h for (h, p) in reached if h != "INTERNET"}
    root = {h for (h, p) in reached if p == "root"}
    rows = []

    def add(el, typ, cat, desc, boundary, basis, linked, sev_base, crit):
        rows.append(dict(element=el, element_type=typ, stride=cat, violated_property=PROP[cat],
                         description=desc, trust_boundary_crossed=boundary, basis=basis,
                         linked=";".join(linked), severity=round(min(10, sev_base * crit / 5 * 1.0) if crit else sev_base, 1)))

    # external entities -------------------------------------------------------------
    for f in net["data_flows"]:
        for e, role in ((f["src"], "src"), (f["dst"], "dst")):
            pass
    ents = {}
    for f in net["data_flows"]:
        for e in (f["src"], f["dst"]):
            if e.startswith("ext-"):
                ents[e] = f
    for e, f in ents.items():
        peer = f["dst"] if f["src"] == e else f["src"]
        add(e, "external entity", "S", f"Attacker impersonates {e} towards {peer} ({f['protocol']}, {f['data']}): "
            "no strong authentication of the remote party is modelled", f"internet->{hosts[peer]['zone']}",
            "exposure", [f["id"]], 5.0, hosts[peer]["criticality"])
        add(e, "external entity", "R", f"{e} can deny having sent '{f['data']}' to {peer}; no signed transaction "
            "record is modelled", f"internet->{hosts[peer]['zone']}", "design", [f["id"]], 3.0, hosts[peer]["criticality"])

    # processes -----------------------------------------------------------------------
    trust_in = defaultdict(list)
    for t in net["trust_relations"]:
        trust_in[t["to_host"]].append(t)
    for hid, h in hosts.items():
        crit = h["criticality"]
        exposed = hid in INTERNET_FACING
        feas = [(v, ag.parse_vector(catalog[v["cve"]]["vector"]), ag.cvss31(catalog[v["cve"]]["vector"])[0])
                for v in h["vulnerabilities"] if vuln_feasible(h, v, catalog, reach, reached)]
        z = h["zone"]
        bnd = f"{'internet' if exposed else 'multiple'}->{z}"
        for mc in h.get("misconfigurations", []):
            if hid in comp:
                add(f"P:{hid} {h['name']}", "process", "S", f"{mc['description']} ({mc['id']}): identity can be "
                    f"assumed without a secret the attacker does not already know", f"{'corp-lan/mgmt'}->{z}",
                    "misconfig", [mc["id"]], 7.5, crit)
        for t in trust_in.get(hid, []):
            if (t["from_host"], "user") in reached or (t["from_host"], "root") in reached:
                add(f"P:{hid} {h['name']}", "process", "S", f"{t['type']} from {t['from_host']} lets a foothold there "
                    f"authenticate as a legitimate principal ({t['id']})", f"{hosts[t['from_host']]['zone']}->{z}",
                    "trust", [t["id"]], 7.0, crit)
        if exposed and hid in {"H02", "H03", "H05"}:
            proto = {"H02": "DNS (UDP, unauthenticated)", "H03": "SMTP", "H05": "FTP (cleartext)"}[hid]
            add(f"P:{hid} {h['name']}", "process", "S", f"Forged peers/responses against {proto} on a public service",
                f"internet->{z}", "exposure", [], 5.0, crit)
        for v, m, sc in feas:
            cve = v["cve"]
            ttl = catalog[cve]["title"]
            if m["I"] != "N":
                add(f"P:{hid} {h['name']}", "process", "T", f"{cve} ({ttl}) permits modification of code, config or data "
                    f"on the host", bnd, "vuln", [cve], sc, crit)
            if m["C"] != "N":
                add(f"P:{hid} {h['name']}", "process", "I", f"{cve} ({ttl}) discloses data held by the service", bnd,
                    "vuln", [cve], sc, crit)
            if m["A"] != "N":
                add(f"P:{hid} {h['name']}", "process", "D", f"{cve} ({ttl}) can crash or exhaust the service", bnd,
                    "vuln", [cve], sc * 0.8, crit)
            svc_root = any(a["privilege"] == "root" for a in h["accounts"]) and m["C"] == "H" and m["I"] == "H"
            if m["PR"] != "N" or m["AV"] == "L" or svc_root:
                add(f"P:{hid} {h['name']}", "process", "E", f"{cve} ({ttl}) escalates the attacker to root/SYSTEM", bnd,
                    "vuln", [cve], sc, crit)
        for t in trust_in.get(hid, []):
            if t["grants"] == "root" and ((t["from_host"], "root") in reached):
                add(f"P:{hid} {h['name']}", "process", "E", f"{t['type']} grants root on {hid} to a root attacker on "
                    f"{t['from_host']} ({t['id']})", f"{hosts[t['from_host']]['zone']}->{z}", "trust", [t["id"]], 8.0, crit)
        if exposed:
            add(f"P:{hid} {h['name']}", "process", "D", "Public service can be flooded or abused for resource "
                "exhaustion", f"internet->{z}", "exposure", [], 5.0, crit)
        if hid in comp:
            if z != "server-lan":
                add(f"P:{hid} {h['name']}", "process", "R", "Host is outside the log-forwarding scope "
                    "(only server-lan hosts may send to the log server H19): actions of a compromised account cannot "
                    "be attributed", bnd, "design", [], 4.0, crit)
            elif hid == "H19":
                add(f"P:{hid} {h['name']}", "process", "R", "The central log server is itself exploitable "
                    "(Log4Shell): audit evidence can be altered or erased by an attacker", f"server-lan", "vuln",
                    ["CVE-2021-44228"], 10.0, crit)

    # data stores ---------------------------------------------------------------------
    for hid, h in hosts.items():
        if not h["data_assets"] or hid not in comp:
            continue
        crit = h["criticality"]
        store = f"D:{hid} {'/'.join(h['data_assets'][:2])}"
        linked = [v["cve"] for v in h["vulnerabilities"]] + [t["id"] for t in trust_in.get(hid, [])]
        base = max([ag.cvss31(catalog[v["cve"]]["vector"])[0] for v in h["vulnerabilities"]] or [5.0])
        add(store, "data store", "I", f"Contents ({', '.join(h['data_assets'])}) are readable after compromise of {hid}",
            f"{h['zone']} (host boundary)", "vuln" if h["vulnerabilities"] else "trust", linked, base, crit)
        add(store, "data store", "T", f"Contents of {hid} can be modified or poisoned after compromise",
            f"{h['zone']} (host boundary)", "vuln" if h["vulnerabilities"] else "trust", linked, base, crit)
        if hid in root:
            add(store, "data store", "D", f"Root on {hid} allows deletion/encryption of its data",
                f"{h['zone']} (host boundary)", "vuln", linked, base, crit)
        if "audit-logs" in h["data_assets"]:
            add(store, "data store", "R", "Audit logs can be rewritten or purged by a compromised log server",
                "server-lan (host boundary)", "vuln", linked, 10.0, crit)

    # data flows ----------------------------------------------------------------------
    declared = set()
    for f in net["data_flows"]:
        a, b = f["src"], f["dst"]
        declared.add((a, b))
        za = "internet" if a.startswith("ext-") else hosts[a]["zone"]
        zb = "internet" if b.startswith("ext-") else hosts[b]["zone"]
        crossing = za != zb
        end = hosts[b] if b in hosts else hosts[a]
        crit = end["criticality"]
        onpath = crossing and (za == "internet" or any(h in comp for h in hosts if hosts[h]["zone"] in (za, zb)))
        if f["protocol"] in CLEARTEXT and onpath:
            bnd = f"{za}->{zb}"
            add(f"F:{f['id']} {a}->{b}", "data flow", "I", f"{f['protocol']} carries '{f['data']}' unencrypted across "
                f"{bnd}; sniffing from any foothold in either zone", bnd, "design", [f["id"]], 6.5, crit)
            add(f"F:{f['id']} {a}->{b}", "data flow", "T", f"'{f['data']}' on the {f['protocol']} flow can be altered "
                f"in transit (no integrity protection)", bnd, "design", [f["id"]], 6.5, crit)
            if f["protocol"] in ("HTTP", "FTP"):
                add(f"F:{f['id']} {a}->{b}", "data flow", "S", f"{f['protocol']} endpoints are not authenticated: "
                    f"a rogue peer can inject '{f['data']}'", bnd, "design", [f["id"]], 6.0, crit)
    for i, r in enumerate(net["firewall_rules"]):
        if r["action"] != "allow" or r["src_host"] == "*" or r["dst_zone"] == "internet":
            continue
        if (r["src_host"], r["dst_host"]) in declared:
            continue
        dsts = [r["dst_host"]] if r["dst_host"] != "*" else [h for h in hosts if hosts[h]["zone"] == r["dst_zone"]]
        sens = max(hosts[x]["criticality"] for x in dsts)
        if r["src_host"] in comp:
            ports = ",".join(map(str, r["ports"]))
            add(f"F:rule#{i} {r['src_host']}->{r['dst_host'] if r['dst_host'] != '*' else r['dst_zone']}",
                "data flow (undeclared)", "E", f"Firewall permits {r['src_host']} -> {r['dst_host']} ({r['dst_zone']}) on "
                f"{ports} although no business data flow is declared: a compromise of the source reaches the target "
                f"tier directly", f"{r['src_zone']}->{r['dst_zone']}", "design", [], 6.5, sens)
    for n, r in enumerate(rows, 1):
        r["id"] = f"TH{n:03d}"
    return rows, comp, root


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("network", nargs="?", default="data/network.json")
    ap.add_argument("--catalog", default="data/cve_catalog.json")
    ap.add_argument("--out", default="output")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    try:
        d = load_network(a.network)
    except ModelError as e:
        print("INPUT REJECTED:\n  " + "\n  ".join(e.errors), file=sys.stderr); sys.exit(2)
    rows, comp, root = generate(d, ag.load_catalog(a.catalog))
    cols = ["id", "element", "element_type", "stride", "violated_property", "description",
            "trust_boundary_crossed", "basis", "linked", "severity"]
    with open(f"{a.out}/threat_table.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=cols)
        w.writeheader()
        w.writerows(rows)
    top = sorted(rows, key=lambda r: -r["severity"])[:15]
    with open(f"{a.out}/top_threats.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=cols)
        w.writeheader(); w.writerows(top)
    c = Counter(r["stride"] for r in rows)
    print(f"{len(rows)} threats; per category {dict(c)}; compromisable hosts {len(comp)}; root-reachable {len(root)}")
    print("by element type:", dict(Counter(r["element_type"] for r in rows)))
    print("by basis:", dict(Counter(r["basis"] for r in rows)))
    for r in top[:10]:
        print(r["id"], r["severity"], r["stride"], r["element"], "|", r["description"][:90])


if __name__ == "__main__":
    main()
