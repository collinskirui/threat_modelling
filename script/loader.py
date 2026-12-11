"""LOADER - parse and validate network.json, build the system model.

Usage:  python script/loader.py data/network.json --out output
Rejects malformed input with explicit, located error messages (exit code 2).
"""
import argparse, csv, json, re, sys
from collections import defaultdict

PRIV = {"none": 0, "user": 1, "root": 2}
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
MIT_TYPES = {"patch", "block_flow", "remove_trust", "scale_time", "fix_misconfig", "detect_only"}
EXTERNAL = {"internet"}


class ModelError(Exception):
    """Raised when network.json is malformed; carries every problem found."""
    def __init__(self, errors):
        self.errors = errors
        super().__init__("\n".join(errors))


def _req(obj, key, typ, where, errs):
    if not isinstance(obj, dict) or key not in obj:
        errs.append(f"{where}: missing required field '{key}'")
        return None
    if not isinstance(obj[key], typ) or isinstance(obj[key], bool) and typ is not bool:
        errs.append(f"{where}.{key}: expected {typ.__name__ if isinstance(typ, type) else typ}, "
                    f"got {type(obj[key]).__name__}")
        return None
    return obj[key]


def validate(d):
    """Return (errors, warnings). Errors make the file unusable; warnings are model findings."""
    errs, warns = [], []
    for k in ("metadata", "network", "attacker_scenarios", "goals", "mitigations"):
        if k not in d:
            errs.append(f"root: missing section '{k}'")
    if errs:
        return errs, warns
    net = d["network"]
    for k in ("zones", "hosts", "firewall_rules", "trust_relations", "data_flows"):
        if k not in net or not isinstance(net[k], list):
            errs.append(f"network.{k}: missing or not a list")
    if errs:
        return errs, warns

    zones = {}
    for i, z in enumerate(net["zones"]):
        zid = _req(z, "id", str, f"zones[{i}]", errs)
        _req(z, "trusted", bool, f"zones[{i}]", errs)
        if zid in zones:
            errs.append(f"zones[{i}]: duplicate zone id '{zid}'")
        zones[zid] = z

    hosts, svc_ports = {}, {}
    for i, h in enumerate(net["hosts"]):
        w = f"hosts[{i}]"
        hid = _req(h, "id", str, w, errs)
        if hid is None:
            continue
        w = f"host {hid}"
        if not re.fullmatch(r"H\d{2}", hid):
            errs.append(f"{w}: id must look like H01..H99")
        if hid in hosts:
            errs.append(f"{w}: duplicate host id")
        hosts[hid] = h
        for f, t in (("name", str), ("zone", str), ("os", str), ("role", str), ("criticality", int),
                     ("services", list), ("vulnerabilities", list), ("accounts", list), ("data_assets", list)):
            _req(h, f, t, w, errs)
        if h.get("zone") not in zones:
            errs.append(f"{w}: unknown zone '{h.get('zone')}'")
        c = h.get("criticality")
        if isinstance(c, int) and not 1 <= c <= 5:
            errs.append(f"{w}.criticality: {c} outside 1..5")
        svcs = {}
        for j, s in enumerate(h.get("services", []) if isinstance(h.get("services"), list) else []):
            for f in ("name", "product", "version"):
                _req(s, f, str, f"{w}.services[{j}]", errs)
            p = _req(s, "port", int, f"{w}.services[{j}]", errs)
            if isinstance(p, int) and not 0 <= p <= 65535:
                errs.append(f"{w}.services[{j}].port: {p} outside 0..65535")
            svcs[s.get("name")] = p
        svc_ports[hid] = svcs
        for j, v in enumerate(h.get("vulnerabilities", []) if isinstance(h.get("vulnerabilities"), list) else []):
            cve = _req(v, "cve", str, f"{w}.vulnerabilities[{j}]", errs)
            if cve and not CVE_RE.match(cve):
                errs.append(f"{w}.vulnerabilities[{j}]: malformed CVE id '{cve}'")
            sv = _req(v, "service", str, f"{w}.vulnerabilities[{j}]", errs)
            if sv and sv not in svcs:
                errs.append(f"{w}.vulnerabilities[{j}]: service '{sv}' not running on host")
        for j, a in enumerate(h.get("accounts", []) if isinstance(h.get("accounts"), list) else []):
            _req(a, "user", str, f"{w}.accounts[{j}]", errs)
            pr = _req(a, "privilege", str, f"{w}.accounts[{j}]", errs)
            if pr and pr not in ("user", "root"):
                errs.append(f"{w}.accounts[{j}].privilege: '{pr}' not in user/root")
        for j, m in enumerate(h.get("misconfigurations", [])):
            for f in ("id", "description", "service", "grants"):
                _req(m, f, str, f"{w}.misconfigurations[{j}]", errs)
            if m.get("service") not in svcs:
                errs.append(f"{w}.misconfigurations[{j}]: service '{m.get('service')}' not on host")
    md = d["metadata"]
    if md.get("hosts") != len(hosts):
        errs.append(f"metadata.hosts={md.get('hosts')} but {len(hosts)} hosts are defined")

    def zone_or_host(tok):
        return tok == "*" or tok in hosts or tok in zones

    for i, r in enumerate(net["firewall_rules"]):
        w = f"firewall_rules[{i}]"
        for f in ("src_zone", "src_host", "dst_zone", "dst_host"):
            _req(r, f, str, w, errs)
        if r.get("src_zone") not in zones or r.get("dst_zone") not in zones:
            errs.append(f"{w}: unknown zone")
        for side in ("src", "dst"):
            hh = r.get(f"{side}_host")
            if hh not in (None, "*") and hh not in hosts:
                errs.append(f"{w}.{side}_host: unknown host '{hh}'")
            elif hh in hosts and hosts[hh]["zone"] != r.get(f"{side}_zone"):
                errs.append(f"{w}: host {hh} is in zone {hosts[hh]['zone']}, rule says {r.get(side + '_zone')}")
        ports = _req(r, "ports", list, w, errs)
        for p in ports or []:
            if not isinstance(p, int) or not 1 <= p <= 65535:
                errs.append(f"{w}.ports: invalid port {p!r}")
        if r.get("action") not in ("allow", "deny"):
            errs.append(f"{w}.action: must be allow|deny")
        if r.get("action") == "allow" and r.get("src_host") == "*" and r.get("dst_host") == "*":
            warns.append(f"{w}: zone-wide allow {r['src_zone']}->{r['dst_zone']} ports {ports} (wildcard on both ends)")

    tids = set()
    for i, t in enumerate(net["trust_relations"]):
        w = f"trust_relations[{i}]"
        tid = _req(t, "id", str, w, errs)
        if tid in tids:
            errs.append(f"{w}: duplicate trust id {tid}")
        tids.add(tid)
        for f in ("from_host", "to_host"):
            if t.get(f) not in hosts:
                errs.append(f"{w}.{f}: unknown host '{t.get(f)}'")
        if t.get("grants") not in ("user", "root"):
            errs.append(f"{w}.grants: must be user|root")

    ext = {f["src"] for f in net["data_flows"] if f.get("src", "").startswith("ext-")} | \
          {f["dst"] for f in net["data_flows"] if f.get("dst", "").startswith("ext-")}
    for i, f in enumerate(net["data_flows"]):
        w = f"data_flows[{i}]"
        for e in ("src", "dst"):
            if f.get(e) not in hosts and f.get(e) not in ext:
                errs.append(f"{w}.{e}: unknown node '{f.get(e)}'")
        for k in ("id", "protocol", "data"):
            _req(f, k, str, w, errs)

    gids = set()
    for i, g in enumerate(d["goals"]):
        w = f"goals[{i}]"
        gids.add(g.get("id"))
        if g.get("host") not in hosts:
            errs.append(f"{w}.host: unknown host '{g.get('host')}'")
        if g.get("privilege") not in ("user", "root"):
            errs.append(f"{w}.privilege: must be user|root")
    for i, s in enumerate(d["attacker_scenarios"]):
        w = f"attacker_scenarios[{i}]"
        if "entry_zone" not in s and s.get("entry_host") not in hosts:
            errs.append(f"{w}: needs entry_zone or a valid entry_host")
        if s.get("initial_privilege") not in PRIV:
            errs.append(f"{w}.initial_privilege: must be none|user|root")

    miscs = {m["id"] for h in hosts.values() for m in h.get("misconfigurations", [])}
    vulns = {(hid, v["cve"]) for hid, h in hosts.items() for v in h.get("vulnerabilities", [])}
    cost = 0
    mids = set()
    for i, m in enumerate(d["mitigations"]):
        w = f"mitigations[{i}]"
        mid = _req(m, "id", str, w, errs)
        if mid in mids:
            errs.append(f"{w}: duplicate id {mid}")
        mids.add(mid)
        c = _req(m, "cost", (int, float), w, errs) if False else m.get("cost")
        if not isinstance(c, (int, float)) or c < 0:
            errs.append(f"{w}.cost: must be a non-negative number")
        else:
            cost += c
        ty = m.get("type")
        if ty not in MIT_TYPES:
            errs.append(f"{w}.type: unknown '{ty}'")
        if ty == "patch":
            for t in m.get("targets", []):
                if tuple(t) not in vulns:
                    errs.append(f"{w}: patch target {t} does not exist in the network")
        if ty == "fix_misconfig":
            for t in m.get("targets", []):
                if t not in miscs:
                    errs.append(f"{w}: misconfiguration {t} does not exist")
        if ty == "remove_trust":
            for t in m.get("trusts", []):
                if t not in tids:
                    errs.append(f"{w}: trust {t} does not exist")
        if ty == "block_flow":
            for fl in m.get("flows", []):
                if not (len(fl) == 3 and zone_or_host(fl[0]) and zone_or_host(fl[1]) and isinstance(fl[2], int)):
                    errs.append(f"{w}: malformed flow {fl}")
                elif not any(_flow_matches(fl, r) for r in net["firewall_rules"]):
                    errs.append(f"{w}: flow {fl} matches no firewall rule")
        if ty == "scale_time" and not m.get("factor", 0) > 0:
            errs.append(f"{w}.factor must be > 0")
    if d.get("total_mitigation_cost") != cost:
        errs.append(f"total_mitigation_cost={d.get('total_mitigation_cost')} but mitigations sum to {cost}")

    if not errs:
        # ---- semantic consistency warnings (findings, not fatal) ----
        for f in net["data_flows"]:
            a, b = f["src"], f["dst"]
            if a in hosts and b in hosts:
                za, zb = hosts[a]["zone"], hosts[b]["zone"]
                if za != zb and not any(
                        _rule_allows(r, a, za, b, zb) for r in net["firewall_rules"]):
                    warns.append(f"flow {f['id']} {a}->{b} is declared but no firewall rule allows it")
        for t in net["trust_relations"]:
            a, b = t["from_host"], t["to_host"]
            za, zb = hosts[a]["zone"], hosts[b]["zone"]
            if za != zb and not any(_rule_allows(r, a, za, b, zb) for r in net["firewall_rules"]):
                warns.append(f"trust {t['id']} {a}->{b} ({t['type']}) has no supporting firewall rule - "
                             f"treated as authoritative (e.g. management-plane / AD channel)")
        for h in hosts.values():
            if h["zone"] != "dmz" and not any(
                    r["dst_zone"] == h["zone"] for r in net["firewall_rules"]) and h["zone"] != "corp-lan":
                warns.append(f"zone {h['zone']} has no inbound rule at all")
    return errs, warns


def _flow_matches(flow, rule):
    s, dst, port = flow
    sok = s == rule["src_host"] or (rule["src_host"] == "*" and s == rule["src_zone"])
    dok = dst == rule["dst_host"] or (rule["dst_host"] == "*" and dst == rule["dst_zone"])
    return sok and dok and port in rule["ports"]


def _rule_allows(r, a, za, b, zb):
    return (r["action"] == "allow" and r["src_zone"] == za and r["dst_zone"] == zb
            and r["src_host"] in ("*", a) and r["dst_host"] in ("*", b))


def load_network(path):
    """Parse + validate; return the dict or raise ModelError with all problems."""
    try:
        with open(path, encoding="utf-8") as fh:
            d = json.load(fh)
    except FileNotFoundError:
        raise ModelError([f"file not found: {path}"])
    except json.JSONDecodeError as e:
        raise ModelError([f"{path}: invalid JSON at line {e.lineno} col {e.colno}: {e.msg}"])
    if not isinstance(d, dict):
        raise ModelError(["root of the file must be a JSON object"])
    errs, warns = validate(d)
    if errs:
        raise ModelError(errs)
    d["_warnings"] = warns
    return d


# ------------------------------------------------------------------ model building
def build_reachability(d, intra_zone_open=True, proxy_relay=True, isolated_zones=()):
    """reach[(src,dst)][port] -> list of provenance tuples.
    src may be 'INTERNET'. Provenance: ('rule', idx) | ('intra', zone) | ('relay', proxy, idx)."""
    net = d["network"]
    hosts = {h["id"]: h for h in net["hosts"]}
    by_zone = defaultdict(list)
    for h in hosts:
        by_zone[hosts[h]["zone"]].append(h)
    reach = defaultdict(lambda: defaultdict(list))
    for i, r in enumerate(net["firewall_rules"]):
        if r["action"] != "allow" or r["dst_zone"] == "internet":
            continue
        srcs = ["INTERNET"] if r["src_zone"] == "internet" else \
            ([r["src_host"]] if r["src_host"] != "*" else by_zone[r["src_zone"]])
        dsts = [r["dst_host"]] if r["dst_host"] != "*" else by_zone[r["dst_zone"]]
        for a in srcs:
            for b in dsts:
                if a == b:
                    continue
                for p in r["ports"]:
                    reach[(a, b)][p].append(("rule", i))
    if intra_zone_open:  # assumption A1
        for z, hs in by_zone.items():
            if z in isolated_zones:
                continue          # sensitivity variant: no lateral movement inside this zone
            for a in hs:
                for b in hs:
                    if a != b:
                        for s in hosts[b]["services"]:
                            if s["port"] > 0:
                                reach[(a, b)][s["port"]].append(("intra", z))
    if proxy_relay:  # assumption A2
        for px in [h for h in hosts.values() if "proxy" in h["role"].lower()]:
            x = px["id"]
            inbound = [a for (a, b) in list(reach) if b == x and reach[(a, b)]]
            for (a, b), ports in list(reach.items()):
                if a != x:
                    continue
                for p, prov in list(ports.items()):
                    rules = [q for q in prov if q[0] == "rule"]
                    if not rules or hosts[b]["zone"] == px["zone"]:
                        continue
                    for src in inbound:
                        if src != b:
                            reach[(src, b)][p].append(("relay", x, rules[0][1]))
    return reach


def build_graph(d, reach):
    import networkx as nx
    G = nx.MultiDiGraph()
    net = d["network"]
    for z in net["zones"]:
        G.add_node(f"zone:{z['id']}", kind="zone", trusted=z["trusted"])
    for h in net["hosts"]:
        G.add_node(h["id"], kind="host", zone=h["zone"], crit=h["criticality"], name=h["name"])
        G.add_edge(h["id"], f"zone:{h['zone']}", kind="in_zone")
        for s in h["services"]:
            sid = f"{h['id']}:{s['port']}/{s['name']}"
            G.add_node(sid, kind="service", product=s["product"], version=s["version"])
            G.add_edge(h["id"], sid, kind="runs")
    for (a, b), ports in reach.items():
        G.add_edge(a, b, kind="reach", ports=sorted(ports))
    for f in net["data_flows"]:
        G.add_edge(f["src"], f["dst"], kind="flow", id=f["id"], protocol=f["protocol"], data=f["data"])
    return G


def reachability_matrix(d, reach, path):
    ids = [h["id"] for h in d["network"]["hosts"]]
    rows = ["INTERNET"] + ids
    with open(path, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["src\\dst"] + ids)
        for a in rows:
            w.writerow([a] + ["/".join(map(str, sorted(reach[(a, b)]))) if reach.get((a, b)) else "" for b in ids])


def write_level1_dfd(d, reach, out_png):
    """Automated Level-1 DFD: processes (hosts), data stores (host data assets),
    external entities, declared flows, zones as trust boundaries."""
    import graphviz
    net = d["network"]
    g = graphviz.Digraph("DFD1", format="png")
    g.attr(rankdir="LR", compound="true", fontname="Helvetica", fontsize="11", nodesep="0.25", ranksep="0.9")
    g.attr("node", fontname="Helvetica", fontsize="9")
    colour = {"dmz": "#fde8e8", "corp-lan": "#e8f0fd", "server-lan": "#e9f7ec", "db-zone": "#fff4dc",
              "dev-lan": "#f1e8fd", "mgmt": "#eeeeee"}
    byz = defaultdict(list)
    for h in net["hosts"]:
        byz[h["zone"]].append(h)
    for z, hs in byz.items():
        with g.subgraph(name=f"cluster_{z}") as c:
            c.attr(label=f"TRUST BOUNDARY: {z}", style="dashed,filled", color="#7a4fa3",
                   fillcolor=colour.get(z, "white"), fontsize="11")
            for h in hs:
                nv = len(h["vulnerabilities"])
                lab = f"{h['id']} {h['name']}\\n({h['role'][:28]})" + (f"\\n{nv} CVE" if nv else "")
                c.node(h["id"], lab, shape="ellipse", style="filled", fillcolor="white")
                if h["data_assets"]:
                    c.node(f"D_{h['id']}", "\\n".join(h["data_assets"][:3]), shape="cylinder",
                           style="filled", fillcolor="#f6f6f6", fontsize="8")
                    c.edge(h["id"], f"D_{h['id']}", dir="both", arrowsize="0.5", color="#999999")
    ents = sorted({f[e] for f in net["data_flows"] for e in ("src", "dst") if f[e].startswith("ext-")})
    for e in ents:
        g.node(e, e, shape="box", style="filled", fillcolor="#d9d9d9")
    for f in net["data_flows"]:
        g.edge(f["src"], f["dst"], label=f"{f['id']} {f['data']}\\n[{f['protocol']}]", fontsize="8", penwidth="1.4")
    # permitted but undeclared host-to-host rule flows (design smell)
    declared = {(f["src"], f["dst"]) for f in net["data_flows"]}
    for r in net["firewall_rules"]:
        if r["src_host"] != "*" and r["dst_host"] != "*" and r["action"] == "allow" and r["dst_zone"] != "internet":
            if (r["src_host"], r["dst_host"]) not in declared:
                g.edge(r["src_host"], r["dst_host"], style="dashed", color="#c0392b", fontcolor="#c0392b",
                       label=f"undeclared {','.join(map(str, r['ports']))}", fontsize="8")
    g.render(out_png.replace(".png", ""), cleanup=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("network", nargs="?", default="data/network.json")
    ap.add_argument("--out", default="output")
    ap.add_argument("--no-dfd", action="store_true")
    a = ap.parse_args()
    import os
    os.makedirs(a.out, exist_ok=True)
    try:
        d = load_network(a.network)
    except ModelError as e:
        print("INPUT REJECTED - %d problem(s):" % len(e.errors), file=sys.stderr)
        for m in e.errors:
            print("  - " + m, file=sys.stderr)
        sys.exit(2)
    reach = build_reachability(d)
    reachability_matrix(d, reach, f"{a.out}/reachability_matrix.csv")
    G = build_graph(d, reach)
    import networkx as nx
    nx.write_graphml(nx.MultiDiGraph(
        (u, v, {k: str(x) for k, x in dd.items()}) for u, v, dd in G.edges(data=True)),
        f"{a.out}/system_graph.graphml")
    if not a.no_dfd:
        write_level1_dfd(d, reach, f"{a.out}/dfd_level1.png")
    summary = {"hosts": len(d["network"]["hosts"]), "zones": len(d["network"]["zones"]),
               "firewall_rules": len(d["network"]["firewall_rules"]),
               "cve_instances": sum(len(h["vulnerabilities"]) for h in d["network"]["hosts"]),
               "unique_cves": len({v["cve"] for h in d["network"]["hosts"] for v in h["vulnerabilities"]}),
               "trust_relations": len(d["network"]["trust_relations"]),
               "mitigations": len(d["mitigations"]), "total_cost": d["total_mitigation_cost"],
               "reach_pairs": sum(1 for k, v in reach.items() if v), "warnings": d["_warnings"]}
    json.dump(summary, open(f"{a.out}/model_summary.json", "w"), indent=2)
    print(json.dumps({k: v for k, v in summary.items() if k != "warnings"}, indent=1))
    print(f"{len(d['_warnings'])} model warning(s):")
    for w in d["_warnings"]:
        print("  !", w)


if __name__ == "__main__":
    main()
