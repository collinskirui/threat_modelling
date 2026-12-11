"""AG - attack-graph generation, path enumeration and risk (MulVAL/MultiGraph style).

State = (host, privilege). Edges = exploit / misconfiguration / trust transitions, each with
preconditions (reachability, privilege) and postcondition (privilege gained).
Usage: python script/ag.py data/network.json --out output
"""
import argparse, heapq, json, math, os, sys, time
from collections import defaultdict
sys.path.insert(0, os.path.dirname(__file__))
from loader import load_network, build_reachability, ModelError, _flow_matches

PRIV = {"none": 0, "user": 1, "root": 2}
TAU_H = 168.0          # defender response window (hours): assumption A5
BASE_EFFORT_H = {"remote": 8.0, "local": 4.0, "trust": 2.0, "default-cred": 1.0, "bruteforce": 24.0}
W = {"AV": {"N": .85, "A": .62, "L": .55, "P": .2}, "AC": {"L": .77, "H": .44},
     "UI": {"N": .85, "R": .62}, "CIA": {"H": .56, "L": .22, "N": 0}}


def parse_vector(v):
    return dict(x.split(":") for x in v.split("/"))


def cvss31(v):
    """CVSS v3.1 base score and exploitability sub-score from a vector (FIRST specification)."""
    m = parse_vector(v)
    ch = m["S"] == "C"
    pr = {"N": .85, "L": .68 if ch else .62, "H": .5 if ch else .27}[m["PR"]]
    expl = 8.22 * W["AV"][m["AV"]] * W["AC"][m["AC"]] * pr * W["UI"][m["UI"]]
    iss = 1 - (1 - W["CIA"][m["C"]]) * (1 - W["CIA"][m["I"]]) * (1 - W["CIA"][m["A"]])
    imp = 7.52 * (iss - .029) - 3.25 * (iss - .02) ** 15 if ch else 6.42 * iss
    ru = lambda x: math.ceil(x * 10 - 1e-9) / 10
    base = 0.0 if imp <= 0 else ru(min(1.08 * (imp + expl), 10)) if ch else ru(min(imp + expl, 10))
    return base, expl


class Edge:
    __slots__ = ("src", "dst", "kind", "label", "p", "t", "enablers", "mit_bits")

    def __init__(self, src, dst, kind, label, p, t, enablers):
        self.src, self.dst, self.kind, self.label, self.p, self.t, self.enablers = src, dst, kind, label, p, t, enablers
        self.mit_bits = 0


def load_catalog(path):
    c = json.load(open(path))
    return {k: v for k, v in c.items() if not k.startswith("_")}


def build_edges(d, catalog, reach):
    """Generate every transition. Source state = minimum privilege needed (root implies user)."""
    net = d["network"]
    hosts = {h["id"]: h for h in net["hosts"]}
    edges = []

    def prov(a, b, port):
        return reach.get((a, b), {}).get(port, [])

    def attackers(hid, port, need_foothold):
        """Network positions able to talk to hid:port. INTERNET only if no foothold is required."""
        out = []
        for a in (["INTERNET"] if not need_foothold else []) + list(hosts):
            if a != hid and prov(a, hid, port):
                out.append(a)
        return out

    def src_state(a):
        return ("INTERNET", "none") if a == "INTERNET" else (a, "user")

    for hid, h in hosts.items():
        for v in h["vulnerabilities"]:
            cvss = catalog[v["cve"]]["vector"]
            m = parse_vector(cvss)
            _, expl = cvss31(cvss)
            port = next(s["port"] for s in h["services"] if s["name"] == v["service"])
            if m["C"] == "L" and m["I"] == "N" and m["A"] == "N":
                continue                                    # R0: information-only, threat but no privilege edge
            p = min(0.95, expl / 3.887)                     # R5: step success probability from CVSS exploitability
            en = ("vuln", hid, v["cve"])
            lab = f"{v['cve']}@{hid}"
            if m["AV"] == "L":                              # R1: local -> needs user on the same host
                edges.append(Edge((hid, "user"), (hid, "root"), "local", lab, p, BASE_EFFORT_H["local"] / p, [en]))
            elif m["PR"] != "N":                            # R1b: remote but authenticated (PrintNightmare)
                edges.append(Edge((hid, "user"), (hid, "root"), "local", lab, p, BASE_EFFORT_H["local"] / p, [en]))
                for a in attackers(hid, port, True):
                    edges.append(Edge(src_state(a), (hid, "root"), "remote", lab, p,
                                      BASE_EFFORT_H["remote"] / p, [en, ("reach", a, hid, port)]))
            else:                                           # network, unauthenticated
                if m["C"] == "H" and m["I"] == "H":         # R2: code execution as the service account
                    gained = max((a["privilege"] for a in h["accounts"]), key=lambda x: PRIV[x])
                else:                                       # R4: read-only -> credential/session harvest
                    gained = "user"
                for a in attackers(hid, port, False):
                    edges.append(Edge(src_state(a), (hid, gained), "remote", lab, p,
                                      BASE_EFFORT_H["remote"] / p, [en, ("reach", a, hid, port)]))
    for hid, h in hosts.items():                            # non-CVE weaknesses (CAPEC-style)
        for mc in h.get("misconfigurations", []):
            port = next(s["port"] for s in h["services"] if s["name"] == mc["service"])
            if "password" in mc["description"].lower():
                kind, eff, p = "bruteforce", BASE_EFFORT_H["bruteforce"], 0.7
            else:
                kind, eff, p = "default-cred", BASE_EFFORT_H["default-cred"], 0.95
            for a in attackers(hid, port, False):
                edges.append(Edge(src_state(a), (hid, mc["grants"]), "misconfig", f"{mc['id']}@{hid}", p, eff / p,
                                  [("misc", mc["id"]), ("reach", a, hid, port)]))
    for t in net["trust_relations"]:                        # credentials / keys / tokens: authoritative edges
        need = "root" if "root" in t.get("requires", "") else "user"
        edges.append(Edge((t["from_host"], need), (t["to_host"], t["grants"]), "trust",
                          f"{t['id']}:{t['type']}", 0.9, BASE_EFFORT_H["trust"] / 0.9, [("trust", t["id"])]))
    return edges


def adjacency(edges):
    adj = defaultdict(list)
    for e in edges:
        adj[e.src].append(e)
        if e.src[1] == "user" and e.src[0] != "INTERNET":
            adj[(e.src[0], "root")].append(e)               # a root state satisfies user-level preconditions
    return adj


def edge_alive(e, d, removed):
    """removed = dict with sets: vulns{(h,cve)}, trusts{id}, miscs{id}, blocked{(rule_idx,port)}."""
    for en in e.enablers:
        if en[0] == "vuln" and (en[1], en[2]) in removed["vulns"]:
            return False
        if en[0] == "trust" and en[1] in removed["trusts"]:
            return False
        if en[0] == "misc" and en[1] in removed["miscs"]:
            return False
    return True


def reach_alive(e, reach, removed):
    for en in e.enablers:
        if en[0] == "reach":
            _, a, b, port = en
            prov = reach.get((a, b), {}).get(port, [])
            alive = [q for q in prov if not (q[0] == "rule" and (q[1], port) in removed["blocked"])
                     and not (q[0] == "relay" and (q[2], port) in removed["blocked"])]
            if not alive:
                return False
    return True


def node_of(s):
    return "INTERNET" if s[0] == "INTERNET" else f"{s[0]}({s[1]})"


def solve(edges, starts, goals, time_scale=1.0):
    """Max-risk path per goal = Dijkstra with cost = -ln(p) + t/TAU (risk = impact*exp(-cost)). Exact because
    path likelihood is multiplicative and the exp(-MTAO/TAU) window term is additive in the exponent."""
    adj = adjacency(edges)
    best, prev, pq = {}, {}, []
    for s0 in starts:
        best[s0] = 0.0
        heapq.heappush(pq, (0.0, s0))
    while pq:
        c, u = heapq.heappop(pq)
        if c > best.get(u, 1e99):
            continue
        for e in adj[u]:
            nc = c - math.log(e.p) + (e.t * time_scale) / TAU_H
            if nc < best.get(e.dst, 1e99) - 1e-12:
                best[e.dst] = nc
                prev[e.dst] = (u, e)
                heapq.heappush(pq, (nc, e.dst))
    out = {}
    for gid, targets in goals.items():
        cands = [(best[t], t) for t in targets if t in best]
        if not cands:
            out[gid] = None
            continue
        c, t = min(cands)
        path, cur = [], t
        while cur in prev and cur not in starts:
            u, e = prev[cur]
            path.append(e)
            cur = u
        out[gid] = (c, path[::-1])
    return out, best


def goal_nodes(d):
    gs = {}
    for g in d["goals"]:
        gs[g["id"]] = [(g["host"], "root")] if g["privilege"] == "root" else [(g["host"], "user"), (g["host"], "root")]
    return gs


def scenario_start(s):
    if "entry_host" in s:
        return [(s["entry_host"], s["initial_privilege"])] if s["initial_privilege"] != "none" else [("INTERNET", "none")]
    return [("INTERNET", "none")]


def path_metrics(path, impact, time_scale=1.0):
    like = math.prod(e.p for e in path)
    mtao = sum(e.t for e in path) * time_scale
    risk = impact * like * math.exp(-mtao / TAU_H)
    return like, mtao, risk


def enumerate_paths(edges, starts, goals_nodes, max_len=8, chordless=True, cap=2_000_000):
    """All host-simple attack paths start -> goal. Scalability solution = chordless (non-redundant) paths: a
    rational attacker does not detour through a host when an earlier foothold already has a direct edge to the
    later state. max_len bounds depth. Returns (paths, truncated)."""
    adj = adjacency(edges)
    succ = {u: {e.dst for e in es} for u, es in adj.items()}
    targets, paths, state = set(goals_nodes), [], {"trunc": False}

    def dfs(node, nodes, pe):
        if len(paths) >= cap:
            state["trunc"] = True
            return
        if node in targets and pe:
            paths.append(list(pe))
            return
        if len(pe) >= max_len:
            return
        seen_hosts = {n[0] for n in nodes}
        for e in adj.get(node, []):
            if e.dst in nodes or (e.dst[0] in seen_hosts and e.dst[0] != node[0]):
                continue
            if chordless and any(e.dst in succ.get(w, ()) for w in nodes[:-1]):
                continue
            nodes.append(e.dst); pe.append(e)
            dfs(e.dst, nodes, pe)
            pe.pop(); nodes.pop()

    for s0 in starts:
        dfs(s0, [s0], [])
    return paths, state["trunc"]


def label_path(path):
    return " -> ".join([node_of(path[0].src)] + [f"[{e.label}] {node_of(e.dst)}" for e in path])


def run(d, catalog, reach, removed=None, scale=1.0, max_len=8, enum=True):
    removed = removed or {"vulns": set(), "trusts": set(), "miscs": set(), "blocked": set()}
    edges = [e for e in build_edges(d, catalog, reach) if edge_alive(e, d, removed) and reach_alive(e, reach, removed)]
    goals = goal_nodes(d)
    crit = {g["id"]: next(h["criticality"] for h in d["network"]["hosts"] if h["id"] == g["host"]) for g in d["goals"]}
    res = {}
    for s in d["attacker_scenarios"]:
        starts = scenario_start(s)
        sol, _best = solve(edges, starts, goals, scale)
        for gid, r in sol.items():
            if r is None:
                res[(s["id"], gid)] = None
                continue
            impact = 10.0 * crit[gid] / 5.0
            like, mtao, risk = path_metrics(r[1], impact, scale)
            res[(s["id"], gid)] = dict(risk=risk, likelihood=like, mtao=mtao, impact=impact, path=r[1])
    paths_info = {}
    if enum:
        for s in d["attacker_scenarios"]:
            starts = scenario_start(s)
            for gid, nodes in goals.items():
                t0 = time.time()
                ps, trunc = enumerate_paths(edges, starts, nodes, max_len=max_len)
                impact = 10.0 * crit[gid] / 5.0
                rows = []
                for pth in ps:
                    like, mtao, risk = path_metrics(pth, impact, scale)
                    rows.append((risk, like, mtao, impact, pth))
                rows.sort(key=lambda r: -r[0])
                paths_info[(s["id"], gid)] = dict(paths=rows, truncated=trunc, seconds=time.time() - t0)
    return res, paths_info, edges


def empty_removed():
    return {"vulns": set(), "trusts": set(), "miscs": set(), "blocked": set()}


def latent_vulns(d, edges):
    """CVE instances that never appear on any edge reachable by an attacker scenario (dead / latent)."""
    goals = goal_nodes(d)
    reached = set()
    for s in d["attacker_scenarios"]:
        _, best = solve(edges, scenario_start(s), goals)
        reached |= set(best)
    used = set()
    adj = adjacency(edges)
    for u in reached:
        for e in adj.get(u, []):
            used.add(e.enablers[0])
    allv = {("vuln", h["id"], v["cve"]) for h in d["network"]["hosts"] for v in h["vulnerabilities"]}
    return sorted(allv - used), reached


def draw_graph(d, pinfo, top, path_png):
    """Attack graph = union of all irredundant paths; top-3 paths highlighted (red/orange/blue)."""
    import graphviz
    g = graphviz.Digraph("AG", format="png")
    g.attr(rankdir="LR", fontname="Helvetica", fontsize="10", nodesep="0.2", ranksep="0.8")
    g.attr("node", fontname="Helvetica", fontsize="10", shape="box", style="rounded,filled", fillcolor="#f4f4f4")
    goal_set = {node_of(n) for ns in goal_nodes(d).values() for n in ns}
    chain = lambda p: [node_of(p[0].src)] + [node_of(e.dst) for e in p]
    base_edges, nodes = {}, set()
    for info in pinfo.values():
        for r in info["paths"]:
            c = chain(r[4])
            nodes |= set(c)
            for i, e in enumerate(r[4]):
                base_edges[(c[i], c[i + 1])] = e.label
    for n in sorted(nodes):
        g.node(n, n, fillcolor="#ffd6d6" if n in goal_set else ("#d6e8ff" if n == "INTERNET" else "#f4f4f4"))
    hi = {}
    cols = ["#d62728", "#ff7f0e", "#1f77b4"]
    for k, t in enumerate(top):
        c = chain(t[4])
        for i, e in enumerate(t[4]):
            hi[(c[i], c[i + 1])] = (cols[k], f"#{k+1} {e.label}")
    for (a_, b_), lab in base_edges.items():
        if (a_, b_) not in hi:
            g.edge(a_, b_, color="#bdbdbd", arrowsize="0.5")
    for (a_, b_), (col, lab) in hi.items():
        g.edge(a_, b_, color=col, penwidth="2.8", fontcolor=col, fontsize="9", label=lab)
    g.render(path_png.replace(".png", ""), cleanup=True)


def main():
    import csv
    ap = argparse.ArgumentParser()
    ap.add_argument("network", nargs="?", default="data/network.json")
    ap.add_argument("--catalog", default="data/cve_catalog.json")
    ap.add_argument("--out", default="output")
    ap.add_argument("--max-len", type=int, default=8)
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    try:
        d = load_network(a.network)
    except ModelError as e:
        print("INPUT REJECTED:\n  " + "\n  ".join(e.errors), file=sys.stderr)
        sys.exit(2)
    catalog = load_catalog(a.catalog)
    reach = build_reachability(d)
    t0 = time.time()
    res, pinfo, edges = run(d, catalog, reach, max_len=a.max_len)
    el = time.time() - t0
    goals = goal_nodes(d)
    # unrestricted count (for the scalability argument)
    unres = {}
    for L in (6, 8):
        t1 = time.time(); n = 0
        for s in d["attacker_scenarios"]:
            for gid, nodes in goals.items():
                n += len(enumerate_paths(edges, scenario_start(s), nodes, max_len=L, chordless=False, cap=5_000_000)[0])
        unres[f"max_len_{L}"] = {"paths": n, "seconds": round(time.time() - t1, 2)}
    rows, allp = [], []
    for (sc, gid), info in sorted(pinfo.items()):
        for rank, (risk, like, mtao, imp, pth) in enumerate(info["paths"], 1):
            rows.append([sc, gid, rank, round(risk, 4), round(like, 4), round(mtao, 1), imp, len(pth), label_path(pth)])
            allp.append((risk, like, mtao, imp, pth, f"{sc}/{gid}"))
    with open(f"{a.out}/attack_paths.csv", "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["scenario", "goal", "rank", "risk", "likelihood", "MTAO_h", "impact", "steps", "path"])
        w.writerows(rows)
    allp.sort(key=lambda r: -r[0])
    top, seen = [], set()
    for r in allp:                       # top three *distinct* paths over all scenarios/goals
        k = label_path(r[4])
        if k not in seen:
            seen.add(k); top.append(r)
        if len(top) == 3:
            break
    lat, reached = latent_vulns(d, edges)
    draw_graph(d, pinfo, top, f"{a.out}/attack_graph.png")
    goal_risk = {}
    for (sc, gid), r in res.items():
        goal_risk.setdefault(gid, 0.0)
        goal_risk[gid] = max(goal_risk[gid], r["risk"] if r else 0.0)
    summary = {
        "edges": len(edges), "states_reachable": len(reached), "tau_hours": TAU_H,
        "irredundant_path_counts": {f"{sc}/{g}": {"paths": len(i["paths"]), "seconds": round(i["seconds"], 4),
                                                  "truncated": i["truncated"]} for (sc, g), i in pinfo.items()},
        "unrestricted_simple_paths": unres, "total_seconds": round(el, 2),
        "target_risk_per_goal": {k: round(v, 3) for k, v in goal_risk.items()},
        "target_risk_overall": round(max(goal_risk.values()), 3),
        "best_path_per_scenario_goal": {f"{sc}/{g}": (None if r is None else dict(
            risk=round(r["risk"], 3), likelihood=round(r["likelihood"], 3), mtao_h=round(r["mtao"], 1),
            path=label_path(r["path"]))) for (sc, g), r in sorted(res.items())},
        "latent_cves": [f"{x[1]}:{x[2]}" for x in lat],
        "top3": [dict(rank=i + 1, scope=t[5], risk=round(t[0], 3), path=label_path(t[4])) for i, t in enumerate(top)]}
    json.dump(summary, open(f"{a.out}/attack_graph_summary.json", "w"), indent=2)
    print(json.dumps(summary, indent=1))


if __name__ == "__main__":
    main()
