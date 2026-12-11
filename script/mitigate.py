"""MITIGATE - apply mitigation subsets to the model, recompute risk, solve the budgeted selection.

Exact method: exhaustive search over all 2^17 subsets of effective mitigations (M18 is detect-only and has
no effect on feasibility, so it is excluded from the search space and reported separately). Each subset is
evaluated with the exact max-risk path solver of ag.py, memoised on the surviving edge set.
Usage: python script/mitigate.py data/network.json --out output
"""
import argparse, csv, json, os, sys, time
sys.path.insert(0, os.path.dirname(__file__))
from loader import load_network, build_reachability, ModelError, _flow_matches
import ag


class Mitigator:
    def __init__(self, d, catalog, isolated_zones=()):
        self.d, self.catalog = d, catalog
        self.reach = build_reachability(d, isolated_zones=isolated_zones)
        self.edges = ag.build_edges(d, catalog, self.reach)
        self.goals = ag.goal_nodes(d)
        self.crit = {g["id"]: next(h["criticality"] for h in d["network"]["hosts"] if h["id"] == g["host"])
                     for g in d["goals"]}
        self.mits = d["mitigations"]
        self.eff = [m for m in self.mits if m["type"] != "detect_only"]
        self.bit = {m["id"]: 1 << i for i, m in enumerate(self.eff)}
        self.cost = {m["id"]: m["cost"] for m in self.mits}
        self.total = d["total_mitigation_cost"]
        rules = d["network"]["firewall_rules"]
        self.removed_by = {m["id"]: self._effects(m, rules) for m in self.mits}
        self._index_edges()
        self.memo = {}

    # ---- what a mitigation removes -------------------------------------------------------------
    def _effects(self, m, rules):
        e = {"vulns": set(), "trusts": set(), "miscs": set(), "blocked": set(), "scale": 1.0}
        t = m["type"]
        if t == "patch":
            e["vulns"] = {tuple(x) for x in m["targets"]}
        elif t == "remove_trust":
            e["trusts"] = set(m["trusts"])
        elif t == "fix_misconfig":
            e["miscs"] = set(m["targets"])
        elif t == "block_flow":
            for fl in m["flows"]:
                for i, r in enumerate(rules):
                    if _flow_matches(fl, r):
                        e["blocked"].add((i, fl[2]))
        elif t == "scale_time":
            e["scale"] = m["factor"]
        return e

    def _index_edges(self):
        """For each edge: list of bitmask groups; the edge dies when any group is fully selected."""
        def bits(pred):
            b = 0
            for m in self.eff:
                if pred(self.removed_by[m["id"]]):
                    b |= self.bit[m["id"]]
            return b
        self.groups = []
        for e in self.edges:
            gs = []
            for en in e.enablers:
                if en[0] == "vuln":
                    gs.append(bits(lambda r, en=en: (en[1], en[2]) in r["vulns"]))
                elif en[0] == "trust":
                    gs.append(bits(lambda r, en=en: en[1] in r["trusts"]))
                elif en[0] == "misc":
                    gs.append(bits(lambda r, en=en: en[1] in r["miscs"]))
                elif en[0] == "reach":
                    _, a, b, port = en
                    prov = self.reach[(a, b)][port]
                    need, ok = 0, True
                    for q in prov:
                        if q[0] == "rule":
                            key = (q[1], port)
                        elif q[0] == "relay":
                            key = (q[2], port)
                        else:
                            ok = False; break
                        bb = bits(lambda r, key=key: key in r["blocked"])
                        if not bb:
                            ok = False; break
                        need |= bb
                    gs.append(need if ok else 0)
            self.groups.append([g for g in gs if g])

    # ---- evaluation ----------------------------------------------------------------------------
    def dead_mask(self, S):
        dm = 0
        for i, gs in enumerate(self.groups):
            for g in gs:
                if g & ~S == 0:
                    dm |= 1 << i
                    break
        return dm

    def mask_of(self, ids):
        s = 0
        for i in ids:
            s |= self.bit.get(i, 0)
        return s

    def scale_of(self, S):
        sc = 1.0
        for m in self.eff:
            if S & self.bit[m["id"]]:
                sc *= self.removed_by[m["id"]]["scale"]
        return sc

    def evaluate(self, S, detail=False):
        dm, sc = self.dead_mask(S), self.scale_of(S)
        key = (dm, sc)
        if key in self.memo and not detail:
            return self.memo[key]
        alive = [e for i, e in enumerate(self.edges) if not dm >> i & 1]
        goal_risk, rows, npaths = {g: 0.0 for g in self.goals}, {}, {}
        surf = set()
        for s in self.d["attacker_scenarios"]:
            sol, best = ag.solve(alive, ag.scenario_start(s), self.goals, sc)
            surf |= {h for (h, p) in best if h != "INTERNET"}
            for gid, r in sol.items():
                if r is None:
                    rows[(s["id"], gid)] = 0.0
                    continue
                impact = 10.0 * self.crit[gid] / 5.0
                like, mtao, risk = ag.path_metrics(r[1], impact, sc)
                rows[(s["id"], gid)] = risk
                goal_risk[gid] = max(goal_risk[gid], risk)
        out = (sum(goal_risk.values()), goal_risk, rows, len(surf))
        if detail:
            for s in self.d["attacker_scenarios"]:
                for gid, nodes in self.goals.items():
                    ps, _ = ag.enumerate_paths(alive, ag.scenario_start(s), nodes, max_len=8)
                    npaths[(s["id"], gid)] = len(ps)
            out = out + (npaths,)
        else:
            self.memo[key] = out
        return out

    def cost_of(self, S):
        return sum(self.cost[m["id"]] for m in self.eff if S & self.bit[m["id"]])

    # ---- solvers --------------------------------------------------------------------------------
    def exact(self, budget, table, lex=True):
        best = None
        for S, (c, obj, surf) in table.items():
            key = (round(obj, 6), surf, c) if lex else (round(obj, 6), c)
            if c <= budget and (best is None or key < best[0]):
                best = (key, c, obj, S)
        return best[3], best[1], best[2]

    def full_table(self):
        n = len(self.eff)
        table = {}
        for S in range(1 << n):
            c = self.cost_of(S)
            if c > 0.6 * self.total:
                continue
            ev = self.evaluate(S)
            table[S] = (c, ev[0], ev[3])
        return table

    def greedy(self, budget):
        S, spent = 0, 0
        cur = self.evaluate(0)[0]
        while True:
            best = None
            for m in self.eff:
                b = self.bit[m["id"]]
                if S & b or spent + m["cost"] > budget:
                    continue
                gain = cur - self.evaluate(S | b)[0]
                if gain > 1e-9 and (best is None or gain / m["cost"] > best[0]):
                    best = (gain / m["cost"], m, gain)
            if not best:
                break
            S |= self.bit[best[1]["id"]]; spent += best[1]["cost"]; cur -= best[2]
        return S, spent, cur

    def cvss_first(self, budget):
        sc = {}
        for m in self.eff:
            vs = [ag.cvss31(self.catalog[c]["vector"])[0] for (_, c) in self.removed_by[m["id"]]["vulns"]]
            sc[m["id"]] = max(vs) if vs else 0.0
        order = sorted(self.eff, key=lambda m: -sc[m["id"]])
        S, spent = 0, 0
        for m in order:
            if sc[m["id"]] > 0 and spent + m["cost"] <= budget:
                S |= self.bit[m["id"]]; spent += m["cost"]
        return S, spent, self.evaluate(S)[0]

    def names(self, S):
        return [m["id"] for m in self.eff if S & self.bit[m["id"]]]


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
    M = Mitigator(d, ag.load_catalog(a.catalog))
    t0 = time.time()
    table = M.full_table()
    print(f"exhaustive search: {len(table)} feasible subsets in {time.time()-t0:.1f}s, {len(M.memo)} distinct graphs")
    base = M.evaluate(0, detail=True)
    out = {"baseline": {"objective": base[0], "per_goal": base[1], "compromisable_hosts": base[3],
                        "paths": {f"{k[0]}/{k[1]}": v for k, v in base[4].items()}},
           "budgets": {}}
    ba_rows = []
    for pct in (30, 60):
        B = pct / 100 * M.total
        runs = {"greedy": M.greedy(B), "cvss_first": M.cvss_first(B)}
        runs["exact_min_cost"] = M.exact(B, table, lex=False)
        runs["exact_hardened"] = M.exact(B, table, lex=True)
        out["budgets"][pct] = {"budget": B}
        for name, (S, c, o) in runs.items():
            det = M.evaluate(S, detail=True)
            out["budgets"][pct][name] = {"mitigations": M.names(S), "spent": c, "objective": round(det[0], 4),
                                         "per_goal": {k: round(v, 4) for k, v in det[1].items()},
                                         "compromisable_hosts": det[3],
                                         "surviving_paths": sum(det[4].values()),
                                         "paths": {f"{k[0]}/{k[1]}": v for k, v in det[4].items()}}
            for g in M.goals:
                ba_rows.append([pct, name, g, round(base[1][g], 3), round(det[1][g], 3),
                                sum(v for k, v in base[4].items() if k[1] == g),
                                sum(v for k, v in det[4].items() if k[1] == g), c, round(B)])
    with open(f"{a.out}/mitigation_before_after.csv", "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["budget_pct", "method", "goal", "risk_before", "risk_after", "paths_before", "paths_after",
                    "spent_eur", "budget_eur"])
        w.writerows(ba_rows)
    # ---- criticality of single enablers (which one removal breaks most paths) ----
    goals = M.goals
    allp = []
    for s in d["attacker_scenarios"]:
        for gid, nodes in goals.items():
            ps, _ = ag.enumerate_paths(M.edges, ag.scenario_start(s), nodes, max_len=8)
            allp += ps
    cnt = {}
    for p in allp:
        keys = set()
        for e in p:
            for en in e.enablers:
                if en[0] == "reach":
                    prov = M.reach[(en[1], en[2])][en[3]]
                    if len(prov) == 1 and prov[0][0] == "rule":
                        keys.add(("rule#%d" % prov[0][1], en[3]))
                elif en[0] in ("vuln",):
                    keys.add(("vuln", f"{en[2]}@{en[1]}"))
                else:
                    keys.add((en[0], en[1]))
        for k in keys:
            cnt[k] = cnt.get(k, 0) + 1
    crit_rows = sorted(cnt.items(), key=lambda kv: -kv[1])
    with open(f"{a.out}/critical_enablers.csv", "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["type", "id", "paths_containing", "pct_of_all_paths", "total_paths"])
        for (t, i), n in crit_rows:
            w.writerow([t, i, n, round(100 * n / len(allp), 1), len(allp)])
    out["critical_enablers_top10"] = [dict(type=t, id=str(i), paths=n, pct=round(100 * n / len(allp), 1))
                                      for (t, i), n in crit_rows[:10]]
    # ---- single-mitigation effectiveness ----
    singles = []
    for m in M.eff:
        S = M.bit[m["id"]]
        det = M.evaluate(S, detail=True)
        singles.append(dict(id=m["id"], name=m["name"], cost=m["cost"], objective=round(det[0], 3),
                            reduction=round(base[0] - det[0], 3),
                            reduction_per_k_eur=round((base[0] - det[0]) / m["cost"] * 1000, 3),
                            paths_after=sum(det[4].values()), hosts_after=det[3]))
    out["single_mitigations"] = singles
    out["m18_ids_note"] = "M18 (detect-only IDS, EUR 60,000) has no effect on path feasibility or risk; excluded."
    out["all_mitigations_applied"] = {"objective": M.evaluate(M.mask_of([m['id'] for m in M.eff]), detail=True)[0]}
    out["all_mitigations_applied"]["paths"] = sum(M.evaluate(M.mask_of([m['id'] for m in M.eff]), detail=True)[4].values())
    out["all_mitigations_applied"]["compromisable_hosts"] = M.evaluate(M.mask_of([m['id'] for m in M.eff]), detail=True)[3]
    json.dump(out, open(f"{a.out}/mitigation_plan.json", "w"), indent=2, default=str)
    print(json.dumps(out, indent=1, default=str)[:6000])


if __name__ == "__main__":
    main()
