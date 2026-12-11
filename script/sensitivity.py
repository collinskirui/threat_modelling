"""Sensitivity of the conclusions to the two most debatable modelling assumptions:
  V1  the DMZ is isolated (no lateral movement between DMZ hosts) - uses the 'trusted' flag of the zone;
  V2  trust T8 (DC -> jump host) is blocked because no firewall rule supports it.
Usage: python script/sensitivity.py data/network.json --out output"""
import argparse, copy, json, os, sys
sys.path.insert(0, os.path.dirname(__file__))
from loader import load_network
import ag, mitigate

PLANS = {"min-cost plan (M07,M09,M17)": ["M07", "M09", "M17"],
         "CVE-only plan (M06,M07,M09)": ["M06", "M07", "M09"],
         "hardened plan": ["M01", "M02", "M03", "M04", "M05", "M06", "M07", "M12", "M15", "M16", "M17"]}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("network", nargs="?", default="data/network.json")
    ap.add_argument("--catalog", default="data/cve_catalog.json")
    ap.add_argument("--out", default="output")
    a = ap.parse_args()
    d0, cat = load_network(a.network), ag.load_catalog(a.catalog)
    out = {}
    for name, iso, noT8 in (("baseline (A1: all zones flat, T8 authoritative)", (), False),
                            ("V1 DMZ isolated", ("dmz",), False), ("V2 T8 blocked", (), True),
                            ("V1+V2 (DMZ isolated and T8 blocked)", ("dmz",), True)):
        d = copy.deepcopy(d0)
        if noT8:
            d["network"]["trust_relations"] = [t for t in d["network"]["trust_relations"] if t["id"] != "T8"]
        M = mitigate.Mitigator(d, cat, isolated_zones=iso)
        base = M.evaluate(0, detail=True)
        row = {"baseline_per_goal": {k: round(v, 2) for k, v in base[1].items()}, "baseline_hosts": base[3],
               "baseline_paths": sum(base[4].values()), "plans": {}}
        for pn, ids in PLANS.items():
            ev = M.evaluate(M.mask_of(ids), detail=True)
            row["plans"][pn] = {"per_goal": {k: round(v, 2) for k, v in ev[1].items()}, "paths": sum(ev[4].values()),
                                "hosts": ev[3], "cost": M.cost_of(M.mask_of(ids))}
        out[name] = row
    json.dump(out, open(f"{a.out}/sensitivity.json", "w"), indent=2)
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
