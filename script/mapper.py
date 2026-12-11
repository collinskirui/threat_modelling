"""MAPPER - CVE -> CWE -> CAPEC -> ATT&CK technique -> tactic (+ STRIDE tag), with explicit unmapped handling.

Hop 1 (CVE->CWE): NVD API 2.0 (live) or the seed catalogue (offline, flagged 'seed').
Hop 2 (CWE->CAPEC): CAPEC's own <Related_Weaknesses> cross-references.
Hop 3 (CAPEC->ATT&CK): CAPEC's own <Taxonomy_Mappings Taxonomy_Name="ATTACK"> entries.
Hop 4 (technique->tactic): kill_chain_phases of the ATT&CK Enterprise STIX bundle.
Alternative chain (used only where the strict chain breaks, always labelled): CVE -> exploit class (from the
CVSS vector + exposure) -> ATT&CK technique -> tactic. Non-CVE weaknesses use CWE -> CAPEC -> ATT&CK lookups
through the same CAPEC data, or direct curated technique ids for trust relations.

Usage:
  python script/mapper.py --live                              # download + pin everything (needs internet)
  python script/mapper.py --capec capec_latest.xml --attack enterprise-attack.json   # local files
  python script/mapper.py                                      # offline: seed CWE + heuristic chain only
"""
import argparse, csv, hashlib, json, os, sys, time, datetime
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
sys.path.insert(0, os.path.dirname(__file__))
from loader import load_network, ModelError
import ag

TACTICS = ["reconnaissance", "resource-development", "initial-access", "execution", "persistence",
           "privilege-escalation", "defense-evasion", "credential-access", "discovery", "lateral-movement",
           "collection", "command-and-control", "exfiltration", "impact"]
# STRIDE rule: a technique inherits the categories of the tactic(s) it serves (justified in the report).
TACTIC_STRIDE = {"reconnaissance": "I", "resource-development": "S", "initial-access": "S", "execution": "T",
                 "persistence": "T", "privilege-escalation": "E", "defense-evasion": "R", "credential-access": "I",
                 "discovery": "I", "lateral-movement": "S", "collection": "I", "command-and-control": "T",
                 "exfiltration": "I", "impact": "D"}
# static fallback table (used only when no ATT&CK bundle is supplied); live data overrides names/tactics
STATIC_TECH = {
    "T1190": ("Exploit Public-Facing Application", ["initial-access"]),
    "T1210": ("Exploitation of Remote Services", ["lateral-movement"]),
    "T1068": ("Exploitation for Privilege Escalation", ["privilege-escalation"]),
    "T1087": ("Account Discovery", ["discovery"]),
    "T1078.001": ("Valid Accounts: Default Accounts", ["defense-evasion", "persistence", "privilege-escalation", "initial-access"]),
    "T1110.001": ("Brute Force: Password Guessing", ["credential-access"]),
    "T1021.004": ("Remote Services: SSH", ["lateral-movement"]),
    "T1552.001": ("Unsecured Credentials: Credentials In Files", ["credential-access"]),
    "T1003": ("OS Credential Dumping", ["credential-access"]),
    "T1550": ("Use Alternate Authentication Material", ["defense-evasion", "lateral-movement"]),
}
TRUST_TECH = {"ssh-key": "T1021.004", "backup-agent-credentials": "T1078.001", "ci-deploy-key": "T1552.001",
              "runner-token": "T1550", "cached-domain-admin-credentials": "T1003",
              "domain-admin": "T1550", "db-credentials-in-config": "T1552.001"}
MISC_CWE = {"MC1": ["CWE-1392"], "MC2": ["CWE-307"]}   # default credentials / no lockout


# --------------------------------------------------------------------------- parsing
def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_attack(path):
    b = json.load(open(path, encoding="utf-8"))
    tech, version = {}, None
    for o in b.get("objects", []):
        if o.get("type") == "x-mitre-collection":
            version = o.get("x_mitre_version") or version
        if o.get("type") != "attack-pattern" or o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        ext = next((e for e in o.get("external_references", []) if e.get("source_name") == "mitre-attack"), None)
        if not ext:
            continue
        tech[ext["external_id"]] = (o["name"], [p["phase_name"] for p in o.get("kill_chain_phases", [])])
    return tech, version


def parse_capec(path):
    root = ET.parse(path).getroot()
    ver = root.attrib.get("Version")
    capec, cwe_idx = {}, defaultdict(set)
    strip = lambda t: t.split("}")[-1]
    for ap in root.iter():
        if strip(ap.tag) != "Attack_Pattern" or ap.attrib.get("Status") in ("Deprecated",):
            continue
        cid = "CAPEC-" + ap.attrib["ID"]
        cwes, atk = [], []
        for el in ap.iter():
            t = strip(el.tag)
            if t == "Related_Weakness":
                cwes.append("CWE-" + el.attrib["CWE_ID"])
            elif t == "Taxonomy_Mapping" and el.attrib.get("Taxonomy_Name") == "ATTACK":
                for ch in el:
                    if strip(ch.tag) == "Entry_ID" and ch.text:
                        i = ch.text.strip()
                        atk.append(i if i.startswith("T") else "T" + i)
        capec[cid] = dict(name=ap.attrib.get("Name", ""), cwes=cwes, attack=atk)
        for c in cwes:
            cwe_idx[c].add(cid)
    return capec, cwe_idx, ver


def nvd_lookup(cve, key=None):
    import requests
    r = requests.get("https://services.nvd.nist.gov/rest/json/cves/2.0", params={"cveId": cve},
                     headers={"apiKey": key} if key else {}, timeout=60)
    r.raise_for_status()
    v = r.json()["vulnerabilities"][0]["cve"]
    cwes = []
    for w in v.get("weaknesses", []):
        for dsc in w["description"]:
            if dsc["value"] not in cwes:
                cwes.append(dsc["value"])
    vec = None
    for m in v.get("metrics", {}).get("cvssMetricV31", []):
        vec = m["cvssData"]["vectorString"].split("/", 1)[1]
        break
    return cwes, vec


def download(url, dest):
    import requests
    r = requests.get(url, timeout=300)
    r.raise_for_status()
    open(dest, "wb").write(r.content)


# --------------------------------------------------------------------------- mapping
def classify_fallback(vec, zone):
    m = ag.parse_vector(vec)
    if m["C"] == "L" and m["I"] == "N" and m["A"] == "N":
        return "T1087"
    if m["AV"] == "L" or m["PR"] != "N":
        return "T1068" if m["AV"] == "L" else "T1210"
    return "T1190" if zone == "dmz" else "T1210"


def map_cve(cve, cwes, capec, cwe_idx, tech):
    """Return (chain_rows, status, reason). Never drops: an unmapped CVE yields a status + reason."""
    real = [c for c in cwes if c.startswith("CWE-")]
    if not real:
        return [], "unmapped", "hop1: NVD gives no concrete CWE (" + (",".join(cwes) or "none") + ")"
    if capec is None:
        return [], "unmapped", "hops 2-3 not run: no CAPEC catalogue supplied"
    rows, why = [], set()
    for cw in real:
        cps = sorted(cwe_idx.get(cw, []))
        if not cps:
            why.add(f"hop2: {cw} has no related CAPEC pattern")
            continue
        for cp in cps:
            atk = capec[cp]["attack"]
            if not atk:
                why.add(f"hop3: {cp} carries no ATT&CK mapping")
                continue
            for t in atk:
                if t not in tech:
                    why.add(f"hop4: {t} not in ATT&CK bundle (revoked/deprecated)")
                    continue
                for tac in tech[t][1]:
                    rows.append(dict(cwe=cw, capec=cp, capec_name=capec[cp]["name"], technique=t,
                                     technique_name=tech[t][0], tactic=tac))
    if rows:
        return rows, "mapped", ""
    return [], "unmapped", "; ".join(sorted(why)) or "no chain"


def stride_of(tactics):
    return "".join(sorted({TACTIC_STRIDE[t] for t in tactics if t in TACTIC_STRIDE}))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("network", nargs="?", default="data/network.json")
    ap.add_argument("--catalog", default="data/cve_catalog.json")
    ap.add_argument("--out", default="output")
    ap.add_argument("--live", action="store_true")
    ap.add_argument("--capec")
    ap.add_argument("--attack")
    ap.add_argument("--cache", default="data/cache")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    try:
        d = load_network(a.network)
    except ModelError as e:
        print("INPUT REJECTED:\n  " + "\n  ".join(e.errors), file=sys.stderr); sys.exit(2)
    catalog = ag.load_catalog(a.catalog)
    versions = {"retrieved_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
    if a.live:
        os.makedirs(a.cache, exist_ok=True)
        a.capec = a.capec or f"{a.cache}/capec_latest.xml"
        a.attack = a.attack or f"{a.cache}/enterprise-attack.json"
        download("https://capec.mitre.org/data/xml/capec_latest.xml", a.capec)
        download("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json", a.attack)
    capec = cwe_idx = None
    tech = dict(STATIC_TECH)
    if a.capec:
        capec, cwe_idx, cv = parse_capec(a.capec)
        versions["capec"] = dict(version=cv, file=os.path.basename(a.capec), sha256=sha256(a.capec), patterns=len(capec))
    if a.attack:
        tech, av = parse_attack(a.attack)
        versions["attack_enterprise"] = dict(version=av, file=os.path.basename(a.attack), sha256=sha256(a.attack),
                                             techniques=len(tech))
    versions["strict_chain_available"] = bool(capec and a.attack)
    key = os.environ.get("NVD_API_KEY")
    inst = []                                         # (host, zone, cve)
    for h in d["network"]["hosts"]:
        for v in h["vulnerabilities"]:
            inst.append((h["id"], h["zone"], v["cve"]))
    cwe_of, vec_of, src_of = {}, {}, {}
    for cve in sorted({c for _, _, c in inst}):
        cwe_of[cve], vec_of[cve], src_of[cve] = catalog[cve]["cwe"], catalog[cve]["vector"], "seed (unverified)"
        if a.live:
            try:
                cw, vec = nvd_lookup(cve, key)
                cwe_of[cve], src_of[cve] = cw, "NVD API 2.0"
                if vec:
                    vec_of[cve] = vec
            except Exception as ex:
                print(f"  NVD lookup failed for {cve}: {ex} -> seed value kept", file=sys.stderr)
            time.sleep(0.7 if key else 6.5)
    table, status = [], {}
    for cve in sorted(cwe_of):
        rows, st, why = map_cve(cve, cwe_of[cve], capec, cwe_idx, tech)
        status[cve] = (st, why)
        zones = sorted({z for _, z, c in inst if c == cve})
        if rows:
            for r in rows:
                tacs = [r["tactic"]]
                table.append(dict(cve=cve, cwe_source=src_of[cve], chain="strict", cwe=r["cwe"], capec=r["capec"],
                                  capec_name=r["capec_name"], technique=r["technique"], technique_name=r["technique_name"],
                                  tactic=r["tactic"], stride=stride_of(tacs), note=""))
        # alternative chain (always emitted, labelled) so every CVE has an ATT&CK anchor
        zone = zones[0]
        ft = classify_fallback(vec_of[cve], "dmz" if "dmz" in zones else zone)
        for tac in tech[ft][1]:
            table.append(dict(cve=cve, cwe_source=src_of[cve], chain="alternative(exploit-class)",
                              cwe=";".join(cwe_of[cve]), capec="", capec_name="", technique=ft,
                              technique_name=tech[ft][0], tactic=tac, stride=stride_of([tac]),
                              note=("strict chain broken: " + why) if st == "unmapped" else "complements strict chain"))
    # non-CVE weaknesses (alternative threat-analysis chain)
    for h in d["network"]["hosts"]:
        for mc in h.get("misconfigurations", []):
            st_rows, st, why = ([], "unmapped", "no CAPEC")
            if capec:
                for cw in MISC_CWE[mc["id"]]:
                    for cp in sorted(cwe_idx.get(cw, [])):
                        for t in capec[cp]["attack"]:
                            if t in tech:
                                for tac in tech[t][1]:
                                    table.append(dict(cve=mc["id"], cwe_source="curated", chain="strict(non-CVE)", cwe=cw,
                                                      capec=cp, capec_name=capec[cp]["name"], technique=t,
                                                      technique_name=tech[t][0], tactic=tac, stride=stride_of([tac]), note=""))
            t = {"MC1": "T1078.001", "MC2": "T1110.001"}[mc["id"]]
            for tac in tech[t][1]:
                table.append(dict(cve=mc["id"], cwe_source="curated", chain="alternative(curated)", cwe=";".join(MISC_CWE[mc["id"]]),
                                  capec="", capec_name="", technique=t, technique_name=tech[t][0], tactic=tac,
                                  stride=stride_of([tac]), note="misconfiguration has no CVE"))
    for tr in d["network"]["trust_relations"]:
        t = TRUST_TECH[tr["type"]]
        for tac in tech[t][1]:
            table.append(dict(cve=tr["id"], cwe_source="curated", chain="alternative(curated)", cwe="", capec="",
                              capec_name="", technique=t, technique_name=tech[t][0], tactic=tac,
                              stride=stride_of([tac]), note=f"trust {tr['type']}"))
    cols = ["cve", "cwe_source", "chain", "cwe", "capec", "capec_name", "technique", "technique_name", "tactic", "stride", "note"]
    with open(f"{a.out}/mapping_table.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=cols); w.writeheader(); w.writerows(table)
    mapped = [c for c, (s, _) in status.items() if s == "mapped"]
    unm = [(c, w) for c, (s, w) in status.items() if s == "unmapped"]
    with open(f"{a.out}/unmapped_cves.csv", "w", newline="") as fh:
        w = csv.writer(fh); w.writerow(["cve", "cwe", "reason"])
        for c, why in unm:
            w.writerow([c, ";".join(cwe_of[c]), why])
    n = len(status)
    summary = dict(versions=versions, total_unique_cves=n, strict_mapped=len(mapped),
                   strict_mapped_pct=round(100 * len(mapped) / n, 1) if versions["strict_chain_available"] else None,
                   strict_unmapped=len(unm) if versions["strict_chain_available"] else None,
                   anchored_by_alternative_chain=n, cwe_source=dict(Counter(src_of.values())),
                   warning=None if versions["strict_chain_available"] else
                   "OFFLINE RUN: CAPEC/ATT&CK catalogues not supplied - strict hops 2-4 NOT computed; numbers are PRELIMINARY.")
    json.dump(summary, open(f"{a.out}/mapping_summary.json", "w"), indent=2)
    # heatmap: tactic x zone, counts of CVE instances using the best available chain
    best = defaultdict(set)
    for c in cwe_of:
        rows = [r for r in table if r["cve"] == c and r["chain"] == "strict"] or \
               [r for r in table if r["cve"] == c and r["chain"].startswith("alternative")]
        for r in rows:
            best[c].add((r["technique"], r["tactic"]))
    zones = [z["id"] for z in d["network"]["zones"] if z["id"] != "internet"]
    grid = {z: Counter() for z in zones}
    for hid, z, c in inst:
        for tq, tac in best[c]:
            grid[z][tac] += 1
    for h in d["network"]["hosts"]:                   # non-CVE weaknesses and trusts, counted once per element
        for mc in h.get("misconfigurations", []):
            for r in table:
                if r["cve"] == mc["id"] and r["chain"].startswith("alternative"):
                    grid[h["zone"]][r["tactic"]] += 1
    hz = {h["id"]: h["zone"] for h in d["network"]["hosts"]}
    for tr in d["network"]["trust_relations"]:
        for r in table:
            if r["cve"] == tr["id"]:
                grid[hz[tr["from_host"]]][r["tactic"]] += 1
    try:
        import matplotlib; matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        import numpy as np
        M = np.array([[grid[z][t] for t in TACTICS] for z in zones])
        fig, ax = plt.subplots(figsize=(13, 3.8))
        im = ax.imshow(M, cmap="Reds", aspect="auto")
        ax.set_xticks(range(len(TACTICS))); ax.set_xticklabels([t.replace("-", "\n") for t in TACTICS], fontsize=8)
        ax.set_yticks(range(len(zones))); ax.set_yticklabels(zones)
        for i in range(M.shape[0]):
            for j in range(M.shape[1]):
                if M[i, j]:
                    ax.text(j, i, int(M[i, j]), ha="center", va="center", fontsize=9)
        ax.set_title("ATT&CK tactic heatmap: technique instances per zone (CVEs + misconfigurations + trust relations)"
                     + ("" if versions["strict_chain_available"] else "\nPRELIMINARY (offline: alternative chain only)"), fontsize=10)
        fig.colorbar(im, ax=ax, fraction=0.02)
        fig.tight_layout(); fig.savefig(f"{a.out}/attack_heatmap.png", dpi=160)
    except Exception as ex:
        print("heatmap skipped:", ex)
    print(json.dumps(summary, indent=1))
    for c, why in unm:
        print("  unmapped:", c, "-", why)


if __name__ == "__main__":
    main()
