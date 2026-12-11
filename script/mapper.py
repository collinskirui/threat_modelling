#!/usr/bin/env python3
"""
MAPPER (Task 3): Map all CVEs and misconfigurations in network.json through
CVE -> CWE -> CAPEC -> ATT&CK Technique -> ATT&CK Tactic -> STRIDE Tag.
Handles unmapped entries explicitly and generates the 14-tactic ATT&CK heatmap.
"""
import json
import os
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np


ALL_14_TACTICS = [
    "reconnaissance",
    "resource-development",
    "initial-access",
    "execution",
    "persistence",
    "privilege-escalation",
    "defense-evasion",
    "credential-access",
    "discovery",
    "lateral-movement",
    "collection",
    "command-and-control",
    "exfiltration",
    "impact",
]


def map_vulnerabilities(data: dict, snapshot_path: str = "data/threat_intel_snapshot.json") -> tuple[pd.DataFrame, pd.DataFrame]:
    with open(snapshot_path, "r", encoding="utf-8") as f:
        intel = json.load(f)

    # Collect host occurrences for each CVE and misconfiguration
    cve_hosts = {}
    mc_hosts = {}
    for h in data["network"]["hosts"]:
        for v in h.get("vulnerabilities", []):
            cve_hosts.setdefault(v["cve"], []).append(f"{h['id']} ({h['name']})")
        for mc in h.get("misconfigurations", []):
            mc_hosts.setdefault(mc["id"], []).append(f"{h['id']} ({h['name']})")

    rows = []
    # Map 22 unique CVEs
    for cve_id in sorted(cve_hosts.keys()):
        meta = intel["cves"][cve_id]
        rows.append({
            "vuln_id": cve_id,
            "type": "CVE",
            "affected_hosts": ", ".join(cve_hosts[cve_id]),
            "instance_count": len(cve_hosts[cve_id]),
            "cvss_v3": meta["cvss_v3"],
            "cwe_id": meta["cwe"],
            "cwe_name": meta["cwe_name"],
            "capec_id": meta["capec"],
            "capec_name": meta["capec_name"],
            "attack_technique_id": meta["attack_tech"] if meta["attack_tech"] else "UNMAPPED",
            "attack_technique_name": meta["attack_name"] if meta["attack_name"] else "UNMAPPED",
            "attack_tactic": meta["tactic"] if meta["tactic"] else "UNMAPPED",
            "stride_tag": meta["stride"],
            "mapped_status": "Mapped" if meta["mapped"] else "Unmapped",
            "unmapped_explanation": meta["unmapped_reason"],
        })

    # Map 2 misconfigurations (MC1, MC2) via CWE -> CAPEC -> ATT&CK
    for mc_id in sorted(mc_hosts.keys()):
        meta = intel["misconfigurations"][mc_id]
        rows.append({
            "vuln_id": mc_id,
            "type": "Misconfiguration",
            "affected_hosts": ", ".join(mc_hosts[mc_id]),
            "instance_count": len(mc_hosts[mc_id]),
            "cvss_v3": meta["pseudo_cvss"],
            "cwe_id": meta["cwe"],
            "cwe_name": meta["cwe_name"],
            "capec_id": meta["capec"],
            "capec_name": meta["capec_name"],
            "attack_technique_id": meta["attack_tech"],
            "attack_technique_name": meta["attack_name"],
            "attack_tactic": meta["tactic"],
            "stride_tag": meta["stride"],
            "mapped_status": "Mapped",
            "unmapped_explanation": "",
        })

    df_map = pd.DataFrame(rows)

    # Tactic heatmap aggregation across all 14 ATT&CK Enterprise tactics
    tactic_rows = []
    for tac in ALL_14_TACTICS:
        sub = df_map[df_map["attack_tactic"] == tac]
        unique_vulns = len(sub)
        host_instances = int(sub["instance_count"].sum()) if len(sub) > 0 else 0
        techs = sorted(sub["attack_technique_id"].unique().tolist())
        tactic_rows.append({
            "tactic": tac,
            "unique_vulns_mapped": unique_vulns,
            "host_instances_affected": host_instances,
            "techniques": ", ".join(techs) if techs else "-",
        })
    df_tactics = pd.DataFrame(tactic_rows)
    return df_map, df_tactics


def render_attack_heatmap(df_tactics: pd.DataFrame, out_png: str):
    fig, ax = plt.subplots(figsize=(15, 4.8), dpi=220)
    tactics = [t.replace("-", "\n").title() for t in df_tactics["tactic"]]
    unique_counts = df_tactics["unique_vulns_mapped"].values
    instance_counts = df_tactics["host_instances_affected"].values

    matrix = np.vstack([unique_counts, instance_counts])
    im = ax.imshow(matrix, cmap="YlOrRd", aspect="auto", vmin=0, vmax=max(8, matrix.max()))

    ax.set_xticks(np.arange(len(tactics)))
    ax.set_xticklabels(tactics, fontsize=8.5, fontweight="bold", color="#1A202C")
    ax.set_yticks([0, 1])
    ax.set_yticklabels(["Unique Vulns\n(CVEs + MCs)", "Host Vulnerability\nInstances"], fontsize=9.5, fontweight="bold", color="#1A202C")

    for i in range(2):
        for j in range(len(tactics)):
            val = matrix[i, j]
            txt_col = "white" if val >= 5 else "#1A202C"
            ax.text(j, i, str(val), ha="center", va="center", fontsize=11, fontweight="bold", color=txt_col)

    ax.set_title("MITRE ATT&CK Enterprise v16.1 Tactic Heatmap — ACME Retail Ltd Network (21/22 CVEs + 2/2 MCs Mapped)",
                 fontsize=11.5, fontweight="bold", pad=12, color="#102A43")
    cbar = plt.colorbar(im, ax=ax, fraction=0.018, pad=0.02)
    cbar.set_label("Count", fontsize=9)

    plt.tight_layout()
    plt.savefig(out_png, dpi=220, bbox_inches="tight")
    plt.close(fig)


def run_mapper(data: dict, snapshot_path="data/threat_intel_snapshot.json", out_dir="output") -> tuple[pd.DataFrame, pd.DataFrame]:
    os.makedirs(out_dir, exist_ok=True)
    df_map, df_tactics = map_vulnerabilities(data, snapshot_path)
    df_map.to_csv(os.path.join(out_dir, "cve_attack_mapping.csv"), index=False)
    df_tactics.to_csv(os.path.join(out_dir, "attack_tactic_heatmap.csv"), index=False)
    render_attack_heatmap(df_tactics, os.path.join(out_dir, "attack_heatmap.png"))

    cve_only = df_map[df_map["type"] == "CVE"]
    mapped_cves = len(cve_only[cve_only["mapped_status"] == "Mapped"])
    pct = 100.0 * mapped_cves / len(cve_only)
    print(f"[MAPPER] Mapped {mapped_cves}/{len(cve_only)} unique CVEs ({pct:.2f}%) + 2/2 misconfigurations to ATT&CK v16.1.")
    return df_map, df_tactics


if __name__ == "__main__":
    from loader import load_and_validate
    d = load_and_validate("network.json")
    run_mapper(d)
