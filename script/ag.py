#!/usr/bin/env python3
"""
AG (Task 4): Multi-step Privilege-State Attack Graph Generator & Risk Engine.
Methodology:
- State space: (host_id, privilege_level) where privilege_level in {"user", "root"}, plus entry states.
- Pre- and post-conditions derived from CVSS v3.1 metrics (AV, PR, Impact), misconfigurations,
  and trust relations (T1..T9).
- Path enumeration via bounded simple-path search (max_depth=8) from attacker entry states (S1, S2)
  to each attacker goal (G1, G2, G3).
- Risk metrics:
  * Step exploitability probability p_e derived from CVSS v3.1 Base/Exploitability.
  * Mean Time to Attack Objective (MTAO): sum of expected step durations t_e (in hours),
    scaled by active EDR factor (e.g., M14 x2.0).
  * Path Likelihood L(P) = prod_{e in P} p_e * exp(-MTAO / T_horizon), T_horizon = 168h (7 days).
  * Goal Impact I(G): 100 for root compromise of criticality-5 crown jewel (G1, G2);
    75 for user read compromise of criticality-5 finance DB (G3).
  * Path Risk R(P) = L(P) * I(G); Target Risk R(G) = max_{P -> G} R(P).
"""
import json
import math
import os
import time
import pandas as pd
import networkx as nx
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches


PRIV_RANK = {"none": 0, "user": 1, "root": 2}


def build_attack_graph(
    data: dict,
    reachability_G: nx.DiGraph,
    intel_path: str = "data/threat_intel_snapshot.json",
    active_mitigations: list | None = None,
) -> tuple[nx.DiGraph, dict]:
    """
    Construct the privilege-state Attack Graph after applying any active mitigations.
    Returns (AG_DiGraph, effective_params).
    """
    with open(intel_path, "r", encoding="utf-8") as f:
        intel = json.load(f)

    active_mitigations = set(active_mitigations or [])
    mit_lookup = {m["id"]: m for m in data["mitigations"]}

    # Determine patched (host, cve), fixed misconfigs, blocked flows, removed trusts, and time scaling
    patched_vulns = set()
    fixed_mcs = set()
    blocked_flows = set()  # (src_or_zone, dst_or_zone, port)
    removed_trusts = set()
    time_scale = 1.0

    for mid in active_mitigations:
        if mid not in mit_lookup:
            continue
        m = mit_lookup[mid]
        mtype = m["type"]
        if mtype == "patch":
            for h_id, cve_id in m.get("targets", []):
                patched_vulns.add((h_id, cve_id))
        elif mtype == "fix_misconfig":
            for mc_id in m.get("targets", []):
                fixed_mcs.add(mc_id)
        elif mtype == "block_flow":
            for s, d, p in m.get("flows", []):
                blocked_flows.add((s, d, int(p)))
        elif mtype == "remove_trust":
            for tid in m.get("trusts", []):
                removed_trusts.add(tid)
        elif mtype == "scale_time":
            time_scale *= float(m.get("factor", 1.0))

    hosts = {h["id"]: h for h in data["network"]["hosts"]}

    def is_port_allowed(src: str, dst: str, port: int) -> bool:
        if not reachability_G.has_edge(src, dst):
            return False
        if port not in reachability_G[src][dst]["ports"]:
            return False
        src_z = "internet" if src == "INTERNET" else hosts[src]["zone"]
        dst_z = "internet" if dst == "INTERNET" else hosts[dst]["zone"]
        for bs, bd, bp in blocked_flows:
            if bp == port:
                src_match = (bs == src) or (bs == src_z)
                dst_match = (bd == dst) or (bd == dst_z)
                if src_match and dst_match:
                    return False
        return True

    AG = nx.DiGraph()
    # Add scenario entry nodes
    for sc in data["attacker_scenarios"]:
        sid = f"ENTRY:{sc['id']}"
        AG.add_node(sid, kind="entry", label=f"{sc['id']}\n{sc['name']}", zone=sc.get("entry_zone", "corp-lan"))

    # Add host privilege nodes
    for hid, h in hosts.items():
        for priv in ("user", "root"):
            nid = f"{hid}:{priv}"
            AG.add_node(nid, kind="state", host=hid, priv=priv, zone=h["zone"],
                        label=f"{hid} ({h['name']})\n[{priv}]", criticality=h["criticality"])

    # Helper to compute step probability and base time (hours) from CVSS v3.1
    def vuln_metrics(cvss: float, is_local: bool = False):
        # Exploitability probability bounded in [0.35, 0.95]
        p = min(0.95, max(0.35, (cvss / 10.0) * 0.92))
        # Base mean time in hours: CVSS 10 -> 1.5h, CVSS 7.5 -> 6.0h, CVSS 5.3 -> 18.0h
        base_hours = round(max(1.0, (10.5 - cvss) * 2.2), 2)
        if is_local:
            base_hours = round(base_hours * 0.75, 2)
        return round(p, 4), round(base_hours * time_scale, 2)

    # 1. Remote Vulnerability Exploitation Transitions
    # Precondition: attacker has at least 'user' on src (or ENTRY:S1 at INTERNET), and port is allowed src -> dst
    for hid, h in hosts.items():
        svc_ports = {s["name"]: s["port"] for s in h["services"]}
        # Default highest account privilege on host if exploited
        host_max_priv = "root" if any(a["privilege"] == "root" for a in h["accounts"]) else "user"

        for v in h.get("vulnerabilities", []):
            cve = v["cve"]
            if (hid, cve) in patched_vulns:
                continue
            meta = intel["cves"][cve]
            vec = meta["vector"]
            cvss = meta["cvss_v3"]
            svc = v["service"]
            port = svc_ports.get(svc, 0)

            if "AV:N" in vec and port > 0:
                # Information-only CVEs (like CVE-2018-15473 user enum) do not grant shell execution
                if "I:N/A:N" in vec and cve == "CVE-2018-15473":
                    continue
                # Determine post-condition privilege
                # RCE on root-owned service (Exchange SYSTEM, Pulse root, Zerologon Netlogon) or S:C -> root
                if host_max_priv == "root" or cve in ("CVE-2020-1472", "CVE-2017-0144", "CVE-2019-0708", "CVE-2021-34527", "CVE-2017-7494"):
                    post_priv = "root"
                else:
                    post_priv = "user"

                p_step, t_step = vuln_metrics(cvss, is_local=False)

                # From INTERNET (S1)
                if is_port_allowed("INTERNET", hid, port):
                    AG.add_edge(
                        "ENTRY:S1", f"{hid}:{post_priv}",
                        mechanism=f"Exploit {cve} ({svc}:{port})",
                        cve=cve, prob=p_step, hours=t_step
                    )

                # From any compromised host u
                for uid in hosts:
                    if uid == hid:
                        continue
                    if is_port_allowed(uid, hid, port):
                        for upriv in ("user", "root"):
                            AG.add_edge(
                                f"{uid}:{upriv}", f"{hid}:{post_priv}",
                                mechanism=f"Exploit {cve} ({svc}:{port})",
                                cve=cve, prob=p_step, hours=t_step
                            )

            elif "AV:L" in vec or port == 0:
                # Local Privilege Escalation: user -> root on same host
                p_step, t_step = vuln_metrics(cvss, is_local=True)
                AG.add_edge(
                    f"{hid}:user", f"{hid}:root",
                    mechanism=f"Local PrivEsc {cve} ({svc})",
                    cve=cve, prob=p_step, hours=t_step
                )

    # 2. Misconfiguration Transitions (MC1, MC2)
    for hid, h in hosts.items():
        svc_ports = {s["name"]: s["port"] for s in h["services"]}
        for mc in h.get("misconfigurations", []):
            mc_id = mc["id"]
            if mc_id in fixed_mcs:
                continue
            port = svc_ports.get(mc["service"], 80)
            post_priv = mc["grants"]
            p_step, t_step = (0.85, round(2.0 * time_scale, 2)) if mc_id == "MC1" else (0.70, round(6.0 * time_scale, 2))
            for uid in hosts:
                if uid == hid:
                    continue
                if is_port_allowed(uid, hid, port):
                    for upriv in ("user", "root"):
                        AG.add_edge(
                            f"{uid}:{upriv}", f"{hid}:{post_priv}",
                            mechanism=f"Misconfig {mc_id} ({mc['service']}:{port})",
                            cve=mc_id, prob=p_step, hours=t_step
                        )

    # 3. Trust Relation Lateral Movement Transitions (T1..T9)
    trust_ports = {
        "ssh-key": 22,
        "backup-agent-credentials": 22,
        "ci-deploy-key": 22,
        "runner-token": 443,
        "cached-domain-admin-credentials": 445,
        "domain-admin": 445,
        "db-credentials-in-config": 3306,
    }
    for tr in data["network"]["trust_relations"]:
        tid = tr["id"]
        if tid in removed_trusts:
            continue
        u = tr["from_host"]
        v = tr["to_host"]
        post_priv = tr["grants"]
        req = tr.get("requires", "user on source")
        req_privs = ("root",) if "root" in req else ("user", "root")
        port = trust_ports.get(tr["type"], 22)

        # Trust edge requires network reachability on the corresponding service port
        if is_port_allowed(u, v, port):
            p_step = 0.92
            t_step = round(1.5 * time_scale, 2)
            for upriv in req_privs:
                AG.add_edge(
                    f"{u}:{upriv}", f"{v}:{post_priv}",
                    mechanism=f"Trust {tid} ({tr['type']})",
                    cve=tid, prob=p_step, hours=t_step
                )

    # 4. Scenario S2 Entry Edge (Phished insider on H10 with user privilege)
    for sc in data["attacker_scenarios"]:
        if sc["id"] == "S2":
            AG.add_edge(
                "ENTRY:S2", f"{sc['entry_host']}:{sc['initial_privilege']}",
                mechanism="Phished Insider Initial Foothold",
                cve="S2-PHISH", prob=1.0, hours=0.5
            )

    # Natural privilege dominance: root on host h implies user on host h (0-cost internal downgrade if needed)
    for hid in hosts:
        AG.add_edge(f"{hid}:root", f"{hid}:user", mechanism="Privilege Dominance (root->user)",
                    cve="DOMINANCE", prob=1.0, hours=0.0)

    return AG, {"time_scale": time_scale, "active_mitigations": sorted(active_mitigations)}


def enumerate_and_score_paths(data: dict, AG: nx.DiGraph, max_depth: int = 7) -> tuple[pd.DataFrame, pd.DataFrame]:
    """
    Enumerate simple attack paths from all scenario entries to each goal (G1, G2, G3),
    computing MTAO, Likelihood, Impact, and Risk.
    """
    goal_impacts = {
        "G1": 100.0,  # H20:root Customer PII & payment tokens (criticality 5, full root)
        "G2": 100.0,  # H13:root Domain Controller takeover (criticality 5, full domain root)
        "G3": 75.0,   # H21:user Finance DB ledger & payroll read (criticality 5, user privilege)
    }

    entry_nodes = [n for n, attr in AG.nodes(data=True) if attr.get("kind") == "entry"]
    all_paths = []
    goal_summaries = []

    T_HORIZON = 168.0  # 7-day operational window (hours)

    for g in data["goals"]:
        gid = g["id"]
        target_node = f"{g['host']}:{g['privilege']}"
        impact = goal_impacts.get(gid, 80.0)

        g_paths = []
        if target_node in AG:
            for src in entry_nodes:
                if not nx.has_path(AG, src, target_node):
                    continue
                for path in nx.all_simple_paths(AG, source=src, target=target_node, cutoff=max_depth):
                    # Prune redundant root->user->root self-loops on the same host
                    hosts_seq = [n.split(":")[0] for n in path if not n.startswith("ENTRY:")]
                    # Allow at most 2 consecutive visits to same host (user -> root)
                    if any(hosts_seq[i] == hosts_seq[i+1] == hosts_seq[i+2] for i in range(len(hosts_seq)-2)):
                        continue

                    prob_prod = 1.0
                    mtao = 0.0
                    steps_desc = []
                    for i in range(len(path) - 1):
                        u, v = path[i], path[i + 1]
                        ed = AG[u][v]
                        prob_prod *= ed["prob"]
                        mtao += ed["hours"]
                        steps_desc.append(f"{u} --[{ed['cve']}]--> {v}")

                    # Likelihood combines step exploit probabilities and temporal feasibility over 7-day window
                    likelihood = round(prob_prod * math.exp(-mtao / T_HORIZON), 4)
                    risk = round(likelihood * impact, 2)

                    rec = {
                        "goal_id": gid,
                        "goal_desc": g["description"],
                        "scenario": src.replace("ENTRY:", ""),
                        "hop_count": len(path) - 1,
                        "path_nodes": " -> ".join(path),
                        "path_mechanisms": " | ".join(steps_desc),
                        "step_prob_product": round(prob_prod, 4),
                        "mtao_hours": round(mtao, 2),
                        "likelihood": likelihood,
                        "impact": impact,
                        "risk": risk,
                    }
                    g_paths.append(rec)
                    all_paths.append(rec)

        g_paths.sort(key=lambda x: (-x["risk"], x["mtao_hours"]))
        for rank_idx, rec in enumerate(g_paths, start=1):
            rec["goal_rank"] = rank_idx

        max_risk = g_paths[0]["risk"] if g_paths else 0.0
        min_mtao = min((p["mtao_hours"] for p in g_paths), default=float("inf"))
        goal_summaries.append({
            "goal_id": gid,
            "target": target_node,
            "description": g["description"],
            "path_count": len(g_paths),
            "min_mtao_hours": round(min_mtao, 2) if g_paths else None,
            "impact": impact,
            "target_risk": max_risk,
        })

    df_paths = pd.DataFrame(all_paths)
    if len(df_paths) > 0:
        df_paths = df_paths.sort_values(by=["risk", "mtao_hours"], ascending=[False, True]).reset_index(drop=True)
        df_paths["global_rank"] = df_paths.index + 1
    df_goals = pd.DataFrame(goal_summaries)
    return df_paths, df_goals


def render_attack_graph(data: dict, AG: nx.DiGraph, df_paths: pd.DataFrame, out_png: str):
    """Visualize the zone-clustered Attack Graph with the Top-3 highest-risk paths highlighted."""
    fig, ax = plt.subplots(figsize=(18, 11), dpi=220)
    ax.set_xlim(0, 100)
    ax.set_ylim(0, 62)
    ax.axis("off")

    ax.text(50, 60.2, "ACME Retail Ltd — Multi-Step Privilege-State Attack Graph (Top-3 Highest-Risk Paths Highlighted)",
            ha="center", va="center", fontsize=13.5, fontweight="bold", color="#102A43")
    ax.text(50, 58.3, "Nodes: Privilege States (host:user / host:root) | Dashed Boxes: Security Zones | Bold Colored Edges: Top-3 Attack Paths",
            ha="center", va="center", fontsize=9.2, color="#486581")

    # Zone containers
    zone_boxes = [
        ("internet", "ENTRY SCENARIOS", 1.5, 10.0, 12.0, 45.0, "#FFF5F5", "#C53030"),
        ("dmz", "DMZ (H01–H06)", 15.5, 10.0, 17.5, 45.0, "#FFFAF0", "#DD6B20"),
        ("corp-lan", "CORP-LAN (H07–H12)", 35.0, 33.0, 19.5, 22.0, "#EBF8FF", "#2B6CB0"),
        ("dev-lan", "DEV-LAN (H23–H25)", 35.0, 10.0, 19.5, 20.5, "#F0FFF4", "#2F855A"),
        ("server-lan", "SERVER-LAN (H13–H19)", 56.5, 23.0, 22.0, 32.0, "#EDF2F7", "#2D3748"),
        ("mgmt", "MGMT (H26–H27)", 56.5, 10.0, 22.0, 10.5, "#FAF5FF", "#6B46C1"),
        ("db-zone", "DB-ZONE (H20–H22)", 80.5, 10.0, 18.0, 45.0, "#E6FFFA", "#234E52"),
    ]
    for zid, lbl, x, y, w, h, fc, ec in zone_boxes:
        ax.add_patch(mpatches.FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.3",
                                             facecolor=fc, edgecolor=ec, linestyle="--", lw=1.5))
        ax.text(x + w/2, y + h - 1.2, lbl, ha="center", va="center", fontsize=8.0, fontweight="bold", color=ec)

    # Fixed coordinates for key nodes in the attack graph
    pos = {
        "ENTRY:S1": (7.5, 44.0),
        "ENTRY:S2": (7.5, 22.0),
        # DMZ
        "H01:user": (24.0, 48.0),
        "H03:root": (24.0, 39.0),
        "H04:root": (24.0, 30.0),
        "H05:user": (24.0, 21.0),
        # CORP-LAN
        "H10:user": (40.5, 49.0),
        "H10:root": (49.5, 49.0),
        "H07:root": (40.5, 42.5),
        "H08:root": (49.5, 42.5),
        "H11:user": (40.5, 36.5),
        "H11:root": (49.5, 36.5),
        # DEV-LAN
        "H23:user": (40.5, 25.0),
        "H24:user": (40.5, 18.5),
        "H25:user": (40.5, 13.0),
        "H25:root": (49.5, 13.0),
        # SERVER-LAN
        "H13:root": (67.5, 49.5),
        "H17:user": (62.0, 41.5),
        "H16:user": (73.0, 41.5),
        "H15:user": (62.0, 34.0),
        "H14:root": (73.0, 34.0),
        "H18:user": (62.0, 27.0),
        "H18:root": (73.0, 27.0),
        "H19:user": (67.5, 24.2),
        # MGMT
        "H26:user": (62.5, 14.5),
        "H26:root": (72.5, 14.5),
        # DB-ZONE
        "H20:user": (89.5, 47.0),
        "H20:root": (89.5, 39.0),
        "H21:user": (89.5, 29.0),
        "H21:root": (89.5, 21.5),
        "H22:user": (89.5, 14.0),
    }

    # Collect top 3 paths
    top_paths = []
    if len(df_paths) > 0:
        for idx in range(min(3, len(df_paths))):
            nodes = df_paths.iloc[idx]["path_nodes"].split(" -> ")
            edges = list(zip(nodes[:-1], nodes[1:]))
            top_paths.append((idx + 1, df_paths.iloc[idx]["goal_id"], df_paths.iloc[idx]["risk"],
                              df_paths.iloc[idx]["mtao_hours"], edges))

    top_colors = ["#E53E3E", "#D69E2E", "#805AD5"]
    highlight_edge_map = {}
    for rank, gid, rsk, mtao, edges in top_paths:
        for e in edges:
            if e not in highlight_edge_map:
                highlight_edge_map[e] = (rank, top_colors[rank - 1])

    # Draw background edges
    for u, v in AG.edges():
        if u in pos and v in pos and (u, v) not in highlight_edge_map:
            x1, y1 = pos[u]
            x2, y2 = pos[v]
            ax.annotate("", xy=(x2, y2), xytext=(x1, y1),
                        arrowprops=dict(arrowstyle="->", color="#CBD5E0", lw=0.7, alpha=0.55, shrinkA=9, shrinkB=9))

    # Draw highlighted top-3 path edges
    for (u, v), (rank, col) in highlight_edge_map.items():
        if u in pos and v in pos:
            x1, y1 = pos[u]
            x2, y2 = pos[v]
            mech = AG[u][v]["cve"]
            ax.annotate("", xy=(x2, y2), xytext=(x1, y1),
                        arrowprops=dict(arrowstyle="->", color=col, lw=2.6, shrinkA=10, shrinkB=10), zorder=6)
            mx, my = (x1 + x2) / 2, (y1 + y2) / 2
            ax.text(mx, my + 0.6, f"#{rank}: {mech}", fontsize=6.4, fontweight="bold", color=col,
                    ha="center", va="center", bbox=dict(boxstyle="round,pad=0.14", fc="white", ec=col, lw=0.7), zorder=7)

    # Draw nodes
    goal_nodes = {"H20:root", "H13:root", "H21:user"}
    for nid, (x, y) in pos.items():
        if nid.startswith("ENTRY:"):
            fc, ec = "#FED7D7", "#9B2C2C"
        elif nid in goal_nodes:
            fc, ec = "#FEB2B2", "#C53030"
        elif nid.endswith(":root"):
            fc, ec = "#FBD38D", "#C05621"
        else:
            fc, ec = "#BEE3F8", "#2B6CB0"
        ax.scatter([x], [y], s=420, facecolor=fc, edgecolor=ec, linewidth=1.8, zorder=8)
        ax.text(x, y - 2.05, nid, ha="center", va="center", fontsize=6.8, fontweight="bold", color="#1A202C", zorder=9)

    # Legend summary of Top-3 paths
    legend_lines = []
    for rank, gid, rsk, mtao, edges in top_paths:
        p_str = " -> ".join([edges[0][0]] + [e[1] for e in edges])
        legend_lines.append(f"Rank #{rank} [{gid} | Risk={rsk:.2f} | MTAO={mtao:.1f}h]: {p_str}")
    ax.text(50, 4.2, "\n".join(legend_lines), ha="center", va="center", fontsize=7.6, fontweight="bold",
            color="#1A202C", bbox=dict(boxstyle="round,pad=0.45", fc="#FFF5F5", ec="#FEB2B2"))

    plt.tight_layout()
    plt.savefig(out_png, dpi=220, bbox_inches="tight")
    plt.close(fig)


def run_ag(data: dict, reachability_G: nx.DiGraph, intel_path="data/threat_intel_snapshot.json", out_dir="output"):
    os.makedirs(out_dir, exist_ok=True)
    t0 = time.perf_counter()
    AG, _ = build_attack_graph(data, reachability_G, intel_path=intel_path, active_mitigations=None)
    df_paths, df_goals = enumerate_and_score_paths(data, AG, max_depth=7)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    df_paths.to_csv(os.path.join(out_dir, "attack_paths.csv"), index=False)
    df_goals.to_csv(os.path.join(out_dir, "goal_risk_baseline.csv"), index=False)
    render_attack_graph(data, AG, df_paths, os.path.join(out_dir, "attack_graph.png"))

    print(f"[AG] Generated Attack Graph ({AG.number_of_nodes()} nodes, {AG.number_of_edges()} edges) and enumerated "
          f"{len(df_paths)} total attack paths across 3 goals in {elapsed_ms:.2f} ms.")
    print(df_goals.to_string(index=False))
    return AG, df_paths, df_goals, elapsed_ms


if __name__ == "__main__":
    from loader import run_loader
    d, rG, _ = run_loader()
    run_ag(d, rG)
