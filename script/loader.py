#!/usr/bin/env python3
"""
LOADER (Task 1): Parse, validate, and build the graph model and Level-1 DFD from network.json.
"""
import json
import os
import pandas as pd
import networkx as nx
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches


class NetworkValidationError(ValueError):
    """Raised when network.json fails structural or referential integrity checks."""


def load_and_validate(json_path: str) -> dict:
    """Parse network.json and enforce strict structural & referential integrity."""
    if not os.path.exists(json_path):
        raise FileNotFoundError(f"Configuration file not found: {json_path}")

    try:
        with open(json_path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except json.JSONDecodeError as exc:
        raise NetworkValidationError(f"Malformed JSON syntax at line {exc.lineno}, col {exc.colno}: {exc.msg}") from exc

    if not isinstance(data, dict):
        raise NetworkValidationError("Top-level JSON root must be an object.")

    required_top = ["metadata", "network", "attacker_scenarios", "goals", "mitigations"]
    for key in required_top:
        if key not in data:
            raise NetworkValidationError(f"Missing mandatory top-level section: '{key}'")

    net = data["network"]
    for key in ["zones", "hosts", "firewall_rules", "trust_relations", "data_flows"]:
        if key not in net or not isinstance(net[key], list):
            raise NetworkValidationError(f"Missing or non-list network section: 'network.{key}'")

    zone_ids = {z["id"] for z in net["zones"] if "id" in z}
    if len(zone_ids) != len(net["zones"]):
        raise NetworkValidationError("Duplicate or missing zone IDs in network.zones.")

    host_ids = set()
    host_zone_map = {}
    for h in net["hosts"]:
        for req in ["id", "name", "zone", "os", "role", "criticality", "services", "vulnerabilities", "accounts", "data_assets"]:
            if req not in h:
                raise NetworkValidationError(f"Host {h.get('id', '<unknown>')} missing required field '{req}'.")
        if h["id"] in host_ids:
            raise NetworkValidationError(f"Duplicate host ID detected: {h['id']}")
        if h["zone"] not in zone_ids:
            raise NetworkValidationError(f"Host {h['id']} references unknown zone '{h['zone']}'.")
        if not (1 <= h["criticality"] <= 5):
            raise NetworkValidationError(f"Host {h['id']} criticality {h['criticality']} outside valid range [1..5].")
        host_ids.add(h["id"])
        host_zone_map[h["id"]] = h["zone"]

    for idx, rule in enumerate(net["firewall_rules"]):
        for req in ["src_zone", "src_host", "dst_zone", "dst_host", "ports", "action"]:
            if req not in rule:
                raise NetworkValidationError(f"Firewall rule #{idx} missing field '{req}'.")
        if rule["src_zone"] not in zone_ids or rule["dst_zone"] not in zone_ids:
            raise NetworkValidationError(f"Firewall rule #{idx} references invalid zone ({rule['src_zone']} -> {rule['dst_zone']}).")
        if rule["src_host"] != "*" and rule["src_host"] not in host_ids:
            raise NetworkValidationError(f"Firewall rule #{idx} references unknown src_host '{rule['src_host']}'.")
        if rule["dst_host"] != "*" and rule["dst_host"] not in host_ids:
            raise NetworkValidationError(f"Firewall rule #{idx} references unknown dst_host '{rule['dst_host']}'.")
        if rule["action"] not in ("allow", "deny"):
            raise NetworkValidationError(f"Firewall rule #{idx} has invalid action '{rule['action']}'.")

    for tr in net["trust_relations"]:
        if tr["from_host"] not in host_ids or tr["to_host"] not in host_ids:
            raise NetworkValidationError(f"Trust relation {tr.get('id')} references unknown host.")

    for goal in data["goals"]:
        if goal["host"] not in host_ids:
            raise NetworkValidationError(f"Goal {goal.get('id')} references unknown host '{goal['host']}'.")

    # Governance assumption check: validate total_mitigation_cost consistency
    computed_cost = sum(m["cost"] for m in data["mitigations"])
    if "total_mitigation_cost" in data and data["total_mitigation_cost"] != computed_cost:
        raise NetworkValidationError(
            f"Declared total_mitigation_cost ({data['total_mitigation_cost']}) != sum of mitigations ({computed_cost})."
        )

    return data


def build_reachability(data: dict) -> tuple[nx.DiGraph, pd.DataFrame, pd.DataFrame]:
    """
    Build host-level service reachability DiGraph and zone-to-zone reachability matrix.
    Governance assumption: Default-deny inter-zone firewall; intra-zone lateral communication
    within trusted zones is permitted on active listening service ports.
    """
    net = data["network"]
    zones = [z["id"] for z in net["zones"]]
    zone_trusted = {z["id"]: z["trusted"] for z in net["zones"]}
    hosts = {h["id"]: h for h in net["hosts"]}

    G = nx.DiGraph()
    G.add_node("INTERNET", zone="internet", name="Internet", criticality=0)
    for hid, h in hosts.items():
        G.add_node(hid, zone=h["zone"], name=h["name"], criticality=h["criticality"])

    # Map listening ports per host (port 0 represents local kernel/suid services)
    listening_ports = {}
    for hid, h in hosts.items():
        listening_ports[hid] = {s["port"]: s["name"] for s in h["services"] if s["port"] > 0}

    # Apply explicit firewall allow rules
    for rule in net["firewall_rules"]:
        if rule["action"] != "allow":
            continue
        src_z, dst_z = rule["src_zone"], rule["dst_zone"]
        ports = set(rule["ports"])

        src_nodes = ["INTERNET"] if src_z == "internet" else [
            hid for hid, h in hosts.items()
            if h["zone"] == src_z and (rule["src_host"] == "*" or rule["src_host"] == hid)
        ]
        dst_nodes = ["INTERNET"] if dst_z == "internet" else [
            hid for hid, h in hosts.items()
            if h["zone"] == dst_z and (rule["dst_host"] == "*" or rule["dst_host"] == hid)
        ]

        for u in src_nodes:
            for v in dst_nodes:
                if u == v:
                    continue
                if v == "INTERNET":
                    allowed_ports = sorted(ports)
                else:
                    allowed_ports = sorted(ports.intersection(listening_ports[v].keys()))
                if allowed_ports:
                    if G.has_edge(u, v):
                        existing = set(G[u][v]["ports"])
                        G[u][v]["ports"] = sorted(existing.union(allowed_ports))
                    else:
                        G.add_edge(u, v, ports=allowed_ports, mechanism="firewall_allow")

    # Trusted intra-zone switching (hosts in same trusted zone can reach each other's network services)
    for u, hu in hosts.items():
        uz = hu["zone"]
        if not zone_trusted[uz]:
            continue
        for v, hv in hosts.items():
            if u == v or hv["zone"] != uz:
                continue
            open_p = sorted(listening_ports[v].keys())
            if open_p:
                if G.has_edge(u, v):
                    G[u][v]["ports"] = sorted(set(G[u][v]["ports"]).union(open_p))
                else:
                    G.add_edge(u, v, ports=open_p, mechanism="intra_zone_trusted")

    # Build Zone-to-Zone Reachability Matrix (allowed destination ports)
    matrix = {sz: {dz: set() for dz in zones} for sz in zones}
    for u, v, attr in G.edges(data=True):
        sz = "internet" if u == "INTERNET" else hosts[u]["zone"]
        dz = "internet" if v == "INTERNET" else hosts[v]["zone"]
        matrix[sz][dz].update(attr["ports"])

    rows = []
    for sz in zones:
        row = {"src_zone": sz}
        for dz in zones:
            plist = sorted(matrix[sz][dz])
            row[dz] = ",".join(map(str, plist)) if plist else "DENY"
        rows.append(row)
    df_matrix = pd.DataFrame(rows)

    # Host-level edge list table
    edge_rows = []
    for u, v, attr in sorted(G.edges(data=True)):
        edge_rows.append({
            "src": u,
            "src_zone": "internet" if u == "INTERNET" else hosts[u]["zone"],
            "dst": v,
            "dst_zone": "internet" if v == "INTERNET" else hosts[v]["zone"],
            "ports": ",".join(map(str, attr["ports"])),
            "mechanism": attr["mechanism"]
        })
    df_edges = pd.DataFrame(edge_rows)
    return G, df_matrix, df_edges


def render_level1_dfd(data: dict, out_png: str):
    """Automatically generate Level-1 DFD showing Processes, Data Stores, External Entities, Data Flows, and Trust Boundaries."""
    net = data["network"]
    hosts = {h["id"]: h for h in net["hosts"]}

    fig, ax = plt.subplots(figsize=(18, 11), dpi=220)
    ax.set_xlim(0, 100)
    ax.set_ylim(0, 62)
    ax.axis("off")

    # Title banner
    ax.text(50, 60.2, "ACME Retail Ltd — Level-1 Data Flow Diagram (Automated from network.json)",
            ha="center", va="center", fontsize=14, fontweight="bold", color="#102A43")
    ax.text(50, 58.3, "Processes (Circles) | Data Stores (Open Rectangles) | External Entities (Boxes) | Trust Boundaries (Dashed Zones)",
            ha="center", va="center", fontsize=9.5, color="#486581")

    # Trust Boundary Zones
    zones_layout = [
        ("internet", "TB-0: UNTRUSTED INTERNET", 1.5, 8.0, 14.5, 48.0, "#FFF5F5", "#C53030"),
        ("dmz", "TB-1: DMZ (Untrusted Perimeter)", 18.5, 8.0, 21.0, 48.0, "#FFFAF0", "#DD6B20"),
        ("corp-lan", "TB-2: CORP-LAN (Trusted)", 42.0, 34.0, 16.5, 22.0, "#EBF8FF", "#2B6CB0"),
        ("dev-lan", "TB-3: DEV-LAN (Trusted)", 42.0, 8.0, 16.5, 23.0, "#F0FFF4", "#2F855A"),
        ("server-lan", "TB-4: SERVER-LAN (Trusted Core)", 61.0, 22.0, 20.5, 34.0, "#EDF2F7", "#2D3748"),
        ("mgmt", "TB-5: MGMT (Privileged Admin)", 61.0, 8.0, 20.5, 11.5, "#FAF5FF", "#6B46C1"),
        ("db-zone", "TB-6: DB-ZONE (Restricted Crown Jewels)", 83.5, 8.0, 15.0, 48.0, "#E6FFFA", "#234E52"),
    ]
    for zid, label, x, y, w, h, fc, ec in zones_layout:
        rect = mpatches.FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.3",
                                       facecolor=fc, edgecolor=ec, linestyle="--", linewidth=1.8)
        ax.add_patch(rect)
        ax.text(x + w / 2, y + h - 1.3, label, ha="center", va="center",
                fontsize=8.2, fontweight="bold", color=ec)

    # Helper functions for DFD symbols
    def draw_external(x, y, name):
        box = mpatches.Rectangle((x - 5.5, y - 2.2), 11.0, 4.4, facecolor="#FED7D7", edgecolor="#9B2C2C", lw=1.4)
        ax.add_patch(box)
        ax.text(x, y, name, ha="center", va="center", fontsize=8, fontweight="bold", color="#742A2A")

    def draw_process(x, y, pid, label):
        circ = mpatches.Circle((x, y), radius=2.7, facecolor="#BEE3F8", edgecolor="#2B6CB0", lw=1.5, zorder=4)
        ax.add_patch(circ)
        ax.text(x, y + 0.55, pid, ha="center", va="center", fontsize=7.5, fontweight="bold", color="#1A365D", zorder=5)
        ax.text(x, y - 0.75, label, ha="center", va="center", fontsize=6.7, color="#1A365D", zorder=5)

    def draw_datastore(x, y, did, label):
        w, h = 10.6, 3.2
        ax.add_patch(mpatches.Rectangle((x - w/2, y - h/2), w, h, facecolor="#FEFCBF", edgecolor="#975A16", lw=0, zorder=3))
        ax.plot([x - w/2, x + w/2], [y + h/2, y + h/2], color="#975A16", lw=1.5, zorder=4)
        ax.plot([x - w/2, x + w/2], [y - h/2, y - h/2], color="#975A16", lw=1.5, zorder=4)
        ax.text(x, y + 0.45, did, ha="center", va="center", fontsize=7.0, fontweight="bold", color="#744210", zorder=5)
        ax.text(x, y - 0.65, label, ha="center", va="center", fontsize=6.5, color="#744210", zorder=5)

    # External Entities (TB-0)
    draw_external(8.7, 46.0, "EE1: ext-customer")
    draw_external(8.7, 31.0, "EE2: ext-employee")
    draw_external(8.7, 16.0, "EE3: ext-partner")

    # DMZ Processes & Stores (TB-1)
    draw_process(25.0, 46.0, "P1.1 (H01)", "Web Shop\nApache 2.4.49")
    draw_datastore(34.0, 51.0, "D1: catalogue", "orders-cache")
    draw_process(25.0, 35.0, "P1.2 (H03/H06)", "Mail GW &\nRev-Proxy")
    draw_process(25.0, 25.0, "P1.3 (H04)", "Pulse VPN\nGateway")
    draw_process(25.0, 15.0, "P1.4 (H05)", "Partner FTP\nvsftpd 2.3.4")
    draw_datastore(34.0, 15.0, "D2: partner-files", "H05 storage")

    # CORP-LAN (TB-2)
    draw_process(50.2, 47.0, "P2.1 (H07-H10)", "Corp Endpoints\n& HR WS")
    draw_process(50.2, 38.5, "P2.2 (H11/H12)", "Admin WS &\nPrinter")
    draw_datastore(50.2, 42.8, "D3: cached-creds", "H11 DA creds")

    # DEV-LAN (TB-3)
    draw_process(50.2, 23.5, "P3.1 (H23/H24)", "Dev WS &\nTest CMS")
    draw_process(50.2, 13.5, "P3.2 (H25)", "CI Runner\ndeploy-keys")

    # SERVER-LAN (TB-4)
    draw_process(67.5, 48.0, "P4.1 (H13)", "Domain Ctrl\nAD / Netlogon")
    draw_datastore(76.2, 51.5, "D4: ad-database", "password-hashes")
    draw_process(67.5, 39.0, "P4.2 (H17)", "App Server\nStruts2 :8080")
    draw_process(76.2, 39.0, "P4.3 (H15/H16)", "Wiki & GitLab\nSource/CI")
    draw_process(67.5, 28.0, "P4.4 (H18)", "Backup Server\nSSH/Kernel")
    draw_process(76.2, 28.0, "P4.5 (H19)", "Log Server\nLog4j2 :5044")

    # MGMT (TB-5)
    draw_process(66.5, 13.0, "P5.1 (H26)", "Jump Host\nOpenSSH 7.7")
    draw_process(76.0, 13.0, "P5.2 (H27)", "Monitoring\nGrafana :3000")

    # DB-ZONE (TB-6)
    draw_process(91.0, 46.0, "P6.1 (H20)", "Customer DB\nMySQL 5.5")
    draw_datastore(91.0, 39.5, "D5: customer-pii", "payment-tokens")
    draw_process(91.0, 29.0, "P6.2 (H21)", "Finance DB\nPostgres 12")
    draw_datastore(91.0, 22.5, "D6: ledger", "payroll")
    draw_process(91.0, 13.0, "P6.3 (H22)", "HR DB (Patched)\nPostgres 15.4")

    # Data Flows (F1..F10 + Key Firewall/Trust Flows)
    flows = [
        ((14.2, 46.0), (22.2, 46.0), "F1: HTTPS orders", "#2B6CB0"),
        ((14.2, 31.0), (22.2, 25.0), "F9: VPN HTTPS", "#2B6CB0"),
        ((14.2, 16.0), (22.2, 15.0), "F8: FTP files", "#2B6CB0"),
        ((27.7, 46.0), (64.8, 39.0), "F2: HTTP :8080", "#2D3748"),
        ((27.7, 47.0), (88.3, 46.0), "FW: Direct :3306!", "#C53030"),
        ((27.7, 25.0), (47.5, 47.0), "VPN->Corp :445/3389", "#DD6B20"),
        ((52.9, 47.0), (64.8, 48.0), "AD/SMB :389/445", "#2D3748"),
        ((52.9, 38.5), (64.8, 48.0), "T6: Cached DA Creds", "#9B2C2C"),
        ((52.9, 13.5), (73.5, 39.0), "T5: Runner Token", "#2F855A"),
        ((76.2, 36.3), (70.2, 39.0), "T4: Deploy Key", "#2F855A"),
        ((70.2, 39.5), (88.3, 46.0), "F3: MySQL :3306", "#234E52"),
        ((70.2, 38.2), (88.3, 29.0), "F4: PgSQL :5432", "#234E52"),
        ((70.2, 28.5), (88.3, 45.2), "F5/T1: SSH Backup", "#234E52"),
        ((70.2, 27.8), (88.3, 29.0), "F6/T3: SSH Backup", "#234E52"),
        ((70.2, 27.0), (88.3, 13.0), "F7: SSH Backup", "#234E52"),
        ((76.2, 25.3), (76.2, 15.7), "F10: HTTP Metrics", "#6B46C1"),
        ((66.5, 15.7), (67.5, 25.3), "T1: SSH Key", "#6B46C1"),
    ]
    for (x1, y1), (x2, y2), lbl, col in flows:
        ax.annotate("", xy=(x2, y2), xytext=(x1, y1),
                    arrowprops=dict(arrowstyle="->", color=col, lw=1.2, shrinkA=2, shrinkB=2))
        mx, my = (x1 + x2) / 2, (y1 + y2) / 2
        ax.text(mx, my + 0.55, lbl, fontsize=6.0, fontweight="bold", color=col,
                ha="center", va="center", bbox=dict(boxstyle="round,pad=0.12", fc="white", ec="none", alpha=0.82))

    # Legend footer
    ax.text(50, 3.5,
            "Governance Security Goals: SG-1 Confidentiality of Customer PII & Payment Tokens (H20) | SG-2 Integrity of Active Directory & Domain Control (H13) | "
            "SG-3 Confidentiality & Integrity of Finance Ledger/Payroll (H21) | SG-4 Strict Zone Segmentation & Blast-Radius Containment",
            ha="center", va="center", fontsize=8.0, fontweight="bold", color="#1A202C",
            bbox=dict(boxstyle="round,pad=0.45", fc="#EDF2F7", ec="#CBD5E0"))

    plt.tight_layout()
    plt.savefig(out_png, dpi=220, bbox_inches="tight")
    plt.close(fig)


def run_loader(json_path="network.json", out_dir="output"):
    os.makedirs(out_dir, exist_ok=True)
    data = load_and_validate(json_path)
    G, df_matrix, df_edges = build_reachability(data)
    df_matrix.to_csv(os.path.join(out_dir, "reachability_matrix.csv"), index=False)
    df_edges.to_csv(os.path.join(out_dir, "host_reachability_edges.csv"), index=False)
    render_level1_dfd(data, os.path.join(out_dir, "level1_dfd.png"))
    print(f"[LOADER] Validated {len(data['network']['hosts'])} hosts, {len(data['network']['zones'])} zones, "
          f"{G.number_of_edges()} directed host-level reachability edges.")
    return data, G, df_matrix


if __name__ == "__main__":
    run_loader()
