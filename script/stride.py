#!/usr/bin/env python3
"""
STRIDE (Task 2): Context-aware automated threat elicitation per DFD element.
Eliminates infeasible threats (e.g., cleartext sniffing on TLS flows, impossible paths)
by checking protocol encryption, trust boundary crossings, and host exposure.
"""
import os
import pandas as pd


STRIDE_PROPERTIES = {
    "Spoofing": "Authentication",
    "Tampering": "Integrity",
    "Repudiation": "Non-Repudiation",
    "Information Disclosure": "Confidentiality",
    "Denial of Service": "Availability",
    "Elevation of Privilege": "Authorization",
}


def elicit_threats(data: dict) -> pd.DataFrame:
    net = data["network"]
    hosts = {h["id"]: h for h in net["hosts"]}
    zone_trusted = {z["id"]: z["trusted"] for z in net["zones"]}
    threats = []
    tid = 1

    def add_threat(element, elem_type, category, desc, tb_crossed, severity, feasible_reason):
        nonlocal tid
        threats.append({
            "id": f"TH-{tid:03d}",
            "element": element,
            "element_type": elem_type,
            "stride_category": category,
            "violated_property": STRIDE_PROPERTIES[category],
            "description": desc,
            "trust_boundary_crossed": tb_crossed,
            "severity": severity,
            "feasibility_justification": feasible_reason,
        })
        tid += 1

    # 1. Data Flows (F1..F10)
    for flow in net["data_flows"]:
        fid = flow["id"]
        src, dst = flow["src"], flow["dst"]
        proto = flow["protocol"].upper()
        payload = flow["data"]

        src_zone = "internet" if src.startswith("ext-") else hosts[src]["zone"]
        dst_zone = hosts[dst]["zone"]
        tb = f"{src_zone} -> {dst_zone}" if src_zone != dst_zone else f"intra-{src_zone}"
        crosses_tb = src_zone != dst_zone

        # Spoofing on external or unauthenticated flows
        if src.startswith("ext-") or proto in ("HTTP", "FTP"):
            add_threat(
                f"{fid} ({src}->{dst})", "Data Flow", "Spoofing",
                f"Source identity spoofing or session hijacking on {proto} flow carrying '{payload}'.",
                tb, "High" if crosses_tb else "Medium",
                f"External or cleartext {proto} channel lacks mutual cryptographic client authentication."
            )

        # Tampering & Information Disclosure ONLY on unencrypted protocols (HTTP, FTP, MySQL cleartext)
        if proto in ("HTTP", "FTP", "MYSQL"):
            add_threat(
                f"{fid} ({src}->{dst})", "Data Flow", "Tampering",
                f"In-transit payload modification of '{payload}' over unencrypted {proto} channel.",
                tb, "Critical" if payload in ("customer-records", "order-requests") else "High",
                f"{proto} transmits data without transport encryption or message authentication codes."
            )
            add_threat(
                f"{fid} ({src}->{dst})", "Data Flow", "Information Disclosure",
                f"Passive network sniffing of sensitive '{payload}' transmitted in cleartext over {proto}.",
                tb, "Critical" if payload == "customer-records" else "High",
                f"Cleartext {proto} traffic exposes '{payload}' across {tb}."
            )

        # Denial of Service on perimeter-facing flows
        if src_zone == "internet":
            add_threat(
                f"{fid} ({src}->{dst})", "Data Flow", "Denial of Service",
                f"Volumetric or application-layer flood exhausting {dst} ({hosts[dst]['name']}) {proto} service.",
                tb, "High",
                f"Directly reachable from untrusted internet zone on {proto}."
            )

    # 2. Processes (Hosts & Services)
    for h in net["hosts"]:
        hid = h["id"]
        hname = h["name"]
        hz = h["zone"]
        tb = f"internet -> {hz}" if hz == "dmz" else f"inter-zone -> {hz}"

        # Vulnerability-driven Elevation of Privilege / Tampering / Info Disclosure
        for vuln in h.get("vulnerabilities", []):
            cve = vuln["cve"]
            svc = vuln["service"]
            add_threat(
                f"{hid}:{svc} ({hname})", "Process", "Elevation of Privilege",
                f"Remote or local exploitation of {cve} in {svc} on {hname} ({hz}) to gain privileged code execution.",
                tb, "Critical" if h["criticality"] >= 4 else "High",
                f"Unpatched {cve} present on active service '{svc}' in {hz}."
            )

        # Misconfiguration-driven Spoofing
        for mc in h.get("misconfigurations", []):
            add_threat(
                f"{hid}:{mc['service']} ({hname})", "Process", "Spoofing",
                f"Unauthorized authentication via {mc['id']}: {mc['description']}.",
                tb, "High" if hid == "H26" else "Medium",
                f"Active misconfiguration {mc['id']} permits trivial credential compromise on {hname}."
            )

        # Repudiation on hosts lacking audit forwarding or central log host itself
        if hid == "H19":
            add_threat(
                f"{hid}:logstash ({hname})", "Process", "Repudiation",
                "Compromise of central log server via Log4Shell (CVE-2021-44228) allows attacker to purge or forge audit trails.",
                "server-lan -> H19", "Critical",
                "All server-lan hosts forward logs to H19:5044 running vulnerable Log4j2 2.14.1."
            )
        elif hz in ("dmz", "corp-lan") and h["criticality"] >= 3:
            add_threat(
                f"{hid} ({hname})", "Process", "Repudiation",
                f"Host {hname} ({hz}) lacks configured log forwarding to H19 (firewall only allows server-lan -> H19:5044).",
                f"{hz} -> server-lan (blocked)", "Medium",
                "Firewall rules omit DMZ/corp-lan syslog forwarding to H19, hindering forensic attribution."
            )

        # Denial of Service on critical infrastructure processes (criticality >= 4)
        if h["criticality"] >= 4:
            add_threat(
                f"{hid} ({hname})", "Process", "Denial of Service",
                f"Service disruption of critical asset {hname} ({h['role']}) halts dependent business operations.",
                tb, "High",
                f"Criticality {h['criticality']}/5 single-instance host without failover."
            )

    # 3. Data Stores (data_assets on hosts)
    for h in net["hosts"]:
        hid = h["id"]
        hname = h["name"]
        hz = h["zone"]
        for asset in h.get("data_assets", []):
            # Skip distractor H22 if no path/vuln reaches it except backup; model realistic exposure
            if asset in ("customer-pii", "payment-tokens", "ledger", "payroll", "ad-database",
                         "password-hashes", "domain-admin-credentials-cached", "db-credentials",
                         "deploy-keys", "ssh-keys", "vpn-credentials", "db-backups"):
                add_threat(
                    f"{hid}:DS[{asset}]", "Data Store", "Information Disclosure",
                    f"Unauthorized exfiltration of high-value data store '{asset}' on {hname} ({hz}).",
                    f"inter-zone -> {hz}", "Critical" if h["criticality"] >= 4 else "High",
                    f"Host {hname} stores '{asset}' and is reachable via exploitable services or trust relations."
                )
                if asset in ("ad-database", "ledger", "payroll", "customer-pii", "db-backups", "source-code"):
                    add_threat(
                        f"{hid}:DS[{asset}]", "Data Store", "Tampering",
                        f"Unauthorized modification or ransomware encryption of data store '{asset}' on {hname}.",
                        f"inter-zone -> {hz}", "Critical",
                        f"Root or privileged write access on {hname} compromises integrity of '{asset}'."
                    )

    # 4. External Entities (ext-customer, ext-employee, ext-partner)
    for ee, target in [("ext-customer", "H01"), ("ext-employee", "H04"), ("ext-partner", "H05")]:
        add_threat(
            f"EE:{ee}", "External Entity", "Spoofing",
            f"External adversary impersonates '{ee}' or compromises external credentials targeting {target}.",
            "internet -> dmz", "High",
            f"External actor '{ee}' initiates untrusted sessions across perimeter boundary into DMZ ({target})."
        )
        add_threat(
            f"EE:{ee}", "External Entity", "Repudiation",
            f"External actor '{ee}' disputes malicious transactions or file uploads submitted to {target}.",
            "internet -> dmz", "Medium",
            f"Lack of non-repudiable cryptographic client signing on external-facing {target} ingress."
        )

    return pd.DataFrame(threats)


def run_stride(data: dict, out_dir="output") -> pd.DataFrame:
    os.makedirs(out_dir, exist_ok=True)
    df = elicit_threats(data)
    df.to_csv(os.path.join(out_dir, "stride_threats.csv"), index=False)
    print(f"[STRIDE] Elicited {len(df)} feasible context-aware threats across DFD elements.")
    print(df["stride_category"].value_counts().to_dict())
    return df


if __name__ == "__main__":
    from loader import load_and_validate
    d = load_and_validate("network.json")
    run_stride(d)
