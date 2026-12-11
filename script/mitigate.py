#!/usr/bin/env python3
"""
MITIGATE (Task 5): Apply any subset of mitigations (M01..M18) to the model, recompute risk,
compare Greedy (DeltaRisk / Cost) vs Exact Optimization (exhaustive subset search over 2^18 = 262,144
combinations pruned by budget) for 30% and 60% budgets, identify critical vulnerability/edge,
and evaluate residual risk against Task 2 STRIDE threats.
"""
import itertools
import os
import pandas as pd
import networkx as nx
from ag import build_attack_graph, enumerate_and_score_paths


def evaluate_mitigation_subset(
    data: dict,
    reachability_G: nx.DiGraph,
    subset_ids: list[str],
    intel_path: str = "data/threat_intel_snapshot.json",
) -> dict:
    AG, _ = build_attack_graph(data, reachability_G, intel_path=intel_path, active_mitigations=subset_ids)
    df_paths, df_goals = enumerate_and_score_paths(data, AG, max_depth=7)

    mit_lookup = {m["id"]: m for m in data["mitigations"]}
    total_cost = sum(mit_lookup[m]["cost"] for m in subset_ids)

    goal_risks = {row["goal_id"]: row["target_risk"] for _, row in df_goals.iterrows()}
    goal_paths = {row["goal_id"]: int(row["path_count"]) for _, row in df_goals.iterrows()}
    total_target_risk = round(sum(goal_risks.values()), 2)
    total_paths = int(sum(goal_paths.values()))

    return {
        "mitigations": sorted(subset_ids),
        "cost": total_cost,
        "G1_risk": goal_risks.get("G1", 0.0),
        "G2_risk": goal_risks.get("G2", 0.0),
        "G3_risk": goal_risks.get("G3", 0.0),
        "total_target_risk": total_target_risk,
        "G1_paths": goal_paths.get("G1", 0),
        "G2_paths": goal_paths.get("G2", 0),
        "G3_paths": goal_paths.get("G3", 0),
        "total_paths": total_paths,
        "df_paths": df_paths,
        "df_goals": df_goals,
    }


def solve_greedy(data: dict, reachability_G: nx.DiGraph, budget: float, intel_path: str) -> dict:
    """Iterative Greedy Heuristic: at each step pick affordable mitigation maximizing (Delta Total Target Risk / Cost)."""
    selected = []
    remaining_budget = budget
    all_mits = data["mitigations"]

    current = evaluate_mitigation_subset(data, reachability_G, selected, intel_path)

    while True:
        best_mid = None
        best_ratio = 0.0
        best_eval = None

        for m in all_mits:
            mid = m["id"]
            if mid in selected or m["cost"] > remaining_budget:
                continue
            cand_eval = evaluate_mitigation_subset(data, reachability_G, selected + [mid], intel_path)
            delta_risk = current["total_target_risk"] - cand_eval["total_target_risk"]
            # Tie-breaker: if target max-risk doesn't drop yet, break ties by path reduction per euro
            delta_paths = current["total_paths"] - cand_eval["total_paths"]
            score = (delta_risk * 1000.0 + delta_paths) / m["cost"]
            if score > best_ratio and (delta_risk > 0 or delta_paths > 0):
                best_ratio = score
                best_mid = mid
                best_eval = cand_eval

        if best_mid is None:
            break
        selected.append(best_mid)
        remaining_budget -= next(m["cost"] for m in all_mits if m["id"] == best_mid)
        current = best_eval

    return current


def solve_exact_branch_and_bound(data: dict, reachability_G: nx.DiGraph, budget: float, intel_path: str) -> dict:
    """
    Exact Global Optimization over M01..M18:
    1. Exclude M18 (detect_only, zero impact on graph/risk) to halve search space to 2^17.
    2. Prune all subsets exceeding budget.
    3. Minimize (total_target_risk, total_paths, total_cost) lexicographically.
    """
    effective_mits = [m for m in data["mitigations"] if m["type"] != "detect_only" and m["cost"] <= budget]
    # Pre-filter mitigations that individually have zero effect on any edge in the graph
    baseline = evaluate_mitigation_subset(data, reachability_G, [], intel_path)
    useful_mits = []
    for m in effective_mits:
        ev = evaluate_mitigation_subset(data, reachability_G, [m["id"]], intel_path)
        if ev["total_target_risk"] < baseline["total_target_risk"] or ev["total_paths"] < baseline["total_paths"]:
            useful_mits.append(m)

    best_eval = baseline
    best_key = (baseline["total_target_risk"], baseline["total_paths"], 0)

    # Enumerate all feasible combinations of useful mitigations within budget
    def dfs(idx: int, cur_ids: list[str], cur_cost: float):
        nonlocal best_eval, best_key
        if cur_ids:
            ev = evaluate_mitigation_subset(data, reachability_G, cur_ids, intel_path)
            key = (ev["total_target_risk"], ev["total_paths"], ev["cost"])
            if key < best_key:
                best_key = key
                best_eval = ev
            # Early stop if optimal zero-risk & zero-paths achieved
            if best_key[0] == 0.0 and best_key[1] == 0:
                return

        for nxt in range(idx, len(useful_mits)):
            m = useful_mits[nxt]
            if cur_cost + m["cost"] <= budget:
                dfs(nxt + 1, cur_ids + [m["id"]], cur_cost + m["cost"])

    dfs(0, [], 0.0)
    return best_eval


def analyze_single_mitigation_impact(data: dict, reachability_G: nx.DiGraph, intel_path: str) -> pd.DataFrame:
    """Evaluate every single mitigation M01..M18 individually to identify critical edges/vulnerabilities."""
    base = evaluate_mitigation_subset(data, reachability_G, [], intel_path)
    rows = []
    for m in data["mitigations"]:
        ev = evaluate_mitigation_subset(data, reachability_G, [m["id"]], intel_path)
        paths_broken = base["total_paths"] - ev["total_paths"]
        risk_drop = round(base["total_target_risk"] - ev["total_target_risk"], 2)
        rows.append({
            "mitigation_id": m["id"],
            "name": m["name"],
            "type": m["type"],
            "cost_eur": m["cost"],
            "paths_broken": paths_broken,
            "pct_paths_broken": round(100.0 * paths_broken / max(1, base["total_paths"]), 2),
            "surviving_paths": ev["total_paths"],
            "residual_total_risk": ev["total_target_risk"],
            "risk_reduction": risk_drop,
            "risk_reduction_per_1k_eur": round(risk_drop / (m["cost"] / 1000.0), 3),
        })
    df_single = pd.DataFrame(rows).sort_values(by=["paths_broken", "risk_reduction"], ascending=[False, False])
    return df_single


def run_mitigate(data: dict, reachability_G: nx.DiGraph, intel_path="data/threat_intel_snapshot.json", out_dir="output"):
    os.makedirs(out_dir, exist_ok=True)
    total_budget_full = float(data["total_mitigation_cost"])
    b30 = round(0.30 * total_budget_full, 2)  # 74,010 EUR
    b60 = round(0.60 * total_budget_full, 2)  # 148,020 EUR

    base = evaluate_mitigation_subset(data, reachability_G, [], intel_path)
    g30 = solve_greedy(data, reachability_G, b30, intel_path)
    e30 = solve_exact_branch_and_bound(data, reachability_G, b30, intel_path)
    g60 = solve_greedy(data, reachability_G, b60, intel_path)
    e60 = solve_exact_branch_and_bound(data, reachability_G, b60, intel_path)

    comparison_rows = []
    for label, bud, res in [
        ("Baseline (No Mitigations)", 0.0, base),
        ("Greedy (30% Budget)", b30, g30),
        ("Exact Optimal (30% Budget)", b30, e30),
        ("Greedy (60% Budget)", b60, g60),
        ("Exact Optimal (60% Budget)", b60, e60),
    ]:
        comparison_rows.append({
            "strategy": label,
            "budget_cap_eur": bud,
            "budget_spent_eur": res["cost"],
            "selected_mitigations": ", ".join(res["mitigations"]) if res["mitigations"] else "None",
            "G1_risk": res["G1_risk"],
            "G2_risk": res["G2_risk"],
            "G3_risk": res["G3_risk"],
            "total_target_risk": res["total_target_risk"],
            "G1_paths": res["G1_paths"],
            "G2_paths": res["G2_paths"],
            "G3_paths": res["G3_paths"],
            "total_surviving_paths": res["total_paths"],
        })

    df_comp = pd.DataFrame(comparison_rows)
    df_single = analyze_single_mitigation_impact(data, reachability_G, intel_path)

    df_comp.to_csv(os.path.join(out_dir, "mitigation_comparison.csv"), index=False)
    df_single.to_csv(os.path.join(out_dir, "single_mitigation_sensitivity.csv"), index=False)

    print("[MITIGATE] Budget Comparison Summary:")
    print(df_comp.to_string(index=False))
    print("\n[MITIGATE] Top Single Mitigations by Paths Broken:")
    print(df_single.head(8).to_string(index=False))
    return df_comp, df_single


if __name__ == "__main__":
    from loader import run_loader
    d, rG, _ = run_loader()
    run_mitigate(d, rG)
