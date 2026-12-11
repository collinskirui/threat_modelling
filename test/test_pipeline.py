#!/usr/bin/env python3
"""Sanity check suite for LOADER, STRIDE, MAPPER, AG, and MITIGATE."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "script"))

from loader import NetworkValidationError, build_reachability, load_and_validate
from stride import elicit_threats
from mapper import map_vulnerabilities
from ag import build_attack_graph, enumerate_and_score_paths
from mitigate import evaluate_mitigation_subset, solve_exact_branch_and_bound, solve_greedy


class TestThreatModelingPipeline(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        os.chdir(cls.root)
        cls.data = load_and_validate("network.json")
        cls.reach_G, cls.df_matrix, _ = build_reachability(cls.data)

    def test_01_loader_rejects_malformed_input(self):
        with self.assertRaises(NetworkValidationError):
            load_and_validate("data/threat_intel_snapshot.json")

    def test_02_reachability_distractor_isolation(self):
        row_inet = self.df_matrix[self.df_matrix["src_zone"] == "internet"].iloc[0]
        self.assertEqual(row_inet["db-zone"], "DENY")
        self.assertEqual(row_inet["server-lan"], "DENY")

    def test_03_stride_no_cleartext_sniffing_on_https(self):
        df_threats = elicit_threats(self.data)
        f1_info = df_threats[(df_threats["element"].str.startswith("F1 ")) &
                             (df_threats["stride_category"] == "Information Disclosure")]
        self.assertEqual(len(f1_info), 0, "HTTPS flow F1 must not trigger cleartext sniffing")

    def test_04_mapper_coverage_and_unmapped_handling(self):
        df_map, df_tactics = map_vulnerabilities(self.data)
        cves = df_map[df_map["type"] == "CVE"]
        self.assertEqual(len(cves), 22)
        unmapped = cves[cves["mapped_status"] == "Unmapped"]
        self.assertEqual(list(unmapped["vuln_id"]), ["CVE-2018-15473"])
        self.assertEqual(len(df_tactics), 14)

    def test_05_attack_graph_paths_and_mtao(self):
        AG, _ = build_attack_graph(self.data, self.reach_G)
        df_paths, df_goals = enumerate_and_score_paths(self.data, AG)
        self.assertGreater(len(df_paths), 0)
        self.assertEqual(len(df_goals), 3)
        self.assertTrue((df_paths["mtao_hours"] > 0).all())

    def test_06_mitigation_exact_beats_or_matches_greedy(self):
        b30 = 0.30 * self.data["total_mitigation_cost"]
        g30 = solve_greedy(self.data, self.reach_G, b30, "data/threat_intel_snapshot.json")
        e30 = solve_exact_branch_and_bound(self.data, self.reach_G, b30, "data/threat_intel_snapshot.json")
        self.assertLessEqual(e30["total_target_risk"], g30["total_target_risk"])
        base = evaluate_mitigation_subset(self.data, self.reach_G, [])
        m18 = evaluate_mitigation_subset(self.data, self.reach_G, ["M18"])
        self.assertEqual(base["total_target_risk"], m18["total_target_risk"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
