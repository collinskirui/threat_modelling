"""Sanity tests. Run:  python -m unittest discover -s test -v   (from the repo root)"""
import json, os, sys, tempfile, unittest, copy
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "script"))
import loader, ag, mapper, stride, mitigate

NET = os.path.join(ROOT, "data", "network.json")
CAT = os.path.join(ROOT, "data", "cve_catalog.json")


def raw():
    return json.load(open(NET))


class TestLoader(unittest.TestCase):
    def test_valid_file_loads(self):
        d = loader.load_network(NET)
        self.assertEqual(len(d["network"]["hosts"]), 27)

    def test_rejects_bad_json(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            f.write("{not json")
        with self.assertRaises(loader.ModelError) as c:
            loader.load_network(f.name)
        self.assertIn("invalid JSON", str(c.exception))

    def test_rejects_unknown_zone_and_bad_cve_and_cost(self):
        d = raw()
        d["network"]["hosts"][0]["zone"] = "nowhere"
        d["network"]["hosts"][1]["vulnerabilities"] = [{"cve": "CVE-12", "service": "dns"}]
        d["total_mitigation_cost"] = 1
        errs, _ = loader.validate(d)
        text = "\n".join(errs)
        for needle in ("unknown zone", "malformed CVE", "total_mitigation_cost"):
            self.assertIn(needle, text)

    def test_rejects_missing_section(self):
        d = raw(); del d["goals"]
        self.assertTrue(loader.validate(d)[0])


class TestCVSS(unittest.TestCase):
    def test_known_scores(self):
        self.assertEqual(ag.cvss31("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")[0], 9.8)
        self.assertEqual(ag.cvss31("AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H")[0], 10.0)
        self.assertEqual(ag.cvss31("AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H")[0], 7.8)
        self.assertEqual(ag.cvss31("AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N")[0], 5.3)

    def test_every_host_cve_in_catalogue(self):
        d = loader.load_network(NET); cat = ag.load_catalog(CAT)
        for h in d["network"]["hosts"]:
            for v in h["vulnerabilities"]:
                self.assertIn(v["cve"], cat)


class TestReachAndGraph(unittest.TestCase):
    def setUp(self):
        self.d = loader.load_network(NET); self.cat = ag.load_catalog(CAT)
        self.reach = loader.build_reachability(self.d)

    def test_internet_reaches_only_published_services(self):
        pub = {b for (a, b), p in self.reach.items() if a == "INTERNET" and p}
        self.assertEqual(pub, {"H01", "H02", "H03", "H04", "H05", "H06", "H15"})  # H15 only via proxy relay

    def test_db_zone_not_directly_reachable_from_corp(self):
        zone = {h["id"]: h["zone"] for h in self.d["network"]["hosts"]}
        bad = [(a, b) for (a, b), p in self.reach.items()
               if p and zone.get(a) == "corp-lan" and zone.get(b) == "db-zone"]
        self.assertEqual(bad, [])

    def test_patched_hr_db_is_never_compromised(self):
        res, _, edges = ag.run(self.d, self.cat, self.reach, enum=False)
        _, best = ag.solve(edges, [("INTERNET", "none")], ag.goal_nodes(self.d))
        self.assertNotIn(("H22", "user"), best)

    def test_baseline_goals_reachable(self):
        res, _, _ = ag.run(self.d, self.cat, self.reach, enum=False)
        self.assertTrue(all(r is not None for r in res.values()))
        for r in res.values():
            self.assertTrue(0 < r["risk"] <= 10 and 0 < r["likelihood"] <= 1)

    def test_dijkstra_matches_exhaustive_max(self):
        res, info, edges = ag.run(self.d, self.cat, self.reach, enum=True)
        for k, r in res.items():
            best_enum = info[k]["paths"][0][0]
            self.assertAlmostEqual(r["risk"], best_enum, places=6)


class TestMitigation(unittest.TestCase):
    def setUp(self):
        self.M = mitigate.Mitigator(loader.load_network(NET), ag.load_catalog(CAT))

    def test_total_cost(self):
        self.assertEqual(sum(m["cost"] for m in self.M.mits), 246700)

    def test_ids_detect_only_has_no_effect(self):
        self.assertNotIn("M18", self.M.bit)

    def test_monotone_more_mitigations_never_increase_risk(self):
        base = self.M.evaluate(0)[0]
        for m in self.M.eff:
            self.assertLessEqual(self.M.evaluate(self.M.bit[m["id"]])[0], base + 1e-9)

    def test_zerologon_patch_removes_domain_takeover(self):
        ev = self.M.evaluate(self.M.mask_of(["M07"]))
        self.assertEqual(ev[1]["G2"], 0.0)

    def test_exact_not_worse_than_greedy(self):
        table = self.M.full_table()
        for pct in (0.3, 0.6):
            B = pct * self.M.total
            ex = self.M.exact(B, table, lex=False)
            gr = self.M.greedy(B)
            self.assertLessEqual(ex[2], gr[2] + 1e-9)
            self.assertLessEqual(ex[1], B)


class TestStride(unittest.TestCase):
    def test_no_threats_for_patched_hr_db(self):
        d = loader.load_network(NET)
        rows, comp, _ = stride.generate(d, ag.load_catalog(CAT))
        self.assertFalse([r for r in rows if "H22" in r["element"]])
        self.assertTrue(all(r["stride"] in "STRIDE" for r in rows))


class TestMapperFixture(unittest.TestCase):
    CAPEC = """<Attack_Pattern_Catalog xmlns="http://capec.mitre.org/capec-3" Name="CAPEC" Version="0.0-test">
      <Attack_Patterns>
       <Attack_Pattern ID="70" Name="Try Common or Default Usernames and Passwords" Status="Draft">
         <Related_Weaknesses><Related_Weakness CWE_ID="1392"/></Related_Weaknesses>
         <Taxonomy_Mappings><Taxonomy_Mapping Taxonomy_Name="ATTACK"><Entry_ID>1078.001</Entry_ID></Taxonomy_Mapping></Taxonomy_Mappings>
       </Attack_Pattern>
       <Attack_Pattern ID="126" Name="Path Traversal" Status="Draft"><Related_Weaknesses><Related_Weakness CWE_ID="22"/></Related_Weaknesses></Attack_Pattern>
      </Attack_Patterns></Attack_Pattern_Catalog>"""
    ATTACK = {"objects": [{"type": "x-mitre-collection", "x_mitre_version": "0.0"},
              {"type": "attack-pattern", "name": "Default Accounts",
               "external_references": [{"source_name": "mitre-attack", "external_id": "T1078.001"}],
               "kill_chain_phases": [{"phase_name": "initial-access"}, {"phase_name": "persistence"}]}]}

    def test_hops_and_unmapped_reasons(self):
        with tempfile.TemporaryDirectory() as t:
            cp, ap = os.path.join(t, "c.xml"), os.path.join(t, "a.json")
            open(cp, "w").write(self.CAPEC); json.dump(self.ATTACK, open(ap, "w"))
            capec, idx, ver = mapper.parse_capec(cp)
            tech, av = mapper.parse_attack(ap)
        self.assertEqual(ver, "0.0-test")
        rows, st, _ = mapper.map_cve("X", ["CWE-1392"], capec, idx, tech)
        self.assertEqual(st, "mapped"); self.assertEqual({r["tactic"] for r in rows}, {"initial-access", "persistence"})
        rows, st, why = mapper.map_cve("Y", ["CWE-22"], capec, idx, tech)
        self.assertEqual(st, "unmapped"); self.assertIn("hop3", why)
        rows, st, why = mapper.map_cve("Z", ["CWE-999"], capec, idx, tech)
        self.assertIn("hop2", why)
        rows, st, why = mapper.map_cve("W", ["NVD-CWE-noinfo"], capec, idx, tech)
        self.assertIn("hop1", why)

    def test_stride_rule(self):
        self.assertEqual(mapper.stride_of(["privilege-escalation"]), "E")


if __name__ == "__main__":
    unittest.main()
