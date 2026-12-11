# ACME Retail - automated threat modelling (Security Governance HW3)

Pipeline: `network.json` -> LOADER -> STRIDE -> MAPPER -> AG -> MITIGATE. Python 3.10+.

```
pip install networkx matplotlib graphviz requests numpy     # + Graphviz binary ('dot') for PNG export
python script/loader.py   data/network.json --out output     # validate, graph model, reachability matrix, Level-1 DFD
python script/stride.py   data/network.json --out output     # threat_table.csv, top_threats.csv
python script/mapper.py   --live            --out output     # CVE->CWE->CAPEC->ATT&CK (needs internet; NVD_API_KEY optional)
python script/ag.py       data/network.json --out output     # attack graph, paths, risk, top-3 highlighted
python script/mitigate.py data/network.json --out output     # budgeted selection (30% / 60%), before/after
python script/sensitivity.py data/network.json --out output  # robustness to assumptions V1/V2
python -m unittest discover -s test -v                        # sanity tests
```
Folders: `script/` the five tools, `data/` input + seed catalogue + hand-drawn Level-0 DFD (`dfd_level0.dot`),
`output/` all generated artefacts, `test/` sanity tests.

**Important:** `data/cve_catalog.json` is a SEED (CVSS vectors / CWE ids typed from memory). Run
`mapper.py --live` (or pass `--capec capec_latest.xml --attack enterprise-attack.json`) to pin the real catalogue
versions; without them MAPPER marks its output PRELIMINARY. `ag.py`/`mitigate.py` read CVSS vectors from the catalogue,
so re-run them after a live MAPPER run if any vector changed.
Level-0 DFD: `dot -Tpng data/dfd_level0.dot -o output/dfd_level0.png`.
