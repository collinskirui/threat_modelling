# Automated Threat Modelling

Automated pipeline that reads a network description (`network.json`) and answers four questions:
what are we building, what can go wrong, what should we do about it, and did we do a good job.

```
network.json -> LOADER -> STRIDE -> MAPPER -> AG -> MITIGATE
```

## Requirements

- Python 3.10 or newer <!-- check -->
- Python packages: `networkx`, `matplotlib`, `graphviz`, `requests`, `numpy` <!-- check -->
- The Graphviz program (`dot`) on your PATH, needed to export the DFDs as PNG
- Internet access for the MAPPER step (live NVD, CAPEC and ATT&CK download).
  An `NVD_API_KEY` environment variable is optional and only speeds up NVD queries.

```
pip install networkx matplotlib graphviz requests numpy
```

## Repository layout

| Folder | Content |
|---|---|
| `script/` | The five tools: `loader.py`, `stride.py`, `mapper.py`, `ag.py`, `mitigate.py` (plus `sensitivity.py`) |
| `data/` | `network.json` (supplied, unmodified), seed catalogue, Level-0 DFD source `dfd_level0.dot` |
| `output/` | Everything the tools generate (see the table below) |
| `test/` | 19 sanity tests |

## How to run

Run from the repository root, in this order. Each step writes into `output/`.

```
python script/loader.py   data/network.json --out output
python script/stride.py   data/network.json --out output
python script/mapper.py   --live            --out output
python script/ag.py       data/network.json --out output
python script/mitigate.py data/network.json --out output
python script/sensitivity.py data/network.json --out output
dot -Tpng data/dfd_level0.dot -o output/dfd_level0.png
python -m unittest discover -s test -v
```

## What each step produces

| Step | Task | Main outputs in `output/` |
|---|---|---|
| LOADER | 1 – System model | Level-1 DFD (PNG), `reachability_matrix.csv`, validation messages |
| STRIDE | 2 – Threat elicitation | `threat_table.csv`, `top_threats.csv` |
| MAPPER | 3 – Attack libraries | `mapping_table.csv`, `unmapped_cves.csv`, `mapping_summary.json`, tactic heatmap |
| AG | 4 – Attack graph and risk | `attack_paths.csv`, attack graph with top three paths highlighted |
| MITIGATE | 5 – Mitigation selection | Mitigation plan and before/after table for the 30% and 60% budgets |
| sensitivity | 5 – Robustness check | Results for the assumption variants V1 and V2 |

## Expected result

With the supplied `network.json`: 165 threats, 6 of 22 CVEs mapped through the full chain, 77 attack paths,
target risk 9.036 out of 10, and an optimal three-mitigation plan (M07, M09, M17) costing EUR 18,500.
The test suite should report 19 tests passing.

## Pinned data sources

MAPPER downloads and pins the attack libraries, so results are reproducible:
MITRE ATT&CK Enterprise v20.1, CAPEC v3.9, NVD API 2.0 (CVE to CWE). The SHA-256 digests are listed in
the report, Section 4.1. CVSS v3.1 base scores are recomputed from the vectors using the FIRST formulas.

## Notes

- `data/cve_catalog.json` is an offline fallback only. Without a live MAPPER run, MAPPER marks its output
  PRELIMINARY. Always run `mapper.py --live` for final results.
- `ag.py` and `mitigate.py` read CVSS vectors from the catalogue, so re-run them after a live MAPPER run.
- Model assumptions (A1–A6) and the security goals are documented in the report, not in the code.