# Automated Threat Modeling & Risk Governance — ACME Retail Ltd (HW3)

## Repository Layout
- `script/loader.py`: Validates `network.json`, builds the zone reachability matrix, and renders `output/level1_dfd.png`.
- `script/stride.py`: Enumerates feasible STRIDE threats per DFD element (`output/stride_threats.csv`).
- `script/mapper.py`: Maps all 22 CVEs and 2 misconfigurations across `CVE -> CWE -> CAPEC -> ATT&CK v16.1 -> Tactic -> STRIDE` and plots `output/attack_heatmap.png`.
- `script/ag.py`: Builds the privilege-state Attack Graph (`(host, privilege)`), enumerates all simple attack paths to `G1`, `G2`, `G3`, computes MTAO/Likelihood/Impact/Risk, and renders `output/attack_graph.png`.
- `script/mitigate.py`: Solves mitigation selection at 30% (€74,010) and 60% (€148,020) budgets using both Greedy and Exact Branch-and-Bound optimization.
- `script/run_all.py`: End-to-end execution script regenerating all files in `output/`.
- `test/test_pipeline.py`: Automated sanity checks for all 5 stages.

## Execution
```bash
pip install networkx matplotlib pandas
python script/run_all.py
python test/test_pipeline.py
```
