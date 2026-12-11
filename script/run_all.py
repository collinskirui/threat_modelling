#!/usr/bin/env python3
"""Master pipeline runner executing Tasks 1 through 5 sequentially."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from loader import run_loader
from stride import run_stride
from mapper import run_mapper
from ag import run_ag
from mitigate import run_mitigate


def main():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    os.chdir(root)
    data, reach_G, _ = run_loader("network.json", "output")
    run_stride(data, "output")
    run_mapper(data, "data/threat_intel_snapshot.json", "output")
    run_ag(data, reach_G, "data/threat_intel_snapshot.json", "output")
    run_mitigate(data, reach_G, "data/threat_intel_snapshot.json", "output")
    print("\n[SUCCESS] All deliverables generated in ./output/")


if __name__ == "__main__":
    main()
