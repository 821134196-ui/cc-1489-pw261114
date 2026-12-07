#!/usr/bin/env bash
# One-command reproduction of the bpkg sample:
#   1. run the unit/scenario tests
#   2. rebuild the damaged sample, append pointwise repairs, write reports
#   3. print the key result locations
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

echo "== [1/3] unit tests =="
python3 -m unittest discover -s tests -v

echo
echo "== [2/3] build + corrupt + repair + report =="
python3 scripts/make_sample.py

echo
echo "== [3/3] artifacts =="
echo "markdown report : $ROOT/sample-pkg/REPORT.md"
echo "json report     : $ROOT/sample-pkg/report.json"
echo "pre-repair snap : $ROOT/sample-pkg/report-before-repair.json"
echo "repair journal  : $ROOT/sample-pkg/repair.log"
echo
echo "Quick CLI checks:"
echo "  python3 -m bpkg.cli blocks --pkg sample-pkg --bad"
echo "  python3 -m bpkg.cli report --pkg sample-pkg"
