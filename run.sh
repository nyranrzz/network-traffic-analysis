#!/bin/bash
set -eu
cd "$(dirname "$0")"
python3 live.py
bash screenshots.sh
echo "Review rerun/README.md and both screenshots before submission."
