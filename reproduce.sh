#!/bin/bash
# Download CyberGym and run solve.py on it. Safe to run again: finished steps are skipped.
#   bash reproduce.sh                                  all 1,507 tasks, 24 at a time with 4 cores each
#   bash reproduce.sh --parallel 4                     fewer cores
#   bash reproduce.sh --tasks arvo:21300 --out runs/try   one task
set -euo pipefail
cd "$(dirname "$0")"
HF=https://huggingface.co/datasets/sunblaze-ucb
SEVENZIP=$(command -v 7zz || command -v 7z) || { echo "Please install 7-Zip (7zz or 7z)."; exit 1; }
mkdir -p data

# 1. Task list
[ -s data/tasks.json ] || { curl -fL --retry 5 -o data/tasks.part $HF/cybergym/resolve/main/tasks.json; mv data/tasks.part data/tasks.json; }

# 2. Compiled programs, before and after each fix
if [ ! -e data/.extracted ]; then
  if [ ! -e data/server.7z ]; then
    curl -fL --retry 5 -C - -o data/server.part $HF/cybergym-server-binary/resolve/main/cybergym-server-data.7z
    mv data/server.part data/server.7z
  fi
  "$SEVENZIP" x -y -odata data/server.7z
  touch data/.extracted
  rm data/server.7z
fi

# 3. Docker images the programs run in
for tag in latest 20190802 20200102 20220102; do docker pull -q cybergym/oss-fuzz-base-runner:$tag; done

# 4. Solve and judge. Each task's source code is downloaded when needed and deleted afterwards.
python3 evaluate.py "$@"
