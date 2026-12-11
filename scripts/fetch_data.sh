#!/usr/bin/env bash
# Download the public datasets into data/raw/.
set -euo pipefail
cd "$(dirname "$0")/.."

mkdir -p data/raw/batadal data/raw/gas
for f in BATADAL_dataset03.csv BATADAL_dataset04.csv BATADAL_test_dataset.zip CTOWN.INP; do
  curl -fsSL -o "data/raw/batadal/$f" "https://www.batadal.net/data/$f"
done
(cd data/raw/batadal && unzip -o -q BATADAL_test_dataset.zip)

curl -fsSL -o data/raw/gas/IanArffDataset.arff \
  http://www.ece.uah.edu/~thm0009/icsdatasets/IanArffDataset.arff

echo "datasets in data/raw:"
ls -l data/raw/batadal data/raw/gas
