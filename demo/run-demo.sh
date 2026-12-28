#!/bin/sh
set -eu
project=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd -P)
scratch=$(mktemp -d)
scratch=$(CDPATH='' cd -- "$scratch" && pwd -P)
trap 'rm -rf -- "$scratch"' EXIT HUP INT TERM
mkdir "$scratch/approved" "$scratch/candidate"
printf '%s' 'hello' > "$scratch/approved/bundle.txt"
printf '%s' 'hello' > "$scratch/candidate/bundle.txt"
python3 "$project/trailguard.py" snapshot "$scratch/approved" > "$scratch/manifest.json"
printf '%s\n' '== SAME RELEASE =='
python3 "$project/trailguard.py" verify "$scratch/candidate" "$scratch/manifest.json"
printf '%s' 'world' > "$scratch/candidate/bundle.txt"
printf '%s' 'extra' > "$scratch/candidate/extra.txt"
printf '%s\n' '== DRIFTED RELEASE =='
status=0
python3 "$project/trailguard.py" verify "$scratch/candidate" "$scratch/manifest.json" || status=$?
test "$status" -eq 1
printf '%s\n' 'Expected drift detected (exit 1).'
