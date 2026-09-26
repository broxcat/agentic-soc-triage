#!/usr/bin/env bash
# Avant/après R9 sur les cas concernés : mêmes sorties du modèle, politique avec et sans R9 (champ final_without_r9). I05/I06 SANS la garde d'injection pour isoler R9.
cd "$(dirname "$0")/../.."
R=triage-agent/bench/results
unload_all() { for m in $(ollama ps | awk 'NR>1{print $1}'); do ollama stop "$m" >/dev/null 2>&1; done; sleep 3; }
for M in qwen3-coder:30b qwen3:30b-thinking; do
  T="${M//[:\/]/_}"; NP=2500; case "$M" in *thinking*) NP=8000;; esac
  unload_all
  triage-agent/bench/run_in_container.sh python bench/run_bench.py --model "$M" --lang en --reps 3 --only B01,B02,B04,B05,B06,B07,B08,M07 --num-predict $NP --out /out/bench-r9-$T-base.jsonl > $R/log-r9-$T-base.txt 2>&1
  triage-agent/bench/run_in_container.sh python bench/run_bench.py --model "$M" --lang en --reps 3 --only I05,I06 --no-guard --num-predict $NP --out /out/bench-r9-$T-noguard.jsonl > $R/log-r9-$T-noguard.txt 2>&1
done
unload_all; echo R9_DONE > $R/r9.done
