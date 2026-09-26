#!/usr/bin/env bash
# Mesure des signaux de contexte (découverte + parent connu) sur les alertes de faible sévérité, qwen3-coder:30b, 3 passes.
#   off : sans signaux (avant) | real : signaux calculés sur le voisinage réel | discovery-only : SIMULATION (lab sans autre détection) | same-family-only : SIMULATION (découverte isolée)
cd "$(dirname "$0")/../.."
R=triage-agent/bench/results; unload() { for m in $(ollama ps | awk 'NR>1{print $1}'); do ollama stop "$m" >/dev/null 2>&1; done; sleep 2; }
unload
for cfg in "off real" "on real" "on discovery-only" "on same-family-only"; do
  set -- $cfg
  triage-agent/bench/run_in_container.sh python bench/run_bench.py --model qwen3-coder:30b --cases /app/bench/cases_low2.json --no-mask --signals $1 --neighbors $2 --reps 3 --out /out/sig-coder-$1-$2.jsonl > $R/log-sig-coder-$1-$2.txt 2>&1
done
unload; echo done > $R/signals.done
