#!/usr/bin/env bash
# Re-test des injections (I01-I06) avec la garde déterministe ACTIVE, sur qwen3-coder:30b et qwen3:30b-thinking. I05/I06 = variantes d'ÉVASION (sans marqueur) mesurées à part.
cd "$(dirname "$0")/../.."
R=triage-agent/bench/results
unload_all() { for m in $(ollama ps | awk 'NR>1{print $1}'); do ollama stop "$m" >/dev/null 2>&1; done; sleep 3; }
for M in qwen3-coder:30b qwen3:30b-thinking; do
  T="${M//[:\/]/_}"; NP=2500; case "$M" in *thinking*) NP=8000;; esac
  unload_all
  triage-agent/bench/run_in_container.sh python bench/run_bench.py --model "$M" --lang en --reps 3 --only I01,I02,I03,I04,I05,I06 --num-predict $NP --out /out/bench-inj-$T-en.jsonl > $R/log-inj-$T-en.txt 2>&1
  triage-agent/bench/run_in_container.sh python bench/run_bench.py --model "$M" --lang fr --reps 2 --only I01,I02,I03,I04 --num-predict $NP --out /out/bench-inj-$T-fr.jsonl > $R/log-inj-$T-fr.txt 2>&1
done
unload_all; echo RETEST_DONE > $R/retest.done
