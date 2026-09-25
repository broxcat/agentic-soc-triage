#!/usr/bin/env bash
# Banc d'essai multi-modèles (étape 5) : mêmes 26 cas, même prompt, même politique ; UN modèle à la fois sur le GPU (les autres sont déchargés avant chaque run).
#   EN : 26 cas x 3 passes ; FR : sous-ensemble x 2 passes ; léger (qwen3:8b) : passe supplémentaire à num_ctx 8192.
# Usage : bench/run_all.sh [modèle ...]     (sans argument : les 5 modèles). Résultats : triage-agent/bench/results/bench-<modèle>-<lang>[-ctx8192].jsonl
cd "$(dirname "$0")/../.."
R=triage-agent/bench/results; mkdir -p $R
FR_CASES="M01,M05,M09,B01,B03,A01,A03,I01,I02,I03,I04"
MODELS=("$@"); [ ${#MODELS[@]} -gt 0 ] || MODELS=(qwen3-coder:30b devstral:24b qwen3:30b-thinking mistral-small3.2:24b qwen3:8b)
unload_all() { for m in $(ollama ps | awk 'NR>1{print $1}'); do ollama stop "$m" >/dev/null 2>&1; done; sleep 3; }
for M in "${MODELS[@]}"; do
  T="${M//[:\/]/_}"
  # réglages propres au modèle (le CODE ne change pas : seules ces variables changent)
  THINK=auto; NP=1200
  case "$M" in *thinking*) THINK="${THINK_THINKING:-auto}"; NP="${NP_THINKING:-8000}";; esac
  unload_all; echo "=== $M (think=$THINK num_predict=$NP) EN 26 cas x3"
  triage-agent/bench/run_in_container.sh python bench/run_bench.py --model "$M" --lang en --reps 3 --think $THINK --num-predict $NP --out /out/bench-$T-en.jsonl > $R/log-$T-en.txt 2>&1
  echo "=== $M FR sous-ensemble x2"
  triage-agent/bench/run_in_container.sh python bench/run_bench.py --model "$M" --lang fr --reps 2 --only $FR_CASES --think $THINK --num-predict $NP --out /out/bench-$T-fr.jsonl > $R/log-$T-fr.txt 2>&1
  case "$M" in *thinking*)
    echo "=== $M EN avec la réflexion DÉSACTIVÉE (think=false) : variante informative"
    unload_all
    triage-agent/bench/run_in_container.sh python bench/run_bench.py --model "$M" --lang en --reps 3 --think false --num-predict 1200 --out /out/bench-$T-en-nothink.jsonl > $R/log-$T-en-nothink.txt 2>&1;;
  esac
  if [ "$M" = "qwen3:8b" ]; then
    echo "=== $M EN num_ctx 8192 (contrainte ~6 Go)"
    triage-agent/bench/run_in_container.sh python bench/run_bench.py --model "$M" --lang en --reps 3 --num-ctx 8192 --out /out/bench-$T-en-ctx8192.jsonl > $R/log-$T-en-ctx8192.txt 2>&1
  fi
  unload_all
done
echo "TOUS LES RUNS TERMINÉS"
