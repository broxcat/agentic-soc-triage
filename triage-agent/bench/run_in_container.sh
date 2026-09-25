#!/usr/bin/env bash
# Lance une commande Python du banc d'essai dans un conteneur jetable qui lit l'indexer Wazuh (lecture seule, svc-soar) et appelle Ollama sur l'hôte.
# --network host : Ollama écoute sur 127.0.0.1 (aucun pont nécessaire) ; l'indexer (non publié) est joint par l'IP de son conteneur sur soc_backbone,
# avec --add-host pour que la vérification TLS par nom (wazuh.indexer) reste active. Le code est monté en LECTURE SEULE ; les résultats vont dans triage-agent/bench/results/.
# Usage : bench/run_in_container.sh python bench/run_bench.py --model M --out /out/fichier.jsonl [...]
cd "$(dirname "$0")/../.."
IXIP="$(docker inspect wazuh.indexer -f '{{(index .NetworkSettings.Networks "soc_backbone").IPAddress}}')"
mkdir -p triage-agent/bench/results
exec docker run --rm -i --network host --add-host "wazuh.indexer:$IXIP" \
  -e WAZUH_SVC_USER="$(grep -E '^WAZUH_SVC_USER=' .env | cut -d= -f2-)" -e WAZUH_SVC_PASSWORD="$(grep -E '^WAZUH_SVC_PASSWORD=' .env | cut -d= -f2-)" \
  -e OLLAMA_BASE_URL="${OLLAMA_BASE_URL:-http://127.0.0.1:11434}" -e LLM_MODEL -e LLM_CONTEXT_LENGTH -e LLM_THINK -e LLM_NUM_PREDICT -e LLM_OUTPUT_LANG -e LLM_TIMEOUT \
  -e PYTHONDONTWRITEBYTECODE=1 -v "$PWD/triage-agent:/app:ro" -v "$PWD/triage-agent/bench/results:/out" \
  -v "$PWD/certs/wazuh/root-ca.pem:/certs/root-ca.pem:ro" -v "$PWD/detection/corpus:/corpus:ro" -w /app python:3.12.14-slim-bookworm "$@"
