#!/usr/bin/env bash
# Réapplique automatiquement scripts/apply-docker-user-fw.sh dès que l'un des 4 conteneurs surveillés
# (wazuh.dashboard, thehive-nginx, shuffle-frontend, wazuh.manager) redémarre — corrige la fragilité des IP
# dynamiques : un conteneur recréé peut recevoir une nouvelle IP, ce qui périme les règles DOCKER-USER jusqu'à
# réapplication. wazuh.manager ajouté le 23/09 (ports agents 1514/1515). Processus long, prévu pour tourner sous
# systemd (voir soc-ai-agentic-docker-user-fw-watch.service).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

echo "[watch] surveillance de wazuh.dashboard, thehive-nginx, shuffle-frontend, wazuh.manager (événements 'start')"
docker events --filter 'event=start' \
  --filter 'container=wazuh.dashboard' \
  --filter 'container=thehive-nginx' \
  --filter 'container=shuffle-frontend' \
  --filter 'container=wazuh.manager' \
  --format '{{.Actor.Attributes.name}}' |
while read -r name; do
  echo "[watch] $name démarré : réapplication de apply-docker-user-fw.sh"
  if ! bash "$ROOT/scripts/apply-docker-user-fw.sh"; then
    echo "[watch] ÉCHEC de la réapplication après le démarrage de $name" >&2
  fi
done
