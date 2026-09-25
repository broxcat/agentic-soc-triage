#!/usr/bin/env bash
# Bootstrap : clone des dépôts upstream, sysctl, réseau soc_backbone.
# Idempotent : peut être relancé sans effet de bord.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# Versions validées (Wazuh et Shuffle : tags stables ; TheHive : branche par défaut)
WAZUH_TAG="v4.14.7"
SHUFFLE_TAG="v2.2.1"
THEHIVE_BRANCH="main"

# clone_repo <url> <ref> <destination>
clone_repo() {
  local url="$1" ref="$2" dest="$3"
  if [ -d "$dest/.git" ]; then
    echo "[=] $dest déjà cloné"
  else
    echo "[+] Clone $url ($ref) -> $dest"
    git clone --depth 1 -b "$ref" "$url" "$dest"
  fi
  echo "    -> $(basename "$(dirname "$dest")") : ref=$ref commit=$(git -C "$dest" rev-parse HEAD)"
}

clone_repo https://github.com/wazuh/wazuh-docker.git "$WAZUH_TAG" "$ROOT/wazuh/upstream"
clone_repo https://github.com/StrangeBeeCorp/docker.git "$THEHIVE_BRANCH" "$ROOT/thehive/upstream"
clone_repo https://github.com/Shuffle/Shuffle.git "$SHUFFLE_TAG" "$ROOT/shuffle/upstream"

# vm.max_map_count requis par les moteurs de recherche (nécessite sudo)
if [ "$(sysctl -n vm.max_map_count)" -lt 262144 ]; then
  echo "[+] sysctl vm.max_map_count=262144"
  sudo sysctl -w vm.max_map_count=262144
fi
if ! grep -qs '^vm.max_map_count=262144$' /etc/sysctl.d/99-soc.conf; then
  echo "[+] Persistance dans /etc/sysctl.d/99-soc.conf"
  echo "vm.max_map_count=262144" | sudo tee /etc/sysctl.d/99-soc.conf >/dev/null
fi

# Réseau partagé inter-stacks
if docker network inspect soc_backbone >/dev/null 2>&1; then
  echo "[=] Réseau soc_backbone déjà présent"
else
  echo "[+] Création du réseau soc_backbone"
  docker network create --driver bridge soc_backbone
fi

echo "Bootstrap terminé."
