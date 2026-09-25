#!/usr/bin/env bash
# Installe l'unité systemd soc-ai-agentic-compose-up.service (réconciliation au démarrage, voir scripts/boot-reconcile.sh).
# Même convention que soc-ai-agentic-docker-user-fw.service : unité dans /etc/systemd/system, script dans le dépôt.
# Usage : install-boot-reconcile.sh            simulation : affiche l'unité, ne change rien
#         sudo install-boot-reconcile.sh --apply       installe et active (ne lance PAS la réconciliation tout de suite)
#         sudo install-boot-reconcile.sh --uninstall   désactive et supprime
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
UNIT=/etc/systemd/system/soc-ai-agentic-compose-up.service
unit() { cat <<U
[Unit]
Description=SOC AI Agentic - au demarrage : attend l'IP LAN, docker compose up -d, repare l'attachement reseau partiel
Documentation=file://$ROOT/docs/upstream-notes.md
After=docker.service network-online.target soc-ai-agentic-docker-user-fw.service
Wants=network-online.target
Requires=docker.service
PartOf=docker.service

[Service]
Type=oneshot
RemainAfterExit=yes
Environment=RECONCILE_WAIT_TIMEOUT=300
ExecStart=/usr/bin/bash $ROOT/scripts/boot-reconcile.sh
TimeoutStartSec=900

[Install]
WantedBy=multi-user.target
U
}
case "${1:-dry-run}" in
  dry-run) echo "== SIMULATION (rien n'est installé) : $UNIT"; echo; unit; echo; echo "Pour installer : sudo $0 --apply" ;;
  --apply)
    [ "$(id -u)" = 0 ] || { echo "root requis (sudo)" >&2; exit 1; }
    unit > "$UNIT"; systemctl daemon-reload; systemctl enable soc-ai-agentic-compose-up.service
    echo "[+] activée pour le prochain démarrage (non lancée maintenant : sudo systemctl start soc-ai-agentic-compose-up.service pour l'exécuter)" ;;
  --uninstall)
    [ "$(id -u)" = 0 ] || { echo "root requis (sudo)" >&2; exit 1; }
    systemctl disable soc-ai-agentic-compose-up.service 2>/dev/null || true; rm -f "$UNIT"; systemctl daemon-reload; echo "[-] désinstallée" ;;
  *) echo "usage : $0 [--apply|--uninstall]" >&2; exit 2 ;;
esac
