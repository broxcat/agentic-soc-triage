#!/usr/bin/env bash
# Pont Ollama (hôte) -> réseau soc_backbone, réservé à soc_backbone. NON installé par défaut : simulation, sauf --apply.
#
# Pourquoi : Ollama tourne sur l'hôte (GPU ROCm) et n'écoute que sur 127.0.0.1:11434, donc injoignable depuis un conteneur. L'écouter sur 0.0.0.0
# est exclu (UFW inactif, INPUT en ACCEPT : toute la LAN et Tailscale y accéderaient, sans authentification). Solution testée le 24/09 :
#   1. ollama-bridge.socket  : écoute sur l'IP de la passerelle de soc_backbone (FreeBind : n'exige pas que l'IP existe déjà au démarrage) ;
#   2. ollama-bridge.service : systemd-socket-proxyd -> 127.0.0.1:11434 (Ollama n'est PAS modifié : ses autres clients locaux ne changent pas) ;
#   3. ollama-bridge-fw.service : règle INPUT qui n'autorise que le sous-réseau de soc_backbone (sinon wazuh_net, shuffle_net, le bridge par défaut
#      et les autres projets Docker de l'hôte y accéderaient aussi : constaté). Règle marquée « soc-ai-agentic:ollama-bridge ».
# IP et sous-réseau sont lus dans Docker à l'exécution (soc_backbone n'a pas de sous-réseau imposé : Docker l'a choisi, 172.18.0.0/16 au 24/09).
# Usage : install-ollama-bridge.sh            simulation (affiche les unités, ne change rien)
#         sudo install-ollama-bridge.sh --apply       installe et démarre
#         sudo install-ollama-bridge.sh --uninstall   arrête et supprime
set -euo pipefail
MODE="${1:-dry-run}"
UNIT_DIR=/etc/systemd/system
TAG="soc-ai-agentic:ollama-bridge"
GW="$(docker network inspect soc_backbone -f '{{range .IPAM.Config}}{{.Gateway}}{{end}}')"
SUB="$(docker network inspect soc_backbone -f '{{range .IPAM.Config}}{{.Subnet}}{{end}}')"
[ -n "$GW" ] && [ -n "$SUB" ] || { echo "soc_backbone introuvable" >&2; exit 1; }

socket_unit() { cat <<U
[Unit]
Description=Ollama bridge socket ($GW:11434, reserve au reseau soc_backbone)
# Correctif du 25/09 (constaté au redémarrage réel : « sockets.target: Found ordering cycle on ollama-bridge.socket/start » -> le socket n'était PAS démarré,
# donc l'agent de triage n'atteignait plus Ollama). Cause : docker.service est ordonné APRÈS sockets.target ; un socket placé dans sockets.target ET ordonné
# après docker.service (ou après le service de pare-feu, lui-même après docker) forme un cycle. Donc : hors sockets.target (DefaultDependencies=no,
# WantedBy=multi-user.target), ordonné après docker et après la règle de pare-feu.
DefaultDependencies=no
After=network.target docker.service ollama-bridge-fw.service
Wants=ollama-bridge-fw.service

[Socket]
ListenStream=$GW:11434
FreeBind=yes

[Install]
WantedBy=multi-user.target
U
}
service_unit() { cat <<U
[Unit]
Description=Ollama bridge proxy ($GW:11434 -> 127.0.0.1:11434)
Requires=ollama-bridge.socket
After=ollama-bridge.socket ollama.service

[Service]
ExecStart=/usr/lib/systemd/systemd-socket-proxyd 127.0.0.1:11434
DynamicUser=yes
PrivateTmp=yes
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
RestrictAddressFamilies=AF_INET AF_INET6
U
}
fw_unit() { cat <<U
[Unit]
Description=Ollama bridge firewall (INPUT : seul $SUB atteint $GW:11434)
After=docker.service
Before=ollama-bridge.socket

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh -c 'iptables -C INPUT -p tcp -d $GW --dport 11434 ! -s $SUB -m comment --comment "$TAG" -j DROP 2>/dev/null || iptables -I INPUT 1 -p tcp -d $GW --dport 11434 ! -s $SUB -m comment --comment "$TAG" -j DROP'
ExecStop=/bin/sh -c 'iptables -D INPUT -p tcp -d $GW --dport 11434 ! -s $SUB -m comment --comment "$TAG" -j DROP 2>/dev/null || true'

[Install]
WantedBy=multi-user.target
U
}

case "$MODE" in
  dry-run)
    echo "== SIMULATION (rien n'est installé). Passerelle=$GW sous-réseau=$SUB"
    for u in socket service fw; do echo; echo "--- ${UNIT_DIR}/ollama-bridge$([ $u = socket ] && echo .socket || ([ $u = service ] && echo .service || echo -fw.service))"; ${u}_unit; done
    echo; echo "Pour installer : sudo $0 --apply" ;;
  --apply)
    [ "$(id -u)" = 0 ] || { echo "root requis (sudo)" >&2; exit 1; }
    socket_unit > $UNIT_DIR/ollama-bridge.socket; service_unit > $UNIT_DIR/ollama-bridge.service; fw_unit > $UNIT_DIR/ollama-bridge-fw.service
    systemctl daemon-reload
    systemctl enable --now ollama-bridge-fw.service ollama-bridge.socket
    echo "[+] installé : $GW:11434 -> 127.0.0.1:11434, réservé à $SUB" ;;
  --uninstall)
    [ "$(id -u)" = 0 ] || { echo "root requis (sudo)" >&2; exit 1; }
    systemctl disable --now ollama-bridge.socket ollama-bridge.service ollama-bridge-fw.service 2>/dev/null || true
    rm -f $UNIT_DIR/ollama-bridge.socket $UNIT_DIR/ollama-bridge.service $UNIT_DIR/ollama-bridge-fw.service
    systemctl daemon-reload; echo "[-] désinstallé" ;;
  *) echo "usage : $0 [--apply|--uninstall]" >&2; exit 2 ;;
esac
