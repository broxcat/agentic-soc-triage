#!/usr/bin/env bash
# Restreint l'accès ENTRANT aux services web publiés (wazuh.dashboard, thehive-nginx, shuffle-frontend) et aux
# ports agents Wazuh (wazuh.manager, 1514/1515) au sous-réseau du lab et à Tailscale, via la chaîne DOCKER-USER.
#
# NE PAS FAIRE (v1, 22/09, retirée) : filtrer sur les ports internes (443, 5601) sans restreindre la
# destination. DOCKER-USER voit AUSSI le trafic SORTANT des conteneurs vers Internet (majoritairement en 443 :
# flux de vulnérabilités Wazuh, appels sortants de Shuffle vers GitHub...), dont la source (IP d'un conteneur)
# ne matche aucune règle ACCEPT et tombait dans le DROP final.
# INCIDENT CONFIRMÉ le 22/09 19:33-19:49 CEST : shuffle-backend a échoué à joindre raw.githubusercontent.com
# ("i/o timeout") et un "Docker build" a échoué pendant cette fenêtre.
#
# CORRECTIF v2 : filtrer sur l'IP de DESTINATION (celle du conteneur ciblé) en plus du port. Le trafic sortant a
# pour destination un site externe, jamais l'IP d'un de nos conteneurs.
#
# NE PAS FAIRE (v2 initiale, même exécution) : nettoyer les IP obsolètes en ne filtrant que par port. thehive-nginx
# et shuffle-frontend partagent le port interne 443 : un nettoyage scopé "par port" a supprimé à tort les règles
# de thehive-nginx en les prenant pour une ancienne IP de shuffle-frontend.
#
# v3 : les IP actuelles de tous les services sont résolues d'abord ; une règle n'est obsolète que si sa
# destination ne correspond plus à l'IP actuelle DE SON PROPRE conteneur (comparaison scopée par conteneur, pas
# globale : deux conteneurs peuvent légitimement partager un port).
#
# v4 (portée) : cette machine héberge d'autres projets Docker (ex. hunthethreat). Pour ne JAMAIS toucher aux
# règles d'un autre projet même s'il publie un jour sur l'un de ces ports, chaque règle porte
# `-m comment --comment "soc-ai-agentic:<conteneur>"`. Le nettoyage ne lit que les règles portant ce commentaire.
#
# v5 (23/09) : ajout de wazuh.manager (ports 1514 et 1515, agents Wazuh — host port == port interne, pas de piège
# DNAT ici). Un conteneur peut désormais avoir plusieurs ports (SERVICES["conteneur"]="réseau port1 port2 ...").
# wazuh.manager est sur DEUX réseaux Docker (wazuh_net et soc_backbone) : il faut préciser lequel, sinon
# `docker inspect` concatène les deux IP sans séparateur. Le DNAT des ports 1514/1515 cible son IP sur
# soc_backbone (vérifié : `iptables -t nat -L DOCKER` montre "to:172.18.0.5:1514", le sous-réseau soc_backbone).
#
# Idempotent (vérifie avec -C avant chaque -A).
set -euo pipefail

LAN="192.168.0.0/24"
TAILSCALE="100.64.0.0/10"
TAG="soc-ai-agentic"   # préfixe du commentaire : périmètre exact de ce que ce script a le droit de toucher

# resolve_ip <conteneur> <réseau> : IP du conteneur sur CE réseau Docker précis (un conteneur peut en avoir plusieurs)
resolve_ip() { docker inspect -f "{{(index .NetworkSettings.Networks \"$2\").IPAddress}}" "$1" 2>/dev/null || true; }

declare -A SERVICES=(
  [wazuh.dashboard]="wazuh_net 5601"
  [thehive-nginx]="thehive_net 443"
  [shuffle-frontend]="shuffle_net 443"
  [wazuh.manager]="soc_backbone 1514 1515"
)

# 1. Nettoyage : pour CHACUN de nos conteneurs connus et CHACUN de ses ports, on ne regarde QUE les règles
# portant SON commentaire (jamais une règle d'un autre projet, même sur le même port). Parmi celles-ci, on retire
# celles dont l'IP de destination n'est plus l'IP actuelle du conteneur.
for container in "${!SERVICES[@]}"; do
  read -r net ports <<< "${SERVICES[$container]}"
  cur_ip="$(resolve_ip "$container" "$net")"
  [ -z "$cur_ip" ] && continue   # traité au point 2 (avertissement explicite)
  for port in $ports; do
    while read -r old_ip; do
      if [ -z "$old_ip" ] || [ "$old_ip" = "$cur_ip" ]; then
        continue
      fi
      iptables -D DOCKER-USER -p tcp --dport "$port" -d "$old_ip" -s "$LAN" -m comment --comment "$TAG:$container" -j ACCEPT 2>/dev/null || true
      iptables -D DOCKER-USER -p tcp --dport "$port" -d "$old_ip" -s "$TAILSCALE" -m comment --comment "$TAG:$container" -j ACCEPT 2>/dev/null || true
      iptables -D DOCKER-USER -p tcp --dport "$port" -d "$old_ip" -m comment --comment "$TAG:$container" -j DROP 2>/dev/null || true
      echo "[~] $container : règle pour l'IP obsolète $old_ip retirée sur le port $port (nouvelle IP : $cur_ip)"
    done < <(iptables -S DOCKER-USER 2>/dev/null | grep -- "--dport $port " | grep -- "--comment \"${TAG}:${container}\"" | \
      grep -oE '\-d [0-9.]+/32' | cut -d' ' -f2 | cut -d/ -f1 | sort -u)
  done
done

# 2. Ajout des règles actuelles (une par service et par port), marquées du commentaire de portée
for container in "${!SERVICES[@]}"; do
  read -r net ports <<< "${SERVICES[$container]}"
  ip="$(resolve_ip "$container" "$net")"
  if [ -z "$ip" ]; then
    echo "[!] $container : IP introuvable sur $net (conteneur arrêté ?), ignoré" >&2
    continue
  fi
  for port in $ports; do
    for args in "--dport $port -d $ip -s $LAN -j ACCEPT" "--dport $port -d $ip -s $TAILSCALE -j ACCEPT" "--dport $port -d $ip -j DROP"; do
      # shellcheck disable=SC2086
      if ! iptables -C DOCKER-USER -p tcp $args -m comment --comment "$TAG:$container" 2>/dev/null; then
        # shellcheck disable=SC2086
        iptables -A DOCKER-USER -p tcp $args -m comment --comment "$TAG:$container"
        echo "[+] $container ($ip:$port) : ajoutée -p tcp $args"
      else
        echo "[=] $container ($ip:$port) : déjà présente -p tcp $args"
      fi
    done
  done
done
