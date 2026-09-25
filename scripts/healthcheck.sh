#!/usr/bin/env bash
# État de santé de tous les conteneurs du projet : conteneur | état | health | uptime | mémoire utilisée / limite.
# Contrôles finaux : aucun conteneur tenzir, aucun conteneur hors compose ne publie de port.
# Code de sortie 1 si un conteneur n'est pas running+healthy ou si un contrôle échoue.
set -uo pipefail

PROJECT="soc-ai-agentic"

# Conteneurs du projet, dans l'ordre alphabétique
mapfile -t NAMES < <(docker ps -a --filter "label=com.docker.compose.project=${PROJECT}" --format '{{.Names}}' | sort)
if [ "${#NAMES[@]}" -eq 0 ]; then
  echo "Aucun conteneur du projet ${PROJECT}." >&2
  exit 1
fi

# Mémoire : une seule passe docker stats, indexée par nom
declare -A MEM
while IFS='|' read -r name usage; do
  MEM["$name"]="$usage"
done < <(docker stats --no-stream --format '{{.Name}}|{{.MemUsage}}' 2>/dev/null)

# uptime <date ISO de démarrage> : durée lisible
uptime_of() {
  local start now secs
  start="$(date -d "$1" +%s 2>/dev/null)" || { echo "-"; return; }
  now="$(date +%s)"; secs=$((now - start))
  if   [ "$secs" -ge 86400 ]; then printf '%dj%02dh' $((secs/86400)) $((secs%86400/3600))
  elif [ "$secs" -ge 3600 ];  then printf '%dh%02dm' $((secs/3600)) $((secs%3600/60))
  elif [ "$secs" -ge 60 ];    then printf '%dm%02ds' $((secs/60)) $((secs%60))
  else printf '%ds' "$secs"; fi
}

FAILED=0
printf '%-24s %-10s %-10s %-9s %s\n' "CONTENEUR" "ETAT" "HEALTH" "UPTIME" "MÉMOIRE (utilisée / limite)"
printf '%-24s %-10s %-10s %-9s %s\n' "------------------------" "----------" "----------" "---------" "---------------------------"
for n in "${NAMES[@]}"; do
  state="$(docker inspect -f '{{.State.Status}}' "$n")"
  health="$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}n/a{{end}}' "$n")"
  up="-"
  [ "$state" = running ] && up="$(uptime_of "$(docker inspect -f '{{.State.StartedAt}}' "$n")")"
  mem="${MEM[$n]:--}"
  flag=""
  if [ "$state" != running ] || [ "$health" != healthy ]; then FAILED=1; flag="  <-- KO"; fi
  printf '%-24s %-10s %-10s %-9s %s%s\n' "$n" "$state" "$health" "$up" "$mem" "$flag"
done

echo
# Contrôle 1 : aucun conteneur tenzir (lancé par orborus si SHUFFLE_SKIP_PIPELINES n'est pas à true)
if docker ps -a --filter name=tenzir --format '{{.Names}}' | grep -q .; then
  echo "[ KO ] conteneur tenzir présent : $(docker ps -a --filter name=tenzir --format '{{.Names}}' | tr '\n' ' ')"
  FAILED=1
else
  echo "[ OK ] aucun conteneur tenzir"
fi

# Contrôle 2 : aucun conteneur hors compose ne publie de port
STRAY="$(docker ps --format '{{.Names}}|{{.Label "com.docker.compose.project"}}|{{.Ports}}' \
  | awk -F'|' -v p="$PROJECT" '$2 != p && $3 ~ /->/ {print $1" ("$3")"}')"
if [ -n "$STRAY" ]; then
  echo "[ KO ] conteneur(s) hors compose publiant un port : $STRAY"
  FAILED=1
else
  echo "[ OK ] aucun conteneur hors compose ne publie de port"
fi

# Contrôle 3 : les règles DOCKER-USER (scripts/apply-docker-user-fw.sh) ciblent bien l'IP ACTUELLE de chacun des
# services filtrés, SUR LEUR RÉSEAU DE RÉFÉRENCE (wazuh.manager est sur 2 réseaux : wazuh_net et soc_backbone ;
# le DNAT de ses ports agents cible son IP sur soc_backbone). Une IP différente = règles périmées après une
# recréation (voir docs/technical-guide-fr.md, "IP dynamiques"). Lecture d'iptables : nécessite root. Sans sudo, ce contrôle est
# signalé comme non vérifié (pas un échec).
if IPT_RULES="$(iptables -S DOCKER-USER 2>&1)"; then
  declare -A FW_SERVICES=(
    [wazuh.dashboard]="wazuh_net 5601"
    [thehive-nginx]="thehive_net 443"
    [shuffle-frontend]="shuffle_net 443"
    [wazuh.manager]="soc_backbone 1514 1515"
  )
  for c in "${!FW_SERVICES[@]}"; do
    read -r net ports <<< "${FW_SERVICES[$c]}"
    cur_ip="$(docker inspect -f "{{(index .NetworkSettings.Networks \"$net\").IPAddress}}" "$c" 2>/dev/null)"
    if [ -z "$cur_ip" ]; then
      echo "[ KO ] $c : IP introuvable sur $net (conteneur arrêté ?), impossible de vérifier DOCKER-USER"
      FAILED=1
      continue
    fi
    for port in $ports; do
      ruled_ips="$(echo "$IPT_RULES" | grep -- "--dport $port " | grep -- "--comment \"soc-ai-agentic:${c}\"" | grep -oE '\-d [0-9.]+/32' | cut -d' ' -f2 | cut -d/ -f1 | sort -u)"
      if [ -z "$ruled_ips" ]; then
        echo "[ KO ] $c : aucune règle DOCKER-USER trouvée pour le port $port (relancer scripts/apply-docker-user-fw.sh)"
        FAILED=1
      elif [ "$ruled_ips" = "$cur_ip" ]; then
        echo "[ OK ] $c : règles DOCKER-USER à jour (IP $cur_ip, port $port)"
      else
        echo "[ KO ] $c : IP actuelle $cur_ip, mais règles DOCKER-USER sur $(echo "$ruled_ips" | tr '\n' ' ') pour le port $port — relancer scripts/apply-docker-user-fw.sh"
        FAILED=1
      fi
    done
  done
else
  echo "[ .. ] Cohérence DOCKER-USER non vérifiée (relancer avec sudo pour ce contrôle)"
fi

# Contrôle 4 : rattachement réseau réel = réseaux déclarés dans le compose (scripts/network_drift.py). Détecte l'attachement partiel :
# wazuh.manager sur wazuh_net SEULEMENT (sans soc_backbone) casse l'intégration Wazuh -> Shuffle (incidents des 23 et 24/09). Ligne explicite pour
# wazuh.manager, puis un résumé pour les autres conteneurs (une ligne KO par conteneur en écart).
if DRIFT="$(python3 "$(dirname "${BASH_SOURCE[0]}")/network_drift.py" 2>/dev/null)" && [ -n "$DRIFT" ]; then
  total=0; okc=0
  while IFS='|' read -r _ cn want have missing; do
    [ -z "$cn" ] && continue
    total=$((total + 1))
    if [ -z "$missing" ]; then
      okc=$((okc + 1))
      [ "$cn" = "wazuh.manager" ] && echo "[ OK ] wazuh.manager : rattaché à ${have//,/ ET } (attendu : ${want//,/ ET })"
    else
      echo "[ KO ] réseaux ${cn} : manquant(s) ${missing//,/, } (attendu ${want//,/, } ; réel ${have//,/, }) : relancer scripts/boot-reconcile.sh"
      FAILED=1
    fi
  done <<< "$DRIFT"
  [ "$okc" = "$total" ] && echo "[ OK ] rattachement réseau conforme au compose : ${okc}/${total} conteneurs"
else
  echo "[ .. ] rattachement réseau non vérifié (docker compose config indisponible)"
fi

exit "$FAILED"
