#!/usr/bin/env bash
# Génère .env depuis .env.example (secrets aléatoires) puis rend les fichiers de config
# qui embarquent des secrets. Idempotent : refuse d'écraser un .env existant.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

# Secrets Wazuh : la politique de mots de passe exige majuscule, minuscule, chiffre et symbole.
# On ajoute donc un suffixe fixe au secret aléatoire.
WAZUH_COMPLEX_VARS="INDEXER_PASSWORD DASHBOARD_PASSWORD API_PASSWORD WAZUH_SVC_PASSWORD"

gen_secret() {
  openssl rand -base64 24 | tr -d '/+=' | cut -c1-24
}

# Secrets applicatifs (clés de signature, de chiffrement) : 256 bits minimum, soit 64 caractères hexadécimaux.
# Play Framework refuse un secret plus court avec HS256 (TheHive).
HEX_VARS="THEHIVE_SECRET_KEY SHUFFLE_ENCRYPTION_MODIFIER"
gen_hex_secret() {
  openssl rand -hex 32
}

# Secrets soumis à une politique de complexité (Wazuh, OpenSearch de Shuffle)
COMPLEX_VARS="$WAZUH_COMPLEX_VARS SHUFFLE_OPENSEARCH_PASSWORD"

# Sans .env : copie complète de .env.example. Avec .env : seules les variables absentes sont
# ajoutées en fin de fichier, les valeurs existantes (secrets, IP LAN) ne sont jamais modifiées.
if [ -f .env ]; then
  echo "[=] .env existe déjà : ajout des seules variables manquantes."
  MODE=append
else
  echo "[+] Génération de .env"
  : > .env
  MODE=create
fi

while IFS= read -r line || [ -n "$line" ]; do
  if [[ "$line" =~ ^([A-Z0-9_]+)=(.*)$ ]]; then
    name="${BASH_REMATCH[1]}"
    if [ "$MODE" = append ] && grep -qE "^${name}=" .env; then
      continue
    fi
    if [ "${BASH_REMATCH[2]}" = "CHANGE_ME" ]; then
      if [[ " $HEX_VARS " == *" $name "* ]]; then
        value="$(gen_hex_secret)"
      else
        value="$(gen_secret)"
        if [[ " $COMPLEX_VARS " == *" $name "* ]]; then
          value="${value}.Aa1-"
        fi
      fi
      line="${name}=${value}"
    fi
    printf '%s\n' "$line" >> .env
    [ "$MODE" = append ] && echo "[+] Variable ajoutée : $name"
  elif [ "$MODE" = create ]; then
    printf '%s\n' "$line" >> .env
  fi
done < .env.example
chmod 600 .env

# get_var <NOM> : lit une valeur dans .env
get_var() {
  grep -E "^$1=" .env | head -1 | cut -d= -f2-
}

# bcrypt_hash <mot de passe> : hash bcrypt (coût 12) via la libc, sans conteneur
bcrypt_hash() {
  PW="$1" python3 -W ignore -c \
    'import crypt,os; print(crypt.crypt(os.environ["PW"], crypt.mksalt(crypt.METHOD_BLOWFISH, rounds=2**12)))'
}

# render <template> <sortie> <MARQUEUR=valeur>... : remplace les marqueurs (valeurs sans '|' ni '&')
render() {
  local tpl="$1" out="$2"; shift 2
  cp "$tpl" "$out"
  local kv
  for kv in "$@"; do
    python3 - "$out" "${kv%%=*}" "${kv#*=}" <<'EOF'
import sys
path, key, val = sys.argv[1:4]
s = open(path).read().replace(key, val)
open(path, "w").write(s)
EOF
  done
  chmod 600 "$out"
  echo "[+] Rendu : $out"
}

# internal_users.yml déclare en dur les comptes "admin" et "kibanaserver" : les noms de .env doivent correspondre
if [ "$(get_var INDEXER_USERNAME)" != "admin" ] || [ "$(get_var DASHBOARD_USERNAME)" != "kibanaserver" ]; then
  echo "[!] INDEXER_USERNAME doit valoir admin et DASHBOARD_USERNAME kibanaserver (comptes de internal_users.yml)." >&2
  exit 1
fi

# Wazuh : hash bcrypt de l'admin indexer et de kibanaserver, mot de passe de l'API pour le dashboard
render wazuh/config/wazuh_indexer/internal_users.yml.template wazuh/config/wazuh_indexer/internal_users.yml \
  "__ADMIN_HASH__=$(bcrypt_hash "$(get_var INDEXER_PASSWORD)")" \
  "__KIBANASERVER_HASH__=$(bcrypt_hash "$(get_var DASHBOARD_PASSWORD)")"
render wazuh/config/wazuh_dashboard/wazuh.yml.template wazuh/config/wazuh_dashboard/wazuh.yml \
  "__API_USERNAME__=$(get_var API_USERNAME)" \
  "__API_PASSWORD__=$(get_var API_PASSWORD)"

# TheHive : mot de passe Elasticsearch et clé secrète de l'application
render thehive/config/index.conf.template thehive/config/index.conf \
  "__ES_PASSWORD__=$(get_var THEHIVE_ELASTICSEARCH_PASSWORD)"
render thehive/config/secret.conf.template thehive/config/secret.conf \
  "__SECRET_KEY__=$(get_var THEHIVE_SECRET_KEY)"

echo "Terminé. Renseignez SOC_AGENT_BIND_IP dans .env (valeur actuelle : $(get_var SOC_AGENT_BIND_IP))."
