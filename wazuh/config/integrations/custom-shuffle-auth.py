#!/usr/bin/env python3
# Intégration Wazuh -> Shuffle AVEC AUTHENTIFICATION (SOC AI Agentic, phase 2B).
#
# Pourquoi : l'intégration fournie (shuffle.py) envoie des en-têtes figés et ne peut pas envoyer "Authorization", alors que le webhook Shuffle
# exige "Authorization: Bearer <SHUFFLE_WEBHOOK_TOKEN>" (rejet HTTP 401 sinon). Ce script reprend le format de message de shuffle.py
# (severity, pretext, title, text, rule_id, timestamp, id, all_fields) et ajoute l'en-tête.
#
# Appel par wazuh-integratord (bloc <integration><name>custom-shuffle-auth</name>...) :
#   custom-shuffle-auth <fichier_alerte.json> <api_key (ignorée)> <hook_url> [debug]
# Le token vient de la variable d'environnement SHUFFLE_WEBHOOK_TOKEN du conteneur (compose, depuis .env) : jamais dans ossec.conf,
# jamais journalisé. Sans token, AUCUNE requête n'est envoyée (pas de repli non authentifié).
# Codes de sortie : 0 ok ; 2 arguments ; 3 token absent ; 6 alerte introuvable ; 7 JSON invalide ; 8 échec d'envoi.
import html
import json
import os
import re
import sys
import time

try:
    import requests
except ModuleNotFoundError:
    print("No module 'requests' found")
    sys.exit(1)

pwd = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
LOG_FILE = f'{pwd}/logs/integrations.log'
TOKEN_ENV = 'SHUFFLE_WEBHOOK_TOKEN'
ATTEMPTS = 3          # nouvelles tentatives sur erreur réseau ou 5xx uniquement (pas sur 4xx : 401/400 ne se corrigent pas en réessayant)
TIMEOUT = 10


def log(msg):
    with open(LOG_FILE, 'a') as f:
        f.write(f'{time.strftime("%Y/%m/%d %H:%M:%S")} custom-shuffle-auth: {msg}\n')


def clean_title(t):
    """Le workflow Shuffle insère le titre tel quel dans un corps JSON : guillemets et caractères de contrôle le casseraient."""
    t = html.unescape(str(t))                                   # les champs eventchannel de Wazuh encodent & en &amp; (lisibilité du titre TheHive)
    t = re.sub(r'[\x00-\x1f\x7f]+', ' ', t).replace('\\"', "'").replace('"', "'")   # un guillemet échappé (backslash + guillemet) donne une seule apostrophe
    return t[:500]


def generate_msg(alert):
    level = alert['rule']['level']
    severity = 1 if level <= 4 else 2 if level <= 7 else 3      # même règle que shuffle.py
    return {
        'severity': severity,
        'pretext': 'WAZUH Alert',
        'title': clean_title(alert['rule'].get('description', 'N/A')),
        'text': alert.get('full_log'),
        'rule_id': alert['rule']['id'],
        'timestamp': alert['timestamp'],
        'id': alert['id'],
        'all_fields': alert,
    }


def main(args):
    if len(args) < 4:
        log('ERREUR arguments : attendu <alerte.json> <api_key> <hook_url>')
        sys.exit(2)
    alert_file, hook_url = args[1], args[3]
    debug = 'debug' in args[4:]
    token = os.environ.get(TOKEN_ENV, '').strip()
    if not token:
        log(f'ERREUR {TOKEN_ENV} absent de l\'environnement : aucune requête envoyée')
        sys.exit(3)
    try:
        with open(alert_file) as f:
            alert = json.load(f)
    except FileNotFoundError:
        log(f'ERREUR fichier d\'alerte introuvable : {alert_file}'); sys.exit(6)
    except json.decoder.JSONDecodeError as e:
        log(f'ERREUR JSON invalide dans {alert_file} : {e}'); sys.exit(7)

    msg = json.dumps(generate_msg(alert))
    headers = {'content-type': 'application/json', 'Accept-Charset': 'UTF-8', 'Authorization': f'Bearer {token}'}
    alert_id, rule_id = alert.get('id'), alert.get('rule', {}).get('id')
    for attempt in range(1, ATTEMPTS + 1):
        try:
            res = requests.post(hook_url, data=msg, headers=headers, timeout=TIMEOUT)
        except requests.RequestException as e:
            log(f'alerte {alert_id} (règle {rule_id}) essai {attempt}/{ATTEMPTS} : erreur réseau {type(e).__name__}')
        else:
            if res.status_code == 200:
                log(f'alerte {alert_id} (règle {rule_id}) envoyée : HTTP 200 {res.text[:120]}')
                return
            log(f'alerte {alert_id} (règle {rule_id}) essai {attempt}/{ATTEMPTS} : HTTP {res.status_code} {res.text[:120]}')
            if res.status_code < 500:
                break
        if attempt < ATTEMPTS:
            time.sleep(2 * attempt)
    log(f'ÉCHEC alerte {alert_id} (règle {rule_id}) non transmise à Shuffle')
    sys.exit(8)


if __name__ == '__main__':
    main(sys.argv)
