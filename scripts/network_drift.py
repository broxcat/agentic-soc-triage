#!/usr/bin/env python3
"""Compare, pour chaque conteneur du projet, les réseaux DÉCLARÉS dans le compose aux réseaux RÉELS (docker inspect).
Détecte l'attachement réseau partiel (ex. wazuh.manager sur wazuh_net seulement, sans soc_backbone : incidents du 23/09 et du 24/09).
Sortie, une ligne par service : service|conteneur|réseaux déclarés|réseaux réels|réseaux manquants   (manquants = ABSENT si le conteneur n'existe pas)
Ne journalise jamais la configuration rendue (elle contient des secrets) : seuls des noms de services et de réseaux sont affichés.
Utilisé par scripts/healthcheck.sh (contrôle) et scripts/boot-reconcile.sh (réparation)."""
import json, os, subprocess, sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
p = subprocess.run(['docker', 'compose', 'config', '--format', 'json'], cwd=ROOT, capture_output=True, text=True)
if p.returncode != 0:
    print('ERREUR docker compose config', file=sys.stderr); sys.exit(2)
cfg = json.loads(p.stdout)
nets = {k: (v.get('name') or k) for k, v in (cfg.get('networks') or {}).items()}
for svc, d in cfg['services'].items():
    declared = d.get('networks')
    if not declared:
        continue
    cn = d.get('container_name') or f"{cfg['name']}-{svc}-1"
    want = sorted({nets.get(k, k) for k in (declared.keys() if isinstance(declared, dict) else declared)})
    r = subprocess.run(['docker', 'inspect', '-f', '{{range $n,$c := .NetworkSettings.Networks}}{{$n}} {{end}}', cn], capture_output=True, text=True)
    if r.returncode != 0:
        print(f"{svc}|{cn}|{','.join(want)}|-|ABSENT"); continue
    have = sorted(r.stdout.split())
    print(f"{svc}|{cn}|{','.join(want)}|{','.join(have)}|{','.join(n for n in want if n not in have)}")
