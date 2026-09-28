#!/usr/bin/env python3
"""Rapport d'accord agent / humain (lecture seule). Convention de validation humaine : après examen, l'analyste ajoute UN tag `human-verdict:true_positive`, `human-verdict:false_positive`
ou `human-verdict:needs_review` à l'alerte TheHive (en plus de sa procédure de clôture habituelle). Ce script compare ce tag au verdict proposé (`ai-triage:verdict=`), par confiance ET par
verdict proposé. Objectif double : (a) mesurer la vraie qualité de l'agent contre le jugement d'un analyste, sur des alertes réelles ; (b) chaque alerte étiquetée est un exemple de vérité
terrain de plus pour une évaluation ou un fine-tuning futurs (aujourd'hui insuffisants : voir docs/upstream-notes.md §65-66).
Usage (depuis un conteneur de soc_backbone, clé svc-llm) :
  docker run --rm --network soc_backbone -e THEHIVE_API_KEY_LLM -v "$PWD/triage-agent/scripts:/s:ro" python:3.12.14-slim-bookworm python /s/agreement_report.py
Aucune écriture, aucune clôture : le script ne fait que lister les alertes."""
import json, os, urllib.request
from collections import Counter

BASE = os.environ.get('THEHIVE_URL', 'http://thehive:9000/thehive/api/v1')
KEY = os.environ['THEHIVE_API_KEY_LLM']


def query(q):
    req = urllib.request.Request(BASE + '/query', data=json.dumps({'query': q}).encode(), method='POST',
                                 headers={'Authorization': 'Bearer ' + KEY, 'Content-Type': 'application/json'})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)


def tag(tags, prefix):
    return next((t[len(prefix):] for t in tags if t.startswith(prefix)), None)


alerts = query([{'_name': 'listAlert'}, {'_name': 'page', 'from': 0, 'to': 1000}])
rows = [(tag(a['tags'], 'ai-triage:verdict='), tag(a['tags'], 'ai-triage:confidence='), tag(a['tags'], 'human-verdict:'), 'ai-triage:injection-suspected' in a['tags']) for a in alerts]
triaged = [r for r in rows if r[0]]
judged = [r for r in triaged if r[2]]
print(f'alertes : {len(alerts)} | triées par l\'agent : {len(triaged)} | validées par un humain (tag human-verdict) : {len(judged)} | injection suspectée : {sum(r[3] for r in rows)}')
print('verdicts proposés :', dict(Counter(r[0] for r in triaged)))
if judged:
    same = sum(r[0] == r[2] for r in judged)
    print(f'accord agent/humain : {same}/{len(judged)} ({100 * same / len(judged):.0f} %)')
    print('par confiance affichée :')
    for conf in ('high', 'medium', 'low'):
        c = [r for r in judged if r[1] == conf]
        if c: print(f'  {conf:6}: {sum(r[0] == r[2] for r in c)}/{len(c)} en accord')
    print('par verdict proposé :')
    for v in ('true_positive', 'false_positive', 'needs_review'):
        c = [r for r in judged if r[0] == v]
        if c: print(f'  {v:14}: {sum(r[0] == r[2] for r in c)}/{len(c)} en accord (l\'humain a confirmé ce verdict)')
    print('matrice (proposé -> humain) :', dict(Counter((r[0], r[2]) for r in judged)))
else:
    print('aucune alerte validée par un humain pour l\'instant (tag human-verdict:<verdict> à ajouter par l\'analyste).')
