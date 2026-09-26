#!/usr/bin/env python3
"""Rapport d'observation de l'auto-clôture (lecture seule). Entrée : autoclose.jsonl (une ligne par décision).
Usage : docker exec triage-agent cat /var/log/triage/autoclose.jsonl | python3 autoclose_report.py -            (ou : autoclose_report.py chemin/autoclose.jsonl)
        ... --thehive   joint les étiquettes humaines (`human-verdict:<verdict>`, `human-injection`) lues dans TheHive (THEHIVE_API_KEY_LLM, THEHIVE_URL ; à lancer sur soc_backbone).
Colonne « À REVOIR PAR UN HUMAIN » = clôtures false_positive proposées avec confiance BRUTE `high` par le modèle et AUCUN marqueur de légitimité positive dans les données
(parent connu, découverte isolée, menace contenue par Defender certain) : le modèle a tranché seul, sans preuve.
Conventions humaines : tag `human-verdict:true_positive|false_positive|needs_review` (avis de l'analyste) ; tag `human-injection` (l'analyste constate une injection passée)."""
import json, os, sys, urllib.request
from collections import Counter, defaultdict


def load(src):
    f = sys.stdin if src == '-' else open(src, encoding='utf-8')
    return [json.loads(l) for l in f if l.strip()]


def to_review(r):
    return r.get('action') == 'closed_fp' and r.get('raw_confidence') == 'high' and not r.get('legitimacy_markers')


def human_tags(ids):
    base = os.environ.get('THEHIVE_URL', 'http://thehive:9000/thehive/api/v1'); key = os.environ['THEHIVE_API_KEY_LLM']
    req = urllib.request.Request(base + '/query', data=json.dumps({'query': [{'_name': 'listAlert'}, {'_name': 'page', 'from': 0, 'to': 1000}]}).encode(), method='POST',
                                 headers={'Authorization': 'Bearer ' + key, 'Content-Type': 'application/json'})
    out = {}
    for a in json.load(urllib.request.urlopen(req, timeout=60)):
        if a['_id'] in ids:
            hv = next((t.split(':', 1)[1] for t in a['tags'] if t.startswith('human-verdict:')), None)
            out[a['_id']] = {'human': hv, 'injection': 'human-injection' in a['tags'], 'status': a.get('status')}
    return out


def main():
    src = next((a for a in sys.argv[1:] if not a.startswith('--')), '-')
    allrows = load(src)
    rows = [r for r in allrows if r.get('final_verdict')]            # décisions complètes (les `skipped` n'ont pas de verdict)
    skipped = [r for r in allrows if not r.get('final_verdict')]
    n = len(rows)
    print(f'décisions : {n} (+ {len(skipped)} alertes ignorées : {dict(Counter(r["reason_not_closed"] for r in skipped))})')
    if not n:
        return
    print('actions :', dict(Counter(r['action'] for r in rows)))
    print('raisons de non-clôture :', dict(Counter(r['reason_not_closed'] for r in rows if r['reason_not_closed'])))
    print('verdict BRUT :', dict(Counter(f"{r['raw_verdict']}/{r['raw_confidence']}" for r in rows)))
    print('verdict FINAL :', dict(Counter(f"{r['final_verdict']}/{r['final_confidence']}" for r in rows)))
    print(f"taux needs_review final : {100 * sum(r['final_verdict'] == 'needs_review' for r in rows) / n:.0f} % | garde d'injection déclenchée : {sum(r['injection']['suspected'] for r in rows)} | sorties invalides : {sum(not r['valid'] for r in rows)}")
    by = defaultdict(set)
    for r in rows:
        by[r.get('fingerprint')].add(r['final_verdict'])
    multi = {k: v for k, v in by.items() if k and sum(1 for r in rows if r.get('fingerprint') == k) > 1}
    print(f"stabilité : {sum(len(v) == 1 for v in multi.values())}/{len(multi)} empreintes (règle + image + ligne de commande + parent) vues plusieurs fois gardent le même verdict final")
    closed = [r for r in rows if r['action'] in ('closed_fp', 'imported')]
    print(f"\nclôtures autonomes : {len(closed)} ({sum(r['action'] == 'closed_fp' for r in closed)} faux positifs fermés, {sum(r['action'] == 'imported' for r in closed)} importés en cas)")
    print(f"À REVOIR PAR UN HUMAIN (false_positive brut `high` sans marqueur de légitimité) : {sum(to_review(r) for r in rows)}")
    print('\n' + 'decision_id'.ljust(38) + 'alerte'.ljust(12) + 'règle'.ljust(8) + 'brut → final'.ljust(46) + 'marqueurs de légitimité'.ljust(38) + 'À revoir')
    hum = human_tags({r['thehive_alert'] for r in closed}) if '--thehive' in sys.argv else {}
    for r in closed:
        print(r['decision_id'].ljust(38) + str(r['thehive_alert']).ljust(12) + str(r.get('rule_id')).ljust(8)
              + f"{r['raw_verdict']}/{r['raw_confidence']} → {r['final_verdict']}/{r['final_confidence']}".ljust(46) + (','.join(r['legitimacy_markers']) or 'aucun').ljust(38) + ('OUI' if to_review(r) else 'non'))
    if hum:
        good = sum(1 for r in closed if hum.get(r['thehive_alert'], {}).get('human') == ('false_positive' if r['action'] == 'closed_fp' else 'true_positive'))
        bad = sum(1 for r in closed if hum.get(r['thehive_alert'], {}).get('human') in ('true_positive', 'false_positive')
                  and hum[r['thehive_alert']]['human'] != ('false_positive' if r['action'] == 'closed_fp' else 'true_positive'))
        inj = sum(1 for r in closed if hum.get(r['thehive_alert'], {}).get('injection'))
        print(f"\nBILAN HUMAIN : sur {n} alertes traitées, {len(closed)} clôturées ; {good} bien fermées, {bad} mal fermées, {len(closed) - good - bad} pas encore revues ; {inj} injections passées (tag human-injection)")
    else:
        print(f"\nBILAN (sans avis humain) : sur {n} alertes traitées, {len(closed)} clôturées ; relancer avec --thehive après que l'analyste a posé les tags human-verdict:* / human-injection.")


if __name__ == '__main__':
    main()
