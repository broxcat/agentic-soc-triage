#!/usr/bin/env python3
"""Rapport d'observation de l'auto-clôture (lecture seule). Entrée : autoclose.jsonl (une ligne par événement : running, décision, erreur).
Usage : docker exec triage-agent cat /var/log/triage/autoclose.jsonl | python3 autoclose_report.py -            (ou : autoclose_report.py chemin/autoclose.jsonl)
        ... --thehive   ajoute EN ATTENTE (alertes assignées à svc-llm sans `seen`/`failed`, lues dans TheHive) et les avis humains (`human-verdict:*`, `human-injection`)
                        (THEHIVE_API_KEY_LLM, THEHIVE_URL ; à lancer sur soc_backbone, par ex. via docker exec -i triage-agent python - < autoclose_report.py ... ).
Quatre catégories, sur le DERNIER état de chaque alerte (l'historique des passages est indiqué) :
  CLÔTURÉES AUTONOMES (closed / imported) | LAISSÉES OUVERTES (left_open / blocked, sous-triées par raison) | ÉCHECS (error : cause, essais) | EN ATTENTE / EN COURS.
« ÉCHEC » = le traitement n'a pas abouti (Ollama injoignable, indexer, TheHive, exception) : ce n'est PAS un avis du modèle. Un needs_review du modèle est « laissé ouvert ».
Colonne « À REVOIR PAR UN HUMAIN » = clôtures false_positive proposées avec confiance BRUTE `high` et AUCUN marqueur de légitimité positive (parent connu, découverte isolée, menace
contenue par Defender certain) : le modèle a tranché seul, sans preuve. Les anciennes lignes sans `status` sont interprétées à la lecture (le journal n'est jamais réécrit).
Conventions humaines : tag `human-verdict:true_positive|false_positive|needs_review` ; tag `human-injection` (injection passée constatée)."""
import json, os, sys, urllib.request
from collections import Counter, defaultdict

CLOSED_STAGES = ('Closed', 'Imported')
SEEN, FAILED = 'ai-autoclose:seen', 'ai-autoclose:failed'
LEFT_ORDER = [('needs_review', 'needs_review (le modèle a hésité)'), ('below_min_confidence', 'below_min_confidence'), ('injection_guard', 'blocked-injection (garde d\'injection)'), (None, 'autres')]


def load(src):
    f = sys.stdin if src == '-' else open(src, encoding='utf-8')
    return [json.loads(l) for l in f if l.strip()]


def infer(r):
    """Statut d'une ligne, y compris pour les lignes d'avant l'introduction du champ `status`."""
    if r.get('status'):
        return r['status'], r.get('error_kind')
    reason, inv = r.get('reason_not_closed'), (r.get('invalid_reason') or '')
    if r.get('action') == 'closed_fp':
        return 'closed', None
    if r.get('action') == 'imported':
        return 'imported', None
    if reason == 'thehive_error':
        return 'error', 'thehive_error'
    if inv.startswith('LLM unavailable'):
        return 'error', 'llm_unavailable'
    if inv.startswith('the Wazuh alert was not found'):
        return 'error', 'alert_not_found'
    if reason in ('injection_guard', 'sourceref_not_wazuh', 'pipeline_rejected'):
        return 'blocked', None
    return 'left_open', None


def to_review(r):
    return r.get('action') == 'closed_fp' and r.get('raw_confidence') == 'high' and not r.get('legitimacy_markers')


def thehive_alerts():
    base = os.environ.get('THEHIVE_URL', 'http://thehive:9000/thehive/api/v1'); key = os.environ['THEHIVE_API_KEY_LLM']
    req = urllib.request.Request(base + '/query', data=json.dumps({'query': [{'_name': 'listAlert'}, {'_name': 'page', 'from': 0, 'to': 1000}]}).encode(), method='POST',
                                 headers={'Authorization': 'Bearer ' + key, 'Content-Type': 'application/json'})
    return json.load(urllib.request.urlopen(req, timeout=60))


def human_tags(alerts, ids):
    out = {}
    for a in alerts:
        if a['_id'] in ids:
            hv = next((t.split(':', 1)[1] for t in a.get('tags', []) if t.startswith('human-verdict:')), None)
            out[a['_id']] = {'human': hv, 'injection': 'human-injection' in a.get('tags', [])}
    return out


def last_states(rows):
    """{alerte: (dernière ligne, statut, error_kind, nombre de lignes, séquence des statuts)} : le dernier état gagne, l'historique est conservé."""
    by = defaultdict(list)
    for r in sorted(rows, key=lambda r: r.get('epoch', 0)):
        if r.get('thehive_alert'):
            by[r['thehive_alert']].append(r)
    return {tid: (rs[-1], *infer(rs[-1]), len(rs), '>'.join(infer(x)[0] for x in rs)) for tid, rs in by.items()}


def verdict(r):
    return f"{r.get('raw_verdict') or '-'}/{r.get('raw_confidence') or '-'} → {r.get('final_verdict') or '-'}/{r.get('final_confidence') or '-'}"


def table(title, items, extra=None, note=None):
    print(f'\n=== {title} : {len(items)} ===' + (f'  ({note})' if note else ''))
    if not items:
        return
    head = 'alerte'.ljust(12) + 'règle'.ljust(8) + 'brut → final'.ljust(46) + 'action'.ljust(10) + 'statut'.ljust(11) + (extra[0] if extra else '')
    print(head)
    for tid, (r, st, kind, cnt, seq) in items:
        print(str(tid).ljust(12) + str(r.get('rule_id') or '-').ljust(8) + verdict(r).ljust(46) + str(r.get('action')).ljust(10) + st.ljust(11) + (extra[1](r, kind, cnt, seq) if extra else ''))


def main():
    src = next((a for a in sys.argv[1:] if not a.startswith('--')), '-')
    allrows = load(src)
    th = thehive_alerts() if '--thehive' in sys.argv else None
    st = last_states(allrows)
    dec = [r for r in allrows if r.get('final_verdict') and infer(r)[0] != 'error']                       # avis réels du modèle (hors pannes et hors `running`)
    print(f'lignes de journal : {len(allrows)} | alertes distinctes : {len(st)} | avis du modèle : {len(dec)}')

    closed = [(t, v) for t, v in st.items() if v[1] in ('closed', 'imported')]
    table('CLÔTURÉES AUTONOMES', closed, ('marqueurs de légitimité'.ljust(34) + 'À revoir', lambda r, k, c, s: (','.join(r.get('legitimacy_markers') or []) or 'aucun').ljust(34) + ('OUI' if to_review(r) else 'non')),
          f"{sum(v[0].get('action') == 'closed_fp' for _, v in closed)} faux positifs fermés, {sum(v[0].get('action') == 'imported' for _, v in closed)} importés en cas ; À REVOIR PAR UN HUMAIN : {sum(to_review(v[0]) for _, v in closed)}")

    left = [(t, v) for t, v in st.items() if v[1] in ('left_open', 'blocked')]
    print(f'\n=== LAISSÉES OUVERTES : {len(left)} ===')
    seen_ids = set()
    for reason, label in LEFT_ORDER:
        sub = [(t, v) for t, v in left if (v[0].get('reason_not_closed') == reason if reason else t not in seen_ids and v[0].get('reason_not_closed') not in ('needs_review', 'below_min_confidence', 'injection_guard'))]
        seen_ids.update(t for t, _ in sub)
        if sub:
            table('  ' + label, sub, ('raison', lambda r, k, c, s: str(r.get('reason_not_closed'))))

    err = [(t, v) for t, v in st.items() if v[1] == 'error']
    table('ÉCHECS (traitement non abouti, à relancer : scripts/autoclose_retry.py)', err,
          ('cause'.ljust(18) + 'essais'.ljust(9) + 'état'.ljust(24) + 'détail', lambda r, k, c, s: str(k).ljust(18) + f"{r.get('attempts', '?')}/{r.get('max_attempts', 3)}".ljust(9)
           + ('ABANDON (failed)' if r.get('final') else 'nouvel essai prévu' if r.get('attempts') else 'legacy').ljust(24) + str(r.get('error_detail') or r.get('invalid_reason') or '')[:70]))

    running = [(t, v) for t, v in st.items() if v[1] == 'running']
    table('EN COURS (dernière ligne = running ; reste affiché si le service a redémarré en plein traitement)', running)
    if th is not None:
        assignee = os.environ.get('TRIAGE_ASSIGNEE', 'svc-llm@soc-poc.local')
        busy = {t for t, v in st.items() if v[1] in ('running', 'error')}
        wait = [a for a in th if a.get('assignee') == assignee and a.get('stage') not in CLOSED_STAGES and SEEN not in a.get('tags', []) and FAILED not in a.get('tags', []) and a['_id'] not in busy]
        print(f'\n=== EN ATTENTE (assignées à {assignee}, non fermées, sans `seen`/`failed`, pas encore traitées) : {len(wait)} ===')
        for a in wait:
            print(str(a['_id']).ljust(12) + str(a.get('title', ''))[:80])
    else:
        print('\n=== EN ATTENTE : non calculable depuis le journal seul (relancer avec --thehive) ===')

    if dec:
        n = len(dec)
        print('\n--- statistiques sur les avis du modèle ---')
        print('verdict BRUT :', dict(Counter(f"{r['raw_verdict']}/{r['raw_confidence']}" for r in dec)))
        print('verdict FINAL :', dict(Counter(f"{r['final_verdict']}/{r['final_confidence']}" for r in dec)))
        print('raisons de non-clôture :', dict(Counter(r['reason_not_closed'] for r in dec if r.get('reason_not_closed'))))
        print(f"taux needs_review final : {100 * sum(r['final_verdict'] == 'needs_review' for r in dec) / n:.0f} % | garde d'injection déclenchée : {sum(r['injection']['suspected'] for r in dec)} | sorties invalides : {sum(not r['valid'] for r in dec)}")
        fp = defaultdict(set)
        for r in dec:
            fp[r.get('fingerprint')].add(r['final_verdict'])
        multi = {k: v for k, v in fp.items() if k and sum(1 for r in dec if r.get('fingerprint') == k) > 1}
        print(f"stabilité : {sum(len(v) == 1 for v in multi.values())}/{len(multi)} empreintes (règle + image + ligne de commande + parent) vues plusieurs fois gardent le même verdict final")
    print(f"\nERREURS DE TRAITEMENT : {Counter(v[2] for v in st.values() if v[1] == 'error') or 0}")
    if th is not None and closed:
        hum = human_tags(th, {t for t, _ in closed})
        want = lambda r: 'false_positive' if r['action'] == 'closed_fp' else 'true_positive'
        good = sum(1 for t, v in closed if hum.get(t, {}).get('human') == want(v[0]))
        bad = sum(1 for t, v in closed if hum.get(t, {}).get('human') in ('true_positive', 'false_positive') and hum[t]['human'] != want(v[0]))
        inj = sum(1 for t, _ in closed if hum.get(t, {}).get('injection'))
        print(f"BILAN HUMAIN : sur {len(st)} alertes traitées, {len(closed)} clôturées ; {good} bien fermées, {bad} mal fermées, {len(closed) - good - bad} pas encore revues ; {inj} injections passées (tag human-injection)")
    else:
        print(f"BILAN (sans avis humain) : sur {len(st)} alertes traitées, {len(closed)} clôturées ; relancer avec --thehive après que l'analyste a posé les tags human-verdict:* / human-injection.")


if __name__ == '__main__':
    main()
