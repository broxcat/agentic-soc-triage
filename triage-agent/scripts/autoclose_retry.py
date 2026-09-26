#!/usr/bin/env python3
"""Relance d'une alerte en mode autoclose : retire les tags qui bloquent le poller (seen, failed, error, attempt=N et les tags de non-action), pour qu'il la reprenne
au prochain passage (<= TRIAGE_POLL_S). NE FERME RIEN et n'utilise que le client TheHive de production (aucune méthode de clôture). Une alerte déjà fermée/importée est refusée :
svc-llm ne peut pas la rouvrir (403), elle doit d'abord être rouverte par un humain dans TheHive.
Usage (dans le conteneur, qui porte la clé et l'URL) : docker exec triage-agent python /app/scripts/autoclose_retry.py '~82170032' ['~41455656' ...]
Code de sortie : 0 si toutes relancées, 1 sinon."""
import sys

sys.path.insert(0, '/app')
from triage_agent.autoclose import CLOSED_STAGES, RETRY_TAGS                       # noqa: E402  (constantes seulement)
from triage_agent.thehive import ALERT_ID_RE, TheHiveClient, TheHiveError          # noqa: E402


def retry(th, tid, assignee=None):
    """(ok, message)."""
    if not ALERT_ID_RE.match(tid or ''):
        return False, f'{tid}: identifiant d\'alerte TheHive invalide (attendu ~123456)'
    try:
        a = th.get_alert(tid)
    except TheHiveError as e:
        return False, f'{tid}: lecture impossible ({e})'
    if a.get('stage') in CLOSED_STAGES:
        return False, f"{tid}: REFUSÉE, l'alerte est déjà fermée (statut {a.get('status')}). svc-llm ne peut pas la rouvrir : rouvre-la dans TheHive avec un compte humain, puis relance."
    before = a.get('tags') or []
    try:
        after = th.set_tags(tid, [], remove_prefixes=RETRY_TAGS)
    except TheHiveError as e:
        return False, f'{tid}: écriture des tags impossible ({e})'
    removed = [t for t in before if t not in after]
    note = '' if not assignee or a.get('assignee') == assignee else f" ATTENTION : non assignée à {assignee} (assignée à {a.get('assignee')}), le poller l'ignorera tant qu'elle ne l'est pas."
    return True, f"{tid}: relancée ; tags retirés : {', '.join(removed) or 'aucun (déjà éligible)'}.{note}"


def main(argv):
    import os
    if not argv:
        print(__doc__); return 1
    th, ok = TheHiveClient(), True
    for tid in argv:
        good, msg = retry(th, tid, os.environ.get('TRIAGE_ASSIGNEE'))
        print(msg); ok = ok and good
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
