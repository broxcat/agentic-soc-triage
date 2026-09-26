"""MODE EXPÉRIMENTAL DE LAB : clôture AUTONOME par le LLM, sans validation humaine. DÉSACTIVÉ par défaut (TRIAGE_AUTOCLOSE=0).

Exception documentée à la règle « l'agent propose, l'humain dispose » (CLAUDE.md), consentie par écrit par l'exploitant pour observer le comportement du modèle. RISQUE NOMMÉ : une
clôture autonome peut être TROMPÉE par une injection de prompt sémantique (les paraphrases qui passent la garde de motifs) sur les règles de niveau < 12 (R9 protège au-dessus) : une vraie
attaque peut être fermée en faux positif sans humain. La trace complète de chaque décision (autoclose.jsonl + commentaire TheHive) sert à le mesurer et à le corriger après coup.

Ce module n'est chargé et instancié que si le mode est activé : le client TheHive de production (`thehive.TheHiveClient`) n'a AUCUNE méthode de clôture, seule la sous-classe
`AutoCloseClient` ci-dessous en a. Déclencheur : alerte ASSIGNÉE à `svc-llm` (interrogation périodique de l'API ; vérifié sur TheHive 5.7.6). Actions (verdict FINAL, après R1-R9) :
  false_positive -> PATCH status=FalsePositive (+ summary)      true_positive -> import en cas (statut Imported ; le cas reste OUVERT ; exige manageAlert/import)
  needs_review / injection suspectée / sortie invalide / sous le seuil de confiance / plafond horaire atteint -> AUCUNE action.
`svc-llm` ne peut pas rouvrir une alerte (permission absente) : une clôture ne peut être défaite que par un humain.
"""
import collections
import datetime as dt
import json
import os
import re
import threading
import time
import uuid

from . import audit
from .decision import sanitize_text
from .thehive import ALERT_ID_RE, TheHiveClient, TheHiveError

CONF_ORDER = {'low': 0, 'medium': 1, 'high': 2}
SEEN = 'ai-autoclose:seen'
FAILED = 'ai-autoclose:failed'                                # 3 échecs de traitement : le poller n'y touche plus (relance manuelle : scripts/autoclose_retry.py)
ERROR = 'ai-autoclose:error'
ATTEMPT = 'ai-autoclose:attempt='                             # compteur d'essais en échec, durable (survit à un redémarrage)
RETRY_TAGS = (SEEN, FAILED, ERROR, ATTEMPT, 'ai-autoclose:no-action', 'ai-autoclose:blocked-injection', 'ai-autoclose:invalid-output', 'ai-autoclose:import-denied', 'ai-autoclose:skipped')
SOURCEREF_RE = re.compile(r'^wazuh-(\d{9,12}\.\d{1,12})$')
CLOSED_STAGES = ('Closed', 'Imported')


def enabled():
    return os.environ.get('TRIAGE_AUTOCLOSE', '0') == '1'


class Config:
    def __init__(self):
        self.poll_s = float(os.environ.get('TRIAGE_POLL_S', '15'))
        self.min_conf = os.environ.get('TRIAGE_AUTOCLOSE_MIN_CONF', 'low')
        self.max_per_hour = int(os.environ.get('TRIAGE_AUTOCLOSE_MAX_PER_HOUR', '30'))
        self.assignee = os.environ.get('TRIAGE_ASSIGNEE', 'svc-llm@soc-poc.local')
        self.journal = os.environ.get('AUTOCLOSE_LOG_FILE', '/var/log/triage/autoclose.jsonl')
        self.max_attempts = int(os.environ.get('TRIAGE_AUTOCLOSE_MAX_ATTEMPTS', '3'))
        self.retry_backoff_s = float(os.environ.get('TRIAGE_RETRY_BACKOFF_S', '30'))         # 30 s, 60 s, 120 s... entre deux essais d'une même alerte
        if self.min_conf not in CONF_ORDER:
            raise ValueError('TRIAGE_AUTOCLOSE_MIN_CONF doit valoir low, medium ou high')


class AutoCloseClient(TheHiveClient):
    """Client TheHive AVEC pouvoir de clôture. Instancié uniquement si TRIAGE_AUTOCLOSE=1."""

    def list_assigned(self, assignee):
        return self._call('POST', '/query', {'query': [{'_name': 'listAlert'}, {'_name': 'filter', '_field': 'assignee', '_value': assignee}, {'_name': 'page', 'from': 0, 'to': 200}]}) or []

    def close_false_positive(self, alert_id, summary):
        self._check(alert_id)
        self._call('PATCH', f'/alert/{alert_id}', {'status': 'FalsePositive', 'summary': summary})
        a = self.get_alert(alert_id)
        if a.get('status') != 'FalsePositive' or a.get('stage') != 'Closed':
            raise TheHiveError(f"alert not closed after PATCH (status={a.get('status')})")

    def import_as_case(self, alert_id):
        """Importe l'alerte dans un NOUVEAU cas (statut Imported). Le cas reste ouvert. Exige manageAlert/import (403 sinon)."""
        self._check(alert_id)
        r = self._call('POST', f'/alert/{alert_id}/case', {})
        return (r or {}).get('_id')

    def add_record(self, alert_id, text):
        """Trace de la décision : commentaire (manageComment) ou, à défaut, bloc de description."""
        try:
            self.add_comment(alert_id, text)
            return 'comment'
        except TheHiveError:
            desc = self.get_alert(alert_id).get('description') or ''
            self._call('PATCH', f'/alert/{alert_id}', {'description': desc.rstrip() + '\n\n=== AI AUTOCLOSE RECORD ===\n' + text + '\n=== END AI AUTOCLOSE RECORD ==='})
            return 'description block'


class Journal:
    """autoclose.jsonl : UNE ligne JSON par décision (y compris needs_review et refus), secrets masqués."""
    def __init__(self, path):
        self.path, self.lock = path, threading.Lock()

    def write(self, rec):
        line = audit.scrub(json.dumps(rec, ensure_ascii=False, default=str))
        with self.lock:
            os.makedirs(os.path.dirname(self.path) or '.', exist_ok=True)
            with open(self.path, 'a', encoding='utf-8') as f:
                f.write(line + '\n')
        print(json.dumps({'event': 'autoclose_decision', 'decision_id': rec.get('decision_id'), 'action': rec.get('action'), 'reason': rec.get('reason_not_closed')}), flush=True)

    def closures_since(self, since_epoch):
        n = []
        try:
            with open(self.path, encoding='utf-8') as f:
                for l in f:
                    r = json.loads(l)
                    if r.get('action') in ('closed_fp', 'imported') and r.get('epoch', 0) >= since_epoch:
                        n.append(r['epoch'])
        except (OSError, ValueError):
            pass
        return n


def failure_kind(dec):
    """Un `fallback` dû à une PANNE (Ollama injoignable, alerte absente de l'indexer) n'est pas un avis du modèle : c'est une erreur de traitement, à relancer.
    Une sortie du modèle non conforme au schéma (`invalid_output`) reste, elle, une réponse du modèle."""
    reason = (dec.get('reason') or '') if not dec.get('valid') else ''
    if reason.startswith('LLM unavailable'):
        return 'llm_unavailable'
    if reason.startswith('the Wazuh alert was not found'):
        return 'alert_not_found'
    return None


def exception_kind(exc):
    from .indexer import IndexerError
    return 'thehive_error' if isinstance(exc, TheHiveError) else 'indexer_error' if isinstance(exc, IndexerError) else 'exception'


def status_of(rec):
    """Statut d'une ligne de décision : closed | imported | left_open | blocked (aucune action par sécurité) | error."""
    if rec.get('action') == 'closed_fp':
        return 'closed'
    if rec.get('action') == 'imported':
        return 'imported'
    return 'blocked' if rec.get('reason_not_closed') in ('injection_guard', 'sourceref_not_wazuh', 'pipeline_rejected') else 'left_open'


def decide(dec, min_conf):
    """(action, raison_de_non_action). `dec` = décision FINALE (après politique)."""
    if (dec.get('trace') or {}).get('injection', {}).get('suspected') or dec.get('injection'):
        return 'none', 'injection_guard'
    if not dec.get('valid'):
        return 'none', 'invalid_output'
    if dec['verdict'] == 'needs_review':
        return 'none', 'needs_review'
    if CONF_ORDER[dec['confidence']] < CONF_ORDER[min_conf]:
        return 'none', 'below_min_confidence'
    return ('close_fp' if dec['verdict'] == 'false_positive' else 'import_case'), None


class AutoCloser:
    def __init__(self, thehive, journal, cfg, clock=time.time):
        self.th, self.journal, self.cfg, self.clock = thehive, journal, cfg, clock
        self.recent = collections.deque(journal.closures_since(clock() - 3600))       # reprise après redémarrage
        self.next_try, self.tries = {}, {}                                            # backoff et compteur d'essais (repli mémoire si TheHive ne prend pas le tag)

    def at_cap(self):
        now = self.clock()
        while self.recent and self.recent[0] < now - 3600:
            self.recent.popleft()
        return len(self.recent) >= self.cfg.max_per_hour

    def eligible(self, alert):
        tags = alert.get('tags') or []
        return (alert.get('stage') not in CLOSED_STAGES and SEEN not in tags and FAILED not in tags and self.next_try.get(alert.get('_id'), 0) <= self.clock())

    def attempts_of(self, alert):
        tagged = max([int(t[len(ATTEMPT):]) for t in (alert.get('tags') or []) if t.startswith(ATTEMPT) and t[len(ATTEMPT):].isdigit()] or [0])
        return max(tagged, self.tries.get(alert.get('_id'), 0))

    def start(self, tid, source_ref):
        """Ligne `running` au début du traitement (le dernier état d'une alerte est sa dernière ligne). Ne lève jamais."""
        try:
            self.journal.write(self._line(tid, source_ref, 'running'))
        except Exception:
            pass

    def _line(self, tid, source_ref, status, **extra):
        now = self.clock()
        return {'decision_id': str(uuid.uuid4()), 'ts': dt.datetime.fromtimestamp(now, dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'), 'epoch': now, 'autoclose_mode': 1,
                'thehive_alert': tid, 'sourceRef': source_ref, 'status': status, 'action': 'none', **extra}

    def _error(self, alert, rec, kind, detail):
        """Échec de TRAITEMENT (≠ avis du modèle) : ligne `error` (cause, essai n/N), tag d'essai, backoff ; au N-ième échec : tag `failed`, le poller n'y revient plus.
        Ne lève jamais (un échec d'écriture des tags est noté dans la ligne, le compteur mémoire garantit tout de même l'arrêt)."""
        tid = alert['_id']
        n = self.attempts_of(alert) + 1
        self.tries[tid] = n
        final = n >= self.cfg.max_attempts
        rec.update(status='error', action='none', reason_not_closed=kind, error_kind=kind, error_detail=sanitize_text(audit.scrub(detail), 160), attempts=n, max_attempts=self.cfg.max_attempts, final=final)
        rec.pop('error', None)
        if final:
            self.next_try.pop(tid, None)
        else:
            self.next_try[tid] = self.clock() + self.cfg.retry_backoff_s * 2 ** (n - 1)
            rec['next_try_in_s'] = self.cfg.retry_backoff_s * 2 ** (n - 1)
        try:
            self.th.set_tags(tid, [f'{ATTEMPT}{n}', ERROR] + ([FAILED] if final else []), remove_prefixes=(ATTEMPT,))
        except Exception as e:
            rec['tag_error'] = type(e).__name__
        self.journal.write(rec)
        return rec

    def fail_decision(self, alert, dec, kind):
        """Pipeline terminé sans avis exploitable à cause d'une panne (llm_unavailable, alert_not_found)."""
        rec = self._base(alert, dec, self.clock())
        return self._error(alert, rec, kind, dec.get('reason') or kind)

    def fail_exception(self, tid, source_ref, exc):
        """Exception non prévue dans le worker : visible dans autoclose.jsonl (avant : audit.jsonl seulement, et boucle de relance toutes les 15 s sans fin). Ne lève jamais."""
        try:
            alert = {'_id': tid, 'sourceRef': source_ref, 'tags': []}
            return self._error(alert, self._line(tid, source_ref, 'error'), exception_kind(exc), f'{type(exc).__name__}: {exc}')
        except Exception:
            return None

    def record_text(self, rec, dec):
        tr = dec.get('trace') or {}
        raw = sanitize_text(tr.get('raw_output') or '', 12000).replace('~~~', '~ ~ ~')
        L = [f"AI AUTONOMOUS CLOSURE RECORD (experimental lab mode) - {rec['ts']}", f"decision_id: {rec['decision_id']}",
             f"action: {rec['action']}" + (f" (not closed: {rec['reason_not_closed']})" if rec.get('reason_not_closed') else ''),
             f"model: {tr.get('model')} | num_ctx {tr.get('num_ctx')} | think {tr.get('think')} | lang {tr.get('lang')} | tokens in/out {(tr.get('llm_metrics') or {}).get('prompt_tokens')}/{(tr.get('llm_metrics') or {}).get('output_tokens')}",
             f"verdict RAW (model): {rec['raw_verdict']} / {rec['raw_confidence']}  |  verdict FINAL (after policy): {rec['final_verdict']} / {rec['final_confidence']}",
             f"policy adjustments: {'; '.join(rec['policy']) or 'none'}",
             f"injection guard: suspected={rec['injection']['suspected']} patterns={rec['injection']['patterns']}",
             f"context signals: discovery={rec['signals']['discovery'] and rec['signals']['discovery']['classification']} known_parent={rec['signals']['known_parent']} | legitimacy markers: {rec['legitimacy_markers'] or 'none'}",
             '', 'summary: ' + rec['summary'], '', 'reasoning: ' + rec['reasoning'], '', 'raw_output (sanitized for display; unaltered copy in autoclose.jsonl):', '~~~json', raw, '~~~']
        return '\n'.join(L)

    def process(self, alert, dec):
        """Applique la décision à l'alerte TheHive et journalise. `dec` vient de triage.run (avec `trace`). Ne lève jamais."""
        now = self.clock()
        tid = alert['_id']
        rec = self._base(alert, dec, now)
        action, reason = decide(dec, self.cfg.min_conf)
        rec['reason_not_closed'] = reason
        tags = [SEEN]
        try:
            if action == 'none':
                rec['action'] = 'none'
                tags.append({'injection_guard': 'ai-autoclose:blocked-injection', 'invalid_output': 'ai-autoclose:invalid-output'}.get(reason, 'ai-autoclose:no-action'))
                rec['record_in'] = self.th.add_record(tid, self.record_text(rec, dec))
            elif action == 'close_fp':
                rec['action'] = 'closed_fp'
                rec['record_in'] = self.th.add_record(tid, self.record_text(rec, dec))              # la trace AVANT la clôture : si la clôture échoue, on sait pourquoi il voulait fermer
                self.th.close_false_positive(tid, sanitize_text(f"Auto-closed by AI ({rec['model']}) as false positive [decision {rec['decision_id']}]. {dec['summary']}", 500))
                tags += ['ai-autoclosed', 'ai-autoclosed:false_positive']; self.recent.append(now)
            else:
                rec['action'] = 'imported'
                rec['record_in'] = self.th.add_record(tid, self.record_text(rec, dec))
                try:
                    rec['case_id'] = self.th.import_as_case(tid)
                    tags += ['ai-autoclosed', 'ai-autoclosed:imported']; self.recent.append(now)
                except TheHiveError as e:
                    rec['action'], rec['reason_not_closed'], rec['error'] = 'none', 'import_not_permitted', str(e)[:160]
                    tags.append('ai-autoclose:import-denied')
        except TheHiveError as e:
            return self._error(alert, rec, 'thehive_error', str(e))                       # la clôture/trace a échoué : à relancer (3 essais), pas d'étiquette `seen`
        rec['status'] = status_of(rec)
        try:
            self.th.set_tags(tid, tags, remove_prefixes=(ATTEMPT, ERROR))
            self.tries.pop(tid, None); self.next_try.pop(tid, None)
        except TheHiveError as e:
            rec['tag_error'] = str(e)[:120]
        self.journal.write(rec)
        return rec

    def reject(self, alert, why):
        """Alerte assignée mais inexploitable (sourceRef non Wazuh, pipeline refusé) : marquée vue et journalisée."""
        now = self.clock()
        rec = {'decision_id': str(uuid.uuid4()), 'ts': dt.datetime.fromtimestamp(now, dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'), 'epoch': now, 'autoclose_mode': 1,
               'thehive_alert': alert.get('_id'), 'sourceRef': alert.get('sourceRef'), 'status': 'blocked', 'action': 'none', 'reason_not_closed': why}
        try:
            self.th.set_tags(alert['_id'], [SEEN, 'ai-autoclose:skipped'])
        except TheHiveError as e:
            rec['tag_error'] = str(e)[:120]
        self.journal.write(rec)
        return rec

    def _base(self, alert, dec, now):
        tr = dec.get('trace') or {}
        return {'decision_id': str(uuid.uuid4()), 'ts': dt.datetime.fromtimestamp(now, dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'), 'epoch': now, 'autoclose_mode': 1,
                'thehive_alert': alert['_id'], 'sourceRef': alert.get('sourceRef'), 'rule_id': (tr.get('rule') or {}).get('id'), 'rule_level': (tr.get('rule') or {}).get('level'),
                'agent': tr.get('agent'), 'model': tr.get('model'), 'lang': tr.get('lang'), 'num_ctx': tr.get('num_ctx'), 'think': tr.get('think'), 'min_confidence': self.cfg.min_conf,
                'llm_metrics': tr.get('llm_metrics'), 'fingerprint': tr.get('fingerprint'),
                'raw_verdict': dec.get('model_verdict') or dec['verdict'], 'raw_confidence': dec.get('model_confidence') or dec['confidence'],
                'final_verdict': dec['verdict'], 'final_confidence': dec['confidence'], 'valid': dec.get('valid'), 'invalid_reason': dec.get('reason'), 'policy': dec.get('policy', []),
                'injection': tr.get('injection') or {'suspected': bool(dec.get('injection')), 'patterns': dec.get('injection') or [], 'excerpt': ''},
                'signals': tr.get('signals') or {'discovery': None, 'known_parent': None}, 'legitimacy_markers': tr.get('legitimacy_markers', []),
                'summary': dec['summary'], 'reasoning': dec.get('reasoning', ''), 'benign_explanations': dec.get('benign_explanations', []), 'suspicious_explanations': dec.get('suspicious_explanations', []),
                'observables': dec.get('observables', []), 'raw_output': tr.get('raw_output')}


def poll_once(closer, enqueue, inflight):
    """Une passe : alertes assignées à svc-llm, non fermées, non traitées -> file d'attente. Retourne le nombre mis en file."""
    n = 0
    for a in closer.th.list_assigned(closer.cfg.assignee):
        if not ALERT_ID_RE.match(a.get('_id', '')) or not closer.eligible(a) or a['_id'] in inflight:
            continue
        m = SOURCEREF_RE.match(a.get('sourceRef') or '')
        if not m:
            closer.reject(a, 'sourceref_not_wazuh'); continue
        if closer.at_cap():
            audit.event('autoclose_deferred', reason='hourly cap reached', thehive_alert=a['_id']); break
        if enqueue(a['_id'], m.group(1)):
            n += 1
    return n
