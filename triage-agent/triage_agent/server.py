"""Service HTTP de triage. Aucune dépendance hors bibliothèque standard.

  POST /triage   {"thehive_alert_id": "~123", "wazuh_alert_id": "1790.123"}   en-tête Authorization: Bearer $TRIAGE_AGENT_TOKEN
                 -> 202 immédiat, le triage tourne dans un thread unique (file d'attente ; le GPU ne sert qu'une requête à la fois)
  GET  /healthz  -> 200 {"status":"ok"} (aucune donnée)

Aucun port publié sur l'hôte : joignable seulement sur soc_backbone (par le nom DNS `triage-agent`).
"""
import hmac
import json
import os
import queue
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import audit
from .enrichment import Enricher
from .indexer import IndexerClient
from .llm import OllamaClient
from .thehive import ALERT_ID_RE, TheHiveClient, TheHiveError
from . import triage

MAX_BODY = 2048
JOBS = queue.Queue(maxsize=100)
INFLIGHT, AUTO, LOCK = set(), set(), threading.Lock()
TOKEN = os.environ.get('TRIAGE_AGENT_TOKEN', '')


CLOSER = None                                                    # AutoCloser (mode expérimental) ; reste None tant que TRIAGE_AUTOCLOSE != 1


def process_job(tid, wid, enricher, th, llm):
    """Un traitement complet. Ne lève jamais (un échec ne doit jamais tuer le worker)."""
    auto = bool(CLOSER) and tid in AUTO                       # uniquement les alertes assignées à svc-llm (jamais les requêtes du webhook)
    try:
        if auto:
            CLOSER.start(tid, f'wazuh-{wid}')
        dec = triage.run(tid, wid, enricher, th, llm)
        if auto:
            alert = th.get_alert(tid); alert['_id'] = tid
            kind = autoclose.failure_kind(dec) if dec else None
            if not dec:
                CLOSER.reject(alert, 'pipeline_rejected')
            elif kind:
                CLOSER.fail_decision(alert, dec, kind)          # panne (Ollama, indexer) : erreur à relancer, pas un avis du modèle
            else:
                CLOSER.process(alert, dec)
    except Exception as e:                           # le type suffit (pas de corps de réponse, pas de secret)
        audit.event('triage_error', thehive_alert=tid, wazuh_alert=wid, error=type(e).__name__, detail=str(e)[:200])
        if auto:
            CLOSER.fail_exception(tid, f'wazuh-{wid}', e)      # ligne `error` dans autoclose.jsonl + compteur d'essais : plus de boucle infinie


def worker():
    enricher, llm = Enricher(IndexerClient()), OllamaClient()
    th = CLOSER.th if CLOSER else TheHiveClient()
    while True:
        tid, wid = JOBS.get()
        try:
            process_job(tid, wid, enricher, th, llm)
        finally:
            with LOCK:
                INFLIGHT.discard(tid); AUTO.discard(tid)
            JOBS.task_done()


class Handler(BaseHTTPRequestHandler):
    server_version = 'triage-agent'
    sys_version = ''

    def log_message(self, *a):                           # journal d'accès désactivé : audit.event s'en charge, sans en-têtes
        pass

    def _send(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code); self.send_header('Content-Type', 'application/json'); self.send_header('Content-Length', str(len(body))); self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(200, {'status': 'ok'}) if self.path == '/healthz' else self._send(404, {'error': 'not found'})

    def do_POST(self):
        if self.path != '/triage':
            return self._send(404, {'error': 'not found'})
        auth = self.headers.get('Authorization', '')
        if not TOKEN or not hmac.compare_digest(auth.encode(), f'Bearer {TOKEN}'.encode()):
            audit.event('request_denied', client=self.client_address[0], reason='bad or missing token')
            return self._send(401, {'error': 'unauthorized'})
        try:
            n = int(self.headers.get('Content-Length', '0'))
            if not 0 < n <= MAX_BODY:
                raise ValueError
            req = json.loads(self.rfile.read(n))
            tid, wid = req['thehive_alert_id'], req['wazuh_alert_id']
            if not (isinstance(tid, str) and ALERT_ID_RE.match(tid) and isinstance(wid, str) and triage.WAZUH_ID_RE.match(wid)):
                raise ValueError
        except (ValueError, KeyError, TypeError, json.JSONDecodeError):
            audit.event('request_invalid', client=self.client_address[0])
            return self._send(400, {'error': 'invalid request'})
        with LOCK:
            if tid in INFLIGHT:
                return self._send(202, {'status': 'already_queued'})
            try:
                JOBS.put_nowait((tid, wid)); INFLIGHT.add(tid)
            except queue.Full:
                audit.event('queue_full', thehive_alert=tid)
                return self._send(429, {'error': 'queue full'})
        audit.event('request_accepted', client=self.client_address[0], thehive_alert=tid, wazuh_alert=wid, queue=JOBS.qsize())
        self._send(202, {'status': 'queued'})


def enqueue_assigned(tid, wid):
    with LOCK:
        if tid in INFLIGHT:
            return False
        try:
            JOBS.put_nowait((tid, wid)); INFLIGHT.add(tid); AUTO.add(tid)
        except queue.Full:
            return False
    audit.event('autoclose_queued', thehive_alert=tid, wazuh_alert=wid)
    return True


def poller():
    while True:
        try:
            autoclose.poll_once(CLOSER, enqueue_assigned, INFLIGHT)
        except Exception as e:                                       # le poller ne doit jamais mourir
            audit.event('autoclose_poll_error', error=type(e).__name__, detail=str(e)[:160])
        time.sleep(CLOSER.cfg.poll_s)


def main():
    if not TOKEN or len(TOKEN) < 32:
        raise SystemExit('TRIAGE_AGENT_TOKEN absent ou trop court (< 32 caractères) : refus de démarrer')
    global CLOSER
    if os.environ.get('TRIAGE_AUTOCLOSE', '0') == '1':                # MODE EXPÉRIMENTAL : le module de clôture n'est importé et instancié QUE dans ce cas
        from . import autoclose as _ac
        globals()['autoclose'] = _ac
        cfg = _ac.Config()
        CLOSER = _ac.AutoCloser(_ac.AutoCloseClient(), _ac.Journal(cfg.journal), cfg)
        audit.event('autoclose_enabled', assignee=cfg.assignee, poll_s=cfg.poll_s, min_confidence=cfg.min_conf, max_per_hour=cfg.max_per_hour, journal=cfg.journal)
        threading.Thread(target=poller, daemon=True).start()
    threading.Thread(target=worker, daemon=True).start()
    port = int(os.environ.get('TRIAGE_PORT', '8080'))
    audit.event('service_start', port=port, mode='llm', model=os.environ.get('LLM_MODEL'), num_ctx=os.environ.get('LLM_CONTEXT_LENGTH'),
                lang=os.environ.get('LLM_OUTPUT_LANG', 'en'), think=os.environ.get('LLM_THINK', 'auto'), num_predict=os.environ.get('LLM_NUM_PREDICT', '2500'))
    ThreadingHTTPServer(('0.0.0.0', port), Handler).serve_forever()


if __name__ == '__main__':
    main()
