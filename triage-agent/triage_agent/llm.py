"""Client Ollama (`/api/chat`) : sortie contrainte par schéma, AUCUN outil (défense 4 : le contexte est collecté avant l'appel, le modèle ne peut rien exécuter).

Paramètres vérifiés à l'étape 1 (docs/upstream-notes.md §45) : `format` = schéma JSON, `options.num_ctx`, `keep_alive` par requête.
Le contenu brut de la réponse est renvoyé tel quel (pour le journal d'audit) ; la validation est faite par decision.validate.
"""
import json
import os
import urllib.error
import urllib.request

from .decision import SCHEMA


class LLMError(Exception):
    pass


class OllamaClient:
    def __init__(self, base=None, model=None, num_ctx=None, timeout=None):
        self.base = (base or os.environ['OLLAMA_BASE_URL']).rstrip('/')
        self.model = model or os.environ.get('LLM_MODEL', 'qwen3-coder:30b')
        self.num_ctx = int(num_ctx or os.environ.get('LLM_CONTEXT_LENGTH', '32768'))
        self.timeout = float(timeout or os.environ.get('LLM_TIMEOUT', '300'))

    def chat(self, messages):
        """Retourne (contenu brut, métriques). Lève LLMError (sans corps de réponse) si Ollama est injoignable ou répond une erreur."""
        body = {'model': self.model, 'stream': False, 'keep_alive': '30m', 'format': SCHEMA, 'messages': messages,
                'options': {'num_ctx': self.num_ctx, 'temperature': 0, 'num_predict': 1200}}
        req = urllib.request.Request(self.base + '/api/chat', data=json.dumps(body).encode(), headers={'Content-Type': 'application/json'}, method='POST')
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                d = json.loads(r.read())
        except urllib.error.HTTPError as e:
            raise LLMError(f'ollama HTTP {e.code}') from None
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as e:
            raise LLMError(f'ollama {type(e).__name__}') from None
        m = d.get('message') or {}
        metrics = {'model': d.get('model'), 'done_reason': d.get('done_reason'), 'prompt_tokens': d.get('prompt_eval_count'), 'output_tokens': d.get('eval_count'),
                   'total_s': round((d.get('total_duration') or 0) / 1e9, 1), 'load_s': round((d.get('load_duration') or 0) / 1e9, 1)}
        return m.get('content') or '', metrics
