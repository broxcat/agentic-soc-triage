"""Client TheHive API v1 du service de triage (compte svc-llm, profil soc-service).

Périmètre VOLONTAIREMENT réduit (règle 4 du CLAUDE.md : l'agent propose, l'humain dispose). Opérations exposées :
  get_alert, set_tags (fusion, jamais de suppression d'un tag humain), set_custom_fields (ai-verdict, ai-confidence, vérifiés relus), add_comment,
  set_ai_block (repli : bloc délimité dans la description), add_observable, list_custom_fields (lecture).
AUCUNE méthode de clôture (status, stage, summary), de suppression ni de création de cas : elles n'existent pas dans ce module.

Comportements vérifiés sur TheHive 5.7.6 le 24/09/2026 (docs/upstream-notes.md §49) :
  - PATCH /alert/{id} {"tags": [...]} REMPLACE la liste de tags (d'où la fusion lecture puis écriture) ;
  - PATCH /alert/{id} {"customFields": [...]} avec un champ NON déclaré renvoie 204 mais n'écrit RIEN (piège) ;
  - POST /alert/{id}/comment exige manageComment (absent du profil soc-service) -> 403 ;
  - après déclaration par l'admin (24/09) : customFields ai-verdict / ai-confidence écrits par PATCH, valeur hors options -> 400 (énumération appliquée par TheHive) ;
  - POST /alert/{id}/observable fonctionne avec manageObservable.
"""
import json
import os
import re
import urllib.error
import urllib.request

AI_BEGIN = '=== AI TRIAGE (proposal, not a decision) ==='
AI_END = '=== END AI TRIAGE ==='
DETAILS_BEGIN = '=== WAZUH LOG DETAILS (source: Wazuh indexer; values normalized) ==='
DETAILS_END = '=== END WAZUH LOG DETAILS ==='
_BLOCK_RE = re.compile(re.escape(AI_BEGIN) + r'.*?' + re.escape(AI_END), re.S)
_DETAILS_RE = re.compile(re.escape(DETAILS_BEGIN) + r'.*?' + re.escape(DETAILS_END), re.S)
ALERT_ID_RE = re.compile(r'^~\d{1,20}$')


class TheHiveError(Exception):
    """Erreur TheHive : code HTTP et chemin seulement (jamais le corps de la réponse, ni l'en-tête d'authentification)."""


class TheHiveClient:
    def __init__(self, base=None, api_key=None, timeout=20):
        self.base = (base or os.environ.get('THEHIVE_URL', 'http://thehive:9000/thehive/api/v1')).rstrip('/')
        self._key = api_key or os.environ['THEHIVE_API_KEY_LLM']
        self.timeout = timeout

    def _call(self, method, path, body=None):
        req = urllib.request.Request(self.base + path, method=method, data=None if body is None else json.dumps(body).encode(),
                                     headers={'Authorization': 'Bearer ' + self._key, 'Content-Type': 'application/json'})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                txt = r.read().decode()
                return json.loads(txt) if txt.strip() else None
        except urllib.error.HTTPError as e:
            raise TheHiveError(f'{method} {re.sub(r"~[0-9]+", "~ID", path)} -> HTTP {e.code}') from None
        except (urllib.error.URLError, TimeoutError) as e:
            raise TheHiveError(f'{method} {re.sub(r"~[0-9]+", "~ID", path)} -> {type(e).__name__}') from None

    @staticmethod
    def _check(alert_id):
        if not ALERT_ID_RE.match(alert_id or ''):
            raise TheHiveError('identifiant d\'alerte TheHive invalide')

    def get_alert(self, alert_id):
        self._check(alert_id)
        return self._call('GET', f'/alert/{alert_id}')

    def list_custom_fields(self):
        return [f['name'] for f in (self._call('GET', '/customField') or [])]

    def set_tags(self, alert_id, add, remove_prefixes=()):
        """Ajoute les tags `add` ; retire d'abord les tags de l'IA portant l'un des préfixes `remove_prefixes` (relance d'un triage). Les autres tags sont conservés."""
        self._check(alert_id)
        cur = self.get_alert(alert_id).get('tags') or []
        kept = [t for t in cur if not any(t.startswith(p) for p in remove_prefixes)]
        new = kept + [t for t in add if t not in kept]
        if new != cur:
            self._call('PATCH', f'/alert/{alert_id}', {'tags': new})
        return new

    def set_custom_fields(self, alert_id, values):
        """Écrit des champs custom déclarés (dict nom -> valeur) en conservant les autres, puis RELIT l'alerte : lève TheHiveError si une valeur n'est pas
        stockée (le 204 silencieux d'un champ non déclaré ne doit plus passer inaperçu)."""
        self._check(alert_id)
        cur = [{'name': c['name'], 'value': c['value']} for c in (self.get_alert(alert_id).get('customFields') or []) if c['name'] not in values]
        self._call('PATCH', f'/alert/{alert_id}', {'customFields': cur + [{'name': k, 'value': v} for k, v in values.items()]})
        got = {c['name']: c['value'] for c in (self.get_alert(alert_id).get('customFields') or [])}
        missing = [k for k, v in values.items() if got.get(k) != v]
        if missing:
            raise TheHiveError('custom fields not stored: ' + ','.join(missing))

    def add_comment(self, alert_id, message):
        """Commentaire d'alerte (permission manageComment). Lève TheHiveError (HTTP 403) si le compte n'a pas la permission."""
        self._check(alert_id)
        return self._call('POST', f'/alert/{alert_id}/comment', {'message': message})

    def set_ai_block(self, alert_id, text):
        """Écrit (ou remplace) le bloc IA délimité à la fin de la description. Le reste de la description (posé par Shuffle) est conservé tel quel."""
        self._check(alert_id)
        desc = self.get_alert(alert_id).get('description') or ''
        block = f'{AI_BEGIN}\n{text}\n{AI_END}'
        new = _BLOCK_RE.sub(lambda m: block, desc) if _BLOCK_RE.search(desc) else (desc.rstrip() + '\n\n' + block)
        self._call('PATCH', f'/alert/{alert_id}', {'description': new})

    def set_details_block(self, alert_id, table_md):
        """Écrit (ou remplace) le bloc « WAZUH LOG DETAILS » (tableau des champs du log) dans la description ; le reste de la description est conservé."""
        self._check(alert_id)
        desc = self.get_alert(alert_id).get('description') or ''
        block = f'{DETAILS_BEGIN}\n\n{table_md}\n\n{DETAILS_END}'
        base = _DETAILS_RE.sub('', desc).rstrip()                                        # retire l'ancien tableau, puis le replace : toujours AVANT le bloc IA s'il existe
        m = _BLOCK_RE.search(base)
        new = (base[:m.start()].rstrip() + '\n\n' + block + '\n\n' + base[m.start():]) if m else (base + '\n\n' + block)
        if new != desc:
            self._call('PATCH', f'/alert/{alert_id}', {'description': new})

    def clear_ai_block(self, alert_id):
        """Retire le bloc IA de la description (une fois le résumé passé en commentaire) ; ne touche à rien d'autre."""
        self._check(alert_id)
        desc = self.get_alert(alert_id).get('description') or ''
        if _BLOCK_RE.search(desc):
            self._call('PATCH', f'/alert/{alert_id}', {'description': _BLOCK_RE.sub('', desc).rstrip()})

    def add_observable(self, alert_id, data_type, data, message, tags=()):
        self._check(alert_id)
        return self._call('POST', f'/alert/{alert_id}/observable', {'dataType': data_type, 'data': data, 'message': message, 'tags': list(tags)})
