"""Client de l'indexer Wazuh, LECTURE SEULE par construction : la seule opération exposée est `_search` sur `wazuh-alerts-*`.
Compte svc-soar (rôle svc_soar_alerts_ro) ; TLS vérifié par nom (`wazuh.indexer`) avec l'autorité de certification du projet.
Aucun secret n'est journalisé. Configuration par variables d'environnement : INDEXER_URL, WAZUH_SVC_USER, WAZUH_SVC_PASSWORD, INDEXER_CA_FILE."""
import base64
import json
import os
import ssl
import urllib.error
import urllib.request

ALLOWED_INDEX = 'wazuh-alerts-*'


class IndexerError(RuntimeError):
    pass


class IndexerClient:
    def __init__(self, url=None, user=None, password=None, ca_file=None, timeout=20):
        self.url = (url or os.environ.get('INDEXER_URL', 'https://wazuh.indexer:9200')).rstrip('/')
        user = user or os.environ.get('WAZUH_SVC_USER', '')
        password = password or os.environ.get('WAZUH_SVC_PASSWORD', '')
        if not user or not password:
            raise IndexerError('WAZUH_SVC_USER / WAZUH_SVC_PASSWORD absents')
        self._auth = 'Basic ' + base64.b64encode(f'{user}:{password}'.encode()).decode()
        self._ctx = ssl.create_default_context(cafile=ca_file or os.environ.get('INDEXER_CA_FILE', '/certs/root-ca.pem'))
        self.timeout = timeout

    def search(self, body):
        """POST /wazuh-alerts-*/_search. Renvoie le JSON de réponse. Seule méthode réseau de la classe."""
        req = urllib.request.Request(f'{self.url}/{ALLOWED_INDEX}/_search', data=json.dumps(body).encode(), method='POST')
        req.add_header('Content-Type', 'application/json')
        req.add_header('Authorization', self._auth)
        try:
            with urllib.request.urlopen(req, context=self._ctx, timeout=self.timeout) as r:
                return json.loads(r.read().decode())
        except urllib.error.HTTPError as e:
            raise IndexerError(f'indexer HTTP {e.code}') from None      # le corps de l'erreur n'est pas relayé (peut citer le compte)
        except (urllib.error.URLError, TimeoutError) as e:
            raise IndexerError(f'indexer injoignable : {type(e).__name__}') from None
