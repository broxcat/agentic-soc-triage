"""Corrélation stricte : chaîne de processus, même fichier, lien Defender ; la coprésence dans la fenêtre ne crée aucun lien."""
import unittest

from triage_agent.enrichment import Enricher, render_text, process_chain


def sysmon(i, ts, guid, parent=None, image='C:\\\\Windows\\\\x.exe', cmd='', rule=92000, eid='1'):
    ed = {'processGuid': guid, 'image': image, 'commandLine': cmd}
    if parent: ed['parentProcessGuid'] = parent
    return {'id': i, 'timestamp': ts, '@timestamp': ts, 'agent': {'id': '002', 'name': 'a'}, 'rule': {'id': str(rule), 'level': 5, 'description': 'd', 'groups': []},
            'data': {'win': {'system': {'channel': 'Microsoft-Windows-Sysmon/Operational', 'eventID': eid}, 'eventdata': ed}}}


def defender(i, ts, did, path, eid='1116', action=None):
    ed = {'detection ID': did, 'threat Name': 'T', 'severity Name': 'Severe', 'path': path, 'process Name': 'C:\\\\p.exe'}
    if action: ed['action Name'] = action
    return {'id': i, 'timestamp': ts, '@timestamp': ts, 'agent': {'id': '002', 'name': 'a'}, 'rule': {'id': '62123', 'level': 12, 'description': 'd', 'groups': []},
            'data': {'win': {'system': {'channel': 'Microsoft-Windows-Windows Defender/Operational', 'eventID': eid}, 'eventdata': ed}}}


class FakeIx:
    def __init__(self, docs): self.docs = docs
    def search(self, body):
        q = str(body['query'])
        if 'detection ID' in q:
            did = body['query']['term']['data.win.eventdata.detection ID']
            hits = [d for d in self.docs if d['data']['win']['eventdata'].get('detection ID') == did]
        else:
            skip = [m['term']['id'] for m in body['query']['bool'].get('must_not', []) if 'term' in m and 'id' in m['term']]
            hits = [d for d in self.docs if d['id'] not in skip]
        return {'hits': {'total': {'value': len(hits)}, 'hits': [{'_source': d} for d in hits]}}


T = '2026-09-24T20:00:%02d.000+0000'


class CorrelationTests(unittest.TestCase):
    def test_chain_ancestors_and_descendants_not_siblings(self):
        docs = [sysmon('gp', T % 1, 'G', 'GG'), sysmon('p', T % 2, 'P', 'G'), sysmon('me', T % 3, 'M', 'P'), sysmon('kid', T % 4, 'K', 'M'), sysmon('sib', T % 5, 'S', 'P')]
        anc, desc = process_chain({'M'}, docs)
        self.assertEqual(anc, {'P', 'G', 'GG'}); self.assertEqual(desc, {'K'})

    def test_only_linked_alerts_are_shown_noise_only_counted(self):
        alert = sysmon('me', T % 3, 'M', 'P', cmd='x')
        docs = [alert, sysmon('par', T % 2, 'P', 'G', rule=92052), sysmon('kid', T % 4, 'K', 'M', rule=92001)] + [sysmon(f'n{i}', T % (10 + i), f'N{i}', f'X{i}') for i in range(30)]
        e = Enricher(FakeIx(docs)).enrich(alert)
        self.assertEqual({s['id'] for s in e['related']}, {'par', 'kid'}); self.assertEqual(e['stats']['uncorrelated'], 30)
        text = render_text(e)
        self.assertNotIn('id=n1', text); self.assertIn('NOT CORRELATED: 30', text)

    def test_time_proximity_alone_creates_no_defender_link(self):
        alert = sysmon('me', T % 3, 'M', cmd='regsvr32 /s a.sct')
        docs = [alert, defender('d1', T % 4, '{A}', 'file:_C:\\\\other\\\\unrelated.txt')]
        self.assertEqual(Enricher(FakeIx(docs)).enrich(alert)['defender'], [])

    def test_file_name_creates_heuristic_defender_link(self):
        alert = sysmon('me', T % 3, 'M', cmd='regsvr32 /s /i:C:\\\\t\\\\RegSvr32.sct scrobj.dll')
        docs = [alert, defender('d1', T % 4, '{A}', 'file:_C:\\\\t\\\\RegSvr32.sct'), defender('d2', T % 9, '{A}', 'file:_C:\\\\t\\\\RegSvr32.sct', '1117', 'Quarantine')]
        v = Enricher(FakeIx(docs)).enrich(alert)['defender']
        self.assertEqual(len(v), 1); self.assertFalse(v[0]['link']['certain']); self.assertEqual(v[0]['link']['by'], 'path'); self.assertEqual(v[0]['status'], 'contained')

    def test_defender_alert_is_certain_link_and_finds_writer_by_file(self):
        det = defender('d1', T % 10, '{A}', 'file:_C:\\\\Temp\\\\eicar.com')
        writer = sysmon('w', T % 8, 'W', 'PP', image='C:\\\\ps.exe', cmd="Set-Content eicar.com x", rule=91816)
        parent = sysmon('pp', T % 7, 'PP', 'Z', rule=92052)
        e = Enricher(FakeIx([det, writer, parent])).enrich(det)
        self.assertTrue(e['defender'][0]['link']['certain'])
        self.assertEqual({s['id']: s['relation'] for s in e['related']}, {'w': 'same_file', 'pp': 'ancestor'})

    def test_non_system_files_only(self):
        # cmd.exe, regsvr32.exe, scrobj.dll ne sont pas des noms de fichiers de charge utile
        alert = sysmon('me', T % 3, 'M', cmd='cmd.exe /c regsvr32.exe scrobj.dll')
        docs = [alert, sysmon('o', T % 4, 'O', 'Q', cmd='cmd.exe /c regsvr32.exe scrobj.dll')]
        self.assertEqual(Enricher(FakeIx(docs)).enrich(alert)['related'], [])


if __name__ == '__main__':
    unittest.main()
