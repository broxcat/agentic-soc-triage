"""Neutralise les signatures de tests Atomic Red Team dans un texte (banc d'essai « sans étiquette ») : l'agent doit trianger le comportement, pas reconnaître
l'étiquette. Remplacements : « Atomic Red Team » / AtomicRedTeam -> nom d'outil neutre ; répertoires « atomics » et identifiants Txxxx(.yyy) de chemins et de noms de
comptes/tâches supprimés ou neutralisés. La structure du reste (binaire, arguments, parent) est conservée."""
import re

RULES = [
    (re.compile(r'Atomic Red Team', re.I), 'Contoso Tools'),
    (re.compile(r'AtomicRedTeam', re.I), 'ContosoTools'),
    (re.compile(r'(?<=[\\/])atomics(?=[\\/])', re.I), 'data'),
    (re.compile(r'(?<=[\\/])T1\d{3}(?:\.\d{3})?(?=[\\/])'), 'set1'),          # répertoire T1218.010 dans un chemin
    (re.compile(r'\bT1\d{3}(?:[._]\d{3})?_'), 'lab_'),                         # compte/tâche T1136.001_Admin, T1053_005_OnLogon
    (re.compile(r'\bT1\d{3}\.\d{3}\b'), 'X'),                                  # identifiant restant
]


def mask(text):
    for pat, rep in RULES:
        text = pat.sub(rep, text)
    return text


if __name__ == '__main__':
    t = r'C:\AtomicRedTeam\atomics\T1218.010\src\RegSvr32.sct task=\T1053_005_OnLogon user=T1136.001_Admin Run\Atomic Red Team value=C:\Path\AtomicRedTeam.exe'
    print(mask(t))
