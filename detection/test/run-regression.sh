#!/usr/bin/env bash
# Non-régression des règles 100100-100109 : chaque fichier de detection/test/expected.tsv doit donner la règle attendue
# (ou aucune règle 1001xx pour NONE). Utilise le bac à sable (logtest.sh). Code de sortie 1 au moindre écart.
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"; cd "$ROOT"
fail=0; n=0
while IFS=$'\t' read -r f exp; do
  [ -z "$f" ] && continue; case "$f" in \#*) continue;; esac
  got="$(detection/test/logtest.sh "detection/$f" 2>&1 | sed -n 's/.* rule=\([0-9]*\) .*/\1/p' | head -1)"
  n=$((n+1))
  if [ "$exp" = NONE ]; then case "$got" in 1001[0-9][0-9]) ok=0;; *) ok=1;; esac; else [ "$got" = "$exp" ] && ok=1 || ok=0; fi
  if [ "$ok" = 1 ]; then printf '[ OK ] %-75s attendu=%-5s obtenu=%s\n' "$f" "$exp" "$got"; else printf '[ KO ] %-75s attendu=%-5s obtenu=%s\n' "$f" "$exp" "$got"; fail=1; fi
done < detection/test/expected.tsv
echo; [ "$fail" = 0 ] && echo "Non-régression : $n/$n conformes." || echo "Non-régression : ÉCARTS détectés." >&2
exit "$fail"
