#!/bin/sh
# Same public-catalog rule as scripts/catalog_check.py. POSIX sh for Android.
rows=0
private=
inside=0
while IFS= read -r line; do
  case "$line" in
    CATALOG_BEGIN) inside=1; continue ;;
    CATALOG_END) inside=0; continue ;;
  esac
  case "$line" in
    PRIVATE=*) private=${line#PRIVATE=} ;;
  esac
  if [ "$inside" = 1 ] && [ -n "$line" ]; then
    id=${line%%'|'*}
    name=${line#*'|'}
    if [ ${#id} -ne 32 ] || [ -z "$name" ] || [ "$id" = "$private" ]; then
      echo "rejected $line" >&2
      exit 1
    fi
    case "$line" in
      *secret*) echo "rejected $line" >&2; exit 1 ;;
    esac
    rows=$((rows + 1))
  fi
done
if [ -z "$private" ] || [ "$rows" -eq 0 ]; then
  echo "fixture incomplete" >&2
  exit 1
fi
echo "CATALOG_OK rows=$rows"
