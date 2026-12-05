#!/usr/bin/env python3
"""Check a public catalog fixture. The same file runs on macOS and Linux."""

import sys

text = sys.stdin.read()
private = ""
rows = []
inside = False
for line in text.splitlines():
    if line == "CATALOG_BEGIN":
        inside = True
        continue
    if line == "CATALOG_END":
        inside = False
        continue
    if line.startswith("PRIVATE="):
        private = line.split("=", 1)[1]
        continue
    if inside and line:
        rows.append(line)

if not private or not rows:
    raise SystemExit("fixture incomplete")
for row in rows:
    domain_id, _, name = row.partition("|")
    if len(domain_id) != 32 or not name or domain_id == private or "secret" in row:
        raise SystemExit(f"rejected {row}")
print(f"CATALOG_OK rows={len(rows)}")
