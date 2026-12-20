#!/usr/bin/env python3
"""Credential scan: fail if obvious secret assignments appear in tracked text."""
import pathlib, re, sys
pat = re.compile(r'(?i)(password|passwd|secret|api[_-]?key|token)["\']?\s*[:=]\s*["\'][^"\']{4,}')
bad = []
for p in pathlib.Path('.').rglob('*'):
    if p.is_file() and 'target' not in p.parts and p.suffix in {'.rs','.toml','.md','.json','.py'}:
        for i, line in enumerate(p.read_text(errors='ignore').splitlines(), 1):
            if pat.search(line) and 'redact' not in line.lower():
                bad.append(f"{p}:{i}")
print("credential scan:", "FAIL " + ", ".join(bad) if bad else "ok")
sys.exit(1 if bad else 0)
