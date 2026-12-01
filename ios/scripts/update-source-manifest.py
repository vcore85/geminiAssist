#!/usr/bin/env python3
"""Refresh after reviewing intentional pcli source edits; CI verifies, never refreshes."""
import hashlib
from pathlib import Path

root = Path(__file__).resolve().parents[1] / 'vendor/pcli'
paths = [root / 'VERSION', root / 'LICENSE']
for directory in ('src', 'include'):
    paths.extend(path for path in (root / directory).rglob('*') if path.is_file())
lines = [f'{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.relative_to(root).as_posix()}\n' for path in sorted(paths)]
(root / 'PATCHED.SHA256').write_text(''.join(lines), encoding='utf-8')
print(f'Wrote {len(lines)} reviewed-source hashes to {root / "PATCHED.SHA256"}')
