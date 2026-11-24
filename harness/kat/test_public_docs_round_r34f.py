#!/usr/bin/env python3
"""test_public_docs_round_r34f.py — KAT: no long-lived doc title in the tree carries a frozen "(Release N)" label (R34f,
2026-11-21, the user asked why the public copy showed an old version: ARCHITECTURE.md's title said "Release 142" while
the tree was Release151). The sync-side checks (README title names the round, each doc has a finished section for the
synced round) are KAT'd next to the private sync tool and run at every sync (game-theory rft §6 J, GT-B98).

  T4 ARCHITECTURE.md and RUN_REPORT.md titles carry no "(Release N)" label
Planted defect: the title is put back to "(Release 142)" (must be caught).
  python3 -I harness/kat/test_public_docs_round_r34f.py      exit 0 pass · 1 fail
"""
import re, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
DOCS = ('ARCHITECTURE.md', 'RUN_REPORT.md')
RX = re.compile(r'^# .*\(Release \d+\)', re.M)


def bad_titles(texts):
    return [n for n, t in texts.items() if RX.search(t)]


def main():
    texts = {n: (ROOT / n).read_text(encoding='utf-8') for n in DOCS if (ROOT / n).exists()}
    bad = bad_titles(texts)
    ok = len(texts) == len(DOCS) and not bad
    print(f"{'ok  ' if ok else 'FAIL'} T4 titles {bad or 'clean'} ({len(texts)}/{len(DOCS)} docs read)")
    a = texts.get('ARCHITECTURE.md', '')
    m = re.match(r'# DERO HE \(([^)]*)\)', a)
    dead = bool(m) and bool(bad_titles({'ARCHITECTURE.md': a.replace(f'({m.group(1)})', '(Release 142)', 1)}))
    print(f"  {'caught  ' if dead else 'SURVIVED'} the title back to (Release 142)")
    print(f'r34f tree doc titles KAT: {int(ok)}/1 ok · planted defects caught {int(dead)}/1')
    return 0 if ok and dead else 1


if __name__ == '__main__':
    sys.exit(main())
