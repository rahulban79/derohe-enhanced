#!/usr/bin/env python3
"""gitporcelain.py — r35 (B386, B394): the one parser of `git status --porcelain` (v1) output in the harness.

Two parsers had each got renames wrong:
  * go_mutate.scratch_tree read `-z` output one NUL field at a time and clipped 3 characters off every field. A rename
    or copy entry is TWO fields ('R  new\\0old\\0'): the old path has no 'XY ' prefix, so its first 3 characters were
    cut off, the clipped path named nothing, and the renamed-away file stayed in the scratch worktree (a stale second
    copy of the code under test).
  * fix_build_verify.porcelain_paths kept only the target of 'R  old -> new', so the old path (a file the tree no
    longer has) was never judged: a source renamed into a pipeline output path read as 'only pipeline outputs dirty'.
    It also left C-quoted names ("a\\tb") escaped.

  entries(out)  -> [(xy, path, orig)]: orig is the source path of a rename/copy, else None. Reads either format: `-z`
                   output (any NUL in it) or line output (' -> ' and C-quoted names decoded). Pure.
  paths(out)    -> every path the output names, rename and copy sources included, in order, no duplicates. Pure.

Library only (no command).
"""

_ESC = {'a': '\a', 'b': '\b', 't': '\t', 'n': '\n', 'v': '\v', 'f': '\f', 'r': '\r', '"': '"', '\\': '\\'}


def _unquote(s):
    """one C-quoted git path at the start of `s` ("..." with \\ escapes and \\ooo octal bytes) -> (path, rest).
    An unquoted `s` is returned whole."""
    if not s.startswith('"'):
        return s, ''
    buf, i = bytearray(), 1
    while i < len(s):
        c = s[i]
        if c == '"':
            return buf.decode('utf-8', 'replace'), s[i + 1:]
        if c == '\\' and i + 1 < len(s):
            n = s[i + 1]
            octal = s[i + 1:i + 4]
            if len(octal) == 3 and all(x in '01234567' for x in octal):
                buf.append(int(octal, 8) & 0xff)
                i += 4
                continue
            buf += _ESC.get(n, n).encode()
            i += 2
            continue
        buf += c.encode()
        i += 1
    return buf.decode('utf-8', 'replace'), ''


def _line_entry(line):
    xy, rest = line[:2], line[3:]
    if 'R' in xy or 'C' in xy:
        if rest.startswith('"'):
            orig, tail = _unquote(rest)
            tail = tail[4:] if tail.startswith(' -> ') else tail
        else:
            orig, _, tail = rest.partition(' -> ')
        path, _ = _unquote(tail) if tail else (orig, '')
        return xy, path, (orig if tail else None)
    return xy, _unquote(rest)[0], None


def entries(out):
    """`git status --porcelain [-z]` text -> [(xy, path, orig)]. Pure."""
    out = out or ''
    res = []
    if '\0' in out:
        f = out.split('\0')
        i = 0
        while i < len(f):
            ent = f[i]
            i += 1
            if len(ent) < 4:
                continue
            xy, path, orig = ent[:2], ent[3:], None
            if ('R' in xy or 'C' in xy) and i < len(f):
                orig = f[i]                                # -z: the source is the NEXT field, with no 'XY ' prefix
                i += 1
            res.append((xy, path, orig or None))
        return res
    for line in out.splitlines():
        if len(line) > 3:
            res.append(_line_entry(line))
    return res


def paths(out):
    """every path named by `git status --porcelain [-z]` text, rename/copy sources included, first-seen order. Pure."""
    seen, res = set(), []
    for _, path, orig in entries(out):
        for p in (path, orig):
            if p and p not in seen:
                seen.add(p)
                res.append(p)
    return res
