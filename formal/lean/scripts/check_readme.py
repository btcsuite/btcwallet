#!/usr/bin/env python3
"""Check that formal/lean/README.md still matches the Lean sources.

The walkthrough quotes Lean code by line range and indexes every theorem by
file and line. Both go stale as soon as a proof moves. This script checks:

1. Every code block introduced by a citation line of the form
   `Formal/X/Y.lean:N-M` (or `:N`) is byte-identical to those lines.
2. Every theorem index row names a theorem declared on the cited line.
3. Every theorem declared in an indexed file appears in that file's table,
   so a new theorem without an index row fails the check.

Run it from formal/lean: `python3 scripts/check_readme.py`. It exits 1 and
lists each mismatch when the README has drifted.
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
README = ROOT / "README.md"

CITE = re.compile(r"^`(Formal/[\w/]+\.lean):(\d+)(?:-(\d+))?`\s*$")
SECTION = re.compile(r"^### `(Formal/[\w/]+\.lean)` \(\d+\)")
ROW = re.compile(r"^\| `([^`]+)` \|.*\| (\d+) \|\s*$")
DECL = re.compile(r"^\s*(?:private\s+|protected\s+)*theorem\s+(\S+)")


def lines_of(path, cache={}):
    """Return the lines of a Lean file, without newlines, cached."""
    if path not in cache:
        cache[path] = (ROOT / path).read_text().split("\n")
    return cache[path]


def check_excerpts(readme, errors):
    """Compare each cited code block with the lines it cites."""
    count = 0
    for i, line in enumerate(readme):
        m = CITE.match(line)
        if not m:
            continue
        # The block starts at the next fence, after optional blank lines.
        j = i + 1
        while j < len(readme) and readme[j].strip() == "":
            j += 1
        if j >= len(readme) or not readme[j].startswith("```lean"):
            continue
        k = j + 1
        while k < len(readme) and not readme[k].startswith("```"):
            k += 1
        block = readme[j + 1:k]
        path, lo = m.group(1), int(m.group(2))
        hi = int(m.group(3) or lo)
        if not (ROOT / path).exists():
            errors.append(f"README:{i+1}: {path} does not exist")
            continue
        src = lines_of(path)[lo - 1:hi]
        count += 1
        if block != src:
            errors.append(
                f"README:{i+1}: excerpt differs from {path}:{lo}-{hi}"
            )
    return count


def check_index(readme, errors):
    """Check theorem index rows against declarations, both directions."""
    rows = 0
    path = None
    indexed = {}
    for i, line in enumerate(readme):
        s = SECTION.match(line)
        if s:
            path = s.group(1)
            indexed.setdefault(path, set())
            continue
        if line.startswith("## "):
            path = None
        r = ROW.match(line)
        if not (path and r):
            continue
        name, lineno = r.group(1), int(r.group(2))
        rows += 1
        indexed[path].add(lineno)
        src = lines_of(path)
        decl = DECL.match(src[lineno - 1]) if lineno <= len(src) else None
        short = name.split(".")[-1]
        if not decl or decl.group(1).split(".")[-1] != short:
            errors.append(
                f"README:{i+1}: `{name}` is not declared at {path}:{lineno}"
            )
    for path, seen in indexed.items():
        for n, src_line in enumerate(lines_of(path), 1):
            d = DECL.match(src_line)
            if d and n not in seen:
                errors.append(
                    f"{path}:{n}: theorem `{d.group(1)}` has no index row"
                )
    return rows


def main():
    readme = README.read_text().split("\n")
    errors = []
    excerpts = check_excerpts(readme, errors)
    rows = check_index(readme, errors)
    for e in errors:
        print(e)
    print(f"{excerpts} excerpts, {rows} index rows, {len(errors)} problems")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
