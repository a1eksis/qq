#!/usr/bin/env python3
"""Preview documentation fragments in filename order. Use --write to apply and remove them.

Add docs/changes/<topic>.md with one or more destinations. Each heading names an
existing section. Each bullet is one line. To replace a bullet, quote its exact
old line with "> " immediately before the new one.

## SPEC.md / Types

- A tuple has a fixed number of elements.

## ai.txt / Names and types

- Read the first element of a tuple with `pair.0`.
"""
import argparse
from difflib import unified_diff
from html.entities import html5
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
CHANGES = Path("docs/changes")
FILES = ("SPEC.md", "ai.txt")


def read(path):
    path = ROOT / path
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"expected a regular file at {path}")
    text = path.read_bytes().decode("utf-8")
    lines = text.splitlines(keepends=True)
    if not lines or any(not line.endswith("\n") for line in lines) or "\r" in text or "\0" in text:
        raise ValueError(f"expected LF line endings and a final newline in {path}")
    return lines


def prose(lines):
    # Keep headings and quoted bullets inside examples out of the edit index.
    fence = None
    for i, line in enumerate(lines):
        marker = re.match(r"^ {0,3}(`{3,}|~{3,})(.*)", line)
        if fence:
            if marker and marker[1].startswith(fence) and not marker[2].strip(" \t"):
                fence = None
        elif marker and (marker[1][0] == "~" or "`" not in marker[2]):
            fence = marker[1]
        else:
            yield i, line
    if fence:
        raise ValueError("unclosed code fence in target document")


def entries(path, lines):
    target = old = None
    count = 0
    for n, raw in enumerate(lines, 1):
        line = raw.removesuffix("\n")
        where = f"{path}:{n}"
        if line != line.rstrip():
            raise ValueError(f"{where}: trailing whitespace")
        if old is not None and not line.startswith("- "):
            raise ValueError(f"{where}: expected a replacement bullet")
        if line.startswith("## "):
            if target and not count:
                raise ValueError(f"{where}: empty section")
            name, _, title = line[3:].partition(" / ")
            if name not in FILES or not title:
                raise ValueError(f"{where}: expected a document and section heading")
            target = name, title
            count = 0
        elif target and line.startswith("> - "):
            old = raw[2:]
        elif target and line.startswith("- "):
            if re.match(r"^- +(?:~{3,}|`{3,}[^`]*$)", line):
                raise ValueError(f"{where}: unexpected code fence in bullet")
            plain = re.sub(r"`[^`]*`|https?://\S*[^\s;]|&#(?:[0-9]+|[xX][0-9A-Fa-f]+);", "", line)
            if ";" in re.sub(r"&([A-Za-z0-9]+;)", lambda m: "" if m[1] in html5 else m[0], plain):
                raise ValueError(f"{where}: semicolon in prose")
            yield where, target, old, raw
            count += 1
            old = None
        elif line:
            raise ValueError(f"{where}: expected a heading or a single-line bullet")
    if old or not count:
        raise ValueError(f"{path}: incomplete fragment")


def diff(path, before, after):
    dest = f"b/{path}" if after else "/dev/null"
    return "".join(unified_diff(before, after, f"a/{path}", dest))


def roll():
    fragments = sorted(CHANGES / p.name for p in (ROOT / CHANGES).glob("*.md"))
    if not fragments:
        return ""
    docs = {name: read(name) for name in FILES}
    text = {name: dict(prose(lines)) for name, lines in docs.items()}
    locations = {}
    for name, lines in docs.items():
        heads = [(line[3:].rstrip(), i) for i, line in text[name].items() if line.startswith("## ")]
        for k, (title, start) in enumerate(heads):
            end = heads[k + 1][1] if k + 1 < len(heads) else len(lines)
            while end > start + 1 and not lines[end - 1].strip():
                end -= 1
            if (name, title) in locations:
                raise ValueError(f"{name}: ambiguous section {title!r}")
            locations[name, title] = range(start + 1, end)

    replacements, additions, removed = {}, {}, []
    for path in fragments:
        if not re.fullmatch(r"[a-z0-9][a-z0-9_-]*\.md", path.name):
            raise ValueError(f"invalid fragment filename {path}")
        lines = read(path)
        for where, key, old, new in entries(path, lines):
            if key not in locations:
                raise ValueError(f"{where}: unknown section {key}")
            name, _ = key
            span = locations[key]
            if old:
                matches = [i for i in span if text[name].get(i) == old]
                if len(matches) != 1 or (name, matches[0]) in replacements:
                    raise ValueError(f"{where}: stale, ambiguous or conflicting replacement")
                replacements[name, matches[0]] = new
            else:
                additions.setdefault((name, span.stop), []).append(new)
        removed.append(diff(path, lines, []))

    updates = []
    for name, lines in docs.items():
        out = []
        seen = set(text[name].values())
        for i in range(len(lines) + 1):
            extra = additions.get((name, i), [])
            if (name, i) in replacements:
                extra = [*extra, replacements[name, i]]
            for bullet in extra:
                if bullet in seen:
                    raise ValueError(f"{name}: duplicate bullet {bullet.strip()!r}")
                seen.add(bullet)
                out.append(bullet)
            if i < len(lines) and (name, i) not in replacements:
                out.append(lines[i])
        updates.append(diff(name, lines, out))
    return "".join(updates + removed)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--write", action="store_true", help="apply the complete diff with git apply")
    args = parser.parse_args()
    try:
        patch = roll().encode("utf-8")
    except (OSError, ValueError) as error:
        parser.error(str(error))
    if args.write and patch:
        return subprocess.run(["git", "apply", "--whitespace=error", "-"], cwd=ROOT, input=patch).returncode
    sys.stdout.buffer.write(patch)
    return 0


if __name__ == "__main__":
    sys.exit(main())
