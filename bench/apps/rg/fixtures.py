"""Pinned Linux projection and a separate bytes-based oracle for the shared search contract."""
import hashlib
import os
import re
import shutil
import tarfile
from pathlib import Path
from urllib.request import urlopen

from apps.flagship import digest

ARCHIVE = "linux-6.12.tar.xz"
URL = "https://cdn.kernel.org/pub/linux/kernel/v6.x/" + ARCHIVE
SHA256 = "b1a2562be56e42afb3f8489d4c2a7ac472ac23098f1ef1c1e40da601f54625eb"
EXTENSIONS = {".c", ".h", ".rs", ".S", ".dts", ".dtsi", ".cc", ".cpp", ".py", ".go", ".rst"}
QUERIES = {
    "literal": ("fixed", "spin_lock"),
    "regex": ("regex", r"EXPORT_SYMBOL(_GPL)?\([A-Za-z_][A-Za-z0-9_]*\)"),
    "rare": ("fixed", "start_kernel(void)"),
}
COVERAGE_QUERY = ("regex", "$")
REFERENCE_CASES = (*QUERIES, "coverage")
RULES = {
    ".gitignore": b"# Source filter\n/tools/\n*.dts\n!/arch/arm64/**/*.dts\n",
    "drivers/net/.gitignore": b"/wireless/\n",
}


def included(path):
    # Independent of the glob implementations in the programs.
    return not (path in ("edge/even\\", "edge/odd\\ ") or
                path in ("edge/desc/drop.c", "edge/prune/skip.c", "edge/dirs/sub/skip.c") or
                path in ("edge/bom-root.c", "edge/bom/first.c", "edge/bom/\ufefflater.c") or
                path.startswith(("tools/", "drivers/net/wireless/")) or
                (path.endswith(".dts") and not path.startswith("arch/arm64/")))


def extract(work, archive):
    if not archive:
        archive = work / ARCHIVE
        with urlopen(URL, timeout=120) as response, archive.open("xb") as f:
            shutil.copyfileobj(response, f)
    if digest(archive) != SHA256:
        raise ValueError(f"Expected the official {ARCHIVE}")
    tree = work / "linux"
    tree.mkdir()
    with tarfile.open(archive, "r|xz") as tar:
        for entry in tar:
            name = Path(entry.name)
            if not entry.isfile() or name.suffix not in EXTENSIONS:
                continue
            if name.parts[0] != "linux-6.12" or any(s.startswith(".") for s in name.parts):
                continue
            data = tar.extractfile(entry).read()
            if b"\0" in data or data.startswith(b"\xef\xbb\xbf") or "\n" in entry.name:
                continue
            out = tree.joinpath(*name.parts[1:])
            out.parent.mkdir(parents=True, exist_ok=True)
            with out.open("xb") as f:
                f.write(data)
    add_rules(tree)


def add_rules(tree):
    (tree / ".git").mkdir()
    for name, data in RULES.items():
        (tree / name).write_bytes(data)


def files(tree, tree_hash):
    # Never traverse links when rescanning the prepared tree.
    if tree.is_symlink() or not (tree / ".git").is_dir():
        raise ValueError("Expected a private source tree with a Git directory")
    for folder, children, names in os.walk(tree, onerror=raise_io):
        for name in children + names:
            path = Path(folder) / name
            if path.is_symlink():
                raise ValueError(f"Unexpected symlink {path}")
        relative = Path(folder).relative_to(tree).as_posix()
        tree_hash.update(b"D" + os.fsencode(relative) + b"\0")
        children.sort()
        for name in sorted(names):
            path = Path(folder) / name
            rel = path.relative_to(tree).as_posix()
            if not path.is_file() or (name.startswith(".") and rel not in RULES):
                raise ValueError(f"Unexpected file {rel}")
            data = path.read_bytes()
            tree_hash.update(b"F" + os.fsencode(rel) + b"\0" + hashlib.sha256(data).digest())
            yield rel, data


def raise_io(error):
    raise error


def fingerprint(tree):
    h = hashlib.sha256()
    for _ in files(tree, h):
        pass
    return h.hexdigest()


def line_count(data, kind, pattern):
    if not data or b"\0" in data:
        return 0
    expr = pattern.encode()
    if kind == "fixed":
        expr = re.escape(expr)
    search = re.compile(expr, re.ASCII).search
    return sum(search(line) is not None for line in data.removesuffix(b"\n").split(b"\n"))


def canonical(counts):
    return b"".join(p + b"\0%d\n" % n for p, n in sorted(counts.items()) if n)


def normalize(output):
    counts = {}
    pos = 0
    while pos < len(output):
        sep = output.index(b"\0", pos)
        end = output.index(b"\n", sep + 1)
        if not output.startswith(b"./", pos):
            raise ValueError("Expected a path relative to the search root")
        name = output[pos + 2:sep]
        value = output[sep + 1:end]
        if not name or name in counts or not value.isdigit() or value.startswith(b"0"):
            raise ValueError(f"Invalid or duplicate result for {name!r}")
        counts[name] = int(value)
        pos = end + 1
    return canonical(counts)


def reference(work):
    stats = {mode: dict(files=0, bytes=0, results={}) for mode in ("byte", "repo")}
    counts = {mode: {k: {} for k in REFERENCE_CASES} for mode in stats}
    h = hashlib.sha256()
    for rel, data in files(work / "linux", h):
        key = os.fsencode(rel)
        if rel in RULES:
            if data != RULES[rel]:
                raise ValueError(f"Unexpected contents in {rel}")
            continue
        results = {k: line_count(data, *q) for k, q in QUERIES.items()}
        results["coverage"] = data.count(b"\n") + (bool(data) and not data.endswith(b"\n"))
        for mode in ("byte", "repo") if included(rel) else ("byte",):
            stats[mode]["files"] += 1
            stats[mode]["bytes"] += len(data)
            for k, n in results.items():
                if n:
                    counts[mode][k][key] = n
    if (stats["byte"]["files"], stats["byte"]["bytes"]) != (70551, 1404213583):
        raise ValueError("Unexpected Linux projection")
    for mode, info in stats.items():
        if info["bytes"] < 2**30:
            raise ValueError("Each tier must scan at least 1 GiB")
        for k, hits in counts[mode].items():
            expected = canonical(hits)
            if not expected:
                raise ValueError(f"No {mode} matches for {k}")
            (work / f"{mode}-{k}.out").write_bytes(expected)
            info["results"][k] = dict(files=len(hits), lines=sum(hits.values()),
                                      sha256=hashlib.sha256(expected).hexdigest())
    return dict(url=URL, archive_sha256=SHA256, tree_sha256=h.hexdigest(), tiers=stats,
                queries=QUERIES)


def controls(folder):
    # The final c is at the end of a read. The end assertion sees LF or EOF there.
    block_end = b"a" * (3 * 65536 - 1) + b"c"
    sample = {
        "deep/anchor-eof": block_end,
        "deep/anchor-lf": block_end + b"\n",
        "deep/anchor-continues": block_end + b"d\n",
        "deep/regex-prefix": b"E" * (3 * 65536 - 7) + b"EXPORT_SYMBOL(_a1)\n",
        "deep/regex-suffix": b"x" * (3 * 65536 - 14) + b"EXPORT_SYMBOL(foo)\n",
        "deep/regex-reject": b"x" * (3 * 65536) + b"EXPORT_SYMBOL!(foo)\n",
        "deep/pike-word-hit": b"x" * (3 * 65536 - 4) + b"\xffEXPORT_SYMBOL(" + b"f" * 65
                             + b")\nignore\nEXPORT_SYMBOL(" + b"g" * 65 + b")\nnot_a_match\n",
        "deep/pike-word-miss": b"x" * (3 * 65536 - 3) + b"EXPORT_SYMBOL(" + b"f" * 65 + b")\n",
        "main.c": b"spin_lock spin_lock\r\n\nEXPORT_SYMBOL_GPL(fun)\nstart_kernel(void)",
        "other.h": b"abc\r\nabc\n\n\n\xffspin_lock\nliteral.*\n",
        "utf8/\u03bb": "caf\u00e9 spin_lock\n".encode(),
        "empty": b"",
        "shortened": b"spin_loc\nEXPORT_SYMBOL(7bad)\n",
        "repetition": b"a" * 65536 + b"c\n",
        "edge/tab\tline\nraw": b"spin_lock\n",
        "binary": b"spin_lock\n\0start_kernel(void)",
        "deep/words": b"prefixed\nspin_lock\n".ljust(3 * 65536 - 4, b"a") + b"spin_lock spin_lock",
        "deep/early": b"spin_lock" + b"a" * (3 * 65536) + b"\nstart_kernel(void)",
        "deep/nested/name with spaces": b"EXPORT_SYMBOL(x)\n\n",
        "tools/format": b"spin_lock\n",
        "drivers/net/wireless/skip": b"spin_lock\n",
        "drivers/net/deeper/wireless/keep": b"spin_lock\n",
        "arch/arm64/deep/keep.dts": b"spin_lock\n",
        "arch/arm/skip.dts": b"spin_lock\n",
    }
    for name in ("even\\", "even\\ ", "odd\\", "odd\\ "):
        sample["edge/" + name] = b"spin_lock\n"
    for name in ("desc/keep.c", "desc/drop.c", "prune/skip.c", "dirs/keep.c", "dirs/sub/skip.c"):
        sample["edge/" + name] = b"spin_lock\n"
    for name in ("bom-root.c", "bom/edge/bom-root.c", "bom/first.c", "bom/deeper/first.c",
                 "bom/later.c", "bom/\ufefflater.c"):
        sample["edge/" + name] = b"spin_lock\n"
    for i in range(32):
        sample[f"d{i}/edge"] = b"x" * (65520 + i) + b"spin_lock\nEXPORT_SYMBOL(_a1)\n"
    # Sharing file batches must preserve path bytes and the short final batch.
    for i in range(141):
        sample[f"wide/test-{i}.c"] = b"spin_lock\n" if i % 3 else b"no match"
    sample["wide/add\nline.c"] = b"spin_lock\n"
    sample["wide/skip.dts"] = b"spin_lock\n"
    for name, data in sample.items():
        dst = folder / name
        dst.parent.mkdir(exist_ok=True, parents=True)
        dst.write_bytes(data)
    add_rules(folder)
    # Two backslashes leave both spaces unescaped. A third quotes the first space.
    escaped_spaces = rb"even\\  " + b"\n" + rb"odd\\\  " + b"\n"
    descendants = b"desc/**\n!desc/keep.c\nprune/\n!prune/**\ndirs/**/\n"
    (folder / "edge/.gitignore").write_bytes(escaped_spaces + descendants)
    bom = b"\xef\xbb\xbf"
    (folder / ".gitignore").write_bytes(bom + b"/edge/bom-root.c\n" + RULES[".gitignore"])
    (folder / "edge/bom/.gitignore").write_bytes(bom + b"/first.c\r\n" + bom + b"later.c\r\n")
    (folder / ".hidden").write_bytes(b"spin_lock")
    (folder / ".git" / "skip").write_bytes(b"spin_lock")
    (folder / "deep/.cache").mkdir()
    (folder / "deep/.cache/hide").write_bytes(b"spin_lock")
    (folder / "alias").symlink_to("main.c")
    (folder / "loop").symlink_to(".", target_is_directory=True)
    return sample
