#!/usr/bin/env python3
"""Zero-dependency, deterministic VS Code .vsix packager (Python 3 stdlib only)."""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
from pathlib import Path
import sys
import tempfile
from xml.sax.saxutils import escape, quoteattr
import zipfile

ZIP_DATE_TIME = (1980, 1, 1, 0, 0, 0)

CONTENT_TYPES = {
    ".cjs": "application/javascript",
    ".css": "text/css",
    ".html": "text/html",
    ".js": "application/javascript",
    ".json": "application/json",
    ".md": "text/markdown",
    ".mjs": "application/javascript",
    ".png": "image/png",
    ".svg": "image/svg+xml",
    ".txt": "text/plain",
    ".vsixmanifest": "text/xml",
    ".wasm": "application/wasm",
    ".xml": "text/xml",
}

ALWAYS_EXCLUDE = (
    ".git/**",
    ".vscode/**",
    ".vscodeignore",
    ".DS_Store",
    "package-lock.json",
    "package_vsix.py",
    "*.vsix",
    "*.vsix.tmp",
)


def _expand_double_star(pat: str) -> list[str]:
    out = [pat]
    if "/**/" in pat:
        cur = pat
        while "/**/" in cur:
            cur = cur.replace("/**/", "/", 1)
            out.append(cur)
    if pat.startswith("**/"):
        out.append(pat[3:])
    return out


def _matches_pattern(rel: str, pat: str) -> bool:
    pat = pat.strip().replace("\\", "/")
    if pat.startswith("./"):
        pat = pat[2:]
    if pat.startswith("/"):
        pat = pat[1:]
    if not pat:
        return False
    if pat.endswith("/"):
        prefix = pat
        return rel.startswith(prefix)
    if pat.endswith("/**"):
        base = pat[:-3]
        if rel == base or rel.startswith(base + "/"):
            return True
    has_slash = "/" in pat
    basename = rel.rsplit("/", 1)[-1]
    for cand in _expand_double_star(pat):
        if fnmatch.fnmatchcase(rel, cand):
            return True
        if not has_slash and fnmatch.fnmatchcase(basename, cand):
            return True
    return False


def _load_ignore_rules(root: Path) -> list[tuple[bool, str]]:
    rules: list[tuple[bool, str]] = []
    ignore_file = root / ".vscodeignore"
    if not ignore_file.is_file():
        return rules
    for raw in ignore_file.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("!"):
            rules.append((False, line[1:]))
        else:
            rules.append((True, line))
    return rules


def _collect_files(root: Path, out_path: Path) -> list[str]:
    rules = _load_ignore_rules(root)
    out_resolved = out_path.resolve()
    collected: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(
            d for d in dirnames if d not in (".git", ".vscode") and not (Path(dirpath) / d).is_symlink()
        )
        for name in sorted(filenames):
            full = Path(dirpath) / name
            if full.is_symlink():
                continue
            if full.resolve() == out_resolved:
                continue
            rel = full.relative_to(root).as_posix()
            if any(_matches_pattern(rel, pat) for pat in ALWAYS_EXCLUDE):
                continue
            ignored = False
            for is_ignore, pat in rules:
                if _matches_pattern(rel, pat):
                    ignored = is_ignore
            if not ignored:
                collected.append(rel)
    collected.sort()
    return collected


def _content_types_xml(rel_files: list[str]) -> bytes:
    exts = {".vsixmanifest"}
    overrides: list[str] = []
    for rel in rel_files:
        suffix = Path(rel).suffix.lower()
        if suffix:
            exts.add(suffix)
        else:
            overrides.append(f"/extension/{rel}")
    lines = [
        '<?xml version="1.0" encoding="utf-8"?>',
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">',
    ]
    for ext in sorted(exts):
        ctype = CONTENT_TYPES.get(ext, "application/octet-stream")
        lines.append(f"  <Default Extension={quoteattr(ext)} ContentType={quoteattr(ctype)}/>")
    for part in sorted(overrides):
        lines.append(f'  <Override PartName={quoteattr(part)} ContentType="text/plain"/>')
    lines.append("</Types>")
    return ("\n".join(lines) + "\n").encode("utf-8")


def _manifest_url(value: object) -> str:
    if isinstance(value, dict):
        value = value.get("url")
    return value.strip() if isinstance(value, str) else ""


def _discovery_tags(pkg: dict) -> str:
    tags = list(pkg.get("keywords") or ())
    for language in (pkg.get("contributes") or {}).get("languages", ()):
        for suffix in language.get("extensions") or ():
            suffix = suffix.removeprefix(".")
            if suffix:
                tags.append(f"__ext_{suffix}")
    return ",".join(dict.fromkeys(tags))


def _vsixmanifest_xml(pkg: dict, rel_files: list[str]) -> bytes:
    name = pkg.get("name")
    version = pkg.get("version")
    publisher = pkg.get("publisher")
    engine = (pkg.get("engines") or {}).get("vscode")
    for field_name, val in (("name", name), ("version", version), ("publisher", publisher), ("engines.vscode", engine)):
        if not isinstance(val, str) or not val.strip():
            raise ValueError(f"package.json missing required string field '{field_name}'")

    display_name = pkg.get("displayName") or name
    description = pkg.get("description") or ""
    categories = ",".join(str(c) for c in (pkg.get("categories") or []))
    tags = _discovery_tags(pkg)
    repo = _manifest_url(pkg.get("repository"))
    support = _manifest_url(pkg.get("bugs"))
    homepage = _manifest_url(pkg.get("homepage"))
    rel_set = set(rel_files)

    props = [
        ("Microsoft.VisualStudio.Code.Engine", engine),
        ("Microsoft.VisualStudio.Code.ExtensionDependencies", ""),
        ("Microsoft.VisualStudio.Code.ExtensionPack", ""),
        ("Microsoft.VisualStudio.Code.ExtensionKind", "workspace"),
        ("Microsoft.VisualStudio.Code.LocalizedLanguages", ""),
    ]
    if repo:
        props.extend([
            ("Microsoft.VisualStudio.Services.Links.Source", repo),
            ("Microsoft.VisualStudio.Services.Links.Getstarted", repo),
            ("Microsoft.VisualStudio.Services.Links.GitHub", repo),
        ])

    if support:
        props.append(("Microsoft.VisualStudio.Services.Links.Support", support))
    if homepage:
        props.append(("Microsoft.VisualStudio.Services.Links.Learn", homepage))

    assets = [("Microsoft.VisualStudio.Code.Manifest", "extension/package.json")]
    if "README.md" in rel_set:
        assets.append(("Microsoft.VisualStudio.Services.Content.Details", "extension/README.md"))
    if "LICENSE.txt" in rel_set:
        assets.append(("Microsoft.VisualStudio.Services.Content.License", "extension/LICENSE.txt"))

    lines = [
        '<?xml version="1.0" encoding="utf-8"?>',
        '<PackageManifest Version="2.0.0" xmlns="http://schemas.microsoft.com/developer/vsx-schema/2011" xmlns:d="http://schemas.microsoft.com/developer/vsx-schema-design/2011">',
        "  <Metadata>",
        f'    <Identity Language="en-US" Id={quoteattr(name)} Version={quoteattr(version)} Publisher={quoteattr(publisher)}/>',
        f"    <DisplayName>{escape(display_name)}</DisplayName>",
        f'    <Description xml:space="preserve">{escape(description)}</Description>',
    ]
    if tags:
        lines.append(f"    <Tags>{escape(tags)}</Tags>")
    if categories:
        lines.append(f"    <Categories>{escape(categories)}</Categories>")
    lines.append("    <GalleryFlags>Public</GalleryFlags>")
    lines.append("    <Properties>")
    for pid, pval in props:
        lines.append(f"      <Property Id={quoteattr(pid)} Value={quoteattr(pval)}/>")
    lines.append("    </Properties>")
    if "LICENSE.txt" in rel_set:
        lines.append("    <License>extension/LICENSE.txt</License>")
    lines.extend([
        "  </Metadata>",
        "  <Installation>",
        '    <InstallationTarget Id="Microsoft.VisualStudio.Code"/>',
        "  </Installation>",
        "  <Dependencies/>",
        "  <Assets>",
    ])
    for atype, apath in assets:
        lines.append(f'    <Asset Type={quoteattr(atype)} Path={quoteattr(apath)} Addressable="true"/>')
    lines.extend([
        "  </Assets>",
        "</PackageManifest>",
    ])
    return ("\n".join(lines) + "\n").encode("utf-8")


def _write_entry(zf: zipfile.ZipFile, arcname: str, data: bytes) -> None:
    zi = zipfile.ZipInfo(filename=arcname, date_time=ZIP_DATE_TIME)
    zi.compress_type = zipfile.ZIP_DEFLATED
    zi.create_system = 3
    zi.external_attr = 0o100644 << 16
    zf.writestr(zi, data, compress_type=zipfile.ZIP_DEFLATED)


def package_vsix(root: Path, out_path: Path) -> list[str]:
    pkg_path = root / "package.json"
    pkg = json.loads(pkg_path.read_text(encoding="utf-8"))
    rel_files = _collect_files(root, out_path)
    # Check what will ship. A compiled file can still be excluded by .vscodeignore.
    contributes = pkg.get("contributes", {})
    required = ["package.json", pkg.get("main"), "dist/reader/app.wasm"]
    required.extend(g.get("path") for g in contributes.get("grammars", []))
    required.extend(lang["configuration"] for lang in contributes.get("languages", []) if "configuration" in lang)
    for entry in required:
        if not isinstance(entry, str) or Path(entry).as_posix() not in rel_files or not (root / entry).stat().st_size:
            raise ValueError(f"missing, empty or excluded VSIX file: {entry!r}")

    out_path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=out_path.parent) as work:
        tmp_path = Path(work) / "extension.vsix"
        with zipfile.ZipFile(tmp_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            _write_entry(zf, "[Content_Types].xml", _content_types_xml(rel_files))
            _write_entry(zf, "extension.vsixmanifest", _vsixmanifest_xml(pkg, rel_files))
            for rel in rel_files:
                data = (root / rel).read_bytes()
                if rel == "README.md":
                    # Only the checkout and offline site can resolve links above the extension.
                    data = data.replace(b"](../../)", b"](https://github.com/qq-core/qq)")
                    data = data.replace(b"](../../STABILITY.md#", b"](https://qq-lang.com/stability/#")
                _write_entry(zf, f"extension/{rel}", data)
        os.replace(tmp_path, out_path)
    return ["[Content_Types].xml", "extension.vsixmanifest"] + [f"extension/{r}" for r in rel_files]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Package the VS Code extension into a deterministic .vsix archive.")
    ap.add_argument("--out", default="qq.vsix", help="Output .vsix path (default: qq.vsix)")
    ap.add_argument("--root", default=str(Path(__file__).resolve().parent), help="Extension root directory")
    args = ap.parse_args(argv)
    try:
        entries = package_vsix(Path(args.root).resolve(), Path(args.out))
    except (OSError, ValueError) as exc:
        print(f"package_vsix: {exc}", file=sys.stderr)
        return 1
    print(f"Packaged {args.out} ({len(entries)} entries)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
