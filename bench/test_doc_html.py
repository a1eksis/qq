#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check offline documentation against the public Markdown view."""

import argparse
import tempfile
from pathlib import Path
from xml.etree import ElementTree

from seed_fixture import seed_copy
from test_introspection import run


def page(source: str) -> ElementTree.Element:
    # The static reference is a well-formed fragment, independent of the search script.
    main = ElementTree.fromstring(source[source.index("<main>"):source.index("</main>") + 7])
    ids = [e.attrib["id"] for e in main.iter() if "id" in e.attrib]
    assert len(ids) == len(set(ids))
    assert {e.attrib["href"] for e in main.iter("a")} == {"#" + i for i in ids if i != "empty"}
    assert main.find(".//aside") is None and source.count("<script>") == 1
    return main


def check(qq: Path, qqc: Path, std: Path, tmp: Path):
    def doc(*args: str) -> str:
        result = run(qq, std, "doc", *args)
        assert result.returncode == 0, result
        return result.stdout

    symbol = doc("std/html.Tag.attr")
    assert "Signature: Tag.attr(key str) ?str" in symbol, symbol
    assert "Documentation: First raw value" in symbol, symbol

    base = tmp / "base.qq"
    base.write_text("other() uint: 3\n")
    src = tmp / "a&b'c.qq"
    src.write_text('''/// Small API for `Θ` & `<value>`. NUL \0
/// </section><aside>literal</aside>

import base
import std/str

/// Literal ``a`b`` and \\` followed by `c`.
/// Returns `<T>` & "quotes" unchanged, even </script>.
echo<T>(x T) T: x
struct A: n uint
struct B: n uint
A.get() uint: n
B.get() uint: n
inspect(s str="a<b&c") bool: str.starts_with(s, "a") && base.other()==3
/// Internal helper notes
_private() uint {5}; next() uint {7}
pkg hidden() uint { 3
 /// Internal body notes
}; last() uint {9}
test "not in API": assert(inspect())
''', encoding="utf-8")
    md = doc("--no-deps", str(src))
    result = doc("--html", "--no-deps", str(src))
    seed = seed_copy(tmp, qqc, forward_to=qq)
    stage0 = run(seed, std, "doc", "--html", "--no-deps", str(src))
    assert stage0.returncode == 0 and stage0.stdout == result, stage0
    main = page(result)
    sigs = [e.text for e in main.findall(".//h3/a/code")]
    assert sigs == [s[5:-1] for s in md.splitlines() if s.startswith("### `")]
    assert len(sigs) == 8 and "echo<T>(x T) T" in sigs, sigs
    assert "Internal" not in result and "Internal" not in md
    assert "Literal <code>a`b</code> and ` followed by <code>c</code>." in result
    text = "".join(main.itertext())
    assert src.stem in text and "Θ" in text and r"NUL \0" in text
    assert "</section><aside>literal</aside>" in text
    assert '& "quotes" unchanged, even </script>.' in text
    assert "not in API" not in result and "_private" not in result and "hidden()" not in result
    target = tmp / "api.html"
    assert not doc("--no-std", "--html", "-o", str(target), str(src))
    saved = target.read_bytes()
    combined = doc("--html", "--no-std", str(src))
    assert saved == combined.encode()
    stage0_target = tmp / "api-stage0.html"
    stage0_write = run(seed, std, "doc", "--no-std", "--html", "-o", str(stage0_target), str(src))
    assert stage0_write.returncode == 0 and stage0_target.read_bytes() == saved, stage0_write
    assert [e.text for e in page(combined).findall(".//h3/a/code")] == sigs + ["other() uint"]
    failed = run(qq, std, "doc", "--html", "-o", str(target), str(tmp / "missing.qq"))
    assert failed.returncode != 0 and target.read_bytes() == saved


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--qq", type=Path, default=Path("bin/qq"))
    parser.add_argument("--qqc", type=Path, default=Path("target/release/qqc"))
    parser.add_argument("--std", type=Path, default=Path("std"))
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="qq doc ") as tmp:
        check(args.qq.resolve(), args.qqc.resolve(), args.std.resolve(), Path(tmp))
    print("offline documentation checks passed")
