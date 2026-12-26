#!/usr/bin/env python3
"""Link mutually dependent static archives through both package link plans."""

import argparse
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
LEFT = "qq_archive_left"
RIGHT = "qq_archive_right"


def run(args, cwd, config, expected=0):
    result = subprocess.run(args, cwd=cwd, env=config, text=True, capture_output=True, timeout=60)
    assert result.returncode == expected, (args, result.returncode, result.stdout, result.stderr)
    return result


def archives(directory, cc, ar, config):
    # The entry and leaf must be in separate objects so the linker pulls them
    # from the left archive at different points in the link.
    units = {
        "entry": "int archive_middle(void); int archive_entry(void) { return archive_middle(); }",
        "middle": "int archive_leaf(void); int archive_middle(void) { return archive_leaf(); }",
        "leaf": "int archive_leaf(void) { return 42; }",
    }
    for name, source in units.items():
        (directory / f"{name}.c").write_text(source + "\n")
        run([cc, "-c", f"{name}.c", "-o", f"{name}.o"], directory, config)
    run([ar, "rcs", f"lib{LEFT}.a", "entry.o", "leaf.o"], directory, config)
    run([ar, "rcs", f"lib{RIGHT}.a", "middle.o"], directory, config)


def check(qq: Path, qqc: Path) -> None:
    cc, ar = shutil.which("cc"), shutil.which("ar")
    if os.name != "posix" or not cc or not ar:
        print("SKIP package static link order requires POSIX cc and ar")
        return
    with tempfile.TemporaryDirectory(prefix="qq-static-link-order-") as tmp:
        root = Path(tmp)
        app = root / "app"
        library = app / "native libs"
        library.mkdir(parents=True)
        fake_bin = root / "tools"
        fake_bin.mkdir()
        config = dict(os.environ, QQ_HOME=str(root / "home"), QQ_CACHE=str(root / "cache"),
                      QQ_STD=str(ROOT / "std"), PATH=str(fake_bin) + os.pathsep + os.environ.get("PATH", os.defpath))
        archives(library, cc, ar, config)
        fake = fake_bin / "pkg-config"
        flags = f"-L{shlex.quote(str(library))} -l{LEFT}"
        fake.write_text(f"#!/bin/sh\n[ \"$*\" = '--libs qq-archive-fixture' ] || exit 1\nprintf '%s\\n' {shlex.quote(flags)}\n")
        fake.chmod(0o755)
        (app / "main.qq").write_text(
            'extern "archive_entry" entry() i32 uses io\nmain() i32 uses io mem: entry()\n'
        )
        manifest = app / "qq.toml"
        base = 'name="app"\nversion="1.0.0"\n'

        def build(phase):
            for compiler, stage in ((qq, "selfhost"), (qqc, "stage0")):
                out = root / f"{phase}-{stage}"
                run([compiler, "build", "-t", "native", "main.qq", "-o", out], app, config)
                result = run([out], app, config, expected=42)
                assert not result.stdout and not result.stderr, result

        manifest.write_text(
            base + f'[link]\nsearch=["native libs"]\nlibs=["{LEFT}", "{RIGHT}", "{LEFT}"]\n'
        )
        build("repeated")

        # Alphabetical order would put the provider first. Both direct edges
        # are present, but the consumer still needs to precede its provider.
        for name in ("aprovider", "zconsumer"):
            package = root / name
            package.mkdir()
            (package / "lib.qq").write_text("value() int: 1\n")
            text = f'name="{name}"\nversion="1.0.0"\n'
            if name == "aprovider":
                text += '[link]\npkg_config=["qq-archive-fixture"]\n'
            else:
                text += f'[deps]\naprovider={{path="../aprovider"}}\n[link]\nlibs=["{RIGHT}"]\n'
            (package / "qq.toml").write_text(text)
        manifest.write_text(
            base + '[deps]\naprovider={path="../aprovider"}\nzconsumer={path="../zconsumer"}\n'
            '[allow-unsafe]\naprovider=["extern"]\nzconsumer=["extern"]\n'
            f'[link]\nlibs=["{LEFT}"]\n'
        )
        run([qq, "sync", "--json"], app, config)
        build("transitive")
    print("PASS package native static archive order on Selfhost and Stage 0")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin" / "qq")
    parser.add_argument("--qqc", type=Path, default=ROOT / "target" / "release" / "qqc")
    args = parser.parse_args()
    check(args.qq.resolve(), args.qqc.resolve())
