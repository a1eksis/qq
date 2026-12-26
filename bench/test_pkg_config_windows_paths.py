#!/usr/bin/env python3
"""Check native library search arguments on Windows under Wine."""

import argparse
import json
import ntpath
from pathlib import Path
import shutil
import subprocess
import tempfile

PKG_CONFIG = """\
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int main(int argc, char **argv) {
    const char *dir = getenv("QQ_FIXTURE_LIBRARY_PATH");
    if (!dir || argc != 3 || strcmp(argv[1], "--libs") || strcmp(argv[2], "windows-fixture")) return 2;
    printf("-L'%s' -lwindows_fixture\\n", dir);
    return 0;
}
"""

LINKER = """\
#include <direct.h>
#include <stdio.h>
#include <stdlib.h>
int main(int argc, char **argv) {
    char cwd[4096];
    if (!_getcwd(cwd, sizeof cwd)) return 2;
    FILE *out = fopen(getenv("QQ_FIXTURE_LINK_TRACE"), "w");
    if (!out) return 2;
    fprintf(out, "%s\\n", cwd);
    for (int i = 1; i < argc; ++i) fprintf(out, "%s\\n", argv[i]);
    fclose(out);
    return 79;
}
"""


def z_path(path):
    return "Z:" + path.resolve().as_posix()


def path_key(cwd, path):
    return ntpath.normcase(ntpath.normpath(ntpath.join(cwd, path)))


def check(args, prefix, root, cross):
    app, host_tools, temp, sdk = (root / name for name in ("app", "host-tools", "temp", "SDK Lib"))
    for folder in (app / "lib", host_tools, temp, sdk):
        folder.mkdir(parents=True)
    for name, fixture in (("pkg-config", PKG_CONFIG), ("clang", LINKER)):
        source = root / f"{name}.c"
        source.write_text(fixture, encoding="ascii")
        subprocess.run([args.cc, "-Wall", "-Werror", "-o", host_tools / f"{name}.exe", source],
                       check=True, timeout=30)
    (app / "main.qq").write_text("main() int: 0\n", encoding="ascii")
    base = f"C:\\{root.name}"
    sdk_path = base + "\\SDK Lib"
    pkg_config = '[link]\npkg_config = ["windows-fixture"]\n'
    trace, batch = root / "link-trace", root / "call.cmd"
    settings = dict(PATH="/usr/bin:/bin", WINEPREFIX=str(prefix), WINEDEBUG="-all",
                    QQ_STD=z_path(args.std), QQ_NO_CACHE="1", QQ_HOME=base + "\\home",
                    QQ_CACHE=base + "\\cache", TMP=base + "\\temp", TEMP=base + "\\temp")

    def run(tool, workdir, directory):
        cwd = base + "\\app" if workdir == app else ntpath.normpath(z_path(workdir))
        exe = ntpath.normpath(z_path(tool))
        source = "main.qq" if workdir == app else base + "\\app\\main.qq"
        lines = ["@echo off", f'cd /d "{cwd}"', f'set "PATH={base}\\host-tools;%PATH%"',
                 f'set "QQ_FIXTURE_LINK_TRACE={base}\\link-trace"',
                 f'set "QQ_FIXTURE_LIBRARY_PATH={directory}"',
                 f'"{exe}" build -t native -g -o "{base}\\app.exe" "{source}"', "exit /b %errorlevel%"]
        batch.write_bytes(("\r\n".join(lines) + "\r\n").encode("ascii"))
        return subprocess.run([args.wine, "cmd.exe", "/d", "/c", base + "\\call.cmd"],
                              cwd=workdir, env=settings, text=True, capture_output=True, timeout=45)

    routes = [("Selfhost", args.qq)] + ([("Stage 0", args.qqc)] if args.qqc else [])
    cases = (("forward", app, sdk_path.replace("\\", "/"), sdk_path),
             ("relative", app, "lib", base + "\\app\\lib"),
             ("backslash", app, sdk_path, sdk_path),
             ("rooted from Z:", cross, sdk_path[2:].replace("\\", "/"), sdk_path))
    ok = True
    for route, tool in routes:
        for label, workdir, directory, expected in cases:
            for source in ("manifest", "pkg-config"):
                config = (f'[link]\nsearch = [{json.dumps(directory)}]\nlibs = ["windows_fixture"]\n'
                          if source == "manifest" else pkg_config)
                (app / "qq.toml").write_text(config, encoding="ascii")
                trace.unlink(missing_ok=True)
                result = run(tool, workdir, directory)
                assert result.returncode == 1 and trace.is_file(), (route, source, label, result)
                cwd, *flags = trace.read_text(encoding="ascii").splitlines()
                search = [flag[2:] if flag != "-L" else flags[i + 1]
                          for i, flag in enumerate(flags) if flag.startswith("-L")]
                assert flags.count("-lwindows_fixture") == 1 and len(search) == 1, (route, source, label, flags)
                actual = path_key(cwd, search[0])
                matched = actual == path_key(cwd, expected)
                ok = ok and matched
                print(f"{'PASS' if matched else 'FAIL'} {route} {source} {label} {search[0]!r}", flush=True)
    return ok


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, required=True, help="Windows qq executable")
    parser.add_argument("--qqc", type=Path, help="optional Windows Stage 0 executable")
    parser.add_argument("--wine-prefix", type=Path, required=True)
    parser.add_argument("--wine", default=shutil.which("wine64") or "/usr/lib/wine/wine64")
    parser.add_argument("--cc", default="x86_64-w64-mingw32-gcc")
    parser.add_argument("--std", type=Path, default=Path(__file__).resolve().parents[1] / "std")
    parser.add_argument("--temp-dir", type=Path, help="parent directory for the project on Z:")
    args = parser.parse_args()
    prefix = args.wine_prefix.resolve()
    drive_c = prefix / "drive_c"
    mounts = prefix / "dosdevices"
    if (mounts / "c:").resolve() != drive_c or (mounts / "z:").resolve() != Path("/"):
        parser.error("the Wine prefix must map C: to drive_c and Z: to /")
    with tempfile.TemporaryDirectory(prefix="qql-", dir=drive_c) as root, \
         tempfile.TemporaryDirectory(prefix="qql-z-", dir=args.temp_dir) as cross:
        ok = check(args, prefix, Path(root), Path(cross))
    raise SystemExit(0 if ok else 1)


if __name__ == "__main__":
    main()
