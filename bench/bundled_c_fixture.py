"""Compile and consume a library with bundled C sources."""
import subprocess
import sys


def coff_archive_members(path):
    data = path.read_bytes()
    assert data.startswith(b"!<arch>\n"), path
    members = []
    offset = 8
    while offset + 60 <= len(data):
        header = data[offset:offset + 60]
        name = header[:16].decode("ascii", errors="replace").strip().rstrip("/")
        size = int(header[48:58].decode("ascii").strip())
        body_start = offset + 60
        body = data[body_start:body_start + size]
        if len(body) >= 20 and int.from_bytes(body[:2], "little") in (0x14C, 0x8664, 0xAA64):
            members.append((name, int.from_bytes(body[4:8], "little")))
        offset = body_start + size + (size & 1)
    return members


def check_bundled_c_library(qq, cc, root, env, *, windows=sys.platform == "win32", run=subprocess.run):
    root.mkdir()
    (root / "src").mkdir()
    (root / "qq.toml").write_text(
        'name = "static-bundle"\nversion = "0.1.0"\n'
        '[link]\nc_sources = ["left.c", "right.c"]\n', encoding="utf-8",
    )
    (root / "left.c").write_text("int left_value(void) { return 19; }\n", encoding="utf-8")
    (root / "right.c").write_text("int right_value(void) { return 23; }\n", encoding="utf-8")
    (root / "src/lib.qq").write_text(
        'extern "left_value" left() int uses io\n'
        'extern "right_value" right() int uses io\n'
        'bundle_total() int uses io mem: left() + right()\n', encoding="utf-8",
    )
    consumer = root / "consumer.c"
    binary = root / ("consumer.exe" if windows else "consumer")
    targets = [("staticlib", "lib-qq-static.lib", [])] if windows else [
        ("staticlib", "lib-qq-static.a", ["-lm"]),
        ("so", "lib-qq-shared.so", [f"-Wl,-rpath,{root}", "-lm"]),
    ]
    consumer_env = env if windows else None
    for target, output_name, flags in targets:
        library = root / output_name
        result = run(
            [str(qq), "build", "-t", target, "--emit-header", "-o", str(library), "src/lib.qq"],
            cwd=root, env=env, text=True, capture_output=True, timeout=60,
        )
        assert result.returncode == 0, (qq, target, result.stdout, result.stderr)
        header = library.with_suffix(".h")
        assert library.is_file() and header.is_file(), (library, header)
        if windows:
            members = coff_archive_members(library)
            assert members and any("qq_bundle_0.o" in member for member, _ in members), members
            assert all(timestamp == 0 for _, timestamp in members), members
        consumer.write_text(
            f'#include "{header.name}"\nint main(void) {{ return bundle_total() == 42 ? 0 : 1; }}\n',
            encoding="utf-8",
        )
        built = run(
            [str(cc), "-std=c11", str(consumer), str(library), *flags, "-o", str(binary)],
            cwd=root, env=consumer_env, text=True, capture_output=True, timeout=60,
        )
        assert built.returncode == 0, (qq, target, built.stdout, built.stderr)
        executed = run([str(binary)], cwd=root, env=consumer_env, capture_output=True, timeout=30)
        assert executed.returncode == 0, (qq, target, executed.returncode, executed.stderr)
