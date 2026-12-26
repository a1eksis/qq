#!/usr/bin/env python3
"""Create the qq-hash trees and stream their independent manifest references."""
import hashlib
import hmac
import os
import stat
import subprocess
import struct
import sys
import tempfile
import zlib
from pathlib import Path

KEY = b"qq-hash benchmark key"
BLOCK = 128 * 1024
SMALL_FILES = 20_000
LARGE_FILES = 8
LARGE_FILE_BYTES = 128 * 1024 * 1024


def reference(root):
    """Return manifest, total input bytes, and file count using one bounded buffer."""
    names = sorted(p.relative_to(root).as_posix().encode("utf8")
                   for p in root.rglob("*") if not p.is_symlink() and p.is_file())
    body = bytearray(b"QHASH001" + struct.pack("<I", len(names)))
    total = 0
    block = bytearray(BLOCK)
    view = memoryview(block)
    for raw_name in names:
        path = root.joinpath(*raw_name.decode("utf8").split("/"))
        sha = hashlib.sha256()
        crc = 0
        size = 0
        with path.open("rb", buffering=0) as stream:
            while True:
                count = stream.readinto(block)
                if not count:
                    break
                chunk = view[:count]
                sha.update(chunk)
                crc = zlib.crc32(chunk, crc)
                size += count
        body.extend(struct.pack("<I", len(raw_name)))
        body.extend(raw_name)
        body.extend(struct.pack("<Q32sI", size, sha.digest(), crc))
        total += size
    body.extend(hmac.digest(KEY, body, "sha256"))
    return bytes(body), total, len(names)


def create_small(root):
    for i in range(SMALL_FILES):
        name = f"dir-{i % 200:03}/file-{i:05}.bin"
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(hashlib.shake_256(f"qq-hash-small-{i}".encode()).digest(512))


def create_large(root):
    for i in range(LARGE_FILES):
        path = root / f"part-{i:02}.bin"
        with path.open("wb") as stream:
            for j in range(LARGE_FILE_BYTES // BLOCK):
                pattern = hashlib.shake_256(f"qq-hash-large-{i}-{j}".encode()).digest(BLOCK)
                stream.write(pattern)


def create_edge(root):
    records = {
        "empty": b"",
        "a/x": b"x",
        "a-b": b"-",
        "a.y": b".",
        "Ω/你好": b"utf8",
        "with space": b"space",
        "size-55": b"x" * 55,
        "size-56": b"x" * 56,
        "size-64": b"x" * 64,
        "size-128k": b"x" * BLOCK,
        "size-128k-plus": b"x" * (BLOCK + 1),
    }
    for name, data in records.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    (root / "empty-dir").mkdir()
    for name, target in (("to-file", "a/x"), ("to-dir", "a"), ("dangling", "absent")):
        (root / name).symlink_to(target)
    os.mkfifo(root / "pipe")


def check_path_controls(work, bins, modes):
    root = work / "tree" / "edge"
    expected = (work / "reference" / "edge.manifest").read_bytes()
    with tempfile.TemporaryDirectory(prefix="path-controls-", dir=work) as td:
        directory = Path(td)
        root_link = directory / "root-link"
        root_link.symlink_to(root, target_is_directory=True)
        (directory / "real").mkdir()
        victim = directory / "victim"
        victim.write_bytes(b"preserve-output")
        target = directory / "manifest"
        for name, binary in bins.items():
            permissions = set()
            for mode in modes:
                def check(src, dst, success):
                    done = subprocess.run([binary, src, dst, "1", mode], cwd=directory,
                                          capture_output=True, timeout=20)
                    if (done.returncode < 0 or (done.returncode == 0) != success or
                            victim.read_bytes() != b"preserve-output"):
                        raise AssertionError((name, mode, src, dst, done.returncode, done.stderr))
                    if success:
                        if target.is_symlink() or target.read_bytes() != expected:
                            raise AssertionError((name, mode, dst, "incorrect publication"))
                        permissions.add(stat.S_IMODE(target.stat().st_mode))
                        target.unlink()
                    if sorted(p.name for p in directory.iterdir()) != ["real", "root-link", "victim"]:
                        raise AssertionError((name, mode, src, dst, "unexpected file after publication"))

                for suffix in ("", "/", "///"):
                    check(str(root_link) + suffix, target, False)
                for spelling in ("", ".", "..", "victim/", "victim///", "missing/", "victim/.",
                                 "victim/..", "missing/../victim", "victim/../victim", "real"):
                    check(root, spelling, False)
                # A valid parent followed by .. must still work. Resolve parents in order.
                check(str(root) + "///", "real/../manifest", True)
                target.symlink_to(victim.name)
                check(root, target, True)
                os.link(victim, target)
                check(root, "manifest", True)
            if len(permissions) != 1:
                raise AssertionError((name, permissions, "publication modes differ"))


def check_worker_count(workers, files):
    if type(files) is not int or files < 0:
        raise ValueError("invalid prepared file count")
    if workers > files:
        raise ValueError(f"fixture has too few regular files for {workers} workers ({files} available)")


def check_worker_fallback(work, bins, run_binary, modes):
    """Check sparse trees and verify that the runner rejects reduced worker counts."""
    with tempfile.TemporaryDirectory(prefix="worker-fallback-", dir=work) as td:
        directory = Path(td)
        interposer = directory / "fail-create.c"
        library = directory / "fail-create.so"
        interposer.write_text(
            "#include <dlfcn.h>\n#include <errno.h>\n#include <pthread.h>\n"
            "#include <stdlib.h>\n"
            "int pthread_create(pthread_t *thread, const pthread_attr_t *attr, "
            "void *(*start)(void *), void *arg) {\n"
            "    static int calls;\n"
            "    int (*real_create)(pthread_t *, const pthread_attr_t *, "
            "void *(*)(void *), void *) = dlsym(RTLD_NEXT, \"pthread_create\");\n"
            "    const char *text = getenv(\"QQ_HASH_FAIL_CREATE_AT\");\n"
            "    if (text && ++calls == atoi(text)) return EAGAIN;\n"
            "    return real_create(thread, attr, start, arg);\n}\n")
        subprocess.run(["clang", "-shared", "-fPIC", "-O2", "-Wall", "-Wextra",
                        "-Werror", interposer, "-ldl", "-pthread", "-o", library], check=True)
        roots = {"empty": directory / "empty", "three": directory / "three"}
        (roots["empty"] / "empty-dir").mkdir(parents=True)
        roots["three"].mkdir()
        for name, data in (("a", b"a"), ("b", b"bb"), ("c", b"ccc")):
            (roots["three"] / name).write_bytes(data)
        entries = ["empty", "empty.manifest", "fail-create.c", "fail-create.so",
                   "three", "three.manifest"]
        for label in roots:
            (directory / f"{label}.manifest").write_bytes(b"previous-manifest")

        def fail_create_at(at):
            env = os.environ.copy()
            old_preload = env.get("LD_PRELOAD")
            env["LD_PRELOAD"] = str(library) + (":" + old_preload if old_preload else "")
            env["QQ_HASH_FAIL_CREATE_AT"] = str(at)
            return env

        def check_manifest(dst, expected, label, mode):
            if dst.read_bytes() != expected or sorted(p.name for p in directory.iterdir()) != entries:
                raise AssertionError((label, mode, "manifest mismatch or temporary leak"))

        for label, root in roots.items():
            expected = reference(root)[0]
            dst = directory / f"{label}.manifest"
            for mode in modes:
                dst.write_bytes(b"previous-manifest")
                try:
                    run_binary(work, bins["c"], root, dst, 64, mode, timeout=20)
                except RuntimeError as error:
                    if str(error).count("fewer hash workers available than requested") != 1:
                        raise
                else:
                    raise AssertionError((label, mode, "reduced worker count was accepted"))
                check_manifest(dst, expected, label, mode)
                dst.write_bytes(b"previous-manifest")
                # The calling thread handles one partition. Only nonempty partitions need workers.
                env = fail_create_at(1 if label == "empty" else 3)
                run_binary(work, bins["qq"], root, dst, 64, mode, timeout=20, env=env)
                check_manifest(dst, expected, label, mode)
        for fail_at in (1, 2):
            expected = reference(roots["three"])[0]
            dst = directory / "three.manifest"
            env = fail_create_at(fail_at)
            for mode in modes:
                dst.write_bytes(b"previous-manifest")
                try:
                    run_binary(work, bins["c"], roots["three"], dst, 3, mode, timeout=20, env=env)
                except RuntimeError as error:
                    if str(error).count("fewer hash workers available than requested") != 1:
                        raise
                else:
                    raise AssertionError((fail_at, mode, "failed thread creation was accepted"))
                check_manifest(dst, expected, fail_at, mode)

                if fail_at == 2:
                    dst.write_bytes(b"previous-manifest")
                    try:
                        run_binary(work, bins["qq"], roots["three"], dst, 64, mode, timeout=20, env=env)
                    except RuntimeError as error:
                        if "could not publish manifest" not in str(error):
                            raise
                    else:
                        raise AssertionError((mode, "qq did not attempt a second worker"))
                    check_manifest(dst, b"previous-manifest", "qq worker failure", mode)


def prepare(work, variants=("small", "large", "edge")):
    work.mkdir(parents=True, exist_ok=True)
    for variant in variants:
        root = work / "tree" / variant
        root.mkdir(parents=True, exist_ok=False)
        if variant == "small":
            create_small(root)
        elif variant == "large":
            create_large(root)
        elif variant == "edge":
            create_edge(root)
        else:
            raise ValueError("unknown fixture variant " + variant)
        manifest, total, count = reference(root)
        expected = work / "reference" / f"{variant}.manifest"
        expected.parent.mkdir(parents=True, exist_ok=True)
        expected.write_bytes(manifest)
        sha = hashlib.sha256(manifest).hexdigest()
        print(f"{variant} files={count} bytes={total} manifest_sha256={sha}", flush=True)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        raise SystemExit("usage: fixtures.py WORK [small large edge ...]")
    prepare(Path(sys.argv[1]).resolve(), sys.argv[2:] or ("small", "large", "edge"))
