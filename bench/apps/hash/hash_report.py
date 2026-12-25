"""Filesystem and receipt checks for qq-hash result records."""
import hashlib
import json
import os
import stat
import struct
from pathlib import Path


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def tree_fingerprint(root):
    h = hashlib.sha256(b"qq-hash-tree-v2\0")
    root_stat = os.lstat(root)
    if not stat.S_ISDIR(root_stat.st_mode):
        raise ValueError("fixture root must be a real directory")
    h.update(struct.pack("<Iq", stat.S_IMODE(root_stat.st_mode), root_stat.st_mtime_ns))
    entries = sorted(root.rglob("*"), key=lambda path: os.fsencode(path.relative_to(root)))
    for path in entries:
        name = os.fsencode(path.relative_to(root))
        h.update(struct.pack("<I", len(name)) + name)
        info = os.lstat(path)
        h.update(struct.pack("<Iq", stat.S_IMODE(info.st_mode), info.st_mtime_ns))
        if stat.S_ISLNK(info.st_mode):
            target = os.fsencode(os.readlink(path))
            h.update(b"L" + struct.pack("<I", len(target)) + target)
        elif stat.S_ISDIR(info.st_mode):
            h.update(b"D")
        elif stat.S_ISREG(info.st_mode):
            h.update(b"F" + struct.pack("<Q", info.st_size) + bytes.fromhex(digest(path)))
        else:
            h.update(b"O")
    return h.hexdigest()


def open_results_dir(work, create=False):
    path = work / "results"
    if create:
        try:
            os.mkdir(path, 0o700)
        except FileExistsError:
            pass
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise ValueError("results must be a real directory") from exc
    if not stat.S_ISDIR(os.fstat(fd).st_mode):
        os.close(fd)
        raise ValueError("results must be a real directory")
    return fd


def read_result_file(dir_fd, name):
    if not name or name in (".", "..") or "/" in name:
        raise ValueError("invalid result filename")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    try:
        fd = os.open(name, flags, dir_fd=dir_fd)
    except OSError as exc:
        raise ValueError(f"result path is not a regular file: {name}") from exc
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise ValueError(f"result path is not a regular file: {name}")
    with os.fdopen(fd, "rb") as stream:
        return stream.read()


def stage_result_file(dir_fd, name, data):
    temporary = f".{name}.{os.urandom(12).hex()}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(temporary, flags, 0o600, dir_fd=dir_fd)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
    except BaseException:
        try:
            os.unlink(temporary, dir_fd=dir_fd)
        except OSError:
            pass
        raise
    return temporary


def publish_result_files(dir_fd, files):
    staged = []
    backups = {}
    published = []
    nonce = os.urandom(12).hex()
    committed = False
    try:
        for name, data in files:
            staged.append((name, stage_result_file(dir_fd, name, data)))
        for name, _ in files:
            backup = f".{name}.{nonce}.bak"
            try:
                os.replace(name, backup, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            except FileNotFoundError:
                continue
            backups[name] = backup
        for name, temporary in staged:
            os.replace(temporary, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            published.append(name)
        committed = True
    except BaseException as error:
        rollback_errors = 0
        for name in published:
            try:
                os.unlink(name, dir_fd=dir_fd)
            except FileNotFoundError:
                pass
            except OSError:
                rollback_errors += 1
        for name, backup in backups.items():
            try:
                os.replace(backup, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            except OSError:
                rollback_errors += 1
        if rollback_errors:
            raise OSError(f"result publication rollback failed for {rollback_errors} path(s)") from error
        raise
    finally:
        for _, temporary in staged:
            try:
                os.unlink(temporary, dir_fd=dir_fd)
            except OSError:
                pass
        if committed:
            for backup in backups.values():
                try:
                    os.unlink(backup, dir_fd=dir_fd)
                except OSError:
                    pass


def write_report(work, report):
    result_name = f"{report['variant']}-w{report['workers']}.json"
    result = (json.dumps(report, indent=2) + "\n").encode()
    identity = {key: value for key, value in report.items() if key != "samples"}
    receipt = {"version": 1, "result_sha256": hashlib.sha256(result).hexdigest(), "identity": identity}
    receipt_bytes = (json.dumps(receipt, indent=2) + "\n").encode()
    dir_fd = open_results_dir(work, create=True)
    try:
        publish_result_files(dir_fd, [(result_name, result),
                                      (f"{report['variant']}-w{report['workers']}.receipt.json", receipt_bytes)])
    finally:
        os.close(dir_fd)
    return result_name


def read_reports(work):
    dir_fd = open_results_dir(work)
    try:
        names = os.listdir(dir_fd)
        result_names = sorted(name for name in names if name.endswith(".json") and
                              not name.endswith(".receipt.json"))
        receipt_names = {name for name in names if name.endswith(".receipt.json")}
        if not result_names:
            raise ValueError("no measurement results")
        expected = {f"{name[:-5]}.receipt.json" for name in result_names}
        if receipt_names != expected:
            raise ValueError("result and receipt files do not match")
        records = []
        for name in result_names:
            raw = read_result_file(dir_fd, name)
            receipt_raw = read_result_file(dir_fd, f"{name[:-5]}.receipt.json")
            receipt = json.loads(receipt_raw)
            if (not isinstance(receipt, dict) or type(receipt.get("version")) is not int or
                    receipt["version"] != 1 or not isinstance(receipt.get("identity"), dict) or
                    receipt.get("result_sha256") != hashlib.sha256(raw).hexdigest()):
                raise ValueError(f"result receipt mismatch in {name}")
            data = json.loads(raw)
            if not isinstance(data, dict):
                raise ValueError(f"invalid result record in {name}")
            identity = {key: value for key, value in data.items() if key != "samples"}
            if receipt.get("identity") != identity:
                raise ValueError(f"result identity mismatch in {name}")
            records.append((name, data))
        return records
    finally:
        os.close(dir_fd)
