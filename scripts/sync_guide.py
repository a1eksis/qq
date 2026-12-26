#!/usr/bin/env python3
"""Check the curated signatures in the qq skill. Pass --write to refresh them."""

import argparse
import os
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
START = "<!-- qq guide std -->\n```text\n"

# Select declarations by name. The installed compiler supplies all types, defaults and effects.
PICKS = {
    "str": "buf_new buf_with_cap buf_from Buf.push Buf.push_byte Buf.push_bytes Buf.push_hex_slice Buf.as_str Buf.take split_once split_by trim parse_u64_strict parse_i64_strict",
    "bytes": "crc32 crc32_bytes reader Reader.take Reader.u32_le writer Writer.u32_le Writer.as_str",
    "crypto": "sha256_bytes sha256_init Sha256.update_bytes Sha256.finish_bytes hex_decode",
    "vec": "new with_cap zeros filled Vec.push Vec.pop Vec.at Vec.at_mut Vec.as_const_slice Vec.sort_by Vec.sort_by_key",
    "iter": "refs Refs.next",
    "map": "new Map.get Map.set",
    "owned_map": "new OwnedStrMap.get OwnedStrMap.get_ref OwnedStrMap.get_mut OwnedStrMap.get_or_put_with OwnedStrMap.key_at OwnedStrMap.val_at",
    "collections": "deque_new heap_new str_set",
    "json": "validate obj_iter ObjIter.next ObjIter.ok unescape_str obj_get obj_get_str arr_iter ArrIter.next parser Parser.parse_str push_str",
    "json_builder": "new array Obj.add_str Obj.add_raw Obj.finish Obj.into_buf",
    "io": "println eprintln read_stdin_limit",
    "path": "join is_safe_rel",
    "fs": "open create read_limit write_atomic path_kind walk_dir DirList.name File.read_into File.write_all",
    "bufio": "reader_file Reader.read_line_into writer_stdout Writer.write_str Writer.flush",
    "os": "argc arg_at exit",
    "time": "now Instant.elapsed Dur.as_ms",
    "math": "min_u max_u checked_add_u64",
    "sync": "atomic Atomic.add pool_new Pool.wait",
    "par": "shared shared_lock SharedLock.with_mut scope Scope.go Scope.spawn Scope.wait pool_submit",
    "net": "listen connect TcpListener.accept TcpStream.fd TcpStream.read_into poller Poller.wait",
    "http": "serve_listen Server.accept_conn Conn.read_req Conn.write_resp Req.path Req.body",
}


def compact_guide(guide):
    rows = {}
    for line in guide.splitlines():
        module, *items = line.split("  ")
        if not module.startswith("std/") or not items or module in rows or "```" in line:
            raise ValueError(f"unexpected qq guide std row for {module!r}")
        index = rows[module] = {}
        for item in items:
            # Strip receiver and method type parameters for lookup, preserving the rendered signature.
            key = re.sub(r"<[^<>]*>", "", item.partition("(")[0]).partition(" ")[0]
            if not key or key in index:
                raise ValueError(f"ambiguous {module} declaration {key!r}")
            index[key] = item
    selected = []
    for name, keys in PICKS.items():
        module = f"std/{name}"
        try:
            selected.append("  ".join([module] + [rows[module][k] for k in keys.split()]))
        except KeyError as e:
            raise ValueError(f"missing {module} declaration {e}") from e
    return "\n".join(selected)


def check_patterns(text):
    examples = re.findall(r"(?ms)^```qq\n(.*?)^```$", text)
    if len(examples) != 2 or not all('test "' in block for block in examples):
        raise ValueError("expected two standalone qq examples with tests")
    # Match code in the examples and guidance outside the generated table.
    code = re.sub(r"\s+", "", "\n".join(examples))
    for marker in ("importstd/", "while", "enum", "match", "*str.Buf", "||0", "|v|", "move||", ".ok()"):
        if marker not in code:
            raise ValueError(f"missing qq example for {marker}")
    advice = re.sub(r"(?ms)^```qq\n.*?^```$", "", text)
    topics = {
        "first pass": ("sibling", "600", 'test "'),
        "declarations": ("import std/fs", "use f=", "add(x,y uint)", "rc int=0"),
        "blocks": ("if ok {", "record literal", "if true", "else return"),
        "bytes and formatting": (r"'\n'", 'f"{', "uses alloc"),
        "ownership": ("E123", "*T", ".take()", ".clear()", "as_const_slice"),
        "borrows": ("E130", "E132", "whole record", "qq ownership"),
        "concurrency": ("E134", "Chan", "with_mut", ".lock()", ".as_mut()", ".close()"),
        "protocols": ("std/url", "json.obj_iter", "DirList"),
        "verification": ("--warn-leaks", "--dead", "--strict-borrows", "--dry-run"),
    }
    for topic, markers in topics.items():
        missing = [m for m in markers if m not in advice]
        if missing:
            raise ValueError(f"missing {topic} guidance in qq skill: {missing}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sdk", type=Path, default=ROOT)
    parser.add_argument("--qq", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    sdk = args.sdk.resolve()
    skill = sdk / "skills/qq/SKILL.md"
    text = skill.read_text(encoding="utf-8")
    before, marker, rest = text.partition(START)
    old, end, after = rest.partition("\n```\n")
    if not marker or not end or START in rest:
        parser.error(f"expected one fenced qq guide std block in {skill}")
    result = subprocess.run([args.qq or sdk / "bin/qq", "guide", "std"], stdout=subprocess.PIPE,
                            encoding="utf-8", env=dict(os.environ, QQ_STD=str(sdk / "std")))
    if result.returncode:
        raise SystemExit(result.returncode)
    try:
        guide = compact_guide(result.stdout)
        check_patterns(before + after)
    except ValueError as error:
        parser.error(str(error))
    if guide != old:
        if not args.write:
            raise SystemExit("Stale qq skill. Run python3 scripts/sync_guide.py --write")
        skill.write_bytes((before + marker + guide + end + after).encode())


if __name__ == "__main__":
    main()
