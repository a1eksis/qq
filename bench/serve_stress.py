#!/usr/bin/env python3
"""Replay randomized edit histories and compare serve replies with fresh processes."""
import argparse
import collections
import json
import os
import random
import shutil
import tempfile
from pathlib import Path

if __package__:
    from .query_session import session
else:
    from query_session import session

ROOT = Path(__file__).resolve().parents[1]
FILES = ("main.qq", "helper.qq", "leaf.qq")
QUERIES = (
    "c", "s", "safety", "cost", "cost --fn work", "cost --fn id",
    "ownership work", "ownership borrow --full", "ownership helper.pick --full",
    "ownership main.Cleanup<uint>.close --full", "ownership main.id<(uint, bool)> --full",
    "refs leaf.value", "refs p.value --count", "impact leaf.value --tests",
    "x work", "x helper.fresh",
)


def initial_state():
    return {
        "work": "+1", "borrow": "h.pick(a,b,flag)", "pick": "if flag: a else: b",
        "iterator": '"x"', "count": "2", "leaf": "n+1", "alias": "h",
        "render": 'f"row={if n>0: n else: 0}"', "generic": "uint",
        "close": "_=item", "error": None, "missing": False,
        "main_pad": 0, "helper_pad": 0, "leaf_pad": 0, "reverse": False,
    }


def sources(state):
    alias = state["alias"]
    declarations = [
        "struct Cleanup<T>: item T\n", f"Cleanup<T>.close(): {state['close']}\n",
        "id<T>(x T) T: x\n", f"work(n uint) uint: p.value(n){state['work']}\n",
        "borrow(a,b str,flag bool) str: " + state["borrow"].replace("h.", alias + ".") + "\n",
        "render(n uint) str.Buf uses alloc:\n " + state["render"] + "\n",
    ]
    if state["reverse"]:
        declarations.reverse()
    generic = "Cleanup<uint>{1}" if state["generic"] == "uint" else "Cleanup<bool>{true}"
    main = (
        f"import helper as {alias}\nimport leaf as p\n" + "".join(declarations)
        + f"main() uses alloc:\n g={generic}\n _=g.item\n _=id((1,true))\n _=id(\"ok\")\n"
        + f" _=render(work(2))\n _={alias}.fresh(true)\n"
        + 'test "calls": _=work(1)\n'
    )
    helper = (
        "import str\n" + f"pick(a,b str,flag bool) str: {state['pick']}\n"
        + "fresh(b bool) ?str.Buf uses alloc:\n n=0\n"
        + f" for line in str.lines(str.repeat({state['iterator']},{state['count']}).as_str()): n+=line.len\n"
        + " if b: str.buf_with_cap(n) else: none\n"
    )
    texts = {
        "main.qq": "\n" * state["main_pad"] + main,
        "helper.qq": "\n" * state["helper_pad"] + helper,
        "leaf.qq": "\n" * state["leaf_pad"] + f"value(n uint) uint: {state['leaf']}\n",
    }
    if state["error"]:
        path, kind = state["error"]
        if kind == "parse":
            texts[path] += "broken(\n"
        elif kind == "type":
            texts[path] += "broken() uint: false\n"
        else:
            texts[path] += '// invalid byte follows\n\xff\n'
    result = {name: text.encode("utf-8") for name, text in texts.items()}
    if state["error"] and state["error"][1] == "utf8":
        result[state["error"][0]] = result[state["error"][0]].replace(b"\xc3\xbf", b"\xff")
    if state["missing"]:
        result["leaf.qq"] = None
    return result


def mutate(state, kind, rng):
    choices = {
        "work": ("+1", "+2", "-1", "+n"),
        "borrow": ("h.pick(a,b,flag)", "a", "b", '"ok"'),
        "pick": ("if flag: a else: b", "if flag: b else: a", "a", "b", '"ok"'),
        "iterator": ('"x"', '"abc"', r'"a\n"', r'"b\t"'),
        "count": ("1", "2", "3"), "leaf": ("n+1", "n+2", "n-1", "n+n"),
        "alias": ("h", "m"),
        "render": ('f"row={if n>0: n else: 0}"', 'f"row={if n>0 { n } else { 0 }}"',
                   'f"row={n} end={if n>0: n else: 0}"'),
        "generic": ("uint", "bool"), "close": ("_=item", "trust { _=item }"),
        "main_pad": (0, 1, 2), "helper_pad": (0, 1, 2), "leaf_pad": (0, 1, 2),
    }
    if kind in choices:
        state[kind] = rng.choice([value for value in choices[kind] if value != state[kind]])
    elif kind == "error":
        state["error"] = (rng.choice(FILES), rng.choice(("parse", "type", "utf8")))
    elif kind == "recover":
        state["error"] = None
        state["missing"] = False
    elif kind == "missing":
        state["missing"] = not state["missing"]
    elif kind == "reverse":
        state["reverse"] = not state["reverse"]
    else:
        raise AssertionError(kind)


def write_revision(cwd, revision, *, atomic=False):
    for name, data in revision.items():
        path = cwd / name
        if data is None:
            path.unlink(missing_ok=True)
            continue
        old = path.read_bytes() if path.exists() else None
        if old == data:
            continue
        stamp = path.stat().st_mtime_ns if old is not None else None
        if atomic:
            temporary = path.with_suffix(".next")
            temporary.write_bytes(data)
            temporary.replace(path)
        else:
            path.write_bytes(data)
        if stamp is not None:
            os.utime(path, ns=(stamp, stamp))


def expected_ok(state):
    return state["error"] is None and not state["missing"]


def check_revision(query, commands, ok):
    for command in commands:
        live = query(command)
        cold = query(command, fresh=True)
        assert live == cold, (command, live[:2000], cold[:2000])
        if command == "c":
            assert json.loads(live)["ok"] == ok, (command, ok, live)
        repeated = query(command)
        assert repeated == cold, ("cached repeat", command, repeated[:2000], cold[:2000])


def check(qq, cwd, seed=0, steps=128, *, artifacts=None, expected_stderr=b""):
    rng = random.Random(seed)
    state = initial_state()
    history = []
    counts = collections.Counter()
    kinds = (
        "work", "borrow", "pick", "iterator", "count", "leaf", "alias", "render",
        "generic", "close", "main_pad", "helper_pad", "leaf_pad", "reverse", "error",
        "recover", "missing",
    )
    # Every run exercises each edit class before random combinations accumulate.
    anchors = ("work", "iterator", "borrow", "pick", "generic", "close", "render", "error",
               "recover", "alias", "missing", "recover", "reverse", "leaf", "helper_pad")
    try:
        with session(qq, cwd, "main.qq", raw=True, expected_stderr=expected_stderr) as query:
            for step in range(steps + 1):
                edits = []
                if step:
                    edits = [anchors[step - 1]] if step <= len(anchors) else rng.sample(kinds, rng.choice((1, 1, 2, 3)))
                    for kind in edits:
                        mutate(state, kind, rng)
                        counts[kind] += 1
                revision = sources(state)
                atomic = step % 3 == 0
                commands = list(QUERIES)
                rng.shuffle(commands)
                history.append({
                    "step": step, "edits": edits, "atomic": atomic, "ok": expected_ok(state),
                    "files": {name: data.hex() if data is not None else None for name, data in revision.items()},
                    "queries": commands,
                })
                write_revision(cwd, revision, atomic=atomic)
                check_revision(query, commands, expected_ok(state))
    except BaseException:
        if artifacts is not None:
            artifacts.mkdir(parents=True, exist_ok=True)
            (artifacts / f"seed-{seed}.json").write_text(json.dumps({"seed": seed, "history": history}, indent=2) + "\n")
            failure = artifacts / f"seed-{seed}-files"
            shutil.copytree(cwd, failure, dirs_exist_ok=True)
        raise
    return {"seed": seed, "revisions": steps + 1, "queries": (steps + 1) * len(QUERIES), "edits": dict(counts)}


def replay(qq, cwd, path):
    history = json.loads(path.read_text())["history"]
    with session(qq, cwd, "main.qq", raw=True) as query:
        for row in history:
            write_revision(cwd, {name: bytes.fromhex(data) if data is not None else None
                                 for name, data in row["files"].items()}, atomic=row["atomic"])
            check_revision(query, row["queries"], row["ok"])
    return {"replayed": str(path), "revisions": len(history)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--seed", type=int, action="append")
    parser.add_argument("--steps", type=int, default=128)
    parser.add_argument("--artifacts", type=Path)
    parser.add_argument("--replay", type=Path)
    args = parser.parse_args()
    if args.steps < 1:
        parser.error("choose at least one edit")
    qq = args.qq.resolve()
    if args.replay:
        with tempfile.TemporaryDirectory() as tmp:
            print(json.dumps(replay(qq, Path(tmp), args.replay), sort_keys=True))
    else:
        for seed in args.seed or [0]:
            with tempfile.TemporaryDirectory() as tmp:
                print(json.dumps(check(qq, Path(tmp), seed, args.steps, artifacts=args.artifacts), sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
