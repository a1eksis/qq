#!/usr/bin/env python3
"""Check observable ownership order against a small independent value model.

A trace records owner IDs and the order of observable events such as a
read, catch or commit. Each suite defines its markers. Also compare event
counts so an extra close on zeroed storage cannot disappear.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import json
import os
from pathlib import Path
import platform
import sys
import tempfile

import torture_backends as tb


@dataclass(frozen=True)
class Trial:
    """x and y are initial bindings. A zero payload denotes an absent optional.

    RHS entries are fresh IDs, negative IDs for fallible constructors, or
    names. Prefixes model a borrow (@), a call moving its argument (+), and
    moves on the true (?) or false (!) branch of a conditional.
    """
    group: str
    lhs: str
    rhs: tuple
    initial: int = 1
    depth: int = 0
    mode: str = "plain"
    drop: str = ""
    op: str = "="

    @property
    def fallible(self):
        return self.mode in ("fail", "producer") or any(isinstance(v, int) and v < 0 for v in self.rhs)

    def inputs(self):
        branch = any(isinstance(v, str) and v[0] in "?!" for v in self.rhs)
        return (True, False) if branch or self.fallible or self.drop or self.mode == "return" else (True,)

    def predict(self, ok: bool) -> str:
        # Insertion order is cleanup registration order, even for vacant slots.
        assert len(self.lhs) == len(self.rhs)
        live = {"x": self.initial, "y": 2}
        events = []

        def close(value):
            if value:
                events.append(value)

        def take(key):
            value = live[key]
            assert value is not None, (self, key)
            live[key] = None
            return value

        if self.mode == "defer":
            live["defer"] = 6
        if self.drop and ok:
            close(take(self.drop))

        pending, names, values = [], [], []
        failed = False
        if self.mode == "producer":
            events.append(9)
            failed = not ok
        for item in self.rhs:
            if failed:
                break
            if isinstance(item, int):
                if item < 0:
                    events.append(9)
                    if not ok:
                        failed = True
                        break
                value = abs(item)
            elif len(item) == 1:
                # Direct operands retain their lexical guards until dispatch.
                names.append(item)
                values.append(live[item])
                continue
            else:
                op, key = item
                if op == "@":
                    value = live[key] + 2
                elif op == "+":
                    value = take(key)
                elif op in "?!":
                    value = take(key) if ok == (op == "?") else 6
                else:
                    raise ValueError(item)
            pending.append(value)
            values.append(value)

        if failed:
            for value in reversed(pending):
                close(value)
        else:
            for name in names:
                take(name)
            # Named writes are sequential. All discards follow in source order.
            for key, value in zip(self.lhs, values):
                if key != "_":
                    close(live.get(key))
                    live[key] = value
            for key, value in zip(self.lhs, values):
                if key == "_":
                    close(value)
            events.append(7)
            if self.mode in ("return", "fail"):
                if ok:
                    events.append(6)
                elif self.mode == "fail":
                    failed = True
        for value in reversed(live.values()):
            close(value)
        if failed:
            events.append(8)
        return "".join(map(str, events))

    def body(self, name):
        x = f"Item{{{self.initial}}}" if self.initial else "none"
        ty = " " + "? " * self.depth + "Item" if self.depth else ""
        lines = [f"x{ty}={x}", "y=Item{2}"]
        if self.mode == "defer":
            lines.append("defer mark(6)")
        if self.drop:
            lines.append(f"if ok: drop_val(&{self.drop})")

        args = ",".join(operand(item) for item in self.rhs)
        expr = f"({args})"
        helper = ""
        if self.mode == "producer":
            result = ",".join(["Item"] * len(self.rhs))
            helper = (f"make_{name}(ok bool) ({result})!stop uses state:\n"
                      f" mark(9)\n ok else stop\n {expr}\n")
            expr = f"make_{name}(ok)?"
        elif self.mode == "call":
            expr = f"pack({args})"
        lines += [",".join(self.lhs) + self.op + expr, "mark(7)"]
        if self.mode == "return":
            lines += ["if !ok: return", "mark(6)"]
        elif self.mode == "fail":
            lines += ["ok else stop", "mark(6)"]
        errors = "!stop" if self.fallible else ""
        return helper + f"{name}(ok bool){errors} uses state:\n " + "\n ".join(lines) + "\n"


def operand(item):
    if isinstance(item, int):
        if item < 0:
            return f"gate({-item},ok)?"
        return f"Item{{{item}}}" if item else "empty()"
    if len(item) == 1:
        return item
    op, name = item
    return {"@": f"copy_tag(&{name})", "+": f"pass_on({name})",
            "?": f"if ok: {name} else: Item{{6}}",
            "!": f"if ok: Item{{6}} else: {name}"}[op]


PRELUDE = """import std/str
mut trace=0
mut count=0
struct Item: n uint
mark(n uint) uses state { trace=trace*10+n; count++ }
Item.close() uses state: mark(n)
gate(n uint,ok bool) Item!stop uses state { mark(9); ok else stop; Item{n} }
copy_tag(p const *Item) Item: Item{p.n+2}
pass_on(v Item) Item: v
pack(a,b,c Item) (Item,Item,Item): (a,b,c)
empty() ?Item: none
dump() uses state io { print_u(trace); print_u(count); trace=0; count=0 }
"""


FIELD_CASES = """struct Box<T>: tag byte,m T
pick(x,y Box<Item>,left bool) ?Item uses state:
 if left: x.m as ?Item else: y.m
struct ViewPair: left str.Buf,right uint
borrow_pair(p ViewPair) uint uses alloc:
 s=p.left.as_str()
 p.right+=1
 s.len+p.right
struct BufPair: left,right str.Buf
borrow_buf_pair(p BufPair) uint uses alloc:
 s=p.left.as_str()
 p.right.push("!")
 s.len+p.right.len
field_return() uses state:
 defer mark(6)
 v=pick(Box<Item>{0,Item{3}},Box<Item>{1,Item{4}},true) else { assert(false); return }
 mark(v.n); v.close()
field_borrow() uses alloc state:
 defer mark(6)
 p=ViewPair{str.repeat("a",4),2}
 mark(borrow_pair(p))
field_buf_borrow() uses alloc state:
 defer mark(6)
 p=BufPair{str.buf_from("abc"),str.buf_from("xy")}
 mark(borrow_buf_pair(p))
struct Bundle: first Item,second ?Item
transfer(x Box<Bundle>,ok bool) Bundle!stop uses state:
 defer mark(6)
 ok else stop
 x.m
bundle(ok bool) uses state:
 pair=transfer(Box<Bundle>{0,Bundle{Item{2},Item{3}}},ok) !stop: { mark(8); return }
 mark(pair.first.n+5)
split_fields() (Item,Item) uses state:
 a=pick(Box<Item>{0,Item{3}},Box<Item>{1,Item{4}},true) else { assert(false); return (Item{0},Item{0}) }
 b=pick(Box<Item>{0,Item{5}},Box<Item>{1,Item{6}},false) else { assert(false); return (Item{0},Item{0}) }
 (a,b)
"""

MULTI_OWNER_PARTIAL = """mut tr=0
struct Mark: d uint
Mark.close() uses state: tr=tr*10+d
struct Triple: a,b,c Mark
take(x Triple) (Mark,Mark) uses state: (x.a,x.c)
main() uses state: _=take(Triple{Mark{1},Mark{2},Mark{3}})
"""


def field_program():
    source = PRELUDE + FIELD_CASES + """main() uses io alloc state:
 field_return(); dump()
 field_borrow(); dump()
 field_buf_borrow(); dump()
 bundle(true); dump()
 bundle(false); dump()
 a,b=split_fields(); dump()
 a.close(); b.close(); dump()
"""
    rows = [
        ("field return", "4336"),
        ("intra-struct field borrow", "76"),
        ("intra-struct sibling buffer borrow", "66"),
        # The defer runs first. Success transfers both children to the caller,
        # while failure closes them in reverse order before the catch.
        ("owning field transferred", "6732"),
        ("owning field retained on failure", "6328"),
        ("paired field returns", "45"),
        ("paired field cleanup", "36"),
    ]
    return source, rows


def trials():
    states = [(1, 0), (1, 1), (0, 1), (1, 2), (0, 2)]
    for lhs in "xyz yxz zxy xzy yzw zwy xy_ x_y _xy _yx z_y yx_ _x_ __x x__ ___ __z".split():
        for state in states:
            yield Trial("order", lhs, (3, 4, 5), *state)
    for lhs in "xx zz xxx xxz zxx xzx x_x _xx xx_ zxz z_z _zz xxy xyx".split():
        for state in states[:3]:
            yield Trial("repeat", lhs, (3, 4, 5)[:len(lhs)], *state)
    for lhs in "xyz zxy xy_ _xy x_y __x".split():
        for rhs in [(3, 4, -5), (3, -4, 5), (-3, 4, 5)]:
            for state in states[:3]:
                yield Trial("operand", lhs, rhs, *state)
        for mode in ("return", "fail", "producer"):
            yield Trial(mode, lhs, (3, 4, 5), depth=1, mode=mode)
        for name in "xy":
            yield Trial("flags", lhs, (3, 4, 5), drop=name)
    for lhs, rhs in [
        ("xy", ("y", "x")), ("xy", (3, "x")), ("xz", ("x", 4)), ("zx", ("x", 4)),
        ("x_", ("y", "x")), ("_x", ("x", "y")), ("xy", ("y", -3)),
        ("_xy", ("x", "y", -3)), ("zxy", ("x", -3, "y")), ("zxy", ("x", "y", -3)),
        ("xzy", (3, "x", -5)), ("y_x", ("x", "y", -3)),
    ]:
        yield Trial("moves", lhs, rhs)
    for lhs in "xyz x_y _xy x_x xx_ zxy xy_".split():
        for state in states[1:]:
            rhs = tuple(0 if k == "x" else i + 3 for i, k in enumerate(lhs))
            yield Trial("empty", lhs, rhs, *state)
    for lhs in "_x x_ xy yx xx xz zx yy zz _z".split():
        yield Trial("borrow", lhs, ("@x", "@y"))
        yield Trial("borrow", lhs, ("@x", -5), op=":=")
    for lhs in "xx xxy x_x xyx _xx yxy zxz".split():
        for rhs in [(3, "x", -5), ("x", 4, -5), (3, "y", "x"), ("y", "x", 5)]:
            yield Trial("again", lhs, rhs[:len(lhs)])
    for lhs in "xx x_x xyx _xx xxy".split():
        for state in states[1:4]:
            for rhs in [(0, 4, 5), (3, 0, 0), (3, 4, -5), (3, -4, 0)]:
                args = tuple(v if v or k == "x" else 6 for k, v in zip(lhs, rhs))
                yield Trial("maybe", lhs, args, *state, drop="x")
    for lhs in "_xy x_y xxy xyz xx_ x_z zxy".split():
        for rhs in [("+x", 4, -5), (3, "+x", -5), ("x", "+y", -5), ("+x", "y", -5)]:
            yield Trial("dispatch", lhs, rhs)
        for rhs in [("?x", 4, -5), (3, "!x", -5), ("!x", "y", -5), ("?y", "!x", 5), ("!y", "?x", 5)]:
            yield Trial("branch", lhs, rhs)
        for op in ("=", ":="):
            yield Trial("defer", lhs, (3, 4, -5), mode="defer", op=op)
    for lhs in "xyz x_y _xy xxy".split():
        for rhs in [("x", 4, -5), ("+x", 4, -5), (3, "x", -5), (3, "+x", -5), (3, -4, "y")]:
            yield Trial("call", lhs, rhs, mode="call")


BORROWED = """make() Item: Item{2}
later(ok bool) uint!stop uses state { mark(9); ok else stop; 5 }
add(a,b uint) uint: a+b
peek(p const *uint,n uint) uint: *p+n
read_item(p const *Item,n uint=5) uint: p.n+n
weighted(p const *Item,scale uint=2,bias uint=3) uint: p.n*scale+bias
finish(p *Item) uses state { p.close(); mark(7) }
closed() uses state { finish(&Item{2}); mark(6) }
factory() uses state { n=read_item(&make()); mark(n); mark(6) }
copied(ok bool)!stop uses state { defer mark(6); n=add(Item{2}.n,later(ok)?); mark(n) }
field(ok bool)!stop uses state { defer mark(6); n=peek(&Item{2}.n,later(ok)?); mark(n) }
whole(ok bool)!stop uses state { defer mark(6); n=read_item(&Item{2},later(ok)?); mark(n) }
named(ok bool)!stop uses state { v=Item{2}; defer mark(6); n=peek(&v.n,later(ok)?); mark(n) }
reordered(ok bool)!stop uses state { defer mark(6); n=weighted(bias=later(ok)?,p=&Item{1}); mark(n) }

struct Pair<T>: tag uint, left T, right ?T
pair<T>(a,b T) Pair<T>: Pair<T>{2,a,b}
staged(a,b Item) Pair<Item> { r=Pair<Item>{1,a,b}; r.tag=2; r }
guarded(a,b Item,ok bool) Pair<Item>!stop uses state { ok else stop; Pair<Item>{2,a,b} }
struct Single: tag uint, item Item
unpack(s Single) Item: s.item
forward(a Item) Item { b=a; b }
explicit(ok bool)!stop uses state:
 a=Item{3}
 b=Item{4}
 defer mark(6)
 if ok: forward(a).close()
 drop_val(&guarded(Item{2},b,ok)?)
 mark(7)
project(ok bool) uses state:
 defer mark(6)
 mark((if ok: pass_on(Item{2}) else: pass_on(Item{1})).n+5)

Item.dest() *uint uses state { mark(6); &n }
struct Piece: data str.Buf, done Item
Piece.view() str: data.as_str()
piece(s str,n uint) Piece uses alloc: Piece{str.repeat(s,n),Item{n}}
joined(a,b str,d uint) uint { assert(a=="a"&&b=="bb"&&d==5); a.len+b.len+1 }
width(s str) uint { assert(s=="abb5"); s.len }
store_call(ok bool)!stop uses alloc state:
 defer mark(5)
 *Item{3}.dest()=joined(piece("a",1).view(),piece("b",2).view(),later(ok)?)
 mark(7)
store_parts(ok bool)!stop uses alloc state:
 defer mark(5)
 *Item{3}.dest()=width(f"{piece("a",1).view()}{piece("b",2).view()}{later(ok)?}")
 mark(7)
checked(s str,different bool) uint uses state:
 assert(s=="a" && different)
 mark(4)
 8
store_compare(ok bool,skip bool=false)!stop uses alloc state:
 defer mark(5)
 *Item{3}.dest()=checked(piece("a",1).view(),skip||piece("b",2).view()!=piece("c",later(ok)?).view())
 mark(7)
"""


def composed_events(name, ok, skip=False):
    # The destination outlives the entire RHS, even on early return.
    value, events, pending = 3, [6], []
    committed = skip or ok
    if name == "store_compare":
        pending.append(1)  # First argument stays borrowed across the comparison.
        if not skip:
            operands = [2]
            events.append(9)  # later()
            if ok:
                operands.append(5)
            events.extend(reversed(operands))
        if committed:
            events.append(4)  # checked() runs after the comparison releases both views.
            value = 8
    else:
        # Formatting copies each part immediately. Calls hold both arguments.
        fields = ("a", "bb")
        for owner in range(1, len(fields) + 1):
            (events if name == "store_parts" else pending).append(owner)
        events.append(9)
        if ok:
            value = len("".join(fields) + str(5))
    events.extend(reversed(pending))
    events.append(value)  # Closing the destination observes the committed value.
    if committed:
        events.append(7)
    events.append(5)  # defer
    if not committed:
        events.append(8)  # caller's catch
    return "".join(map(str, events))


def transfers():
    # The same result arrives inline, through a returned local, or by moving
    # the sole owning field. The right optional closes before the left.
    for i, expr in enumerate(("pair(a,b)", "(Pair<Item>{2,a,b} as Pair<Item>)", "staged(a,b)", "guarded(a,b,true)?",
                              "Pair<Item>{2,forward(a),b}")):
        for op, arg, events in (("add", "", "439"), ("peek", "&", "943")):
            name = f"transfer{i}_{op}"
            source = f"""{name}(ok bool)!stop uses state:
 a=Item{{3}}
 b=Item{{4}}
 defer mark(6)
 mark({op}({arg}{expr}.tag,later(ok)?))
"""
            yield source, name, events
    yield """unpacked(ok bool)!stop uses state:
 defer mark(6)
 mark(add(unpack(Single{0,Item{2}}).n,later(ok)?))
""", "unpacked", "29"


def borrowed_calls():
    yield "closed()", "276"
    yield "factory()", "276"
    # A scalar copy drops before the next operand (9). A fresh borrow drops
    # after it, before the caller observes 7. A named owner outlives defer (6).
    for name in ("copied", "field", "whole", "named"):
        before = "29" if name == "copied" else "9" if name == "named" else "92"
        unwind = "62" if name == "named" else "6"
        yield f"{name}(true) !stop: mark(8)", before + "7" + unwind
        yield f"{name}(false) !stop: mark(8)", before + unwind + "8"
    # Scalar copies release before later(). Borrows last until dispatch or unwind.
    for _, name, before in transfers():
        yield f"{name}(true) !stop: mark(8)", before + "76"
        yield f"{name}(false) !stop: mark(8)", before + "68"
    for cond, tag in (("true", 2), ("false", 1)):
        yield f"project({cond})", f"{tag}{tag + 5}6"
    # Direct cleanup still consumes each input. A failed constructor owns
    # both parameters, and the untaken conditional leaves a live until exit.
    yield "explicit(true) !stop: mark(8)", "34276"
    yield "explicit(false) !stop: mark(8)", "42638"
    # Bias runs first. Failure skips owner 1, success uses the omitted scale.
    yield "reordered(true) !stop: mark(8)", "9176"
    yield "reordered(false) !stop: mark(8)", "968"
    for name in ("store_call", "store_parts", "store_compare"):
        for ok in (False, True):
            yield f"{name}({str(ok).lower()}) !stop: mark(8)", composed_events(name, ok)
    yield "store_compare(false,true) !stop: mark(8)", composed_events("store_compare", False, skip=True)


def program():
    definitions, calls, rows = [PRELUDE, BORROWED], ["main() uses alloc state io:"], []
    definitions.extend(source for source, _, _ in transfers())
    for i, trial in enumerate(dict.fromkeys(trials())):
        name = f"trial{i}"
        definitions.append(trial.body(name))
        catch = " !stop: mark(8)" if trial.fallible else ""
        for ok in trial.inputs():
            call = f"{name}({str(ok).lower()})"
            calls.append(f" {call}{catch}\n dump()")
            rows.append((f"{trial.group} {call} {trial.lhs} <- {trial.rhs}", trial.predict(ok)))
    for call, events in borrowed_calls():
        calls.append(f" {call}\n dump()")
        rows.append((call, events))
    return "".join(definitions) + "\n".join(calls) + "\n", rows


def run(qq, qqc, cfg, src):
    try:
        if cfg.backend in ("interp-s0", "interp-sh", "wasm32"):
            return tb._run_non_unicorn(qq, qqc, cfg, src, None, 30)
        binary = src.parent / (cfg.name + (".exe" if cfg.backend == "x86_64-windows" else ""))
        compiler = qqc if cfg.name == "native-s0" else qq
        built, error = tb._build_artifact(compiler, cfg, src, binary, 30)
        if not built:
            return tb.RunResult(cfg.name, False, -1, "", "", error)
        if cfg.needs_unicorn:
            return tb._run_unicorn(cfg, binary)
        return tb._run_non_unicorn(qq, qqc, cfg, src, binary, 30)
    except OSError as error:
        return tb.RunResult(cfg.name, False, -1, "", "", f"execution unavailable: {error}")


def default_target_names(targets):
    """Select host-available defaults including the primary direct backend."""
    names = ["interp-s0", "interp-sh", "native-s0", "native-O0", "wasm32-dev"]
    system = platform.system()
    machine = platform.machine().lower()
    if system == "Darwin" and machine in ("arm64", "aarch64"):
        direct = "aarch64-dev"
    elif system == "Linux" and machine in ("x86_64", "amd64"):
        direct = "x86_64-linux-dev"
    elif system == "Linux" and machine in ("aarch64", "arm64"):
        direct = "aarch64-linux-scal"
    else:
        direct = ""
    if direct in targets:
        names.insert(4, direct)
    else:
        for fallback in ("aarch64-dev", "x86_64-linux-dev", "aarch64-linux-scal"):
            if fallback in targets:
                names.insert(4, fallback)
                break
    return ",".join(name for name in names if name in targets)


def compare(result, rows):
    if not result.ok or result.stderr:
        return f"exit {result.rc} {result.error or result.stderr[:500]}"
    lines = result.stdout.splitlines()
    if len(lines) != 2 * len(rows):
        return f"expected {2 * len(rows)} output lines, got {len(lines)}"
    for i, (label, events) in enumerate(rows):
        trace, count = lines[2 * i:2 * i + 2]
        parsed = expected_pair(events)
        if parsed is None:
            return f"{label} has an invalid expected row {events!r}"
        expected, summary = parsed
        if (trace, count) != expected:
            return f"{label} expected {summary}, got {trace} ({count} events)"
    return ""


def expected_pair(events):
    """Normalize legacy trace strings and order-independent mask rows."""
    if isinstance(events, tuple):
        if len(events) != 2 or any(type(value) is not int or value < 0 for value in events):
            return None
        mask, count = events
        return (str(mask), str(count)), f"mask {mask} ({count} events)"
    if isinstance(events, str) and 0 < len(events) <= 19 and events.isdecimal():
        return (str(int(events)), str(len(events))), f"{events} ({len(events)} events)"
    return None


def strict_check(qq, directory, name, source, output, trap):
    src = directory / (name + ".qq")
    src.write_text(source, encoding="utf-8")
    cmd = [str(qq), "run", "-t", "interp", "--strict-borrows", "--interleave=4", str(src)]
    rc, out, err = tb._subproc(cmd, timeout=30)
    if out.splitlines() != output or rc != int(trap is not None) or tb.parse_trap_code(err) != trap:
        return f"expected {output} trap={trap}, got rc={rc} {(out + err).strip()[:400]}"
    return ""


def diagnostic_check(compiler, path, expected):
    path.write_text(MULTI_OWNER_PARTIAL, encoding="utf-8")
    rc, out, err = tb._subproc([str(compiler), "check", "--json", str(path)], timeout=30)
    try:
        codes = [row.get("code") for row in json.loads(out).get("errors", [])]
    except (TypeError, ValueError):
        codes = []
    if rc != 1 or codes != list(expected):
        return f"expected {list(expected)}, got rc={rc} {(out + err).strip()[:400]}"
    return ""


def main():
    from cases import interp_builtins, ownership_map_uninit, ownership_slots, ownership_steps, parallel
    import ownership_replacement

    targets = {t.name: t for t in tb.TARGETS}
    targets["native-s0"] = tb.TargetCfg("native-s0", "native", ("-t", "native"))
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=tb.DEFAULT_QQ)
    parser.add_argument("--qqc", type=Path, default=tb.DEFAULT_QQC)
    parser.add_argument("--targets", default=default_target_names(targets),
                        help="Comma-separated configs from " + ", ".join(targets))
    parser.add_argument("-j", "--jobs", type=int, default=min(os.cpu_count() or 1, 8),
                        help="Parallel worker count (default: min(cpu_count, 8))")
    args = parser.parse_args()
    if args.jobs < 1:
        parser.error("--jobs must be positive")
    names = list(dict.fromkeys(args.targets.split(",")))
    for name in names:
        if name not in targets:
            parser.error(f"unknown target {name!r}")

    field_source, field_rows = field_program()
    field_output = [
        value
        for _, events in field_rows
        for value in (str(int(events)), str(len(events)))
    ]

    suites = (
        ("tuple", program),
        ("fields", field_program),
        ("replacement", ownership_replacement.program),
        ("steps", ownership_steps.program),
        ("slots", ownership_slots.program),
        ("deque", ownership_slots.deque_program),
        ("channel", ownership_slots.channel_program),
        ("handles", parallel.program),
        ("map-uninit", ownership_map_uninit.program),
    )
    qq_bin = args.qq.resolve()
    qqc_bin = args.qqc.resolve()
    failures = 0
    with tempfile.TemporaryDirectory(prefix="qq_ownership_") as tmp:
        for label, compiler in (("stage0", qqc_bin), ("selfhost", qq_bin)):
            error = diagnostic_check(compiler, Path(tmp) / "multi_owner_partial.qq", ("E123", "E123"))
            if error:
                failures += 1
                print(f"FAIL multi-owner partial field return {label} {error}", file=sys.stderr)
            else:
                print(f"PASS multi-owner partial field return {label} (E123)")
        suite_inputs = []
        for suite, generate in suites:
            sdir = Path(tmp) / suite
            sdir.mkdir()
            src = sdir / f"{suite}.qq"
            source, rows = generate()
            assert rows and all(expected_pair(expected) is not None for _, expected in rows)
            src.write_text(source, encoding="utf-8")
            suite_inputs.append((suite, src, rows))

        with ThreadPoolExecutor(max_workers=args.jobs) as pool:
            strict_cases = [*ownership_map_uninit.strict_cases(), *interp_builtins.strict_cases(),
                            ("fields", field_source, field_output, None)]
            strict = [(case[0], pool.submit(strict_check, qq_bin, Path(tmp), *case))
                      for case in strict_cases]
            task_futs = [
                (suite, name, rows, pool.submit(run, qq_bin, qqc_bin, targets[name], src))
                for suite, src, rows in suite_inputs
                for name in names
            ]
            for name, fut in strict:
                error = fut.result()
                if error:
                    failures += 1
                    print(f"FAIL strict-interpreter {name} {error}", file=sys.stderr)
                else:
                    print(f"PASS strict-interpreter {name}")
            for suite, name, rows, fut in task_futs:
                error = compare(fut.result(), rows)
                if error:
                    failures += 1
                    print(f"FAIL {suite} {name} {error}", file=sys.stderr)
                else:
                    print(f"PASS {suite} {name} ({len(rows)} traces)")
    return int(failures != 0)


if __name__ == "__main__":
    raise SystemExit(main())
