"""Straight-line moves and const slice reads over independently owned vector fields.

An owner has a stable numeric identity distinct from its current binding. Revoking a
view only matters if a later operation reads it. A saved scalar has no such dependency.
"""
from . import Case


def predict(steps):
    # Each binding keeps its cleanup position even while vacant.
    live = {"x": 1, "y": 2}
    events = []
    view = scalar = None

    def release(name):
        nonlocal view
        owner = live.get(name)
        if owner is not None:
            events.append(owner)
            if view and view[0] == owner:
                view = None
            live[name] = None

    for op, *args in steps:
        if op == "read":
            if not view:
                return "err:E130"
            owner, field = view
            events.append(owner + (2 if field == "a" else 3))
        elif op == "emit":
            assert scalar is not None
            events.extend((8, scalar))
        elif op == "write":
            return "err:E114"  # All views here are const.
        elif op == "new":
            release(args[0])
            live[args[0]] = args[1]
        else:
            name = args[0]
            owner = live[name]
            if owner is None:
                return "err:E123"
            if op == "move":
                release(args[1])
                live[args[1]], live[name] = owner, None
            elif op == "view":
                view = (owner, args[1])
            elif op == "copy":
                scalar = owner
            elif op in ("push", "replace"):
                if view == (owner, args[1]):
                    view = None
            elif op in ("drop", "consume"):
                if op == "consume":
                    events.append(6)
                release(name)
            else:
                raise ValueError(op)
        bound = [n for n in live.values() if n is not None]
        assert len(set(bound)) == len(bound), steps
    events.append(7)
    for name in reversed(live):
        release(name)
    assert all(0 < e <= 9 for e in events)
    return "".join(map(str, events))


_PRELUDE = """import std/vec
mut trace=0
mut count=0
mark(n uint) uses mem { trace=trace*10+n; count++ }
struct Row: id uint,a,b vec.Vec<uint>
Row.close() uses mem alloc { mark(id); b.close(); a.close() }
row(id uint) Row uses alloc:
 a=vec.with_cap<uint>(1)
 b=vec.with_cap<uint>(1)
 a.push(id+2)
 b.push(id+3)
 Row{=id a b}
consume(r Row) uses mem alloc: mark(6)
"""

_CODE = {
    "move": "{1}={0}",
    "new": "{0}=row({1})",
    "drop": "drop_val(&{0})",
    "consume": "consume({0})",
    "view": "v const []uint={0}.{1}.as_slice()",
    "copy": "saved={0}.id",
    "read": "mark(v[0])",
    "emit": "mark(8); mark(saved)",
    "write": "v[0]=5",
    "push": "{0}.{1}.push(5)",
    "replace": "{0}.{1}=vec.new<uint>()",
}


def sequences():
    for binding in ("x", "z"):
        before = (("view", "x", "a"),)
        if binding == "z":
            before += (("move", "x", "z"),)
        for change in (("push", "a"), ("push", "b"), ("replace", "a"), ("replace", "b"),
                       ("drop",), ("consume",), ("new", 3)):
            action = (change[0], binding, *change[1:])
            yield before + (("read",), action)
            yield before + (action, ("read",))
    yield (("view", "x", "a"), ("write",))
    yield (("copy", "x"), ("drop", "x"), ("emit",))
    yield (("move", "x", "y"), ("copy", "x"), ("emit",))
    yield (("view", "y", "b"), ("move", "x", "y"), ("read",))
    # Old y closes first. The view now follows b in y, even after x is reused.
    incoming = (("view", "x", "b"), ("move", "x", "y"), ("new", "x", 3))
    yield incoming + (("read",),)
    for field in "ab":
        yield incoming + (("push", "y", field), ("read",))
    yield incoming + (("drop", "y"), ("read",))
    yield (("view", "x", "b"), ("push", "x", "b"), ("move", "x", "y"), ("read",))
    yield (("view", "x", "b"), ("move", "y", "z"), ("move", "x", "y"), ("read",))
    yield (("drop", "x"), ("new", "x", 3), ("copy", "x"), ("consume", "x"), ("emit",))


def samples():
    for steps in sequences():
        name = "_".join("".join(map(str, step)) for step in steps)
        lines = [f"{name}() uses alloc mem:", "x=row(1)", "y=row(2)"]
        lines.extend(_CODE[op].format(*args) for op, *args in steps)
        lines.append("mark(7)")
        yield name, "\n ".join(lines) + "\n", predict(steps)


def program():
    defs = [_PRELUDE]
    calls = ["main() uses io alloc mem:"]
    rows = []
    for name, src, trace in samples():
        if trace.isdecimal():
            defs.append(src)
            calls.append(f" {name}()\n print_u(trace); print_u(count); trace=0; count=0")
            rows.append((name, trace))
    return "".join(defs) + "\n".join(calls) + "\n", rows


CASES = [
    Case("ownership_step_" + name, "temporal", "check", "pass" if trace.isdecimal() else trace,
         _PRELUDE + src, selfhost_strict=True)
    for name, src, trace in samples()
]
