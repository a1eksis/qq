"""Precise borrow propagation through wide direct forwarding calls."""

from . import Case

_PARAMS = ", ".join(f"n{i} uint" for i in range(63)) + ", x str"
_TEMP = 'str.repeat("temp",1).as_str()'


def _call(view: str) -> str:
    return "relay(" + ", ".join(["0"] * 63 + [view]) + ")"


_LIVE = _call("buf.as_str()")


def _program(body: str, relay_body: str = "x", relay_effects: str = "", prelude: str = "",
             main_effects: str = "io alloc") -> str:
    relay_lines = "\n".join(f" {line}" for line in relay_body.splitlines())
    return (
        f"{prelude}relay({_PARAMS}) str{relay_effects}:\n{relay_lines}\n"
        f"main() uses {main_effects}:\n buf=str.repeat(\"wide\",1)\n{body}\n"
    )


def _reject(name: str, view: str, before: str = "", helper: str = "") -> Case:
    code = _program(before + " _=" + _call(view), prelude=helper + "choose() bool: false\n")
    return Case("wide_direct_forward_" + name, "temporal", "check", "err:E122", code, selfhost_strict=True)


CASES = [
    Case("wide_direct_forward_view", "temporal", "check", "pass",
         _program(f" puts({_LIVE})"), selfhost_strict=True),
    Case("wide_direct_forward_return_stmt", "temporal", "check", "pass",
         _program(f" puts({_LIVE})", "return x"), selfhost_strict=True),
    Case("wide_direct_forward_named_order", "temporal", "check", "pass",
         _program(" view=relay(" + ", ".join(["x=buf.as_str()"] + [f"n{i}=0" for i in reversed(range(63))]) + ")\n _=view.len"),
         selfhost_strict=True),
    _reject("temporary_owner", _TEMP),
    _reject("mixed_owner", f"if choose(): buf.as_str() else: {_TEMP}"),
    _reject("mixed_local_owner", "view", f" view=if choose(): buf.as_str() else: {_TEMP}\n"),
    _reject("coalesce_temporary_owner", f"(maybe ?? {_TEMP})", " maybe ?str=if choose(): buf.as_str() else: none\n"),
    _reject("coalesce_left_temporary_owner", f"((if choose(): {_TEMP} else: none) ?? buf.as_str())"),
    Case("wide_direct_forward_match_safe_owners", "temporal", "check", "pass",
         _program(" puts(" + _call("(match choose() { true => buf.as_str(), false => buf.as_str() })") + ")",
                  prelude="choose() bool: true\n"), selfhost_strict=True),
    _reject("match_mixed_owner", "(match choose() { true => buf.as_str(), false => " + _TEMP + " })"),
    _reject("catch_error_temporary_owner", "(attempt(buf.as_str(),choose()) catch {bad: " + _TEMP + "})",
            helper="attempt(s str,bad bool) str!bad:\n if bad: fail bad\n s\n"),
    _reject("catch_success_temporary_owner", "(attempt(" + _TEMP + ",choose()) catch {bad: buf.as_str()})",
            helper="attempt(s str,bad bool) str!bad:\n if bad: fail bad\n s\n"),
    Case("wide_direct_forward_try_temporary_owner", "temporal", "check", "err:E122",
         "import std/str\n"
         f"relay({_PARAMS}) str:\n x\n"
         "choose(a str,b str,use_a bool) ?str: if use_a: a else: b\n"
         "probe() ?uint uses alloc panic:\n"
         " buf=str.repeat(\"live\",1)\n"
         " view=" + _call("choose(" + _TEMP + ",buf.as_str(),true)?") + "\n"
         " assert(view[0]=='t')\n 1\n"
         "main() uses alloc panic:\n _=probe() ?? 0\n", selfhost_strict=True),
    Case("wide_direct_forward_borrow_live", "temporal", "check", "err:E130",
         _program(f" view={_LIVE}\n buf.reserve(4096)\n _=view.len"), selfhost_strict=True),
    Case("wide_direct_forward_global_store", "temporal", "check", "err:E122",
         _program(f" _={_LIVE}", "saved=x\nx", " uses state", 'mut saved=""\n', "alloc state"),
         selfhost_strict=True),
    Case("wide_direct_forward_effectful_helper", "temporal", "check", "err:E122",
         _program(f" _={_LIVE}", "stash(x)", " uses state",
                  'mut saved=""\nstash(x str) str uses state:\n saved=x\n x\n', "alloc state"),
         selfhost_strict=True),
]
