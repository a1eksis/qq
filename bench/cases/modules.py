"""Explicit module identity, entry-point ordering and implicit peer resolution."""
from . import Case, ALL_RT_INTERP_PROFILES

CASES = [
    Case(
        "import_target_by_path", "cap", "run", "pass",
        """import "a/lib/part.qq" as x
import b/lib/part as y
import c/lib/part: num, N
import bridge
main():
 assert(x.num()==1&&y.num()==2&&num()==3&&N==30)
 assert(x.N==10&&y.N==20&&bridge.total()==32)
""", extra_files=tuple((f"{k}/lib/part.qq", f"N={i*10}\nnum() uint: {i}\n")
                       for i, k in enumerate("abc", 1)) + (
            ("bridge.qq", "import c/lib/part.*\nimport b/lib/part as b\ntotal() uint: N+b.num()\n"),
        ), profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    Case(
        "import_distinct_wildcards", "cap", "check", "err:E118",
        "import a/part.*\nimport b/part.*\nf() uint: num()\n",
        extra_files=tuple((f"{d}/part.qq", "num() uint: 1\n") for d in "ab"),
        selfhost_strict=True,
    ),
    *[
        Case(f"import_absent_{kind}", "cap", "check", "err:E108",
             f"import a/part as x\nimport {path}\nf() uint: {expr}\n",
             extra_files=(("a/part.qq", "num() uint: 1\n"),),
             must_contain=("unknown module 'b/part'",), selfhost_strict=True)
        for kind, path, expr in (
            ("alias", "b/part as b", "x.num()+b.num()"),
            ("list", "b/part: num", "x.num()+num()"),
            ("unused", "b/part", "x.num()"),
        )
    ],
    Case(
        "entry_before_import", "cap", "run", "pass",
        "import helper\nmain(): assert(helper.value()==42)\n",
        extra_files=(("helper.qq", "value() uint: 42\nmain(): assert(false)\n"),),
        profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True,
    ),
    # A broken peer must stay unloaded when every use resolves to a local value.
    *[
        Case("peer_local_" + tag, "cap", "check", "pass", code + "\n",
             extra_files=(("a.qq", "bad() uint: unloaded_peer\n"),), selfhost_strict=True)
        for tag, code in (
            ("parameter", "get(a str) uint req a.len>0 ens ret==a.len: a.len"),
            ("local", 'get() uint { a="ab"; defer: _=a.len; a.len }'),
            ("loop", "get(rows []str) uint { n=0; for i,a in rows if a.len>0 inv i<rows.len { n+=a.len }; n }"),
            ("optional", "get(x ?str) uint: if a=x: a.len else: 0"),
            ("capture", "get(a str) uint { f=|| a.len; f() }"),
            ("destructure", "get(t (str,uint)) uint { a,b=t; a.len+b }"),
            ("pattern", "enum M: A(str), B(str)\nget(x M) uint: match x { A(a) | B(a): a.len }"),
            ("receiver", "struct S: a str\nS.count() uint: a.len\nget(use s *S) uint: a.len"),
            ("array", "const a uint[2]=[1,2]\nconst N=a.len\nget() uint: N"),
            ("format", 'get(a str) uses alloc { use x=f"length {a.len}"; _=x.len }'),
        )
    ],
    # One unshadowed occurrence or a qualified type still needs the peer.
    *[
        Case("peer_required_" + tag, "cap", "check", "pass", code + "\n",
             extra_files=(("a.qq", 'struct Item: n uint\nDEFAULT=5\nlevel() uint: 3\ntext() str: "ok"\n'),),
             selfhost_strict=True)
        for tag, code in (
            ("initializer", "get() uint { a=a.text(); a.len }"),
            ("branch", "get(x ?str) uint: if a=x: a.len else: a.level()"),
            ("closure", "get(x ?str) uint { if a=x { f=||a.len; return f() }; g=||a.level(); g() }"),
            ("implicit", "struct S: a str\nS.get() uint { f=||a.level(); a.len+f() }"),
            ("type", "get(a str,x a.Item) uint: x.n+a.len"),
            ("layout", "get(a str) uint: a.Item.size+alignof(a.Item)+a.len"),
            ("default", "get(a str,n uint=a.DEFAULT) uint: n+a.len"),
            ("constant", "const a uint[2]=[1,2]\nconst N=a.DEFAULT\nget() uint: N+a.len"),
            ("pattern", "get(x uint) uint: match x { 0 | a.DEFAULT: 1, _: 0 }"),
        )
    ],
    Case("peer_explicit", "cap", "check", "err:E108", "import a\nget(a str) uint: a.len\n",
         extra_files=(("a.qq", "bad() uint: loaded_peer\n"),), must_contain=("loaded_peer",), selfhost_strict=True),
    # A package boundary is independent of a file's module name or local alias.
    *[
        Case("pkg_" + label, "cap", "check", verdict, src + "\n",
             src_rel="src/main.qq", extra_files=files, selfhost_strict=True)
        for label, verdict, src, files in (
            ("context", "pass", "pkg uint=7\nmain() uint: pkg", ()),
            ("call", "pass", "pkg() uint: 7\nmain() uint: pkg()", ()),
            ("module", "pass", "main() uint: pkg.get()", (("src/pkg.qq", "get() uint: 7\n"),)),
            ("local", "pass", 'main() uint { pkg="ok"; pkg.len }', (("src/pkg.qq", "bad(): unresolved()\n"),)),
            ("peer", "pass", "import lib: Cell, UNIT\nmain() uint: Cell{UNIT}.read()", (
                ("src/lib.qq","pkg const UNIT=3\npkg struct Cell: n uint\npkg Cell.read() uint: n\n"),)),
            ("effect", "pass", "main() uses io: lib.log()", (("src/lib.qq", "pkg log(): print_u(1)\n"),)),
            ("caller", "err:E105", "main(): lib.log()", (("src/lib.qq", "pkg log(): print_u(1)\n"),)),
            ("qualified", "err:E113", "import child/lib as l\nmain() uint: l.get()", (
                ("src/child/lib.qq", "pkg get() uint: 7\n"),)),
            ("select", "err:E113", "import child/lib: Mode\nmain() uint: 1", (
                ("src/child/lib.qq", "pkg enum Mode: Left, Right\n"),)),
            ("const_enum", "err:E113", "import child/lib as l\nconst FIRST=l.Mode.Left\nmain() uint: 1", (
                ("src/child/lib.qq", "pkg enum Mode: Left, Right\n"),)),
            ("const_enum_private", "err:E113", "import lib\nconst FIRST=lib._Mode.Left\nmain() uint: 1", (
                ("src/lib.qq", "enum _Mode: Left, Right\n"),)),
            ("const_enum_peer", "pass", "import lib as l\nconst FIRST=l.Mode.Left\nmain() bool: FIRST==l.Mode.Left", (
                ("src/lib.qq", "pkg enum Mode: Left, Right\n"),)),
            ("wildcard", "pass", "import left.*\nimport child/right.*\nmain() uint: get()", (
                ("src/left.qq", "get() uint: 1\n"), ("src/child/right.qq", "pkg get() uint: 2\n"))),
            ("receiver", "pass", "import child/lib\nmain() uint: lib.get()+lib.Visible{3}.get()", (
                ("src/child/lib.qq", "get() uint: 3\nstruct Box: n uint\npkg Box.get() uint: n\nstruct Visible: n uint\nVisible.get() uint: n\n"),)),
            ("method", "err:E113", "import child/lib\nmain() uint: lib.Box{3}.get()", (
                ("src/child/lib.qq", "get() uint: 3\nstruct Box: n uint\npkg Box.get() uint: n\n"),)),
        )
    ],
    *[
        Case("pkg_manifest_" + label, "cap", "check", verdict,
             "import child/lib\nmain() uint: lib.get()\n", src_rel="src/main.qq",
             extra_files=(("qq.toml", 'src = "src"\n'), ("src/child/lib.qq", "pkg get() uint: 3\n"), *nested),
             selfhost_strict=True)
        for label, verdict, nested in (
            ("sibling", "pass", ()),
            ("nested", "err:E113", (("src/child/qq.toml", 'src = "src"\n'),)),
        )
    ],
]

# A cached implementation shares inferred effects, while visibility depends on the caller.
def _meter(effects="", receiver="Book"):
    return f"""iface Meter:
 value() uint{effects}
 next() uint
struct {receiver}: n uint
pkg {receiver}.value() uint {{ print_u(n); n }}
pkg {receiver}.next() uint: n+1
read(x Meter) uint{effects}: x.value()
"""


_USE = "main() uses io { b=part.Book{9}; assert(part.read(&b)==9); assert(part.read(&b)==9) }\n"
CASES += [
    Case("iface_effect_inferred", "cap", "check", "err:E116", "import part\n" + _USE,
         extra_files=(("part.qq", _meter()),), selfhost_strict=True,
         must_contain=("method 'Book.value' performs effect(s) 'io' not declared on 'Meter'",)),
    Case("iface_effect_generic", "cap", "check", "err:E116", "import part\n" + _USE.replace("Book", "Book<uint>"),
         extra_files=(("part.qq", _meter(receiver="Book<T>")),), selfhost_strict=True,
         must_contain=("method 'Book<uint>.value' performs effect(s) 'io' not declared on 'Meter'",)),
    Case("iface_effect_hidden", "cap", "check", "err:E113", "import team/part\n" + _USE,
         extra_files=(("team/part.qq", _meter()),), selfhost_strict=True, allow_extra=("E116",), min_count=2,
         must_contain=("interface method 'value' is private", "not declared on 'Meter'"),
         must_not_contain_re="interface method 'next' is private"),
    Case("iface_effect_allowed", "cap", "check", "pass", "import part\n" + _USE,
         extra_files=(("part.qq", _meter(" uses io")),), selfhost_strict=True),
]
