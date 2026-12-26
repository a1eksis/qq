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
    Case("std_import_hint_unique", "cap", "check", "err:E108",
         "import std/collectons as heaps\nf() uses alloc { use h=heaps.min_heap_u64() }\n",
         must_contain=("error[E108]: unknown module 'std/collectons' (try 'std/collections')",),
         selfhost_strict=True),
    Case("std_import_hint_repaired", "cap", "check", "pass",
         "import std/collections as heaps\nf() uses alloc { use h=heaps.min_heap_u64() }\n",
         selfhost_strict=True),
    Case("std_import_hint_ambiguous", "cap", "check", "err:E108",
         "import std/sotr\nf(): _=1\n",
         must_contain=("unknown module 'std/sotr' (list modules with 'qq std')",),
         must_not_contain_re=r"try 'std/", selfhost_strict=True),
    Case("std_import_hint_local", "cap", "check", "err:E108",
         "import lib/collectons\nf(): _=1\n",
         extra_files=(("lib/collections.qq", "num() uint: 1\n"),),
         must_contain=("unknown module 'lib/collectons'",),
         must_not_contain_re=r"qq std|try 'std/", selfhost_strict=True),
    # Use the public SDK name even when both fs and std_fs are already taken.
    Case("std_hint_collision", "cap", "check", "err:E108", """import user/fs as local
import user/std_fs as other
import std/fs as disk
import std/fs: read_file
f(): _=disk.read_file("ok")
g(): _=disk.read_al("ok")
""", extra_files=(("user/fs.qq", "f(): _=1\n"), ("user/std_fs.qq", "g(): _=2\n")),
         must_contain=("module 'fs' has no symbol 'read_file' (see 'qq std fs')",
                       "undefined function 'read_file' (see 'qq std fs')", "'read_al' (try 'read_all')"),
         must_not_contain_re="std_fs_", selfhost_strict=True),
    Case("std_hint_record", "cap", "check", "err:E109", """import std/vec as list
f(v *list.Vec<uint>) uses alloc: v.append(1)
g(v *list.Vec<uint>) uses alloc: v.psuh(1)
""", must_contain=("'append' (see 'qq std vec')", "'psuh' (try 'push')"), selfhost_strict=True),
    Case("std_hint_selective", "cap", "check", "err:E108", """import std/fs: read_file
import std/str: _ascii_case
f(): _=1
""", allow_extra=("E113",), must_contain=("no symbol 'read_file' (see 'qq std fs')", "cannot import private symbol '_ascii_case' from 'str'"),
         must_not_contain_re="qq std str", selfhost_strict=True),
    Case("std_hint_local", "cap", "check", "err:E108", """import std/fs: read_file
f(): _=fs.read_file("ok")
g(v *fs.Vec<uint>): v.append(1)
""", extra_files=(("std/fs.qq", "packed struct Vec<T>: data T\n"),), allow_extra=("E109",),
         must_contain=("no symbol 'read_file'", "undefined function 'read_file'", "no method 'append'"),
         must_not_contain_re="qq std", selfhost_strict=True),
    Case("std_hint_str_lazy", "cap", "check", "err:E109", 'f(s str) bool: s.starts_with("x")\n',
         must_contain=("'starts_with' (see 'qq std str')",), selfhost_strict=True),
    # A new str.trim call would load the local peer before fs reaches the SDK.
    Case("std_hint_str_transitive", "cap", "check", "err:E109", "import std/fs\nf(s str): _=s.trim()\n",
         extra_files=(("str.qq", "trim(n uint) uint: n\n"),),
         must_contain=("'trim' (see 'qq std str')",), selfhost_strict=True),
    Case("std_hint_str_visible", "cap", "check", "err:E109", """import std/str as self
import "std/./str.qq" as text
f(s str) bool: s.starts_with("x")
g(s str) bool: s.is_digit()
h(s str,text uint,str uint): _=s.trim()
""", must_contain=("'starts_with' (call 'text.starts_with' with the string first)",
                   "'is_digit' (see 'qq std str')", "'trim' (see 'qq std str')"), selfhost_strict=True),
    # User modules can occupy both short names before the SDK is loaded.
    Case("sdk_collision_aliases", "cap", "run", "pass", """import user/str as a
import user/std_str as b
import user/vec as c
import user/std_vec as d
import std/str as text
import std/vec as list
check(v const *Vec<uint>,s const *Buf):
 assert(v[0]==10 && s[0]=='1')
main() uses alloc:
 use v=list.new<uint>()
 v.push(a.num()+b.num()+c.num()+d.num())
 for n in v:
  use s=f"{n}"
  assert(text.trim(s.as_str())=="10")
  check(&v,&s)
""", extra_files=tuple((f"user/{name}.qq", f"num() uint: {i}\n")
                       for i, name in enumerate(("str", "std_str", "vec", "std_vec"), 1)),
         profiles=ALL_RT_INTERP_PROFILES, selfhost_strict=True),
    Case("sdk_collision_prelude", "cap", "check", "pass",
         "import user/std_str as a\nimport user/std_vec as b\nf(x *Buf,y *Vec<uint>) uint: a.size(x)+b.size(y)\n",
         extra_files=(("user/std_str.qq", "size(x *Buf) uint: x.len\n"),
                      ("user/std_vec.qq", "size(x *Vec<uint>) uint: x.len\n")), selfhost_strict=True),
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
