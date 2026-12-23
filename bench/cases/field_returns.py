from . import Case


CASES = [
    Case(
        "field_view_forwarded_slice_helper", "temporal", "check", "pass",
        """import std/str
struct Duo: a,b str.Buf
keep(s str) str: s
probe(p *Duo) uint uses alloc:
 s=keep(p.a.as_str()[..])
 p.b.reserve(128)
 s.len
""", selfhost_strict=True,
    ),
    Case(
        "field_view_forwarded_same_field", "temporal", "check", "err:E130",
        """import std/str
struct Duo: a,b str.Buf
keep(s str) str: s
probe(p *Duo) uint uses alloc:
 s=keep(p.a.as_str()[..])
 p.a.reserve(128)
 s.len
""", selfhost_strict=True,
    ),
    Case(
        "aggregate_return_same_field", "temporal", "check", "err:E130",
        """import std/str
struct Duo: a,b str.Buf
struct Pack: text str, owned str.Buf
grab(p const *Duo) Pack uses alloc: Pack{p.a.as_str(),str.repeat("x",4)}
probe(p *Duo) uint uses alloc:
 s=grab(p)
 p.a.reserve(128)
 s.text.len
""", selfhost_strict=True,
    ),
    Case(
        "aggregate_return_sibling_field", "temporal", "check", "pass",
        """import std/str
struct Duo: a,b str.Buf
struct Pack: text str, owned str.Buf
grab(p const *Duo) Pack uses alloc: Pack{p.a.as_str(),str.repeat("x",4)}
probe(p *Duo) uint uses alloc:
 s=grab(p)
 p.b.reserve(128)
 s.text.len
""", selfhost_strict=True,
    ),
    Case(
        "aggregate_return_branch_local", "temporal", "check", "err:E130",
        """import std/str
struct Duo: a,b str.Buf
struct Pack: text str, owned str.Buf
choose(p const *Duo,c bool) Pack uses alloc:
 x=p.b.as_str()
 y=if c { p.a.as_str() } else { x }
 Pack{y,str.repeat("x",4)}
probe(p *Duo,c bool) uint uses alloc:
 s=choose(p,c)
 p.b.reserve(128)
 0
""", selfhost_strict=True,
    ),
    Case(
        "aggregate_return_nested_field", "temporal", "check", "err:E130",
        """import std/str
struct Duo: a,b str.Buf
struct Leaf: text str
struct Outer: head str, nested Leaf, owned str.Buf
mix(p const *Duo) Outer uses alloc: Outer{"head",Leaf{p.b.as_str()},str.repeat("x",4)}
probe(p *Duo) uint uses alloc:
 s=mix(p)
 p.b.reserve(128)
 s.nested.text.len
""", selfhost_strict=True,
    ),
    Case(
        "aggregate_return_nested_sibling", "temporal", "check", "pass",
        """import std/str
struct Duo: a,b str.Buf
struct Leaf: text str
struct Outer: head str, nested Leaf, owned str.Buf
mix(p const *Duo) Outer uses alloc: Outer{"head",Leaf{p.b.as_str()},str.repeat("x",4)}
probe(p *Duo) uint uses alloc:
 s=mix(p)
 p.a.reserve(128)
 s.nested.text.len
""", selfhost_strict=True,
    ),
]
