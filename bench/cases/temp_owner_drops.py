"""Regression cases for temporary owners projected into iteration and slices."""

from . import Case, INTERP_ONLY_PROFILE


CASES = [
    Case(
        "for_method_temp_owner_f134",
        "temporal",
        "run",
        "pass",
        '''import std/str
mut closed=0
struct TextOwner: text str.Buf
TextOwner.close() uses alloc state:
 closed++
 text.close()
TextOwner.view() str: text.as_str()
make_text() TextOwner uses alloc: TextOwner{str.buf_from("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")}
main() int uses alloc state:
 sum=0
 for ch in make_text().view(): sum+=ch as uint
 if sum==40*65 && closed==1: 0 else: 1
''',
        profiles=INTERP_ONLY_PROFILE,
        selfhost_strict=True,
    ),
]
