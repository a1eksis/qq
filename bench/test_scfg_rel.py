#!/usr/bin/env python3
"""Check when a scalar guard justifies disjoint borrows at a call."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

from safety_cfg_cutover import check_report
from safety_cfg_parity import ROOT, compare, run

HEADER = """swap(a,b *uint):
 t=*a
 *a=*b
 *b=t
merge(a,b []uint):
 if a.len>0: a[0]=7
 if b.len>0: b[0]=9
front(p *uint,t []uint): if t.len>0: *p=t[0]
back(t []uint,p *uint): if t.len>0: t[0]=*p
keep(t []uint,p *uint) *uint: p
pick(a,b *uint) *uint: a
three(a,b,c *uint): *a=*b+*c
set(a *uint, b uint) uint:
 *a=b
 b
"""
SWAP = "swap(&s[i],&s[j])"
MERGE = "merge(s[..i],s[j..])"
# A long weak chain fills a bounded relation table. The strict middle
# link must distinguish both earlier keys from e, in either insertion order.
CHAIN = "a<=b<=c<=d<=e<=f<=g && g<=h && a!=b"
PRESSURE = "(((i<=s.len && i!=s.len) && (j<=s.len && j!=s.len)) && ((i<=k && j<=k) && (i<k && i==j)))"
ACCEPT = (
    "if j==k: front(&s[i],s[j..k])",
    "if j!=k: return\n back(s[j..k],&s[i])",
    "if j<=k && k<=j: merge(s[j..k],s[..i])",
    "if i<j || j==k: front(&s[i],s[j..k])",
    "if j==0: back(s[..j],&s[i])",
    "if j<=i<k: return\n front(&s[i],s[j..k])",
    "if !(k>i>=j): back(s[j..k],&s[i])",
    "if a<=j:\n  if !(a<=i<k): front(&s[i],s[j..k])",
    f"if i<j || j<i: {SWAP}",
    f"if i<j || i==j: {MERGE}",
    "if i<j || k<=i: front(&s[i],s[j..k])",
    "if j<=i && i<k: return\n back(s[j..k],&s[i])",
    "if (i<j || k<=i) && j<=k: back(s[j..k],&s[i])",
    "if i<=a || k<=i:\n  if a<j: front(&s[i],s[j..k])",
    "if i<=j:\n  if i!=j || k<=i: front(&s[i],s[j..k])",
    "if i<j: front(&s[i],s[j..])",
    "if i<j: back(s[j..],&s[i])",
    "if j<=i: front(&s[i],s[..j])",
    "if j==i: back(s[..j],&s[i])",
    "if i<=k && k<j: front(t=s[j..],p=&s[i])",
    "if 1<i: front(&s[1],s[i..])",
    "if i<=2: back(s[..i],&s[2])",
    "if i<j && j<=k: front(&s[i],s[j..k])",
    "if k<=i && j<=k: back(s[j..k],&s[i])",
    "if i!=0: swap(&s[0],&s[i])",
    "if i<2: swap(&s[i],&s[3])",
    "if 2==i: return\n swap(&s[i],&s[2])",
    "if i<=3: merge(s[..i],s[3..])",
    "if 4<=i: merge(s[i..],s[..3])",
    "if i<=k:\n  if !(k>2 || j>=s.len): merge(s[..i],s[2..])",
    f"if !(i==j): {SWAP}",
    f"if !(i>=k || k>=s.len):\n  if k<=j: {SWAP}",
    "a==b && a<g else return\n if b>g || a>g: return\n a<=f && a<=e else return\n"
    " if a>d || b==c: return\n b<=c && a!=c else return\n if a>c: return\n swap(&s[b],&s[g])",
    "if a<=b && b<=c:\n  if c<=d && (a!=b && c!=d): swap(&s[b],&s[d])",
    "if i<=k && i!=k:\n  if j<k || i==j: return\n  swap(&s[i],&s[j])",
    "if i<=k:\n  if (k<=a && a<=b) && b<=j: merge(s[..i],s[j..])",
    f"if {PRESSURE}: swap(&s[j],&s[k])",
    f"if {CHAIN} && d!=e: swap(&s[b],&s[e])",
    f"if d!=e && {CHAIN}: swap(&s[c],&s[e])",
    f"if i<j: {SWAP}",
    "if i<j: swap(b=&s[j],a=&s[i])",
    f"if i!=j: {SWAP}",
    f"i<j else return\n {SWAP}",
    f"if i<k<=j<s.len: {SWAP}",
    f"if i==k || j<=k: return\n if i<k: {SWAP}",
    f"if i<=j: {MERGE}",
    f"if i==j: {MERGE}",
    "if j>=i: merge(s[j..],s[..i])",
    # Taking the address of a slot previously disabled every later dynamic split.
    f"if j>i: {SWAP}\n if i<=s.len: merge(s[..i],s[i..])",
    f"if i<k && k<=j && j<s.len: {SWAP}",
    f"if i<=k && k!=i && k<=j: {SWAP}",
    f"if i!=k && k>=i && k<=j: {SWAP}",
    f"if i<=k:\n  if k<=j: {MERGE}",
    f"if i>=j: return\n {SWAP}",
    f"if i==k: return\n elif j<i: {SWAP}",
    f"while i<j:\n  {SWAP}\n  i++",
    "for t in 0..s.len if t<j: swap(&s[t],&s[j])",
)
REJECT = (
    "if j<=k: front(&s[i],s[j..k])",
    "if j==k:\n  k++\n  front(&s[i],s[j..k])",
    "if j==k: front(&s[i],s[j..set(&k,j)])",
    "if j!=k || i<j: front(&s[i],s[j..k])",
    "if j==k: swap(&s[j],&s[k])",
    "if j==k: _=keep(s[j..k],&s[i])",
    "if j<i<k: return\n front(&s[i],s[j..k])",
    "if !(j<=i<k):\n  i=j\n  back(s[j..k],&s[i])",
    "if !(j<=i<set(&k,j)): front(&s[i],s[j..k])",
    "if !(j<=i<k<s.len): front(&s[i],s[j..k])",
    "if !(j<=i<k) && !(a<=i<b): front(&s[i],s[j..k])",
    "if i<=j || k<=i: front(&s[i],s[j..k])",
    "if i<j || i<=k: back(s[j..k],&s[i])",
    "if i<j || set(&i,j)==k: front(&s[i],s[j..k])",
    "if set(&i,j)==k || k<=i: back(s[j..k],&s[i])",
    "if i<j || i>=k:\n  i=j\n  front(&s[i],s[j..k])",
    "if i<=j || i!=j: swap(&s[i],&s[j])",
    "if i<k || k<=j: merge(s[..i],s[j..])",
    "if (i<j || i==j) && (i!=j || k<=i): front(&s[i],s[j..k])",
    "if i<=j: front(&s[i],s[j..])",
    "if i!=j: back(s[j..],&s[i])",
    "if i<j: front(&s[i],s[..j])",
    "if i<s.len: back(s[i..],&s[i])",
    "if j<=i && i<k: front(&s[i],s[j..k])",
    "if i<j:\n  i=j\n  back(s[j..],&s[i])",
    "if i<j: front(&s[i],s[set(&j,i)..])",
    "if i<j: _=keep(s[j..],&s[i])",
    "if 1<=i: front(&s[1],s[i..])",
    "if i==0: swap(&s[0],&s[i])",
    "if i!=2: swap(&s[i],&s[3])",
    "if i!=0:\n  i=0\n  swap(&s[i],&s[0])",
    "if i>3: merge(s[..i],s[3..])",
    "if i<2: merge(s[i..],s[..2])",
    "if s.len>i: swap(&s[i],&s[0])",
    f"if !(i<j): {SWAP}",
    f"if !(i>=j || set(&i,j)!=j): {SWAP}",
    "a==b && a<g else return\n if b>g || a>g: return\n a<=f && a<=e else return\n"
    " if a>d || b==c: return\n b<=c && a!=c else return\n if a>c: return\n swap(&s[b],&s[a])",
    "if i<k:\n  i=j\n  if k<=j && k!=a: swap(&s[i],&s[j])",
    "if i<k:\n  if k<=j && set(&i,j)==j: swap(&s[i],&s[j])",
    "if i<k:\n  if a==b: i=j\n  if k<=j && k!=a: swap(&s[i],&s[j])",
    f"if {PRESSURE}: swap(&s[i],&s[j])",
    f"if {CHAIN} && d!=e: swap(&s[b],&s[d])",
    f"if {CHAIN} && d!=e: swap(&s[e],&s[h])",
    f"if i<=j: {SWAP}",
    f"if i!=k && k<=j: {SWAP}",
    f"i<=j else return\n {SWAP}",
    f"if i<=k<=j: {SWAP}",
    f"if i<k<=j: return\n {SWAP}",
    f"if i<k<set(&i,j): {SWAP}",
    "if i<j: swap(&s[i],&s[i])",
    "t=s\n if i<j: swap(&s[i],&t[i])",
    f"if i<j:\n  i uint=j\n  {SWAP}",
    f"if i<j:\n  s=s[..i]\n  {SWAP}",
    "if i<j: merge(s[..j],s[i..])",
    f"if i!=j: {MERGE}",
    f"if i<j:\n  i=j\n  {SWAP}",
    f"if i<=j:\n  i++\n  {MERGE}",
    f"p=&i\n if i<j:\n  *p=j\n  {SWAP}",
    f"if i<j && set(&i,j)==j: {SWAP}",
    "if i<j: swap(&s[i],&s[set(&i,j)])",
    "if i<=j: merge(s[set(&j,k)..i],s[j..])",
    f"if i<j || k<j: {SWAP}",
    f"if i<j: _=i\n {SWAP}",
    f"if i<j:\n  if k==j: i=j\n  {SWAP}",
    f"while i<j:\n  i++\n  {SWAP}",
    f"if i<j: return\n elif i==j: {SWAP}",
    "if i<j: _=pick(&s[i],&s[j])",
    "if i<j: three(&s[i],&s[j],&s[j])",
)


def check(binary, path, expected):
    proc = subprocess.run([binary, "check", "--json", "--safety-cfg-cutover", path],
                          cwd=ROOT, capture_output=True, text=True, timeout=60)
    rows = check_report(json.loads(proc.stdout), proc.returncode, require_solver_work=True)
    actual = sorted((d["code"], d["line"]) for d in rows)
    assert actual == expected, (binary, path.name, actual, expected)
    # Shadow mode must preserve the old result and report the same CFG decisions.
    report, _ = run(binary, path.relative_to(ROOT), expected_ok=False)
    assert sorted((d["code"], d["primary"]["line"]) for d in report["findings"]) == expected
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage0", required=True, type=Path)
    parser.add_argument("--selfhost", required=True, type=Path)
    args = parser.parse_args()
    bins = args.stage0.resolve(), args.selfhost.resolve()
    if os.path.samefile(*bins):
        parser.error("Stage 0 and Selfhost must be distinct executables")
    (ROOT / "target").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="scfg_rel_", dir=ROOT / "target") as folder:
        for name, cases in (("accept", ACCEPT), ("reject", REJECT)):
            path = Path(folder) / f"{name}.qq"
            source = HEADER
            expected = []
            for i, body in enumerate(cases):
                source += f"probe{i}(s []uint,i,j,k,a,b,c,d,e,f,g,h uint):\n {body}\n"
                if name == "reject":
                    expected.append(("E132", source.count("\n")))
            path.write_text(source)
            compare(*(check(binary, path, expected) for binary in bins))
    print(f"SCFG scalar guards passed {len(ACCEPT)} positive and {len(REJECT)} negative paired cases")


if __name__ == "__main__":
    main()
