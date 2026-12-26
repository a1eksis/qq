"""Inline calls with loops, changing local bindings and ordered exits."""

import math

SOURCE = """
lcm(a,b uint) uint { if a==0||b==0: return 0; g=gcd(a,b); if g==0: 0 else: (a/g)*b }

inline_fold(s str,lo,hi,stop uint) uint:
 limit=hi
 acc=3
 for i in lo..=limit if (i&1)==0:
  if i==stop: return (s[i] as uint)+71/(hi-i)
  if i==2: continue
  if i==8: break
  if i==lo: limit=lo
  acc+=i
 acc

inline_branch(s str,lo,hi,stop uint) uint:
 tag=21
 if lo==0:
  v=hi+5
  tag+=v
 elif lo==2:
  tag+=7
 else: tag+=lo
 tag+inline_fold(hi=hi,stop=stop,s=s,lo=lo)

inline_caller(s str,lo,hi,stop uint) uint:
 ((s[0] as uint)+lo+903)+inline_branch(s,lo,hi,stop)
"""


def budget_source(body):
    return ("inline_budget(x uint) uint:\n v=x\n if x>1:\n"
            + "  v+=1\n" * body
            + " v\ninline_budget_call(x uint) uint: 100+inline_budget(x)\n")


def budget_selection(arms):
    return ("inline_budget(x uint) uint:\n match x:\n"
            + "".join(f"  {i}: x+{i + 1}\n" for i in range(arms))
            + "  _: x\ninline_budget_call(x uint) uint: 100+inline_budget(x)\n")


def fold(data, view, lo, hi, stop):
    acc = 3
    for i in range(lo, hi + 1):
        if i % 2:
            continue
        if i == stop:
            if view or i >= len(data):
                return 1, 0
            if i == hi:
                return 2, 0
            return 0, data[i] + 71 // (hi - i)
        if i == 2:
            continue
        if i == 8:
            break
        acc += i
    return 0, acc


def expected(data, mask, first):
    values = (0, 1, 2, 3, 5, 12, 35, 1 << 32, 1 << 63, mask - 1, mask)
    for a in values:
        for b in values:
            yield first, (a, b), 0, math.lcm(a, b) & mask

    for lo, hi in ((0, 0), (0, 1), (0, 6), (1, 8), (2, 9), (5, 3),
                   (mask - 2, mask), (mask - 1, mask - 1), (mask, mask)):
        tag = 21 + (hi + 5 if lo == 0 else 7 if lo == 2 else lo)
        for view in (0, 1):
            for stop in sorted({0, 2, 6, 8, hi, mask - 1, mask}):
                args = view, lo, hi, stop
                status, result = fold(data, *args)
                yield first + 1, args, status, result & mask
                yield first + 2, args, status, 0 if status else (tag + result) & mask
                if view:
                    yield first + 3, args, 1, 0
                else:
                    result = (result + tag + data[0] + lo + 903) & mask
                    yield first + 3, args, status, 0 if status else result
