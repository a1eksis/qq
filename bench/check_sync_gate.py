#!/usr/bin/env python3
"""Explore a bounded set of gate interleavings in C11 from both compilers."""
import argparse
from pathlib import Path
import re
import shutil
import tempfile

from seed_fixture import ROOT, seed_copy
from torture_output import compiler_env, run_cmd, std_path

# The closer seals the gate. One worker may leave without taking the
# lock. The other worker always leaves under the lock. Neither worker
# can rely on a spurious wake, but the closer can receive one.
DRIVER = """
extern gate_scan(run fn(uint),ctx,ops,mu,cv uint) uses mem
extern gate_actor() uint uses mem
extern gate_live() uses mem
extern gate_done() uses mem
_gate_actor(a uint) uses mem sync alloc:
 g=a as *Barrier
 who=gate_actor()
 if who==0:
  raw.seal(&g.ops._v)
  g.mu.lock()
  _drain(&g.ops,&g.mu,&g.cv)
  g.mu.unlock()
  gate_done()
 elif raw.enter(&g.ops._v):
  gate_live()
  if who==1: _gate_leave(&g.ops,&g.mu,&g.cv)
  else:
   g.mu.lock()
   _gate_leave_locked(&g.ops,&g.cv)
   g.mu.unlock()

gate_driver() uses mem alloc sync:
 b=barrier(2)
 gate_scan(_gate_actor,&b as uint,&b.ops as uint,b.mu.h,b.cv.h)
"""

# Replace only the runtime operations during the scan. The checks use
# sequentially consistent atomics and a mutex with atomic park and unlock.
# Each recorded reply is a count in 0..2 plus the high bit.
MODEL = r"""#ifdef NDEBUG
#error "Gate checks require assertions"
#endif
#include <assert.h>
#include <setjmp.h>
#include <stdio.h>

// Each actor runs the emitted function again from entry. Returning its
// recorded results reconstructs the local state at its next operation.
// The function under test writes shared state only through the hooks.
typedef uint64_t word;
enum { LOAD, CAS, SUB, LOCK, UNLOCK, PARK, SIGNAL, USE, DRAINED, RETURN };
enum { ACTORS=3, LIMIT=24, ROWS=1<<18 };
#define CLOSED (UINT64_C(1)<<63)
typedef struct {
 word count;
 unsigned char reply[ACTORS][LIMIT];
 unsigned n[ACTORS], holder, parked, finished, live, used, drained, spurious;
} State;
_Static_assert(sizeof(State)==sizeof(word)+ACTORS*LIMIT+10*sizeof(unsigned), "unpacked state");
static State *at, seen[ROWS];
static unsigned char occupied[ROWS];
static jmp_buf boundary;
static void (*step)(word);
static word arg, address, mutex, cond, expected, value;
static unsigned active, actor, pos, op, states, edges, races, waits, wakes, spurious, ends;

static word event(unsigned kind, word a, word b) {
 if (pos<at->n[actor]) {
  unsigned saved=at->reply[actor][pos++];
  return (saved&3)|(saved&4 ? CLOSED : 0);
 }
 assert(pos<LIMIT);
 op=kind; expected=a; value=b;
 longjmp(boundary,1);
}
static word atomic_event(unsigned kind, word p, word a, word b) {
 assert(address==p);
 return event(kind,a,b);
}
word gate_actor(void) { return actor; }
void gate_live(void) { event(USE,0,0); }
void gate_done(void) { event(DRAINED,0,0); }

static void request(State *s, unsigned i) {
 at=s; actor=i; pos=0;
 if (!setjmp(boundary)) {
  step(arg);
  assert(pos==s->n[i]);
  op=RETURN;
 }
}

// No hash collision pruning. Equal histories and shared state imply
// identical choices because a replay depends only on the recorded words.
static int visit(State *s) {
 unsigned h=0;
 const unsigned char *p=(const unsigned char *)s;
 for (size_t i=0;i<sizeof(*s);i++) h=h*31+p[i];
 for (unsigned i=h%ROWS;;i=(i+1)%ROWS) {
  if (!occupied[i]) {
   states++;
   assert(states<ROWS);
   occupied[i]=1; seen[i]=*s;
   return 1;
  }
  if (!memcmp(&seen[i],s,sizeof(*s))) return 0;
 }
}

static void explore(State *s) {
 if (!visit(s)) return;
 assert((s->count&~CLOSED)==(!!(s->live&2)+!!(s->live&4)));
 if (s->finished==(1u<<ACTORS)-1) {
  assert(s->drained && s->count==CLOSED && !s->holder && !s->parked);
  ends++;
  return;
 }
 int moved=0;
 for (unsigned i=0;i<ACTORS;i++) {
  unsigned bit=1u<<i;
  if ((s->finished|s->parked)&bit) continue;
  request(s,i);
  State t=*s;
  word result=0;
  switch (op) {
  case LOAD: result=s->count; break;
  case CAS:
   result=s->count;
   if (expected!=result) { races++; break; }
   if (!i) assert(value==(result|CLOSED));
   else if (value>result) {
    assert(!(result&CLOSED) && !(s->live&bit) && value==result+1);
    t.live|=bit;
   } else {
    assert(!(result&CLOSED) && (s->live&s->used&bit) && value==result-1);
    t.live&=~bit;
   }
   t.count=value;
   break;
  case SUB:
   assert((s->live&s->used&bit) && s->holder==bit && value==1);
   t.live&=~bit; result=t.count--;
   break;
  case LOCK:
   if (s->holder) continue;
   assert(!s->drained);
   t.holder=bit;
   break;
  case UNLOCK:
   assert(s->holder==bit);
   t.holder=0;
   break;
  case PARK:
   assert(!i && s->holder==bit && s->count>CLOSED);
   t.holder=0; t.parked=bit; waits++;
   break;
  case SIGNAL:
   assert(s->holder==bit);
   if (t.parked) wakes++;
   t.parked=0;
   break;
  case USE:
   assert(!s->drained && (s->live&bit) && !(s->used&bit));
   t.used|=bit;
   break;
  case DRAINED:
   assert(!i && !s->drained && s->count==CLOSED && !s->holder);
   t.drained=1;
   break;
  case RETURN:
   assert(!(s->live&bit) && s->holder!=bit);
   if (i && !(s->used&bit)) assert(s->count&CLOSED);
   t.finished|=bit;
   break;
  }
  if (op!=RETURN) {
   assert((result&~CLOSED)<=2);
   t.reply[i][t.n[i]++]=(result&3)|(result&CLOSED ? 4 : 0);
  }
  moved=1; edges++;
  explore(&t);
 }
 assert(moved);
 // A spurious wake must never be necessary for progress.
 if (s->parked && !s->spurious) {
  State t=*s;
  t.parked=0; t.spurious=1; spurious++;
  edges++;
  explore(&t);
 }
}
void gate_scan(void (*f)(word),word ctx,word ops,word m,word c) {
 address=ops; mutex=m; cond=c;
 step=f; arg=ctx; active=1;
 State start={0};
 explore(&start);
 active=0;
 assert(ends && waits && wakes && spurious && races);
 printf("%u states, %u steps, %u terminal states, %u failed CAS, %u waits, %u signals, %u spurious wakes\n",
        states,edges,ends,races,waits,wakes,spurious);
}

#define qq_at_st(p,v) (assert(!active),qq_at_st(p,v))
#define qq_at_xchg(p,v) (assert(!active),qq_at_xchg(p,v))
#define qq_at_add(p,v) (assert(!active),qq_at_add(p,v))
#define qq_at_ld(p) (active ? atomic_event(LOAD,p,0,0) : qq_at_ld(p))
#define qq_cas(p,a,b) (active ? atomic_event(CAS,p,a,b) : qq_cas(p,a,b))
#define qq_at_sub(p,v) (active ? atomic_event(SUB,p,0,v) : qq_at_sub(p,v))
#define qq_mlock(m) (active ? (void)(assert((m)==mutex),event(LOCK,0,0)) : qq_mlock(m))
#define qq_munlock(m) (active ? (void)(assert((m)==mutex),event(UNLOCK,0,0)) : qq_munlock(m))
#define qq_cwait(c,m) (active ? (void)(assert((c)==cond && (m)==mutex),event(PARK,0,0),event(LOCK,0,0)) : qq_cwait(c,m))
#define qq_cbcast(c) (active ? (void)(assert((c)==cond),event(SIGNAL,0,0)) : qq_cbcast(c))
"""


def check(folder, compiler, cc):
    env = dict(compiler_env(), QQ_STD=str(folder / "std"))

    def run(*cmd):
        rc, out, err, timeout = run_cmd(list(map(str, cmd)), 45, folder, env)
        if rc or timeout or err:
            raise RuntimeError(f"{cmd[0]} exit={rc} timeout={timeout}\n{out[-1000:]}{err[-2000:]}")
        return out

    source = folder / (compiler.name + ".c")
    run(compiler, "build", "--release", "-t", "c11", "-o", source, "main.qq")
    text = source.read_text(encoding="utf-8")
    decl = re.findall(r'^extern .*QQ_SYM\("gate_scan"\);$', text, re.M)
    if len(decl) != 1:
        raise ValueError("expected one gate driver declaration")
    program = text.replace(decl[0], MODEL + "\n" + decl[0])
    source.write_text(program, encoding="utf-8")
    exe = folder / "replay"
    run(cc, "-O2", "-std=c11", "-pthread", source, "-lm", "-o", exe)
    result = run(exe).strip()
    if not re.fullmatch(r"\d+ states, \d+ steps, \d+ terminal states, \d+ failed CAS, \d+ waits, \d+ signals, \d+ spurious wakes", result):
        raise ValueError(f"missing gate coverage for {compiler}")
    print(f"PASS {compiler.name} {result}")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--qqc", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--cc", default="clang")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="qq_gate_") as work:
        folder = Path(work)
        std = folder / "std"
        shutil.copytree(std_path(), std)
        sync = std / "sync.qq"
        # Run the driver in the same package without exposing any private helpers.
        code = sync.read_text(encoding="utf-8")
        code = re.sub(r"^///.*\n", "", code, flags=re.M)
        sync.write_text(code + DRIVER, encoding="utf-8")
        (folder / "main.qq").write_text("import std/sync\nmain() uses mem alloc sync: sync.gate_driver()\n", encoding="utf-8")
        first = check(folder, seed_copy(folder, args.qqc.resolve()), args.cc)
        second = check(folder, args.qq.resolve(), args.cc)
        if first != second:
            raise ValueError("different gate coverage across compilers")


if __name__ == "__main__":
    main()
