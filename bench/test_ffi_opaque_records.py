#!/usr/bin/env python3
"""Check opaque C record layout, SQLite pointer types and exported headers."""

import argparse
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import tempfile

from seed_fixture import seed_copy


ROOT = Path(__file__).resolve().parents[1]
PROGRAM = '''\
extern struct sqlite3
extern struct sqlite3_stmt
extern struct sqlite3_context
extern struct sqlite3_value

extern qq_open_memory(out **sqlite3) i32 uses io mem
extern qq_prepare_answer(db *sqlite3, out **sqlite3_stmt, cb fn(*sqlite3_context, i32, **sqlite3_value)) i32 uses io mem
extern qq_check_slot(db const *const *sqlite3) bool uses mem
extern qq_result(ctx *sqlite3_context, n i32, values **sqlite3_value) uses io mem
extern sqlite3_step(stmt *sqlite3_stmt) i32 uses io mem
extern sqlite3_column_int(stmt *sqlite3_stmt, col i32) i32 uses io mem
extern sqlite3_finalize(stmt *sqlite3_stmt) i32 uses io mem
extern sqlite3_close_v2(db *sqlite3) i32 uses io mem

answer(ctx *sqlite3_context, n i32, values **sqlite3_value) uses io mem:
 qq_result(ctx,n,values)

main() i32 uses io mem:
 db *sqlite3=0 as *sqlite3
 if qq_open_memory(&db)!=0: return 1
 defer: _=sqlite3_close_v2(db)
 copy const *sqlite3=load(&db)
 if !qq_check_slot(&copy): return 2
 if sizeof(copy)!=sizeof(*byte): return 3
 stmt *sqlite3_stmt=0 as *sqlite3_stmt
 if qq_prepare_answer(db,&stmt,answer)!=0: return 4
 defer: _=sqlite3_finalize(stmt)
 if sqlite3_step(stmt)!=100: return 5
 if sqlite3_column_int(stmt,0)!=42: return 6
 0
'''
BRIDGE = '''\
#include <stdbool.h>
#include <sqlite3.h>

int qq_open_memory(sqlite3 **out) { return sqlite3_open(":memory:", out); }
bool qq_check_slot(const sqlite3 *const *db) { return *db != 0; }
void qq_result(sqlite3_context *ctx, int n, sqlite3_value **values) {
    if (n == 1) sqlite3_result_int(ctx, sqlite3_value_int(values[0]) + 1);
}
int qq_prepare_answer(sqlite3 *db, sqlite3_stmt **out,
                      void (*cb)(sqlite3_context *, int, sqlite3_value **)) {
    int rc = sqlite3_create_function_v2(db, "answer", 1, SQLITE_UTF8, 0, cb, 0, 0, 0);
    if (rc) return rc;
    return sqlite3_prepare_v2(db, "SELECT answer(41)", -1, out, 0);
}
'''
BRIDGE_SYMBOLS = (
    "qq_open_memory", "qq_prepare_answer", "qq_check_slot", "qq_result",
    "sqlite3_step", "sqlite3_column_int", "sqlite3_finalize", "sqlite3_close_v2",
)
LIBRARY = '''\
extern struct sqlite3
extern struct sqlite3_stmt
struct SqliteViews: db const *sqlite3, stmt **sqlite3_stmt
opaque_id(p const *sqlite3) const *sqlite3: p
opaque_member(v SqliteViews) const *sqlite3: v.db
'''
HEADER_CLIENT = '''\
int main(void) {
    const sqlite3 *(*identity)(const sqlite3 *) = opaque_id;
    sqlite3 *connection = 0;
    sqlite3_stmt *statement = 0;
    if (sqlite3_open(":memory:", &connection)) return 1;
    SqliteViews views = {connection, &statement};
    if (identity(connection) != connection || opaque_member(views) != connection) return 2;
    return sqlite3_close(connection);
}
'''
REJECT_LAYOUT = {
    "field": "struct Wrapper: payload Handle\n",
    "array": "struct Wrapper: payload Handle[0]\n",
    "slice": "echo(p []Handle) []Handle: p\n",
    "optional": "echo(p ?Handle) ?Handle: p\n",
    "enum": "enum Holder: item(Handle), empty\n",
    "const-sizeof": "const SIZE=sizeof(Handle)\n",
    "const-reflection": "const ALIGN=Handle.align\n",
    "array-bound": "struct Buffer: bytes byte[Handle.size]\n",
    "generic": "struct Box<T>: p T\npass(p *Box<Handle>): _=p\n",
    "generic-fields": "struct Box<T>: p T\nwalk():\n for f in Box<Handle>.fields: _=f.name\n",
    "opaque-fields": "walk():\n for f in Handle.fields: _=f.name\n",
    "tuple-fields": "walk():\n for f in (Handle,int).fields: _=f.name\n",
    "inferred-field-count": "count<T>(p *T) uint:\n _=p\n if T.field_count==0: return 0\n 1\n"
                            "test_count() uses mem: _=count(0 as *Handle)\n",
    "extern-parameter": "extern accept(p Handle)\n",
    "extern-return": "extern get() Handle\n",
    "callback-parameter": "extern accept(cb fn(Handle))\n",
    "literal": "take() uses mem: _=Handle{}\n",
    "deref": "take(p *Handle) uses mem: _=*p\n",
    "index": "take(p *Handle) uses mem: _=p[1]\n",
    "ptr-slice": "take(p *Handle) uses mem: _=p[..1]\n",
    "load": "take(p *Handle) uses mem: _=load(p)\n",
    "store": "put(p *Handle) uses mem: store(p,Handle{})\n",
    "runtime-sizeof": "take() uint: sizeof(Handle)\n",
}
INVALID_TAGS = (
    "class", "__typeof__", "__LINE__", "_BitInt", "_Float16", "_Pragma", "INT64_MIN",
    "size_t", "qq_frame", "qq_rec0",
)


def invoke(command, cwd, settings, status=0):
    result = subprocess.run(command, cwd=cwd, env=settings, capture_output=True, text=True, timeout=60)
    assert result.returncode == status, (command, status, result.returncode, result.stdout, result.stderr)
    return result.stdout


def check_layout(compiler, root, settings):
    path = root / "probe.qq"
    path.write_text(
        "extern struct Handle\nextern struct _IO_FILE\nstruct Empty:\nstruct Box<T>: pointer *T\n"
        "const WIDTH=sizeof(*Handle)\n"
        "const TAG=Handle.name\nconst KIND=Handle.kind\n"
        "take(p **Handle) *Handle uses mem: *p\n"
        "slot(p **Handle) *Handle uses mem: load(p)\n"
        "keep(x Box<Handle>) Box<Handle>: x\n"
        "field_names():\n for f in (*Handle,int).fields: _=f.name\n"
        "identity<T>(p *T) *T: p\n"
        "copy(dst *Handle,src const *Handle) uses mem:\n memzero(dst,0)\n memcpy(dst,src,0)\n"
        "main() uses mem:\n p=0 as *Handle\n assert(identity<Handle>(p)==identity(p))\n"
        " assert(sizeof(Empty)==0 && WIDTH==sizeof(*byte) && TAG==\"Handle\" && KIND==\"struct\")\n",
        encoding="utf-8",
    )
    invoke([compiler, "check", path], root, settings)
    for name, source in REJECT_LAYOUT.items():
        path = root / f"reject-{name}.qq"
        path.write_text(f"extern struct Handle\n{source}main(): _=0\n", encoding="utf-8")
        report = json.loads(invoke([compiler, "check", "--json", path], root, settings, status=1))
        errors = report["errors"]
        assert any(err["code"] == "E116" and "opaque" in err["msg"] and err["line"] >= 2
                   for err in errors), (name, errors)
        assert all(err["code"][1:2] != "0" for err in errors), (name, errors)
    for tag in INVALID_TAGS:
        path = root / f"reject-tag-{tag}.qq"
        path.write_text(f"extern struct {tag}\nmain(): _=0\n", encoding="utf-8")
        errors = json.loads(invoke([compiler, "check", "--json", path], root, settings, status=1))["errors"]
        assert any(err["code"] == "E116" and "available C tag" in err["msg"] for err in errors), (tag, errors)


def aliases_in(source):
    return {
        name: alias for alias, name in re.findall(
            r'\b(qq(?:x_|_ext)\d+)\([^\n;]*\)\s+QQ_SYM\("([^"]+)"\);',
            source.read_text(encoding="utf-8"),
        )
    }


def check_complete_tag(compiler, root, settings, cc_list):
    (root / "foreign.qq").write_text("extern struct BridgeValue\n", encoding="utf-8")
    program = root / "complete.qq"
    generated = root / "complete.c"
    program.write_text("import foreign\nstruct BridgeValue: x i32\nextern bridge_value() BridgeValue\n"
                       "main() i32 uses mem: if bridge_value().x==38: 0 else: 1\n", encoding="utf-8")
    invoke([compiler, "build", "-t", "c11", "-o", generated, program], root, settings)
    alias = aliases_in(generated)["bridge_value"]
    checked = root / "complete-checked.c"
    checked.write_text('#include "complete.c"\n'
                       f'_Static_assert(__builtin_types_compatible_p(__typeof__(&{alias}), '
                       'struct BridgeValue (*)(void)), "complete C type");\n'
                       'struct BridgeValue bridge_value(void) { return (struct BridgeValue){38}; }\n',
                       encoding="utf-8")
    for cc in cc_list:
        exe = root / f"complete-{cc}"
        invoke([cc, "-std=c11", "-O2", "-fno-strict-aliasing", "-pedantic-errors", checked, "-o", exe], root, settings)
        invoke([exe], root, settings)


def check_sqlite(compiler, root, settings, cc_list, cflags, libs, sanitize=False):
    source, generated = root / "program.qq", root / "program.c"
    bridge, checked = root / "sqlite_bridge.c", root / "checked.c"
    source.write_text(PROGRAM, encoding="utf-8")
    bridge.write_text(BRIDGE, encoding="utf-8")
    invoke([compiler, "build", "-t", "c11", "-o", generated, source], root, settings)
    aliases = aliases_in(generated)
    checked.write_text(
        '#include "sqlite_bridge.c"\n#include "program.c"\n'
        + "".join(f'_Static_assert(__builtin_types_compatible_p(__typeof__(&{aliases[name]}), '
                  f'__typeof__(&{name})), "{name} exact C type");\n' for name in BRIDGE_SYMBOLS),
        encoding="utf-8",
    )
    for cc in cc_list:
        exe = root / f"checked-{cc}"
        sanitizer = ["-fsanitize=address,undefined", "-fno-omit-frame-pointer"] if sanitize else []
        invoke([cc, "-std=c11", "-O2", "-fno-strict-aliasing", "-pedantic-errors",
                *sanitizer, *cflags, checked, *libs, "-o", exe], root, settings)
        invoke([exe], root, settings)
        print(f"PASS {compiler.name} {cc} SQLite pointer types and callback")

    (root / "qq.toml").write_text(
        'name = "opaque_fixture"\nversion = "0.1.0"\nentry = "program.qq"\n'
        '[link]\nc_sources = ["sqlite_bridge.c"]\npkg_config = ["sqlite3"]\n',
        encoding="utf-8",
    )
    invoke([compiler, "run", "-t", "native", source], root, settings)


def check_headers(compiler, root, settings, cc_list, cxx_list, cflags, libs):
    root.mkdir()
    source = root / "library.qq"
    source.write_text(LIBRARY, encoding="utf-8")
    archive = root / "libopaque.a"
    invoke([compiler, "build", "-t", "staticlib", "--emit-header", "-o", archive, source], root, settings)
    header = archive.with_suffix(".h").read_text(encoding="utf-8")
    for tag in ("sqlite3", "sqlite3_stmt"):
        assert f"struct {tag};" in header and f"struct {tag} {{" not in header, header
    header_first = '#include "libopaque.h"\n#include <sqlite3.h>\n'
    header_last = '''\
#include <sqlite3.h>
#define sqlite3 73
#include "libopaque.h"
#if sqlite3 != 73
#error "SQLite tag macro must be restored"
#endif
#undef sqlite3
'''
    for standard, suffix, tools in (("c11", ".c", cc_list), ("c++11", ".cpp", cxx_list)):
        client = root / ("client" + suffix)
        for includes in (header_first, header_last):
            client.write_text(includes + HEADER_CLIENT, encoding="utf-8")
            for cc in tools:
                exe = root / f"header-{cc}"
                invoke([cc, f"-std={standard}", "-pedantic-errors", "-Wall", "-Wextra", "-Werror", *cflags,
                        client, archive, *libs, "-o", exe], root, settings)
                invoke([exe], root, settings)
    print(f"PASS {compiler.name} opaque library header and SQLite header compose in either order")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qq", type=Path, default=ROOT / "bin/qq")
    parser.add_argument("--seed", type=Path, default=ROOT / "target/release/qqc")
    parser.add_argument("--sanitize", action="store_true")
    parser.add_argument("--require-cxx", action="store_true", help="require G++ or Clang++")
    args = parser.parse_args()
    cc_list = [cc for cc in ("gcc", "clang") if shutil.which(cc)]
    cxx_list = [cc for cc in ("g++", "clang++") if shutil.which(cc)]
    if not cc_list or not shutil.which("pkg-config"):
        parser.error("GCC or Clang and pkg-config with sqlite3 are required")
    if args.require_cxx and not cxx_list:
        parser.error("--require-cxx requires G++ or Clang++")

    with tempfile.TemporaryDirectory(prefix="qq-opaque-records-") as temp:
        root = Path(temp)
        settings = dict(os.environ, QQ_STD=str(ROOT / "std"), QQ_HOME=str(root / "home"),
                        QQ_CACHE=str(root / "cache"), QQ_CACHE_DIR=str(root / "checks"))
        cflags, libs = (
            shlex.split(invoke(["pkg-config", flag, "sqlite3"], root, settings))
            for flag in ("--cflags", "--libs")
        )
        for stage, compiler in (("selfhost", args.qq.resolve()), ("stage0", seed_copy(root, args.seed.resolve()))):
            project = root / stage
            project.mkdir()
            check_layout(compiler, project, settings)
            print(f"PASS {stage} opaque layout controls")
            check_complete_tag(compiler, project, settings, cc_list)
            check_sqlite(compiler, project, settings, cc_list, cflags, libs, args.sanitize)
        forwarding = seed_copy(root / "forwarding", args.seed.resolve(), forward_to=args.qq.resolve())
        for stage, compiler in (("selfhost", args.qq.resolve()), ("stage0", forwarding)):
            check_headers(compiler, root / f"{stage}-header", settings, cc_list, cxx_list, cflags, libs)


if __name__ == "__main__":
    main()
