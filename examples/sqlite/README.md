# SQLite

The demo creates `qq.sqlite`, commits two rows and rolls back an update when the next insert hits a duplicate key. It refuses to overwrite an existing file. The final query reads the same names as text and blobs, and the same amounts as integers and real numbers.

Install a C compiler, `pkg-config` and SQLite's development files. From this directory in a Unix shell, build and run in a temporary directory. The demo files stay outside the package.

```sh
work=$(mktemp -d)
qq build -t native -O2 -o "$work/sqlite-demo" src/main.qq
(cd "$work" && ./sqlite-demo)
```

## Use it from another package

For an app next to this directory, add these sections to the app's `qq.toml`. Review [the binding](src/lib.qq) before granting access. Its own [manifest](qq.toml) declares `pkg_config = ["sqlite3"]` under `[link]`, so the app needs no linker flags.

```toml
[deps]
sqlite = { path = "../sqlite" }

[allow-unsafe]
sqlite = ["trust", "mem", "extern"]
```

Run `qq sync` in the app. Save this client as `src/main.qq`.

```qq
import sqlite
import std/io

main() i32 uses io alloc:
 args=[sqlite.Param.text("Ada")]
 rows=sqlite.query("qq.sqlite",sqlite.Command{sql="SELECT amount FROM qq_item WHERE name=?1" args=args}) !_: return 1
 amount=rows.integer(0,0) else return 2
 io.println(f"{amount}")
 0
```

Build from the app. Use the same `work` directory so the client finds the demo database and prints `42`.

```sh
qq build -t native -o "$work/read-demo" src/main.qq
(cd "$work" && ./read-demo)
```

Each call opens and closes its own connection. Use a file path. Empty paths and `file:` URIs are rejected. Only `query` accepts `:memory:`, since writes there would disappear on close.

`transaction(path,writes)` takes a list of commands, enables foreign keys and runs one `BEGIN IMMEDIATE` transaction. Each command must be a single write without `RETURNING`. A failed statement or commit rolls back the batch.

`query(path,cmd)` copies the whole result into `Rows`. The statement must return columns and pass [SQLite's read-only check](https://www.sqlite.org/c3ref/stmt_readonly.html). Indices start at zero.

To read the journal mode, use `SELECT journal_mode FROM pragma_journal_mode`. SQLite can classify the plain `PRAGMA journal_mode` form as a write.

Use `Param.integer(i64)`, `Param.real(f64)`, `Param.text(str)`, `Param.blob(const []byte)` or `Param.null`. SQLite copies text and blobs when binding. The binding rejects invalid UTF-8 in text and returns `bad_args` for a NaN, which SQLite would silently store as `NULL`.

`rows.kind(row,col)` distinguishes a SQL `NULL` from a missing index. `rows.integer`, `rows.real`, `rows.text` and `rows.blob` return `none` for a missing index, `NULL` or a different storage class. Text and blob views borrow from the result. An empty blob returns a read-only slice of length zero.
