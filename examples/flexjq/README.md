# flexjq

A fast `jq`-compatible JSON query, parallel NDJSON, and template engine written in pure `qq` with zero external dependencies, zero `trust`, and zero `uses mem`.

## What it does

- Stores parsed and transformed JSON in a flat append-only arena (`val.Store`) with zero per-node heap allocations
- Compiles `jq` queries into a flat AST (`expr.Program`): field access, negative indices, slices, `.[]`, pipes `|`, comma streams `,`, array and object constructors with `{id, name}` shorthand, `if/elif/else/end`, and Pratt-precedence operators (`//`, `or`, `and`, comparisons, arithmetic)
- Supports `select`, `map`, `sort`, `sort_by`, `group_by`, `unique`, `unique_by`, `min`, `max`, `min_by`, `max_by`, `any`, `all`, `add`, `length`, `type`, `keys`, `keys_unsorted`, `values`, `has`, `contains`, `to_entries`, `from_entries`, `reverse`, `flatten`, `first`, `last`, `tostring`, `tonumber`, `ascii_downcase`, `ascii_upcase`, `split`, `join`, `startswith`, `endswith`, `ltrimstr`, `rtrimstr`, `floor`, `ceil`, `round`, `fabs`, `sha256`, and precompiled linear-time regex filters (`test`, `match`, `sub`, `gsub`)
- Accelerates `sort` and `sort_by` on numbers and short strings (up to 24 bytes) with inline `Vec.sort_by_key` keys and falls back to full `jq` total order
- Processes NDJSON deterministically across worker threads (`--par N`) via `std/par` and renders plain text or fail-closed HTML5 reports (`--template`, `--html-template`) via `std/template` with exact `line:col` diagnostics

## Build and run

```sh
qq test examples/flexjq/*.qq
qq run examples/flexjq/main.qq -- --demo
qq build -t x86_64-linux --release --verify-output -o target/flexjq examples/flexjq/main.qq
./target/flexjq -c '.items[] | select(.ok) | {name, ms}' data.json
./target/flexjq --par 4 -c 'select(.status >= 500) | {path, ms}' access.ndjson
```

## Modules

- `val.qq` — flat-arena JSON DOM, RFC 8259 parser, deep equality, pure total ordering, inline sort keys, serializer, and `std/template` context bridge
- `expr.qq` — query lexer, Pratt and recursive-descent parser, flat arena AST, and regex precompilation
- `builtins.qq` — binary operators plus collection, string, math, regex, and SHA-256 builtins
- `eval.qq` — streaming AST evaluator and higher-order filters
- `main.qq` — CLI parsing via `std/os.arg_at`, NDJSON streaming, `--par` worker pool, template rendering, and integration tests
