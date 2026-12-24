# flexjq

flexjq implements a subset of `jq` in qq. It reads JSON from files or standard input and can render the results as JSON, text or HTML.

## What it does

- Stores nodes, child indices, object entries and text in four growable buffers. Numbers use `f64`.
- Supports field access, negative indices, slices, `.[]`, pipes, comma streams, arrays, objects with `{id, name}` shorthand, conditionals and arithmetic.
- Includes `select`, `map`, `group_by`, `unique_by`, `keys`, `contains`, `split`, `join`, `sha256` and regex filters (`test`, `match`, `sub`, `gsub`). Literal regexes compile with the query.
- Uses `Vec.sort_by_key` when the keys are all numbers or all strings of at most 24 bytes. Otherwise it compares the values directly.
- Buffers the input and output. `--par N` splits NDJSON on line boundaries and joins up to 64 workers in input order. For less than 4 KiB it uses one worker. `--slurp` and template rendering use the serial path.

## Build and run

```sh
qq test examples/flexjq/*.qq
qq run examples/flexjq/main.qq -- --demo
mkdir -p target
qq build -t native --release -o target/flexjq examples/flexjq/main.qq
printf '%s\n' '{"items":[{"name":"home","ok":true,"ms":8}]}' | ./target/flexjq -c '.items[] | select(.ok) | {name, ms}'
printf '%s\n' '{"path":"/","status":200}' '{"path":"/pay","status":503}' | ./target/flexjq --par 4 -c 'select(.status >= 500) | .path'
```

The two pipelines print `{"name":"home","ms":8}` and `"/pay"`. To process a file, add its path after the query.

## Modules

- [val.qq](val.qq) parses and writes JSON, compares values and supplies data to `std/template`.
- [expr.qq](expr.qq) parses queries and compiles literal regexes.
- [builtins.qq](builtins.qq) implements operators and functions on values.
- [eval.qq](eval.qq) evaluates a query and collects its results.
- [main.qq](main.qq) handles arguments, I/O, workers and template rendering.
