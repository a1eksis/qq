# flexloc

A fast multi-language source code, comment, and blank line counter built in `qq` with zero external dependencies, zero `trust`, and zero `uses mem`.

## Features

- Recognizes 30 source, config, and markup languages by extension and filename (`Makefile`, `Dockerfile`)
- Zero-allocation single-pass byte scanner supporting single-line comments, block comments, nested block comments (Rust, Kotlin, Swift, WAT), string literals with escapes, raw multiline backtick strings, Python docstrings, CRLF endings, and binary NUL detection
- Recursive directory traversal with scoped `.gitignore` evaluation (negation, directory-only patterns, anchored paths, and subdirectory push/pop) plus `--exclude` and `--types` filters
- Reusable file-read buffer via `std/fs.read_into` so scanning large trees avoids per-file heap allocations
- Aligned summary tables, per-file breakdowns (`--files`), compact single-line output (`--compact`), and RFC 8259 JSON output (`--json`) with configurable sorting (`--sort`)

## Build and Run

```sh
qq test examples/flexloc/lang.qq examples/flexloc/count.qq examples/flexloc/ignore.qq examples/flexloc/format.qq examples/flexloc/main.qq
qq build -t native --release -o target/flexloc examples/flexloc/main.qq
./target/flexloc .
./target/flexloc --files --types qq,rust --sort lines .
./target/flexloc --json .
```

Direct x86-64 native Linux build:

```sh
qq build -t x86_64-linux --release --verify-output -o target/flexloc_x64 examples/flexloc/main.qq
```

## Modules

- `lang.qq` — language syntax specs, case-insensitive extension/filename detection, and `--types` matching
- `count.qq` — zero-allocation byte scanner and binary detector
- `ignore.qq` — hierarchical `.gitignore` parser and scoped rule stack
- `walk.qq` — recursive directory walker, `std/map.U64Map` aggregation, and `Vec.sort_by` comparators
- `format.qq` — table, compact, and JSON serializers
- `main.qq` — CLI interface and end-to-end integration tests
