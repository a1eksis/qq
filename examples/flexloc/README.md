# flexloc

flexloc counts lines of code, comments and blank lines. It uses the qq standard library and needs no `trust` or `uses mem` in the example.

## Features

- Recognises 30 file types by extension or filename, including `Makefile` and `Dockerfile`.
- Looks for a NUL byte in the first 512 bytes to skip binary files. The scanner recognises line and block comments, quoted strings and Python docstrings. It counts nested comments in Rust, Kotlin, Swift and WAT.
- Applies `.gitignore` rules as it descends into directories. Use `--exclude` to skip entries even when a local `.gitignore` includes them. Use `--types` to select languages.
- One reusable buffer for file contents. The scanner skips files over 64 MiB and checks the limit as it reads.
- Prints a table, a single line (`--compact`) or JSON (`--json`). With `--files`, `--sort lines` orders both languages and files by line count, largest first. Ties use the language name or file path.

## Build and Run

```sh
qq test examples/flexloc/*.qq
mkdir -p target
qq build --release -o target/flexloc examples/flexloc/main.qq
./target/flexloc .
./target/flexloc --files --types qq,rust --sort lines .
./target/flexloc --json .
```

To emit machine code directly on x86-64 Linux, run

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
