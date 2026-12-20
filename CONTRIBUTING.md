# Working on qq

Start with a Rust toolchain that supports the 2024 edition. The bootstrap compiler has no external Rust dependencies. Native builds use Clang.

## Find the code

| Path | Contents |
| --- | --- |
| [src/](src/) | Rust bootstrap compiler and CLI |
| [selfhost/src/](selfhost/src/) | Compiler written in qq, including the native code generators |
| [std/](std/) | Standard library and its inline tests |
| [examples/](examples/) | Runnable programs and language examples |
| [tests/](tests/) | Rust integration tests grouped by compiler behavior |
| [bench/](bench/) | Compiler comparisons, conformance checks, and benchmarks |
| [skills/qq/](skills/qq/) | Compact language and tool guide for agents |
| [editors/](editors/) | Editor support |

## Build and test

Run commands from the repository root.

```sh
cargo build --release --bin qqc
cargo test
cargo clippy --all-targets -- -D warnings
QQ_STD=std ./target/release/qqc test std/vec.qq
```

Run one group with `cargo test --test compiler borrows::`. Run `cargo test --test compiler -- --list` to see every test. Use `-- --test-threads=1` when memory is limited.

The complete bootstrap targets Apple Silicon macOS with Xcode Command Line Tools. It compares successive compiler outputs byte for byte. Run it without flags to verify, or add `--install` to update the local binaries in `bin/` after verification.

```sh
./selfhost/bootstrap.sh --install
QQ_STD=std ./bin/qq c selfhost/src/main.qq
QQ_STD=std ./bin/qq d examples/*.qq examples/multi/main.qq std/*.qq
```

## Integrate with qq

Pin the compiler and `std/` to the same revision. The command and output formats are experimental. Use `./bin/qq --version` to identify the release and `./bin/qq help COMMAND` for its flags.

```sh
./bin/qq c --json examples/hello.qq
./bin/qq check --fix --dry-run --json examples/hello.qq
printf 'c\ns\nx main -b 512\nsafety\ncost\nimpact main --count\n' | ./bin/qq serve examples/hello.qq
```

- `qq c --json` and `qqc check --json` return one object per check. Exit status 0 means success, 1 means a check or input failed and 2 means an invocation error. Invocation errors include an E001 diagnostic. Read `ok` and route entries in the optional `errors` and `warnings` arrays by `code`. Repairs can add `fixed` and `edits`. Treat messages as display text and tolerate additional fields. Timings go to stderr.
- Existing Rust bootstrap consumers can use `qqc check --jsonl` for individual diagnostic records, a separate repair summary when applicable and no output on clean success.
- When `E130` reports an invalidated borrow, the main location points to its use. If the compiler tracked the earlier mutation, `mutation` gives its `file`, `line` and `col`. Both locations use one-based lines and columns.
- `qq impact Vec.reserve --tests --json std/vec` lists tests that depend on the method through known static edges. Include each reported `file` when running `qq d`. Dynamic calls may be missing.
- A dry run reports proposed edits without writing changes. Each edit has a `file`, a half-open byte range `p` and replacement text `s`. Apply edits to the original bytes in descending offset order per file. A proposed fix can still return a failing check status. Use `qq check --fix --atomic` to recheck before writing.
- `qq serve` reads one UTF-8 request per line and writes one JSON reply per request. Send `c`, `safety` or `cost` for a report. Read `out` for signatures (`s`), context (`x NAME -b N`) and reverse dependencies (`impact NAME [--tests] [--count]`). Close stdin to end the session. A successful safety report can still contain unresolved obligations.
- `qq cost --json examples/hello.qq` lists inferred effects, estimated stack and frame sizes, and direct allocation sites in each function. Use runtime measurements for peak memory and allocation counts.

Run the [protocol checks](bench/README.md#checks) when changing diagnostics, edits or the query session.

## Propose a change

- Include a small test that demonstrates the behavior. For a compiler change, check both implementations and each affected backend.
- Keep Rust and qq source files at or below 500 lines. Split by responsibility when a module grows.
- For performance changes, include the workload, target, build flags, and measured before and after results.
- Keep personal notes and generated results under `.local/`. The benchmark tracker writes there automatically.

The optional token comparison in `bench/suite.py` uses Node and `js-tiktoken`. Install it in `node_modules/` or set `QQ_TIKTOKEN_PATH` to the package directory.
