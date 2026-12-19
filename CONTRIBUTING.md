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

## Propose a change

- Include a small test that demonstrates the behavior. For a compiler change, check both implementations and each affected backend.
- Keep Rust and qq source files at or below 500 lines. Split by responsibility when a module grows.
- For performance changes, include the workload, target, build flags, and measured before and after results.
- Keep personal notes and generated results under `.local/`. The benchmark tracker writes there automatically.

The optional token comparison in `bench/suite.py` uses Node and `js-tiktoken`. Install it in `node_modules/` or set `QQ_TIKTOKEN_PATH` to the package directory.
