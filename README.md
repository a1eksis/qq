# qq

qq is an experimental systems programming language for coding agents. The goal is to minimize the time and tokens it takes to go from a task to a correct, tested program.

```qq
square(x) uint: x*x

test "square":
 assert(square(7)==49)

main() uses io:
 print_u(square(7))
```

## Goals

- Keep common systems code compact and easy for an agent to edit.
- Catch ownership, borrowing, and effect errors at compile time.
- Give agents precise diagnostics, source edits, and just enough context to make a change.
- Compile quickly and produce efficient programs across native and WebAssembly targets.
- Keep the compiler self-hosting and its builds reproducible.

qq is written in qq. The bootstrap compiler uses Rust with no external crates.

## Try it

Use Cargo and a Rust toolchain that supports edition 2024. Run the hello example in the interpreter.

```sh
cargo run --release --bin qqc -- run -t interp examples/hello.qq
```

The program prints `hello from qq`. For a worked example with inline tests, [reassemble a message from chunks and borrow its fields](examples/frames.qq). Run `cargo run --release --bin qqc -- test examples/frames.qq` to check your edits.

For [JSON diagnostics](CONTRIBUTING.md#integrate-with-qq), run `cargo run --release --bin qqc -- check --json examples/frames.qq`. On Apple Silicon macOS, [bootstrap the self-hosted compiler](CONTRIBUTING.md#build-and-test) for direct machine code and persistent queries.

See the [language reference](SPEC.md), [agent guide](skills/qq/SKILL.md), and [build and test guide](CONTRIBUTING.md).

Licensed under the [WTFPL v2](LICENSE).
