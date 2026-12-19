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
