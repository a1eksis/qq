<img src=".github/qq-quokka.svg" alt="qq" width="128"><br><sub>Cocoa the quokka.</sub>

---

qq is a general-purpose programming language for coding agents. The goal is to get to tested code in less time, with fewer tokens.

A one-liner gets expensive if your agent has to write it three times. When agents keep making the [same mistake](bench/agent_cost/friction.md), we look at what we can change in the language or the compiler.

Give your agent [llms.txt](llms.txt), [skills/qq/SKILL.md](skills/qq/SKILL.md) and `qq guide std` together. Then ask it to try one real task from your project and see where it gets stuck.

## Pull links out of HTML

```qq
main() uses io alloc:
 page=html.parse("<a href='/docs'>read <b>the docs</b></a>")
 pos=0
 text=Buf{}
 while page.next(&pos) as tag:
  if !str.eq_ignore_ascii(tag.name,"a"): continue
  href=tag.attr("href") else continue
  label=page.text(&pos,tag.name,&text)
  puts(f"{label} -> {href}")
```

This prints `read the docs -> /docs`. The URL borrows the original HTML. One buffer collects the text across nested tags. The compiler checks ownership, borrows and effects. No garbage collector or lifetime annotations.

The [full program](bench/links/links.qq) reads a file or an HTTPS URL and writes links and form fields as JSON. qq uses `std/http` for HTTPS input. The [HTML catalogue benchmark](https://qq-lang.com/benchmarks/#links) checks 8,192 links and 16,384 form controls. qq uses [std/html](std/html.qq), Python uses `html.parser` and Rust and Go scan the tags themselves. The benchmark compares parsed JSON because implementations can serialize it differently.

## How fast is qq?

We [timed three programs](https://qq-lang.com/benchmarks/) on synthetic inputs. One summarises a million requests, one combines 200,000 rows of stack samples and one finds the cheapest routes across a 768 × 512 map.

| Program | Requests (ms) | Stacks (ms) | Terrain (ms) | Tokens in all three |
| --- | ---: | ---: | ---: | ---: |
| qq | 55.82 | 27.66 | 5.59 | 891 |
| Rust | 96.18 | 29.93 | 6.36 | 1,187 |
| Go | 124.25 | 28.20 | 6.05 | 1,310 |
| Python | 547.61 | 147.44 | 83.82 | 844 |

We built qq at [`7edf94e`](https://github.com/qq-core/qq/tree/7edf94e51828426922f9b30fe16fcd9cbfa070f1) and ran `qq build --release`. On Linux the default `native` target uses Clang `-O3` with runtime checks enabled. Times are medians of 12 runs after one warmup on an Intel Core i9-14900K (Linux x86-64, CPU 13). They include startup, file I/O and exit. For the request report, qq sorts latencies with a radix hybrid and Rust uses `sort_unstable`.

We counted production code with `o200k_base`, excluding tests and libraries. We used `qq fmt --pretty` for qq and the checked-in formatting for the others.

[Build flags and raw samples](https://qq-lang.com/benchmarks/#method) · [Run it yourself](bench/apps/README.md)

The [qq-data benchmark](bench/apps/data/) streams seven million synthetic requests from CSV and NDJSON, then checks every output byte against a reference. Try it alongside [qq-http](bench/apps/http/) over loopback, [qq-rg](bench/apps/rg/) on a Linux source tree, [qq-gzip](bench/apps/gzip/) on a 200 MiB file or [qq-hash](bench/apps/hash/) across 1 GiB of file data.

## Try it

[Try qq in your browser](https://qq-lang.com/play/) or [install qq](https://qq-lang.com/install/) on macOS, Linux or Windows. You get the compiler, standard library and language server together.

If you already have Rust 2024 and Cargo, you can run the tests and the full example from the repository root. The bootstrap compiler has no external crates.

```sh
cargo run --bin qqc -- test -t interp bench/links/links.qq
cargo run --bin qqc -- run -t interp bench/links/links.qq -- bench/links/fixture.html
```

For a first edit, ask your agent to add a test for a link with no `href` and run it. `qq doc std/html.Tag.attr` explains how to tell a missing attribute from an empty one. For the whole module, run `qq doc --no-deps std/html`. Use `qq api std/http std/json` for short public API cards, `qq std http` for the full documented API or `qq find "read line" "parse decimal"` to search public names, signatures and docs by words. The [cheatsheet](ai.txt) fits in one file.

Run `qq check --compact --warn-leaks examples/logging.qq` to check types, effects and safety. Use `qq lint` to check selected files or the project entry for leaks, unreachable functions and whitespace problems. `--fix` repairs whitespace and final newlines after a clean recheck.

For something bigger, [find slow requests in a log](examples/latency/main.qq), [audit a site offline](examples/README.md#audit-a-site-offline) or [boot a RISC-V kernel](examples/kernel_rv32.qq).

The [compiler](selfhost/src/) is written in qq and builds itself. It [targets](SPEC.md#compilers--targets) macOS (Apple Silicon), Linux (x86-64, ARM64, RISC-V) and Windows (x86-64). You can also build for the browser with WebAssembly or run on bare metal.

qq is experimental. [See what’s stable](STABILITY.md#surface-classification-matrix) and pin the compiler and standard library to the same revision.

[VS Code](editors/vscode/README.md) · [Tree-sitter](editors/tree-sitter-qq/) · [Language reference](SPEC.md) · [Build and test](CONTRIBUTING.md) · [Examples](examples/) · [Benchmarks](bench/README.md) · [Security](.github/SECURITY.md) · [Threat model](THREAT_MODEL.md)

Copyright 2026 The qq contributors. Licensed under the [Apache License, Version 2.0](LICENSE).
