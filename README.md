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

The [full program](bench/links/links.qq) reads a file or an HTTPS URL and writes links and form fields as JSON. HTTPS needs curl 8.4 or later. The [HTML catalogue benchmark](https://qq-lang.com/benchmarks/#links) checks 8,192 links and 16,384 form controls. qq uses [std/html](std/html.qq), Python uses `html.parser` and Rust and Go scan the tags themselves.

## How fast is qq?

We [timed three programs](https://qq-lang.com/benchmarks/) on synthetic inputs. One summarises a million requests, one combines 200,000 rows of stack samples and one finds the cheapest routes across a 768 × 512 map.

| Program | Requests (ms) | Stacks (ms) | Terrain (ms) | Tokens in all three |
| --- | ---: | ---: | ---: | ---: |
| qq (direct) | 67.00 | 25.38 | 5.21 | 891 |
| qq (C11+Clang) | 47.74 | 21.33 | 4.51 | 891 |
| Rust | 82.78 | 23.55 | 5.30 | 1,187 |
| Go | 106.14 | 21.42 | 5.14 | 1,310 |
| Python | 454.60 | 118.41 | 74.04 | 844 |

Times are medians of ten runs after one warmup on an Intel Core i9-14900K (Linux x86-64, CPU 0). They include startup, file I/O and exit. We built the same files twice with qq at [`9da3824`](https://github.com/qq-core/qq/tree/9da38249233e183b77141ebd93b66194e8e56e65). The direct backend emits machine code without LLVM. The other passes C11 to Clang 18.1.3. For the request report, qq sorts latencies with a radix hybrid and Rust uses `sort_unstable`.

We counted production code with `o200k_base`, excluding tests and libraries. We used `qq fmt --pretty` for qq and the checked-in formatting for the others.

[Build flags and raw samples](https://qq-lang.com/benchmarks/#method) · [Run it yourself](bench/apps/README.md)

Try [qq-data](bench/apps/data/) on two request streams, [qq-http](bench/apps/http/) over loopback, [qq-rg](bench/apps/rg/) on a Linux source tree or [qq-gzip](bench/apps/gzip/) on a 200 MiB file.

## Try it

[Try qq in your browser](https://qq-lang.com/play/) or [install qq](https://qq-lang.com/install/) on macOS, Linux or Windows. You get the compiler, standard library and language server together.

If you already have Rust 2024 and Cargo, you can run the tests and the full example from the repository root. The bootstrap compiler has no external crates.

```sh
cargo run --bin qqc -- test -t interp bench/links/links.qq
cargo run --bin qqc -- run -t interp bench/links/links.qq -- bench/links/fixture.html
```

For a first edit, ask your agent to add a test for a link with no `href` and run it. With a [source build](CONTRIBUTING.md#build-and-test), run `qq doc std/html.Tag.attr` to see what the method returns. For the whole module, run `qq doc --no-deps std/html`. The [cheatsheet](ai.txt) fits in one file.

For something bigger, [find slow requests in a log](examples/latency/main.qq), [audit a site offline](examples/README.md#audit-a-site-offline) or [boot a RISC-V kernel](examples/kernel_rv32.qq).

The [compiler](selfhost/src/) is written in qq and builds itself. It [targets](SPEC.md#compilers--targets) macOS (Apple Silicon), Linux (x86-64, ARM64, RISC-V) and Windows (x86-64). You can also build for the browser with WebAssembly or run on bare metal.

qq is experimental. [See what’s stable](STABILITY.md#surface-classification-matrix) and pin the compiler and standard library to the same revision.

[VS Code](editors/vscode/README.md) · [Tree-sitter](editors/tree-sitter-qq/) · [Language reference](SPEC.md) · [Build and test](CONTRIBUTING.md) · [Examples](examples/) · [Benchmarks](bench/README.md) · [Security](.github/SECURITY.md) · [Threat model](THREAT_MODEL.md)

Copyright 2026 The qq contributors. Licensed under the [Apache License, Version 2.0](LICENSE).
