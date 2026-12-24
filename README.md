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

The [full program](bench/links/links.qq) reads a file or URL, extracts links and form fields, and writes JSON. We ran four implementations on [the same page](bench/links/fixture.html) and checked that all four produced [the same result](bench/links/fixture.json).

| Program | Lines | Source tokens | Parse + JSON |
| --- | ---: | ---: | ---: |
| [qq](https://github.com/qq-core/qq/blob/v0.8.11/bench/links/links.qq) | 112 | 1,245 | 1.21 µs |
| [Rust](https://github.com/qq-core/qq/blob/v0.8.11/bench/links/links.rs) | 320 | 2,662 | 3.64 µs |
| [Go](https://github.com/qq-core/qq/blob/v0.8.11/bench/links/links.go) | 279 | 2,013 | 6.78 µs |
| [Python](https://github.com/qq-core/qq/blob/v0.8.11/bench/links/links.py) | 135 | 1,036 | 113.50 µs |

The libraries make a difference here. qq uses [std/html](std/html.qq) and Python uses `html.parser`. Go and Rust scan the tags themselves. The Rust example also handles HTTP over TCP without external crates. [Compare three other programs](bench/apps/).

This historical run used the same 995-byte page in memory. Times are medians of seven batches on Apple Silicon with qq 0.8.11. We counted whole files with `o200k_base`, including qq’s two tests. [File and HTTP timings, sources and method](bench/links/README.md#results).

## Try it

[Try qq in your browser](https://qq-lang.com/play/) or [install qq](https://qq-lang.com/install/) on macOS, Linux or Windows. You get the compiler, standard library and language server together.

If you already have Rust 2024 and Cargo, you can run the tests and the full example from the repository root. The bootstrap compiler has no external crates.

```sh
cargo run --bin qqc -- test -t interp bench/links/links.qq
cargo run --bin qqc -- run -t interp bench/links/links.qq -- bench/links/fixture.html
```

For a first edit, ask your agent to add a test for a link with no `href` and run it. The [cheatsheet](ai.txt) fits in one file. The [qq skill](skills/qq/SKILL.md) shows how to use the compiler to check a change.

For something bigger, [find slow requests in a log](examples/latency/main.qq), [audit a site](examples/site_audit/main.qq) or [boot a RISC-V kernel](examples/kernel_rv32.qq).

The [compiler](selfhost/src/) is written in qq and builds itself. It [targets](SPEC.md#compilers--targets) macOS (Apple Silicon), Linux (x86-64, ARM64, RISC-V) and Windows (x86-64). You can also build for the browser with WebAssembly or run on bare metal.

qq is experimental. [See what’s stable](STABILITY.md#surface-classification-matrix) and pin the compiler and standard library to the same revision.

[VS Code](editors/vscode/README.md) · [Language reference](SPEC.md) · [Build and test](CONTRIBUTING.md) · [Examples](examples/) · [Benchmarks](bench/README.md) · [Security](.github/SECURITY.md) · [Threat model](THREAT_MODEL.md)

Copyright 2026 The qq contributors. Licensed under the [Apache License, Version 2.0](LICENSE).
