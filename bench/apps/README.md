# Whole programs

[run.py](run.py) covers four tasks. Each program reads a file and writes the answer to stdout. The runner generates each input once and checks every result against an independent reference. The streaming, HTTP, search and compression benchmarks have [separate runners](#separate-runners).

Start in the repository root on Linux (x86-64 or ARM64) or macOS (Apple Silicon) with Python 3.9+, Rust 2024, Go 1.24+, Clang and the [self-hosted compiler](../../CONTRIBUTING.md#build-and-test). Set `QQ_BIN` to the compiler you built.

```sh
export QQ_BIN="$PWD/bin/qq"
python3 -B bench/apps/run.py --target both
```

`--target both` builds the same qq file twice. **qq (direct)** emits machine code without LLVM. **qq (C11+Clang)** passes C11 to Clang with `-t native`. With no target the runner keeps its single-backend default, direct `aarch64` on Apple Silicon macOS and `native` elsewhere. If you omit `QQ_BIN`, the runner uses `bin/qq` for paired runs and on Apple Silicon. Other single-backend runs use `target/release/qqc`.

Add `--json` for raw samples or `--only terrain` to run a single task. The other choices are `reports`, `stacks` and `links`.

For peak resident memory on Linux, add `--rss` with GNU time installed. After timing, the runner starts each program once more under `time -f %M` and checks its output. Each reading comes from a separate process, so earlier children and the Python driver’s heap stay out of the peak. The unit is KiB.

## Workloads

- [Request report](reports/). Read a million tab-separated requests for 128 routes. Print each route, request count, 5xx count, total bytes and nearest-rank p50, p95 and p99 latency in microseconds. Sort by route.
- [Stack profile](stacks/). Read 200,000 folded stacks (`run;handle;query 7`). Sum duplicate samples, expand every distinct stack and print each path in byte order with its inclusive and self counts. The reference expands every input row.
- [Terrain routing](terrain/). Find the cheapest route from the top left to every cell of a 768 × 512 map. Each move enters an adjacent cell horizontally or vertically and costs 1–9. Water is impassable. The programs use ten circular buckets. The reference uses a binary heap.
- [HTML catalogue](../links/). Read a package index with 8,192 links and 16,384 form controls. Reuse the four existing link extractors unchanged. Object key order and escaping vary, so the runner compares decoded JSON with the reference during warmup, then checks every byte against each program’s verified output. The JSON report includes both reference and per-program output sizes and digests.

[fixtures.py](fixtures.py) defines the seeded inputs. They are synthetic and valid. The terrain file starts with two little-endian 32-bit dimensions followed by a byte per cell in row order. Water is zero. The output has one little-endian 32-bit cost per cell, zero at the start and `0xffffffff` for water or unreachable land.

## What counts

The runner builds each executable once. Both qq commands pass `--release -O3`. Only the C11 build uses Clang’s `-O3`. Rust uses `rustc --edition=2024 -F unsafe-code -O` and Go uses `go build -trimpath`. Rust’s `--remap-path-prefix` and Go’s `-trimpath` keep the checkout path out of the executable. Python uses the interpreter running the script. Each sample starts a fresh process. The clock includes startup, file input, computation, output through a pipe and exit. It excludes builds, fixture generation and output comparison.

After one warmup per program, paired runs default to ten measured rounds. Across those ten rounds each of the five programs occupies each position twice and follows each other program twice within rounds. The single-backend default is 12 rounds. With that default, each language runs once in every position per block of four rounds. Counting the transition from the last warmup run, each language follows every other language four times across the 12 rounds.

The table shows median wall time. `--json` includes all measured times in nanoseconds, tool versions and SHA-256 digests. Compare the spread when times are close. Both qq rows share a single source file, so count its lines and tokens once.

Paired runs check each qq file with `qq safety --json`. We require zero application trust blocks, `uses mem` declarations, external functions, ownership errors and possible leaks. The runner checks `root_extern` for external declarations in the application. With an older compiler that omits this field, it requires zero across the whole import graph. The library can use `trust` internally. The JSON records the compiler digest, the source and executable digests and the executable size. Each program’s `sha256` covers the exact source file. Both qq build receipts must match `qq_source_sha256`, which also covers imported files. The runner checks both qq executable digests against the receipts. For Python the executable is the interpreter.

In `reports` and `stacks`, qq uses `map.new` with OS-seeded SipHash-1-3 for string keys. Rust uses its default `HashMap`. In the request report, qq sorts latency values with a radix hybrid and Rust uses `sort_unstable`. Both sort stack paths in byte order.

Compare each job separately. Treat HTML as a check of these extractors on a fixed input. The HTML programs include URL and loopback code even though this run only reads a file. qq uses [std/html](../../std/html.qq) and `std/http`. Python uses `html.parser`. Go scans tags and uses `net/http`. Rust uses no external crates, so the file includes a tag scanner, JSON escaping and HTTP over TCP. Library source is outside the counts.

For token counts, install Node.js and `js-tiktoken`. Set `QQ_TIKTOKEN_PATH` to the package directory if it’s outside this checkout’s `node_modules/`.

The terminal shows whole-file counts, including comments, blank lines and both tests in `links.qq`. Paired JSON splits `o200k_base` counts into `prod_o200k` and `test_o200k`. For the [README table](../../README.md#how-fast-is-qq), sum `qq_pretty_prod_o200k` for one qq build and `prod_o200k` for each other language across `reports`, `stacks` and `terrain`. This counts qq after `qq fmt --pretty` and the others as checked in. We compile the original files in every case. For prompts and retries, see [source cost per verified solution](../README.md#source-cost-per-verified-solution).

## Separate runners

Run these from the repository root on Linux x86-64 with `QQ_BIN` set as above. The data, search and HTTP checks use both qq (direct) and qq (C11+Clang). The gzip runner takes one qq backend per run.

- [qq-data](data/README.md#run) streams seven million requests from CSV and NDJSON by default. It applies a TOML policy and writes JSON and HTML.
- [qq-rg](rg/README.md#run) counts matching lines per file in parallel. The full run searches a subset of Linux 6.12 with three ASCII patterns.
- [qq-http](http/README.md#run) takes JSON at `POST /usage` over loopback. The smoke run checks account and region totals and replays the timing records from CSV. Pass `--qq "$QQ_BIN"` to the builder if your compiler is outside `bin/`.
- [qq-gzip](gzip/) compresses a 200 MiB file in chunks of up to 65,535 bytes. Each chunk gets its own gzip member. GNU gzip and Python zlib each write one member for the whole file. Compare output sizes as well as times.

Check qq-data and qq-rg on small fixtures with Python 3.11+, Clang and GNU strip. Neither check downloads a dataset.

```sh
python3 -B bench/apps/data/run.py check --qq "$QQ_BIN"
python3 -B bench/apps/rg/run.py check --qq "$QQ_BIN"
```

With Python 3.11+, zlib, GNU gzip and Clang, check both gzip builds on the same generated input. The runner checks the length and SHA-256 of every decoded output. Omit `--runs 1` for three rounds. The [pilot](gzip/PILOT.md) also used two optional flate2 binaries.

```sh
python3 -B bench/apps/gzip/run.py --qq-bin "$QQ_BIN" --target x86_64-linux --runs 1
python3 -B bench/apps/gzip/run.py --qq-bin "$QQ_BIN" --target native --runs 1
```
