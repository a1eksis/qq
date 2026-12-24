# Whole programs

Each of four jobs reads a file and writes the answer to stdout. The runner generates each input once and checks every result against an independent reference.

For a larger streaming job, [qq-data](data/) has its own runner. The default input has seven million requests split between CSV and NDJSON. On Linux x86-64, [check both qq builds](data/README.md#run) on small inputs before preparing a timed run.

From the repository root with Python 3.9+, Rust 2024, Go 1.24+, Clang and the self-hosted qq compiler, run both qq backends alongside Rust, Go and Python.

```sh
export QQ_BIN="$PWD/bin/qq"
python3 -B bench/apps/run.py --target both
python3 -B bench/apps/run.py --target both --only terrain --runs 10 --json
```

On Linux x86-64, Linux AArch64 and Apple Silicon macOS, `--target both` builds the same qq file twice. **qq (direct)** emits machine code without LLVM. **qq (C11+Clang)** uses `-t native`. With no target the runner keeps its single-backend default, direct `aarch64` on Apple Silicon macOS and `native` elsewhere. Without `QQ_BIN`, paired runs and Apple Silicon use `bin/qq`. Other single-backend runs use `target/release/qqc`. For source tokens, install Node.js and `js-tiktoken` or set `QQ_TIKTOKEN_PATH` to its package directory.

For peak resident memory on Linux, add `--rss` with GNU time installed. After timing, the runner starts each program once more under `time -f %M` and checks its output. Each reading comes from a separate process, so earlier children and the Python driver’s heap stay out of the peak. The unit is KiB.

## Workloads

- [Request report](reports/). Read a million tab-separated requests for 128 routes. Print each route, request count, 5xx count, total bytes and nearest-rank p50, p95 and p99 latency in microseconds. Sort by route.
- [Stack profile](stacks/). Read 200,000 folded stacks (`run;handle;query 7`). Sum duplicate samples, expand every distinct stack and print each path in byte order with its inclusive and self counts. The reference expands every input row.
- [Terrain routing](terrain/). Find the cheapest route from the top left to every cell of a 768 × 512 map. Each move enters an adjacent cell horizontally or vertically and costs 1–9. Water is impassable. The programs use ten circular buckets. The reference uses a binary heap.
- [HTML catalogue](../links/). Read a package index with 8,192 links and 16,384 form controls. Reuse the four existing link extractors unchanged. Object key order and escaping vary, so the runner compares decoded JSON with the reference during warmup, then checks every byte against each program’s verified output. The JSON report includes both reference and per-program output sizes and digests.

[fixtures.py](fixtures.py) defines the seeded inputs. They are synthetic and valid. The terrain file starts with two little-endian 32-bit dimensions followed by a byte per cell in row order. Water is zero. The output has one little-endian 32-bit cost per cell, zero at the start and `0xffffffff` for water or unreachable land.

## What counts

The runner builds once with `qq build --release -O3`, `rustc --edition=2024 -F unsafe-code -O` and `go build -trimpath`. We pass `--remap-path-prefix` to rustc to map the checkout root to `.`. Both flags keep the checkout path out of the executable. The runner uses the Python interpreter running the script. Each sample starts a fresh process. The clock includes startup, file input, computation, output through a pipe and exit. It excludes builds, fixture generation and output comparison.

After one warmup per program, paired runs default to ten measured rounds. Across those ten rounds each of the five programs occupies each position twice and follows each other program twice within rounds. The single-backend default is 12 rounds. Each language runs once in every position per block of four rounds. Counting the transition from the last warmup run, each language follows every other language four times across the 12 rounds.

The table shows median wall time. `--json` includes all measured times in nanoseconds, tool versions and SHA-256 digests. Compare the spread when times are close. Both qq rows share a single source file, so count its lines and tokens once.

Paired runs check each qq file with `qq safety --json`. We require zero application trust blocks, `uses mem` declarations, external functions, ownership errors and possible leaks. The runner checks `root_extern` for external declarations in the application. With an older compiler that omits this field, it requires zero across the whole import graph. The library can use `trust` internally. The JSON records the compiler digest, the source and executable digests and the executable size. Each program’s `sha256` covers the exact source file. Both qq build receipts must match `qq_source_sha256`, which also covers imported files. The runner checks both qq executable digests against the receipts. For Python the executable is the interpreter.

In `reports` and `stacks`, qq uses `map.new` with OS-seeded SipHash-1-3 for string keys. Rust uses its default `HashMap`. In the request report, qq sorts latency values with a radix hybrid and Rust uses `sort_unstable`. Both sort stack paths in byte order.

Compare each job separately. Treat HTML as a check of these extractors on a fixed input. The HTML programs include URL and loopback code even though this run only reads a file. qq uses [std/html](../../std/html.qq) and `std/http`. Python uses `html.parser`. Go scans tags and uses `net/http`. Rust uses no external crates, so the file includes a tag scanner, JSON escaping and HTTP over TCP. Library source is outside the counts.

Lines include comments and blank lines. Tokens use `o200k_base` on the same complete file. Paired JSON also counts production and test text separately as `prod_o200k` and `test_o200k`. Only `links.qq` has in-file tests. The `qq_pretty_prod_o200k` field counts qq after `qq fmt --pretty` with the test blocks removed. Other languages use their checked-in formatting. We compile the original files in every case. For prompts and retries, see [source cost per verified solution](../README.md#source-cost-per-verified-solution).
