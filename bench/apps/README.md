# Whole programs

Four jobs, four languages. Each program takes a file path and writes the answer to stdout. The runner generates the same input for all four and checks every result against an independent reference.

```sh
python3 -B bench/apps/run.py
python3 -B bench/apps/run.py --only terrain --runs 12 --json
```

Run from the repository root with Python 3.9+, Rust 2024 and Go 1.24+. On Apple Silicon macOS the runner uses `bin/qq` and the direct AArch64 backend. Pass `--target native` to use C11 and Clang instead. Other hosts default to `target/release/qqc` with C11 and Clang. Set `QQ_BIN` to choose a matching compiler. For source tokens, install Node.js and `js-tiktoken` or set `QQ_TIKTOKEN_PATH` to its package directory.

## Workloads

- [Request report](reports/). Read a million tab-separated requests for 128 routes. Print each route, request count, 5xx count, total bytes and nearest-rank p50, p95 and p99 latency in microseconds. Sort by route.
- [Stack profile](stacks/). Read 200,000 folded stacks (`run;handle;query 7`). Sum duplicate samples, expand every distinct stack and print each path in byte order with its inclusive and self counts. The reference expands every input row.
- [Terrain routing](terrain/). Find the cheapest route from the top left to every cell of a 768 × 512 map. Each move enters an adjacent cell horizontally or vertically and costs 1–9. Water is impassable. The programs use ten circular buckets. The reference uses a binary heap.
- [HTML catalogue](../links/). Read a package index with 8,192 links and 16,384 form controls. Reuse the four existing link extractors unchanged. Object key order and escaping vary, so the runner compares decoded JSON with the reference during warmup, then checks every byte against each program’s verified output. The JSON report includes both reference and per-program output sizes and digests.

[fixtures.py](fixtures.py) defines the seeded inputs. They are synthetic and valid. The terrain file starts with two little-endian 32-bit dimensions followed by a byte per cell in row order. Water is zero. The output has one little-endian 32-bit cost per cell, zero at the start and `0xffffffff` for water or unreachable land.

## What counts

The runner builds once with `qq build --release -O3`, `rustc --edition=2024 -O` and `go build`. It uses the Python interpreter running the script. Each sample starts a fresh process. The clock includes startup, file input, computation, output through a pipe and exit. It excludes builds, fixture generation and output comparison.

The default is one warmup and 12 measured rounds. Each language runs once in every position per block of four rounds. Counting the transition from the last warmup run, each language follows every other language exactly four times across the 12 rounds. The table shows median wall time. `--json` includes all measured times in nanoseconds, tool versions and SHA-256 digests. Compare the spread when times are close.

In `reports` and `stacks`, qq uses `map.new` with unkeyed wyhash and Rust uses its default SipHash `HashMap`. In the request report, qq sorts latency values with a radix hybrid and Rust uses `sort_unstable`. Both sort stack paths in byte order.

Compare each job separately. The HTML programs include URL and loopback code even though this run only reads a file. qq uses [std/html](../../std/html.qq) and `std/http`. Python uses `html.parser`. Go scans tags and uses `net/http`. Rust uses no external crates, so the file includes a tag scanner, JSON escaping and HTTP over TCP. Library source is outside the counts.

Lines include comments and blank lines. Tokens use `o200k_base` on the same complete source file. This measures the size of these implementations. For prompts and retries, see [source cost per verified solution](../README.md#source-cost-per-verified-solution).
