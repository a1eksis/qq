# Whole programs

[run.py](run.py) covers four tasks. Each program reads a file and writes the answer to stdout. The runner generates each input once and checks every result against an independent reference. The streaming, HTTP, search and compression benchmarks have [separate runners](#separate-runners).

Start in the repository root on Linux (x86-64 or ARM64) or macOS (Apple Silicon) with Python 3.9+, Rust 2024, Go 1.24+, Clang and the [self-hosted compiler](../../CONTRIBUTING.md#build-and-test). Set `QQ_BIN` to the compiler you built.

```sh
export QQ_BIN="$PWD/bin/qq"
python3 -B bench/apps/run.py
```

The runner uses `qq build --release`. It defaults to `bin/qq`. To reproduce the [published run](https://qq-lang.com/benchmarks/#method) on the recorded Linux host, use `GOTOOLCHAIN=go1.27.5 taskset -c 13 python3 -B bench/apps/run.py --runs 12 --rss --json`. Pick an available CPU on another host.

Add `--json` for raw samples or `--only terrain` to run a single task. The other choices are `reports`, `stacks` and `links`.

For peak resident memory on Linux, add `--rss` with GNU time installed. After timing, the runner starts each program once more under `time -f %M` and checks its output. Each reading comes from a separate process, so earlier children and the Python driver’s heap stay out of the peak. The unit is KiB.

## Workloads

- [Request report](reports/). Read a million tab-separated requests for 128 routes. Print each route, request count, 5xx count, total bytes and nearest-rank p50, p95 and p99 latency in microseconds. Sort by route.
- [Stack profile](stacks/). Read 200,000 folded stacks (`run;handle;query 7`). Sum duplicate samples, expand every distinct stack and print each path in byte order with its inclusive and self counts. The reference expands every input row.
- [Terrain routing](terrain/). Find the cheapest route from the top left to every cell of a 768 × 512 map. Each move enters an adjacent cell horizontally or vertically and costs 1–9. Water is impassable. The programs use ten circular buckets. The reference uses a binary heap.
- [HTML catalogue](../links/). Read a package index with 8,192 links and 16,384 form controls. Reuse the four existing link extractors unchanged. Their outputs have equal parsed JSON, while Go and Python use different serialized bytes. The runner compares decoded JSON with the reference during warmup, then checks every byte against each program’s verified output. The JSON report includes both reference and per-program output sizes and digests.

[fixtures.py](fixtures.py) defines the seeded inputs. They are synthetic and valid. The terrain file starts with two little-endian 32-bit dimensions followed by a byte per cell in row order. Water is zero. The output has one little-endian 32-bit cost per cell, zero at the start and `0xffffffff` for water or unreachable land.

## What counts

The runner builds each executable once. It runs `qq build --release --receipt qq.json source.qq -o qq` with the paths for each job. On Linux the default target is `native` with Clang at `-O3`. Rust uses `rustc --edition=2024 -F unsafe-code -O` and Go uses `go build -trimpath`. Rust’s `--remap-path-prefix` and Go’s `-trimpath` keep the checkout path out of the executable. Python uses the interpreter running the script. Each sample starts a fresh process. The clock includes startup, file input, computation, output through a pipe and exit. It excludes builds, fixture generation and output comparison.

After one warmup per program we time 12 rounds by default. Each program runs once in every position per block of four rounds. Counting the transition from the last warmup run, each program follows every other program four times across the 12 rounds.

The table shows median wall time. `--json` includes the order, times in nanoseconds, tool versions and SHA-256 digests. Compare the spread when times are close.

The runner checks each qq file with `qq safety --json`. We require zero application trust blocks, `uses mem` declarations, external functions, ownership errors and possible leaks. The runner checks `root_extern` for external declarations in the application. With an older compiler that omits this field, it requires zero across the whole import graph. The library can use `trust` internally. The JSON records the compiler digest, the source and executable digests and the executable size. Each program’s `sha256` covers the exact source file. The qq build receipt supplies `qq_source_sha256`, which also covers imported files. The runner checks the executable digest and size against the receipt. For Python the executable is the interpreter.

In `reports` and `stacks`, qq uses `map.new` with OS-seeded SipHash-1-3 for string keys. Rust uses its default `HashMap`. In the request report, qq sorts latency values with a radix hybrid and Rust uses `sort_unstable`. Both sort stack paths in byte order.

Compare each job separately. Treat HTML as a check of these extractors on a fixed input. The HTML programs include URL and loopback code even though this run only reads a file. qq uses [std/html](../../std/html.qq) and `std/http`. Python uses `html.parser`. Go scans tags and uses `net/http`. Rust uses no external crates, so the file includes a tag scanner, JSON escaping and HTTP over TCP. Library source is outside the counts.

For token counts, install Node.js and `js-tiktoken`. Set `QQ_TIKTOKEN_PATH` to the package directory if it’s outside this checkout’s `node_modules/`.

The terminal shows whole-file counts, including comments, blank lines and both tests in `links.qq`. The JSON report splits `o200k_base` counts into `prod_o200k` and `test_o200k`. For the [README table](../../README.md#how-fast-is-qq), sum `qq_pretty_prod_o200k` for qq and `prod_o200k` for each other language across `reports`, `stacks` and `terrain`. This counts qq after `qq fmt --pretty` and the others as checked in. We compile the original files in every case. For prompts and retries, see [source cost per verified solution](../README.md#source-cost-per-verified-solution).

## Separate runners

Run these from the repository root on Linux x86-64 with `QQ_BIN` set as above.

- [qq-data](data/README.md#run) streams seven million requests from CSV and NDJSON by default. It applies a TOML policy and writes JSON and HTML.
- [qq-rg](rg/README.md#run) counts matching lines per file in parallel. The full run searches a subset of Linux 6.12 with three ASCII patterns.
- [qq-http](http/README.md#run) takes JSON at `POST /usage` over loopback. The smoke run checks account and region totals and replays the timing records from CSV. Pass `--qq "$QQ_BIN"` to the builder if your compiler is outside `bin/`.
- [qq-gzip](gzip/README.md) streams a 200 MiB file into one gzip member with 32 KiB history across dynamic blocks. It checks every decoded output against the input. The [runner](gzip/README.md) and [pilot](gzip/PILOT.md) compare it with GNU gzip and Python zlib.
- [qq-hash](hash/) streams SHA-256 and CRC-32 over 20,000 small files and 1 GiB of file data, then adds an HMAC-SHA-256 tag using the public benchmark key. Each executable measures `--no-fsync` and `--durable` modes.

For qq-data and qq-rg, `prepare` unsets Rust flag and Cargo release profile environment overrides for the Rust build. Cargo still reads its configuration files. `prepared.json` lists the unset variables. Its `base_revision` is `null` for a source archive without a Git checkout.

Check qq-data and qq-rg on small fixtures with Python 3.11+, Clang and GNU strip. Neither check downloads a dataset.

```sh
python3 -B bench/apps/data/run.py check --qq "$QQ_BIN"
python3 -B bench/apps/rg/run.py check --qq "$QQ_BIN"
```

With Python 3.11+, zlib, GNU gzip and Clang, check gzip on a generated input. The runner checks the length and SHA-256 of every decoded output. Omit `--runs 1` for three rounds. See the [pilot](gzip/PILOT.md) for measurements.

```sh
python3 -B bench/apps/gzip/run.py --qq-bin "$QQ_BIN" --runs 1
```
