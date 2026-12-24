# flexgrep

flexgrep is a small recursive text search tool built in `qq`. It prints matching lines with their path, line number and column, and it offers literal and regex search, ASCII-only case folding, per-file counts and matching-file output.

Binary files containing a NUL byte are skipped. Files larger than 16 MiB are skipped by default, and `--max-bytes` sets another limit. Recursive walks skip symlinks. A symlink supplied as a root is reported as an error.

## Build and run

```sh
qq test -t native examples/flexgrep/main.qq
mkdir -p target
qq build -t native --release -o target/flexgrep examples/flexgrep/main.qq
./target/flexgrep needle examples
./target/flexgrep --regex '^main\(' examples/latency
./target/flexgrep -i --count --max-bytes 65536 needle examples/flexgrep std/str.qq
qq run -t wasm32 examples/flexgrep/main.qq -- --count alpha examples
```

`-i` and `--ignore-case` use ASCII-only case folding for literal and regex searches. `--files-with-matches` prints only matching paths. A no-match search exits with status 1, matching common command-line search tools.

The `wasm32` artifact imports qq host functions. `qq run -t wasm32` supplies the Node.js host integration. The raw artifact does not run directly with the `wasmtime` CLI.

## Benchmark

`python3 examples/flexgrep/bench.py --runs 51` validates counts, regex match records and matching paths against ripgrep on a generated corpus, then times count mode. It requires a built `target/flexgrep` binary and `rg` on `PATH`.

This historical run used Linux 6.8.0-31-generic x86-64, an Intel Core i9-14900K, `qq 0.8.11` with `clang 18.1.3`, `qq build -t native --release`, and ripgrep 16.0.0. It searched 262,144 text lines plus one binary file. After one warm-up round, the median of 51 interleaved warm-cache runs was 6.866 ms for the previous build, 4.458 ms for flexgrep and 4.020 ms for ripgrep. flexgrep took 35.1% less time than the previous build and 10.9% more than ripgrep. Timings include process startup and exclude compilation.

This is an initial search utility. It does not implement ripgrep's ignore-file rules, glob filters, multiline matching or parallel directory scan.
