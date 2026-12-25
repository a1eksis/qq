# flexgrep

flexgrep is a small recursive text search tool built in `qq`. It prints matching lines with their path, line number and column, and it offers literal and regex search, ASCII-only case folding, per-file counts and matching-file output.

Binary files containing a NUL byte are skipped. Files larger than 16 MiB are skipped by default, and `--max-bytes` sets another limit. Recursive walks skip symlinks. A symlink supplied as a root is reported as an error.

## Build and run

```sh
qq test examples/flexgrep/main.qq
mkdir -p target
qq build --release -o target/flexgrep examples/flexgrep/main.qq
./target/flexgrep needle examples
./target/flexgrep --regex '^main\(' examples/latency
./target/flexgrep -i --count --max-bytes 65536 needle examples/flexgrep std/str.qq
qq run -t wasm32 examples/flexgrep/main.qq -- --count alpha examples
```

`-i` and `--ignore-case` use ASCII-only case folding for literal and regex searches. `--files-with-matches` prints only matching paths. A no-match search exits with status 1, matching common command-line search tools.

The `wasm32` artifact imports qq host functions. `qq run -t wasm32` supplies the Node.js host integration. The raw artifact does not run directly with the `wasmtime` CLI.

## Benchmark

`python3 examples/flexgrep/bench.py --runs 51` validates counts, regex match records and matching paths against ripgrep on a generated corpus, then times count mode. It requires a built `target/flexgrep` binary and `rg` on `PATH`.

On 2026-12-25, `qq 0.8.18` at `e1f3f15c` built flexgrep with `qq build --release` on an Intel Core i9-14900K running Linux 6.8.0-31-generic. The default build used Ubuntu Clang 18.1.3 at `-O3`. The benchmark ran on CPUs 12–15 and interleaved 51 warm-cache runs after checking the same corpus with both programs. Median count time was 3.181 ms for flexgrep and 3.252 ms for ripgrep 16.0.0. Both include process startup and exclude compilation.

This is an initial search utility. It does not implement ripgrep's ignore-file rules, glob filters, multiline matching or parallel directory scan.
