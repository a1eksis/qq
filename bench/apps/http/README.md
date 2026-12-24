# qq-http

Each server handles `POST /usage` over HTTP/1.1 on loopback. It reads JSON, updates the account and region counters independently and returns four fields as JSON. The [checks](check.py) cover split request bodies, invalid methods and paths, malformed JSON, range errors, response type and length, persistent connections and concurrent updates.

Both qq builds use [http.qq](http.qq). **qq (direct)** emits x86-64 machine code without LLVM and runs `--verify-output`. **qq (C11+Clang)** passes C11 to Clang with `-t native`. Go has two entries, net/http and fasthttp. The others use Rust with hyper and Tokio, C with libevent and Jansson or Blood HTTP.

In the spread profile, `oha -Z` chooses at random from 54 disjoint account and region pairs. The sequence can differ between servers. After each batch the runner probes every pair and checks the total response bytes. The hot profile uses one pair per round. Neither profile starts requests at a synchronised barrier.

## Run

Run from the root of a Git checkout on Linux x86-64 with Python 3.11+, the self-hosted compiler, Clang, static libc for the launcher, GNU `strip`, `taskset` and `oha` (tested with 1.17.0). The builder counts tokens even for the smoke run. Install Node.js and `js-tiktoken`. Set `QQ_TIKTOKEN_PATH` to the package directory if it’s outside this checkout’s `node_modules/`.

Check that `ulimit -n` is at least 4,224. Pick four logical CPUs on distinct physical cores within your affinity mask. Replace 28–31 below with your choices. Change `--qq` if you built the compiler elsewhere. To record its Git revision, pass `--compiler-revision` with the commit you built.

To check both qq builds, run one round of 12,000 requests per configuration.

```sh
work=$(mktemp -d)
python3 -B bench/apps/http/build.py "$work/build" --qq "$PWD/bin/qq" --cpus 28 29 --arms direct native
python3 -B bench/apps/http/run.py "$work/build" "$work/run" --server-cpus 28 29 --load-cpus 30 31 --smoke
python3 -B bench/apps/http/report.py "$work/build" "$work/run"
```

For all seven servers, add Rust 2024 with Cargo, Go 1.27.5 or later, Blood and the development files for libevent and Jansson, including their static archives. Cache the locked Rust and Blood dependencies first. The builder uses `cargo build --frozen` and `blood pkg fetch --offline`.

The full comparison requires at least nine rounds and 100,000 requests per sample. The commands below use 64, 512 and 4,096 connections with one and two server workers. The report includes throughput, p50, p99, p99.9 and p99.99 latencies, startup fraction, average requests in flight and two memory readings.

```sh
work=$(mktemp -d)
python3 -B bench/apps/http/build.py "$work/build" --qq "$PWD/bin/qq" --cpus 28 29
python3 -B bench/apps/http/run.py "$work/build" "$work/run" --server-cpus 28 29 --load-cpus 30 31 --oha oha --profile spread --rounds 9 --requests 100000
python3 -B bench/apps/http/report.py "$work/build" "$work/run"
```

The runner records the CPU topology, kernel, load generator version and SHA-256, source and binary hashes, qq receipts, safety counts, build commands and token counts. Use [report.py](report.py) to replay a completed run with the same sources and binaries.

The static `measure.c` launcher forks each server and records Linux `wait4` peak RSS after the final state check. It also takes a final `/proc/<pid>/smaps_rollup` RSS snapshot before termination. A small process can report zero or a lower `wait4` peak, so the report preserves both columns and counts unavailable readings. The final snapshot is sampled after the checks and is not a replacement for the peak reading.

The load is closed loop and includes connection establishment. `oha` runs on the load CPUs and the server runs under `taskset` on the server CPUs. Throughput spans the first request start to the last response completion. Latencies are zero-based order statistics over the complete batch. These measurements are host-specific and should be compared only with rows from the same run and recorded configuration.

## Replay the spread pilot

The independent [replay](audit_spread.py) expects all seven servers in the default order, exactly nine spread rounds and 378 samples. It checks that the run used CPUs 28 and 29 for the build and server and 30 and 31 for the load generator. Use the original sources, binaries and `oha` executable. It checks the schedule, hashes, inputs, response status and bytes, latency quantiles, connection counts and timing span. The CSV files contain no RSS readings.

```sh
python3 -B bench/apps/http/audit_spread.py "$work/build" "$work/run" --oha oha
```
