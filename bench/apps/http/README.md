# qq-http

This directory is a reproducible HTTP/1.1 flagship workload. Every arm accepts POST `/usage`, decodes the same JSON object, updates independent account and region counters, and encodes a four-field JSON response. The controls cover fragmented request bodies, invalid methods and paths, malformed JSON, range failures, exact response headers, persistent connections, and concurrent counter updates.

The seven arms are qq direct, qq C11 plus Clang, Rust hyper plus Tokio, Go net/http, Go fasthttp, C libevent plus Jansson, and Blood HTTP. The qq rows are separate build and report rows. The direct row emits x86-64 machine code without LLVM and uses `--verify-output`. The C11 row emits C11 and invokes Clang. Both rows compile the same `http.qq` source.

The request path performs real JSON decoding, sharded atomic mutation, and JSON encoding. The spread profile sends 54 disjoint account and region pairs through `oha -Z`, then probes every pair and checks the total response bytes independently. The hot profile keeps one pair active and changes it between rounds. Neither profile inserts a synchronized request barrier.

## Run

Use Linux x86-64 with Python 3.11+, Clang, GNU `strip`, `taskset`, and `oha`. The full comparison also needs Rust 2024 with Cargo, Go, Blood, libevent, Jansson, and the `js-tiktoken` package used by the repository token counter. The locked Rust, Go, and Blood manifests are part of this directory.

From the repository root, a two-row smoke run is:

```sh
work=$(mktemp -d)
python3 -B bench/apps/http/build.py "$work/build" --qq "$PWD/bin/qq" --cpus 28 29 --arms direct native
python3 -B bench/apps/http/run.py "$work/build" "$work/run" --server-cpus 28 29 --load-cpus 30 31 --smoke
python3 -B bench/apps/http/report.py "$work/build" "$work/run"
```

For the seven-arm spread pilot, omit `--arms` during the build and run at least nine rounds with at least 100,000 requests per sample. The grid is C=64, 512, and 4096 with one and two server workers. Each sample reports p50, p99, p99.9, p99.99, throughput, startup fraction, average in-flight requests, and both RSS readings.

```sh
work=$(mktemp -d)
python3 -B bench/apps/http/build.py "$work/build" --qq "$PWD/bin/qq" --cpus 28 29
python3 -B bench/apps/http/run.py "$work/build" "$work/run" --server-cpus 28 29 --load-cpus 30 31 --oha oha --profile spread --rounds 9 --requests 100000
python3 -B bench/apps/http/report.py "$work/build" "$work/run"
python3 -B bench/apps/http/audit_spread.py "$work/build" "$work/run" --oha oha
```

Keep server and load CPUs on distinct physical cores. The runner records the CPU topology, kernel, load-generator version and SHA-256, source hashes, binary hashes, qq receipts, safety counts, build commands, and token counts. It refuses to reuse a changed build, input, executable, harness, launcher, or load generator.

The static `measure.c` launcher forks each server and records Linux `wait4` peak RSS after the final state check. It also takes a final `/proc/<pid>/smaps_rollup` RSS snapshot before termination. A small process can report zero or a lower `wait4` peak, so the report preserves both columns and counts unavailable readings. The final snapshot is sampled after the checks and is not a replacement for the peak reading.

The load is closed loop and includes connection establishment. `oha` runs on the load CPUs and the server runs under `taskset` on the server CPUs. Throughput spans the first request start to the last response completion. Latencies are zero-based order statistics over the complete batch. These measurements are host-specific and should be compared only with rows from the same run and recorded configuration.

`audit_spread.py` independently replays every saved CSV file without importing the driver. Pass the same `oha` executable with `--oha` when replaying on another checkout. The replay verifies the schedule, source and binary hashes, input bodies, response status and bytes, all four quantiles, connection count, timing span, and RSS metadata.
