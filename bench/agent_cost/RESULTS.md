# Shared-task source and runtime (`qq v0.8.19`)

Measured on `Linux x86_64` with `qq 0.8.19`, `Ubuntu clang version 18.1.3 (1ubuntu1)`, `rustc 1.100.1 (20ddd0171 2026-11-25)`, `go version go1.22.2 linux/amd64`, `Python 3.12.3`. CPUs `12,13,14,15`. The qq source revision is `a2e1f49a96958580e41931507dd87d3d37bd0f01` and binary SHA-256 is `41c8f6a0c5a0ffc973230be316e8648c53ce57dc12081baf0a06d89f87206f6c`. Tokenizer `js-tiktoken (o200k_base, cl100k_base)`. Each task uses 3 compile samples and 5 timed samples after a 1-run warm-up.

Tables 1 and 2 count both full `.qq` files and code excluding top-level `test` blocks. The benchmark uses `qq build --release` and the default target and optimisation settings. On Linux x86-64 that selects `native` with Clang `-O3`. Each build writes a fresh binary. Compiler caches remain enabled where configured. The benchmark compares decoded stdout after trimming surrounding whitespace.

## 1. Source Token & Size Totals Across 7 Tasks

| Language | Total `o200k_base` | Total `cl100k_base` | Total Chars | Total LOC | `o200k` vs `qq` (code-only) |
| --- | ---: | ---: | ---: | ---: | ---: |
| `qq` (code-only, excl. `test`) | 1,352 | 1,351 | 3,570 | 133 | baseline |
| `qq` (incl. `test`) | 1,547 | 1,546 | 4,091 | 161 | +14.4% |
| `Python 3` | 1,375 | 1,371 | 3,918 | 145 | +1.7% |
| `Rust` | 2,275 | 2,271 | 6,530 | 219 | +68.3% |
| `Go` | 1,785 | 1,786 | 4,825 | 252 | +32.0% |
| `C` | 3,125 | 3,120 | 8,985 | 313 | +131.1% |

## 2. Per-Task Token Counts (`o200k_base` / `cl100k_base`)

| Task | `qq` (code-only) | `qq` (incl. `test`) | `Python 3` | `Rust` | `Go` | `C` | Matched stdout |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `01_tot` | 113 / 113 | 151 / 151 | 128 / 128 | 162 / 162 | 143 / 145 | 183 / 183 | `7275997960` |
| `02_fib_dp` | 114 / 114 | 130 / 130 | 126 / 126 | 169 / 169 | 171 / 171 | 200 / 200 | `211325108` |
| `03_csv_sum` | 245 / 244 | 269 / 268 | 208 / 206 | 293 / 292 | 313 / 312 | 672 / 670 | `144000240000` |
| `04_kv_json` | 279 / 279 | 303 / 303 | 261 / 261 | 662 / 662 | 330 / 330 | 791 / 788 | `57600240000` |
| `05_crc32` | 85 / 85 | 108 / 108 | 60 / 58 | 237 / 237 | 100 / 98 | 296 / 296 | `1331417882` |
| `06_cli_filter` | 285 / 285 | 313 / 313 | 277 / 277 | 358 / 358 | 404 / 404 | 582 / 582 | `7502375000` |
| `07_ringbuf` | 231 / 231 | 273 / 273 | 315 / 315 | 394 / 391 | 324 / 326 | 401 / 401 | `1376490270136280511` |

## 3. Compile Latency (Median ms)

| Task | `qq build --release` | `clang -O3` | `rustc -O` | `go build` |
| --- | ---: | ---: | ---: | ---: |
| `01_tot` | 56.1 | 51.1 | 53.5 | 76.4 |
| `02_fib_dp` | 68.5 | 60.4 | 79.3 | 103.9 |
| `03_csv_sum` | 227.9 | 77.3 | 110.6 | 90.7 |
| `04_kv_json` | 499.6 | 77.7 | 115.8 | 171.8 |
| `05_crc32` | 113.1 | 59.7 | 69.8 | 99.4 |
| `06_cli_filter` | 217.2 | 64.5 | 238.2 | 97.7 |
| `07_ringbuf` | 72.0 | 60.5 | 74.2 | 107.4 |
| **Median** | **113.1** | **60.5** | **79.3** | **99.4** |

## 4. Runtime Latency (Median ms, Includes Process Startup)

| Task | `qq build --release` | `clang -O3` | `rustc -O` | `go build` | `Python 3` |
| --- | ---: | ---: | ---: | ---: | ---: |
| `01_tot` | 3.56 | 3.45 | 3.11 | 4.70 | 198.16 |
| `02_fib_dp` | 7.85 | 8.00 | 10.73 | 10.51 | 686.13 |
| `03_csv_sum` | 5.68 | 5.80 | 8.72 | 27.02 | 101.39 |
| `04_kv_json` | 11.31 | 18.97 | 16.91 | 270.36 | 439.56 |
| `05_crc32` | 0.53 | 8.43 | 8.86 | 0.99 | 10.74 |
| `06_cli_filter` | 2.69 | 17.00 | 3.79 | 3.17 | 29.67 |
| `07_ringbuf` | 2.31 | 1.27 | 1.62 | 4.76 | 350.80 |

## 5. Output Binary Size (Bytes)

| Task | `qq build --release` | `clang -O3` | `rustc -O` | `go build` |
| --- | ---: | ---: | ---: | ---: |
| `01_tot` | 16,096 | 16,008 | 4,492,632 | 1,894,157 |
| `02_fib_dp` | 16,096 | 16,008 | 4,493,624 | 1,894,281 |
| `03_csv_sum` | 16,440 | 16,040 | 4,493,944 | 1,918,583 |
| `04_kv_json` | 24,760 | 16,040 | 4,493,960 | 2,425,096 |
| `05_crc32` | 24,504 | 16,040 | 4,494,040 | 1,905,459 |
| `06_cli_filter` | 20,584 | 16,192 | 4,501,752 | 1,916,649 |
| `07_ringbuf` | 16,400 | 16,064 | 4,492,840 | 1,898,390 |

## 6. Introductory `tot` Function Calibration (Source-Token-Only for `ilo`)

The `ilo` spelling comes from the `ilo-lang/ilo` README. This calibration compares source text only.

| Source | Characters | `o200k_base` | `cl100k_base` |
| --- | ---: | ---: | ---: |
| qq (inferred ret) | 31 | 16 | 16 |
| qq (explicit ret) | 35 | 18 | 18 |
| ilo (README verbatim, src-only) | 36 | 20 | 20 |
| Python (short names) | 37 | 16 | 16 |
| Python (typed) | 92 | 36 | 36 |
| Rust | 77 | 39 | 39 |
| Go | 74 | 30 | 30 |
| C | 94 | 32 | 32 |

## 7. `qq` Safety & Differential Verification Summary

| Task | `qq d` | `qq safety --json` `ok` | `root_unsafe_blocks` | `root_uses_mem` | `unsafe_blocks` (incl. `std/`) | `ownership_errors` | `possible_leaks` | `proved` |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `01_tot` | PASS | `true` | 0 | 0 | 0 | 0 | 0 | 2 |
| `02_fib_dp` | PASS | `true` | 0 | 0 | 0 | 0 | 0 | 1 |
| `03_csv_sum` | PASS | `true` | 0 | 0 | 128 | 0 | 0 | 149 |
| `04_kv_json` | PASS | `true` | 0 | 0 | 139 | 0 | 0 | 243 |
| `05_crc32` | PASS | `true` | 0 | 0 | 132 | 0 | 0 | 271 |
| `06_cli_filter` | PASS | `true` | 0 | 0 | 128 | 0 | 0 | 149 |
| `07_ringbuf` | PASS | `true` | 0 | 0 | 0 | 0 | 0 | 0 |

## 8. qq Summary

Across tasks, `qq build --release` median compile time was `113.1 ms` and median binary size was `16,440 B`.

The `04_kv_json` task uses `std/json` in qq, the Go and Python standard JSON decoders, and task-specific scanners in Rust and C that extract only `ok` and `cost` from this fixed fixture.

The `05_crc32` task uses bundled `std/bytes.crc32`. Rust and C update a 256-entry table one byte at a time, while Go and Python use their standard-library CRC-32 helpers.

On Linux x86-64, the default qq C11 runtime includes a CPUID-gated PCLMULQDQ/SSE4.1 path for inputs of 64 bytes or more and a slicing-by-8 fallback.

qq source totaled `1,352` `o200k_base` tokens for code alone and `1,547` including tests.
