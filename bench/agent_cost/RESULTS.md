# Shared-task source and runtime (`qq v0.8.18`)

Measured on `Linux x86_64` with `qq 0.8.18`, `Ubuntu clang version 18.1.3 (1ubuntu1)`, `rustc 1.100.1 (20ddd0171 2026-11-25)`, `go version go1.22.2 linux/amd64`, `Python 3.12.3`. CPUs `12,13,14,15`. The qq compiler SHA-256 is `420f3d3c54795709b79fed1b7ffb49023a3f67c9fe62019a9175f4c8aca65b87`. Tokenizer `js-tiktoken (o200k_base, cl100k_base)`. Each task uses 3 compile samples and 5 timed samples after a 1-run warm-up.

Tables 1 and 2 count both full `.qq` files and code excluding top-level `test` blocks. The benchmark uses `qq build --release` and the default target and optimisation settings. On Linux x86-64 that selects `native` with Clang `-O3`. Each build writes a fresh binary. Compiler caches remain enabled where configured. The benchmark compares decoded stdout after trimming surrounding whitespace.

## 1. Source Token & Size Totals Across 7 Tasks

| Language | Total `o200k_base` | Total `cl100k_base` | Total Chars | Total LOC | `o200k` vs `qq` (code-only) |
| --- | ---: | ---: | ---: | ---: | ---: |
| `qq` (code-only, excl. `test`) | 1,353 | 1,352 | 3,568 | 132 | baseline |
| `qq` (incl. `test`) | 1,548 | 1,547 | 4,089 | 160 | +14.4% |
| `Python 3` | 1,375 | 1,371 | 3,918 | 145 | +1.6% |
| `Rust` | 2,275 | 2,271 | 6,530 | 219 | +68.1% |
| `Go` | 1,785 | 1,786 | 4,825 | 252 | +31.9% |
| `C` | 3,125 | 3,120 | 8,985 | 313 | +131.0% |

## 2. Per-Task Token Counts (`o200k_base` / `cl100k_base`)

| Task | `qq` (code-only) | `qq` (incl. `test`) | `Python 3` | `Rust` | `Go` | `C` | Matched stdout |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `01_tot` | 113 / 113 | 151 / 151 | 128 / 128 | 162 / 162 | 143 / 145 | 183 / 183 | `7275997960` |
| `02_fib_dp` | 114 / 114 | 130 / 130 | 126 / 126 | 169 / 169 | 171 / 171 | 200 / 200 | `211325108` |
| `03_csv_sum` | 245 / 244 | 269 / 268 | 208 / 206 | 293 / 292 | 313 / 312 | 672 / 670 | `144000240000` |
| `04_kv_json` | 280 / 280 | 304 / 304 | 261 / 261 | 662 / 662 | 330 / 330 | 791 / 788 | `57600240000` |
| `05_crc32` | 85 / 85 | 108 / 108 | 60 / 58 | 237 / 237 | 100 / 98 | 296 / 296 | `1331417882` |
| `06_cli_filter` | 285 / 285 | 313 / 313 | 277 / 277 | 358 / 358 | 404 / 404 | 582 / 582 | `7502375000` |
| `07_ringbuf` | 231 / 231 | 273 / 273 | 315 / 315 | 394 / 391 | 324 / 326 | 401 / 401 | `1376490270136280511` |

## 3. Compile Latency (Median ms)

| Task | `qq build --release` | `clang -O3` | `rustc -O` | `go build` |
| --- | ---: | ---: | ---: | ---: |
| `01_tot` | 47.0 | 42.6 | 43.8 | 64.1 |
| `02_fib_dp` | 56.4 | 49.9 | 50.2 | 61.3 |
| `03_csv_sum` | 112.8 | 50.3 | 77.7 | 61.7 |
| `04_kv_json` | 217.4 | 57.8 | 71.2 | 67.2 |
| `05_crc32` | 249.0 | 47.5 | 50.8 | 62.3 |
| `06_cli_filter` | 175.2 | 52.6 | 155.4 | 62.2 |
| `07_ringbuf` | 52.1 | 42.8 | 45.9 | 61.6 |
| **Median** | **112.8** | **49.9** | **50.8** | **62.2** |

## 4. Runtime Latency (Median ms, Includes Process Startup)

| Task | `qq build --release` | `clang -O3` | `rustc -O` | `go build` | `Python 3` |
| --- | ---: | ---: | ---: | ---: | ---: |
| `01_tot` | 2.84 | 2.92 | 2.50 | 3.72 | 161.44 |
| `02_fib_dp` | 6.82 | 6.71 | 6.60 | 7.80 | 562.59 |
| `03_csv_sum` | 2.75 | 4.51 | 6.84 | 19.41 | 71.11 |
| `04_kv_json` | 16.52 | 12.63 | 8.91 | 176.57 | 300.22 |
| `05_crc32` | 0.38 | 6.76 | 6.89 | 0.51 | 7.10 |
| `06_cli_filter` | 2.00 | 14.12 | 2.78 | 2.12 | 19.62 |
| `07_ringbuf` | 1.08 | 0.84 | 0.99 | 2.61 | 196.83 |

## 5. Output Binary Size (Bytes)

| Task | `qq build --release` | `clang -O3` | `rustc -O` | `go build` |
| --- | ---: | ---: | ---: | ---: |
| `01_tot` | 16,096 | 16,008 | 4,492,632 | 1,894,141 |
| `02_fib_dp` | 16,096 | 16,008 | 4,493,624 | 1,894,273 |
| `03_csv_sum` | 16,440 | 16,040 | 4,493,944 | 1,918,583 |
| `04_kv_json` | 24,696 | 16,040 | 4,493,944 | 2,425,096 |
| `05_crc32` | 24,504 | 16,040 | 4,494,040 | 1,905,459 |
| `06_cli_filter` | 20,584 | 16,192 | 4,501,752 | 1,916,657 |
| `07_ringbuf` | 16,400 | 16,064 | 4,492,824 | 1,898,390 |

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
| `03_csv_sum` | PASS | `true` | 0 | 0 | 137 | 0 | 0 | 380 |
| `04_kv_json` | PASS | `true` | 0 | 0 | 154 | 0 | 0 | 743 |
| `05_crc32` | PASS | `true` | 0 | 0 | 141 | 0 | 0 | 628 |
| `06_cli_filter` | PASS | `true` | 0 | 0 | 137 | 0 | 0 | 380 |
| `07_ringbuf` | PASS | `true` | 0 | 0 | 0 | 0 | 0 | 0 |

## 8. qq Summary

Across tasks, `qq build --release` median compile time was `112.8 ms` and median binary size was `16,440 B`.

The `04_kv_json` task uses `std/json` in qq, the Go and Python standard JSON decoders, and task-specific scanners in Rust and C that extract only `ok` and `cost` from this fixed fixture.

The `05_crc32` task uses bundled `std/bytes.crc32`. Rust and C update a 256-entry table one byte at a time, while Go and Python use their standard-library CRC-32 helpers.

On Linux x86-64, the default qq C11 runtime includes a CPUID-gated PCLMULQDQ/SSE4.1 path for inputs of 64 bytes or more and a slicing-by-8 fallback.

qq source totaled `1,353` `o200k_base` tokens for code alone and `1,548` including tests.
