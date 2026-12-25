# qq-gzip pilot results

The pilot ran on 25 December 2026 on an Intel Core i9-14900K with Linux 6.8.0-31-generic, x86-64 and 32 logical CPUs. The qq executable reported 0.8.17 and was built with `qq build --release` using Clang 18.1.3. Timed runs were pinned to CPUs 28 and 29. The references were GNU gzip 1.12 and Python 3.12.3 with zlib 1.3.

The command-line app uses the streaming encoder. It writes one gzip member and retains a rolling 32 KiB history across dynamic DEFLATE blocks. The separate one-shot API uses fixed-Huffman blocks for inputs larger than 65,535 bytes. Levels 1, 6 and 9 were measured. Level 6 is the default. Each level ran three rounds per profile with the compressor order rotated. The qq executable was built before timing. Timings include process startup, file reads, compression and output writes. Corpus generation, compilation and decoding checks were outside the timer.

The `mixed` corpus is 209,715,200 bytes with SHA-256 `558fe466ce67c64ad1f70b70b1fbb917645392f43a73feb3c8a0af76017f4d46`. It contains repeated log records, random bytes, a skewed byte distribution and alternating repeated and random sections. The `history` corpus is the same size with SHA-256 `f65d976613674566f0620180f2c7ada7a6b6b9be8f64fbb7dd755e02f7cdd82e`. It contains repeated JSON records, rotated copies of an 8 KiB random base, skewed bytes and random bytes. Every output was checked after decompression against the exact input length and SHA-256. The runner also rejects concatenated gzip members.

## Mixed corpus

| Level | Encoder | Output bytes | Ratio | Median seconds | MiB/s |
|---:|---|---:|---:|---:|---:|
| 1 | qq | 95,929,497 | 0.457427 | 4.076 | 49.07 |
| 1 | GNU gzip | 98,013,644 | 0.467365 | 2.588 | 77.27 |
| 1 | Python zlib | 98,017,980 | 0.467386 | 2.401 | 83.31 |
| 6 | qq | 95,737,823 | 0.456514 | 5.774 | 34.64 |
| 6 | GNU gzip | 95,201,650 | 0.453957 | 7.364 | 27.16 |
| 6 | Python zlib | 95,213,674 | 0.454014 | 6.746 | 29.65 |
| 9 | qq | 95,525,343 | 0.455500 | 9.414 | 21.25 |
| 9 | GNU gzip | 94,355,747 | 0.449923 | 49.463 | 4.04 |
| 9 | Python zlib | 94,303,968 | 0.449676 | 39.302 | 5.09 |

## History corpus

| Level | Encoder | Output bytes | Ratio | Median seconds | MiB/s |
|---:|---|---:|---:|---:|---:|
| 1 | qq | 69,978,407 | 0.333683 | 3.169 | 63.12 |
| 1 | GNU gzip | 77,678,050 | 0.370398 | 2.068 | 96.70 |
| 1 | Python zlib | 77,698,523 | 0.370495 | 1.841 | 108.66 |
| 6 | qq | 69,787,725 | 0.332774 | 5.015 | 39.88 |
| 6 | GNU gzip | 69,209,309 | 0.330016 | 6.614 | 30.24 |
| 6 | Python zlib | 69,224,185 | 0.330087 | 6.045 | 33.08 |
| 9 | qq | 69,573,615 | 0.331753 | 9.508 | 21.03 |
| 9 | GNU gzip | 68,362,054 | 0.325976 | 48.572 | 4.12 |
| 9 | Python zlib | 68,314,572 | 0.325749 | 41.478 | 4.82 |

The level 1 qq output is smaller than both references on each corpus. At levels 6 and 9 it is larger on these inputs. These measurements cover one host and two generated corpora. They do not establish a general compression ranking.

The runner can accept optional flate2 reference executables. Their wrapper source is not included here, so those local control results are left out of the tables.

Reproduce one row with `taskset -c 28-29 python3 -B bench/apps/gzip/run.py --size-mib 200 --profile mixed --level 6 --runs 3 --qq-bin /path/to/qq`. Repeat with `--profile history` and levels 1 and 9. The runner builds the app with `qq build --release` before timing.
