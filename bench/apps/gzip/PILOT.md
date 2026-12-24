# qq-gzip pilot results

I ran the pilot on 24 December 2026 on an Intel Core i9-14900K host with Linux 6.8.0-31-generic and 30 online logical processors. CPU frequency was not pinned. The results varied between runs.

The corpus was 209,715,200 bytes with SHA-256 `558fe466ce67c64ad1f70b70b1fbb917645392f43a73feb3c8a0af76017f4d46`. It contains log text, pseudorandom bytes, a skewed byte distribution and alternating text and random sections.

The benchmark ran three rounds per backend with the compressor order rotated. It built the qq program once before timing. Each timer includes process startup, file reads, compression and output writes. Corpus generation, build and decompression checks are outside the timer. Every output decompressed to the exact input size and digest. The qq output is concatenated gzip members, one for each file read. The other tools wrote one member.

Tool versions were qq 0.8.17, Clang 18.1.3, GNU gzip 1.12, Python 3.12.3 with zlib 1.3, Rust 1.100.1 and flate2 1.1.11. The zlib-ng reference used libz-ng-sys 1.1.33 with zlib-ng 2.3.3. The Rust reference used flate2's `rust_backend` feature. Both reference binaries were built with `cargo build --release` in a scratch directory and add no dependencies to qq.

The C11+Clang qq row used `qq build --release -O3 -t native`. The direct row used `qq build --release -O3 -t x86_64-linux`. Both ran the same `main.qq` source and level 6 profile. The flate2 rows used `GzEncoder` with `Compression::new(6)`. Python used `zlib.compressobj(6, zlib.DEFLATED, 31)`. GNU gzip used `gzip -6 -c`.

| Encoder | Output bytes | Ratio | Median seconds | MiB/s |
|---|---:|---:|---:|---:|
| qq C11+Clang | 96,948,652 | 0.462287 | 3.260 | 61.34 |
| qq direct x86-64 | 96,948,652 | 0.462287 | 5.353 | 37.36 |
| GNU gzip 1.12 | 95,201,650 | 0.453957 | 6.826 C11 run, 7.243 direct run | 29.30 C11 run, 27.61 direct run |
| Python zlib 1.3 | 95,213,674 | 0.454014 | 6.381 C11 run, 5.317 direct run | 31.34 C11 run, 37.62 direct run |
| flate2 Rust backend | 95,190,766 | 0.453905 | 7.132 C11 run, 6.308 direct run | 28.04 C11 run, 31.70 direct run |
| flate2 zlib-ng backend | 95,184,055 | 0.453873 | 3.928 C11 run, 3.284 direct run | 50.91 C11 run, 60.90 direct run |

The C11+Clang qq row was 20.5% faster than the zlib-ng row in its run and wrote 1.85% more bytes. The direct qq row was 38.7% slower than zlib-ng in its run with the same output size. These are single-host results with warm file cache and no CPU pinning. Treat close timing differences carefully.

The direct binary was not built with `--verify-output`. That check rejected an indexed stack write at offset `0x5cc0`. The direct row passed gzip decoding and the input digest check, but it does not have post-codegen verifier signoff.

After refreshing the patch onto `e13bd3d` and renaming the helper modules as private standard-library modules, I reran one unpinned native pass through the benchmark runner with the reduced child-process environment. The input digest and qq output size were unchanged. qq-gzip took 3.188 seconds at 62.73 MiB/s with ratio `0.462287`. GNU gzip and Python zlib also passed decode and digest verification in that pass. This single pass is a runner check and should not be compared directly with the three-round medians above.

The pilot shows working dynamic blocks and valid multi-member gzip output. Its level 6 size is still larger than all four references on this corpus. The direct backend also trails zlib-ng throughput here. The benchmark runner can reproduce the corpus and all rows with `python3 bench/apps/gzip/run.py --qq-bin /path/to/qq --runs 3 --target native --flate2-rust-bin PATH --flate2-zng-bin PATH`. Use `--target x86_64-linux` for the direct row.

On the refreshed 493613a checkout, after switching output to an atomic sibling stage, I ran one more native C11+Clang pass on the same 200 MiB corpus. The input SHA-256 and output sizes were unchanged. qq-gzip wrote 96,948,652 bytes at ratio 0.462287 in 3.351 seconds (59.68 MiB/s). GNU gzip 1.12 wrote 95,201,650 bytes at ratio 0.453957 in 5.421 seconds (36.90 MiB/s). Python zlib 1.3 wrote 95,213,674 bytes at ratio 0.454014 in 4.835 seconds (41.37 MiB/s). All outputs decompressed to the exact input size and digest. This is one unpinned pass and should be treated as a runner verification rather than a multi-round timing comparison.
