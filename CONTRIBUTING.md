# Working on qq

To write a qq program, [install qq](https://qq-lang.com/install/). To work on the compiler, start with a Rust toolchain that supports the 2024 edition. The bootstrap compiler has no external Rust dependencies. Native builds use Clang.

## Find the code

| Path | Contents |
| --- | --- |
| [src/](src/) | Rust bootstrap compiler and CLI |
| [selfhost/src/](selfhost/src/) | Compiler written in qq, including the native code generators |
| [std/](std/) | Standard library and its inline tests |
| [examples/](examples/) | Worked examples for native, browser and embedded targets |
| [tests/qq/](tests/qq/) | Focused language and library regressions in qq |
| [tests/compiler/](tests/compiler/) | Rust integration tests grouped by compiler behavior |
| [bench/](bench/) | Compiler comparisons, conformance checks, and benchmarks |
| [skills/qq/](skills/qq/) | Compact language and tool guide for agents |
| [editors/](editors/) | Editor support |

## Build and test

Run commands from the repository root.

```sh
cargo build --release --bin qqc
cargo test
cargo clippy --all-targets -- -D warnings
QQ_STD=std ./target/release/qqc test examples/frames.qq std/bytes.qq
```

Run one group with `cargo test --test compiler borrows::`. Run `cargo test --test compiler -- --list` to see every test. Use `-- --test-threads=1` when memory is limited.

The complete bootstrap runs natively on Apple Silicon macOS, Linux x86-64 and Linux ARM64 (with Clang and Node.js for the C11 and WebAssembly stages). It compares successive compiler outputs byte for byte. Run it without flags to verify, or add `--install` to update the local binaries in `bin/` after verification.

```sh
./selfhost/bootstrap.sh --install
export PATH="$PWD/bin:$PATH" QQ_STD="$PWD/std"
qq c selfhost/src/main.qq
qq d tests/qq/*.qq examples/*.qq examples/multi/main.qq std/*.qq
```

For a staged compiler outside its installation tree, point `QQ_STD` at the matching trusted SDK. From this checkout, run `QQ_STD="$PWD/std" /tmp/stage1 check selfhost/src/main.qq`. A discovered project `std/` directory alone does not grant SDK privileges.

## Try the examples

[Frames](examples/frames.qq) shows a fixed-size queue, partial input and borrowed fields. [Logging](examples/logging.qq) reads a stream of JSON events and counts malformed records. [Channels](examples/channels.qq) counts newlines and bytes in parallel and prints results in argument order. [Percentiles](examples/multi/main.qq) calls a sibling module to sort millisecond samples and report nearest-rank p50 and p95. [Contracts](examples/contracts.qq) renders a latency chart and lets the verifier check its array bounds. [ELF headers](examples/elf_header.qq) reads the entry point of a Linux binary without running it.

```sh
qq run examples/frames.qq
qq run examples/logging.qq
qq run examples/channels.qq -- README.md examples/frames.qq
qq test -k "typed worker" examples/channels.qq
qq run examples/multi/main.qq -- 9 14 9 30 12
qq run examples/contracts.qq
qq verify --no-tests examples/contracts.qq
mkdir -p target
qq build -t riscv64-linux -g --verify-output -o target/hello-rv64 examples/hello.qq
qq run examples/elf_header.qq -- target/hello-rv64
```

The RISC-V build includes function symbols. The same `-g` flag works on `aarch64-linux` and `x86_64-linux`.

Search the standard library by task and try the matching examples.

```sh
qq find "borrowed substring"
qq find "parse decimal without allocation"
qq run examples/ledger.qq
qq find "stream compressed file"
qq run examples/upload.qq
qq find "format float without allocation"
qq test -k downmix tests/qq/iteration.qq
```

In [Ledger](examples/ledger.qq), `str.split_once(s, sep str) ?(str, str)` returns two slices that borrow the line. `decimal.parse(s str) ?Decimal` reads the amount without allocating. The number survives `line.clear()`.

[Upload](examples/upload.qq) feeds borrowed parts to `gzip_enc.encoder()` and returns an owned `str.Buf` once the whole form is valid. To stream to a file where partial output is acceptable, call `file.write_all(out.as_str())?` then `out.clear()` after each `enc.write(chunk, &out)` and after `enc.finish(&out)`.

[Downmix](tests/qq/iteration.qq) mixes two adjacent channels in place and appends each CSV row with `out.push(f"\n{i:04d},{sample:.2f}")`. For a single value without allocation, pass a 320-byte array to `str_float.fixed(sample,2,scratch)`. Finite results borrow the array.

[Geometry](examples/dylib_math.qq) exports qq functions to C. Build the static library and include its generated header to pass points by value. This client prints `5`.

```sh
mkdir -p target
qq build -t staticlib --emit-header -o target/geometry.a examples/dylib_math.qq
clang -std=c11 -Itarget -x c - -x none target/geometry.a -lm -o target/distance <<'C'
#include <stdio.h>
#include "geometry.h"
int main(void) {
    printf("%g\n", vec2_dist((Vec2){0, 0}, (Vec2){3, 4}));
}
C
target/distance
```

Run the [window demo](examples/window_ui.qq) without opening a window. It replays pointer and keyboard input, resizes the window and reports frame checksums. It uses the CPU when Metal is unavailable.

```sh
QQ_WINDOW_HEADLESS=1 qq run -t native --release examples/window_ui.qq
```

[Web settings](examples/web_ui.qq) uses the same controls and draw list for WebGPU and Canvas2D. Run `qq run -t web examples/web_ui.qq` in the Node runner or set `QQ_WEB_GPU=0` to exercise the software renderer.

For WebGL2 and Web Audio, run the [waveform example](examples/web.md) in a browser and the [browser checks](bench/README.md#checks) for the generated host.

Keep small syntax and compiler regressions in [tests/qq/](tests/qq/). Keep the inline tests for a worked example beside that program.

## Integrate with qq

Pin the compiler and `std/` to the same revision. Use `qq --version` to identify the release and `qq help COMMAND` for its flags. Check the [stability of each interface](STABILITY.md#surface-classification-matrix) before depending on its output.

```sh
qq c --json examples/frames.qq
qq check --fix --dry-run --json examples/frames.qq
printf 'c\nx decode -b 512\nownership decode\nimpact decode --tests\n' | qq serve examples/frames.qq
```

Read [the JSON and session contracts](STABILITY.md#cli-json-envelopes) before integrating. Route diagnostics by code. For E130, inspect both the use site and the optional `mutation` location. A dry run can report edits and still fail the check. Use `qq check --fix --atomic` to recheck before writing. Close stdin to end a session.

Run the [protocol checks](bench/README.md#checks) when changing diagnostics, edits or the query session.

## Propose a change

- Test observable behavior. Extend an existing case where possible and keep a separate regression when it catches a distinct failure. For a compiler change, check both implementations and each affected backend.
- Keep Rust and qq source files at or below 500 lines. Split by responsibility when a module grows.
- For performance changes, include the workload, target, build flags, and measured before and after results.
- Keep personal notes and generated results under `.local/`. The benchmark tracker writes there automatically.

The optional token comparison in `bench/suite.py` uses Node and `js-tiktoken`. Install it in `node_modules/` or set `QQ_TIKTOKEN_PATH` to the package directory.
