# Examples

Run these from the repository root with the [self-hosted compiler](../CONTRIBUTING.md#build-and-test). The first three projects include sample data.

`qq doc --compact std/json std/bytes` gives short public API cards. `qq std json` shows the full module API and notes.

## Where did the time go?

[Latency](latency/main.qq) reads one JSON request per line. The [report](latency/report.qq) keeps the last 4,096 matching requests in a ring and sorts them once at the end. Try switching `/search` to `/checkout`.

```sh
qq run examples/latency/main.qq -- --demo /search
qq test examples/latency/main.qq
```

For the smallest version, [pass a few numbers](multi/main.qq) to a [sibling module](multi/math.qq) and get p50 and p95 back.

## Draw a flame graph in the browser

[The parser](flamegraph/profile.qq) combines stacks with a common prefix. [The page](flamegraph/main.qq) turns sample counts into widths. Paste your own folded stacks or change a count in the sample. Hover over a frame, focus it with Tab or open Frame details when a bar is too narrow to point at.

```sh
qq test examples/flamegraph/profile.qq
mkdir -p target
qq build -t web -o target/graph examples/flamegraph/main.qq
python3 -m http.server 8000 --bind 127.0.0.1 --directory target/graph
```

Open [localhost:8000](http://127.0.0.1:8000/). The graph runs in your tab.

To call the [counter](web_counter.qq) from JavaScript, build it with `qq build -t web --export change --export on_reset -o target/counter examples/web_counter.qq` and serve `target/counter` as above. Run this in the page’s console. The `n` in `3n` passes a JavaScript BigInt for qq’s 64-bit `int`.

```js
const {ready} = await import("./qq_web.js")
const {instance} = await ready
instance.exports.change(3n)
instance.exports.on_reset()
```

## Move 96 bodies under gravity

[Orbit Lab](particle_field.qq) runs a fixed-step leapfrog simulation in WebAssembly. Choose one of three presets, drag to attract bodies, toggle repulsion or trails, and watch the energy drift. Space pauses, N advances one step and R resets the simulation.

```sh
qq build -t web --release -o target/orbit examples/particle_field.qq
python3 -m http.server 8000 --bind 127.0.0.1 --directory target/orbit
```

Open [localhost:8000](http://127.0.0.1:8000/). WebGPU draws the scene when available. Canvas2D provides software rendering. A managed `web.surface` keeps the same event target while switching between them after device loss and recovery.

## Edit controls generated from types

[The reflected UI](web_ui.qq) generates controls from nested settings records with `std/ui` and draws their 64-byte SDF records with `std/gfx`. Change the values, apply them or reset to the saved settings. Its managed surface supports WebGPU and Canvas2D rendering.

```sh
qq build -t web --release -o target/ui examples/web_ui.qq
python3 -m http.server 8000 --bind 127.0.0.1 --directory target/ui
```

Open [localhost:8000](http://127.0.0.1:8000/). The example also checks repeated idle frames and a changed checkbox before registering live pointer input.

## Plot a sound wave

[A4](web_wave.qq) renders a 440 Hz note in Web Audio and plots the samples with WebGL2. Follow the [browser media guide](web.md) to run it and choose a drawing or audio API.

## Audit a site offline

[The CLI](site_audit/main.qq) takes a YAML policy, an XML sitemap and HTML pages. [The auditor](site_audit/audit.qq) checks links on the policy’s domain against the sitemap and page paths. It resolves relative links from each page’s path and ignores `<base>`. DNS packets and latencies are simulated, even with your own pages. [The renderer](site_audit/report.qq) produces a summary, JSON, SVG or a standalone HTML report.

```sh
qq run examples/site_audit/main.qq -- --format json
qq test examples/site_audit/main.qq examples/site_audit/audit.qq examples/site_audit/report.qq
```

The sample reports one error and five warnings. The pricing page links to `/legacy-plan`, which is missing from both the sitemap and the sample pages.

## Process two request streams

[qq-data](../bench/apps/data/data.qq) reads a TOML policy, streams CSV and NDJSON, counts malformed records and groups matching requests by service. It writes JSON followed by an HTML table.

On Linux x86-64 with Python 3.11+, Clang and GNU strip, check the release build against a reference output. The qq-data and qq-rg checks use `bin/qq` by default. Append `--qq /path/to/qq` if you built it elsewhere.

```sh
python3 -B bench/apps/data/run.py check
```

The checks use small inputs. The [full benchmark](../bench/apps/data/README.md) generates seven million synthetic requests by default.

## Serve JSON over loopback

[qq-http](../bench/apps/http/http.qq) handles `POST /usage`, updates two counters and returns JSON. The [smoke run](../bench/apps/http/README.md#run) checks the account and region totals after concurrent requests.

In your own handler, `c.read_req(max_body)` accepts a body of exactly `max_body` bytes. On `limit`, `c.is_open()` is false because the connection can’t be reused. You can still call `c.write_resp(413, "text/plain", "Body too large", false)` for a final reply, then call `c.close()`.

## Use SQLite from qq

The [SQLite example](sqlite/README.md) shows a transactional binding for the system library. It needs a C compiler, `pkg-config` and SQLite development files. Its manifest uses `pkg-config` in `[link]` and demonstrates a local path dependency with an explicit capability policy.

## Search a source tree

[qq-rg](../bench/apps/rg/search.qq) splits a directory walk across workers and counts matching lines per file. Its [checks](../bench/apps/rg/README.md#run) run literal and regex searches with one and four workers. They use the same tools as qq-data and skip the Linux source download.

```sh
python3 -B bench/apps/rg/run.py check
```

## Compress a multipart upload

[Upload](upload.qq) combines all the `chunk` fields into one gzip member. The log test closes the request before decoding, tries a limit one byte too small and retries with the exact size. The failed attempt leaves the output buffer untouched.

```sh
qq run examples/upload.qq
qq test examples/upload.qq
```

Use the streaming [encoder](../std/gzip_enc.qq) for chunks. If you already have the whole string, use `gzip_enc.compress_str_level(s,level)` with 1, 6 or 9. `compress_str(s)` uses level 6. For inputs up to 65,535 bytes the encoder can choose a dynamic Huffman block when it saves space. Larger inputs use fixed Huffman or stored blocks.

[qq-gzip](../bench/apps/gzip/main.qq) compresses a file one read at a time. Check the result with `gzip` and `cmp`.

```sh
work=$(mktemp -d)
qq run bench/apps/gzip/main.qq -- README.md "$work/readme.gz"
qq run bench/apps/gzip/main.qq -- -t "$work/readme.gz" 1000000
gzip -dc "$work/readme.gz" | cmp README.md -
```

The `-t` mode checks gzip members as a stream, including their checksums, without keeping the full decoded output in memory. The optional byte limit rejects output that grows past the given size.

## Cancel a worker

[Channels](channels.qq) counts bytes and newlines in parallel and prints results in argument order. If one file can’t be opened, only its reply is cancelled. The other jobs continue.

```sh
qq run examples/channels.qq -- README.md examples/frames.qq
qq test -k "ancestor cancellation" std/context.qq
```

To stop a group of workers together, create `ctx=context.with_cancel(none)` and pass `ctx.clone()` to each worker. They share an atomic flag. The [context test](../std/context.qq) shows how `ctx.cancel()` wakes a worker waiting on a child. A deadline alone won’t wake `wait_cancelled()`. Check `done()` between jobs to notice either cancellation or expiry.

## Pick a smaller problem

| Task | Start here |
| --- | --- |
| Compare two text files | [Line diff](diff.qq) trims common ends and finds a shortest edit script. Run without arguments for a demo. With two paths, exit codes are 0 for equal, 1 for different and 2 for an error. |
| Process a stream | [Frames](frames.qq) handles split headers in a ring buffer. [Logging](logging.qq) writes a sample to a `log.Sink` and recovers after bad JSON lines. |
| Query JSON and NDJSON | [flexjq](flexjq/README.md) filters JSON, splits NDJSON across workers (`--par`) and renders text or HTML. |
| Search text recursively | [flexgrep](flexgrep/README.md) scans literal or regex patterns, reports paths with line and column numbers, and skips binary or oversized files. |
| Count source lines | [flexloc](flexloc/README.md) counts code, comments and blanks across 30 file types. It reads `.gitignore`, filters by language and can write JSON. |
| Keep a running balance | [Ledger](ledger.qq) posts double-entry transactions with decimal amounts. [Key-value store](kv_demo.qq) compacts and reopens a write-ahead log. |
| Work with network data | [TCP echo](tcp_echo.qq) moves a listener into a worker with `par.go` and checks the reply on loopback. |
| Use reflection | [Serialization](serde_demo.qq) encodes one record as JSON and binary. [Settings](ui_demo.qq) builds controls from its fields. |
| Draw a UI | Try a [browser counter](web_counter.qq), [WebGPU with Canvas2D fallback](web_ui.qq), a [macOS window](window_ui.qq) or [Metal on Apple Silicon](metal_ui.qq). Set `QQ_WINDOW_HEADLESS=1` to run the window example without a display. |
| Check an invariant | [Sparkline](contracts.qq) bounds the output width with a precondition, postcondition and loop invariant. |
| Call qq from C | [Geometry](dylib_math.qq) passes points by value. The [build guide](../CONTRIBUTING.md#try-the-examples) includes the C caller. |

## Build for a different machine

Compile [hello](hello.qq) for Linux on RISC-V, then [read its ELF header](elf_header.qq) on your machine.

```sh
mkdir -p target
qq build -t riscv64-linux -o target/hello-rv64 examples/hello.qq
qq run examples/elf_header.qq -- target/hello-rv64
```

The freestanding kernels for [ARM64](kernel_a64.qq), [RV32](kernel_rv32.qq) and [RV64](kernel_rv64.qq) write directly to a UART. Each file gives its build command. See [targets and limitations](../SPEC.md#compilers--targets) and the [cross-platform CI jobs](../.github/workflows/ci.yml).
