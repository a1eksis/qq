# Checks and benchmarks

Run from the repository root with Python 3.9 or later. `bench/test_pkg_workspace.py` requires Python 3.10 or later. See the [build guide](../CONTRIBUTING.md) for the self-hosted compiler and run `cargo build --release --bins` for both Rust entry points. The shared suite is exercised on Apple Silicon macOS with Clang. Some added checks have extra host requirements listed below.

## Checks

```sh
python3 -m doctest bench/measure.py bench/track.py
python3 bench/query_session.py
python3 bench/lsp_session.py
python3 bench/cli_resources.py
python3 bench/test_cli_lint.py
python3 bench/test_pkg_workspace.py --qq ./bin/qq
python3 bench/test_pkg_link.py --qq ./bin/qq
python3 bench/test_tls_webpki.py --qq ./bin/qq
python3 bench/test_signal.py --qqc target/release/qqc
python3 -B bench/apps/gzip/test_cli.py --qq-bin ./bin/qq
python3 bench/find.py --qqc target/release/qqc
python3 bench/safety_report.py --qqc target/release/qqc
python3 bench/test_roots.py --wasm
QQ_STD=std ./bin/qq d -t wasm32 tests/qq/iteration.qq
python3 bench/fix_edits.py --stage0 target/release/qqc
python3 bench/safety_matrix.py --both --strict -j 1
python3 bench/ownership_model.py
python3 bench/diff_fuzz.py --batches 1 --jobs 1
```

`test_pkg_link.py` exercises SQLite linking when `pkg-config` finds `sqlite3`. `test_tls_webpki.py` requires the OpenSSL 3 command-line tools. `test_signal.py` needs a POSIX host and C compiler. Add `--selfhost-qq ./bin/qq` only on Linux x86-64, where the extended check runs direct Linux binaries.

- `QQ_STD=std ./bin/qq run bench/fuzz.qq -- 100` runs 100 seeded standard library checks.
- `python3 bench/wasm_abi.py --web` checks generated bindings, exported entry points, scalar and SIMD128 execution, and optimizer traps. Add `--tsc PATH` to check TypeScript declarations.
- `python3 bench/web_features.py` checks browser bindings in development and release with Node and Playwright Chromium. Node checks the [qq mixer](web_mixer.qq) across block size changes. Browser tests check every sample rendered by scalar and SIMD128 AudioWorklets, including 4,096-frame blocks where supported. Use `--playwright-module PATH` for a local Playwright installation, `--browser PATH` for a Chromium executable with pointer lock and `--firefox` to repeat the WebGL2 and Web Audio checks in Playwright Firefox. CI uses `--node-only` for builds, mixer and binding checks without a browser.
- `safety_report.py` compares `qq safety --json` and the live `safety` request against `audit`, `check` and `verify`. Unknown and assumed obligations can remain after a successful check.
- `cli_resources.py` checks CLI help and usage exits (pass `--stage0 PATH` to also check the Stage 0 seed), local package path identity and resolver byte caps, deterministic publication rename faults, and builds a temporary C11 compiler with allocation counters to check normal and error exits. Set `CC` to choose the compiler. It defaults to Clang.
- `ownership_model.py` compares observed events and counts with independent models of fallible operands, borrowed temporaries, tuple writes, discards and whole or partial replacement. It runs both interpreters, both C11 compilers, direct ARM64 and WebAssembly via Node.js. Use `--targets interp-s0,interp-sh` for a quick check on other hosts. For straight-line moves and read-only views of two vector fields, `cases/ownership_steps.py` also follows each owner across moves and checks invalidation at the next read. Run `python3 bench/safety_matrix.py --both --strict -j 1 -k ownership_` to compare the predicted acceptances and diagnostics. Only accepted sequences run in the trace harness.
- `cases/ownership_slots.py` tracks the initialized elements of a vector through removal, growth, failed and successful replacement, retention, truncation and reuse. It compares the owners closed at each step without imposing an order within a bulk drop. The paired checks also exercise partially built records, failed vector construction and a nonblocking channel with wrapped slots. It also follows one wrapped deque through moves and disposal. The deque owns its storage and its elements are plain values. A bounded FIFO predicts successful sends, rejected sends, shutdown, receipt and cleanup in nine sequential channel traces at capacities 1–3. These checks do not model arbitrary aliases or concurrent interleavings.
- `cases/parallel.py` checks sequential ownership across clones of `Shared`, `SharedLock` and `OneShot`. It counts handle releases, payload replacements, rejected sends and delivery or cleanup of the queued owner. These traces start no threads and run across every hosted target in `ownership_model.py`, including `aarch64-linux`, `x86_64-linux` and `riscv64-linux` (only the freestanding `*-raw` targets omit OS mutexes).
- Add `--bench` to either session script for latency measurements. In `python3 bench/query_session.py --bench -n 8`, `c` repeats a check with unchanged inputs. The edit rows measure a replaced literal (`edit`), a new call in the same file (`edit body`), an optional parameter (`edit signature`) and an edit to an imported parser (`edit dep`). Rows ending in ` x` time source context. Each median covers a request through its decoded reply, excluding the file write. Each pair compares the live session with a fresh process on the same input. Multiples of four balance both edit directions and process order.
- Use `-k NAME` to narrow the safety matrix. The differential check runs WebAssembly through Node.js. Pass `--x64-runner .local/emu/bin/blink` to also run Linux x86-64 executables in debug and release modes.
- `python3 bench/repro_check.py --strict` compares artifacts across build environments. It uses `strings`, `bin/qq`, `bin/qq-a64` and `target/release/qqc`.
- `python3 bench/x64_runtime.py` cross-builds Linux and Windows probes and executes them on matching hosts. Pass `--target x64-linux --runner PATH` for arithmetic under emulation. Add `--runtime` if the runner supports file operations, inherited environment variables and launching child processes. `validate_bins.py` inspects existing ELF, PE and raw files using `file` and a target-aware `objdump`.

The safety runner groups its fixtures by subject in [cases/](cases/). In `--both` mode the Stage 0 runtime column covers the interpreter and native C11 profiles. Only the self-hosted column runs direct ARM64 so that `--selfhost` selects the compiler for every ARM64 result. Run one case with `python3 bench/safety_matrix.py --both --strict -j 1 -k open_fd_excl`. Repeat `-k` to select several groups in one pass. For example, `-k ownership_callback_ -k ownership_step_` runs each matching case once. The differential runner saves a failing program under `.local/bench/failures/` and prints its seed and path. Pass `--stage0 PATH` or `--qq PATH` to compare specific compiler builds.

## Source cost per verified solution

Record one JSON line per trial. Give each compiler, model and configuration its own `run` label and use the same task IDs, acceptance tests and retry budget for every run. Each `attempts` entry contains exactly the source or patch the agent emitted that turn. Stop at the first verified pass. If a preserved history contains later source changes, store them in `post_verification_attempts` so the scorer can report them separately. Use `pass` for verified solutions, `fail` for unsuccessful trials and `unsupported` with an empty attempts list for unavailable capabilities. Use a distinct task ID for each repetition.

```json
{"run":"qq","task":"square","result":"pass","acceptance":"square-suite-v1","retry_budget":1,"attempts":["square(x) uint:x+x","square(x) uint:x*x"],"inputs":["Implement square(x uint) uint","square(3) expected 9, got 6"]}
```

Optionally record one `inputs` string per attempt with the text supplied to the agent, including prompts, source context and compiler feedback. Verify solutions independently. The scorer never executes submissions. Keep transcripts under `.local/`.

Record an `acceptance` identity for the acceptance suite and a nonnegative integer `retry_budget` for the allowed repair turns after the first attempt. Use a version or content digest that identifies the actual suite. The scorer rejects different task-ID sets across runs, unknown fields, empty supported trials, blank source attempts and attempts beyond a recorded budget. For each task, recorded acceptance identities and budgets must match across all runs, including unsupported rows. Legacy rows can omit either metadata field if every run omits it for that task. Each run's `metadata_checked` reports whether every task supplied each field. A true value means the metadata passed these checks. It does not verify the submissions or the suite's quality.

```sh
node bench/agent_cost/score.cjs --test
node bench/agent_cost/score.cjs < .local/attempts.jsonl
```

The scorer uses `js-tiktoken` with `cl100k_base` and `o200k_base`. Set `QQ_TIKTOKEN_PATH` to its package directory if installed outside this checkout. Each run reports the package version and SHA-256 of the resolved entrypoint. This fingerprints that file, not the full npm dependency tree. For each run, `tasks` counts supported trials. `first_pass` counts those verified in one attempt. `first_pass_rate` is `first_pass / tasks` or `null` when all trials are unsupported.

For each tokenizer, `total` counts source tokens in `attempts`, including failures and excluding any later `post_verification_attempts`. The latter are reported separately under `post_verification`. `source_per_verified` divides `total` by verified successes. If every supported trial records inputs, `text_per_verified` also includes `inputs.initial` and `inputs.repairs` before division. Both ratios are `null` for zero successes. Report reasoning and billing data separately.

## Shared tasks

On Apple Silicon macOS, run `python3 bench/agent_cost/compare_langs.py --json` to compare the checked-in programs with the available toolchains. Omit `--json` for Markdown. Token counts require Node.js and `js-tiktoken` as above. The [historical v0.7.4 report](agent_cost/RESULTS.md) includes an `ilo` source-only comparison. Test the renderer offline with `python3 bench/agent_cost/test_compare_langs.py`.

### Replay a JSON Lines task

Four independent submissions use the same [file-processing task](agent_cost/jsonl/task.txt) and six inputs. The expected sum and count come from the records before encoding. This opt-in replay needs a local QQ compiler, Go, Python 3 and Cargo with the [locked Rust packages](agent_cost/jsonl/rust/Cargo.lock) cached. Builds run offline. Use `--qq PATH` to select a compiler.

```sh
python3 bench/agent_cost/jsonl/replay.py | node bench/agent_cost/score.cjs
python3 bench/agent_cost/jsonl/replay.py --control | node bench/agent_cost/score.cjs
```

The first command counts submitted source, including the Rust manifest. It excludes generated files and prompt or tool text. The second uses Git to replay a synthetic repair in a temporary copy. It requires exactly two wrong answers from skipping accepted zero-cost records, then all six correct after the patch. Both record an acceptance identity derived from the replay script and task specification. Their retry budgets are zero and one respectively. Keep this control separate from submissions. One task cannot establish a language ranking.

Two source histories for this task are recorded in [the original pilot file](agent_cost/pilots/20261222_jsonl.jsonl) and [a fresh-context round](agent_cost/pilots/20261222_jsonl_blind_fresh.jsonl). They are summarized in [friction.md](agent_cost/friction.md). The fresh round records each supplied prompt and source attempt. Run `python3 bench/agent_cost/jsonl/replay_record.py --fresh` to check all four submissions against the same six-case suite. The scorer reports source-token counts separately from counts that add the recorded prompts and repair feedback. Those input totals exclude system context, tool calls and unsaved interaction text. Both rounds are exploratory, and one task cannot establish a language ranking.

## Performance

```sh
python3 bench/suite_all.py --section stdlib:str.find --runs 5 --warmup 2
python3 bench/suite_all.py --section cross --runs 1 --warmup 0
```

The suite defaults to the checked-in cases and the `bin/qq` release compiler. Set `QQ_BIN` or pass `--qq PATH` to select another compiler. Package tests use a temporary local registry. Standard library timings come from `clock_ns` inside each program. CLI and build timings include process startup. Peak RSS is reported per invocation where available on macOS and Linux.

For `qq bench --json`, `p95_method` reports `nearest_rank`. Text output labels the method `(nearest rank)`.

| Script | Measures | Additional tools |
| --- | --- | --- |
| [apps/run.py](apps/) | Request percentiles, stack profiles, terrain routing and HTML extraction. The runner uses `qq build --release` alongside Rust, Go and Python | [Supported hosts](apps/README.md), Clang, Rust 2024, Go 1.24+ and optional Node.js with `js-tiktoken` |
| [qq-data](apps/data/) | Stream CSV and NDJSON, apply a TOML policy and produce JSON and HTML. `python3 -B bench/apps/data/run.py check` checks the output against the reference | Linux x86-64, Python 3.11+, Clang and GNU strip. See [the runner](apps/data/README.md) for the full comparison |
| [qq-http](apps/http/) | POST JSON over loopback and check account and region totals under load | See the [smoke run requirements](apps/http/README.md#run) for Linux x86-64 |
| [qq-rg](apps/rg/) | Search a directory tree in parallel and compare per-file line counts with a Python reference | [Run the checks](apps/rg/README.md#run) on Linux x86-64 with Python 3.11+, Clang and GNU strip |
| [qq-gzip](apps/gzip/) | Compress a 200 MiB file, then check each decoded result against the input | [Run the comparison](apps/README.md#separate-runners), GNU gzip and Python with zlib |
| [qq-hash](apps/hash/) | Stream SHA-256 and CRC-32 over 20,000 small files and 1 GiB of file data, then add an HMAC-SHA-256 tag using the public benchmark key | [Run the comparison](apps/hash/README.md#run) on Linux x86-64 with Clang, OpenSSL 3, zlib, Go, Rust and Cargo |
| [links.py](links.py) | HTML extraction, loopback HTTP, startup and peak memory in qq, Rust, Go and Python | Rust, Go and optional curl. See [the examples](links/) |
| [links/latency.qq](links/README.md#check-individual-gets) | Per-request loopback HTTP latency and failures, with exact body checks | qq |
| `suite.py` | Compile time, runtime, sizes and token counts for the default `qq build --release` and reference programs | Clang and Rust. Node.js enables WebAssembly timings with `--targets wasm32` and `js-tiktoken` enables `o200k_base` counts |
| `suite_v3.py --only div_mix` | Runtime across languages. Omit `--only` for all cases | Clang, Rust and Go 1.22 or later |
| `suite_swift.py` | Swift compile time, sizes and runtime | `swiftc` |

The `qq-gzip` app also has a streaming `-t INPUT [MAX_BYTES]` mode. It checks concatenated members and their checksums without retaining the full decoded output. See [the gzip example](../examples/README.md#compress-a-multipart-upload).

Set `QQ_BIN` to select the compiler in `suite.py`, `suite_v3.py` and `suite_all.py`. These runners default to `bin/qq` and `qq build --release`. Set `QQ_TIKTOKEN_PATH` to the package directory if `js-tiktoken` is outside `node_modules/`.

With four programs, each block of four measured rounds puts each program in every position once. Within those rounds, each program follows every other program once. Other group sizes rotate the first program each round. Timings include startup, input generation, the calculation, checksums and exit. Sorting checks every adjacent pair and weights each value by its one-based position. Matrix multiplication weights each cell by `1 + i % 251` in row order and scales by 65,536 to retain the exact fractional bits. A plain sum cannot distinguish the product from its transpose. The reference values in [measure.py](measure.py) also apply to the Go and Swift runs.

Rerun both sides when comparing with 0.8.10. The checks above changed, `div_mix` now divides by 1,000,003 so the quotient can be nonzero, and `iface_disp` lets every compiler optimize the calls. Use `par_mix_dyn` to compare dynamic scheduling. `par_mix` uses static splits outside qq.

For `python3 bench/track.py record NAME --json-file FILE`, extract the metrics you want into a flat JSON object of finite numbers. Skip unavailable values. `python3 bench/track.py report` compares local snapshots in `.local/bench/history.jsonl`. Higher values win for `first_pass_rate` and names ending in `_first_pass_rate`, `_mibs`, `_locs` or `_ops`. Lower values win for other metrics, including `source_per_verified`.
