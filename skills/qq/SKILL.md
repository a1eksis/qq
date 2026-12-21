---
name: qq
description: Write, review, debug and test .qq programs or qq.toml projects with the qq compiler and standard library.
---

# Working in qq

Check `qq --version`. Reuse the project’s pinned SDK or follow [llms.txt](../../llms.txt) for setup. Use [ai.txt](../../ai.txt) from the same SDK or checkout for syntax and examples.

## Make a change

- Start from `qq.toml` or the requested file. With a populated cache and `qq.lock`, use `qq sync --locked --json` offline. Preview new dependencies with `qq add SOURCE --dry-run --json` and inspect the commit, hash and effects.
- `qq x NAME -b 512 FILE` caps context at 512 bytes. Replace `-b 512` with `--all` for all references. Find APIs with `qq find "parse decimal without allocation"`.
- Inspect borrows and writes with `qq ownership NAME --full --json FILE`. For generics, quote an exact `name` from `qq cost --fn NAME --json FILE`.
- Extend the nearest test for a distinct failure. Use `qq impact NAME --tests FILE` and `qq t --affected NAME FILE` while iterating. Run each affected test root and check how many tests ran or skipped.

## Verify

- Run `qq c --json FILE`. Use `qq explain CODE` for details. For a stale view, inspect the write and last use. End the borrow before mutation.
- Review `qq check --fix --dry-run --json FILE`. UTF-8 byte edits can appear at exit 1. `--fix --atomic` writes only after a clean recheck.
- Run `qq fmt --check FILE` and test the deployment target. Use `qq d FILE` to compare backends. Inspect `unresolved_obligations` and `assumed` in `qq safety --json FILE` even on success.

With only the Rust bootstrap, use `qqc check --json FILE` and `qqc test -t interp FILE`. For the self-hosted compiler, use `qq help COMMAND` for flags, [SPEC.md](../../SPEC.md) for language rules and [STABILITY.md](../../STABILITY.md) for JSON contracts.
