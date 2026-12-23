---
name: port-to-qq
description: Port a representative part of an existing codebase to qq and compare it against the original using the same acceptance tests.
---

# Port a codebase to qq

Use this when someone wants to evaluate or move an existing program to qq. Keep the original project untouched. Work in a separate directory and preserve its acceptance tests.

## Choose a useful slice

Read the project instructions and identify one representative component with a clear boundary. Record its inputs, outputs, error behaviour, external dependencies and runtime assumptions. Keep setup and test costs in scope.

Read the project’s [llms.txt](https://qq-lang.com/llms.txt) and use its linked `ai.txt` for syntax and library guidance. Check the compiler version and [stability notes](https://qq-lang.com/stability/) before relying on a feature.

## Port and test

Implement the selected behaviour in qq using its standard library and ownership checks. Keep the original beside it as a reference. Reuse the same fixtures and acceptance tests where possible. Add cases only when the existing tests leave a real behaviour unspecified.

For a single file, run `qq c --json port.qq` and `qq t port.qq`. With a `qq.toml`, omit the filename to use the project entry point. Run the original acceptance tests on the port. Compare successful outputs and expected failures. If a dependency or behaviour has no equivalent, record the gap instead of silently changing the contract.

## Report what happened

State the exact slice, compiler and dependency versions, tests run, failures and repair turns. Include source-token counts only when both sides use the same `o200k_base` tokenizer and the counted files cover the same behaviour. Include timings only when hardware, build flags, warmups and rounds match. Keep library and algorithm differences beside the results.

End with what worked, where you got stuck and whether you would use qq for this component. Include a small reproducer for any compiler or library friction.
