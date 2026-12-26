def suites(c):
    return [("wasm_wasi", (*c.sh, "--line-writes"))]
