# qq for VS Code

Open a `.qq` file for syntax highlighting, one-space indentation and doc comments. In a trusted workspace the extension starts `qq lsp`. Completion, signature help, Go to Definition, hover and diagnostics see unsaved edits in open files, including imports. Use the Outline to jump between declarations and tests.

## Install

Use the self-hosted compiler from this checkout for the full feature set. Put `qq` on PATH or set `qq.executablePath` to its absolute path in User Settings. Keep the matching `std/` alongside `bin/`.

From `editors/vscode` with Node.js and the VS Code CLI installed, run

```sh
npm ci
npx @vscode/vsce package --out qq.vsix
code --install-extension qq.vsix
```

Use **qq: Restart Language Server** after changing the executable. Check **Output → qq** if the server fails to start.

## Try it

Open `examples/latency/main.qq`. Press F12 on `summarize` to jump into `report.qq`. Change its doc comment without saving, then hover over the call in `main.qq`. Undo the edit and try **qq: Run File** or **qq: Test File**. Both commands save the active file and run it in the workspace folder.

For a quick fix, type `main(): puts("hello")` in a new qq buffer. Use Quick Fix to add `uses io`. Format Document uses the compiler formatter.

## Extension test

With `qq` on PATH, run the following here after `npm ci`. The test applies a compiler fix to an untitled buffer, checks the updated diagnostics and hover, then formats the result.

```sh
npm run compile
code --disable-extensions --extensionDevelopmentPath="$PWD" --extensionTestsPath="$PWD/test.js"
```
