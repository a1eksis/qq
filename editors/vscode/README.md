# qq for VS Code

Opening a `.qq` file activates the extension (`onLanguage:qq`). You get syntax highlighting, one-space indentation and doc comments. In a trusted workspace the extension starts `qq lsp`. The server tells VS Code whether to send each edit or the whole file. Completion, signature help, Go to Definition, Find All References, Rename Symbol, hover and diagnostics see unsaved edits in open files, including imports. Use the Outline to jump between declarations and tests.

## Install

[Install qq](https://qq-lang.com/install/) for the language server. Restart VS Code after changing PATH or set `qq.executablePath` to the absolute path of `qq` in User Settings. If you built the compiler yourself, keep the matching `std/` alongside `bin/`.

Download the `.vsix` for your version of qq from [Releases](https://github.com/qq-core/qq/releases). In VS Code, open Extensions, choose **… → Install from VSIX…** and select the file. Repeat this step to update the extension.

Use **qq: Restart Language Server** after changing the executable. Check **Output → qq** if the server fails to start.

### Build from source

Check out the [qq source](../../) at the tag matching `qq --version`. The build uses `qq` on PATH to compile the reading pane’s parser to WebAssembly. From `editors/vscode` with Node.js, Python 3 and the VS Code CLI installed, run

```sh
npm ci
npm run package
code --install-extension qq.vsix
```

## Try it

Open the `examples/latency` folder in a trusted workspace. A language server built from `main` accepts incremental edits. Try **Go to Symbol in Workspace** and type `summarize`. The server finds the definition in `report.qq` even when the file is closed. Turn on inlay hints to see inferred types and effects. Look for `: uint` beside `bucket=0` in that file.

Open `main.qq`. Press F12 on `summarize` to jump into `report.qq`. Press Shift+F12 on the definition to find its callers in `main.qq`. Edit its `///` comment without saving. Hover over the call in `main.qq` or request completion after `report.` to see the new text. Undo the edit and try **qq: Run File** or **qq: Test File**. Both commands save the active file and run it in the workspace folder.

For a quick fix, type `main(): puts("hello")` in a new qq buffer. Use Quick Fix to add `uses io`. Format Document uses the compiler formatter.

Press F2 on a symbol to rename it. The server checks bindings and affected source files before returning versioned edits, including references in closed local files. Use VS Code's rename preview to review the changes. Some structural interface, generic member and implicit runtime names require a manual rename. String-based lookups remain unchanged. See the [refactoring contract](../../STABILITY.md#editor-refactoring-evolving) for scope and resource limits.

## Read beside the source

Click the book in the status bar or run **qq: Read As…**. Pick Python, JavaScript with types, or Go. The right pane follows you across `.qq` files. Scroll either side or press F12 on a call to jump to the qq definition. With unsaved edits, choose **Compare changes** to review the saved and current versions in the same style.

**Ctrl+K, V** toggles the pane. On macOS use **⌘K, V**. The setting is `qq.readingStyle` and defaults to `Off`.

Edit the source on the left. The tabs on the right (`main.qq.py`, `main.qq.ts`, `main.qq.go`) are read-only views. The compiler parses qq locally and formats each view as you type. No other language tools are required. These views explain the code and aren’t meant to run. A `qq |` comment preserves a declaration the reader can't express. Reading pauses for incomplete syntax or files over 128 KiB.

To review the saved changes in a terminal, try `qq view --style go --diff examples/frames.qq` from the qq checkout. It compares the file with `HEAD`. Leave out `--diff` to see the whole file. Try `--style python` or `--style js` for the other two views.

Try `xs Vec<uint>=[1,2,3]` in a test. In `for i,x in xs:` the first name is the index. In `for k,v in m:` over an `OwnedStrMap`, it’s the key.

In Python and TypeScript views, `ignore_error(check, read())` discards an error from `check` while letting an error from `read()` propagate. For a call whose signature is outside the file, `discard_result` marks the explicit discard without guessing which errors the call can return.

## Extension test

With `qq` on PATH, run the following here after `npm ci`. The test applies a compiler fix to an untitled buffer, checks the updated diagnostics and hover, then formats the result. It also checks navigation from a Python reading back to the qq definition.

```sh
npm run compile
code --user-data-dir "$(mktemp -d)" --disable-extensions --extensionDevelopmentPath="$PWD" --extensionTestsPath="$PWD/test.js"
```
