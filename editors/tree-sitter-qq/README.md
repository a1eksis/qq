# tree-sitter-qq

A Tree-sitter grammar for qq source files. It is intended for syntax trees, editor highlighting, navigation and incremental parsing. It does not type-check code or replace the qq compiler.

## Build and test

Install the Tree-sitter CLI 0.27.3, then run tree-sitter generate and tree-sitter test from this directory. Run tree-sitter parse path/to/file.qq to inspect a syntax tree. The test corpus lives in test/corpus.

The external scanner recognises layout boundaries, context-sensitive braced-block starts, semicolon-separated `elif` clauses, type-argument starts and membership separators. Formatted strings are tokenized by grammar.js.

## Editor queries

Neovim and Helix can load queries/highlights.scm for source.qq. Zed can load this grammar as a local language extension. GitHub syntax support requires the grammar to be added to its maintained Tree-sitter language registry.

The grammar follows the qq syntax in SPEC.md. Error recovery is expected while a file is being edited. Use qq check for authoritative diagnostics.
