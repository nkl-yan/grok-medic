# AGENTS.md

Development instructions for working on `grok-medic` with **Grok Build** (`grok` CLI) and MCP clients.

## Project layout

- `grok_medic/analyzer.py`: Log/JUnit XML sanitizer, stack frame parser (`pytest`, `unittest`, `Vitest`, `Jest`, `cargo test`, `go test`), AST/block scope extractor, `git log -L` line blame lookup, and failure clustering.
- `grok_medic/diff_auditor.py`: Unified diff parser and static/AST checks (`SEC-001`, `FLAKY-002`, `COV-001`, `API-003`, `ERR-004`, `ASYNC-005`).
- `grok_medic/sarif.py`: SARIF 2.1.0 serializer and rule metadata.
- `grok_medic/xai_client.py`: Stdlib HTTP client for `https://api.x.ai/v1/chat/completions` (`grok-4.7`) and Grok Build task formatter.
- `grok_medic/mcp_server.py`: Read-only JSON-RPC 2.0 stdio MCP server (tools, prompts, resources).
- `action.yml`: Composite GitHub Action wrapper.
- `docs/index.html`: Static browser playground for GitHub Pages.

## Quality checks

1. Keep runtime dependencies at zero (Python 3.9+ standard library only).
2. Run the unit test suite before committing:
   ```bash
   python3 -m unittest discover -v
   ```
3. Run the diff linter against your working tree:
   ```bash
   python3 -m grok_medic audit
   ```
