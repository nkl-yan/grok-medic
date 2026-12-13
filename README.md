# grok-medic

`grok-medic` parses failing CI logs and JUnit XML reports, pulls enclosing function scopes and `git log -L` line blame from your working tree, runs static/AST checks on `git diff`, and formats compact repair tasks for **xAI Grok (`grok-4.7`)** and **Grok Build**.

It uses only the Python 3.9+ standard library so it can run directly inside ephemeral CI jobs without setting up a virtual environment.

## What it does

- **Log & JUnit XML parsing**: Strips ANSI escape codes and GitHub Actions timestamps, extracts stack frames across `pytest`, `unittest`, `Vitest`, `Jest`, `cargo test`, `go test`, and JUnit XML, and groups multi-test failures that crash on the same downstream line.
- **Scoped source extraction**: Uses `ast` for Python (and block heuristics for TypeScript, Rust, and Go) to attach only the enclosing function or class plus the most recent commit touching that line, trimming 65-90% of raw log tokens before calling `https://api.x.ai/v1/chat/completions`.
- **Git diff checks (`SARIF 2.1.0` + GitHub PR annotations)**:
  - `SEC-001`: Hardcoded tokens and credential literals (`xai-`, `sk-`, `ghp_`, `AKIA`)
  - `FLAKY-002`: Sleep, retry, or concurrency changes without test updates
  - `COV-001`: Production changes (`>= 12` added lines) with no test files touched
  - `API-003`: Breaking parameter removals or new required positional arguments in public functions
  - `ERR-004`: Swallowed exceptions (`except: pass`, empty `catch {}`)
  - `ASYNC-005`: Blocking calls (`time.sleep`, `requests.*`, `subprocess.run`) inside `async def`
- **Stdio MCP server**: Exposes tools, prompts, and read-only workspace resources over JSON-RPC 2.0 (`grok-medic mcp`) for `grok` (Grok Build CLI).

## Installation

```bash
git clone https://github.com/nkl-yan/grok-medic.git
cd grok-medic
pip install -e .
```

You can also invoke it directly without installing:

```bash
python3 -m grok_medic --help
```

## Usage

### 1. Diagnose a failing test run

With an xAI API key (`grok-4.7` by default):

```bash
export XAI_API_KEY="xai-..."
grok-medic diagnose examples/python_pool_timeout.log --with-diff --reasoning-effort high
```

Without network access (local stack/blame heuristics only):

```bash
grok-medic diagnose examples/junit_report.xml --offline
```

### 2. Generate a Grok Build repair prompt

```bash
$ grok-medic task examples/flaky_retry_vitest.log --offline
# Grok Build Task: Repair RetryPolicy > applies jittered exponential backoff within deadline (5014ms)

- **Suggested Branch**: `fix/flaky-retrypolicy-applies-jittered-exponen`
- **Target Files**: `src/retry.ts`, `tests/retry.test.ts`
...
```

### 3. Audit a local diff or patch

```bash
# Check working tree changes and exit 2 if risk >= moderate
grok-medic audit --fail-on moderate

# Export SARIF 2.1.0 for GitHub Code Scanning
grok-medic audit --patch examples/risky_pr.patch --format sarif > grok-medic.sarif

# Emit GitHub Actions workflow annotations
grok-medic audit --patch examples/risky_pr.patch --format github
```

## MCP configuration (Grok Build)

Add `grok-medic` to your MCP server config:

```json
{
  "mcpServers": {
    "grok-medic": {
      "command": "python3",
      "args": ["-m", "grok_medic", "mcp"],
      "env": {
        "XAI_API_KEY": "${XAI_API_KEY}",
        "XAI_MODEL": "grok-4.7"
      }
    }
  }
}
```

Exposed endpoints (`protocolVersion: 2024-11-05`):
- Tools: `parse_test_failure`, `audit_git_diff`, `export_sarif_report`, `diagnose_ci_failure`, `generate_grok_build_task`
- Prompts: `triage-ci-failure`, `pre-pr-risk-gate`
- Resources: `grok-medic://rules/catalog`, `grok-medic://workspace/git-summary`

## GitHub Action

[`action.yml`](action.yml) runs diff checks and failure triage inside GitHub Actions workflows:

```yaml
- name: Triage CI failure and audit diff
  if: always()
  uses: nkl-yan/grok-medic@main
  with:
    log-path: pytest-junit.xml
    audit-diff: "true"
    base-ref: origin/main
    fail-on: high
    sarif-output: grok-medic.sarif
    xai-api-key: ${{ secrets.XAI_API_KEY }}
```

## Web demo

Open [`docs/index.html`](docs/index.html) locally or serve `/docs` via GitHub Pages to test log parsing, diff checks, SARIF output, and live `grok-4.7` requests in the browser.

## Tests

```bash
make test
make audit
```

## License

MIT. See [LICENSE](LICENSE).
