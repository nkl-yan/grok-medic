# Security Policy

## Scope and design constraints

- **No third-party runtime packages**: `grok-medic` uses only the Python 3.9+ standard library, avoiding transitive dependency risks inside CI runners.
- **Read-only MCP tools**: `grok-medic mcp` does not expose shell-execution tools. Git queries (`git diff`, `git log -L`, `git status`) run via fixed argument arrays with `shell=False` and a 1.5s timeout.
- **XML parser hardening**: JUnit XML inputs containing `<!DOCTYPE` or `<!ENTITY` are rejected prior to `xml.etree.ElementTree` parsing.
- **API keys**: `XAI_API_KEY` is read from `os.environ` in the CLI/MCP server and kept only in page memory in `docs/index.html` (never written to `localStorage` or logs).

## Reporting vulnerabilities

Please use GitHub Security Advisories (`Security -> Report a vulnerability`) to report security issues privately.
