# General CVE Scanner

Dependency vulnerability scanner for CI and internal team use. It discovers pinned dependencies, queries [OSV](https://osv.dev) (public or an internal mirror), applies a severity policy and waivers, and produces Markdown, JSON or SARIF reports.

## Supported manifests

| File | Ecosystem | Notes |
|------|-----------|-------|
| `requirements.txt` | PyPI | only `==` pinned entries |
| `package.json` | npm | `dependencies` + `devDependencies`, range prefixes stripped |
| `go.mod` | Go | `require` entries |

`.git`, `node_modules`, virtualenvs, `build`, `dist`, `target`, `vendor` are skipped. Manifests are found recursively (monorepo friendly).

## Install & run

```powershell
pip install -r requirements.txt
python scanner\scanner.py --path . --format markdown --output reports\cve-report.md
```

## Options

| Option | Default | Description |
|--------|---------|-------------|
| `--path` | `.` | Directory to scan |
| `--format` | `markdown` | `markdown`, `json`, `sarif` (SARIF 2.1.0 for code-scanning dashboards) |
| `--output` | stdout | Report file |
| `--fail-on` | `high` | `low`, `medium`, `high`, `critical`, `none` |
| `--waivers` | – | JSON file of accepted risks |
| `--osv-url` | `$OSV_API_URL` or public OSV | Internal OSV mirror/proxy endpoint |
| `--timeout` | `10` | HTTP timeout (s); failed requests are retried with backoff |
| `-v` | off | Debug logging (logs go to stderr) |

## Exit codes

- `0` – pass
- `1` – unwaived vulnerabilities at/above `--fail-on` (advisories with unknown severity also fail)
- `2` – scan error (bad path, OSV unreachable). The build fails rather than passing on incomplete data.

## Configuration

See [.env.example](.env.example) for supported variables (`OSV_API_URL`, `OSV_TIMEOUT`, `OSV_RETRIES`, proxy and CA settings). Copy it to `.env`; it is loaded automatically via python-dotenv, and variables already set in the shell/CI take precedence.

## Waivers

```json
[
  {"id": "GHSA-xxxx-xxxx-xxxx", "reason": "Not reachable; ticket SEC-123", "expires": "2026-12-31"}
]
```

A waiver matches the advisory ID or any alias (e.g. the CVE ID). Expired waivers are ignored with a warning, so exceptions must be reviewed. Waived findings are excluded from the report.

## CI example

```yaml
- run: pip install -r requirements.txt
- run: python scanner/scanner.py --fail-on high --waivers security/waivers.json --format sarif --output cve.sarif
  env:
    OSV_API_URL: https://osv-mirror.internal.example/v1/query
```

## Testing

```powershell
py -m pip install -r requirements.txt
py -m pytest tests            # offline unit tests
py -m pytest tests --live     # also hits the real OSV API using tests\fixtures
```

Fixtures in `tests\fixtures\vulnerable` contain known-vulnerable pinned versions (requests, django, lodash, golang.org/x/text); `tests\fixtures\clean` should pass. Live results depend on current OSV data.

## Layout

- `scanner/scanner.py` – CLI, manifest discovery, policy, report formats
- `scanner/cve_checker.py` – OSV client (retries, severity normalisation incl. CVSS v3 scoring), Markdown report

## Limitations

Only direct, pinned dependencies are checked (no lockfile/transitive resolution, no `pom.xml` parsing yet). Findings reflect the data in OSV.
