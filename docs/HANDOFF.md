# Project handoff: FortiGate UTM Analyzer

Status as of 12 December 2026. Read this first when continuing the work on the Linux build server.

## Where things stand

- **Phase 0 is done** in pull request #4 (`phase0-fixes`): per-VDOM legacy audits, TXT/JSON redaction (`--no-redact` to opt out), `--fail-on` on `utm.py`, undecodable-byte warnings, HTML report schema 2 (row format plus string table), and a 5,000-policy scale test. 188 tests pass on Python 3.8, 3.11 and 3.14. Merge it before starting the next step.
- Measured with `--all --html -pa` on generated configs:

| Policies | Time | Peak memory | HTML report |
| --- | --- | --- | --- |
| 5,000 | 4.3 s | 309 MB | 14 MB |
| 20,000 | 25.1 s | 0.94 GB | 54 MB |

- Known limits after Phase 0:
  - ~~On multi-VDOM configs, domains that mix global and per-VDOM settings (logging, certificates, Fabric connectors, anti-DoS hardening) can repeat a global finding once per VDOM.~~ Fixed in step 1: device-wide findings are reported once, under global. Per-VDOM log overrides are not audited yet.
  - The 20,000-policy HTML is 54 MB against a 50 MB target.

- **Step 1 (restructure) has started** on branch `step1-restructure`, stacked on `phase0-fixes`: the `analyzer` package with the single parser, typed findings, the vendor-neutral model and a golden-output harness. Progress checklist: `docs/ARCHITECTURE.md`.

## Agreed direction

1. Build a **complete Python application (CLI and local web UI)** with every current feature plus the planned ones, and test it to an agreed standard **before** the Go port.
2. Keep the **web UI separate from the engine**, talking only through a documented JSON API. In the Go port only the engine is rewritten; the UI, rule files and test fixtures carry over.
3. Make **typed findings** the contract: rule ID, severity, VDOM, object, evidence, controls, fingerprint. Fixtures and their expected findings become the Python-to-Go parity tests.
4. Design the core around a **vendor-neutral policy model**, with FortiGate as the first adapter. Later adapters, in order: Palo Alto (XML config or XML API), Check Point (Management API, policy layers), Sophos Firewall (XML API; backups are encrypted), Cisco FTD (FMC REST API). Each vendor is expected to take 4 to 6 weeks once the model exists.
5. Offline-first and read-only: no telemetry, a GET-only API client, redaction on by default.

## Build plan (Python application)

Week counts are estimates for one developer working with a coding agent.

| Step | Weeks | Build |
| --- | --- | --- |
| 1. Restructure | 1–2 | One package with one VDOM-aware parser, the vendor-neutral model and typed findings. `utm.py` stays as a wrapper so existing commands keep working |
| 2. Rule catalogue and storage | 2 | Rules as data files (ID, severity, rationale, remediation, framework controls); SQLite run history; comparison with the last run; waivers with expiry dates |
| 3. Web app | 3 | FastAPI plus a small front end via `analyzer serve`: upload, read-only device connection, results, triage, history, exports, logins and roles |
| 4. Live data and vulnerabilities | 3 | Read-only FortiOS REST collection (config, status, HA, per-VDOM hit counts with the counter window); PSIRT, CISA KEV and end-of-support matching from a dated, offline-capable cache |
| 5. Compliance and outputs | 2–3 | CIS, NIST SP 800-41, PCI DSS and ISO 27001 mapping (CIS licensing for commercial use to be confirmed); published scoring; SARIF, CSV and PDF |
| 6. Exposure check | 2 | Import an external scan (nmap XML) and compare it with what the config allows |
| 7. Test runs and pilot | 2–3 | The acceptance campaign below |

Packaging targets: a pip package, a Docker image and optionally a single executable via PyInstaller. The core engine stays standard-library-only; web, PDF and live collection are optional extras.

## Acceptance standard (agree the figures before the test runs)

- **Accuracy:** on sanitized real client configs, every High and Critical finding is reviewed, with a false-positive rate below the agreed figure (for example 5%).
- **Coverage:** each rule has a fixture that should trigger it and one that shouldn't, plus multi-VDOM, truncated and very large configs.
- **Performance:** for example 20,000 policies in under 60 s with peak memory under 1 GB, and an HTML report that opens in a browser.
- **Security:** dependency and code scans clean, web login and access checks tested, no secrets written to disk, and a penetration test of the web app.
- **Repeatability:** the same input and versions always give the same findings.

## Lab setup checklist

Build server (Ubuntu 24.04 LTS Desktop):

- [ ] Python 3.11+, `python3-venv`, Git, Docker, nmap
- [ ] Claude desktop app (Ubuntu beta) or Claude Code, with this repository cloned and added as the project folder
- [ ] Outbound access to GitHub, PyPI, Fortinet PSIRT, CISA and NVD
- [ ] A route to the lab FortiGate's management interface

Lab FortiGate:

- [ ] A firmware branch clients run (7.4 or 7.6), with **multiple VDOMs enabled**
- [ ] A read-only API admin (read-only access profile) with the trusted host set to the build server's IP only; the token kept in an environment variable, never in the repo
- [ ] A realistic config: several policies, VIPs, an SSL-VPN or IPsec tunnel, UTM profiles, and a list of deliberate misconfigurations to check the tool finds

First commands on the server:

```bash
git clone https://github.com/jdthevance/fortigate-utm-analyzer && cd fortigate-utm-analyzer
python3 -m unittest discover -s tests          # expect all tests to pass
python3 utm.py -c sample_config.conf --all --html --summary
```

## Working conventions

- Run `python3 -m unittest discover -s tests` before and after every change.
- One branch and pull request per step; JayDee reviews and merges. Nothing goes straight to `main`.
- Each pull request lists before and after timings where performance could change.
- Don't commit client configs. Sanitized fixtures go under `tests/fixtures/`.

## References

- Optimization review and proposed capabilities: Claude Doc "FortiGate UTM Analyzer: optimization review"
- Phase 0 plan and results: Claude Doc "FortiGate UTM Analyzer: Phase 0 plan and target capabilities"
- `docs/POLICY_ANALYSIS.md`, `docs/HTML_AND_AUDITS.md`, `docs/FORTIWEB_AUDIT.md`, `docs/IMPLEMENTATION_REPORT.md`
