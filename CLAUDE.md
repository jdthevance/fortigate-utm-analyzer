# FortiGate UTM Analyzer

Offline FortiGate (and FortiWeb) configuration audit tool. Python 3.8+, standard library only for the core.

Read `docs/HANDOFF.md` before starting work: it has the current status, the agreed plan (a full Python CLI and web application before a Go port, built on a vendor-neutral policy model), the acceptance standard and the lab setup.

- Tests: `python3 -m unittest discover -s tests` before and after every change.
- Entry points: `utm.py` (FortiGate), `fwb.py` (FortiWeb), `python3 -m policyaudit`, `python3 -m fwbaudit`.
- FortiGate audit code lives in `analyzer/vendors/fortigate/` (layout: `docs/ARCHITECTURE.md`); `utm.py` is a thin wrapper. Output changes need a reviewed golden diff (`python3 scripts/golden.py`).
- Work on a branch and open a pull request; never push to `main`.
- Never commit client configs or API tokens. Sanitized fixtures go under `tests/fixtures/`.
- The lab FortiGate API token comes from an environment variable; the tool's API client must stay read-only (GET only).
